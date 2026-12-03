//! Impersonation: the token a thread acts with in place of its
//! process's.
//!
//! A thread keeps it where Windows does, because Microsoft's drivers
//! are built against the thread's layout: `ETHREAD.ClientSecurity` is
//! the token's address with the impersonation level in its low two
//! bits and "effective only" in the third, and two bits of
//! `CrossThreadFlags` say that the thread impersonates and that
//! opening its token copies it (`nk_ntabi::thread`). The thread holds
//! a reference to the token for as long as it names it, and gives it
//! up when it stops impersonating or is freed.
//!
//! Any thread may ask about, or change, another's: all of it happens
//! under one lock (`IMPERSONATION`, `doc/LOCKING.md`), so the token a
//! thread names is referenced before the thread can let go of it.
//!
//! Windows asks whether a process may impersonate a given token at a
//! given level (`SeImpersonatePrivilege`, among other things) and
//! lowers the level if not. Every thread here belongs to the System
//! process, whose token holds that privilege: nothing is lowered.

use super::{token, zwtoken};
use crate::ke::thread::{self, Thread};
use crate::ke::{Rank, SpinLock};
use crate::ob::{handle, object};
use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, Ordering};
use nk_ntabi::se::{
    SECURITY_CLIENT_CONTEXT, SECURITY_QUALITY_OF_SERVICE, SECURITY_SUBJECT_CONTEXT,
};
use nk_ntabi::status::*;
use nk_ntabi::thread::{
    ACTIVE_IMPERSONATION_INFO, CLIENT_SECURITY, COPY_TOKEN_ON_OPEN, CROSS_THREAD_FLAGS,
};
use nk_se::token::{SECURITY_ANONYMOUS, SECURITY_DELEGATION, SECURITY_IMPERSONATION, TokenType};

/// Guards every thread's `ClientSecurity` and its two flags.
static IMPERSONATION: SpinLock<()> = SpinLock::new(Rank::Impersonation, ());

/// The bits of `ClientSecurity` that are not the token's address: the
/// level, and "effective only".
const LEVEL: usize = 0x3;
const EFFECTIVE_ONLY: usize = 0x4;
const NOT_TOKEN: usize = 0x7;

/// How a thread impersonates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Impersonation {
    /// The token object.
    pub token: *mut token::TokenBody,
    /// A `SECURITY_IMPERSONATION_LEVEL`.
    pub level: u32,
    pub effective_only: bool,
    /// Whether opening the thread's token hands out a copy.
    pub copy_on_open: bool,
}

fn client_security(thread: *mut Thread) -> *mut usize {
    thread::object_field(thread, CLIENT_SECURITY)
}

/// # Safety
/// `thread` is a live thread.
unsafe fn flags<'a>(thread: *mut Thread) -> &'a AtomicU32 {
    // SAFETY: per the contract: an aligned 32-bit field of its block,
    // changed by atomic operations only.
    unsafe { AtomicU32::from_ptr(thread::object_field(thread, CROSS_THREAD_FLAGS)) }
}

/// What `thread` impersonates, if anything. The caller holds the lock.
///
/// # Safety
/// `thread` is a live thread.
unsafe fn current(thread: *mut Thread) -> Option<Impersonation> {
    // SAFETY: per the contract; the word is the lock's.
    unsafe {
        let bits = flags(thread).load(Ordering::Acquire);
        if bits & ACTIVE_IMPERSONATION_INFO == 0 {
            return None;
        }
        let word = client_security(thread).read();
        Some(Impersonation {
            token: (word & !NOT_TOKEN) as *mut token::TokenBody,
            level: (word & LEVEL) as u32,
            effective_only: word & EFFECTIVE_ONLY != 0,
            copy_on_open: bits & COPY_TOKEN_ON_OPEN != 0,
        })
    }
}

/// What `thread` impersonates, with a reference to the token for the
/// caller to give up; `None` if it impersonates nobody.
///
/// # Safety
/// `thread` is a thread the caller holds a reference to, or the
/// running thread.
pub unsafe fn reference(thread: *mut Thread) -> Option<Impersonation> {
    let _lock = IMPERSONATION.lock();
    // SAFETY: per the contract. The thread's own reference keeps the
    // token alive while the lock is held.
    unsafe {
        let found = current(thread)?;
        object::reference(found.token.cast());
        Some(found)
    }
}

/// Make `thread` impersonate as `new` says (the thread takes a
/// reference of its own on the token), or nobody. What it impersonated
/// before is let go.
///
/// # Safety
/// `thread` is a thread the caller holds a reference to, or the
/// running thread; `new.token` is a token object the caller holds a
/// reference to.
pub unsafe fn set(thread: *mut Thread, new: Option<Impersonation>) {
    // SAFETY: per the contract.
    let old = unsafe {
        if let Some(new) = new {
            object::reference(new.token.cast());
        }
        let _lock = IMPERSONATION.lock();
        let old = current(thread);
        let bits = flags(thread);
        match new {
            Some(new) => {
                client_security(thread).write(
                    new.token.addr()
                        | new.level as usize & LEVEL
                        | if new.effective_only {
                            EFFECTIVE_ONLY
                        } else {
                            0
                        },
                );
                if new.copy_on_open {
                    bits.fetch_or(COPY_TOKEN_ON_OPEN, Ordering::AcqRel);
                } else {
                    bits.fetch_and(!COPY_TOKEN_ON_OPEN, Ordering::AcqRel);
                }
                bits.fetch_or(ACTIVE_IMPERSONATION_INFO, Ordering::AcqRel);
            }
            None => {
                bits.fetch_and(!ACTIVE_IMPERSONATION_INFO, Ordering::AcqRel);
            }
        }
        old
    };
    // Outside the lock: the last reference frees the token.
    if let Some(old) = old {
        // SAFETY: the reference the thread held.
        unsafe { object::dereference(old.token.cast()) };
    }
}

/// The object manager's call when the last reference to a thread has
/// gone: the thread lets go of the token it still impersonated.
///
/// # Safety
/// `body` is a thread object nothing refers to any more.
pub unsafe extern "C" fn thread_deleted(body: *mut c_void) {
    // SAFETY: per the contract: nothing else can reach the thread, so
    // no lock is needed to read what it names.
    unsafe {
        if let Some(left) = current(body.cast()) {
            object::dereference(left.token.cast());
        }
    }
}

/// [`PsReferenceImpersonationToken`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psreferenceimpersonationtoken):
/// the token `thread` impersonates, with a reference the caller gives
/// up through [`PsDereferenceImpersonationToken`], and how it
/// impersonates. Null, with nothing written, if it impersonates
/// nobody: so Windows.
///
/// # Safety
/// `thread` is a thread the caller holds a reference to, or the
/// running thread; the three results are writable.
pub unsafe extern "C" fn PsReferenceImpersonationToken(
    thread: *mut thread::Thread,
    copy_on_open: *mut u8,
    effective_only: *mut u8,
    level: *mut u32,
) -> *mut token::TokenBody {
    // SAFETY: per the contract.
    unsafe {
        let Some(found) = reference(thread) else {
            return core::ptr::null_mut();
        };
        copy_on_open.write(u8::from(found.copy_on_open));
        effective_only.write(u8::from(found.effective_only));
        level.write_unaligned(found.level);
        found.token
    }
}

/// [`PsDereferenceImpersonationToken`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psdereferenceimpersonationtoken):
/// give up a reference [`PsReferenceImpersonationToken`] took; null is
/// nothing to give up.
///
/// # Safety
/// `token` is null or a token the caller holds a reference to.
pub unsafe extern "C" fn PsDereferenceImpersonationToken(token: *mut token::TokenBody) {
    if !token.is_null() {
        // SAFETY: per the contract.
        unsafe { object::dereference(token.cast()) };
    }
}

/// [`PsRevertToSelf`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psreverttoself):
/// end any client impersonation on the calling thread.
pub extern "C" fn PsRevertToSelf() {
    // SAFETY: `thread::current()` is the running thread.
    unsafe { set(thread::current(), None) };
}

/// [`PsImpersonateClient`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psimpersonateclient):
/// make `target_thread` impersonate `token` (or revert if `token` is null) at
/// `impersonation_level`.
///
/// # Safety
/// `target_thread` is a live `ETHREAD`; `token` is null or a live `TOKEN_TYPE`
/// object.
pub unsafe extern "C" fn PsImpersonateClient(
    target_thread: *mut thread::Thread,
    token: *mut token::TokenBody,
    copy_on_open: u8,
    effective_only: u8,
    impersonation_level: u32,
) -> NTSTATUS {
    if target_thread.is_null() || impersonation_level > SECURITY_DELEGATION {
        return STATUS_INVALID_PARAMETER;
    }
    let imp = if token.is_null() {
        None
    } else {
        // `set` takes its own reference on `new.token`; do not double-reference here.
        Some(Impersonation {
            token,
            level: impersonation_level,
            effective_only: effective_only != 0,
            copy_on_open: copy_on_open != 0,
        })
    };
    // SAFETY: per the contract.
    unsafe { set(target_thread, imp) };
    STATUS_SUCCESS
}

/// [`SeCreateClientSecurity`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-secreateclientsecurity):
/// record in the caller's `SECURITY_CLIENT_CONTEXT` who a client
/// thread is, so that a server can act for it later. As the pinned
/// kernel does it:
///
/// - the client's token is the one the thread impersonates, else its
///   process's primary token;
/// - a client that itself impersonates must do so at
///   `SecurityImpersonation` or above, and cannot be recorded at a
///   higher level than its own (`STATUS_BAD_IMPERSONATION_LEVEL`);
/// - tracked dynamically, the context names the client's token itself
///   and holds a reference to it; tracked statically, it owns a copy:
///   an impersonation token at the level asked;
/// - the context says whether the token may be used effective-only:
///   when the quality of service asks, or the client thread
///   impersonates that way.
///
/// A tracking mode or a level there is not is
/// `STATUS_INVALID_PARAMETER`.
///
/// Partial: for a remote server tracked dynamically Windows also
/// records the token's control information
/// (`ClientTokenControl`); NK records only that the server is remote.
///
/// # Safety
/// `thread` is a thread the caller holds a reference to, or the
/// running thread; `qos` points to a quality of service; `context` is
/// writable for a `SECURITY_CLIENT_CONTEXT`.
pub unsafe extern "C" fn SeCreateClientSecurity(
    thread: *mut thread::Thread,
    qos: *const SECURITY_QUALITY_OF_SERVICE,
    remote_session: u8,
    context: *mut SECURITY_CLIENT_CONTEXT,
) -> NTSTATUS {
    // SAFETY: per the contract. Both structures are the driver's
    // memory: read and written field by field.
    unsafe {
        let asked = qos.read_unaligned();
        if asked.ContextTrackingMode > 1 || asked.ImpersonationLevel > SECURITY_DELEGATION {
            return STATUS_INVALID_PARAMETER;
        }
        let (client, mut effective_only) = match reference(thread) {
            Some(worn) => {
                if worn.level < SECURITY_IMPERSONATION || asked.ImpersonationLevel > worn.level {
                    object::dereference(worn.token.cast());
                    return STATUS_BAD_IMPERSONATION_LEVEL;
                }
                (worn.token, worn.effective_only)
            }
            None => {
                let proc = crate::ps::process::IoThreadToProcess(thread);
                let prim = crate::ps::process::PsReferencePrimaryToken(proc);
                if prim.is_null() {
                    return STATUS_NO_TOKEN;
                }
                (prim, false)
            }
        };
        effective_only |= asked.EffectiveOnly != 0;
        let dynamic = asked.ContextTrackingMode != 0;
        let token = if dynamic {
            client
        } else {
            let copy = token::duplicate(
                client,
                TokenType::Impersonation,
                asked.ImpersonationLevel,
                false,
            );
            object::dereference(client.cast());
            match copy {
                Some(copy) => copy,
                None => return STATUS_INSUFFICIENT_RESOURCES,
            }
        };
        (&raw mut (*context).DirectAccessEffectiveOnly).write(u8::from(effective_only));
        (&raw mut (*context).DirectlyAccessClientToken).write(u8::from(dynamic));
        (&raw mut (*context).SecurityQos).write_unaligned(SECURITY_QUALITY_OF_SERVICE {
            Length: size_of::<SECURITY_QUALITY_OF_SERVICE>() as u32,
            ..asked
        });
        (&raw mut (*context).ClientToken).write_unaligned(token.cast());
        (&raw mut (*context).ServerIsRemote).write(remote_session);
    }
    STATUS_SUCCESS
}

/// [`SeCreateClientSecurityFromSubjectContext`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-secreateclientsecurityfromsubjectcontext):
/// build a `SECURITY_CLIENT_CONTEXT` from a captured `SECURITY_SUBJECT_CONTEXT`
/// rather than a live thread, using its impersonation token when present and
/// its primary token otherwise.
///
/// # Safety
/// `subject_context` was captured by `SeCaptureSubjectContext(Ex)` and has not
/// been released; `qos` points to a quality of service; `context` is writable.
pub unsafe extern "C" fn SeCreateClientSecurityFromSubjectContext(
    subject_context: *const SECURITY_SUBJECT_CONTEXT,
    qos: *const SECURITY_QUALITY_OF_SERVICE,
    remote_session: u8,
    context: *mut SECURITY_CLIENT_CONTEXT,
) -> NTSTATUS {
    if subject_context.is_null() || qos.is_null() || context.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    unsafe {
        let asked = qos.read_unaligned();
        if asked.ContextTrackingMode > 1 || asked.ImpersonationLevel > SECURITY_DELEGATION {
            return STATUS_INVALID_PARAMETER;
        }
        let subject = subject_context.read_unaligned();
        let client = if !subject.ClientToken.is_null() {
            if subject.ImpersonationLevel < SECURITY_IMPERSONATION
                || asked.ImpersonationLevel > subject.ImpersonationLevel
            {
                return STATUS_BAD_IMPERSONATION_LEVEL;
            }
            object::reference(subject.ClientToken.cast());
            subject.ClientToken.cast::<token::TokenBody>()
        } else if !subject.PrimaryToken.is_null() {
            object::reference(subject.PrimaryToken.cast());
            subject.PrimaryToken.cast::<token::TokenBody>()
        } else {
            return STATUS_NO_TOKEN;
        };
        let effective_only = asked.EffectiveOnly != 0;
        let dynamic = asked.ContextTrackingMode != 0;
        let token = if dynamic {
            client
        } else {
            let copy = token::duplicate(
                client,
                TokenType::Impersonation,
                asked.ImpersonationLevel,
                false,
            );
            object::dereference(client.cast());
            match copy {
                Some(copy) => copy,
                None => return STATUS_INSUFFICIENT_RESOURCES,
            }
        };
        (&raw mut (*context).DirectAccessEffectiveOnly).write(u8::from(effective_only));
        (&raw mut (*context).DirectlyAccessClientToken).write(u8::from(dynamic));
        (&raw mut (*context).SecurityQos).write_unaligned(SECURITY_QUALITY_OF_SERVICE {
            Length: size_of::<SECURITY_QUALITY_OF_SERVICE>() as u32,
            ..asked
        });
        (&raw mut (*context).ClientToken).write_unaligned(token.cast());
        (&raw mut (*context).ServerIsRemote).write(remote_session);
    }
    STATUS_SUCCESS
}

/// [`SeImpersonateClientEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-seimpersonateclientex):
/// make a thread (the calling one, for null) impersonate the client a
/// context records: with the context's token, at the context's level,
/// effective-only as the context says, and so that opening the
/// thread's token copies it.
///
/// # Safety
/// `context` was filled in by [`SeCreateClientSecurity`] and not
/// deleted since; `server_thread` is null or a thread the caller holds
/// a reference to.
pub unsafe extern "C" fn SeImpersonateClientEx(
    context: *const SECURITY_CLIENT_CONTEXT,
    server_thread: *mut thread::Thread,
) -> NTSTATUS {
    // SAFETY: per the contract: the context holds a reference to its
    // token.
    unsafe {
        let qos = (&raw const (*context).SecurityQos).read_unaligned();
        let effective_only = if (&raw const (*context).DirectlyAccessClientToken).read() != 0 {
            (&raw const (*context).DirectAccessEffectiveOnly).read() != 0
        } else {
            qos.EffectiveOnly != 0
        };
        let thread = if server_thread.is_null() {
            thread::current()
        } else {
            server_thread
        };
        set(
            thread,
            Some(Impersonation {
                token: (&raw const (*context).ClientToken).read_unaligned().cast(),
                level: qos.ImpersonationLevel,
                effective_only,
                copy_on_open: true,
            }),
        );
    }
    STATUS_SUCCESS
}

/// Enforce Windows `SeTokenCanImpersonate` policy (`SEC-1`):
///
/// - `Anonymous` and `Identification` levels are always permitted.
/// - `KernelMode` callers are permitted at the requested level.
/// - `UserMode` callers requesting `SecurityImpersonation` or
///   `SecurityDelegation` succeed at `requested_level` iff they hold
///   `SeImpersonatePrivilege` (or `SeTcbPrivilege`), OR are impersonating the
///   anonymous token, OR are impersonating a token of the same user SID that
///   is no less restricted than their process primary token; otherwise the
///   level is downgraded to `SecurityIdentification`.
///
/// # Safety
/// `target_thread` is a live `ETHREAD`; `imp_token` is a live `TOKEN_TYPE`.
pub(crate) unsafe fn cap_impersonation_level(
    target_thread: *mut Thread,
    imp_token: *mut token::TokenBody,
    requested_level: u32,
    mode: i8,
) -> u32 {
    if requested_level < SECURITY_IMPERSONATION || !crate::svc::capture::is_user(mode) {
        return requested_level;
    }
    if super::access::SeSinglePrivilegeCheck(
        nk_ntabi::se::LUID {
            LowPart: nk_se::token::SE_IMPERSONATE_PRIVILEGE as u32,
            HighPart: 0,
        },
        mode,
    ) != 0
        || super::access::SeSinglePrivilegeCheck(
            nk_ntabi::se::LUID {
                LowPart: nk_se::token::SE_TCB_PRIVILEGE as u32,
                HighPart: 0,
            },
            mode,
        ) != 0
    {
        return requested_level;
    }
    if core::ptr::eq(imp_token, token::anonymous()) {
        return requested_level;
    }
    // SAFETY: `target_thread` is live; `PsReferencePrimaryToken` returns a
    // referenced `TOKEN_TYPE` (or null during early boot).
    let allowed = unsafe {
        let proc = crate::ps::process::IoThreadToProcess(target_thread.cast());
        let prim = if proc.is_null() {
            core::ptr::null_mut()
        } else {
            crate::ps::process::PsReferencePrimaryToken(proc)
        };
        if prim.is_null() {
            false
        } else {
            let p = token::of(prim.cast());
            let i = token::of(imp_token);
            let same_user = p.user.sid == i.user.sid;
            let not_less_restricted = p.restricted_sids.is_empty() || !i.restricted_sids.is_empty();
            object::dereference(prim.cast());
            same_user && not_less_restricted
        }
    };
    if allowed {
        requested_level
    } else {
        nk_se::token::SECURITY_IDENTIFICATION
    }
}

/// `ZwImpersonateAnonymousToken` (`NtImpersonateAnonymousToken`): make
/// the thread a handle names impersonate the anonymous logon
/// (`token::anonymous`), at `SecurityImpersonation`, so that opening
/// its token copies it: so the pinned kernel. Refuses a user-mode
/// process whose own primary token is restricted (`STATUS_ACCESS_DENIED`, SEC-1).
pub extern "C" fn NtImpersonateAnonymousToken(thread_handle: *mut c_void) -> NTSTATUS {
    const THREAD_IMPERSONATE: u32 = 0x0100;
    let mode = crate::svc::capture::mode();
    let hmode = crate::svc::capture::handle_mode(mode);
    if crate::svc::capture::is_user(mode) {
        // SAFETY: `PsGetCurrentProcess` returns the live calling `EPROCESS`.
        let restricted = unsafe {
            let prim = crate::ps::process::PsReferencePrimaryToken(
                crate::ps::process::PsGetCurrentProcess(),
            );
            if prim.is_null() {
                false
            } else {
                let r = !token::of(prim.cast()).restricted_sids.is_empty();
                object::dereference(prim.cast());
                r
            }
        };
        if restricted {
            return STATUS_ACCESS_DENIED;
        }
    }
    let found = handle::reference_for(
        thread_handle as u64,
        Some(&raw const object::THREAD_TYPE),
        THREAD_IMPERSONATE,
        hmode,
    );
    let thread = match found {
        Ok((thread, _)) => thread,
        Err(status) => return status,
    };
    // SAFETY: the thread is referenced until the last line; the
    // anonymous token lives for ever.
    unsafe {
        set(
            thread.cast(),
            Some(Impersonation {
                token: token::anonymous(),
                level: SECURITY_IMPERSONATION,
                effective_only: false,
                copy_on_open: true,
            }),
        );
    }
    STATUS_SUCCESS
}

/// `ThreadImpersonationToken` of `ZwSetInformationThread`: make
/// `thread` impersonate with the token a handle names, or nobody for a
/// null handle. The token must be an impersonation token
/// (`STATUS_BAD_TOKEN_TYPE`); the thread impersonates at the token's
/// own level (subject to `SeTokenCanImpersonate` downgrade in `UserMode`),
/// and opening the thread's token then opens that token itself.
///
/// # Safety
/// `thread` is a thread the caller holds a reference to.
pub unsafe fn set_thread_impersonation_token(
    thread: *mut Thread,
    token_handle: *mut c_void,
) -> NTSTATUS {
    // SAFETY: per the contract; the token is referenced from the
    // look-up to the last line.
    unsafe {
        if token_handle.is_null() {
            set(thread, None);
            return STATUS_SUCCESS;
        }
        const TOKEN_IMPERSONATE: u32 = 0x0004;
        let prev_mode = crate::svc::capture::mode();
        let mode = crate::svc::capture::handle_mode(prev_mode);
        let found = handle::reference_for(
            token_handle as u64,
            Some(&raw const object::TOKEN_TYPE),
            TOKEN_IMPERSONATE,
            mode,
        );
        let (held, _) = match found {
            Ok(found) => found,
            Err(status) => return status,
        };
        let body = held.body().cast::<token::TokenBody>();
        let its = token::of(body);
        if its.token_type == TokenType::Impersonation {
            let eff_level =
                cap_impersonation_level(thread, body, its.impersonation_level, prev_mode);
            let new = Impersonation {
                token: body,
                level: eff_level,
                effective_only: false,
                copy_on_open: false,
            };
            set(thread, Some(new));
            STATUS_SUCCESS
        } else {
            STATUS_BAD_TOKEN_TYPE
        }
    }
}

/// [`ZwOpenThreadTokenEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwopenthreadtokenex):
/// a handle to the token the thread a handle names impersonates.
/// `STATUS_NO_TOKEN` if it impersonates nobody, and
/// `STATUS_CANT_OPEN_ANONYMOUS` if at the anonymous level; neither
/// writes the caller's handle. A thread whose token is copied on open
/// gets a handle to a new impersonation token at the thread's level.
///
/// `OpenAsSelf` chooses whose security the access check of the open is
/// made with. An open by kernel mode is not checked, so it changes
/// nothing here.
///
/// # Safety
/// `token_handle` is writable for a handle.
pub unsafe extern "C" fn NtOpenThreadTokenEx(
    thread_handle: *mut c_void,
    desired_access: u32,
    open_as_self: u8,
    handle_attributes: u32,
    token_handle: *mut *mut c_void,
) -> NTSTATUS {
    const THREAD_QUERY_INFORMATION: u32 = 0x0040;
    const THREAD_QUERY_LIMITED_INFORMATION: u32 = 0x0800;
    let mode = crate::svc::capture::mode();
    let hmode = crate::svc::capture::handle_mode(mode);
    let me = thread::current();
    // When `open_as_self != 0`, Windows suspends the calling thread's
    // impersonation so access checks evaluate against the process primary token
    // (allowing a server impersonating at `SecurityIdentification` to open the
    // thread token).
    let saved_imp = if open_as_self != 0 {
        // SAFETY: `me` is the running thread.
        let s = unsafe { reference(me) };
        if s.is_some() {
            // SAFETY: `me` is the running thread.
            unsafe { set(me, None) };
        }
        s
    } else {
        None
    };
    let restore = |saved: Option<Impersonation>| {
        if let Some(imp) = saved {
            // SAFETY: `me` is the running thread; `imp.token` is referenced.
            unsafe {
                set(me, Some(imp));
                object::dereference(imp.token.cast());
            }
        }
    };
    let found = handle::reference_for(
        thread_handle as u64,
        Some(&raw const object::THREAD_TYPE),
        0,
        hmode,
    );
    let (thread, info) = match found {
        Ok(found) => found,
        Err(status) => {
            restore(saved_imp);
            return status;
        }
    };
    if crate::svc::capture::is_user(mode)
        && (info.granted & (THREAD_QUERY_INFORMATION | THREAD_QUERY_LIMITED_INFORMATION)) == 0
    {
        restore(saved_imp);
        return STATUS_ACCESS_DENIED;
    }
    let target_imp = if open_as_self != 0 && core::ptr::eq(thread.cast::<Thread>(), me) {
        saved_imp.inspect(|imp| {
            // SAFETY: `saved_imp` holds a live reference to `imp.token`.
            unsafe { object::reference(imp.token.cast()) };
        })
    } else {
        // SAFETY: `thread` is referenced by `found`.
        unsafe { reference(thread.cast()) }
    };
    // SAFETY: per the contract; `target_imp` owns a live reference to `worn.token`
    // until `object::dereference` below.
    let status = unsafe {
        match target_imp {
            None => STATUS_NO_TOKEN,
            Some(worn) => {
                let status = if worn.level == SECURITY_ANONYMOUS {
                    STATUS_CANT_OPEN_ANONYMOUS
                } else if worn.copy_on_open
                    || token::of(worn.token).token_type != TokenType::Impersonation
                {
                    // Mirrors Windows `NtOpenThreadTokenEx` (`CopyOnOpen`):
                    // the caller already passed `THREAD_QUERY_(LIMITED_)INFORMATION`
                    // on `thread_handle`; duplicate into a new impersonation
                    // token owned by the caller (`SeCopyClientToken` +
                    // `ObInsertObject` creation handle), and if `worn.copy_on_open`
                    // was set, replace the thread's impersonation token with
                    // `copy` (`copy_on_open = false`) so subsequent opens go
                    // through `ObOpenObjectByPointer` (`SeAccessCheck`).
                    let copy = token::duplicate(
                        worn.token,
                        TokenType::Impersonation,
                        worn.level,
                        worn.effective_only,
                    );
                    match copy {
                        None => STATUS_INSUFFICIENT_RESOURCES,
                        Some(copy) => {
                            let status = zwtoken::open_created(
                                copy,
                                desired_access,
                                handle_attributes,
                                token_handle,
                            );
                            if status == STATUS_SUCCESS
                                && worn.copy_on_open
                                && !(open_as_self != 0
                                    && core::ptr::eq(thread.cast::<Thread>(), me))
                            {
                                set(
                                    thread.cast(),
                                    Some(Impersonation {
                                        token: copy,
                                        level: worn.level,
                                        effective_only: worn.effective_only,
                                        copy_on_open: false,
                                    }),
                                );
                            }
                            object::dereference(copy.cast());
                            status
                        }
                    }
                } else {
                    zwtoken::open(worn.token, desired_access, handle_attributes, token_handle)
                };
                object::dereference(worn.token.cast());
                status
            }
        }
    };
    restore(saved_imp);
    status
}

/// [`NtImpersonateThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/):
/// make `server_thread_handle` impersonate `client_thread_handle`'s security
/// context (effective impersonation token or owning process primary token)
/// at the level requested in `security_qos`.
///
/// # Safety
/// `security_qos` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtImpersonateThread(
    server_thread_handle: *mut c_void,
    client_thread_handle: *mut c_void,
    security_qos: *const SECURITY_QUALITY_OF_SERVICE,
) -> NTSTATUS {
    const THREAD_IMPERSONATE: u32 = 0x0100;
    const THREAD_DIRECT_IMPERSONATION: u32 = 0x0200;
    let mode = crate::svc::capture::mode();
    let hmode = crate::svc::capture::handle_mode(mode);
    if security_qos.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let qos = match unsafe { crate::svc::capture::read(security_qos, mode) } {
        Ok(q) => q,
        Err(st) => return st,
    };
    if qos.ImpersonationLevel > SECURITY_DELEGATION {
        return STATUS_BAD_IMPERSONATION_LEVEL;
    }
    let (server, _) = match handle::reference_for(
        server_thread_handle as u64,
        Some(&raw const object::THREAD_TYPE),
        THREAD_IMPERSONATE,
        hmode,
    ) {
        Ok(found) => found,
        Err(st) => return st,
    };
    let (client, _) = match handle::reference_for(
        client_thread_handle as u64,
        Some(&raw const object::THREAD_TYPE),
        THREAD_DIRECT_IMPERSONATION,
        hmode,
    ) {
        Ok(found) => found,
        Err(st) => return st,
    };
    // SAFETY: `server` and `client` keep both `ETHREAD` objects alive.
    unsafe {
        let (tok_ptr, level) = if let Some(worn) = reference(client.cast()) {
            let eff_level = worn.level.min(qos.ImpersonationLevel);
            (worn.token, eff_level)
        } else {
            let proc = crate::ps::process::IoThreadToProcess(client.body().cast());
            let prim = crate::ps::process::PsReferencePrimaryToken(proc);
            if prim.is_null() {
                return STATUS_NO_TOKEN;
            }
            (prim, qos.ImpersonationLevel)
        };
        let level = cap_impersonation_level(server.cast(), tok_ptr, level, mode);
        let dup = token::duplicate(
            tok_ptr,
            TokenType::Impersonation,
            level,
            qos.EffectiveOnly != 0,
        );
        object::dereference(tok_ptr.cast());
        let Some(imp_tok) = dup else {
            return STATUS_INSUFFICIENT_RESOURCES;
        };
        set(
            server.cast(),
            Some(Impersonation {
                token: imp_tok,
                level,
                effective_only: qos.EffectiveOnly != 0,
                copy_on_open: false,
            }),
        );
        object::dereference(imp_tok.cast());
    }
    STATUS_SUCCESS
}

pub use crate::svc::zw::{ZwImpersonateAnonymousToken, ZwOpenThreadTokenEx};
