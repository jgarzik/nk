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
use crate::kcore::thread::{self, Thread};
use crate::kcore::{Rank, SpinLock};
use crate::object::{handle, object};
use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, Ordering};
use nk_ntabi::se::{
    SECURITY_CLIENT_CONTEXT, SECURITY_QUALITY_OF_SERVICE, SECURITY_SUBJECT_CONTEXT,
};
use nk_ntabi::status::*;
use nk_ntabi::thread::{
    ACTIVE_IMPERSONATION_INFO, CLIENT_SECURITY, COPY_TOKEN_ON_OPEN, CROSS_THREAD_FLAGS,
};
use nk_security::token::{
    SECURITY_ANONYMOUS, SECURITY_DELEGATION, SECURITY_IMPERSONATION, TokenType,
};

/// Guards every thread's `ClientSecurity` and its two flags.
static IMPERSONATION: SpinLock<()> = SpinLock::new(Rank::Impersonation, ());

/// The bits of `ClientSecurity` that are not the token's address: the
/// level, and "effective only".
const LEVEL: usize = 0x3;
const EFFECTIVE_ONLY: usize = 0x4;

#[expect(
    clippy::cast_possible_truncation,
    reason = "SECURITY_QUALITY_OF_SERVICE is a fixed-size ABI struct well under u32::MAX"
)]
const SECURITY_QOS_SIZE: u32 = size_of::<SECURITY_QUALITY_OF_SERVICE>() as u32;
const NOT_TOKEN: usize = 0x7;

/// Active client impersonation worn by a thread, owning a counted
/// [`object::ObRef`] to the impersonated [`token::TokenBody`] so references
/// can never be leaked or double-dereferenced.
#[must_use]
pub(crate) struct Worn {
    /// Counted reference to the impersonated token object.
    pub token: object::ObRef<token::TokenBody>,
    /// A `SECURITY_IMPERSONATION_LEVEL`.
    pub level: u32,
    pub effective_only: bool,
    /// Whether opening the thread's token hands out a copy.
    pub copy_on_open: bool,
}

/// Raw unpacked representation of `ETHREAD.ClientSecurity` used only while
/// holding `IMPERSONATION.lock()` or in `thread_deleted`.
struct RawImpersonation {
    token: *mut token::TokenBody,
    level: u32,
    effective_only: bool,
    copy_on_open: bool,
}

fn client_security(thread: &Thread) -> *mut usize {
    thread::object_field(core::ptr::from_ref(thread).cast_mut(), CLIENT_SECURITY)
}

fn flags(thread: &Thread) -> &AtomicU32 {
    // SAFETY: `thread` is a live `SafeBody` `Thread`; `CROSS_THREAD_FLAGS` is
    // an aligned 32-bit interior-mutable field updated only by atomics.
    unsafe {
        AtomicU32::from_ptr(thread::object_field(
            core::ptr::from_ref(thread).cast_mut(),
            CROSS_THREAD_FLAGS,
        ))
    }
}

/// What `thread` impersonates, if anything. The caller holds `IMPERSONATION`.
fn current(thread: &Thread) -> Option<RawImpersonation> {
    let bits = flags(thread).load(Ordering::Acquire);
    if bits & ACTIVE_IMPERSONATION_INFO == 0 {
        return None;
    }
    // SAFETY: `thread` is live and `IMPERSONATION` serializes `ClientSecurity`.
    let word = unsafe { client_security(thread).read() };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "word & LEVEL is masked to 0..=3, fitting in u32"
    )]
    let level = (word & LEVEL) as u32;
    Some(RawImpersonation {
        token: (word & !NOT_TOKEN) as *mut token::TokenBody,
        level,
        effective_only: word & EFFECTIVE_ONLY != 0,
        copy_on_open: bits & COPY_TOKEN_ON_OPEN != 0,
    })
}

/// What `thread` impersonates, with a counted [`object::ObRef`] to the token
/// owned by the returned [`Worn`]; `None` if it impersonates nobody.
pub(crate) fn reference(thread: &Thread) -> Option<Worn> {
    let _lock = IMPERSONATION.lock();
    let found = current(thread)?;
    // SAFETY: `IMPERSONATION` keeps `found.token` alive until we increment its refcount.
    unsafe { object::reference(found.token.cast()) };
    // SAFETY: adopts the +1 reference just acquired above.
    let token = unsafe { object::ObRef::adopt_typed(found.token) };
    Some(Worn {
        token,
        level: found.level,
        effective_only: found.effective_only,
        copy_on_open: found.copy_on_open,
    })
}

/// Make `thread` impersonate `new` (transferring `new.token`'s reference into
/// the thread slot), or revert to self when `new` is `None`. Any previously
/// worn token reference is released outside the spinlock.
pub(crate) fn set(thread: &Thread, new: Option<Worn>) {
    let old = {
        let _lock = IMPERSONATION.lock();
        let old = current(thread).map(|raw| {
            // SAFETY: transfer the thread slot's +1 reference into an RAII `ObRef`
            // so it is dropped outside `IMPERSONATION`.
            unsafe { object::ObRef::adopt_typed(raw.token) }
        });
        let bits = flags(thread);
        match new {
            Some(new) => {
                let raw_tok = new.token.into_typed_raw();
                // SAFETY: `thread` is live and `IMPERSONATION` is held; `raw_tok`
                // transfers +1 ref to the thread slot.
                unsafe {
                    client_security(thread).write(
                        raw_tok.addr()
                            | new.level as usize & LEVEL
                            | if new.effective_only {
                                EFFECTIVE_ONLY
                            } else {
                                0
                            },
                    );
                }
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
    // Drop the previous token reference outside `IMPERSONATION`.
    drop(old);
}

/// The object manager's call when the last reference to a thread has
/// gone: the thread lets go of the token it still impersonated.
///
/// # Safety
/// `body` is a thread object nothing refers to any more.
pub(crate) unsafe extern "C" fn thread_deleted(body: *mut c_void) {
    // SAFETY: thread is being deleted so no other reference exists to race `ClientSecurity`.
    if let Some(left) = current(unsafe { &*body.cast::<Thread>() }) {
        // SAFETY: releases the thread slot's owned reference to its impersonation token.
        unsafe { object::dereference(left.token.cast()) };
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
pub(crate) unsafe extern "C" fn PsReferenceImpersonationToken(
    thread: *mut thread::Thread,
    copy_on_open: *mut u8,
    effective_only: *mut u8,
    level: *mut u32,
) -> *mut token::TokenBody {
    // SAFETY: caller guarantees `thread` is live.
    let Some(found) = reference(unsafe { &*thread }) else {
        return core::ptr::null_mut();
    };
    // SAFETY: caller guarantees `copy_on_open` is writable.
    unsafe { copy_on_open.write(u8::from(found.copy_on_open)) };
    // SAFETY: caller guarantees `effective_only` is writable.
    unsafe { effective_only.write(u8::from(found.effective_only)) };
    // SAFETY: caller guarantees `level` is writable.
    unsafe { level.write_unaligned(found.level) };
    found.token.into_typed_raw()
}

/// [`PsDereferenceImpersonationToken`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psdereferenceimpersonationtoken):
/// give up a reference [`PsReferenceImpersonationToken`] took; null is
/// nothing to give up.
///
/// # Safety
/// `token` is null or a token the caller holds a reference to.
pub(crate) unsafe extern "C" fn PsDereferenceImpersonationToken(token: *mut token::TokenBody) {
    if !token.is_null() {
        // SAFETY: per the contract.
        unsafe { object::dereference(token.cast()) };
    }
}

/// [`PsRevertToSelf`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psreverttoself):
/// end any client impersonation on the calling thread.
pub(crate) extern "C" fn PsRevertToSelf() {
    set(&thread::CurrentThread::current(), None);
}

/// [`PsImpersonateClient`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psimpersonateclient):
/// make `target_thread` impersonate `token` (or revert if `token` is null) at
/// `impersonation_level`.
///
/// # Safety
/// `target_thread` is a live `ETHREAD`; `token` is null or a live `TOKEN_TYPE`
/// object.
pub(crate) unsafe extern "C" fn PsImpersonateClient(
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
        // SAFETY: `token` is a live `TOKEN_TYPE` per caller contract; take +1 ref.
        unsafe { object::reference(token.cast()) };
        // SAFETY: adopts the +1 reference just acquired for ownership by `Worn`.
        let tok_ref = unsafe { object::ObRef::adopt_typed(token) };
        Some(Worn {
            token: tok_ref,
            level: impersonation_level,
            effective_only: effective_only != 0,
            copy_on_open: copy_on_open != 0,
        })
    };
    // SAFETY: per the contract.
    set(unsafe { &*target_thread }, imp);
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
pub(crate) unsafe extern "C" fn SeCreateClientSecurity(
    thread: *mut thread::Thread,
    qos: *const SECURITY_QUALITY_OF_SERVICE,
    remote_session: u8,
    context: *mut SECURITY_CLIENT_CONTEXT,
) -> NTSTATUS {
    // SAFETY: caller guarantees `qos` points to a readable `SECURITY_QUALITY_OF_SERVICE`.
    let asked = unsafe { qos.read_unaligned() };
    if asked.ContextTrackingMode > 1 || asked.ImpersonationLevel > SECURITY_DELEGATION {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees `thread` is live.
    let thread_ref = unsafe { &*thread };
    let (client, mut effective_only) = match reference(thread_ref) {
        Some(worn) => {
            if worn.level < SECURITY_IMPERSONATION || asked.ImpersonationLevel > worn.level {
                return STATUS_BAD_IMPERSONATION_LEVEL;
            }
            (worn.token, worn.effective_only)
        }
        None => {
            let proc = crate::process::process::thread_process(thread_ref);
            let prim = if proc.is_null() {
                None
            } else {
                // SAFETY: `proc` is the live owning `Process` of `thread`.
                unsafe { &*proc }.primary_token()
            };
            let Some(prim) = prim else {
                return STATUS_NO_TOKEN;
            };
            (prim, false)
        }
    };
    effective_only |= asked.EffectiveOnly != 0;
    let dynamic = asked.ContextTrackingMode != 0;
    let token = if dynamic {
        client.into_typed_raw()
    } else {
        match client.duplicate(TokenType::Impersonation, asked.ImpersonationLevel, false) {
            Some(copy) => copy.into_typed_raw(),
            None => return STATUS_INSUFFICIENT_RESOURCES,
        }
    };
    // SAFETY: caller guarantees `context` is writable for `SECURITY_CLIENT_CONTEXT`.
    unsafe {
        context
            .wrapping_byte_add(core::mem::offset_of!(
                SECURITY_CLIENT_CONTEXT,
                DirectAccessEffectiveOnly
            ))
            .cast::<u8>()
            .write(u8::from(effective_only));
    }
    // SAFETY: caller guarantees `context` is writable for `SECURITY_CLIENT_CONTEXT`.
    unsafe {
        context
            .wrapping_byte_add(core::mem::offset_of!(
                SECURITY_CLIENT_CONTEXT,
                DirectlyAccessClientToken
            ))
            .cast::<u8>()
            .write(u8::from(dynamic));
    }
    // SAFETY: caller guarantees `context` is writable for `SECURITY_CLIENT_CONTEXT`.
    unsafe {
        context
            .wrapping_byte_add(core::mem::offset_of!(SECURITY_CLIENT_CONTEXT, SecurityQos))
            .cast::<SECURITY_QUALITY_OF_SERVICE>()
            .write_unaligned(SECURITY_QUALITY_OF_SERVICE {
                Length: SECURITY_QOS_SIZE,
                ..asked
            });
    }
    // SAFETY: caller guarantees `context` is writable for `SECURITY_CLIENT_CONTEXT`.
    unsafe {
        context
            .wrapping_byte_add(core::mem::offset_of!(SECURITY_CLIENT_CONTEXT, ClientToken))
            .cast::<*mut c_void>()
            .write_unaligned(token.cast());
    }
    // SAFETY: caller guarantees `context` is writable for `SECURITY_CLIENT_CONTEXT`.
    unsafe {
        context
            .wrapping_byte_add(core::mem::offset_of!(
                SECURITY_CLIENT_CONTEXT,
                ServerIsRemote
            ))
            .cast::<u8>()
            .write(remote_session);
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
pub(crate) unsafe extern "C" fn SeCreateClientSecurityFromSubjectContext(
    subject_context: *const SECURITY_SUBJECT_CONTEXT,
    qos: *const SECURITY_QUALITY_OF_SERVICE,
    remote_session: u8,
    context: *mut SECURITY_CLIENT_CONTEXT,
) -> NTSTATUS {
    if subject_context.is_null() || qos.is_null() || context.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees `qos` points to a readable `SECURITY_QUALITY_OF_SERVICE`.
    let asked = unsafe { qos.read_unaligned() };
    if asked.ContextTrackingMode > 1 || asked.ImpersonationLevel > SECURITY_DELEGATION {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees `subject_context` is a readable captured subject context.
    let subject = unsafe { subject_context.read_unaligned() };
    let client = if !subject.ClientToken.is_null() {
        if subject.ImpersonationLevel < SECURITY_IMPERSONATION
            || asked.ImpersonationLevel > subject.ImpersonationLevel
        {
            return STATUS_BAD_IMPERSONATION_LEVEL;
        }
        // SAFETY: `subject.ClientToken` is kept live by `subject_context`; take +1 ref.
        unsafe { object::reference(subject.ClientToken.cast()) };
        subject.ClientToken.cast::<token::TokenBody>()
    } else if !subject.PrimaryToken.is_null() {
        // SAFETY: `subject.PrimaryToken` is kept live by `subject_context`; take +1 ref.
        unsafe { object::reference(subject.PrimaryToken.cast()) };
        subject.PrimaryToken.cast::<token::TokenBody>()
    } else {
        return STATUS_NO_TOKEN;
    };
    let effective_only = asked.EffectiveOnly != 0;
    let dynamic = asked.ContextTrackingMode != 0;
    let token = if dynamic {
        client
    } else {
        let copy = {
            // SAFETY: `client` holds a live +1 reference to a `TokenBody`.
            let tok = unsafe { &*client };
            tok.duplicate(TokenType::Impersonation, asked.ImpersonationLevel, false)
        };
        // SAFETY: releases the temporary +1 reference taken on `client` above.
        unsafe { object::dereference(client.cast()) };
        match copy {
            Some(copy) => copy.into_typed_raw(),
            None => return STATUS_INSUFFICIENT_RESOURCES,
        }
    };
    // SAFETY: caller guarantees `context` is writable for `SECURITY_CLIENT_CONTEXT`.
    unsafe {
        context
            .wrapping_byte_add(core::mem::offset_of!(
                SECURITY_CLIENT_CONTEXT,
                DirectAccessEffectiveOnly
            ))
            .cast::<u8>()
            .write(u8::from(effective_only));
    }
    // SAFETY: caller guarantees `context` is writable for `SECURITY_CLIENT_CONTEXT`.
    unsafe {
        context
            .wrapping_byte_add(core::mem::offset_of!(
                SECURITY_CLIENT_CONTEXT,
                DirectlyAccessClientToken
            ))
            .cast::<u8>()
            .write(u8::from(dynamic));
    }
    // SAFETY: caller guarantees `context` is writable for `SECURITY_CLIENT_CONTEXT`.
    unsafe {
        context
            .wrapping_byte_add(core::mem::offset_of!(SECURITY_CLIENT_CONTEXT, SecurityQos))
            .cast::<SECURITY_QUALITY_OF_SERVICE>()
            .write_unaligned(SECURITY_QUALITY_OF_SERVICE {
                Length: SECURITY_QOS_SIZE,
                ..asked
            });
    }
    // SAFETY: caller guarantees `context` is writable for `SECURITY_CLIENT_CONTEXT`.
    unsafe {
        context
            .wrapping_byte_add(core::mem::offset_of!(SECURITY_CLIENT_CONTEXT, ClientToken))
            .cast::<*mut c_void>()
            .write_unaligned(token.cast());
    }
    // SAFETY: caller guarantees `context` is writable for `SECURITY_CLIENT_CONTEXT`.
    unsafe {
        context
            .wrapping_byte_add(core::mem::offset_of!(
                SECURITY_CLIENT_CONTEXT,
                ServerIsRemote
            ))
            .cast::<u8>()
            .write(remote_session);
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
pub(crate) unsafe extern "C" fn SeImpersonateClientEx(
    context: *const SECURITY_CLIENT_CONTEXT,
    server_thread: *mut thread::Thread,
) -> NTSTATUS {
    // SAFETY: caller guarantees `context` points to a readable `SECURITY_CLIENT_CONTEXT`.
    let qos = unsafe {
        context
            .wrapping_byte_add(core::mem::offset_of!(SECURITY_CLIENT_CONTEXT, SecurityQos))
            .cast::<SECURITY_QUALITY_OF_SERVICE>()
            .read_unaligned()
    };
    // SAFETY: caller guarantees `context` points to a readable `SECURITY_CLIENT_CONTEXT`.
    let direct = unsafe {
        context
            .wrapping_byte_add(core::mem::offset_of!(
                SECURITY_CLIENT_CONTEXT,
                DirectlyAccessClientToken
            ))
            .cast::<u8>()
            .read()
    };
    let effective_only = if direct != 0 {
        // SAFETY: caller guarantees `context` points to a readable `SECURITY_CLIENT_CONTEXT`.
        let eff = unsafe {
            context
                .wrapping_byte_add(core::mem::offset_of!(
                    SECURITY_CLIENT_CONTEXT,
                    DirectAccessEffectiveOnly
                ))
                .cast::<u8>()
                .read()
        };
        eff != 0
    } else {
        qos.EffectiveOnly != 0
    };
    let thread = if server_thread.is_null() {
        thread::current()
    } else {
        server_thread
    };
    // SAFETY: caller guarantees `context` points to a readable `SECURITY_CLIENT_CONTEXT`.
    let tok_ptr = unsafe {
        context
            .wrapping_byte_add(core::mem::offset_of!(SECURITY_CLIENT_CONTEXT, ClientToken))
            .cast::<*mut c_void>()
            .read_unaligned()
    }
    .cast::<token::TokenBody>();
    // SAFETY: `context` holds a live reference to `tok_ptr`; take +1 ref.
    unsafe { object::reference(tok_ptr.cast()) };
    // SAFETY: adopts the +1 reference just acquired above.
    let token = unsafe { object::ObRef::adopt_typed(tok_ptr) };
    // SAFETY: `thread` is a live `ETHREAD`; `token` owns its reference.
    set(
        unsafe { &*thread },
        Some(Worn {
            token,
            level: qos.ImpersonationLevel,
            effective_only,
            copy_on_open: true,
        }),
    );
    STATUS_SUCCESS
}

/// Enforce Windows `SeTokenCanImpersonate` policy:
///
/// - `Anonymous` and `Identification` levels are always permitted.
/// - `KernelMode` callers are permitted at the requested level.
/// - `UserMode` callers requesting `SecurityImpersonation` or
///   `SecurityDelegation` succeed at `requested_level` iff they hold
///   `SeImpersonatePrivilege` (or `SeTcbPrivilege`), OR are impersonating the
///   anonymous token, OR are impersonating a token of the same user SID that
///   is no less restricted than their process primary token; otherwise the
///   level is downgraded to `SecurityIdentification`.
pub(crate) fn cap_impersonation_level(
    target_thread: &Thread,
    imp_token: &token::TokenBody,
    requested_level: u32,
    rq: &crate::syscall::capture::Requestor<'_>,
) -> u32 {
    if requested_level < SECURITY_IMPERSONATION
        || rq.has_any_privilege(&[
            nk_security::token::SE_IMPERSONATE_PRIVILEGE,
            nk_security::token::SE_TCB_PRIVILEGE,
        ])
    {
        return requested_level;
    }
    if core::ptr::eq(core::ptr::from_ref(imp_token), token::anonymous()) {
        return requested_level;
    }
    let proc = crate::process::process::thread_process(target_thread);
    let prim = if proc.is_null() {
        None
    } else {
        // SAFETY: `proc` is the live owning `Process` of `target_thread`.
        unsafe { &*proc }.primary_token()
    };
    let allowed = prim.is_some_and(|prim| {
        let p = prim.token();
        let i = imp_token.token();
        let same_user = p.user.sid == i.user.sid;
        let not_less_restricted = p.restricted_sids.is_empty() || !i.restricted_sids.is_empty();
        same_user && not_less_restricted
    });
    if allowed {
        requested_level
    } else {
        nk_security::token::SECURITY_IDENTIFICATION
    }
}

/// `ZwImpersonateAnonymousToken` (`NtImpersonateAnonymousToken`): make
/// the thread a handle names impersonate the anonymous logon
/// (`token::anonymous`), at `SecurityImpersonation`, so that opening
/// its token copies it: so the pinned kernel. Refuses a user-mode
/// process whose own primary token is restricted (`STATUS_ACCESS_DENIED`).
pub(crate) fn impersonate_anonymous_token(
    rq: &crate::syscall::capture::Requestor<'_>,
    thread_handle: nk_ntabi::ob::Handle,
) -> NtResult {
    if rq.is_user() {
        let restricted = crate::process::process::CurrentProcess::get()
            .and_then(|p| p.primary_token())
            .is_some_and(|prim| !prim.token().restricted_sids.is_empty());
        if restricted {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
        }
    }
    let thread =
        handle::lookup::<Thread, crate::kcore::thread::ThreadImpersonate>(thread_handle, rq)?;
    let anon = token::anonymous_ref().ok_or(STATUS_NO_TOKEN)?;
    set(
        &thread,
        Some(Worn {
            token: anon,
            level: SECURITY_IMPERSONATION,
            effective_only: false,
            copy_on_open: true,
        }),
    );
    Ok(NtSuccess::SUCCESS)
}

/// `ThreadImpersonationToken` of `ZwSetInformationThread`: make
/// `thread` impersonate with the token a handle names, or nobody for a
/// null handle. The token must be an impersonation token
/// (`STATUS_BAD_TOKEN_TYPE`); the thread impersonates at the token's
/// own level (subject to `SeTokenCanImpersonate` downgrade in `UserMode`),
/// and opening the thread's token then opens that token itself.
pub(crate) fn set_thread_impersonation_token(
    rq: &crate::syscall::capture::Requestor<'_>,
    thread: &Thread,
    token_handle: nk_ntabi::ob::Handle,
) -> NTSTATUS {
    if token_handle.is_null() {
        set(thread, None);
        return STATUS_SUCCESS;
    }
    let held = match handle::lookup::<token::TokenBody, token::TokenImpersonate>(token_handle, rq) {
        Ok(found) => found,
        Err(status) => return status,
    };
    let its = held.token();
    if its.token_type == TokenType::Impersonation {
        let eff_level = cap_impersonation_level(thread, &held, its.impersonation_level, rq);
        let new = Worn {
            token: held.into_inner(),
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

/// RAII guard that temporarily suspends the calling thread's client
/// impersonation (`OpenAsSelf = TRUE`) and unconditionally restores it on drop.
#[must_use = "dropping SuspendedImpersonation immediately restores impersonation"]
struct SuspendedImpersonation {
    thread: *mut Thread,
    saved: Option<Worn>,
}

impl SuspendedImpersonation {
    fn suspend_current() -> Self {
        let cur = thread::CurrentThread::current();
        let thread = cur.ptr();
        let saved = {
            let _lock = IMPERSONATION.lock();
            current(&cur).map(|raw| {
                flags(&cur).fetch_and(!ACTIVE_IMPERSONATION_INFO, Ordering::AcqRel);
                // SAFETY: adopts the thread slot's +1 token reference cleared above.
                let token = unsafe { object::ObRef::adopt_typed(raw.token) };
                Worn {
                    token,
                    level: raw.level,
                    effective_only: raw.effective_only,
                    copy_on_open: raw.copy_on_open,
                }
            })
        };
        Self { thread, saved }
    }

    fn saved_clone(&self) -> Option<Worn> {
        self.saved.as_ref().map(|imp| Worn {
            token: imp.token.clone(),
            level: imp.level,
            effective_only: imp.effective_only,
            copy_on_open: imp.copy_on_open,
        })
    }
}

impl Drop for SuspendedImpersonation {
    fn drop(&mut self) {
        if let Some(worn) = self.saved.take() {
            // SAFETY: `self.thread` is the running thread; `worn` owns its token ref.
            set(unsafe { &*self.thread }, Some(worn));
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
pub(crate) fn open_thread_token_ex(
    rq: &crate::syscall::capture::Requestor<'_>,
    thread_handle: nk_ntabi::ob::Handle,
    desired_access: u32,
    open_as_self: u8,
    handle_attributes: u32,
    token_handle: crate::syscall::capture::UserOut<'_, nk_ntabi::ob::Handle>,
) -> NtResult {
    let me = thread::current();
    let suspended = (open_as_self != 0).then(SuspendedImpersonation::suspend_current);
    let thread =
        handle::lookup_any::<Thread, crate::kcore::thread::ThreadQueryAny>(thread_handle, rq)?;
    let target_imp = if let Some(guard) = suspended.as_ref()
        && core::ptr::eq(thread.as_ptr(), me)
    {
        guard.saved_clone()
    } else {
        reference(&thread)
    };
    match target_imp {
        None => Err(nk_ntabi::nt_err!(STATUS_NO_TOKEN)),
        Some(worn) => {
            if worn.level == SECURITY_ANONYMOUS {
                Err(nk_ntabi::nt_err!(STATUS_CANT_OPEN_ANONYMOUS))
            } else if worn.copy_on_open || worn.token.token().token_type != TokenType::Impersonation
            {
                match worn.token.duplicate(
                    TokenType::Impersonation,
                    worn.level,
                    worn.effective_only,
                ) {
                    None => Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES)),
                    Some(copy) => {
                        let res = zwtoken::open_created(
                            rq,
                            &copy,
                            desired_access,
                            handle_attributes,
                            token_handle,
                        );
                        if res == Ok(NtSuccess::SUCCESS)
                            && worn.copy_on_open
                            && !(open_as_self != 0 && core::ptr::eq(thread.as_ptr(), me))
                        {
                            set(
                                &thread,
                                Some(Worn {
                                    token: copy,
                                    level: worn.level,
                                    effective_only: worn.effective_only,
                                    copy_on_open: false,
                                }),
                            );
                        }
                        res
                    }
                }
            } else {
                zwtoken::open(
                    rq,
                    &worn.token,
                    desired_access,
                    handle_attributes,
                    token_handle,
                )
            }
        }
    }
}

/// [`NtImpersonateThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/):
/// make `server_thread_handle` impersonate `client_thread_handle`'s security
/// context (effective impersonation token or owning process primary token)
/// at the level requested in `security_qos`.
pub(crate) fn impersonate_thread(
    rq: &crate::syscall::capture::Requestor<'_>,
    server_thread_handle: nk_ntabi::ob::Handle,
    client_thread_handle: nk_ntabi::ob::Handle,
    security_qos: crate::syscall::capture::UserIn<'_, SECURITY_QUALITY_OF_SERVICE>,
) -> NtResult {
    if security_qos.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let qos = security_qos.read()?;
    if qos.ImpersonationLevel > SECURITY_DELEGATION {
        return Err(nk_ntabi::nt_err!(STATUS_BAD_IMPERSONATION_LEVEL));
    }
    let server = handle::lookup::<Thread, crate::kcore::thread::ThreadImpersonate>(
        server_thread_handle,
        rq,
    )?;
    let client = handle::lookup::<Thread, crate::kcore::thread::ThreadDirectImpersonation>(
        client_thread_handle,
        rq,
    )?;
    let (tok_ref, level) = if let Some(worn) = reference(&client) {
        let eff_level = worn.level.min(qos.ImpersonationLevel);
        (worn.token, eff_level)
    } else {
        let proc = crate::process::process::thread_process(&client);
        let prim = if proc.is_null() {
            None
        } else {
            // SAFETY: `proc` is the live owning `Process` of `client`.
            unsafe { &*proc }.primary_token()
        }
        .ok_or(STATUS_NO_TOKEN)?;
        (prim, qos.ImpersonationLevel)
    };
    let level = cap_impersonation_level(&server, &tok_ref, level, rq);
    let imp_tok = tok_ref
        .duplicate(TokenType::Impersonation, level, qos.EffectiveOnly != 0)
        .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
    set(
        &server,
        Some(Worn {
            token: imp_tok,
            level,
            effective_only: qos.EffectiveOnly != 0,
            copy_on_open: false,
        }),
    );
    Ok(NtSuccess::SUCCESS)
}
