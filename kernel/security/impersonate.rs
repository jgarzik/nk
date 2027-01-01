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
pub(super) use crate::kcore::thread::{self, Thread};
pub(super) use crate::kcore::{Rank, SpinLock};
use crate::lib::security::token::{
    SECURITY_ANONYMOUS, SECURITY_DELEGATION, SECURITY_IMPERSONATION, TokenType,
};
pub(super) use crate::object::{handle, object};
pub(super) use core::ffi::c_void;
pub(super) use core::sync::atomic::{AtomicU32, Ordering};
use nk_ntabi::se::SECURITY_QUALITY_OF_SERVICE;
use nk_ntabi::status::*;
use nk_ntabi::thread::{
    ACTIVE_IMPERSONATION_INFO, CLIENT_SECURITY, COPY_TOKEN_ON_OPEN, CROSS_THREAD_FLAGS,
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
pub(super) const SECURITY_QOS_SIZE: u32 = size_of::<SECURITY_QUALITY_OF_SERVICE>() as u32;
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
pub(super) struct RawImpersonation {
    token: *mut token::TokenBody,
    level: u32,
    effective_only: bool,
    copy_on_open: bool,
}

fn client_security(thread: &Thread) -> *mut usize {
    thread::object_field!(core::ptr::from_ref(thread).cast_mut(), CLIENT_SECURITY)
}

fn flags(thread: &Thread) -> &AtomicU32 {
    // SAFETY: `thread` is a live `SafeBody` `Thread`; `CROSS_THREAD_FLAGS` is
    // an aligned 32-bit interior-mutable field updated only by atomics.
    unsafe {
        AtomicU32::from_ptr(thread::object_field!(
            core::ptr::from_ref(thread).cast_mut(),
            CROSS_THREAD_FLAGS,
        ))
    }
}

/// What `thread` impersonates, if anything. The caller holds `IMPERSONATION`.
pub(super) fn current(thread: &Thread) -> Option<RawImpersonation> {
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
    // SAFETY: `IMPERSONATION` keeps `found.token` alive while we take a counted `ObRef`.
    let token = unsafe { object::ObRef::new_typed(found.token) };
    Some(Worn {
        token,
        level: found.level,
        effective_only: found.effective_only,
        copy_on_open: found.copy_on_open,
    })
}

/// Owned reference to the running thread's active impersonation token and its
/// `SECURITY_IMPERSONATION_LEVEL`, if it is impersonating.
pub(crate) fn current_impersonation_token() -> Option<(object::ObRef<token::TokenBody>, u32)> {
    let cur = thread::CurrentThread::get()?;
    let worn = reference(&cur)?;
    Some((worn.token, worn.level))
}

/// Owned reference to the running thread's effective token: its impersonation
/// token (with `Some(level)`) if impersonating, otherwise the current
/// process's primary token (with `None`).
pub(crate) fn current_effective_token() -> Option<(object::ObRef<token::TokenBody>, Option<u32>)> {
    if let Some((tok, level)) = current_impersonation_token() {
        Some((tok, Some(level)))
    } else {
        let tok = crate::process::process::CurrentProcess::get()?.primary_token()?;
        Some((tok, None))
    }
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
        // SAFETY: adopts and drops the thread slot's owned reference to its impersonation token.
        drop(unsafe { object::ObRef::<token::TokenBody>::adopt_typed(left.token) });
    }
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
            crate::lib::security::token::SE_IMPERSONATE_PRIVILEGE,
            crate::lib::security::token::SE_TCB_PRIVILEGE,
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
        crate::lib::security::token::SECURITY_IDENTIFICATION
    }
}

/// `ZwImpersonateAnonymousToken` (`NtImpersonateAnonymousToken`): make
/// the thread a handle names impersonate the anonymous logon
/// (`token::anonymous`), at `SecurityImpersonation`, so that opening
/// its token copies it (inferred; unmeasured, see `doc/BUGS.md`). Refuses
/// a user-mode process whose own primary token is restricted
/// (`STATUS_ACCESS_DENIED`).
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
    let anon = token::anonymous_ref().ok_or(nk_ntabi::nt_err!(STATUS_NO_TOKEN))?;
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
        Err(status) => return status.as_raw(),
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

/// Core of `NtOpenThreadToken` / `NtOpenThreadTokenEx`.
pub(super) fn open_thread_token_ex_core(
    rq: &crate::syscall::capture::Requestor<'_>,
    thread_handle: nk_ntabi::ob::Handle,
    desired_access: u32,
    open_as_self: u8,
    handle_attributes: u32,
    publish: impl FnOnce(handle::PendingHandle) -> Result<(), NtError>,
) -> NtResult {
    let me = thread::CurrentThread::current().ptr();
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
                        let pending =
                            zwtoken::reserve_created(rq, &copy, desired_access, handle_attributes)?;
                        publish(pending)?;
                        if worn.copy_on_open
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
                        Ok(NtSuccess::SUCCESS)
                    }
                }
            } else {
                let pending =
                    zwtoken::reserve_open(rq, &worn.token, desired_access, handle_attributes)?;
                publish(pending)?;
                Ok(NtSuccess::SUCCESS)
            }
        }
    }
}

/// Core of `NtImpersonateThread` on an already-captured `SECURITY_QUALITY_OF_SERVICE`.
pub(super) fn impersonate_thread_core(
    rq: &crate::syscall::capture::Requestor<'_>,
    server_thread_handle: nk_ntabi::ob::Handle,
    client_thread_handle: nk_ntabi::ob::Handle,
    qos: SECURITY_QUALITY_OF_SERVICE,
) -> NtResult {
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
        .ok_or(nk_ntabi::nt_err!(STATUS_NO_TOKEN))?;
        (prim, qos.ImpersonationLevel)
    };
    let level = cap_impersonation_level(&server, &tok_ref, level, rq);
    let imp_tok = tok_ref
        .duplicate(TokenType::Impersonation, level, qos.EffectiveOnly != 0)
        .ok_or(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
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
