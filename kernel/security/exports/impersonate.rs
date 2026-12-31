//! WDK driver DDI exports extracted from `kernel/security/impersonate.rs`.

#![allow(non_snake_case)]

use super::super::impersonate::*;
use super::super::token;
use crate::kcore::thread::{self};
use crate::lib::security::token::{SECURITY_DELEGATION, SECURITY_IMPERSONATION, TokenType};
use crate::object::object;
use core::ffi::c_void;
use nk_ntabi::se::{
    SECURITY_CLIENT_CONTEXT, SECURITY_QUALITY_OF_SERVICE, SECURITY_SUBJECT_CONTEXT,
};
use nk_ntabi::status::*;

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
        // SAFETY: per the contract, adopts and drops the caller's token reference.
        drop(unsafe { object::ObRef::adopt_typed(token) });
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
        // SAFETY: `token` is a live `TOKEN_TYPE` per caller contract; take a counted `ObRef`.
        let tok_ref = unsafe { object::ObRef::new_typed(token) };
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
        // SAFETY: `subject.ClientToken` is kept live by `subject_context`; take a counted `ObRef`.
        unsafe { object::ObRef::<token::TokenBody>::new_typed(subject.ClientToken.cast()) }
    } else if !subject.PrimaryToken.is_null() {
        // SAFETY: `subject.PrimaryToken` is kept live by `subject_context`; take a counted `ObRef`.
        unsafe { object::ObRef::<token::TokenBody>::new_typed(subject.PrimaryToken.cast()) }
    } else {
        return STATUS_NO_TOKEN;
    };
    let effective_only = asked.EffectiveOnly != 0;
    let dynamic = asked.ContextTrackingMode != 0;
    let token = if dynamic {
        client.into_typed_raw()
    } else {
        let copy = client.duplicate(TokenType::Impersonation, asked.ImpersonationLevel, false);
        drop(client);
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
        thread::CurrentThread::current().ptr()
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
    // SAFETY: `context` holds a live reference to `tok_ptr`; take a counted `ObRef`.
    let token = unsafe { object::ObRef::new_typed(tok_ptr) };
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
