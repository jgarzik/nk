//! WDK driver DDI exports extracted from `kernel/security/rm.rs`.

#![allow(non_snake_case)]

use super::super::rm::*;
use nk_ntabi::se::LUID;
use nk_ntabi::status::*;

/// [`SeMarkLogonSessionForTerminationNotification`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-semarklogonsessionforterminationnotification):
/// mark the logon session identified by `logon_id` so termination callbacks run
/// when it is deleted (`mrxsmb.sys`).
///
/// # Safety
/// `logon_id` must be null or point to a readable `LUID`.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn SeMarkLogonSessionForTerminationNotification(
    logon_id: *const LUID,
) -> NTSTATUS {
    if logon_id.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per caller contract.
    let luid = unsafe { logon_id.read_unaligned() };
    let key = LuidKey(luid_key(luid));
    let mut table = LOGON_SESSIONS.lock();
    if let Some(sess) = table.sessions.get_mut(&key) {
        sess.notify_on_terminate = true;
        STATUS_SUCCESS
    } else {
        STATUS_NO_SUCH_LOGON_SESSION
    }
}

/// [`SeRegisterLogonSessionTerminatedRoutineEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-seregisterlogonsessionterminatedroutineex):
/// register a callback invoked when a marked logon session terminates (`mrxsmb.sys`).
///
/// # Safety
/// `callback` must be a valid `PSE_LOGON_SESSION_TERMINATED_ROUTINE_EX`
/// function pointer valid for `context` until unregistered.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn SeRegisterLogonSessionTerminatedRoutineEx(
    callback: *mut core::ffi::c_void,
    context: *mut core::ffi::c_void,
) -> NTSTATUS {
    if callback.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let slot = RmCallbackSlot::new(callback.addr(), context.addr());
    let mut table = LOGON_SESSIONS.lock();
    table.callbacks.push(slot);
    STATUS_SUCCESS
}

/// [`SeUnregisterLogonSessionTerminatedRoutineEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-seunregisterlogonsessionterminatedroutineex):
/// unregister a previously registered logon-session termination callback (`mrxsmb.sys`).
#[allow(non_snake_case)]
pub(crate) extern "C" fn SeUnregisterLogonSessionTerminatedRoutineEx(
    callback: *mut core::ffi::c_void,
    context: *mut core::ffi::c_void,
) -> NTSTATUS {
    let removed = {
        let mut table = LOGON_SESSIONS.lock();
        let out = table
            .callbacks
            .iter()
            .position(|s| s.callback == callback.addr() && s.context == context.addr())
            .map(|pos| table.callbacks.remove(pos));
        if table.callbacks.is_empty() {
            table.callbacks.shrink_to_fit();
        }
        out
    };
    let Some(slot) = removed else {
        return STATUS_NOT_FOUND;
    };
    // Wait outside all locks for any in-flight `delete_logon_session` callbacks
    // on this registration to finish before returning so the driver can unload.
    slot.wait_for_release();
    STATUS_SUCCESS
}
