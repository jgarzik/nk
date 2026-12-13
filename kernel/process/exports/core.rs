//! WDK driver DDI exports extracted from `kernel/process/mod.rs`.

#![allow(non_snake_case)]

use super::super::*;
use crate::kcore::thread;
use crate::syscall::capture;
use core::ffi::c_void;
use nk_ntabi::status::*;

/// [`PsCreateSystemThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-pscreatesystemthread).
/// The handle is a kernel handle whatever the object attributes say:
/// there is no other kind, and it is granted the access asked for.
/// Attributes, process and client id are not looked at.
///
/// # Safety
/// `thread_handle` points to room for a handle; `start_routine` may be
/// called with `start_context` in a new thread.
#[deprecated(
    note = "NT export shim; interior code must call `process::create_system_thread_raw` or `create_system_thread`"
)]
pub(crate) unsafe extern "C" fn PsCreateSystemThread(
    thread_handle: *mut *mut c_void,
    desired_access: u32,
    object_attributes: *mut c_void,
    process_handle: *mut c_void,
    client_id: *mut c_void,
    start_routine: Option<StartRoutine>,
    start_context: *mut c_void,
) -> NTSTATUS {
    // SAFETY: `PsCreateSystemThread` is a kernel-mode WDK export.
    let rq = unsafe { capture::Requestor::kernel() };
    // SAFETY: caller upholds `thread_handle`, `object_attributes`, and `start_routine` contracts.
    unsafe {
        create_system_thread_raw(
            Some(&rq),
            thread_handle,
            desired_access,
            object_attributes,
            process_handle,
            client_id,
            start_routine,
            start_context,
        )
    }
}

/// [`PsCreateSystemThreadEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-pscreatesystemthread):
/// extended variant of [`PsCreateSystemThread`] (`vmbus.sys`). Optional
/// `_attribute_list`, `_create_flags`, and `_silo` (NK runs only the host silo)
/// are ignored; delegates directly to [`create_system_thread_raw`].
///
/// # Safety
/// Same safety contract as [`PsCreateSystemThread`].
pub(crate) unsafe extern "C" fn PsCreateSystemThreadEx(
    thread_handle: *mut *mut c_void,
    desired_access: u32,
    object_attributes: *mut c_void,
    process_handle: *mut c_void,
    client_id: *mut c_void,
    start_routine: Option<StartRoutine>,
    start_context: *mut c_void,
    _attribute_list: *mut c_void,
    _create_flags: u32,
    _silo: *mut c_void,
) -> NTSTATUS {
    // SAFETY: `PsCreateSystemThreadEx` is a kernel-mode WDK export.
    let rq = unsafe { capture::Requestor::kernel() };
    // SAFETY: per caller contract.
    unsafe {
        create_system_thread_raw(
            Some(&rq),
            thread_handle,
            desired_access,
            object_attributes,
            process_handle,
            client_id,
            start_routine,
            start_context,
        )
    }
}

/// [`PsTerminateSystemThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-psterminatesystemthread):
/// end the calling thread.
///
/// # Safety
/// Caller must run at `PASSIVE_LEVEL` in a system thread with no live NK locks
/// or Rust RAII guards on the stack (this call never returns).
pub(crate) unsafe extern "C" fn PsTerminateSystemThread(exit_status: NTSTATUS) -> NTSTATUS {
    thread::CurrentThread::current().set_exit_status(exit_status);
    // SAFETY: WDK contract requires drivers calling `PsTerminateSystemThread`
    // to have released all locks and kernel resources at `PASSIVE_LEVEL`.
    unsafe { thread::exit() }
}

/// `PsGetThreadHardErrorsAreDisabled` (`ntifs.h`): whether `thread`
/// asked for no hard-error message.
///
/// # Safety
/// `thread` is a live thread.
#[deprecated(
    note = "NT export shim; interior code must call `process::thread_hard_errors_disabled`"
)]
pub(crate) unsafe extern "C" fn PsGetThreadHardErrorsAreDisabled(
    thread: *mut thread::Thread,
) -> u8 {
    // SAFETY: per the contract; `Thread` is a `SafeBody`.
    u8::from(thread_hard_errors_disabled(unsafe { &*thread }))
}

/// `PsSetThreadHardErrorsAreDisabled` (`ntifs.h`): set or clear the
/// flag `PsGetThreadHardErrorsAreDisabled` reads.
///
/// # Safety
/// `thread` is a live thread.
#[deprecated(
    note = "NT export shim; interior code must call `process::set_thread_hard_errors_disabled`"
)]
pub(crate) unsafe extern "C" fn PsSetThreadHardErrorsAreDisabled(
    thread: *mut thread::Thread,
    disabled: u8,
) {
    // SAFETY: per the contract; `Thread` is a `SafeBody`.
    set_thread_hard_errors_disabled(unsafe { &*thread }, disabled != 0);
}

/// [`IoSetThreadHardErrorMode`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iosetthreadharderrormode):
/// whether the calling thread's hard errors are shown from now on;
/// returns whether they were. NK shows none in any case: the flag is
/// kept for whoever reads it.
#[deprecated(
    note = "NT export shim; interior code must call `process::set_thread_hard_error_mode`"
)]
pub(crate) extern "C" fn IoSetThreadHardErrorMode(enable: u8) -> u8 {
    u8::from(set_thread_hard_error_mode(enable != 0))
}

/// `PsGetHostSilo` (`ntddk.h`): the host silo, which NK's silo routines
/// name by null (`silo`).
pub(crate) extern "C" fn PsGetHostSilo() -> *mut c_void {
    core::ptr::null_mut()
}

/// `PsQueryProcessAttributesByToken`: report whether a token belongs to a
/// packaged or AppContainer process. NK runs no UWP/AppContainer processes, so
/// both optional outputs are cleared to `FALSE` (`0`).
///
/// # Safety
/// `is_packaged` and `is_app_container` are null or writable `BOOLEAN` pointers.
pub(crate) unsafe extern "C" fn PsQueryProcessAttributesByToken(
    _token: *mut c_void,
    is_packaged: *mut u8,
    is_app_container: *mut u8,
) -> nk_ntabi::status::NTSTATUS {
    if !is_packaged.is_null() {
        // SAFETY: caller guarantees non-null `is_packaged` is a writable `BOOLEAN` pointer.
        unsafe { is_packaged.write(0) };
    }
    if !is_app_container.is_null() {
        // SAFETY: caller guarantees non-null `is_app_container` is a writable `BOOLEAN` pointer.
        unsafe { is_app_container.write(0) };
    }
    nk_ntabi::status::STATUS_SUCCESS
}

/// `PsGetEffectiveContainerId`: return the 16-byte container GUID for a thread.
/// NK runs in the host silo with no containers, so this writes `GUID_NULL`.
///
/// # Safety
/// `container_id` must be non-null and writable for 16 bytes.
pub(crate) unsafe extern "C" fn PsGetEffectiveContainerId(
    _flags: u32,
    _thread: *mut thread::Thread,
    container_id: *mut [u8; 16],
) -> nk_ntabi::status::NTSTATUS {
    if container_id.is_null() {
        return nk_ntabi::status::STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract, `container_id` is writable for 16 bytes.
    unsafe { container_id.write_unaligned([0u8; 16]) };
    nk_ntabi::status::STATUS_SUCCESS
}
