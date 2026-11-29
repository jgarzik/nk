//! Win32k kernel callout registration (`PsEstablishWin32Callouts`), GUI thread
//! conversion (`PsConvertToGuiThread`), and process/thread Win32 exit callouts.
//!
//! On Windows 10 19045 x86-64, `win32k!DriverEntry` calls
//! `PsEstablishWin32Callouts(W32CalloutDispatchThunk)` once with a single
//! unified dispatch function:
//! `NTSTATUS fn(PVOID Context, ULONG CalloutType, PVOID Params)`.
//!
//! Callout numbers verified from `win32k!W32CalloutDispatchThunk`:
//! - `0`: Process callout (`WIN32_PROCESS_CALLOUT_PARAMS { process, initialize }`)
//! - `1`: Thread callout  (`WIN32_THREAD_CALLOUT_PARAMS  { thread, callout_type }`)
//!   where `callout_type == 0` initializes and `1` exits.

#![allow(non_snake_case)]
#![cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]

use core::ffi::c_void;
use core::sync::atomic::{AtomicPtr, Ordering};
use nk_ntabi::status::*;

/// Unified Win32k callout routine signature (Windows 10 19045).
pub type Win32CalloutFn =
    unsafe extern "C" fn(context: *mut c_void, callout_type: u32, params: *mut c_void) -> NTSTATUS;

/// Callout 0 (`PsW32CalloutProcess`): process creation / GUI conversion / exit.
pub const CALLOUT_PROCESS: u32 = 0;
/// Callout 1 (`PsW32CalloutThread`): thread GUI conversion / exit.
pub const CALLOUT_THREAD: u32 = 1;

/// Parameter block for [`CALLOUT_PROCESS`].
#[repr(C)]
pub struct Win32ProcessCalloutParams {
    pub process: *mut c_void,
    pub initialize: u32,
    pub _pad: u32,
}

/// Parameter block for [`CALLOUT_THREAD`].
#[repr(C)]
pub struct Win32ThreadCalloutParams {
    pub thread: *mut c_void,
    /// `0` = `PsW32ThreadCalloutInitialize`, `1` = `PsW32ThreadCalloutExit`.
    pub callout_type: u32,
    pub _pad: u32,
}

/// Registered Win32k callout dispatcher (`W32CalloutDispatchThunk`), or null.
static WIN32_CALLOUT: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());

/// [`PsEstablishWin32Callouts`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/):
/// register `win32k.sys`'s unified callout dispatcher.
///
/// # Safety
/// `routine` must be null (to clear in tests) or a valid [`Win32CalloutFn`]
/// code pointer that remains live for as long as it is registered.
pub unsafe extern "C" fn PsEstablishWin32Callouts(routine: *const c_void) {
    WIN32_CALLOUT.store(routine.cast_mut(), Ordering::Release);
}

/// Clear any registered Win32 callout (for kernel self-tests only).
pub fn clear_for_test() {
    WIN32_CALLOUT.store(core::ptr::null_mut(), Ordering::Release);
}

/// Invoke the registered Win32k callout dispatcher if one is established.
///
/// # Safety
/// `params` must match the parameter layout expected for `callout_type`.
pub unsafe fn invoke_callout(callout_type: u32, params: *mut c_void) -> NTSTATUS {
    let raw = WIN32_CALLOUT.load(Ordering::Acquire);
    if raw.is_null() {
        return STATUS_SUCCESS;
    }
    // SAFETY: `raw` was registered via `PsEstablishWin32Callouts` as a valid `Win32CalloutFn`.
    let func: Win32CalloutFn = unsafe { core::mem::transmute(raw) };
    // SAFETY: per caller contract.
    unsafe { func(core::ptr::null_mut(), callout_type, params) }
}

/// Convert the current thread (and its owning process, if not yet converted)
/// to a GUI thread on its first Win32k shadow system call (`PsConvertToGuiThread`).
pub fn ensure_gui_thread() -> NTSTATUS {
    // Fast path: already converted.
    if !super::process::PsGetCurrentThreadWin32Thread().is_null() {
        return STATUS_SUCCESS;
    }
    if WIN32_CALLOUT.load(Ordering::Acquire).is_null() {
        return STATUS_SUCCESS;
    }
    let proc_ptr = super::process::PsGetCurrentProcess();
    if proc_ptr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `proc_ptr` is the live current `EPROCESS`.
    if unsafe { super::process::PsGetProcessWin32Process(proc_ptr) }.is_null() {
        let mut pparams = Win32ProcessCalloutParams {
            process: proc_ptr,
            initialize: 1,
            _pad: 0,
        };
        // SAFETY: `pparams` matches `CALLOUT_PROCESS`.
        let st = unsafe { invoke_callout(CALLOUT_PROCESS, (&raw mut pparams).cast()) };
        if !nt_success(st) {
            return st;
        }
    }
    let thread_ptr = crate::ke::pcr::current_thread().cast::<c_void>();
    let mut tparams = Win32ThreadCalloutParams {
        thread: thread_ptr,
        callout_type: 0, // PsW32ThreadCalloutInitialize
        _pad: 0,
    };
    // SAFETY: `tparams` matches `CALLOUT_THREAD`.
    unsafe { invoke_callout(CALLOUT_THREAD, (&raw mut tparams).cast()) }
}

/// Invoke Win32k thread-exit cleanup if `thread` was converted to a GUI thread.
///
/// # Safety
/// `thread` must be a live `ETHREAD` belonging to the exiting thread.
pub unsafe fn on_thread_exit(thread: *mut u8) {
    if thread.is_null() || WIN32_CALLOUT.load(Ordering::Acquire).is_null() {
        return;
    }
    // SAFETY: per the contract.
    if unsafe { super::process::PsGetThreadWin32Thread(thread.cast()) }.is_null() {
        return;
    }
    let mut tparams = Win32ThreadCalloutParams {
        thread: thread.cast(),
        callout_type: 1, // PsW32ThreadCalloutExit
        _pad: 0,
    };
    // SAFETY: `tparams` matches `CALLOUT_THREAD`.
    let _ = unsafe { invoke_callout(CALLOUT_THREAD, (&raw mut tparams).cast()) };
}

/// Invoke Win32k process-exit cleanup if `process` was converted to a Win32 process.
///
/// # Safety
/// `process` must be a live `EPROCESS` undergoing teardown.
pub unsafe fn on_process_exit(process: *mut u8) {
    if process.is_null() || WIN32_CALLOUT.load(Ordering::Acquire).is_null() {
        return;
    }
    // SAFETY: per the contract.
    if unsafe { super::process::PsGetProcessWin32Process(process.cast()) }.is_null() {
        return;
    }
    let mut pparams = Win32ProcessCalloutParams {
        process: process.cast(),
        initialize: 0,
        _pad: 0,
    };
    // SAFETY: `pparams` matches `CALLOUT_PROCESS`.
    let _ = unsafe { invoke_callout(CALLOUT_PROCESS, (&raw mut pparams).cast()) };
}
