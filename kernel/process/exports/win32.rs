//! WDK driver DDI exports extracted from `kernel/process/win32.rs`.

#![allow(non_snake_case)]

use super::super::win32::*;
use core::ffi::c_void;
use core::sync::atomic::Ordering;

/// [`PsEstablishWin32Callouts`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/):
/// register `win32k.sys`'s unified callout dispatcher for the calling session.
///
/// # Safety
/// `routine` must be null (to clear in tests) or a valid Win32k callout
/// (`unsafe extern "C" fn(*mut c_void, u32, *mut c_void) -> NTSTATUS`)
/// code pointer that remains live for as long as it is registered.
pub(crate) unsafe extern "C" fn PsEstablishWin32Callouts(routine: *const c_void) {
    let ptr = routine.cast_mut();
    if let Some(sess) = super::super::session::current_session_ref() {
        // SAFETY: per `PsEstablishWin32Callouts`'s contract.
        unsafe { sess.set_win32_callout(ptr) };
    } else {
        GLOBAL_WIN32_CALLOUT.store(ptr, Ordering::Release);
    }
}
