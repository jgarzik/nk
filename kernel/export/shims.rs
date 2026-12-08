//! Private safe `extern "C"` export shims for hot kernel primitives.
//!
//! Keeping these shims private inside `crate::export` lets the Rust compiler
//! enforce the interior/export boundary: kernel subsystems call the typed Rust
//! entry points (`ke::mutex::enter_critical_region`,
//! `ke::mutex::leave_critical_region`, `ps::process::current_ptr`), while
//! drivers resolve these shims through the generated SMAP/PAN-armed export
//! thunks.

#![forbid(unsafe_code)]
#![allow(non_snake_case)]

use crate::kcore::{mutex, thread};
use crate::process::process::{self, Process};

/// [`KeEnterCriticalRegion`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keentercriticalregion).
pub(super) extern "C" fn KeEnterCriticalRegion() {
    mutex::enter_critical_region();
}

/// [`KeLeaveCriticalRegion`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keleavecriticalregion).
pub(super) extern "C" fn KeLeaveCriticalRegion() {
    mutex::leave_critical_region();
}

/// [`KeGetCurrentThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kegetcurrentthread).
pub(super) extern "C" fn KeGetCurrentThread() -> *mut thread::Thread {
    thread::current()
}

/// [`PsGetCurrentProcess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetcurrentprocess).
pub(super) extern "C" fn PsGetCurrentProcess() -> *mut Process {
    process::current_ptr()
}

/// [`IoGetCurrentProcess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetcurrentprocess).
pub(super) extern "C" fn IoGetCurrentProcess() -> *mut Process {
    process::current_ptr()
}
