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

use crate::kcore::{apc, bugcheck, dpc, irql, mutex, smp, thread, time};
use crate::process::process::{self, Process};
use core::ffi::c_void;
use nk_ntabi::ke::KIRQL;

/// [`KeEnterCriticalRegion`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keentercriticalregion).
pub(super) extern "C" fn KeEnterCriticalRegion() {
    mutex::enter_critical_region();
}

/// [`KeLeaveCriticalRegion`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keleavecriticalregion).
pub(super) extern "C" fn KeLeaveCriticalRegion() {
    mutex::leave_critical_region();
}

/// [`KeEnterGuardedRegion`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-keenterguardedregion).
pub(super) extern "C" fn KeEnterGuardedRegion() {
    apc::enter_guarded_region();
}

/// [`KeLeaveGuardedRegion`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-keleaveguardedregion).
pub(super) extern "C" fn KeLeaveGuardedRegion() {
    apc::leave_guarded_region();
}

/// [`KeAreApcsDisabled`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keareapcsdisabled).
pub(super) extern "C" fn KeAreApcsDisabled() -> u8 {
    u8::from(mutex::apcs_disabled())
}

/// [`KeGetCurrentIrql`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kegetcurrentirql).
pub(super) extern "C" fn KeGetCurrentIrql() -> KIRQL {
    irql::current()
}

/// [`KeFlushQueuedDpcs`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keflushqueueddpcs).
pub(super) extern "C" fn KeFlushQueuedDpcs() {
    dpc::flush();
}

/// [`KeQueryTimeIncrement`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kequerytimeincrement).
pub(super) extern "C" fn KeQueryTimeIncrement() -> u32 {
    time::time_increment()
}

/// [`KeQueryActiveProcessorCountEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kequeryactiveprocessorcountex).
pub(super) extern "C" fn KeQueryActiveProcessorCountEx(group: u16) -> u32 {
    smp::active_processor_count(group)
}

/// [`KeQueryHighestNodeNumber`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kequeryhighestnodenumber).
pub(super) extern "C" fn KeQueryHighestNodeNumber() -> u16 {
    smp::highest_node_number()
}

/// [`ExGetPreviousMode`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exgetpreviousmode).
pub(super) extern "C" fn ExGetPreviousMode() -> i8 {
    thread::previous_mode().as_i8()
}

/// [`KeBugCheckEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kebugcheckex).
pub(super) extern "C" fn KeBugCheckEx(code: u32, p1: usize, p2: usize, p3: usize, p4: usize) -> ! {
    bugcheck::stop(code, [p1, p2, p3, p4])
}

/// [`KeBugCheck`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-kebugcheck).
pub(super) extern "C" fn KeBugCheck(code: u32) -> ! {
    bugcheck::stop(code, [0; 4])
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

/// [`PsGetCurrentProcessId`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetcurrentprocessid).
pub(super) extern "C" fn PsGetCurrentProcessId() -> *mut c_void {
    nk_ntabi::ob::Handle::from_usize(process::current_pid()).as_raw()
}

/// [`PsGetCurrentThreadId`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetcurrentthreadid).
pub(super) extern "C" fn PsGetCurrentThreadId() -> *mut c_void {
    nk_ntabi::ob::Handle::from_usize(process::current_tid()).as_raw()
}

/// `PsGetCurrentThreadWin32Thread`.
pub(super) extern "C" fn PsGetCurrentThreadWin32Thread() -> *mut c_void {
    process::current_win32_thread()
}

/// `PsGetCurrentProcessSessionId`.
pub(super) extern "C" fn PsGetCurrentProcessSessionId() -> u32 {
    process::current_session_id()
}

/// `PsGetCurrentThreadProcess`.
pub(super) extern "C" fn PsGetCurrentThreadProcess() -> *mut Process {
    process::current_thread_process()
}
