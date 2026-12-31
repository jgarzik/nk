//! WDK driver DDI exports extracted from `kernel/process/process.rs`.

#![allow(non_snake_case)]

use super::super::process::*;
use crate::arch;
use crate::kcore::thread;
use crate::object::object;
use core::ffi::c_void;
use core::sync::atomic::{AtomicUsize, Ordering};
use nk_ntabi::ke::{KAPC_STATE, LIST_ENTRY};
use nk_ntabi::status::{NTSTATUS, STATUS_INVALID_PARAMETER, STATUS_SUCCESS, STATUS_UNSUCCESSFUL};
use nk_ntabi::thread as thread_layout;

/// `PsGetProcessSecurityPort`: return `process`'s security port pointer
/// (`null` until a security-port setter is needed; `ksecdd.sys`).
///
/// # Safety
/// `process` is null or a live `EPROCESS`.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn PsGetProcessSecurityPort(_process: *mut Process) -> *mut c_void {
    core::ptr::null_mut()
}

/// `PsIsCurrentThreadPrefetching`: whether the current thread is performing
/// Superfetch/prefetch I/O (`fileinfo.sys`). Prefetcher is disabled -> `0`.
#[allow(non_snake_case)]
pub(crate) extern "C" fn PsIsCurrentThreadPrefetching() -> u8 {
    0
}

/// `PsSetCurrentThreadPrefetching`: toggle per-thread prefetching flag
/// (`fileinfo.sys`), returning the previous value (`0`). Flag is ignored while
/// prefetcher is absent.
#[allow(non_snake_case)]
pub(crate) extern "C" fn PsSetCurrentThreadPrefetching(_prefetching: u8) -> u8 {
    0
}

/// `PfFileInfoNotify`: notify the prefetcher of `fileinfo.sys` minifilter
/// registration (`fileinfo.sys`). No-op while prefetcher is absent; parameters
/// are ignored.
#[allow(non_snake_case)]
pub(crate) extern "C" fn PfFileInfoNotify(
    _kind: u32,
    _info: *mut c_void,
    _info_len: u32,
) -> NTSTATUS {
    STATUS_SUCCESS
}

/// [`KeStackAttachProcess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-kestackattachprocess):
/// put the calling thread in `process`'s address space, supporting nested
/// attaches. A thread already in `process` is left as it is and `apc_state`
/// receives [`KAPC_STATE_NOT_ATTACHED`] in `Process` with nothing else
/// written. From a DPC routine it stops as on Windows
/// ([`INVALID_PROCESS_ATTACH_ATTEMPT`](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/bug-check-0x5--invalid-process-attach-attempt)).
///
/// # Safety
/// `process` is a live process object; `apc_state` points to room for a
/// `KAPC_STATE`.
#[deprecated(note = "NT export shim; interior code must call `process::with_attached_process`")]
pub(crate) unsafe extern "C" fn KeStackAttachProcess(
    process: *mut Process,
    apc_state: *mut KAPC_STATE,
) {
    // SAFETY: per the contract.
    unsafe { stack_attach(process, apc_state) };
}

/// [`KeIsAttachedProcess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-keisattachedprocess):
/// `TRUE` if the calling thread is currently attached to another process's
/// address space via `KeStackAttachProcess`.
pub(crate) extern "C" fn KeIsAttachedProcess() -> u8 {
    u8::from(thread::with_running_thread(thread::Thread::is_attached).unwrap_or(false))
}

/// [`KeUnstackDetachProcess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-keunstackdetachprocess):
/// undo [`KeStackAttachProcess`]. A state marked as an attach that did
/// nothing needs nothing undone. Any other state on an unattached thread
/// stops the system
/// ([`INVALID_PROCESS_DETACH_ATTEMPT`](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/bug-check-0x6--invalid-process-detach-attempt)).
///
/// # Safety
/// `apc_state` is the state a `KeStackAttachProcess` filled in.
#[deprecated(note = "NT export shim; interior code must call `process::with_attached_process`")]
pub(crate) unsafe extern "C" fn KeUnstackDetachProcess(apc_state: *mut KAPC_STATE) {
    // SAFETY: per the contract.
    unsafe { unstack_detach(apc_state) };
}

/// [`KeAttachProcess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-keattachprocess):
/// legacy non-stacking process attach. If the thread is already attached,
/// bugchecks with `INVALID_PROCESS_ATTACH_ATTEMPT` (`0x00000005`); if already
/// in `process`, does nothing.
///
/// # Safety
/// `process` is a live process object.
pub(crate) unsafe extern "C" fn KeAttachProcess(process: *mut Process) {
    let current = current_ptr();
    if crate::kcore::dpc::running() || process.is_null() {
        crate::debug::bugcheck(format_args!(
            "0x00000005 INVALID_PROCESS_ATTACH_ATTEMPT: invalid attach (parameters {process:p}, \
             {current:p}, 0, {})",
            u8::from(crate::kcore::dpc::running())
        ));
    }
    let me = thread::CurrentThread::current().ptr();
    // SAFETY: `me` is the running thread (`SafeBody`); hold its APC lock.
    let _lock = unsafe { &*me }.apc_lock().lock();
    let index_ptr = thread::object_field!(me, thread_layout::APC_STATE_INDEX, u8);
    // SAFETY: `me` is the running thread with its APC lock held.
    if unsafe { index_ptr.read() } != 0 {
        crate::debug::bugcheck(format_args!(
            "0x00000005 INVALID_PROCESS_ATTACH_ATTEMPT: already attached (target {process:p}, \
             current {current:p})"
        ));
    }
    if process == current {
        return;
    }
    let active = thread::object_field!(me, thread_layout::APC_STATE, KAPC_STATE);
    let saved = thread::object_field!(me, thread_layout::SAVED_APC_STATE, KAPC_STATE);
    // SAFETY: `active` and `saved` are valid `KAPC_STATE`s on `me` under the APC lock.
    unsafe { move_apc_state(active, saved) };
    // SAFETY: `me` is the running thread with its APC lock held.
    unsafe { index_ptr.write(1) };
    // SAFETY: caller guarantees `process` is a live `Process` (`SafeBody`).
    let root = unsafe { &*process }.page_table_root();
    // SAFETY: `root` is the valid page-table root of live `process`.
    unsafe { arch::switch_address_space(root) };
    let active_proc_slot = active
        .wrapping_byte_add(core::mem::offset_of!(KAPC_STATE, Process))
        .cast::<*mut c_void>();
    // SAFETY: `active` is `me`'s aligned `KTHREAD.ApcState` under the APC lock.
    unsafe { active_proc_slot.write(process.cast()) };
}

/// [`KeDetachProcess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-kedetachprocess):
/// undo [`KeAttachProcess`]. Unlike [`KeUnstackDetachProcess`], detaching
/// while not attached is a no-op (matching a prior `KeAttachProcess(current)`).
pub(crate) extern "C" fn KeDetachProcess() {
    let me = thread::CurrentThread::current().ptr();
    let deliver_apc = {
        // SAFETY: `me` is the running thread (`SafeBody`); hold its APC lock.
        let _lock = unsafe { &*me }.apc_lock().lock();
        let index_ptr = thread::object_field!(me, thread_layout::APC_STATE_INDEX, u8);
        // SAFETY: `me` is the running thread with its APC lock held.
        if unsafe { index_ptr.read() } == 0 {
            return;
        }
        let active = thread::object_field!(me, thread_layout::APC_STATE, KAPC_STATE);
        let kernel_head = active
            .wrapping_byte_add(core::mem::offset_of!(KAPC_STATE, ApcListHead))
            .cast::<LIST_ENTRY>();
        let user_head = kernel_head.wrapping_add(1);
        // SAFETY: `active` is `me`'s aligned `KTHREAD.ApcState` under the APC lock.
        let in_prog = unsafe { &*active }.InProgressFlags.load(Ordering::Relaxed);
        // SAFETY: `kernel_head` is the aligned kernel APC list head under the APC lock.
        let kernel_flink = unsafe { (*kernel_head).Flink };
        // SAFETY: `user_head` is the aligned user APC list head under the APC lock.
        let user_flink = unsafe { (*user_head).Flink };
        if in_prog != 0 || kernel_flink != kernel_head || user_flink != user_head {
            crate::debug::bugcheck(format_args!(
                "0x00000006 INVALID_PROCESS_DETACH_ATTEMPT: attached APC state not empty on detach"
            ));
        }
        let saved = thread::object_field!(me, thread_layout::SAVED_APC_STATE, KAPC_STATE);
        // SAFETY: `saved` and `active` are valid `KAPC_STATE`s on `me` under the APC lock.
        unsafe { move_apc_state(saved, active) };
        // SAFETY: `me` is the running thread with its APC lock held.
        unsafe { index_ptr.write(0) };
        // SAFETY: `active` was just restored with the live prior `Process` pointer.
        let restored = unsafe { (*active).Process }.cast::<Process>();
        // SAFETY: `restored` is the live prior `Process` (`SafeBody`).
        let root = unsafe { &*restored }.page_table_root();
        // SAFETY: `root` is the valid page-table root of `restored`.
        unsafe { arch::switch_address_space(root) };
        // SAFETY: `kernel_head` is `active`'s kernel APC list head under the APC lock.
        let restored_flink = unsafe { (*kernel_head).Flink };
        // SAFETY: `active` is `me`'s aligned `KTHREAD.ApcState` under the APC lock.
        let active_ref = unsafe { &*active };
        let has_kernel_apc = active_ref.KernelApcPending.load(Ordering::Relaxed) != 0
            || restored_flink != kernel_head;
        if has_kernel_apc {
            active_ref.KernelApcPending.store(1, Ordering::Relaxed);
        }
        has_kernel_apc
    };
    if deliver_apc {
        arch::self_interrupt(arch::APC.0);
    }
}

/// [`PsChargeProcessPoolQuota`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-pschargeprocesspoolquota):
/// charge `amount` bytes of `pool_type` pool quota to `process`. NK does not
/// enforce per-process pool quotas; the System process is never charged on
/// Windows either.
///
/// # Safety
/// `process` is a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsChargeProcessPoolQuota(
    process: *mut Process,
    _pool_type: u32,
    _amount: usize,
) -> NTSTATUS {
    if process.is_null() {
        return nk_ntabi::status::STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

/// [`PsReturnPoolQuota`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psreturnpoolquota):
/// return pool quota previously charged via [`PsChargeProcessPoolQuota`].
///
/// # Safety
/// `process` is a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsReturnPoolQuota(
    _process: *mut Process,
    _pool_type: u32,
    _amount: usize,
) {
}

/// `PsChargeProcessPagedPoolQuota` (`ntoskrnl.exe` exports it; the
/// kit's headers do not declare it): charge `amount` bytes of paged
/// pool to `process`'s quota. NK currently enforces no per-process paged
/// pool quota limit, so any live process succeeds (matching
/// [`PsChargeProcessPoolQuota`]).
///
/// # Safety
/// `process` is null or a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsChargeProcessPagedPoolQuota(
    process: *mut Process,
    _amount: usize,
) -> NTSTATUS {
    if process.is_null() {
        return nk_ntabi::status::STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

/// `PsReturnProcessPagedPoolQuota` (exported, not in the kit's
/// headers): give back quota [`PsChargeProcessPagedPoolQuota`] charged.
///
/// # Safety
/// `process` is null or a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsReturnProcessPagedPoolQuota(
    _process: *mut Process,
    _amount: usize,
) {
}

/// `PsGetProcessImageFileName` (undocumented): short ASCII image name of a
/// process (`EPROCESS.ImageFileName`).
///
/// # Safety
/// `process` is null or a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsGetProcessImageFileName(process: *mut Process) -> *const u8 {
    if process.is_null() {
        return c"System".as_ptr().cast();
    }
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    unsafe { &*process }.image_file_name_ptr()
}

/// [`PsGetProcessId`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetprocessid).
///
/// # Safety
/// `process` is a process object.
#[deprecated(note = "NT export shim; interior code must call `Process::pid()`")]
pub(crate) unsafe extern "C" fn PsGetProcessId(process: *mut Process) -> *mut c_void {
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    nk_ntabi::ob::Handle::from_u64(unsafe { &*process }.pid()).as_raw()
}

/// [`PsGetThreadProcessId`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetthreadprocessid):
/// the id of the process `thread` belongs to, from the thread's client
/// id.
///
/// # Safety
/// `thread` is a thread object.
#[deprecated(note = "NT export shim; interior code must call `process::process::thread_pid`")]
pub(crate) unsafe extern "C" fn PsGetThreadProcessId(thread: *mut thread::Thread) -> *mut c_void {
    // SAFETY: per the contract; `Thread` is a `SafeBody`.
    nk_ntabi::ob::Handle::from_usize(thread_pid(unsafe { &*thread })).as_raw()
}

/// `PsGetProcessSessionId`: the id of the session `process` is in (`0` when
/// `EPROCESS.Session` is null).
///
/// # Safety
/// `process` is a process object.
pub(crate) unsafe extern "C" fn PsGetProcessSessionId(process: *mut Process) -> u32 {
    if process.is_null() {
        return 0;
    }
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    unsafe { &*process }.session_id_opt().unwrap_or(0)
}

/// `PsGetThreadSessionId` (exported, not in the kit's headers): the
/// session of the process `thread` belongs to.
///
/// # Safety
/// `thread` is a thread object.
pub(crate) unsafe extern "C" fn PsGetThreadSessionId(thread: *mut thread::Thread) -> u32 {
    // SAFETY: per the contract; `Thread` and its owning `Process` are `SafeBody`s.
    let proc_ptr = thread_process(unsafe { &*thread });
    if proc_ptr.is_null() {
        0
    } else {
        // SAFETY: owning process stays live at least as long as `thread`.
        unsafe { &*proc_ptr }.session_id_opt().unwrap_or(0)
    }
}

/// `PsGetProcessSessionIdEx`: session ID of `process`, or `0xFFFF_FFFF` (`-1`)
/// for the System process which belongs to no session.
///
/// # Safety
/// `process` is null or a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsGetProcessSessionIdEx(process: *mut Process) -> u32 {
    if process.is_null() {
        return u32::MAX;
    }
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    unsafe { &*process }.session_id_opt().unwrap_or(u32::MAX)
}

/// `PsGetProcessProtection` (exported, undocumented; called by
/// `SgrmAgent.sys`, `ahcache.sys`, `mssecflt.sys`): returns the process's
/// `PS_PROTECTION` byte from `EPROCESS.Protection` (`ntkrnlmp.pdb`).
///
/// # Safety
/// `process` is a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsGetProcessProtection(
    process: *mut Process,
) -> nk_ntabi::process::PS_PROTECTION {
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    unsafe { &*process }.protection()
}

/// `PsGetProcessWin32Process`: read `EPROCESS.Win32Process`.
///
/// # Safety
/// `process` is null or a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsGetProcessWin32Process(process: *mut Process) -> *mut c_void {
    if process.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    unsafe { &*process }
        .win32_process_slot()
        .load(Ordering::Acquire)
}

/// `PsSetProcessWin32Process`: set `EPROCESS.Win32Process` (optionally CAS
/// against `old_value` when non-null).
///
/// # Safety
/// `process` is a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsSetProcessWin32Process(
    process: *mut Process,
    new_value: *mut c_void,
    old_value: *mut c_void,
) -> NTSTATUS {
    if process.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    let slot = unsafe { &*process }.win32_process_slot();
    if !old_value.is_null() {
        if slot
            .compare_exchange(old_value, new_value, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return STATUS_UNSUCCESSFUL;
        }
    } else {
        slot.store(new_value, Ordering::Release);
    }
    STATUS_SUCCESS
}

/// `PsGetCurrentProcessWin32Process`: `EPROCESS.Win32Process` of current process.
pub(crate) extern "C" fn PsGetCurrentProcessWin32Process() -> *mut c_void {
    let p = current_ptr();
    if p.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: current process is a live `SafeBody`.
    unsafe { &*p }.win32_process_slot().load(Ordering::Acquire)
}

/// `PsGetProcessWin32WindowStation`: read `EPROCESS.Win32WindowStation`.
///
/// # Safety
/// `process` is null or a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsGetProcessWin32WindowStation(
    process: *mut Process,
) -> *mut c_void {
    if process.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    unsafe { &*process }
        .win32_window_station_slot()
        .load(Ordering::Acquire)
}

/// `PsSetProcessWindowStation`: set `EPROCESS.Win32WindowStation`.
///
/// # Safety
/// `process` is a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsSetProcessWindowStation(
    process: *mut Process,
    window_station: *mut c_void,
) {
    if process.is_null() {
        return;
    }
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    unsafe { &*process }
        .win32_window_station_slot()
        .store(window_station, Ordering::Release);
}

/// `PsGetProcessDxgProcess`: read `EPROCESS.DxgProcess`.
///
/// # Safety
/// `process` is null or a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsGetProcessDxgProcess(process: *mut Process) -> *mut c_void {
    if process.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    unsafe { &*process }
        .dxg_process_slot()
        .load(Ordering::Acquire)
}

/// `PsSetProcessDxgProcess`: set `EPROCESS.DxgProcess`.
///
/// # Safety
/// `process` is a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsSetProcessDxgProcess(
    process: *mut Process,
    dxg_process: *mut c_void,
) {
    if process.is_null() {
        return;
    }
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    unsafe { &*process }
        .dxg_process_slot()
        .store(dxg_process, Ordering::Release);
}

/// `PsGetThreadWin32Thread`: read `KTHREAD.Win32Thread`.
///
/// # Safety
/// `thread` is null or a live `ETHREAD`.
#[deprecated(
    note = "NT export shim; interior code must call `process::process::thread_win32_thread`"
)]
pub(crate) unsafe extern "C" fn PsGetThreadWin32Thread(thread: *mut thread::Thread) -> *mut c_void {
    if thread.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: per the contract; `Thread` is a `SafeBody`.
    thread_win32_thread(unsafe { &*thread })
}

/// `PsSetThreadWin32Thread`: set `KTHREAD.Win32Thread` (with optional CAS).
///
/// # Safety
/// `thread` is a live `ETHREAD`.
pub(crate) unsafe extern "C" fn PsSetThreadWin32Thread(
    thread: *mut thread::Thread,
    new_value: *mut c_void,
    old_value: *mut c_void,
) -> NTSTATUS {
    if thread.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let slot_ptr = thread
        .cast::<u8>()
        .wrapping_add(nk_ntabi::thread::WIN32_THREAD)
        .cast::<usize>();
    // SAFETY: caller guarantees `thread` is a live `ETHREAD`; `WIN32_THREAD` is pointer-aligned.
    let slot = unsafe { AtomicUsize::from_ptr(slot_ptr) };
    if !old_value.is_null() {
        if slot
            .compare_exchange(
                old_value.addr(),
                new_value.addr(),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return STATUS_UNSUCCESSFUL;
        }
    } else {
        slot.store(new_value.addr(), Ordering::Release);
    }
    STATUS_SUCCESS
}

/// `PsGetCurrentThreadWin32ThreadAndEnterCriticalRegion`: write the current
/// thread's `Cid.UniqueProcess` (`HANDLE`) to `*out_process_id`, enter a
/// kernel critical region, and return `KTHREAD.Win32Thread`.
///
/// # Safety
/// `out_process_id` may be null or a writable pointer receiving the process ID.
pub(crate) unsafe extern "C" fn PsGetCurrentThreadWin32ThreadAndEnterCriticalRegion(
    out_process_id: *mut *mut c_void,
) -> *mut c_void {
    if !out_process_id.is_null() {
        // SAFETY: per the contract.
        unsafe { out_process_id.write(nk_ntabi::ob::Handle::from_usize(current_pid()).as_raw()) };
    }
    crate::kcore::mutex::enter_critical_region();
    current_win32_thread()
}

/// `PsGetWin32KFilterSet`: Win32k syscall filter set for the current process
/// (0 = unfiltered). Takes no parameters (`gs:0x188 -> ApcState.Process + 0x968`).
pub(crate) extern "C" fn PsGetWin32KFilterSet() -> u32 {
    CurrentProcess::get().map_or(0, |cp| cp.with(Process::win32k_filter_set))
}

pub(crate) extern "C" fn PsIsWin32KFilterEnabled() -> u8 {
    0
}

pub(crate) extern "C" fn PsIsWin32KFilterEnabledForProcess(_process: *mut Process) -> u8 {
    0
}

/// `PsIsProcessCommitRelinquished`: whether `process` has relinquished its
/// commit charge (imported by `dxgmms2.sys`). Always `0` (`FALSE`).
pub(crate) extern "C" fn PsIsProcessCommitRelinquished(_process: *mut Process) -> u8 {
    0
}

pub(crate) extern "C" fn PsIsWin32KFilterAuditEnabled() -> u8 {
    0
}

pub(crate) extern "C" fn PsIsWin32KFilterAuditEnabledForProcess(_process: *mut Process) -> u8 {
    0
}

/// [`PsGetCurrentProcess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetcurrentprocess).
#[allow(non_snake_case)]
#[deprecated(
    note = "export edge only; use CurrentProcess, with_active_address_space, or active_address_space_id inside NK"
)]
pub(crate) extern "C" fn PsGetCurrentProcess() -> *mut Process {
    current_ptr()
}

/// [`IoGetCurrentProcess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetcurrentprocess).
#[allow(non_snake_case)]
#[deprecated(
    note = "export edge only; use CurrentProcess, with_active_address_space, or active_address_space_id inside NK"
)]
pub(crate) extern "C" fn IoGetCurrentProcess() -> *mut Process {
    current_ptr()
}

/// `PsGetCurrentThreadProcess`.
#[allow(non_snake_case)]
#[deprecated(note = "export edge only; use CurrentProcess inside NK")]
pub(crate) extern "C" fn PsGetCurrentThreadProcess() -> *mut Process {
    current_thread_process()
}

/// `PsGetCurrentThreadProcessId`: PID of the current thread's owning process.
pub(crate) extern "C" fn PsGetCurrentThreadProcessId() -> *mut c_void {
    // SAFETY: current thread is a live `SafeBody`.
    nk_ntabi::ob::Handle::from_usize(thread_pid(unsafe {
        &*crate::kcore::pcr::current_thread().cast::<thread::Thread>()
    }))
    .as_raw()
}

/// `PsGetThreadId`: unique thread ID of `thread`.
///
/// # Safety
/// `thread` is null or a live `ETHREAD`.
#[deprecated(note = "NT export shim; interior code must call `process::process::thread_tid`")]
pub(crate) unsafe extern "C" fn PsGetThreadId(thread: *mut thread::Thread) -> *mut c_void {
    if thread.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: per the contract; `Thread` is a `SafeBody`.
    nk_ntabi::ob::Handle::from_usize(thread_tid(unsafe { &*thread })).as_raw()
}

/// `PsGetProcessPeb`: `EPROCESS.Peb` (null for System process).
///
/// # Safety
/// `process` is null or a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsGetProcessPeb(process: *mut Process) -> *mut c_void {
    if process.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    nk_ntabi::UserVa::from_u64(unsafe { &*process }.peb()).as_mut_ptr()
}

/// `PsGetProcessSectionBaseAddress`: `EPROCESS.SectionBaseAddress`.
///
/// # Safety
/// `process` is null or a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsGetProcessSectionBaseAddress(
    process: *mut Process,
) -> *mut c_void {
    if process.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    nk_ntabi::UserVa::from_u64(unsafe { &*process }.section_base_address()).as_mut_ptr()
}

/// `PsGetProcessInheritedFromUniqueProcessId`: parent PID of `process`.
///
/// # Safety
/// `process` is null or a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsGetProcessInheritedFromUniqueProcessId(
    process: *mut Process,
) -> *mut c_void {
    if process.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    nk_ntabi::ob::Handle::from_u64(unsafe { &*process }.parent_pid()).as_raw()
}

/// `PsAcquireProcessExitSynchronization`: acquire process rundown protection so
/// `process` cannot complete exit teardown while held.
///
/// # Safety
/// `process` is a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsAcquireProcessExitSynchronization(
    process: *mut Process,
) -> NTSTATUS {
    if process.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees `process` is a live `PROCESS_TYPE` body (`SafeBody`).
    let p = unsafe { &*process };
    if p.is_terminating() {
        return nk_ntabi::status::STATUS_PROCESS_IS_TERMINATING;
    }
    if !p.exit_rundown.try_acquire_raw() {
        return nk_ntabi::status::STATUS_PROCESS_IS_TERMINATING;
    }
    // Pin an object reference until `PsReleaseProcessExitSynchronization`.
    // SAFETY: `process` is a live OB-managed `PROCESS_TYPE` object.
    let _ = unsafe { object::ObRef::new_typed(process) }.into_typed_raw();
    STATUS_SUCCESS
}

/// `PsReleaseProcessExitSynchronization`: release rundown protection acquired
/// by [`PsAcquireProcessExitSynchronization`].
///
/// # Safety
/// `process` matches a prior successful [`PsAcquireProcessExitSynchronization`].
pub(crate) unsafe extern "C" fn PsReleaseProcessExitSynchronization(process: *mut Process) {
    if !process.is_null() {
        // SAFETY: `process` is kept alive by the reference acquired in `PsAcquireProcessExitSynchronization`.
        unsafe { &*process }.exit_rundown.release_raw();
        // SAFETY: adopts and drops the reference pinned in `PsAcquireProcessExitSynchronization`.
        drop(unsafe { object::ObRef::adopt_typed(process) });
    }
}

/// `PsResumeProcess`: resume every suspended thread of `process` (used by
/// `condrv.sys` after creating `conhost.exe` with `THREAD_CREATE_FLAGS_CREATE_SUSPENDED`).
///
/// # Safety
/// `process` must be null or point to a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsResumeProcess(process: *mut Process) -> NTSTATUS {
    if process.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let pid = unsafe { &*process }.pid();
    let threads = super::super::cid::snapshot_process_threads(pid);
    for th_ref in &threads {
        let _ = th_ref.resume();
    }
    STATUS_SUCCESS
}

/// `PsEnterPriorityRegion`: suppress priority degradation while holding a
/// shared kernel lock (`ExEnterPriorityRegionAndAcquireResourceShared`).
///
/// On Windows, priority regions are distinct from APC critical regions and do
/// NOT modify `KTHREAD.KernelApcDisable`: `win32kbase.sys` pairs
/// `ExEnterPriorityRegionAndAcquireResourceShared` with
/// `ExReleaseResourceAndLeaveCriticalRegion` followed by
/// `PsLeavePriorityRegion`.
pub(crate) extern "C" fn PsEnterPriorityRegion() {}

/// `PsLeavePriorityRegion`: leave a priority region entered by
/// `PsEnterPriorityRegion` or `ExEnterPriorityRegionAndAcquireResourceShared`.
pub(crate) extern "C" fn PsLeavePriorityRegion() {}

/// `PsGetProcessDebugPort`: return debug port of `process` (null; no user-mode
/// debug object attached).
pub(crate) extern "C" fn PsGetProcessDebugPort(_process: *mut Process) -> *mut c_void {
    core::ptr::null_mut()
}

/// `PsGetProcessPriorityClass`: return `process`'s stored priority class
/// (`2` = Normal when null).
///
/// # Safety
/// `process` must be null or point to a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsGetProcessPriorityClass(process: *mut Process) -> u8 {
    if process.is_null() {
        return 2;
    }
    // SAFETY: per the contract.
    unsafe { ((*process).config.lock().priority_class >> 8) as u8 }
}

/// `PsSetProcessPriorityClass`: store `priority_class` on `process`.
///
/// # Safety
/// `process` must be null or point to a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsSetProcessPriorityClass(
    process: *mut Process,
    priority_class: u8,
) {
    if process.is_null() {
        return;
    }
    // SAFETY: per the contract.
    unsafe {
        let mut cfg = (*process).config.lock();
        cfg.priority_class = (cfg.priority_class & 0x00FF) | (u16::from(priority_class) << 8);
    }
}

/// `PsSetProcessPriorityByClass`: apply priority class mode (accepted no-op).
pub(crate) extern "C" fn PsSetProcessPriorityByClass(_process: *mut Process, _mode: u32) {}

/// `PsGetThreadFreezeCount`: return thread freeze count (`0`).
pub(crate) extern "C" fn PsGetThreadFreezeCount(_thread: *mut thread::Thread) -> u32 {
    0
}

/// `PsIsThreadImpersonating`: return nonzero if `thread` has an active
/// impersonation token.
///
/// # Safety
/// `thread` is null or a live `ETHREAD`.
pub(crate) unsafe extern "C" fn PsIsThreadImpersonating(thread: *mut thread::Thread) -> u8 {
    if thread.is_null() {
        return 0;
    }
    // SAFETY: per the contract; `Worn` drops its token ref automatically.
    u8::from(crate::security::impersonate::reference(unsafe { &*thread }).is_some())
}

/// `PsReferenceKernelStack`: pin `thread`'s kernel stack (no-op; NK never swaps stacks).
pub(crate) extern "C" fn PsReferenceKernelStack(_thread: *mut thread::Thread) {}

/// `PsDereferenceKernelStack`: unpin `thread`'s kernel stack (no-op).
pub(crate) extern "C" fn PsDereferenceKernelStack(_thread: *mut thread::Thread) {}

/// `PsChargeProcessWakeCounter`: charge power wake attribution (no-op).
pub(crate) extern "C" fn PsChargeProcessWakeCounter(
    _process: *mut Process,
    _reason: u32,
    _count: u32,
    _owner: *mut c_void,
) -> NTSTATUS {
    STATUS_SUCCESS
}

/// `PsReleaseProcessWakeCounter`: release power wake attribution (no-op).
pub(crate) extern "C" fn PsReleaseProcessWakeCounter(
    _process: *mut Process,
    _reason: u32,
    _owner: *mut c_void,
) {
}

/// `PsSetProcessFaultInformation`: record process fault flags (accepted no-op).
pub(crate) extern "C" fn PsSetProcessFaultInformation(
    _process: *mut Process,
    _flags: *const u32,
) -> NTSTATUS {
    STATUS_SUCCESS
}

/// `PsIsCurrentThreadInServerSilo`: NK runs no server silos; returns `0`.
pub(crate) extern "C" fn PsIsCurrentThreadInServerSilo() -> u8 {
    0
}

/// `PsUpdateComponentPower`: power accounting hint (no-op).
pub(crate) extern "C" fn PsUpdateComponentPower(
    _process: *mut Process,
    _component: u32,
    _delta: u64,
) {
}

/// `PsGetProcessExitStatus`: `EPROCESS.ExitStatus`.
///
/// # Safety
/// `process` is null or a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsGetProcessExitStatus(process: *mut Process) -> NTSTATUS {
    if process.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    unsafe { &*process }.exit_status()
}

/// `PsGetProcessExitProcessCalled`: non-zero once `process` has begun exit.
///
/// # Safety
/// `process` is null or a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsGetProcessExitProcessCalled(process: *mut Process) -> u8 {
    if process.is_null() {
        return 0;
    }
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    u8::from(unsafe { &*process }.is_terminating())
}

/// `PsIsSystemProcess`: non-zero if `process` is the Initial System Process.
pub(crate) extern "C" fn PsIsSystemProcess(process: *mut Process) -> u8 {
    u8::from(process == system())
}

/// `PsIsSystemThread`: non-zero if `thread` is a system thread (no TEB / System process).
///
/// # Safety
/// `thread` is null or a live `ETHREAD`.
pub(crate) unsafe extern "C" fn PsIsSystemThread(thread: *mut thread::Thread) -> u8 {
    if thread.is_null() {
        return 0;
    }
    // SAFETY: per the contract; `Thread` is a `SafeBody`.
    u8::from(thread_teb(unsafe { &*thread }).is_null())
}

/// `PsIsProtectedProcessLight`: NK runs no PPL processes yet (Phase 14).
pub(crate) extern "C" fn PsIsProtectedProcessLight(_process: *mut Process) -> u8 {
    0
}

/// `PsIsProcessBeingDebugged`: NK attaches no user-mode debuggers yet.
pub(crate) extern "C" fn PsIsProcessBeingDebugged(_process: *mut Process) -> u8 {
    0
}

/// `PsGetCurrentProcessWow64Process`: NK runs native 64-bit processes (no WOW64).
pub(crate) extern "C" fn PsGetCurrentProcessWow64Process() -> *mut c_void {
    core::ptr::null_mut()
}

/// `PsGetProcessWow64Process`: NK runs native 64-bit processes (no WOW64).
pub(crate) extern "C" fn PsGetProcessWow64Process(_process: *mut Process) -> *mut c_void {
    core::ptr::null_mut()
}

/// `PsWow64GetProcessMachine`: native machine type (`IMAGE_FILE_MACHINE_AMD64` / `ARM64`).
pub(crate) extern "C" fn PsWow64GetProcessMachine(_process: *mut Process) -> u16 {
    crate::lib::pe::MACHINE_NATIVE
}

/// `PsGetServerSiloServiceSessionId`: services session ID for a silo (0 in host silo).
pub(crate) extern "C" fn PsGetServerSiloServiceSessionId(_silo: *mut c_void) -> u32 {
    0
}

/// `PsGetProcessServerSilo`: server silo of `process` (host silo = null).
pub(crate) extern "C" fn PsGetProcessServerSilo(_process: *mut Process) -> *mut c_void {
    core::ptr::null_mut()
}

/// `PsGetThreadTeb`: read `KTHREAD.Teb` of `thread` (null for system threads).
///
/// # Safety
/// `thread` is null or a live `ETHREAD`.
#[deprecated(note = "NT export shim; interior code must call `process::process::thread_teb`")]
pub(crate) unsafe extern "C" fn PsGetThreadTeb(thread: *mut thread::Thread) -> *mut c_void {
    if thread.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: per the contract; `Thread` is a `SafeBody`.
    thread_teb(unsafe { &*thread })
}

/// `PsGetProcessStartKey`: unique non-zero key identifying a process instance
/// across a boot.
///
/// # Safety
/// `process` is a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsGetProcessStartKey(process: *mut Process) -> u64 {
    if process.is_null() {
        return 0;
    }
    // SAFETY: per the contract.
    let pid = unsafe { &*process }.pid();
    (1u64 << 48) | pid
}

/// `PsGetProcessJob`: the job object associated with `process`
/// (`EPROCESS.Job`), or null if none.
///
/// # Safety
/// `process` is a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsGetProcessJob(process: *mut Process) -> *mut c_void {
    if process.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    unsafe { &*process }.job_slot().load(Ordering::Acquire)
}

/// [`PsGetThreadProcess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psgetthreadprocess):
/// the process a thread belongs to (`KTHREAD.Process`), without a
/// reference, as on Windows.
///
/// # Safety
/// `thread` is a thread object.
#[deprecated(note = "NT export shim; interior code must call `process::thread_process`")]
pub(crate) unsafe extern "C" fn PsGetThreadProcess(thread: *mut thread::Thread) -> *mut Process {
    // SAFETY: per the contract; `Thread` is a `SafeBody`.
    thread_process(unsafe { &*thread })
}

/// [`IoThreadToProcess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iothreadtoprocess):
/// alias of [`PsGetThreadProcess`].
///
/// # Safety
/// `thread` is a live thread object.
pub(crate) unsafe extern "C" fn IoThreadToProcess(thread: *mut thread::Thread) -> *mut Process {
    // SAFETY: per the contract; `Thread` is a `SafeBody`.
    thread_process(unsafe { &*thread })
}

/// [`PsReferencePrimaryToken`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psreferenceprimarytoken):
/// the process's primary token, with a reference the caller gives up
/// through [`PsDereferencePrimaryToken`]. The token is read out of the
/// process's fast reference (`EPROCESS.Token`), whose count bits are
/// not part of the pointer; every reference is taken on the token
/// itself.
///
/// # Safety
/// `process` is a process object.
pub(crate) unsafe extern "C" fn PsReferencePrimaryToken(
    process: *mut Process,
) -> *mut crate::security::token::TokenBody {
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    unsafe { &*process }
        .primary_token()
        .map_or(core::ptr::null_mut(), object::ObRef::into_typed_raw)
}

/// [`PsDereferencePrimaryToken`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psdereferenceprimarytoken):
/// give up a reference [`PsReferencePrimaryToken`] took. The kit's
/// headers turn the name into `ObDereferenceObject`; Microsoft's own
/// drivers import this one.
///
/// # Safety
/// `token` came from [`PsReferencePrimaryToken`] and the caller owns
/// that reference.
pub(crate) unsafe extern "C" fn PsDereferencePrimaryToken(
    token: *mut crate::security::token::TokenBody,
) {
    // SAFETY: per the contract, adopts and drops the primary token reference.
    drop(unsafe { object::ObRef::adopt_typed(token) });
}

/// [`PsGetCurrentThreadTeb`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetcurrentthreadteb):
/// the user-mode `TEB` pointer of the calling thread (`KTHREAD.Teb`), or null
/// for a system thread.
pub(crate) extern "C" fn PsGetCurrentThreadTeb() -> *mut c_void {
    thread::with_running_thread(|t| {
        // SAFETY: `t` is the running thread.
        unsafe {
            thread::object_field!(
                core::ptr::from_ref(t).cast_mut(),
                thread_layout::TEB,
                *mut c_void
            )
            .read()
        }
    })
    .unwrap_or(core::ptr::null_mut())
}

/// [`PsGetProcessCreateTimeQuadPart`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetprocesscreatetimequadpart):
/// creation time of `process` (`EPROCESS.CreateTime`).
///
/// # Safety
/// `process` is a live `EPROCESS`.
pub(crate) unsafe extern "C" fn PsGetProcessCreateTimeQuadPart(process: *mut Process) -> i64 {
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    unsafe { &*process }.create_time()
}

/// [`PsGetProcessExitTime`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psgetprocessexittime):
/// exit time of the current process (`EPROCESS.ExitTime`), or 0 while alive.
pub(crate) extern "C" fn PsGetProcessExitTime() -> i64 {
    CurrentProcess::get().map_or(0, |cp| cp.with(Process::exit_time))
}

/// `PsQueryProcessCommandLine`: write `process`'s command line as a
/// `UNICODE_STRING` followed by its UTF-16 buffer into `command_line`.
///
/// # Safety
/// `process` is a live `EPROCESS`; `command_line` is null or writable for
/// `buffer_length` bytes; `return_length` is null or writable.
pub(crate) unsafe extern "C" fn PsQueryProcessCommandLine(
    process: *mut Process,
    command_line: *mut nk_ntabi::io::UNICODE_STRING,
    buffer_length: u32,
    _flags: u8,
    return_length: *mut u32,
) -> NTSTATUS {
    if process.is_null() {
        return nk_ntabi::status::STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    let units: alloc::vec::Vec<u16> = unsafe { &*process }
        .user_state()
        .map(|s| s.cmd_line.clone())
        .unwrap_or_default();
    let char_len = units.iter().position(|&c| c == 0).unwrap_or(units.len());
    let byte_len = char_len * 2;
    let hdr = size_of::<nk_ntabi::io::UNICODE_STRING>();
    let Ok(byte_len_u16) = u16::try_from(byte_len) else {
        return nk_ntabi::status::STATUS_NAME_TOO_LONG;
    };
    let Ok(max_len_u16) = u16::try_from(byte_len + 2) else {
        return nk_ntabi::status::STATUS_NAME_TOO_LONG;
    };
    let Ok(needed) = u32::try_from(hdr + byte_len + 2) else {
        return nk_ntabi::status::STATUS_NAME_TOO_LONG;
    };
    if !return_length.is_null() {
        // SAFETY: per the contract.
        unsafe { return_length.write_unaligned(needed) };
    }
    if command_line.is_null() || buffer_length < needed {
        return nk_ntabi::status::STATUS_BUFFER_TOO_SMALL;
    }
    let buf = command_line.cast::<u8>().wrapping_add(hdr).cast::<u16>();
    if char_len > 0 {
        // SAFETY: `command_line` has at least `needed = hdr + char_len*2 + 2` writable bytes.
        unsafe { buf.copy_from_nonoverlapping(units.as_ptr(), char_len) };
    }
    let nul_slot = buf.wrapping_add(char_len);
    // SAFETY: `nul_slot` is the NUL terminator within the `needed`-byte caller buffer.
    unsafe { nul_slot.write(0) };
    // SAFETY: `command_line` has at least `hdr` writable bytes for the header.
    unsafe {
        command_line.write_unaligned(nk_ntabi::io::UNICODE_STRING {
            Length: byte_len_u16,
            MaximumLength: max_len_u16,
            Buffer: buf,
        });
    }
    STATUS_SUCCESS
}

/// [`PsIsThreadTerminating`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psisthreadterminating):
/// whether `thread` is terminated or terminating.
///
/// # Safety
/// `thread` is a live `ETHREAD`.
pub(crate) unsafe extern "C" fn PsIsThreadTerminating(thread: *mut thread::Thread) -> u8 {
    let state_slot = thread.cast::<u8>().wrapping_add(thread_layout::STATE);
    // SAFETY: caller guarantees `thread` is a live `ETHREAD`; `STATE` is a 1-byte field.
    let state = unsafe { state_slot.read() };
    let flags_slot = thread
        .cast::<u8>()
        .wrapping_add(thread_layout::CROSS_THREAD_FLAGS)
        .cast::<u32>();
    // SAFETY: caller guarantees `thread` is a live `ETHREAD`; `CROSS_THREAD_FLAGS` is 4-byte aligned.
    let flags = unsafe { flags_slot.read() };
    u8::from(state == thread_layout::state::TERMINATED || (flags & 1) != 0)
}

/// `PsIsProtectedProcess`: NK does not run PPL/Protected Processes.
pub(crate) extern "C" fn PsIsProtectedProcess(_process: *mut Process) -> u8 {
    0
}

/// [`PsIsDiskCountersEnabled`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psisdiskcountersenabled):
/// whether file systems are to count each process's disk I/O. Windows
/// turns the counters off only for the registry value
/// `Session Manager\kernel\DisableDiskCounters`, which NK does not
/// read: the counters are on, as on Windows without the value.
pub(crate) extern "C" fn PsIsDiskCountersEnabled() -> u8 {
    1
}

/// [`PsUpdateDiskCounters`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-psupdatediskcounters):
/// add a file system's disk I/O to the process's counters, where it has
/// them (`EPROCESS.DiskCounters`); a process without counters is left
/// alone, as on Windows.
///
/// # Safety
/// `process` is a process object.
pub(crate) unsafe extern "C" fn PsUpdateDiskCounters(
    process: *mut Process,
    bytes_read: u64,
    bytes_written: u64,
    reads: u32,
    writes: u32,
    flushes: u32,
) {
    use core::sync::atomic::{AtomicU64, Ordering};
    // SAFETY: caller guarantees `process` is a live `Process` (`SafeBody`).
    let counters = unsafe { &*process }.disk_counters().cast::<AtomicU64>();
    if counters.is_null() {
        return;
    }
    for (at, value) in [
        bytes_read,
        bytes_written,
        u64::from(reads),
        u64::from(writes),
        u64::from(flushes),
    ]
    .into_iter()
    .enumerate()
    {
        if value != 0 {
            let slot = counters.wrapping_add(at);
            // SAFETY: non-null `EPROCESS.DiskCounters` points to five 64-bit
            // atomic words owned by the kernel.
            unsafe { &*slot }.fetch_add(value, Ordering::Relaxed);
        }
    }
}
