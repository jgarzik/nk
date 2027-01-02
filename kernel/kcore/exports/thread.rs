//! WDK driver DDI exports extracted from `kernel/kcore/thread.rs`.

#![allow(non_snake_case)]

use super::super::thread::*;
use crate::arch;
use core::sync::atomic::Ordering;
use nk_ntabi::interrupt::GROUP_AFFINITY;
use nk_ntabi::thread as layout;

/// [`KeGetCurrentThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kegetcurrentthread):
/// return the running thread's `KTHREAD` pointer (valid at any IRQL).
#[allow(non_snake_case)]
#[deprecated(note = "NT export shim; interior code must use `kcore::thread::CurrentThread`")]
pub(crate) extern "C" fn KeGetCurrentThread() -> *mut Thread {
    current()
}

/// [`KeExpandKernelStackAndCallout`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-keexpandkernelstackandcallout):
/// invoke `callout(parameter)` with at least `size` bytes of kernel stack, at
/// `IRQL <= APC_LEVEL`: `kcore::expand` for a caller that may wait.
///
/// # Safety
/// `callout` is a valid `EXPAND_STACK_CALLOUT` function pointer.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn KeExpandKernelStackAndCallout(
    callout: Option<unsafe extern "C" fn(*mut core::ffi::c_void)>,
    parameter: *mut core::ffi::c_void,
    size: usize,
) -> nk_ntabi::status::NTSTATUS {
    let Some(func) = callout else {
        return nk_ntabi::status::STATUS_INVALID_PARAMETER_1;
    };
    // SAFETY: per the contract.
    unsafe {
        super::super::expand::expand_and_callout_ex(func, parameter, size, 1, core::ptr::null_mut())
    }
}

/// [`KeSetKernelStackSwapEnable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-kesetkernelstackswapenable):
/// NK never pages out kernel stacks (`_enable` is ignored); always reports
/// previous state `1` (`TRUE`).
#[allow(non_snake_case)]
pub(crate) extern "C" fn KeSetKernelStackSwapEnable(_enable: u8) -> u8 {
    1
}

/// [`KeSetSystemAffinityThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kesetsystemaffinitythread):
/// restrict the calling thread to the processors in group 0 named by `affinity`.
#[allow(non_snake_case)]
pub(crate) extern "C" fn KeSetSystemAffinityThread(affinity: usize) {
    let _ = set_system_group_affinity(GROUP_AFFINITY {
        Mask: affinity,
        Group: 0,
        Reserved: [0; 3],
    });
}

/// [`KeRevertToUserAffinityThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kereverttouseraffinitythread):
/// restore the calling thread's user affinity after `KeSetSystemAffinityThread`.
#[allow(non_snake_case)]
pub(crate) extern "C" fn KeRevertToUserAffinityThread() {
    let _ = revert_to_user_group_affinity(GROUP_AFFINITY {
        Mask: 0,
        Group: 0,
        Reserved: [0; 3],
    });
}

/// [`KeSetSystemGroupAffinityThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kesetsystemgroupaffinitythread):
/// have the calling thread run on the processors of `affinity` only,
/// and say what system affinity it had before: none, a mask of zero,
/// if it was running with its own.
///
/// Per WDK `KeSetSystemGroupAffinityThread` documentation: the caller's mask
/// is cut down to the running processors; an affinity that names none, an
/// out-of-range group, or has a reserved field set changes no affinity, but
/// the thread still
/// counts as in system affinity afterwards.
///
/// # Safety
/// `affinity` is readable and writable; `previous` is null or
/// writable.
#[allow(non_snake_case)]
#[deprecated(
    note = "NT export shim; interior code must call `kcore::thread::set_system_group_affinity`"
)]
pub(crate) unsafe extern "C" fn KeSetSystemGroupAffinityThread(
    affinity: *mut GROUP_AFFINITY,
    previous: *mut GROUP_AFFINITY,
) {
    // SAFETY: per the contract.
    let given = unsafe { affinity.read_unaligned() };
    let (new, before) = set_system_group_affinity(given);
    if let Some(mask) = new {
        let mask_slot = affinity
            .wrapping_byte_add(core::mem::offset_of!(GROUP_AFFINITY, Mask))
            .cast::<usize>();
        // SAFETY: caller guarantees `affinity` is writable.
        unsafe { mask_slot.write_unaligned(crate::rt::usize_from_u64(mask)) };
    }
    if !previous.is_null() {
        // SAFETY: per the contract.
        unsafe { previous.write_unaligned(before) };
    }
}

/// [`KeRevertToUserGroupAffinityThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kereverttousergroupaffinitythread):
/// put the calling thread's affinity back to what
/// `KeSetSystemGroupAffinityThread` said it was before: its own, for a
/// mask of zero, or that system affinity (`sched::revert_affinity`).
///
/// # Safety
/// `previous` is readable and writable.
#[allow(non_snake_case)]
#[deprecated(
    note = "NT export shim; interior code must call `kcore::thread::revert_to_user_group_affinity`"
)]
pub(crate) unsafe extern "C" fn KeRevertToUserGroupAffinityThread(previous: *mut GROUP_AFFINITY) {
    // SAFETY: per the contract.
    let given = unsafe { previous.read_unaligned() };
    if let Some(mask) = revert_to_user_group_affinity(given) {
        let mask_slot = previous
            .wrapping_byte_add(core::mem::offset_of!(GROUP_AFFINITY, Mask))
            .cast::<usize>();
        // SAFETY: caller guarantees `previous` is writable; cut mask down to online CPUs.
        unsafe { mask_slot.write_unaligned(crate::rt::usize_from_u64(mask)) };
    }
}

/// [`KeQueryRuntimeThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kequeryruntimethread):
/// return kernel-mode execution time in clock ticks for `thread` and write its
/// user-mode execution time in clock ticks to `*user_time` (when non-null).
///
/// # Safety
/// `thread` is a live thread; `user_time` is null or writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn KeQueryRuntimeThread(
    thread: *mut Thread,
    user_time: *mut u32,
) -> u32 {
    if thread.is_null() {
        if !user_time.is_null() {
            // SAFETY: per the contract.
            unsafe { user_time.write_unaligned(0) };
        }
        return 0;
    }
    // SAFETY: caller guarantees `thread` is a live `Thread`.
    let t = unsafe { &*thread };
    let kt = crate::lib::kcore::ticks_in(t.kernel_time().cast_unsigned());
    let ut = crate::lib::kcore::ticks_in(t.user_time().cast_unsigned());
    if !user_time.is_null() {
        // SAFETY: per the contract.
        unsafe { user_time.write_unaligned(u32::try_from(ut).unwrap_or(u32::MAX)) };
    }
    u32::try_from(kt).unwrap_or(u32::MAX)
}

/// [`KeSetPriorityThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kesetprioritythread):
/// give a thread another priority; returns the old one. A thread that
/// is lowered below a ready thread gives way, and one raised above a
/// running thread takes its processor. The thread's base priority is
/// not changed. What is asked for is adjusted as Windows adjusts it
/// (`crate::lib::kcore::sched::priority_to_set`).
///
/// # Safety
/// `thread` is a thread object.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn KeSetPriorityThread(thread: *mut Thread, new: i32) -> i32 {
    if !(0..32).contains(&new) {
        crate::debug::bugcheck(format_args!("KeSetPriorityThread: {new} is not a priority"));
    }
    let new_priority = u8::try_from(new).unwrap_or(0);
    // SAFETY: caller guarantees `thread` is a live `Thread`.
    i32::from(unsafe { &*thread }.set_priority(new_priority))
}

/// `KeQueryPriorityThread`: return the current scheduling priority of `thread`
/// (imported by `dxgmms1.sys` and `dxgmms2.sys`).
///
/// # Safety
/// `thread` is a live `KTHREAD`/`ETHREAD`.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn KeQueryPriorityThread(thread: *mut Thread) -> i32 {
    if thread.is_null() {
        return 8;
    }
    // SAFETY: caller guarantees `thread` is a live `Thread`.
    i32::from(unsafe { &*thread }.priority() as i8)
}

/// `KeSetActualBasePriorityThread`: set a thread's base and current priority,
/// returning the previous base priority.
///
/// # Safety
/// `thread` is a live thread object.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn KeSetActualBasePriorityThread(
    thread: *mut Thread,
    new: i32,
) -> i32 {
    let clamped = u8::try_from(new.clamp(1, 31)).unwrap_or(1);
    // SAFETY: caller guarantees `thread` is a live `Thread`.
    let th = unsafe { &*thread };
    let _lock = th.lock_object();
    let old_base = i32::from(th.base_priority());
    let old_cur = th.priority();
    th.atomic_u8(layout::field::BASE_PRIORITY)
        .store(clamped, Ordering::Relaxed);
    th.atomic_u8(layout::field::PRIORITY_DECREMENT)
        .store(0, Ordering::Release);
    if clamped != old_cur {
        // SAFETY: `thread` is live and its `ObjectLock` is held above.
        unsafe { apply_priority(thread, old_cur, clamped) };
    }
    old_base
}

/// [`KeSetBasePriorityThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-kesetbaseprioritythread):
/// set a thread's base priority relative to its process's base priority and
/// return the previous increment (`msquic.sys`).
///
/// # Safety
/// `thread` is a live thread object.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn KeSetBasePriorityThread(
    thread: *mut Thread,
    increment: i32,
) -> i32 {
    // SAFETY: caller guarantees `thread` is a live `Thread`.
    unsafe { &*thread }.set_base_priority(increment)
}

/// [`KeSetIdealProcessorThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-kesetidealprocessorthread):
/// set a thread's preferred processor number and return the previous one.
///
/// # Safety
/// `thread` is a live thread object.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn KeSetIdealProcessorThread(
    thread: *mut Thread,
    processor: i8,
) -> i8 {
    // SAFETY: caller guarantees `thread` is a live `Thread`.
    let thread_ref = unsafe { &*thread };
    let topo = super::super::smp::topology();
    let ga = thread_ref.affinity();
    let allowed = topo.expand_group_affinity(ga);
    let target = u8::try_from(processor)
        .ok()
        .filter(|&num| num < 64 && (ga.mask & (1u64 << num)) != 0)
        .map(|num| topo.index_from_number(ga.group, num, 0))
        .filter(|&idx| {
            idx != crate::lib::kcore::topology::INVALID_INDEX
                && super::super::smp::is_online(idx as usize)
        })
        .unwrap_or_else(|| u32::try_from(allowed.first().unwrap_or(0)).unwrap_or(0));
    let prev_flat = thread_ref.set_ideal_processor(target);
    let prev_in_group = topo.number_from_index(prev_flat).map_or(0, |(_, n)| n);
    i8::try_from(prev_in_group).unwrap_or(i8::MAX)
}

/// [`KeQueryTotalCycleTimeThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kequerytotalcycletimethread):
/// return accumulated CPU cycles for `thread` and optionally write the
/// current timestamp counter to `*cycle_time_stamp`.
///
/// # Safety
/// `thread` is a live thread object; `cycle_time_stamp` is null or writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn KeQueryTotalCycleTimeThread(
    thread: *mut Thread,
    cycle_time_stamp: *mut u64,
) -> u64 {
    let now = arch::counter();
    if !cycle_time_stamp.is_null() {
        // SAFETY: per the contract.
        unsafe { cycle_time_stamp.write_unaligned(now) };
    }
    if thread.is_null() {
        return 0;
    }
    // SAFETY: per the contract, `thread` is a live `Thread` object.
    unsafe { (&*thread).cycle_time_now(now) }
}
