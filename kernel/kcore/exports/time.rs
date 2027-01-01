//! WDK driver DDI exports extracted from `kernel/kcore/time.rs`.

#![allow(non_snake_case)]

use super::super::time::*;
use crate::lib::kcore::{TIME_INCREMENT, counter_to_time};
use crate::{arch, memory};
use nk_ntabi::seh::x64::{XSTATE_CONTEXT, XSTATE_SAVE};
use nk_ntabi::status::{
    NTSTATUS, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER, STATUS_NOT_SUPPORTED,
    STATUS_SUCCESS,
};

/// [`ExQueryTimerResolution`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exquerytimerresolution):
/// the longest and shortest clock tick the system can run with, and the active
/// resolution, in 100 ns units.
///
/// # Safety
/// The three pointers are writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn ExQueryTimerResolution(
    maximum_time: *mut u32,
    minimum_time: *mut u32,
    current_time: *mut u32,
) {
    let (max_t, min_t, cur_t) = query_timer_resolution();
    for (dst, val) in [
        (maximum_time, max_t),
        (minimum_time, min_t),
        (current_time, cur_t),
    ] {
        // SAFETY: per caller contract each output pointer is writable.
        unsafe { dst.write_unaligned(val) };
    }
}

/// [`ExSetTimerResolution`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exsettimerresolution):
/// apply (`set_resolution != 0`) or release (`set_resolution == 0`) a timer
/// resolution request (clamped to `0.5 ms..=15.625 ms`) and return the active
/// resolution in 100 ns units.
#[allow(non_snake_case)]
pub(crate) extern "C" fn ExSetTimerResolution(desired_time: u32, set_resolution: u8) -> u32 {
    set_kernel_timer_resolution(desired_time, set_resolution != 0)
}

/// `ExGetCurrentProcessorCounts` (exported, undocumented): report idle ticks,
/// kernel+user ticks, and processor index for the current CPU.
///
/// # Safety
/// Non-null pointers are writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn ExGetCurrentProcessorCounts(
    idle_count: *mut u32,
    kernel_and_user_count: *mut u32,
    index: *mut u32,
) {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "ExGetCurrentProcessorCounts reports a wrapping 32-bit tick counter"
    )]
    let ticks = (interrupt_time() / TIME_INCREMENT) as u32;
    let cpu = super::super::pcr::current_processor();
    if !idle_count.is_null() {
        // SAFETY: caller guarantees non-null `idle_count` is writable.
        unsafe { idle_count.write_unaligned(ticks / 2) };
    }
    if !kernel_and_user_count.is_null() {
        // SAFETY: caller guarantees non-null `kernel_and_user_count` is writable.
        unsafe { kernel_and_user_count.write_unaligned(ticks - ticks / 2) };
    }
    if !index.is_null() {
        // SAFETY: caller guarantees non-null `index` is writable.
        unsafe { index.write_unaligned(cpu) };
    }
}

/// `ExGetCurrentProcessorCpuUsage` (exported, undocumented): report the
/// current CPU's approximate utilization percentage (0..=100).
///
/// # Safety
/// `cpu_usage` is null or writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn ExGetCurrentProcessorCpuUsage(cpu_usage: *mut u32) {
    if !cpu_usage.is_null() {
        // SAFETY: per the contract.
        unsafe { cpu_usage.write_unaligned(0) };
    }
}

/// [`KeQueryUnbiasedInterruptTime`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kequeryunbiasedinterrupttime):
/// the time the system has been running and awake. NK never sleeps, so
/// that is the interrupt time.
#[allow(non_snake_case)]
pub(crate) extern "C" fn KeQueryUnbiasedInterruptTime() -> u64 {
    interrupt_time()
}

/// [`KeQueryInterruptTimePrecise`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kequeryinterrupttimeprecise):
/// the interrupt time as of now, not of the last clock tick, and the
/// performance counter it was worked out from.
///
/// # Safety
/// `qpc_time_stamp` is writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn KeQueryInterruptTimePrecise(qpc_time_stamp: *mut u64) -> u64 {
    let count = arch::counter().wrapping_sub(CLOCK.try_get().map_or(0, |c| c.epoch));
    // SAFETY: per the contract.
    unsafe { qpc_time_stamp.write_unaligned(count) };
    counter_to_time(count, frequency())
}

/// [`KeQuerySystemTimePrecise`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kequerysystemtimeprecise):
/// write the current UTC system time (100 ns intervals since 1601-01-01)
/// with counter precision into `current_time`.
///
/// # Safety
/// `current_time` is writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn KeQuerySystemTimePrecise(current_time: *mut i64) {
    // SAFETY: per the contract.
    unsafe { current_time.write_unaligned(system_time() as i64) };
}

/// [`KeQueryPerformanceCounter`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kequeryperformancecounter).
///
/// # Safety
/// `performance_frequency` is null or points to an `i64` to fill in.
#[deprecated(
    note = "NT export shim; interior code must call `kcore::time::read_performance_counter`"
)]
pub(crate) unsafe extern "C" fn KeQueryPerformanceCounter(performance_frequency: *mut i64) -> i64 {
    let (value, freq) = read_performance_counter();
    if !performance_frequency.is_null() {
        // SAFETY: per the contract.
        unsafe { performance_frequency.write_unaligned(freq) };
    }
    value
}

/// [`KeStallExecutionProcessor`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kestallexecutionprocessor).
pub(crate) extern "C" fn KeStallExecutionProcessor(micro_seconds: u32) {
    stall(u64::from(micro_seconds));
}

/// [`RtlGetEnabledExtendedFeatures`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlgetenabledextendedfeatures):
/// the components of `mask` the shared data page says are enabled, user
/// and supervisor, as Windows' routine reads them there.
#[allow(non_snake_case)]
pub(crate) extern "C" fn RtlGetEnabledExtendedFeatures(mask: u64) -> u64 {
    super::super::kuser::KuserShared::enabled_extended_features(mask)
}

/// [`KeSaveExtendedProcessorState`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kesaveextendedprocessorstate):
/// save the calling thread's extended processor state (x87, SSE, AVX) into a
/// buffer referenced by `xstate_save` so a driver may safely use vector units.
///
/// # Safety
/// `xstate_save` points to a writable caller-owned `XSTATE_SAVE` record that
/// remains valid until [`KeRestoreExtendedProcessorState`] is called on it.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn KeSaveExtendedProcessorState(
    mask: u64,
    xstate_save: *mut XSTATE_SAVE,
) -> NTSTATUS {
    if mask == 0 || xstate_save.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let enabled = arch::xstate_enabled_mask();
    if (mask & !enabled) != 0 {
        return STATUS_NOT_SUPPORTED;
    }
    let area_size = arch::xstate_area_size();
    let area = if area_size > 0 {
        let Ok(area) =
            memory::pool::PoolBox::try_new(u32::from_le_bytes(*b"XSta"), arch::XSaveArea::zeroed())
        else {
            return STATUS_INSUFFICIENT_RESOURCES;
        };
        Some(area)
    } else {
        None
    };
    let cur_thread = super::super::thread::current().cast();
    let level = super::super::irql::current() as i8;
    // Save extended state and link `xstate_save` onto the current thread's
    // active `XSTATE_SAVE` stack with interrupts off so no special kernel APC
    // can observe half-linked state between `XSAVE` and list publication.
    {
        let _irq = arch::InterruptsOff::new();
        let ptr = match area {
            Some(mut area) => {
                area.save_mask(mask);
                area.into_raw()
            }
            None => core::ptr::null_mut(),
        };
        let prev = super::super::thread::xstate_save_head();
        // SAFETY: per the contract, `xstate_save` is a valid writable `XSTATE_SAVE`.
        unsafe {
            xstate_save.write(XSTATE_SAVE {
                Prev: prev,
                Thread: cur_thread,
                Level: level,
                _pad: [0; 7],
                XStateContext: XSTATE_CONTEXT {
                    Mask: mask,
                    Length: u32::try_from(area_size).unwrap_or(u32::MAX),
                    Reserved1: 0,
                    Area: ptr.cast(),
                    Buffer: ptr.cast(),
                },
            });
        }
        let _ = super::super::thread::replace_xstate_save_head(xstate_save);
    }
    STATUS_SUCCESS
}

/// [`KeRestoreExtendedProcessorState`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kerestoreextendedprocessorstate):
/// restore the extended processor state saved by [`KeSaveExtendedProcessorState`]
/// and release its save buffer.
///
/// # Safety
/// `xstate_save` was filled in by a matching successful call to
/// [`KeSaveExtendedProcessorState`] and has not yet been restored.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn KeRestoreExtendedProcessorState(xstate_save: *mut XSTATE_SAVE) {
    if xstate_save.is_null() {
        return;
    }
    let ctx_off = core::mem::offset_of!(XSTATE_SAVE, XStateContext);
    let prev_slot = xstate_save
        .wrapping_byte_add(core::mem::offset_of!(XSTATE_SAVE, Prev))
        .cast::<*mut XSTATE_SAVE>();
    let buffer_slot = xstate_save
        .wrapping_byte_add(ctx_off + core::mem::offset_of!(XSTATE_CONTEXT, Buffer))
        .cast::<*mut core::ffi::c_void>();
    let mask_slot = xstate_save
        .wrapping_byte_add(ctx_off + core::mem::offset_of!(XSTATE_CONTEXT, Mask))
        .cast::<u64>();
    let area_slot = xstate_save
        .wrapping_byte_add(ctx_off + core::mem::offset_of!(XSTATE_CONTEXT, Area))
        .cast::<*mut core::ffi::c_void>();
    // Unlink `xstate_save` and restore hardware state atomically with
    // interrupts off, then free the pool buffer after re-enabling interrupts.
    let raw = {
        let _irq = arch::InterruptsOff::new();
        // SAFETY: `xstate_save` was filled by a matching `KeSaveExtendedProcessorState`.
        let next_prev = unsafe { prev_slot.read() };
        let head = super::super::thread::xstate_save_head();
        if head == xstate_save {
            let _ = super::super::thread::replace_xstate_save_head(next_prev);
        } else {
            let mut cur = head;
            for _ in 0..64 {
                if cur.is_null() {
                    break;
                }
                let cur_prev_slot = cur
                    .wrapping_byte_add(core::mem::offset_of!(XSTATE_SAVE, Prev))
                    .cast::<*mut XSTATE_SAVE>();
                // SAFETY: `cur` is a live `XSTATE_SAVE` node on this thread's active chain.
                let cur_prev = unsafe { cur_prev_slot.read() };
                if cur_prev == xstate_save {
                    // SAFETY: unlinking `xstate_save` from its predecessor's `Prev` field.
                    unsafe { cur_prev_slot.write(next_prev) };
                    break;
                }
                cur = cur_prev;
            }
        }
        // SAFETY: `xstate_save` was filled by a matching `KeSaveExtendedProcessorState`.
        let raw = unsafe { buffer_slot.read() }.cast::<arch::XSaveArea>();
        // SAFETY: `xstate_save` was filled by a matching `KeSaveExtendedProcessorState`.
        let mask = unsafe { mask_slot.read() };
        // SAFETY: `xstate_save` is caller-owned writable storage; clear pointers before freeing.
        unsafe { prev_slot.write(core::ptr::null_mut()) };
        // SAFETY: `xstate_save` is caller-owned writable storage; clear pointers before freeing.
        unsafe { area_slot.write(core::ptr::null_mut()) };
        // SAFETY: `xstate_save` is caller-owned writable storage; clear pointers before freeing.
        unsafe { buffer_slot.write(core::ptr::null_mut()) };
        if !raw.is_null() {
            // SAFETY: `raw` is a live `XSaveArea` owned by `xstate_save` until freed below.
            unsafe { (*raw).restore_mask(mask) };
        }
        raw
    };
    if !raw.is_null() {
        // SAFETY: `raw` was produced by `PoolBox::into_raw` in `KeSaveExtendedProcessorState`.
        drop(unsafe { memory::pool::PoolBox::from_raw(raw) });
    }
}
