//! WDK driver DDI exports extracted from `kernel/executive/timer.rs`.

#![allow(non_snake_case)]

use super::super::timer::*;
use crate::kcore::{irql, timer};
use core::ffi::c_void;
use core::sync::atomic::Ordering;
use nk_ntabi::ex::EXT_DELETE_PARAMETERS;

/// [`ExAllocateTimer`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatetimer):
/// a new timer, not set. Null if there is no memory or the attributes
/// have a bit Windows does not define. High resolution and no-wake
/// together stop the system, as Microsoft documents.
///
/// Partial: a high-resolution timer expires on the clock tick like any
/// other.
///
/// # Safety
/// `callback`, if any, may be called with the timer and `context` at
/// `DISPATCH_LEVEL` until the timer is deleted.
#[deprecated(note = "NT export shim; interior code must call `allocate_timer`")]
pub(crate) unsafe extern "C" fn ExAllocateTimer(
    callback: Option<ExtCallback>,
    context: *mut c_void,
    attributes: u32,
) -> *mut ExTimer {
    // SAFETY: per the contract.
    unsafe { allocate_timer(callback, context, attributes) }
}

/// `ExAllocateTimerInternal2` (exported by number alone, 4, which
/// `acpi.sys` imports): `ExAllocateTimer` with one more argument, the
/// parameters of an idle-resilient timer, which the attribute
/// `IDLE_RESILIENT` announces. As in Windows' routine, the attribute
/// without parameters or parameters without the attribute stop the
/// system; `ExAllocateTimer` is this routine without either.
///
/// Partial: idle resilience is about processors in deep idle states,
/// which NK never enters, so the parameters are not read and the timer
/// is an ordinary one of the other attributes.
///
/// # Safety
/// As [`ExAllocateTimer`].
pub(crate) unsafe extern "C" fn ExAllocateTimerInternal2(
    callback: Option<ExtCallback>,
    context: *mut c_void,
    parameters: *const c_void,
    attributes: u32,
) -> *mut ExTimer {
    if (attributes & IDLE_RESILIENT != 0) != !parameters.is_null() {
        crate::debug::bugcheck(format_args!(
            "ExAllocateTimerInternal2: the idle-resilient attribute and its parameters do not \
             go together (attributes {attributes:#x}, parameters {parameters:p})"
        ));
    }
    // SAFETY: the caller's.
    unsafe { allocate_timer(callback, context, attributes & !IDLE_RESILIENT) }
}

/// [`ExSetTimer`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exsettimer):
/// set the timer to expire at `due_time` (negative: that long from now,
/// in 100 ns units; otherwise a system time) and, with a `period`, every
/// so often after. Returns whether it was set already. A period outside
/// what Microsoft documents, and a high-resolution timer set for a
/// system time, stop the system. A timer being deleted is left alone.
///
/// Partial: the period is rounded up to a whole millisecond, and the
/// tolerance in `parameters` is not used (the timer is never late on
/// purpose).
///
/// # Safety
/// `timer` came from `ExAllocateTimer` and has not been deleted with
/// waiting.
pub(crate) unsafe extern "C" fn ExSetTimer(
    timer: *mut ExTimer,
    due_time: i64,
    period: i64,
    _parameters: *mut c_void,
) -> u8 {
    let Ok(period_ms) = crate::lib::executive::timer::period_ms(period) else {
        crate::debug::bugcheck(format_args!(
            "ExSetTimer: a period of {period} is negative or more than MAXLONG"
        ));
    };
    // SAFETY: caller guarantees `timer` is a live `ExTimer`; `kind` is immutable after init.
    let kind = unsafe { (*timer).kind };
    if !crate::lib::executive::timer::due_time_allowed(kind, due_time) {
        crate::debug::bugcheck(format_args!(
            "ExSetTimer: a high-resolution timer set for a system time ({due_time:#x})"
        ));
    }
    // SAFETY: caller guarantees `timer` is a live `ExTimer`.
    if unsafe { (*timer).state.load(Ordering::Acquire) } != LIVE {
        return 0;
    }
    // SAFETY: caller guarantees `timer` is a live `ExTimer` containing an initialized `dpc`.
    let kdpc = unsafe { (*timer).dpc.as_ptr() };
    // SAFETY: `timer` begins with an initialized `KTIMER` and `kdpc` is its initialized `KDPC`.
    u8::from(unsafe { timer::set(timer.cast(), due_time, period_ms, kdpc) })
}

/// [`ExCancelTimer`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-excanceltimer):
/// returns whether the timer was set. A callback already on its way
/// still runs. `parameters` is reserved.
///
/// # Safety
/// As `ExSetTimer`.
pub(crate) unsafe extern "C" fn ExCancelTimer(timer: *mut ExTimer, _parameters: *mut c_void) -> u8 {
    // SAFETY: per the contract.
    u8::from(unsafe { timer::cancel(timer.cast()) })
}

/// [`ExDeleteTimer`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exdeletetimer):
/// see "Deleting" at the top. Returns whether `cancel` was asked and the
/// timer was set. With `wait` it returns when the timer is gone, and is
/// for below `DISPATCH_LEVEL`; `wait` without `cancel` stops the system,
/// as Microsoft documents.
///
/// # Safety
/// `timer` came from `ExAllocateTimer` and is deleted once; the caller
/// does not use it afterwards. `parameters` is null or points to
/// initialised `EXT_DELETE_PARAMETERS`.
pub(crate) unsafe extern "C" fn ExDeleteTimer(
    timer: *mut ExTimer,
    cancel: u8,
    wait: u8,
    parameters: *mut EXT_DELETE_PARAMETERS,
) -> u8 {
    if wait != 0 && cancel == 0 {
        crate::debug::bugcheck(format_args!(
            "ExDeleteTimer: asked to wait for a timer it was not asked to cancel"
        ));
    }
    if !parameters.is_null() {
        // SAFETY: caller guarantees non-null `parameters` points to initialized `EXT_DELETE_PARAMETERS`.
        let cb = unsafe { (*parameters).DeleteCallback };
        // SAFETY: `ExDeleteTimer` is called once; no retirement reader accesses `delete_callback` yet.
        unsafe { (*timer).delete_callback = cb };
        // SAFETY: caller guarantees non-null `parameters` points to initialized `EXT_DELETE_PARAMETERS`.
        let ctx = unsafe { (*parameters).DeleteContext };
        // SAFETY: `ExDeleteTimer` is called once; no retirement reader accesses `delete_context` yet.
        unsafe { (*timer).delete_context = ctx };
    }
    if cancel == 0 {
        // At DISPATCH_LEVEL from the mark to the look: an expiry
        // that sees the mark hands the timer to a worker, whose
        // flush cannot finish, nor the timer go, while this
        // processor's DPCs are held off.
        let _irql = irql::raise_to(irql::DISPATCH_LEVEL);
        // SAFETY: `timer` is live and held pinned by `DISPATCH_LEVEL` until `_irql` drops.
        unsafe { (*timer).state.store(LAST_EXPIRY, Ordering::Release) };
        // SeqCst: pairs with `expired`'s fence between clearing
        // `TIMER_PENDING` and checking `LAST_EXPIRY`.
        core::sync::atomic::fence(Ordering::SeqCst);
        // Not set: there is no expiry to keep it for. An expiry
        // that is just finishing sees the mark, or this does.
        // SAFETY: `timer` begins with a live `KTIMER` pinned by `DISPATCH_LEVEL`.
        if !unsafe { timer::pending(timer.cast()) } {
            // SAFETY: `timer` is marked `LAST_EXPIRY` and not pending.
            unsafe { retire_later(timer) };
        }
        return 0;
    }
    // SAFETY: `timer` is live and has not yet been handed off for retirement.
    unsafe { (*timer).state.store(DELETED, Ordering::Release) };
    // SAFETY: `timer` begins with a live `KTIMER`.
    let cancelled = u8::from(unsafe { timer::cancel(timer.cast()) });
    if wait == 0 {
        // SAFETY: `timer` is marked `DELETED` and ready for asynchronous retirement.
        unsafe { retire_later(timer) };
    } else {
        // SAFETY: `timer` is live until this caller claims `retiring` and retires it.
        let already_retiring = unsafe { (*timer).retiring.swap(true, Ordering::AcqRel) };
        if !already_retiring {
            // SAFETY: this caller won the `retiring` claim and is below `DISPATCH_LEVEL`.
            unsafe { retire(timer) };
        }
    }
    cancelled
}
