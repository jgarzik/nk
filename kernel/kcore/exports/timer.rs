//! WDK driver DDI exports extracted from `kernel/kcore/timer.rs`.

#![allow(non_snake_case)]

use super::super::object::{self};
use super::super::timer::*;
use core::mem::offset_of;
use nk_ntabi::ke::{DISPATCHER_HEADER, KDPC, KTIMER};

/// [`KeInitializeTimerEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keinitializetimerex):
/// initialise `timer` as a notification (`timer_type == 0`) or
/// synchronization (`timer_type != 0`) timer.
///
/// # Safety
/// `timer` points to writable storage for a `KTIMER`.
#[deprecated(note = "NT export shim; interior code must call `kcore::timer::initialize`")]
pub(crate) unsafe extern "C" fn KeInitializeTimerEx(timer: *mut KTIMER, timer_type: u32) {
    // SAFETY: per the contract.
    initialize(
        unsafe { &mut *timer.cast::<core::mem::MaybeUninit<KTIMER>>() },
        timer_type,
    );
}

/// [`KeInitializeTimer`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keinitializetimer).
///
/// # Safety
/// `timer` points to writable storage for a `KTIMER`.
#[deprecated(note = "NT export shim; interior code must call `kcore::timer::initialize`")]
pub(crate) unsafe extern "C" fn KeInitializeTimer(timer: *mut KTIMER) {
    // SAFETY: per the contract.
    initialize(
        unsafe { &mut *timer.cast::<core::mem::MaybeUninit<KTIMER>>() },
        0,
    );
}

/// [`KeSetTimerEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kesettimerex).
/// Returns whether the timer was already pending.
///
/// # Safety
/// `timer` was set up by `KeInitializeTimer` and stays valid while it is
/// pending; `timer_dpc` is null or an initialised `KDPC` that stays valid
/// as long as the timer can fire.
#[deprecated(note = "NT export shim; interior code must call `kcore::timer::set`")]
pub(crate) unsafe extern "C" fn KeSetTimerEx(
    timer: *mut KTIMER,
    due_time: i64,
    period: i32,
    timer_dpc: *mut KDPC,
) -> u8 {
    // SAFETY: per the contract.
    u8::from(unsafe { set(timer, due_time, period, timer_dpc) })
}

/// [`KeSetCoalescableTimer`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kesetcoalescabletimer):
/// `KeSetTimerEx` for a timer that may expire up to `_tolerable_delay`
/// milliseconds late so that Windows can expire several together. NK
/// never delays one (`_tolerable_delay` is ignored), which every tolerance
/// allows.
///
/// # Safety
/// As `KeSetTimerEx`.
pub(crate) unsafe extern "C" fn KeSetCoalescableTimer(
    timer: *mut KTIMER,
    due_time: i64,
    period: u32,
    _tolerable_delay: u32,
    timer_dpc: *mut KDPC,
) -> u8 {
    // SAFETY: per the contract.
    u8::from(unsafe { set(timer, due_time, period as i32, timer_dpc) })
}

/// [`KeSetTimer`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kesettimer).
///
/// # Safety
/// As `KeSetTimerEx`.
#[deprecated(note = "NT export shim; interior code must call `kcore::timer::set`")]
pub(crate) unsafe extern "C" fn KeSetTimer(
    timer: *mut KTIMER,
    due_time: i64,
    timer_dpc: *mut KDPC,
) -> u8 {
    // SAFETY: per the contract.
    u8::from(unsafe { set(timer, due_time, 0, timer_dpc) })
}

/// [`KeCancelTimer`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kecanceltimer).
/// Returns whether the timer was pending. Waits out any in-flight expiry on
/// another processor that already popped the timer from its bucket so a
/// DPC-less timer's memory can be freed immediately upon return. Its
/// DPC, if queued, may still be queued or running.
///
/// # Safety
/// `timer` is a live `KTIMER` set up by `KeInitializeTimer`.
#[deprecated(note = "NT export shim; interior code must call `kcore::timer::cancel`")]
pub(crate) unsafe extern "C" fn KeCancelTimer(timer: *mut KTIMER) -> u8 {
    // SAFETY: per the contract.
    u8::from(unsafe { cancel(timer) })
}

/// [`KeReadStateTimer`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kereadstatetimer).
///
/// # Safety
/// `timer` is a live `KTIMER`.
pub(crate) unsafe extern "C" fn KeReadStateTimer(timer: *mut KTIMER) -> u8 {
    let header = timer
        .wrapping_byte_add(offset_of!(KTIMER, Header))
        .cast::<DISPATCHER_HEADER>();
    // SAFETY: caller guarantees `timer` is a live `KTIMER`.
    u8::from(unsafe { object::read_signal(header) } != 0)
}
