//! WDK driver DDI exports extracted from `kernel/kcore/timer2.rs`.

#![allow(non_snake_case)]

use super::super::timer2::*;
use core::ffi::c_void;
use nk_ntabi::ke::KTIMER2;

/// `KeInitializeTimer2`: make the driver's storage a timer that calls
/// `callback(timer, context)` at `DISPATCH_LEVEL` when it expires. The
/// attributes are `ExAllocateTimer`'s; all but the notification bit ask
/// for what NK does not vary (see the top of the file).
///
/// # Safety
/// `timer` is writable; `callback` is null or may be called so until
/// the timer is cancelled for good.
#[deprecated(note = "NT export shim; interior code must call `kcore::timer2::initialize`")]
pub(crate) unsafe extern "C" fn KeInitializeTimer2(
    timer: *mut KTIMER2,
    callback: *mut c_void,
    context: *mut c_void,
    attributes: u32,
) {
    // SAFETY: per the contract.
    unsafe { initialize(timer, callback, context, attributes) };
}

/// `KeSetTimer2`: set the timer to expire at `due_time` (negative: that
/// long from now, in 100 ns units; otherwise a system time) and, with a
/// `period` in 100 ns units, every so often after. Returns whether it
/// was set already. A period that is negative or over `MAXLONG` stops
/// the system, as `ExSetTimer` does.
///
/// # Safety
/// `timer` was set up by `KeInitializeTimer2` and stays valid while it
/// can fire.
#[deprecated(note = "NT export shim; interior code must call `kcore::timer2::set`")]
pub(crate) unsafe extern "C" fn KeSetTimer2(
    timer: *mut KTIMER2,
    due_time: i64,
    period: i64,
    _parameters: *mut c_void,
) -> u8 {
    // SAFETY: per the contract.
    u8::from(unsafe { set(timer, due_time, period) })
}

/// `KeCancelTimer2`: returns whether the timer was set. A callback
/// already on its way still runs.
///
/// # Safety
/// `timer` was set up by `KeInitializeTimer2`.
#[deprecated(note = "NT export shim; interior code must call `kcore::timer2::cancel`")]
pub(crate) unsafe extern "C" fn KeCancelTimer2(
    timer: *mut KTIMER2,
    _parameters: *mut c_void,
) -> u8 {
    // SAFETY: per the contract.
    u8::from(unsafe { cancel(timer) })
}
