//! `KTIMER2`: the timer behind `ExAllocateTimer` on Windows, which some
//! of Microsoft's drivers also use directly, in storage of their own.
//!
//! `wdm.h` declares the structure so that a driver can set the memory
//! aside, and no driver reads its fields: the routines are all there is
//! to it (`KeInitializeTimer2`, `KeSetTimer2`, `KeCancelTimer2`, none
//! of them documented; `ExAllocateTimer`'s family is their documented
//! face, and they behave as it does). So NK uses the driver's 136 bytes
//! in its own way ([`Timer2`]): a kernel timer first, where Windows has
//! the dispatcher header too, then the DPC each expiry queues, then the
//! callback's context. Setting, cancelling and expiring are the kernel
//! timer's (`ke::timer`).
//!
//! What is not Windows':
//!
//! - The header's type byte is a kernel timer's (8 or 9), where Windows
//!   has 0x18 or 0x19 for a `KTIMER2`.
//! - A period is kept in whole milliseconds, rounded up; a
//!   high-resolution timer expires on the clock tick; and the tolerance
//!   in the set parameters is not used: the timer is never late on
//!   purpose. As for an executive timer (`ex::timer`).
//! - The parameters of a cancel are not read.

#![allow(non_snake_case)]

use super::seh::{self, Guard, Unhandled};
use super::{dpc, timer};
use core::ffi::c_void;
use core::mem::{offset_of, size_of};
use nk_ntabi::ke::{KDPC, KTIMER, KTIMER2};

/// `KE_TIMER2_NOTIFICATION`... the attribute bit, shared with
/// `EX_TIMER_NOTIFICATION`, that makes a timer stay signalled until it
/// is set again.
const NOTIFICATION: u32 = nk_executive::timer::NOTIFICATION;

/// How NK uses a driver's `KTIMER2`.
#[repr(C)]
struct Timer2 {
    /// First: the address can be waited on.
    timer: KTIMER,
    /// Queued by each expiry. Its context is the driver's callback.
    dpc: KDPC,
    /// What the callback is called with.
    context: *mut c_void,
}

const _: () = {
    assert!(size_of::<Timer2>() <= size_of::<KTIMER2>());
    assert!(offset_of!(Timer2, timer) == offset_of!(KTIMER2, Header));
};

/// The timer's DPC: call the driver's callback, which is the DPC's
/// context, with the timer and its own context.
///
/// # Safety
/// Called as the DPC routine of a [`Timer2`].
unsafe extern "C" fn expired(
    dpc: *mut KDPC,
    callback: *mut c_void,
    _: *mut c_void,
    _: *mut c_void,
) {
    if callback.is_null() {
        return;
    }
    let timer = dpc
        .wrapping_byte_sub(offset_of!(Timer2, dpc))
        .cast::<Timer2>();
    let context_slot = timer
        .wrapping_byte_add(offset_of!(Timer2, context))
        .cast::<*mut c_void>();
    // SAFETY: the DPC lies in a `Timer2` the driver keeps valid while it can fire.
    let context = unsafe { context_slot.read() };
    // SAFETY: the callback is valid to call at DISPATCH_LEVEL until cancelled;
    // nothing of a driver's lies beneath a DPC, so an unhandled exception stops kernel mode.
    unsafe {
        seh::call(
            callback.addr(),
            [timer.addr(), context.addr(), 0, 0],
            &Guard::Base(Unhandled::KernelMode),
        );
    }
}

/// Initialize `timer` as a `KTIMER2` with optional `callback(timer, context)`
/// and `attributes`.
///
/// # Safety
/// `timer` is writable; `callback` is null or valid to call until cancelled.
pub(crate) unsafe fn initialize(
    timer: *mut KTIMER2,
    callback: *mut c_void,
    context: *mut c_void,
    attributes: u32,
) {
    let timer = timer.cast::<Timer2>();
    let ktimer_slot = timer
        .wrapping_byte_add(offset_of!(Timer2, timer))
        .cast::<core::mem::MaybeUninit<KTIMER>>();
    // SAFETY: caller guarantees `timer` is writable and uniquely initialized; `Timer2` fits a `KTIMER2`.
    let ktimer = unsafe { &mut *ktimer_slot };
    timer::initialize(ktimer, u32::from(attributes & NOTIFICATION == 0));
    let dpc_slot = timer
        .wrapping_byte_add(offset_of!(Timer2, dpc))
        .cast::<KDPC>();
    // SAFETY: `dpc_slot` lies within the caller's writable `KTIMER2` storage.
    unsafe { dpc::initialize(dpc_slot, Some(expired), callback) };
    let context_slot = timer
        .wrapping_byte_add(offset_of!(Timer2, context))
        .cast::<*mut c_void>();
    // SAFETY: `context_slot` lies within the caller's writable `KTIMER2` storage.
    unsafe { context_slot.write(context) };
}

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

/// Arm `timer` (`KTIMER2`) for `due_time` and `period` (in 100 ns units).
///
/// # Safety
/// `timer` was initialized by [`initialize`] and stays valid while pending.
pub(crate) unsafe fn set(timer: *mut KTIMER2, due_time: i64, period: i64) -> bool {
    let Ok(period_ms) = nk_executive::timer::period_ms(period) else {
        crate::debug::bugcheck(format_args!(
            "KeSetTimer2: a period of {period} is negative or more than MAXLONG"
        ));
    };
    let timer = timer.cast::<Timer2>();
    let deferred_ctx = timer
        .wrapping_byte_add(offset_of!(Timer2, dpc) + offset_of!(KDPC, DeferredContext))
        .cast::<*mut c_void>();
    // When no callback was registered (`UserTimer2` and callback-less `KTIMER2`), pass a
    // null DPC so `ke::timer::expire` never touches `(*timer).dpc` after releasing the
    // timer's lock, allowing `ke::timer::cancel_and_settle` to retire the object safely.
    // SAFETY: caller guarantees `timer` was initialized by `initialize` and stays live.
    let dpc = if unsafe { deferred_ctx.read() }.is_null() {
        core::ptr::null_mut()
    } else {
        timer
            .wrapping_byte_add(offset_of!(Timer2, dpc))
            .cast::<KDPC>()
    };
    let ktimer = timer
        .wrapping_byte_add(offset_of!(Timer2, timer))
        .cast::<KTIMER>();
    // SAFETY: caller guarantees `timer` was initialized by `initialize` and stays live.
    unsafe { timer::set(ktimer, due_time, period_ms, dpc) }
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

/// Cancel `timer` (`KTIMER2`), returning whether it was set.
///
/// # Safety
/// `timer` was initialized by [`initialize`].
pub(crate) unsafe fn cancel(timer: *mut KTIMER2) -> bool {
    // SAFETY: caller guarantees `timer` was initialized by `initialize`.
    unsafe { timer::cancel(timer.cast()) }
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

#[cfg(feature = "selftest")]
#[allow(deprecated)]
/// A timer in a driver's storage calls its callback with the timer and
/// its context, once and periodically, and a cancelled one does not.
/// Returns the callbacks counted.
pub(crate) fn self_test() -> Result<u32, &'static str> {
    use crate::kcore::{time, wait};
    use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
    static CALLS: AtomicU32 = AtomicU32::new(0);
    static SEEN: AtomicUsize = AtomicUsize::new(0);
    extern "C" fn callback(timer: *mut KTIMER2, context: *mut c_void) {
        SEEN.store(timer.addr() ^ context.addr(), Ordering::Release);
        CALLS.fetch_add(1, Ordering::AcqRel);
    }
    let nap = || {
        // SAFETY: no object is involved.
        unsafe { wait::wait(None, Some(-10_000)) };
    };
    let until = |calls: u32| {
        let deadline = time::interrupt_time() + 100_000_000;
        while CALLS.load(Ordering::Acquire) < calls {
            if time::interrupt_time() > deadline {
                return false;
            }
            nap();
        }
        true
    };
    CALLS.store(0, Ordering::Release);
    #[expect(
        clippy::disallowed_methods,
        reason = "selftest initializes stack C ABI KTIMER2"
    )]
    // SAFETY: a `KTIMER2` is plain bytes.
    let mut storage = unsafe { core::mem::zeroed::<KTIMER2>() };
    let timer = &raw mut storage;
    let context = core::ptr::without_provenance_mut::<c_void>(0x5A5A_0000);
    let none = core::ptr::null_mut();
    // SAFETY: `timer` points to this frame's `KTIMER2` storage, cancelled and flushed before return.
    unsafe { KeInitializeTimer2(timer, callback as *mut c_void, context, 8) };
    let result = (|| {
        // SAFETY: `timer` is initialized and stays live until cancelled and flushed below.
        let cancelled = unsafe { KeCancelTimer2(timer, none) };
        if cancelled != 0 {
            return Err("a timer never set was cancelled");
        }
        // SAFETY: `timer` is initialized and stays live until cancelled and flushed below.
        let was_set = unsafe { KeSetTimer2(timer, -10_000, 0, none) };
        if was_set != 0 || !until(1) {
            return Err("a timer set for a millisecond from now did not call its callback");
        }
        if SEEN.load(Ordering::Acquire) != timer.addr() ^ context.addr() {
            return Err("the callback was not given the timer and its context");
        }
        // Set far off, set again (which says it was set), cancelled.
        // SAFETY: `timer` is initialized and stays live until cancelled and flushed below.
        let s1 = unsafe { KeSetTimer2(timer, -6_000_000_000, 0, none) };
        // SAFETY: `timer` is initialized and stays live until cancelled and flushed below.
        let s2 = unsafe { KeSetTimer2(timer, -6_000_000_000, 0, none) };
        // SAFETY: `timer` is initialized and stays live until cancelled and flushed below.
        let c1 = unsafe { KeCancelTimer2(timer, none) };
        // SAFETY: `timer` is initialized and stays live until cancelled and flushed below.
        let c2 = unsafe { KeCancelTimer2(timer, none) };
        if s1 != 0 || s2 != 1 || c1 != 1 || c2 != 0 {
            return Err("setting and cancelling did not say whether the timer was set");
        }
        // Every two milliseconds until cancelled.
        // SAFETY: `timer` is initialized and stays live until cancelled and flushed below.
        let was_set = unsafe { KeSetTimer2(timer, -10_000, 20_000, none) };
        if was_set != 0 || !until(4) {
            return Err("a periodic timer did not keep calling its callback");
        }
        // SAFETY: `timer` is initialized and stays live until cancelled and flushed below.
        let cancelled = unsafe { KeCancelTimer2(timer, none) };
        if cancelled != 1 {
            return Err("a periodic timer was not set when cancelled");
        }
        Ok(())
    })();
    // SAFETY: as above.
    unsafe { KeCancelTimer2(timer, none) };
    dpc::flush();
    dpc::flush();
    let calls = CALLS.load(Ordering::Acquire);
    for _ in 0..5 {
        nap();
    }
    result?;
    if CALLS.load(Ordering::Acquire) != calls {
        return Err("a cancelled timer went on calling its callback");
    }
    // Exercise `TIMER_TYPE` (`UserTimer2`) deletion while timers expire across
    // ticks: `timer2_deleted` must settle any in-flight expiry before `ob`
    // frees the body.
    for i in 0u32..32 {
        let mut h = nk_ntabi::ob::Handle::NULL;
        // SAFETY: stack handle pointer in kernel mode.
        let st = unsafe {
            crate::syscall::zw::ZwCreateTimer2(&raw mut h, none, core::ptr::null(), 8, 0x001F_0003)
        };
        if st != 0 || h.is_null() {
            return Err("ZwCreateTimer2 failed in timer2 self-test");
        }
        let due: i64 = -10_000; // 1 ms relative
        let period: i64 = if i % 2 == 0 { 10_000 } else { 0 };
        // SAFETY: `h` is a live `TIMER_TYPE` handle.
        let st =
            unsafe { crate::syscall::zw::ZwSetTimer2(h, &raw const due, &raw const period, none) };
        if st != 0 {
            let _ = crate::syscall::zw::ZwClose(h);
            return Err("ZwSetTimer2 failed in timer2 self-test");
        }
        if i % 4 == 0 {
            nap();
        }
        let _ = crate::syscall::zw::ZwClose(h);
    }
    Ok(calls)
}
