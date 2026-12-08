//! Executive timers (`EX_TIMER`): kernel timers the kernel allocates,
//! with a callback.
//! <https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/exxxxtimer-routines-and-ex-timer-objects>
//!
//! An `EX_TIMER` is opaque to drivers but for one thing: its address can
//! be waited on. So NK's begins with a `KTIMER`, and the rest is NK's
//! own: the DPC that calls the driver's callback at `DISPATCH_LEVEL`,
//! and what deleting needs. Setting, cancelling, expiring and waiting
//! are the kernel timer's (`ke::timer`); `nk_executive::timer` reads the
//! arguments.
//!
//! # Deleting
//!
//! `ExDeleteTimer` may be called while an expiry is under way on another
//! processor, or from the callback itself, and the callback is promised
//! a timer that is still there. So the memory is freed only once nothing
//! can be on its way to it ([`retire`]): the timer is cancelled and
//! every processor's queued DPCs are waited out (`ke::dpc::flush`),
//! which a callback already running, the expiry that queues it, and
//! anything the callback set in motion before it could know of the
//! deletion have then all passed. A caller that asked to wait does this
//! itself; otherwise a worker thread does, and the delete returns at
//! once.
//!
//! Deleted without cancelling, a timer that is set stays until it has
//! expired once more, callback included, and is retired then.
//!
//! # What is not Windows'
//!
//! - A period is kept in whole milliseconds, rounded up: the kernel
//!   timer's unit. Windows keeps 100 ns.
//! - A high-resolution timer expires on the clock tick like any other;
//!   NK's clock does not speed up for it.
//! - The tolerance a driver states when setting (`EXT_SET_PARAMETERS`)
//!   and the no-wake attribute let Windows expire a timer late to save
//!   power. NK never does, which both allow.

#![allow(non_snake_case)]

use super::work;
use crate::kcore::seh::{DriverCall, DriverFn, Guard, Unhandled};
use crate::kcore::{dpc, irql, timer};
use crate::memory::pool;
use core::ffi::c_void;
use core::mem::offset_of;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use nk_executive::timer::{BadAttributes, Kind};
use nk_ntabi::ex::{
    DELAYED_WORK_QUEUE, EXT_DELETE_CALLBACK, EXT_DELETE_PARAMETERS, WORK_QUEUE_ITEM,
};
use nk_ntabi::ke::{KDPC, KTIMER};

/// `EXT_CALLBACK`: a driver's routine for an expired timer: the timer
/// and the context given to `ExAllocateTimer`.
pub(crate) type ExtCallback = unsafe extern "C" fn(*mut ExTimer, *mut c_void);

/// Pool tag of executive timers.
const TAG: u32 = u32::from_le_bytes(*b"ExTm");

/// In use.
const LIVE: u8 = 0;
/// Deleted and cancelled: being retired.
const DELETED: u8 = 1;
/// Deleted without cancelling: to be retired after its next expiry.
const LAST_EXPIRY: u8 = 2;

/// NK's `EX_TIMER`.
#[repr(C)]
pub(crate) struct ExTimer {
    /// First: a driver waits on the timer's address.
    timer: crate::object::object::Opaque<KTIMER>,
    /// Queued by each expiry; calls `callback`.
    dpc: crate::object::object::Opaque<KDPC>,
    /// Queued to a worker thread to retire the timer.
    retirement: crate::object::object::Opaque<WORK_QUEUE_ITEM>,
    callback: DriverFn<ExtCallback>,
    context: *mut c_void,
    kind: Kind,
    /// [`LIVE`], [`DELETED`] or [`LAST_EXPIRY`].
    // ATOMIC(protocol(Lock-Free Publication and Claims)): ExTimer lifecycle state paired with SeqCst fence on expiry
    state: AtomicU8,
    /// Set by whoever retires the timer: one does.
    // ATOMIC(protocol(Lock-Free Publication and Claims)): one-shot retirement claim ensuring single delete callback
    retiring: AtomicBool,
    /// What `ExDeleteTimer` was asked to call when the timer is gone.
    delete_callback: DriverFn<EXT_DELETE_CALLBACK>,
    delete_context: *mut c_void,
}

const _: () = assert!(offset_of!(ExTimer, timer) == 0);

/// The timer's DPC: call the driver's callback.
///
/// # Safety
/// Called as the DPC routine of an `ExTimer`, with its address.
unsafe extern "C" fn expired(_: *mut KDPC, timer: *mut c_void, _: *mut c_void, _: *mut c_void) {
    let timer = timer.cast::<ExTimer>();
    // Sample `state` before invoking the callback: if `LAST_EXPIRY` was
    // already set when this expiry started, `ExSetTimer` cannot re-arm so
    // this is the promised last expiry. If `LAST_EXPIRY` is set during the
    // callback after a re-arm, `timer::pending` is true and retirement must
    // wait for that scheduled expiry to run.
    // SAFETY: `timer` is a live `ExTimer`; `retire` flushes DPCs before freeing it.
    let was_last = unsafe { (*timer).state.load(Ordering::Acquire) } == LAST_EXPIRY;
    // SAFETY: `callback` is an immutable initialized field of the live `ExTimer`.
    let callback = unsafe { (*timer).callback };
    // SAFETY: `context` is an immutable initialized field of the live `ExTimer`.
    let context = unsafe { (*timer).context };
    // SAFETY: `callback` is the driver's `EXT_CALLBACK` invoked at `DISPATCH_LEVEL`
    // with `(timer, context)`; an unhandled exception in a DPC is kernel-mode fatal.
    let _ = unsafe { callback.call((timer, context), &Guard::Base(Unhandled::KernelMode)) };
    // SeqCst: pairs with `ExDeleteTimer(cancel=0)` fence between publishing
    // `LAST_EXPIRY` and checking `timer::pending`.
    core::sync::atomic::fence(Ordering::SeqCst);
    // SAFETY: `timer` remains alive for the duration of its DPC (`retire` flushes DPCs).
    let is_last = was_last
        || (unsafe { (*timer).state.load(Ordering::Acquire) } == LAST_EXPIRY
            // SAFETY: `timer` begins with an initialized `KTIMER`.
            && !unsafe { timer::pending(timer.cast()) });
    if is_last {
        // SAFETY: `timer` is in `LAST_EXPIRY` with no further expiry pending.
        unsafe { retire_later(timer) };
    }
}

/// Cancel the timer, wait until nothing can still be on its way to it,
/// free it, and then tell the driver if it asked: its delete callback
/// is called for a timer that is gone.
///
/// Three rounds. The first flush waits out a callback that began before
/// the timer was marked deleted, and so may have set it again; the
/// second cancel takes that setting back. An expiry that had already
/// taken the timer out of its table when it was cancelled finishes
/// within one flush, and the DPC it queued within the next.
///
/// # Safety
/// `timer` is a deleted `ExTimer` that only this caller retires; the
/// caller is below `DISPATCH_LEVEL`.
unsafe fn retire(timer: *mut ExTimer) {
    // SAFETY: `timer` is a deleted `ExTimer` whose retirement is exclusively owned by this call.
    let _ = unsafe { timer::cancel(timer.cast()) };
    dpc::flush();
    // SAFETY: second cancel clears any re-arm raced before `DELETED` became visible.
    let _ = unsafe { timer::cancel(timer.cast()) };
    dpc::flush();
    dpc::flush();
    // SAFETY: after both cancels and DPC flushes, no DPC or caller can access `timer`
    // again, so reclaiming the `PoolBox<ExTimer>` exclusively is sound.
    let timer_box = unsafe { pool::PoolBox::from_raw(timer) };
    let callback = timer_box.delete_callback;
    let context = timer_box.delete_context;
    drop(timer_box);
    // The timer is gone already: if the callback does not return,
    // nothing is owed.
    // SAFETY: `callback` and `context` were provided to `ExDeleteTimer` for post-free notification.
    let _ = unsafe { callback.call((context,), &Guard::Nothing) };
}

/// Have a worker thread retire the timer, unless somebody already is.
///
/// # Safety
/// `timer` is a deleted `ExTimer`. It may be gone when this returns.
unsafe fn retire_later(timer: *mut ExTimer) {
    /// # Safety
    /// Called as a work routine, with a timer to retire.
    unsafe extern "C" fn run(timer: *mut c_void) {
        // SAFETY: per the contract; a worker thread is at PASSIVE_LEVEL.
        unsafe { retire(timer.cast()) }
    }
    // SAFETY: `timer` is a live deleted `ExTimer`; only the thread that flips `retiring`
    // from `false` to `true` proceeds to touch `retirement` and queue retirement.
    if unsafe { (*timer).retiring.swap(true, Ordering::AcqRel) } {
        return;
    }
    // SAFETY: this thread won the `retiring` claim so `timer` remains live and exclusively
    // owns `retirement` until `work::queue_raw`.
    let item = unsafe { (*timer).retirement.as_ptr() };
    // SAFETY: `retirement` is exclusively owned by this thread and not on any work queue.
    unsafe {
        item.write(WORK_QUEUE_ITEM {
            List: nk_ntabi::ke::LIST_ENTRY {
                Flink: core::ptr::null_mut(),
                Blink: core::ptr::null_mut(),
            },
            WorkerRoutine: DriverFn::some(run),
            Parameter: timer.cast(),
        });
    }
    // SAFETY: `item` is an initialized `WORK_QUEUE_ITEM` inside `timer` kept alive until `run` frees it.
    unsafe { work::queue_raw(item, DELAYED_WORK_QUEUE) };
}

/// Allocate an executive timer (`ExTimer`) with `callback`, `context`, and `attributes`.
///
/// # Safety
/// `callback`, if any, may be called with the timer and `context` at
/// `DISPATCH_LEVEL` until deleted.
unsafe fn allocate_timer(
    callback: Option<ExtCallback>,
    context: *mut c_void,
    attributes: u32,
) -> *mut ExTimer {
    let kind = match nk_executive::timer::kind(attributes) {
        Ok(kind) => kind,
        Err(BadAttributes::Unknown) => return core::ptr::null_mut(),
        Err(BadAttributes::Conflict) => crate::debug::bugcheck(format_args!(
            "ExAllocateTimer: a timer cannot be both high-resolution and no-wake \
             (attributes {attributes:#x})"
        )),
    };
    let Ok(timer_box) = pool::PoolBox::try_new(
        TAG,
        ExTimer {
            timer: crate::object::object::Opaque::zeroed(),
            dpc: crate::object::object::Opaque::zeroed(),
            retirement: crate::object::object::Opaque::zeroed(),
            callback: DriverFn::new(callback),
            context,
            kind,
            state: AtomicU8::new(LIVE),
            retiring: AtomicBool::new(false),
            delete_callback: DriverFn::new(None),
            delete_context: core::ptr::null_mut(),
        },
    ) else {
        return core::ptr::null_mut();
    };
    let timer = timer_box.into_raw();
    // SAFETY: `timer` is a fresh `PoolBox<ExTimer>` not yet published to any other thread.
    let ktimer = unsafe { (*timer).timer.as_ptr() };
    // SAFETY: `ktimer` points to exclusively owned, properly aligned `KTIMER` storage inside `timer`.
    let ktimer_slot =
        unsafe { &mut *ktimer.cast::<core::mem::MaybeUninit<nk_ntabi::ke::KTIMER>>() };
    timer::initialize(ktimer_slot, u32::from(!kind.notification));
    // SAFETY: `timer` is an unpublished `PoolBox<ExTimer>`.
    let kdpc = unsafe { (*timer).dpc.as_ptr() };
    // SAFETY: `kdpc` points to writable `KDPC` storage inside unpublished `timer`.
    unsafe { dpc::initialize(kdpc, Some(expired), timer.cast()) };
    timer
}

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

/// The attribute only `ExAllocateTimerInternal2` takes: an
/// idle-resilient timer, which comes with parameters.
const IDLE_RESILIENT: u32 = 2;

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

#[cfg(feature = "selftest")]
/// For the self-tests: an idle-resilient timer is allocated and
/// deleted as any timer.
pub(crate) fn internal_test() -> Result<(), &'static str> {
    let parameters = [0u16; 2];
    // SAFETY: no callback; `parameters` is valid for the duration of the call.
    let timer = unsafe {
        ExAllocateTimerInternal2(
            None,
            core::ptr::null_mut(),
            parameters.as_ptr().cast(),
            IDLE_RESILIENT | nk_executive::timer::HIGH_RESOLUTION,
        )
    };
    if timer.is_null() {
        return Err("an idle-resilient timer was not allocated");
    }
    // SAFETY: `timer` was allocated above and is deleted once with wait.
    unsafe { ExDeleteTimer(timer, 1, 1, core::ptr::null_mut()) };
    // SAFETY: no callback and no idle-resilient attribute.
    let plain =
        unsafe { ExAllocateTimerInternal2(None, core::ptr::null_mut(), core::ptr::null(), 0) };
    if plain.is_null() {
        return Err("a timer without the attribute was not allocated");
    }
    // SAFETY: `plain` was allocated above and is deleted once with wait.
    unsafe { ExDeleteTimer(plain, 1, 1, core::ptr::null_mut()) };
    Ok(())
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
    let Ok(period_ms) = nk_executive::timer::period_ms(period) else {
        crate::debug::bugcheck(format_args!(
            "ExSetTimer: a period of {period} is negative or more than MAXLONG"
        ));
    };
    // SAFETY: caller guarantees `timer` is a live `ExTimer`; `kind` is immutable after init.
    let kind = unsafe { (*timer).kind };
    if !nk_executive::timer::due_time_allowed(kind, due_time) {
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

// ---- tests --------------------------------------------------------------

#[cfg(feature = "selftest")]
#[allow(deprecated)]
mod embedded_tests {
    use super::*;

    use super::super::stress;
    use crate::kcore::{time, wait};
    use core::sync::atomic::{AtomicPtr, AtomicU32};

    static CALLS: AtomicU32 = AtomicU32::new(0);
    /// Calls that were not at `DISPATCH_LEVEL` with the timer and context
    /// expected.
    static BAD_CALLS: AtomicU32 = AtomicU32::new(0);
    static EXPECTED: AtomicPtr<ExTimer> = AtomicPtr::new(core::ptr::null_mut());
    static DELETIONS: AtomicU32 = AtomicU32::new(0);
    /// Delete callbacks that found the timer they were for still allocated.
    static TOLD_EARLY: AtomicU32 = AtomicU32::new(0);
    /// When set, `tick` re-arms `timer` once and deletes it without cancelling.
    static REARM_AND_DELETE: AtomicBool = AtomicBool::new(false);

    /// The context the test timers are allocated with.
    const CONTEXT: usize = 0x7E57_C0DE;

    /// # Safety
    /// Called as a timer's callback.
    unsafe extern "C" fn tick(timer: *mut ExTimer, context: *mut c_void) {
        if irql::current() != irql::DISPATCH_LEVEL
            || timer != EXPECTED.load(Ordering::Acquire)
            || context.addr() != CONTEXT
        {
            BAD_CALLS.fetch_add(1, Ordering::AcqRel);
        }
        CALLS.fetch_add(1, Ordering::AcqRel);
        if REARM_AND_DELETE.swap(false, Ordering::AcqRel) {
            set(timer, in_ms(30), 0);
            // SAFETY: `timer` is live and deleted once without cancelling.
            unsafe { ExDeleteTimer(timer, 0, 0, core::ptr::null_mut()) };
        }
    }

    /// # Safety
    /// Called as a timer's delete callback.
    unsafe extern "C" fn gone(context: *mut c_void) {
        // The owner is told once the timer is gone: its block is no longer
        // a timer's.
        let timer = EXPECTED.load(Ordering::Acquire);
        if pool::info(timer.cast()).is_some_and(|(_, tag)| tag == TAG) {
            TOLD_EARLY.fetch_add(1, Ordering::AcqRel);
        }
        if context.addr() == CONTEXT {
            DELETIONS.fetch_add(1, Ordering::AcqRel);
        }
    }

    fn calls() -> u32 {
        CALLS.load(Ordering::Acquire)
    }

    /// 100 ns units for `ms` milliseconds from now, as a due time.
    const fn in_ms(ms: i64) -> i64 {
        -ms * 10_000
    }

    /// A timer with the test callback.
    fn allocate(attributes: u32) -> Result<*mut ExTimer, &'static str> {
        // SAFETY: the callback is a function of this file.
        let timer = unsafe { ExAllocateTimer(Some(tick), CONTEXT as *mut c_void, attributes) };
        if timer.is_null() {
            return Err("a timer could not be allocated");
        }
        EXPECTED.store(timer, Ordering::Release);
        Ok(timer)
    }

    fn set(timer: *mut ExTimer, due_time: i64, period: i64) -> bool {
        // SAFETY: a timer the caller allocated and has not deleted.
        unsafe { ExSetTimer(timer, due_time, period, core::ptr::null_mut()) != 0 }
    }

    fn cancel(timer: *mut ExTimer) -> bool {
        // SAFETY: as `set`.
        unsafe { ExCancelTimer(timer, core::ptr::null_mut()) != 0 }
    }

    /// Delete, cancelling and waiting.
    fn delete(timer: *mut ExTimer) -> bool {
        // SAFETY: a timer the caller allocated, deleted once.
        unsafe { ExDeleteTimer(timer, 1, 1, core::ptr::null_mut()) != 0 }
    }

    fn sleep(ms: u32) {
        for _ in 0..ms {
            stress::nap();
        }
    }

    /// A timer's callback runs once per expiry, at `DISPATCH_LEVEL`, with
    /// the timer and its context; set and cancel say whether the timer was
    /// set. Returns the callbacks seen.
    pub(crate) fn callback_test() -> Result<u32, &'static str> {
        let before = pool::usage_excluding_workers();
        CALLS.store(0, Ordering::Release);
        BAD_CALLS.store(0, Ordering::Release);
        let timer = allocate(0)?;
        let result = (|| {
            if cancel(timer) {
                return Err("cancelling a timer never set said it was set");
            }
            if set(timer, in_ms(20), 0) {
                return Err("setting a timer never set said it was set");
            }
            if !stress::until(stress::PROMPT_MS, || calls() == 1) {
                return Err("a timer's callback was not called");
            }
            if cancel(timer) {
                return Err("a timer that had expired was cancelled as if set");
            }
            if set(timer, in_ms(10_000), 0) || !set(timer, in_ms(10_000), 0) {
                return Err("setting a set timer again did not say it was set");
            }
            if !cancel(timer) || cancel(timer) {
                return Err("a set timer was not cancelled once, and once only");
            }
            sleep(40);
            if calls() != 1 {
                return Err("a one-shot timer called back twice, or a cancelled one at all");
            }
            if BAD_CALLS.load(Ordering::Acquire) != 0 {
                return Err("the callback was not at DISPATCH_LEVEL with its timer and context");
            }
            Ok(())
        })();
        if delete(timer) {
            return Err("deleting a timer that is not set said it was cancelled");
        }
        result?;
        if pool::usage_excluding_workers() != before {
            return Err(
                "a timer deleted with waiting was not freed by the time the delete returned",
            );
        }
        Ok(calls())
    }

    /// A periodic timer calls back again and again until cancelled, and no
    /// more after. Returns the callbacks seen.
    pub(crate) fn periodic_test() -> Result<u32, &'static str> {
        CALLS.store(0, Ordering::Release);
        let timer = allocate(0)?;
        let result = (|| {
            if set(timer, in_ms(10), 100_000) {
                return Err("setting a timer never set said it was set");
            }
            if !stress::until(stress::PROMPT_MS, || calls() >= 4) {
                return Err("a periodic timer did not keep calling back");
            }
            if !cancel(timer) {
                return Err("a periodic timer between expiries was not cancelled as set");
            }
            // A callback already queued may still run; then no more.
            sleep(40);
            let then = calls();
            sleep(80);
            if calls() != then {
                return Err("a cancelled periodic timer called back");
            }
            Ok(then)
        })();
        delete(timer);
        result
    }

    /// A timer deleted without waiting is cancelled at once and freed by a
    /// worker; one deleted without cancelling expires once more first; and
    /// the driver is told when it asked to be. Returns the timers deleted.
    pub(crate) fn delete_test() -> Result<u32, &'static str> {
        let before = pool::usage_excluding_workers();
        CALLS.store(0, Ordering::Release);
        DELETIONS.store(0, Ordering::Release);
        TOLD_EARLY.store(0, Ordering::Release);
        let freed = || {
            stress::until(stress::PROMPT_MS, || {
                pool::usage_excluding_workers() == before
            })
        };

        // Set far ahead, deleted with cancel and wait: gone on return.
        let timer = allocate(0)?;
        set(timer, in_ms(10_000), 0);
        if !delete(timer) {
            return Err("deleting a set timer with cancel did not say it was cancelled");
        }
        if pool::usage_excluding_workers() != before {
            return Err("a timer deleted with waiting was not freed on return");
        }

        // The same without waiting, and with a delete callback.
        let timer = allocate(0)?;
        set(timer, in_ms(10_000), 100_000);
        let mut parameters = EXT_DELETE_PARAMETERS {
            Version: 0,
            Reserved: 0,
            DeleteCallback: DriverFn::some(gone),
            DeleteContext: CONTEXT as *mut c_void,
        };
        // SAFETY: a timer allocated above, deleted once.
        if unsafe { ExDeleteTimer(timer, 1, 0, &raw mut parameters) } == 0 {
            return Err("deleting a set timer without waiting did not say it was cancelled");
        }
        // The worker frees the timer and then tells its owner: the memory
        // is seen free before the owner has been told, so the telling is
        // what is waited for, and the callback itself says whether the
        // timer was gone by then.
        if !stress::until(stress::PROMPT_MS, || DELETIONS.load(Ordering::Acquire) == 1) {
            return Err("the owner of a timer deleted without waiting was not told");
        }
        if TOLD_EARLY.load(Ordering::Acquire) != 0 {
            return Err("a timer's owner was told it was deleted while the timer was still there");
        }
        if !freed() {
            return Err("a timer deleted without waiting was not freed");
        }

        // Deleted without cancelling: it expires, calls back, and goes.
        let timer = allocate(0)?;
        set(timer, in_ms(30), 0);
        // SAFETY: as above.
        if unsafe { ExDeleteTimer(timer, 0, 0, core::ptr::null_mut()) } != 0 {
            return Err("a delete that does not cancel said it cancelled");
        }
        if !stress::until(stress::PROMPT_MS, || calls() == 1) || !freed() {
            return Err("a timer deleted without cancelling did not expire and go");
        }

        // Not set and not cancelled: nothing to wait for.
        let timer = allocate(0)?;
        // SAFETY: as above.
        unsafe { ExDeleteTimer(timer, 0, 0, core::ptr::null_mut()) };
        if !freed() {
            return Err("an unset timer deleted without cancelling was not freed");
        }
        sleep(40);
        if calls() != 1 {
            return Err("a deleted timer called back");
        }

        // Callback re-arms the timer and then deletes it without cancelling:
        // the scheduled last expiry must run before the timer retires.
        let timer = allocate(0)?;
        REARM_AND_DELETE.store(true, Ordering::Release);
        set(timer, in_ms(20), 0);
        if !freed() {
            return Err("re-armed timer deleted without cancelling was not freed");
        }
        if calls() != 3 {
            return Err("re-armed timer retired early without running its scheduled last expiry");
        }
        Ok(5)
    }

    /// A timer's address can be waited on: by default satisfying a wait
    /// resets it, a notification timer stays signalled until set again.
    pub(crate) fn wait_test() -> Result<(), &'static str> {
        let before = pool::usage_excluding_workers();
        let wait_for = |timer: *mut ExTimer, timeout: i64| {
            // SAFETY: a live timer begins with a dispatcher object.
            unsafe { wait::wait(Some(timer.cast()), Some(timeout)) }
        };
        for notification in [false, true] {
            let attributes = if notification {
                nk_executive::timer::NOTIFICATION
            } else {
                0
            };
            // SAFETY: no callback to call.
            let timer = unsafe { ExAllocateTimer(None, core::ptr::null_mut(), attributes) };
            if timer.is_null() {
                return Err("a timer without a callback could not be allocated");
            }
            set(timer, in_ms(20), 0);
            let asked = time::interrupt_time();
            let first = wait_for(timer, in_ms(10_000));
            let waited = time::interrupt_time() - asked;
            let second = wait_for(timer, 0);
            let again = set(timer, in_ms(10_000), 0);
            let third = wait_for(timer, 0);
            let cancelled = delete(timer);
            if first != wait::STATUS_SUCCESS || waited < 20 * 10_000 {
                return Err("a wait on a timer did not end when it expired");
            }
            let second_expected = if notification {
                wait::STATUS_SUCCESS
            } else {
                wait::STATUS_TIMEOUT
            };
            if second != second_expected {
                return Err(
                    "after a wait was satisfied the timer was not in the state of its kind",
                );
            }
            if again || third != wait::STATUS_TIMEOUT || !cancelled {
                return Err("a timer set again was still signalled, or not set");
            }
        }
        // A high-resolution timer is a timer; an unknown attribute is not.
        let timer = allocate(nk_executive::timer::HIGH_RESOLUTION)?;
        if delete(timer) {
            return Err("an unset high-resolution timer was cancelled");
        }
        // SAFETY: no callback to call.
        if !unsafe { ExAllocateTimer(None, core::ptr::null_mut(), 1) }.is_null() {
            return Err("a timer was allocated with an attribute Windows does not define");
        }
        if pool::usage_excluding_workers() != before {
            return Err("deleted timers were not freed");
        }
        Ok(())
    }
}
#[cfg(feature = "selftest")]
pub(crate) use embedded_tests::*;
