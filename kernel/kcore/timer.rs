//! Kernel timers.
//!
//! Each processor has a table of pending timers (`nk_kcore::TimerBuckets`).
//! A timer goes into the table of the processor that set it. The clock
//! tick looks, without taking a lock, at the published earliest due time
//! of each bucket whose tick has come; if one is due it queues that
//! processor's expiry DPC, which takes the due timers out, marks them
//! signalled, re-inserts the periodic ones and queues their DPCs.
//!
//! A timer never fires before its due time; it fires at the first clock
//! tick after it, so up to one tick late.
//!
//! The driver owns the `KTIMER`. Two locks cover it:
//!
//! - the timer's own lock, bit 7 of its header's type byte, serialises
//!   set and cancel on one timer;
//! - the table's lock owns whether the timer is in the table: its links,
//!   `DueTime`, `Processor` and the `Inserted` bit. The DPC pointer and
//!   the period are written only while the timer is in no table, and read
//!   by expiry only while it is in one.
//!
//! Order: timer, then table (`doc/LOCKING.md`). No two tables are held
//! together.

#![allow(non_snake_case)]

#[cfg(feature = "selftest")]
use super::irql;
use super::object::{self, ObjectLock};
use super::{Rank, SpinLock, dpc, pcr, time};
use crate::arch;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::mem::offset_of;
use core::sync::atomic::{AtomicI32, AtomicU8, AtomicU64, Ordering};
use nk_kcore::{ListEntry, TIMER_BUCKETS, TimerBuckets, hands_to_check, ticks_in, timer_hand};
use nk_ntabi::ke::{
    DISPATCHER_HEADER, KDPC, KTIMER, LIST_ENTRY, TIMER_EXPIRED, TIMER_INSERTED,
    TIMER_NOTIFICATION_OBJECT, TIMER_SYNCHRONIZATION_OBJECT,
};

/// Bits `0..=4` of `DISPATCHER_HEADER.TimerMiscFlags` count expiries that have
/// popped this timer from a table bucket and have not yet finished their
/// `lock(timer)` signaling critical section. Unlike `TIMER_EXPIRED` (bit 7),
/// `KeSetTimerEx` never clears this counter, so `KeCancelTimer` and
/// `KeSetTimerEx` always wait out in-flight expiries before mutating or freeing
/// the `KTIMER`.
const TIMER_IN_FLIGHT_MASK: u8 = 0x1F;

/// Atomically increment the in-flight expiry counter and set `TIMER_EXPIRED`.
#[inline]
fn begin_in_flight_expiry(flags: &AtomicU8) {
    let mut cur = flags.load(Ordering::Relaxed);
    loop {
        let count = cur & TIMER_IN_FLIGHT_MASK;
        debug_assert!(
            count < TIMER_IN_FLIGHT_MASK,
            "KTIMER in-flight expiry overflow"
        );
        let next =
            (cur & !TIMER_IN_FLIGHT_MASK) | ((count + 1) & TIMER_IN_FLIGHT_MASK) | TIMER_EXPIRED;
        match flags.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return,
            Err(now) => cur = now,
        }
    }
}

/// Atomically decrement the in-flight expiry counter and clear `TIMER_EXPIRED`,
/// returning whether `TIMER_EXPIRED` was still set (i.e., not canceled/re-armed
/// by `KeSetTimerEx`).
#[inline]
fn finish_in_flight_expiry(flags: &AtomicU8) -> bool {
    let mut cur = flags.load(Ordering::Acquire);
    loop {
        let was_expired = cur & TIMER_EXPIRED != 0;
        let count = cur & TIMER_IN_FLIGHT_MASK;
        debug_assert!(count > 0, "KTIMER in-flight expiry underflow");
        let next_count = count.saturating_sub(1);
        // Only clear `TIMER_EXPIRED` when this was the last in-flight expiry,
        // or if it was already cleared.
        let keep_expired = if next_count > 0 && was_expired {
            TIMER_EXPIRED
        } else {
            0
        };
        let next = (cur & !(TIMER_IN_FLIGHT_MASK | TIMER_EXPIRED)) | next_count | keep_expired;
        match flags.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return was_expired,
            Err(now) => cur = now,
        }
    }
}

/// One processor's pending timers.
pub(crate) struct Table {
    buckets: SpinLock<TimerBuckets>,
    /// The earliest due time in each bucket, `u64::MAX` when empty: what
    /// the clock tick reads.
    // ATOMIC(protocol(Lock-Free Publication and Claims)): per-bucket earliest expiry deadline read lock-free in clock tick
    earliest: [AtomicU64; TIMER_BUCKETS],
    /// The clock tick up to which expiry has looked.
    // ATOMIC(protocol(Lock-Free Publication and Claims)): clock-tick high-water mark checked by timer expiry
    checked: AtomicU64,
    /// The DPC that expires this processor's timers.
    expiry: UnsafeCell<KDPC>,
}

impl Table {
    pub(crate) const fn new() -> Self {
        Self {
            buckets: SpinLock::new(Rank::TimerTable, TimerBuckets::new()),
            earliest: [const { AtomicU64::new(u64::MAX) }; TIMER_BUCKETS],
            checked: AtomicU64::new(0),
            expiry: UnsafeCell::new(KDPC {
                Type: nk_ntabi::ke::DPC_OBJECT,
                Importance: nk_ntabi::ke::MEDIUM_IMPORTANCE,
                Number: core::sync::atomic::AtomicU16::new(0),
                DpcListEntry: nk_ntabi::ke::SINGLE_LIST_ENTRY {
                    Next: core::ptr::null_mut(),
                },
                ProcessorHistory: 0,
                DeferredRoutine: super::seh::DriverFn::some(expire),
                DeferredContext: core::ptr::null_mut(),
                SystemArgument1: core::ptr::null_mut(),
                SystemArgument2: core::ptr::null_mut(),
                DpcData: core::sync::atomic::AtomicPtr::new(core::ptr::null_mut()),
            }),
        }
    }
}

/// The timer a table link belongs to.
macro_rules! timer_of {
    ($link:expr) => {{
        let link: *mut ListEntry = $link;
        link.wrapping_byte_sub(offset_of!(KTIMER, TimerListEntry))
            .cast::<KTIMER>()
    }};
}

macro_rules! link_of {
    ($timer:expr) => {{
        const { assert!(size_of::<ListEntry>() == size_of::<LIST_ENTRY>()) };
        let timer: *mut KTIMER = $timer;
        timer
            .wrapping_byte_add(offset_of!(KTIMER, TimerListEntry))
            .cast::<ListEntry>()
    }};
}

/// The due time of a listed timer, given its link.
///
/// # Safety
/// `link` must point to the `TimerListEntry` field of a live `KTIMER`.
unsafe fn due_of(link: *mut ListEntry) -> u64 {
    let due_slot = timer_of!(link)
        .wrapping_byte_add(offset_of!(KTIMER, DueTime))
        .cast::<u64>();
    // SAFETY: caller guarantees `link` points to `TimerListEntry` of a live `KTIMER`.
    unsafe { due_slot.read() }
}

/// # Safety
/// `timer` points to a live `KTIMER`.
unsafe fn misc_flags<'a>(timer: *mut KTIMER) -> &'a AtomicU8 {
    // SAFETY: caller guarantees `timer` points to a live `KTIMER`; `TimerMiscFlags` is `AtomicU8`.
    unsafe { &(*timer).Header.TimerMiscFlags }
}

/// Take a timer's own lock.
///
/// # Safety
/// `timer` points to a `KTIMER` that stays valid while the lock is held.
unsafe fn lock(timer: *mut KTIMER) -> ObjectLock {
    let header = timer
        .wrapping_byte_add(offset_of!(KTIMER, Header))
        .cast::<DISPATCHER_HEADER>();
    // SAFETY: caller guarantees `timer` stays valid while the lock is held.
    unsafe { ObjectLock::take(header) }
}

/// Take `timer` out of whatever table it is in. Returns whether it was
/// in one.
///
/// # Safety
/// `timer` is live and its own lock is held.
unsafe fn withdraw(timer: *mut KTIMER) -> bool {
    // With the timer's lock held nothing else inserts it, so once seen in a
    // table it stays in that table until expiry there, under that table's lock,
    // takes it out.
    // SAFETY: `timer` is live and its own lock is held.
    let flags = unsafe { misc_flags(timer) };
    if flags.load(Ordering::Acquire) & TIMER_INSERTED == 0 {
        return false;
    }
    let proc_slot = timer
        .wrapping_byte_add(offset_of!(KTIMER, Processor))
        .cast::<u16>();
    // SAFETY: `timer` is live and its own lock is held.
    let processor = usize::from(unsafe { proc_slot.read() });
    let Some(table) = arch::percpu_of(processor).map(|p| p.timers()) else {
        return false;
    };
    let mut buckets = table.buckets.lock();
    if flags.load(Ordering::Acquire) & TIMER_INSERTED == 0 {
        // It expired while this processor waited for the table.
        return false;
    }
    let due_slot = timer
        .wrapping_byte_add(offset_of!(KTIMER, DueTime))
        .cast::<u64>();
    // SAFETY: `timer` is listed in `table` and `buckets` lock is held.
    let due = unsafe { due_slot.read() };
    let due_fn = |l| {
        // SAFETY: every link in `buckets` belongs to a live listed `KTIMER`.
        unsafe { due_of(l) }
    };
    // SAFETY: `timer` is listed in `buckets` and `buckets` lock is held.
    let earliest = unsafe { buckets.remove(link_of!(timer), due, due_fn) };
    table.earliest[timer_hand(due)].store(earliest, Ordering::Release);
    flags.fetch_and(!TIMER_INSERTED, Ordering::Release);
    true
}

/// Put `timer` in this processor's table, due at `due`.
///
/// # Safety
/// `timer` is live, in no table, and stays valid while it is in one; the
/// caller is at `DISPATCH_LEVEL` or above. `buckets` is the lock of
/// `table`, which is this processor's.
unsafe fn insert(table: &Table, buckets: &mut TimerBuckets, timer: *mut KTIMER, due: u64) {
    let due_slot = timer
        .wrapping_byte_add(offset_of!(KTIMER, DueTime))
        .cast::<u64>();
    let proc_slot = timer
        .wrapping_byte_add(offset_of!(KTIMER, Processor))
        .cast::<u16>();
    let hand_slot = timer
        .wrapping_byte_add(offset_of!(KTIMER, Header) + offset_of!(DISPATCHER_HEADER, Hand))
        .cast::<u8>();
    // SAFETY: `timer` is in no table and its fields belong to `buckets` lock.
    unsafe { due_slot.write(due) };
    let proc_u16 = u16::try_from(pcr::current_processor()).unwrap_or(u16::MAX);
    // SAFETY: `timer` is in no table and its fields belong to `buckets` lock.
    unsafe { proc_slot.write(proc_u16) };
    let hand_u8 = u8::try_from(timer_hand(due)).unwrap_or(u8::MAX);
    // SAFETY: `timer` is in no table and its fields belong to `buckets` lock.
    unsafe { hand_slot.write(hand_u8) };
    let due_fn = |l| {
        // SAFETY: every link in `buckets` belongs to a live listed `KTIMER`.
        unsafe { due_of(l) }
    };
    // SAFETY: `timer` is unlinked and stays valid while in `buckets`.
    let earliest = unsafe { buckets.insert(link_of!(timer), due, due_fn) };
    table.earliest[timer_hand(due)].store(earliest, Ordering::Release);
    // SAFETY: `timer` is live and stays valid while listed.
    let flags = unsafe { misc_flags(timer) };
    flags.fetch_or(TIMER_INSERTED, Ordering::Release);
}

/// Queue a timer's DPC, if it has one, with the system time as its
/// arguments, as Windows does.
///
/// # Safety
/// `timer_dpc` is null or a live, initialised `KDPC`.
unsafe fn fire(timer_dpc: *mut KDPC) {
    if !timer_dpc.is_null() {
        let now = time::system_time();
        // SAFETY: per the contract.
        unsafe {
            let _ = dpc::insert_queue(
                timer_dpc,
                crate::rt::usize_from_u64(now & u64::from(u32::MAX)) as *mut c_void,
                ((now >> 32) as usize) as *mut c_void,
            );
        }
    }
}

/// Called from the clock tick: if a timer of this processor is due,
/// queue the DPC that expires them.
pub(crate) fn tick(now: u64) {
    let table = arch::percpu().timers();
    let checked = table.checked.load(Ordering::Relaxed);
    if hands_to_check(checked, ticks_in(now))
        .any(|hand| table.earliest[hand].load(Ordering::Acquire) <= now)
    {
        // SAFETY: the expiry DPC is this processor's own, lives for
        // ever, and is only ever queued here.
        unsafe {
            let _ = dpc::insert_queue(
                table.expiry.get(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            );
        }
    }
}

/// The expiry DPC: take out every timer of this processor that is due.
///
/// # Safety
/// Called as a DPC routine; it dereferences none of its arguments.
unsafe extern "C" fn expire(_: *mut KDPC, _: *mut c_void, _: *mut c_void, _: *mut c_void) {
    let table = arch::percpu().timers();
    let now = time::interrupt_time();
    let now_tick = ticks_in(now);
    let checked = table.checked.load(Ordering::Relaxed);
    for hand in hands_to_check(checked, now_tick) {
        loop {
            let (timer_dpc, expired);
            {
                let mut buckets = table.buckets.lock();
                let due_fn = |l| {
                    // SAFETY: listed timers are kept valid by their owners.
                    unsafe { due_of(l) }
                };
                // SAFETY: listed timers are kept valid by their owners.
                let Some((link, earliest)) = (unsafe { buckets.pop_due(hand, now, due_fn) }) else {
                    break;
                };
                table.earliest[hand].store(earliest, Ordering::Release);
                let timer = timer_of!(link);
                let dpc_slot = timer
                    .wrapping_byte_add(offset_of!(KTIMER, Dpc))
                    .cast::<*mut KDPC>();
                let period_slot = timer
                    .wrapping_byte_add(offset_of!(KTIMER, Period))
                    .cast::<u32>();
                // The timer was in this table, so these fields are this lock's to read and write.
                // SAFETY: listed timers stay valid until expired and settled.
                timer_dpc = unsafe { dpc_slot.read() };
                // SAFETY: listed timers stay valid until expired and settled.
                let period = unsafe { period_slot.read() };
                // It has gone off, and nobody has set it since.
                // SAFETY: listed timers stay valid until in-flight expiry completes.
                let flags = unsafe { misc_flags(timer) };
                begin_in_flight_expiry(flags);
                expired = timer;
                if period == 0 {
                    flags.fetch_and(!TIMER_INSERTED, Ordering::Release);
                } else {
                    // Before its DPC is queued: the DPC may cancel it.
                    let due_slot = timer
                        .wrapping_byte_add(offset_of!(KTIMER, DueTime))
                        .cast::<u64>();
                    // SAFETY: `timer` was just popped under `buckets` lock.
                    let due = unsafe { due_slot.read() };
                    let next = nk_kcore::wait::next_period(due, period, now);
                    // SAFETY: `timer` is unlinked and re-armed under `buckets` lock.
                    unsafe { insert(table, &mut buckets, timer, next) };
                }
            }
            // Signal it, wake its waiters, and queue its DPC under its own
            // lock (`DispatcherObject` -> `DpcQueue` is strictly rank-ordered),
            // unless it was set again in the meantime. Queueing the DPC before
            // dropping `lock(expired)` guarantees that a concurrent
            // `KeCancelTimer` followed by `KeFlushQueuedDpcs` cannot return
            // before `timer_dpc` has been enqueued and drained.
            let woken = {
                // SAFETY: `expired` stays valid while in-flight expiry counter is non-zero.
                let timer_lock = unsafe { lock(expired) };
                // SAFETY: `expired` stays valid while `timer_lock` and in-flight count are held.
                let flags = unsafe { misc_flags(expired) };
                if finish_in_flight_expiry(flags) {
                    timer_lock.set_signal_state(1);
                    let woken = timer_lock.satisfy();
                    // SAFETY: `timer_dpc` was read while `expired` was listed and stays valid while firing.
                    unsafe { fire(timer_dpc) };
                    woken
                } else {
                    object::Woken::none()
                }
            };
            woken.ready();
        }
    }
    table.checked.store(now_tick, Ordering::Relaxed);
}

/// Whether `timer` is in a timer table, or has been taken out of one by
/// an expiry that has not finished with it.
///
/// # Safety
/// `timer` points to a live `KTIMER`.
pub(crate) unsafe fn pending(timer: *mut KTIMER) -> bool {
    // SAFETY: per the contract.
    unsafe { misc_flags(timer) }.load(Ordering::Acquire)
        & (TIMER_INSERTED | TIMER_EXPIRED | TIMER_IN_FLIGHT_MASK)
        != 0
}

/// Cancel `timer` and do not return while an expiry is still working on
/// it: afterwards nothing in the kernel refers to the timer, and its
/// memory may go. For timers NK owns (a thread's wait timer); a driver's
/// timer has Windows' contract instead.
///
/// Expiry takes a due timer out of its table and marks it expired under
/// the table's lock, then signals it under the timer's own lock, where
/// it clears the mark, and does not touch it after letting that lock go.
/// So once the timer is out of every table: a mark means an expiry is on
/// its way, and taking the timer's lock after the mark is gone waits out
/// one that is finishing. The expiry runs in a DPC, which thread code at
/// `DISPATCH_LEVEL` on the same processor cannot have interrupted, so
/// the one being waited for is on another processor and will finish.
///
/// # Safety
/// `timer` is a live `KTIMER` with no DPC, which nothing else sets.
pub(crate) unsafe fn cancel_and_settle(timer: *mut KTIMER) {
    // SAFETY: per the contract; `cancel` waits out any in-flight
    // expiry (`TIMER_EXPIRED`) before returning.
    unsafe {
        let _ = cancel(timer);
    }
}

/// Initialize `timer` as a notification (`timer_type == 0`) or synchronization
/// (`timer_type != 0`) timer.
pub(crate) fn initialize(timer: &mut core::mem::MaybeUninit<KTIMER>, timer_type: u32) {
    let kind = if timer_type == 0 {
        TIMER_NOTIFICATION_OBJECT
    } else {
        TIMER_SYNCHRONIZATION_OBJECT
    };
    let dst = timer.write(KTIMER {
        Header: DISPATCHER_HEADER {
            Type: AtomicU8::new(kind),
            TimerControlFlags: 0,
            Hand: 0,
            TimerMiscFlags: AtomicU8::new(0),
            SignalState: AtomicI32::new(0),
            WaitListHead: LIST_ENTRY {
                Flink: core::ptr::null_mut(),
                Blink: core::ptr::null_mut(),
            },
        },
        DueTime: 0,
        TimerListEntry: LIST_ENTRY {
            Flink: core::ptr::null_mut(),
            Blink: core::ptr::null_mut(),
        },
        Dpc: core::ptr::null_mut(),
        Processor: 0,
        TimerType: 0,
        Period: 0,
    });
    let waiters = &raw mut dst.Header.WaitListHead;
    dst.Header.WaitListHead.Flink = waiters;
    dst.Header.WaitListHead.Blink = waiters;
}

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

/// Arm `timer` for `due_time` (with optional `period` ms and `timer_dpc`),
/// returning whether it was already pending.
///
/// # Safety
/// `timer` was initialized by [`initialize`] and stays valid while pending;
/// `timer_dpc` is null or an initialized `KDPC` that stays valid while the
/// timer can fire.
pub(crate) unsafe fn set(
    timer: *mut KTIMER,
    due_time: i64,
    period: i32,
    timer_dpc: *mut KDPC,
) -> bool {
    // SAFETY: caller guarantees `timer` is live and initialized.
    let flags = unsafe { misc_flags(timer) };
    let mut was_pending = false;
    let timer_lock = loop {
        // SAFETY: caller guarantees `timer` is live and initialized.
        let guard = unsafe { lock(timer) };
        // SAFETY: `timer` is live and its own lock `guard` is held.
        was_pending |= unsafe { withdraw(timer) };
        // Suppress signaling for any in-flight expiry that already popped
        // this timer before we took its lock, then wait out its lock(timer)
        // critical section outside the lock so it cannot touch the timer
        // after a subsequent `cancel` + free.
        flags.fetch_and(!TIMER_EXPIRED, Ordering::AcqRel);
        if flags.load(Ordering::Acquire) & TIMER_IN_FLIGHT_MASK == 0 {
            break guard;
        }
        drop(guard);
        while flags.load(Ordering::Acquire) & TIMER_IN_FLIGHT_MASK != 0 {
            core::hint::spin_loop();
        }
    };
    // In no table now and no expiry is in flight, so these are this call's
    // to write.
    let dpc_slot = timer
        .wrapping_byte_add(offset_of!(KTIMER, Dpc))
        .cast::<*mut KDPC>();
    let period_slot = timer
        .wrapping_byte_add(offset_of!(KTIMER, Period))
        .cast::<u32>();
    // SAFETY: `timer_lock` is held, timer is in no table, and no expiry is in flight.
    unsafe { dpc_slot.write(timer_dpc) };
    // SAFETY: `timer_lock` is held, timer is in no table, and no expiry is in flight.
    unsafe { period_slot.write(nk_kcore::wait::period_ms(period)) };
    timer_lock.set_signal_state(0);

    let now = time::interrupt_time();
    let due = nk_kcore::wait::timer_due(due_time, now, time::boot_time());
    let table = arch::percpu().timers();
    if due > now {
        let mut buckets = table.buckets.lock();
        // SAFETY: `timer` is in no table and `timer_lock` is at `DISPATCH_LEVEL`.
        unsafe { insert(table, &mut buckets, timer, due) };
    } else {
        // Already due: it fires here and now.
        timer_lock.set_signal_state(1);
        let woken = timer_lock.satisfy();
        if period > 0 {
            let next = now + u64::from(period.cast_unsigned()) * 10_000;
            let mut buckets = table.buckets.lock();
            // SAFETY: `timer` is in no table and `timer_lock` is at `DISPATCH_LEVEL`.
            unsafe { insert(table, &mut buckets, timer, next) };
        }
        drop(timer_lock);
        woken.ready();
        // SAFETY: caller guarantees `timer_dpc` is null or an initialized `KDPC`.
        unsafe { fire(timer_dpc) };
    }
    was_pending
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

/// Check whether any active timer on any online processor has a DPC routine
/// pointing into `[base, end)` (driver-unload sweep).
pub(crate) fn check_range_unused(base: u64, end: u64) -> usize {
    let mut hits = 0usize;
    for cpu in super::smp::online_set().iter() {
        let Some(table) = arch::percpu_of(cpu).map(|p| p.timers()) else {
            continue;
        };
        let buckets = table.buckets.lock();
        let mut visit = |link| {
            let timer = timer_of!(link);
            let dpc_slot = timer
                .wrapping_byte_add(offset_of!(KTIMER, Dpc))
                .cast::<*mut KDPC>();
            // SAFETY: listed timers stay valid while `buckets` lock prevents removal.
            let timer_dpc = unsafe { dpc_slot.read() };
            if !timer_dpc.is_null() {
                let routine_slot = timer_dpc
                    .wrapping_byte_add(offset_of!(KDPC, DeferredRoutine))
                    .cast::<super::seh::DriverFn<nk_ntabi::ke::KDEFERRED_ROUTINE>>();
                // SAFETY: listed timer's DPC stays valid while the timer is listed.
                let routine = unsafe { routine_slot.read() };
                if let Some(addr) = routine.addr() {
                    let addr = addr as u64;
                    if addr >= base && addr < end {
                        hits += 1;
                    }
                }
            }
        };
        // SAFETY: `buckets` lock prevents concurrent removal or expiry during traversal.
        unsafe { buckets.for_each(&mut visit) };
    }
    hits
}

/// [`KeSetCoalescableTimer`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kesetcoalescabletimer):
/// `KeSetTimerEx` for a timer that may expire up to `tolerable_delay`
/// milliseconds late so that Windows can expire several together. NK
/// never delays one, which every tolerance allows.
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

/// Cancel `timer`, returning whether it was pending, and wait out any in-flight
/// expiry on another processor.
///
/// # Safety
/// `timer` is a live `KTIMER` initialized by [`initialize`].
pub(crate) unsafe fn cancel(timer: *mut KTIMER) -> bool {
    // Checking `TIMER_EXPIRED` while holding `lock(timer)` guarantees we observe
    // any expiry that already cleared `TIMER_INSERTED` (or re-armed a periodic
    // timer) and has not yet finished its `lock(timer)` signaling critical section.
    // SAFETY: caller guarantees `timer` is a live, initialized `KTIMER`.
    let flags = unsafe { misc_flags(timer) };
    let (was_pending, expiring) = {
        // SAFETY: caller guarantees `timer` is a live `KTIMER`.
        let _lock = unsafe { lock(timer) };
        // SAFETY: `timer` is live and its own lock is held.
        let pending = unsafe { withdraw(timer) };
        let expiring = flags.load(Ordering::Acquire) & (TIMER_EXPIRED | TIMER_IN_FLIGHT_MASK) != 0;
        (pending, expiring)
    };
    if expiring {
        // Wait outside `lock(timer)` so every in-flight expiry DPC on another CPU
        // can acquire `lock(timer)`, decrement `TIMER_IN_FLIGHT_MASK`, and finish.
        while flags.load(Ordering::Acquire) & (TIMER_EXPIRED | TIMER_IN_FLIGHT_MASK) != 0 {
            core::hint::spin_loop();
        }
        // SAFETY: caller guarantees `timer` stays live until `cancel` returns;
        // acquiring and dropping its lock waits out the finishing critical section.
        drop(unsafe { lock(timer) });
    }
    was_pending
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

// ---- tests --------------------------------------------------------------

#[cfg(feature = "selftest")]
#[allow(deprecated)]
mod embedded_tests {
    use super::*;

    use core::sync::atomic::AtomicU32;
    use nk_kcore::TIME_INCREMENT;

    /// A timer and its DPC, the kernel's own, for the tests.
    struct TestTimer(UnsafeCell<core::mem::MaybeUninit<(KTIMER, KDPC)>>);

    // SAFETY: accessed only through the timer and DPC routines, by pointer,
    // as a driver's would be.
    unsafe impl Sync for TestTimer {}

    static TEST: TestTimer = TestTimer(UnsafeCell::new(core::mem::MaybeUninit::uninit()));
    static FIRED: AtomicU32 = AtomicU32::new(0);
    /// Interrupt time, and processor, of the last firing.
    static FIRED_AT: AtomicU64 = AtomicU64::new(0);
    static FIRED_ON: AtomicU32 = AtomicU32::new(0);
    /// How many more times the DPC should set the timer again itself.
    static CHAIN: AtomicU32 = AtomicU32::new(0);

    fn test_timer() -> *mut KTIMER {
        TEST.0.get().cast()
    }

    fn test_dpc() -> *mut KDPC {
        // SAFETY: the offset of the second field of the static pair.
        unsafe { &raw mut (*TEST.0.get().cast::<(KTIMER, KDPC)>()).1 }
    }

    /// 100 ns units for `ms` milliseconds from now, as a due time.
    const fn in_ms(ms: i64) -> i64 {
        -ms * 10_000
    }

    /// # Safety
    /// Called as a DPC routine; it dereferences none of its arguments.
    unsafe extern "C" fn fired(_: *mut KDPC, _: *mut c_void, _: *mut c_void, _: *mut c_void) {
        FIRED_AT.store(time::interrupt_time(), Ordering::Relaxed);
        FIRED_ON.store(pcr::current_processor(), Ordering::Relaxed);
        if CHAIN
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            .is_ok()
        {
            // SAFETY: the test timer and DPC are static and initialised.
            unsafe { KeSetTimer(test_timer(), in_ms(1), test_dpc()) };
        }
        FIRED.fetch_add(1, Ordering::Release);
    }

    fn prepare() {
        // SAFETY: static storage; the timer is pending in no table (every
        // test cancels before it returns).
        unsafe { KeInitializeTimer(test_timer()) };
        // SAFETY: static storage; the test DPC is not queued.
        unsafe { dpc::KeInitializeDpc(test_dpc(), Some(fired), core::ptr::null_mut()) };
        FIRED.store(0, Ordering::Relaxed);
        CHAIN.store(0, Ordering::Relaxed);
    }

    fn set(due: i64, period: i32) -> bool {
        // SAFETY: the test timer and DPC are static and initialised.
        unsafe { KeSetTimerEx(test_timer(), due, period, test_dpc()) != 0 }
    }

    fn cancel() -> bool {
        // SAFETY: as above.
        unsafe { KeCancelTimer(test_timer()) != 0 }
    }

    fn signalled() -> bool {
        // SAFETY: as above.
        unsafe { KeReadStateTimer(test_timer()) != 0 }
    }

    /// Wait up to `ms` milliseconds for `wanted` firings; returns the count.
    fn await_fired(wanted: u32, ms: u64) -> u32 {
        let deadline = time::interrupt_time() + ms * 10_000;
        while FIRED.load(Ordering::Acquire) < wanted && time::interrupt_time() < deadline {
            core::hint::spin_loop();
        }
        FIRED.load(Ordering::Acquire)
    }

    /// A timer fires once, never before its time and not long after, for a
    /// spread of delays around the tick length. Returns the delays tried.
    pub(crate) fn never_early_test() -> Result<u32, &'static str> {
        let delays = [1, 5, 15, 16, 17, 31, 47, 100];
        for &ms in &delays {
            prepare();
            let asked = time::interrupt_time();
            if set(in_ms(ms), 0) {
                return Err("an idle timer was reported pending");
            }
            let ms_u64 = ms.cast_unsigned();
            if await_fired(1, ms_u64 + 500) != 1 {
                return Err("a timer did not fire");
            }
            let waited = FIRED_AT.load(Ordering::Relaxed) - asked;
            if waited < ms_u64 * 10_000 {
                return Err("a timer fired before its time");
            }
            // Due, the next tick, its DPC: two ticks is already generous on
            // real hardware; an emulated machine gets more.
            if waited > ms_u64 * 10_000 + 20 * TIME_INCREMENT {
                return Err("a timer fired more than twenty ticks late");
            }
            if !signalled() {
                return Err("a fired timer is not signalled");
            }
            time::stall(2 * TIME_INCREMENT / 10);
            if FIRED.load(Ordering::Acquire) != 1 {
                return Err("a one-shot timer fired twice");
            }
        }
        Ok(u32::try_from(delays.len()).unwrap_or(u32::MAX))
    }

    /// A second timer and DPC, for the test that needs two.
    static SECOND: TestTimer = TestTimer(UnsafeCell::new(core::mem::MaybeUninit::uninit()));
    static SECOND_FIRED: AtomicU32 = AtomicU32::new(0);

    /// # Safety
    /// Called as a DPC routine; it dereferences none of its arguments.
    unsafe extern "C" fn second_fired(
        _: *mut KDPC,
        _: *mut c_void,
        _: *mut c_void,
        _: *mut c_void,
    ) {
        SECOND_FIRED.fetch_add(1, Ordering::Release);
    }

    /// Two timers a whole turn of the table apart share a bucket. When the
    /// first is due the second, four seconds off, must stay where it is.
    pub(crate) fn shared_bucket_test() -> Result<(), &'static str> {
        use nk_kcore::TIMER_BUCKETS;
        let second = SECOND.0.get().cast::<KTIMER>();
        // SAFETY: the offset of the second field of the static pair.
        let second_dpc = unsafe { &raw mut (*SECOND.0.get().cast::<(KTIMER, KDPC)>()).1 };
        prepare();
        SECOND_FIRED.store(0, Ordering::Relaxed);
        let turn = (TIMER_BUCKETS as u64 * TIME_INCREMENT) as i64;
        // Raised, so that both are set at the same instant and land in the
        // same bucket.
        let old = irql::raise(irql::DISPATCH_LEVEL);
        // SAFETY: static storage; `second` is not pending.
        unsafe { KeInitializeTimer(second) };
        // SAFETY: static storage; `second_dpc` is not queued.
        unsafe { dpc::KeInitializeDpc(second_dpc, Some(second_fired), core::ptr::null_mut()) };
        // SAFETY: `second` and `second_dpc` were just initialized above.
        unsafe { KeSetTimer(second, in_ms(20) - turn, second_dpc) };
        set(in_ms(20), 0);
        irql::lower(old);
        let first_fired = await_fired(1, 500);
        time::stall(100_000);
        let early = SECOND_FIRED.load(Ordering::Acquire);
        // SAFETY: as above.
        let still_pending = unsafe { KeCancelTimer(second) } != 0;
        if first_fired != 1 {
            return Err("the timer that was due did not fire");
        }
        if early != 0 || !still_pending {
            return Err("a timer fired a turn of the table early, with its bucket-mate");
        }
        Ok(())
    }

    /// Cancelling stops a timer; setting a pending timer replaces its due
    /// time; a system time in the past, or no delay, fires at once.
    pub(crate) fn cancel_test() -> Result<(), &'static str> {
        prepare();
        set(in_ms(30), 0);
        if !cancel() || cancel() {
            return Err("a pending timer was not cancelled exactly once");
        }
        if await_fired(1, 80) != 0 {
            return Err("a cancelled timer fired");
        }
        // Far off, then brought forward.
        set(in_ms(60_000), 0);
        if !set(in_ms(20), 0) {
            return Err("setting a pending timer did not report it pending");
        }
        if signalled() {
            return Err("a timer just set is signalled");
        }
        if await_fired(1, 500) != 1 {
            return Err("a timer set again did not fire at its new time");
        }
        time::stall(50_000);
        if FIRED.load(Ordering::Acquire) != 1 || cancel() {
            return Err("a timer set again kept its old setting too");
        }
        // Already due, as a delay and as a system time.
        set(in_ms(0), 0);
        if FIRED.load(Ordering::Acquire) != 2 || !signalled() {
            return Err("a timer with no delay did not fire at once");
        }
        set((time::system_time() - 10_000_000) as i64, 0);
        if FIRED.load(Ordering::Acquire) != 3 {
            return Err("a timer due at a past system time did not fire at once");
        }
        // A system time ahead.
        let asked = time::interrupt_time();
        set((time::system_time() + 300_000) as i64, 0);
        if await_fired(4, 500) != 4 {
            return Err("a timer due at a system time did not fire");
        }
        if FIRED_AT.load(Ordering::Relaxed) - asked < 300_000 {
            return Err("a timer due at a system time fired early");
        }
        Ok(())
    }

    /// A periodic timer fires again and again, no oftener than its period
    /// allows, until cancelled. Returns the firings in half a second.
    pub(crate) fn periodic_test() -> Result<u32, &'static str> {
        prepare();
        // Period 20 ms: 25 firings in 500 ms, less what tick rounding costs.
        set(in_ms(20), 20);
        time::stall(500_000);
        let was_pending = cancel();
        let fired = FIRED.load(Ordering::Acquire);
        time::stall(100_000);
        if !was_pending {
            return Err("a periodic timer was not pending between firings");
        }
        if FIRED.load(Ordering::Acquire) != fired {
            return Err("a periodic timer fired after it was cancelled");
        }
        if !(12..=26).contains(&fired) {
            return Err("a 20 ms periodic timer did not fire 12 to 26 times in 500 ms");
        }
        // A period shorter than the tick must not starve everything else:
        // the test itself keeps running.
        prepare();
        set(in_ms(1), 1);
        time::stall(200_000);
        cancel();
        if FIRED.load(Ordering::Acquire) < 5 {
            return Err("a 1 ms periodic timer hardly fired");
        }
        Ok(fired)
    }

    /// A timer's DPC may set the timer again. Returns the firings.
    pub(crate) fn chain_test() -> Result<u32, &'static str> {
        prepare();
        CHAIN.store(5, Ordering::Relaxed);
        set(in_ms(1), 0);
        if await_fired(6, 2000) != 6 {
            return Err("a timer set again from its own DPC did not keep firing");
        }
        time::stall(50_000);
        if FIRED.load(Ordering::Acquire) != 6 || cancel() {
            return Err("the chain did not stop");
        }
        Ok(6)
    }

    /// A DPC that sets the test timer on whatever processor it runs on:
    /// timers are set at DISPATCH_LEVEL or below, not from an interrupt.
    static SETTER: TestTimer = TestTimer(UnsafeCell::new(core::mem::MaybeUninit::uninit()));

    /// # Safety
    /// Called as a DPC routine; it dereferences none of its arguments.
    unsafe extern "C" fn set_here(_: *mut KDPC, ms: *mut c_void, _: *mut c_void, _: *mut c_void) {
        set(in_ms(ms.addr() as i64), 0);
        SET_DONE.fetch_add(1, Ordering::Release);
    }

    static SET_DONE: AtomicU32 = AtomicU32::new(0);

    /// Have processor `target` set the test timer `ms` milliseconds ahead.
    fn set_on(target: usize, ms: usize) -> bool {
        fn queue(_: usize) {
            // SAFETY: static storage for a `KDPC`, not queued.
            unsafe {
                let setter = SETTER.0.get().cast::<KDPC>();
                dpc::KeInsertQueueDpc(setter, core::ptr::null_mut(), core::ptr::null_mut());
            }
        }
        let before = SET_DONE.load(Ordering::Acquire);
        // SAFETY: as above; the context carries the delay.
        unsafe {
            dpc::KeInitializeDpc(SETTER.0.get().cast(), Some(set_here), ms as *mut c_void);
        }
        super::super::ipi::call_on(target, queue, 0);
        for _ in 0..1000 {
            if SET_DONE.load(Ordering::Acquire) != before {
                return true;
            }
            time::stall(1000);
        }
        false
    }

    /// A timer set on another processor fires there, and can be cancelled
    /// from here. Returns the processor used.
    pub(crate) fn other_cpu_test() -> Result<u32, &'static str> {
        let target = super::super::smp::online_count_u32() - 1;
        prepare();
        if !set_on(target as usize, 20) {
            return Err("the DPC that sets the timer did not run");
        }
        if await_fired(1, 500) != 1 {
            return Err("a timer set on another processor did not fire");
        }
        if FIRED_ON.load(Ordering::Relaxed) != target {
            return Err("the timer's DPC did not run on the processor that set it");
        }
        if !set_on(target as usize, 60_000) || !cancel() {
            return Err("a timer pending on another processor could not be cancelled");
        }
        Ok(target)
    }

    /// SMP cancel-vs-expiry race test: repeatedly arm a DPC-less timer
    /// on another processor with a short deadline, cancel it via
    /// `KeCancelTimer`, and immediately poison its storage; verify no late
    /// expiry write corrupts the poisoned bytes.
    pub(crate) fn cancel_race_test() -> Result<u32, &'static str> {
        const ROUNDS: u32 = 40;
        let target = super::super::smp::online_count().saturating_sub(1);
        static RACE_ARMED: AtomicU32 = AtomicU32::new(0);
        static RACE_DPC: TestTimer = TestTimer(UnsafeCell::new(core::mem::MaybeUninit::uninit()));

        /// # Safety
        /// Called as a DPC routine with a live `KTIMER` pointer in `arg`.
        unsafe extern "C" fn arm_dpc(
            _: *mut KDPC,
            arg: *mut c_void,
            _: *mut c_void,
            _: *mut c_void,
        ) {
            // SAFETY: caller keeps the `KTIMER` live until `KeCancelTimer` returns.
            unsafe {
                let _ = KeSetTimerEx(arg.cast::<KTIMER>(), -10_000, 0, core::ptr::null_mut());
            }
            RACE_ARMED.fetch_add(1, Ordering::Release);
        }

        fn queue_on_target(ptr: usize) {
            let dpc_ptr = RACE_DPC.0.get().cast::<KDPC>();
            // SAFETY: `RACE_DPC` is static storage for a `KDPC`, not currently queued.
            unsafe { dpc::KeInitializeDpc(dpc_ptr, Some(arm_dpc), ptr as *mut c_void) };
            // SAFETY: `dpc_ptr` was just initialized above.
            unsafe { dpc::KeInsertQueueDpc(dpc_ptr, core::ptr::null_mut(), core::ptr::null_mut()) };
        }

        for round in 0..ROUNDS {
            let mut kt = core::mem::MaybeUninit::<KTIMER>::uninit();
            let kt_ptr = kt.as_mut_ptr();
            // SAFETY: `kt_ptr` is valid aligned storage for `KTIMER`.
            unsafe { KeInitializeTimerEx(kt_ptr, 0) };
            let before = RACE_ARMED.load(Ordering::Acquire);
            super::super::ipi::call_on(target, queue_on_target, kt_ptr as usize);
            while RACE_ARMED.load(Ordering::Acquire) == before {
                core::hint::spin_loop();
            }
            // Spin briefly to overlap with expiry DPC firing on `target`.
            if round % 2 == 0 {
                time::stall(1_000);
            }
            // SAFETY: `kt_ptr` is initialized and live.
            let _ = unsafe { KeCancelTimer(kt_ptr) };
            // Immediately poison the entire `KTIMER` struct as a driver freeing
            // pool/stack memory would, then stall and verify zero late writes.
            let bytes = kt_ptr.cast::<u8>();
            // SAFETY: `KeCancelTimer` must have waited out any in-flight expiry on `kt_ptr`.
            unsafe { bytes.write_bytes(0xA5, size_of::<KTIMER>()) };
            time::stall(2_000);
            for i in 0..size_of::<KTIMER>() {
                let byte_ptr = bytes.wrapping_add(i);
                // SAFETY: `i < size_of::<KTIMER>()` within this frame's `kt` storage.
                let val = unsafe { byte_ptr.read_volatile() };
                if val != 0xA5 {
                    return Err("expiry wrote into KTIMER after KeCancelTimer returned");
                }
            }
        }
        Ok(ROUNDS)
    }
}
#[cfg(feature = "selftest")]
pub(crate) use embedded_tests::*;
