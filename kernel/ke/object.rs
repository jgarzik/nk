//! Dispatcher objects: what a thread can wait on.
//!
//! Every such object begins with a `DISPATCHER_HEADER`: its type, a
//! signal state, and the list of wait blocks of the threads waiting for
//! it. The driver owns the object; NK reads and writes it through the
//! driver's pointer, under the object's own lock, which is bit 7 of the
//! header's type byte, as on Windows.
//!
//! An object's lock covers its signal state, its wait list, and the wait
//! blocks linked into that list. It is taken at `DISPATCH_LEVEL`, before
//! any ranked lock, and no thread is made ready with one held: a waker
//! collects the threads it has claimed and readies them after letting
//! go (`doc/LOCKING.md`).

use super::{mutex, spinlock, thread};
use core::sync::atomic::{AtomicI32, AtomicU8, Ordering};
use nk_ntabi::ke::{
    DISPATCHER_HEADER, EVENT_SYNCHRONIZATION_OBJECT, KWAIT_BLOCK, LIST_ENTRY, MUTANT_OBJECT,
    OBJECT_LOCK, SEMAPHORE_OBJECT, TIMER_SYNCHRONIZATION_OBJECT, WAIT_BLOCK_ACTIVE,
    WAIT_BLOCK_INACTIVE,
};

/// # Safety
/// `object` points to a live dispatcher object.
unsafe fn type_byte<'a>(object: *mut DISPATCHER_HEADER) -> &'a AtomicU8 {
    // SAFETY: per the contract; `DISPATCHER_HEADER.Type` is `AtomicU8`.
    unsafe { &(*object).Type }
}

/// The object's signal state (internal to `ke::object`; external writers must
/// go through [`ObjectLock`] methods and lockless readers through
/// [`read_signal`]).
///
/// # Safety
/// `object` points to a live dispatcher object.
unsafe fn signal<'a>(object: *mut DISPATCHER_HEADER) -> &'a AtomicI32 {
    // SAFETY: per the contract; `DISPATCHER_HEADER.SignalState` is `AtomicI32`.
    unsafe { &(*object).SignalState }
}

/// Lockless foreign-reader peek of a dispatcher object's `SignalState`
/// (`KeReadStateEvent`, `KeReadStateMutant`, `KeReadStateSemaphore`, etc.).
///
/// # Safety
/// `object` points to a live dispatcher object.
#[inline]
pub unsafe fn read_signal(object: *const DISPATCHER_HEADER) -> i32 {
    // SAFETY: per the contract; `SignalState` is `AtomicI32`, pairing with
    // `Ordering::Release` updates under `ObjectLock`.
    unsafe { (*object).SignalState.load(Ordering::Acquire) }
}

/// `KWAIT_BLOCK.WaitType`: the block is part of a wait for all.
const WAIT_ALL: u8 = 0;
/// `KWAIT_BLOCK.WaitType`: the block belongs to a `WaitCompletionPacket` (`ex::tp`).
pub const WAIT_WCP: u8 = 2;

/// Zero-sized lock tag for fields guarded by a dispatcher object's [`ObjectLock`].
pub(super) struct ObjectLockTag;

/// An object's lock, held at `DISPATCH_LEVEL` and tracked in the processor's
/// held-lock stack at [`Rank::DispatcherObject`](super::Rank::DispatcherObject)
/// until dropped.
pub struct ObjectLock {
    object: *mut DISPATCHER_HEADER,
    old_irql: u8,
    /// When `Some(prev_id)`, acquired as part of a strictly ascending
    /// address-ordered `WaitAll` set (`prev_id` is `0` for the first lock).
    sorted_prev: Option<usize>,
}

// SAFETY: holding an `ObjectLock` provides exclusive access to the fields of
// the locked dispatcher object; callers (`Thread::lock_meta`) always acquire
// the lock of the same object whose `LockedCell` they access.
unsafe impl nk_ke::LockRead<ObjectLockTag> for ObjectLock {}
// SAFETY: as above.
unsafe impl nk_ke::LockWrite<ObjectLockTag> for ObjectLock {}

impl ObjectLock {
    /// # Safety
    /// `object` points to a dispatcher object that stays valid for as
    /// long as the lock is held.
    pub unsafe fn take(object: *mut DISPATCHER_HEADER) -> Self {
        let old_irql = spinlock::enter_object_lock(object.addr());
        // SAFETY: per the contract.
        let byte = unsafe { type_byte(object) };
        while byte.fetch_or(OBJECT_LOCK, Ordering::Acquire) & OBJECT_LOCK != 0 {
            core::hint::spin_loop();
        }
        Self {
            object,
            old_irql,
            sorted_prev: None,
        }
    }

    /// Take a dispatcher object lock as part of a strictly ascending
    /// address-ordered `WaitAll` set.
    ///
    /// # Safety
    /// Same as [`take`](Self::take); the caller must acquire all objects in
    /// strictly ascending address order and release them in strict LIFO order.
    pub unsafe fn take_sorted(object: *mut DISPATCHER_HEADER) -> Self {
        let (old_irql, prev_id) = spinlock::enter_object_lock_sorted(object.addr());
        // SAFETY: per the contract.
        let byte = unsafe { type_byte(object) };
        while byte.fetch_or(OBJECT_LOCK, Ordering::Acquire) & OBJECT_LOCK != 0 {
            core::hint::spin_loop();
        }
        Self {
            object,
            old_irql,
            sorted_prev: Some(prev_id),
        }
    }

    /// Read this locked object's `SignalState`.
    #[inline]
    pub fn signal_state(&self) -> i32 {
        // SAFETY: `self.object` stays live for the duration of `self`, and
        // `self` holds `OBJECT_LOCK`.
        unsafe { (*self.object).SignalState.load(Ordering::Relaxed) }
    }

    /// Replace this locked object's `SignalState` with `value`, returning the
    /// previous state. Uses `Ordering::Release` so lockless readers via
    /// [`read_signal`] observe prior writes.
    #[inline]
    pub fn set_signal_state(&self, value: i32) -> i32 {
        // SAFETY: `self.object` stays live for the duration of `self`, and
        // `self` holds `OBJECT_LOCK`.
        unsafe { (*self.object).SignalState.swap(value, Ordering::Release) }
    }

    /// Add `delta` to this locked object's `SignalState`, returning the
    /// previous state.
    #[inline]
    pub fn add_signal_state(&self, delta: i32) -> i32 {
        // SAFETY: `self.object` stays live for the duration of `self`, and
        // `self` holds `OBJECT_LOCK`.
        unsafe {
            (*self.object)
                .SignalState
                .fetch_add(delta, Ordering::Release)
        }
    }

    /// Subtract `delta` from this locked object's `SignalState`, returning the
    /// previous state.
    #[inline]
    pub fn sub_signal_state(&self, delta: i32) -> i32 {
        // SAFETY: `self.object` stays live for the duration of `self`, and
        // `self` holds `OBJECT_LOCK`.
        unsafe {
            (*self.object)
                .SignalState
                .fetch_sub(delta, Ordering::Release)
        }
    }
}

impl Drop for ObjectLock {
    fn drop(&mut self) {
        // SAFETY: the object was live when the lock was taken and stays
        // so while it is held.
        unsafe { type_byte(self.object) }.fetch_and(!OBJECT_LOCK, Ordering::Release);
        match self.sorted_prev {
            Some(prev_id) => {
                spinlock::leave_object_lock_sorted(self.object.addr(), prev_id, self.old_irql)
            }
            None => spinlock::leave_object_lock(self.object.addr(), self.old_irql),
        }
    }
}

/// What kind of object this is.
///
/// # Safety
/// `object` points to a live dispatcher object.
unsafe fn kind(object: *mut DISPATCHER_HEADER) -> u8 {
    // SAFETY: per the contract.
    unsafe { type_byte(object) }.load(Ordering::Relaxed) & !OBJECT_LOCK
}

/// Whether `thread` may take the object as it stands: it is signalled,
/// or it is a mutex the thread already owns.
///
/// # Safety
/// `object` is live and its lock is held.
pub unsafe fn available(object: *mut DISPATCHER_HEADER, thread: *mut thread::Thread) -> bool {
    // SAFETY: per the contract.
    unsafe {
        let k = kind(object);
        if k == nk_ntabi::ke::QUEUE_OBJECT {
            let q = object.cast::<nk_ntabi::ke::KQUEUE>();
            let rundown = ((*q).Header.TimerMiscFlags.load(Ordering::Relaxed)
                & super::queue::QUEUE_RUNDOWN)
                != 0;
            return rundown
                || (signal(object).load(Ordering::Relaxed) > 0
                    && (*q).CurrentCount < (*q).MaximumCount);
        }
        signal(object).load(Ordering::Relaxed) > 0
            || (k == MUTANT_OBJECT && mutex::owner(object.cast()) == thread)
    }
}

/// True if `object` is an abandoned mutant (`MutantFlags & 1 != 0`).
///
/// # Safety
/// `object` is live and its lock is held.
pub unsafe fn is_abandoned_mutant(object: *mut DISPATCHER_HEADER) -> bool {
    // SAFETY: per the contract.
    unsafe { kind(object) == MUTANT_OBJECT && mutex::is_abandoned(object.cast()) }
}

/// Why a caller is consuming a dispatcher object in [`take`].
///
/// Consuming on behalf of a waiting thread requires presenting `&WaitClaim`,
/// making "claim the wait register, then take the object" the only order that
/// compiles.
pub enum TakeReason<'a> {
    /// A waiting thread whose [`nk_ke::WaitRegister`] was just claimed.
    Waiter(*mut thread::Thread, &'a nk_ke::WaitClaim),
    /// A wait completion packet (`WAIT_WCP`), which has no waiting thread and
    /// never acquires mutants.
    Wcp,
}

/// Consume a dispatcher object on behalf of `reason`: decrement a
/// synchronization event/timer/semaphore signal or assign mutant ownership.
/// Returns `true` if an abandoned mutant was acquired (clearing its abandoned
/// bit).
///
/// # Safety
/// `object` is live, its lock is held, and it is `available` for `reason`.
pub unsafe fn take(object: *mut DISPATCHER_HEADER, reason: TakeReason<'_>) -> bool {
    // SAFETY: per the contract.
    unsafe {
        match (kind(object), reason) {
            (EVENT_SYNCHRONIZATION_OBJECT | SEMAPHORE_OBJECT | TIMER_SYNCHRONIZATION_OBJECT, _) => {
                signal(object).fetch_sub(1, Ordering::Relaxed);
                false
            }
            (MUTANT_OBJECT, TakeReason::Waiter(thread, _claim)) => {
                mutex::taken(object.cast(), thread)
            }
            _ => false,
        }
    }
}

/// Make an object's wait list empty.
///
/// # Safety
/// `object` points to writable storage for a dispatcher object nothing
/// waits on.
pub unsafe fn init_wait_list(object: *mut DISPATCHER_HEADER) {
    // SAFETY: per the contract. An empty list points at itself.
    unsafe {
        let head = &raw mut (*object).WaitListHead;
        head.write(LIST_ENTRY {
            Flink: head,
            Blink: head,
        });
    }
}

/// Link `block`, already filled in, at the end of the object's wait
/// list.
///
/// # Safety
/// `object` is live and its lock is held; `block` is a wait block of a
/// live thread, linked nowhere.
pub unsafe fn link(object: *mut DISPATCHER_HEADER, block: *mut KWAIT_BLOCK) {
    // SAFETY: per the contract; the list is circular through the head.
    unsafe {
        let head = &raw mut (*object).WaitListHead;
        let entry = block.cast::<LIST_ENTRY>();
        let last = (*head).Blink;
        entry.write(LIST_ENTRY {
            Flink: head,
            Blink: last,
        });
        (&raw mut (*last).Flink).write(entry);
        (&raw mut (*head).Blink).write(entry);
        (&raw mut (*block).BlockState).write(WAIT_BLOCK_ACTIVE);
    }
}

/// Unlink `block` from the object it is linked on, if it still is.
///
/// # Safety
/// The lock of the object `block` was linked on is held.
pub unsafe fn unlink(block: *mut KWAIT_BLOCK) {
    // SAFETY: per the contract; a linked block's neighbours are live.
    unsafe {
        if (&raw const (*block).BlockState).read() != WAIT_BLOCK_ACTIVE {
            return;
        }
        let LIST_ENTRY { Flink, Blink } = block.cast::<LIST_ENTRY>().read();
        (&raw mut (*Blink).Flink).write(Flink);
        (&raw mut (*Flink).Blink).write(Blink);
        (&raw mut (*block).BlockState).write(WAIT_BLOCK_INACTIVE);
    }
}

/// Threads a waker has claimed and must make ready, plus any wait completion
/// packets fired by the signal, once it has let go of the object.
#[must_use = "claimed threads sleep for ever unless they are made ready"]
pub struct Woken {
    threads: *mut thread::Thread,
    wcps: *mut crate::ex::tp::WaitCompletionPacket,
}

impl Woken {
    pub const fn none() -> Self {
        Self {
            threads: core::ptr::null_mut(),
            wcps: core::ptr::null_mut(),
        }
    }

    /// Make claimed threads ready and fire associated wait completion packets.
    /// No object lock may be held.
    pub fn ready(self) {
        self.ready_with_boost(0);
    }

    /// As [`ready`](Self::ready), applying a Windows dynamic priority `boost`
    /// (`IO_*_INCREMENT`) to each claimed thread before making it ready.
    pub fn ready_with_boost(self, boost: i8) {
        let mut next = self.threads;
        while !next.is_null() {
            let thread = next;
            // SAFETY: claimed asleep, the thread is this waker's alone
            // until it is made ready; its link was written in `satisfy`.
            unsafe {
                next = thread::take_wake_link(thread);
                if boost > 0 {
                    thread::boost_priority(thread, boost);
                }
                thread::make_ready(thread);
            }
        }
        let mut wcp = self.wcps;
        while !wcp.is_null() {
            let cur = wcp;
            // SAFETY: `cur` was unlinked and owns a reference transferred from `satisfy`.
            unsafe {
                wcp = crate::ex::tp::take_wcp_wake_link(cur);
                crate::ex::tp::fire_wcp(cur);
            }
        }
    }
}

/// Let waiting threads take what the object's signal state allows, in
/// the order they began waiting. Each is claimed with its wait block's
/// key as the status its wait returns, and takes the object as it is
/// claimed: a mutex has its new owner before that owner has run.
///
/// # Safety
/// `object` is live and its lock is held.
pub unsafe fn satisfy(object: *mut DISPATCHER_HEADER) -> Woken {
    let mut woken = Woken::none();
    // SAFETY: per the contract. Linked blocks belong to live threads or WCPs:
    // a thread unlinks its blocks, under this lock, before its wait returns.
    unsafe {
        let state = signal(object);
        let head = &raw mut (*object).WaitListHead;
        let mut entry = (*head).Flink;
        while entry != head && state.load(Ordering::Relaxed) > 0 {
            if entry.is_null()
                || entry.addr() < 0xffff_8000_0000_0000
                || !entry.addr().is_multiple_of(8)
            {
                let pid = crate::ps::process::PsGetCurrentProcessId().addr();
                crate::kd::bugcheck(format_args!(
                    "ke::object::satisfy: bad wait entry={entry:p} on obj={object:p} kind={:#x} head={head:p} flink={:p} blink={:p} pid={pid}",
                    kind(object),
                    (*head).Flink,
                    (*head).Blink
                ));
            }
            let block = entry.cast::<KWAIT_BLOCK>();
            entry = (*entry).Flink;
            let wait_type = (&raw const (*block).WaitType).read();
            if wait_type == WAIT_WCP {
                let wcp = (&raw const (*block).Thread)
                    .read()
                    .cast::<crate::ex::tp::WaitCompletionPacket>();
                unlink(block);
                if kind(object) != MUTANT_OBJECT {
                    take(object, TakeReason::Wcp);
                }
                crate::ex::tp::set_wcp_wake_link(wcp, woken.wcps);
                woken.wcps = wcp;
                continue;
            }
            let waiter = (&raw const (*block).Thread).read().cast::<thread::Thread>();
            let key = u32::from((&raw const (*block).WaitKey).read());
            let claim_status = if wait_type != WAIT_ALL && is_abandoned_mutant(object) {
                (nk_ntabi::status::STATUS_ABANDONED_WAIT_0 as u32).wrapping_add(key)
            } else {
                key
            };
            // A thread already woken by something else keeps its block
            // here until it gets round to unlinking it: pass over it.
            let Some(claim) = thread::wait_register(waiter).claim(claim_status) else {
                continue;
            };
            unlink(block);
            // A thread waiting for all of several objects takes them
            // itself, all or none, when it has looked: it is only woken.
            if (&raw const (*block).WaitType).read() != WAIT_ALL {
                let _ = take(object, TakeReason::Waiter(waiter, &claim));
            }
            if claim.is_asleep() {
                thread::set_wake_link(waiter, woken.threads);
                woken.threads = waiter;
            }
        }
    }
    woken
}

/// Wake at most one waiting thread on `object` (used by `KQUEUE` to wake a
/// single worker when a concurrency slot and queued entry are available).
///
/// # Safety
/// `object` is live and its lock is held.
pub unsafe fn satisfy_one(object: *mut DISPATCHER_HEADER) -> Woken {
    let mut woken = Woken::none();
    // SAFETY: per the contract.
    unsafe {
        let head = &raw mut (*object).WaitListHead;
        let mut entry = (*head).Flink;
        while entry != head {
            let block = entry.cast::<KWAIT_BLOCK>();
            entry = (*entry).Flink;
            if (&raw const (*block).WaitType).read() == WAIT_WCP {
                continue;
            }
            let waiter = (&raw const (*block).Thread).read().cast::<thread::Thread>();
            let key = u32::from((&raw const (*block).WaitKey).read());
            let Some(claim) = thread::wait_register(waiter).claim(key) else {
                continue;
            };
            unlink(block);
            if claim.is_asleep() {
                thread::set_wake_link(waiter, woken.threads);
                woken.threads = waiter;
            }
            break;
        }
    }
    woken
}

/// Claim and wake every thread waiting on `object` with `status` (e.g.
/// `STATUS_ABANDONED` when `KeRundownQueue` runs down a queue).
///
/// # Safety
/// `object` is live and its lock is held.
pub unsafe fn abandon_all(object: *mut DISPATCHER_HEADER, status: u32) -> Woken {
    let mut woken = Woken::none();
    // SAFETY: per the contract.
    unsafe {
        let head = &raw mut (*object).WaitListHead;
        let mut entry = (*head).Flink;
        while entry != head {
            let block = entry.cast::<KWAIT_BLOCK>();
            entry = (*entry).Flink;
            if (&raw const (*block).WaitType).read() == WAIT_WCP {
                continue;
            }
            let waiter = (&raw const (*block).Thread).read().cast::<thread::Thread>();
            let Some(claim) = thread::wait_register(waiter).claim(status) else {
                continue;
            };
            unlink(block);
            if claim.is_asleep() {
                thread::set_wake_link(waiter, woken.threads);
                woken.threads = waiter;
            }
        }
    }
    woken
}
