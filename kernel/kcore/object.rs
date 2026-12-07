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
use core::sync::atomic::{AtomicU8, Ordering};
use nk_ntabi::ke::{
    DISPATCHER_HEADER, EVENT_SYNCHRONIZATION_OBJECT, KWAIT_BLOCK, LIST_ENTRY, MUTANT_OBJECT,
    OBJECT_LOCK, SEMAPHORE_OBJECT, TIMER_SYNCHRONIZATION_OBJECT, WAIT_BLOCK_ACTIVE,
    WAIT_BLOCK_INACTIVE,
};

/// # Safety
/// `object` points to a live dispatcher object.
unsafe fn type_byte<'a>(object: *mut DISPATCHER_HEADER) -> &'a AtomicU8 {
    // SAFETY: `object` is a live dispatcher object; `DISPATCHER_HEADER.Type` is `AtomicU8`.
    unsafe { &(*object).Type }
}

/// Lockless foreign-reader peek of a dispatcher object's `SignalState`
/// (`KeReadStateEvent`, `KeReadStateMutant`, `KeReadStateSemaphore`, etc.).
///
/// # Safety
/// `object` points to a live dispatcher object.
#[inline]
pub(crate) unsafe fn read_signal(object: *const DISPATCHER_HEADER) -> i32 {
    // SAFETY: per the contract; `SignalState` is `AtomicI32`, pairing with
    // `Ordering::Release` updates under `ObjectLock`.
    unsafe { (*object).SignalState.load(Ordering::Acquire) }
}

/// `KWAIT_BLOCK.WaitType`: the block is part of a wait for all.
const WAIT_ALL: u8 = 0;
/// `KWAIT_BLOCK.WaitType`: the block belongs to a `WaitCompletionPacket` (`ex::tp`).
pub(crate) const WAIT_WCP: u8 = 2;

/// An object's lock, held at `DISPATCH_LEVEL`, tracked in the processor's
/// held-lock stack at [`Rank::DispatcherObject`](super::Rank::DispatcherObject),
/// and counted as an active spin guard until dropped.
///
/// # Invariants
/// - `object` points to a live `DISPATCHER_HEADER` whose `OBJECT_LOCK` bit is
///   exclusively held by this processor until `Drop`.
/// - `!Send` keeps release on the acquiring processor.
#[must_use = "dropping ObjectLock immediately releases the dispatcher lock"]
pub(crate) struct ObjectLock {
    object: *mut DISPATCHER_HEADER,
    old_irql: u8,
    irql_depth: u8,
    /// When `Some(prev_id)`, acquired as part of a strictly ascending
    /// address-ordered `WaitAll` set (`prev_id` is `0` for the first lock).
    sorted_prev: Option<usize>,
    _not_send: core::marker::PhantomData<*mut ()>,
}

impl ObjectLock {
    /// # Safety
    /// `object` points to a dispatcher object that stays valid for as
    /// long as the lock is held.
    pub(crate) unsafe fn take(object: *mut DISPATCHER_HEADER) -> Self {
        let (old_irql, irql_depth) = spinlock::enter_object_lock(object.addr());
        // SAFETY: `object` stays live for the duration of `Self`.
        let byte = unsafe { type_byte(object) };
        while byte.fetch_or(OBJECT_LOCK, Ordering::Acquire) & OBJECT_LOCK != 0 {
            core::hint::spin_loop();
        }
        Self {
            object,
            old_irql,
            irql_depth,
            sorted_prev: None,
            _not_send: core::marker::PhantomData,
        }
    }

    /// Take a dispatcher object lock as part of a strictly ascending
    /// address-ordered `WaitAll` set.
    ///
    /// # Safety
    /// Same as [`take`](Self::take); the caller must acquire all objects in
    /// strictly ascending address order and release them in strict LIFO order.
    pub(crate) unsafe fn take_sorted(object: *mut DISPATCHER_HEADER) -> Self {
        let (old_irql, prev_id, irql_depth) = spinlock::enter_object_lock_sorted(object.addr());
        // SAFETY: `object` stays live for the duration of `Self`.
        let byte = unsafe { type_byte(object) };
        while byte.fetch_or(OBJECT_LOCK, Ordering::Acquire) & OBJECT_LOCK != 0 {
            core::hint::spin_loop();
        }
        Self {
            object,
            old_irql,
            irql_depth,
            sorted_prev: Some(prev_id),
            _not_send: core::marker::PhantomData,
        }
    }

    /// Dispatcher object type byte with the `OBJECT_LOCK` bit masked off.
    #[inline]
    fn kind(&self) -> u8 {
        // SAFETY: `self.object` stays live for the duration of `self`.
        unsafe { (*self.object).Type.load(Ordering::Relaxed) & !OBJECT_LOCK }
    }

    /// Read this locked object's `SignalState`.
    #[inline]
    pub(crate) fn signal_state(&self) -> i32 {
        // SAFETY: `self.object` stays live for the duration of `self`, and
        // `self` holds `OBJECT_LOCK`.
        unsafe { (*self.object).SignalState.load(Ordering::Relaxed) }
    }

    /// Replace this locked object's `SignalState` with `value`, returning the
    /// previous state. Uses `Ordering::Release` so lockless readers via
    /// [`read_signal`] observe prior writes.
    #[inline]
    pub(crate) fn set_signal_state(&self, value: i32) -> i32 {
        // SAFETY: `self.object` stays live for the duration of `self`, and
        // `self` holds `OBJECT_LOCK`.
        unsafe { (*self.object).SignalState.swap(value, Ordering::Release) }
    }

    /// Add `delta` to this locked object's `SignalState`, returning the
    /// previous state.
    #[inline]
    pub(crate) fn add_signal_state(&self, delta: i32) -> i32 {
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
    pub(crate) fn sub_signal_state(&self, delta: i32) -> i32 {
        // SAFETY: `self.object` stays live for the duration of `self`, and
        // `self` holds `OBJECT_LOCK`.
        unsafe {
            (*self.object)
                .SignalState
                .fetch_sub(delta, Ordering::Release)
        }
    }

    /// Whether `self`'s wait list has no linked wait blocks.
    #[inline]
    pub(crate) fn wait_list_empty(&self) -> bool {
        // SAFETY: `self` holds `OBJECT_LOCK` on the live `DISPATCHER_HEADER`.
        unsafe {
            let head = &raw const (*self.object).WaitListHead;
            (*head).Flink == head.cast_mut() && (*head).Blink == head.cast_mut()
        }
    }

    /// True if this locked object is an abandoned mutant (`MutantFlags & 1 != 0`).
    #[inline]
    pub(crate) fn is_abandoned_mutant(&self) -> bool {
        // SAFETY: `self` holds `OBJECT_LOCK` on a live dispatcher object.
        self.kind() == MUTANT_OBJECT && unsafe { mutex::is_abandoned(self.object.cast()) }
    }

    /// Whether `thread` may take this locked object as it stands: it is
    /// signalled, or it is a mutex the thread already owns.
    ///
    /// # Safety
    /// `thread` points to a live `Thread`.
    pub(crate) unsafe fn available(&self, thread: *mut thread::Thread) -> bool {
        let k = self.kind();
        // SAFETY: `self` holds `OBJECT_LOCK` on a live dispatcher object.
        unsafe {
            if k == nk_ntabi::ke::QUEUE_OBJECT {
                let q = self.object.cast::<nk_ntabi::ke::KQUEUE>();
                let rundown = ((*q).Header.TimerMiscFlags.load(Ordering::Relaxed)
                    & super::queue::QUEUE_RUNDOWN)
                    != 0;
                return rundown
                    || (self.signal_state() > 0 && (*q).CurrentCount < (*q).MaximumCount);
            }
            self.signal_state() > 0
                || (k == MUTANT_OBJECT && mutex::owner(self.object.cast()) == thread)
        }
    }

    /// Consume this locked dispatcher object on behalf of `reason`: decrement a
    /// synchronization event/timer/semaphore signal or assign mutant ownership.
    /// Returns `true` if an abandoned mutant was acquired.
    ///
    /// # Safety
    /// Any thread pointer inside `reason` is live, and this object is available
    /// for `reason`.
    pub(crate) unsafe fn take_object(&self, reason: TakeReason<'_>) -> bool {
        // SAFETY: `self` holds `OBJECT_LOCK` on a live dispatcher object.
        unsafe {
            match (self.kind(), reason) {
                (
                    EVENT_SYNCHRONIZATION_OBJECT | SEMAPHORE_OBJECT | TIMER_SYNCHRONIZATION_OBJECT,
                    _,
                ) => {
                    (*self.object).SignalState.fetch_sub(1, Ordering::Relaxed);
                    false
                }
                (MUTANT_OBJECT, TakeReason::Waiter(thread, _claim)) => {
                    mutex::taken(self.object.cast(), thread)
                }
                _ => false,
            }
        }
    }

    /// Link `block`, already filled in, at the end of this locked object's wait
    /// list.
    ///
    /// # Safety
    /// `block` is a wait block of a live thread or WCP, currently unlinked.
    pub(crate) unsafe fn link(&self, block: *mut KWAIT_BLOCK) {
        // SAFETY: `self` holds `OBJECT_LOCK`; the list is circular through the head.
        unsafe {
            let head = &raw mut (*self.object).WaitListHead;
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

    /// Unlink `block` from this locked object's wait list, if it is still linked.
    ///
    /// # Safety
    /// `block` was linked on this object (or is already inactive).
    pub(crate) unsafe fn unlink(&self, block: *mut KWAIT_BLOCK) {
        // SAFETY: `self` holds `OBJECT_LOCK`; any linked block's neighbours are live.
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

    /// Let waiting threads take what this locked object's signal state allows,
    /// in FIFO order.
    pub(crate) fn satisfy(&self) -> Woken {
        let mut woken = Woken::none();
        // SAFETY: `self` holds `OBJECT_LOCK`. Every linked wait block belongs
        // to a live thread or WCP (threads unlink under `OBJECT_LOCK` before
        // returning from wait).
        unsafe {
            let state = &(*self.object).SignalState;
            let head = &raw mut (*self.object).WaitListHead;
            let mut entry = (*head).Flink;
            while entry != head && state.load(Ordering::Relaxed) > 0 {
                if entry.is_null()
                    || entry.addr() < 0xffff_8000_0000_0000
                    || !entry.addr().is_multiple_of(8)
                {
                    let pid = crate::process::process::PsGetCurrentProcessId().addr();
                    crate::debug::bugcheck(format_args!(
                        "ke::object::satisfy: bad wait entry={entry:p} on obj={:p} kind={:#x} head={head:p} flink={:p} blink={:p} pid={pid}",
                        self.object,
                        self.kind(),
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
                        .cast::<crate::executive::tp::WaitCompletionPacket>();
                    self.unlink(block);
                    if self.kind() != MUTANT_OBJECT {
                        self.take_object(TakeReason::Wcp);
                    }
                    crate::executive::tp::set_wcp_wake_link(wcp, woken.wcps);
                    woken.wcps = wcp;
                    continue;
                }
                let waiter = (&raw const (*block).Thread).read().cast::<thread::Thread>();
                let key = u32::from((&raw const (*block).WaitKey).read());
                let claim_status = if wait_type != WAIT_ALL && self.is_abandoned_mutant() {
                    (nk_ntabi::status::STATUS_ABANDONED_WAIT_0 as u32).wrapping_add(key)
                } else {
                    key
                };
                // A thread already woken by something else keeps its block
                // here until it gets round to unlinking it: pass over it.
                let Some(claim) = (&*waiter).wait_register().claim(claim_status) else {
                    continue;
                };
                self.unlink(block);
                // A thread waiting for all of several objects takes them
                // itself, all or none, when it has looked: it is only woken.
                if (&raw const (*block).WaitType).read() != WAIT_ALL {
                    let _ = self.take_object(TakeReason::Waiter(waiter, &claim));
                }
                if claim.is_asleep() {
                    thread::set_wake_link(waiter, woken.threads);
                    woken.threads = waiter;
                }
            }
        }
        woken
    }

    /// Wake at most one waiting thread on this locked object (used by `KQUEUE`).
    pub(crate) fn satisfy_one(&self) -> Woken {
        let mut woken = Woken::none();
        // SAFETY: `self` holds `OBJECT_LOCK`; every linked block belongs to a live thread/WCP.
        unsafe {
            let head = &raw mut (*self.object).WaitListHead;
            let mut entry = (*head).Flink;
            while entry != head {
                let block = entry.cast::<KWAIT_BLOCK>();
                entry = (*entry).Flink;
                if (&raw const (*block).WaitType).read() == WAIT_WCP {
                    continue;
                }
                let waiter = (&raw const (*block).Thread).read().cast::<thread::Thread>();
                let key = u32::from((&raw const (*block).WaitKey).read());
                let Some(claim) = (&*waiter).wait_register().claim(key) else {
                    continue;
                };
                self.unlink(block);
                if claim.is_asleep() {
                    thread::set_wake_link(waiter, woken.threads);
                    woken.threads = waiter;
                }
                break;
            }
        }
        woken
    }

    /// Claim and wake every thread waiting on this locked object with `status`
    /// (e.g. `STATUS_ABANDONED` when `KeRundownQueue` runs down a queue).
    pub(crate) fn abandon_all(&self, status: u32) -> Woken {
        let mut woken = Woken::none();
        // SAFETY: `self` holds `OBJECT_LOCK`; every linked block belongs to a live thread/WCP.
        unsafe {
            let head = &raw mut (*self.object).WaitListHead;
            let mut entry = (*head).Flink;
            while entry != head {
                let block = entry.cast::<KWAIT_BLOCK>();
                entry = (*entry).Flink;
                if (&raw const (*block).WaitType).read() == WAIT_WCP {
                    continue;
                }
                let waiter = (&raw const (*block).Thread).read().cast::<thread::Thread>();
                let Some(claim) = (&*waiter).wait_register().claim(status) else {
                    continue;
                };
                self.unlink(block);
                if claim.is_asleep() {
                    thread::set_wake_link(waiter, woken.threads);
                    woken.threads = waiter;
                }
            }
        }
        woken
    }
}

impl Drop for ObjectLock {
    fn drop(&mut self) {
        // SAFETY: the object was live when the lock was taken and stays
        // so while it is held.
        unsafe { type_byte(self.object) }.fetch_and(!OBJECT_LOCK, Ordering::Release);
        match self.sorted_prev {
            Some(prev_id) => spinlock::leave_object_lock_sorted(
                self.object.addr(),
                prev_id,
                self.old_irql,
                self.irql_depth,
            ),
            None => spinlock::leave_object_lock(self.object.addr(), self.old_irql, self.irql_depth),
        }
    }
}

/// Why a caller is consuming a dispatcher object in [`ObjectLock::take_object`].
///
/// Consuming on behalf of a waiting thread requires presenting `&WaitClaim`,
/// making "claim the wait register, then take the object" the only order that
/// compiles.
pub(crate) enum TakeReason<'a> {
    /// A waiting thread whose [`nk_kcore::WaitRegister`] was just claimed.
    Waiter(*mut thread::Thread, &'a nk_kcore::WaitClaim),
    /// A wait completion packet (`WAIT_WCP`), which has no waiting thread and
    /// never acquires mutants.
    Wcp,
}

/// Make an object's wait list empty.
///
/// # Safety
/// `object` points to writable storage for a dispatcher object nothing
/// waits on.
pub(crate) unsafe fn init_wait_list(object: *mut DISPATCHER_HEADER) {
    // SAFETY: caller guarantees exclusive writable storage for `object`.
    unsafe {
        let head = &raw mut (*object).WaitListHead;
        head.write(LIST_ENTRY {
            Flink: head,
            Blink: head,
        });
    }
}

/// Threads a waker has claimed and must make ready, plus any wait completion
/// packets fired by the signal, once it has let go of the object.
#[must_use = "claimed threads sleep for ever unless they are made ready"]
pub(crate) struct Woken {
    threads: *mut thread::Thread,
    wcps: *mut crate::executive::tp::WaitCompletionPacket,
}

impl Woken {
    pub(crate) const fn none() -> Self {
        Self {
            threads: core::ptr::null_mut(),
            wcps: core::ptr::null_mut(),
        }
    }

    /// Make claimed threads ready and fire associated wait completion packets.
    /// No object lock may be held.
    pub(crate) fn ready(self) {
        self.ready_with_boost(0);
    }

    /// As [`ready`](Self::ready), applying a Windows dynamic priority `boost`
    /// (`IO_*_INCREMENT`) to each claimed thread before making it ready.
    pub(crate) fn ready_with_boost(self, boost: i8) {
        let mut next = self.threads;
        while !next.is_null() {
            let thread = next;
            // SAFETY: claimed asleep, the thread is this waker's alone
            // until it is made ready; its link was written in `satisfy`.
            unsafe {
                next = thread::take_wake_link(thread);
                if boost > 0 {
                    (&*thread).boost_priority(boost);
                }
                thread::make_ready(thread);
            }
        }
        let mut wcp = self.wcps;
        while !wcp.is_null() {
            let cur = wcp;
            // SAFETY: `cur` was unlinked and owns a reference transferred from `satisfy`.
            unsafe {
                wcp = crate::executive::tp::take_wcp_wake_link(cur);
                crate::executive::tp::fire_wcp(cur);
            }
        }
    }
}
