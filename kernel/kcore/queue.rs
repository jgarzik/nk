//! Kernel queues (`KQUEUE`): thread-pool FIFO/LIFO work queues built on
//! `DISPATCHER_HEADER` (`QueueObject = 4`) and [`super::object::ObjectLock`].
//!
//! `Header.SignalState` holds the exact count of entries currently linked on
//! `EntryListHead`. Because `object::take` does not decrement `QUEUE_OBJECT`'s
//! signal state, `KeInsertQueue` / `KeInsertHeadQueue` increment `SignalState`
//! and call `object::satisfy`, while `KeRemoveQueue` pops the head entry and
//! decrements `SignalState` under `ObjectLock` (looping on contention or
//! spurious wakeups until an entry is removed, the timeout expires, or a user
//! APC is delivered).

#![allow(non_snake_case)]

use super::object::{self, ObjectLock};
use super::{Rank, SpinLock, thread, time, wait};
use core::sync::atomic::Ordering;
use nk_ntabi::io::KERNEL_MODE;
use nk_ntabi::ke::{KQUEUE, LIST_ENTRY, QUEUE_OBJECT};
use nk_ntabi::status::{STATUS_ABANDONED_WAIT_0, STATUS_ALERTED, STATUS_TIMEOUT, STATUS_USER_APC};

/// Zero-sized lock tag for fields guarded by [`QUEUE_ATTACH_LOCK`].
pub(super) struct QueueAttachLock;

/// Private payload inside [`QUEUE_ATTACH_LOCK`] so only holders of its
/// [`super::spinlock::Guard`] can present a [`nk_kcore::LockWrite<QueueAttachLock>`].
pub(super) struct QueueAttachState(());

// SAFETY: holding `QUEUE_ATTACH_LOCK`'s guard provides exclusive access to all
// `QueueAttachLock`-guarded `Thread::queue` transitions.
unsafe impl nk_kcore::LockRead<QueueAttachLock> for super::spinlock::Guard<'_, QueueAttachState> {}
// SAFETY: as above.
unsafe impl nk_kcore::LockWrite<QueueAttachLock> for super::spinlock::Guard<'_, QueueAttachState> {}

/// Serializes `Thread::queue` / `KQUEUE.ThreadListHead` transitions between
/// [`KeRemoveQueue`], [`thread_exit`], and [`KeRundownQueue`]. Always taken
/// before a queue's [`ObjectLock`] and never held across `woken.ready()` or
/// blocking waits, guaranteeing `KeRundownQueue` cannot return while another
/// processor is still accessing the queue in `release_active_slot_locked`.
static QUEUE_ATTACH_LOCK: SpinLock<QueueAttachState> =
    SpinLock::new(Rank::QueueAttach, QueueAttachState(()));

/// Flag stored in `KQUEUE.Header.TimerMiscFlags` once [`KeRundownQueue`] has
/// run down the queue; waiting and subsequent [`KeRemoveQueue`] callers receive
/// `STATUS_ABANDONED`.
pub(super) const QUEUE_RUNDOWN: u8 = 0x80;

/// Check whether `queue` has been run down by [`KeRundownQueue`].
///
/// # Safety
/// `queue` points to a live initialized `KQUEUE`.
#[inline]
unsafe fn is_rundown(queue: *const KQUEUE) -> bool {
    // SAFETY: per caller contract.
    unsafe { ((*queue).Header.TimerMiscFlags.load(Ordering::Relaxed) & QUEUE_RUNDOWN) != 0 }
}

/// Unlink `entry` from a circular list if it is currently linked.
///
/// # Safety
/// Caller holds the owning queue's `ObjectLock`.
#[inline]
unsafe fn unlink_if_linked(entry: *mut LIST_ENTRY) {
    // SAFETY: per caller contract.
    unsafe {
        let flink = (*entry).Flink;
        let blink = (*entry).Blink;
        if !flink.is_null() && !blink.is_null() {
            (*blink).Flink = flink;
            (*flink).Blink = blink;
            (*entry).Flink = core::ptr::null_mut();
            (*entry).Blink = core::ptr::null_mut();
        }
    }
}

/// Decrement `queue.CurrentCount` when a thread leaves `queue` (switching to a
/// different queue or exiting), unlink its `ThreadListHead` node, and return
/// any woken waiter to be readied after dropping locks.
///
/// # Safety
/// Caller holds [`QUEUE_ATTACH_LOCK`]; `queue` was read from `thread::active_queue()`
/// under that lock and is therefore guaranteed live.
unsafe fn release_active_slot_locked(queue: *mut KQUEUE) -> object::Woken {
    // SAFETY: per caller contract.
    unsafe {
        let header = &raw mut (*queue).Header;
        let lock = ObjectLock::take(header);
        unlink_if_linked(thread::queue_link_ptr());
        (*queue).CurrentCount = (*queue).CurrentCount.saturating_sub(1);
        if !is_rundown(queue)
            && (*queue).CurrentCount < (*queue).MaximumCount
            && !is_empty(&raw mut (*queue).EntryListHead)
        {
            lock.satisfy_one()
        } else {
            object::Woken::none()
        }
    }
}

/// Called from `ke::thread::exit`: release this thread's active `KQUEUE`
/// concurrency slot (if any) so another blocked worker can run.
pub(super) fn thread_exit() {
    if thread::active_queue().is_null() {
        return;
    }
    let woken = {
        let mut attach = QUEUE_ATTACH_LOCK.lock();
        let q = thread::active_queue();
        if !q.is_null() {
            // SAFETY: clearing active queue association under `QUEUE_ATTACH_LOCK`.
            unsafe { thread::set_active_queue(&mut attach, core::ptr::null_mut()) };
            // SAFETY: `QUEUE_ATTACH_LOCK` prevents `KeRundownQueue(q)` from
            // completing while we hold it, so `q` is guaranteed live.
            unsafe { release_active_slot_locked(q) }
        } else {
            object::Woken::none()
        }
    };
    woken.ready();
}

/// # Safety
/// `head` points to a writable `LIST_ENTRY`.
#[inline]
unsafe fn init_list(head: *mut LIST_ENTRY) {
    // SAFETY: per caller contract.
    unsafe {
        (*head).Flink = head;
        (*head).Blink = head;
    }
}

/// # Safety
/// `head` is a valid circular doubly-linked list head.
#[inline]
unsafe fn is_empty(head: *mut LIST_ENTRY) -> bool {
    // SAFETY: per caller contract.
    unsafe { (*head).Flink == head }
}

/// # Safety
/// `head` and `entry` are valid `LIST_ENTRY` pointers; `entry` is unlinked.
#[inline]
unsafe fn push_tail(head: *mut LIST_ENTRY, entry: *mut LIST_ENTRY) {
    // SAFETY: per caller contract.
    unsafe {
        let blink = (*head).Blink;
        (*entry).Flink = head;
        (*entry).Blink = blink;
        (*blink).Flink = entry;
        (*head).Blink = entry;
    }
}

/// # Safety
/// `head` and `entry` are valid `LIST_ENTRY` pointers; `entry` is unlinked.
#[inline]
unsafe fn push_head(head: *mut LIST_ENTRY, entry: *mut LIST_ENTRY) {
    // SAFETY: per caller contract.
    unsafe {
        let flink = (*head).Flink;
        (*entry).Flink = flink;
        (*entry).Blink = head;
        (*flink).Blink = entry;
        (*head).Flink = entry;
    }
}

/// # Safety
/// `head` is non-empty.
#[inline]
unsafe fn pop_head(head: *mut LIST_ENTRY) -> *mut LIST_ENTRY {
    // SAFETY: per caller contract.
    unsafe {
        let entry = (*head).Flink;
        let next = (*entry).Flink;
        (*head).Flink = next;
        (*next).Blink = head;
        (*entry).Flink = core::ptr::null_mut();
        (*entry).Blink = core::ptr::null_mut();
        entry
    }
}

/// [`KeInitializeQueue`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-keinitializequeue):
/// initialize a `KQUEUE` dispatcher object with concurrency limit `count`
/// (0 defaults to the number of processors).
///
/// # Safety
/// `queue` points to writable `KQUEUE` storage.
pub(crate) unsafe extern "C" fn KeInitializeQueue(queue: *mut KQUEUE, count: u32) {
    // SAFETY: per caller contract.
    unsafe {
        (*queue).Header.Type.store(QUEUE_OBJECT, Ordering::Relaxed);
        (*queue).Header.TimerControlFlags = 0;
        (*queue).Header.Hand = (size_of::<KQUEUE>() / 4) as u8;
        (*queue).Header.TimerMiscFlags.store(0, Ordering::Relaxed);
        (*queue).Header.SignalState.store(0, Ordering::Relaxed);
        init_list(&raw mut (*queue).Header.WaitListHead);
        init_list(&raw mut (*queue).EntryListHead);
        init_list(&raw mut (*queue).ThreadListHead);
        (*queue).CurrentCount = 0;
        (*queue).MaximumCount = if count == 0 {
            super::smp::online_count().max(1) as u32
        } else {
            count
        };
    }
}

/// Common insertion helper for `KeInsertQueue` (tail) and `KeInsertHeadQueue` (head).
///
/// # Safety
/// `queue` is an initialized `KQUEUE`; `entry` is an unlinked `LIST_ENTRY`.
unsafe fn insert(queue: *mut KQUEUE, entry: *mut LIST_ENTRY, at_head: bool) -> i32 {
    // SAFETY: per caller contract.
    let (prev, woken) = unsafe {
        let header = &raw mut (*queue).Header;
        let lock = ObjectLock::take(header);
        if at_head {
            push_head(&raw mut (*queue).EntryListHead, entry);
        } else {
            push_tail(&raw mut (*queue).EntryListHead, entry);
        }
        let prev = lock.add_signal_state(1);
        let woken = if !is_rundown(queue) && (*queue).CurrentCount < (*queue).MaximumCount {
            lock.satisfy_one()
        } else {
            object::Woken::none()
        };
        (prev, woken)
    };
    woken.ready();
    prev
}

/// [`KeInsertQueue`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-keinsertqueue):
/// append `entry` to the tail of `queue`, waking a waiter if any, and return
/// the previous signal state (queued entry count).
///
/// # Safety
/// `queue` is an initialized `KQUEUE`; `entry` is an unlinked `LIST_ENTRY`.
pub(crate) unsafe extern "C" fn KeInsertQueue(queue: *mut KQUEUE, entry: *mut LIST_ENTRY) -> i32 {
    // SAFETY: per caller contract.
    unsafe { insert(queue, entry, false) }
}

/// [`KeInsertHeadQueue`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-keinsertheadqueue):
/// prepend `entry` to the head of `queue`, waking a waiter if any, and return
/// the previous signal state.
///
/// # Safety
/// `queue` is an initialized `KQUEUE`; `entry` is an unlinked `LIST_ENTRY`.
pub(crate) unsafe extern "C" fn KeInsertHeadQueue(
    queue: *mut KQUEUE,
    entry: *mut LIST_ENTRY,
) -> i32 {
    // SAFETY: per caller contract.
    unsafe { insert(queue, entry, true) }
}

/// [`KeRemoveQueue`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-keremovequeue):
/// remove and return the head entry from `queue`, blocking up to `timeout`
/// when empty. Returns `(PLIST_ENTRY)STATUS_TIMEOUT` or
/// `(PLIST_ENTRY)STATUS_USER_APC` if the wait ends without an entry.
///
/// # Safety
/// `queue` is an initialized `KQUEUE`; `timeout` is null or readable.
pub(crate) unsafe extern "C" fn KeRemoveQueue(
    queue: *mut KQUEUE,
    wait_mode: i8,
    timeout: *const i64,
) -> *mut LIST_ENTRY {
    // Convert relative timeout once into an absolute deadline in interrupt time
    // (100 ns units) so contention retries do not extend the timeout.
    let raw_timeout = if timeout.is_null() {
        None
    } else {
        // SAFETY: per caller contract.
        Some(unsafe { timeout.read_unaligned() })
    };
    let abs_deadline_interrupt: Option<u64> = match raw_timeout {
        None => None,
        Some(0) => Some(0),
        Some(v) if v < 0 => Some(time::interrupt_time().saturating_add(v.unsigned_abs())),
        Some(_) => None, // absolute system time passed straight through
    };

    // Fast path: only take `QUEUE_ATTACH_LOCK` on entry if this thread
    // was previously active on a *different* queue.
    let initial_q = thread::active_queue();
    if !initial_q.is_null() && initial_q != queue {
        let prev_woken = {
            let mut attach = QUEUE_ATTACH_LOCK.lock();
            let prev_q = thread::active_queue();
            if !prev_q.is_null() && prev_q != queue {
                // SAFETY: clearing active queue association under `QUEUE_ATTACH_LOCK`.
                unsafe { thread::set_active_queue(&mut attach, core::ptr::null_mut()) };
                // SAFETY: `QUEUE_ATTACH_LOCK` keeps `prev_q` live until released.
                unsafe { release_active_slot_locked(prev_q) }
            } else {
                object::Woken::none()
            }
        };
        prev_woken.ready();
    }

    loop {
        enum Step {
            Entry(*mut LIST_ENTRY),
            Abandoned,
            Wait,
        }
        // SAFETY: `queue` is live per caller contract.
        let (step, woken) = unsafe {
            let mut attach = QUEUE_ATTACH_LOCK.lock();
            let header = &raw mut (*queue).Header;
            let lock = ObjectLock::take(header);
            if thread::active_queue() == queue {
                unlink_if_linked(thread::queue_link_ptr());
                (*queue).CurrentCount = (*queue).CurrentCount.saturating_sub(1);
                thread::set_active_queue(&mut attach, core::ptr::null_mut());
            }
            if is_rundown(queue) {
                (Step::Abandoned, object::Woken::none())
            } else if !is_empty(&raw mut (*queue).EntryListHead)
                && (*queue).CurrentCount < (*queue).MaximumCount
            {
                let e = pop_head(&raw mut (*queue).EntryListHead);
                lock.sub_signal_state(1);
                (*queue).CurrentCount = (*queue).CurrentCount.saturating_add(1);
                push_tail(&raw mut (*queue).ThreadListHead, thread::queue_link_ptr());
                thread::set_active_queue(&mut attach, queue);
                (Step::Entry(e), object::Woken::none())
            } else {
                (Step::Wait, object::Woken::none())
            }
        };
        woken.ready();
        match step {
            Step::Entry(entry) => return entry,
            Step::Abandoned => {
                return core::ptr::without_provenance_mut(STATUS_ABANDONED_WAIT_0 as usize);
            }
            Step::Wait => {}
        }
        let step_timeout = match (raw_timeout, abs_deadline_interrupt) {
            (None, _) => None,
            (Some(0), _) => return core::ptr::without_provenance_mut(STATUS_TIMEOUT as usize),
            (Some(v), None) => Some(v), // absolute system time
            (Some(_), Some(due)) => {
                let now = time::interrupt_time();
                if now >= due {
                    return core::ptr::without_provenance_mut(STATUS_TIMEOUT as usize);
                }
                let rem = (due - now).min(i64::MAX as u64) as i64;
                Some(-rem)
            }
        };
        // SAFETY: `queue.Header` is a live dispatcher object.
        let st = unsafe {
            wait::wait_as(
                Some(&raw mut (*queue).Header),
                step_timeout,
                crate::syscall::capture::PreviousMode::from_raw(wait_mode),
                wait_mode != KERNEL_MODE,
            )
        };
        if st == wait::STATUS_TIMEOUT {
            return core::ptr::without_provenance_mut(STATUS_TIMEOUT as usize);
        }
        if st == STATUS_USER_APC as u32 || (wait_mode != KERNEL_MODE && st == STATUS_ALERTED as u32)
        {
            return core::ptr::without_provenance_mut(STATUS_USER_APC as usize);
        }
        if st == STATUS_ABANDONED_WAIT_0 as u32 {
            return core::ptr::without_provenance_mut(STATUS_ABANDONED_WAIT_0 as usize);
        }
    }
}

/// [`KeReadStateQueue`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-kereadstatequeue):
/// return the current number of entries queued in `queue`.
///
/// # Safety
/// `queue` is an initialized `KQUEUE`.
pub(crate) unsafe extern "C" fn KeReadStateQueue(queue: *const KQUEUE) -> i32 {
    // SAFETY: per caller contract.
    unsafe { object::read_signal(&raw const (*queue).Header) }
}

/// [`KeRundownQueue`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-kerundownqueue):
/// mark `queue` as run down, wake every thread currently blocked in
/// [`KeRemoveQueue`] with `STATUS_ABANDONED`, and detach all queued entries
/// (returning the first entry of the circular list, or null if empty).
///
/// # Safety
/// `queue` is an initialized `KQUEUE`.
pub(crate) unsafe extern "C" fn KeRundownQueue(queue: *mut KQUEUE) -> *mut LIST_ENTRY {
    // SAFETY: per caller contract.
    let (first, woken) = unsafe {
        let mut attach = QUEUE_ATTACH_LOCK.lock();
        let header = &raw mut (*queue).Header;
        let lock = ObjectLock::take(header);
        (*queue)
            .Header
            .TimerMiscFlags
            .fetch_or(QUEUE_RUNDOWN, Ordering::Relaxed);
        // Disassociate every active thread still linked on `ThreadListHead` so
        // `thread_exit()` never touches `queue` after rundown.
        let threads = &raw mut (*queue).ThreadListHead;
        while !is_empty(threads) {
            let link = pop_head(threads);
            thread::clear_queue_from_link(&mut attach, link);
        }
        (*queue).CurrentCount = 0;
        let woken = lock.abandon_all(STATUS_ABANDONED_WAIT_0 as u32);
        let head = &raw mut (*queue).EntryListHead;
        let first = if is_empty(head) {
            core::ptr::null_mut()
        } else {
            let f = (*head).Flink;
            let l = (*head).Blink;
            (*f).Blink = l;
            (*l).Flink = f;
            init_list(head);
            f
        };
        lock.set_signal_state(0);
        (first, woken)
    };
    woken.ready();
    first
}
