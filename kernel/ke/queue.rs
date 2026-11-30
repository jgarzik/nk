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
use super::{time, wait};
use core::sync::atomic::Ordering;
use nk_ntabi::ke::{KQUEUE, LIST_ENTRY, QUEUE_OBJECT};
use nk_ntabi::status::{STATUS_TIMEOUT, STATUS_USER_APC};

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
pub unsafe extern "C" fn KeInitializeQueue(queue: *mut KQUEUE, count: u32) {
    // SAFETY: per caller contract.
    unsafe {
        (*queue).Header.Type = QUEUE_OBJECT;
        (*queue).Header.TimerControlFlags = 0;
        (*queue).Header.Hand = (size_of::<KQUEUE>() / 4) as u8;
        (*queue).Header.TimerMiscFlags = 0;
        (*queue).Header.SignalState = 0;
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
        let _lock = ObjectLock::take(header);
        if at_head {
            push_head(&raw mut (*queue).EntryListHead, entry);
        } else {
            push_tail(&raw mut (*queue).EntryListHead, entry);
        }
        let prev = object::signal(header).fetch_add(1, Ordering::Relaxed);
        let woken = object::satisfy(header);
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
pub unsafe extern "C" fn KeInsertQueue(queue: *mut KQUEUE, entry: *mut LIST_ENTRY) -> i32 {
    // SAFETY: per caller contract.
    unsafe { insert(queue, entry, false) }
}

/// [`KeInsertHeadQueue`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-keinsertheadqueue):
/// prepend `entry` to the head of `queue`, waking a waiter if any, and return
/// the previous signal state.
///
/// # Safety
/// `queue` is an initialized `KQUEUE`; `entry` is an unlinked `LIST_ENTRY`.
pub unsafe extern "C" fn KeInsertHeadQueue(queue: *mut KQUEUE, entry: *mut LIST_ENTRY) -> i32 {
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
pub unsafe extern "C" fn KeRemoveQueue(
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

    loop {
        // SAFETY: `queue` is live per caller contract.
        let popped = unsafe {
            let header = &raw mut (*queue).Header;
            let _lock = ObjectLock::take(header);
            (!is_empty(&raw mut (*queue).EntryListHead)).then(|| {
                let e = pop_head(&raw mut (*queue).EntryListHead);
                object::signal(header).fetch_sub(1, Ordering::Relaxed);
                e
            })
        };
        if let Some(entry) = popped {
            return entry;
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
                Some(-((due - now) as i64))
            }
        };
        // SAFETY: `queue.Header` is a live dispatcher object.
        let st = unsafe {
            wait::wait_as(
                Some(&raw mut (*queue).Header),
                step_timeout,
                wait_mode,
                false,
            )
        };
        if st == wait::STATUS_TIMEOUT {
            return core::ptr::without_provenance_mut(STATUS_TIMEOUT as usize);
        }
        if st == STATUS_USER_APC as u32 {
            return core::ptr::without_provenance_mut(STATUS_USER_APC as usize);
        }
    }
}

/// [`KeReadStateQueue`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-kereadstatequeue):
/// return the current number of entries queued in `queue`.
///
/// # Safety
/// `queue` is an initialized `KQUEUE`.
pub unsafe extern "C" fn KeReadStateQueue(queue: *const KQUEUE) -> i32 {
    // SAFETY: per caller contract.
    unsafe { object::signal((&raw const (*queue).Header).cast_mut()).load(Ordering::Acquire) }
}

/// [`KeRundownQueue`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-kerundownqueue):
/// detach all queued entries from `queue`, returning a pointer to the first
/// entry (with `EntryListHead` unlinked so remaining entries form a circular
/// list) or null if empty.
///
/// # Safety
/// `queue` is an initialized `KQUEUE`.
pub unsafe extern "C" fn KeRundownQueue(queue: *mut KQUEUE) -> *mut LIST_ENTRY {
    // SAFETY: per caller contract.
    unsafe {
        let header = &raw mut (*queue).Header;
        let _lock = ObjectLock::take(header);
        let head = &raw mut (*queue).EntryListHead;
        if is_empty(head) {
            object::signal(header).store(0, Ordering::Relaxed);
            return core::ptr::null_mut();
        }
        let first = (*head).Flink;
        let last = (*head).Blink;
        (*first).Blink = last;
        (*last).Flink = first;
        init_list(head);
        object::signal(header).store(0, Ordering::Relaxed);
        first
    }
}
