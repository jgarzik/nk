//! WDK driver DDI exports extracted from `kernel/kcore/queue.rs`.

#![allow(non_snake_case)]

use super::super::object::{self, ObjectLock};
use super::super::queue::*;
use super::super::{thread, time, wait};
use core::sync::atomic::Ordering;
use nk_ntabi::io::KERNEL_MODE;
use nk_ntabi::ke::{KQUEUE, LIST_ENTRY, QUEUE_OBJECT};
use nk_ntabi::status::{STATUS_ABANDONED_WAIT_0, STATUS_ALERTED, STATUS_TIMEOUT, STATUS_USER_APC};

/// [`KeInitializeQueue`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-keinitializequeue):
/// initialize a `KQUEUE` dispatcher object with concurrency limit `count`
/// (0 defaults to the number of processors).
///
/// # Safety
/// `queue` points to writable `KQUEUE` storage.
pub(crate) unsafe extern "C" fn KeInitializeQueue(queue: *mut KQUEUE, count: u32) {
    let hdr_off = core::mem::offset_of!(KQUEUE, Header);
    let ctrl_slot = queue
        .wrapping_byte_add(
            hdr_off + core::mem::offset_of!(nk_ntabi::ke::DISPATCHER_HEADER, TimerControlFlags),
        )
        .cast::<u8>();
    let hand_slot = queue
        .wrapping_byte_add(hdr_off + core::mem::offset_of!(nk_ntabi::ke::DISPATCHER_HEADER, Hand))
        .cast::<u8>();
    let wait_head = queue
        .wrapping_byte_add(
            hdr_off + core::mem::offset_of!(nk_ntabi::ke::DISPATCHER_HEADER, WaitListHead),
        )
        .cast::<LIST_ENTRY>();
    let entry_head = queue
        .wrapping_byte_add(core::mem::offset_of!(KQUEUE, EntryListHead))
        .cast::<LIST_ENTRY>();
    let thread_head = queue
        .wrapping_byte_add(core::mem::offset_of!(KQUEUE, ThreadListHead))
        .cast::<LIST_ENTRY>();
    let cur_slot = queue
        .wrapping_byte_add(core::mem::offset_of!(KQUEUE, CurrentCount))
        .cast::<u32>();
    let max_slot = queue
        .wrapping_byte_add(core::mem::offset_of!(KQUEUE, MaximumCount))
        .cast::<u32>();
    let max_count = if count == 0 {
        u32::try_from(super::super::smp::online_count().max(1)).unwrap_or(u32::MAX)
    } else {
        count
    };
    // SAFETY: caller guarantees `queue` points to writable `KQUEUE` storage.
    unsafe { (*queue).Header.Type.store(QUEUE_OBJECT, Ordering::Relaxed) };
    // SAFETY: caller guarantees `queue` points to writable `KQUEUE` storage.
    unsafe { ctrl_slot.write(0) };
    const { assert!(size_of::<KQUEUE>() / 4 <= u8::MAX as usize) };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "KQUEUE dword size asserted <= u8::MAX"
    )]
    let hand_size = (size_of::<KQUEUE>() / 4) as u8;
    // SAFETY: caller guarantees `queue` points to writable `KQUEUE` storage.
    unsafe { hand_slot.write(hand_size) };
    // SAFETY: caller guarantees `queue` points to writable `KQUEUE` storage.
    unsafe { (*queue).Header.TimerMiscFlags.store(0, Ordering::Relaxed) };
    // SAFETY: caller guarantees `queue` points to writable `KQUEUE` storage.
    unsafe { (*queue).Header.SignalState.store(0, Ordering::Relaxed) };
    // SAFETY: `wait_head` lies within the caller's writable `KQUEUE`.
    unsafe { init_list(wait_head) };
    // SAFETY: `entry_head` lies within the caller's writable `KQUEUE`.
    unsafe { init_list(entry_head) };
    // SAFETY: `thread_head` lies within the caller's writable `KQUEUE`.
    unsafe { init_list(thread_head) };
    // SAFETY: `cur_slot` lies within the caller's writable `KQUEUE`.
    unsafe { cur_slot.write(0) };
    // SAFETY: `max_slot` lies within the caller's writable `KQUEUE`.
    unsafe { max_slot.write(max_count) };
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
        let header = queue
            .wrapping_byte_add(core::mem::offset_of!(KQUEUE, Header))
            .cast::<nk_ntabi::ke::DISPATCHER_HEADER>();
        let entries = queue
            .wrapping_byte_add(core::mem::offset_of!(KQUEUE, EntryListHead))
            .cast::<LIST_ENTRY>();
        let threads = queue
            .wrapping_byte_add(core::mem::offset_of!(KQUEUE, ThreadListHead))
            .cast::<LIST_ENTRY>();
        let cur_slot = queue
            .wrapping_byte_add(core::mem::offset_of!(KQUEUE, CurrentCount))
            .cast::<u32>();
        let max_slot = queue
            .wrapping_byte_add(core::mem::offset_of!(KQUEUE, MaximumCount))
            .cast::<u32>();
        let (step, woken) = {
            let mut attach = QUEUE_ATTACH_LOCK.lock();
            // SAFETY: caller guarantees `queue` is an initialized, live `KQUEUE`.
            let lock = unsafe { ObjectLock::take(header) };
            if thread::active_queue() == queue {
                // SAFETY: `lock` holds `ObjectLock` and `queue_link_ptr()` belongs to current thread.
                unsafe { unlink_if_linked(thread::queue_link_ptr()) };
                // SAFETY: `lock` holds `ObjectLock` on live `queue`.
                let current = unsafe { cur_slot.read() }.saturating_sub(1);
                // SAFETY: `lock` holds `ObjectLock` on live `queue`.
                unsafe { cur_slot.write(current) };
                // SAFETY: updating current thread's active queue under `QUEUE_ATTACH_LOCK`.
                unsafe { thread::set_active_queue(&mut attach, core::ptr::null_mut()) };
            }
            // SAFETY: `lock` holds `ObjectLock` on live `queue`.
            let rundown = unsafe { is_rundown(queue) };
            if rundown {
                (Step::Abandoned, object::Woken::none())
            } else {
                // SAFETY: `lock` holds `ObjectLock` on live `queue`.
                let entries_empty = unsafe { is_empty(entries) };
                // SAFETY: `lock` holds `ObjectLock` on live `queue`.
                let current = unsafe { cur_slot.read() };
                // SAFETY: `lock` holds `ObjectLock` on live `queue`.
                let maximum = unsafe { max_slot.read() };
                if !entries_empty && current < maximum {
                    // SAFETY: `lock` holds `ObjectLock` and `entries` was just checked non-empty.
                    let e = unsafe { pop_head(entries) };
                    lock.sub_signal_state(1);
                    // SAFETY: `lock` holds `ObjectLock` on live `queue`.
                    unsafe { cur_slot.write(current.saturating_add(1)) };
                    // SAFETY: `lock` holds `ObjectLock` and `queue_link_ptr()` is unlinked.
                    unsafe { push_tail(threads, thread::queue_link_ptr()) };
                    // SAFETY: updating current thread's active queue under `QUEUE_ATTACH_LOCK`.
                    unsafe { thread::set_active_queue(&mut attach, queue) };
                    (Step::Entry(e), object::Woken::none())
                } else {
                    (Step::Wait, object::Woken::none())
                }
            }
        };
        woken.ready();
        match step {
            Step::Entry(entry) => return entry,
            Step::Abandoned => {
                return status_sentinel(STATUS_ABANDONED_WAIT_0);
            }
            Step::Wait => {}
        }
        let step_timeout = match (raw_timeout, abs_deadline_interrupt) {
            (None, _) => None,
            (Some(0), _) => return status_sentinel(STATUS_TIMEOUT),
            (Some(v), None) => Some(v), // absolute system time
            (Some(_), Some(due)) => {
                let now = time::interrupt_time();
                if now >= due {
                    return status_sentinel(STATUS_TIMEOUT);
                }
                let rem = (due - now).min(i64::MAX as u64) as i64;
                Some(-rem)
            }
        };
        // SAFETY: `header` points to the live `queue.Header` dispatcher object.
        let st = unsafe {
            wait::wait_as(
                Some(header),
                step_timeout,
                crate::syscall::capture::PreviousMode::from_raw(wait_mode),
                wait_mode != KERNEL_MODE,
            )
        };
        if st == wait::STATUS_TIMEOUT {
            return status_sentinel(STATUS_TIMEOUT);
        }
        if st == STATUS_USER_APC as u32 || (wait_mode != KERNEL_MODE && st == STATUS_ALERTED as u32)
        {
            return status_sentinel(STATUS_USER_APC);
        }
        if st == STATUS_ABANDONED_WAIT_0 as u32 {
            return status_sentinel(STATUS_ABANDONED_WAIT_0);
        }
    }
}

/// [`KeReadStateQueue`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-kereadstatequeue):
/// return the current number of entries queued in `queue`.
///
/// # Safety
/// `queue` is an initialized `KQUEUE`.
pub(crate) unsafe extern "C" fn KeReadStateQueue(queue: *const KQUEUE) -> i32 {
    let header = queue
        .wrapping_byte_add(core::mem::offset_of!(KQUEUE, Header))
        .cast::<nk_ntabi::ke::DISPATCHER_HEADER>();
    // SAFETY: caller guarantees `queue` is an initialized, live `KQUEUE`.
    unsafe { object::read_signal(header) }
}

/// [`KeRundownQueue`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-kerundownqueue):
/// mark `queue` as run down, wake every thread currently blocked in
/// [`KeRemoveQueue`] with `STATUS_ABANDONED`, and detach all queued entries
/// (returning the first entry of the circular list, or null if empty).
///
/// # Safety
/// `queue` is an initialized `KQUEUE`.
pub(crate) unsafe extern "C" fn KeRundownQueue(queue: *mut KQUEUE) -> *mut LIST_ENTRY {
    let header = queue
        .wrapping_byte_add(core::mem::offset_of!(KQUEUE, Header))
        .cast::<nk_ntabi::ke::DISPATCHER_HEADER>();
    let threads = queue
        .wrapping_byte_add(core::mem::offset_of!(KQUEUE, ThreadListHead))
        .cast::<LIST_ENTRY>();
    let cur_slot = queue
        .wrapping_byte_add(core::mem::offset_of!(KQUEUE, CurrentCount))
        .cast::<u32>();
    let head = queue
        .wrapping_byte_add(core::mem::offset_of!(KQUEUE, EntryListHead))
        .cast::<LIST_ENTRY>();
    let (first, woken) = {
        let mut attach = QUEUE_ATTACH_LOCK.lock();
        // SAFETY: caller guarantees `queue` is an initialized, live `KQUEUE`.
        let lock = unsafe { ObjectLock::take(header) };
        // SAFETY: `lock` holds `ObjectLock` on live `queue`.
        unsafe {
            (*queue)
                .Header
                .TimerMiscFlags
                .fetch_or(QUEUE_RUNDOWN, Ordering::Relaxed);
        }
        // Disassociate every active thread still linked on `ThreadListHead` so
        // `thread_exit()` never touches `queue` after rundown.
        // SAFETY: `lock` holds `ObjectLock` on live `queue`.
        while !unsafe { is_empty(threads) } {
            // SAFETY: `threads` is non-empty under `ObjectLock`.
            let link = unsafe { pop_head(threads) };
            // SAFETY: `link` was on `queue.ThreadListHead` and `QUEUE_ATTACH_LOCK` is held.
            unsafe { thread::clear_queue_from_link(&mut attach, link) };
        }
        // SAFETY: `lock` holds `ObjectLock` on live `queue`.
        unsafe { cur_slot.write(0) };
        let woken = lock.abandon_all(STATUS_ABANDONED_WAIT_0 as u32);
        // SAFETY: `lock` holds `ObjectLock` on live `queue`.
        let first = if unsafe { is_empty(head) } {
            core::ptr::null_mut()
        } else {
            // SAFETY: `head` is non-empty under `ObjectLock`.
            let LIST_ENTRY { Flink: f, Blink: l } = unsafe { head.read() };
            let f_blink = f
                .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Blink))
                .cast::<*mut LIST_ENTRY>();
            let l_flink = l
                .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Flink))
                .cast::<*mut LIST_ENTRY>();
            // SAFETY: `f` is the first live entry of `head`.
            unsafe { f_blink.write(l) };
            // SAFETY: `l` is the last live entry of `head`.
            unsafe { l_flink.write(f) };
            // SAFETY: reinitializing `head` to an empty circular list under `ObjectLock`.
            unsafe { init_list(head) };
            f
        };
        lock.set_signal_state(0);
        (first, woken)
    };
    woken.ready();
    first
}
