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
    // SAFETY: caller holds the owning queue's `ObjectLock`; `entry` is a valid `LIST_ENTRY`.
    let LIST_ENTRY { Flink, Blink } = unsafe { entry.read() };
    if !Flink.is_null() && !Blink.is_null() {
        let blink_flink = Blink
            .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Flink))
            .cast::<*mut LIST_ENTRY>();
        let flink_blink = Flink
            .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Blink))
            .cast::<*mut LIST_ENTRY>();
        // SAFETY: caller holds `ObjectLock`; `Blink` is a live neighbor in the circular list.
        unsafe { blink_flink.write(Flink) };
        // SAFETY: caller holds `ObjectLock`; `Flink` is a live neighbor in the circular list.
        unsafe { flink_blink.write(Blink) };
        // SAFETY: caller holds `ObjectLock`; clearing unlinked node's pointers.
        unsafe {
            entry.write(LIST_ENTRY {
                Flink: core::ptr::null_mut(),
                Blink: core::ptr::null_mut(),
            });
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
    let header = queue
        .wrapping_byte_add(core::mem::offset_of!(KQUEUE, Header))
        .cast::<nk_ntabi::ke::DISPATCHER_HEADER>();
    // SAFETY: `QUEUE_ATTACH_LOCK` keeps `queue` live while we hold its `ObjectLock`.
    let lock = unsafe { ObjectLock::take(header) };
    // SAFETY: `lock` holds the queue's `ObjectLock` and `queue_link_ptr()` is the current thread's node.
    unsafe { unlink_if_linked(thread::queue_link_ptr()) };
    let cur_slot = queue
        .wrapping_byte_add(core::mem::offset_of!(KQUEUE, CurrentCount))
        .cast::<u32>();
    let max_slot = queue
        .wrapping_byte_add(core::mem::offset_of!(KQUEUE, MaximumCount))
        .cast::<u32>();
    // SAFETY: `lock` holds `ObjectLock` on live `queue`.
    let current = unsafe { cur_slot.read() }.saturating_sub(1);
    // SAFETY: `lock` holds `ObjectLock` on live `queue`.
    unsafe { cur_slot.write(current) };
    // SAFETY: `lock` holds `ObjectLock` on live `queue`.
    let rundown = unsafe { is_rundown(queue) };
    // SAFETY: `lock` holds `ObjectLock` on live `queue`.
    let maximum = unsafe { max_slot.read() };
    let entries = queue
        .wrapping_byte_add(core::mem::offset_of!(KQUEUE, EntryListHead))
        .cast::<LIST_ENTRY>();
    // SAFETY: `lock` holds `ObjectLock` on live `queue`.
    let entries_empty = unsafe { is_empty(entries) };
    if !rundown && current < maximum && !entries_empty {
        lock.satisfy_one()
    } else {
        object::Woken::none()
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
    // SAFETY: caller guarantees `head` points to a writable `LIST_ENTRY`.
    unsafe {
        head.write(LIST_ENTRY {
            Flink: head,
            Blink: head,
        });
    }
}

/// # Safety
/// `head` is a valid circular doubly-linked list head.
#[inline]
unsafe fn is_empty(head: *mut LIST_ENTRY) -> bool {
    let flink_slot = head
        .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Flink))
        .cast::<*mut LIST_ENTRY>();
    // SAFETY: caller guarantees `head` is a valid circular doubly-linked list head.
    unsafe { flink_slot.read() == head }
}

/// # Safety
/// `head` and `entry` are valid `LIST_ENTRY` pointers; `entry` is unlinked.
#[inline]
unsafe fn push_tail(head: *mut LIST_ENTRY, entry: *mut LIST_ENTRY) {
    let head_blink = head
        .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Blink))
        .cast::<*mut LIST_ENTRY>();
    // SAFETY: caller guarantees `head` is a valid circular list head.
    let blink = unsafe { head_blink.read() };
    // SAFETY: caller guarantees `entry` is a writable unlinked `LIST_ENTRY`.
    unsafe {
        entry.write(LIST_ENTRY {
            Flink: head,
            Blink: blink,
        });
    }
    let blink_flink = blink
        .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Flink))
        .cast::<*mut LIST_ENTRY>();
    // SAFETY: `blink` is a live tail node in the circular list.
    unsafe { blink_flink.write(entry) };
    // SAFETY: updating `head.Blink` to the newly appended node.
    unsafe { head_blink.write(entry) };
}

/// # Safety
/// `head` and `entry` are valid `LIST_ENTRY` pointers; `entry` is unlinked.
#[inline]
unsafe fn push_head(head: *mut LIST_ENTRY, entry: *mut LIST_ENTRY) {
    let head_flink = head
        .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Flink))
        .cast::<*mut LIST_ENTRY>();
    // SAFETY: caller guarantees `head` is a valid circular list head.
    let flink = unsafe { head_flink.read() };
    // SAFETY: caller guarantees `entry` is a writable unlinked `LIST_ENTRY`.
    unsafe {
        entry.write(LIST_ENTRY {
            Flink: flink,
            Blink: head,
        });
    }
    let flink_blink = flink
        .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Blink))
        .cast::<*mut LIST_ENTRY>();
    // SAFETY: `flink` is a live head node in the circular list.
    unsafe { flink_blink.write(entry) };
    // SAFETY: updating `head.Flink` to the newly prepended node.
    unsafe { head_flink.write(entry) };
}

/// # Safety
/// `head` is non-empty.
#[inline]
unsafe fn pop_head(head: *mut LIST_ENTRY) -> *mut LIST_ENTRY {
    let head_flink = head
        .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Flink))
        .cast::<*mut LIST_ENTRY>();
    // SAFETY: caller guarantees `head` is a valid non-empty circular list head.
    let entry = unsafe { head_flink.read() };
    let entry_flink = entry
        .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Flink))
        .cast::<*mut LIST_ENTRY>();
    // SAFETY: `entry` is the live first node of the non-empty list.
    let next = unsafe { entry_flink.read() };
    // SAFETY: updating `head.Flink` to bypass `entry`.
    unsafe { head_flink.write(next) };
    let next_blink = next
        .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Blink))
        .cast::<*mut LIST_ENTRY>();
    // SAFETY: `next` is a live node (or `head`) in the circular list.
    unsafe { next_blink.write(head) };
    // SAFETY: clearing links of the detached node `entry`.
    unsafe {
        entry.write(LIST_ENTRY {
            Flink: core::ptr::null_mut(),
            Blink: core::ptr::null_mut(),
        });
    }
    entry
}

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
        u32::try_from(super::smp::online_count().max(1)).unwrap_or(u32::MAX)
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

/// Common insertion helper for `KeInsertQueue` (tail) and `KeInsertHeadQueue` (head).
///
/// # Safety
/// `queue` is an initialized `KQUEUE`; `entry` is an unlinked `LIST_ENTRY`.
unsafe fn insert(queue: *mut KQUEUE, entry: *mut LIST_ENTRY, at_head: bool) -> i32 {
    let header = queue
        .wrapping_byte_add(core::mem::offset_of!(KQUEUE, Header))
        .cast::<nk_ntabi::ke::DISPATCHER_HEADER>();
    let entries = queue
        .wrapping_byte_add(core::mem::offset_of!(KQUEUE, EntryListHead))
        .cast::<LIST_ENTRY>();
    let cur_slot = queue
        .wrapping_byte_add(core::mem::offset_of!(KQUEUE, CurrentCount))
        .cast::<u32>();
    let max_slot = queue
        .wrapping_byte_add(core::mem::offset_of!(KQUEUE, MaximumCount))
        .cast::<u32>();
    let (prev, woken) = {
        // SAFETY: caller guarantees `queue` is an initialized, live `KQUEUE`.
        let lock = unsafe { ObjectLock::take(header) };
        if at_head {
            // SAFETY: `lock` holds `ObjectLock` and `entry` is unlinked.
            unsafe { push_head(entries, entry) };
        } else {
            // SAFETY: `lock` holds `ObjectLock` and `entry` is unlinked.
            unsafe { push_tail(entries, entry) };
        }
        let prev = lock.add_signal_state(1);
        // SAFETY: `lock` holds `ObjectLock` on live `queue`.
        let rundown = unsafe { is_rundown(queue) };
        // SAFETY: `lock` holds `ObjectLock` on live `queue`.
        let current = unsafe { cur_slot.read() };
        // SAFETY: `lock` holds `ObjectLock` on live `queue`.
        let maximum = unsafe { max_slot.read() };
        let woken = if !rundown && current < maximum {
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

/// Encode a status sentinel (`STATUS_TIMEOUT`, `STATUS_USER_APC`,
/// `STATUS_ABANDONED_WAIT_0`) as the NT `KeRemoveQueue` return pointer.
#[inline]
fn status_sentinel(status: i32) -> *mut LIST_ENTRY {
    crate::syscall::capture::UserVa::from_usize(usize::try_from(status).unwrap_or(0)).as_mut_ptr()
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
