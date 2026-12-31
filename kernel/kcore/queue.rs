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

pub(super) use super::object::{self, ObjectLock};
pub(super) use super::{Rank, SpinLock, thread};
pub(super) use core::sync::atomic::Ordering;
pub(super) use nk_ntabi::ke::{KQUEUE, LIST_ENTRY};

/// Zero-sized lock tag for fields guarded by [`QUEUE_ATTACH_LOCK`].
pub(super) struct QueueAttachLock;

/// Private payload inside [`QUEUE_ATTACH_LOCK`] so only holders of its
/// [`super::spinlock::Guard`] can present a
/// [`crate::lib::kcore::LockWrite<QueueAttachLock>`].
pub(super) struct QueueAttachState(());

// SAFETY: holding `QUEUE_ATTACH_LOCK`'s guard provides exclusive access to all
// `QueueAttachLock`-guarded `Thread::queue` transitions.
unsafe impl crate::lib::kcore::LockRead<QueueAttachLock>
    for super::spinlock::Guard<'_, QueueAttachState>
{
}
// SAFETY: as above.
unsafe impl crate::lib::kcore::LockWrite<QueueAttachLock>
    for super::spinlock::Guard<'_, QueueAttachState>
{
}

/// Serializes `Thread::queue` / `KQUEUE.ThreadListHead` transitions between
/// [`KeRemoveQueue`], [`thread_exit`], and [`KeRundownQueue`]. Always taken
/// before a queue's [`ObjectLock`] and never held across `woken.ready()` or
/// blocking waits, guaranteeing `KeRundownQueue` cannot return while another
/// processor is still accessing the queue in `release_active_slot_locked`.
pub(super) static QUEUE_ATTACH_LOCK: SpinLock<QueueAttachState> =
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
pub(super) unsafe fn is_rundown(queue: *const KQUEUE) -> bool {
    // SAFETY: per caller contract.
    unsafe { ((*queue).Header.TimerMiscFlags.load(Ordering::Relaxed) & QUEUE_RUNDOWN) != 0 }
}

/// Unlink `entry` from a circular list if it is currently linked.
///
/// # Safety
/// Caller holds the owning queue's `ObjectLock`.
#[inline]
pub(super) unsafe fn unlink_if_linked(entry: *mut LIST_ENTRY) {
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
pub(super) unsafe fn release_active_slot_locked(queue: *mut KQUEUE) -> object::Woken {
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
pub(super) unsafe fn init_list(head: *mut LIST_ENTRY) {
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
pub(super) unsafe fn is_empty(head: *mut LIST_ENTRY) -> bool {
    let flink_slot = head
        .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Flink))
        .cast::<*mut LIST_ENTRY>();
    // SAFETY: caller guarantees `head` is a valid circular doubly-linked list head.
    unsafe { flink_slot.read() == head }
}

/// # Safety
/// `head` and `entry` are valid `LIST_ENTRY` pointers; `entry` is unlinked.
#[inline]
pub(super) unsafe fn push_tail(head: *mut LIST_ENTRY, entry: *mut LIST_ENTRY) {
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
pub(super) unsafe fn pop_head(head: *mut LIST_ENTRY) -> *mut LIST_ENTRY {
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

/// Common insertion helper for `KeInsertQueue` (tail) and `KeInsertHeadQueue` (head).
///
/// # Safety
/// `queue` is an initialized `KQUEUE`; `entry` is an unlinked `LIST_ENTRY`.
pub(super) unsafe fn insert(queue: *mut KQUEUE, entry: *mut LIST_ENTRY, at_head: bool) -> i32 {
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

/// Encode a status sentinel (`STATUS_TIMEOUT`, `STATUS_USER_APC`,
/// `STATUS_ABANDONED_WAIT_0`) as the NT `KeRemoveQueue` return pointer.
#[inline]
pub(super) fn status_sentinel(status: i32) -> *mut LIST_ENTRY {
    nk_ntabi::sentinel_ptr(status.cast_unsigned() as usize)
}
