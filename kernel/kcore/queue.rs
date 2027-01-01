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
pub(super) use core::ffi::c_void;
pub(super) use core::sync::atomic::Ordering;
pub(super) use nk_ntabi::ke::{KQUEUE, LIST_ENTRY};

/// Opaque handle identifying a `Thread` currently associated with an external
/// concurrency-limited queue under [`QUEUE_ATTACH_LOCK`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct QueueThread(*mut thread::Thread);

// SAFETY: `QueueThread` is only dereferenced inside `kernel/kcore` under
// `QUEUE_ATTACH_LOCK`, which synchronizes teardown (`thread_exit` / `detach`).
unsafe impl Send for QueueThread {}
// SAFETY: as above.
unsafe impl Sync for QueueThread {}

impl QueueThread {
    /// Current running thread's opaque queue token, if any.
    #[inline]
    pub(crate) fn current() -> Option<Self> {
        let ptr = thread::current();
        (!ptr.is_null()).then_some(Self(ptr))
    }
}

/// Operations table for an external concurrency-limited thread-pool queue
/// (such as `io::completion::IoCompletion`) participating in thread block,
/// unblock, and exit concurrency accounting under [`QUEUE_ATTACH_LOCK`].
pub(crate) struct ConcurrencyOps {
    /// Called under `QUEUE_ATTACH_LOCK` when an active worker blocks in a wait
    /// (`slot_held` was `true`). Returns a non-zero opaque wake token to pass
    /// to [`Self::wake`] after `QUEUE_ATTACH_LOCK` drops, or `0`.
    pub on_block: unsafe fn(queue: *mut c_void) -> usize,
    /// Called under `QUEUE_ATTACH_LOCK` when a previously blocked worker wakes
    /// from its wait (`slot_held` was `false`).
    pub on_unblock: unsafe fn(queue: *mut c_void),
    /// Called under `QUEUE_ATTACH_LOCK` when an associated worker exits or
    /// switches to another queue. `slot_held` indicates whether the worker was
    /// counted as active. Returns a wake token for [`Self::wake`], or `0`.
    pub on_detach: unsafe fn(queue: *mut c_void, th: QueueThread, slot_held: bool) -> usize,
    /// Called with ZERO locks held to deliver any non-zero wake token returned
    /// by [`Self::on_block`] or [`Self::on_detach`].
    pub wake: unsafe fn(token: usize),
}

/// Deferred wakeup produced under `QUEUE_ATTACH_LOCK` and delivered after all
/// locks are dropped.
pub(crate) enum QueueWake {
    None,
    KQueue(object::Woken),
    External(usize, unsafe fn(usize)),
}

impl QueueWake {
    /// Deliver the deferred wakeup with zero locks held.
    pub(crate) fn deliver(self) {
        match self {
            Self::None => {}
            Self::KQueue(w) => w.ready(),
            Self::External(tok, wake_fn) => {
                if tok != 0 {
                    // SAFETY: `tok` was produced by `wake_fn`'s matching `ConcurrencyOps`.
                    unsafe { wake_fn(tok) };
                }
            }
        }
    }
}

/// Lock guard type for [`QUEUE_ATTACH_LOCK`].
pub(crate) type QueueAttachGuard<'a> = super::spinlock::Guard<'a, QueueAttachState>;

/// Acquire [`QUEUE_ATTACH_LOCK`] (`Rank::QueueAttach`, strictly outer to
/// `Rank::DispatcherObject` and `Rank::IoCompletion`).
#[inline]
pub(crate) fn lock_attach() -> QueueAttachGuard<'static> {
    QUEUE_ATTACH_LOCK.lock()
}

/// Detach the calling thread from any active `KQUEUE` or external concurrency
/// queue (unless it is already `keep_ext`) under `attach`.
pub(crate) fn detach_current_except_locked(
    attach: &mut QueueAttachGuard<'_>,
    keep_ext: *mut c_void,
) -> QueueWake {
    let q = thread::active_queue();
    if !q.is_null() {
        let held = thread::queue_slot_held(attach);
        // SAFETY: clearing active queue association under `QUEUE_ATTACH_LOCK`.
        unsafe { thread::set_active_queue(attach, core::ptr::null_mut(), false) };
        // SAFETY: `QUEUE_ATTACH_LOCK` keeps `q` live while we hold it.
        return QueueWake::KQueue(unsafe { release_active_slot_locked(q, held) });
    }
    if let Some((ext, ops)) = thread::active_ext_queue(attach)
        && ext != keep_ext
    {
        let held = thread::queue_slot_held(attach);
        // SAFETY: clearing external queue association under `QUEUE_ATTACH_LOCK`.
        unsafe { thread::set_active_ext_queue(attach, None, false) };
        // SAFETY: `QUEUE_ATTACH_LOCK` keeps `ext` live until we drop `attach`.
        let tok = unsafe { (ops.on_detach)(ext, QueueThread(thread::current()), held) };
        return QueueWake::External(tok, ops.wake);
    }
    QueueWake::None
}

/// Attach the calling thread to an external concurrency queue `(ext, ops)` as
/// holding an active concurrency slot under `attach`, detaching any prior queue.
///
/// # Safety
/// `ext` must stay live until detached via [`detach_external_thread_locked`] or
/// [`detach_current_except_locked`].
pub(crate) unsafe fn attach_external_locked(
    attach: &mut QueueAttachGuard<'_>,
    ext: *mut c_void,
    ops: &'static ConcurrencyOps,
) -> QueueWake {
    let wake = detach_current_except_locked(attach, ext);
    // SAFETY: per caller contract; `QUEUE_ATTACH_LOCK` is held.
    unsafe { thread::set_active_ext_queue(attach, Some((ext, ops)), true) };
    wake
}

/// Detach the calling thread from external concurrency queue `ext` (if it is
/// currently associated with `ext`) under `attach`, returning whether it held
/// a live concurrency slot.
pub(crate) fn clear_current_external_locked(
    attach: &mut QueueAttachGuard<'_>,
    ext: *mut c_void,
) -> bool {
    if let Some((cur_ext, _)) = thread::active_ext_queue(attach)
        && cur_ext == ext
    {
        let held = thread::queue_slot_held(attach);
        // SAFETY: clearing external queue association under `QUEUE_ATTACH_LOCK`.
        unsafe { thread::set_active_ext_queue(attach, None, false) };
        return held;
    }
    false
}

/// Detach `th` from external concurrency queue `ext` during `ext`'s teardown
/// under `attach`.
///
/// # Safety
/// `th` must point to a live `Thread` currently tracked by `ext`.
pub(crate) unsafe fn detach_external_thread_locked(
    attach: &mut QueueAttachGuard<'_>,
    th: QueueThread,
    ext: *mut c_void,
) {
    // SAFETY: per caller contract.
    unsafe { thread::clear_ext_queue_on_thread(attach, th.0, ext) };
}

/// RAII guard entered immediately before `thread::sleep()` in `wait_objects_as`
/// so a thread associated with a `KQUEUE` or `IoCompletion` releases its
/// concurrency slot while blocked (waking another waiting worker if work is
/// queued) and re-acquires the slot upon wakeup.
pub(super) struct BlockGuard {
    released: bool,
}

impl BlockGuard {
    /// Release the calling thread's active concurrency slot (if any) before
    /// sleeping. Fast-paths with a single atomic load when not a queue worker.
    #[inline]
    pub(super) fn enter() -> Self {
        if !thread::has_active_queue() {
            return Self { released: false };
        }
        Self::enter_slow()
    }

    #[cold]
    fn enter_slow() -> Self {
        let (released, wake) = {
            let mut attach = QUEUE_ATTACH_LOCK.lock();
            if !thread::queue_slot_held(&attach) {
                (false, QueueWake::None)
            } else {
                let q = thread::active_queue();
                if !q.is_null() {
                    thread::set_queue_slot_held(&mut attach, false);
                    // SAFETY: `QUEUE_ATTACH_LOCK` keeps `q` live while held.
                    let woken = unsafe { pause_kqueue_slot_locked(q) };
                    (true, QueueWake::KQueue(woken))
                } else if let Some((ext, ops)) = thread::active_ext_queue(&attach) {
                    thread::set_queue_slot_held(&mut attach, false);
                    // SAFETY: `QUEUE_ATTACH_LOCK` keeps `ext` live while held.
                    let tok = unsafe { (ops.on_block)(ext) };
                    (true, QueueWake::External(tok, ops.wake))
                } else {
                    (false, QueueWake::None)
                }
            }
        };
        wake.deliver();
        Self { released }
    }
}

impl Drop for BlockGuard {
    #[inline]
    fn drop(&mut self) {
        if !self.released {
            return;
        }
        let mut attach = QUEUE_ATTACH_LOCK.lock();
        if thread::queue_slot_held(&attach) {
            return;
        }
        let q = thread::active_queue();
        if !q.is_null() {
            // SAFETY: `QUEUE_ATTACH_LOCK` keeps `q` live while held.
            if unsafe { resume_kqueue_slot_locked(q) } {
                thread::set_queue_slot_held(&mut attach, true);
            }
        } else if let Some((ext, ops)) = thread::active_ext_queue(&attach) {
            // SAFETY: `QUEUE_ATTACH_LOCK` keeps `ext` live while held.
            unsafe { (ops.on_unblock)(ext) };
            thread::set_queue_slot_held(&mut attach, true);
        }
    }
}

/// Decrement `queue.CurrentCount` when an active `KQUEUE` worker blocks in a
/// wait (leaving it linked on `ThreadListHead`), waking one waiting remover if
/// `CurrentCount < MaximumCount` and entries are queued.
///
/// # Safety
/// Caller holds [`QUEUE_ATTACH_LOCK`]; `queue` is live.
unsafe fn pause_kqueue_slot_locked(queue: *mut KQUEUE) -> object::Woken {
    let header = queue
        .wrapping_byte_add(core::mem::offset_of!(KQUEUE, Header))
        .cast::<nk_ntabi::ke::DISPATCHER_HEADER>();
    // SAFETY: `QUEUE_ATTACH_LOCK` keeps `queue` live while we hold its `ObjectLock`.
    let lock = unsafe { ObjectLock::take(header) };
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

/// Increment `queue.CurrentCount` when a previously blocked `KQUEUE` worker
/// wakes up. Returns `false` if the queue was run down while blocked.
///
/// # Safety
/// Caller holds [`QUEUE_ATTACH_LOCK`]; `queue` is live.
unsafe fn resume_kqueue_slot_locked(queue: *mut KQUEUE) -> bool {
    let header = queue
        .wrapping_byte_add(core::mem::offset_of!(KQUEUE, Header))
        .cast::<nk_ntabi::ke::DISPATCHER_HEADER>();
    // SAFETY: `QUEUE_ATTACH_LOCK` keeps `queue` live while we hold its `ObjectLock`.
    let _lock = unsafe { ObjectLock::take(header) };
    // SAFETY: `_lock` holds `ObjectLock` on live `queue`.
    if unsafe { is_rundown(queue) } {
        return false;
    }
    let cur_slot = queue
        .wrapping_byte_add(core::mem::offset_of!(KQUEUE, CurrentCount))
        .cast::<u32>();
    // SAFETY: `_lock` holds `ObjectLock` on live `queue`.
    let current = unsafe { cur_slot.read() }.saturating_add(1);
    // SAFETY: `_lock` holds `ObjectLock` on live `queue`.
    unsafe { cur_slot.write(current) };
    true
}

/// Zero-sized lock tag for fields guarded by [`QUEUE_ATTACH_LOCK`].
pub(super) struct QueueAttachLock;

/// Private payload inside [`QUEUE_ATTACH_LOCK`] so only holders of its
/// [`super::spinlock::Guard`] can present a
/// [`crate::lib::kcore::LockWrite<QueueAttachLock>`].
pub(crate) struct QueueAttachState(());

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

/// Decrement `queue.CurrentCount` (when `slot_held` is `true`) when a thread
/// leaves `queue` (switching to a different queue or exiting), unlink its
/// `ThreadListHead` node, and return any woken waiter to be readied after
/// dropping locks.
///
/// # Safety
/// Caller holds [`QUEUE_ATTACH_LOCK`]; `queue` was read from `thread::active_queue()`
/// under that lock and is therefore guaranteed live.
pub(super) unsafe fn release_active_slot_locked(
    queue: *mut KQUEUE,
    slot_held: bool,
) -> object::Woken {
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
    let current = if slot_held {
        // SAFETY: `lock` holds `ObjectLock` on live `queue`.
        let next = unsafe { cur_slot.read() }.saturating_sub(1);
        // SAFETY: `lock` holds `ObjectLock` on live `queue`.
        unsafe { cur_slot.write(next) };
        next
    } else {
        // SAFETY: `lock` holds `ObjectLock` on live `queue`.
        unsafe { cur_slot.read() }
    };
    // SAFETY: `lock` holds `ObjectLock` on live `queue`.
    let rundown = unsafe { is_rundown(queue) };
    // SAFETY: `lock` holds `ObjectLock` on live `queue`.
    let maximum = unsafe { max_slot.read() };
    let entries = queue
        .wrapping_byte_add(core::mem::offset_of!(KQUEUE, EntryListHead))
        .cast::<LIST_ENTRY>();
    // SAFETY: `lock` holds `ObjectLock` on live `queue`.
    let entries_empty = unsafe { is_empty(entries) };
    if slot_held && !rundown && current < maximum && !entries_empty {
        lock.satisfy_one()
    } else {
        object::Woken::none()
    }
}

/// Called from `ke::thread::exit`: release this thread's active `KQUEUE` or
/// external concurrency queue slot (if any) so another blocked worker can run.
pub(super) fn thread_exit() {
    if !thread::has_active_queue() {
        return;
    }
    let wake = {
        let mut attach = QUEUE_ATTACH_LOCK.lock();
        detach_current_except_locked(&mut attach, core::ptr::null_mut())
    };
    wake.deliver();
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
