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

/// Boot-time callbacks registered by `executive::tp` so `kcore::object` can
/// unlink and fire `WaitCompletionPacket` waiters without importing `executive`.
pub(crate) struct WcpHooks {
    /// Chain a freshly unlinked opaque WCP onto a `Woken` list.
    pub set_wake_link: unsafe fn(*mut core::ffi::c_void, *mut core::ffi::c_void),
    /// Pop and clear the intrusive wake link of a WCP owned by `Woken`.
    pub take_wake_link: unsafe fn(*mut core::ffi::c_void) -> *mut core::ffi::c_void,
    /// Post a fired WCP to its I/O completion port and drop its wait reference.
    pub fire: unsafe fn(*mut core::ffi::c_void),
}

static WCP_HOOKS: crate::lib::kcore::BootOnce<WcpHooks> = crate::lib::kcore::BootOnce::new();

/// Register `executive::tp` wait-completion-packet hooks once during boot.
pub(crate) fn register_wcp_hooks(hooks: WcpHooks) {
    WCP_HOOKS.init(hooks);
}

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
        loop {
            if byte.fetch_or(OBJECT_LOCK, Ordering::Acquire) & OBJECT_LOCK == 0 {
                break;
            }
            while byte.load(Ordering::Relaxed) & OBJECT_LOCK != 0 {
                core::hint::spin_loop();
            }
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
        loop {
            if byte.fetch_or(OBJECT_LOCK, Ordering::Acquire) & OBJECT_LOCK == 0 {
                break;
            }
            while byte.load(Ordering::Relaxed) & OBJECT_LOCK != 0 {
                core::hint::spin_loop();
            }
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
        let head = self
            .object
            .wrapping_byte_add(core::mem::offset_of!(DISPATCHER_HEADER, WaitListHead))
            .cast::<LIST_ENTRY>();
        // SAFETY: `self` holds `OBJECT_LOCK` on the live `DISPATCHER_HEADER`.
        let LIST_ENTRY { Flink, Blink } = unsafe { head.read() };
        Flink == head && Blink == head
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
        if k == nk_ntabi::ke::QUEUE_OBJECT {
            let q = self.object.cast::<nk_ntabi::ke::KQUEUE>();
            // SAFETY: `self` holds `OBJECT_LOCK` on a live `KQUEUE`.
            let flags = unsafe { (*q).Header.TimerMiscFlags.load(Ordering::Relaxed) };
            let rundown = (flags & super::queue::QUEUE_RUNDOWN) != 0;
            if rundown || self.signal_state() <= 0 {
                return rundown;
            }
            let cur_slot = q
                .wrapping_byte_add(core::mem::offset_of!(nk_ntabi::ke::KQUEUE, CurrentCount))
                .cast::<u32>();
            let max_slot = q
                .wrapping_byte_add(core::mem::offset_of!(nk_ntabi::ke::KQUEUE, MaximumCount))
                .cast::<u32>();
            // SAFETY: `self` holds `OBJECT_LOCK` on a live `KQUEUE`.
            let current = unsafe { cur_slot.read() };
            // SAFETY: `self` holds `OBJECT_LOCK` on a live `KQUEUE`.
            let maximum = unsafe { max_slot.read() };
            return current < maximum;
        }
        if self.signal_state() > 0 {
            return true;
        }
        if k == MUTANT_OBJECT {
            // SAFETY: `self` holds `OBJECT_LOCK` on a live `KMUTANT`.
            return unsafe { mutex::owner(self.object.cast()) } == thread;
        }
        false
    }

    /// Consume this locked dispatcher object on behalf of `reason`: decrement a
    /// synchronization event/timer/semaphore signal or assign mutant ownership.
    /// Returns `true` if an abandoned mutant was acquired.
    ///
    /// # Safety
    /// Any thread pointer inside `reason` is live, and this object is available
    /// for `reason`.
    pub(crate) unsafe fn take_object(&self, reason: TakeReason<'_>) -> bool {
        match (self.kind(), reason) {
            (EVENT_SYNCHRONIZATION_OBJECT | SEMAPHORE_OBJECT | TIMER_SYNCHRONIZATION_OBJECT, _) => {
                // SAFETY: `self` holds `OBJECT_LOCK` on a live dispatcher object.
                unsafe { (*self.object).SignalState.fetch_sub(1, Ordering::Relaxed) };
                false
            }
            (MUTANT_OBJECT, TakeReason::Waiter(thread, _claim)) => {
                // SAFETY: `self` holds `OBJECT_LOCK` on a live `KMUTANT` and `thread` is live.
                unsafe { mutex::taken(self.object.cast(), thread) }
            }
            _ => false,
        }
    }

    /// Link `block`, already filled in, at the end of this locked object's wait
    /// list.
    ///
    /// # Safety
    /// `block` is a wait block of a live thread or WCP, currently unlinked.
    pub(crate) unsafe fn link(&self, block: *mut KWAIT_BLOCK) {
        let head = self
            .object
            .wrapping_byte_add(core::mem::offset_of!(DISPATCHER_HEADER, WaitListHead))
            .cast::<LIST_ENTRY>();
        let entry = block.cast::<LIST_ENTRY>();
        let head_blink = head
            .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Blink))
            .cast::<*mut LIST_ENTRY>();
        // SAFETY: `self` holds `OBJECT_LOCK`; the list is circular through `head`.
        let last = unsafe { head_blink.read() };
        // SAFETY: `block` is an unlinked wait block of a live thread or WCP.
        unsafe {
            entry.write(LIST_ENTRY {
                Flink: head,
                Blink: last,
            });
        }
        let last_flink = last
            .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Flink))
            .cast::<*mut LIST_ENTRY>();
        // SAFETY: `self` holds `OBJECT_LOCK`; `last` is a live node in this wait list.
        unsafe { last_flink.write(entry) };
        // SAFETY: `self` holds `OBJECT_LOCK`; updating `head.Blink`.
        unsafe { head_blink.write(entry) };
        let state_slot = block
            .wrapping_byte_add(core::mem::offset_of!(KWAIT_BLOCK, BlockState))
            .cast::<u8>();
        // SAFETY: `block` is now linked under `OBJECT_LOCK`.
        unsafe { state_slot.write(WAIT_BLOCK_ACTIVE) };
    }

    /// Unlink `block` from this locked object's wait list, if it is still linked.
    ///
    /// # Safety
    /// `block` was linked on this object (or is already inactive).
    pub(crate) unsafe fn unlink(&self, block: *mut KWAIT_BLOCK) {
        let state_slot = block
            .wrapping_byte_add(core::mem::offset_of!(KWAIT_BLOCK, BlockState))
            .cast::<u8>();
        // SAFETY: `self` holds `OBJECT_LOCK`; `block` belongs to a live thread or WCP.
        if unsafe { state_slot.read() } != WAIT_BLOCK_ACTIVE {
            return;
        }
        // SAFETY: `block` is active on this locked list so its `LIST_ENTRY` links are valid.
        let LIST_ENTRY { Flink, Blink } = unsafe { block.cast::<LIST_ENTRY>().read() };
        let blink_flink = Blink
            .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Flink))
            .cast::<*mut LIST_ENTRY>();
        let flink_blink = Flink
            .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Blink))
            .cast::<*mut LIST_ENTRY>();
        // SAFETY: `self` holds `OBJECT_LOCK`; `Blink` is a live neighbor in this wait list.
        unsafe { blink_flink.write(Flink) };
        // SAFETY: `self` holds `OBJECT_LOCK`; `Flink` is a live neighbor in this wait list.
        unsafe { flink_blink.write(Blink) };
        // SAFETY: `self` holds `OBJECT_LOCK`; marking `block` inactive after unlinking.
        unsafe { state_slot.write(WAIT_BLOCK_INACTIVE) };
    }

    /// Let waiting threads take what this locked object's signal state allows,
    /// in FIFO order.
    pub(crate) fn satisfy(&self) -> Woken {
        let mut woken = Woken::none();
        let head = self
            .object
            .wrapping_byte_add(core::mem::offset_of!(DISPATCHER_HEADER, WaitListHead))
            .cast::<LIST_ENTRY>();
        let head_flink = head
            .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Flink))
            .cast::<*mut LIST_ENTRY>();
        // SAFETY: `self` holds `OBJECT_LOCK` on the live `DISPATCHER_HEADER`.
        let mut entry = unsafe { head_flink.read() };
        while entry != head && self.signal_state() > 0 {
            if entry.is_null()
                || entry.addr() < 0xffff_8000_0000_0000
                || !entry.addr().is_multiple_of(8)
            {
                let pid = crate::process::process::current_pid();
                // SAFETY: `self` holds `OBJECT_LOCK` on the live `DISPATCHER_HEADER`.
                let LIST_ENTRY { Flink, Blink } = unsafe { head.read() };
                crate::debug::bugcheck(format_args!(
                    "ke::object::satisfy: bad wait entry={entry:p} on obj={:p} kind={:#x} head={head:p} flink={Flink:p} blink={Blink:p} pid={pid}",
                    self.object,
                    self.kind(),
                ));
            }
            let block = entry.cast::<KWAIT_BLOCK>();
            let entry_flink = entry
                .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Flink))
                .cast::<*mut LIST_ENTRY>();
            // SAFETY: `self` holds `OBJECT_LOCK`; every linked wait block belongs to a live waiter.
            entry = unsafe { entry_flink.read() };
            let wait_type_slot = block
                .wrapping_byte_add(core::mem::offset_of!(KWAIT_BLOCK, WaitType))
                .cast::<u8>();
            // SAFETY: `self` holds `OBJECT_LOCK`; `block` is a live wait block.
            let wait_type = unsafe { wait_type_slot.read() };
            let thread_slot = block
                .wrapping_byte_add(core::mem::offset_of!(KWAIT_BLOCK, Thread))
                .cast::<*mut core::ffi::c_void>();
            if wait_type == WAIT_WCP {
                // SAFETY: `self` holds `OBJECT_LOCK`; `block` is a live WCP wait block.
                let wcp = unsafe { thread_slot.read() };
                // SAFETY: `block` is linked on `self` under `OBJECT_LOCK`.
                unsafe { self.unlink(block) };
                if self.kind() != MUTANT_OBJECT {
                    // SAFETY: `self` is signalled and `TakeReason::Wcp` carries no thread pointer.
                    unsafe { self.take_object(TakeReason::Wcp) };
                }
                if let Some(hooks) = WCP_HOOKS.try_get() {
                    // SAFETY: `wcp` was just unlinked and is owned by this waker until fired.
                    unsafe { (hooks.set_wake_link)(wcp, woken.wcps) };
                    woken.wcps = wcp;
                }
                continue;
            }
            // SAFETY: `self` holds `OBJECT_LOCK`; `block` is a live thread wait block.
            let waiter = unsafe { thread_slot.read() }.cast::<thread::Thread>();
            let key_slot = block
                .wrapping_byte_add(core::mem::offset_of!(KWAIT_BLOCK, WaitKey))
                .cast::<u16>();
            // SAFETY: `self` holds `OBJECT_LOCK`; `block` is a live wait block.
            let key = u32::from(unsafe { key_slot.read() });
            let claim_status = if wait_type != WAIT_ALL && self.is_abandoned_mutant() {
                (nk_ntabi::status::STATUS_ABANDONED_WAIT_0 as u32).wrapping_add(key)
            } else {
                key
            };
            // A thread already woken by something else keeps its block
            // here until it gets round to unlinking it: pass over it.
            // SAFETY: `waiter` stays live while its wait block is linked under `OBJECT_LOCK`.
            let wait_reg = unsafe { (*waiter).wait_register() };
            let Some(claim) = wait_reg.claim(claim_status) else {
                continue;
            };
            // SAFETY: `block` is linked on `self` under `OBJECT_LOCK`.
            unsafe { self.unlink(block) };
            // A thread waiting for all of several objects takes them
            // itself, all or none, when it has looked: it is only woken.
            if wait_type != WAIT_ALL {
                // SAFETY: `waiter` is live and `self` is signalled.
                let _ = unsafe { self.take_object(TakeReason::Waiter(waiter, &claim)) };
            }
            if claim.is_asleep() {
                // SAFETY: `claim` gives exclusive wake-link ownership of the sleeping `waiter`.
                unsafe { thread::set_wake_link(waiter, woken.threads) };
                woken.threads = waiter;
            }
        }
        woken
    }

    /// Wake at most one waiting thread on this locked object (used by `KQUEUE`).
    pub(crate) fn satisfy_one(&self) -> Woken {
        let mut woken = Woken::none();
        let head = self
            .object
            .wrapping_byte_add(core::mem::offset_of!(DISPATCHER_HEADER, WaitListHead))
            .cast::<LIST_ENTRY>();
        let head_flink = head
            .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Flink))
            .cast::<*mut LIST_ENTRY>();
        // SAFETY: `self` holds `OBJECT_LOCK` on the live `DISPATCHER_HEADER`.
        let mut entry = unsafe { head_flink.read() };
        while entry != head {
            let block = entry.cast::<KWAIT_BLOCK>();
            let entry_flink = entry
                .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Flink))
                .cast::<*mut LIST_ENTRY>();
            // SAFETY: `self` holds `OBJECT_LOCK`; every linked block belongs to a live waiter.
            entry = unsafe { entry_flink.read() };
            let wait_type_slot = block
                .wrapping_byte_add(core::mem::offset_of!(KWAIT_BLOCK, WaitType))
                .cast::<u8>();
            // SAFETY: `self` holds `OBJECT_LOCK`; `block` is a live wait block.
            if unsafe { wait_type_slot.read() } == WAIT_WCP {
                continue;
            }
            let thread_slot = block
                .wrapping_byte_add(core::mem::offset_of!(KWAIT_BLOCK, Thread))
                .cast::<*mut core::ffi::c_void>();
            // SAFETY: `self` holds `OBJECT_LOCK`; `block` is a live thread wait block.
            let waiter = unsafe { thread_slot.read() }.cast::<thread::Thread>();
            let key_slot = block
                .wrapping_byte_add(core::mem::offset_of!(KWAIT_BLOCK, WaitKey))
                .cast::<u16>();
            // SAFETY: `self` holds `OBJECT_LOCK`; `block` is a live wait block.
            let key = u32::from(unsafe { key_slot.read() });
            // SAFETY: `waiter` stays live while its wait block is linked under `OBJECT_LOCK`.
            let wait_reg = unsafe { (*waiter).wait_register() };
            let Some(claim) = wait_reg.claim(key) else {
                continue;
            };
            // SAFETY: `block` is linked on `self` under `OBJECT_LOCK`.
            unsafe { self.unlink(block) };
            if claim.is_asleep() {
                // SAFETY: `claim` gives exclusive wake-link ownership of the sleeping `waiter`.
                unsafe { thread::set_wake_link(waiter, woken.threads) };
                woken.threads = waiter;
            }
            break;
        }
        woken
    }

    /// Claim and wake every thread waiting on this locked object with `status`
    /// (e.g. `STATUS_ABANDONED` when `KeRundownQueue` runs down a queue).
    pub(crate) fn abandon_all(&self, status: u32) -> Woken {
        let mut woken = Woken::none();
        let head = self
            .object
            .wrapping_byte_add(core::mem::offset_of!(DISPATCHER_HEADER, WaitListHead))
            .cast::<LIST_ENTRY>();
        let head_flink = head
            .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Flink))
            .cast::<*mut LIST_ENTRY>();
        // SAFETY: `self` holds `OBJECT_LOCK` on the live `DISPATCHER_HEADER`.
        let mut entry = unsafe { head_flink.read() };
        while entry != head {
            let block = entry.cast::<KWAIT_BLOCK>();
            let entry_flink = entry
                .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Flink))
                .cast::<*mut LIST_ENTRY>();
            // SAFETY: `self` holds `OBJECT_LOCK`; every linked block belongs to a live waiter.
            entry = unsafe { entry_flink.read() };
            let wait_type_slot = block
                .wrapping_byte_add(core::mem::offset_of!(KWAIT_BLOCK, WaitType))
                .cast::<u8>();
            // SAFETY: `self` holds `OBJECT_LOCK`; `block` is a live wait block.
            if unsafe { wait_type_slot.read() } == WAIT_WCP {
                continue;
            }
            let thread_slot = block
                .wrapping_byte_add(core::mem::offset_of!(KWAIT_BLOCK, Thread))
                .cast::<*mut core::ffi::c_void>();
            // SAFETY: `self` holds `OBJECT_LOCK`; `block` is a live thread wait block.
            let waiter = unsafe { thread_slot.read() }.cast::<thread::Thread>();
            // SAFETY: `waiter` stays live while its wait block is linked under `OBJECT_LOCK`.
            let wait_reg = unsafe { (*waiter).wait_register() };
            let Some(claim) = wait_reg.claim(status) else {
                continue;
            };
            // SAFETY: `block` is linked on `self` under `OBJECT_LOCK`.
            unsafe { self.unlink(block) };
            if claim.is_asleep() {
                // SAFETY: `claim` gives exclusive wake-link ownership of the sleeping `waiter`.
                unsafe { thread::set_wake_link(waiter, woken.threads) };
                woken.threads = waiter;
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
    /// A waiting thread whose [`crate::lib::kcore::WaitRegister`] was just
    /// claimed.
    Waiter(*mut thread::Thread, &'a crate::lib::kcore::WaitClaim),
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
    let head = object
        .wrapping_byte_add(core::mem::offset_of!(DISPATCHER_HEADER, WaitListHead))
        .cast::<LIST_ENTRY>();
    // SAFETY: caller guarantees exclusive writable storage for `object`.
    unsafe {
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
    wcps: *mut core::ffi::c_void,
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
            next = unsafe { thread::take_wake_link(thread) };
            if boost > 0 {
                // SAFETY: `thread` is still exclusively claimed by this waker before `make_ready`.
                unsafe { (*thread).boost_priority(boost) };
            }
            // SAFETY: `thread` was claimed asleep and is ready to be enqueued.
            unsafe { thread::make_ready(thread) };
        }
        let mut wcp = self.wcps;
        if let Some(hooks) = WCP_HOOKS.try_get() {
            while !wcp.is_null() {
                let cur = wcp;
                // SAFETY: `cur` was unlinked and owns a reference transferred from `satisfy`.
                wcp = unsafe { (hooks.take_wake_link)(cur) };
                // SAFETY: `cur` owns its transferred reference and is ready to fire.
                unsafe { (hooks.fire)(cur) };
            }
        }
    }
}
