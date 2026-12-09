//! Mutexes, fast mutexes and critical regions.
//!
//! A mutex (`KMUTANT`) is a dispatcher object with an owner: it is
//! waited for like an event, its owner may take it again, and only its
//! owner may release it, as many times as it was taken. While a thread
//! holds one, kernel APCs are off for it; the thread's
//! `KernelApcDisable` says so, as it does inside a critical region.
//! A mutex's owner and its place in the owner's list of mutexes belong
//! to the mutex's own lock.
//!
//! A fast mutex is a counter and an event: taking a free one is one
//! atomic step, and only a contended one waits. Taking it raises the
//! IRQL to `APC_LEVEL`.
//!
//! Leaving a critical region or releasing a guarded/fast mutex triggers
//! pending kernel APC delivery when the thread's disable counts reach zero
//! (`apc::deliver_if_pending`).

#![allow(non_snake_case)]

use super::object::{self, ObjectLock};
use super::spinlock::{Rank, SpinLock};
use super::{irql, thread, wait};
use crate::arch;
use crate::object::object::ObRef;
use core::ffi::c_void;
use core::sync::atomic::{AtomicI16, Ordering};
use nk_ntabi::ke::{DISPATCHER_HEADER, FAST_MUTEX, KMUTANT, LIST_ENTRY, MUTANT_OBJECT};
use nk_ntabi::pcr::APC_LEVEL;
use nk_ntabi::thread::{KERNEL_APC_DISABLE, MUTANT_LIST_HEAD};

/// Witness token serializing all mutations and traversals of every thread's
/// `MutantListHead` / `KMUTANT.MutantListEntry` (`ObjectLock` -> `MUTANT_LIST_LOCK`).
struct MutantListLock;

/// Leaf spinlock guarding every thread's `MutantListHead` / `KMUTANT.MutantListEntry`.
static MUTANT_LIST_LOCK: SpinLock<MutantListLock> = SpinLock::new(Rank::MutantList, MutantListLock);

impl MutantListLock {
    /// Link `entry` at the tail of `head`.
    ///
    /// # Safety
    /// `head` and `entry` are live `LIST_ENTRY` nodes; `entry` is not currently linked.
    unsafe fn link(&mut self, head: *mut LIST_ENTRY, entry: *mut LIST_ENTRY) {
        let head_blink = head
            .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Blink))
            .cast::<*mut LIST_ENTRY>();
        // SAFETY: `head` is a live circular list head and `&mut self` holds `MUTANT_LIST_LOCK`.
        let last = unsafe { head_blink.read() };
        // SAFETY: `entry` is an unlinked live node and `&mut self` holds `MUTANT_LIST_LOCK`.
        unsafe {
            entry.write(LIST_ENTRY {
                Flink: head,
                Blink: last,
            });
        }
        let last_flink = last
            .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Flink))
            .cast::<*mut LIST_ENTRY>();
        // SAFETY: `last` is a live tail node and `&mut self` holds `MUTANT_LIST_LOCK`.
        unsafe { last_flink.write(entry) };
        // SAFETY: updating `head.Blink` under `MUTANT_LIST_LOCK`.
        unsafe { head_blink.write(entry) };
    }

    /// Unlink `entry` from its owner's `MutantListHead` if still linked,
    /// clearing `Flink`/`Blink` to null.
    ///
    /// # Safety
    /// `entry` is a live `KMUTANT.MutantListEntry`.
    unsafe fn unlink(&mut self, entry: *mut LIST_ENTRY) {
        // SAFETY: `entry` is a live node and `&mut self` holds `MUTANT_LIST_LOCK`.
        let LIST_ENTRY { Flink, Blink } = unsafe { entry.read() };
        if !Blink.is_null() && !Flink.is_null() {
            let blink_flink = Blink
                .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Flink))
                .cast::<*mut LIST_ENTRY>();
            let flink_blink = Flink
                .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Blink))
                .cast::<*mut LIST_ENTRY>();
            // SAFETY: `Blink` is a live neighbor and `&mut self` holds `MUTANT_LIST_LOCK`.
            unsafe { blink_flink.write(Flink) };
            // SAFETY: `Flink` is a live neighbor and `&mut self` holds `MUTANT_LIST_LOCK`.
            unsafe { flink_blink.write(Blink) };
        }
        // SAFETY: clearing `entry`'s links under `MUTANT_LIST_LOCK`.
        unsafe {
            entry.write(LIST_ENTRY {
                Flink: core::ptr::null_mut(),
                Blink: core::ptr::null_mut(),
            });
        }
    }
}

/// A thread's count of reasons kernel APCs are off: negative while there
/// are any.
///
/// # Safety
/// `thread` is a live thread, and stays live for `'a`.
unsafe fn apc_disable<'a>(thread: *mut thread::Thread) -> &'a AtomicI16 {
    // SAFETY: per the contract; an aligned 16-bit field of the thread's
    // block. The thread itself changes it, and so does whoever hands it
    // a mutex while it sleeps.
    unsafe { AtomicI16::from_ptr(thread::object_field!(thread, KERNEL_APC_DISABLE)) }
}

macro_rules! mutant_list {
    ($thread:expr) => {{
        let thread: *mut thread::Thread = $thread;
        thread::object_field!(thread, MUTANT_LIST_HEAD, LIST_ENTRY)
    }};
}

/// A new thread holds no mutexes.
///
/// # Safety
/// `thread` is a thread being created.
pub(crate) unsafe fn init_thread(thread: *mut thread::Thread) {
    let head = mutant_list!(thread);
    // SAFETY: per the contract. An empty list points at itself.
    unsafe {
        head.write(LIST_ENTRY {
            Flink: head,
            Blink: head,
        });
    }
}

/// Abandon any user-mode (`ApcDisable == 0`) mutants still held by `thread`
/// on exit, and bugcheck if any kernel mutex (`ApcDisable != 0`, from
/// `KeInitializeMutex`) is still held — matching Windows' `KeRundownThread`.
///
/// # Safety
/// `thread` is a thread that has ended and not yet been freed.
pub(crate) unsafe fn check_none_held(thread: *mut thread::Thread) {
    let head = mutant_list!(thread);
    let head_flink = head
        .wrapping_byte_add(core::mem::offset_of!(LIST_ENTRY, Flink))
        .cast::<*mut LIST_ENTRY>();
    loop {
        // Inspect `MutantListHead` under `MUTANT_LIST_LOCK` and pin any
        // user-mode OB mutant (`ApcDisable == 0`) with `ObRef::try_new`
        // before dropping `MUTANT_LIST_LOCK` so `delete_mutant` on another
        // CPU cannot free the mutant before we take its `ObjectLock`.
        let pinned: Option<ObRef<KMUTANT>> = {
            let mut g = MUTANT_LIST_LOCK.lock();
            // SAFETY: `thread` has ended and not yet been freed; `MUTANT_LIST_LOCK` is held.
            let entry = unsafe { head_flink.read() };
            if entry == head {
                break;
            }
            let mutant = entry
                .wrapping_byte_sub(core::mem::offset_of!(KMUTANT, MutantListEntry))
                .cast::<KMUTANT>();
            let apc_disable_slot = mutant
                .wrapping_byte_add(core::mem::offset_of!(KMUTANT, ApcDisable))
                .cast::<u8>();
            // SAFETY: `mutant` is linked under `MUTANT_LIST_LOCK` so it cannot be freed yet.
            if unsafe { apc_disable_slot.read() } != 0 {
                crate::debug::bugcheck(format_args!(
                    "0x0000004E THREAD_TERMINATE_HELD_MUTEX: a thread ended holding a mutex"
                ));
            }
            // User-mode mutants (`ApcDisable == 0`) are always `MUTANT_TYPE` OB objects.
            // SAFETY: `mutant` is a live `MUTANT_TYPE` OB object pinned under `MUTANT_LIST_LOCK`.
            match unsafe { ObRef::<KMUTANT>::try_new_typed(mutant) } {
                Some(mref) => Some(mref),
                None => {
                    // Refcount already hit zero: `delete_mutant` is racing on
                    // another CPU to unlink and free this mutant. Unlink it now
                    // under `MUTANT_LIST_LOCK` and move on without touching it
                    // after releasing the lock.
                    // SAFETY: `entry` is linked on `head` and `MUTANT_LIST_LOCK` is held.
                    unsafe { g.unlink(entry) };
                    None
                }
            }
        };
        let Some(mref) = pinned else {
            continue;
        };
        let mutant = mref.as_ptr();
        let header = mutant.cast::<DISPATCHER_HEADER>();
        let owner_slot = mutant
            .wrapping_byte_add(core::mem::offset_of!(KMUTANT, OwnerThread))
            .cast::<*mut c_void>();
        let flags_slot = mutant
            .wrapping_byte_add(core::mem::offset_of!(KMUTANT, MutantFlags))
            .cast::<u8>();
        let list_entry = mutant
            .wrapping_byte_add(core::mem::offset_of!(KMUTANT, MutantListEntry))
            .cast::<LIST_ENTRY>();
        let woken = {
            // SAFETY: `mref` keeps `mutant` alive while `ObjectLock` is held.
            let lock = unsafe { ObjectLock::take(header) };
            // SAFETY: `lock` holds `ObjectLock` on the pinned `mutant`.
            if unsafe { owner_slot.read() }.cast() != thread {
                object::Woken::none()
            } else {
                // SAFETY: `MUTANT_LIST_LOCK` is held and `list_entry` belongs to pinned `mutant`.
                unsafe { MUTANT_LIST_LOCK.lock().unlink(list_entry) };
                // SAFETY: `lock` holds `ObjectLock` on the pinned `mutant`.
                unsafe { owner_slot.write(core::ptr::null_mut()) };
                // SAFETY: `lock` holds `ObjectLock` on the pinned `mutant`.
                unsafe { flags_slot.write(1) };
                lock.set_signal_state(1);
                lock.satisfy()
            }
        };
        woken.ready();
        drop(mref);
    }
}

/// `MUTANT_TYPE`'s delete procedure (`ExpDeleteMutant`): if the mutant is still
/// owned when its last reference drops, unlink it from its owner's
/// `MutantListHead` and abandon it before the object's memory is freed.
///
/// # Safety
/// `body` is a `KMUTANT` object whose reference count has reached zero.
pub(crate) unsafe extern "C" fn delete_mutant(body: *mut c_void) {
    let mutant = body.cast::<KMUTANT>();
    let header = body.cast::<DISPATCHER_HEADER>();
    let owner_slot = mutant
        .wrapping_byte_add(core::mem::offset_of!(KMUTANT, OwnerThread))
        .cast::<*mut c_void>();
    let flags_slot = mutant
        .wrapping_byte_add(core::mem::offset_of!(KMUTANT, MutantFlags))
        .cast::<u8>();
    let list_entry = mutant
        .wrapping_byte_add(core::mem::offset_of!(KMUTANT, MutantListEntry))
        .cast::<LIST_ENTRY>();
    // Refcount is zero so no live waiter holds a reference; do not call
    // `object::satisfy` (which would hand ownership of freeing memory to
    // another thread).
    // SAFETY: `body` is a live `KMUTANT` being torn down by its delete procedure.
    let lock = unsafe { ObjectLock::take(header) };
    // SAFETY: `lock` holds `ObjectLock` on `mutant`.
    if unsafe { owner_slot.read() }.is_null() {
        return;
    }
    // SAFETY: `MUTANT_LIST_LOCK` is held and `list_entry` belongs to `mutant`.
    unsafe { MUTANT_LIST_LOCK.lock().unlink(list_entry) };
    // SAFETY: `lock` holds `ObjectLock` on `mutant`.
    unsafe { owner_slot.write(core::ptr::null_mut()) };
    // SAFETY: `lock` holds `ObjectLock` on `mutant`.
    unsafe { flags_slot.write(1) };
    lock.set_signal_state(1);
}

/// The thread that owns a mutex, or null.
///
/// # Safety
/// `mutant` is live and its lock is held.
pub(crate) unsafe fn owner(mutant: *mut KMUTANT) -> *mut thread::Thread {
    let owner_slot = mutant
        .wrapping_byte_add(core::mem::offset_of!(KMUTANT, OwnerThread))
        .cast::<*mut c_void>();
    // SAFETY: caller guarantees `mutant` is live and its lock is held.
    unsafe { owner_slot.read() }.cast()
}

/// True if `mutant` is currently marked abandoned (`MutantFlags & 1 != 0`).
///
/// # Safety
/// `mutant` is live and its lock is held.
pub(crate) unsafe fn is_abandoned(mutant: *mut KMUTANT) -> bool {
    let flags_slot = mutant
        .wrapping_byte_add(core::mem::offset_of!(KMUTANT, MutantFlags))
        .cast::<u8>();
    // SAFETY: caller guarantees `mutant` is live and its lock is held.
    (unsafe { flags_slot.read() } & 1) != 0
}

/// `thread` takes the mutex, for the first time or again. Returns `true` if
/// the mutant was abandoned by a previously exiting owner (and clears the
/// abandoned flag under the mutant's lock).
///
/// # Safety
/// `mutant` is live and its lock is held; the mutex is free or `thread`
/// owns it; `thread` is the running thread or one the caller has
/// claimed.
pub(crate) unsafe fn taken(mutant: *mut KMUTANT, thread: *mut thread::Thread) -> bool {
    debug_assert!(
        !thread.is_null(),
        "ke::mutex::taken requires a non-null owning thread"
    );
    // SAFETY: caller holds `mutant`'s `ObjectLock` on a live `KMUTANT`.
    let prev = unsafe { (*mutant).Header.SignalState.fetch_sub(1, Ordering::Release) };
    if prev != 1 {
        // Its owner took it again.
        return false;
    }
    let flags_slot = mutant
        .wrapping_byte_add(core::mem::offset_of!(KMUTANT, MutantFlags))
        .cast::<u8>();
    let owner_slot = mutant
        .wrapping_byte_add(core::mem::offset_of!(KMUTANT, OwnerThread))
        .cast::<*mut c_void>();
    let apc_disable_slot = mutant
        .wrapping_byte_add(core::mem::offset_of!(KMUTANT, ApcDisable))
        .cast::<u8>();
    let list_entry = mutant
        .wrapping_byte_add(core::mem::offset_of!(KMUTANT, MutantListEntry))
        .cast::<LIST_ENTRY>();
    // SAFETY: caller holds `mutant`'s `ObjectLock`.
    let flags = unsafe { flags_slot.read() };
    let abandoned = (flags & 1) != 0;
    if abandoned {
        // SAFETY: caller holds `mutant`'s `ObjectLock`.
        unsafe { flags_slot.write(flags & !1) };
    }
    // SAFETY: caller holds `mutant`'s `ObjectLock`.
    unsafe { owner_slot.write(thread.cast()) };
    // SAFETY: caller holds `mutant`'s `ObjectLock`.
    let disable_delta = i16::from(unsafe { apc_disable_slot.read() });
    // SAFETY: `thread` is live and either running or claimed by the caller.
    let disable_slot = unsafe { apc_disable(thread) };
    disable_slot.fetch_sub(disable_delta, Ordering::Relaxed);
    // SAFETY: `MUTANT_LIST_LOCK` serializes `MutantListHead` and `list_entry` is unlinked.
    unsafe {
        MUTANT_LIST_LOCK
            .lock()
            .link(mutant_list!(thread), list_entry)
    };
    abandoned
}

/// Initialize a kernel mutex (`KMUTANT` with `ApcDisable = 1`).
pub(crate) fn init_kernel_mutex(mutex: &mut core::mem::MaybeUninit<KMUTANT>) {
    let raw = mutex.as_mut_ptr();
    // SAFETY: `raw` is exclusive writable storage for a `KMUTANT`.
    unsafe { init_mutant(raw, false) };
    let apc_disable_slot = raw
        .wrapping_byte_add(core::mem::offset_of!(KMUTANT, ApcDisable))
        .cast::<u8>();
    // SAFETY: `raw` is exclusive writable storage for a `KMUTANT`.
    unsafe { apc_disable_slot.write(1) };
}

/// [`KeInitializeMutex`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keinitializemutex).
///
/// # Safety
/// `mutex` points to writable storage for a `KMUTANT`.
#[deprecated(note = "NT export shim; interior code must call `kcore::mutex::init_kernel_mutex`")]
pub(crate) unsafe extern "C" fn KeInitializeMutex(mutex: *mut KMUTANT, _level: u32) {
    // SAFETY: per the contract.
    init_kernel_mutex(unsafe { &mut *mutex.cast::<core::mem::MaybeUninit<KMUTANT>>() });
}

/// [`KeReleaseMutex`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kereleasemutex).
/// Returns the signal state before. A release by a thread that does not
/// own the mutex raises `STATUS_MUTANT_NOT_OWNED` on Windows; NK has no
/// exceptions to raise yet, and an unhandled one stops Windows too.
///
/// # Safety
/// `mutex` is a live, initialised `KMUTANT`.
#[deprecated(note = "NT export shim; interior code must call `kcore::mutex::try_release_mutant`")]
pub(crate) unsafe extern "C" fn KeReleaseMutex(mutex: *mut KMUTANT, _wait: u8) -> i32 {
    // SAFETY: per the contract.
    match unsafe { try_release_mutant(mutex) } {
        Ok(previous) => previous,
        Err(_) => crate::debug::bugcheck(format_args!(
            "0x0000001E KMODE_EXCEPTION_NOT_HANDLED: STATUS_MUTANT_NOT_OWNED \
             (a mutex released by a thread that does not own it)"
        )),
    }
}

/// Initialize a user-mode `KMUTANT` (`KeInitializeMutant`: `ApcDisable = 0`),
/// optionally acquiring it immediately for the current thread if `initial_owner`
/// is true.
///
/// # Safety
/// `mutant` points to writable storage for a `KMUTANT`.
pub(crate) unsafe fn init_mutant(mutant: *mut KMUTANT, initial_owner: bool) {
    let header = mutant
        .wrapping_byte_add(core::mem::offset_of!(KMUTANT, Header))
        .cast::<DISPATCHER_HEADER>();
    let apc_disable_slot = mutant
        .wrapping_byte_add(core::mem::offset_of!(KMUTANT, ApcDisable))
        .cast::<u8>();
    // SAFETY: caller guarantees `mutant` points to writable `KMUTANT` storage.
    unsafe { mutant.cast::<u8>().write_bytes(0, size_of::<KMUTANT>()) };
    // SAFETY: `header` lies within the caller's writable `KMUTANT` storage.
    unsafe { (*header).Type.store(MUTANT_OBJECT, Ordering::Relaxed) };
    // SAFETY: `header` lies within the caller's writable `KMUTANT` storage.
    unsafe { (*header).SignalState.store(1, Ordering::Relaxed) };
    // SAFETY: `header` lies within the caller's writable `KMUTANT` storage.
    unsafe { object::init_wait_list(header) };
    // SAFETY: `apc_disable_slot` lies within the caller's writable `KMUTANT` storage.
    unsafe { apc_disable_slot.write(0) };
    if initial_owner {
        // SAFETY: `header` was just initialized above.
        let _lock = unsafe { ObjectLock::take(header) };
        // SAFETY: `_lock` holds `mutant`'s `ObjectLock` and `thread::current()` is live.
        unsafe { taken(mutant, thread::current()) };
    }
}

/// Release a `KMUTANT` for the calling thread without bugchecking on ownership
/// mismatch (returns `Err(STATUS_MUTANT_NOT_OWNED)` for `NtReleaseMutant`).
///
/// # Safety
/// `mutant` is a live, initialized `KMUTANT`.
pub(crate) unsafe fn try_release_mutant(
    mutant: *mut KMUTANT,
) -> Result<i32, nk_ntabi::status::NTSTATUS> {
    let me = thread::current();
    let header = mutant.cast::<DISPATCHER_HEADER>();
    let owner_slot = mutant
        .wrapping_byte_add(core::mem::offset_of!(KMUTANT, OwnerThread))
        .cast::<*mut c_void>();
    let list_entry = mutant
        .wrapping_byte_add(core::mem::offset_of!(KMUTANT, MutantListEntry))
        .cast::<LIST_ENTRY>();
    let apc_disable_slot = mutant
        .wrapping_byte_add(core::mem::offset_of!(KMUTANT, ApcDisable))
        .cast::<u8>();
    let mut released = 0;
    let (previous, woken) = {
        // SAFETY: caller guarantees `mutant` is a live, initialized `KMUTANT`.
        let lock = unsafe { ObjectLock::take(header) };
        // SAFETY: `lock` holds `ObjectLock` on `mutant`.
        if unsafe { owner(mutant) } != me {
            return Err(nk_ntabi::status::STATUS_MUTANT_NOT_OWNED);
        }
        let previous = lock.add_signal_state(1);
        if previous != 0 {
            (previous, object::Woken::none())
        } else {
            // SAFETY: `lock` holds `ObjectLock` on `mutant`.
            unsafe { owner_slot.write(core::ptr::null_mut()) };
            // SAFETY: `MUTANT_LIST_LOCK` is held and `list_entry` belongs to `mutant`.
            unsafe { MUTANT_LIST_LOCK.lock().unlink(list_entry) };
            // SAFETY: `lock` holds `ObjectLock` on `mutant`.
            released = i16::from(unsafe { apc_disable_slot.read() });
            (previous, lock.satisfy())
        }
    };
    woken.ready();
    if released != 0 {
        super::apc::kernel_disable_raised(released);
    }
    Ok(previous)
}

/// [`KeReadStateMutex`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kereadstatemutex).
///
/// # Safety
/// `mutex` is a live, initialised `KMUTANT`.
pub(crate) unsafe extern "C" fn KeReadStateMutex(mutex: *mut KMUTANT) -> i32 {
    // SAFETY: per the contract.
    unsafe { object::read_signal(mutex.cast()) }
}

/// Enter a kernel critical region, disabling normal kernel APCs on the
/// current thread until a matching [`leave_critical_region`].
#[inline]
pub(crate) fn enter_critical_region() {
    // SAFETY: the running thread, live while it runs this.
    unsafe { apc_disable(thread::current()) }.fetch_sub(1, Ordering::Relaxed);
}

/// Leave a kernel critical region; leaving the outermost one lets the
/// thread's queued kernel APCs run.
#[inline]
pub(crate) fn leave_critical_region() {
    super::apc::kernel_disable_raised(1);
}

/// RAII guard for a kernel critical region (`enter_critical_region` /
/// `leave_critical_region`). `!Send` so it stays on the entering thread.
#[must_use = "dropping the guard immediately leaves the critical region"]
pub(crate) struct CriticalRegionGuard(core::marker::PhantomData<*mut ()>);

impl CriticalRegionGuard {
    /// Enter a kernel critical region; leaves automatically when dropped.
    #[inline]
    pub(crate) fn enter() -> Self {
        enter_critical_region();
        thread::guard_enter();
        Self(core::marker::PhantomData)
    }
}

impl Drop for CriticalRegionGuard {
    #[inline]
    fn drop(&mut self) {
        thread::guard_leave();
        leave_critical_region();
    }
}

/// RAII guard for a `FAST_MUTEX` backed by a LIFO-checked [`irql::Raised`]
/// guard at `APC_LEVEL`.
#[must_use = "dropping the guard immediately releases the fast mutex"]
pub(crate) struct FastMutexGuard {
    mutex: *mut FAST_MUTEX,
    _irql: irql::Raised,
    _not_send: core::marker::PhantomData<*mut ()>,
}

impl FastMutexGuard {
    /// Acquire `mutex` (raising to `APC_LEVEL`) and release it on drop.
    ///
    /// # Safety
    /// `mutex` points to an initialized `FAST_MUTEX` that outlives the guard;
    /// caller is at or below `APC_LEVEL`.
    #[inline]
    pub(crate) unsafe fn acquire(mutex: *mut FAST_MUTEX) -> Self {
        let _irql = irql::raise_to(APC_LEVEL);
        // SAFETY: per the contract; IRQL is now `APC_LEVEL`.
        unsafe { acquire_fast_mutex(mutex, FastMutexMode::Unsafe) };
        Self {
            mutex,
            _irql,
            _not_send: core::marker::PhantomData,
        }
    }
}

impl Drop for FastMutexGuard {
    #[inline]
    fn drop(&mut self) {
        // SAFETY: acquired in `Self::acquire` and outlives this guard;
        // releases mutex BEFORE `_irql` drops and restores prior IRQL.
        unsafe { release_fast_mutex(self.mutex, false) };
    }
}

/// RAII guard for a `FAST_MUTEX` acquired via [`acquire_fast_mutex_unsafe`].
#[must_use = "dropping the guard immediately releases the fast mutex"]
pub(crate) struct FastMutexUnsafeGuard {
    mutex: *mut FAST_MUTEX,
    _not_send: core::marker::PhantomData<*mut ()>,
}

impl FastMutexUnsafeGuard {
    /// Acquire `mutex` without changing IRQL and release it on drop.
    ///
    /// # Safety
    /// `mutex` points to an initialized `FAST_MUTEX` that outlives the guard;
    /// caller is at `APC_LEVEL` or inside a critical region.
    #[inline]
    pub(crate) unsafe fn acquire(mutex: *mut FAST_MUTEX) -> Self {
        // SAFETY: per the contract.
        unsafe { acquire_fast_mutex(mutex, FastMutexMode::Unsafe) };
        thread::guard_enter();
        Self {
            mutex,
            _not_send: core::marker::PhantomData,
        }
    }
}

impl Drop for FastMutexUnsafeGuard {
    #[inline]
    fn drop(&mut self) {
        thread::guard_leave();
        // SAFETY: acquired in `Self::acquire` and outlives this guard.
        unsafe { release_fast_mutex(self.mutex, false) };
    }
}

/// Whether the running thread is currently in a critical or guarded region.
pub(crate) fn apcs_disabled() -> bool {
    thread::CurrentThread::get().is_some_and(|me| me.thread().combined_apc_disable() != 0)
}

/// Acquisition mode for [`acquire_fast_mutex`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum FastMutexMode {
    /// Do not change IRQL (caller is already at `APC_LEVEL` or in a critical region).
    Unsafe,
    /// Raise IRQL to `APC_LEVEL` (saving prior IRQL in `OldIrql`) and wait if contended.
    RaiseIrql,
    /// Raise IRQL to `APC_LEVEL` and acquire only if immediately uncontended; restores IRQL on miss.
    TryRaiseIrql,
}

/// Acquire `mutex` according to `mode`. Returns `true` if acquired (always `true`
/// unless `mode == FastMutexMode::TryRaiseIrql`).
///
/// # Safety
/// `mutex` points to a live, initialized `FAST_MUTEX`; when `mode != Unsafe`,
/// the caller is at or below `APC_LEVEL`.
pub(crate) unsafe fn acquire_fast_mutex(mutex: *mut FAST_MUTEX, mode: FastMutexMode) -> bool {
    let old = if mode == FastMutexMode::Unsafe {
        None
    } else {
        let prev = irql::current();
        if mode == FastMutexMode::RaiseIrql && prev > APC_LEVEL {
            crate::debug::verify(format_args!("a fast mutex acquired at IRQL {prev}"));
        }
        // SAFETY: driver-facing fast mutex raises to `APC_LEVEL` (or keeps higher).
        unsafe { arch::set_irql(APC_LEVEL.max(prev)) };
        Some(prev)
    };
    if mode == FastMutexMode::TryRaiseIrql {
        let prev = old.expect("TryRaiseIrql raised IRQL");
        // SAFETY: caller guarantees `mutex` is a live, initialized `FAST_MUTEX`.
        let got = unsafe {
            (*mutex)
                .Count
                .compare_exchange(1, 0, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        };
        if !got {
            // SAFETY: restore IRQL saved before the failed try-acquire.
            unsafe { arch::set_irql(prev) };
            return false;
        }
    } else {
        // SAFETY: caller guarantees `mutex` is a live, initialized `FAST_MUTEX`.
        let prev_count = unsafe { (*mutex).Count.fetch_sub(1, Ordering::AcqRel) };
        if prev_count != 1 {
            // Held: the count now says one more thread waits, and the
            // holder's release will hand the mutex over through the
            // event, to one waiter per release.
            // SAFETY: `mutex` is a live `FAST_MUTEX` and `Contention` is atomic.
            unsafe { (*mutex).Contention.fetch_add(1, Ordering::Relaxed) };
            let event_hdr = mutex
                .wrapping_byte_add(core::mem::offset_of!(FAST_MUTEX, Event))
                .cast::<DISPATCHER_HEADER>();
            // SAFETY: `mutex.Event` is an initialized synchronization event.
            unsafe { wait::wait(Some(event_hdr), None) };
        }
    }
    let owner_slot = mutex
        .wrapping_byte_add(core::mem::offset_of!(FAST_MUTEX, Owner))
        .cast::<*mut c_void>();
    // SAFETY: this thread now owns `mutex` exclusively.
    unsafe { owner_slot.write(thread::current().cast()) };
    if let Some(prev) = old {
        let old_irql_slot = mutex
            .wrapping_byte_add(core::mem::offset_of!(FAST_MUTEX, OldIrql))
            .cast::<u32>();
        // SAFETY: `OldIrql` belongs to the current holder.
        unsafe { old_irql_slot.write(u32::from(prev)) };
    }
    true
}

/// Release `mutex`; when `restore_irql` is `true`, restores the IRQL saved in `OldIrql`.
///
/// # Safety
/// `mutex` points to a live `FAST_MUTEX` currently held by this thread.
pub(crate) unsafe fn release_fast_mutex(mutex: *mut FAST_MUTEX, restore_irql: bool) {
    // Read `OldIrql` before releasing: afterwards the field belongs to the next holder.
    let old = restore_irql.then(|| {
        let old_irql_slot = mutex
            .wrapping_byte_add(core::mem::offset_of!(FAST_MUTEX, OldIrql))
            .cast::<u32>();
        // SAFETY: caller guarantees `mutex` is a live `FAST_MUTEX` held by this thread.
        let prev = unsafe { old_irql_slot.read() };
        #[expect(
            clippy::cast_possible_truncation,
            reason = "FAST_MUTEX.OldIrql stores a KIRQL (u8) in a u32 ABI field"
        )]
        {
            prev as u8
        }
    });
    let owner_slot = mutex
        .wrapping_byte_add(core::mem::offset_of!(FAST_MUTEX, Owner))
        .cast::<*mut c_void>();
    // SAFETY: caller holds `mutex`; clear owner before releasing count.
    unsafe { owner_slot.write(core::ptr::null_mut()) };
    // SAFETY: caller holds `mutex`; release ownership count.
    let wake = unsafe { (*mutex).Count.fetch_add(1, Ordering::AcqRel) } != 0;
    if wake {
        // Someone waits: the mutex passes to one of them, held.
        let event = mutex
            .wrapping_byte_add(core::mem::offset_of!(FAST_MUTEX, Event))
            .cast::<nk_ntabi::ke::KEVENT>();
        // SAFETY: `mutex.Event` is initialized and at least one waiter is blocked.
        unsafe { wait::set_event_raw(event, 0) };
    }
    if let Some(irql_prev) = old {
        // SAFETY: restore the IRQL saved when `mutex` was acquired.
        unsafe { arch::set_irql(irql_prev) };
    }
}

/// Initialize `mutex` as a fast / guarded mutex (`FAST_MUTEX`).
pub(crate) fn init_fast_mutex(mutex: &mut core::mem::MaybeUninit<FAST_MUTEX>) {
    let raw = mutex.as_mut_ptr();
    let owner_slot = raw
        .wrapping_byte_add(core::mem::offset_of!(FAST_MUTEX, Owner))
        .cast::<*mut c_void>();
    let event = raw
        .wrapping_byte_add(core::mem::offset_of!(FAST_MUTEX, Event))
        .cast::<nk_ntabi::ke::KEVENT>();
    let old_irql_slot = raw
        .wrapping_byte_add(core::mem::offset_of!(FAST_MUTEX, OldIrql))
        .cast::<u32>();
    // SAFETY: `raw` is exclusive writable storage for a `FAST_MUTEX`.
    unsafe { (*raw).Count.store(1, Ordering::Relaxed) };
    // SAFETY: `raw` is exclusive writable storage for a `FAST_MUTEX`.
    unsafe { owner_slot.write(core::ptr::null_mut()) };
    // SAFETY: `raw` is exclusive writable storage for a `FAST_MUTEX`.
    unsafe { (*raw).Contention.store(0, Ordering::Relaxed) };
    // SAFETY: `event` lies within the exclusive writable `FAST_MUTEX` storage.
    unsafe { wait::init_event_raw(event, crate::kcore::EventKind::Synchronization, false) };
    // SAFETY: `raw` is exclusive writable storage for a `FAST_MUTEX`.
    unsafe { old_irql_slot.write(0) };
}

/// [`ExAcquireFastMutexUnsafe`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquirefastmutexunsafe):
/// take the mutex without touching the IRQL. The caller is at
/// `APC_LEVEL` or in a critical region.
///
/// # Safety
/// `mutex` is a live `FAST_MUTEX` initialised by `ExInitializeFastMutex`.
#[deprecated(
    note = "NT export shim; interior code must call `FastMutexUnsafeGuard::acquire` or `acquire_fast_mutex`"
)]
pub(crate) unsafe extern "C" fn ExAcquireFastMutexUnsafe(mutex: *mut FAST_MUTEX) {
    // SAFETY: per the contract.
    unsafe { acquire_fast_mutex(mutex, FastMutexMode::Unsafe) };
}

/// [`ExReleaseFastMutexUnsafe`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exreleasefastmutexunsafe).
///
/// # Safety
/// `mutex` is a live `FAST_MUTEX` the calling thread holds.
#[deprecated(
    note = "NT export shim; interior code must call `FastMutexUnsafeGuard` or `release_fast_mutex`"
)]
pub(crate) unsafe extern "C" fn ExReleaseFastMutexUnsafe(mutex: *mut FAST_MUTEX) {
    // SAFETY: per the contract.
    unsafe { release_fast_mutex(mutex, false) };
}

/// `ExEnterCriticalRegionAndAcquireFastMutexUnsafe`: enter a kernel critical
/// region and acquire `mutex` without raising IRQL.
///
/// # Safety
/// `mutex` points to an initialized `FAST_MUTEX`; caller is at or below `APC_LEVEL`.
pub(crate) unsafe extern "C" fn ExEnterCriticalRegionAndAcquireFastMutexUnsafe(
    mutex: *mut FAST_MUTEX,
) {
    enter_critical_region();
    // SAFETY: per the contract.
    unsafe { acquire_fast_mutex(mutex, FastMutexMode::Unsafe) };
}

/// `ExReleaseFastMutexUnsafeAndLeaveCriticalRegion`: release `mutex` and leave
/// the kernel critical region.
///
/// # Safety
/// `mutex` is held by the current thread inside a critical region.
pub(crate) unsafe extern "C" fn ExReleaseFastMutexUnsafeAndLeaveCriticalRegion(
    mutex: *mut FAST_MUTEX,
) {
    // SAFETY: per the contract.
    unsafe { release_fast_mutex(mutex, false) };
    leave_critical_region();
}

/// [`ExAcquireFastMutex`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquirefastmutex):
/// take the mutex and raise the IRQL to `APC_LEVEL`.
///
/// # Safety
/// As `ExAcquireFastMutexUnsafe`; the caller is at or below `APC_LEVEL`.
#[deprecated(
    note = "NT export shim; interior code must call `FastMutexGuard::acquire` or `acquire_fast_mutex`"
)]
pub(crate) unsafe extern "C" fn ExAcquireFastMutex(mutex: *mut FAST_MUTEX) {
    // SAFETY: per the contract.
    unsafe { acquire_fast_mutex(mutex, FastMutexMode::RaiseIrql) };
}

/// [`ExTryToAcquireFastMutex`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-extrytoacquirefastmutex):
/// take the mutex if it is free, without waiting.
///
/// # Safety
/// As `ExAcquireFastMutex`.
#[deprecated(note = "NT export shim; interior code must call `acquire_fast_mutex`")]
pub(crate) unsafe extern "C" fn ExTryToAcquireFastMutex(mutex: *mut FAST_MUTEX) -> u8 {
    // SAFETY: per the contract.
    u8::from(unsafe { acquire_fast_mutex(mutex, FastMutexMode::TryRaiseIrql) })
}

/// [`ExReleaseFastMutex`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exreleasefastmutex):
/// release the mutex and restore the IRQL it was taken at.
///
/// # Safety
/// `mutex` is a live `FAST_MUTEX` the calling thread holds, taken with
/// `ExAcquireFastMutex` or `ExTryToAcquireFastMutex`.
#[deprecated(
    note = "NT export shim; interior code must call `FastMutexGuard` or `release_fast_mutex`"
)]
pub(crate) unsafe extern "C" fn ExReleaseFastMutex(mutex: *mut FAST_MUTEX) {
    // SAFETY: per the contract.
    unsafe { release_fast_mutex(mutex, true) };
}

/// [`KeInitializeGuardedMutex`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keinitializeguardedmutex).
/// A guarded mutex is a fast mutex in this Windows, structure and all:
/// free, unowned, with an event for its waiters.
///
/// # Safety
/// `mutex` points to writable storage for a `KGUARDED_MUTEX`.
#[deprecated(note = "NT export shim; interior code must call `kcore::mutex::init_fast_mutex`")]
pub(crate) unsafe extern "C" fn KeInitializeGuardedMutex(mutex: *mut FAST_MUTEX) {
    // SAFETY: per the contract.
    init_fast_mutex(unsafe { &mut *mutex.cast::<core::mem::MaybeUninit<FAST_MUTEX>>() });
}

// ---- tests --------------------------------------------------------------

#[cfg(feature = "selftest")]
#[allow(deprecated)]
mod embedded_tests {
    use super::*;

    use crate::test::Slot;
    use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64};

    static MUTEX: Slot<KMUTANT> = Slot::new();
    static FAST: Slot<FAST_MUTEX> = Slot::new();
    /// What a helper thread got: a wait status, or a 0/1 answer.
    static GOT: AtomicU32 = AtomicU32::new(0);
    static INSIDE: AtomicBool = AtomicBool::new(false);
    static WRONG: AtomicU32 = AtomicU32::new(0);
    static COUNT: AtomicU64 = AtomicU64::new(0);

    fn take_mutex(no_wait: bool) -> u32 {
        // SAFETY: a static, initialised mutex.
        unsafe { wait::wait(Some(MUTEX.ptr().cast()), no_wait.then_some(0)) }
    }

    fn release_mutex() -> i32 {
        // SAFETY: a static, initialised mutex the caller holds.
        unsafe { KeReleaseMutex(MUTEX.ptr(), 0) }
    }

    fn read_mutex() -> i32 {
        // SAFETY: a static, initialised mutex.
        unsafe { KeReadStateMutex(MUTEX.ptr()) }
    }

    fn init_fast() {
        // What `ExInitializeFastMutex` compiles to in a driver.
        let fast = FAST.ptr();
        let owner_slot = fast
            .wrapping_byte_add(core::mem::offset_of!(FAST_MUTEX, Owner))
            .cast::<*mut c_void>();
        let event = fast
            .wrapping_byte_add(core::mem::offset_of!(FAST_MUTEX, Event))
            .cast::<nk_ntabi::ke::KEVENT>();
        // SAFETY: static storage for a fast mutex nobody holds.
        unsafe { (*fast).Count.store(1, Ordering::Relaxed) };
        // SAFETY: static storage for a fast mutex nobody holds.
        unsafe { owner_slot.write(core::ptr::null_mut()) };
        // SAFETY: static storage for a fast mutex nobody holds.
        unsafe { (*fast).Contention.store(0, Ordering::Relaxed) };
        // SAFETY: static storage for a fast mutex nobody holds.
        unsafe { wait::init_event_raw(event, crate::kcore::EventKind::Synchronization, false) };
    }

    /// Run `entry` in another thread and wait for it to end.
    fn in_another_thread(entry: thread::Entry) -> Result<(), &'static str> {
        let before = thread::count();
        let other = thread::create_referenced(entry, 0, thread::NORMAL_PRIORITY, thread::ANYWHERE)?;
        // SAFETY: the thread is referenced until the dereference below.
        unsafe { wait::wait(Some(other.cast()), None) };
        // SAFETY: releases the reference owned by this test.
        unsafe { crate::object::object::dereference(other.cast()) };
        // A thread seen to have ended is buried: what it used is back.
        if thread::count() != before {
            return Err("a thread that ended was not buried");
        }
        Ok(())
    }

    /// A mutex has one owner, who may take it again and must release it as
    /// often; while held, kernel APCs are off for the owner and no other
    /// thread gets it.
    pub(crate) fn ownership_test() -> Result<(), &'static str> {
        fn try_it(_: usize) {
            let status = take_mutex(true);
            if status == wait::STATUS_SUCCESS {
                release_mutex();
            }
            GOT.store(status, Ordering::Release);
        }
        // SAFETY: static storage for a mutex nobody holds.
        unsafe { KeInitializeMutex(MUTEX.ptr(), 0) };
        if read_mutex() != 1 || apcs_disabled() {
            return Err("a new mutex is not free, or APCs are off for no reason");
        }
        if take_mutex(false) != wait::STATUS_SUCCESS || read_mutex() != 0 {
            return Err("a free mutex was not taken");
        }
        if !apcs_disabled() {
            return Err("holding a mutex did not turn kernel APCs off");
        }
        if take_mutex(false) != wait::STATUS_SUCCESS || read_mutex() != -1 {
            return Err("a mutex's owner could not take it again");
        }
        in_another_thread(try_it)?;
        if GOT.load(Ordering::Acquire) != wait::STATUS_TIMEOUT {
            return Err("another thread got a mutex that is held");
        }
        if (release_mutex(), read_mutex(), apcs_disabled()) != (-1, 0, true) {
            return Err("the first of two releases freed the mutex");
        }
        if (release_mutex(), read_mutex(), apcs_disabled()) != (0, 1, false) {
            return Err("as many releases as takings did not free the mutex and turn APCs on");
        }
        in_another_thread(try_it)?;
        if GOT.load(Ordering::Acquire) != wait::STATUS_SUCCESS || read_mutex() != 1 {
            return Err("another thread could not take and release a free mutex");
        }
        Ok(())
    }

    /// One thread at a time is inside what a lock guards, however the
    /// threads are scheduled. `enter` and `leave` are the lock under test.
    fn exclusion(enter: fn(), leave: fn()) -> Result<u64, &'static str> {
        const THREADS: u64 = 4;
        const ROUNDS: u64 = 2000;
        static ENTER: AtomicU64 = AtomicU64::new(0);
        static LEAVE: AtomicU64 = AtomicU64::new(0);
        fn body(_: usize) {
            // SAFETY: `ENTER` holds the `fn()` pointer stored below.
            let enter: fn() = unsafe {
                core::mem::transmute::<usize, fn()>(crate::rt::usize_from_u64(
                    ENTER.load(Ordering::Acquire),
                ))
            };
            // SAFETY: `LEAVE` holds the `fn()` pointer stored below.
            let leave: fn() = unsafe {
                core::mem::transmute::<usize, fn()>(crate::rt::usize_from_u64(
                    LEAVE.load(Ordering::Acquire),
                ))
            };
            for round in 0..ROUNDS {
                enter();
                if INSIDE.swap(true, Ordering::AcqRel) {
                    WRONG.fetch_add(1, Ordering::Relaxed);
                }
                // Read, dawdle, write: lost updates show if two are inside.
                let seen = COUNT.load(Ordering::Relaxed);
                if round % 64 == 0 {
                    thread::yield_now();
                }
                COUNT.store(seen + 1, Ordering::Relaxed);
                INSIDE.store(false, Ordering::Release);
                leave();
            }
        }
        let before = thread::count();
        ENTER.store(enter as *const () as usize as u64, Ordering::Release);
        LEAVE.store(leave as *const () as usize as u64, Ordering::Release);
        COUNT.store(0, Ordering::Relaxed);
        WRONG.store(0, Ordering::Relaxed);
        INSIDE.store(false, Ordering::Release);
        for _ in 0..THREADS {
            thread::create(body, 0, thread::NORMAL_PRIORITY, thread::ANYWHERE)?;
        }
        // However long it takes: an emulated machine on a busy host hands
        // a contended lock over slowly, and a waiter never let in hangs.
        while thread::count() != before {
            // SAFETY: no object is involved.
            unsafe { wait::wait(None, Some(-10_000)) };
        }
        if WRONG.load(Ordering::Relaxed) != 0 || COUNT.load(Ordering::Relaxed) != THREADS * ROUNDS {
            return Err("two threads were inside at once");
        }
        Ok(THREADS * ROUNDS)
    }

    /// Four threads contend for a mutex. Returns the times it was taken.
    pub(crate) fn mutex_exclusion_test() -> Result<u64, &'static str> {
        // SAFETY: static storage for a mutex nobody holds.
        unsafe { KeInitializeMutex(MUTEX.ptr(), 0) };
        let taken = exclusion(
            || {
                take_mutex(false);
            },
            || {
                release_mutex();
            },
        )?;
        if read_mutex() != 1 {
            return Err("the mutex was not left free");
        }
        // Regression: acquiring an abandoned mutant must return
        // `STATUS_ABANDONED_WAIT_0` and clear `MutantFlags & 1` so subsequent
        // acquisitions return `STATUS_SUCCESS`.
        let m = MUTEX.ptr();
        {
            // SAFETY: `MUTEX` is initialized and unowned here.
            let _lock = unsafe { ObjectLock::take(m.cast()) };
            let flags_slot = m
                .wrapping_byte_add(core::mem::offset_of!(KMUTANT, MutantFlags))
                .cast::<u8>();
            // SAFETY: `_lock` holds `ObjectLock` on `MUTEX`.
            unsafe { flags_slot.write(1) };
        }
        // SAFETY: `MUTEX` is initialized and live.
        let st1 = unsafe { wait::wait(Some(m.cast()), None) };
        if st1 != nk_ntabi::status::STATUS_ABANDONED_WAIT_0 as u32 {
            // SAFETY: this thread acquired `MUTEX` above.
            let _ = unsafe { KeReleaseMutex(m, 0) };
            return Err("abandoned mutant did not return STATUS_ABANDONED_WAIT_0");
        }
        // SAFETY: this thread holds `MUTEX` from `st1`.
        let _ = unsafe { KeReleaseMutex(m, 0) };
        // SAFETY: `MUTEX` is initialized and live.
        let st2 = unsafe { wait::wait(Some(m.cast()), None) };
        // SAFETY: this thread holds `MUTEX` from `st2`.
        let _ = unsafe { KeReleaseMutex(m, 0) };
        if st2 != 0 {
            return Err("abandoned flag was not cleared after first acquisition");
        }
        Ok(taken)
    }

    /// A fast mutex raises the IRQL to APC_LEVEL while held, refuses a
    /// second taker, and keeps four contending threads apart. Returns the
    /// times it was taken.
    pub(crate) fn fast_mutex_test() -> Result<u64, &'static str> {
        fn try_it(_: usize) {
            // SAFETY: a static, initialised fast mutex.
            let got = unsafe { ExTryToAcquireFastMutex(FAST.ptr()) };
            if got != 0 {
                if irql::current() != APC_LEVEL {
                    WRONG.fetch_add(1, Ordering::Relaxed);
                }
                // SAFETY: just taken.
                unsafe { ExReleaseFastMutex(FAST.ptr()) };
            }
            GOT.store(u32::from(got), Ordering::Release);
        }
        fn contended_waiter(_: usize) {
            // SAFETY: `FAST` is a static, initialized fast mutex.
            unsafe { ExAcquireFastMutex(FAST.ptr()) };
            if irql::current() != APC_LEVEL {
                WRONG.fetch_add(1, Ordering::Relaxed);
            }
            GOT.store(1, Ordering::Release);
            // SAFETY: just acquired above.
            unsafe { ExReleaseFastMutex(FAST.ptr()) };
        }
        let acquire = || {
            // SAFETY: `FAST` is a static, initialized fast mutex; each caller releases what it took.
            unsafe { ExAcquireFastMutex(FAST.ptr()) };
        };
        let release = || {
            // SAFETY: `FAST` is held by this thread.
            unsafe { ExReleaseFastMutex(FAST.ptr()) };
        };
        init_fast();
        WRONG.store(0, Ordering::Relaxed);
        acquire();
        if irql::current() != APC_LEVEL {
            return Err("taking a fast mutex did not raise the IRQL to APC_LEVEL");
        }
        in_another_thread(try_it)?;
        if GOT.load(Ordering::Acquire) != 0 {
            return Err("a second thread got a fast mutex that is held");
        }
        release();
        if irql::current() != irql::PASSIVE_LEVEL {
            return Err("releasing a fast mutex did not restore the IRQL");
        }
        in_another_thread(try_it)?;
        if GOT.load(Ordering::Acquire) != 1 || WRONG.load(Ordering::Relaxed) != 0 {
            return Err("a second thread could not take a free fast mutex at APC_LEVEL");
        }
        // Deterministic contended handoff: hold `FAST`, let a second thread
        // block on `FAST.Event` (`Contention > 0`), then release and verify
        // the waiter wakes, takes, and releases the mutex.
        GOT.store(0, Ordering::Release);
        let before = thread::count();
        acquire();
        thread::create(
            contended_waiter,
            0,
            thread::NORMAL_PRIORITY,
            thread::ANYWHERE,
        )?;
        let contention = || {
            // SAFETY: `FAST` is live and `Contention` is atomic.
            unsafe { (*FAST.ptr()).Contention.load(Ordering::Acquire) }
        };
        let deadline = crate::kcore::time::interrupt_time() + 20_000_000;
        while contention() == 0 && crate::kcore::time::interrupt_time() < deadline {
            thread::yield_now();
        }
        let saw_contention = contention() > 0;
        release();
        thread::settle(before);
        if !saw_contention || GOT.load(Ordering::Acquire) != 1 || WRONG.load(Ordering::Relaxed) != 0
        {
            return Err("a contended fast mutex did not hand off to its waiter");
        }
        // The unsafe pair leaves the IRQL alone.
        enter_critical_region();
        // SAFETY: `FAST` is initialized and we are inside a critical region.
        unsafe { ExAcquireFastMutexUnsafe(FAST.ptr()) };
        let level = irql::current();
        // SAFETY: `FAST` is held by this thread inside a critical region.
        unsafe { ExReleaseFastMutexUnsafe(FAST.ptr()) };
        leave_critical_region();
        if level != irql::PASSIVE_LEVEL {
            return Err("the unsafe fast-mutex routines changed the IRQL");
        }
        let taken = exclusion(acquire, release)?;
        // SAFETY: as above.
        if unsafe { (*FAST.ptr()).Count.load(Ordering::Acquire) } != 1 {
            return Err("the fast mutex was not left free");
        }
        Ok(taken)
    }

    /// Critical regions nest, and turn kernel APCs off for exactly as long
    /// as the thread is inside one. Returns the depth tried.
    pub(crate) fn region_test() -> Result<u32, &'static str> {
        const DEPTH: u32 = 5;
        if apcs_disabled() {
            return Err("APCs are off outside any critical region");
        }
        for _ in 0..DEPTH {
            enter_critical_region();
            if !apcs_disabled() || irql::current() != irql::PASSIVE_LEVEL {
                return Err("a critical region did not turn APCs off, or raised the IRQL");
            }
        }
        for left in (0..DEPTH).rev() {
            leave_critical_region();
            if apcs_disabled() != (left != 0) {
                return Err("critical regions did not nest");
            }
        }
        Ok(DEPTH)
    }

    /// A thread ends while it holds a mutex. The system must stop.
    pub(crate) fn exit_holding_test() -> Result<(), &'static str> {
        fn body(_: usize) {
            take_mutex(false);
        }
        // SAFETY: static storage for a mutex nobody holds.
        unsafe { KeInitializeMutex(MUTEX.ptr(), 0) };
        in_another_thread(body)
    }
}
#[cfg(feature = "selftest")]
pub(crate) use embedded_tests::*;
