//! Executive resources (`ERESOURCE`): reader/writer locks that know
//! their owners.
//! <https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/introduction-to-eresource-routines>
//!
//! Who gets in, and who is let in next, is decided by
//! `nk_executive::resource`, one transition at a time. This file runs each
//! transition on the driver's `ERESOURCE` under the resource's own spin
//! lock (`ERESOURCE.SpinLock`), and supplies the rest:
//!
//! - **The state** is read from the Windows fields into the logic's
//!   `Resource` and written back: `Flag`, `OwnerEntry`, `ActiveEntries`,
//!   `ContentionCount` and the two waiter counts. `ActiveCount` is kept
//!   as 1 while anyone owns the resource and 0 otherwise.
//! - **The owner table** (`OwnerTable`) is a pool block of the
//!   kernel's: its first entry holds the number of entries
//!   (`TableSize`), the rest are owners. It is made, and doubled, when
//!   the logic says an owner has no room; `ExDeleteResourceLite` frees
//!   it.
//! - **Waiters.** A thread that must wait describes itself in a
//!   [`Waiter`] on its own stack and sleeps on the event that begins
//!   it. `ExclusiveWaiters` and `SharedWaiters` point to the oldest
//!   waiter of each kind, where Windows has an event and a semaphore
//!   that it allocates. Ownership is handed over: the releaser records
//!   the waiters it lets in as owners, under the spin lock, and sets
//!   their events after dropping it.
//!
//! A release or conversion by a thread that does not own the resource
//! stops the system (`RESOURCE_NOT_OWNED`), as on Windows. Contended
//! waiters temporarily boost the primary owner's priority toward their
//! own (within the dynamic band `1..=15`) to avoid priority inversion.

#![allow(non_snake_case)]

use crate::kcore::{kspin, thread, wait};
use crate::memory::pool;
use core::mem::MaybeUninit;
pub(crate) use nk_executive::resource::Shared;
use nk_executive::resource::{Acquire, OwnerEntry, Release, Resource};
use nk_ntabi::ex::{ERESOURCE, OWNER_ENTRY};
use nk_ntabi::ke::KEVENT;
use nk_ntabi::status::{NTSTATUS, STATUS_SUCCESS};

// The logic's entry is Windows': the table is handed to it as a slice.
const _: () = assert!(
    size_of::<OwnerEntry>() == size_of::<OWNER_ENTRY>()
        && align_of::<OwnerEntry>() == align_of::<OWNER_ENTRY>()
);

/// Pool tag of owner tables.
const TAG: u32 = u32::from_le_bytes(*b"ReTa");

/// Entries of a resource's first owner table, the one that counts them
/// included.
const FIRST_TABLE: u32 = 4;

/// A thread waiting for a resource. It lives on that thread's stack,
/// which stays put while the thread sleeps: until its event is set.
#[repr(C)]
struct Waiter {
    /// What the thread sleeps on. First, so that the resource's waiter
    /// fields point at a dispatcher object, as on Windows.
    event: KEVENT,
    /// The thread, as owners are named.
    thread: usize,
    /// The next waiter of the same kind, newer than this one.
    next: *mut Waiter,
}

/// The resource's spin lock, held until dropped.
///
/// # Invariants
/// `resource` points to a live, initialized `ERESOURCE` whose `SpinLock` is
/// held by `_guard` for the entire lifetime of `self`.
struct Locked {
    resource: *mut ERESOURCE,
    _guard: kspin::KSpinLockGuard,
}

impl Locked {
    /// # Safety
    /// `resource` points to an initialised `ERESOURCE` that stays valid
    /// while the lock is held.
    unsafe fn take(resource: *mut ERESOURCE) -> Self {
        let spin_lock = resource
            .wrapping_byte_add(core::mem::offset_of!(ERESOURCE, SpinLock))
            .cast();
        // SAFETY: caller guarantees `resource` is an initialized `ERESOURCE`.
        let _guard = unsafe { kspin::KSpinLockGuard::acquire(spin_lock) };
        Self { resource, _guard }
    }

    /// The resource's state as the logic sees it.
    fn read(&self) -> Resource {
        let resource = self.resource;
        // SAFETY: `self` holds `resource`'s spin lock and `resource` is live.
        let flag = unsafe { (*resource).Flag };
        let owner_slot = resource
            .wrapping_byte_add(core::mem::offset_of!(ERESOURCE, OwnerEntry))
            .cast::<OwnerEntry>();
        // SAFETY: `self` holds `resource`'s spin lock; `OwnerEntry` has identical layout to `OWNER_ENTRY`.
        let owner = unsafe { owner_slot.read() };
        // SAFETY: `self` holds `resource`'s spin lock and `resource` is live.
        let active_entries = unsafe { (*resource).ActiveEntries };
        // SAFETY: `self` holds `resource`'s spin lock and `resource` is live.
        let contention_count = unsafe { (*resource).ContentionCount };
        // SAFETY: `self` holds `resource`'s spin lock and `resource` is live.
        let shared_waiters = unsafe { (*resource).NumberOfSharedWaiters };
        // SAFETY: `self` holds `resource`'s spin lock and `resource` is live.
        let exclusive_waiters = unsafe { (*resource).NumberOfExclusiveWaiters };
        Resource {
            flag,
            owner,
            active_entries,
            contention_count,
            shared_waiters,
            exclusive_waiters,
        }
    }

    /// Store the state the logic left.
    fn write(&mut self, state: &Resource) {
        let resource = self.resource;
        // SAFETY: `self` holds `resource`'s spin lock exclusively and `resource` is live.
        unsafe { (*resource).Flag = state.flag };
        let owner_slot = resource
            .wrapping_byte_add(core::mem::offset_of!(ERESOURCE, OwnerEntry))
            .cast::<OwnerEntry>();
        // SAFETY: `self` holds `resource`'s spin lock exclusively; `OwnerEntry` matches `OWNER_ENTRY`.
        unsafe { owner_slot.write(state.owner) };
        // SAFETY: `self` holds `resource`'s spin lock exclusively and `resource` is live.
        unsafe { (*resource).ActiveEntries = state.active_entries };
        // SAFETY: `self` holds `resource`'s spin lock exclusively and `resource` is live.
        unsafe { (*resource).ActiveCount = i16::from(state.active_entries != 0) };
        // SAFETY: `self` holds `resource`'s spin lock exclusively and `resource` is live.
        unsafe { (*resource).ContentionCount = state.contention_count };
        // SAFETY: `self` holds `resource`'s spin lock exclusively and `resource` is live.
        unsafe { (*resource).NumberOfSharedWaiters = state.shared_waiters };
        // SAFETY: `self` holds `resource`'s spin lock exclusively and `resource` is live.
        unsafe { (*resource).NumberOfExclusiveWaiters = state.exclusive_waiters };
    }

    /// How many entries the owner table has, its first included; zero with
    /// no table.
    fn table_size(&self) -> u32 {
        let resource = self.resource;
        // SAFETY: `self` holds `resource`'s spin lock and `resource` is live.
        let table = unsafe { (*resource).OwnerTable };
        if table.is_null() {
            0
        } else {
            // SAFETY: `self` holds `resource`'s spin lock; a table's first entry holds its size.
            unsafe { (*table).Bits }
        }
    }

    /// The owners in the table.
    fn owners(&mut self) -> &mut [OwnerEntry] {
        let size = self.table_size();
        if size == 0 {
            return &mut [];
        }
        // SAFETY: `self` holds `resource`'s spin lock and `resource` is live.
        let table = unsafe { (*self.resource).OwnerTable };
        let first = table.wrapping_add(1).cast::<OwnerEntry>();
        #[expect(
            clippy::disallowed_methods,
            reason = "NK-owned pool-allocated ERESOURCE OwnerTable accessed under resource spinlock"
        )]
        // SAFETY: `self` holds `resource`'s spin lock; the table is a pool block
        // of the kernel's own holding `size` entries (`size - 1` owner slots after the header).
        unsafe {
            core::slice::from_raw_parts_mut(first, size as usize - 1)
        }
    }

    /// The waiters of one kind: the field of the resource that points to
    /// the oldest.
    fn queue(&mut self, exclusive: bool) -> *mut *mut Waiter {
        let offset = if exclusive {
            core::mem::offset_of!(ERESOURCE, ExclusiveWaiters)
        } else {
            core::mem::offset_of!(ERESOURCE, SharedWaiters)
        };
        self.resource.wrapping_byte_add(offset).cast()
    }

    /// Let in the waiters a release or a conversion made room for. Returns
    /// them, linked through `next`, to be woken once the spin lock is dropped.
    fn grant(&mut self, state: &mut Resource, then: Release) -> *mut Waiter {
        match then {
            Release::Done => core::ptr::null_mut(),
            Release::WakeExclusive => {
                let oldest = self.queue(true);
                // SAFETY: `self` holds `resource`'s spin lock and `ExclusiveWaiters` is non-empty.
                let waiter = unsafe { oldest.read() };
                // SAFETY: `waiter` is a live stack-pinned `Waiter` on the exclusive queue.
                let next = unsafe { (*waiter).next };
                // SAFETY: `self` holds `resource`'s spin lock exclusively.
                unsafe { oldest.write(next) };
                // SAFETY: `waiter` was unlinked above and remains pinned until woken.
                unsafe { (*waiter).next = core::ptr::null_mut() };
                // SAFETY: `waiter` remains pinned until woken.
                let thr = unsafe { (*waiter).thread };
                state.grant_exclusive(thr);
                waiter
            }
            Release::WakeShared(_) => {
                // Every shared waiter: the logic kept a slot for each.
                let oldest = self.queue(false);
                // SAFETY: `self` holds `resource`'s spin lock.
                let waiters = unsafe { oldest.read() };
                // SAFETY: `self` holds `resource`'s spin lock exclusively.
                unsafe { oldest.write(core::ptr::null_mut()) };
                let mut waiter = waiters;
                while !waiter.is_null() {
                    // SAFETY: `waiter` is a live stack-pinned `Waiter` not yet woken.
                    let thr = unsafe { (*waiter).thread };
                    state.grant_shared(self.owners(), thr);
                    // SAFETY: `waiter` remains pinned until woken.
                    waiter = unsafe { (*waiter).next };
                }
                waiters
            }
        }
    }
}

/// RAII guard for a scoped or transferred [`ERESOURCE`] acquisition
/// (`ExAcquireResource*Lite` / `ExReleaseResourceLite`).
///
/// # Invariants
/// - `resource` points to a live, initialized `ERESOURCE` owned by `owner_thread`
///   for the lifetime of this guard.
/// - When `tracked` is `true`, this guard incremented the thread's SEH guard
///   depth in [`Self::acquire`] and decrements it on [`Drop`] or [`Self::into_raw`].
#[must_use = "dropping the guard immediately releases the resource"]
pub(crate) struct ResourceGuard {
    resource: *mut ERESOURCE,
    owner_thread: usize,
    tracked: bool,
    _not_send: core::marker::PhantomData<*mut ()>,
}

impl ResourceGuard {
    /// Acquire `resource` (`shared == None` for exclusive, `Some(policy)` for shared;
    /// `wait` = block until available).
    ///
    /// Requiring `_crit: &CriticalRegionGuard` makes the NT critical-region
    /// precondition compiler-enforced rather than prose.
    ///
    /// # Safety
    /// `resource` points to an initialized `ERESOURCE` that outlives the guard.
    #[inline]
    pub(crate) unsafe fn acquire(
        resource: *mut ERESOURCE,
        wait: bool,
        shared: Option<Shared>,
        _crit: &crate::kcore::mutex::CriticalRegionGuard,
    ) -> Option<Self> {
        // SAFETY: caller guarantees `resource` is an initialized `ERESOURCE` outliving the guard.
        let got = unsafe { acquire(resource, wait, shared) };
        got.then(|| {
            crate::kcore::thread::guard_enter();
            Self {
                resource,
                owner_thread: thread::current_id(),
                tracked: true,
                _not_send: core::marker::PhantomData,
            }
        })
    }

    /// Disarm the guard and transfer lock ownership to a cross-export WDK owner
    /// (e.g., `CcPinData` -> `CcUnpinData` or `FsRtlAcquireFile*` ->
    /// `FsRtlReleaseFile*`), decrementing the thread's SEH guard depth so the
    /// export frame can return cleanly.
    #[inline]
    pub(crate) fn into_raw(self) -> *mut ERESOURCE {
        let this = core::mem::ManuallyDrop::new(self);
        if this.tracked {
            crate::kcore::thread::guard_leave();
        }
        this.resource
    }

    /// Adopt a previously transferred `ERESOURCE` acquisition owned by
    /// `owner_thread` so dropping the returned guard releases it cleanly.
    ///
    /// # Safety
    /// `resource` points to an initialized `ERESOURCE` with one active
    /// acquisition owned by `owner_thread` transferred to the caller.
    #[inline]
    pub(crate) unsafe fn from_raw_for_thread(
        resource: *mut ERESOURCE,
        owner_thread: usize,
    ) -> Self {
        Self {
            resource,
            owner_thread,
            tracked: false,
            _not_send: core::marker::PhantomData,
        }
    }
}

impl Drop for ResourceGuard {
    #[inline]
    fn drop(&mut self) {
        if self.tracked {
            crate::kcore::thread::guard_leave();
        }
        let waiters = {
            // SAFETY: `self.resource` is an initialized `ERESOURCE` held by `self.owner_thread`.
            let mut lock = unsafe { Locked::take(self.resource) };
            let mut state = lock.read();
            let Ok(then) = state.release(lock.owners(), self.owner_thread) else {
                not_owned(self.resource.addr(), self.owner_thread);
            };
            let waiters = lock.grant(&mut state, then);
            lock.write(&state);
            waiters
        };
        // SAFETY: `waiters` came from `grant` and `lock` has been dropped.
        unsafe { wake(waiters) };
    }
}

/// Grow `resource`'s owner table. Returns `false` immediately without sleeping
/// if pool is exhausted and `!may_wait`.
///
/// # Safety
/// `resource` points to an initialised `ERESOURCE`; when `may_wait` is true,
/// the caller is below `DISPATCH_LEVEL`.
unsafe fn grow(resource: *mut ERESOURCE, may_wait: bool) -> bool {
    let seen = {
        // SAFETY: caller guarantees `resource` is an initialized `ERESOURCE`.
        let lock = unsafe { Locked::take(resource) };
        lock.table_size()
    };
    let size = if seen == 0 { FIRST_TABLE } else { seen * 2 };
    // Zeroed: every owner slot free.
    let Ok(mut fresh_block) =
        pool::PoolBlock::try_alloc_zeroed(size as usize * size_of::<OWNER_ENTRY>(), TAG)
    else {
        if !may_wait {
            return false;
        }
        wait::delay(-100_000);
        return true;
    };
    let stale: Option<pool::PoolBlock> = {
        // SAFETY: caller guarantees `resource` is an initialized `ERESOURCE`.
        let lock = unsafe { Locked::take(resource) };
        if lock.table_size() == seen {
            let fresh = fresh_block.as_mut_ptr().cast::<OWNER_ENTRY>();
            // SAFETY: `fresh` is an exclusively owned zeroed pool allocation of `size` entries.
            unsafe { (*fresh).Bits = size };
            // SAFETY: `lock` holds `resource`'s spin lock exclusively.
            let old = unsafe { (*resource).OwnerTable };
            if !old.is_null() {
                let src = old.wrapping_add(1);
                let dst = fresh.wrapping_add(1);
                // SAFETY: `old` holds `seen` entries and `fresh` holds `size > seen` distinct entries.
                unsafe { core::ptr::copy_nonoverlapping(src, dst, seen as usize - 1) };
            }
            // SAFETY: `lock` holds `resource`'s spin lock exclusively.
            unsafe { (*resource).OwnerTable = fresh_block.into_raw().cast() };
            // SAFETY: `old` is null or the superseded `OwnerTable` pool block detached above.
            unsafe { pool::PoolBlock::adopt(old.cast()) }
        } else {
            Some(fresh_block)
        }
    };
    drop(stale);
    true
}

/// Acquire the resource: exclusively, or shared in the way `how` says.
/// Returns whether the caller owns it; `false` only without `may_wait`.
///
/// # Safety
/// `resource` points to an initialised `ERESOURCE` that stays valid
/// until this returns.
pub(in crate::executive) unsafe fn acquire(
    resource: *mut ERESOURCE,
    may_wait: bool,
    how: Option<Shared>,
) -> bool {
    let me = thread::current_id();
    loop {
        let mut storage = MaybeUninit::<Waiter>::uninit();
        let waiter = storage.as_mut_ptr();
        let event = waiter
            .wrapping_byte_add(core::mem::offset_of!(Waiter, event))
            .cast::<KEVENT>();
        // SAFETY: caller guarantees `resource` is an initialized `ERESOURCE`.
        let mut lock = unsafe { Locked::take(resource) };
        let mut state = lock.read();
        let answer = match how {
            None => state.acquire_exclusive(me, may_wait),
            Some(how) => state.acquire_shared(lock.owners(), me, may_wait, how),
        };
        match answer {
            Acquire::Acquired => {
                lock.write(&state);
                return true;
            }
            Acquire::WouldBlock => return false,
            Acquire::TableFull => {
                drop(lock);
                // SAFETY: caller guarantees `resource` is initialized and IRQL permits `may_wait`.
                if !unsafe { grow(resource, may_wait) } {
                    return false;
                }
            }
            Acquire::Wait => {
                // SAFETY: `event` points to stack-local `MaybeUninit<Waiter>` storage.
                unsafe {
                    wait::init_event_raw(event, crate::kcore::EventKind::Synchronization, false);
                }
                let thread_slot = waiter
                    .wrapping_byte_add(core::mem::offset_of!(Waiter, thread))
                    .cast::<usize>();
                // SAFETY: `waiter` is stack-local uninitialized storage not yet published.
                unsafe { thread_slot.write(me) };
                let next_slot = waiter
                    .wrapping_byte_add(core::mem::offset_of!(Waiter, next))
                    .cast::<*mut Waiter>();
                // SAFETY: `waiter` is stack-local uninitialized storage not yet published.
                unsafe { next_slot.write(core::ptr::null_mut()) };
                // Last in the queue: waiters are served in order of
                // arrival.
                let mut link = lock.queue(how.is_none());
                loop {
                    // SAFETY: `lock` holds `resource`'s spin lock; every queued waiter stays live.
                    let cur = unsafe { *link };
                    if cur.is_null() {
                        break;
                    }
                    link = cur
                        .wrapping_byte_add(core::mem::offset_of!(Waiter, next))
                        .cast();
                }
                // SAFETY: `link` is either `resource`'s queue head or the last waiter's `next` under `lock`.
                unsafe { link.write(waiter) };
                let owner_id = state.owner.thread;
                lock.write(&state);
                drop(lock);
                // Priority-inheritance boost: if a real thread owns
                // this resource at a lower dynamic priority than the
                // waiter, boost it temporarily so it can finish and release.
                let my_prio = thread::current_priority();
                if owner_id != 0
                    && owner_id != me
                    && owner_id & 3 == 0
                    && let Some(owner_ref) =
                        crate::process::cid::try_reference_thread_by_body(owner_id)
                {
                    owner_ref.boost_to_floor(my_prio);
                }
                // The releaser that sets the event has made this
                // thread an owner first. Under `trace=lock` the wait is
                // taken five seconds at a time, and each five seconds
                // that pass say who owns the resource then.
                let patience = crate::debug::trace_lock().then_some(-LONG_WAIT);
                // SAFETY: `event` was initialized above and stays on this frame until signaled.
                while unsafe { wait::wait(Some(event.cast()), patience) } != STATUS_SUCCESS as u32 {
                    // SAFETY: caller guarantees `resource` is an initialized `ERESOURCE`.
                    let owner = unsafe { Locked::take(resource) }.read().owner.thread;
                    long_wait(resource.addr(), how.is_none(), owner);
                }
                return true;
            }
        }
    }
}

/// How long a thread waits for a resource before `trace=lock` says so:
/// five seconds, in 100 ns units.
const LONG_WAIT: i64 = 5 * 10_000_000;

/// Write an `ex-wait:` line: the running thread has waited [`LONG_WAIT`]
/// more for the resource at `resource`, and `owner` is the thread in the
/// resource's first owner entry now, its exclusive owner if it has one.
fn long_wait(resource: usize, exclusive: bool, owner: usize) {
    let (pid, tid) = (
        crate::process::process::current_pid(),
        crate::process::process::current_tid(),
    );
    let access = if exclusive { "exclusive" } else { "shared" };
    match crate::process::cid::try_reference_thread_by_body(owner) {
        Some(thread) => {
            let [owner_pid, owner_tid] = thread.cid();
            let state = thread.state();
            let (_, _, _, wait_obj) = thread.wait_snapshot();
            kprintln!(
                "ex-wait: pid={pid} tid={tid} resource={resource:#x} {access} owner pid={owner_pid} tid={owner_tid} state={state} wait_obj={wait_obj:#x}"
            );
            if matches!(
                state,
                nk_ntabi::thread::state::WAITING | nk_ntabi::thread::state::READY
            ) {
                crate::debug::dump_thread_stack("ex-owner-stack", &thread, 32);
            }
        }
        // No thread: an owner pointer a driver set, or none in that entry.
        None => kprintln!(
            "ex-wait: pid={pid} tid={tid} resource={resource:#x} {access} owner={owner:#x}"
        ),
    }
}

/// Wake waiters that were let in.
///
/// # Safety
/// `waiters` came from `grant` and the resource's spin lock has been
/// dropped since.
unsafe fn wake(mut waiters: *mut Waiter) {
    while !waiters.is_null() {
        // SAFETY: a waiter taken off its queue stays live until its event is set;
        // read `next` before signaling `event`.
        let next = unsafe { (*waiters).next };
        let event = waiters
            .wrapping_byte_add(core::mem::offset_of!(Waiter, event))
            .cast::<KEVENT>();
        // SAFETY: `waiters` is sleeping on `event` and remains pinned until `set_event_raw`.
        unsafe { wait::set_event_raw(event, 0) };
        waiters = next;
    }
}

fn not_owned(resource_addr: usize, thread: usize) -> ! {
    crate::debug::bugcheck(format_args!(
        "0x000000E3 RESOURCE_NOT_OWNED: the resource at {resource_addr:#x} is not owned by \
         thread {thread:#x} in the way it gives it up"
    ))
}

/// Initialize `resource` in place as an unowned `ERESOURCE`.
///
/// Windows links every resource into a system-wide list through
/// `SystemResourcesList`; NK keeps no such list, and the entry is a list
/// of itself.
pub(crate) fn init(resource: &mut MaybeUninit<ERESOURCE>) -> NTSTATUS {
    *resource = MaybeUninit::zeroed();
    // SAFETY: all-zero `ERESOURCE` is valid (no owner table, free spin lock).
    let res = unsafe { resource.assume_init_mut() };
    let entry = &raw mut res.SystemResourcesList;
    res.SystemResourcesList.Flink = entry;
    res.SystemResourcesList.Blink = entry;
    STATUS_SUCCESS
}

/// [`ExInitializeResourceLite`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exinitializeresourcelite).
///
/// # Safety
/// `resource` points to writable storage for an `ERESOURCE` that nothing
/// else is using.
#[deprecated(note = "NT export shim; interior code must call `executive::resource::init`")]
pub(crate) unsafe extern "C" fn ExInitializeResourceLite(resource: *mut ERESOURCE) -> NTSTATUS {
    // SAFETY: per the contract.
    init(unsafe { &mut *resource.cast::<MaybeUninit<ERESOURCE>>() })
}

/// [`ExReinitializeResourceLite`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exreinitializeresourcelite):
/// back to a resource nobody owns, keeping its owner table.
///
/// # Safety
/// `resource` points to an initialised `ERESOURCE` that no thread owns
/// or waits for.
pub(crate) unsafe extern "C" fn ExReinitializeResourceLite(resource: *mut ERESOURCE) -> NTSTATUS {
    // SAFETY: per the contract.
    let mut lock = unsafe { Locked::take(resource) };
    let mut state = lock.read();
    state.reinitialize(lock.owners());
    lock.write(&state);
    STATUS_SUCCESS
}

/// Delete `resource`, freeing any kernel-allocated owner table.
///
/// # Safety
/// `resource` points to an initialized `ERESOURCE` with no active owners or waiters.
pub(crate) unsafe fn delete(resource: *mut ERESOURCE) -> NTSTATUS {
    let table = {
        // SAFETY: caller guarantees `resource` is an initialized `ERESOURCE` with no owners/waiters.
        let _lock = unsafe { Locked::take(resource) };
        let slot = resource
            .wrapping_byte_add(core::mem::offset_of!(ERESOURCE, OwnerTable))
            .cast::<*mut OWNER_ENTRY>();
        // SAFETY: `_lock` holds `resource`'s spin lock exclusively.
        unsafe { slot.replace(core::ptr::null_mut()) }
    };
    // SAFETY: `table` is null or the kernel-allocated `OwnerTable` just detached from `resource`.
    drop(unsafe { pool::PoolBlock::adopt(table.cast()) });
    STATUS_SUCCESS
}

/// [`ExDeleteResourceLite`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exdeleteresourcelite):
/// free what the kernel allocated for the resource.
///
/// # Safety
/// `resource` points to an initialised `ERESOURCE` that no thread owns,
/// waits for or will use again.
#[deprecated(note = "NT export shim; interior code must call `executive::resource::delete`")]
pub(crate) unsafe extern "C" fn ExDeleteResourceLite(resource: *mut ERESOURCE) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { delete(resource) }
}

/// [`ExAcquireResourceExclusiveLite`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquireresourceexclusivelite).
///
/// # Safety
/// `resource` points to an initialised `ERESOURCE` that stays valid
/// until this returns; with `wait` the caller is below `DISPATCH_LEVEL`.
pub(crate) unsafe extern "C" fn ExAcquireResourceExclusiveLite(
    resource: *mut ERESOURCE,
    wait: u8,
) -> u8 {
    // SAFETY: per the contract.
    u8::from(unsafe { acquire(resource, wait != 0, None) })
}

/// [`ExAcquireResourceSharedLite`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquireresourcesharedlite).
///
/// # Safety
/// As `ExAcquireResourceExclusiveLite`.
pub(crate) unsafe extern "C" fn ExAcquireResourceSharedLite(
    resource: *mut ERESOURCE,
    wait: u8,
) -> u8 {
    // SAFETY: per the contract.
    u8::from(unsafe { acquire(resource, wait != 0, Some(Shared::Plain)) })
}

/// [`ExEnterCriticalRegionAndAcquireResourceExclusive`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exentercriticalregionandacquireresourceexclusive):
/// enter a critical region, acquire `resource` exclusively (waiting), and
/// return the calling thread's Win32 thread pointer (`KTHREAD.Win32Thread`).
///
/// # Safety
/// As `ExAcquireResourceExclusiveLite`.
pub(crate) unsafe extern "C" fn ExEnterCriticalRegionAndAcquireResourceExclusive(
    resource: *mut ERESOURCE,
) -> *mut core::ffi::c_void {
    crate::kcore::mutex::enter_critical_region();
    // SAFETY: per the contract.
    unsafe { acquire(resource, true, None) };
    crate::process::process::current_win32_thread()
}

/// [`ExEnterCriticalRegionAndAcquireResourceShared`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exentercriticalregionandacquireresourceshared):
/// enter a critical region, acquire `resource` shared (waiting), and return
/// the calling thread's Win32 thread pointer (`KTHREAD.Win32Thread`).
///
/// # Safety
/// As `ExAcquireResourceExclusiveLite`.
pub(crate) unsafe extern "C" fn ExEnterCriticalRegionAndAcquireResourceShared(
    resource: *mut ERESOURCE,
) -> *mut core::ffi::c_void {
    crate::kcore::mutex::enter_critical_region();
    // SAFETY: per the contract.
    unsafe { acquire(resource, true, Some(Shared::Plain)) };
    crate::process::process::current_win32_thread()
}

/// `ExEnterPriorityRegionAndAcquireResourceShared`: enter a priority/critical
/// region, acquire `resource` shared (waiting), and return `KTHREAD.Win32Thread`.
///
/// # Safety
/// As `ExAcquireResourceExclusiveLite`.
pub(crate) unsafe extern "C" fn ExEnterPriorityRegionAndAcquireResourceShared(
    resource: *mut ERESOURCE,
) -> *mut core::ffi::c_void {
    crate::kcore::mutex::enter_critical_region();
    // SAFETY: per the contract.
    unsafe { acquire(resource, true, Some(Shared::Plain)) };
    crate::process::process::current_win32_thread()
}

/// [`ExReleaseResourceAndLeaveCriticalRegion`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exreleaseresourceandleavecriticalregion):
/// release `resource` and leave the critical region entered with it.
///
/// # Safety
/// `resource` points to an initialised `ERESOURCE` owned by the caller.
pub(crate) unsafe extern "C" fn ExReleaseResourceAndLeaveCriticalRegion(resource: *mut ERESOURCE) {
    // SAFETY: per the contract.
    drop(unsafe { ResourceGuard::from_raw_for_thread(resource, thread::current_id()) });
    crate::kcore::mutex::leave_critical_region();
}

/// [`ExAcquireSharedStarveExclusive`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquiresharedstarveexclusive).
///
/// # Safety
/// As `ExAcquireResourceExclusiveLite`.
pub(crate) unsafe extern "C" fn ExAcquireSharedStarveExclusive(
    resource: *mut ERESOURCE,
    wait: u8,
) -> u8 {
    // SAFETY: per the contract.
    u8::from(unsafe { acquire(resource, wait != 0, Some(Shared::StarveExclusive)) })
}

/// [`ExAcquireSharedWaitForExclusive`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquiresharedwaitforexclusive).
///
/// # Safety
/// As `ExAcquireResourceExclusiveLite`.
pub(crate) unsafe extern "C" fn ExAcquireSharedWaitForExclusive(
    resource: *mut ERESOURCE,
    wait: u8,
) -> u8 {
    // SAFETY: per the contract.
    u8::from(unsafe { acquire(resource, wait != 0, Some(Shared::WaitForExclusive)) })
}

/// [`ExReleaseResourceForThreadLite`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exreleaseresourceforthreadlite):
/// give up one acquisition by `thread`, which is what
/// `ExGetCurrentResourceThread` returned to the thread that acquired.
///
/// # Safety
/// `resource` points to an initialised `ERESOURCE`.
#[deprecated(note = "NT export shim; interior code must use `ResourceGuard`")]
pub(crate) unsafe extern "C" fn ExReleaseResourceForThreadLite(
    resource: *mut ERESOURCE,
    thread: usize,
) {
    // SAFETY: per the contract.
    drop(unsafe { ResourceGuard::from_raw_for_thread(resource, thread) });
}

/// Transfer the calling thread's ownership of `resource` to `owner`.
///
/// # Safety
/// `resource` points to an initialized non-fast `ERESOURCE` owned by the caller.
unsafe fn set_owner_pointer(resource: *mut ERESOURCE, owner: usize) {
    let me = thread::current_id();
    // SAFETY: caller guarantees `resource` is an initialized `ERESOURCE` owned by this thread.
    let mut lock = unsafe { Locked::take(resource) };
    // SAFETY: `lock` holds `resource`'s spin lock.
    if unsafe { (*resource).Flag } & 1 != 0 {
        drop(lock);
        crate::debug::bugcheck(format_args!(
            "0x000001C6 FAST_ERESOURCE_PRECONDITION_VIOLATION: (parameter 1 0xe) resource {resource:p}"
        ));
    }
    let mut state = lock.read();
    if state.set_owner(lock.owners(), me, owner).is_err() {
        not_owned(resource.addr(), me);
    }
    lock.write(&state);
}

/// [`ExSetResourceOwnerPointer`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exsetresourceownerpointer):
/// the calling thread's ownership passes to `owner`, which another
/// thread later names to `ExReleaseResourceForThreadLite`. A resource
/// not owned by the caller is `RESOURCE_NOT_OWNED`; one with the "fast"
/// flag (bit 0 of `Flag`) is Windows' bugcheck 0x1C6.
///
/// # Safety
/// `resource` points to an initialised `ERESOURCE`.
#[deprecated(
    note = "NT export shim; interior code must call `executive::resource::set_owner_pointer`"
)]
pub(crate) unsafe extern "C" fn ExSetResourceOwnerPointer(resource: *mut ERESOURCE, owner: usize) {
    // SAFETY: per the contract.
    unsafe { set_owner_pointer(resource, owner) };
}

/// [`ExSetResourceOwnerPointerEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exsetresourceownerpointerex):
/// transfer the calling thread's ownership of `resource` to `owner`.
///
/// # Safety
/// `resource` points to an initialised `ERESOURCE`.
pub(crate) unsafe extern "C" fn ExSetResourceOwnerPointerEx(
    resource: *mut ERESOURCE,
    owner: usize,
    _flags: u32,
) {
    // SAFETY: per the contract.
    unsafe { set_owner_pointer(resource, owner) };
}

/// [`ExReleaseResourceLite`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exreleaseresourcelite).
///
/// # Safety
/// `resource` points to an initialised `ERESOURCE`.
pub(crate) unsafe extern "C" fn ExReleaseResourceLite(resource: *mut ERESOURCE) {
    // SAFETY: per the contract.
    drop(unsafe { ResourceGuard::from_raw_for_thread(resource, thread::current_id()) });
}

/// [`ExConvertExclusiveToSharedLite`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exconvertexclusivetosharedlite):
/// the caller's exclusive access becomes shared, and the threads
/// waiting for shared access join it.
///
/// # Safety
/// `resource` points to an initialised `ERESOURCE`.
pub(crate) unsafe extern "C" fn ExConvertExclusiveToSharedLite(resource: *mut ERESOURCE) {
    let me = thread::current_id();
    let waiters = {
        // SAFETY: caller guarantees `resource` is an initialized `ERESOURCE`.
        let mut lock = unsafe { Locked::take(resource) };
        let mut state = lock.read();
        let Ok(then) = state.convert_exclusive_to_shared(me) else {
            not_owned(resource.addr(), me);
        };
        let waiters = lock.grant(&mut state, then);
        lock.write(&state);
        waiters
    };
    // SAFETY: `waiters` came from `grant` and `lock` has been dropped.
    unsafe { wake(waiters) };
}

/// [`ExIsResourceAcquiredExclusiveLite`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exisresourceacquiredexclusivelite).
///
/// # Safety
/// `resource` points to an initialised `ERESOURCE`.
pub(crate) unsafe extern "C" fn ExIsResourceAcquiredExclusiveLite(resource: *mut ERESOURCE) -> u8 {
    // SAFETY: per the contract.
    let lock = unsafe { Locked::take(resource) };
    u8::from(lock.read().is_acquired_exclusive(thread::current_id()))
}

/// Return how many times the current thread holds `resource` (shared or exclusive).
///
/// # Safety
/// `resource` points to an initialized `ERESOURCE`.
pub(crate) unsafe fn is_acquired_shared(resource: *mut ERESOURCE) -> u32 {
    // SAFETY: caller guarantees `resource` is an initialized `ERESOURCE`.
    let mut lock = unsafe { Locked::take(resource) };
    lock.read()
        .is_acquired_shared(lock.owners(), thread::current_id())
}

/// [`ExIsResourceAcquiredSharedLite`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exisresourceacquiredsharedlite):
/// how many times the caller has acquired the resource, either way.
///
/// # Safety
/// `resource` points to an initialised `ERESOURCE`.
pub(crate) unsafe extern "C" fn ExIsResourceAcquiredSharedLite(resource: *mut ERESOURCE) -> u32 {
    // SAFETY: per the contract.
    unsafe { is_acquired_shared(resource) }
}

/// [`ExGetExclusiveWaiterCount`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exgetexclusivewaitercount).
///
/// # Safety
/// `resource` points to an initialised `ERESOURCE`.
pub(crate) unsafe extern "C" fn ExGetExclusiveWaiterCount(resource: *mut ERESOURCE) -> u32 {
    // SAFETY: caller guarantees `resource` is an initialized `ERESOURCE`.
    let _lock = unsafe { Locked::take(resource) };
    // SAFETY: `_lock` holds `resource`'s spin lock.
    unsafe { (*resource).NumberOfExclusiveWaiters }
}

/// [`ExGetSharedWaiterCount`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exgetsharedwaitercount).
///
/// # Safety
/// `resource` points to an initialised `ERESOURCE`.
pub(crate) unsafe extern "C" fn ExGetSharedWaiterCount(resource: *mut ERESOURCE) -> u32 {
    // SAFETY: caller guarantees `resource` is an initialized `ERESOURCE`.
    let _lock = unsafe { Locked::take(resource) };
    // SAFETY: `_lock` holds `resource`'s spin lock.
    unsafe { (*resource).NumberOfSharedWaiters }
}

/// `ExInitializeFastResource`: initialize an `ERESOURCE` as a fast executive
/// resource (`Flag |= 1`).
///
/// # Safety
/// `resource` points to uninitialized or deleted `ERESOURCE` storage.
pub(crate) unsafe extern "C" fn ExInitializeFastResource(resource: *mut ERESOURCE) -> NTSTATUS {
    // SAFETY: per the contract.
    let st = init(unsafe { &mut *resource.cast::<MaybeUninit<ERESOURCE>>() });
    if st == STATUS_SUCCESS {
        // SAFETY: `resource` was just initialized above and is exclusively owned.
        unsafe { (*resource).Flag |= 1 };
    }
    st
}

/// `ExInitializeFastOwnerEntry`: initialize a 72-byte `_FAST_OWNER_ENTRY`.
///
/// # Safety
/// `owner_entry` points to 72 writable bytes.
pub(crate) unsafe extern "C" fn ExInitializeFastOwnerEntry(owner_entry: *mut u8) {
    if !owner_entry.is_null() {
        // SAFETY: per the contract (`sizeof(_FAST_OWNER_ENTRY) == 72`).
        unsafe { core::ptr::write_bytes(owner_entry, 0, 72) };
    }
}

/// `ExAcquireFastResourceExclusive`: acquire a fast executive resource exclusively.
///
/// # Safety
/// `resource` points to an initialized fast `ERESOURCE`; `owner_entry` points
/// to a caller-supplied `_FAST_OWNER_ENTRY`.
pub(crate) unsafe extern "C" fn ExAcquireFastResourceExclusive(
    resource: *mut ERESOURCE,
    _owner_entry: *mut u8,
    wait: u8,
) -> u8 {
    // SAFETY: per the contract.
    u8::from(unsafe { acquire(resource, wait != 0, None) })
}

/// `ExAcquireFastResourceShared`: acquire a fast executive resource shared.
///
/// # Safety
/// `resource` points to an initialized fast `ERESOURCE`; `owner_entry` points
/// to a caller-supplied `_FAST_OWNER_ENTRY`.
pub(crate) unsafe extern "C" fn ExAcquireFastResourceShared(
    resource: *mut ERESOURCE,
    _owner_entry: *mut u8,
    wait: u8,
) -> u8 {
    // SAFETY: per the contract.
    u8::from(unsafe { acquire(resource, wait != 0, Some(Shared::Plain)) })
}

/// `ExReleaseFastResource`: release a fast executive resource.
///
/// # Safety
/// `resource` points to an initialized fast `ERESOURCE` held by the caller.
pub(crate) unsafe extern "C" fn ExReleaseFastResource(
    resource: *mut ERESOURCE,
    _owner_entry: *mut u8,
) {
    // SAFETY: per the contract.
    drop(unsafe { ResourceGuard::from_raw_for_thread(resource, thread::current_id()) });
}

// ---- tests --------------------------------------------------------------

#[cfg(feature = "selftest")]
#[allow(deprecated)]
mod embedded_tests {
    use super::*;

    use super::super::stress;
    use crate::kcore::mutex::{enter_critical_region, leave_critical_region};
    use crate::test::Slot;
    use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
    use nk_executive::resource::RESOURCE_OWNED_EXCLUSIVE;

    /// The resource under test, as a driver would keep it.
    static RESOURCE: Slot<ERESOURCE> = Slot::new();
    /// Set to let the helper threads let go and end.
    static GO: Slot<KEVENT> = Slot::new();
    /// How many helpers own the resource.
    static INSIDE: AtomicU32 = AtomicU32::new(0);
    /// What a helper was told when it asked without waiting, twice.
    static TRIED: [AtomicU32; 2] = [AtomicU32::new(0), AtomicU32::new(0)];
    /// Helpers that found themselves let in without being owners.
    static WRONG: AtomicU32 = AtomicU32::new(0);

    fn res() -> *mut ERESOURCE {
        RESOURCE.ptr()
    }

    // The exports, on the test's resource. Each is safe to call here: the
    // resource is static and `fresh` initialised it.

    fn exclusive(wait: bool) -> bool {
        // SAFETY: see above.
        unsafe { ExAcquireResourceExclusiveLite(res(), u8::from(wait)) != 0 }
    }

    fn shared(wait: bool) -> bool {
        // SAFETY: see above.
        unsafe { ExAcquireResourceSharedLite(res(), u8::from(wait)) != 0 }
    }

    fn starving(wait: bool) -> bool {
        // SAFETY: see above.
        unsafe { ExAcquireSharedStarveExclusive(res(), u8::from(wait)) != 0 }
    }

    fn yielding(wait: bool) -> bool {
        // SAFETY: see above.
        unsafe { ExAcquireSharedWaitForExclusive(res(), u8::from(wait)) != 0 }
    }

    fn try_exclusive() -> bool {
        exclusive(false)
    }

    fn let_go() {
        // SAFETY: see above; the caller owns the resource.
        unsafe { ExReleaseResourceLite(res()) }
    }

    /// Whether the caller owns it exclusively, how often it has acquired
    /// it, and the "owned exclusively" flag.
    fn held() -> (bool, u32, u16) {
        // SAFETY: `RESOURCE` is a static initialized `ERESOURCE`.
        let excl = unsafe { ExIsResourceAcquiredExclusiveLite(res()) } != 0;
        // SAFETY: `RESOURCE` is a static initialized `ERESOURCE`.
        let shared_cnt = unsafe { ExIsResourceAcquiredSharedLite(res()) };
        // SAFETY: `RESOURCE` is a static initialized `ERESOURCE`.
        let flag = unsafe { (*res()).Flag } & RESOURCE_OWNED_EXCLUSIVE;
        (excl, shared_cnt, flag)
    }

    /// How many threads wait for it exclusively, and shared.
    fn waiters() -> (u32, u32) {
        // SAFETY: `RESOURCE` is a static initialized `ERESOURCE`.
        let excl = unsafe { ExGetExclusiveWaiterCount(res()) };
        // SAFETY: `RESOURCE` is a static initialized `ERESOURCE`.
        let shared_cnt = unsafe { ExGetSharedWaiterCount(res()) };
        (excl, shared_cnt)
    }

    /// A new resource, and nothing left over from the test before.
    fn fresh() -> NTSTATUS {
        INSIDE.store(0, Ordering::Release);
        WRONG.store(0, Ordering::Release);
        for tried in &TRIED {
            tried.store(u32::MAX, Ordering::Release);
        }
        // SAFETY: `RESOURCE` is static test storage not accessed concurrently during setup.
        unsafe { res().cast::<u8>().write_bytes(0xEE, size_of::<ERESOURCE>()) };
        // SAFETY: `GO` is static test storage not waited on during setup.
        unsafe { wait::init_event_raw(GO.ptr(), crate::kcore::EventKind::Notification, false) };
        // SAFETY: `RESOURCE` is writable static storage exclusively owned during setup.
        unsafe { ExInitializeResourceLite(res()) }
    }

    /// Free what the resource holds; the pool must be as it was `before`.
    fn delete(before: nk_memory::heap::Usage) -> Result<(), &'static str> {
        // SAFETY: the static resource, which no thread uses any more.
        if unsafe { ExDeleteResourceLite(res()) } != STATUS_SUCCESS {
            return Err("deleting a resource failed");
        }
        if pool::usage_excluding_workers() != before {
            return Err("a deleted resource left memory behind");
        }
        Ok(())
    }

    const WANTS_SHARED: usize = 0;
    const WANTS_EXCLUSIVE: usize = 1;
    const NEWCOMER: usize = 2;

    /// Own the resource until told to go, then give it up, checking on the
    /// way that the kernel agrees the thread owns it.
    fn stay(owned: bool, release_by_name: bool) {
        if !owned {
            WRONG.fetch_add(1, Ordering::AcqRel);
        }
        INSIDE.fetch_add(1, Ordering::AcqRel);
        // SAFETY: the static event, initialised by `fresh`.
        unsafe { wait::wait(Some(GO.ptr().cast()), None) };
        INSIDE.fetch_sub(1, Ordering::AcqRel);
        if release_by_name {
            // SAFETY: the static resource, owned by this thread, named as
            // `ExGetCurrentResourceThread` names it.
            unsafe { ExReleaseResourceForThreadLite(res(), thread::current_id()) };
        } else {
            let_go();
        }
    }

    fn helper(mode: usize) {
        enter_critical_region();
        match mode {
            WANTS_SHARED => {
                for (tried, got) in TRIED.iter().zip([exclusive(false), shared(false)]) {
                    if got {
                        let_go();
                    }
                    tried.store(u32::from(got), Ordering::Release);
                }
                shared(true);
                stay(held() == (false, 1, 0), false);
            }
            WANTS_EXCLUSIVE => {
                exclusive(true);
                stay(held() == (true, 1, RESOURCE_OWNED_EXCLUSIVE), true);
            }
            _ => {
                for (tried, got) in TRIED.iter().zip([shared(false), starving(false)]) {
                    if got {
                        let_go();
                    }
                    tried.store(u32::from(got), Ordering::Release);
                }
            }
        }
        leave_critical_region();
    }

    fn start(mode: usize) -> Result<(), &'static str> {
        thread::create(helper, mode, thread::NORMAL_PRIORITY, thread::ANYWHERE).map(|_| ())
    }

    fn inside() -> u32 {
        INSIDE.load(Ordering::Acquire)
    }

    fn tried() -> (u32, u32) {
        (
            TRIED[0].load(Ordering::Acquire),
            TRIED[1].load(Ordering::Acquire),
        )
    }

    /// Let the helpers go and wait for them to end.
    fn finish(threads_before: u32) -> Result<(), &'static str> {
        // SAFETY: the static event.
        unsafe { wait::set_event_raw(GO.ptr(), 0) };
        stress::ended(threads_before);
        if held() != (false, 0, 0) || waiters() != (0, 0) {
            return Err("the resource was not left free");
        }
        Ok(())
    }

    /// One thread acquires every way, again and again, and gives up as
    /// often: exclusive access is recursive and takes shared requests as
    /// more of the same; shared access is recursive and does not become
    /// exclusive. Returns the acquisitions made.
    pub(crate) fn recursion_test() -> Result<u32, &'static str> {
        let before = pool::usage_excluding_workers();
        if fresh() != STATUS_SUCCESS || held() != (false, 0, 0) || waiters() != (0, 0) {
            return Err("a new resource is not free");
        }
        let mut acquired = 0;
        enter_critical_region();
        let result = (|| {
            let flag = RESOURCE_OWNED_EXCLUSIVE;
            let ways: [fn() -> bool; 5] = [
                || exclusive(true),
                || exclusive(true),
                || shared(true),
                || exclusive(false),
                try_exclusive,
            ];
            for (count, way) in (1..).zip(ways) {
                if !way() || held() != (true, count, flag) {
                    return Err("its exclusive owner did not get the resource once more");
                }
                acquired += 1;
            }
            for left in (0..5).rev() {
                let_go();
                if held() != (left > 0, left, if left > 0 { flag } else { 0 }) {
                    return Err("released as often as acquired, exclusive access is not gone");
                }
            }

            if !shared(true) || held() != (false, 1, 0) || !shared(false) || held() != (false, 2, 0)
            {
                return Err("shared access was not had, twice");
            }
            if exclusive(false) || try_exclusive() {
                return Err("a shared owner got exclusive access without waiting");
            }
            if !starving(true)
                || held() != (false, 3, 0)
                || !yielding(true)
                || held() != (false, 4, 0)
            {
                return Err("with nobody waiting, the other shared routines did not acquire");
            }
            acquired += 4;
            for left in (0..4).rev() {
                let_go();
                if held() != (false, left, 0) {
                    return Err("released as often as acquired, shared access is not gone");
                }
            }

            exclusive(true);
            // SAFETY: the static resource, owned exclusively by this thread.
            unsafe { ExConvertExclusiveToSharedLite(res()) };
            if held() != (false, 1, 0) {
                return Err("exclusive access was not converted to shared");
            }
            let_go();
            for take in [exclusive, shared] {
                take(true);
                // SAFETY: the static resource, owned by this thread.
                unsafe { ExReleaseResourceForThreadLite(res(), thread::current_id()) };
                if held() != (false, 0, 0) {
                    return Err("a release that names the thread did not release");
                }
            }
            acquired += 3;
            Ok(())
        })();
        leave_critical_region();
        result?;
        // SAFETY: the static resource, which nobody owns.
        if unsafe { ExReinitializeResourceLite(res()) } != STATUS_SUCCESS || held() != (false, 0, 0)
        {
            return Err("a reinitialised resource is not as new");
        }
        delete(before)?;
        Ok(acquired)
    }

    /// A thread waits for shared access behind an exclusive owner, is
    /// counted, and owns the resource when the owner lets go.
    pub(crate) fn hand_over_test() -> Result<(), &'static str> {
        let pool_before = pool::usage_excluding_workers();
        fresh();
        let before = thread::count();
        enter_critical_region();
        exclusive(true);
        let result = start(WANTS_SHARED).and_then(|()| {
            if !stress::until(stress::PROMPT_MS, || waiters() == (0, 1)) {
                return Err("a thread refused shared access is not counted as a shared waiter");
            }
            if tried() != (0, 0) || inside() != 0 {
                return Err("a thread got a resource owned exclusively by another");
            }
            Ok(())
        });
        let_go();
        let result = result.and_then(|()| {
            if !stress::until(stress::PROMPT_MS, || inside() == 1) {
                return Err("the shared waiter was never let in after the owner let go");
            }
            if WRONG.load(Ordering::Acquire) != 0 {
                return Err("the waiter was woken without being made an owner");
            }
            if waiters() != (0, 0) || held() != (false, 0, 0) {
                return Err(
                    "after the hand-over somebody still waits, or the old owner still owns",
                );
            }
            if !shared(false) || held() != (false, 1, 0) {
                return Err("a second thread could not share the resource without waiting");
            }
            let got_exclusive = exclusive(false);
            let_go();
            if got_exclusive {
                return Err("exclusive access was had to a resource another thread shares");
            }
            Ok(())
        });
        leave_critical_region();
        result?;
        finish(before)?;
        delete(pool_before)
    }

    /// A thread waits for exclusive access behind a shared owner. The owner
    /// still gets the resource again; a newcomer does not, unless it asks
    /// to starve the waiter; and the waiter owns the resource when the
    /// owner has let go as often as it acquired.
    pub(crate) fn starve_test() -> Result<(), &'static str> {
        let pool_before = pool::usage_excluding_workers();
        fresh();
        let before = thread::count();
        enter_critical_region();
        shared(true);
        let mut owed = 1;
        let result = start(WANTS_EXCLUSIVE).and_then(|()| {
            if !stress::until(stress::PROMPT_MS, || waiters() == (1, 0)) {
                return Err(
                    "a thread refused exclusive access is not counted as an exclusive waiter",
                );
            }
            if inside() != 0 {
                return Err("a thread got exclusive access to a shared resource");
            }
            if !shared(false) {
                return Err("a shared owner did not get the resource again past a waiter");
            }
            owed += 1;
            if held() != (false, 2, 0) {
                return Err("the owner's second acquisition was not counted");
            }
            if yielding(false) {
                owed += 1;
                return Err("the routine that yields to exclusive waiters did not yield");
            }
            start(NEWCOMER)?;
            stress::ended(before + 1);
            if tried() != (0, 1) {
                return Err("a newcomer got in past the waiter, or could not by starving it");
            }
            Ok(())
        });
        for left in (0..owed).rev() {
            let_go();
            if left == 1 && result.is_ok() && held() != (false, 1, 0) {
                leave_critical_region();
                return Err("one release of two gave up the resource");
            }
        }
        leave_critical_region();
        result?;
        if !stress::until(stress::PROMPT_MS, || inside() == 1) {
            return Err("the exclusive waiter was never let in after the owner let go");
        }
        if WRONG.load(Ordering::Acquire) != 0 {
            return Err("the waiter was woken without being made the owner");
        }
        if waiters() != (0, 0) {
            return Err("after the hand-over somebody is still counted as waiting");
        }
        enter_critical_region();
        let got = shared(false);
        if got {
            let_go();
        }
        leave_critical_region();
        if got {
            return Err("a resource owned exclusively was shared without waiting");
        }
        finish(before)?;
        delete(pool_before)
    }

    const SHARERS: u32 = 12;

    fn sharer(_: usize) {
        enter_critical_region();
        shared(true);
        stay(held() == (false, 1, 0), false);
        leave_critical_region();
    }

    /// More threads share the resource than its first owner table has room
    /// for: the table grows, every owner is still an owner afterwards, and
    /// deleting the resource frees the table. Returns the table's entries.
    pub(crate) fn table_test() -> Result<u32, &'static str> {
        let pool_before = pool::usage_excluding_workers();
        fresh();
        let before = thread::count();
        for _ in 0..SHARERS {
            thread::create(sharer, 0, thread::NORMAL_PRIORITY, thread::ANYWHERE)?;
        }
        if !stress::until(stress::PROMPT_MS, || inside() == SHARERS) {
            return Err("the threads were not all let in to share the resource");
        }
        let (active, size) = {
            // SAFETY: `RESOURCE` is a static initialized `ERESOURCE`.
            let lock = unsafe { Locked::take(res()) };
            // SAFETY: `lock` holds `RESOURCE`'s spin lock.
            let active = unsafe { (*res()).ActiveEntries };
            (active, lock.table_size())
        };
        if active != SHARERS || size < SHARERS {
            return Err("the owners are not all counted, or the table has no room for them");
        }
        finish(before)?;
        if WRONG.load(Ordering::Acquire) != 0 {
            return Err("an owner was lost when the table grew");
        }
        delete(pool_before)?;
        Ok(size)
    }

    const THREADS: usize = 4;
    const ROUNDS: u64 = 2000;
    static WRITERS: AtomicU32 = AtomicU32::new(0);
    static READERS: AtomicU32 = AtomicU32::new(0);
    static CLASHES: AtomicU32 = AtomicU32::new(0);
    /// Written only under exclusive access, by read, dawdle, write.
    static VALUE: AtomicU64 = AtomicU64::new(0);
    static WRITES: AtomicU64 = AtomicU64::new(0);

    fn write_inside(round: u64) {
        if WRITERS.fetch_add(1, Ordering::AcqRel) != 0 || READERS.load(Ordering::Acquire) != 0 {
            CLASHES.fetch_add(1, Ordering::Relaxed);
        }
        let seen = VALUE.load(Ordering::Relaxed);
        if round % 64 == 0 {
            thread::yield_now();
        }
        VALUE.store(seen + 1, Ordering::Relaxed);
        WRITES.fetch_add(1, Ordering::Relaxed);
        WRITERS.fetch_sub(1, Ordering::AcqRel);
    }

    fn read_inside(round: u64) {
        READERS.fetch_add(1, Ordering::AcqRel);
        let seen = VALUE.load(Ordering::Relaxed);
        if round % 64 == 2 {
            thread::yield_now();
        }
        if WRITERS.load(Ordering::Acquire) != 0 || VALUE.load(Ordering::Relaxed) != seen {
            CLASHES.fetch_add(1, Ordering::Relaxed);
        }
        READERS.fetch_sub(1, Ordering::AcqRel);
    }

    fn contender(index: usize) {
        for round in 0..ROUNDS {
            enter_critical_region();
            match (round + index as u64) % 5 {
                0 => {
                    // Exclusive, taken twice over, then turned shared.
                    exclusive(true);
                    shared(true);
                    write_inside(round);
                    let_go();
                    // SAFETY: the static resource, owned exclusively here.
                    unsafe { ExConvertExclusiveToSharedLite(res()) };
                    read_inside(round);
                    let_go();
                }
                1 => {
                    if try_exclusive() {
                        write_inside(round);
                        let_go();
                    }
                }
                2 => {
                    shared(true);
                    shared(true);
                    read_inside(round);
                    let_go();
                    let_go();
                }
                3 => {
                    starving(true);
                    read_inside(round);
                    let_go();
                }
                _ => {
                    yielding(true);
                    read_inside(round);
                    // SAFETY: the static resource, owned by this thread.
                    unsafe { ExReleaseResourceForThreadLite(res(), thread::current_id()) };
                }
            }
            leave_critical_region();
        }
    }

    /// Threads acquire the resource every way at once: a writer is alone
    /// inside, readers see no write, nobody is left asleep, and nobody is
    /// left an owner. Returns the writes.
    pub(crate) fn contention_test() -> Result<u64, &'static str> {
        let pool_before = pool::usage_excluding_workers();
        fresh();
        for counter in [&WRITERS, &READERS, &CLASHES] {
            counter.store(0, Ordering::Release);
        }
        VALUE.store(0, Ordering::Release);
        WRITES.store(0, Ordering::Release);
        stress::run(THREADS, contender)?;
        let writes = WRITES.load(Ordering::Acquire);
        if CLASHES.load(Ordering::Acquire) != 0 || VALUE.load(Ordering::Acquire) != writes {
            return Err("a writer was not alone inside the resource");
        }
        // SAFETY: the static resource; all contender threads have joined.
        let active = unsafe { (*res()).ActiveEntries };
        if active != 0 || held() != (false, 0, 0) || waiters() != (0, 0) {
            return Err("the resource was not left free");
        }
        delete(pool_before)?;
        Ok(writes)
    }
}
#[cfg(feature = "selftest")]
pub(crate) use embedded_tests::*;
