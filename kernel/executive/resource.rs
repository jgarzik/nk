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
        // SAFETY: caller guarantees `resource` is an initialized `ERESOURCE`.
        let _guard = unsafe { kspin::KSpinLockGuard::acquire(&raw mut (*resource).SpinLock) };
        Self { resource, _guard }
    }

    /// The resource's state as the logic sees it.
    fn read(&self) -> Resource {
        let resource = self.resource;
        // SAFETY: `self` holds `resource`'s spin lock and `resource` is live.
        unsafe {
            Resource {
                flag: (&raw const (*resource).Flag).read(),
                owner: (&raw const (*resource).OwnerEntry)
                    .cast::<OwnerEntry>()
                    .read(),
                active_entries: (&raw const (*resource).ActiveEntries).read(),
                contention_count: (&raw const (*resource).ContentionCount).read(),
                shared_waiters: (&raw const (*resource).NumberOfSharedWaiters).read(),
                exclusive_waiters: (&raw const (*resource).NumberOfExclusiveWaiters).read(),
            }
        }
    }

    /// Store the state the logic left.
    fn write(&mut self, state: &Resource) {
        let resource = self.resource;
        // SAFETY: `self` holds `resource`'s spin lock exclusively and `resource` is live.
        unsafe {
            (&raw mut (*resource).Flag).write(state.flag);
            (&raw mut (*resource).OwnerEntry)
                .cast::<OwnerEntry>()
                .write(state.owner);
            (&raw mut (*resource).ActiveEntries).write(state.active_entries);
            (&raw mut (*resource).ActiveCount).write(i16::from(state.active_entries != 0));
            (&raw mut (*resource).ContentionCount).write(state.contention_count);
            (&raw mut (*resource).NumberOfSharedWaiters).write(state.shared_waiters);
            (&raw mut (*resource).NumberOfExclusiveWaiters).write(state.exclusive_waiters);
        }
    }

    /// How many entries the owner table has, its first included; zero with
    /// no table.
    fn table_size(&self) -> u32 {
        let resource = self.resource;
        // SAFETY: `self` holds `resource`'s spin lock; a table's first entry holds its size.
        unsafe {
            let table = (&raw const (*resource).OwnerTable).read();
            if table.is_null() {
                0
            } else {
                (&raw const (*table).Bits).read()
            }
        }
    }

    /// The owners in the table.
    fn owners(&mut self) -> &mut [OwnerEntry] {
        let size = self.table_size();
        if size == 0 {
            return &mut [];
        }
        // SAFETY: `self` holds `resource`'s spin lock; the table is a pool block
        // of the kernel's own, written only under this spin lock.
        unsafe {
            #[expect(
                clippy::disallowed_methods,
                reason = "NK-owned pool-allocated ERESOURCE OwnerTable accessed under resource spinlock"
            )]
            core::slice::from_raw_parts_mut(
                (&raw const (*self.resource).OwnerTable)
                    .read()
                    .add(1)
                    .cast::<OwnerEntry>(),
                size as usize - 1,
            )
        }
    }

    /// The waiters of one kind: the field of the resource that points to
    /// the oldest.
    fn queue(&mut self, exclusive: bool) -> *mut *mut Waiter {
        let resource = self.resource;
        // SAFETY: `self` holds `resource`'s spin lock and `resource` is live.
        unsafe {
            if exclusive {
                (&raw mut (*resource).ExclusiveWaiters).cast()
            } else {
                (&raw mut (*resource).SharedWaiters).cast()
            }
        }
    }

    /// Let in the waiters a release or a conversion made room for. Returns
    /// them, linked through `next`, to be woken once the spin lock is dropped.
    fn grant(&mut self, state: &mut Resource, then: Release) -> *mut Waiter {
        // SAFETY: `self` holds `resource`'s spin lock; queued waiters stay live until woken.
        unsafe {
            match then {
                Release::Done => core::ptr::null_mut(),
                Release::WakeExclusive => {
                    let oldest = self.queue(true);
                    let waiter = oldest.read();
                    oldest.write((*waiter).next);
                    (&raw mut (*waiter).next).write(core::ptr::null_mut());
                    state.grant_exclusive((*waiter).thread);
                    waiter
                }
                Release::WakeShared(_) => {
                    // Every shared waiter: the logic kept a slot for each.
                    let oldest = self.queue(false);
                    let waiters = oldest.read();
                    oldest.write(core::ptr::null_mut());
                    let mut waiter = waiters;
                    while !waiter.is_null() {
                        state.grant_shared(self.owners(), (*waiter).thread);
                        waiter = (*waiter).next;
                    }
                    waiters
                }
            }
        }
    }
}

/// RAII guard for a scoped [`ERESOURCE`] acquisition (`ExAcquireResource*Lite`
/// / `ExReleaseResourceLite`).
#[must_use = "dropping the guard immediately releases the resource"]
pub(crate) struct ResourceGuard {
    resource: *mut ERESOURCE,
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
                _not_send: core::marker::PhantomData,
            }
        })
    }
}

impl Drop for ResourceGuard {
    #[inline]
    fn drop(&mut self) {
        crate::kcore::thread::guard_leave();
        // SAFETY: acquired in `ResourceGuard::acquire`.
        unsafe { release_for_thread(self.resource, thread::current() as usize) };
    }
}

/// Grow `resource`'s owner table. Returns `false` immediately without sleeping
/// if pool is exhausted and `!may_wait`.
///
/// # Safety
/// `resource` points to an initialised `ERESOURCE`; when `may_wait` is true,
/// the caller is below `DISPATCH_LEVEL`.
unsafe fn grow(resource: *mut ERESOURCE, may_wait: bool) -> bool {
    // SAFETY: per the contract.
    unsafe {
        let seen = {
            let lock = Locked::take(resource);
            lock.table_size()
        };
        let size = if seen == 0 { FIRST_TABLE } else { seen * 2 };
        // Zeroed: every owner slot free.
        let fresh =
            pool::alloc_zeroed(size as usize * size_of::<OWNER_ENTRY>(), TAG).cast::<OWNER_ENTRY>();
        if fresh.is_null() {
            if !may_wait {
                return false;
            }
            wait::delay(-100_000);
            return true;
        }
        let stale = {
            let lock = Locked::take(resource);
            if lock.table_size() == seen {
                (&raw mut (*fresh).Bits).write(size);
                let old = (&raw const (*resource).OwnerTable).read();
                if !old.is_null() {
                    core::ptr::copy_nonoverlapping(old.add(1), fresh.add(1), seen as usize - 1);
                }
                (&raw mut (*resource).OwnerTable).write(fresh);
                old
            } else {
                fresh
            }
        };
        if !stale.is_null() {
            pool::free(stale.cast()).ok();
        }
        true
    }
}

/// Acquire the resource: exclusively, or shared in the way `how` says.
/// Returns whether the caller owns it; `false` only without `may_wait`.
///
/// # Safety
/// `resource` points to an initialised `ERESOURCE` that stays valid
/// until this returns.
pub(crate) unsafe fn acquire(
    resource: *mut ERESOURCE,
    may_wait: bool,
    how: Option<Shared>,
) -> bool {
    let me = thread::current() as usize;
    loop {
        let mut storage = MaybeUninit::<Waiter>::uninit();
        let waiter = storage.as_mut_ptr();
        // SAFETY: per the contract. `waiter` is this frame's storage,
        // written whole before it is linked, and the frame stays until
        // the wait has returned, which is after a releaser unlinked it.
        unsafe {
            let event = &raw mut (*waiter).event;
            let mut lock = Locked::take(resource);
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
                    if !grow(resource, may_wait) {
                        return false;
                    }
                }
                Acquire::Wait => {
                    wait::init_event_raw(event, crate::kcore::EventKind::Synchronization, false);
                    (&raw mut (*waiter).thread).write(me);
                    (&raw mut (*waiter).next).write(core::ptr::null_mut());
                    // Last in the queue: waiters are served in order of
                    // arrival.
                    let mut link = lock.queue(how.is_none());
                    while !(*link).is_null() {
                        link = &raw mut (**link).next;
                    }
                    link.write(waiter);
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
                    // thread an owner first.
                    wait::wait(Some(event.cast()), None);
                    return true;
                }
            }
        }
    }
}

/// Wake waiters that were let in.
///
/// # Safety
/// `waiters` came from `grant` and the resource's spin lock has been
/// dropped since.
unsafe fn wake(mut waiters: *mut Waiter) {
    while !waiters.is_null() {
        // SAFETY: a waiter taken off its queue sleeps, or is about to,
        // on its event, and its frame stays until the event is set: its
        // link is read first.
        unsafe {
            let next = (*waiters).next;
            wait::set_event_raw(&raw mut (*waiters).event, 0);
            waiters = next;
        }
    }
}

fn not_owned(resource: *mut ERESOURCE, thread: usize) -> ! {
    crate::debug::bugcheck(format_args!(
        "0x000000E3 RESOURCE_NOT_OWNED: the resource at {resource:p} is not owned by \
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
    // SAFETY: caller guarantees `resource` is an initialized `ERESOURCE` with no owners/waiters.
    unsafe {
        let table = {
            let _lock = Locked::take(resource);
            (&raw mut (*resource).OwnerTable).replace(core::ptr::null_mut())
        };
        if !table.is_null() {
            pool::free(table.cast()).ok();
        }
    }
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
    unsafe { release_for_thread(resource, thread::current() as usize) };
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

/// Release one acquisition of `resource` held by `owner_thread`.
///
/// # Safety
/// `resource` points to an initialized `ERESOURCE`.
pub(crate) unsafe fn release_for_thread(resource: *mut ERESOURCE, owner_thread: usize) {
    // SAFETY: caller guarantees `resource` is an initialized `ERESOURCE`.
    unsafe {
        let waiters = {
            let mut lock = Locked::take(resource);
            let mut state = lock.read();
            let Ok(then) = state.release(lock.owners(), owner_thread) else {
                not_owned(resource, owner_thread);
            };
            let waiters = lock.grant(&mut state, then);
            lock.write(&state);
            waiters
        };
        wake(waiters);
    }
}

/// [`ExReleaseResourceForThreadLite`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exreleaseresourceforthreadlite):
/// give up one acquisition by `thread`, which is what
/// `ExGetCurrentResourceThread` returned to the thread that acquired.
///
/// # Safety
/// `resource` points to an initialised `ERESOURCE`.
#[deprecated(
    note = "NT export shim; interior code must call `executive::resource::release_for_thread`"
)]
pub(crate) unsafe extern "C" fn ExReleaseResourceForThreadLite(
    resource: *mut ERESOURCE,
    thread: usize,
) {
    // SAFETY: per the contract.
    unsafe { release_for_thread(resource, thread) };
}

/// Transfer the calling thread's ownership of `resource` to `owner`.
///
/// # Safety
/// `resource` points to an initialized non-fast `ERESOURCE` owned by the caller.
unsafe fn set_owner_pointer(resource: *mut ERESOURCE, owner: usize) {
    // SAFETY: caller guarantees `resource` is an initialized `ERESOURCE` owned by this thread.
    unsafe {
        let me = thread::current() as usize;
        let mut lock = Locked::take(resource);
        if (&raw const (*resource).Flag).read() & 1 != 0 {
            drop(lock);
            crate::debug::bugcheck(format_args!(
                "0x000001C6 FAST_ERESOURCE_PRECONDITION_VIOLATION: (parameter 1 0xe) resource {resource:p}"
            ));
        }
        let mut state = lock.read();
        if state.set_owner(lock.owners(), me, owner).is_err() {
            not_owned(resource, me);
        }
        lock.write(&state);
    }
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
    unsafe { release_for_thread(resource, thread::current() as usize) };
}

/// [`ExConvertExclusiveToSharedLite`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exconvertexclusivetosharedlite):
/// the caller's exclusive access becomes shared, and the threads
/// waiting for shared access join it.
///
/// # Safety
/// `resource` points to an initialised `ERESOURCE`.
pub(crate) unsafe extern "C" fn ExConvertExclusiveToSharedLite(resource: *mut ERESOURCE) {
    let me = thread::current() as usize;
    // SAFETY: per the contract.
    unsafe {
        let waiters = {
            let mut lock = Locked::take(resource);
            let mut state = lock.read();
            let Ok(then) = state.convert_exclusive_to_shared(me) else {
                not_owned(resource, me);
            };
            let waiters = lock.grant(&mut state, then);
            lock.write(&state);
            waiters
        };
        wake(waiters);
    }
}

/// [`ExIsResourceAcquiredExclusiveLite`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exisresourceacquiredexclusivelite).
///
/// # Safety
/// `resource` points to an initialised `ERESOURCE`.
pub(crate) unsafe extern "C" fn ExIsResourceAcquiredExclusiveLite(resource: *mut ERESOURCE) -> u8 {
    // SAFETY: per the contract.
    let lock = unsafe { Locked::take(resource) };
    u8::from(
        lock.read()
            .is_acquired_exclusive(thread::current() as usize),
    )
}

/// Return how many times the current thread holds `resource` (shared or exclusive).
///
/// # Safety
/// `resource` points to an initialized `ERESOURCE`.
pub(crate) unsafe fn is_acquired_shared(resource: *mut ERESOURCE) -> u32 {
    // SAFETY: caller guarantees `resource` is an initialized `ERESOURCE`.
    let mut lock = unsafe { Locked::take(resource) };
    lock.read()
        .is_acquired_shared(lock.owners(), thread::current() as usize)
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
    // SAFETY: per the contract.
    unsafe {
        let _lock = Locked::take(resource);
        (&raw const (*resource).NumberOfExclusiveWaiters).read()
    }
}

/// [`ExGetSharedWaiterCount`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exgetsharedwaitercount).
///
/// # Safety
/// `resource` points to an initialised `ERESOURCE`.
pub(crate) unsafe extern "C" fn ExGetSharedWaiterCount(resource: *mut ERESOURCE) -> u32 {
    // SAFETY: per the contract.
    unsafe {
        let _lock = Locked::take(resource);
        (&raw const (*resource).NumberOfSharedWaiters).read()
    }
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
        // SAFETY: `resource` was just initialized above.
        unsafe {
            let f = (&raw const (*resource).Flag).read();
            (&raw mut (*resource).Flag).write(f | 1);
        }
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
    unsafe { release_for_thread(resource, thread::current() as usize) };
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
        // SAFETY: see above.
        unsafe {
            (
                ExIsResourceAcquiredExclusiveLite(res()) != 0,
                ExIsResourceAcquiredSharedLite(res()),
                (&raw const (*res()).Flag).read() & RESOURCE_OWNED_EXCLUSIVE,
            )
        }
    }

    /// How many threads wait for it exclusively, and shared.
    fn waiters() -> (u32, u32) {
        // SAFETY: see above.
        unsafe {
            (
                ExGetExclusiveWaiterCount(res()),
                ExGetSharedWaiterCount(res()),
            )
        }
    }

    /// A new resource, and nothing left over from the test before.
    fn fresh() -> NTSTATUS {
        INSIDE.store(0, Ordering::Release);
        WRONG.store(0, Ordering::Release);
        for tried in &TRIED {
            tried.store(u32::MAX, Ordering::Release);
        }
        // SAFETY: static storage nobody else is using.
        unsafe {
            res().cast::<u8>().write_bytes(0xEE, size_of::<ERESOURCE>());
            wait::init_event_raw(GO.ptr(), crate::kcore::EventKind::Notification, false);
            ExInitializeResourceLite(res())
        }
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
            unsafe { ExReleaseResourceForThreadLite(res(), thread::current() as usize) };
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
                unsafe { ExReleaseResourceForThreadLite(res(), thread::current() as usize) };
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
        // SAFETY: the static resource; its owners are parked, so its fields
        // hold still.
        let (active, size) = unsafe {
            let lock = Locked::take(res());
            (
                (&raw const (*res()).ActiveEntries).read(),
                lock.table_size(),
            )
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
                    unsafe { ExReleaseResourceForThreadLite(res(), thread::current() as usize) };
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
        // SAFETY: the static resource; the threads have ended.
        let active = unsafe { (&raw const (*res()).ActiveEntries).read() };
        if active != 0 || held() != (false, 0, 0) || waiters() != (0, 0) {
            return Err("the resource was not left free");
        }
        delete(pool_before)?;
        Ok(writes)
    }
}
#[cfg(feature = "selftest")]
pub(crate) use embedded_tests::*;
