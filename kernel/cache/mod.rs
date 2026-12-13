//! The cache manager: files' data kept in memory for file systems, read
//! and written through views of the files' sections (`doc/design/cc.md`).
//!
//! Per file, a shared cache map ([`Scm`]) hangs from
//! `SectionObjectPointer->SharedCacheMap`; per file object that caches
//! the file, a private cache map ([`Pcm`]) from
//! `FileObject->PrivateCacheMap`. Both are NK's own structures, with
//! Windows' field names: no file system reads them. Each view of a file
//! is a VACB of the pool in [`vacb`], mapped through the memory
//! manager's system cache; each pinned range a BCB ([`pin`]).
//!
//! Locks, in rank order (`doc/LOCKING.md`): [`MASTER`] (`Rank::CcMaster`)
//! guards the shared cache maps' counts, flags, sizes and list, and the
//! private maps' links; [`vacb::VACBS`] (`Rank::CcVacbs`) the views;
//! [`DIRTY`] (`Rank::CcDirty`) the dirty counts and dirty marks. A shared
//! cache map's BCB list and dirty bitmap are under its own ranked guarded
//! mutex (`PassiveRank::CcBcb`), a sleeping lock taken outside every ranked
//! spin lock. No ranked spin lock is held across a call to the memory
//! manager, the pool or a file system.
//!
//! A routine documented to raise is entered through
//! `nk_with_caller_context`; its body returns `Err(status)` with
//! nothing held, and the entry raises it in the caller.

#![allow(non_snake_case)]

pub(crate) mod copy;
pub(crate) mod flush;
pub(crate) mod lazy;
pub(crate) mod map;
pub(crate) mod mdl;
pub(crate) mod pin;
pub(crate) mod size;
pub(crate) mod throttle;
pub(crate) mod vacb;

use crate::arch::seh::Context;
use crate::kcore::seh::{self, EXCEPTION_NONCONTINUABLE, Guard, raise};
use crate::kcore::spinlock::{Guard as SpinGuard, Rank, SpinLock};
use crate::memory::pool;
use crate::memory::section::{SectionRef, Sop};
use crate::object::object::ObRef;
use core::cell::UnsafeCell;
use core::mem::{ManuallyDrop, MaybeUninit};
use core::ptr::NonNull;
use nk_cache::mbcb::Mbcb;
use nk_cache::vacbidx::VacbIndex;
use nk_kcore::{LockRead, LockWrite, LockedCell, PeekI64, PeekPtr, PeekU32, PeekU64};
use nk_ntabi::cc::CACHE_UNINITIALIZE_EVENT;
use nk_ntabi::io::{FILE_OBJECT, SECTION_OBJECT_POINTERS};
use nk_ntabi::ke::KEVENT;
use nk_ntabi::status::*;

/// Windows' pool tags: shared cache map, private cache map, BCB.
const TAG_SCM: u32 = u32::from_le_bytes(*b"CcSc");
const TAG_PCM: u32 = u32::from_le_bytes(*b"CcPc");
const TAG_BCB: u32 = u32::from_le_bytes(*b"CcBc");

/// A shared cache map's `Flags`, Windows' values.
pub(crate) mod flag {
    pub(crate) const DISABLE_READ_AHEAD: u32 = 0x1;
    pub(crate) const DISABLE_WRITE_BEHIND: u32 = 0x2;
    pub(crate) const PIN_ACCESS: u32 = 0x4;
    pub(crate) const TRUNCATE_REQUIRED: u32 = 0x10;
    pub(crate) const WRITE_QUEUED: u32 = 0x20;
    pub(crate) const BEING_CREATED: u32 = 0x100;
    pub(crate) const MODIFIED_WRITE_DISABLED: u32 = 0x200;
    /// NK's: the map is being deleted; whoever finds it waits for that.
    pub(crate) const BEING_DELETED: u32 = 0x8000_0000;
}

/// Lock witness tag for [`MASTER`] (`Rank::CcMaster`).
pub(crate) struct CcMasterLock;

/// Lock witness tag for [`DIRTY`] (`Rank::CcDirty`).
pub(crate) struct CcDirtyLock;

/// Guard proving [`MASTER`] is held.
pub(crate) type MasterGuard = SpinGuard<'static, Master>;

// SAFETY: `MASTER` is a singleton `SpinLock<Master>`; holding `SpinGuard<'_, Master>`
// proves exclusive ownership of `CcMasterLock`.
unsafe impl LockRead<CcMasterLock> for SpinGuard<'_, Master> {}
// SAFETY: as above.
unsafe impl LockWrite<CcMasterLock> for SpinGuard<'_, Master> {}

// SAFETY: `DIRTY` is a singleton `SpinLock<Dirty>`; holding `SpinGuard<'_, Dirty>`
// proves exclusive ownership of `CcDirtyLock`.
unsafe impl LockRead<CcDirtyLock> for SpinGuard<'_, Dirty> {}
// SAFETY: as above.
unsafe impl LockWrite<CcDirtyLock> for SpinGuard<'_, Dirty> {}

/// A private cache map: one per file object caching a file.
///
/// The leading header (`0x00..0x78`) matches Windows `_PRIVATE_CACHE_MAP`
/// (`ntkrnlmp.pdb`), keeping NK's internal `scm` and `next` links beyond the
/// 120-byte Windows struct so no driver accessing private cache map fields can
/// overwrite them.
#[repr(C)]
pub(crate) struct Pcm {
    pub node_type_code: u16,
    pub flags: u16,
    /// The read-ahead granularity minus one, under [`MASTER`].
    pub read_ahead_mask: LockedCell<u32, CcMasterLock>,
    pub file_object: LockedCell<*mut FILE_OBJECT, CcMasterLock>,
    /// The last two reads, under [`MASTER`].
    pub history: LockedCell<nk_cache::readahead::History, CcMasterLock>,
    _abi_pad: [u8; 72],
    pub scm: LockedCell<*mut Scm, CcMasterLock>,
    /// The next on the shared cache map's list, under [`MASTER`].
    next: LockedCell<*mut Pcm, CcMasterLock>,
}

/// `PFLUSH_TO_LSN` callback registered via [`CcSetLogHandleForFileEx`].
pub(crate) type FlushToLsnCallback =
    unsafe extern "C" fn(log_handle: *mut core::ffi::c_void, lsn: i64);

/// `PDIRTY_PAGE_ROUTINE` callback passed to [`CcGetDirtyPages`].
pub(crate) type DirtyPageRoutine = unsafe extern "C" fn(
    file_object: *mut FILE_OBJECT,
    file_offset: *const i64,
    length: u32,
    oldest_lsn: *const i64,
    newest_lsn: *const i64,
    context1: *mut core::ffi::c_void,
    context2: *mut core::ffi::c_void,
);

/// Typed entry in [`Scm`]'s BCB list (`Scm::bcbs`).
#[derive(Clone, Copy)]
pub(crate) struct BcbSlot(pub(super) NonNull<pin::Bcb>);

impl BcbSlot {
    #[inline]
    pub(super) fn as_ptr(self) -> *mut pin::Bcb {
        self.0.as_ptr()
    }
}

/// A shared cache map: one per cached file.
///
/// The leading header (`0x00..0x38`) matches Windows `_SHARED_CACHE_MAP`
/// (`ntkrnlmp.pdb`), so WDK `CcGetFileSizePointer(FO)` (`+0x08`) reads
/// `file_size` and `ntfs.sys` accesses to `ValidDataLength` (`+0x28`) hit
/// `valid_data_length` instead of NK-internal fields.
#[repr(C)]
pub(crate) struct Scm {
    pub node_type_code: u16,
    pub node_byte_size: u16,
    pub open_count: LockedCell<u32, CcMasterLock>,
    pub file_size: PeekI64<CcMasterLock>,
    _bcb_list_abi: [usize; 2],
    pub section_size: PeekU64<CcMasterLock>,
    pub valid_data_length: PeekI64<CcMasterLock>,
    pub valid_data_goal: PeekI64<CcMasterLock>,
    /// References the cache manager's own work holds: a flush, a
    /// creation or deletion in progress. The map is not deleted while
    /// one is held.
    pub refs: LockedCell<u32, CcMasterLock>,
    /// Written under [`MASTER`]; lock-free peekable for pin/read-ahead/copy paths.
    pub flags: PeekU32<CcMasterLock>,
    next: LockedCell<*mut Scm, CcMasterLock>,
    prev: LockedCell<*mut Scm, CcMasterLock>,
    privates: LockedCell<*mut Pcm, CcMasterLock>,
    uninit_events: LockedCell<*mut CACHE_UNINITIALIZE_EVENT, CcMasterLock>,
    /// Paging writes taken out of the dirty bitmap/BCBs and currently in
    /// flight, and synchronous flushes waiting on them; under [`MASTER`].
    pub(super) inflight: LockedCell<*mut flush::InFlight, CcMasterLock>,
    pub(super) flush_waiters: LockedCell<*mut flush::FlushWaiter, CcMasterLock>,
    /// Per-map shutdown drain retry/terminal state, independent of dirty
    /// bits; under [`MASTER`].
    pub(super) drain: LockedCell<nk_cache::drain::MapDrainState, CcMasterLock>,
    /// Optional volume log handle + WAL flush-to-LSN callback (`CcSetLogHandleForFileEx`),
    /// guarded by [`MASTER`].
    pub log_handle: LockedCell<*mut core::ffi::c_void, CcMasterLock>,
    pub flush_to_lsn: LockedCell<Option<FlushToLsnCallback>, CcMasterLock>,
    pub query_log_flags: LockedCell<u32, CcMasterLock>,
    // Set while the map is being created, then fixed until it is
    // deleted.
    pub sop: Sop,
    /// The file object the cache manager holds a reference on: the
    /// first that cached the file; published under [`MASTER`].
    pub file_object: PeekPtr<FILE_OBJECT, CcMasterLock>,
    pub callbacks: *const nk_ntabi::cc::CACHE_MANAGER_CALLBACKS,
    pub lazy_write_context: *mut core::ffi::c_void,
    /// The pages a queued write-behind writes, updated under [`MASTER`].
    pub pages_to_write: PeekU64<CcMasterLock>,
    section: UnsafeCell<Option<SectionRef>>,
    /// Under `vacb::VACBS`.
    index: UnsafeCell<Option<VacbIndex>>,
    /// Updated under [`DIRTY`]; lock-free peekable for query paths.
    pub dirty_pages: PeekU64<CcDirtyLock>,
    /// Guards `bcbs` and `mbcb` (`PassiveRank::CcBcb`).
    bcb_lock: crate::executive::pushlock::RankedGuardedMutex,
    bcbs: UnsafeCell<alloc::vec::Vec<BcbSlot>>,
    mbcb: UnsafeCell<Mbcb>,
    /// The first file object's private map lives here (past the shared header).
    pcm: Pcm,
    pcm_used: LockedCell<bool, CcMasterLock>,
}

const _: () = {
    use core::mem::offset_of;
    use nk_ntabi::cc::{
        PRIVATE_CACHE_MAP_ABI_SIZE, PRIVATE_CACHE_MAP_FILE_OBJECT_OFFSET,
        PRIVATE_CACHE_MAP_READ_AHEAD_MASK_OFFSET, SHARED_CACHE_MAP_FILE_SIZE_OFFSET,
        SHARED_CACHE_MAP_OPEN_COUNT_OFFSET, SHARED_CACHE_MAP_SECTION_SIZE_OFFSET,
        SHARED_CACHE_MAP_VALID_DATA_GOAL_OFFSET, SHARED_CACHE_MAP_VALID_DATA_LENGTH_OFFSET,
    };
    assert!(offset_of!(Pcm, read_ahead_mask) == PRIVATE_CACHE_MAP_READ_AHEAD_MASK_OFFSET);
    assert!(offset_of!(Pcm, file_object) == PRIVATE_CACHE_MAP_FILE_OBJECT_OFFSET);
    assert!(offset_of!(Pcm, scm) >= PRIVATE_CACHE_MAP_ABI_SIZE);
    assert!(offset_of!(Scm, open_count) == SHARED_CACHE_MAP_OPEN_COUNT_OFFSET);
    assert!(offset_of!(Scm, file_size) == SHARED_CACHE_MAP_FILE_SIZE_OFFSET);
    assert!(offset_of!(Scm, section_size) == SHARED_CACHE_MAP_SECTION_SIZE_OFFSET);
    assert!(offset_of!(Scm, valid_data_length) == SHARED_CACHE_MAP_VALID_DATA_LENGTH_OFFSET);
    assert!(offset_of!(Scm, valid_data_goal) == SHARED_CACHE_MAP_VALID_DATA_GOAL_OFFSET);
    assert!(offset_of!(Scm, pcm) >= 0x100);
};

/// A thread waiting for a shared cache map's creation or deletion on
/// `sop` to finish, living on the sleeper's stack until signalled.
pub(crate) struct LifecycleWaiter {
    next: *mut LifecycleWaiter,
    sop: Sop,
    event: *mut KEVENT,
}

/// What [`MASTER`] guards beyond the maps' own fields: the doubly-linked
/// list of every shared cache map and waiters blocked on a lifecycle
/// transition.
pub(crate) struct Master {
    head: *mut Scm,
    tail: *mut Scm,
    waiters: *mut LifecycleWaiter,
}

impl Master {
    /// Register `waiter` to be woken when the lifecycle transition on its
    /// `sop` settles.
    ///
    /// # Safety
    /// `waiter` points to a live `LifecycleWaiter` that stays valid until
    /// detached and signalled via [`wake_lifecycle_waiters`].
    pub(crate) unsafe fn enqueue_waiter(&mut self, waiter: *mut LifecycleWaiter) {
        // SAFETY: per caller contract.
        unsafe { (*waiter).next = self.waiters };
        self.waiters = waiter;
    }

    /// Detach every waiter waiting on `sop` so the caller can wake them
    /// after dropping [`MASTER`].
    ///
    /// # Safety
    /// Every waiter currently on `self.waiters` is still live.
    pub(crate) unsafe fn take_waiters_for(&mut self, sop: Sop) -> *mut LifecycleWaiter {
        let mut woken = core::ptr::null_mut();
        let mut cursor = &raw mut self.waiters;
        loop {
            // SAFETY: `cursor` points to `self.waiters` or a live queued `LifecycleWaiter::next` under `MASTER`.
            let node = unsafe { *cursor };
            if node.is_null() {
                break;
            }
            // SAFETY: `node` is a live `LifecycleWaiter` on `self.waiters` under `MASTER`.
            let node_sop = unsafe { (*node).sop };
            if node_sop == sop {
                // SAFETY: `node` is a live `LifecycleWaiter` on `self.waiters` under `MASTER`.
                let next = unsafe { (*node).next };
                // SAFETY: `cursor` points to the link slot holding `node` under `MASTER`.
                unsafe { *cursor = next };
                // SAFETY: `node` was unlinked and is being pushed onto `woken`.
                unsafe { (*node).next = woken };
                woken = node;
            } else {
                cursor = node
                    .wrapping_byte_add(core::mem::offset_of!(LifecycleWaiter, next))
                    .cast();
            }
        }
        woken
    }
}

/// Signal every waiter detached by [`Master::take_waiters_for`], with
/// [`MASTER`] dropped.
///
/// # Safety
/// Every node reachable from `head` is a live `LifecycleWaiter` exclusively
/// owned by this wake pass.
pub(crate) unsafe fn wake_lifecycle_waiters(mut head: *mut LifecycleWaiter) {
    while !head.is_null() {
        // SAFETY: `head` is a live `LifecycleWaiter` owned by this wake pass; read `next` first.
        let next = unsafe { (*head).next };
        // SAFETY: `head` remains live until its event is signalled.
        let event = unsafe { (*head).event };
        // SAFETY: `event` is the live waiter event belonging to `head`.
        unsafe { crate::kcore::wait::set_event_raw(event, 0) };
        head = next;
    }
}

// SAFETY: the list's maps and stack-pinned waiters are reached only under
// the lock.
unsafe impl Send for Master {}

/// The shared cache maps, their counts, flags, sizes and list.
pub(crate) static MASTER: SpinLock<Master> = SpinLock::new(
    Rank::CcMaster,
    Master {
        head: core::ptr::null_mut(),
        tail: core::ptr::null_mut(),
        waiters: core::ptr::null_mut(),
    },
);

/// What [`DIRTY`] guards: the dirty pages in the cache, the workers'
/// queue and the lazy writer's state, and the deferred writes.
pub(crate) struct Dirty {
    pub pages: u64,
    pub queue: lazy::Queue,
    pub deferred: throttle::Queue,
    /// Private seal preventing external construction of a forged `SpinLock<Dirty>`.
    _sealed: (),
}

/// Dirty-page counts, the BCBs' dirty marks, the work queue and the
/// deferred writes.
pub(crate) static DIRTY: SpinLock<Dirty> = SpinLock::new(
    Rank::CcDirty,
    Dirty {
        pages: 0,
        queue: lazy::Queue::new(),
        deferred: throttle::Queue::new(),
        _sealed: (),
    },
);

/// How many views the cache manager maps at once: NK's choice, 64 MiB
/// of the system cache.
const VIEWS: usize = 256;

/// Start the cache manager (`CcInitializeCacheManager`): reserve its
/// views. Once, before any file system starts.
pub(crate) fn init() -> Result<(), &'static str> {
    vacb::init(VIEWS)?;
    lazy::init()?;
    Ok(())
}

/// A line of `trace=cc`.
pub(crate) fn trace(what: core::fmt::Arguments<'_>) {
    if crate::debug::trace_cc() {
        kprintln!("NK-CC {what}");
    }
}

/// Stop the system for a broken rule of the cache manager's
/// (`CACHE_MANAGER`, 0x34), as Windows' internal checks do.
pub(crate) fn cache_manager_bugcheck(why: core::fmt::Arguments<'_>) -> ! {
    crate::debug::bugcheck(format_args!("0x00000034 CACHE_MANAGER: {why}"))
}

/// Raise `status` in the caller `context` describes.
///
/// # Safety
/// `context` is the one `nk_with_caller_context` made for the routine
/// being run; the caller holds nothing and owes nothing.
pub(crate) unsafe fn raise_status(context: *mut Context, status: NTSTATUS) -> ! {
    // SAFETY: per the contract.
    unsafe {
        raise(
            context,
            status.cast_unsigned(),
            EXCEPTION_NONCONTINUABLE,
            &[],
        )
    }
}

/// The result of a body, or a raise in the caller.
///
/// # Safety
/// As [`raise_status`].
pub(crate) unsafe fn or_raise<T>(context: *mut Context, r: Result<T, NTSTATUS>) -> T {
    match r {
        Ok(v) => v,
        // SAFETY: per the contract.
        Err(status) => unsafe { raise_status(context, status) },
    }
}

impl Scm {
    /// Invoke the stream's registered WAL `FlushToLsn` callback (if any) before
    /// flushing dirty logged pages up to `lsn` to disk.
    pub(crate) fn flush_log_to_lsn(&self, lsn: i64) {
        if lsn == 0 {
            return;
        }
        let (lh, cb) = {
            let m = MASTER.lock();
            (self.log_handle.read(&m), self.flush_to_lsn.read(&m))
        };
        if let Some(f) = cb {
            // SAFETY: file system registered `FlushToLsn` via `CcSetLogHandleForFileEx`;
            // invoked outside all Cc spinlocks at `PASSIVE_LEVEL` through SEH.
            unsafe {
                seh::call(
                    f as *const () as usize,
                    [
                        lh.addr(),
                        crate::rt::usize_from_u64(lsn.cast_unsigned()),
                        0,
                        0,
                    ],
                    &Guard::Nothing,
                );
            }
        }
    }
}

/// [`CcSetLogHandleForFileEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccsetloghandleforfileex):
/// associate a volume log handle and WAL `FlushToLsn` callback with a cached stream.
///
/// # Safety
/// `file` is a cached `FILE_OBJECT`.
pub(crate) unsafe extern "C" fn CcSetLogHandleForFileEx(
    file: *mut FILE_OBJECT,
    log_handle: *mut core::ffi::c_void,
    flush_to_lsn: Option<FlushToLsnCallback>,
    query_log_flags: u32,
    _flags: u32,
) {
    if file.is_null() {
        return;
    }
    // SAFETY: `file` is a live `FILE_OBJECT` from `CcSetLogHandleForFileEx`.
    let scm_ptr = unsafe { scm_of(file) };
    // SAFETY: the caller keeps `file` cached for the duration of `CcSetLogHandleForFileEx`.
    let Some(scm) = (unsafe { scm_ptr.as_ref() }) else {
        return;
    };
    let mut m = MASTER.lock();
    scm.log_handle.set(&mut m, log_handle);
    scm.flush_to_lsn.set(&mut m, flush_to_lsn);
    scm.query_log_flags.set(&mut m, query_log_flags);
}

/// [`CcGetDirtyPages`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccgetdirtypages):
/// enumerate every dirty BCB belonging to streams bound to `log_handle`,
/// invoking `callback` for each and returning the minimum oldest LSN (or 0).
///
/// # Safety
/// `callback` is callable with the 7 `PDIRTY_PAGE_ROUTINE` arguments.
pub(crate) unsafe extern "C" fn CcGetDirtyPages(
    log_handle: *mut core::ffi::c_void,
    callback: Option<DirtyPageRoutine>,
    context1: *mut core::ffi::c_void,
    context2: *mut core::ffi::c_void,
) -> i64 {
    // Snapshot referenced `Scm`s matching `log_handle` under `MASTER` without
    // allocating from the pool (`Rank::Pool`) while holding `MASTER` (`Rank::CcMaster`).
    let mut matching: alloc::vec::Vec<ScmRef> = alloc::vec::Vec::new();
    loop {
        let needed = {
            let mut m = MASTER.lock();
            let mut count = 0usize;
            let mut cur = m.head;
            while !cur.is_null() {
                // SAFETY: all maps on `MASTER`'s list are live under `MASTER`.
                let scm = unsafe { &*cur };
                if (scm.flags.get(&m) & flag::BEING_DELETED) == 0
                    && scm.log_handle.read(&m) == log_handle
                {
                    count += 1;
                }
                cur = scm.next.read(&m);
            }
            if count <= matching.capacity() {
                let mut cur = m.head;
                while !cur.is_null() {
                    // SAFETY: all maps on `MASTER`'s list are live under `MASTER`.
                    let scm = unsafe { &*cur };
                    if (scm.flags.get(&m) & flag::BEING_DELETED) == 0
                        && scm.log_handle.read(&m) == log_handle
                    {
                        matching.push(ScmRef::from_locked(scm, &mut m));
                    }
                    cur = scm.next.read(&m);
                }
                0
            } else {
                count
            }
        };
        if needed == 0 {
            break;
        }
        matching.reserve(needed - matching.len());
    }

    struct DirtyPageCall {
        cb: DirtyPageRoutine,
        fo: *mut FILE_OBJECT,
        off: i64,
        len: u32,
        old_lsn: i64,
        new_lsn: i64,
        context1: *mut core::ffi::c_void,
        context2: *mut core::ffi::c_void,
    }

    /// # Safety
    /// `call` points to a live `DirtyPageCall` on `CcGetDirtyPages`'s stack.
    unsafe extern "C" fn invoke_dirty_page(call: *const DirtyPageCall) {
        // SAFETY: `call` points to a live `DirtyPageCall` on `CcGetDirtyPages`'s stack.
        let c = unsafe { &*call };
        // SAFETY: caller-supplied 7-argument `PDIRTY_PAGE_ROUTINE` invoked under `seh::call`.
        unsafe {
            (c.cb)(
                c.fo,
                &raw const c.off,
                c.len,
                &raw const c.old_lsn,
                &raw const c.new_lsn,
                c.context1,
                c.context2,
            );
        }
    }

    seh::drop_on_unwind(
        (
            matching,
            core::cell::RefCell::new(alloc::vec::Vec::<(i64, u32, i64, i64)>::new()),
        ),
        |(list, entries)| {
            let mut oldest_overall: i64 = 0;
            for scm_ref in list.iter() {
                let scm = scm_ref.as_ref();
                let fo = scm.file_object.peek_acquire();
                {
                    let mut entries = entries.borrow_mut();
                    entries.clear();
                    scm.with_bcbs(|bcbs, _| {
                        for &slot in bcbs.iter() {
                            // SAFETY: BCBs on list are live under `bcb_lock`.
                            let b = unsafe { &*slot.as_ptr() };
                            let d = DIRTY.lock();
                            if b.dirty.get(&d) {
                                let old = b.oldest_lsn.read(&d);
                                let new = b.newest_lsn.read(&d);
                                drop(d);
                                entries.push((b.file_offset().as_i64(), b.byte_length(), old, new));
                            }
                        }
                    });
                }
                let count = entries.borrow().len();
                for idx in 0..count {
                    let (off, len, old_lsn, new_lsn) = entries.borrow()[idx];
                    if old_lsn != 0 && (oldest_overall == 0 || old_lsn < oldest_overall) {
                        oldest_overall = old_lsn;
                    }
                    if let Some(cb) = callback {
                        let call = DirtyPageCall {
                            cb,
                            fo,
                            off,
                            len,
                            old_lsn,
                            new_lsn,
                            context1,
                            context2,
                        };
                        // SAFETY: `invoke_dirty_page` calls the 7-arg `PDIRTY_PAGE_ROUTINE`
                        // outside locks through `seh::call`.
                        unsafe {
                            seh::call(
                                invoke_dirty_page as *const () as usize,
                                [(&raw const call).addr(), 0, 0, 0],
                                &Guard::Nothing,
                            );
                        }
                    }
                }
            }
            oldest_overall
        },
    )
}

fn dirty_logged_pages(log_handle: usize) -> u64 {
    let m = MASTER.lock();
    let d = DIRTY.lock();
    let mut sum = 0u64;
    let mut cur = m.head;
    while !cur.is_null() {
        // SAFETY: live under `MASTER`.
        let scm = unsafe { &*cur };
        if (scm.flags.get(&m) & flag::BEING_DELETED) == 0
            && scm.log_handle.read(&m).addr() == log_handle
        {
            sum = sum.saturating_add(scm.dirty_pages.get(&d));
        }
        cur = scm.next.read(&m);
    }
    sum
}

/// [`CcIsThereDirtyLoggedPages`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccistheredirtyloggedpages):
/// report whether any cached stream bound to `log_handle` has dirty pages,
/// optionally writing the total count to `*number_of_dirty_pages`.
///
/// # Safety
/// `number_of_dirty_pages` is null or writable.
pub(crate) unsafe extern "C" fn CcIsThereDirtyLoggedPages(
    log_handle: *mut core::ffi::c_void,
    number_of_dirty_pages: *mut u32,
) -> u8 {
    let total = dirty_logged_pages(log_handle.addr());
    if !number_of_dirty_pages.is_null() {
        let count = u32::try_from(total).unwrap_or(u32::MAX);
        // SAFETY: per caller contract.
        unsafe { number_of_dirty_pages.write_unaligned(count) };
    }
    u8::from(total > 0)
}

/// `CcSetLoggedDataThreshold`: set dirty-page threshold for `log_handle` and
/// schedule a lazy-writer scan if logged dirty pages already exceed it.
///
/// # Safety
/// `log_handle` is null or a valid cache-manager log handle per the WDK contract.
pub(crate) unsafe extern "C" fn CcSetLoggedDataThreshold(
    log_handle: *mut core::ffi::c_void,
    dirty_page_threshold: u32,
) {
    let dirty_now = u32::try_from(dirty_logged_pages(log_handle.addr())).unwrap_or(u32::MAX);
    if dirty_page_threshold != 0 && dirty_now >= dirty_page_threshold {
        lazy::schedule_scan();
    }
}

/// `CcGetCachedDirtyPageCountForFile`: return dirty page count for `sop`, or
/// `u32::MAX` (`-1`) if not cached (matches Win10 `ntoskrnl.exe`).
///
/// # Safety
/// `sop` is null or a valid `SECTION_OBJECT_POINTERS`.
pub(crate) unsafe extern "C" fn CcGetCachedDirtyPageCountForFile(
    sop: *const SECTION_OBJECT_POINTERS,
) -> u32 {
    if sop.is_null() {
        return u32::MAX;
    }
    let _m = MASTER.lock();
    // SAFETY: per caller contract.
    let scm_ptr = unsafe { (*sop).SharedCacheMap }.cast::<Scm>();
    if scm_ptr.is_null() {
        return u32::MAX;
    }
    let d = DIRTY.lock();
    // SAFETY: `SharedCacheMap` is live under `MASTER`.
    let dirty = unsafe { (*scm_ptr).dirty_pages.get(&d) };
    u32::try_from(dirty).unwrap_or(u32::MAX)
}

/// `CcSetParallelFlushFile`: opt a cached stream in or out of parallel flushing.
/// NK flushes streams serially.
///
/// # Safety
/// `file` is null or a live `FILE_OBJECT`.
pub(crate) unsafe extern "C" fn CcSetParallelFlushFile(_file: *mut FILE_OBJECT, _enable: u8) {}

/// `CcIsCacheManagerCallbackNeeded`: true iff `status == STATUS_CACHE_MANAGER_CALLBACK_NEEDED`
/// (`0xC000A008`), matching Win10 `ntoskrnl.exe`.
pub(crate) extern "C" fn CcIsCacheManagerCallbackNeeded(status: NTSTATUS) -> u8 {
    u8::from(status == STATUS_CACHE_MANAGER_CALLBACK_NEEDED)
}

/// `CcErrorCallbackRoutine`: cache manager error callback entry (`STATUS_SUCCESS`).
pub(crate) extern "C" fn CcErrorCallbackRoutine(
    _error_context: *mut core::ffi::c_void,
) -> NTSTATUS {
    STATUS_SUCCESS
}

/// An I/O status as the cache manager raises it: itself if a file
/// system expects it, else `STATUS_UNEXPECTED_IO_ERROR`.
pub(crate) fn io_status(status: NTSTATUS) -> NTSTATUS {
    nk_fsrtl::status::normalize(
        status.cast_unsigned(),
        STATUS_UNEXPECTED_IO_ERROR.cast_unsigned(),
    ) as NTSTATUS
}

/// The private cache map of `file`, if it caches its file.
///
/// # Safety
/// `file` is a live file object.
pub(crate) unsafe fn pcm_of(file: *mut FILE_OBJECT) -> Option<&'static Pcm> {
    // SAFETY: `file` is a live `FILE_OBJECT` from the caller.
    let pcm = unsafe { (*file).PrivateCacheMap.cast::<Pcm>() };
    // SAFETY: `PrivateCacheMap` is null or a live `Pcm` owned by the cache manager.
    unsafe { pcm.as_ref() }
}

/// Counted ownership handle for one `Scm::refs` increment.
///
/// # Invariants
/// `0` points to a live [`Scm`] whose `refs >= 1` for the entire lifetime of
/// this handle. Dropping decrements `refs` under [`MASTER`].
pub(crate) struct ScmRef(NonNull<Scm>);

impl ScmRef {
    /// Take one counted reference on a live `scm` under [`MASTER`].
    pub(crate) fn from_live(scm: &Scm) -> Self {
        let mut m = MASTER.lock();
        Self::from_locked(scm, &mut m)
    }

    /// Take one counted reference on `scm` while already holding [`MASTER`].
    pub(super) fn from_locked(scm: &Scm, m: &mut MasterGuard) -> Self {
        scm.refs.update(m, |r| r + 1);
        Self(NonNull::from(scm))
    }

    /// Borrow the referenced [`Scm`].
    #[inline]
    pub(crate) fn as_ref(&self) -> &Scm {
        // SAFETY: `self` owns one `Scm::refs` increment keeping `self.0` live.
        unsafe { self.0.as_ref() }
    }

    /// Raw pointer to the underlying [`Scm`].
    #[inline]
    pub(crate) fn as_ptr(&self) -> *mut Scm {
        self.0.as_ptr()
    }

    /// Consume this handle and release its `refs` increment while already
    /// holding [`MASTER`], returning the raw pointer (used by `lazy_close`
    /// when handing off to `map::delete`).
    pub(super) fn release_locked(self, m: &mut MasterGuard) -> *mut Scm {
        let this = ManuallyDrop::new(self);
        // SAFETY: `this` owns one `refs` increment until decremented here.
        let scm = unsafe { this.0.as_ref() };
        scm.refs.update(m, |r| r - 1);
        this.0.as_ptr()
    }
}

impl Drop for ScmRef {
    fn drop(&mut self) {
        let mut m = MASTER.lock();
        // SAFETY: `self` owns one `refs` increment until decremented here.
        unsafe { self.0.as_ref() }.refs.update(&mut m, |r| r - 1);
    }
}

/// Wait on [`MASTER`] for a `BEING_CREATED` or `BEING_DELETED` map on
/// `sop` to finish its transition, dropping `m` while sleeping.
pub(crate) fn wait_lifecycle(mut m: crate::kcore::spinlock::Guard<'_, Master>, sop: Sop) {
    let mut event = MaybeUninit::<KEVENT>::uninit();
    // SAFETY: stack event, signalled before this function returns.
    unsafe {
        crate::kcore::wait::init_event_raw(
            event.as_mut_ptr(),
            crate::kcore::EventKind::Notification,
            false,
        )
    };
    let mut waiter = LifecycleWaiter {
        next: core::ptr::null_mut(),
        sop,
        event: event.as_mut_ptr(),
    };
    // SAFETY: `waiter` lives on this stack frame until signalled below.
    unsafe { m.enqueue_waiter(&raw mut waiter) };
    drop(m);
    // SAFETY: as above.
    unsafe { crate::kcore::wait::wait(Some(event.as_mut_ptr().cast()), None) };
}

/// Take a counted [`ScmRef`] on the stable shared cache map attached to `sop`.
/// Waits (event-driven, holding neither `MASTER` nor a map reference) for
/// any `BEING_CREATED` or `BEING_DELETED` transition to settle, then
/// revalidates `(*sop).SharedCacheMap`. Returns `None` if no shared cache
/// map remains.
pub(crate) fn acquire_map(sop: Sop) -> Option<ScmRef> {
    loop {
        let mut m = MASTER.lock();
        // SAFETY: `sop` is a live `SECTION_OBJECT_POINTERS`; the field is the
        // cache manager's under `MASTER`.
        let scm = unsafe { (*sop.as_ptr()).SharedCacheMap }.cast::<Scm>();
        // SAFETY: a map the field names is live under `MASTER`.
        match unsafe { scm.as_ref() } {
            None => return None,
            Some(s) if s.flags.get(&m) & (flag::BEING_CREATED | flag::BEING_DELETED) != 0 => {
                wait_lifecycle(m, sop);
            }
            Some(s) => return Some(ScmRef::from_locked(s, &mut m)),
        }
    }
}

impl Scm {
    /// Lock-free acquire peek of the lifecycle and attribute flags.
    pub(crate) fn flags(&self) -> u32 {
        self.flags.peek_acquire()
    }

    /// Replace the flag word while holding [`MASTER`].
    pub(crate) fn set_flags(&self, m: &mut MasterGuard, value: u32) {
        self.flags.set_release(m, value);
    }

    /// The file's section.
    pub(crate) fn section(&self) -> &SectionRef {
        // SAFETY: set before the map is found by anyone but its creator,
        // cleared only by its deletion, which nothing else runs beside.
        unsafe { (*self.section.get()).as_ref() }.expect("a shared cache map with no section")
    }

    /// Run `f` on the BCB list and dirty bitmap, with the map's mutex
    /// held. At or below `APC_LEVEL`.
    pub(crate) fn with_bcbs<R>(
        &self,
        f: impl FnOnce(&mut alloc::vec::Vec<BcbSlot>, &mut Mbcb) -> R,
    ) -> R {
        let _guard = self.bcb_lock.lock();
        // SAFETY: `bcb_lock` gives exclusive access to `self.bcbs` for the duration of `f`.
        let bcbs = unsafe { &mut *self.bcbs.get() };
        // SAFETY: `bcb_lock` gives exclusive access to `self.mbcb` for the duration of `f`.
        let mbcb = unsafe { &mut *self.mbcb.get() };
        f(bcbs, mbcb)
    }

    /// The first private map on the list, or null. Under [`MASTER`].
    pub(crate) fn first_private(&self, m: &MasterGuard) -> *mut Pcm {
        self.privates.read(m)
    }

    /// The file object's FCB header's `Flags2` and whether it is a
    /// stream file object (`FsContext2` null).
    fn file_kind(file: &ObRef<FILE_OBJECT>) -> (u8, bool) {
        let raw = file.as_ptr();
        // SAFETY: `file` owns a live `FILE_OBJECT`.
        let header = unsafe {
            (*raw)
                .FsContext
                .cast::<nk_ntabi::fsrtl::FSRTL_COMMON_FCB_HEADER>()
        };
        let flags2 = if header.is_null() {
            0
        } else {
            // SAFETY: `header` is a live non-null `FSRTL_COMMON_FCB_HEADER` attached to `file`.
            unsafe { (*header).Flags2 }
        };
        // SAFETY: `file` owns a live `FILE_OBJECT`.
        let is_stream = unsafe { (*raw).FsContext2.is_null() };
        (flags2, is_stream)
    }
}

/// The shared cache map of `file`'s stream, or null.
///
/// # Safety
/// `file` is a live file object whose file system set its section
/// object pointers.
pub(crate) unsafe fn scm_of(file: *mut FILE_OBJECT) -> *mut Scm {
    // SAFETY: `file` is a live `FILE_OBJECT` from the caller.
    let sop = unsafe {
        (*file)
            .SectionObjectPointer
            .cast::<SECTION_OBJECT_POINTERS>()
    };
    if sop.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: `sop` is a live non-null `SECTION_OBJECT_POINTERS` attached to `file`.
    unsafe { (*sop).SharedCacheMap.cast() }
}

/// The shared cache map of a file a file system calls the cache manager
/// on: one it cached.
///
/// # Safety
/// As [`scm_of`]; the file system keeps the file cached while it calls.
pub(crate) unsafe fn cached(file: *mut FILE_OBJECT, routine: &str) -> &'static Scm {
    // SAFETY: `file` is a live `FILE_OBJECT` from the caller.
    let scm = unsafe { scm_of(file) };
    // SAFETY: the caller keeps `file` cached for the duration of this call.
    match unsafe { scm.as_ref() } {
        Some(scm) => scm,
        None => cache_manager_bugcheck(format_args!(
            "{routine} on file object {file:p}, which is not cached"
        )),
    }
}

/// Make a block of pool for `value`, or null.
fn alloc_in_pool<T>(value: T, tag: u32) -> *mut T {
    pool::PoolBox::try_new(tag, value).map_or(core::ptr::null_mut(), pool::PoolBox::into_raw)
}

/// Drop and free a block [`alloc_in_pool`] made.
///
/// # Safety
/// `block` came from [`alloc_in_pool`] and nothing refers to it.
unsafe fn free_in_pool<T>(block: *mut T) {
    // SAFETY: per the contract, adopts and drops the `PoolBox<T>` allocation.
    drop(unsafe { pool::PoolBox::from_raw(block) });
}
