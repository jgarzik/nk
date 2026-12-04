//! Cache maps: `CcInitializeCacheMap` makes a file's shared cache map and
//! a file object's private one; `CcUninitializeCacheMap` takes the
//! private one away and deletes the shared one as Windows decides
//! (`nk_cc::uninit`).
//!
//! A shared cache map is put in `SharedCacheMap` before its section is
//! made, marked as being created; whoever finds it so waits. Its
//! creator then makes the section with no lock held, takes a reference
//! on the file object (kept until the map is deleted), and, for a stream
//! file object whose header does not ask for the modified-page writer,
//! has the memory manager leave its pages to the cache manager alone.

use super::vacb::{self, Busy};
use super::{
    MASTER, Pcm, Scm, TAG_PCM, TAG_SCM, alloc_in_pool, cache_manager_bugcheck, flag, free_in_pool,
    or_raise, trace, wait_lifecycle, wake_lifecycle_waiters,
};
use crate::arch::seh::{Context, fourth_argument, stack_argument};
use crate::mm::{flush, section};
use crate::ob::object;
use core::cell::{Cell, UnsafeCell};
use core::ffi::c_void;
use nk_cc::mbcb::Mbcb;
use nk_cc::uninit::{self, Outcome};
use nk_ntabi::cc::*;
use nk_ntabi::io::{FILE_OBJECT, SECTION_OBJECT_POINTERS};
use nk_ntabi::status::*;

/// The read-ahead granularity a private map starts with, minus one.
const READ_AHEAD_MASK: u32 = 0xFFFF;

fn new_pcm(file: *mut FILE_OBJECT, scm: *mut Scm) -> Pcm {
    Pcm {
        file_object: Cell::new(file),
        scm: Cell::new(scm),
        next: Cell::new(core::ptr::null_mut()),
        history: Cell::new(nk_cc::readahead::History::default()),
        read_ahead_mask: core::sync::atomic::AtomicU32::new(READ_AHEAD_MASK),
    }
}

/// A fresh shared cache map for `sop`, being created, or null.
fn new_scm(
    sop: *mut SECTION_OBJECT_POINTERS,
    callbacks: *const CACHE_MANAGER_CALLBACKS,
    context: *mut c_void,
) -> *mut Scm {
    let scm = alloc_in_pool(
        Scm {
            open_count: Cell::new(0),
            refs: Cell::new(1),
            flags: core::sync::atomic::AtomicU32::new(flag::BEING_CREATED),
            file_size: core::sync::atomic::AtomicI64::new(0),
            valid_data_length: core::sync::atomic::AtomicI64::new(0),
            valid_data_goal: core::sync::atomic::AtomicI64::new(0),
            section_size: core::sync::atomic::AtomicU64::new(0),
            next: Cell::new(core::ptr::null_mut()),
            prev: Cell::new(core::ptr::null_mut()),
            privates: Cell::new(core::ptr::null_mut()),
            uninit_events: Cell::new(core::ptr::null_mut()),
            inflight: Cell::new(core::ptr::null_mut()),
            flush_waiters: Cell::new(core::ptr::null_mut()),
            drain: Cell::new(nk_cc::drain::MapDrainState::new()),
            log_handle: Cell::new(core::ptr::null_mut()),
            flush_to_lsn: Cell::new(None),
            query_log_flags: Cell::new(0),
            parallel_flush: core::sync::atomic::AtomicBool::new(false),
            sop,
            file_object: Cell::new(core::ptr::null_mut()),
            callbacks,
            lazy_write_context: context,
            pages_to_write: core::sync::atomic::AtomicU64::new(0),
            section: UnsafeCell::new(None),
            index: UnsafeCell::new(None),
            dirty_pages: core::sync::atomic::AtomicU64::new(0),
            bcb_lock: crate::ex::pushlock::RankedGuardedMutex::new_zeroed(
                crate::ex::pushlock::PassiveRank::CcBcb,
            ),
            bcbs: UnsafeCell::new(alloc::vec::Vec::new()),
            mbcb: UnsafeCell::new(Mbcb::new()),
            pcm: new_pcm(core::ptr::null_mut(), core::ptr::null_mut()),
            pcm_used: Cell::new(false),
        },
        TAG_SCM,
    );
    if !scm.is_null() {
        // SAFETY: the fresh block, ours alone; it does not move.
        unsafe {
            (*scm).bcb_lock.init();
            core::ptr::write(&raw mut (*scm).pcm, new_pcm(core::ptr::null_mut(), scm));
        }
    }
    scm
}

/// Link `scm` at the head of the list of maps.
fn link(m: &mut super::Master, scm: &Scm) {
    let ptr = core::ptr::from_ref(scm).cast_mut();
    scm.prev.set(core::ptr::null_mut());
    scm.next.set(m.head);
    // SAFETY: maps on the list are live under the lock.
    if let Some(head) = unsafe { m.head.as_ref() } {
        head.prev.set(ptr);
    } else {
        m.tail = ptr;
    }
    m.head = ptr;
}

/// Every published (no longer `BEING_CREATED`) shared cache map, under `MASTER`.
pub fn each(m: &super::Master, mut f: impl FnMut(&Scm)) {
    let mut at = m.head;
    // SAFETY: maps on the list are live under the lock.
    while let Some(scm) = unsafe { at.as_ref() } {
        if scm.flags() & flag::BEING_CREATED == 0 {
            f(scm);
        }
        at = scm.next.get();
    }
}

/// Move `scm` to the tail of `m`'s list so subsequent scans visit other
/// maps before retrying `scm`.
pub fn move_to_tail(m: &mut super::Master, scm: &Scm) {
    let ptr = core::ptr::from_ref(scm).cast_mut();
    if m.tail == ptr {
        return;
    }
    let (prev, next) = (scm.prev.get(), scm.next.get());
    // SAFETY: maps on the list are live under the lock.
    unsafe {
        match prev.as_ref() {
            Some(p) => p.next.set(next),
            None => m.head = next,
        }
        if let Some(n) = next.as_ref() {
            n.prev.set(prev);
        }
        let old_tail = m.tail;
        if let Some(t) = old_tail.as_ref() {
            t.next.set(ptr);
        } else {
            m.head = ptr;
        }
        scm.prev.set(old_tail);
        scm.next.set(core::ptr::null_mut());
        m.tail = ptr;
    }
}

/// Traverse every map currently on `m`'s list at most once, rotating any
/// map for which `f` returns `true` to the tail for round-robin fairness.
pub fn scan_fair(m: &mut super::Master, mut f: impl FnMut(&Scm) -> bool) {
    let orig_tail = m.tail;
    if orig_tail.is_null() {
        return;
    }
    let mut at = m.head;
    // SAFETY: maps on the list are live under the lock; reading `next`
    // before moving `scm` to the tail preserves the snapshot order.
    while let Some(scm) = unsafe { at.as_ref() } {
        let next = scm.next.get();
        let is_last = core::ptr::eq(scm, orig_tail);
        if f(scm) {
            move_to_tail(m, scm);
        }
        if is_last {
            break;
        }
        at = next;
    }
}

/// Take `scm` off the list.
fn unlink(m: &mut super::Master, scm: &Scm) {
    let (prev, next) = (scm.prev.get(), scm.next.get());
    // SAFETY: as in `link`.
    unsafe {
        match prev.as_ref() {
            Some(p) => p.next.set(next),
            None => m.head = next,
        }
        match next.as_ref() {
            Some(n) => n.prev.set(prev),
            None => m.tail = prev,
        }
    }
    scm.next.set(core::ptr::null_mut());
    scm.prev.set(core::ptr::null_mut());
}

/// [`CcInitializeCacheMapEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccinitializecachemapex):
/// initialize caching for `file`, returning `1` on success or `0` on failure
/// instead of raising an exception.
///
/// # Safety
/// As `CcInitializeCacheMap`.
pub unsafe extern "C" fn CcInitializeCacheMapEx(
    file: *mut FILE_OBJECT,
    sizes: *const CC_FILE_SIZES,
    pin_access: u8,
    callbacks: *const CACHE_MANAGER_CALLBACKS,
    context: *mut c_void,
    _flags: u32,
) -> u8 {
    if file.is_null() || sizes.is_null() {
        return 0;
    }
    // SAFETY: per caller contract.
    let sz = unsafe { sizes.read_unaligned() };
    // SAFETY: per caller contract.
    let r = unsafe { initialize(file, &sz, pin_access != 0, callbacks, context) };
    u8::from(r.is_ok())
}

/// What `CcInitializeCacheMap` is entered as (`nk_with_caller_context`):
/// the fourth argument is the callbacks, the fifth the lazy-write
/// context.
///
/// # Safety
/// Called by a file system as `CcInitializeCacheMap`, at
/// `PASSIVE_LEVEL`, with `context` from `nk_with_caller_context`.
#[unsafe(no_mangle)]
unsafe extern "C" fn nk_cc_initialize_cache_map(
    file: *mut FILE_OBJECT,
    sizes: *const CC_FILE_SIZES,
    pin_access: u8,
    context: *mut Context,
) {
    // SAFETY: per the contract.
    unsafe {
        let callbacks = fourth_argument(&*context) as *const CACHE_MANAGER_CALLBACKS;
        let lazy = stack_argument(&*context, 4) as *mut c_void;
        let sizes = sizes.read_unaligned();
        let r = initialize(file, &sizes, pin_access != 0, callbacks, lazy);
        or_raise(context, r);
    }
}

/// `CcInitializeCacheMap`.
///
/// # Safety
/// `file` is a live file object whose section object pointers and FCB
/// header the file system set up.
unsafe fn initialize(
    file: *mut FILE_OBJECT,
    sizes: &CC_FILE_SIZES,
    pin_access: bool,
    callbacks: *const CACHE_MANAGER_CALLBACKS,
    lazy_context: *mut c_void,
) -> Result<(), NTSTATUS> {
    crate::ke::irql::expect_passive("CcInitializeCacheMap");
    if sizes.AllocationSize < 0 || sizes.FileSize < 0 || sizes.ValidDataLength < 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    // SAFETY: per the contract.
    let sop = unsafe { (*file).SectionObjectPointer }.cast::<SECTION_OBJECT_POINTERS>();
    let fresh = new_scm(sop, callbacks, lazy_context);
    let spare = alloc_in_pool(new_pcm(file, core::ptr::null_mut()), TAG_PCM);
    let free_unused = |fresh: *mut Scm, spare: *mut Pcm| {
        if !fresh.is_null() {
            // SAFETY: a block of this call nothing else has seen.
            unsafe { free_in_pool(fresh) };
        }
        if !spare.is_null() {
            // SAFETY: as above.
            unsafe { free_in_pool(spare) };
        }
    };
    if fresh.is_null() || spare.is_null() {
        free_unused(fresh, spare);
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    // Find the map, or install the fresh one, holding a reference.
    let (scm_ptr, created) = loop {
        let mut m = MASTER.lock();
        // SAFETY: the file system's block; the field is the cache
        // manager's, under the lock.
        let existing = unsafe { (*sop).SharedCacheMap }.cast::<Scm>();
        // SAFETY: a map named by the pointer is live under the lock.
        match unsafe { existing.as_ref() } {
            None => {
                // SAFETY: the fresh map, not yet seen by anyone else.
                let s = unsafe { &*fresh };
                if pin_access {
                    s.set_flags(s.flags() | flag::PIN_ACCESS);
                }
                link(&mut m, s);
                // SAFETY: as above.
                unsafe { (*sop).SharedCacheMap = fresh.cast() };
                break (fresh, true);
            }
            Some(s) if s.flags() & (flag::BEING_CREATED | flag::BEING_DELETED) != 0 => {
                wait_lifecycle(m, sop);
            }
            Some(s) => {
                s.refs.set(s.refs.get() + 1);
                break (existing, false);
            }
        }
    };
    let result = {
        // SAFETY: `scm_ptr` is either freshly installed (`BEING_CREATED`) or
        // pinned by our `refs` increment above.
        let scm = unsafe { &*scm_ptr };
        if created {
            create(scm, file, sizes)
        } else {
            extend_for(scm, sizes.AllocationSize as u64)
        }
    };
    if let Err(status) = result {
        if created {
            // SAFETY: no `&Scm` reference is alive; we own the `BEING_CREATED` map.
            unsafe { abandon(scm_ptr) };
        } else {
            // SAFETY: `scm_ptr` is still pinned by our `refs` increment.
            release(unsafe { &*scm_ptr });
        }
        free_unused(
            if created {
                core::ptr::null_mut()
            } else {
                fresh
            },
            spare,
        );
        return Err(status);
    }
    // SAFETY: `scm_ptr` is live (`BEING_CREATED` cleared or pinned by our ref).
    let scm = unsafe { &*scm_ptr };
    // The file object's private map.
    let used_spare = {
        let _m = MASTER.lock();
        // SAFETY: the file object's field is the cache manager's.
        let has = unsafe { !(*file).PrivateCacheMap.is_null() };
        let mut used_spare = false;
        if !has {
            let pcm = if scm.pcm_used.get() {
                used_spare = true;
                spare
            } else {
                scm.pcm_used.set(true);
                core::ptr::from_ref(&scm.pcm).cast_mut()
            };
            // SAFETY: a private map not yet on any list, ours.
            unsafe {
                let p = &*pcm;
                p.file_object.set(file);
                p.scm.set(core::ptr::from_ref(scm).cast_mut());
                p.next.set(scm.privates.get());
                scm.privates.set(pcm);
                (*file).PrivateCacheMap = pcm.cast();
            }
            scm.open_count.set(scm.open_count.get() + 1);
        }
        let open_count = scm.open_count.get();
        scm.refs.set(scm.refs.get() - 1);
        (used_spare, open_count)
    };
    let (used_spare, open_count) = used_spare;
    free_unused(
        if created {
            core::ptr::null_mut()
        } else {
            fresh
        },
        if used_spare {
            core::ptr::null_mut()
        } else {
            spare
        },
    );
    trace(format_args!(
        "initialize {file:p}: map {:p}{}, open {open_count}",
        core::ptr::from_ref(scm),
        if created { " (new)" } else { "" },
    ));
    Ok(())
}

/// Make a fresh map's section and the rest, with no lock held.
fn create(scm: &Scm, file: *mut FILE_OBJECT, sizes: &CC_FILE_SIZES) -> Result<(), NTSTATUS> {
    // SAFETY: the caller's live file object.
    let write_access = unsafe { (*file).WriteAccess } != 0;
    let size = nk_cc::first_section_size(sizes.AllocationSize as u64, write_access);
    let section = section::create_cache_manager_section(file, size).map_err(|status| {
        nk_fsrtl::status::normalize(status as u32, super::STATUS_UNEXPECTED_MM_CREATE_ERR as u32)
            as NTSTATUS
    })?;
    let size = section.size();
    // SAFETY: the map is ours until it is no longer being created.
    unsafe { *scm.section.get() = Some(section) };
    vacb::make_index(scm, size)?;
    // SAFETY: the caller's live file object.
    unsafe { object::reference(file.cast()) };
    // SAFETY: `file` is the caller's live `FILE_OBJECT`.
    let (flags2, stream) = unsafe { Scm::file_kind(file) };
    let mut flags = 0;
    if flags2 & FSRTL_FLAG2_DO_MODIFIED_WRITE == 0 && stream {
        section::disable_modified_write(scm.sop);
        flags |= flag::MODIFIED_WRITE_DISABLED;
    }
    let waiters = {
        let mut m = MASTER.lock();
        scm.file_object.set(file);
        scm.section_size
            .store(size, core::sync::atomic::Ordering::Release);
        scm.file_size
            .store(sizes.FileSize, core::sync::atomic::Ordering::Release);
        scm.valid_data_length
            .store(sizes.ValidDataLength, core::sync::atomic::Ordering::Release);
        scm.valid_data_goal
            .store(sizes.ValidDataLength, core::sync::atomic::Ordering::Release);
        scm.set_flags((scm.flags() | flags) & !flag::BEING_CREATED);
        // SAFETY: queued waiters are live under `MASTER`.
        unsafe { m.take_waiters_for(scm.sop) }
    };
    // SAFETY: waiters were detached exclusively by `take_waiters_for`.
    unsafe { wake_lifecycle_waiters(waiters) };
    Ok(())
}

/// Undo a map whose creation failed: out of `SharedCacheMap` and freed.
///
/// # Safety
/// `scm_ptr` is a `BEING_CREATED` `Scm` owned exclusively by this call; no
/// `&Scm` reference may be live across this call (`FSCC-1`).
unsafe fn abandon(scm_ptr: *mut Scm) {
    let (waiters, file) = {
        // SAFETY: `scm_ptr` is live until `free_in_pool` below.
        let scm = unsafe { &*scm_ptr };
        let waiters = {
            let mut m = MASTER.lock();
            unlink(&mut m, scm);
            // SAFETY: the file system's block; the field is ours, under the
            // lock.
            unsafe { (*scm.sop).SharedCacheMap = core::ptr::null_mut() };
            // SAFETY: queued waiters are live under `MASTER`.
            unsafe { m.take_waiters_for(scm.sop) }
        };
        let file = scm.file_object.get();
        vacb::drop_index(scm);
        (waiters, file)
    };
    // SAFETY: nobody finds the map any more and all `&Scm` borrows ended above.
    unsafe { free_in_pool(scm_ptr) };
    // SAFETY: waiters were detached exclusively by `take_waiters_for`.
    unsafe { wake_lifecycle_waiters(waiters) };
    if !file.is_null() {
        // SAFETY: the reference `create` took.
        unsafe { object::dereference(file.cast()) };
    }
}

/// Give back a reference a call took on a map.
fn release(scm: &Scm) {
    let _m = MASTER.lock();
    scm.refs.set(scm.refs.get() - 1);
}

/// Grow `scm`'s section for an allocation size, as `CcSetFileSizes`
/// does: to the size rounded up to 1 MiB, when it is larger.
pub fn extend_for(scm: &Scm, allocation: u64) -> Result<(), NTSTATUS> {
    if allocation <= scm.section_size.load(core::sync::atomic::Ordering::Acquire) {
        return Ok(());
    }
    let size = nk_cc::extended_section_size(allocation);
    let grown = section::extend_section(scm.section(), size).map_err(|status| {
        nk_fsrtl::status::normalize(status as u32, super::STATUS_UNEXPECTED_MM_EXTEND_ERR as u32)
            as NTSTATUS
    })?;
    vacb::grow_index(scm, grown)?;
    let _m = MASTER.lock();
    let cur = scm.section_size.load(core::sync::atomic::Ordering::Acquire);
    scm.section_size
        .store(cur.max(grown), core::sync::atomic::Ordering::Release);
    Ok(())
}

/// [`CcUninitializeCacheMap`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccuninitializecachemap):
/// the file object no longer caches the file. TRUE only when the shared
/// cache map was deleted in this call; `event`, if given, is signalled
/// once, when the shared cache map is deleted (at once if the file was
/// not cached).
///
/// # Safety
/// `file` is a live file object; `truncate` null or readable; `event`
/// null or an initialised `CACHE_UNINITIALIZE_EVENT` that stays valid
/// until signalled. At `PASSIVE_LEVEL`.
pub unsafe extern "C" fn CcUninitializeCacheMap(
    file: *mut FILE_OBJECT,
    truncate: *const i64,
    event: *mut CACHE_UNINITIALIZE_EVENT,
) -> u8 {
    crate::ke::irql::expect_passive("CcUninitializeCacheMap");
    // SAFETY: per the contract.
    let truncate = unsafe { truncate.as_ref() }.copied();
    // SAFETY: per the contract.
    let sop = unsafe { (*file).SectionObjectPointer }.cast::<SECTION_OBJECT_POINTERS>();
    let mut freed_pcm = core::ptr::null_mut();
    let outcome = loop {
        let mut m = MASTER.lock();
        // SAFETY: as in `initialize`.
        let scm = unsafe { sop.as_ref() }
            .map_or(core::ptr::null_mut(), |s| s.SharedCacheMap.cast::<Scm>());
        // SAFETY: as in `initialize`.
        match unsafe { scm.as_ref() } {
            None => break None,
            Some(s) if s.flags() & (flag::BEING_CREATED | flag::BEING_DELETED) != 0 => {
                wait_lifecycle(m, sop);
                continue;
            }
            Some(scm) => {
                // SAFETY: the file object's field is the cache manager's.
                let pcm = unsafe { (*file).PrivateCacheMap }.cast::<Pcm>();
                // SAFETY: a private map the field names is live.
                if let Some(p) = unsafe { pcm.as_ref() } {
                    if !core::ptr::eq(p.scm.get(), scm) || p.file_object.get() != file {
                        drop(m);
                        cache_manager_bugcheck(format_args!(
                            "the private cache map of {file:p} is not its file's (0x994)"
                        ));
                    }
                    unlink_pcm(scm, pcm);
                    // SAFETY: as above.
                    unsafe { (*file).PrivateCacheMap = core::ptr::null_mut() };
                    scm.open_count.set(scm.open_count.get() - 1);
                    if core::ptr::eq(pcm, &raw const scm.pcm) {
                        scm.pcm_used.set(false);
                    } else {
                        freed_pcm = pcm;
                    }
                }
                if let Some(t) = truncate
                    && scm.file_size.load(core::sync::atomic::Ordering::Acquire) > t
                {
                    scm.file_size
                        .store(t, core::sync::atomic::Ordering::Release);
                    scm.set_flags(scm.flags() | flag::TRUNCATE_REQUIRED);
                }
                let dirty_pages = {
                    let _d = super::DIRTY.lock();
                    scm.dirty_pages.load(core::sync::atomic::Ordering::Acquire)
                };
                let f = scm.flags();
                let state = uninit::State {
                    open_count: scm.open_count.get(),
                    dirty_pages,
                    write_queued: f & flag::WRITE_QUEUED != 0,
                    pin_access: f & flag::PIN_ACCESS != 0,
                    truncate: truncate.is_some(),
                };
                let outcome = match uninit::decide(&state) {
                    Outcome::DeleteNow if scm.refs.get() == 0 => {
                        begin_delete(&mut m, scm);
                        Outcome::DeleteNow
                    }
                    Outcome::DeleteNow => Outcome::Lazy,
                    other => other,
                };
                if outcome != Outcome::DeleteNow && !event.is_null() {
                    // SAFETY: the caller's event, valid until signalled.
                    unsafe { (*event).Next = scm.uninit_events.get() };
                    scm.uninit_events.set(event);
                }
                break Some((core::ptr::from_ref(scm).cast_mut(), outcome));
            }
        }
    };
    if !freed_pcm.is_null() {
        // SAFETY: off every list, nothing names it.
        unsafe { free_in_pool(freed_pcm) };
    }
    let deleted = match outcome {
        None => {
            if let Some(t) = truncate {
                flush::purge_section(sop, Some((t as u64, 0)), false);
            }
            if !event.is_null() {
                // SAFETY: the caller's event.
                unsafe { signal(event) };
            }
            false
        }
        Some((scm_ptr, Outcome::DeleteNow)) => {
            // SAFETY: `begin_delete` detached `scm_ptr` under `MASTER` and no
            // `&Scm` reference survives into `delete` (`FSCC-1`).
            unsafe { delete(scm_ptr) };
            if !event.is_null() {
                // SAFETY: as above.
                unsafe { signal(event) };
            }
            true
        }
        Some((_, Outcome::Lazy)) => {
            super::lazy::schedule_scan();
            false
        }
        Some(_) => false,
    };
    trace(format_args!(
        "uninitialize {file:p}: {}",
        if deleted { "deleted" } else { "kept" }
    ));
    u8::from(deleted)
}

/// Signal an uninitialize event.
///
/// # Safety
/// `event` is a live `CACHE_UNINITIALIZE_EVENT`.
unsafe fn signal(event: *mut CACHE_UNINITIALIZE_EVENT) {
    // SAFETY: per the contract.
    unsafe { crate::ke::wait::KeSetEvent(&raw mut (*event).Event, 0, 0) };
}

/// Take `pcm` off `scm`'s list, under the lock.
fn unlink_pcm(scm: &Scm, pcm: *mut Pcm) {
    let mut at = &scm.privates;
    // SAFETY: private maps on the list are live under the lock.
    while let Some(p) = unsafe { at.get().as_ref() } {
        if core::ptr::eq(p, pcm) {
            at.set(p.next.get());
            return;
        }
        at = &p.next;
    }
}

/// Start deleting `scm`, under the lock: nobody else finds it to use.
pub fn begin_delete(m: &mut super::Master, scm: &Scm) {
    scm.set_flags(scm.flags() | flag::BEING_DELETED);
    unlink(m, scm);
}

/// `CcDeleteSharedCacheMap`, once [`begin_delete`] ran: take back the
/// views, purge from the file size if it was truncated, free the BCBs,
/// clear `SharedCacheMap`, signal the uninitialize events, free the
/// map, and drop the reference on the file object last (which may send
/// its file system the close).
///
/// # Safety
/// `scm_ptr` was detached via [`begin_delete`] and is exclusively owned by
/// this deletion; no `&Scm` reference may remain live across this call (`FSCC-1`).
pub unsafe fn delete(scm_ptr: *mut Scm) {
    let (waiters, file) = {
        // SAFETY: `scm_ptr` is live until `free_in_pool` after this scope ends.
        let scm = unsafe { &*scm_ptr };
        vacb::unmap_views(scm, 0, Busy::Wait);
        if scm.flags() & flag::TRUNCATE_REQUIRED != 0 {
            flush::purge_section(
                scm.sop,
                Some((
                    scm.file_size.load(core::sync::atomic::Ordering::Acquire) as u64,
                    0,
                )),
                false,
            );
        }
        super::pin::delete_bcbs(scm);
        vacb::drop_index(scm);
        // SAFETY: the deletion owns the map now; nothing maps it.
        let section = unsafe { (*scm.section.get()).take() };
        drop(section);
        let (events, waiters) = {
            let mut m = MASTER.lock();
            // SAFETY: the file system's block; the field is ours.
            unsafe { (*scm.sop).SharedCacheMap = core::ptr::null_mut() };
            (
                scm.uninit_events.replace(core::ptr::null_mut()),
                // SAFETY: queued waiters are live under `MASTER`.
                unsafe { m.take_waiters_for(scm.sop) },
            )
        };
        let mut event = events;
        while !event.is_null() {
            // SAFETY: each event on the chain is its caller's, valid until
            // signalled; its link is read before.
            unsafe {
                let next = (*event).Next;
                signal(event);
                event = next;
            }
        }
        let file = scm.file_object.get();
        trace(format_args!("delete map {scm_ptr:p} of {file:p}"));
        (waiters, file)
    };
    // SAFETY: off the list, out of `SharedCacheMap`, and all `&Scm` borrows ended above.
    unsafe { free_in_pool(scm_ptr) };
    // Wake lifecycle waiters before dropping the file reference (which may
    // call into the file system for IRP_MJ_CLOSE) so waiters never block on
    // file-system callbacks or FCB locks.
    // SAFETY: waiters were detached exclusively by `take_waiters_for`.
    unsafe { wake_lifecycle_waiters(waiters) };
    // SAFETY: the reference `create` took.
    unsafe { object::dereference(file.cast()) };
}
