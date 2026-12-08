//! Writing, purging and truncating a file's data section: what the
//! cache manager and file systems ask of it beyond mapping it.
//!
//! A flush writes the range's modified pages with synchronous paging
//! writes (`io::paging`), runs of at most 16 contiguous pages each,
//! with `ETHREAD.CacheManagerActive` set as `MmFlushSection` sets it,
//! so the file system knows the write for the cache manager's own
//! (`MmIsRecursiveIoFault`). A page is clean from the moment its write
//! starts (its view entry's dirty bit cleared, its translation dropped);
//! one written again meanwhile is dirty again. A failed write leaves its
//! pages modified, and a write that failed for want of memory or over a
//! bad sector is tried again page by page (`MiIsRetryIoStatus`).

use super::fault::PagingMdl;
use super::pfn::{self, Guard, PfnLock};
use super::pool::PoolBox;
use super::section::{self, ControlArea, FlushHold, Sop, SubsectionHold};
use super::{PAGE_SIZE, Pfn};
use crate::arch;
use crate::object::object::ObRef;
use core::mem::MaybeUninit;
use core::sync::atomic::Ordering;
use nk_kcore::PeekPtr;
use nk_memory::pfn::{Location, flag};
use nk_memory::pt::Arch;
use nk_memory::pte::{self, Proto};
use nk_memory::section::{self as rule, GatherResult, GatherSlot};
use nk_ntabi::io::{FILE_OBJECT, IO_STATUS_BLOCK, MDL, SECTION_OBJECT_POINTERS};
use nk_ntabi::ke::KEVENT;
use nk_ntabi::status::*;
use nk_ntabi::thread::CACHE_MANAGER_ACTIVE;

/// The pages `range` (offset and length; `None`: all) covers of a
/// section of `size` bytes, as `(subsection, first page, end page)`
/// runs.
fn runs(range: Option<(u64, u32)>, size: u64) -> impl Iterator<Item = (usize, usize, usize)> {
    rule::subsection_runs(range, size)
}

/// `MmPurgeSection`: discard the pages `range` covers of the file's data
/// section, modified ones too, so that the next access reads the file.
/// False, changing nothing, when Windows' rule refuses
/// (`MiCanFileBeTruncatedInternal` with the purge's checks: being made
/// or deleted, pages locked, and with `require_no_views` any view
/// mapped), or when a page in the range is under I/O. A page a
/// system-cache view maps is taken out of the view first. True if the
/// file has no data section.
pub(crate) fn purge_section(sop: Sop, range: Option<(u64, u32)>, require_no_views: bool) -> bool {
    let purged = {
        let mut g = pfn::lock();
        let ca_ptr = section::control_area(&g, sop).map(|ca| {
            let offset = range.map_or(0, |(offset, _)| offset);
            let ok = rule::can_truncate(&ca.counts(&g), Some(offset), true, !require_no_views);
            (ok, core::ptr::from_ref(ca).cast_mut())
        });
        match ca_ptr {
            None => true,
            Some((false, _)) => false,
            Some((true, ca_ptr)) => {
                // SAFETY: `ca_ptr` is live under `pfn::lock()` (`g`).
                unsafe { purge(&mut g, ca_ptr, range) }
            }
        }
    };
    section::reap();
    section::trace(format_args!("purge {sop:p} {range:x?}: {purged}"));
    purged
}

/// Discard the pages of `ca_ptr` in `range`, once none is busy.
///
/// # Safety
/// `ca_ptr` is a live `ControlArea` guarded by `g`.
unsafe fn purge(g: &mut Guard, ca_ptr: *mut ControlArea, range: Option<(u64, u32)>) -> bool {
    // SAFETY: per the contract; `g` holds `pfn::lock()`.
    let ca = unsafe { &*ca_ptr };
    let size = ca.size.read(g);
    // Refuse before anything changes: a page under I/O or locked.
    for (i, lo, hi) in runs(range, size) {
        let ss = ca.subsection(g, i);
        // SAFETY: a subsection in the directory is live under the lock.
        let Some(ss) = (unsafe { ss.as_ref() }) else {
            continue;
        };
        for proto in &ss.protos[lo..hi] {
            let (Proto::Valid(frame) | Proto::Transition(frame)) = Proto::decode(proto.read(g))
            else {
                continue;
            };
            let e = pfn::frames(g).db.get(frame);
            if e.has(flag::READ_IN_PROGRESS | flag::WRITE_IN_PROGRESS)
                || e.ref_count() > u16::from(e.share_count() != 0)
            {
                return false;
            }
        }
    }
    let a = arch::pt_arch();
    let no_write = ca.no_write(g);
    // Pin `ca` across the purge loop so `page_left` cannot mark `ca` for
    // reaping before `WAS_PURGED` is recorded below.
    ca.flushes.update(g, |f| f + 1);
    for (i, lo, hi) in runs(range, size) {
        let ss = ca.subsection(g, i);
        // SAFETY: as above.
        let Some(ss) = (unsafe { ss.as_ref() }) else {
            continue;
        };
        // Pin `ss` across its `protos` loop so `page_left` cannot unlink or
        // enqueue `ss` while we are still iterating it.
        ss.views.update(g, |v| v + 1);
        let view = ss.view_va.read(g);
        for (j, proto) in ss.protos.iter().enumerate().take(hi).skip(lo) {
            let frame = match Proto::decode(proto.read(g)) {
                Proto::Valid(frame) => {
                    // Mapped by its cache view only: clear the view PTE when a
                    // view VA is still assigned.
                    if view != 0 {
                        let va = view + (j * PAGE_SIZE) as u64;
                        let entry = super::cache::entry_of(va);
                        let old = entry.swap(
                            pte::prototype_pointer(core::ptr::from_ref(proto).addr() as u64),
                            Ordering::AcqRel,
                        );
                        arch::flush_tlb_page(va);
                        let db = &mut pfn::frames(g).db;
                        if a.present(old) && a.dirty(old) {
                            db.mark_modified(frame);
                        }
                        if let Err(e) = db.unshare(frame, no_write, false) {
                            crate::debug::bugcheck(format_args!(
                                "mm: purging a mapped page: {}",
                                e.0
                            ));
                        }
                    }
                    frame
                }
                Proto::Transition(frame) => frame,
                _ => continue,
            };
            debug_assert!(matches!(
                pfn::frames(g).db.get(frame).location(),
                Location::Standby | Location::Modified | Location::ModifiedNoWrite
            ));
            let original = match pfn::frames(g).db.release(frame) {
                Ok((_, original)) => original,
                Err(e) => crate::debug::bugcheck(format_args!("mm: purging a page: {}", e.0)),
            };
            proto.set(g, original);
            pfn::give_back_released(g, frame);
            section::page_left(g, ss);
        }
        ss.views.update(g, |v| v - 1);
        section::unused_subsection(g, ss);
    }
    ca.flags.update(g, |f| f | rule::flag::WAS_PURGED);
    ca.flushes.update(g, |f| f - 1);
    let _ = section::check(g, ca);
    true
}

/// The most pages one flush write carries.
const WRITE_CLUSTER: usize = 16;
const TAG_FLUSH: u32 = u32::from_le_bytes(*b"MmFl");

/// How a flush acquires the file for the cache manager's flush, and
/// releases it (`FsRtlAcquireFileForCcFlushEx`, `FsRtlReleaseFileForCcFlush`):
/// the cache manager passes FsRtl's routines when `MmFlushSection` is
/// asked to acquire the file.
#[derive(Clone, Copy)]
pub(crate) struct FlushAcquire {
    pub acquire: unsafe fn(*mut FILE_OBJECT) -> NTSTATUS,
    pub release: unsafe fn(*mut FILE_OBJECT),
}

/// Owned pool-allocated paging MDL for one flush cluster.
type WriteMdl = PoolBox<PagingMdl<WRITE_CLUSTER>>;

/// `MmFlushSection`: write the modified pages `range` covers (`None`:
/// the whole section) to the file, and wait for the writes. With
/// `acquire`, the file is acquired around them. `Information` is the
/// bytes written; `Status` the first failure, or success. A file with no
/// data section has nothing to write.
pub(crate) fn flush_section(
    sop: Sop,
    range: Option<(u64, u32)>,
    acquire: Option<FlushAcquire>,
) -> IO_STATUS_BLOCK {
    let mut result = IO_STATUS_BLOCK {
        Status: STATUS_SUCCESS,
        Information: 0,
    };
    let (ca_hold, size) = {
        let mut g = pfn::lock();
        let Some(res) = section::with_control_area(&mut g, sop, |g, ca| {
            let size = ca.size.read(g);
            // The flush holds the control area, and with it the file.
            (FlushHold::acquire_locked(ca, g), size)
        }) else {
            return result;
        };
        res
    };
    struct CacheActiveGuard {
        thread: *mut u8,
        was: u8,
    }
    impl Drop for CacheActiveGuard {
        fn drop(&mut self) {
            // SAFETY: restores the current thread's own `CacheManagerActive` byte.
            unsafe {
                self.thread
                    .wrapping_add(CACHE_MANAGER_ACTIVE)
                    .write(self.was)
            };
        }
    }
    let thread = crate::kcore::pcr::current_thread();
    // SAFETY: updates only the current thread's own `CacheManagerActive` byte.
    let was = unsafe { thread.wrapping_add(CACHE_MANAGER_ACTIVE).replace(1) };
    let active = CacheActiveGuard { thread, was };
    // Wrap `FlushHold` and `CacheActiveGuard` in `drop_on_unwind` so a driver
    // SEH unwind out of acquire/flush/release releases `ca.flushes` and
    // restores `CACHE_MANAGER_ACTIVE`. `WriteMdl` intentionally stays uncovered
    // across `flush_subsection` because an in-flight paging write IRP points to
    // its MDL and must not see a freed buffer if a driver raises mid-I/O.
    crate::kcore::seh::drop_on_unwind((ca_hold, active), |(ca_hold, _active)| {
        let Some(file) = ca_hold.as_ref().file_ref() else {
            return;
        };
        // SAFETY: `file` is pinned by `ca_hold` for the duration of this flush.
        let status = acquire.map_or(STATUS_SUCCESS, |a| unsafe { (a.acquire)(file.as_ptr()) });
        if nt_error(status) {
            result.Status = status;
        } else {
            let Ok(mut block) = PoolBox::try_new(TAG_FLUSH, PagingMdl::new_zeroed()) else {
                result.Status = STATUS_INSUFFICIENT_RESOURCES;
                if let Some(a) = acquire {
                    // SAFETY: `file` was acquired above and remains pinned by `ca_hold`.
                    unsafe { (a.release)(file.as_ptr()) };
                }
                return;
            };
            for (i, lo, hi) in runs(range, size) {
                flush_subsection(ca_hold, file, i, lo, hi, &mut block, &mut result);
            }
            drop(block);
            if let Some(a) = acquire {
                // SAFETY: `file` was acquired above and remains pinned by `ca_hold`.
                unsafe { (a.release)(file.as_ptr()) };
            }
        }
    });
    section::trace(format_args!(
        "flush {sop:p} {range:x?}: {:#x}, {:#x} bytes",
        result.Status, result.Information
    ));
    result
}

/// A thread waiting for an in-flight flush write (`WRITE_IN_PROGRESS`) to
/// finish, living on the sleeper's stack until signalled.
pub(super) struct FlushWaiter {
    next: *mut FlushWaiter,
    event: *mut KEVENT,
}

/// Detached list of [`FlushWaiter`]s taken under `pfn::lock()` to be woken
/// once the lock is released.
///
/// # Invariants
/// Every node reachable from `0` lives on a sleeping thread's stack until
/// [`Self::wake`] signals its event.
#[must_use]
pub(super) struct FlushWaiters(*mut FlushWaiter);

impl FlushWaiters {
    /// Signal every detached waiter outside `pfn::lock()`.
    pub(super) fn wake(self) {
        let mut head = self.0;
        while !head.is_null() {
            let (next, event) = {
                // SAFETY: each waiter lives on its sleeper's stack until signalled;
                // read both fields before waking.
                let w = unsafe { &*head };
                (w.next, w.event)
            };
            // SAFETY: `event` was initialized on the sleeper's stack before linking.
            unsafe { crate::kcore::wait::set_event_raw(event, 0) };
            head = next;
        }
    }
}

static FLUSH_WAITERS: PeekPtr<FlushWaiter, PfnLock> = PeekPtr::new(core::ptr::null_mut());

/// Detach every queued flush waiter under the PFN lock so the caller can
/// signal them after dropping the lock via [`FlushWaiters::wake`].
pub(super) fn take_flush_waiters(g: &mut Guard) -> FlushWaiters {
    FlushWaiters(FLUSH_WAITERS.replace(g, core::ptr::null_mut()))
}

/// Write the modified pages `lo..hi` of subsection `i` of `ca`.
fn flush_subsection(
    ca: &FlushHold,
    file: &ObRef<FILE_OBJECT>,
    i: usize,
    lo: usize,
    hi: usize,
    mdl: &mut WriteMdl,
    result: &mut IO_STATUS_BLOCK,
) {
    let ss_hold = {
        let mut g = pfn::lock();
        let Some(hold) = SubsectionHold::acquire_existing(ca.as_ref(), &mut g, i) else {
            return;
        };
        hold
    };
    let first_page = ss_hold.as_ref().first_page;
    let ss_hold =
        crate::kcore::seh::drop_on_unwind(core::cell::RefCell::new(Some(ss_hold)), |slot| {
            let (mut j, mut alone_until) = (lo, lo);
            while j < hi {
                let most = if j < alone_until { 1 } else { WRITE_CLUSTER };
                let mut event = MaybeUninit::<KEVENT>::uninit();
                let mut waiter = FlushWaiter {
                    next: core::ptr::null_mut(),
                    event: event.as_mut_ptr(),
                };
                let (start, view_va, frames_buf, nframes) = {
                    let borrow = slot.borrow();
                    let ss_hold = borrow.as_ref().expect("SubsectionHold held");
                    match gather(ss_hold, j, hi, most, &mut event, &mut waiter) {
                        Gathered::Run {
                            start,
                            view_va,
                            frames,
                            len,
                        } => (start, view_va, frames, len),
                        Gathered::Busy(at) => {
                            drop(borrow);
                            // Another write of the page is in flight: wait until it
                            // clears `WRITE_IN_PROGRESS` and signals `event`.
                            // SAFETY: `gather` initialised `event` and linked `waiter`
                            // under the PFN lock before releasing it.
                            unsafe {
                                crate::kcore::wait::wait(Some(event.as_mut_ptr().cast()), None)
                            };
                            j = at;
                            continue;
                        }
                        Gathered::Clean => break,
                    }
                };
                let frames = &frames_buf[..nframes];
                let status = write(ca, file, first_page, view_va, start, frames, mdl);
                let bytes_usize = frames.len() * PAGE_SIZE;
                let bytes = bytes_usize as u64;
                if !nt_error(status) {
                    result.Information += bytes_usize;
                } else if frames.len() > 1 && rule::is_retry_status(status, bytes) {
                    alone_until = start + frames.len();
                    j = start;
                    continue;
                } else if !nt_error(result.Status) {
                    result.Status = status;
                }
                j = start + frames.len();
            }
            slot.borrow_mut().take().expect("SubsectionHold held")
        });
    let mut g = pfn::lock();
    ss_hold.release_locked(&mut g);
}

enum Gathered {
    /// A run of modified pages, each held and marked as being written:
    /// its first page, snapshot `view_va`, and fixed frame buffer.
    Run {
        start: usize,
        view_va: u64,
        frames: [Pfn; WRITE_CLUSTER],
        len: usize,
    },
    /// The page at this index is being written by another flush; the
    /// caller's waiter has been linked and must be waited on.
    Busy(usize),
    /// No modified page from where the search began.
    Clean,
}

/// From page `j` on (before `hi`), the first run of at most `most`
/// modified pages, taken for writing.
fn gather(
    ss_hold: &SubsectionHold,
    j: usize,
    hi: usize,
    most: usize,
    event: &mut MaybeUninit<KEVENT>,
    waiter: &mut FlushWaiter,
) -> Gathered {
    // Declared before `pfn::lock()` so LIFO drop always releases `pfn::lock()`
    // before issuing the cross-CPU TLB shootdown on every exit path.
    let mut tlb = super::TlbBatch::new();
    let a = arch::pt_arch();
    let mut g = pfn::lock();
    let ss = ss_hold.as_ref();
    let view = ss.view_va.read(&g);
    let selection = rule::select_write_cluster::<WRITE_CLUSTER>(j, hi, most, |idx| {
        let frame = match Proto::decode(ss.protos[idx].read(&g)) {
            Proto::Valid(frame) => {
                if view != 0 {
                    // The view's record of writes goes to the PFN entry.
                    let va = view + (idx * PAGE_SIZE) as u64;
                    let entry = super::cache::entry_of(va);
                    let e = entry.load(Ordering::Acquire);
                    if a.present(e) && a.dirty(e) {
                        entry.store(a.clean(e), Ordering::Release);
                        tlb.note_page(va);
                        pfn::frames(&mut g).db.mark_modified(frame);
                    }
                }
                Some(frame)
            }
            Proto::Transition(frame) => Some(frame),
            _ => None,
        };
        let Some(frame) = frame else {
            return GatherSlot::Skip;
        };
        let e = *pfn::frames(&mut g).db.get(frame);
        if e.has(flag::WRITE_IN_PROGRESS) {
            GatherSlot::WriteInProgress
        } else if e.has(flag::MODIFIED) && !e.has(flag::READ_IN_PROGRESS) {
            GatherSlot::Dirty(frame)
        } else {
            GatherSlot::Skip
        }
    });
    match selection {
        GatherResult::Busy(at) => {
            let prev = FLUSH_WAITERS.get(&g);
            waiter.next = prev;
            // SAFETY: `event` and `waiter` live on the caller's stack
            // until signalled after `WRITE_IN_PROGRESS` clears.
            unsafe {
                crate::kcore::wait::init_event_raw(
                    event.as_mut_ptr(),
                    crate::kcore::EventKind::Notification,
                    false,
                );
            }
            FLUSH_WAITERS.set(&mut g, core::ptr::from_mut(waiter));
            drop(g);
            drop(tlb);
            Gathered::Busy(at)
        }
        GatherResult::Clean => {
            drop(g);
            drop(tlb);
            Gathered::Clean
        }
        GatherResult::Run { start, frames, len } => {
            let db = &mut pfn::frames(&mut g).db;
            for &frame in &frames[..len] {
                if let Err(e) = db.begin_write(frame, true) {
                    crate::debug::bugcheck(format_args!("mm: flushing a page: {}", e.0));
                }
            }
            drop(g);
            drop(tlb);
            Gathered::Run {
                start,
                view_va: view,
                frames,
                len,
            }
        }
    }
}

/// Write `frames`, pages `start..` of `ss`, and settle them by the
/// result. Returns the write's status.
fn write(
    ca: &FlushHold,
    file: &ObRef<FILE_OBJECT>,
    first_page: u64,
    view_va: u64,
    start: usize,
    frames: &[Pfn],
    mdl_buf: &mut WriteMdl,
) -> NTSTATUS {
    let file_ptr = file.as_ptr();
    let offset = (first_page + start as u64) * PAGE_SIZE as u64;
    let mut event = core::mem::MaybeUninit::<KEVENT>::zeroed();
    let mut iosb = IO_STATUS_BLOCK {
        Status: STATUS_PENDING,
        Information: 0,
    };
    section::trace(format_args!(
        "write {file_ptr:p} at {offset:#x}, {} pages",
        frames.len()
    ));
    mdl_buf.prepare_write(view_va + (start * PAGE_SIZE) as u64, frames);
    // SAFETY: `event` lives on this stack until the synchronous write completes.
    unsafe {
        crate::kcore::wait::init_event_raw(
            event.as_mut_ptr(),
            crate::kcore::EventKind::Notification,
            false,
        );
    }
    // SAFETY: the flush's own `PagingMdl` describes frames pinned by `begin_write`;
    // the event and status block live on this stack until the event is signalled.
    let sent = unsafe {
        crate::io::paging::synchronous_page_write(
            file_ptr,
            mdl_buf.as_mdl_ptr(),
            offset as i64,
            event.as_mut_ptr(),
            &raw mut iosb,
            0,
        )
    };
    if sent == STATUS_PENDING {
        // SAFETY: `event` was initialized above and will be signalled on IRP completion.
        unsafe { crate::kcore::wait::wait(Some(event.as_mut_ptr().cast()), None) };
    }
    let status = iosb.Status;
    mdl_buf.unmap_system();
    let waiters = {
        let mut g = pfn::lock();
        let no_write = ca.as_ref().no_write(&g);
        for &frame in frames {
            let db = &mut pfn::frames(&mut g).db;
            db.finish_write(frame, nt_error(status));
            if let Err(e) = db.dereference(frame, no_write, false) {
                crate::debug::bugcheck(format_args!("mm: a flush write finished: {}", e.0));
            }
        }
        take_flush_waiters(&mut g)
    };
    waiters.wake();
    status
}

/// `MmCanFileBeTruncated`: whether the file may be cut to `new_size`
/// (`None`: to no size the caller names), by Windows' rule: false if an
/// active image section is mapped; true with no data section; false while it
/// is being made or deleted, while a page is locked (unless only the cache
/// manager writes it); true with no user reference; else only for a size at
/// or beyond the section's end.
pub(crate) fn can_file_be_truncated(sop: Sop, new_size: Option<u64>) -> bool {
    let g = pfn::lock();
    if let Some(ica) = section::image_control_area(&g, sop)
        && (ica.mapped_views.read(&g) != 0 || ica.section_refs.read(&g) != 0)
    {
        return false;
    }
    section::control_area(&g, sop)
        .is_none_or(|ca| rule::can_truncate(&ca.counts(&g), new_size, false, false))
}

/// [`MmCanFileBeTruncated`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-mmcanfilebetruncated).
///
/// # Safety
/// `sop` is a file's section object pointers; `new_size` null or
/// readable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn MmCanFileBeTruncated(
    sop: *mut SECTION_OBJECT_POINTERS,
    new_size: *const i64,
) -> u8 {
    // SAFETY: `sop` is null or a live `SECTION_OBJECT_POINTERS` per caller contract.
    let sop = unsafe { Sop::from_driver(sop) };
    // SAFETY: `new_size` is null or readable per caller contract.
    let size = unsafe { new_size.as_ref() }.map(|&s| s.cast_unsigned());
    let Some(sop) = sop else {
        return 1;
    };
    u8::from(can_file_be_truncated(sop, size))
}

/// [`MmFlushImageSection`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-mmflushimagesection):
/// for `MmFlushForDelete` (0), false while the data section has user
/// references, is being made, or has pages locked, or while the image
/// section has active views or section references; for `MmFlushForWrite` (1),
/// false while the image section has active views or section references.
/// An idle image control area is scheduled for reaping and returns true.
///
/// # Safety
/// `sop` is a file's section object pointers.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn MmFlushImageSection(
    sop: *mut SECTION_OBJECT_POINTERS,
    flush_type: u32,
) -> u8 {
    const MM_FLUSH_FOR_DELETE: u32 = 0;
    // SAFETY: per the contract.
    let Some(sop) = (unsafe { Sop::from_driver(sop) }) else {
        return 1;
    };
    let mut reap_needed = false;
    let allowed = {
        let mut g = pfn::lock();
        if flush_type == MM_FLUSH_FOR_DELETE
            && let Some(ca) = section::control_area(&g, sop)
            && (ca.user_refs.read(&g) != 0
                || ca.flags.read(&g) & rule::flag::BEING_CREATED != 0
                || ca.locked_pages.read(&g) > 1)
        {
            return 0;
        }
        let ica_ptr =
            section::image_control_area(&g, sop).map(|ica| core::ptr::from_ref(ica).cast_mut());
        if let Some(ica_ptr) = ica_ptr {
            // SAFETY: `ica_ptr` is live under `pfn::lock()`.
            let ica = unsafe { &*ica_ptr };
            if ica.mapped_views.read(&g) != 0 || ica.section_refs.read(&g) != 0 {
                false
            } else {
                section::check_image(&mut g, ica);
                reap_needed = true;
                true
            }
        } else {
            true
        }
    };
    if reap_needed {
        section::reap();
    }
    u8::from(allowed)
}

/// [`MmForceSectionClosed`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-mmforcesectionclosed):
/// Attempt to close and discard idle data and image sections attached to `sop`.
fn force_section_closed(sop: Sop) -> bool {
    // First attempt to purge clean standby pages from the data section if no
    // sections or views hold it open.
    let can_try_data_purge = {
        let g = pfn::lock();
        section::control_area(&g, sop).is_some_and(|ca| {
            ca.section_refs.read(&g) == 0
                && ca.mapped_views.read(&g) == 0
                && ca.user_refs.read(&g) == 0
                && ca.flushes.read(&g) == 0
                && ca.locked_pages.read(&g) <= 1
        })
    };
    if can_try_data_purge {
        let _ = purge_section(sop, None, false);
    }
    let closed = {
        let mut g = pfn::lock();
        let ca_ptr = section::control_area(&g, sop).map(|ca| core::ptr::from_ref(ca).cast_mut());
        let data_gone = match ca_ptr {
            None => true,
            // SAFETY: `ca_ptr` is live under `pfn::lock()`.
            Some(ca) => section::check(&mut g, unsafe { &*ca }),
        };
        let ica_ptr =
            section::image_control_area(&g, sop).map(|ica| core::ptr::from_ref(ica).cast_mut());
        let image_gone = match ica_ptr {
            None => true,
            // SAFETY: `ica_ptr` is live under `pfn::lock()`.
            Some(ica) => section::check_image(&mut g, unsafe { &*ica }),
        };
        data_gone && image_gone
    };
    section::reap();
    closed
}

/// [`MmForceSectionClosed`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-mmforcesectionclosed):
/// attempt to close and discard idle data and image sections attached to `sop`.
///
/// # Safety
/// `sop` is a file's section object pointers.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn MmForceSectionClosed(
    sop: *mut SECTION_OBJECT_POINTERS,
    _delay_close: u8,
) -> u8 {
    // SAFETY: per the contract.
    let Some(sop) = (unsafe { Sop::from_driver(sop) }) else {
        return 1;
    };
    u8::from(force_section_closed(sop))
}

/// [`MmForceSectionClosedEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-mmforcesectionclosedex):
/// extended variant of [`MmForceSectionClosed`]. Reclaims both idle data and
/// image sections via [`MmForceSectionClosed`]; `_flags` is ignored because NK
/// checks both section pointers together.
///
/// # Safety
/// `sop` is a file's section object pointers.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn MmForceSectionClosedEx(
    sop: *mut SECTION_OBJECT_POINTERS,
    _flags: u32,
) -> u8 {
    // SAFETY: per caller contract.
    let Some(sop) = (unsafe { Sop::from_driver(sop) }) else {
        return 1;
    };
    u8::from(force_section_closed(sop))
}

/// [`MmDoesFileHaveUserWritableReferences`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-mmdoesfilehaveuserwritablereferences):
/// whether the data section has writable user views, as 1 or 0.
///
/// # Safety
/// `sop` is a file's section object pointers.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn MmDoesFileHaveUserWritableReferences(
    sop: *mut SECTION_OBJECT_POINTERS,
) -> u32 {
    // SAFETY: per the contract.
    let Some(sop) = (unsafe { Sop::from_driver(sop) }) else {
        return 0;
    };
    let g = pfn::lock();
    u32::from(section::control_area(&g, sop).is_some_and(|ca| ca.writable_user_refs.read(&g) != 0))
}

#[cfg(feature = "selftest")]
/// `MmOnlySystemCacheViewsPresent`: whether every view of the data
/// section is the system cache's.
pub(crate) fn only_system_cache_views(sop: Sop) -> bool {
    let g = pfn::lock();
    section::control_area(&g, sop)
        .is_none_or(|ca| ca.mapped_views.read(&g) == ca.cache_views.read(&g))
}

/// Frames the allocator can hand out now: free, or on standby.
pub(crate) fn available_pages() -> usize {
    let [free, standby, _, _] = pfn::counts();
    crate::rt::usize_from_u64(free + standby)
}

#[cfg(feature = "selftest")]
/// Where the page at an offset of a file is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FilePage {
    /// In the file only.
    Absent,
    /// In memory: its frame, where it is, whether it is modified, and
    /// its references.
    Resident {
        frame: Pfn,
        location: Location,
        modified: bool,
        references: u16,
    },
}

#[cfg(feature = "selftest")]
/// The page at `offset` of the file's data section, for tests and
/// traces.
pub(crate) fn page_of_file(sop: Sop, offset: u64) -> FilePage {
    let mut g = pfn::lock();
    let proto_raw = {
        let Some(ca) = section::control_area(&g, sop) else {
            return FilePage::Absent;
        };
        let (index, page) = rule::locate(offset);
        // SAFETY: live in the directory, under the lock.
        let Some(ss) = (unsafe { ca.subsection(&g, index).as_ref() }) else {
            return FilePage::Absent;
        };
        ss.protos[page].read(&g)
    };
    match Proto::decode(proto_raw) {
        Proto::Valid(frame) | Proto::Transition(frame) => {
            let e = *pfn::frames(&mut g).db.get(frame);
            FilePage::Resident {
                frame,
                location: e.location(),
                modified: e.has(flag::MODIFIED),
                references: e.ref_count(),
            }
        }
        _ => FilePage::Absent,
    }
}

/// [`MmQuerySystemSize`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmquerysystemsize):
/// `MmLargeSystem`, as the pinned kernel answers whatever the memory.
#[allow(non_snake_case)]
pub(crate) extern "C" fn MmQuerySystemSize() -> u32 {
    2
}

/// `MmMdlPageContentsState`: with `MdlPageContentsQuery` (2), whether
/// the MDL says its pages' contents are known (flag 0x4000); else set
/// (`MdlPageContentsValid`, 1) or clear (any other) that flag and return
/// the state given, as the pinned kernel does.
///
/// # Safety
/// `mdl` is a live MDL.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn MmMdlPageContentsState(mdl: *mut MDL, state: u32) -> u32 {
    const CONTENTS: i16 = 0x4000;
    // SAFETY: `mdl` is a live caller-owned `MDL` per caller contract.
    let mdl_ref = unsafe { &mut *mdl };
    if state == 2 {
        return u32::from(mdl_ref.MdlFlags & CONTENTS != 0);
    }
    if state == 1 {
        mdl_ref.MdlFlags |= CONTENTS;
    } else {
        mdl_ref.MdlFlags &= !CONTENTS;
    }
    state
}
