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

use super::pfn::{self, Guard, PfnLock};
use super::section::{self, ControlArea, FlushHold, Sop, SubsectionHold};
use super::{PAGE_SIZE, pool};
use crate::arch;
use crate::ob::object::ObRef;
use core::mem::MaybeUninit;
use core::ptr::NonNull;
use core::sync::atomic::Ordering;
use nk_ke::PeekPtr;
use nk_mm::pfn::{Location, flag};
use nk_mm::pt::Arch;
use nk_mm::pte::{self, Proto};
use nk_mm::section::{self as rule, SUBSECTION_PAGES};
use nk_ntabi::io::{FILE_OBJECT, IO_STATUS_BLOCK, MDL, MDL_PAGES_LOCKED, SECTION_OBJECT_POINTERS};
use nk_ntabi::ke::KEVENT;
use nk_ntabi::status::*;
use nk_ntabi::thread::CACHE_MANAGER_ACTIVE;

/// The pages `range` (offset and length; `None`: all) covers of a
/// section of `size` bytes, as `(subsection, first page, end page)`
/// runs.
fn runs(range: Option<(u64, u32)>, size: u64) -> impl Iterator<Item = (usize, usize, usize)> {
    let (start, end) = match range {
        Some((offset, 0)) => (offset, size),
        Some((offset, len)) => (offset, offset.saturating_add(u64::from(len)).min(size)),
        None => (0, size),
    };
    let first = start / PAGE_SIZE as u64;
    let last = end.div_ceil(PAGE_SIZE as u64);
    let per = SUBSECTION_PAGES as u64;
    (first / per..last.div_ceil(per)).map(move |i| {
        let lo = first.max(i * per) - i * per;
        let hi = last.min((i + 1) * per) - i * per;
        (i as usize, lo as usize, hi as usize)
    })
}

/// `MmPurgeSection`: discard the pages `range` covers of the file's data
/// section, modified ones too, so that the next access reads the file.
/// False, changing nothing, when Windows' rule refuses
/// (`MiCanFileBeTruncatedInternal` with the purge's checks: being made
/// or deleted, pages locked, and with `require_no_views` any view
/// mapped), or when a page in the range is under I/O. A page a
/// system-cache view maps is taken out of the view first. True if the
/// file has no data section.
pub fn purge_section(sop: Sop, range: Option<(u64, u32)>, require_no_views: bool) -> bool {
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
                            crate::kd::bugcheck(format_args!("mm: purging a mapped page: {}", e.0));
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
                Err(e) => crate::kd::bugcheck(format_args!("mm: purging a page: {}", e.0)),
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
pub struct FlushAcquire {
    pub acquire: unsafe fn(*mut FILE_OBJECT) -> NTSTATUS,
    pub release: unsafe fn(*mut FILE_OBJECT),
}

/// Owned pool-allocated MDL + trailing PFN slots for one flush cluster.
///
/// # Invariants
/// `0` points to a live `TAG_FLUSH` pool allocation of
/// `size_of::<MDL>() + WRITE_CLUSTER * 8` bytes.
struct WriteMdl(NonNull<MDL>);

impl WriteMdl {
    fn alloc() -> Option<Self> {
        let raw = pool::alloc_zeroed(size_of::<MDL>() + WRITE_CLUSTER * 8, TAG_FLUSH).cast::<MDL>();
        NonNull::new(raw).map(Self)
    }

    #[inline]
    fn as_ptr(&mut self) -> *mut MDL {
        self.0.as_ptr()
    }
}

impl Drop for WriteMdl {
    fn drop(&mut self) {
        // SAFETY: uniquely owned `TAG_FLUSH` pool block.
        let _ = unsafe { pool::free(self.0.as_ptr().cast()) };
    }
}

/// `MmFlushSection`: write the modified pages `range` covers (`None`:
/// the whole section) to the file, and wait for the writes. With
/// `acquire`, the file is acquired around them. `Information` is the
/// bytes written; `Status` the first failure, or success. A file with no
/// data section has nothing to write.
pub fn flush_section(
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
            // SAFETY: restores the current thread's own ETHREAD byte.
            unsafe { self.thread.add(CACHE_MANAGER_ACTIVE).write(self.was) };
        }
    }
    let thread = crate::ke::pcr::current_thread();
    // SAFETY: the current thread's own ETHREAD byte.
    let was = unsafe { thread.add(CACHE_MANAGER_ACTIVE).replace(1) };
    let active = CacheActiveGuard { thread, was };
    // Wrap `FlushHold` and `CacheActiveGuard` in `drop_on_unwind` so a driver
    // SEH unwind out of acquire/flush/release releases `ca.flushes` and
    // restores `CACHE_MANAGER_ACTIVE`. `WriteMdl` intentionally stays uncovered
    // across `flush_subsection` because an in-flight paging write IRP points to
    // its MDL and must not see a freed buffer if a driver raises mid-I/O.
    crate::ke::seh::drop_on_unwind((ca_hold, active), |(ca_hold, _active)| {
        let Some(file) = ca_hold.as_ref().file_ref() else {
            return;
        };
        // SAFETY: `file` is pinned by `ca_hold` for the duration of this flush.
        let status = acquire.map_or(STATUS_SUCCESS, |a| unsafe { (a.acquire)(file.as_ptr()) });
        if nt_error(status) {
            result.Status = status;
        } else {
            let Some(mut block) = WriteMdl::alloc() else {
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
            // SAFETY: each waiter lives on its sleeper's stack until signalled;
            // read `next` before waking.
            unsafe {
                let next = (*head).next;
                crate::ke::wait::set_event_raw((*head).event, 0);
                head = next;
            }
        }
    }
}

static FLUSH_WAITERS: PeekPtr<FlushWaiter, PfnLock> = PeekPtr::new(core::ptr::null_mut());

/// Link `waiter` onto [`FLUSH_WAITERS`] under the PFN lock.
///
/// # Safety
/// `waiter` lives on the caller's stack until detached and signalled.
unsafe fn enqueue_flush_waiter(g: &mut Guard, waiter: *mut FlushWaiter) {
    let prev = FLUSH_WAITERS.get(g);
    // SAFETY: per the contract for `waiter`; guarded by `PfnLock`.
    unsafe { (*waiter).next = prev };
    FLUSH_WAITERS.set(g, waiter);
}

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
    let ss_hold = crate::ke::seh::drop_on_unwind(Some(ss_hold), |slot| {
        let ss_hold = slot.as_ref().expect("SubsectionHold held");
        let first_page = ss_hold.as_ref().first_page;
        let (mut j, mut alone_until) = (lo, lo);
        while j < hi {
            let most = if j < alone_until { 1 } else { WRITE_CLUSTER };
            let mut event = MaybeUninit::<KEVENT>::uninit();
            let mut waiter = FlushWaiter {
                next: core::ptr::null_mut(),
                event: event.as_mut_ptr(),
            };
            let (start, view_va, frames_buf, nframes) =
                match gather(ss_hold, j, hi, most, &mut event, &mut waiter) {
                    Gathered::Run {
                        start,
                        view_va,
                        frames,
                        len,
                    } => (start, view_va, frames, len),
                    Gathered::Busy(at) => {
                        // Another write of the page is in flight: wait until it
                        // clears `WRITE_IN_PROGRESS` and signals `event`.
                        // SAFETY: `gather` initialised `event` and linked `waiter`
                        // under the PFN lock before releasing it.
                        unsafe { crate::ke::wait::wait(Some(event.as_mut_ptr().cast()), None) };
                        j = at;
                        continue;
                    }
                    Gathered::Clean => break,
                };
            let frames = &frames_buf[..nframes];
            let status = write(ca, file, first_page, view_va, start, frames, mdl);
            let bytes = (frames.len() * PAGE_SIZE) as u64;
            if !nt_error(status) {
                result.Information += bytes as usize;
            } else if frames.len() > 1 && rule::is_retry_status(status, bytes) {
                alone_until = start + frames.len();
                j = start;
                continue;
            } else if !nt_error(result.Status) {
                result.Status = status;
            }
            j = start + frames.len();
        }
        slot.take().expect("SubsectionHold held")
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
        frames: [u64; WRITE_CLUSTER],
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
    mut j: usize,
    hi: usize,
    most: usize,
    event: &mut MaybeUninit<KEVENT>,
    waiter: &mut FlushWaiter,
) -> Gathered {
    let mut frames = [0u64; WRITE_CLUSTER];
    let mut nframes = 0usize;
    let mut flush_lo = u64::MAX;
    let mut flush_hi = 0u64;
    let a = arch::pt_arch();
    let mut g = pfn::lock();
    let ss = ss_hold.as_ref();
    let view = ss.view_va.read(&g);
    let mut start = j;
    while j < hi && nframes < most {
        let frame = match Proto::decode(ss.protos[j].read(&g)) {
            Proto::Valid(frame) => {
                if view != 0 {
                    // The view's record of writes goes to the PFN entry.
                    let va = view + (j * PAGE_SIZE) as u64;
                    let entry = super::cache::entry_of(va);
                    let e = entry.load(Ordering::Acquire);
                    if a.present(e) && a.dirty(e) {
                        entry.store(a.clean(e), Ordering::Release);
                        flush_lo = flush_lo.min(va);
                        flush_hi = flush_hi.max(va + PAGE_SIZE as u64);
                        pfn::frames(&mut g).db.mark_modified(frame);
                    }
                }
                Some(frame)
            }
            Proto::Transition(frame) => Some(frame),
            _ => None,
        };
        let e = frame.map(|f| *pfn::frames(&mut g).db.get(f));
        match (frame, e) {
            (Some(_), Some(e)) if e.has(flag::WRITE_IN_PROGRESS) => {
                // Another flush took this page and cleared `MODIFIED`:
                // stop our current cluster (if any) or wait for that write
                // to finish so we neither return early nor miss a failure.
                if nframes == 0 {
                    // SAFETY: `event` and `waiter` live on the caller's stack
                    // until signalled after `WRITE_IN_PROGRESS` clears.
                    unsafe {
                        crate::ke::wait::init_event_raw(
                            event.as_mut_ptr(),
                            crate::ke::EventKind::Notification,
                            false,
                        );
                        enqueue_flush_waiter(&mut g, core::ptr::from_mut(waiter));
                    }
                    drop(g);
                    if flush_lo < flush_hi {
                        arch::flush_tlb_range(
                            flush_lo,
                            ((flush_hi - flush_lo) / PAGE_SIZE as u64) as usize,
                        );
                    }
                    return Gathered::Busy(j);
                }
                break;
            }
            (Some(frame), Some(e)) if e.has(flag::MODIFIED) && !e.has(flag::READ_IN_PROGRESS) => {
                let db = &mut pfn::frames(&mut g).db;
                if let Err(e) = db.begin_write(frame, true) {
                    crate::kd::bugcheck(format_args!("mm: flushing a page: {}", e.0));
                }
                if nframes == 0 {
                    start = j;
                }
                frames[nframes] = frame;
                nframes += 1;
            }
            _ if nframes == 0 => {}
            _ => break,
        }
        j += 1;
    }
    drop(g);
    if flush_lo < flush_hi {
        arch::flush_tlb_range(
            flush_lo,
            ((flush_hi - flush_lo) / PAGE_SIZE as u64) as usize,
        );
    }
    if nframes == 0 {
        Gathered::Clean
    } else {
        Gathered::Run {
            start,
            view_va: view,
            frames,
            len: nframes,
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
    frames: &[u64],
    mdl_buf: &mut WriteMdl,
) -> NTSTATUS {
    let file_ptr = file.as_ptr();
    let mdl = mdl_buf.as_ptr();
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
    // SAFETY: the flush's own MDL block, with room for a cluster; the
    // frames are held by the write's references; the event and status
    // block live on this stack until the event is signalled.
    let status = unsafe {
        core::ptr::write_bytes(mdl.cast::<u8>(), 0, size_of::<MDL>() + WRITE_CLUSTER * 8);
        (*mdl).Size = (size_of::<MDL>() + frames.len() * 8) as i16;
        (*mdl).MdlFlags = MDL_PAGES_LOCKED;
        (*mdl).StartVa = (view_va + (start * PAGE_SIZE) as u64) as *mut _;
        (*mdl).ByteCount = (frames.len() * PAGE_SIZE) as u32;
        let pages = mdl.add(1).cast::<u64>();
        for (k, &frame) in frames.iter().enumerate() {
            pages.add(k).write(frame);
        }
        crate::ke::wait::init_event_raw(
            event.as_mut_ptr(),
            crate::ke::EventKind::Notification,
            false,
        );
        let sent = crate::io::paging::synchronous_page_write(
            file_ptr,
            mdl,
            offset as i64,
            event.as_mut_ptr(),
            &raw mut iosb,
            0,
        );
        if sent == STATUS_PENDING {
            crate::ke::wait::wait(Some(event.as_mut_ptr().cast()), None);
        }
        super::fault::unmap_system(mdl);
        iosb.Status
    };
    let waiters = {
        let mut g = pfn::lock();
        let no_write = ca.as_ref().no_write(&g);
        for &frame in frames {
            let db = &mut pfn::frames(&mut g).db;
            db.finish_write(frame, nt_error(status));
            if let Err(e) = db.dereference(frame, no_write, false) {
                crate::kd::bugcheck(format_args!("mm: a flush write finished: {}", e.0));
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
pub fn can_file_be_truncated(sop: Sop, new_size: Option<u64>) -> bool {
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
pub unsafe extern "C" fn MmCanFileBeTruncated(
    sop: *mut SECTION_OBJECT_POINTERS,
    new_size: *const i64,
) -> u8 {
    // SAFETY: per the contract.
    let (sop, size) = unsafe { (Sop::from_driver(sop), new_size.as_ref().map(|&s| s as u64)) };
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
pub unsafe extern "C" fn MmFlushImageSection(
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
/// attempt to close and discard idle data and image sections attached to `sop`
/// (purging unmapped standby data pages if no sections or views remain).
/// Returns `1` (`TRUE`) if neither `DataSectionObject` nor `ImageSectionObject`
/// remains open, `0` (`FALSE`) if either section still has active references
/// or mapped views.
///
/// # Safety
/// `sop` is a file's section object pointers.
#[allow(non_snake_case)]
pub unsafe extern "C" fn MmForceSectionClosed(
    sop: *mut SECTION_OBJECT_POINTERS,
    _delay_close: u8,
) -> u8 {
    // SAFETY: per the contract.
    let Some(sop) = (unsafe { Sop::from_driver(sop) }) else {
        return 1;
    };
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
    u8::from(closed)
}

/// [`MmForceSectionClosedEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-mmforcesectionclosedex):
/// extended variant of [`MmForceSectionClosed`]. Reclaims both idle data and
/// image sections via [`MmForceSectionClosed`]; `_flags` is ignored because NK
/// checks both section pointers together.
///
/// # Safety
/// `sop` is a file's section object pointers.
#[allow(non_snake_case)]
pub unsafe extern "C" fn MmForceSectionClosedEx(
    sop: *mut SECTION_OBJECT_POINTERS,
    _flags: u32,
) -> u8 {
    // SAFETY: per caller contract.
    unsafe { MmForceSectionClosed(sop, 0) }
}

/// [`MmDoesFileHaveUserWritableReferences`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-mmdoesfilehaveuserwritablereferences):
/// whether the data section has writable user views, as 1 or 0.
///
/// # Safety
/// `sop` is a file's section object pointers.
#[allow(non_snake_case)]
pub unsafe extern "C" fn MmDoesFileHaveUserWritableReferences(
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
pub fn only_system_cache_views(sop: Sop) -> bool {
    let g = pfn::lock();
    section::control_area(&g, sop)
        .is_none_or(|ca| ca.mapped_views.read(&g) == ca.cache_views.read(&g))
}

/// Frames the allocator can hand out now: free, or on standby.
pub fn available_pages() -> usize {
    let [free, standby, _, _] = pfn::counts();
    (free + standby) as usize
}

#[cfg(feature = "selftest")]
/// Where the page at an offset of a file is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilePage {
    /// In the file only.
    Absent,
    /// In memory: its frame, where it is, whether it is modified, and
    /// its references.
    Resident {
        frame: u64,
        location: Location,
        modified: bool,
        references: u16,
    },
}

#[cfg(feature = "selftest")]
/// The page at `offset` of the file's data section, for tests and
/// traces.
pub fn page_of_file(sop: Sop, offset: u64) -> FilePage {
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
pub extern "C" fn MmQuerySystemSize() -> u32 {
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
pub unsafe extern "C" fn MmMdlPageContentsState(mdl: *mut MDL, state: u32) -> u32 {
    const CONTENTS: i16 = 0x4000;
    // SAFETY: per the contract.
    unsafe {
        if state == 2 {
            return u32::from((*mdl).MdlFlags & CONTENTS != 0);
        }
        if state == 1 {
            (*mdl).MdlFlags |= CONTENTS;
        } else {
            (*mdl).MdlFlags &= !CONTENTS;
        }
    }
    state
}
