//! Dirty data and its writing: the dirty-page bitmap copy and MDL
//! writes mark (`CcSetDirtyInMask`), the flush that writes a file's
//! dirty runs through the memory manager (`CcFlushCachePriv`), and
//! `CcIsThereDirtyData`.
//!
//! A flush takes the dirty runs in offset order, pinned ones (dirty
//! BCBs) first, then those of the bitmap, and has each written by
//! `MmFlushSection`, the file taken for it through FsRtl. A write that
//! fails leaves its run dirty again unless the memory manager calls the
//! error fatal (a lost delayed write, logged). Write errors are returned
//! in the status block, never raised.

use super::{DIRTY, MASTER, Scm, ScmRef, trace};
use crate::fsrtl::acquire::CC_FLUSH;
use crate::kcore::seh;
use crate::memory::{PAGE_SIZE, flush};
use core::cell::Cell;
use core::mem::{ManuallyDrop, MaybeUninit};
use core::ptr::NonNull;
use nk_cache::mbcb::Run;
use nk_cache::{FileOffset, FileRange};
use nk_ntabi::io::{IO_STATUS_BLOCK, SECTION_OBJECT_POINTERS};
use nk_ntabi::ke::KEVENT;
use nk_ntabi::status::*;

/// A dirty run taken out of `scm`'s BCBs or bitmap and currently being
/// written by `MmFlushSection`, linked on `scm.inflight` under [`MASTER`]
/// so synchronous flushes wait for it instead of returning early.
pub(crate) struct InFlight {
    next: *mut InFlight,
    range: FileRange,
}

/// A synchronous flush waiting for an overlapping [`InFlight`] write to
/// finish, linked on `scm.flush_waiters` under [`MASTER`].
pub(crate) struct FlushWaiter {
    next: *mut FlushWaiter,
    range: FileRange,
    /// Set if an overlapping in-flight write failed with a fatal error
    /// that was not redirtied, so the waiter does not report false success.
    fatal: Cell<NTSTATUS>,
    event: *mut KEVENT,
}

/// Scoped handle for a stack-pinned [`InFlight`] node linked onto `scm.inflight`.
///
/// # Invariants
/// `node` points to a live [`InFlight`] node currently linked on `scm.inflight`
/// until consumed by [`Self::finish`] or [`Drop`].
struct InFlightHold<'a> {
    scm: &'a Scm,
    node: NonNull<InFlight>,
}

impl<'a> InFlightHold<'a> {
    /// Publish an in-flight write range on `scm.inflight` under [`MASTER`].
    ///
    /// # Safety
    /// `node` lives on the caller's stack until the returned `InFlightHold` is
    /// finished or dropped.
    unsafe fn register(scm: &'a Scm, node: *mut InFlight, start: u64, end: u64) -> Self {
        let range =
            FileRange::new(FileOffset::new(start), FileOffset::new(end.max(start))).unwrap();
        let mut m = MASTER.lock();
        let head = scm.inflight.read(&m);
        // SAFETY: `node` lives on the caller's stack until dropped; guarded by `MASTER`.
        unsafe { (*node).range = range };
        // SAFETY: `node` lives on the caller's stack until dropped; guarded by `MASTER`.
        unsafe { (*node).next = head };
        scm.inflight.set(&mut m, node);
        Self {
            scm,
            // SAFETY: caller guarantees `node` is a valid non-null stack pointer.
            node: unsafe { NonNull::new_unchecked(node) },
        }
    }

    fn unlink_and_wake(scm: &Scm, node: NonNull<InFlight>, fatal: Option<NTSTATUS>) {
        let node_ptr = node.as_ptr();
        let woken = {
            let mut m = MASTER.lock();
            // SAFETY: `node` is on `scm.inflight`, guarded by `MASTER`.
            let range = unsafe { (*node_ptr).range };
            let mut cursor = scm.inflight.read(&m);
            let mut prev: *mut InFlight = core::ptr::null_mut();
            while !cursor.is_null() {
                // SAFETY: nodes live on their writers' stacks until unlinked here.
                let next = unsafe { (*cursor).next };
                if cursor == node_ptr {
                    if prev.is_null() {
                        scm.inflight.set(&mut m, next);
                    } else {
                        // SAFETY: as above.
                        unsafe { (*prev).next = next };
                    }
                    break;
                }
                prev = cursor;
                cursor = next;
            }
            let mut woken: *mut FlushWaiter = core::ptr::null_mut();
            let mut w = scm.flush_waiters.read(&m);
            let mut w_prev: *mut FlushWaiter = core::ptr::null_mut();
            while !w.is_null() {
                // SAFETY: `w` lives on its sleeper's stack under `MASTER` until detached.
                let next = unsafe { (*w).next };
                // SAFETY: `w` is live on `scm.flush_waiters` under `MASTER`.
                let w_range = unsafe { (*w).range };
                if w_range.overlaps(range) {
                    if let Some(status) = fatal {
                        // SAFETY: `w` is live on `scm.flush_waiters` under `MASTER`.
                        let w_fatal = unsafe { &(*w).fatal };
                        if !nt_error(w_fatal.get()) {
                            w_fatal.set(status);
                        }
                    }
                    if w_prev.is_null() {
                        scm.flush_waiters.set(&mut m, next);
                    } else {
                        // SAFETY: `w_prev` is a live predecessor on `scm.flush_waiters` under `MASTER`.
                        unsafe { (*w_prev).next = next };
                    }
                    // SAFETY: `w` was detached and is being pushed onto `woken`.
                    unsafe { (*w).next = woken };
                    woken = w;
                } else {
                    w_prev = w;
                }
                w = next;
            }
            woken
        };
        let mut w = woken;
        while !w.is_null() {
            // SAFETY: detached waiter `w` lives on its sleeper's stack until signalled; read `next` first.
            let next = unsafe { (*w).next };
            // SAFETY: `w` remains live until its event is signalled.
            let event = unsafe { (*w).event };
            // SAFETY: `event` is the live waiter event belonging to `w`.
            unsafe { crate::kcore::wait::set_event_raw(event, 0) };
            w = next;
        }
    }

    /// Unlink this node and wake overlapping synchronous flush waiters,
    /// propagating `fatal` if the write failed fatally without redirtying.
    fn finish(self, fatal: Option<NTSTATUS>) {
        let this = ManuallyDrop::new(self);
        Self::unlink_and_wake(this.scm, this.node, fatal);
    }
}

impl Drop for InFlightHold<'_> {
    fn drop(&mut self) {
        Self::unlink_and_wake(self.scm, self.node, None);
    }
}

/// Whether any [`InFlight`] write on `scm` overlaps `[start, end)`.
/// If so, link a stack waiter and wait for it to finish, returning any
/// fatal error status propagated from it; else return `None`.
pub(super) fn wait_overlapping_inflight(scm: &Scm, start: u64, end: u64) -> Option<NTSTATUS> {
    let range = FileRange::new(FileOffset::new(start), FileOffset::new(end.max(start))).unwrap();
    let mut event = MaybeUninit::<KEVENT>::uninit();
    let mut waiter = FlushWaiter {
        next: core::ptr::null_mut(),
        range,
        fatal: Cell::new(STATUS_SUCCESS),
        event: event.as_mut_ptr(),
    };
    let must_wait = {
        let mut m = MASTER.lock();
        let mut at = scm.inflight.read(&m);
        let mut hit = false;
        while !at.is_null() {
            // SAFETY: nodes on `scm.inflight` live on their writers' stacks under `MASTER`.
            let at_range = unsafe { (*at).range };
            if at_range.overlaps(range) {
                hit = true;
                break;
            }
            // SAFETY: nodes on `scm.inflight` live on their writers' stacks under `MASTER`.
            at = unsafe { (*at).next };
        }
        if hit {
            let next_waiter = scm.flush_waiters.read(&m);
            // SAFETY: `event` lives on our stack and is initialized before linking `waiter`.
            unsafe {
                crate::kcore::wait::init_event_raw(
                    event.as_mut_ptr(),
                    crate::kcore::EventKind::Notification,
                    false,
                );
            }
            waiter.next = next_waiter;
            scm.flush_waiters.set(&mut m, &raw mut waiter);
        }
        hit
    };
    if !must_wait {
        return None;
    }
    // SAFETY: stack event initialised and linked above.
    unsafe { crate::kcore::wait::wait(Some(event.as_mut_ptr().cast()), None) };
    Some(waiter.fatal.get())
}

/// The most one write of a flush carries: what the memory manager writes
/// in one request.
const RUN_PAGES: u64 = 16;

/// `CcSetDirtyInMask`: bytes `[offset, offset + length)` of `scm` are
/// dirty; their pages are charged to the map and the cache.
pub(crate) fn set_dirty_in_mask(scm: &Scm, offset: u64, length: u64) -> Result<(), NTSTATUS> {
    let newly = scm
        .with_bcbs(|_, mbcb| mbcb.set_dirty(offset, length))
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    if newly != 0 {
        charge(scm, newly as i64);
    }
    Ok(())
}

/// Add `pages` (negative: take them off) to the dirty counts of `scm`
/// and the cache.
pub(crate) fn charge(scm: &Scm, pages: i64) {
    {
        let _m = MASTER.lock();
        let mut d = DIRTY.lock();
        scm.dirty_pages
            .update_release(&mut d, |cur| cur.wrapping_add_signed(pages));
        d.pages = d.pages.wrapping_add_signed(pages);
    }
    if pages > 0 {
        super::lazy::schedule_scan();
    }
}

/// Note a write's result in `result`: the first failure is kept, the
/// bytes written added up.
fn note(result: &mut IO_STATUS_BLOCK, written: &IO_STATUS_BLOCK) {
    result.Information += written.Information;
    if nt_error(written.Status) && !nt_error(result.Status) {
        result.Status = written.Status;
    }
}

/// Whether a failed write's run stays dirty: unless the error is fatal.
fn keep_dirty(status: NTSTATUS) -> bool {
    nt_error(status) && !nk_memory::section::is_write_error_fatal(true, false, status)
}

/// Unlinks a stack [`InFlight`] node and finishes/redirties a pinned [`super::pin::DirtyRun`]
/// on SEH unwind if `FlushToLsn` or `flush_section` raises.
struct PinnedRunGuard<'a> {
    inflight: core::cell::Cell<Option<InFlightHold<'a>>>,
    run: core::cell::Cell<Option<super::pin::DirtyRun>>,
}

impl Drop for PinnedRunGuard<'_> {
    fn drop(&mut self) {
        if let Some(run) = self.run.take() {
            super::pin::finish_run(run, true);
        }
        drop(self.inflight.take());
    }
}

/// Unlinks a stack [`InFlight`] node and redirties a bitmap [`Run`] on SEH unwind
/// if `flush_section` raises.
struct BitmapRunGuard<'a> {
    scm: &'a Scm,
    inflight: core::cell::Cell<Option<InFlightHold<'a>>>,
    run: core::cell::Cell<Option<Run>>,
}

impl Drop for BitmapRunGuard<'_> {
    fn drop(&mut self) {
        if let Some(run) = self.run.take() {
            redirty(self.scm, run);
        }
        drop(self.inflight.take());
    }
}

/// `CcFlushCachePriv`: write the dirty runs of `scm` in `range` (`None`:
/// the whole file), at most `budget` pages of them when one is given (the
/// lazy writer's). A range flush ends with a flush of the whole range, for
/// pages dirtied through other mappings.
pub(crate) fn flush_scm(
    scm: &Scm,
    range: Option<(u64, u32)>,
    budget: Option<u64>,
) -> IO_STATUS_BLOCK {
    seh::drop_on_unwind(ScmRef::from_live(scm), |_| {
        let mut result = IO_STATUS_BLOCK {
            Status: STATUS_SUCCESS,
            Information: 0,
        };
        let (start, end) = match range {
            None => (0, u64::MAX),
            Some((offset, 0)) => (offset, u64::MAX),
            Some((offset, length)) => (offset, offset.saturating_add(u64::from(length))),
        };
        let page = PAGE_SIZE as u64;
        let mut left = budget.unwrap_or(u64::MAX);
        // Windows `CcFlushCachePriv` sets `MM_FLUSH_ACQUIRE_FILE` only for
        // synchronous flushes (`budget.is_none()`). A lazy-writer flush already
        // acquired the file via `AcquireForLazyWrite`.
        let acquire = budget.is_none().then_some(CC_FLUSH);
        loop {
            // Pinned runs.
            let mut from = start;
            while left != 0 {
                let mut inflight = InFlight {
                    next: core::ptr::null_mut(),
                    range: FileRange::new(FileOffset::ZERO, FileOffset::ZERO).unwrap(),
                };
                let mut hold = None;
                let Some(run) =
                    super::pin::take_dirty_run(scm, from, end, RUN_PAGES * page, |s, e| {
                        // SAFETY: `inflight` stays on this stack until `PinnedRunGuard` unlinks it.
                        hold =
                            Some(unsafe { InFlightHold::register(scm, &raw mut inflight, s, e) });
                    })
                else {
                    break;
                };
                let run_offset = run.offset;
                let run_length = run.length;
                let max_lsn = run.max_lsn;
                from = run_offset + u64::from(run_length);
                seh::drop_on_unwind(
                    PinnedRunGuard {
                        inflight: core::cell::Cell::new(hold),
                        run: core::cell::Cell::new(Some(run)),
                    },
                    |g| {
                        // Write-ahead logging: ensure log records up to `max_lsn` hit
                        // disk before flushing the corresponding modified metadata pages.
                        if max_lsn != 0 {
                            scm.flush_log_to_lsn(max_lsn);
                        }
                        let written =
                            flush::flush_section(scm.sop, Some((run_offset, run_length)), acquire);
                        trace(format_args!(
                            "write pinned {:p} {:#x}+{:#x}: {:#x}",
                            core::ptr::from_ref(scm),
                            run_offset,
                            run_length,
                            written.Status
                        ));
                        let pages = u64::from(run_length).div_ceil(page);
                        left = left.saturating_sub(pages);
                        note(&mut result, &written);
                        let redirty_run = keep_dirty(written.Status);
                        if let Some(run) = g.run.take() {
                            super::pin::finish_run(run, redirty_run);
                        }
                        let fatal =
                            (nt_error(written.Status) && !redirty_run).then_some(written.Status);
                        if let Some(h) = g.inflight.take() {
                            h.finish(fatal);
                        }
                    },
                );
            }
            // Runs of the bitmap.
            let (first, stop) = (start / page, end.div_ceil(page));
            let mut from = first;
            while left != 0 {
                let most = RUN_PAGES.min(left);
                let mut inflight = InFlight {
                    next: core::ptr::null_mut(),
                    range: FileRange::new(FileOffset::ZERO, FileOffset::ZERO).unwrap(),
                };
                let Some((run, hold)) = scm.with_bcbs(|_, mbcb| {
                    let run = if budget.is_some() {
                        mbcb.take_lazy_run(most)
                    } else {
                        mbcb.take_run(from, stop, most)
                    }?;
                    // Publish in-flight before releasing `bcb_lock` so a concurrent
                    // synchronous flush never observes the bitmap clean while this
                    // run has yet to reach disk.
                    // SAFETY: `inflight` stays on this stack until `BitmapRunGuard` unlinks it.
                    let hold = unsafe {
                        InFlightHold::register(
                            scm,
                            &raw mut inflight,
                            run.page * page,
                            (run.page + run.pages) * page,
                        )
                    };
                    Some((run, hold))
                }) else {
                    break;
                };
                charge(scm, -(run.pages as i64));
                from = run.page + run.pages;
                left = left.saturating_sub(run.pages);
                let run_offset = run.page * page;
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "run.pages <= RUN_PAGES (16), so run.pages * PAGE_SIZE <= 64 KiB"
                )]
                let run_length = (run.pages * page) as u32;
                seh::drop_on_unwind(
                    BitmapRunGuard {
                        scm,
                        inflight: core::cell::Cell::new(Some(hold)),
                        run: core::cell::Cell::new(Some(run)),
                    },
                    |g| {
                        let written =
                            flush::flush_section(scm.sop, Some((run_offset, run_length)), acquire);
                        trace(format_args!(
                            "write {:p} {:#x}+{:#x}: {:#x}",
                            core::ptr::from_ref(scm),
                            run_offset,
                            run_length,
                            written.Status
                        ));
                        note(&mut result, &written);
                        let redirty_run = keep_dirty(written.Status);
                        let taken = g.run.take();
                        if redirty_run && let Some(run) = taken {
                            redirty(scm, run);
                        }
                        let fatal =
                            (nt_error(written.Status) && !redirty_run).then_some(written.Status);
                        if let Some(h) = g.inflight.take() {
                            h.finish(fatal);
                        }
                    },
                );
            }
            // For synchronous flushes (`budget.is_none()`), wait out any
            // overlapping write-behind or concurrent flush already in flight,
            // then re-check the BCBs/bitmap in case that write failed and
            // redirtied its range.
            if budget.is_none()
                && let Some(fatal) = wait_overlapping_inflight(scm, start, end)
            {
                if nt_error(fatal) && !nt_error(result.Status) {
                    result.Status = fatal;
                }
                continue;
            }
            break;
        }
        if range.is_some() || budget.is_none() {
            let rest = flush::flush_section(scm.sop, range, Some(CC_FLUSH));
            note(&mut result, &rest);
        }
        result
    })
}

/// Put a run that failed back in the bitmap.
fn redirty(scm: &Scm, run: Run) {
    // A run's bitmap range was there a moment ago; if its memory cannot
    // be had again the dirt is lost, as a fatal error loses it.
    if let Ok(newly) = scm.with_bcbs(|_, mbcb| mbcb.redirty(run)) {
        charge(scm, newly as i64);
    }
}

/// [`CcFlushCache`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccflushcache):
/// write the file's dirty data in the range (`offset` null: all of it),
/// and wait for it. With no cache map, the file's section is flushed.
///
/// # Safety
/// `sop` is a file's section object pointers; `offset` null or
/// readable; `iosb` null or writable. At `PASSIVE_LEVEL`.
pub(crate) unsafe extern "C" fn CcFlushCache(
    sop: *mut SECTION_OBJECT_POINTERS,
    offset: *const i64,
    length: u32,
    iosb: *mut IO_STATUS_BLOCK,
) {
    // SAFETY: `sop` is null or a live `SECTION_OBJECT_POINTERS` from `CcFlushCache`.
    let sop = unsafe { crate::memory::section::Sop::from_driver(sop) };
    let range = if offset.is_null() {
        None
    } else {
        // SAFETY: `offset` is a non-null readable `LARGE_INTEGER` pointer from `CcFlushCache`.
        Some((unsafe { offset.read_unaligned() }.cast_unsigned(), length))
    };
    let result = match sop {
        Some(sop) => flush_sop(sop, range),
        None => IO_STATUS_BLOCK {
            Status: STATUS_SUCCESS,
            Information: 0,
        },
    };
    if !iosb.is_null() {
        // SAFETY: per the contract.
        unsafe { iosb.write_unaligned(result) };
    }
}

/// [`CcFlushCacheToLsn`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccflushcachetolsn):
/// flush dirty cached pages on `sop` up through `lsn` (enforcing WAL
/// `FlushToLsn` ordering before writing metadata pages).
///
/// # Safety
/// `sop` is a file's section object pointers; `lsn` and `iosb` are null or valid.
pub(crate) unsafe extern "C" fn CcFlushCacheToLsn(
    sop: *mut SECTION_OBJECT_POINTERS,
    lsn: *const i64,
    iosb: *mut IO_STATUS_BLOCK,
) {
    // SAFETY: `sop` is null or a live `SECTION_OBJECT_POINTERS` from `CcFlushCacheToLsn`.
    let sop = unsafe { crate::memory::section::Sop::from_driver(sop) };
    let target_lsn = if lsn.is_null() {
        None
    } else {
        // SAFETY: `lsn` is a non-null readable `LARGE_INTEGER` pointer from `CcFlushCacheToLsn`.
        Some(unsafe { lsn.read_unaligned() })
    };
    let result = match sop {
        Some(sop) => {
            if let Some(target_lsn) = target_lsn
                && target_lsn != 0
                && let Some(scm) = super::acquire_map(sop)
            {
                seh::drop_on_unwind(scm, |scm| {
                    scm.as_ref().flush_log_to_lsn(target_lsn);
                });
            }
            flush_sop(sop, None)
        }
        None => IO_STATUS_BLOCK {
            Status: STATUS_SUCCESS,
            Information: 0,
        },
    };
    if !iosb.is_null() {
        // SAFETY: per caller contract.
        unsafe { iosb.write_unaligned(result) };
    }
}

/// Flush a file by its section object pointers: through its cache map
/// if it has one, else its section.
pub(crate) fn flush_sop(
    sop: crate::memory::section::Sop,
    range: Option<(u64, u32)>,
) -> IO_STATUS_BLOCK {
    match super::acquire_map(sop) {
        Some(scm) => seh::drop_on_unwind(scm, |scm| flush_scm(scm.as_ref(), range, None)),
        None => flush::flush_section(sop, range, Some(CC_FLUSH)),
    }
}

/// [`CcIsThereDirtyData`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccistheredirtydata):
/// whether any file cached on the volume `vpb` has dirty data.
///
/// # Safety
/// `vpb` is a volume parameter block.
pub(crate) unsafe extern "C" fn CcIsThereDirtyData(vpb: *mut core::ffi::c_void) -> u8 {
    let m = MASTER.lock();
    let mut dirty = false;
    super::map::each(&m, |m, scm| {
        let file = scm.file_object.get(m);
        // SAFETY: a map's file object lives as long as the map.
        let on_volume = !file.is_null() && unsafe { (*file).Vpb } == vpb;
        let d = DIRTY.lock();
        dirty |= on_volume && scm.dirty_pages.get(&d) != 0;
    });
    u8::from(dirty)
}
