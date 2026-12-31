//! A cached file's sizes and contents as a whole: `CcSetFileSizes`,
//! `CcPurgeCacheSection`, `CcCoherencyFlushAndPurgeCache`, `CcZeroData`,
//! and the per-file knobs (`CcSetReadAheadGranularity`,
//! `CcSetAdditionalCacheAttributes`).

pub(super) use super::flush::{charge, set_dirty_in_mask};
pub(super) use super::vacb::{self, Busy};
pub(super) use super::{
    MASTER, Scm, cache_manager_bugcheck, cached, flag, io_status, or_raise, pcm_of, trace,
};
pub(super) use crate::arch::seh::{Context, fourth_argument};
pub(super) use crate::kcore::seh;
use crate::lib::cache::VIEW_BYTES;
pub(super) use crate::memory::cache::{self, Resident};
pub(super) use crate::memory::pool::PoolBox;
pub(super) use crate::memory::section::Sop;
pub(super) use crate::memory::{PAGE_SIZE, flush};
use nk_ntabi::cc::CC_FILE_SIZES;
use nk_ntabi::io::{FILE_OBJECT, IO_STATUS_BLOCK};
use nk_ntabi::status::*;

/// The first page boundary at or after `offset`.
fn page_up(offset: u64) -> u64 {
    offset.next_multiple_of(PAGE_SIZE as u64)
}

/// `CcSetFileSizesEx`: the file's new sizes. A larger allocation extends
/// the section (an unexpected failure is `STATUS_UNEXPECTED_MM_EXTEND_ERR`);
/// a smaller file size takes back the views beyond it, forgets the dirt
/// there and purges its pages; the valid data length only goes down.
/// With no cache map, the file's section is purged beyond the new size.
///
/// # Safety
/// `file` is a live file object whose file system set its pointers.
pub(crate) unsafe fn set_file_sizes(file: *mut FILE_OBJECT, sizes: &CC_FILE_SIZES) -> NTSTATUS {
    // SAFETY: `file` is a live `FILE_OBJECT` from the caller.
    let sop_ptr = unsafe { (*file).SectionObjectPointer.cast() };
    // SAFETY: `sop_ptr` is null or a live `SECTION_OBJECT_POINTERS` attached to `file`.
    let Some(sop) = (unsafe { Sop::from_driver(sop_ptr) }) else {
        return STATUS_SUCCESS;
    };
    let new_size = sizes.FileSize.cast_unsigned();
    // Pin `SharedCacheMap` safely under `MASTER` (waiting out any concurrent
    // `BEING_CREATED` / `BEING_DELETED` lifecycle transition).
    let Some(scm) = super::acquire_map(sop) else {
        if !flush::purge_section(sop, Some((page_up(new_size), 0)), false) {
            return STATUS_USER_MAPPED_FILE;
        }
        return STATUS_SUCCESS;
    };
    let result = seh::drop_on_unwind(scm, |scm| resize(scm.as_ref(), sizes));
    trace(format_args!(
        "sizes {file:p}: allocation {:#x} file {:#x} valid {:#x}: {result:#x}",
        sizes.AllocationSize, sizes.FileSize, sizes.ValidDataLength
    ));
    result
}

fn resize(scm: &Scm, sizes: &CC_FILE_SIZES) -> NTSTATUS {
    if let Err(status) = super::map::extend_for(scm, sizes.AllocationSize.cast_unsigned()) {
        return status;
    }
    let new_size = sizes.FileSize.cast_unsigned();
    let old_size = scm.file_size.peek_acquire().cast_unsigned();
    if new_size < old_size && scm.flags() & flag::PIN_ACCESS == 0 {
        let trunc_from = page_up(new_size);
        // Wait for any in-flight flush covering the truncated tail before
        // unmapping views, purging pages, or discarding dirty accounting.
        while super::flush::wait_overlapping_inflight(scm, trunc_from, u64::MAX).is_some() {}
        // Use floor division (`trunc_from / VIEW_BYTES`) so the view containing
        // `trunc_from` (including VACB 0 on any sub-256 KiB truncation) is
        // drained and unmapped before `purge_section`.
        let first = (trunc_from / VIEW_BYTES) as usize;
        vacb::unmap_views(scm, first, Busy::Wait);
        // Verify section purge succeeds (e.g. no active user view pinning
        // the truncated tail) BEFORE discarding dirty accounting, pinned BCBs,
        // or shrinking `scm.file_size`.
        if !flush::purge_section(scm.sop, Some((trunc_from, 0)), false) {
            return STATUS_USER_MAPPED_FILE;
        }
        let page = PAGE_SIZE as u64;
        let gone = scm.with_bcbs(|_, mbcb| mbcb.truncate(new_size.div_ceil(page)));
        charge(scm, -(gone as i64));
        super::pin::discard_from(scm, trunc_from);
    }
    let mut m = MASTER.lock();
    scm.file_size.set_release(&mut m, sizes.FileSize);
    let valid = sizes.ValidDataLength;
    if valid < scm.valid_data_length.get(&m) {
        scm.valid_data_length.set_release(&mut m, valid);
    }
    if valid < scm.valid_data_goal.get(&m) {
        scm.valid_data_goal.set_release(&mut m, valid);
    }
    STATUS_SUCCESS
}

/// What `CcSetFileSizes` is entered as: [`set_file_sizes`], raising its
/// failure.
///
/// # Safety
/// As [`CcSetFileSizesEx`], with `context` from `nk_with_caller_context`.
#[unsafe(no_mangle)]
unsafe extern "C" fn nk_cc_set_file_sizes(
    file: *mut FILE_OBJECT,
    sizes: *const CC_FILE_SIZES,
    _: usize,
    context: *mut Context,
) {
    // SAFETY: `sizes` is a readable `CC_FILE_SIZES` pointer from `CcSetFileSizes`.
    let sz = unsafe { sizes.read_unaligned() };
    // SAFETY: `file` is a live `FILE_OBJECT` from `CcSetFileSizes`.
    let status = unsafe { set_file_sizes(file, &sz) };
    let res = if nt_error(status) {
        Err(status)
    } else {
        Ok(())
    };
    // SAFETY: `context` is the live caller frame from `nk_with_caller_context`.
    unsafe { or_raise(context, res) };
}

/// `CcPurgeCacheSection`'s work: `range` as the memory manager takes it.
pub(crate) fn purge(sop: Sop, range: Option<(u64, u32)>, uninitialize: bool) -> bool {
    let Some(scm) = super::acquire_map(sop) else {
        return flush::purge_section(sop, range, false);
    };
    seh::drop_on_unwind(scm, |scm_ref| {
        let scm = scm_ref.as_ref();
        if uninitialize {
            // Every file object caching the file stops caching it. Pin each
            // `FILE_OBJECT` with `ObRef::try_new` under `MASTER` so a concurrent
            // close cannot free the `FILE_OBJECT` before `CcUninitializeCacheMap`.
            loop {
                let file_ref = {
                    let m = MASTER.lock();
                    let mut cur = scm.first_private(&m);
                    let mut found = None;
                    while !cur.is_null() {
                        // SAFETY: private maps on the list are live under `MASTER`.
                        let p = unsafe { &*cur };
                        let fo = p.file_object.read(&m);
                        // SAFETY: `fo` is pinned under `MASTER` and `try_new_typed` rejects count 0.
                        let pinned = unsafe {
                            crate::object::object::ObRef::<FILE_OBJECT>::try_new_typed(fo)
                        };
                        if let Some(r) = pinned {
                            found = Some(r);
                            break;
                        }
                        cur = p.next.read(&m);
                    }
                    found
                };
                let Some(file_ref) = file_ref else { break };
                seh::drop_on_unwind(file_ref, |file_ref| {
                    let _ = super::map::uninitialize_cache_map_ref(file_ref);
                });
            }
        }
        let pr = crate::lib::cache::range::purge_range(range);
        let (offset, end) = (pr.bytes.start().raw(), pr.bytes.end().raw());
        if pr.end_page.is_none() && !flush::can_file_be_truncated(sop, range.map(|(o, _)| o)) {
            return false;
        }
        // Wait for any overlapping in-flight lazy/explicit writes and retry
        // view unmap / section purge on transient I/O contention.
        for _ in 0..4 {
            while super::flush::wait_overlapping_inflight(scm, offset, end).is_some() {}
            if !vacb::unmap_views(scm, pr.first_view, Busy::Fail) {
                crate::kcore::thread::yield_now();
                continue;
            }
            if flush::purge_section(sop, range, false) {
                // The dirty data in the range is gone.
                let gone = match pr.end_page {
                    Some(end_page) => scm.with_bcbs(|_, mbcb| {
                        let mut gone = 0;
                        while let Some(run) = mbcb.take_run(pr.first_page, end_page, u64::MAX) {
                            gone += run.pages;
                        }
                        gone
                    }),
                    None => scm.with_bcbs(|_, mbcb| mbcb.truncate(pr.first_page)),
                };
                charge(scm, -(gone as i64));
                super::pin::discard_range(scm, offset, end);
                return true;
            }
            crate::kcore::thread::yield_now();
        }
        false
    })
}

/// What `CcZeroData` is entered as: the fourth argument is `Wait`.
///
/// # Safety
/// Called by a file system as `CcZeroData`, with `context` from
/// `nk_with_caller_context`.
#[unsafe(no_mangle)]
unsafe extern "C" fn nk_cc_zero_data(
    file: *mut FILE_OBJECT,
    start: *const i64,
    end: *const i64,
    context: *mut Context,
) -> u8 {
    // SAFETY: `context` is the live caller frame from `nk_with_caller_context`.
    let ctx = unsafe { &*context };
    let wait = (fourth_argument(ctx) & 0xff) != 0;
    // SAFETY: `start` is a readable `LARGE_INTEGER` pointer from `CcZeroData`.
    let s = unsafe { start.read_unaligned() }.cast_unsigned();
    // SAFETY: `end` is a readable `LARGE_INTEGER` pointer from `CcZeroData`.
    let e = unsafe { end.read_unaligned() }.cast_unsigned();
    // SAFETY: `file` is a live `FILE_OBJECT` from `CcZeroData`.
    let r = unsafe { zero_data(file, s, e, wait) };
    // SAFETY: `context` is the live caller frame from `nk_with_caller_context`.
    u8::from(unsafe { or_raise(context, r) })
}

/// Issue one synchronous paging read or write of `len` bytes at `offset` using
/// non-paged buffer `buf`.
///
/// # Safety
/// `file` is live; `buf` is non-paged pool memory of at least `len` bytes.
unsafe fn paging_io_sync(
    file: *mut FILE_OBJECT,
    buf: *mut u8,
    offset: u64,
    len: usize,
    write: bool,
) -> NTSTATUS {
    let Ok(len_u32) = u32::try_from(len) else {
        return STATUS_INVALID_PARAMETER;
    };
    let mdl = crate::io::mdl::allocate_mdl(buf.addr(), len_u32, false, None);
    if mdl.is_null() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    // SAFETY: `mdl` was allocated above for non-paged pool buffer `buf`.
    unsafe { crate::io::mdl::build_mdl_for_non_paged_pool(mdl) };
    let mut event = core::mem::MaybeUninit::<nk_ntabi::ke::KEVENT>::zeroed();
    // SAFETY: `event` lives on our stack for the duration of this synchronous I/O.
    unsafe {
        crate::kcore::wait::init_event_raw(
            event.as_mut_ptr(),
            crate::kcore::EventKind::Notification,
            false,
        );
    }
    let mut iosb = IO_STATUS_BLOCK {
        Status: 0,
        Information: 0,
    };
    let mut st = if write {
        // SAFETY: `file`, `mdl`, stack `event`, and stack `iosb` are live for this call.
        unsafe {
            crate::io::paging::synchronous_page_write(
                file,
                mdl,
                offset as i64,
                event.as_mut_ptr(),
                &raw mut iosb,
                0,
            )
        }
    } else {
        // SAFETY: `file`, `mdl`, stack `event`, and stack `iosb` are live for this call.
        unsafe {
            crate::io::paging::page_read(
                file,
                mdl,
                offset as i64,
                event.as_mut_ptr(),
                &raw mut iosb,
            )
        }
    };
    if st == STATUS_PENDING {
        // SAFETY: `event` was initialized above and lives on our stack until signalled.
        unsafe { crate::kcore::wait::wait(Some(event.as_mut_ptr().cast()), None) };
        st = iosb.Status;
    }
    // SAFETY: `mdl` was allocated above and I/O has completed.
    unsafe { crate::io::mdl::free_mdl(mdl) };
    st
}

/// Zero `[start, end)` directly on disk via synchronous paging writes when
/// `file` has no cache map (`CcZeroDataOnDisk`). Partial head/tail sectors are
/// read-modify-written so adjacent bytes outside `[start, end)` are preserved.
///
/// # Safety
/// `file` is a live file object of a file system.
unsafe fn zero_data_on_disk(
    file: *mut FILE_OBJECT,
    start: u64,
    end: u64,
) -> Result<bool, NTSTATUS> {
    if end <= start {
        return Ok(true);
    }
    const CHUNK: usize = 64 * 1024;
    // Use the device's sector size (power of two, >= 512, capped at PAGE_SIZE).
    // SAFETY: `file` is live per contract.
    let dev = unsafe { crate::io::file::related_device(file) };
    let sector = if !dev.is_null() {
        // SAFETY: `dev` is live.
        let s = u64::from(unsafe { (*dev).SectorSize });
        if s >= 512 && s <= PAGE_SIZE as u64 && s.is_power_of_two() {
            s
        } else {
            512
        }
    } else {
        512
    };
    let sector_len = crate::rt::usize_from_u64(sector);
    let mut buf_box = PoolBox::<[u8; CHUNK]>::try_new_zeroed(u32::from_le_bytes(*b"CcZd"))?;
    let buf = buf_box.as_mut_ptr().cast::<u8>();
    let zero_range = crate::lib::cache::FileRange::new(
        crate::lib::cache::FileOffset::new(start),
        crate::lib::cache::FileOffset::new(end),
    )
    .expect("non-empty zero range");
    let plan = crate::lib::cache::range::sector_zero_plan(zero_range, sector);

    let rmw_partial = |p: crate::lib::cache::range::PartialSector| -> Result<(), NTSTATUS> {
        // SAFETY: `buf` has `CHUNK >= sector` bytes.
        let rd = unsafe { paging_io_sync(file, buf, p.sector_offset.raw(), sector_len, false) };
        if !nt_success(rd) && rd != STATUS_END_OF_FILE {
            return Err(rd);
        }
        // SAFETY: `p.zero_offset + p.zero_len <= sector <= CHUNK`.
        unsafe { buf.wrapping_add(p.zero_offset).write_bytes(0, p.zero_len) };
        // SAFETY: write modified sector back.
        let wr = unsafe { paging_io_sync(file, buf, p.sector_offset.raw(), sector_len, true) };
        if !nt_success(wr) {
            return Err(wr);
        }
        Ok(())
    };

    match plan {
        crate::lib::cache::range::SectorZeroPlan::SinglePartial(p) => rmw_partial(p).map(|()| true),
        crate::lib::cache::range::SectorZeroPlan::Multi {
            lead,
            middle,
            trail,
        } => {
            if let Some(p) = lead {
                rmw_partial(p)?;
                // Re-zero `buf[..sector]` before middle zero chunks.
                // SAFETY: `sector <= CHUNK`.
                unsafe { buf.write_bytes(0, sector_len) };
            }
            if let Some(mid) = middle {
                let mut at = mid.start().raw();
                let mid_end = mid.end().raw();
                while at < mid_end {
                    let len = crate::rt::usize_from_u64(mid_end - at).min(CHUNK);
                    // SAFETY: `buf` is zeroed for `CHUNK >= len` bytes.
                    let wr = unsafe { paging_io_sync(file, buf, at, len, true) };
                    if !nt_success(wr) {
                        return Err(wr);
                    }
                    at += len as u64;
                }
            }
            if let Some(p) = trail {
                rmw_partial(p)?;
            }
            Ok(true)
        }
    }
}

/// `CcZeroData`'s work: zero `[start, end)` through the cache, marking it
/// dirty. Pages zeroed whole are not read.
///
/// # Safety
/// `file` is a live file object of a file system.
pub(crate) unsafe fn zero_data(
    file: *mut FILE_OBJECT,
    start: u64,
    end: u64,
    wait: bool,
) -> Result<bool, NTSTATUS> {
    // SAFETY: per the contract.
    if unsafe { pcm_of(file) }.is_none() {
        if !wait {
            return Ok(false);
        }
        // SAFETY: per the contract; zeroing uncached ranges directly via paging write.
        return unsafe { zero_data_on_disk(file, start, end) };
    }
    // SAFETY: per the contract.
    let scm = unsafe { cached(file, "CcZeroData") };
    if !wait {
        let mut at = start;
        while at < end {
            let Some(v) = vacb::get_va_wait(scm, at, false)? else {
                return Ok(false);
            };
            let part = u64::from(v.left()).min(end - at);
            let resident =
                cache::make_resident(v.va(), crate::rt::usize_from_u64(part), Resident::NoIo)
                    .map_err(io_status);
            drop(v);
            if !resident? {
                return Ok(false);
            }
            at += part;
        }
    }
    let mut at = start;
    while at < end {
        let Some(v) = vacb::get_va_wait(scm, at, wait)? else {
            return Ok(false);
        };
        let part = u64::from(v.left()).min(end - at);
        let mode = if !wait {
            Resident::NoIo
        } else {
            Resident::WillOverwrite
        };
        // Pages zeroed whole need no read; without waiting nothing is read.
        let r: Result<bool, NTSTATUS> = seh::drop_on_unwind(v, |v| {
            let part_len = crate::rt::usize_from_u64(part);
            let resident = cache::make_resident(v.va(), part_len, mode).map_err(io_status)?;
            if !resident {
                return Ok(false);
            }
            set_dirty_in_mask(scm, at, part)?;
            // SAFETY: the view's resident bytes.
            unsafe { core::ptr::write_bytes(v.va() as *mut u8, 0, part_len) };
            Ok(true)
        });
        if !r? {
            return Ok(false);
        }
        at += part;
    }
    Ok(true)
}

/// Set `pcm`'s read-ahead granularity mask (unchecked, matching Windows).
pub(super) fn set_read_ahead_granularity(pcm: &super::Pcm, granularity: u32) {
    let mut m = MASTER.lock();
    pcm.read_ahead_mask.set(&mut m, granularity.wrapping_sub(1));
}

/// `READ_AHEAD_PARAMETERS` passed to [`CcSetReadAheadGranularityEx`] (`ntifs.h`).
#[repr(C)]
pub(crate) struct ReadAheadParameters {
    pub node_byte_size: u16,
    pub _pad: u16,
    pub granularity: u32,
    pub pipelined_request_size: u32,
    pub read_ahead_growth_percentage: u32,
}

/// Verify `scm` has at least one open file object caching it while `MASTER` is held.
pub(super) fn check_open_locked(m: &super::MasterGuard, scm: &Scm, routine: &str) {
    if scm.open_count.read(m) == 0 {
        cache_manager_bugcheck(format_args!("{routine} on a map no file object has open"));
    }
}

pub(super) fn apply_basic_cache_attributes(
    m: &mut super::MasterGuard,
    scm: &Scm,
    disable_read_ahead: bool,
    disable_write_behind: bool,
) -> u32 {
    let mut f = scm.flags.get(m);
    f = if disable_read_ahead {
        f | flag::DISABLE_READ_AHEAD
    } else {
        f & !flag::DISABLE_READ_AHEAD
    };
    f = if disable_write_behind {
        f | flag::DISABLE_WRITE_BEHIND | flag::MODIFIED_WRITE_DISABLED
    } else {
        f & !flag::DISABLE_WRITE_BEHIND
    };
    f
}
