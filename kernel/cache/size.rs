//! A cached file's sizes and contents as a whole: `CcSetFileSizes`,
//! `CcPurgeCacheSection`, `CcCoherencyFlushAndPurgeCache`, `CcZeroData`,
//! and the per-file knobs (`CcSetReadAheadGranularity`,
//! `CcSetAdditionalCacheAttributes`).

use super::flush::{charge, flush_sop, set_dirty_in_mask};
use super::vacb::{self, Busy};
use super::{
    MASTER, Scm, cache_manager_bugcheck, cached, flag, io_status, or_raise, pcm_of, trace,
};
use crate::arch::seh::{Context, fourth_argument};
use crate::kcore::seh;
use crate::memory::cache::{self, Resident};
use crate::memory::section::Sop;
use crate::memory::{PAGE_SIZE, flush};
use nk_cache::VIEW_BYTES;
use nk_ntabi::cc::CC_FILE_SIZES;
use nk_ntabi::io::{FILE_OBJECT, IO_STATUS_BLOCK, SECTION_OBJECT_POINTERS};
use nk_ntabi::status::*;

/// `STATUS_CACHE_PAGE_LOCKED`: a success code.
const STATUS_CACHE_PAGE_LOCKED: NTSTATUS = 0x115;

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
    // SAFETY: per the contract, `file` and its `SectionObjectPointer` are live.
    let Some(sop) = (unsafe { Sop::from_driver((*file).SectionObjectPointer.cast()) }) else {
        return STATUS_SUCCESS;
    };
    let new_size = sizes.FileSize as u64;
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
    if let Err(status) = super::map::extend_for(scm, sizes.AllocationSize as u64) {
        return status;
    }
    let new_size = sizes.FileSize as u64;
    let old_size = scm.file_size.peek_acquire() as u64;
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
    if valid < scm.valid_data_length.read(&m) {
        scm.valid_data_length.set(&mut m, valid);
    }
    if valid < scm.valid_data_goal.read(&m) {
        scm.valid_data_goal.set(&mut m, valid);
    }
    STATUS_SUCCESS
}

/// [`CcSetFileSizesEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccsetfilesizesex):
/// [`set_file_sizes`], returning its status.
///
/// # Safety
/// As [`set_file_sizes`]; `sizes` readable. At `PASSIVE_LEVEL`.
pub(crate) unsafe extern "C" fn CcSetFileSizesEx(
    file: *mut FILE_OBJECT,
    sizes: *const CC_FILE_SIZES,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { set_file_sizes(file, &sizes.read_unaligned()) }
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
    // SAFETY: per the contract.
    unsafe {
        let status = set_file_sizes(file, &sizes.read_unaligned());
        or_raise(
            context,
            if nt_error(status) {
                Err(status)
            } else {
                Ok(())
            },
        );
    }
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
                    // SAFETY: `file_ref` pins the `FILE_OBJECT` across uninitialize.
                    unsafe {
                        super::map::CcUninitializeCacheMap(
                            file_ref.as_ptr(),
                            core::ptr::null(),
                            core::ptr::null_mut(),
                        );
                    }
                });
            }
        }
        let offset = range.map_or(0, |(o, _)| o);
        let end = match range {
            Some((o, len)) if len != 0 => o.saturating_add(u64::from(len)),
            _ => u64::MAX,
        };
        if range.is_none_or(|(_, len)| len == 0)
            && !flush::can_file_be_truncated(sop, range.map(|(o, _)| o))
        {
            return false;
        }
        // Wait for any overlapping in-flight lazy/explicit writes and retry
        // view unmap / section purge on transient I/O contention.
        for _ in 0..4 {
            while super::flush::wait_overlapping_inflight(scm, offset, end).is_some() {}
            if !vacb::unmap_views(scm, (offset / VIEW_BYTES) as usize, Busy::Fail) {
                crate::kcore::thread::yield_now();
                continue;
            }
            if flush::purge_section(sop, range, false) {
                // The dirty data in the range is gone.
                let page = PAGE_SIZE as u64;
                let first = offset / page;
                let gone = match range {
                    Some((o, len)) if len != 0 => scm.with_bcbs(|_, mbcb| {
                        let mut gone = 0;
                        while let Some(run) = mbcb.take_run(
                            first,
                            o.saturating_add(u64::from(len)).div_ceil(page),
                            u64::MAX,
                        ) {
                            gone += run.pages;
                        }
                        gone
                    }),
                    _ => scm.with_bcbs(|_, mbcb| mbcb.truncate(first)),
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

/// `CcUnmapFileOffsetFromSystemCache`: best-effort unmap of idle system-cache
/// views covering `[offset, offset + length)` on `file`.
///
/// # Safety
/// `file` is a live `FILE_OBJECT`; `offset` is readable.
pub(crate) unsafe extern "C" fn CcUnmapFileOffsetFromSystemCache(
    file: *mut FILE_OBJECT,
    offset: *const i64,
    _length: u32,
) {
    if file.is_null() || offset.is_null() {
        return;
    }
    // SAFETY: per caller contract, `file` and its `SectionObjectPointer` are live.
    let Some(sop) = (unsafe { Sop::from_driver((*file).SectionObjectPointer.cast()) }) else {
        return;
    };
    // Acquire a counted reference on the `SharedCacheMap` under `MASTER` so
    // a concurrent `CcUninitializeCacheMap` cannot free `scm` during unmap.
    let Some(scm) = super::acquire_map(sop) else {
        return;
    };
    // SAFETY: per caller contract.
    let off = unsafe { offset.read_unaligned() as u64 };
    let _ = vacb::unmap_views(scm.as_ref(), (off / VIEW_BYTES) as usize, Busy::Fail);
    drop(scm);
}

/// [`CcPurgeCacheSection`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccpurgecachesection):
/// discard the file's cached pages in the range (`offset` null: all;
/// length 0: to the end), dirty ones too. FALSE when a view in the range
/// is in use or the memory manager refuses; never raises. With bit 0 of
/// `flags`, every file object caching the file stops caching it first.
///
/// Partial: a purge that collides with I/O in progress fails rather than
/// waiting and trying again.
///
/// # Safety
/// `sop` is a file's section object pointers; `offset` null or readable.
/// At `PASSIVE_LEVEL`.
pub(crate) unsafe extern "C" fn CcPurgeCacheSection(
    sop: *mut SECTION_OBJECT_POINTERS,
    offset: *const i64,
    length: u32,
    flags: u32,
) -> u8 {
    // SAFETY: per the contract, `sop` is live and `offset` is readable when non-null.
    let (sop_opt, range) = unsafe {
        (
            Sop::from_driver(sop),
            (!offset.is_null()).then(|| (offset.read_unaligned() as u64, length)),
        )
    };
    let purged = sop_opt.is_some_and(|s| purge(s, range, flags & 1 != 0));
    trace(format_args!("purge {sop:p} {range:x?}: {purged}"));
    u8::from(purged)
}

/// [`CcCoherencyFlushAndPurgeCache`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-cccoherencyflushandpurgecache):
/// flush the range, then (unless bit 0 of `flags`, no purge) purge it;
/// a purge that fails makes the status `STATUS_CACHE_PAGE_LOCKED`, a
/// success code (active user views also block purge via `mm::flush::purge_section`).
///
/// # Safety
/// As [`CcPurgeCacheSection`]; `iosb` writable.
pub(crate) unsafe extern "C" fn CcCoherencyFlushAndPurgeCache(
    sop: *mut SECTION_OBJECT_POINTERS,
    offset: *const i64,
    length: u32,
    iosb: *mut IO_STATUS_BLOCK,
    flags: u32,
) {
    // SAFETY: per the contract, `sop` is live and `offset` is readable when non-null.
    let (sop, range) = unsafe {
        (
            Sop::from_driver(sop),
            (!offset.is_null()).then(|| (offset.read_unaligned() as u64, length)),
        )
    };
    let result = match sop {
        Some(sop) => {
            let mut res = flush_sop(sop, range);
            if !nt_error(res.Status) && flags & 1 == 0 && !purge(sop, range, false) {
                res.Status = STATUS_CACHE_PAGE_LOCKED;
            }
            res
        }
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
    // SAFETY: per the contract.
    unsafe {
        let wait = fourth_argument(&*context) as u8 != 0;
        let r = zero_data(
            file,
            start.read_unaligned() as u64,
            end.read_unaligned() as u64,
            wait,
        );
        u8::from(or_raise(context, r))
    }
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
    // SAFETY: per the contract.
    unsafe {
        let mdl =
            crate::io::mdl::IoAllocateMdl(buf.cast(), len as u32, 0, 0, core::ptr::null_mut());
        if mdl.is_null() {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        crate::io::mdl::MmBuildMdlForNonPagedPool(mdl);
        let mut event = core::mem::MaybeUninit::<nk_ntabi::ke::KEVENT>::zeroed();
        crate::kcore::wait::init_event_raw(
            event.as_mut_ptr(),
            crate::kcore::EventKind::Notification,
            false,
        );
        let mut iosb = IO_STATUS_BLOCK {
            Status: 0,
            Information: 0,
        };
        let mut st = if write {
            crate::io::paging::synchronous_page_write(
                file,
                mdl,
                offset as i64,
                event.as_mut_ptr(),
                &raw mut iosb,
                0,
            )
        } else {
            crate::io::paging::page_read(
                file,
                mdl,
                offset as i64,
                event.as_mut_ptr(),
                &raw mut iosb,
            )
        };
        if st == STATUS_PENDING {
            crate::kcore::wait::wait(Some(event.as_mut_ptr().cast()), None);
            st = iosb.Status;
        }
        crate::io::mdl::IoFreeMdl(mdl);
        st
    }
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
    let buf = crate::memory::pool::alloc_zeroed(CHUNK, u32::from_le_bytes(*b"CcZd"));
    if buf.is_null() {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }

    let head_sec = start & !(sector - 1);
    let tail_sec = (end - 1) & !(sector - 1);
    let mut result = Ok(true);

    // Case 1: `[start, end)` lies within a single partial sector -> one RMW.
    if head_sec == tail_sec && (start != head_sec || end != head_sec + sector) {
        // SAFETY: `buf` has `CHUNK >= sector` bytes.
        let rd = unsafe { paging_io_sync(file, buf, head_sec, sector as usize, false) };
        if !nt_success(rd) && rd != STATUS_END_OF_FILE {
            result = Err(rd);
        } else {
            let z_off = (start - head_sec) as usize;
            let z_len = (end - start) as usize;
            // SAFETY: `z_off + z_len <= sector <= CHUNK`.
            unsafe { buf.add(z_off).write_bytes(0, z_len) };
            // SAFETY: write modified sector back.
            let wr = unsafe { paging_io_sync(file, buf, head_sec, sector as usize, true) };
            if !nt_success(wr) {
                result = Err(wr);
            }
        }
        // SAFETY: pool block is uniquely owned and no longer referenced.
        unsafe { crate::memory::pool::free(buf) }.ok();
        return result;
    }

    // Case 2: partial leading sector (RMW), full middle sectors (zero write),
    // and/or partial trailing sector (RMW).
    let mut mid_start = start;
    if start != head_sec {
        // SAFETY: `buf` has `CHUNK >= sector` bytes.
        let rd = unsafe { paging_io_sync(file, buf, head_sec, sector as usize, false) };
        if !nt_success(rd) && rd != STATUS_END_OF_FILE {
            // SAFETY: pool block is uniquely owned and no longer referenced.
            unsafe { crate::memory::pool::free(buf) }.ok();
            return Err(rd);
        }
        let z_off = (start - head_sec) as usize;
        let z_len = (sector as usize) - z_off;
        // SAFETY: `z_off + z_len == sector <= CHUNK`.
        unsafe { buf.add(z_off).write_bytes(0, z_len) };
        // SAFETY: write modified leading sector back.
        let wr = unsafe { paging_io_sync(file, buf, head_sec, sector as usize, true) };
        if !nt_success(wr) {
            // SAFETY: pool block is uniquely owned and no longer referenced.
            unsafe { crate::memory::pool::free(buf) }.ok();
            return Err(wr);
        }
        // Re-zero `buf[..sector]` before middle zero chunks.
        // SAFETY: `sector <= CHUNK`.
        unsafe { buf.write_bytes(0, sector as usize) };
        mid_start = head_sec + sector;
    }

    let mid_end = end & !(sector - 1);
    let mut at = mid_start;
    while at < mid_end {
        let len = ((mid_end - at) as usize).min(CHUNK);
        // SAFETY: `buf` is zeroed for `CHUNK >= len` bytes.
        let wr = unsafe { paging_io_sync(file, buf, at, len, true) };
        if !nt_success(wr) {
            result = Err(wr);
            break;
        }
        at += len as u64;
    }

    if result.is_ok() && mid_end < end {
        // Partial trailing sector `[mid_end, end)`: RMW preserving `[end, mid_end + sector)`.
        // SAFETY: `buf` has `CHUNK >= sector` bytes.
        let rd = unsafe { paging_io_sync(file, buf, mid_end, sector as usize, false) };
        if !nt_success(rd) && rd != STATUS_END_OF_FILE {
            result = Err(rd);
        } else {
            let z_len = (end - mid_end) as usize;
            // SAFETY: `z_len < sector <= CHUNK`.
            unsafe { buf.write_bytes(0, z_len) };
            // SAFETY: write modified trailing sector back.
            let wr = unsafe { paging_io_sync(file, buf, mid_end, sector as usize, true) };
            if !nt_success(wr) {
                result = Err(wr);
            }
        }
    }

    // SAFETY: pool block is uniquely owned and no longer referenced.
    unsafe { crate::memory::pool::free(buf) }.ok();
    result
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
                cache::make_resident(v.va(), part as usize, Resident::NoIo).map_err(io_status);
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
            let resident = cache::make_resident(v.va(), part as usize, mode).map_err(io_status)?;
            if !resident {
                return Ok(false);
            }
            set_dirty_in_mask(scm, at, part)?;
            // SAFETY: the view's resident bytes.
            unsafe { core::ptr::write_bytes(v.va() as *mut u8, 0, part as usize) };
            Ok(true)
        });
        if !r? {
            return Ok(false);
        }
        at += part;
    }
    Ok(true)
}

/// [`CcSetReadAheadGranularity`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccsetreadaheadgranularity):
/// the file object's read-ahead granularity, unchecked, as Windows takes
/// it.
///
/// # Safety
/// `file` is a cached file object.
pub(crate) unsafe extern "C" fn CcSetReadAheadGranularity(
    file: *mut FILE_OBJECT,
    granularity: u32,
) {
    // SAFETY: per the contract.
    if let Some(pcm) = unsafe { pcm_of(file) } {
        let mut m = MASTER.lock();
        pcm.read_ahead_mask.set(&mut m, granularity.wrapping_sub(1));
    }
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

/// [`CcSetReadAheadGranularityEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccsetreadaheadgranularityex):
/// extended read-ahead granularity configuration (`rdbss.sys`). Applies
/// `parameters.granularity` via [`CcSetReadAheadGranularity`].
///
/// # Safety
/// `file` is a cached file object; `parameters` is null or readable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn CcSetReadAheadGranularityEx(
    file: *mut FILE_OBJECT,
    parameters: *const ReadAheadParameters,
) {
    if parameters.is_null() {
        return;
    }
    // SAFETY: per caller contract.
    let granularity = unsafe { (&raw const (*parameters).granularity).read_unaligned() };
    // SAFETY: per caller contract.
    unsafe { CcSetReadAheadGranularity(file, granularity) };
}

/// Verify `scm` has at least one open file object caching it while `MASTER` is held.
fn check_open_locked(m: &super::MasterGuard, scm: &Scm, routine: &str) {
    if scm.open_count.read(m) == 0 {
        cache_manager_bugcheck(format_args!("{routine} on a map no file object has open"));
    }
}

/// [`CcSetAdditionalCacheAttributes`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccsetadditionalcacheattributes):
/// turn read-ahead and write-behind off or on for the file. Turning
/// write-behind off also leaves the file's pages to the cache manager's
/// flushes alone; turning it on again does not undo that, as on Windows.
///
/// # Safety
/// As [`CcSetReadAheadGranularity`].
pub(crate) unsafe extern "C" fn CcSetAdditionalCacheAttributes(
    file: *mut FILE_OBJECT,
    disable_read_ahead: u8,
    disable_write_behind: u8,
) {
    // SAFETY: per the contract.
    let scm = unsafe { cached(file, "CcSetAdditionalCacheAttributes") };
    let mut m = MASTER.lock();
    check_open_locked(&m, scm, "CcSetAdditionalCacheAttributes");
    let mut f = scm.flags.get(&m);
    f = if disable_read_ahead != 0 {
        f | flag::DISABLE_READ_AHEAD
    } else {
        f & !flag::DISABLE_READ_AHEAD
    };
    f = if disable_write_behind != 0 {
        f | flag::DISABLE_WRITE_BEHIND | flag::MODIFIED_WRITE_DISABLED
    } else {
        f & !flag::DISABLE_WRITE_BEHIND
    };
    scm.set_flags(&mut m, f);
}

/// [`CcSetAdditionalCacheAttributesEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccsetadditionalcacheattributesex):
/// read-ahead and write-behind from bits 1 and 2 of `flags`, as
/// [`CcSetAdditionalCacheAttributes`], then the map's other attributes
/// recorded as the pinned kernel records them (bits 0, 3, 4 and 5 of
/// `flags`). NK acts on none of those.
///
/// # Safety
/// As [`CcSetReadAheadGranularity`].
pub(crate) unsafe extern "C" fn CcSetAdditionalCacheAttributesEx(
    file: *mut FILE_OBJECT,
    flags: u32,
) {
    // SAFETY: per the contract.
    let scm = unsafe { cached(file, "CcSetAdditionalCacheAttributesEx") };
    // SAFETY: as above.
    unsafe {
        CcSetAdditionalCacheAttributes(file, u8::from(flags & 2 != 0), u8::from(flags & 4 != 0))
    };
    let mut m = MASTER.lock();
    check_open_locked(&m, scm, "CcSetAdditionalCacheAttributesEx");
    let mut f = scm.flags.get(&m);
    let set = |f: u32, bit: u32, on: bool| if on { f | 1 << bit } else { f & !(1 << bit) };
    f = set(f, 23, flags & 0x1 != 0);
    if flags & 0x8 == 0 && f & 1 << 26 != 0 {
        f |= 1 << 17;
    }
    f = set(f, 26, flags & 0x8 != 0);
    f = set(f, 28, flags & 0x10 != 0);
    f = set(f, 27, flags & 0x20 != 0);
    f = set(f, 12, flags & 0x1000_0000 != 0);
    scm.set_flags(&mut m, f);
}
