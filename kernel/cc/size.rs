//! A cached file's sizes and contents as a whole: `CcSetFileSizes`,
//! `CcPurgeCacheSection`, `CcCoherencyFlushAndPurgeCache`, `CcZeroData`,
//! and the per-file knobs (`CcSetReadAheadGranularity`,
//! `CcSetAdditionalCacheAttributes`).

use super::flush::{charge, flush_sop, set_dirty_in_mask};
use super::vacb::{self, Busy};
use super::{
    MASTER, Scm, cache_manager_bugcheck, cached, dereference, flag, io_status, or_raise, pcm_of,
    scm_of, trace,
};
use crate::arch::seh::{Context, fourth_argument};
use crate::mm::cache::{self, Resident};
use crate::mm::{PAGE_SIZE, flush};
use nk_cc::VIEW_BYTES;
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
pub unsafe fn set_file_sizes(file: *mut FILE_OBJECT, sizes: &CC_FILE_SIZES) -> NTSTATUS {
    // SAFETY: per the contract.
    let (scm, sop) = unsafe {
        (
            scm_of(file).as_ref(),
            (*file)
                .SectionObjectPointer
                .cast::<SECTION_OBJECT_POINTERS>(),
        )
    };
    let new_size = sizes.FileSize as u64;
    let Some(scm) = scm else {
        if !sop.is_null() && !flush::purge_section(sop, Some((page_up(new_size), 0)), false) {
            return STATUS_USER_MAPPED_FILE;
        }
        return STATUS_SUCCESS;
    };
    {
        let _m = MASTER.lock();
        scm.open_count.set(scm.open_count.get() + 1);
    }
    let result = resize(scm, sizes);
    {
        let _m = MASTER.lock();
        scm.open_count.set(scm.open_count.get() - 1);
    }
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
    let old_size = scm.file_size.load(core::sync::atomic::Ordering::Acquire) as u64;
    if new_size < old_size && scm.flags() & flag::PIN_ACCESS == 0 {
        let first = page_up(new_size).div_ceil(VIEW_BYTES) as usize;
        vacb::unmap_views(scm, first, Busy::Wait);
        // IO-5: Verify section purge succeeds (e.g. no active user view pinning
        // the truncated tail) BEFORE discarding dirty accounting, pinned BCBs,
        // or shrinking `scm.file_size`.
        if !flush::purge_section(scm.sop, Some((page_up(new_size), 0)), false) {
            return STATUS_USER_MAPPED_FILE;
        }
        let page = PAGE_SIZE as u64;
        let gone = scm.with_bcbs(|_, mbcb| mbcb.truncate(new_size.div_ceil(page)));
        charge(scm, -(gone as i64));
        super::pin::discard_from(scm, page_up(new_size));
    }
    let _m = MASTER.lock();
    scm.file_size
        .store(sizes.FileSize, core::sync::atomic::Ordering::Release);
    let valid = sizes.ValidDataLength;
    if valid
        < scm
            .valid_data_length
            .load(core::sync::atomic::Ordering::Acquire)
    {
        scm.valid_data_length
            .store(valid, core::sync::atomic::Ordering::Release);
    }
    if valid
        < scm
            .valid_data_goal
            .load(core::sync::atomic::Ordering::Acquire)
    {
        scm.valid_data_goal
            .store(valid, core::sync::atomic::Ordering::Release);
    }
    STATUS_SUCCESS
}

/// [`CcSetFileSizesEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccsetfilesizesex):
/// [`set_file_sizes`], returning its status.
///
/// # Safety
/// As [`set_file_sizes`]; `sizes` readable. At `PASSIVE_LEVEL`.
pub unsafe extern "C" fn CcSetFileSizesEx(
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
pub fn purge(
    sop: *mut SECTION_OBJECT_POINTERS,
    range: Option<(u64, u32)>,
    uninitialize: bool,
) -> bool {
    // SAFETY: `sop` is a live `SECTION_OBJECT_POINTERS` at `PASSIVE_LEVEL`.
    let Some(scm) = (unsafe { super::acquire_map(sop.cast()) }) else {
        return flush::purge_section(sop, range, false);
    };
    if uninitialize {
        // Every file object caching the file stops caching it.
        loop {
            let file = {
                let _m = MASTER.lock();
                // SAFETY: private maps on the list are live under the lock.
                unsafe { scm.first_private().as_ref() }.map(|p| p.file_object.get())
            };
            let Some(file) = file else { break };
            // SAFETY: a file object caching the file is live.
            unsafe {
                super::map::CcUninitializeCacheMap(file, core::ptr::null(), core::ptr::null_mut())
            };
        }
    }
    let offset = range.map_or(0, |(o, _)| o);
    let end = match range {
        Some((o, len)) if len != 0 => o.saturating_add(u64::from(len)),
        _ => u64::MAX,
    };
    let purged = (|| {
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
                crate::ke::thread::yield_now();
                continue;
            }
            if flush::purge_section(sop, range, false) {
                // The dirty data in the range is gone.
                let page = PAGE_SIZE as u64;
                let first = offset / page;
                let gone = match range {
                    Some((o, len)) if len != 0 => scm.with_bcbs(|_, mbcb| {
                        let mut gone = 0;
                        while let Some(run) =
                            mbcb.take_run(first, (o + u64::from(len)).div_ceil(page), u64::MAX)
                        {
                            gone += run.pages;
                        }
                        gone
                    }),
                    _ => scm.with_bcbs(|_, mbcb| mbcb.truncate(first)),
                };
                charge(scm, -(gone as i64));
                if range.is_none_or(|(_, len)| len == 0) {
                    super::pin::discard_from(scm, offset);
                }
                return true;
            }
            crate::ke::thread::yield_now();
        }
        false
    })();
    dereference(scm);
    purged
}

/// `CcUnmapFileOffsetFromSystemCache`: best-effort unmap of idle system-cache
/// views covering `[offset, offset + length)` on `file`.
///
/// # Safety
/// `file` is a live `FILE_OBJECT`; `offset` is readable.
pub unsafe extern "C" fn CcUnmapFileOffsetFromSystemCache(
    file: *mut FILE_OBJECT,
    offset: *const i64,
    _length: u32,
) {
    if file.is_null() || offset.is_null() {
        return;
    }
    // SAFETY: per caller contract.
    let sop = unsafe { (*file).SectionObjectPointer };
    if sop.is_null() {
        return;
    }
    // Acquire a counted reference on the `SharedCacheMap` under `MASTER` so
    // a concurrent `CcUninitializeCacheMap` cannot free `scm` during unmap.
    // SAFETY: `sop` is a live `SECTION_OBJECT_POINTERS` at `PASSIVE_LEVEL`.
    let Some(scm) = (unsafe { super::acquire_map(sop.cast()) }) else {
        return;
    };
    // SAFETY: per caller contract.
    let off = unsafe { offset.read_unaligned() as u64 };
    let _ = vacb::unmap_views(scm, (off / VIEW_BYTES) as usize, Busy::Fail);
    dereference(scm);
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
pub unsafe extern "C" fn CcPurgeCacheSection(
    sop: *mut SECTION_OBJECT_POINTERS,
    offset: *const i64,
    length: u32,
    flags: u32,
) -> u8 {
    // SAFETY: per the contract.
    let range = unsafe { offset.as_ref() }.map(|&o| (o as u64, length));
    let purged = purge(sop, range, flags & 1 != 0);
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
pub unsafe extern "C" fn CcCoherencyFlushAndPurgeCache(
    sop: *mut SECTION_OBJECT_POINTERS,
    offset: *const i64,
    length: u32,
    iosb: *mut IO_STATUS_BLOCK,
    flags: u32,
) {
    // SAFETY: per the contract.
    let range = unsafe { offset.as_ref() }.map(|&o| (o as u64, length));
    let mut result = flush_sop(sop, range);
    if !nt_error(result.Status) && flags & 1 == 0 && !purge(sop, range, false) {
        result.Status = STATUS_CACHE_PAGE_LOCKED;
    }
    // SAFETY: per the contract.
    unsafe { iosb.write(result) };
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

/// Zero `[start, end)` directly on disk via synchronous paging writes when
/// `file` has no cache map (`CcZeroDataOnDisk`).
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
    let buf = crate::mm::pool::alloc_zeroed(CHUNK, u32::from_le_bytes(*b"CcZd"));
    if buf.is_null() {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    let mut at = start & !511u64;
    let limit = end.next_multiple_of(512);
    let mut result = Ok(true);
    while at < limit {
        let len = ((limit - at) as usize).min(CHUNK);
        // SAFETY: `buf` is a non-paged pool buffer of `CHUNK >= len` bytes.
        let mdl = unsafe {
            crate::io::mdl::IoAllocateMdl(buf.cast(), len as u32, 0, 0, core::ptr::null_mut())
        };
        if mdl.is_null() {
            result = Err(STATUS_INSUFFICIENT_RESOURCES);
            break;
        }
        // SAFETY: `buf` is non-paged pool; `mdl` was just allocated for it.
        unsafe { crate::io::mdl::MmBuildMdlForNonPagedPool(mdl) };
        let mut event = core::mem::MaybeUninit::<nk_ntabi::ke::KEVENT>::zeroed();
        // SAFETY: initializing local `KEVENT` as NotificationEvent (0), nonsignaled.
        unsafe { crate::ke::wait::KeInitializeEvent(event.as_mut_ptr(), 0, 0) };
        let mut iosb = IO_STATUS_BLOCK {
            Status: 0,
            Information: 0,
        };
        // SAFETY: `file`, `mdl`, `event`, and `iosb` are live for the request.
        let mut st = unsafe {
            crate::io::paging::synchronous_page_write(
                file,
                mdl,
                at as i64,
                event.as_mut_ptr(),
                &raw mut iosb,
                0,
            )
        };
        if st == STATUS_PENDING {
            // SAFETY: `event` is initialized and signaled by completion.
            unsafe {
                crate::ke::wait::KeWaitForSingleObject(
                    event.as_mut_ptr().cast(),
                    0,
                    0,
                    0,
                    core::ptr::null(),
                );
            }
            st = iosb.Status;
        }
        // SAFETY: `mdl` is no longer in flight.
        unsafe { crate::io::mdl::IoFreeMdl(mdl) };
        if !nt_success(st) {
            result = Err(st);
            break;
        }
        at += len as u64;
    }
    let _ = crate::mm::pool::free(buf);
    result
}

/// `CcZeroData`'s work: zero `[start, end)` through the cache, marking it
/// dirty. Pages zeroed whole are not read.
///
/// # Safety
/// `file` is a live file object of a file system.
pub unsafe fn zero_data(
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
            let part = u64::from(v.left).min(end - at);
            let resident =
                cache::make_resident(v.va, part as usize, Resident::NoIo).map_err(io_status);
            vacb::free_va(v.vacb);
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
        let part = u64::from(v.left).min(end - at);
        let mode = if !wait {
            Resident::NoIo
        } else {
            Resident::WillOverwrite
        };
        // Pages zeroed whole need no read; without waiting nothing is read.
        let resident = cache::make_resident(v.va, part as usize, mode).map_err(io_status);
        let r = match resident {
            Ok(true) => match set_dirty_in_mask(scm, at, part) {
                Ok(()) => {
                    // SAFETY: the view's resident bytes.
                    unsafe { core::ptr::write_bytes(v.va as *mut u8, 0, part as usize) };
                    Ok(true)
                }
                Err(status) => Err(status),
            },
            other => other,
        };
        vacb::free_va(v.vacb);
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
pub unsafe extern "C" fn CcSetReadAheadGranularity(file: *mut FILE_OBJECT, granularity: u32) {
    // SAFETY: per the contract.
    if let Some(pcm) = unsafe { pcm_of(file) } {
        pcm.read_ahead_mask.set(granularity.wrapping_sub(1));
    }
}

/// `READ_AHEAD_PARAMETERS` passed to [`CcSetReadAheadGranularityEx`] (`ntifs.h`).
#[repr(C)]
pub struct ReadAheadParameters {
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
pub unsafe extern "C" fn CcSetReadAheadGranularityEx(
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

/// The map of a file object an attribute is set on: one with a file
/// object caching it.
///
/// # Safety
/// `file` is a cached file object.
unsafe fn open_map(file: *mut FILE_OBJECT, routine: &str) -> &'static Scm {
    // SAFETY: per the contract.
    let scm = unsafe { cached(file, routine) };
    if scm.open_count.get() == 0 {
        cache_manager_bugcheck(format_args!("{routine} on a map no file object has open"));
    }
    scm
}

/// [`CcSetAdditionalCacheAttributes`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccsetadditionalcacheattributes):
/// turn read-ahead and write-behind off or on for the file. Turning
/// write-behind off also leaves the file's pages to the cache manager's
/// flushes alone; turning it on again does not undo that, as on Windows.
///
/// # Safety
/// As [`CcSetReadAheadGranularity`].
pub unsafe extern "C" fn CcSetAdditionalCacheAttributes(
    file: *mut FILE_OBJECT,
    disable_read_ahead: u8,
    disable_write_behind: u8,
) {
    // SAFETY: per the contract.
    let scm = unsafe { open_map(file, "CcSetAdditionalCacheAttributes") };
    let _m = MASTER.lock();
    let mut f = scm.flags();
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
    scm.set_flags(f);
}

/// [`CcSetAdditionalCacheAttributesEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccsetadditionalcacheattributesex):
/// read-ahead and write-behind from bits 1 and 2 of `flags`, as
/// [`CcSetAdditionalCacheAttributes`], then the map's other attributes
/// recorded as the pinned kernel records them (bits 0, 3, 4 and 5 of
/// `flags`). NK acts on none of those.
///
/// # Safety
/// As [`CcSetReadAheadGranularity`].
pub unsafe extern "C" fn CcSetAdditionalCacheAttributesEx(file: *mut FILE_OBJECT, flags: u32) {
    // SAFETY: per the contract.
    let scm = unsafe { open_map(file, "CcSetAdditionalCacheAttributesEx") };
    // SAFETY: as above.
    unsafe {
        CcSetAdditionalCacheAttributes(file, u8::from(flags & 2 != 0), u8::from(flags & 4 != 0))
    };
    let _m = MASTER.lock();
    let mut f = scm.flags();
    let set = |f: u32, bit: u32, on: bool| if on { f | 1 << bit } else { f & !(1 << bit) };
    f = set(f, 23, flags & 0x1 != 0);
    if flags & 0x8 == 0 && f & 1 << 26 != 0 {
        f |= 1 << 17;
    }
    f = set(f, 26, flags & 0x8 != 0);
    f = set(f, 28, flags & 0x10 != 0);
    f = set(f, 27, flags & 0x20 != 0);
    f = set(f, 12, flags & 0x1000_0000 != 0);
    scm.set_flags(f);
}
