//! WDK driver DDI exports extracted from `kernel/cache/size.rs`.

#![allow(non_snake_case)]

use super::super::flush::flush_sop;
use super::super::size::*;
use super::super::vacb::{self, Busy};
use super::super::{MASTER, cached, pcm_of, trace};
use crate::lib::cache::VIEW_BYTES;
use crate::memory::section::Sop;
use nk_ntabi::cc::CC_FILE_SIZES;
use nk_ntabi::io::{FILE_OBJECT, IO_STATUS_BLOCK, SECTION_OBJECT_POINTERS};
use nk_ntabi::status::*;

/// [`CcSetFileSizesEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccsetfilesizesex):
/// [`set_file_sizes`], returning its status.
///
/// # Safety
/// As [`set_file_sizes`]; `sizes` readable. At `PASSIVE_LEVEL`.
pub(crate) unsafe extern "C" fn CcSetFileSizesEx(
    file: *mut FILE_OBJECT,
    sizes: *const CC_FILE_SIZES,
) -> NTSTATUS {
    // SAFETY: `sizes` is a readable `CC_FILE_SIZES` pointer from `CcSetFileSizesEx`.
    let sz = unsafe { sizes.read_unaligned() };
    // SAFETY: `file` is a live `FILE_OBJECT` from `CcSetFileSizesEx`.
    unsafe { set_file_sizes(file, &sz) }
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
    // SAFETY: `file` is a live `FILE_OBJECT` from `CcUnmapFileOffsetFromSystemCache`.
    let sop_ptr = unsafe { (*file).SectionObjectPointer.cast() };
    // SAFETY: `sop_ptr` is null or a live `SECTION_OBJECT_POINTERS` attached to `file`.
    let Some(sop) = (unsafe { Sop::from_driver(sop_ptr) }) else {
        return;
    };
    // Acquire a counted reference on the `SharedCacheMap` under `MASTER` so
    // a concurrent `CcUninitializeCacheMap` cannot free `scm` during unmap.
    let Some(scm) = super::super::acquire_map(sop) else {
        return;
    };
    // SAFETY: per caller contract.
    let off = unsafe { offset.read_unaligned() }.cast_unsigned();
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
    // SAFETY: `sop` is null or a live `SECTION_OBJECT_POINTERS` from `CcPurgeCacheSection`.
    let sop_opt = unsafe { Sop::from_driver(sop) };
    let range = if offset.is_null() {
        None
    } else {
        // SAFETY: `offset` is a non-null readable `LARGE_INTEGER` pointer from `CcPurgeCacheSection`.
        Some((unsafe { offset.read_unaligned() }.cast_unsigned(), length))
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
    // SAFETY: `sop` is null or a live `SECTION_OBJECT_POINTERS` from `CcCoherencyFlushAndPurgeCache`.
    let sop = unsafe { Sop::from_driver(sop) };
    let range = if offset.is_null() {
        None
    } else {
        // SAFETY: `offset` is a non-null readable `LARGE_INTEGER` pointer from `CcCoherencyFlushAndPurgeCache`.
        Some((unsafe { offset.read_unaligned() }.cast_unsigned(), length))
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
        set_read_ahead_granularity(pcm, granularity);
    }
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
    let gran_ptr = parameters
        .wrapping_byte_add(core::mem::offset_of!(ReadAheadParameters, granularity))
        .cast::<u32>();
    // SAFETY: `parameters` is a non-null readable `ReadAheadParameters` pointer.
    let granularity = unsafe { gran_ptr.read_unaligned() };
    // SAFETY: `file` is a cached `FILE_OBJECT` from `CcSetReadAheadGranularityEx`.
    if let Some(pcm) = unsafe { pcm_of(file) } {
        set_read_ahead_granularity(pcm, granularity);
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
    let f = apply_basic_cache_attributes(
        &mut m,
        scm,
        disable_read_ahead != 0,
        disable_write_behind != 0,
    );
    scm.set_flags(&mut m, f);
}

/// [`CcSetAdditionalCacheAttributesEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccsetadditionalcacheattributesex):
/// read-ahead and write-behind from bits 1 and 2 of `flags`, as
/// [`CcSetAdditionalCacheAttributes`], plus the remaining `CC_ENABLE_*` /
/// `CC_DISABLE_*` flag bits defined in `ntifs.h` (bits 0, 3, 4 and 5).
/// NK records them and acts on none of those extra hints.
///
/// # Safety
/// As [`CcSetReadAheadGranularity`].
pub(crate) unsafe extern "C" fn CcSetAdditionalCacheAttributesEx(
    file: *mut FILE_OBJECT,
    flags: u32,
) {
    // SAFETY: per the contract.
    let scm = unsafe { cached(file, "CcSetAdditionalCacheAttributesEx") };
    let mut m = MASTER.lock();
    check_open_locked(&m, scm, "CcSetAdditionalCacheAttributesEx");
    let mut f = apply_basic_cache_attributes(&mut m, scm, flags & 2 != 0, flags & 4 != 0);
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
