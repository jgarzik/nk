//! WDK driver DDI exports extracted from `kernel/cache/flush.rs`.

#![allow(non_snake_case)]

use super::super::flush::*;
use super::super::{DIRTY, MASTER};
use crate::kcore::seh;
use nk_ntabi::io::{IO_STATUS_BLOCK, SECTION_OBJECT_POINTERS};
use nk_ntabi::status::*;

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
                && let Some(scm) = super::super::acquire_map(sop)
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

/// [`CcIsThereDirtyData`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccistheredirtydata):
/// whether any file cached on the volume `vpb` has dirty data.
///
/// # Safety
/// `vpb` is a volume parameter block.
pub(crate) unsafe extern "C" fn CcIsThereDirtyData(vpb: *mut core::ffi::c_void) -> u8 {
    let m = MASTER.lock();
    let mut dirty = false;
    super::super::map::each(&m, |m, scm| {
        let file = scm.file_object.get(m);
        // SAFETY: a map's file object lives as long as the map.
        let on_volume = !file.is_null() && unsafe { (*file).Vpb } == vpb;
        let d = DIRTY.lock();
        dirty |= on_volume && scm.dirty_pages.get(&d) != 0;
    });
    u8::from(dirty)
}
