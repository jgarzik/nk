//! WDK driver DDI exports extracted from `kernel/memory/io.rs`.

#![allow(non_snake_case)]

use super::super::io::*;
use super::super::{Pa, map};
use core::ffi::c_void;

/// [`MmMapIoSpaceEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmmapiospaceex):
/// map a range of physical addresses into system space with the given
/// page protection. Null if the protection is not one a system mapping
/// can have, the range is empty, or there is no memory for the mapping.
pub(crate) extern "C" fn MmMapIoSpaceEx(
    physical_address: i64,
    number_of_bytes: usize,
    protect: u32,
) -> *mut c_void {
    map_io_space(physical_address, number_of_bytes, protect)
}

/// [`MmMapIoSpace`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmmapiospace):
/// map a physical range into system space with `MEMORY_CACHING_TYPE`
/// (`0` = NonCached, `1` = Cached, `2` = WriteCombined).
pub(crate) extern "C" fn MmMapIoSpace(
    physical_address: i64,
    number_of_bytes: usize,
    cache_type: u32,
) -> *mut c_void {
    const PAGE_READWRITE: u32 = 0x04;
    const PAGE_NOCACHE: u32 = 0x200;
    const PAGE_WRITECOMBINE: u32 = 0x400;
    let protect = match cache_type {
        0 => PAGE_READWRITE | PAGE_NOCACHE,
        1 => PAGE_READWRITE,
        2 => PAGE_READWRITE | PAGE_WRITECOMBINE,
        _ => return core::ptr::null_mut(),
    };
    map_io_space(physical_address, number_of_bytes, protect)
}

/// `MmSetPermanentCacheAttribute`: set a permanent caching attribute on a
/// physical range (`scmbus.sys`). NK manages cache attributes through page
/// table mappings; `_physical_address` and `_cache_type` are ignored for valid
/// non-zero ranges.
pub(crate) extern "C" fn MmSetPermanentCacheAttribute(
    _physical_address: i64,
    number_of_bytes: usize,
    _cache_type: u32,
) -> nk_ntabi::status::NTSTATUS {
    if number_of_bytes == 0 {
        return nk_ntabi::status::STATUS_INVALID_PARAMETER;
    }
    nk_ntabi::status::STATUS_SUCCESS
}

/// [`MmUnmapIoSpace`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmunmapiospace):
/// remove a mapping `MmMapIoSpaceEx` made, named by the address and
/// length it was made with.
///
/// # Safety
/// `base_address` must have come from `MmMapIoSpace`/`MmMapIoSpaceEx` for
/// `number_of_bytes` and must not be dereferenced afterwards.
pub(crate) unsafe extern "C" fn MmUnmapIoSpace(base_address: *mut c_void, number_of_bytes: usize) {
    // SAFETY: per caller contract.
    unsafe { unmap_physical(base_address.cast(), number_of_bytes) };
}

/// [`MmGetPhysicalAddress`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmgetphysicaladdress):
/// the physical address `base_address` is mapped to; zero if it is not
/// mapped. Callable at any IRQL: it takes no lock.
pub(crate) extern "C" fn MmGetPhysicalAddress(base_address: *mut c_void) -> i64 {
    map::physical(base_address as u64).map_or(0, Pa::raw) as i64
}

/// [`MmGetVirtualForPhysical`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmgetvirtualforphysical):
/// a system address mapped to `physical_address`.
///
/// NK answers with the address in its map of all RAM. For memory from
/// the pool or the contiguous-memory routines that is the address the
/// memory was handed out at. An address that is not RAM has no such
/// mapping: asking for one stops the system.
pub(crate) extern "C" fn MmGetVirtualForPhysical(physical_address: i64) -> *mut c_void {
    let pa = Pa::new(physical_address.cast_unsigned());
    if !super::super::is_ram(pa, 1) {
        crate::debug::bugcheck(format_args!(
            "MmGetVirtualForPhysical: {pa:#x} is not memory"
        ));
    }
    super::super::phys_to_virt(pa).cast()
}
