//! WDK driver DDI exports extracted from `kernel/memory/contig.rs`.

#![allow(non_snake_case)]

use super::super::PAGE_SIZE;
use super::super::contig::*;
use crate::lib::memory::protect;
use core::ffi::c_void;

/// [`MmAllocateContiguousNodeMemory`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmallocatecontiguousnodememory).
/// `protect` is `PAGE_READWRITE`, alone or with a caching modifier; an
/// executable protection, or one that is not a protection, gets null.
/// NK has one node: `_preferred_node` is ignored.
pub(crate) extern "C" fn MmAllocateContiguousNodeMemory(
    number_of_bytes: usize,
    lowest_acceptable_address: i64,
    highest_acceptable_address: i64,
    boundary_address_multiple: i64,
    protect: u32,
    _preferred_node: u32,
) -> *mut c_void {
    let out: *mut c_void = match protect::protection(protect) {
        Some(p) if p.access && p.write && !p.exec => alloc(
            number_of_bytes,
            lowest_acceptable_address.cast_unsigned(),
            highest_acceptable_address.cast_unsigned(),
            boundary_address_multiple.cast_unsigned(),
        )
        .cast(),
        _ => core::ptr::null_mut(),
    };
    if out.is_null() && crate::debug::trace_miss() {
        kprintln!(
            "mm-miss: MmAllocateContiguousNodeMemory(bytes={number_of_bytes:#x} prot={protect:#x}) -> null"
        );
    }
    out
}

/// [`MmAllocateContiguousMemorySpecifyCache`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmallocatecontiguousmemoryspecifycache).
/// A caching type that is not one gets null.
pub(crate) extern "C" fn MmAllocateContiguousMemorySpecifyCache(
    number_of_bytes: usize,
    lowest_acceptable_address: i64,
    highest_acceptable_address: i64,
    boundary_address_multiple: i64,
    cache_type: u32,
) -> *mut c_void {
    if protect::cache_type(cache_type).is_none() {
        return core::ptr::null_mut();
    }
    alloc(
        number_of_bytes,
        lowest_acceptable_address.cast_unsigned(),
        highest_acceptable_address.cast_unsigned(),
        boundary_address_multiple.cast_unsigned(),
    )
    .cast()
}

/// [`MmFreeContiguousMemory`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmfreecontiguousmemory).
///
/// # Safety
/// `base_address` was returned by `MmAllocateContiguousMemory*` and is no
/// longer referenced by the CPU or any DMA master.
pub(crate) unsafe extern "C" fn MmFreeContiguousMemory(base_address: *mut c_void) {
    // SAFETY: per caller contract.
    unsafe { free(base_address.cast()) };
}

/// [`MmFreeContiguousMemorySpecifyCache`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmfreecontiguousmemoryspecifycache).
/// The block knows its own size and cache attributes (`_number_of_bytes` and
/// `_cache_type` are ignored).
///
/// # Safety
/// `base_address` was returned by `MmAllocateContiguousMemory*` and is no
/// longer referenced by the CPU or any DMA master.
pub(crate) unsafe extern "C" fn MmFreeContiguousMemorySpecifyCache(
    base_address: *mut c_void,
    _number_of_bytes: usize,
    _cache_type: u32,
) {
    // SAFETY: contiguous allocation is no longer referenced or used by DMA.
    unsafe { free(base_address.cast()) };
}

/// [`MmAllocateNonCachedMemory`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmallocatenoncachedmemory):
/// allocate physically contiguous whole pages mapped uncached (`Prot::DEVICE`)
/// into dynamic kernel address space.
pub(crate) extern "C" fn MmAllocateNonCachedMemory(number_of_bytes: usize) -> *mut c_void {
    if number_of_bytes == 0 {
        return core::ptr::null_mut();
    }
    let pages = number_of_bytes.div_ceil(PAGE_SIZE);
    let Some(frames) = super::super::OwnedFrames::alloc(pages) else {
        return core::ptr::null_mut();
    };
    let Some(mapping) = super::super::map::KernelMapping::map_contiguous(
        frames.pa(),
        pages,
        crate::lib::memory::pt::Prot::DEVICE,
    ) else {
        return core::ptr::null_mut();
    };
    frames.into_pa();
    mapping.into_raw() as *mut c_void
}

/// [`MmFreeNonCachedMemory`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmfreenoncachedmemory):
/// unmap and free pages allocated by [`MmAllocateNonCachedMemory`].
///
/// # Safety
/// `base_address` and `number_of_bytes` match a live `MmAllocateNonCachedMemory` call.
pub(crate) unsafe extern "C" fn MmFreeNonCachedMemory(
    base_address: *mut c_void,
    number_of_bytes: usize,
) {
    if base_address.is_null() || number_of_bytes == 0 {
        return;
    }
    let va = base_address as u64 & !(PAGE_SIZE as u64 - 1);
    let pages = number_of_bytes.div_ceil(PAGE_SIZE);
    super::super::map::check_held(va, pages);
    let pa = super::super::map::translate(va);
    // SAFETY: range verified held by `check_held` and caller releases it.
    drop(unsafe { super::super::map::KernelMapping::from_raw(va, pages, true) });
    if let Some(pa) = pa {
        // SAFETY: physical frames are unmapped and no longer referenced.
        unsafe { super::super::free_frames(pa, pages) };
    }
}
