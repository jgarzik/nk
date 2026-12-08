//! Physically contiguous memory within a range of physical addresses:
//! what a device that cannot reach all of memory, or needs one run of
//! it, is given.
//!
//! The memory is a pool block of whole pages (`pool::alloc_contiguous`),
//! so it is counted and checked like any other, lies in the map of all
//! RAM, and is zeroed. It is always cached, readable and writable and
//! not executable: a request for other caching gets cached memory,
//! which no driver can tell apart on machines whose devices see what the
//! processor wrote; a request for executable memory is refused.

#![allow(non_snake_case)]

use super::{PAGE_SIZE, Pa, pool};
use core::ffi::c_void;
use nk_memory::frames::Within;
use nk_memory::protect;

const TAG: u32 = u32::from_le_bytes(*b"MmCm");

/// `bytes` bytes of contiguous memory whose every byte has a physical
/// address in `lowest..=highest`, not crossing a multiple of `boundary`
/// (0: no boundary). Null if there is no such run free.
pub(crate) fn alloc(bytes: usize, lowest: u64, highest: u64, boundary: u64) -> *mut u8 {
    match Within::bytes(
        Pa::new(lowest),
        Pa::new(highest),
        boundary,
        PAGE_SIZE as u64,
    ) {
        Some(within) if bytes != 0 => pool::alloc_contiguous(bytes, TAG, &within),
        _ => core::ptr::null_mut(),
    }
}

/// Free memory from [`alloc`]; anything else stops the system.
///
/// # Safety
/// `base` must be a live allocation from [`alloc`] that has not been freed and
/// has no remaining live references or DMA accesses.
pub(crate) unsafe fn free(base: *mut u8) {
    // SAFETY: per the contract.
    if unsafe { pool::free(base) }.is_err() {
        crate::debug::bugcheck(format_args!(
            "0x000000C2 BAD_POOL_CALLER: free of {base:p}, which is not live contiguous memory"
        ));
    }
}

/// [`MmAllocateContiguousNodeMemory`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmallocatecontiguousnodememory).
/// `protect` is `PAGE_READWRITE`, alone or with a caching modifier; an
/// executable protection, or one that is not a protection, gets null.
/// NK has one node: the preferred node is not looked at.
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
/// The block knows its own size.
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
    let Some(frames) = super::OwnedFrames::alloc(pages) else {
        return core::ptr::null_mut();
    };
    let Some(mapping) =
        super::map::KernelMapping::map_contiguous(frames.pa(), pages, nk_memory::pt::Prot::DEVICE)
    else {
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
    super::map::check_held(va, pages);
    let pa = super::map::translate(va);
    // SAFETY: range verified held by `check_held` and caller releases it.
    unsafe { super::map::unmap(va, pages) };
    // SAFETY: VA range was unmapped above and belongs exclusively to this allocation.
    unsafe { super::map::free_va(va, pages) };
    if let Some(pa) = pa {
        // SAFETY: physical frames are unmapped and no longer referenced.
        unsafe { super::free_frames(pa, pages) };
    }
}
