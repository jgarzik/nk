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

use super::{PAGE_SIZE, pool};
use core::ffi::c_void;
use nk_mm::frames::Within;
use nk_mm::protect;

const TAG: u32 = u32::from_le_bytes(*b"MmCm");

/// `bytes` bytes of contiguous memory whose every byte has a physical
/// address in `lowest..=highest`, not crossing a multiple of `boundary`
/// (0: no boundary). Null if there is no such run free.
pub fn alloc(bytes: usize, lowest: u64, highest: u64, boundary: u64) -> *mut u8 {
    match Within::bytes(lowest, highest, boundary, PAGE_SIZE as u64) {
        Some(within) if bytes != 0 => pool::alloc_contiguous(bytes, TAG, &within),
        _ => core::ptr::null_mut(),
    }
}

/// Free memory from [`alloc`]; anything else stops the system.
///
/// # Safety
/// `base` must be a live allocation from [`alloc`] that has not been freed and
/// has no remaining live references or DMA accesses.
pub unsafe fn free(base: *mut u8) {
    // SAFETY: per the contract.
    if unsafe { pool::free(base) }.is_err() {
        crate::kd::bugcheck(format_args!(
            "0x000000C2 BAD_POOL_CALLER: free of {base:p}, which is not live contiguous memory"
        ));
    }
}

/// [`MmAllocateContiguousNodeMemory`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmallocatecontiguousnodememory).
/// `protect` is `PAGE_READWRITE`, alone or with a caching modifier; an
/// executable protection, or one that is not a protection, gets null.
/// NK has one node: the preferred node is not looked at.
pub extern "C" fn MmAllocateContiguousNodeMemory(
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
            lowest_acceptable_address as u64,
            highest_acceptable_address as u64,
            boundary_address_multiple as u64,
        )
        .cast(),
        _ => core::ptr::null_mut(),
    };
    if out.is_null() && crate::kd::trace_miss() {
        kprintln!(
            "mm-miss: MmAllocateContiguousNodeMemory(bytes={number_of_bytes:#x} prot={protect:#x}) -> null"
        );
    }
    out
}

/// [`MmAllocateContiguousMemorySpecifyCache`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmallocatecontiguousmemoryspecifycache).
/// A caching type that is not one gets null.
pub extern "C" fn MmAllocateContiguousMemorySpecifyCache(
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
        lowest_acceptable_address as u64,
        highest_acceptable_address as u64,
        boundary_address_multiple as u64,
    )
    .cast()
}

/// [`MmFreeContiguousMemory`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmfreecontiguousmemory).
///
/// # Safety
/// `base_address` was returned by `MmAllocateContiguousMemory*` and is no
/// longer referenced by the CPU or any DMA master.
pub unsafe extern "C" fn MmFreeContiguousMemory(base_address: *mut c_void) {
    // SAFETY: per caller contract.
    unsafe { free(base_address.cast()) };
}

/// [`MmFreeContiguousMemorySpecifyCache`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmfreecontiguousmemoryspecifycache).
/// The block knows its own size.
///
/// # Safety
/// `base_address` was returned by `MmAllocateContiguousMemory*` and is no
/// longer referenced by the CPU or any DMA master.
pub unsafe extern "C" fn MmFreeContiguousMemorySpecifyCache(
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
pub extern "C" fn MmAllocateNonCachedMemory(number_of_bytes: usize) -> *mut c_void {
    if number_of_bytes == 0 {
        return core::ptr::null_mut();
    }
    let pages = number_of_bytes.div_ceil(PAGE_SIZE);
    let Some(pa) = super::alloc_frames(pages) else {
        return core::ptr::null_mut();
    };
    let Some(va) = super::map::alloc_va(pages) else {
        // SAFETY: physical frames are unmapped and no longer referenced.
        unsafe { super::free_frames(pa, pages) };
        return core::ptr::null_mut();
    };
    if super::map::map(va, pa, pages, nk_mm::pt::Prot::DEVICE).is_err() {
        // SAFETY: freshly reserved VA that failed mapping.
        unsafe {
            super::map::unmap(va, pages);
            super::map::free_va(va, pages);
        }
        // SAFETY: physical frames are unmapped and no longer referenced.
        unsafe { super::free_frames(pa, pages) };
        return core::ptr::null_mut();
    }
    va as *mut c_void
}

/// [`MmFreeNonCachedMemory`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmfreenoncachedmemory):
/// unmap and free pages allocated by [`MmAllocateNonCachedMemory`].
///
/// # Safety
/// `base_address` and `number_of_bytes` match a live `MmAllocateNonCachedMemory` call.
pub unsafe extern "C" fn MmFreeNonCachedMemory(base_address: *mut c_void, number_of_bytes: usize) {
    if base_address.is_null() || number_of_bytes == 0 {
        return;
    }
    let va = base_address as u64 & !(PAGE_SIZE as u64 - 1);
    let pages = number_of_bytes.div_ceil(PAGE_SIZE);
    super::map::check_held(va, pages);
    let pa = super::map::translate(va);
    // SAFETY: range verified held by `check_held` and caller releases it.
    unsafe {
        super::map::unmap(va, pages);
        super::map::free_va(va, pages);
    }
    if let Some(pa) = pa {
        // SAFETY: physical frames are unmapped and no longer referenced.
        unsafe { super::free_frames(pa, pages) };
    }
}
