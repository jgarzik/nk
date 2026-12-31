//! Physically contiguous memory within a range of physical addresses:
//! what a device that cannot reach all of memory, or needs one run of
//! it, is given.
//!
//! The memory is a pool block of whole pages (`PoolBlock::try_alloc_contiguous`),
//! so it is counted and checked like any other, lies in the map of all
//! RAM, and is zeroed. It is always cached, readable and writable and
//! not executable: a request for other caching gets cached memory,
//! which no driver can tell apart on machines whose devices see what the
//! processor wrote; a request for executable memory is refused.

#![allow(non_snake_case)]

pub(super) use super::{PAGE_SIZE, Pa, pool};
pub(super) use crate::lib::memory::frames::Within;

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
        Some(within) if bytes != 0 => pool::PoolBlock::try_alloc_contiguous(bytes, TAG, &within)
            .map_or(core::ptr::null_mut(), pool::PoolBlock::into_raw),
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
    pool::PoolBlock::free_or_bugcheck(unsafe { pool::PoolBlock::adopt(base) });
}
