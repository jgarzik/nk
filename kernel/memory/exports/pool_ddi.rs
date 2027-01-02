//! WDK driver DDI exports extracted from `kernel/memory/pool.rs`.

#![allow(non_snake_case)]

use super::super::pool::*;

/// [`ExQueryPoolBlockSize`](https://learn.microsoft.com/en-us/windows-hardware/drivers/):
/// return the allocated byte size of `pool_block` and clear `*quota_charged`.
///
/// # Safety
/// `pool_block` is a live pool allocation; `quota_charged` is null or writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn ExQueryPoolBlockSize(
    pool_block: *const core::ffi::c_void,
    quota_charged: *mut u8,
) -> usize {
    if !quota_charged.is_null() {
        // SAFETY: per the contract.
        unsafe { quota_charged.write(0) };
    }
    if pool_block.is_null() {
        return 0;
    }
    info(pool_block.addr()).map_or(0, |(size, _)| size)
}

/// [`ExAllocatePoolWithTag`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddm/nf-wdm-exallocatepoolwithtag).
/// Every pool type gets non-paged memory, which is always a legal answer.
/// When memory is exhausted: null, or with
/// `POOL_RAISE_IF_ALLOCATION_FAILURE` in the pool type the exception
/// `STATUS_INSUFFICIENT_RESOURCES`. The contents are unspecified.
#[allow(non_snake_case)]
#[deprecated(note = "NT export shim; interior code must call `memory::pool::alloc` or `PoolBox`")]
pub(crate) extern "C" fn ExAllocatePoolWithTag(
    pool_type: u32,
    number_of_bytes: usize,
    tag: u32,
) -> *mut core::ffi::c_void {
    alloc_with_tag(pool_type, number_of_bytes, tag)
}

/// [`ExAllocatePool2`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatepool2):
/// allocate `number_of_bytes` of kernel pool memory, zeroed unless
/// `POOL_FLAG_UNINITIALIZED` is set. Supports `POOL_FLAG_NON_PAGED`,
/// `POOL_FLAG_NON_PAGED_EXECUTE` (`Prot::RWX`), `POOL_FLAG_PAGED`,
/// `POOL_FLAG_CACHE_ALIGNED` (page/cache-line aligned), and
/// `POOL_FLAG_RAISE_ON_FAILURE`. Accepts `POOL_FLAG_USE_QUOTA` (NK does not
/// charge per-process pool quota) and `POOL_FLAG_SESSION` (mapped onto global
/// non-paged pool).
#[allow(non_snake_case)]
pub(crate) extern "C" fn ExAllocatePool2(
    flags: u64,
    number_of_bytes: usize,
    tag: u32,
) -> *mut core::ffi::c_void {
    const REQUIRED_MASK: u64 = 0x0000_0000_FFFF_FFFF;
    const USE_QUOTA: u64 = 0x1;
    const UNINITIALIZED: u64 = 0x2;
    const SESSION: u64 = 0x4;
    const CACHE_ALIGNED: u64 = 0x8;
    const RAISE_ON_FAILURE: u64 = 0x20;
    const NON_PAGED: u64 = 0x40;
    const NON_PAGED_EXECUTE: u64 = 0x80;
    const PAGED: u64 = 0x100;
    const KNOWN_REQUIRED: u64 = USE_QUOTA
        | UNINITIALIZED
        | SESSION
        | CACHE_ALIGNED
        | RAISE_ON_FAILURE
        | NON_PAGED
        | NON_PAGED_EXECUTE
        | PAGED;
    // Per WDK `POOL_FLAGS`, bits 0..31 are required flags (unrecognized bits
    // fail the allocation) and bits 32..63 are optional flags (unrecognized
    // bits such as `POOL_FLAG_SPECIAL_POOL` are ignored).
    let types = flags & (NON_PAGED | NON_PAGED_EXECUTE | PAGED);
    if (flags & REQUIRED_MASK & !KNOWN_REQUIRED) != 0 || types.count_ones() != 1 {
        if flags & RAISE_ON_FAILURE != 0 {
            raise_no_memory();
        }
        return core::ptr::null_mut();
    }
    let exec = flags & NON_PAGED_EXECUTE != 0;
    let block = if flags & CACHE_ALIGNED != 0 {
        alloc_cache_aligned(number_of_bytes.max(1), tag, exec)
    } else if exec {
        alloc_exec(number_of_bytes.max(1), tag)
    } else {
        alloc(number_of_bytes.max(1), tag)
    };
    if block.is_null() {
        if flags & RAISE_ON_FAILURE != 0 {
            raise_no_memory();
        }
        return core::ptr::null_mut();
    }
    if flags & UNINITIALIZED == 0 {
        // SAFETY: a fresh block of at least that many bytes.
        unsafe { block.write_bytes(0, number_of_bytes) };
    }
    block.cast()
}

/// [`ExAllocatePool`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatepool):
/// `ExAllocatePoolWithTag` under the tag Windows gives a caller that
/// names none, `None`.
#[allow(non_snake_case)]
pub(crate) extern "C" fn ExAllocatePool(
    pool_type: u32,
    number_of_bytes: usize,
) -> *mut core::ffi::c_void {
    alloc_with_tag(pool_type, number_of_bytes, u32::from_le_bytes(*b"None"))
}

/// [`ExAllocatePoolWithQuotaTag`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatepoolwithquotatag).
/// NK charges no quotas: there is one process. When memory is exhausted
/// it raises `STATUS_INSUFFICIENT_RESOURCES`, unless the caller asked
/// for null instead (`POOL_QUOTA_FAIL_INSTEAD_OF_RAISE`).
#[allow(non_snake_case)]
pub(crate) extern "C" fn ExAllocatePoolWithQuotaTag(
    pool_type: u32,
    number_of_bytes: usize,
    tag: u32,
) -> *mut core::ffi::c_void {
    let exec = is_exec_pool_type(pool_type);
    let block = if is_cache_aligned_pool_type(pool_type) {
        alloc_cache_aligned(number_of_bytes.max(1), tag, exec)
    } else if exec {
        alloc_exec(number_of_bytes.max(1), tag)
    } else {
        alloc(number_of_bytes.max(1), tag)
    };
    if block.is_null() && pool_type & QUOTA_FAIL_INSTEAD_OF_RAISE == 0 {
        raise_no_memory();
    }
    block.cast()
}

/// [`ExFreePoolWithTag`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exfreepoolwithtag).
/// Freeing what was not allocated, or a block written past its end, stops
/// the system, as on Windows (`_tag` is ignored: tags are advisory).
///
/// # Safety
/// `p` came from a pool allocation routine and is not used afterwards.
#[allow(non_snake_case)]
#[deprecated(note = "NT export shim; interior code must use `PoolBox` or `PoolBlock`")]
pub(crate) unsafe extern "C" fn ExFreePoolWithTag(p: *mut core::ffi::c_void, _tag: u32) {
    // SAFETY: pool block is uniquely owned and no longer referenced.
    check_free_result(p.addr(), unsafe { free(p.cast()) });
}

/// [`ExFreePool`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-exfreepool):
/// `ExFreePoolWithTag` for a caller that names no tag.
///
/// # Safety
/// As `ExFreePoolWithTag`.
#[allow(non_snake_case)]
#[deprecated(note = "NT export shim; interior code must use `PoolBox` or `PoolBlock`")]
pub(crate) unsafe extern "C" fn ExFreePool(p: *mut core::ffi::c_void) {
    // SAFETY: pool block is uniquely owned and no longer referenced.
    check_free_result(p.addr(), unsafe { free(p.cast()) });
}

/// [`ExAllocatePoolWithTagPriority`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatepoolwithtagpriority).
/// The priority says how readily Windows may refuse when memory runs
/// low. NK refuses only when it has none, so `_priority` is ignored.
#[allow(non_snake_case)]
pub(crate) extern "C" fn ExAllocatePoolWithTagPriority(
    pool_type: u32,
    number_of_bytes: usize,
    tag: u32,
    _priority: u32,
) -> *mut core::ffi::c_void {
    alloc_with_tag(pool_type, number_of_bytes, tag)
}
