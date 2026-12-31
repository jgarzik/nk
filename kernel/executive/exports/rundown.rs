//! WDK driver DDI exports extracted from `kernel/executive/rundown.rs`.

#![allow(non_snake_case)]

use super::super::rundown::*;
use crate::lib::executive::rundown::{self};
use crate::memory::pool;
use core::mem::MaybeUninit;
use core::sync::atomic::Ordering;
use nk_ntabi::ex::{EX_RUNDOWN_REF, EX_RUNDOWN_REF_CACHE_AWARE};

/// [`ExInitializeRundownProtection`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exinitializerundownprotection).
///
/// # Safety
/// `reference` is writable and nothing else is using it.
#[deprecated(note = "NT export shim; interior code must use `executive::rundown::Rundown`")]
pub(crate) unsafe extern "C" fn ExInitializeRundownProtection(reference: *mut EX_RUNDOWN_REF) {
    // SAFETY: per the contract; `EX_RUNDOWN_REF` is `AtomicUsize`.
    unsafe { &*reference }.store(0, Ordering::Release);
}

/// [`ExAcquireRundownProtection`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquirerundownprotection):
/// `TRUE` with a hold on the object, `FALSE` once it is being run down.
///
/// # Safety
/// `reference` points to initialised run-down protection.
#[deprecated(note = "NT export shim; interior code must use `executive::rundown::Rundown`")]
pub(crate) unsafe extern "C" fn ExAcquireRundownProtection(reference: *mut EX_RUNDOWN_REF) -> u8 {
    // SAFETY: per the contract; `EX_RUNDOWN_REF` is `AtomicUsize`.
    acquire(unsafe { &*reference })
}

/// [`ExAcquireRundownProtectionEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquirerundownprotectionex).
///
/// # Safety
/// `reference` points to initialised run-down protection.
pub(crate) unsafe extern "C" fn ExAcquireRundownProtectionEx(
    reference: *mut EX_RUNDOWN_REF,
    count: u32,
) -> u8 {
    // SAFETY: per the contract; `EX_RUNDOWN_REF` is `AtomicUsize`.
    acquire_ex(unsafe { &*reference }, count)
}

/// [`ExReleaseRundownProtection`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exreleaserundownprotection).
///
/// # Safety
/// The caller holds the protection `reference` points to.
#[deprecated(note = "NT export shim; interior code must use `executive::rundown::Rundown`")]
pub(crate) unsafe extern "C" fn ExReleaseRundownProtection(reference: *mut EX_RUNDOWN_REF) {
    // SAFETY: per the contract; `EX_RUNDOWN_REF` is `AtomicUsize`.
    release(unsafe { &*reference });
}

/// [`ExReleaseRundownProtectionEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exreleaserundownprotectionex).
///
/// # Safety
/// The caller holds `count` references on the protection `reference` points to.
pub(crate) unsafe extern "C" fn ExReleaseRundownProtectionEx(
    reference: *mut EX_RUNDOWN_REF,
    count: u32,
) {
    // SAFETY: per the contract; `EX_RUNDOWN_REF` is `AtomicUsize`.
    release_ex(unsafe { &*reference }, count);
}

/// [`ExReInitializeRundownProtection`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exreinitializerundownprotection).
///
/// # Safety
/// `reference` points to a rundown-protection structure that has finished running down.
pub(crate) unsafe extern "C" fn ExReInitializeRundownProtection(reference: *mut EX_RUNDOWN_REF) {
    // SAFETY: per the contract; `EX_RUNDOWN_REF` is `AtomicUsize`.
    unsafe { &*reference }.store(0, Ordering::Release);
}

/// [`ExRundownCompleted`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exrundowncompleted):
/// mark the rundown as complete so subsequent acquires fail immediately.
///
/// # Safety
/// `reference` points to a rundown-protection structure whose run-down has completed.
pub(crate) unsafe extern "C" fn ExRundownCompleted(reference: *mut EX_RUNDOWN_REF) {
    // SAFETY: per the contract; `EX_RUNDOWN_REF` is `AtomicUsize`.
    unsafe { &*reference }.store(rundown::ACTIVE, Ordering::Release);
}

/// [`ExWaitForRundownProtectionRelease`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exwaitforrundownprotectionrelease):
/// let nobody new in, and wait for the holders there are. For
/// `PASSIVE_LEVEL` and `APC_LEVEL`.
///
/// # Safety
/// `reference` points to initialised run-down protection that stays
/// valid until this returns.
#[deprecated(note = "NT export shim; interior code must use `executive::rundown::Rundown`")]
pub(crate) unsafe extern "C" fn ExWaitForRundownProtectionRelease(reference: *mut EX_RUNDOWN_REF) {
    // SAFETY: per the contract; `EX_RUNDOWN_REF` is `AtomicUsize`.
    let _ = wait_word(unsafe { &*reference });
}

/// [`ExSizeOfRundownProtectionCacheAware`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exsizeofrundownprotectioncacheaware).
pub(crate) extern "C" fn ExSizeOfRundownProtectionCacheAware() -> usize {
    cache_aware_size()
}

/// [`ExInitializeRundownProtectionCacheAware`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exinitializerundownprotectioncacheaware):
/// lay the block out in the caller's buffer.
///
/// # Safety
/// `block` is writable for `size` bytes, which is what
/// `ExSizeOfRundownProtectionCacheAware` returned.
pub(crate) unsafe extern "C" fn ExInitializeRundownProtectionCacheAware(
    block: *mut EX_RUNDOWN_REF_CACHE_AWARE,
    size: usize,
) {
    let base = block.addr();
    let words = rundown::cache_aware_words(base, size, CACHE_LINE);
    let run_refs = block
        .wrapping_byte_add(words.first.wrapping_sub(base))
        .cast::<EX_RUNDOWN_REF>();
    // SAFETY: per the contract; the words lie within the buffer.
    unsafe {
        set_up(
            block,
            run_refs,
            words,
            nk_ntabi::sentinel_ptr(NOT_FROM_POOL),
        )
    };
}

/// [`ExAllocateCacheAwareRundownProtection`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatecacheawarerundownprotection):
/// a cache-aware block from the pool, or null without memory.
pub(crate) extern "C" fn ExAllocateCacheAwareRundownProtection(
    pool_type: u32,
    tag: u32,
) -> *mut EX_RUNDOWN_REF_CACHE_AWARE {
    let Ok(header_block) =
        pool::PoolBlock::try_alloc_with_tag(pool_type, rundown::CACHE_AWARE_HEADER, tag)
    else {
        return core::ptr::null_mut();
    };
    // The words alone, as a buffer of the caller's would hold them
    // after its header.
    let size = cache_aware_size() - rundown::CACHE_AWARE_HEADER;
    let Ok(memory_block) = pool::PoolBlock::try_alloc_with_tag(pool_type, size, tag) else {
        return core::ptr::null_mut();
    };
    let header = header_block.into_raw().cast::<EX_RUNDOWN_REF_CACHE_AWARE>();
    let memory = memory_block.into_raw();
    let mem_addr = memory.addr();
    let words = rundown::cache_aware_words(
        mem_addr - rundown::CACHE_AWARE_HEADER,
        size + rundown::CACHE_AWARE_HEADER,
        CACHE_LINE,
    );
    let run_refs = memory
        .wrapping_add(words.first.wrapping_sub(mem_addr))
        .cast::<EX_RUNDOWN_REF>();
    // SAFETY: both blocks are fresh; the words lie within the second.
    unsafe { set_up(header, run_refs, words, memory.cast()) };
    header
}

/// [`ExFreeCacheAwareRundownProtection`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exfreecacheawarerundownprotection).
///
/// # Safety
/// `block` came from `ExAllocateCacheAwareRundownProtection` and is not
/// used afterwards.
pub(crate) unsafe extern "C" fn ExFreeCacheAwareRundownProtection(
    block: *mut EX_RUNDOWN_REF_CACHE_AWARE,
) {
    // SAFETY: caller guarantees `block` came from `ExAllocateCacheAwareRundownProtection`.
    let backing = unsafe { (*block).PoolToFree };
    // SAFETY: `backing` is the per-CPU backing pool block allocated alongside `block`.
    drop(unsafe { pool::PoolBlock::adopt(backing.cast()) });
    // SAFETY: `block` is the header pool block returned by `ExAllocateCacheAwareRundownProtection`.
    drop(unsafe { pool::PoolBlock::adopt(block.cast()) });
}

/// [`ExReInitializeRundownProtectionCacheAware`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exreinitializerundownprotectioncacheaware):
/// let holders in again after a run-down.
///
/// # Safety
/// `block` is an initialised cache-aware block that has been run down.
pub(crate) unsafe extern "C" fn ExReInitializeRundownProtectionCacheAware(
    block: *mut EX_RUNDOWN_REF_CACHE_AWARE,
) {
    // SAFETY: caller guarantees `block` is an initialized cache-aware block.
    let count = unsafe { (*block).Number };
    for index in 0..count {
        // SAFETY: `index < count`, so `word_at` points to a valid per-CPU word in `block`.
        let slot = unsafe { word_at(block, index) };
        slot.store(0, Ordering::Release);
    }
}

/// [`ExAcquireRundownProtectionCacheAware`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquirerundownprotectioncacheaware).
///
/// # Safety
/// `block` is an initialised cache-aware block.
pub(crate) unsafe extern "C" fn ExAcquireRundownProtectionCacheAware(
    block: *mut EX_RUNDOWN_REF_CACHE_AWARE,
) -> u8 {
    // SAFETY: per the contract.
    acquire(unsafe { word_here(block) })
}

/// [`ExReleaseRundownProtectionCacheAware`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exreleaserundownprotectioncacheaware).
///
/// # Safety
/// The caller holds the protection of the cache-aware block.
pub(crate) unsafe extern "C" fn ExReleaseRundownProtectionCacheAware(
    block: *mut EX_RUNDOWN_REF_CACHE_AWARE,
) {
    // SAFETY: per the contract.
    release(unsafe { word_here(block) });
}

/// [`ExAcquireRundownProtectionCacheAwareEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquirerundownprotectioncacheawareex).
///
/// # Safety
/// `block` is an initialised cache-aware block.
pub(crate) unsafe extern "C" fn ExAcquireRundownProtectionCacheAwareEx(
    block: *mut EX_RUNDOWN_REF_CACHE_AWARE,
    count: u32,
) -> u8 {
    // SAFETY: per the contract.
    acquire_ex(unsafe { word_here(block) }, count)
}

/// [`ExReleaseRundownProtectionCacheAwareEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exreleaserundownprotectioncacheawareex).
///
/// # Safety
/// The caller holds `count` references on the cache-aware block.
pub(crate) unsafe extern "C" fn ExReleaseRundownProtectionCacheAwareEx(
    block: *mut EX_RUNDOWN_REF_CACHE_AWARE,
    count: u32,
) {
    // SAFETY: per the contract.
    release_ex(unsafe { word_here(block) }, count);
}

/// [`ExWaitForRundownProtectionReleaseCacheAware`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exwaitforrundownprotectionreleasecacheaware):
/// let nobody new in on any processor, and wait for the holders there
/// are. For `PASSIVE_LEVEL` and `APC_LEVEL`.
///
/// # Safety
/// `block` is an initialised cache-aware block that stays valid until
/// this returns.
pub(crate) unsafe extern "C" fn ExWaitForRundownProtectionReleaseCacheAware(
    block: *mut EX_RUNDOWN_REF_CACHE_AWARE,
) {
    let mut storage = MaybeUninit::uninit();
    let mine = self::block(&mut storage);
    // Elect a single master waiter by claiming `slot[0]` first; concurrent
    // waiters observing `ACTIVE` on `slot[0]` return immediately without
    // splitting per-CPU slots across two separate waiter blocks.
    let mut holders = 0isize;
    // SAFETY: caller guarantees `block` is an initialized cache-aware block.
    let count = unsafe { (*block).Number };
    if count == 0 {
        return;
    }
    let wait_val = rundown::waited_for(mine.addr());
    {
        // SAFETY: `count > 0` and `block` holds `count` initialized per-CPU words.
        let slot0 = unsafe { word_at(block, 0) };
        let mut old = slot0.load(Ordering::Acquire);
        loop {
            if old & rundown::ACTIVE != 0 {
                return;
            }
            match slot0.compare_exchange_weak(old, wait_val, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    holders = holders.wrapping_add(rundown::holders(old));
                    break;
                }
                Err(now) => old = now,
            }
        }
    }
    for index in 1..count {
        // SAFETY: `index < count` and `block` holds `count` initialized per-CPU words.
        let slot = unsafe { word_at(block, index) };
        let mut old = slot.load(Ordering::Acquire);
        loop {
            if old & rundown::ACTIVE != 0 {
                break;
            }
            match slot.compare_exchange_weak(old, wait_val, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    holders = holders.wrapping_add(rundown::holders(old));
                    break;
                }
                Err(now) => old = now,
            }
        }
    }
    if holders != 0 {
        // SAFETY: `mine` is this frame's initialized stack `Block`.
        let before = unsafe {
            (*mine)
                .count
                .fetch_add(holders.cast_unsigned(), Ordering::AcqRel)
        };
        if before.wrapping_add(holders.cast_unsigned()) != 0 {
            // SAFETY: `mine` stays pinned on this stack frame until every holder releases.
            unsafe { sleep(mine) };
        }
    }
    // Clear the stack block pointer from every per-CPU word before `storage`
    // is destroyed so no subsequent call can dereference our stack frame.
    for index in 0..count {
        // SAFETY: `index < count` and `block` stays valid until this function returns.
        let slot = unsafe { word_at(block, index) };
        slot.compare_exchange(
            wait_val,
            rundown::ACTIVE,
            Ordering::Release,
            Ordering::Relaxed,
        )
        .ok();
    }
}
