//! WDK driver DDI exports extracted from `kernel/fsrtl/mcb.rs`.

#![allow(non_snake_case)]

use super::super::mcb::*;
use crate::kcore::mutex::FastMutexGuard;
use crate::lib::fsrtl::mcb::{self, Lbn, Vbn};
use nk_ntabi::fsrtl::{BASE_MCB, LARGE_MCB};
use nk_ntabi::status::{NTSTATUS, STATUS_INVALID_PARAMETER};

/// [`FsRtlUninitializeLargeMcb`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtluninitializelargemcb):
/// free what the control block holds.
///
/// # Safety
/// `mcb` is an initialised large MCB nothing else uses.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn FsRtlUninitializeLargeMcb(mcb: *mut LARGE_MCB) {
    if mcb.is_null() {
        return;
    }
    // SAFETY: `mcb` is an unshared `LARGE_MCB` being torn down by its caller.
    let mapping = unsafe { (*mcb).BaseMcb.Mapping };
    if !mapping.is_null() {
        // SAFETY: `mapping` was allocated from pool by this module.
        unsafe { super::super::free_pool(mapping.cast()) };
        // SAFETY: `mcb` is unshared during teardown.
        unsafe { (*mcb).BaseMcb.Mapping = core::ptr::null_mut() };
    }
    // SAFETY: `mcb` is an unshared `LARGE_MCB` being torn down by its caller.
    let mutex = unsafe { (*mcb).GuardedMutex };
    if !mutex.is_null() {
        // SAFETY: `mutex` was allocated from pool by this module.
        unsafe { super::super::free_pool(mutex.cast()) };
        // SAFETY: `mcb` is unshared during teardown.
        unsafe { (*mcb).GuardedMutex = core::ptr::null_mut() };
    }
}

/// [`FsRtlResetLargeMcb`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlresetlargemcb):
/// empty the control block, taking its mutex unless the caller says it
/// holds the control block to itself.
///
/// # Safety
/// `mcb` is an initialised large MCB.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn FsRtlResetLargeMcb(mcb: *mut LARGE_MCB, self_synchronized: u8) {
    let _guard = (self_synchronized == 0).then(|| {
        // SAFETY: `mcb` is an initialized `LARGE_MCB`; `GuardedMutex` is immutable after init.
        let mutex = unsafe { (*mcb).GuardedMutex };
        // SAFETY: `mutex` is the MCB's initialized guarded mutex at <= APC_LEVEL.
        unsafe { FastMutexGuard::acquire(mutex) }
    });
    // SAFETY: `mcb` is exclusively synchronized either by the caller or by `_guard`.
    unsafe { (*mcb).BaseMcb.PairCount = 0 };
}

/// [`FsRtlLookupLargeMcbEntry`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtllookuplargemcbentry):
/// the run holding `vbn`, each answer written where the caller asked for
/// it. False if the map does not reach `vbn`.
///
/// # Safety
/// `mcb` is an initialised large MCB; each output is null or writable.
#[allow(non_snake_case, clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn FsRtlLookupLargeMcbEntry(
    mcb: *mut LARGE_MCB,
    vbn: i64,
    lbn: *mut i64,
    count_from_lbn: *mut i64,
    starting_lbn: *mut i64,
    count_from_starting_lbn: *mut i64,
    index: *mut u32,
) -> u8 {
    // SAFETY: `mcb` is an initialized `LARGE_MCB` at <= APC_LEVEL.
    let Some(found) =
        (unsafe { locked(mcb, |pairs| mcb::lookup(pairs, Vbn::from_i64_trunc(vbn))) })
    else {
        return 0;
    };
    // SAFETY: `lbn` is null or a writable caller output pointer.
    unsafe { put(lbn, found.lbn.map(Lbn::raw)) };
    // SAFETY: `count_from_lbn` is null or a writable caller output pointer.
    unsafe { put(count_from_lbn, Some(found.count_from_lbn)) };
    // SAFETY: `starting_lbn` is null or a writable caller output pointer.
    unsafe { put(starting_lbn, found.starting_lbn.map(Lbn::raw)) };
    // SAFETY: `count_from_starting_lbn` is null or a writable caller output pointer.
    unsafe { put(count_from_starting_lbn, Some(found.count_from_starting_lbn)) };
    if !index.is_null() {
        // SAFETY: `index` is a non-null writable caller output pointer.
        unsafe { index.write_unaligned(found.index) };
    }
    1
}

/// [`FsRtlLookupLastLargeMcbEntryAndIndex`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtllookuplastlargemcbentryandindex):
/// the last VBN mapped, its LBN and its run's index. False for an empty
/// map.
///
/// # Safety
/// `mcb` is an initialised large MCB; the outputs are writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn FsRtlLookupLastLargeMcbEntryAndIndex(
    mcb: *mut LARGE_MCB,
    vbn: *mut i64,
    lbn: *mut i64,
    index: *mut u32,
) -> u8 {
    // SAFETY: `mcb` is an initialized `LARGE_MCB` at <= APC_LEVEL.
    let Some((last, at, run)) = (unsafe { locked(mcb, mcb::last) }) else {
        return 0;
    };
    // SAFETY: `vbn` is null or a writable caller output pointer.
    unsafe { put(vbn, Some(last.raw())) };
    // SAFETY: `lbn` is null or a writable caller output pointer.
    unsafe { put(lbn, at.map(Lbn::raw)) };
    // SAFETY: `index` is a writable caller output pointer.
    unsafe { index.write_unaligned(run) };
    1
}

/// [`FsRtlGetNextLargeMcbEntry`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlgetnextlargemcbentry):
/// run `index`, holes included. False past the last.
///
/// # Safety
/// `mcb` is an initialised large MCB; the outputs are writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn FsRtlGetNextLargeMcbEntry(
    mcb: *mut LARGE_MCB,
    index: u32,
    vbn: *mut i64,
    lbn: *mut i64,
    count: *mut i64,
) -> u8 {
    // SAFETY: `mcb` is an initialized `LARGE_MCB` at <= APC_LEVEL.
    let Some((start, at, length)) = (unsafe { locked(mcb, |pairs| mcb::run(pairs, index)) }) else {
        return 0;
    };
    // SAFETY: `vbn` is null or a writable caller output pointer.
    unsafe { put(vbn, Some(start.raw())) };
    // SAFETY: `lbn` is null or a writable caller output pointer.
    unsafe { put(lbn, at.map(Lbn::raw)) };
    // SAFETY: `count` is null or a writable caller output pointer.
    unsafe { put(count, Some(length)) };
    1
}

/// [`FsRtlNumberOfRunsInLargeMcb`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlnumberofrunsinlargemcb):
/// the runs, holes included.
///
/// # Safety
/// `mcb` is an initialised large MCB.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn FsRtlNumberOfRunsInLargeMcb(mcb: *mut LARGE_MCB) -> u32 {
    // SAFETY: per the contract.
    unsafe { locked(mcb, |pairs| pairs.len_u32()) }
}

/// [`FsRtlInitializeBaseMcbEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlinitializebasemcbex):
/// initialize an unsynchronized `BASE_MCB` with initial pair storage; returns `1` on success.
///
/// # Safety
/// `mcb` is a writable `BASE_MCB`.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn FsRtlInitializeBaseMcbEx(
    mcb: *mut BASE_MCB,
    pool_type: u32,
    flags: u16,
) -> u8 {
    if mcb.is_null() {
        return 0;
    }
    // SAFETY: `mcb` is a non-null writable `BASE_MCB`.
    let slot = unsafe { &mut *mcb.cast::<core::mem::MaybeUninit<BASE_MCB>>() };
    u8::from(init_base_mcb(slot, pool_type, flags))
}

/// [`FsRtlInitializeBaseMcb`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlinitializebasemcb).
///
/// # Safety
/// `mcb` is a writable `BASE_MCB`.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn FsRtlInitializeBaseMcb(mcb: *mut BASE_MCB, pool_type: u32) {
    if mcb.is_null() {
        return;
    }
    // SAFETY: `mcb` is a non-null writable `BASE_MCB`.
    let slot = unsafe { &mut *mcb.cast::<core::mem::MaybeUninit<BASE_MCB>>() };
    let _ = init_base_mcb(slot, pool_type, 0);
}

/// [`FsRtlUninitializeBaseMcb`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtluninitializebasemcb).
///
/// # Safety
/// `mcb` is an initialized `BASE_MCB` with no concurrent users.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn FsRtlUninitializeBaseMcb(mcb: *mut BASE_MCB) {
    if mcb.is_null() {
        return;
    }
    // SAFETY: `mcb` is an unshared `BASE_MCB` being torn down by its caller.
    let mapping = unsafe { (*mcb).Mapping };
    if !mapping.is_null() {
        // SAFETY: `mapping` is a pool block owned by this `BASE_MCB`.
        unsafe { super::super::free_pool(mapping.cast()) };
        // SAFETY: `mcb` is unshared during teardown.
        unsafe { (*mcb).Mapping = core::ptr::null_mut() };
    }
    // SAFETY: `mcb` is unshared during teardown.
    unsafe { (*mcb).PairCount = 0 };
    // SAFETY: `mcb` is unshared during teardown.
    unsafe { (*mcb).MaximumPairCount = 0 };
}

/// [`FsRtlResetBaseMcb`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlresetbasemcb).
///
/// # Safety
/// `mcb` is an initialized `BASE_MCB`.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn FsRtlResetBaseMcb(mcb: *mut BASE_MCB) {
    if !mcb.is_null() {
        // SAFETY: `mcb` is a non-null initialized `BASE_MCB` synchronized by caller.
        unsafe { (*mcb).PairCount = 0 };
    }
}

/// [`FsRtlAddBaseMcbEntryEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtladdbasemcbentryex):
/// map `count` VBNs starting at `vbn` to `lbn`, returning an `NTSTATUS`.
///
/// # Safety
/// `mcb` is an initialized `BASE_MCB`.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn FsRtlAddBaseMcbEntryEx(
    mcb: *mut BASE_MCB,
    vbn: i64,
    lbn: i64,
    count: i64,
) -> NTSTATUS {
    if mcb.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `mcb` is a non-null initialized `BASE_MCB` synchronized by caller.
    add_base_mcb_entry(unsafe { &mut *mcb }, vbn, lbn, count)
}

/// [`FsRtlAddBaseMcbEntry`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtladdbasemcbentry).
///
/// # Safety
/// `mcb` is an initialized `BASE_MCB`.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn FsRtlAddBaseMcbEntry(
    mcb: *mut BASE_MCB,
    vbn: i64,
    lbn: i64,
    count: i64,
) -> u8 {
    if mcb.is_null() {
        return 0;
    }
    // SAFETY: `mcb` is a non-null initialized `BASE_MCB` synchronized by caller.
    u8::from(add_base_mcb_entry(unsafe { &mut *mcb }, vbn, lbn, count) >= 0)
}

/// [`FsRtlRemoveBaseMcbEntry`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlremovebasemcbentry).
///
/// # Safety
/// `mcb` is an initialized `BASE_MCB`.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn FsRtlRemoveBaseMcbEntry(
    mcb: *mut BASE_MCB,
    vbn: i64,
    count: i64,
) -> u8 {
    if mcb.is_null() {
        return 0;
    }
    // SAFETY: `mcb` is a non-null initialized `BASE_MCB` synchronized by caller.
    let pairs = RawMcbPairs::from_base(unsafe { &*mcb });
    let new = mcb::remove(
        &pairs,
        Vbn::from_i64_trunc(vbn),
        count_low32(count.cast_unsigned()),
    );
    // SAFETY: `mcb` is a non-null initialized `BASE_MCB` synchronized exclusively by caller.
    u8::from(unsafe { write_base(mcb, &new) })
}

/// [`FsRtlTruncateBaseMcb`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtltruncatebasemcb).
///
/// # Safety
/// `mcb` is an initialized `BASE_MCB`.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn FsRtlTruncateBaseMcb(mcb: *mut BASE_MCB, vbn: i64) {
    if mcb.is_null() {
        return;
    }
    // SAFETY: `mcb` is a non-null initialized `BASE_MCB` synchronized by caller.
    let pairs = RawMcbPairs::from_base(unsafe { &*mcb });
    let new = mcb::truncate(&pairs, Vbn::from_i64_trunc(vbn));
    // SAFETY: `mcb` is a non-null initialized `BASE_MCB` synchronized exclusively by caller.
    let _ = unsafe { write_base(mcb, &new) };
}

/// [`FsRtlLookupBaseMcbEntry`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtllookupbasemcbentry).
///
/// # Safety
/// `mcb` is an initialized `BASE_MCB`; output pointers are null or writable.
#[allow(non_snake_case, clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn FsRtlLookupBaseMcbEntry(
    mcb: *mut BASE_MCB,
    vbn: i64,
    lbn: *mut i64,
    count_from_lbn: *mut i64,
    starting_lbn: *mut i64,
    count_from_starting_lbn: *mut i64,
    index: *mut u32,
) -> u8 {
    if mcb.is_null() {
        return 0;
    }
    // SAFETY: `mcb` is a non-null initialized `BASE_MCB` synchronized by caller.
    let pairs = RawMcbPairs::from_base(unsafe { &*mcb });
    let Some(found) = mcb::lookup(&pairs, Vbn::from_i64_trunc(vbn)) else {
        return 0;
    };
    // SAFETY: `lbn` is null or a writable caller output pointer.
    unsafe { put(lbn, found.lbn.map(Lbn::raw)) };
    // SAFETY: `count_from_lbn` is null or a writable caller output pointer.
    unsafe { put(count_from_lbn, Some(found.count_from_lbn)) };
    // SAFETY: `starting_lbn` is null or a writable caller output pointer.
    unsafe { put(starting_lbn, found.starting_lbn.map(Lbn::raw)) };
    // SAFETY: `count_from_starting_lbn` is null or a writable caller output pointer.
    unsafe { put(count_from_starting_lbn, Some(found.count_from_starting_lbn)) };
    if !index.is_null() {
        // SAFETY: `index` is a non-null writable caller output pointer.
        unsafe { index.write_unaligned(found.index) };
    }
    1
}

/// [`FsRtlLookupLastBaseMcbEntry`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtllookuplastbasemcbentry).
///
/// # Safety
/// `mcb` is an initialized `BASE_MCB`; output pointers are null or writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn FsRtlLookupLastBaseMcbEntry(
    mcb: *mut BASE_MCB,
    vbn: *mut i64,
    lbn: *mut i64,
) -> u8 {
    if mcb.is_null() {
        return 0;
    }
    // SAFETY: `mcb` is a non-null initialized `BASE_MCB` synchronized by caller.
    let pairs = RawMcbPairs::from_base(unsafe { &*mcb });
    let Some((last, at, _)) = mcb::last(&pairs) else {
        return 0;
    };
    // SAFETY: `vbn` is null or a writable caller output pointer.
    unsafe { put(vbn, Some(last.raw())) };
    // SAFETY: `lbn` is null or a writable caller output pointer.
    unsafe { put(lbn, at.map(Lbn::raw)) };
    1
}

/// [`FsRtlLookupLastBaseMcbEntryAndIndex`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtllookuplastbasemcbentryandindex).
///
/// # Safety
/// `mcb` is an initialized `BASE_MCB`; output pointers are writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn FsRtlLookupLastBaseMcbEntryAndIndex(
    mcb: *mut BASE_MCB,
    vbn: *mut i64,
    lbn: *mut i64,
    index: *mut u32,
) -> u8 {
    if mcb.is_null() {
        return 0;
    }
    // SAFETY: `mcb` is a non-null initialized `BASE_MCB` synchronized by caller.
    let pairs = RawMcbPairs::from_base(unsafe { &*mcb });
    let Some((last, at, run)) = mcb::last(&pairs) else {
        return 0;
    };
    // SAFETY: `vbn` is null or a writable caller output pointer.
    unsafe { put(vbn, Some(last.raw())) };
    // SAFETY: `lbn` is null or a writable caller output pointer.
    unsafe { put(lbn, at.map(Lbn::raw)) };
    if !index.is_null() {
        // SAFETY: `index` is a non-null writable caller output pointer.
        unsafe { index.write_unaligned(run) };
    }
    1
}

/// [`FsRtlGetNextBaseMcbEntry`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlgetnextbasemcbentry).
///
/// # Safety
/// `mcb` is an initialized `BASE_MCB`; output pointers are null or writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn FsRtlGetNextBaseMcbEntry(
    mcb: *mut BASE_MCB,
    index: u32,
    vbn: *mut i64,
    lbn: *mut i64,
    count: *mut i64,
) -> u8 {
    if mcb.is_null() {
        return 0;
    }
    // SAFETY: `mcb` is a non-null initialized `BASE_MCB` synchronized by caller.
    let pairs = RawMcbPairs::from_base(unsafe { &*mcb });
    let Some((start, at, length)) = mcb::run(&pairs, index) else {
        return 0;
    };
    // SAFETY: `vbn` is null or a writable caller output pointer.
    unsafe { put(vbn, Some(start.raw())) };
    // SAFETY: `lbn` is null or a writable caller output pointer.
    unsafe { put(lbn, at.map(Lbn::raw)) };
    // SAFETY: `count` is null or a writable caller output pointer.
    unsafe { put(count, Some(length)) };
    1
}

/// [`FsRtlNumberOfRunsInBaseMcb`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlnumberofrunsinbasemcb).
///
/// # Safety
/// `mcb` is an initialized `BASE_MCB`.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn FsRtlNumberOfRunsInBaseMcb(mcb: *mut BASE_MCB) -> u32 {
    if mcb.is_null() {
        return 0;
    }
    // SAFETY: per caller contract.
    unsafe { (*mcb).PairCount }
}
