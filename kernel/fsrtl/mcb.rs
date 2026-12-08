//! The large mapping control block (`LARGE_MCB`): the exports, over the
//! rules of `nk_fsrtl::mcb`.
//!
//! The control block is the file system's memory; the array of pairs and
//! the mutex it points to are the kernel's, from the pool, as on
//! Windows. Each routine takes the mutex, copies the pairs out, applies
//! the rule and writes the pairs back, growing the array (doubling it)
//! when they no longer fit. The array is never made smaller; Windows
//! shrinks one that has become mostly empty, which no caller sees.
//!
//! The routines that may need memory raise `STATUS_INSUFFICIENT_RESOURCES`
//! in their caller when there is none, as the pinned kernel does for a
//! large MCB: they are entered through `nk_with_caller_context`, and give
//! up the mutex before raising.

use crate::arch::seh::{Context, fourth_argument};
use crate::kcore::mutex::{KeAcquireGuardedMutex, KeInitializeGuardedMutex, KeReleaseGuardedMutex};
use crate::kcore::seh::{EXCEPTION_NONCONTINUABLE, raise};
use crate::memory::pool;
use alloc::vec::Vec;
use core::mem::size_of;
use nk_fsrtl::mcb::{self, Lbn, McbPairs, Pair, Vbn};
use nk_ntabi::fsrtl::{BASE_MCB, LARGE_MCB};
use nk_ntabi::ke::FAST_MUTEX;
use nk_ntabi::status::{
    NTSTATUS, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER, STATUS_SUCCESS,
};

/// The pool tag of the pair array.
const TAG_PAIRS: u32 = u32::from_le_bytes(*b"FSim");
/// The pool tag of the mutex.
const TAG_MUTEX: u32 = u32::from_le_bytes(*b"FSfm");
/// The pairs a new control block has room for.
const FIRST_PAIRS: u32 = 15;
/// `BASE_MCB.Flags`: raise when memory runs out, as a large MCB does.
const RAISE_ON_FAILURE: u16 = 1;

/// Zero-allocation read-only view over a `BASE_MCB`'s pool-allocated pair array.
///
/// # Invariants
/// `ptr` is null when `len == 0`, or points to `len` initialized `Pair` entries
/// synchronized by the caller (`LARGE_MCB.GuardedMutex` or caller-held lock for
/// `BASE_MCB`).
struct RawMcbPairs {
    ptr: *const Pair,
    len: usize,
}

impl RawMcbPairs {
    /// Borrow `base`'s pair array without copying or allocating.
    ///
    /// # Safety
    /// `base` is an initialized `BASE_MCB` synchronized for the duration of the
    /// returned view.
    unsafe fn from_base(base: *const BASE_MCB) -> Self {
        // SAFETY: `base` is a synchronized initialized `BASE_MCB`.
        let count = unsafe { (*base).PairCount } as usize;
        // SAFETY: `base` is a synchronized initialized `BASE_MCB`.
        let ptr = unsafe { (*base).Mapping }.cast::<Pair>();
        if count == 0 || ptr.is_null() {
            Self {
                ptr: core::ptr::null(),
                len: 0,
            }
        } else {
            Self { ptr, len: count }
        }
    }
}

impl McbPairs for RawMcbPairs {
    #[inline]
    fn len(&self) -> usize {
        self.len
    }

    #[inline]
    fn get(&self, index: usize) -> Pair {
        debug_assert!(index < self.len);
        // SAFETY: `index < self.len` and `self.ptr` points to `self.len` live
        // synchronized `Pair` entries per `RawMcbPairs` invariants.
        unsafe { self.ptr.wrapping_add(index).read() }
    }
}

/// Replace `base`'s pairs, growing its pool array if needed. Returns `false` on OOM.
///
/// # Safety
/// `base` is an initialized `BASE_MCB` synchronized by its caller.
unsafe fn write_base(base: *mut BASE_MCB, pairs: &[Pair]) -> bool {
    // SAFETY: per the contract; the array is a pool block `MaximumPairCount` pairs long.
    unsafe {
        let mut room = (*base).MaximumPairCount;
        if pairs.len() > room as usize || (*base).Mapping.is_null() {
            if room == 0 {
                room = FIRST_PAIRS;
            }
            while (room as usize) < pairs.len() {
                room = room.saturating_mul(2);
            }
            let array = pool::alloc(room as usize * size_of::<Pair>(), TAG_PAIRS);
            if array.is_null() {
                return false;
            }
            if !(*base).Mapping.is_null() {
                pool::free((*base).Mapping.cast()).ok();
            }
            (*base).Mapping = array.cast();
            (*base).MaximumPairCount = room;
        }
        let array = (*base).Mapping.cast::<Pair>();
        for (i, pair) in pairs.iter().enumerate() {
            array.add(i).write(*pair);
        }
        (*base).PairCount = pairs.len() as u32;
    }
    true
}

/// Make `pairs` the control block's, growing its array if they do not
/// fit. False if there was no memory for that, the control block
/// unchanged.
///
/// # Safety
/// `mcb` is an initialised large MCB whose mutex the caller holds.
unsafe fn write(mcb: *mut LARGE_MCB, pairs: &[Pair]) -> bool {
    // SAFETY: per the contract.
    unsafe { write_base(&raw mut (*mcb).BaseMcb, pairs) }
}

/// Run `f` on the control block's pairs with its mutex held (zero allocation).
///
/// # Safety
/// `mcb` is an initialised large MCB; the caller is at or below
/// `APC_LEVEL`.
unsafe fn locked<R>(mcb: *mut LARGE_MCB, f: impl FnOnce(&RawMcbPairs) -> R) -> R {
    // SAFETY: per the contract.
    unsafe {
        KeAcquireGuardedMutex((*mcb).GuardedMutex);
        let pairs = RawMcbPairs::from_base(&raw const (*mcb).BaseMcb);
        let r = f(&pairs);
        KeReleaseGuardedMutex((*mcb).GuardedMutex);
        r
    }
}

/// Replace the pairs with what `f` makes of them, with the mutex held;
/// raise in the caller if there is no memory for the result.
///
/// # Safety
/// As [`locked`]; `context` is the caller's, from
/// `nk_with_caller_context`.
unsafe fn update<R>(
    mcb: *mut LARGE_MCB,
    context: *mut Context,
    f: impl FnOnce(&RawMcbPairs) -> (Option<Vec<Pair>>, R),
) -> R {
    // SAFETY: per the contract. Nothing is held when raising: the mutex
    // is given up and every Rust value dropped first.
    unsafe {
        KeAcquireGuardedMutex((*mcb).GuardedMutex);
        let pairs = RawMcbPairs::from_base(&raw const (*mcb).BaseMcb);
        let (new, r) = f(&pairs);
        let stored = new.is_none_or(|pairs| write(mcb, &pairs));
        KeReleaseGuardedMutex((*mcb).GuardedMutex);
        if !stored {
            raise(
                context,
                STATUS_INSUFFICIENT_RESOURCES as u32,
                EXCEPTION_NONCONTINUABLE,
                &[],
            );
        }
        r
    }
}

/// Write a 64-bit VBN, LBN, or count where the caller asked for one: 32-bit
/// values zero-extended, a hole's LBN as -1, as the pinned kernel writes them.
///
/// # Safety
/// `to` is null or writable.
unsafe fn put(to: *mut i64, value: Option<u32>) {
    if !to.is_null() {
        // SAFETY: caller guarantees `to` is null or writable.
        unsafe { to.write_unaligned(value.map_or(-1, i64::from)) };
    }
}

/// What `FsRtlInitializeLargeMcb` is entered as: an empty control block
/// with room for its first pairs.
///
/// # Safety
/// `mcb` is the file system's control block; called through
/// `nk_with_caller_context`.
#[unsafe(no_mangle)]
unsafe extern "C" fn nk_fsrtl_initialize_large_mcb(
    mcb: *mut LARGE_MCB,
    pool_type: u32,
    _: usize,
    context: *mut Context,
) {
    let mutex = pool::alloc(size_of::<FAST_MUTEX>(), TAG_MUTEX).cast::<FAST_MUTEX>();
    let array = pool::alloc(FIRST_PAIRS as usize * size_of::<Pair>(), TAG_PAIRS);
    if mutex.is_null() || array.is_null() {
        for block in [mutex.cast::<u8>(), array] {
            if !block.is_null() {
                // SAFETY: pool block is uniquely owned and no longer referenced.
                unsafe { pool::free(block) }.ok();
            }
        }
        // SAFETY: the caller's context; nothing is held.
        unsafe {
            raise(
                context,
                STATUS_INSUFFICIENT_RESOURCES as u32,
                EXCEPTION_NONCONTINUABLE,
                &[],
            )
        }
    }
    // SAFETY: per the contract; the mutex is a fresh pool block.
    unsafe {
        KeInitializeGuardedMutex(mutex);
        (*mcb).GuardedMutex = mutex;
        let base = &raw mut (*mcb).BaseMcb;
        (*base).MaximumPairCount = FIRST_PAIRS;
        (*base).PairCount = 0;
        (*base).PoolType = pool_type as u16;
        (*base).Flags = RAISE_ON_FAILURE;
        (*base).Mapping = array.cast();
    }
}

/// [`FsRtlUninitializeLargeMcb`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtluninitializelargemcb):
/// free what the control block holds.
///
/// # Safety
/// `mcb` is an initialised large MCB nothing else uses.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn FsRtlUninitializeLargeMcb(mcb: *mut LARGE_MCB) {
    // SAFETY: per the contract; both blocks are this module's.
    unsafe {
        pool::free((*mcb).BaseMcb.Mapping.cast()).ok();
        pool::free((*mcb).GuardedMutex.cast()).ok();
        (*mcb).BaseMcb.Mapping = core::ptr::null_mut();
        (*mcb).GuardedMutex = core::ptr::null_mut();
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
    // SAFETY: per the contract.
    unsafe {
        if self_synchronized != 0 {
            (*mcb).BaseMcb.PairCount = 0;
        } else {
            KeAcquireGuardedMutex((*mcb).GuardedMutex);
            (*mcb).BaseMcb.PairCount = 0;
            KeReleaseGuardedMutex((*mcb).GuardedMutex);
        }
    }
}

/// What `FsRtlAddLargeMcbEntry` is entered as: map `count` VBNs from
/// `vbn` at the LBNs from `lbn`. False, the map unchanged, if part of
/// the range is mapped elsewhere.
///
/// # Safety
/// `mcb` is an initialised large MCB; called through
/// `nk_with_caller_context`.
#[unsafe(no_mangle)]
unsafe extern "C" fn nk_fsrtl_add_large_mcb_entry(
    mcb: *mut LARGE_MCB,
    vbn: i64,
    lbn: i64,
    context: *mut Context,
) -> u8 {
    // SAFETY: per the contract; the fourth argument is the count.
    unsafe {
        let count = fourth_argument(&*context) as u32;
        update(mcb, context, |pairs| {
            match mcb::add(
                pairs,
                Vbn::from_i64_trunc(vbn),
                Lbn::from_i64_trunc(lbn),
                count,
            ) {
                Some(new) => (Some(new), 1),
                None => (None, 0),
            }
        })
    }
}

/// What `FsRtlRemoveLargeMcbEntry` is entered as: make `count` VBNs from
/// `vbn` a hole.
///
/// # Safety
/// As [`nk_fsrtl_add_large_mcb_entry`].
#[unsafe(no_mangle)]
unsafe extern "C" fn nk_fsrtl_remove_large_mcb_entry(
    mcb: *mut LARGE_MCB,
    vbn: i64,
    count: i64,
    context: *mut Context,
) {
    // SAFETY: per the contract.
    unsafe {
        update(mcb, context, |pairs| {
            (
                Some(mcb::remove(pairs, Vbn::from_i64_trunc(vbn), count as u32)),
                (),
            )
        })
    }
}

/// What `FsRtlTruncateLargeMcb` is entered as: forget every VBN from
/// `vbn` on.
///
/// # Safety
/// As [`nk_fsrtl_add_large_mcb_entry`].
#[unsafe(no_mangle)]
unsafe extern "C" fn nk_fsrtl_truncate_large_mcb(
    mcb: *mut LARGE_MCB,
    vbn: i64,
    _: usize,
    context: *mut Context,
) {
    // SAFETY: per the contract.
    unsafe {
        update(mcb, context, |pairs| {
            (Some(mcb::truncate(pairs, Vbn::from_i64_trunc(vbn))), ())
        })
    }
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
    // SAFETY: per the contract.
    unsafe {
        let Some(found) = locked(mcb, |pairs| mcb::lookup(pairs, Vbn::from_i64_trunc(vbn))) else {
            return 0;
        };
        put(lbn, found.lbn.map(Lbn::raw));
        put(count_from_lbn, Some(found.count_from_lbn));
        put(starting_lbn, found.starting_lbn.map(Lbn::raw));
        put(count_from_starting_lbn, Some(found.count_from_starting_lbn));
        if !index.is_null() {
            index.write_unaligned(found.index);
        }
        1
    }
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
    // SAFETY: per the contract.
    unsafe {
        let Some((last, at, run)) = locked(mcb, mcb::last) else {
            return 0;
        };
        put(vbn, Some(last.raw()));
        put(lbn, at.map(Lbn::raw));
        index.write_unaligned(run);
        1
    }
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
    // SAFETY: per the contract.
    unsafe {
        let Some((start, at, length)) = locked(mcb, |pairs| mcb::run(pairs, index)) else {
            return 0;
        };
        put(vbn, Some(start.raw()));
        put(lbn, at.map(Lbn::raw));
        put(count, Some(length));
        1
    }
}

/// [`FsRtlNumberOfRunsInLargeMcb`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlnumberofrunsinlargemcb):
/// the runs, holes included.
///
/// # Safety
/// `mcb` is an initialised large MCB.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn FsRtlNumberOfRunsInLargeMcb(mcb: *mut LARGE_MCB) -> u32 {
    // SAFETY: per the contract.
    unsafe { locked(mcb, |pairs| pairs.len() as u32) }
}

// ---- BASE_MCB (caller-synchronized mapping control blocks) --------------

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
    let array = pool::alloc(FIRST_PAIRS as usize * size_of::<Pair>(), TAG_PAIRS);
    if array.is_null() {
        return 0;
    }
    // SAFETY: per caller contract; `array` is a fresh pool block.
    unsafe {
        (*mcb).MaximumPairCount = FIRST_PAIRS;
        (*mcb).PairCount = 0;
        (*mcb).PoolType = pool_type as u16;
        (*mcb).Flags = flags;
        (*mcb).Mapping = array.cast();
    }
    1
}

/// [`FsRtlInitializeBaseMcb`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlinitializebasemcb).
///
/// # Safety
/// `mcb` is a writable `BASE_MCB`.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn FsRtlInitializeBaseMcb(mcb: *mut BASE_MCB, pool_type: u32) {
    // SAFETY: per caller contract.
    let _ = unsafe { FsRtlInitializeBaseMcbEx(mcb, pool_type, 0) };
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
    // SAFETY: per caller contract.
    unsafe {
        if !(*mcb).Mapping.is_null() {
            pool::free((*mcb).Mapping.cast()).ok();
            (*mcb).Mapping = core::ptr::null_mut();
        }
        (*mcb).PairCount = 0;
        (*mcb).MaximumPairCount = 0;
    }
}

/// [`FsRtlResetBaseMcb`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlresetbasemcb).
///
/// # Safety
/// `mcb` is an initialized `BASE_MCB`.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn FsRtlResetBaseMcb(mcb: *mut BASE_MCB) {
    if !mcb.is_null() {
        // SAFETY: per caller contract.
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
    if mcb.is_null() || vbn < 0 || lbn < 0 || count <= 0 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per caller contract.
    unsafe {
        let pairs = RawMcbPairs::from_base(mcb);
        let Some(new) = mcb::add(
            &pairs,
            Vbn::from_i64_trunc(vbn),
            Lbn::from_i64_trunc(lbn),
            count as u32,
        ) else {
            return STATUS_INVALID_PARAMETER;
        };
        if write_base(mcb, &new) {
            STATUS_SUCCESS
        } else {
            STATUS_INSUFFICIENT_RESOURCES
        }
    }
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
    // SAFETY: per caller contract.
    u8::from(unsafe { FsRtlAddBaseMcbEntryEx(mcb, vbn, lbn, count) } >= 0)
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
    // SAFETY: per caller contract.
    unsafe {
        let pairs = RawMcbPairs::from_base(mcb);
        let new = mcb::remove(&pairs, Vbn::from_i64_trunc(vbn), count as u32);
        u8::from(write_base(mcb, &new))
    }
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
    // SAFETY: per caller contract.
    unsafe {
        let pairs = RawMcbPairs::from_base(mcb);
        let new = mcb::truncate(&pairs, Vbn::from_i64_trunc(vbn));
        let _ = write_base(mcb, &new);
    }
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
    // SAFETY: per caller contract.
    unsafe {
        let pairs = RawMcbPairs::from_base(mcb);
        let Some(found) = mcb::lookup(&pairs, Vbn::from_i64_trunc(vbn)) else {
            return 0;
        };
        put(lbn, found.lbn.map(Lbn::raw));
        put(count_from_lbn, Some(found.count_from_lbn));
        put(starting_lbn, found.starting_lbn.map(Lbn::raw));
        put(count_from_starting_lbn, Some(found.count_from_starting_lbn));
        if !index.is_null() {
            index.write_unaligned(found.index);
        }
        1
    }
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
    // SAFETY: per caller contract.
    unsafe {
        let pairs = RawMcbPairs::from_base(mcb);
        let Some((last, at, _)) = mcb::last(&pairs) else {
            return 0;
        };
        put(vbn, Some(last.raw()));
        put(lbn, at.map(Lbn::raw));
        1
    }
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
    // SAFETY: per caller contract.
    unsafe {
        let pairs = RawMcbPairs::from_base(mcb);
        let Some((last, at, run)) = mcb::last(&pairs) else {
            return 0;
        };
        put(vbn, Some(last.raw()));
        put(lbn, at.map(Lbn::raw));
        if !index.is_null() {
            index.write_unaligned(run);
        }
        1
    }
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
    // SAFETY: per caller contract.
    unsafe {
        let pairs = RawMcbPairs::from_base(mcb);
        let Some((start, at, length)) = mcb::run(&pairs, index) else {
            return 0;
        };
        put(vbn, Some(start.raw()));
        put(lbn, at.map(Lbn::raw));
        put(count, Some(length));
        1
    }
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
