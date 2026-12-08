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
use crate::kcore::mutex::{FastMutexGuard, init_fast_mutex};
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
    len: u32,
}

impl RawMcbPairs {
    /// Borrow `base`'s pair array without copying or allocating.
    fn from_base(base: &BASE_MCB) -> Self {
        let count = base.PairCount;
        let ptr = base.Mapping.cast::<Pair>();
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
        self.len as usize
    }

    #[inline]
    fn get(&self, index: usize) -> Pair {
        debug_assert!(index < self.len as usize);
        // SAFETY: `index < self.len` and `self.ptr` points to `self.len` live
        // synchronized `Pair` entries per `RawMcbPairs` invariants.
        unsafe { self.ptr.wrapping_add(index).read() }
    }
}

/// Truncate a 64-bit Windows `LARGE_MCB` / `BASE_MCB` sector count to its low 32 bits,
/// matching Windows' `FsRtl*Mcb*` behavior (paralleling `Vbn::from_i64_trunc`).
#[inline]
const fn count_low32(raw: u64) -> u32 {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "Windows BASE_MCB/LARGE_MCB truncates 64-bit sector counts to their low 32 bits"
    )]
    {
        raw as u32
    }
}

/// Truncate an NT `POOL_TYPE` enum (`u32`) to `BASE_MCB::PoolType` (`u16`).
#[inline]
const fn pool_type_u16(pool_type: u32) -> u16 {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "NT BASE_MCB stores POOL_TYPE truncated to its 16-bit PoolType field"
    )]
    {
        pool_type as u16
    }
}

/// Return `Ok` or raise `status` in the driver's frame (the export edge, after
/// all local RAII guards and buffers have been dropped).
///
/// # Safety
/// `context` came from `nk_with_caller_context`; no locks or RAII values are live.
unsafe fn or_raise<T>(context: *mut Context, r: Result<T, NTSTATUS>) -> T {
    match r {
        Ok(v) => v,
        // SAFETY: caller's SEH context; caller dropped all guards before calling `or_raise`.
        Err(status) => unsafe {
            raise(
                context,
                status.cast_unsigned(),
                EXCEPTION_NONCONTINUABLE,
                &[],
            )
        },
    }
}

/// Replace `base`'s pairs, growing its pool array if needed. Returns `false` on OOM.
///
/// # Safety
/// `base` is an initialized `BASE_MCB` synchronized by its caller.
unsafe fn write_base(base: *mut BASE_MCB, pairs: &[Pair]) -> bool {
    let Ok(pair_count) = u32::try_from(pairs.len()) else {
        return false;
    };
    // SAFETY: `base` is an initialized `BASE_MCB` synchronized by its caller.
    let mut room = unsafe { (*base).MaximumPairCount };
    // SAFETY: `base` is an initialized `BASE_MCB` synchronized by its caller.
    let old_mapping = unsafe { (*base).Mapping };
    if pair_count > room || old_mapping.is_null() {
        if room == 0 {
            room = FIRST_PAIRS;
        }
        while room < pair_count {
            room = room.saturating_mul(2);
        }
        let array = pool::alloc(room as usize * size_of::<Pair>(), TAG_PAIRS);
        if array.is_null() {
            return false;
        }
        if !old_mapping.is_null() {
            // SAFETY: `old_mapping` is a pool block owned by this MCB.
            unsafe { super::free_pool(old_mapping.cast()) };
        }
        // SAFETY: `base` is synchronized by its caller; publish the new pair array.
        unsafe { (*base).Mapping = array.cast() };
        // SAFETY: `base` is synchronized by its caller; record the new capacity.
        unsafe { (*base).MaximumPairCount = room };
    }
    // SAFETY: `base` is synchronized by its caller and `Mapping` is non-null above.
    let array = unsafe { (*base).Mapping }.cast::<Pair>();
    for (i, pair) in pairs.iter().enumerate() {
        // SAFETY: `i < pairs.len() <= MaximumPairCount` and `array` is valid for writes.
        unsafe { array.wrapping_add(i).write(*pair) };
    }
    // SAFETY: `base` is synchronized by its caller; publish the written pair count.
    unsafe { (*base).PairCount = pair_count };
    true
}

/// Run `f` on the control block's pairs with its mutex held (zero allocation).
///
/// # Safety
/// `mcb` is an initialised large MCB; the caller is at or below
/// `APC_LEVEL`.
unsafe fn locked<R>(mcb: *mut LARGE_MCB, f: impl FnOnce(&RawMcbPairs) -> R) -> R {
    // SAFETY: `mcb` is an initialized `LARGE_MCB`; `GuardedMutex` is immutable after init.
    let mutex = unsafe { (*mcb).GuardedMutex };
    // SAFETY: `mutex` is the MCB's initialized guarded mutex; caller is at <= APC_LEVEL.
    let _guard = unsafe { FastMutexGuard::acquire(mutex) };
    let base = mcb
        .wrapping_byte_add(core::mem::offset_of!(LARGE_MCB, BaseMcb))
        .cast::<BASE_MCB>();
    // SAFETY: `base` is synchronized by `_guard` for the duration of `f`.
    let pairs = RawMcbPairs::from_base(unsafe { &*base });
    f(&pairs)
}

/// Replace the pairs with what `f` makes of them under the mutex, returning
/// `Err(STATUS_INSUFFICIENT_RESOURCES)` on OOM after releasing the mutex and
/// dropping all local allocations.
///
/// # Safety
/// `mcb` is an initialized large MCB at or below `APC_LEVEL`.
unsafe fn try_update<R>(
    mcb: *mut LARGE_MCB,
    f: impl FnOnce(&RawMcbPairs) -> (Option<Vec<Pair>>, R),
) -> Result<R, NTSTATUS> {
    // SAFETY: `mcb` is an initialized `LARGE_MCB`; `GuardedMutex` is immutable after init.
    let mutex = unsafe { (*mcb).GuardedMutex };
    // SAFETY: `mutex` is the MCB's initialized guarded mutex; caller is at <= APC_LEVEL.
    let _guard = unsafe { FastMutexGuard::acquire(mutex) };
    let base = mcb
        .wrapping_byte_add(core::mem::offset_of!(LARGE_MCB, BaseMcb))
        .cast::<BASE_MCB>();
    // SAFETY: `base` is synchronized by `_guard`.
    let pairs = RawMcbPairs::from_base(unsafe { &*base });
    let (new, r) = f(&pairs);
    let stored = new.is_none_or(|pairs| {
        // SAFETY: `base` is synchronized exclusively by `_guard`.
        unsafe { write_base(base, &pairs) }
    });
    if stored {
        Ok(r)
    } else {
        Err(STATUS_INSUFFICIENT_RESOURCES)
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

/// RAII owner for a raw executive pool block during fallible `LARGE_MCB`
/// initialization; frees the block on error before raising at the export edge.
#[must_use]
struct RawPoolBlock(*mut u8);

impl RawPoolBlock {
    fn alloc(size: usize, tag: u32) -> Result<Self, NTSTATUS> {
        let ptr = pool::alloc(size, tag);
        if ptr.is_null() {
            Err(STATUS_INSUFFICIENT_RESOURCES)
        } else {
            Ok(Self(ptr))
        }
    }

    fn as_mut_ptr(&self) -> *mut u8 {
        self.0
    }

    fn into_raw(self) -> *mut u8 {
        let this = core::mem::ManuallyDrop::new(self);
        this.0
    }
}

impl Drop for RawPoolBlock {
    fn drop(&mut self) {
        // SAFETY: `self.0` was allocated by `pool::alloc` in `Self::alloc` and is unshared.
        unsafe { super::free_pool(self.0) };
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
    let r: Result<(), NTSTATUS> = (|| {
        let mutex = RawPoolBlock::alloc(size_of::<FAST_MUTEX>(), TAG_MUTEX)?;
        let array = RawPoolBlock::alloc(FIRST_PAIRS as usize * size_of::<Pair>(), TAG_PAIRS)?;
        // SAFETY: `mutex` is a fresh uniquely owned `FAST_MUTEX` pool block.
        init_fast_mutex(unsafe {
            &mut *mutex
                .as_mut_ptr()
                .cast::<core::mem::MaybeUninit<FAST_MUTEX>>()
        });
        let mutex_ptr = mutex.into_raw().cast::<FAST_MUTEX>();
        let array_ptr = array.into_raw();
        // SAFETY: `mcb` is caller's writable `LARGE_MCB`; `mutex_ptr` and `array_ptr` are fresh blocks.
        unsafe {
            mcb.write(LARGE_MCB {
                GuardedMutex: mutex_ptr,
                BaseMcb: BASE_MCB {
                    MaximumPairCount: FIRST_PAIRS,
                    PairCount: 0,
                    PoolType: pool_type_u16(pool_type),
                    Flags: RAISE_ON_FAILURE,
                    Mapping: array_ptr.cast(),
                },
            });
        }
        Ok(())
    })();
    // SAFETY: `context` came from `nk_with_caller_context`; all local allocations dropped on `Err`.
    unsafe { or_raise(context, r) }
}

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
        unsafe { super::free_pool(mapping.cast()) };
        // SAFETY: `mcb` is unshared during teardown.
        unsafe { (*mcb).BaseMcb.Mapping = core::ptr::null_mut() };
    }
    // SAFETY: `mcb` is an unshared `LARGE_MCB` being torn down by its caller.
    let mutex = unsafe { (*mcb).GuardedMutex };
    if !mutex.is_null() {
        // SAFETY: `mutex` was allocated from pool by this module.
        unsafe { super::free_pool(mutex.cast()) };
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
    // SAFETY: `context` came from `nk_with_caller_context` and stays live for this call.
    let count = count_low32(fourth_argument(unsafe { &*context }));
    // SAFETY: `mcb` is an initialized `LARGE_MCB`.
    let r = unsafe {
        try_update(mcb, |pairs| {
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
    };
    // SAFETY: `context` came from `nk_with_caller_context`; `try_update` dropped all guards.
    unsafe { or_raise(context, r) }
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
    // SAFETY: `mcb` is an initialized `LARGE_MCB`.
    let r = unsafe {
        try_update(mcb, |pairs| {
            (
                Some(mcb::remove(
                    pairs,
                    Vbn::from_i64_trunc(vbn),
                    count_low32(count.cast_unsigned()),
                )),
                (),
            )
        })
    };
    // SAFETY: `context` came from `nk_with_caller_context`; `try_update` dropped all guards.
    unsafe { or_raise(context, r) }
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
    // SAFETY: `mcb` is an initialized `LARGE_MCB`.
    let r = unsafe {
        try_update(mcb, |pairs| {
            (Some(mcb::truncate(pairs, Vbn::from_i64_trunc(vbn))), ())
        })
    };
    // SAFETY: `context` came from `nk_with_caller_context`; `try_update` dropped all guards.
    unsafe { or_raise(context, r) }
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
    unsafe { locked(mcb, |pairs| pairs.len) }
}

// ---- BASE_MCB (caller-synchronized mapping control blocks) --------------

fn init_base_mcb(mcb: &mut core::mem::MaybeUninit<BASE_MCB>, pool_type: u32, flags: u16) -> bool {
    let array = pool::alloc(FIRST_PAIRS as usize * size_of::<Pair>(), TAG_PAIRS);
    if array.is_null() {
        return false;
    }
    mcb.write(BASE_MCB {
        MaximumPairCount: FIRST_PAIRS,
        PairCount: 0,
        PoolType: pool_type_u16(pool_type),
        Flags: flags,
        Mapping: array.cast(),
    });
    true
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
        unsafe { super::free_pool(mapping.cast()) };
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

fn add_base_mcb_entry(mcb: &mut BASE_MCB, vbn: i64, lbn: i64, count: i64) -> NTSTATUS {
    if vbn < 0 || lbn < 0 || count <= 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let pairs = RawMcbPairs::from_base(mcb);
    let Some(new) = mcb::add(
        &pairs,
        Vbn::from_i64_trunc(vbn),
        Lbn::from_i64_trunc(lbn),
        count_low32(count.cast_unsigned()),
    ) else {
        return STATUS_INVALID_PARAMETER;
    };
    let mcb_ptr = core::ptr::from_mut(mcb);
    // SAFETY: `mcb` is an initialized `BASE_MCB` synchronized exclusively by caller.
    if unsafe { write_base(mcb_ptr, &new) } {
        STATUS_SUCCESS
    } else {
        STATUS_INSUFFICIENT_RESOURCES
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
