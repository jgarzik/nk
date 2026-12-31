//! The large mapping control block (`LARGE_MCB`): the exports, over the
//! rules of `crate::lib::fsrtl::mcb`.
//!
//! The control block is the file system's memory; the array of pairs and
//! the mutex it points to are the kernel's, from the pool, as on
//! Windows. Each routine takes the mutex, copies the pairs out, applies
//! the rule and writes the pairs back, growing the array (doubling it)
//! when they no longer fit. The array is never made smaller; Windows
//! shrinks one that has become mostly empty, which no caller sees.
//!
//! Per WDK `FsRtlAddLargeMcbEntry` documentation, routines that may need
//! memory raise `STATUS_INSUFFICIENT_RESOURCES` in their caller on OOM:
//! they enter through `nk_with_caller_context` and release the mutex
//! before raising.

pub(super) use crate::arch::seh::{Context, fourth_argument};
pub(super) use crate::kcore::mutex::{FastMutexGuard, init_fast_mutex};
pub(super) use crate::kcore::seh::{EXCEPTION_NONCONTINUABLE, raise};
use crate::lib::fsrtl::mcb::{self, Lbn, McbPairs, Pair, Vbn};
pub(super) use crate::memory::pool;
use alloc::vec::Vec;
pub(super) use core::mem::size_of;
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
pub(super) struct RawMcbPairs {
    ptr: *const Pair,
    len: u32,
}

impl RawMcbPairs {
    /// Borrow `base`'s pair array without copying or allocating.
    pub(super) fn from_base(base: &BASE_MCB) -> Self {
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

    pub(super) fn len_u32(&self) -> u32 {
        self.len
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
pub(super) const fn count_low32(raw: u64) -> u32 {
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
pub(super) unsafe fn write_base(base: *mut BASE_MCB, pairs: &[Pair]) -> bool {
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
        let Ok(array_block) =
            pool::PoolBlock::try_alloc(room as usize * size_of::<Pair>(), TAG_PAIRS)
        else {
            return false;
        };
        let array = array_block.into_raw();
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
pub(super) unsafe fn locked<R>(mcb: *mut LARGE_MCB, f: impl FnOnce(&RawMcbPairs) -> R) -> R {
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
/// values zero-extended, and a hole's LBN as `-1` (`-1i64`, per WDK
/// `FsRtlLookupLargeMcbEntry` / `fastfat.sys` and `ntfs.sys`).
///
/// # Safety
/// `to` is null or writable.
pub(super) unsafe fn put(to: *mut i64, value: Option<u32>) {
    if !to.is_null() {
        // SAFETY: caller guarantees `to` is null or writable.
        unsafe { to.write_unaligned(value.map_or(-1, i64::from)) };
    }
}

/// RAII owner for a raw executive pool block during fallible `LARGE_MCB`
/// initialization; frees the block on error before raising at the export edge.
#[must_use]
struct RawPoolBlock(pool::PoolBlock);

impl RawPoolBlock {
    fn alloc(size: usize, tag: u32) -> Result<Self, NTSTATUS> {
        pool::PoolBlock::try_alloc(size, tag)
            .map(Self)
            .map_err(|e| e.as_raw())
    }

    fn as_mut_ptr(&self) -> *mut u8 {
        self.0.as_ptr().cast_mut()
    }

    fn into_raw(self) -> *mut u8 {
        self.0.into_raw()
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

// ---- BASE_MCB (caller-synchronized mapping control blocks) --------------

pub(super) fn init_base_mcb(
    mcb: &mut core::mem::MaybeUninit<BASE_MCB>,
    pool_type: u32,
    flags: u16,
) -> bool {
    let Ok(array_block) =
        pool::PoolBlock::try_alloc(FIRST_PAIRS as usize * size_of::<Pair>(), TAG_PAIRS)
    else {
        return false;
    };
    let array = array_block.into_raw();
    mcb.write(BASE_MCB {
        MaximumPairCount: FIRST_PAIRS,
        PairCount: 0,
        PoolType: pool_type_u16(pool_type),
        Flags: flags,
        Mapping: array.cast(),
    });
    true
}

pub(super) fn add_base_mcb_entry(mcb: &mut BASE_MCB, vbn: i64, lbn: i64, count: i64) -> NTSTATUS {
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
