//! Kernel RTL Heap (`RtlCreateHeap`, `RtlAllocateHeap`, `RtlFreeHeap`,
//! `RtlDestroyHeap`).
//!
//! Supports BOTH:
//! - Pool-backed heaps (`HeapBase == null`): backed by NK's kernel pool.
//! - Region-backed heaps (`HeapBase != null`, used by `win32k` desktop/session
//!   shared heaps mapped into user address space): allocates 16-byte-aligned
//!   blocks strictly inside `[HeapBase, HeapBase + max(ReserveSize, CommitSize))`,
//!   calling `Parameters->CommitRoutine` when growing past `CommitSize`.

#![allow(non_snake_case)]

pub(super) use crate::executive::pushlock::PushLock;
pub(super) use crate::kcore::seh::DriverFn;
use crate::lib::rtl::heap::{ALIGN, RegionSpans};
pub(super) use crate::memory::pool::{self, PoolBox};
use alloc::vec::Vec;
pub(super) use core::cell::UnsafeCell;
pub(super) use core::ffi::c_void;
pub(super) use nk_ntabi::status::NTSTATUS;

const _: () = assert!(align_of::<UnsafeCell<u128>>() == ALIGN);
const _: () = assert!(size_of::<UnsafeCell<u128>>() == ALIGN);

pub(super) const HEAP_ZERO_MEMORY: u32 = 0x0000_0008;
pub(super) const HEAP_TAG: u32 = u32::from_le_bytes(*b"HpNK");
pub(super) const HEAP_MAGIC: u64 = 0x4E4B_4845_4150_4D47;

pub(super) type CommitRoutine = unsafe extern "C" fn(
    base: *mut c_void,
    commit_address: *mut *mut c_void,
    commit_size: *mut usize,
) -> NTSTATUS;

/// Partial prefix of Windows' `RTL_HEAP_PARAMETERS` (x64):
/// offset `0x20` holds `PRTL_HEAP_COMMIT_ROUTINE CommitRoutine`.
#[repr(C)]
pub(super) struct RtlHeapParametersPrefix {
    length: u32,
    _pad: u32,
    segment_reserve: usize,
    segment_commit: usize,
    decommit_free_block_threshold: usize,
    decommit_total_free_threshold: usize,
    maximum_allocation_size: usize,
    virtual_memory_threshold: usize,
    initial_commit: usize,
    initial_reserve: usize,
    pub(super) commit_routine: DriverFn<CommitRoutine>,
}

pub(super) struct RegionHeap {
    pub(super) base: usize,
    pub(super) commit_routine: DriverFn<CommitRoutine>,
    pub(super) spans: RegionSpans,
}

pub(super) enum HeapBacking {
    /// Each block is a 16-byte-aligned owned allocation whose interior is
    /// handed out via raw pointer to callers (`UnsafeCell<u128>` preserves
    /// interior mutability and `Send`, and `Vec` avoids `Box` `noalias`
    /// hazards while dropping automatically on free/destroy).
    Pool(Vec<Vec<UnsafeCell<u128>>>),
    Region(RegionHeap),
}

pub(crate) struct KernelHeap {
    pub(super) magic: u64,
    pub(super) flags: u32,
    pub(super) backing: PushLock<HeapBacking>,
}

/// Non-session region-backed heap metadata (`(heap_base, owned KernelHeap)`).
/// Session-space region heaps live directly on `ps::session::Session::region_heaps`
/// so they are automatically torn down when their owning session exits.
pub(super) static GLOBAL_REGION_HEAPS: PushLock<Vec<(usize, PoolBox<KernelHeap>)>> =
    PushLock::ranked(
        crate::executive::pushlock::PassiveRank::RegionHeaps,
        Vec::new(),
    );

/// Free all out-of-band [`KernelHeap`] metadata boxes still registered on a
/// session being torn down (their backing session views are torn down separately
/// by `mm::session::tear_down_views`).
pub(crate) fn tear_down_session_heaps(heaps: &PushLock<Vec<(usize, PoolBox<KernelHeap>)>>) {
    let entries = core::mem::take(&mut *heaps.lock());
    drop(entries);
}

/// Resolve `heap_handle` to a validated live [`KernelHeap`] pointer, checking
/// session/global region-heap tables first and validating pool-backed handles
/// against the pool allocator table and [`HEAP_MAGIC`].
///
/// # Safety
/// `heap_handle` is not concurrently destroyed while the returned pointer is used.
pub(super) unsafe fn lookup_heap(
    heap_handle: *mut c_void,
    sess: Option<&crate::process::session::SessionRef>,
) -> Option<*const KernelHeap> {
    if heap_handle.is_null() {
        return None;
    }
    let addr = heap_handle.addr();
    if crate::memory::session::is_session_address(addr as u64)
        && let Some(s) = sess
    {
        let table = s.region_heaps.read();
        if let Some((_, meta)) = table.iter().find(|(base, _)| *base == addr) {
            return Some(core::ptr::from_ref(&**meta));
        }
    }
    let table = GLOBAL_REGION_HEAPS.read();
    if let Some((_, meta)) = table.iter().find(|(base, _)| *base == addr) {
        return Some(core::ptr::from_ref(&**meta));
    }
    if pool::info(heap_handle.addr()) != Some((size_of::<KernelHeap>(), HEAP_TAG)) {
        return None;
    }
    let candidate = heap_handle.cast::<KernelHeap>();
    let magic_slot = candidate
        .wrapping_byte_add(core::mem::offset_of!(KernelHeap, magic))
        .cast::<u64>();
    // SAFETY: `pool::info` confirmed `candidate` is a live `HEAP_TAG` pool block
    // of exact size `size_of::<KernelHeap>()`.
    let magic = unsafe { magic_slot.read() };
    (magic == HEAP_MAGIC).then_some(candidate)
}
