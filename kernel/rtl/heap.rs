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

use crate::executive::pushlock::PushLock;
use crate::kcore::seh::{DriverCall, DriverFn, Guard};
use crate::memory::pool::{self, PoolBox};
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_ntabi::status::{NTSTATUS, nt_success};
use nk_rtl::heap::{ALIGN, AllocAction, RegionSpans, align_up};

const HEAP_ZERO_MEMORY: u32 = 0x0000_0008;
const HEAP_TAG: u32 = u32::from_le_bytes(*b"HpNK");
const HEAP_MAGIC: u64 = 0x4E4B_4845_4150_4D47;

type CommitRoutine = unsafe extern "C" fn(
    base: *mut c_void,
    commit_address: *mut *mut c_void,
    commit_size: *mut usize,
) -> NTSTATUS;

/// Partial prefix of Windows' `RTL_HEAP_PARAMETERS` (x64):
/// offset `0x20` holds `PRTL_HEAP_COMMIT_ROUTINE CommitRoutine`.
#[repr(C)]
struct RtlHeapParametersPrefix {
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
    commit_routine: DriverFn<CommitRoutine>,
}

struct RegionHeap {
    base: usize,
    commit_routine: DriverFn<CommitRoutine>,
    spans: RegionSpans,
}

enum HeapBacking {
    Pool(Vec<usize>),
    Region(RegionHeap),
}

struct KernelHeap {
    magic: u64,
    flags: u32,
    backing: PushLock<HeapBacking>,
}

/// Non-session region-backed heap metadata (`(heap_base, KernelHeap ptr)`).
/// Session-space region heaps live directly on `ps::session::Session::region_heaps`
/// so they are automatically torn down when their owning session exits.
static GLOBAL_REGION_HEAPS: PushLock<Vec<(usize, usize)>> = PushLock::ranked(
    crate::executive::pushlock::PassiveRank::RegionHeaps,
    Vec::new(),
);

/// Free all out-of-band [`KernelHeap`] metadata boxes still registered on a
/// session being torn down (their backing session views are torn down separately
/// by `mm::session::tear_down_views`).
pub(crate) fn tear_down_session_heaps(heaps: &PushLock<Vec<(usize, usize)>>) {
    let entries = core::mem::take(&mut *heaps.lock());
    for (_, meta_addr) in entries {
        let meta = core::ptr::with_exposed_provenance_mut::<KernelHeap>(meta_addr);
        // SAFETY: `meta` was allocated via `PoolBox::into_raw` in `RtlCreateHeap`
        // and this session has zero remaining member processes or references.
        let heap = unsafe { PoolBox::from_raw(meta) };
        drop(heap);
    }
}

/// Resolve `heap_handle` to a validated live [`KernelHeap`] pointer, checking
/// session/global region-heap tables first and validating pool-backed handles
/// against the pool allocator table and [`HEAP_MAGIC`].
///
/// # Safety
/// `heap_handle` is not concurrently destroyed while the returned pointer is used.
unsafe fn lookup_heap(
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
        if let Some(&(_, meta)) = table.iter().find(|&&(base, _)| base == addr) {
            return Some(core::ptr::with_exposed_provenance(meta));
        }
    }
    let table = GLOBAL_REGION_HEAPS.read();
    if let Some(&(_, meta)) = table.iter().find(|&&(base, _)| base == addr) {
        return Some(core::ptr::with_exposed_provenance(meta));
    }
    if pool::info(heap_handle.cast()) != Some((size_of::<KernelHeap>(), HEAP_TAG)) {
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

/// [`RtlCreateHeap`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlcreateheap):
/// create a kernel heap (pool-backed or in-place region-backed).
///
/// # Safety
/// `heap_base` is null or a valid mapped virtual address range of at least
/// `reserve_size.max(commit_size)` bytes; `parameters` is null or readable.
pub(crate) unsafe extern "C" fn RtlCreateHeap(
    flags: u32,
    heap_base: *mut c_void,
    reserve_size: usize,
    commit_size: usize,
    _lock: *mut c_void,
    parameters: *const c_void,
) -> *mut c_void {
    let commit_routine = if !parameters.is_null() {
        // SAFETY: caller provides `RTL_HEAP_PARAMETERS` whose `Length` field is at +0.
        let len = unsafe { parameters.cast::<u32>().read_unaligned() } as usize;
        if len >= size_of::<RtlHeapParametersPrefix>() {
            // SAFETY: buffer is at least `RtlHeapParametersPrefix` bytes.
            unsafe { (*parameters.cast::<RtlHeapParametersPrefix>()).commit_routine }
        } else {
            DriverFn::new(None)
        }
    } else {
        DriverFn::new(None)
    };

    let backing = if heap_base.is_null() {
        HeapBacking::Pool(Vec::new())
    } else {
        let reserved = reserve_size.max(commit_size).max(0x1000);
        let mut committed = commit_size.min(reserved);
        if commit_routine.addr().is_some() {
            // Match Windows `RtlCreateHeap`: when the caller supplies a
            // `CommitRoutine` (e.g. Win32k desktop/session heaps over a
            // `SEC_RESERVE` section), invoke it for the initial commit range
            // before any heap memory is touched.
            let initial =
                align_up(commit_size.max(0x1000), 0x1000).map_or(reserved, |n| n.min(reserved));
            let mut commit_addr = heap_base;
            let mut commit_sz = initial;
            // SAFETY: invoking caller-supplied `CommitRoutine` through SEH trampoline
            // at caller IRQL; no NK RAII guards are held.
            let st = unsafe {
                commit_routine
                    .call(
                        (heap_base, &raw mut commit_addr, &raw mut commit_sz),
                        &Guard::Nothing,
                    )
                    .unwrap_or(nk_ntabi::status::STATUS_SUCCESS)
            };
            if !nt_success(st) {
                return core::ptr::null_mut();
            }
            committed =
                align_up(commit_sz.max(initial), 0x1000).map_or(reserved, |n| n.min(reserved));
        }
        // Reserve a small header area at offset 0 (like NT's HEAP header) so
        // allocations never return `heap_base` directly.
        let cursor = 0x100usize.min(reserved);
        HeapBacking::Region(RegionHeap {
            base: heap_base.addr(),
            commit_routine,
            spans: RegionSpans::new(reserved, committed, cursor, commit_routine.addr().is_some()),
        })
    };

    let Ok(heap) = PoolBox::try_new(
        HEAP_TAG,
        KernelHeap {
            magic: HEAP_MAGIC,
            flags,
            backing: PushLock::ranked(
                crate::executive::pushlock::PassiveRank::HeapBacking,
                backing,
            ),
        },
    ) else {
        return core::ptr::null_mut();
    };
    let raw = heap.into_raw();
    if !heap_base.is_null() {
        let base_addr = heap_base.addr();
        let meta_addr = raw.expose_provenance();
        let registered = if crate::memory::session::is_session_address(base_addr as u64)
            && let Some(sess) = crate::process::session::current_session_ref()
        {
            let mut table = sess.region_heaps.lock();
            if table.try_reserve(1).is_ok() {
                table.push((base_addr, meta_addr));
                true
            } else {
                false
            }
        } else {
            let mut table = GLOBAL_REGION_HEAPS.lock();
            if table.try_reserve(1).is_ok() {
                table.push((base_addr, meta_addr));
                true
            } else {
                false
            }
        };
        if !registered {
            // SAFETY: `raw` was just allocated by `PoolBox::into_raw` and never published.
            unsafe { drop(PoolBox::from_raw(raw)) };
            return core::ptr::null_mut();
        }
        return heap_base;
    }
    raw.cast::<c_void>()
}

/// [`RtlAllocateHeap`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlallocateheap):
/// allocate `size` bytes from `heap_handle`.
///
/// # Safety
/// `heap_handle` was returned by [`RtlCreateHeap`].
pub(crate) unsafe extern "C" fn RtlAllocateHeap(
    heap_handle: *mut c_void,
    flags: u32,
    size: usize,
) -> *mut c_void {
    if heap_handle.is_null() {
        return core::ptr::null_mut();
    }
    let sess = crate::memory::session::is_session_address(heap_handle.addr() as u64)
        .then(crate::process::session::current_session_ref)
        .flatten();
    crate::kcore::seh::drop_on_unwind(sess, |sess| {
        // SAFETY: `lookup_heap` validates pool/region membership and magic; `sess`
        // pins session-space heaps across the call.
        let Some(heap_ptr) = (unsafe { lookup_heap(heap_handle, sess.as_ref()) }) else {
            return core::ptr::null_mut();
        };
        // SAFETY: `heap_ptr` is a validated live `KernelHeap`.
        let heap = unsafe { &*heap_ptr };
        let zero = ((heap.flags | flags) & HEAP_ZERO_MEMORY) != 0;
        let Some(alloc_size) = align_up(size.max(1), ALIGN) else {
            return core::ptr::null_mut();
        };
        enum Step {
            Done(*mut c_void),
            Commit {
                commit_fn: DriverFn<CommitRoutine>,
                base_addr: usize,
                old_committed: usize,
                new_committed: usize,
            },
        }
        loop {
            let step = {
                let mut guard = heap.backing.lock();
                match &mut *guard {
                    HeapBacking::Pool(ptrs) => {
                        if ptrs.try_reserve(1).is_err() {
                            return core::ptr::null_mut();
                        }
                        let block = if zero {
                            pool::PoolBlock::try_alloc_zeroed(alloc_size, HEAP_TAG)
                        } else {
                            pool::PoolBlock::try_alloc(alloc_size, HEAP_TAG)
                        };
                        let ptr = match block {
                            Ok(b) => {
                                let raw = b.into_raw();
                                ptrs.push(raw.addr());
                                raw
                            }
                            Err(_) => core::ptr::null_mut(),
                        };
                        Step::Done(ptr.cast())
                    }
                    HeapBacking::Region(reg) => match reg.spans.try_alloc(alloc_size) {
                        AllocAction::Allocated(offset) => {
                            let ptr =
                                core::ptr::with_exposed_provenance_mut::<u8>(reg.base + offset);
                            if zero {
                                // SAFETY: `[base+offset, base+offset+alloc_size)` is committed.
                                unsafe { ptr.write_bytes(0, alloc_size) };
                            }
                            Step::Done(ptr.cast())
                        }
                        AllocAction::NeedCommit {
                            old_committed,
                            new_committed,
                        } => Step::Commit {
                            commit_fn: reg.commit_routine,
                            base_addr: reg.base,
                            old_committed,
                            new_committed,
                        },
                        AllocAction::OutOfMemory => return core::ptr::null_mut(),
                    },
                }
            };
            match step {
                Step::Done(ptr) => return ptr,
                Step::Commit {
                    commit_fn,
                    base_addr,
                    old_committed,
                    new_committed,
                } => {
                    let mut commit_addr =
                        core::ptr::with_exposed_provenance_mut::<c_void>(base_addr + old_committed);
                    let mut commit_sz = new_committed - old_committed;
                    let base_ptr = core::ptr::with_exposed_provenance_mut::<c_void>(base_addr);
                    // SAFETY: invoking caller-supplied `CommitRoutine` through SEH
                    // trampoline at caller IRQL; `heap.backing` lock was dropped
                    // before leaving the inner scope and `sess` is covered by
                    // the enclosing `drop_on_unwind`.
                    let st = unsafe {
                        commit_fn
                            .call(
                                (base_ptr, &raw mut commit_addr, &raw mut commit_sz),
                                &Guard::Nothing,
                            )
                            .unwrap_or(nk_ntabi::status::STATUS_SUCCESS)
                    };
                    if !nt_success(st) {
                        return core::ptr::null_mut();
                    }
                    let mut guard = heap.backing.lock();
                    if let HeapBacking::Region(reg) = &mut *guard {
                        reg.spans.note_committed(new_committed);
                    }
                }
            }
        }
    })
}

/// [`RtlFreeHeap`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlfreeheap):
/// free a block previously allocated from `heap_handle`. Returns `1` (`TRUE`) on success.
///
/// # Safety
/// `heap_handle` was returned by [`RtlCreateHeap`]; `base_address` is null or
/// a live allocation from `heap_handle`.
pub(crate) unsafe extern "C" fn RtlFreeHeap(
    heap_handle: *mut c_void,
    _flags: u32,
    base_address: *mut c_void,
) -> u8 {
    if heap_handle.is_null() {
        return 0;
    }
    if base_address.is_null() {
        return 1;
    }
    let _sess = crate::memory::session::is_session_address(heap_handle.addr() as u64)
        .then(crate::process::session::current_session_ref)
        .flatten();
    // SAFETY: `lookup_heap` validates pool/region membership and magic; `_sess`
    // pins session-space heaps across the call.
    let Some(heap_ptr) = (unsafe { lookup_heap(heap_handle, _sess.as_ref()) }) else {
        return 0;
    };
    // SAFETY: `heap_ptr` is a validated live `KernelHeap`.
    let heap = unsafe { &*heap_ptr };
    let mut guard = heap.backing.lock();
    match &mut *guard {
        HeapBacking::Pool(ptrs) => {
            let addr = base_address.addr();
            if let Some(pos) = ptrs.iter().position(|&p| p == addr) {
                ptrs.swap_remove(pos);
            }
            // SAFETY: pool block is uniquely owned and no longer referenced.
            drop(unsafe { pool::PoolBlock::adopt(base_address.cast()) });
            1
        }
        HeapBacking::Region(reg) => {
            let addr = base_address.addr();
            let Some(offset) = addr.checked_sub(reg.base) else {
                return 0;
            };
            u8::from(reg.spans.free_offset(offset))
        }
    }
}

/// [`RtlDestroyHeap`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtldestroyheap):
/// destroy `heap_handle` and return null on success.
///
/// # Safety
/// `heap_handle` was returned by [`RtlCreateHeap`] and is not used afterwards.
pub(crate) unsafe extern "C" fn RtlDestroyHeap(heap_handle: *mut c_void) -> *mut c_void {
    if heap_handle.is_null() {
        return core::ptr::null_mut();
    }
    let addr = heap_handle.addr();
    let meta = {
        let mut found = None;
        if crate::memory::session::is_session_address(addr as u64)
            && let Some(sess) = crate::process::session::current_session_ref()
        {
            let mut table = sess.region_heaps.lock();
            if let Some(pos) = table.iter().position(|&(base, _)| base == addr) {
                let (_, m) = table.swap_remove(pos);
                if table.is_empty() {
                    table.shrink_to_fit();
                }
                found = Some(core::ptr::with_exposed_provenance_mut::<KernelHeap>(m));
            }
        }
        found.or_else(|| {
            let mut table = GLOBAL_REGION_HEAPS.lock();
            if let Some(pos) = table.iter().position(|&(base, _)| base == addr) {
                let (_, m) = table.swap_remove(pos);
                if table.is_empty() {
                    table.shrink_to_fit();
                }
                Some(core::ptr::with_exposed_provenance_mut::<KernelHeap>(m))
            } else if pool::info(heap_handle.cast()) == Some((size_of::<KernelHeap>(), HEAP_TAG)) {
                let candidate = heap_handle.cast::<KernelHeap>();
                let magic_slot = candidate
                    .wrapping_byte_add(core::mem::offset_of!(KernelHeap, magic))
                    .cast::<u64>();
                // SAFETY: `pool::info` confirmed live `HEAP_TAG` allocation of `KernelHeap`.
                let magic = unsafe { magic_slot.read() };
                (magic == HEAP_MAGIC).then_some(candidate)
            } else {
                None
            }
        })
    };
    let Some(meta) = meta else {
        return heap_handle;
    };
    // SAFETY: validated `PoolBox<KernelHeap>` allocated via `PoolBox::into_raw` in `RtlCreateHeap`.
    let mut heap = unsafe { PoolBox::from_raw(meta) };
    heap.magic = 0;
    let ptrs = {
        let mut guard = heap.backing.lock();
        if let HeapBacking::Pool(ref mut v) = *guard {
            core::mem::take(v)
        } else {
            Vec::new()
        }
    };
    for addr in ptrs {
        // SAFETY: pool block is uniquely owned and no longer referenced.
        drop(unsafe { pool::PoolBlock::adopt(core::ptr::with_exposed_provenance_mut(addr)) });
    }
    core::ptr::null_mut()
}
