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

use crate::ex::pushlock::PushLock;
use crate::mm::pool;
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_ntabi::status::{NTSTATUS, nt_success};

const HEAP_ZERO_MEMORY: u32 = 0x0000_0008;
const HEAP_TAG: u32 = u32::from_le_bytes(*b"HpNK");
const ALIGN: usize = 16;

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
    commit_routine: Option<
        unsafe extern "C" fn(
            base: *mut c_void,
            commit_address: *mut *mut c_void,
            commit_size: *mut usize,
        ) -> NTSTATUS,
    >,
}

struct FreeSpan {
    offset: usize,
    size: usize,
}

struct AllocSpan {
    offset: usize,
    size: usize,
}

struct RegionHeap {
    base: usize,
    reserved: usize,
    committed: usize,
    cursor: usize,
    commit_routine: Option<
        unsafe extern "C" fn(
            base: *mut c_void,
            commit_address: *mut *mut c_void,
            commit_size: *mut usize,
        ) -> NTSTATUS,
    >,
    free_list: Vec<FreeSpan>,
    live: Vec<AllocSpan>,
}

enum HeapBacking {
    Pool(Vec<usize>),
    Region(RegionHeap),
}

struct KernelHeap {
    flags: u32,
    backing: PushLock<HeapBacking>,
}

/// Registry mapping `(session_key, heap_base)` for region-backed heap handles
/// (which equal `heap_base`, matching Windows' `_HEAP` header placement) to
/// their out-of-band [`KernelHeap`] metadata. Heaps inside session space are
/// keyed by the current session ID so distinct sessions sharing identical
/// session virtual bases never collide.
static REGION_HEAPS: PushLock<Vec<(Option<u32>, usize, usize)>> =
    PushLock::ranked(crate::ex::pushlock::PassiveRank::RegionHeaps, Vec::new());

fn heap_session_key(addr: usize) -> Option<u32> {
    if crate::mm::session::is_session_address(addr as u64) {
        let sess = crate::ps::session::current_session();
        if !sess.is_null() {
            // SAFETY: `sess` is a permanent `Session` record.
            return Some(unsafe { crate::ps::session::id_of(sess.cast()) });
        }
    }
    None
}

fn lookup_heap(heap_handle: *mut c_void) -> *const KernelHeap {
    let addr = heap_handle.addr();
    let key = heap_session_key(addr);
    let table = REGION_HEAPS.read();
    if let Some(&(_, _, meta)) = table
        .iter()
        .find(|&&(sid, base, _)| sid == key && base == addr)
    {
        return core::ptr::with_exposed_provenance(meta);
    }
    heap_handle.cast::<KernelHeap>()
}

fn align_up(v: usize, a: usize) -> usize {
    (v + (a - 1)) & !(a - 1)
}

/// [`RtlCreateHeap`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlcreateheap):
/// create a kernel heap (pool-backed or in-place region-backed).
///
/// # Safety
/// `heap_base` is null or a valid mapped virtual address range of at least
/// `reserve_size.max(commit_size)` bytes; `parameters` is null or readable.
pub unsafe extern "C" fn RtlCreateHeap(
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
            None
        }
    } else {
        None
    };

    let backing = if heap_base.is_null() {
        HeapBacking::Pool(Vec::new())
    } else {
        let reserved = reserve_size.max(commit_size).max(0x1000);
        let mut committed = commit_size.min(reserved);
        if let Some(commit_fn) = commit_routine {
            // Match Windows `RtlCreateHeap`: when the caller supplies a
            // `CommitRoutine` (e.g. Win32k desktop/session heaps over a
            // `SEC_RESERVE` section), invoke it for the initial commit range
            // before any heap memory is touched.
            let initial = align_up(commit_size.max(0x1000), 0x1000).min(reserved);
            let mut commit_addr = heap_base;
            let mut commit_sz = initial;
            // SAFETY: invoking caller-supplied `CommitRoutine` at caller IRQL.
            let st = unsafe { commit_fn(heap_base, &raw mut commit_addr, &raw mut commit_sz) };
            if !nt_success(st) {
                return core::ptr::null_mut();
            }
            committed = align_up(commit_sz.max(initial), 0x1000).min(reserved);
        }
        // Reserve a small header area at offset 0 (like NT's HEAP header) so
        // allocations never return `heap_base` directly.
        let cursor = 0x100usize.min(reserved);
        HeapBacking::Region(RegionHeap {
            base: heap_base.addr(),
            reserved,
            committed,
            cursor,
            commit_routine,
            free_list: Vec::new(),
            live: Vec::new(),
        })
    };

    let heap = Box::new(KernelHeap {
        flags,
        backing: PushLock::ranked(crate::ex::pushlock::PassiveRank::HeapBacking, backing),
    });
    let raw = Box::into_raw(heap);
    if !heap_base.is_null() {
        let key = heap_session_key(heap_base.addr());
        let mut table = REGION_HEAPS.lock();
        table.push((key, heap_base.addr(), raw.expose_provenance()));
        return heap_base;
    }
    raw.cast::<c_void>()
}

/// [`RtlAllocateHeap`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlallocateheap):
/// allocate `size` bytes from `heap_handle`.
///
/// # Safety
/// `heap_handle` was returned by [`RtlCreateHeap`].
pub unsafe extern "C" fn RtlAllocateHeap(
    heap_handle: *mut c_void,
    flags: u32,
    size: usize,
) -> *mut c_void {
    if heap_handle.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: per the contract.
    let heap = unsafe { &*lookup_heap(heap_handle) };
    let zero = ((heap.flags | flags) & HEAP_ZERO_MEMORY) != 0;
    let alloc_size = align_up(size.max(1), ALIGN);
    let mut guard = heap.backing.lock();
    match &mut *guard {
        HeapBacking::Pool(ptrs) => {
            let ptr = if zero {
                pool::alloc_zeroed(alloc_size, HEAP_TAG)
            } else {
                pool::alloc(alloc_size, HEAP_TAG)
            };
            if !ptr.is_null() {
                ptrs.push(ptr.addr());
            }
            ptr.cast()
        }
        HeapBacking::Region(reg) => {
            // 1. Check free list (first-fit).
            if let Some(pos) = reg.free_list.iter().position(|f| f.size >= alloc_size) {
                let span = reg.free_list.swap_remove(pos);
                if span.size > alloc_size {
                    reg.free_list.push(FreeSpan {
                        offset: span.offset + alloc_size,
                        size: span.size - alloc_size,
                    });
                }
                reg.live.push(AllocSpan {
                    offset: span.offset,
                    size: alloc_size,
                });
                let ptr = core::ptr::with_exposed_provenance_mut::<u8>(reg.base + span.offset);
                if zero {
                    // SAFETY: `[base+offset, base+offset+alloc_size)` is committed.
                    unsafe { ptr.write_bytes(0, alloc_size) };
                }
                return ptr.cast();
            }
            // 2. Bump from cursor; commit if crossing `committed`.
            let offset = align_up(reg.cursor, ALIGN);
            let Some(end) = offset.checked_add(alloc_size) else {
                return core::ptr::null_mut();
            };
            if end > reg.reserved {
                return core::ptr::null_mut();
            }
            if end > reg.committed {
                let new_committed = align_up(end, 0x1000).min(reg.reserved);
                let commit_fn = reg.commit_routine;
                let base_addr = reg.base;
                let old_committed = reg.committed;
                let commit_delta = new_committed - old_committed;
                if let Some(commit_fn) = commit_fn {
                    // Release spinlock before invoking caller's CommitRoutine
                    // (which runs at PASSIVE_LEVEL, e.g. `MmCommitSessionMappedView`).
                    drop(guard);
                    let mut commit_addr =
                        core::ptr::with_exposed_provenance_mut::<c_void>(base_addr + old_committed);
                    let mut commit_sz = commit_delta;
                    let base_ptr = core::ptr::with_exposed_provenance_mut::<c_void>(base_addr);
                    // SAFETY: invoking caller-supplied `CommitRoutine` at caller IRQL.
                    let st =
                        unsafe { commit_fn(base_ptr, &raw mut commit_addr, &raw mut commit_sz) };
                    if !nt_success(st) {
                        return core::ptr::null_mut();
                    }
                    guard = heap.backing.lock();
                    let HeapBacking::Region(reg) = &mut *guard else {
                        return core::ptr::null_mut();
                    };
                    if new_committed > reg.committed {
                        reg.committed = new_committed;
                    }
                    let offset2 = align_up(reg.cursor, ALIGN);
                    let Some(end2) = offset2.checked_add(alloc_size) else {
                        return core::ptr::null_mut();
                    };
                    if end2 > reg.committed || end2 > reg.reserved {
                        return core::ptr::null_mut();
                    }
                    reg.cursor = end2;
                    reg.live.push(AllocSpan {
                        offset: offset2,
                        size: alloc_size,
                    });
                    let ptr = core::ptr::with_exposed_provenance_mut::<u8>(reg.base + offset2);
                    if zero {
                        // SAFETY: `[base+offset2, base+offset2+alloc_size)` is committed.
                        unsafe { ptr.write_bytes(0, alloc_size) };
                    }
                    return ptr.cast();
                }
                reg.committed = new_committed;
            }
            reg.cursor = end;
            reg.live.push(AllocSpan {
                offset,
                size: alloc_size,
            });
            let ptr = core::ptr::with_exposed_provenance_mut::<u8>(reg.base + offset);
            if zero {
                // SAFETY: `[base+offset, base+offset+alloc_size)` is committed.
                unsafe { ptr.write_bytes(0, alloc_size) };
            }
            ptr.cast()
        }
    }
}

/// [`RtlFreeHeap`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlfreeheap):
/// free a block previously allocated from `heap_handle`. Returns `1` (`TRUE`) on success.
///
/// # Safety
/// `heap_handle` was returned by [`RtlCreateHeap`]; `base_address` is null or
/// a live allocation from `heap_handle`.
pub unsafe extern "C" fn RtlFreeHeap(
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
    // SAFETY: per the contract.
    let heap = unsafe { &*lookup_heap(heap_handle) };
    let mut guard = heap.backing.lock();
    match &mut *guard {
        HeapBacking::Pool(ptrs) => {
            let addr = base_address.addr();
            if let Some(pos) = ptrs.iter().position(|&p| p == addr) {
                ptrs.swap_remove(pos);
            }
            let _ = pool::free(base_address.cast());
            1
        }
        HeapBacking::Region(reg) => {
            let addr = base_address.addr();
            if addr < reg.base || addr >= reg.base + reg.reserved {
                return 0;
            }
            let offset = addr - reg.base;
            if let Some(pos) = reg.live.iter().position(|a| a.offset == offset) {
                let span = reg.live.swap_remove(pos);
                reg.free_list.push(FreeSpan {
                    offset: span.offset,
                    size: span.size,
                });
                1
            } else {
                1
            }
        }
    }
}

/// [`RtlDestroyHeap`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtldestroyheap):
/// destroy `heap_handle` and return null on success.
///
/// # Safety
/// `heap_handle` was returned by [`RtlCreateHeap`] and is not used afterwards.
pub unsafe extern "C" fn RtlDestroyHeap(heap_handle: *mut c_void) -> *mut c_void {
    if heap_handle.is_null() {
        return core::ptr::null_mut();
    }
    let meta = {
        let key = heap_session_key(heap_handle.addr());
        let mut table = REGION_HEAPS.lock();
        if let Some(pos) = table
            .iter()
            .position(|&(sid, base, _)| sid == key && base == heap_handle.addr())
        {
            let (_, _, m) = table.swap_remove(pos);
            core::ptr::with_exposed_provenance_mut::<KernelHeap>(m)
        } else {
            heap_handle.cast::<KernelHeap>()
        }
    };
    // SAFETY: allocated via `Box::into_raw` in `RtlCreateHeap`.
    let heap = unsafe { Box::from_raw(meta) };
    let ptrs = {
        let mut guard = heap.backing.lock();
        if let HeapBacking::Pool(ref mut v) = *guard {
            core::mem::take(v)
        } else {
            Vec::new()
        }
    };
    for addr in ptrs {
        let _ = pool::free(core::ptr::with_exposed_provenance_mut(addr));
    }
    core::ptr::null_mut()
}
