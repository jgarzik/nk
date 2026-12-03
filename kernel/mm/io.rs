//! Device memory in system space, and the physical address behind a
//! virtual one.
//!
//! A mapping made here is of 4 KiB pages in the dynamic region. Memory
//! that firmware's map does not call RAM is mapped uncached unless the
//! caller explicitly requests write-combining (`PAGE_WRITECOMBINE`), e.g.
//! for a linear framebuffer BAR; a cached mapping of device registers is
//! never created. RAM (an ACPI table, say) honors the caller's caching
//! attribute (`Cached`, `WriteCombine`, or `Uncached`).

#![allow(non_snake_case)]

use super::{PAGE_SIZE, map};
use crate::ke::{Rank, SpinLock};
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_mm::protect::{self, Protection};
use nk_mm::pt::{Cache, Prot};

const MAX_IO_RANGES: usize = 256;

/// Table of active physical I/O space mappings `(va_start, pa_start, pa_end)`
/// (where `va_start == 0` denotes permanent `map_device_for_good` mappings).
/// Keeps up to `MAX_IO_RANGES` entries inline to avoid pool traffic in the
/// common case, spilling into `overflow` when more than 256 mappings are live
/// simultaneously (`ABI-5`).
struct IoRangeTable {
    entries: [(u64, u64, u64); MAX_IO_RANGES],
    len: usize,
    overflow: Vec<(u64, u64, u64)>,
}

impl IoRangeTable {
    const fn new() -> Self {
        Self {
            entries: [(0, 0, 0); MAX_IO_RANGES],
            len: 0,
            overflow: Vec::new(),
        }
    }

    fn insert(&mut self, va: u64, pa_start: u64, pa_end: u64) -> bool {
        if self.len < MAX_IO_RANGES {
            self.entries[self.len] = (va, pa_start, pa_end);
            self.len += 1;
            return true;
        }
        if self.overflow.try_reserve(1).is_err() {
            return false;
        }
        self.overflow.push((va, pa_start, pa_end));
        true
    }

    /// Remove `va`, returning an emptied overflow buffer (if any) to drop
    /// outside `IO_RANGES`.
    fn remove_va(&mut self, va: u64) -> Option<Vec<(u64, u64, u64)>> {
        if let Some(pos) = self.entries[..self.len]
            .iter()
            .position(|&(v, _, _)| v == va)
        {
            if let Some(moved) = self.overflow.pop() {
                self.entries[pos] = moved;
            } else {
                self.len -= 1;
                self.entries[pos] = self.entries[self.len];
                self.entries[self.len] = (0, 0, 0);
            }
        } else if let Some(pos) = self.overflow.iter().position(|&(v, _, _)| v == va) {
            self.overflow.swap_remove(pos);
        }
        (self.overflow.is_empty() && self.overflow.capacity() > 0)
            .then(|| core::mem::take(&mut self.overflow))
    }

    fn contains_range(&self, start: u64, end: u64) -> bool {
        self.entries[..self.len]
            .iter()
            .chain(self.overflow.iter())
            .any(|&(_, lo, hi)| start < hi && lo < end)
    }
}

static IO_RANGES: SpinLock<IoRangeTable> = SpinLock::new(Rank::IoRanges, IoRangeTable::new());

/// Record a permanent device MMIO mapping (`map_device_for_good`) so
/// `MmIsIoSpaceActive` recognizes it.
pub(super) fn record_permanent_io(pa_start: u64, pa_end: u64) {
    let _ = IO_RANGES.lock().insert(0, pa_start, pa_end);
}

/// True if physical range `[start, end)` overlaps an active system I/O space
/// mapping (`MmMapIoSpace*`, `map_device_for_good`, or the boot framebuffer).
pub fn is_io_space_active(start: u64, end: u64) -> bool {
    if start >= end {
        return false;
    }
    if crate::ex::bootgfx::overlaps_framebuffer(start, end - start) {
        return true;
    }
    IO_RANGES.lock().contains_range(start, end)
}

/// The page-aligned span of `bytes` bytes at `address`: its first page
/// and how many pages. `None` for no bytes or a span that wraps.
fn span(address: u64, bytes: usize) -> Option<(u64, usize)> {
    let end = address.checked_add(u64::try_from(bytes).ok()?)?;
    let first = address & !(PAGE_SIZE as u64 - 1);
    let pages = (end.checked_next_multiple_of(PAGE_SIZE as u64)? - first) / PAGE_SIZE as u64;
    (bytes != 0).then_some((first, pages as usize))
}

/// Map `bytes` bytes of physical memory at `pa` into system space as
/// `protection` asks, and return the address of the first byte.
pub fn map_physical(pa: u64, bytes: usize, protection: Protection) -> Option<*mut u8> {
    if !protection.access {
        return None;
    }
    let (first, pages) = span(pa, bytes)?;
    let ram = super::is_ram(first, (pages * PAGE_SIZE) as u64);
    let cache = match (ram, protection.cache) {
        (true, c) => c,
        (false, Cache::WriteCombine) => Cache::WriteCombine,
        (false, _) => Cache::Uncached,
    };
    let prot = Prot {
        write: protection.write,
        exec: protection.exec,
        user: false,
        cache,
    };
    let va = map::alloc_va(pages)?;
    if map::map(va, first, pages, prot).is_err() {
        // SAFETY: the range was just reserved and nobody has it.
        unsafe {
            map::unmap(va, pages);
            map::free_va(va, pages);
        }
        return None;
    }
    if !IO_RANGES
        .lock()
        .insert(va, first, first.saturating_add((pages * PAGE_SIZE) as u64))
    {
        // SAFETY: the range was just mapped and has not been exposed.
        unsafe {
            map::unmap(va, pages);
            map::free_va(va, pages);
        }
        return None;
    }
    Some((va + (pa - first)) as *mut u8)
}

/// Undo [`map_physical`] for the `bytes` bytes mapped at `va`. Pages a
/// mapping does not hold stop the system before anything is unmapped
/// (`map::check_held`), as Windows stops.
///
/// # Safety
/// `va` must have been returned by [`map_physical`] for `bytes` bytes, and no
/// live pointers or references may access `[va, va + bytes)` after this call.
pub unsafe fn unmap_physical(va: *mut u8, bytes: usize) {
    let Some((first, pages)) = span(va as u64, bytes) else {
        return;
    };
    map::check_held(first, pages);
    let freed_overflow = IO_RANGES.lock().remove_va(first);
    drop(freed_overflow);
    // SAFETY: the pages are a mapping's, which the caller gives up.
    unsafe {
        map::unmap(first, pages);
        map::free_va(first, pages);
    }
}

/// [`MmMapIoSpaceEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmmapiospaceex):
/// map a range of physical addresses into system space with the given
/// page protection. Null if the protection is not one a system mapping
/// can have, the range is empty, or there is no memory for the mapping.
pub extern "C" fn MmMapIoSpaceEx(
    physical_address: i64,
    number_of_bytes: usize,
    protect: u32,
) -> *mut c_void {
    protect::protection(protect)
        .and_then(|p| map_physical(physical_address as u64, number_of_bytes, p))
        .map_or(core::ptr::null_mut(), |va| va.cast())
}

/// [`MmMapIoSpace`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmmapiospace):
/// map a physical range into system space with `MEMORY_CACHING_TYPE`
/// (`0` = NonCached, `1` = Cached, `2` = WriteCombined).
pub extern "C" fn MmMapIoSpace(
    physical_address: i64,
    number_of_bytes: usize,
    cache_type: u32,
) -> *mut c_void {
    const PAGE_READWRITE: u32 = 0x04;
    const PAGE_NOCACHE: u32 = 0x200;
    const PAGE_WRITECOMBINE: u32 = 0x400;
    let protect = match cache_type {
        0 => PAGE_READWRITE | PAGE_NOCACHE,
        1 => PAGE_READWRITE,
        2 => PAGE_READWRITE | PAGE_WRITECOMBINE,
        _ => return core::ptr::null_mut(),
    };
    MmMapIoSpaceEx(physical_address, number_of_bytes, protect)
}

/// `MmSetPermanentCacheAttribute`: set a permanent caching attribute on a
/// physical range (`scmbus.sys`). NK manages cache attributes through page
/// table mappings; `_physical_address` and `_cache_type` are ignored for valid
/// non-zero ranges.
pub extern "C" fn MmSetPermanentCacheAttribute(
    _physical_address: i64,
    number_of_bytes: usize,
    _cache_type: u32,
) -> nk_ntabi::status::NTSTATUS {
    if number_of_bytes == 0 {
        return nk_ntabi::status::STATUS_INVALID_PARAMETER;
    }
    nk_ntabi::status::STATUS_SUCCESS
}

/// [`MmUnmapIoSpace`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmunmapiospace):
/// remove a mapping `MmMapIoSpaceEx` made, named by the address and
/// length it was made with.
///
/// # Safety
/// `base_address` must have come from `MmMapIoSpace`/`MmMapIoSpaceEx` for
/// `number_of_bytes` and must not be dereferenced afterwards.
pub unsafe extern "C" fn MmUnmapIoSpace(base_address: *mut c_void, number_of_bytes: usize) {
    // SAFETY: per caller contract.
    unsafe { unmap_physical(base_address.cast(), number_of_bytes) };
}

/// [`MmGetPhysicalAddress`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmgetphysicaladdress):
/// the physical address `base_address` is mapped to; zero if it is not
/// mapped. Callable at any IRQL: it takes no lock.
pub extern "C" fn MmGetPhysicalAddress(base_address: *mut c_void) -> i64 {
    map::physical(base_address as u64).unwrap_or(0) as i64
}

/// [`MmGetVirtualForPhysical`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmgetvirtualforphysical):
/// a system address mapped to `physical_address`.
///
/// NK answers with the address in its map of all RAM. For memory from
/// the pool or the contiguous-memory routines that is the address the
/// memory was handed out at. An address that is not RAM has no such
/// mapping: asking for one stops the system.
pub extern "C" fn MmGetVirtualForPhysical(physical_address: i64) -> *mut c_void {
    let pa = physical_address as u64;
    if !super::is_ram(pa, 1) {
        crate::kd::bugcheck(format_args!(
            "MmGetVirtualForPhysical: {pa:#x} is not memory"
        ));
    }
    super::phys_to_virt(pa).cast()
}
