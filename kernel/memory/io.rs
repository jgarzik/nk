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

use super::{PAGE_SIZE, Pa, PageCount, map, phys_to_virt};
use crate::arch;
use crate::kcore::{Rank, SpinLock};
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_memory::protect::{self, Protection};
use nk_memory::pt::{Cache, CacheOverrides, Prot};

const MAX_IO_RANGES: usize = 256;

#[derive(Clone, Copy)]
struct IoRangeEntry {
    va: u64,
    pa_start: Pa,
    pa_end: Pa,
    /// Non-`Cached` direct-map override held for a RAM mapping (`None` for
    /// non-RAM MMIO or write-back RAM mappings).
    ram_override: Option<Cache>,
}

impl IoRangeEntry {
    const EMPTY: Self = Self {
        va: 0,
        pa_start: Pa::ZERO,
        pa_end: Pa::ZERO,
        ram_override: None,
    };
}

/// Table of active physical I/O space mappings plus refcounted direct-map
/// cache-attribute overrides for non-WB RAM mappings.
/// Keeps up to `MAX_IO_RANGES` entries inline to avoid pool traffic in the
/// common case, spilling into `overflow` when more than 256 mappings are live
/// simultaneously.
struct IoRangeTable {
    entries: [IoRangeEntry; MAX_IO_RANGES],
    len: usize,
    overflow: Vec<IoRangeEntry>,
    cache_overrides: CacheOverrides,
}

impl IoRangeTable {
    const fn new() -> Self {
        Self {
            entries: [IoRangeEntry::EMPTY; MAX_IO_RANGES],
            len: 0,
            overflow: Vec::new(),
            cache_overrides: CacheOverrides::new(),
        }
    }

    fn insert(&mut self, entry: IoRangeEntry) -> bool {
        if self.len < MAX_IO_RANGES {
            self.entries[self.len] = entry;
            self.len += 1;
            return true;
        }
        if self.overflow.try_reserve(1).is_err() {
            return false;
        }
        self.overflow.push(entry);
        true
    }

    /// Remove `va`, returning the removed entry (if found) and any emptied
    /// overflow buffer to drop outside `IO_RANGES`.
    fn remove_va(&mut self, va: u64) -> (Option<IoRangeEntry>, Option<Vec<IoRangeEntry>>) {
        let removed = if let Some(pos) = self.entries[..self.len].iter().position(|e| e.va == va) {
            let entry = self.entries[pos];
            if let Some(moved) = self.overflow.pop() {
                self.entries[pos] = moved;
            } else {
                self.len -= 1;
                self.entries[pos] = self.entries[self.len];
                self.entries[self.len] = IoRangeEntry::EMPTY;
            }
            Some(entry)
        } else if let Some(pos) = self.overflow.iter().position(|e| e.va == va) {
            Some(self.overflow.swap_remove(pos))
        } else {
            None
        };
        let freed = (self.overflow.is_empty() && self.overflow.capacity() > 0)
            .then(|| core::mem::take(&mut self.overflow));
        (removed, freed)
    }

    fn contains_range(&self, start: Pa, end: Pa) -> bool {
        self.entries[..self.len]
            .iter()
            .chain(self.overflow.iter())
            .any(|e| start < e.pa_end && e.pa_start < end)
    }
}

static IO_RANGES: SpinLock<IoRangeTable> = SpinLock::new(Rank::IoRanges, IoRangeTable::new());

/// Record a permanent device MMIO mapping (`map_device_for_good`) so
/// `MmIsIoSpaceActive` recognizes it.
pub(super) fn record_permanent_io(pa_start: Pa, pa_end: Pa) {
    let _ = IO_RANGES.lock().insert(IoRangeEntry {
        va: 0,
        pa_start,
        pa_end,
        ram_override: None,
    });
}

/// True if physical range `[start, end)` overlaps an active system I/O space
/// mapping (`MmMapIoSpace*`, `map_device_for_good`, or the boot framebuffer).
pub(crate) fn is_io_space_active(start: Pa, end: Pa) -> bool {
    if start >= end {
        return false;
    }
    if crate::executive::bootgfx::overlaps_framebuffer(start.raw(), end.raw() - start.raw()) {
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
    (bytes != 0).then_some((first, crate::rt::usize_from_u64(pages)))
}

/// Map `bytes` bytes of physical memory at `pa` into system space as
/// `protection` asks, and return the address of the first byte.
///
/// When mapping RAM with a non-write-back cache attribute (`Uncached` or
/// `WriteCombine`), the direct-map entries covering those frames are split to
/// 4 KiB on demand, updated to the same cache attribute (refcounted under
/// `IO_RANGES`), TLB-shot-down across all CPUs, and cache-flushed so no
/// conflicting write-back alias exists. Conflicting concurrent `Uncached` vs
/// `WriteCombine` overrides on the same RAM frame are refused (`None`).
pub(crate) fn map_physical(pa: Pa, bytes: usize, protection: Protection) -> Option<*mut u8> {
    if !protection.access {
        return None;
    }
    let (first_raw, pages) = span(pa.raw(), bytes)?;
    let first = Pa::new(first_raw);
    let page_count = PageCount::from_usize(pages);
    let byte_len = page_count.bytes();
    let ram = super::is_ram(first, byte_len);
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
    let mut mapping = map::KernelMapping::reserve(pages)?;
    let va = mapping.va();
    let ram_override = (ram && cache != Cache::Cached).then_some(cache);
    let first_pfn = first.pfn();
    let direct_va = if ram_override.is_some() {
        phys_to_virt(first) as u64
    } else {
        0
    };

    let (ok, freed_overrides) = {
        let mut table = IO_RANGES.lock();
        let acquired = if let Some(override_cache) = ram_override {
            let mut rolled_back = false;
            match table.cache_overrides.try_acquire(
                first_pfn,
                page_count,
                override_cache,
                |pfn| map::set_direct_cache_pfn(pfn, override_cache).map(|_| ()),
                |pfn| {
                    map::set_direct_cache_pfn(pfn, Cache::Cached).ok();
                    rolled_back = true;
                },
            ) {
                Ok(any_activated) => {
                    if any_activated {
                        arch::flush_tlb_range(direct_va, pages);
                        arch::invalidate_cache_range(
                            crate::rt::usize_from_u64(direct_va),
                            pages * PAGE_SIZE,
                        );
                    }
                    true
                }
                Err(_) => {
                    if rolled_back {
                        arch::flush_tlb_range(direct_va, pages);
                    }
                    false
                }
            }
        } else {
            true
        };
        if !acquired {
            (false, table.cache_overrides.take_empty())
        } else if mapping.map_all(first, prot).is_ok()
            && table.insert(IoRangeEntry {
                va,
                pa_start: first,
                pa_end: first.saturating_add(byte_len),
                ram_override,
            })
        {
            (true, None)
        } else {
            if ram_override.is_some() {
                let mut any_restored = false;
                table.cache_overrides.release(first_pfn, page_count, |pfn| {
                    map::set_direct_cache_pfn(pfn, Cache::Cached).ok();
                    any_restored = true;
                });
                if any_restored {
                    arch::flush_tlb_range(direct_va, pages);
                }
            }
            (false, table.cache_overrides.take_empty())
        }
    };
    drop(freed_overrides);
    if !ok {
        // `mapping` drops here, unmapping any mapped pages and freeing `va`.
        return None;
    }
    let base = mapping.into_raw();
    Some((base + (pa.raw() - first.raw())) as *mut u8)
}

/// Undo [`map_physical`] for the `bytes` bytes mapped at `va`. Pages a
/// mapping does not hold stop the system before anything is unmapped
/// (`map::check_held`), as Windows stops.
///
/// # Safety
/// `va` must have been returned by [`map_physical`] for `bytes` bytes, and no
/// live pointers or references may access `[va, va + bytes)` after this call.
pub(crate) unsafe fn unmap_physical(va: *mut u8, bytes: usize) {
    let Some((first, pages)) = span(va as u64, bytes) else {
        return;
    };
    map::check_held(first, pages);
    // Unmap the dynamic alias and shoot down its TLB before restoring WB on the
    // direct map so no CPU can access the frame through conflicting types.
    // SAFETY: the pages are a mapping's, which the caller gives up.
    unsafe { map::unmap(first, pages) };
    let (freed_overflow, freed_overrides) = {
        let mut table = IO_RANGES.lock();
        let (removed, freed_overflow) = table.remove_va(first);
        let freed_overrides = if let Some(entry) = removed
            && entry.ram_override.is_some()
        {
            let first_pfn = entry.pa_start.pfn();
            let entry_pages =
                PageCount::from_bytes_floor(entry.pa_end.raw() - entry.pa_start.raw());
            let mut any_restored = false;
            table
                .cache_overrides
                .release(first_pfn, entry_pages, |pfn| {
                    map::set_direct_cache_pfn(pfn, Cache::Cached).ok();
                    any_restored = true;
                });
            if any_restored {
                arch::flush_tlb_range(phys_to_virt(entry.pa_start) as u64, entry_pages.as_usize());
            }
            table.cache_overrides.take_empty()
        } else {
            None
        };
        (freed_overflow, freed_overrides)
    };
    drop(freed_overflow);
    drop(freed_overrides);
    // SAFETY: the pages were unmapped above and the caller gave them up.
    drop(unsafe { map::KernelMapping::from_raw(first, pages, true) });
}

/// Bounded, lifetime-scoped capability for volatile MMIO register accesses
/// over a mapped device register block `[base, base + len)`.
///
/// Storing `base` as `usize` keeps `Mmio<'a>` automatically `Send + Sync`
/// without `unsafe impl`: registers are shared hardware reached solely through
/// raw volatile loads and stores, never through Rust `&`/`&mut` references.
/// The lifetime `'a` binds copies borrowed from an [`IoMapping`] to that
/// mapping's lifetime so use-after-unmap cannot compile; permanent direct-map
/// and boot-mapped device windows use `Mmio<'static>`.
///
/// # Invariants
/// - `base != 0`, `len > 0`, and `base.checked_add(len).is_some()`.
/// - `[base, base + len)` remains mapped as device/MMIO memory for the entire
///   lifetime `'a`, and aligned volatile accesses within `[0, len)` do not
///   violate Rust memory safety.
#[derive(Clone, Copy)]
pub(crate) struct Mmio<'a> {
    base: usize,
    len: usize,
    _lifetime: core::marker::PhantomData<&'a ()>,
}

impl<'a> Mmio<'a> {
    /// Mint an [`Mmio`] capability over `[base, base + len)` valid for `'a`.
    ///
    /// Returns `None` if `base` is null, `len == 0`, or `base + len` overflows.
    ///
    /// # Safety
    /// `[base, base + len)` must remain mapped as device/MMIO memory for the
    /// entire lifetime `'a`, and volatile accesses within `[0, len)` must not
    /// alias Rust memory or cause memory corruption.
    pub(crate) unsafe fn new(base: *mut u8, len: usize) -> Option<Self> {
        if base.is_null() || len == 0 {
            return None;
        }
        let addr = base.addr();
        addr.checked_add(len)?;
        Some(Self {
            base: addr,
            len,
            _lifetime: core::marker::PhantomData,
        })
    }

    /// Virtual base address of this register block.
    #[inline]
    pub(crate) const fn base_addr(self) -> usize {
        self.base
    }

    /// Length in bytes of this register block.
    #[inline]
    pub(crate) const fn len(self) -> usize {
        self.len
    }

    /// Narrow this capability to the sub-block `[offset, offset + len)`.
    #[inline]
    pub(crate) fn subrange(self, offset: usize, len: usize) -> Option<Self> {
        if len == 0 || offset.checked_add(len).is_none_or(|end| end > self.len) {
            return None;
        }
        Some(Self {
            base: self.base + offset,
            len,
            _lifetime: core::marker::PhantomData,
        })
    }

    #[inline]
    fn checked_ptr<T>(self, offset: usize) -> *mut T {
        let size = size_of::<T>();
        let end = offset.checked_add(size).expect("mmio: offset overflow");
        assert!(
            end <= self.len,
            "mmio: offset {offset:#x}+{size} out of bounds (len {:#x})",
            self.len
        );
        let addr = self.base + offset;
        assert!(
            addr.is_multiple_of(align_of::<T>()),
            "mmio: unaligned access at {addr:#x} (align {})",
            align_of::<T>()
        );
        addr as *mut T
    }

    #[inline]
    fn read<T: Copy>(self, offset: usize) -> T {
        let ptr = self.checked_ptr::<T>(offset).cast_const();
        // SAFETY: per `Mmio` invariants and bounds/alignment checks above.
        unsafe { ptr.read_volatile() }
    }

    #[inline]
    fn write<T: Copy>(self, offset: usize, value: T) {
        let ptr = self.checked_ptr::<T>(offset);
        // SAFETY: per `Mmio` invariants and bounds/alignment checks above.
        unsafe { ptr.write_volatile(value) }
    }

    #[inline]
    pub(crate) fn read8(self, offset: usize) -> u8 {
        self.read::<u8>(offset)
    }

    #[inline]
    pub(crate) fn write8(self, offset: usize, value: u8) {
        self.write::<u8>(offset, value)
    }

    #[inline]
    pub(crate) fn read16(self, offset: usize) -> u16 {
        self.read::<u16>(offset)
    }

    #[inline]
    pub(crate) fn write16(self, offset: usize, value: u16) {
        self.write::<u16>(offset, value)
    }

    #[inline]
    pub(crate) fn read32(self, offset: usize) -> u32 {
        self.read::<u32>(offset)
    }

    #[inline]
    pub(crate) fn write32(self, offset: usize, value: u32) {
        self.write::<u32>(offset, value)
    }

    #[inline]
    #[allow(dead_code)] // Used by x86-64 HPET MMIO.
    pub(crate) fn read64(self, offset: usize) -> u64 {
        self.read::<u64>(offset)
    }

    #[inline]
    pub(crate) fn write64(self, offset: usize, value: u64) {
        self.write::<u64>(offset, value)
    }

    /// Narrow this dynamic capability into a compile-time-bounded
    /// [`MmioRegion<SIZE>`] if `SIZE > 0`, `SIZE <= self.len`, and `base` is
    /// 8-byte aligned.
    #[inline]
    #[allow(dead_code)]
    pub(crate) const fn into_region<const SIZE: usize>(self) -> Option<MmioRegion<'a, SIZE>> {
        if SIZE == 0 || SIZE > self.len || !self.base.is_multiple_of(8) {
            return None;
        }
        Some(MmioRegion {
            base: self.base,
            _lifetime: core::marker::PhantomData,
        })
    }
}

/// Fixed-size, compile-time-bounded capability for volatile MMIO or shared-page
/// register accesses over `[base, base + SIZE)` valid for lifetime `'a`.
///
/// Modeled on Linux's `kernel::io::Mmio<const SIZE: usize>`: `read_u*<OFFSET>`
/// and `write_u*<OFFSET>` assert bounds and alignment at compile time via
/// `const { assert!(...) }`, emitting zero runtime bounds checks on hot paths.
///
/// # Invariants
/// - `base != 0`, `SIZE > 0`, `base.is_multiple_of(8)`, and
///   `base.checked_add(SIZE).is_some()`.
/// - `[base, base + SIZE)` remains mapped for the entire lifetime `'a`, and
///   aligned volatile accesses within `[0, SIZE)` do not violate Rust memory
///   safety.
#[derive(Clone, Copy)]
pub(crate) struct MmioRegion<'a, const SIZE: usize> {
    base: usize,
    _lifetime: core::marker::PhantomData<&'a ()>,
}

impl<'a, const SIZE: usize> MmioRegion<'a, SIZE> {
    /// Mint an [`MmioRegion<SIZE>`] capability over `[base, base + SIZE)` valid
    /// for `'a`.
    ///
    /// Returns `None` if `SIZE == 0`, `base` is null, `base` is not 8-byte
    /// aligned, or `base + SIZE` overflows.
    ///
    /// # Safety
    /// `[base, base + SIZE)` must remain mapped for the entire lifetime `'a`,
    /// and aligned volatile accesses within `[0, SIZE)` must not alias Rust
    /// memory or cause memory corruption.
    pub(crate) unsafe fn new(base: *mut u8) -> Option<Self> {
        if SIZE == 0 || base.is_null() {
            return None;
        }
        let addr = base.addr();
        if !addr.is_multiple_of(8) || addr.checked_add(SIZE).is_none() {
            return None;
        }
        Some(Self {
            base: addr,
            _lifetime: core::marker::PhantomData,
        })
    }

    /// Widen this fixed-size region to a dynamically checked [`Mmio<'a>`].
    #[inline(always)]
    pub(crate) const fn as_mmio(self) -> Mmio<'a> {
        Mmio {
            base: self.base,
            len: SIZE,
            _lifetime: core::marker::PhantomData,
        }
    }

    #[inline(always)]
    fn read_const<const OFFSET: usize, T: Copy>(self) -> T {
        const {
            assert!(
                size_of::<T>() <= SIZE && OFFSET <= SIZE - size_of::<T>(),
                "mmio_region: compile-time offset out of bounds",
            );
            assert!(
                align_of::<T>() <= 8 && OFFSET.is_multiple_of(align_of::<T>()),
                "mmio_region: compile-time offset misaligned",
            );
        }
        let ptr = (self.base + OFFSET) as *const T;
        // SAFETY: per `MmioRegion` invariants (`base` 8-byte aligned, `[base, base + SIZE)`
        // mapped for `'a`) and compile-time bounds/alignment assertions above.
        unsafe { ptr.read_volatile() }
    }

    #[inline(always)]
    fn write_const<const OFFSET: usize, T: Copy>(self, value: T) {
        const {
            assert!(
                size_of::<T>() <= SIZE && OFFSET <= SIZE - size_of::<T>(),
                "mmio_region: compile-time offset out of bounds",
            );
            assert!(
                align_of::<T>() <= 8 && OFFSET.is_multiple_of(align_of::<T>()),
                "mmio_region: compile-time offset misaligned",
            );
        }
        let ptr = (self.base + OFFSET) as *mut T;
        // SAFETY: per `MmioRegion` invariants (`base` 8-byte aligned, `[base, base + SIZE)`
        // mapped for `'a`) and compile-time bounds/alignment assertions above.
        unsafe { ptr.write_volatile(value) }
    }

    #[inline(always)]
    #[allow(dead_code)]
    pub(crate) fn read_u8<const OFFSET: usize>(self) -> u8 {
        self.read_const::<OFFSET, u8>()
    }

    #[inline(always)]
    pub(crate) fn write_u8<const OFFSET: usize>(self, value: u8) {
        self.write_const::<OFFSET, u8>(value)
    }

    #[inline(always)]
    #[allow(dead_code)]
    pub(crate) fn read_u16<const OFFSET: usize>(self) -> u16 {
        self.read_const::<OFFSET, u16>()
    }

    #[inline(always)]
    pub(crate) fn write_u16<const OFFSET: usize>(self, value: u16) {
        self.write_const::<OFFSET, u16>(value)
    }

    #[inline(always)]
    #[allow(dead_code)]
    pub(crate) fn read_u32<const OFFSET: usize>(self) -> u32 {
        self.read_const::<OFFSET, u32>()
    }

    #[inline(always)]
    pub(crate) fn write_u32<const OFFSET: usize>(self, value: u32) {
        self.write_const::<OFFSET, u32>(value)
    }

    #[inline(always)]
    pub(crate) fn read_u64<const OFFSET: usize>(self) -> u64 {
        self.read_const::<OFFSET, u64>()
    }

    #[inline(always)]
    pub(crate) fn write_u64<const OFFSET: usize>(self, value: u64) {
        self.write_const::<OFFSET, u64>(value)
    }

    /// Write a `Copy` ABI record at compile-time-verified `OFFSET`.
    #[inline]
    #[allow(dead_code)]
    pub(crate) fn write_val<const OFFSET: usize, T: Copy>(self, value: T) {
        self.write_const::<OFFSET, T>(value)
    }

    /// Dynamic-offset bounds-checked 8-bit read (for register arrays).
    #[inline]
    pub(crate) fn read8(self, offset: usize) -> u8 {
        self.as_mmio().read8(offset)
    }

    /// Dynamic-offset bounds-checked 8-bit write (for register arrays).
    #[inline]
    pub(crate) fn write8(self, offset: usize, value: u8) {
        self.as_mmio().write8(offset, value)
    }

    /// Dynamic-offset bounds-checked 16-bit write (for UTF-16 buffers / arrays).
    #[inline]
    pub(crate) fn write16(self, offset: usize, value: u16) {
        self.as_mmio().write16(offset, value)
    }
}

/// Owned device-memory mapping created via [`map_physical`] and unmapped
/// automatically on [`Drop`].
///
/// # Invariants
/// - `[base, base + len)` covers the live dynamic mapping returned by
///   `map_physical`, exclusively owned by this `IoMapping` until `Drop`.
#[must_use = "dropping IoMapping immediately unmaps the device range"]
pub(crate) struct IoMapping {
    base: usize,
    len: usize,
}

impl IoMapping {
    /// Map `bytes` bytes of non-RAM device MMIO at physical address `pa` into
    /// system space and return an RAII mapping owning it.
    ///
    /// Refuses RAM ranges (`super::is_ram`) so callers cannot obtain a device
    /// MMIO capability over kernel/user RAM.
    ///
    /// # Safety
    /// `[pa, pa + bytes)` must describe a valid hardware device register or
    /// framebuffer range whose volatile accesses do not violate memory safety.
    pub(crate) unsafe fn map_device(pa: Pa, bytes: usize, protection: Protection) -> Option<Self> {
        let (first, pages) = span(pa.raw(), bytes)?;
        if super::is_ram(Pa::new(first), (pages * PAGE_SIZE) as u64) {
            return None;
        }
        let va = map_physical(pa, bytes, protection)?;
        if va.is_null() || bytes == 0 || va.addr().checked_add(bytes).is_none() {
            // SAFETY: `va` was just returned by `map_physical` for `bytes`.
            unsafe { unmap_physical(va, bytes) };
            return None;
        }
        Some(Self {
            base: va.addr(),
            len: bytes,
        })
    }

    /// Borrow an [`Mmio`] capability bound to `&self`'s lifetime so no copy
    /// can outlive this mapping.
    #[inline]
    pub(crate) const fn mmio(&self) -> Mmio<'_> {
        Mmio {
            base: self.base,
            len: self.len,
            _lifetime: core::marker::PhantomData,
        }
    }

    /// Borrow a compile-time-bounded [`MmioRegion<SIZE>`] if `SIZE > 0`,
    /// `SIZE <= self.len`, and `self.base` is 8-byte aligned.
    #[inline]
    #[allow(dead_code)]
    pub(crate) const fn mmio_region<const SIZE: usize>(&self) -> Option<MmioRegion<'_, SIZE>> {
        self.mmio().into_region::<SIZE>()
    }
}

impl Drop for IoMapping {
    fn drop(&mut self) {
        // SAFETY: `[self.base, self.base + self.len)` came from `map_physical`
        // and is exclusively owned by this `IoMapping`.
        unsafe { unmap_physical(self.base as *mut u8, self.len) };
    }
}

fn map_io_space(physical_address: i64, number_of_bytes: usize, protect: u32) -> *mut c_void {
    protect::protection(protect)
        .and_then(|p| {
            map_physical(
                Pa::new(physical_address.cast_unsigned()),
                number_of_bytes,
                p,
            )
        })
        .map_or(core::ptr::null_mut(), |va| va.cast())
}

/// [`MmMapIoSpaceEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmmapiospaceex):
/// map a range of physical addresses into system space with the given
/// page protection. Null if the protection is not one a system mapping
/// can have, the range is empty, or there is no memory for the mapping.
pub(crate) extern "C" fn MmMapIoSpaceEx(
    physical_address: i64,
    number_of_bytes: usize,
    protect: u32,
) -> *mut c_void {
    map_io_space(physical_address, number_of_bytes, protect)
}

/// [`MmMapIoSpace`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmmapiospace):
/// map a physical range into system space with `MEMORY_CACHING_TYPE`
/// (`0` = NonCached, `1` = Cached, `2` = WriteCombined).
pub(crate) extern "C" fn MmMapIoSpace(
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
    map_io_space(physical_address, number_of_bytes, protect)
}

/// `MmSetPermanentCacheAttribute`: set a permanent caching attribute on a
/// physical range (`scmbus.sys`). NK manages cache attributes through page
/// table mappings; `_physical_address` and `_cache_type` are ignored for valid
/// non-zero ranges.
pub(crate) extern "C" fn MmSetPermanentCacheAttribute(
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
pub(crate) unsafe extern "C" fn MmUnmapIoSpace(base_address: *mut c_void, number_of_bytes: usize) {
    // SAFETY: per caller contract.
    unsafe { unmap_physical(base_address.cast(), number_of_bytes) };
}

/// [`MmGetPhysicalAddress`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmgetphysicaladdress):
/// the physical address `base_address` is mapped to; zero if it is not
/// mapped. Callable at any IRQL: it takes no lock.
pub(crate) extern "C" fn MmGetPhysicalAddress(base_address: *mut c_void) -> i64 {
    map::physical(base_address as u64).map_or(0, Pa::raw) as i64
}

/// [`MmGetVirtualForPhysical`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmgetvirtualforphysical):
/// a system address mapped to `physical_address`.
///
/// NK answers with the address in its map of all RAM. For memory from
/// the pool or the contiguous-memory routines that is the address the
/// memory was handed out at. An address that is not RAM has no such
/// mapping: asking for one stops the system.
pub(crate) extern "C" fn MmGetVirtualForPhysical(physical_address: i64) -> *mut c_void {
    let pa = Pa::new(physical_address.cast_unsigned());
    if !super::is_ram(pa, 1) {
        crate::debug::bugcheck(format_args!(
            "MmGetVirtualForPhysical: {pa:#x} is not memory"
        ));
    }
    super::phys_to_virt(pa).cast()
}
