//! Kernel virtual mappings above the image: driver images and mapped
//! buffers live here, with real per-page protections.
//!
//! Address space is handed out by `crate::lib::memory::space`, which reuses
//! freed ranges by exact size. That is enough for a driver loaded and unloaded
//! repeatedly to land on the same addresses, so the cycle allocates no new page
//! tables and leak checks can compare frame counts. Intermediate page tables
//! are never freed.

use super::{PAGE_SIZE, Pa, Pfn, alloc_frames, phys_to_virt};
use crate::arch;
use crate::kcore::{Rank, SpinLock};
use crate::lib::memory::pt::{self, MapError, Prot, TableMem};
use crate::lib::memory::space::{self, Space};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

#[cfg(feature = "selftest")]
/// Frames this module holds as page tables.
pub(crate) fn table_frames() -> u64 {
    crate::testhooks::table_frames()
}

/// The region for dynamic kernel mappings.
const REGION_BASE: u64 = 0xFFFF_F880_0000_0000;
const REGION_END: u64 = 0xFFFF_F900_0000_0000;

/// True if `va` falls within the dynamic kernel mapping region.
#[inline]
pub(crate) fn is_dynamic_va(va: u64) -> bool {
    (REGION_BASE..REGION_END).contains(&va)
}

/// Serialises page-table edits; holds the address-space allocator.
static NEXT_VA: SpinLock<Space> =
    SpinLock::new(Rank::AddressSpace, Space::new(REGION_BASE, REGION_END));

/// Page tables, edited through the direct map.
pub(crate) struct Tables;

impl TableMem for Tables {
    fn alloc_table(&mut self) -> Option<Pa> {
        let frame = alloc_frames(1)?;
        // Ensure zeroing stores to `frame` are visible to hardware page-table
        // walkers before the caller publishes a parent descriptor.
        arch::page_table_publish_barrier();
        crate::testhooks::note_table_frame();
        Some(frame)
    }

    fn read(&self, table: Pa, index: usize) -> u64 {
        // SAFETY: `table` is a live page-table frame in the direct map and `index < 512`.
        unsafe { AtomicU64::from_ptr(phys_to_virt(table).cast::<u64>().wrapping_add(index)) }
            .load(Ordering::Acquire)
    }

    fn write(&mut self, table: Pa, index: usize, entry: u64) {
        // SAFETY: `table` is a live page-table frame in the direct map and `index < 512`.
        unsafe { AtomicU64::from_ptr(phys_to_virt(table).cast::<u64>().wrapping_add(index)) }
            .store(entry, Ordering::Release);
    }
}

/// The ranges `alloc_va` handed out and that are not given back yet,
/// sorted by address: what may be unmapped and given back. A mapping
/// made for good (`map_device_for_good`) is not among them. Room for
/// [`ROOM`] ranges is taken once, at boot ([`init`]), so that the
/// record does not grow while drivers and tests come and go.
static LIVE: SpinLock<Vec<(u64, usize)>> = SpinLock::new(Rank::Mappings, Vec::new());

/// Ranges reserved by `MmAllocateMappingAddress`: `(va, pages, pool_tag)`.
/// Never held at the same time as [`LIVE`].
static RESERVED: SpinLock<Vec<(u64, usize, u32)>> =
    SpinLock::new(Rank::MappingsReserved, Vec::new());

/// Reserve `pages` pages of kernel VA for `MmMapLockedPagesWithReservedMapping`.
pub(crate) fn alloc_reserved(pages: usize, tag: u32) -> Option<u64> {
    let mapping = KernelMapping::reserve(pages)?;
    let va = mapping.va();
    let recorded = {
        let mut reserved = RESERVED.lock();
        let ok = reserved.try_reserve(1).is_ok();
        if ok {
            reserved.push((va, pages, tag));
        }
        ok
    };
    if !recorded {
        return None;
    }
    Some(mapping.into_raw())
}

/// Number of pages reserved at `va` with `tag`, or `None`.
pub(crate) fn reserved_pages(va: u64, tag: u32) -> Option<usize> {
    RESERVED
        .lock()
        .iter()
        .find(|&&(start, _, t)| start == va && t == tag)
        .map(|&(_, pages, _)| pages)
}

/// True if `va` is the base of a range reserved via [`alloc_reserved`].
pub(crate) fn is_reserved(va: u64) -> bool {
    RESERVED.lock().iter().any(|&(start, _, _)| start == va)
}

/// Release a range reserved by [`alloc_reserved`], unmapping any remaining pages.
///
/// # Safety
/// No code or driver holds pointers into the reserved range.
pub(crate) unsafe fn free_reserved(va: u64, tag: u32) {
    let found = {
        let mut reserved = RESERVED.lock();
        let pos = reserved
            .iter()
            .position(|&(start, _, t)| start == va && t == tag);
        let entry = pos.map(|i| reserved.swap_remove(i));
        if reserved.is_empty() {
            reserved.shrink_to_fit();
        }
        entry
    };
    let Some((_, pages, _)) = found else {
        crate::debug::bugcheck(format_args!(
            "MmFreeMappingAddress: {va:#x} (tag {tag:#x}) is not a reserved mapping address"
        ));
    };
    // SAFETY: caller guarantees no code or driver holds pointers into `[va, va + pages)`,
    // and the range was removed from `RESERVED` above.
    drop(unsafe { KernelMapping::from_raw(va, pages, true) });
}

/// The ranges [`LIVE`] has room for from the start.
const ROOM: usize = 512;

/// Give the record of handed-out ranges its room, once, at boot before
/// any test measures the pool: it then grows only when more than
/// [`ROOM`] ranges are live at once.
pub(crate) fn init() -> Result<(), &'static str> {
    LIVE.lock()
        .try_reserve_exact(ROOM)
        .map_err(|_| "no memory for the record of mapped kernel address space")?;
    let mut free_buf = Vec::new();
    free_buf
        .try_reserve_exact(ROOM)
        .map_err(|_| "no memory for the kernel address-space free list")?;
    NEXT_VA.lock().install_free_buf(free_buf);
    Ok(())
}

/// Reserve `pages` pages of kernel address space. A gap page follows each
/// reservation, so running off the end of one mapping faults.
pub(in crate::memory) fn alloc_va(pages: usize) -> Option<u64> {
    alloc_va_aligned(pages, PAGE_SIZE as u64)
}

/// Uniquely owned kernel virtual-address mapping (either a dynamic kernel VA
/// reservation or a fixed-VA boot/test mapping) and any pages mapped inside it.
///
/// Automatically unmaps all mapped pages (with TLB shootdown) and — for dynamic
/// reservations — returns the VA range to `free_va` on [`Drop`] unless
/// ownership is explicitly transferred via [`Self::into_raw`] or
/// [`Self::unmap_keep_va`].
///
/// # Invariants
/// - `va` is page-aligned and covers `pages` pages.
/// - `mapped_pages <= pages`.
/// - When `dynamic_va` is `true`, `va..va + pages * PAGE_SIZE` is a uniquely
///   owned live dynamic reservation from `alloc_va` that has not yet been freed.
/// - When `dynamic_va` is `false`, `va..va + pages * PAGE_SIZE` is a fixed-VA
///   range whose page-table entries belong exclusively to this guard.
#[must_use = "dropping a KernelMapping immediately unmaps and frees its VA range"]
pub(crate) struct KernelMapping {
    va: u64,
    pages: usize,
    mapped_pages: usize,
    dynamic_va: bool,
}

impl KernelMapping {
    /// Reserve `pages` unmapped pages of dynamic kernel virtual address space.
    pub(crate) fn reserve(pages: usize) -> Option<Self> {
        let va = alloc_va(pages)?;
        Some(Self {
            va,
            pages,
            mapped_pages: 0,
            dynamic_va: true,
        })
    }

    /// Reserve `pages` pages and map them contiguously to `pa..pa + pages * PAGE_SIZE`
    /// with protection `prot`. Automatically frees the VA reservation on mapping failure.
    pub(crate) fn map_contiguous(pa: Pa, pages: usize, prot: Prot) -> Option<Self> {
        let mut mapping = Self::reserve(pages)?;
        mapping.map_all(pa, prot).ok()?;
        Some(mapping)
    }

    /// Map `pages` contiguous pages at fixed virtual address `va` to `pa` with
    /// protection `prot`. On failure, only pages installed by this call are
    /// rolled back (pre-existing PTEs at `va` are never unmapped). On [`Drop`],
    /// the pages are unmapped without freeing `va` from the dynamic VA allocator.
    pub(crate) fn map_fixed_at(
        va: u64,
        pa: Pa,
        pages: usize,
        prot: Prot,
    ) -> Result<Self, MapError> {
        if !va.is_multiple_of(PAGE_SIZE as u64) || !pa.raw().is_multiple_of(PAGE_SIZE as u64) {
            return Err(MapError::Unaligned);
        }
        let mut guard = Self {
            va,
            pages,
            mapped_pages: 0,
            dynamic_va: false,
        };
        for i in 0..pages {
            let page_pa = pa
                .checked_add((i as u64).saturating_mul(PAGE_SIZE as u64))
                .ok_or(MapError::Unaligned)?;
            guard.map_page(i, page_pa, prot)?;
        }
        Ok(guard)
    }

    /// Reconstruct an owning `KernelMapping` for a range previously detached
    /// via [`Self::into_raw`] (`dynamic_va == true`) or for a fixed/subrange
    /// unmap-only tear-down (`dynamic_va == false`, e.g. `MmUnmapReservedMapping`
    /// or discarded `INIT` pages).
    ///
    /// # Safety
    /// - `va..va + pages * PAGE_SIZE` must be page-aligned with no remaining
    ///   live references, executing code, or other owners.
    /// - When `dynamic_va` is `true`, the range must be a uniquely owned live
    ///   dynamic reservation from `alloc_va` that has not yet been freed.
    #[inline]
    pub(crate) unsafe fn from_raw(va: u64, pages: usize, dynamic_va: bool) -> Self {
        Self {
            va,
            pages,
            mapped_pages: pages,
            dynamic_va,
        }
    }

    /// Unmap all mapped pages in this reservation while retaining ownership of
    /// the dynamic VA reservation (e.g. for driver VA quarantine). Dropping the
    /// returned `KernelMapping` later frees the VA range cleanly.
    pub(crate) fn unmap_keep_va(mut self) -> Self {
        if self.mapped_pages > 0 {
            // SAFETY: `self` uniquely owns this mapping and consumes any live view.
            unsafe { unmap(self.va, self.mapped_pages) };
            self.mapped_pages = 0;
        }
        self
    }

    /// Base virtual address of this reservation.
    #[inline]
    pub(crate) const fn va(&self) -> u64 {
        self.va
    }

    /// Map all `self.pages` contiguously to `pa` with protection `prot`.
    ///
    /// Marks all `self.pages` potentially mapped before calling [`map`] so if
    /// `pt::map_range` fails mid-range (e.g. `MapError::NoMemory`), [`Drop`]
    /// still unmaps any partially installed PTEs (`unmap` skips absent entries)
    /// before releasing the VA reservation.
    pub(crate) fn map_all(&mut self, pa: Pa, prot: Prot) -> Result<(), MapError> {
        self.mapped_pages = self.pages;
        map(self.va, pa, self.pages, prot)
    }

    /// Map single page `index` (`index < self.pages`) to physical frame `pa`
    /// with protection `prot`.
    pub(crate) fn map_page(&mut self, index: usize, pa: Pa, prot: Prot) -> Result<(), MapError> {
        assert!(
            index < self.pages,
            "KernelMapping::map_page index {index} out of bounds ({} pages)",
            self.pages
        );
        map(self.va + (index * PAGE_SIZE) as u64, pa, 1, prot)?;
        self.mapped_pages = self.mapped_pages.max(index + 1);
        Ok(())
    }

    /// Disarm the RAII guard and return the base virtual address to a caller
    /// taking explicit ownership (e.g. a C-ABI handle or pool-managed object).
    #[inline]
    pub(crate) fn into_raw(self) -> u64 {
        let this = core::mem::ManuallyDrop::new(self);
        this.va
    }

    /// Reconstruct a uniquely owned dynamic [`KernelMapping`] previously
    /// released with [`Self::into_raw`] so dropping it unmaps and frees its VA.
    ///
    /// # Safety
    /// `(va, pages)` must have come from a `KernelMapping::map_contiguous` /
    /// `into_raw` with all `pages` mapped and no remaining live references.
    #[inline]
    pub(in crate::memory) unsafe fn from_raw_mapped(va: u64, pages: usize) -> Self {
        Self {
            va,
            pages,
            mapped_pages: pages,
            dynamic_va: true,
        }
    }
}

impl Drop for KernelMapping {
    fn drop(&mut self) {
        if self.mapped_pages > 0 {
            // SAFETY: `self` uniquely owns this kernel VA mapping and
            // no live references remain once `self` is dropped.
            unsafe { unmap(self.va, self.mapped_pages) };
        }
        if self.dynamic_va {
            let outcome = {
                let mut live = LIVE.lock();
                match space::holder(&live, self.va, self.pages) {
                    Some(at) => {
                        let range = live[at];
                        let (before, after) = space::remainder(range, self.va, self.pages);
                        if before.is_none() || after.is_none() || live.try_reserve(1).is_ok() {
                            live.remove(at);
                            for piece in [after, before].into_iter().flatten() {
                                live.insert(at, piece);
                            }
                        }
                        Some(range == (self.va, self.pages))
                    }
                    None => None,
                }
            };
            let Some(whole) = outcome else {
                crate::kcore::bugcheck::stop(
                    0xDA,
                    [0x302, crate::rt::usize_from_u64(self.va), self.pages, 0],
                );
            };
            if whole {
                NEXT_VA.lock().give_back_no_alloc(self.va, self.pages);
            }
        }
    }
}

/// As `alloc_va`, at an address that is a multiple of `align` bytes (a
/// power of two, at least a page).
pub(in crate::memory) fn alloc_va_aligned(pages: usize, align: u64) -> Option<u64> {
    let va = NEXT_VA.lock().take_no_alloc(pages, align)?;
    let recorded = {
        let mut live = LIVE.lock();
        let room = live.try_reserve(1).is_ok();
        if room {
            let at = live.partition_point(|&(start, _)| start < va);
            live.insert(at, (va, pages));
        }
        room
    };
    if !recorded {
        NEXT_VA.lock().give_back_no_alloc(va, pages);
        return None;
    }
    Some(va)
}

/// Stop the system if the `pages` pages at `va` are not all held by one
/// range `alloc_va` handed out, as Windows' `MiReleasePtes` stops when
/// system PTEs it is given back were not allocated: `SYSTEM_PTE_MISUSE`
/// with 0x302, the address and the count. (Windows' fourth parameter
/// is a position in its allocation bitmap, which NK does not have.)
pub(crate) fn check_held(va: u64, pages: usize) {
    if space::holder(&LIVE.lock(), va, pages).is_none() {
        crate::kcore::bugcheck::stop(0xDA, [0x302, crate::rt::usize_from_u64(va), pages, 0]);
    }
}

/// Map `pages` pages at `va` to the physical range starting at `pa`.
pub(in crate::memory) fn map(va: u64, pa: Pa, pages: usize, prot: Prot) -> Result<(), MapError> {
    let _guard = NEXT_VA.lock();
    let (root, arch_pt) = (arch::pt_root_of(va), arch::pt_arch());
    pt::map_range(
        &mut Tables,
        &arch_pt,
        root,
        va,
        pa,
        (pages * PAGE_SIZE) as u64,
        0,
        prot,
    )?;
    arch::mapping_sync();
    Ok(())
}

/// Map the device registers in the `bytes` bytes of physical memory at
/// `pa` (both multiples of a page) at a fresh address, for good, and
/// return that address. A stretch that begins and ends on 2 MiB
/// boundaries is mapped in 2 MiB blocks, which [`unmap`] does not take
/// apart: this is for what the kernel keeps for its whole life.
pub(crate) fn map_device_for_good(pa: Pa, bytes: u64) -> Option<u64> {
    const BLOCK: u64 = 2 << 20;
    let large = (pa.raw() | bytes).is_multiple_of(BLOCK);
    let align = if large { BLOCK } else { PAGE_SIZE as u64 };
    let va = {
        let mut space = NEXT_VA.lock();
        let va = space.take(crate::rt::usize_from_u64(bytes / PAGE_SIZE as u64), align)?;
        let (root, arch_pt) = (arch::pt_root_of(va), arch::pt_arch());
        pt::map_range(
            &mut Tables,
            &arch_pt,
            root,
            va,
            pa,
            bytes,
            u8::from(large),
            Prot::DEVICE,
        )
        .ok()?;
        arch::mapping_sync();
        va
    };
    super::io::record_permanent_io(pa, pa.saturating_add(bytes));
    Some(va)
}

/// Remove `pages` mappings starting at `va`. Unmapped pages are skipped.
///
/// # Safety
/// Nothing still uses the pages: no reference into them, and no driver
/// that holds them.
pub(in crate::memory) unsafe fn unmap(va: u64, pages: usize) {
    let _guard = NEXT_VA.lock();
    let (root, arch_pt) = (arch::pt_root_of(va), arch::pt_arch());
    let mut first_unmapped: Option<usize> = None;
    let mut last_unmapped: usize = 0;
    for i in 0..pages {
        let page = va + (i * PAGE_SIZE) as u64;
        if pt::unmap(&mut Tables, &arch_pt, root, page).is_some() {
            if first_unmapped.is_none() {
                first_unmapped = Some(i);
            }
            last_unmapped = i;
        }
    }
    if let Some(first) = first_unmapped {
        arch::flush_tlb_range(va + (first * PAGE_SIZE) as u64, last_unmapped - first + 1);
    }
}

/// Give each of the `pages` pages at `va` the protection `prot`, page
/// `i` mapped to the frame at physical address `frame(i)`; `None` leaves
/// them unmapped. Whatever was mapped there before is replaced, and
/// every processor's translation dropped.
///
/// # Safety
/// `va..va + pages * PAGE_SIZE` must be a valid system mapping owned by the
/// caller, and no live Rust reference may point into it across the remap.
pub(crate) unsafe fn remap(
    va: u64,
    pages: usize,
    frame: impl Fn(usize) -> Pa,
    prot: Option<Prot>,
) -> Result<(), MapError> {
    let _guard = NEXT_VA.lock();
    let (root, arch_pt) = (arch::pt_root_of(va), arch::pt_arch());
    // Pass 1: unmap all previously mapped pages and batch one TLB shootdown
    // (satisfying ARMv8 Break-Before-Make before installing new valid entries).
    let mut first_unmapped: Option<usize> = None;
    let mut last_unmapped: usize = 0;
    for i in 0..pages {
        let page = va + (i * PAGE_SIZE) as u64;
        if pt::unmap(&mut Tables, &arch_pt, root, page).is_some() {
            if first_unmapped.is_none() {
                first_unmapped = Some(i);
            }
            last_unmapped = i;
        }
    }
    if let Some(first) = first_unmapped {
        arch::flush_tlb_range(va + (first * PAGE_SIZE) as u64, last_unmapped - first + 1);
    }
    // Pass 2: install replacement mappings when requested.
    if let Some(prot) = prot {
        for i in 0..pages {
            let page = va + (i * PAGE_SIZE) as u64;
            pt::map(&mut Tables, &arch_pt, root, page, frame(i), 0, prot)?;
        }
        arch::mapping_sync();
    }
    Ok(())
}

/// The physical address of the table of 4 KiB entries that covers
/// `va`, made if it is not there: for a region whose entries the memory
/// manager then writes itself, without this lock (`mm::cache`). Tables
/// are never freed.
pub(crate) fn leaf_table(va: u64) -> Result<Pa, MapError> {
    let _guard = NEXT_VA.lock();
    pt::leaf_table(&mut Tables, &arch::pt_arch(), arch::pt_root_of(va), va)
}

/// The physical address `va` maps to, found without a lock, so at any
/// IRQL: by arithmetic for an address in the map of all RAM, else by
/// reading the page tables as the processor reads them. Tables are
/// never freed, so the walk is over tables whatever is being mapped or
/// unmapped meanwhile; its answer is then the old one or the new.
pub(crate) fn physical(va: u64) -> Option<Pa> {
    let direct = phys_to_virt(Pa::ZERO) as u64;
    if (direct..direct + super::direct_map_bytes()).contains(&va) {
        return Some(Pa::new(va - direct));
    }
    pt::translate(&Tables, &arch::pt_arch(), arch::pt_root_of(va), va)
}

/// The physical address `va` maps to in the kernel address space.
pub(crate) fn translate(va: u64) -> Option<Pa> {
    lookup(va).map(|(pa, _)| pa)
}

/// The physical address `va` maps to in the kernel address space, and
/// whether the mapping may be written.
pub(crate) fn lookup(va: u64) -> Option<(Pa, bool)> {
    lookup_prot(va).map(|(pa, prot)| (pa, prot.write))
}

/// The physical address `va` maps to in the kernel address space together with
/// its decoded leaf [`Prot`] (write, exec, user, and caching attributes).
pub(crate) fn lookup_prot(va: u64) -> Option<(Pa, Prot)> {
    let _guard = NEXT_VA.lock();
    pt::lookup_prot(&Tables, &arch::pt_arch(), arch::pt_root_of(va), va)
}

/// Update the write permission on the direct-map aliases of `pages` contiguous
/// physical frames starting at page-aligned `pa`, splitting any enclosing 1 GiB
/// or 2 MiB direct-map blocks on demand and shooting down TLBs across all CPUs.
///
/// Uses a two-pass update so OOM or an unmapped page never leaves partial
/// permission changes or clobbers pre-existing read-only pages: pass 1 splits
/// only blocks whose write permission differs from `writable` (zero permission
/// changes), and pass 2 flips permissions infallibly with zero allocations.
/// Restoring `writable == true` over previously split pages or unsplit RW
/// blocks is therefore guaranteed allocation-free.
pub(crate) fn set_direct_writable_range(
    pa: Pa,
    pages: usize,
    writable: bool,
) -> Result<(), MapError> {
    if !pa.is_page_aligned() {
        return Err(MapError::Unaligned);
    }
    if pages == 0 {
        return Ok(());
    }
    let bytes = (pages as u64)
        .checked_mul(PAGE_SIZE as u64)
        .ok_or(MapError::Unaligned)?;
    let end_pa = pa.raw().checked_add(bytes).ok_or(MapError::Unaligned)?;
    if end_pa > super::direct_map_bytes() {
        return Err(MapError::Unmapped);
    }
    let base_va = phys_to_virt(pa) as u64;
    let _guard = NEXT_VA.lock();
    let (root, arch_pt) = (arch::pt_root_of(base_va), arch::pt_arch());
    let mut first_changed: Option<usize> = None;
    let mut last_changed: usize = 0;
    let mut note = |i: usize| {
        if first_changed.is_none() {
            first_changed = Some(i);
        }
        last_changed = last_changed.max(i);
    };
    // Pass 1: verify every page is mapped and pre-split any enclosing blocks
    // whose current write permission differs from `writable` without changing
    // any leaf permissions.
    for i in 0..pages {
        let va = base_va + (i * PAGE_SIZE) as u64;
        match pt::prepare_page_writable(
            &mut Tables,
            &arch_pt,
            root,
            va,
            writable,
            arch::page_table_publish_barrier,
        ) {
            Ok(Some(did_split)) => {
                if did_split {
                    note(i);
                }
            }
            Ok(None) => {
                if let Some(first) = first_changed {
                    arch::flush_tlb_range(
                        base_va + (first * PAGE_SIZE) as u64,
                        last_changed - first + 1,
                    );
                }
                return Err(MapError::Unmapped);
            }
            Err(err) => {
                if let Some(first) = first_changed {
                    arch::flush_tlb_range(
                        base_va + (first * PAGE_SIZE) as u64,
                        last_changed - first + 1,
                    );
                }
                return Err(err);
            }
        }
    }
    // Pass 2: flip leaf write permissions (allocation-free because pass 1
    // already split every page whose write permission differs).
    for i in 0..pages {
        let va = base_va + (i * PAGE_SIZE) as u64;
        if let Ok(Some((old, did_split))) = pt::set_page_writable(
            &mut Tables,
            &arch_pt,
            root,
            va,
            writable,
            arch::page_table_publish_barrier,
        ) && (old != writable || did_split)
        {
            note(i);
        }
    }
    if let Some(first) = first_changed {
        arch::flush_tlb_range(
            base_va + (first * PAGE_SIZE) as u64,
            last_changed - first + 1,
        );
    }
    Ok(())
}

/// The memory caching attribute of the direct-map entry covering physical
/// address `pa`, if mapped.
#[cfg(feature = "selftest")]
pub(crate) fn direct_cache(pa: Pa) -> Option<pt::Cache> {
    let va = phys_to_virt(pa.page_floor()) as u64;
    let _guard = NEXT_VA.lock();
    pt::lookup_cache(&Tables, &arch::pt_arch(), arch::pt_root_of(va), va)
}

/// Update the direct-map 4 KiB PTE covering physical frame `pfn` to `cache`,
/// splitting any enclosing 1 GiB or 2 MiB direct-map block on demand.
/// The caller is responsible for SMP TLB shootdown and cache-line flushing.
pub(super) fn set_direct_cache_pfn(pfn: Pfn, cache: pt::Cache) -> Result<bool, MapError> {
    let pa = pfn.checked_pa().ok_or(MapError::Unaligned)?;
    let va = phys_to_virt(pa) as u64;
    let _guard = NEXT_VA.lock();
    let (root, arch_pt) = (arch::pt_root_of(va), arch::pt_arch());
    let changed = pt::set_page_cache(
        &mut Tables,
        &arch_pt,
        root,
        va,
        cache,
        arch::page_table_publish_barrier,
    )?;
    Ok(changed.is_some_and(|(old, did_split)| old != cache || did_split))
}

#[cfg(feature = "selftest")]
/// The low half holds firmware's runtime regions, each at its physical
/// address, and neither address zero nor ordinary memory. Returns the
/// number of regions.
pub(crate) fn low_half_test() -> Result<usize, &'static str> {
    if translate(0).is_some() {
        return Err("address zero is mapped");
    }
    let frame = alloc_frames(1).ok_or("no frames")?;
    let stray = translate(frame.raw());
    // SAFETY: physical frames are unmapped and no longer referenced.
    unsafe { super::free_frames(frame, 1) };
    if stray.is_some() {
        return Err("ordinary memory is mapped at its physical address");
    }
    let mut regions = 0;
    for (region, _) in super::firmware_regions() {
        let last = region.end() - PAGE_SIZE as u64;
        if translate(region.phys) != Some(Pa::new(region.phys))
            || translate(last) != Some(Pa::new(last))
        {
            return Err("a firmware runtime region is not mapped at its physical address");
        }
        regions += 1;
    }
    if regions == 0 {
        return Err("firmware names no runtime regions");
    }
    Ok(regions)
}

#[cfg(feature = "selftest")]
/// Map a frame at a fresh address, see the same bytes through both views,
/// unmap, and confirm the translation is gone.
pub(crate) fn self_test() -> Result<(), &'static str> {
    let pa = alloc_frames(2).ok_or("no frames")?;
    let va = alloc_va(2).ok_or("no address space")?;
    map(va, pa, 2, Prot::RW).map_err(|_| "map failed")?;
    if translate(va + 0x1234) != pa.checked_add(0x1234) {
        return Err("translate disagrees with map");
    }
    if map(va, pa, 1, Prot::RW) != Err(MapError::AlreadyMapped) {
        return Err("double map was not refused");
    }
    let p = va as *mut u64;
    // SAFETY: `va` maps two frames we own read-write.
    unsafe { p.write_volatile(0x1122_3344_5566_7788) };
    // SAFETY: second page is mapped read-write and owned by this test.
    unsafe {
        p.wrapping_add(PAGE_SIZE / 8)
            .write_volatile(0x99AA_BBCC_DDEE_FF00)
    };
    let d = phys_to_virt(pa).cast::<u64>();
    // SAFETY: direct map aliases the first frame owned by this test.
    let d0 = unsafe { d.read_volatile() };
    // SAFETY: direct map aliases the second frame owned by this test.
    let d1 = unsafe { d.wrapping_add(PAGE_SIZE / 8).read_volatile() };
    if d0 != 0x1122_3344_5566_7788 || d1 != 0x99AA_BBCC_DDEE_FF00 {
        return Err("mapped view and direct map differ");
    }
    // SAFETY: the test's own two pages.
    unsafe { unmap(va, 2) };
    if translate(va).is_some() || translate(va + PAGE_SIZE as u64).is_some() {
        return Err("still mapped after unmap");
    }
    // The kernel's own text must be mapped, and the direct map must agree
    // with the page tables about itself.
    if translate((self_test as fn() -> _) as *const () as usize as u64).is_none() {
        return Err("kernel text is not mapped?");
    }
    if translate(phys_to_virt(pa) as u64) != Some(pa) {
        return Err("direct map translation is wrong");
    }
    // SAFETY: physical frames are unmapped and no longer referenced.
    unsafe { super::free_frames(pa, 2) };
    // SAFETY: unmapped above; the test's own dynamic range.
    drop(unsafe { KernelMapping::from_raw(va, 2, true) });
    let reused = KernelMapping::reserve(2).ok_or("freed address space was not reused")?;
    if reused.va() != va {
        return Err("freed address space was not reused");
    }
    drop(reused);
    Ok(())
}
