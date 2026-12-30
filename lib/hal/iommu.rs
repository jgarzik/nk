//! Pure `#![no_std]` IOMMU core: PCI BDF identity, per-domain non-identity IOVA
//! allocation, Intel VT-d Second-Level Page Table (SLPT) & fault decoding,
//! AMD-Vi Device Table / I/O Page Table / Command Buffer / Event Log / IRTE
//! logic, and ARM SMMUv3 Stage-1 Stream Table / Context Descriptor / Page Table
//! / Command & Event Queue encoding.
//!
//! Host unit-tested on every architecture; MMIO register access and physical
//! frame allocation stay in `kernel/arch/{x86_64/{vtd,amdvi}.rs, aarch64/smmu.rs}`
//! and `kernel/hal/iommu.rs`.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

pub const PAGE_SIZE: u64 = 4096;
pub const PAGE_MASK: u64 = !(PAGE_SIZE - 1);

/// Default non-identity IOVA window for 32-bit+ DMA adapters: `[2 GiB, 3.75 GiB)`.
///
/// Intentionally disjoint from QEMU low RAM (`[0, 512 MiB)`) while remaining
/// below 4 GiB so 32-bit bus-master devices never need bounce buffers when the
/// IOMMU is active, and any bug handing out an untranslated physical address
/// faults immediately in hardware.
pub const DEFAULT_IOVA_BASE: u64 = 0x8000_0000;
pub const DEFAULT_IOVA_LIMIT: u64 = 0xF000_0000;

/// Fallback IOVA base for 24-bit legacy DMA devices (`< 16 MiB`).
pub const LEGACY_IOVA_BASE: u64 = 0x0020_0000;

/// PCI device identity `(segment, bus, device, function)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PciBdf {
    pub segment: u16,
    pub bus: u8,
    pub device: u8,
    pub function: u8,
}

impl PciBdf {
    /// Construct a `PciBdf`, returning `None` if `device >= 32` or `function >= 8`.
    pub const fn new(segment: u16, bus: u8, device: u8, function: u8) -> Option<Self> {
        if device < 32 && function < 8 {
            Some(Self {
                segment,
                bus,
                device,
                function,
            })
        } else {
            None
        }
    }

    /// Construct from Windows PnP `BusNumber` (with optional packed segment in
    /// bits 15:8) and `DEVICE_CAPABILITIES.Address` (`(device << 16) | function`).
    pub const fn from_pnp(segment: u16, bus_number: u32, address: u32) -> Option<Self> {
        if bus_number > 0xFF || address == u32::MAX {
            return None;
        }
        let dev = (address >> 16) & 0xFFFF;
        let func = address & 0xFFFF;
        if dev >= 32 || func >= 8 {
            return None;
        }
        Some(Self {
            segment,
            bus: bus_number as u8,
            device: dev as u8,
            function: func as u8,
        })
    }

    /// The function a 16-bit PCI Requester ID names on `segment`: the
    /// inverse of [`Self::requester_id`].
    pub const fn from_requester_id(segment: u16, requester_id: u16) -> Self {
        Self {
            segment,
            bus: (requester_id >> 8) as u8,
            device: ((requester_id >> 3) & 0x1F) as u8,
            function: (requester_id & 0x7) as u8,
        }
    }

    /// PCI 16-bit Requester ID (`(bus << 8) | (device << 3) | function`).
    pub const fn requester_id(self) -> u16 {
        ((self.bus as u16) << 8) | ((self.device as u16) << 3) | (self.function as u16)
    }

    /// 8-bit `(device << 3) | function` devfn index into a bus context table.
    pub const fn devfn(self) -> u8 {
        (self.device << 3) | self.function
    }
}

/// Hardware IOMMU source-aliasing group: `(unit, id)` where every PCI function
/// resolving to the same `MappingGroup` shares one hardware Device Table,
/// Stream Table, or Context Entry and must share one translation domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MappingGroup {
    pub unit: usize,
    pub id: u32,
}

/// Errors from IOMMU page-table mapping operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IommuMapError {
    Unaligned,
    OutOfRange,
    AlreadyMapped,
    OutOfMemory,
}

/// Abstract physical page-table memory used by VT-d and SMMUv3 table walkers so
/// both architectures' translation logic is host unit-tested without `unsafe`.
pub trait IommuTableMem {
    /// Allocate one zeroed 4 KiB-aligned physical page table frame.
    fn alloc_table(&mut self) -> Option<u64>;
    /// Read entry `index` (`0..512`) from the 4 KiB table at `table_pa`.
    fn read_u64(&self, table_pa: u64, index: usize) -> u64;
    /// Write entry `index` (`0..512`) in the 4 KiB table at `table_pa`.
    fn write_u64(&mut self, table_pa: u64, index: usize, value: u64);
    /// Free a 4 KiB page-table frame previously returned by [`Self::alloc_table`].
    fn free_table(&mut self, table_pa: u64);
}

/// Free-interval allocator for a single IOMMU domain's IOVA space.
///
/// Tracks sorted, non-overlapping free intervals `[start, end)` in 4 KiB page
/// multiples and supports carving out reserved regions (RMRR / identity maps),
/// widening for aliased devices with different address limits, and coalescing
/// on free.
pub struct IovaAllocator {
    /// Sorted free intervals `(start_byte, end_byte)` (page-aligned, `start < end`).
    free: Vec<(u64, u64)>,
    /// Sorted, disjoint covered windows `(start, end)`. At most two: the
    /// legacy `< 16 MiB` window and the default `[2 GiB, 3.75 GiB)` window.
    windows: [(u64, u64); 2],
    window_count: usize,
}

impl IovaAllocator {
    /// Create a new allocator covering `[base, limit)` (rounded inward to pages).
    pub fn new(base: u64, limit: u64) -> Option<Self> {
        let start = base.checked_add(PAGE_SIZE - 1)? & PAGE_MASK;
        let end = limit & PAGE_MASK;
        if start >= end {
            return None;
        }
        let mut free = Vec::new();
        free.try_reserve_exact(1).ok()?;
        free.push((start, end));
        Some(Self {
            free,
            windows: [(start, end), (0, 0)],
            window_count: 1,
        })
    }

    fn window_for_limit(max_addr: u64) -> Option<(u64, u64)> {
        let (base, limit) = if max_addr >= DEFAULT_IOVA_BASE + PAGE_SIZE {
            (
                DEFAULT_IOVA_BASE,
                max_addr.saturating_add(1).min(DEFAULT_IOVA_LIMIT),
            )
        } else {
            (LEGACY_IOVA_BASE, max_addr.saturating_add(1))
        };
        let start = base.checked_add(PAGE_SIZE - 1)? & PAGE_MASK;
        let end = limit & PAGE_MASK;
        (start < end).then_some((start, end))
    }

    /// Create an allocator with the default non-identity window appropriate for
    /// a device that can drive addresses up to `max_addr` (inclusive).
    pub fn for_limit(max_addr: u64) -> Option<Self> {
        let (start, end) = Self::window_for_limit(max_addr)?;
        Self::new(start, end)
    }

    /// Widen this allocator so a second aliased device with DMA limit
    /// `max_addr` can also allocate within its reachable window. Never exposes
    /// the gap between the legacy `< 16 MiB` window and `DEFAULT_IOVA_BASE`.
    pub fn widen_for_limit(&mut self, max_addr: u64) -> bool {
        let Some((t_start, t_end)) = Self::window_for_limit(max_addr) else {
            return false;
        };
        // Check if an existing window already starts at `t_start`.
        for idx in 0..self.window_count {
            let (ws, we) = self.windows[idx];
            if ws <= t_start && t_end <= we {
                return true;
            }
            if ws == t_start && t_end > we {
                // Extend this window upward by `[we, t_end)`.
                if !self.insert_free_span(we, t_end) {
                    return false;
                }
                self.windows[idx].1 = t_end;
                return true;
            }
        }
        // Disjoint second window (legacy <-> default).
        if self.window_count >= 2 {
            return false;
        }
        if !self.insert_free_span(t_start, t_end) {
            return false;
        }
        let pos = usize::from(self.window_count == 1 && self.windows[0].0 < t_start);
        if pos == 0 && self.window_count == 1 {
            self.windows[1] = self.windows[0];
        }
        self.windows[pos] = (t_start, t_end);
        self.window_count += 1;
        true
    }

    fn insert_free_span(&mut self, start: u64, end: u64) -> bool {
        let pos = self.free.partition_point(|&(s, _)| s < start);
        let merge_prev = pos > 0 && self.free[pos - 1].1 == start;
        let merge_next = pos < self.free.len() && self.free[pos].0 == end;
        match (merge_prev, merge_next) {
            (true, true) => {
                let next_end = self.free[pos].1;
                self.free[pos - 1].1 = next_end;
                self.free.remove(pos);
            }
            (true, false) => {
                self.free[pos - 1].1 = end;
            }
            (false, true) => {
                self.free[pos].0 = start;
            }
            (false, false) => {
                if self.free.try_reserve(1).is_err() {
                    return false;
                }
                self.free.insert(pos, (start, end));
            }
        }
        true
    }

    fn within_windows(&self, start: u64, end: u64) -> bool {
        self.windows[..self.window_count]
            .iter()
            .any(|&(ws, we)| start >= ws && end <= we)
    }

    /// Fallibly snapshot this allocator so a failed multi-step operation (such
    /// as an aliased device join or RMRR reservation) can restore the exact
    /// pre-existing free intervals and windows without leaking IOVA space.
    pub fn try_clone(&self) -> Option<Self> {
        let mut free = Vec::new();
        free.try_reserve_exact(self.free.len()).ok()?;
        free.extend_from_slice(&self.free);
        Some(Self {
            free,
            windows: self.windows,
            window_count: self.window_count,
        })
    }

    /// Carve `[base, base + pages * PAGE_SIZE)` out of the free pool so dynamic
    /// allocations never collide with reserved/RMRR or explicit logical ranges.
    /// No-op for ranges outside this allocator's windows.
    pub fn reserve(&mut self, base: u64, pages: usize) -> bool {
        let Some(bytes) = (pages as u64).checked_mul(PAGE_SIZE) else {
            return false;
        };
        let r_start = base & PAGE_MASK;
        let Some(r_end) = r_start.checked_add(bytes) else {
            return false;
        };
        let overlaps_any = self.windows[..self.window_count]
            .iter()
            .any(|&(ws, we)| r_end > ws && r_start < we);
        if !overlaps_any {
            return true;
        }
        let mut i = 0;
        while i < self.free.len() {
            let (s, e) = self.free[i];
            if e <= r_start {
                i += 1;
                continue;
            }
            if s >= r_end {
                break;
            }
            if r_start <= s && r_end >= e {
                self.free.remove(i);
            } else if r_start <= s {
                self.free[i] = (r_end, e);
                i += 1;
            } else if r_end >= e {
                self.free[i] = (s, r_start);
                i += 1;
            } else {
                if self.free.try_reserve(1).is_err() {
                    return false;
                }
                self.free[i] = (s, r_start);
                self.free.insert(i + 1, (r_end, e));
                break;
            }
        }
        true
    }

    /// Allocate `pages` contiguous IOVA pages aligned to `align_pages` pages
    /// (power of two >= 1) such that the last byte is `<= max_addr`.
    pub fn alloc(&mut self, pages: usize, max_addr: u64, align_pages: usize) -> Option<u64> {
        self.alloc_in_range(pages, 0, max_addr, align_pages)
    }

    fn take_from_interval(
        &mut self,
        i: usize,
        min_addr: u64,
        cap: u64,
        bytes: u64,
        align: u64,
    ) -> Option<u64> {
        let (s, e) = self.free[i];
        let floor = s.max(min_addr);
        if floor >= e {
            return None;
        }
        let aligned = floor.checked_add(align - 1)? & !(align - 1);
        let end = aligned.checked_add(bytes)?;
        if end <= e && end <= cap {
            if aligned == s && end == e {
                self.free.remove(i);
            } else if aligned == s {
                self.free[i] = (end, e);
            } else if end == e {
                self.free[i] = (s, aligned);
            } else {
                self.free.try_reserve(1).ok()?;
                self.free[i] = (s, aligned);
                self.free.insert(i + 1, (end, e));
            }
            return Some(aligned);
        }
        None
    }

    /// Allocate `pages` contiguous IOVA pages aligned to `align_pages` pages
    /// (power of two >= 1) within `[min_addr, max_addr]` (inclusive).
    pub fn alloc_in_range(
        &mut self,
        pages: usize,
        min_addr: u64,
        max_addr: u64,
        align_pages: usize,
    ) -> Option<u64> {
        if pages == 0 || align_pages == 0 || !align_pages.is_power_of_two() || min_addr > max_addr {
            return None;
        }
        let bytes = (pages as u64).checked_mul(PAGE_SIZE)?;
        let align = (align_pages as u64).checked_mul(PAGE_SIZE)?;
        let cap = max_addr.saturating_add(1);
        // When a shared domain has both a legacy (< 16 MiB) and a default
        // (>= 2 GiB) window, prefer the upper window for 32/64-bit devices so
        // they do not starve a co-aliased legacy device.
        if min_addr == 0 && max_addr >= DEFAULT_IOVA_BASE + PAGE_SIZE {
            for i in 0..self.free.len() {
                if self.free[i].1 <= DEFAULT_IOVA_BASE {
                    continue;
                }
                if let Some(addr) = self.take_from_interval(i, DEFAULT_IOVA_BASE, cap, bytes, align)
                {
                    return Some(addr);
                }
            }
        }
        for i in 0..self.free.len() {
            if let Some(addr) = self.take_from_interval(i, min_addr, cap, bytes, align) {
                return Some(addr);
            }
        }
        None
    }

    /// Return `[iova, iova + pages * PAGE_SIZE)` to the free pool and coalesce
    /// adjacent intervals. Returns `false` on misalignment, out-of-window, or
    /// overlap with an already-free interval (double free).
    pub fn free(&mut self, iova: u64, pages: usize) -> bool {
        if pages == 0 || (iova & (PAGE_SIZE - 1)) != 0 {
            return false;
        }
        let Some(bytes) = (pages as u64).checked_mul(PAGE_SIZE) else {
            return false;
        };
        let Some(end) = iova.checked_add(bytes) else {
            return false;
        };
        if !self.within_windows(iova, end) {
            return false;
        }
        let pos = self.free.partition_point(|&(s, _)| s < iova);
        if pos > 0 && self.free[pos - 1].1 > iova {
            return false;
        }
        if pos < self.free.len() && self.free[pos].0 < end {
            return false;
        }
        self.insert_free_span(iova, end)
    }
}

/// Hardware backend operations consumed by [`IommuCoordinator`].
pub trait IommuBackend {
    fn covers_bdf(&self, bdf: PciBdf) -> bool;
    fn mapping_group(&self, bdf: PciBdf) -> Option<MappingGroup>;
    fn max_iova_exclusive(&self) -> u64;
    /// Append firmware-reserved `(base, limit)` identity ranges applying to
    /// `bdf` into `out`; return `false` on allocation failure.
    fn reserved_ranges_for(&self, bdf: PciBdf, out: &mut Vec<(u64, u64)>) -> bool;
    fn create_domain(&mut self) -> Option<u32>;
    fn destroy_domain(&mut self, hw_domain: u32);
    fn attach_bdf(&mut self, bdf: PciBdf, hw_domain: u32) -> bool;
    fn detach_bdf(&mut self, bdf: PciBdf);
    fn lookup_page(&self, hw_domain: u32, iova: u64) -> Option<u64>;
    fn map_page(
        &mut self,
        hw_domain: u32,
        iova: u64,
        pa: u64,
        read: bool,
        write: bool,
    ) -> Result<(), IommuMapError>;
    fn unmap_page(&mut self, hw_domain: u32, iova: u64) -> Option<u64>;
    fn flush_domain(&mut self, hw_domain: u32);
}

struct ManagedDomain {
    hw: u32,
    iova: IovaAllocator,
    attached_bdfs: Vec<PciBdf>,
    fault_reporting: bool,
}

struct DefaultGroupEntry {
    domain: u32,
    bdf_refs: BTreeMap<PciBdf, u32>,
}

/// Pure `#![no_std]` IOMMU domain & aliasing coordinator shared between
/// `kernel/hal/iommu.rs` and host unit tests.
///
/// Devices resolving to the same [`MappingGroup`] share a single default
/// domain because they share one hardware Device Table, Stream Table, or
/// Context Entry.
pub struct IommuCoordinator<B: IommuBackend> {
    hw: B,
    domains: BTreeMap<u32, ManagedDomain>,
    default_groups: BTreeMap<MappingGroup, DefaultGroupEntry>,
    next_id: u32,
}

impl<B: IommuBackend> IommuCoordinator<B> {
    pub fn new(hw: B) -> Self {
        Self {
            hw,
            domains: BTreeMap::new(),
            default_groups: BTreeMap::new(),
            next_id: 1,
        }
    }

    pub fn backend(&self) -> &B {
        &self.hw
    }

    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.hw
    }

    pub fn contains_domain(&self, domain: u32) -> bool {
        self.domains.contains_key(&domain)
    }

    pub fn hw_domain(&self, domain: u32) -> Option<u32> {
        self.domains.get(&domain).map(|d| d.hw)
    }

    pub fn create_domain(&mut self, max_addr: u64) -> Option<u32> {
        let iova = IovaAllocator::for_limit(max_addr)?;
        let hw = self.hw.create_domain()?;
        let id = self.next_id;
        let Some(next) = id.checked_add(1) else {
            self.hw.destroy_domain(hw);
            return None;
        };
        self.next_id = next;
        self.domains.insert(
            id,
            ManagedDomain {
                hw,
                iova,
                attached_bdfs: Vec::new(),
                fault_reporting: true,
            },
        );
        Some(id)
    }

    /// Acquire (or join with an incremented per-BDF reference count) the
    /// default IOMMU domain for `bdf`'s [`MappingGroup`].
    pub fn acquire_default_domain(&mut self, bdf: PciBdf, max_addr: u64) -> Option<u32> {
        let group = self.hw.mapping_group(bdf)?;
        if let Some(entry) = self.default_groups.get_mut(&group) {
            if let Some(refs) = entry.bdf_refs.get_mut(&bdf) {
                *refs = refs.checked_add(1)?;
                return Some(entry.domain);
            }
            let dom_id = entry.domain;
            // A second aliased BDF is joining `group`'s shared default domain.
            // Snapshot `dom.iova` so any failure (OOM, RMRR conflict, or
            // backend refusal) restores the exact pre-existing allocator state.
            let saved_iova = {
                let dom = self.domains.get_mut(&dom_id)?;
                let saved = dom.iova.try_clone()?;
                if !dom.iova.widen_for_limit(max_addr) {
                    dom.iova = saved;
                    return None;
                }
                let mut existing = Vec::new();
                if existing.try_reserve_exact(dom.attached_bdfs.len()).is_err() {
                    dom.iova = saved;
                    return None;
                }
                existing.extend_from_slice(&dom.attached_bdfs);
                let mut existing_rmrrs = Vec::new();
                for other in existing {
                    if !self.hw.reserved_ranges_for(other, &mut existing_rmrrs) {
                        dom.iova = saved;
                        return None;
                    }
                }
                for (base, limit) in existing_rmrrs {
                    if limit < base {
                        dom.iova = saved;
                        return None;
                    }
                    let start = base & PAGE_MASK;
                    let last_page = limit & PAGE_MASK;
                    let pages_u64 = (last_page - start) / PAGE_SIZE + 1;
                    let Ok(pages) = usize::try_from(pages_u64) else {
                        dom.iova = saved;
                        return None;
                    };
                    if !dom.iova.reserve(start, pages) {
                        dom.iova = saved;
                        return None;
                    }
                }
                saved
            };
            if !self.attach_bdf(dom_id, bdf) {
                if let Some(dom) = self.domains.get_mut(&dom_id) {
                    dom.iova = saved_iova;
                }
                return None;
            }
            if let Some(entry) = self.default_groups.get_mut(&group) {
                entry.bdf_refs.insert(bdf, 1);
            }
            return Some(dom_id);
        }

        let dom = self.create_domain(max_addr)?;
        if !self.attach_bdf(dom, bdf) {
            if let Some(removed) = self.domains.remove(&dom) {
                self.hw.destroy_domain(removed.hw);
            }
            return None;
        }
        let mut bdf_refs = BTreeMap::new();
        bdf_refs.insert(bdf, 1);
        self.default_groups.insert(
            group,
            DefaultGroupEntry {
                domain: dom,
                bdf_refs,
            },
        );
        Some(dom)
    }

    /// Release one adapter reference to `bdf`'s default domain. Detaches `bdf`
    /// once its own count hits 0, and destroys the domain only once every
    /// aliased BDF in the group has released its references.
    pub fn release_default_domain(&mut self, bdf: PciBdf, domain: u32) {
        let Some(group) = self
            .hw
            .mapping_group(bdf)
            .filter(|g| {
                self.default_groups
                    .get(g)
                    .is_some_and(|e| e.domain == domain)
            })
            .or_else(|| {
                self.default_groups
                    .iter()
                    .find(|(_, e)| e.domain == domain && e.bdf_refs.contains_key(&bdf))
                    .map(|(&g, _)| g)
            })
        else {
            return;
        };
        let (detach_bdf, group_empty) = {
            let Some(entry) = self.default_groups.get_mut(&group) else {
                return;
            };
            let Some(refs) = entry.bdf_refs.get_mut(&bdf) else {
                return;
            };
            *refs = refs.saturating_sub(1);
            if *refs > 0 {
                return;
            }
            let _ = entry.bdf_refs.remove(&bdf);
            (true, entry.bdf_refs.is_empty())
        };
        if detach_bdf {
            let _ = self.detach_bdf_from(domain, bdf);
        }
        if group_empty {
            let _ = self.default_groups.remove(&group);
            if self
                .domains
                .get(&domain)
                .is_some_and(|d| d.attached_bdfs.is_empty())
                && let Some(removed) = self.domains.remove(&domain)
            {
                self.hw.destroy_domain(removed.hw);
            }
        }
    }

    /// Destroy `domain`, refusing while devices remain attached or while it is
    /// a live adapter default domain.
    pub fn destroy_domain(&mut self, domain: u32) -> bool {
        if self.default_groups.values().any(|e| e.domain == domain) {
            return false;
        }
        if self
            .domains
            .get(&domain)
            .is_none_or(|d| !d.attached_bdfs.is_empty())
        {
            return false;
        }
        let Some(dom) = self.domains.remove(&domain) else {
            return false;
        };
        self.hw.destroy_domain(dom.hw);
        true
    }

    /// Attach PCI device `bdf` to `domain`, identity-mapping any applicable
    /// firmware-reserved regions first (rolling back newly mapped pages on
    /// conflict or OOM so existing domain state remains intact).
    pub fn attach_bdf(&mut self, domain: u32, bdf: PciBdf) -> bool {
        if !self.hw.covers_bdf(bdf) {
            return false;
        }
        let Some(hw_dom) = self.domains.get(&domain).map(|d| d.hw) else {
            return false;
        };
        if let Some(dom) = self.domains.get_mut(&domain)
            && !dom.attached_bdfs.contains(&bdf)
            && dom.attached_bdfs.try_reserve(1).is_err()
        {
            return false;
        }
        let mut rmrr_ranges: Vec<(u64, u64)> = Vec::new();
        if !self.hw.reserved_ranges_for(bdf, &mut rmrr_ranges) {
            return false;
        }
        let saved_iova = if rmrr_ranges.is_empty() {
            None
        } else {
            let Some(saved) = self.domains.get(&domain).and_then(|d| d.iova.try_clone()) else {
                return false;
            };
            Some(saved)
        };
        let mut newly_mapped: Vec<u64> = Vec::new();
        let mut failed = false;
        for (base, limit) in rmrr_ranges {
            if limit < base {
                failed = true;
                break;
            }
            let start = base & PAGE_MASK;
            let last_page = limit & PAGE_MASK;
            let pages_u64 = (last_page - start) / PAGE_SIZE + 1;
            let Ok(pages) = usize::try_from(pages_u64) else {
                failed = true;
                break;
            };
            if let Some(dom) = self.domains.get_mut(&domain)
                && !dom.iova.reserve(start, pages)
            {
                failed = true;
                break;
            }
            for i in 0..pages {
                let Some(page_pa) = start.checked_add((i as u64) * PAGE_SIZE) else {
                    failed = true;
                    break;
                };
                if newly_mapped.try_reserve(1).is_err() {
                    failed = true;
                    break;
                }
                match self.hw.map_page(hw_dom, page_pa, page_pa, true, true) {
                    Ok(()) => {
                        newly_mapped.push(page_pa);
                    }
                    Err(IommuMapError::AlreadyMapped) => {
                        if self.hw.lookup_page(hw_dom, page_pa) != Some(page_pa) {
                            failed = true;
                            break;
                        }
                    }
                    Err(_) => {
                        failed = true;
                        break;
                    }
                }
            }
            if failed {
                break;
            }
        }
        if failed || !self.hw.attach_bdf(bdf, hw_dom) {
            if !newly_mapped.is_empty() {
                for pa in newly_mapped {
                    let _ = self.hw.unmap_page(hw_dom, pa);
                }
                self.hw.flush_domain(hw_dom);
            }
            if let Some(saved) = saved_iova
                && let Some(dom) = self.domains.get_mut(&domain)
            {
                dom.iova = saved;
            }
            return false;
        }
        for (&id, d) in self.domains.iter_mut() {
            if id != domain
                && let Some(pos) = d.attached_bdfs.iter().position(|&b| b == bdf)
            {
                d.attached_bdfs.remove(pos);
            }
        }
        if let Some(dom) = self.domains.get_mut(&domain)
            && !dom.attached_bdfs.contains(&bdf)
        {
            dom.attached_bdfs.push(bdf);
        }
        true
    }

    pub fn detach_bdf_from(&mut self, domain: u32, bdf: PciBdf) -> bool {
        if !self.hw.covers_bdf(bdf) {
            return false;
        }
        let Some(dom) = self.domains.get_mut(&domain) else {
            return false;
        };
        let Some(pos) = dom.attached_bdfs.iter().position(|&b| b == bdf) else {
            return false;
        };
        dom.attached_bdfs.remove(pos);
        self.hw.detach_bdf(bdf);
        true
    }

    pub fn map_pages(
        &mut self,
        domain: u32,
        phys_pages: &[u64],
        max_addr: u64,
        read: bool,
        write: bool,
    ) -> Option<u64> {
        self.map_pages_with(
            domain,
            phys_pages.len(),
            |i| phys_pages[i],
            max_addr,
            read,
            write,
        )
    }

    pub fn map_pages_with(
        &mut self,
        domain: u32,
        page_count: usize,
        mut page_pa: impl FnMut(usize) -> u64,
        max_addr: u64,
        read: bool,
        write: bool,
    ) -> Option<u64> {
        if page_count == 0 || (!read && !write) {
            return None;
        }
        let (hw_dom, base_iova) = {
            let dom = self.domains.get_mut(&domain)?;
            let base_iova = dom.iova.alloc(page_count, max_addr, 1)?;
            (dom.hw, base_iova)
        };
        for i in 0..page_count {
            let iova = base_iova + (i as u64) * PAGE_SIZE;
            let pa = page_pa(i);
            if self.hw.map_page(hw_dom, iova, pa, read, write).is_err() {
                for j in 0..i {
                    let undo = base_iova + (j as u64) * PAGE_SIZE;
                    let _ = self.hw.unmap_page(hw_dom, undo);
                }
                self.hw.flush_domain(hw_dom);
                if let Some(dom) = self.domains.get_mut(&domain) {
                    let _ = dom.iova.free(base_iova, page_count);
                }
                return None;
            }
        }
        Some(base_iova)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn map_contiguous_in_range(
        &mut self,
        domain: u32,
        base_pa: u64,
        pages: usize,
        min_addr: u64,
        max_addr: u64,
        read: bool,
        write: bool,
    ) -> Option<u64> {
        if pages == 0 || (!read && !write) {
            return None;
        }
        let (hw_dom, base_iova) = {
            let dom = self.domains.get_mut(&domain)?;
            let base_iova = dom.iova.alloc_in_range(pages, min_addr, max_addr, 1)?;
            (dom.hw, base_iova)
        };
        for i in 0..pages {
            let iova = base_iova + (i as u64) * PAGE_SIZE;
            let pa = base_pa + (i as u64) * PAGE_SIZE;
            if self.hw.map_page(hw_dom, iova, pa, read, write).is_err() {
                for j in 0..i {
                    let undo = base_iova + (j as u64) * PAGE_SIZE;
                    let _ = self.hw.unmap_page(hw_dom, undo);
                }
                self.hw.flush_domain(hw_dom);
                if let Some(dom) = self.domains.get_mut(&domain) {
                    let _ = dom.iova.free(base_iova, pages);
                }
                return None;
            }
        }
        Some(base_iova)
    }

    pub fn map_explicit_pages(
        &mut self,
        domain: u32,
        logical_base: u64,
        phys_pages: &[u64],
        read: bool,
        write: bool,
    ) -> Result<(), IommuMapError> {
        self.map_explicit_pages_with(
            domain,
            logical_base,
            phys_pages.len(),
            |i| phys_pages[i],
            read,
            write,
        )
    }

    pub fn map_explicit_pages_with(
        &mut self,
        domain: u32,
        logical_base: u64,
        page_count: usize,
        mut page_pa: impl FnMut(usize) -> u64,
        read: bool,
        write: bool,
    ) -> Result<(), IommuMapError> {
        if page_count == 0 || (!read && !write) {
            return Err(IommuMapError::OutOfRange);
        }
        if (logical_base & (PAGE_SIZE - 1)) != 0 {
            return Err(IommuMapError::Unaligned);
        }
        let total_bytes = (page_count as u64)
            .checked_mul(PAGE_SIZE)
            .ok_or(IommuMapError::OutOfRange)?;
        let end = logical_base
            .checked_add(total_bytes)
            .ok_or(IommuMapError::OutOfRange)?;
        if end > self.hw.max_iova_exclusive() {
            return Err(IommuMapError::OutOfRange);
        }
        let hw_dom = {
            let dom = self
                .domains
                .get_mut(&domain)
                .ok_or(IommuMapError::OutOfRange)?;
            if !dom.iova.reserve(logical_base, page_count) {
                return Err(IommuMapError::OutOfMemory);
            }
            dom.hw
        };
        for i in 0..page_count {
            let iova = logical_base + (i as u64) * PAGE_SIZE;
            let pa = page_pa(i);
            if let Err(e) = self.hw.map_page(hw_dom, iova, pa, read, write) {
                for j in 0..i {
                    let undo = logical_base + (j as u64) * PAGE_SIZE;
                    let _ = self.hw.unmap_page(hw_dom, undo);
                }
                self.hw.flush_domain(hw_dom);
                if let Some(dom) = self.domains.get_mut(&domain) {
                    let _ = dom.iova.free(logical_base, page_count);
                }
                return Err(e);
            }
        }
        Ok(())
    }

    pub fn unmap_explicit_range(&mut self, domain: u32, logical_base: u64, pages: usize) -> bool {
        if pages == 0 || (logical_base & (PAGE_SIZE - 1)) != 0 {
            return false;
        }
        let Some(total_bytes) = (pages as u64).checked_mul(PAGE_SIZE) else {
            return false;
        };
        let Some(end) = logical_base.checked_add(total_bytes) else {
            return false;
        };
        if end > self.hw.max_iova_exclusive() {
            return false;
        }
        let Some(hw_dom) = self.domains.get(&domain).map(|d| d.hw) else {
            return false;
        };
        let mut any = false;
        for i in 0..pages {
            let iova = logical_base + (i as u64) * PAGE_SIZE;
            if self.hw.unmap_page(hw_dom, iova).is_some() {
                any = true;
            }
        }
        self.hw.flush_domain(hw_dom);
        if let Some(dom) = self.domains.get_mut(&domain) {
            let _ = dom.iova.free(logical_base, pages);
        }
        any
    }

    pub fn unmap_chunk(
        &mut self,
        domain: u32,
        base_iova: u64,
        start_page: usize,
        end_page: usize,
        total_pages: usize,
        out_pas: &mut [u64],
    ) -> Option<(bool, usize)> {
        let hw_dom = self.domains.get(&domain).map(|d| d.hw)?;
        let mut any = false;
        let mut count = 0usize;
        for i in start_page..end_page {
            let iova = base_iova.wrapping_add((i as u64).wrapping_mul(PAGE_SIZE));
            if let Some(pa) = self.hw.unmap_page(hw_dom, iova) {
                any = true;
                if count < out_pas.len() {
                    out_pas[count] = pa;
                    count += 1;
                }
            }
        }
        if end_page == total_pages {
            self.hw.flush_domain(hw_dom);
            if let Some(dom) = self.domains.get_mut(&domain) {
                let _ = dom.iova.free(base_iova, total_pages);
            }
        }
        Some((any, count))
    }

    pub fn flush_domain(&mut self, domain: u32) -> bool {
        let Some(hw_dom) = self.domains.get(&domain).map(|d| d.hw) else {
            return false;
        };
        self.hw.flush_domain(hw_dom);
        true
    }

    pub fn set_fault_reporting_for_bdf(&mut self, bdf: PciBdf, enabled: bool) -> bool {
        if !self.hw.covers_bdf(bdf) {
            return false;
        }
        for dom in self.domains.values_mut() {
            if dom.attached_bdfs.contains(&bdf) {
                dom.fault_reporting = enabled;
                let _ = dom.fault_reporting;
            }
        }
        true
    }
}

/// Bounded hardware polling, startup abandonment / reverse rollback, and
/// running-unit stall classification shared across Intel VT-d, AMD-Vi, and
/// ARM SMMUv3.
pub mod poll {
    /// How long an IOMMU unit has to answer a command or a register write
    /// (1 second). A stalled running unit stops the machine, so this is far
    /// longer than a working unit takes.
    pub const ANSWER_MICROS: u64 = 1_000_000;

    /// Outcome of a bounded hardware wait.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum WaitResult {
        Completed,
        TimedOut,
    }

    impl WaitResult {
        #[inline]
        pub const fn from_bool(completed: bool) -> Self {
            if completed {
                Self::Completed
            } else {
                Self::TimedOut
            }
        }

        #[inline]
        pub const fn is_completed(self) -> bool {
            matches!(self, Self::Completed)
        }
    }

    /// Poll `ready` until it returns `true` or `now().wrapping_sub(start)`
    /// reaches `timeout`. Checks `ready` immediately before reading the clock
    /// and once more after the deadline expires so a completion racing the
    /// final clock read is never misclassified as a timeout.
    pub fn poll_until(
        timeout: u64,
        mut now: impl FnMut() -> u64,
        mut ready: impl FnMut() -> bool,
    ) -> WaitResult {
        if ready() {
            return WaitResult::Completed;
        }
        let start = now();
        loop {
            if ready() {
                return WaitResult::Completed;
            }
            if now().wrapping_sub(start) >= timeout {
                return WaitResult::from_bool(ready());
            }
            core::hint::spin_loop();
        }
    }

    /// Lifecycle phase of a single IOMMU unit.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum UnitPhase {
        /// Unit is being initialized; a stall abandons IOMMU startup and rolls
        /// back every unit cleanly without bugchecking.
        Starting,
        /// Unit is live and translating DMA/interrupts; a stall on an
        /// invalidation must bugcheck because NK is about to free or reuse
        /// memory or vectors the unit may still cache.
        Running,
        /// Unit stalled during startup and was disabled/abandoned.
        Abandoned,
    }

    /// Policy action for a timed-out hardware wait.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum StallAction {
        AbandonStartup,
        BugcheckRunning,
    }

    /// Per-unit stall policy state machine.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct UnitWatchdog {
        phase: UnitPhase,
    }

    impl Default for UnitWatchdog {
        fn default() -> Self {
            Self::new()
        }
    }

    impl UnitWatchdog {
        pub const fn new() -> Self {
            Self {
                phase: UnitPhase::Starting,
            }
        }

        pub const fn phase(&self) -> UnitPhase {
            self.phase
        }

        /// Transition from `Starting` to `Running` once every unit in the
        /// backend has enabled cleanly.
        pub fn mark_running(&mut self) {
            if self.phase == UnitPhase::Starting {
                self.phase = UnitPhase::Running;
            }
        }

        /// Mark the unit abandoned (e.g. during rollback after a peer unit
        /// failed startup).
        pub fn mark_abandoned(&mut self) {
            self.phase = UnitPhase::Abandoned;
        }

        /// Classify a bounded wait outcome according to the unit's current
        /// lifecycle phase.
        pub fn on_wait(&mut self, result: WaitResult) -> Result<(), StallAction> {
            match result {
                WaitResult::Completed => Ok(()),
                WaitResult::TimedOut => match self.phase {
                    UnitPhase::Starting | UnitPhase::Abandoned => {
                        self.phase = UnitPhase::Abandoned;
                        Err(StallAction::AbandonStartup)
                    }
                    UnitPhase::Running => Err(StallAction::BugcheckRunning),
                },
            }
        }
    }

    /// Start units `0..units.len()` in order. If unit `k` fails to start, run
    /// `rollback` on units `k, k-1, ..., 0` in reverse order and return
    /// `Err(k)`.
    pub fn start_all_units<T>(
        units: &mut [T],
        mut start: impl FnMut(usize, &mut T) -> bool,
        mut rollback: impl FnMut(usize, &mut T),
    ) -> Result<(), usize> {
        for index in 0..units.len() {
            if !start(index, &mut units[index]) {
                for undo in (0..=index).rev() {
                    rollback(undo, &mut units[undo]);
                }
                return Err(index);
            }
        }
        Ok(())
    }
}

/// Intel VT-d register offsets, capability decoding, root/context entries,
/// Second-Level Page Table (SLPT) walker, and fault record decoding.
pub mod vtd {
    use super::{IommuMapError, IommuTableMem, PAGE_MASK, PAGE_SIZE};

    // VT-d register offsets (Intel VT-d Architecture Spec, Chapter 10).
    pub const REG_VER: usize = 0x00;
    pub const REG_CAP: usize = 0x08;
    pub const REG_ECAP: usize = 0x10;
    pub const REG_GCMD: usize = 0x18;
    pub const REG_GSTS: usize = 0x1C;
    pub const REG_RTADDR: usize = 0x20;
    pub const REG_CCMD: usize = 0x28;
    pub const REG_FSTS: usize = 0x34;
    pub const REG_FECTL: usize = 0x38;
    pub const REG_IQH: usize = 0x80;
    pub const REG_IQT: usize = 0x88;
    pub const REG_IQA: usize = 0x90;
    pub const REG_IRTA: usize = 0xB8;

    // Extended Capability (`ECAP`) bits.
    pub const ECAP_C: u64 = 1 << 0;
    pub const ECAP_QI: u64 = 1 << 1;
    pub const ECAP_IR: u64 = 1 << 3;
    pub const ECAP_EIM: u64 = 1 << 4;

    // Global Command / Status bits.
    pub const GCMD_CFI: u32 = 1 << 23;
    pub const GCMD_SIRTP: u32 = 1 << 24;
    pub const GCMD_IRE: u32 = 1 << 25;
    pub const GCMD_QIE: u32 = 1 << 26;
    pub const GCMD_SRTP: u32 = 1 << 30;
    pub const GCMD_TE: u32 = 1 << 31;
    pub const GSTS_CFIS: u32 = 1 << 23;
    pub const GSTS_IRTPS: u32 = 1 << 24;
    pub const GSTS_IRES: u32 = 1 << 25;
    pub const GSTS_QIES: u32 = 1 << 26;
    pub const GSTS_RTPS: u32 = 1 << 30;
    pub const GSTS_TES: u32 = 1 << 31;

    // Invalidation Queue Address (`IQA`) & Interrupt Remapping Table Address (`IRTA`) constants.
    /// 4 KiB queue of 256 128-bit descriptors (`2^(QS + 8) = 256`, `DW = 0`).
    pub const IQA_QS_256: u8 = 0;
    pub const IQ_ENTRIES: usize = 256;
    /// Extended Interrupt Mode Enable (`IRTA_REG[11]`, x2APIC 32-bit destination IDs).
    pub const IRTA_EIME: u64 = 1 << 11;
    /// 4 KiB table of 256 128-bit IRTEs (`2^(S + 1) = 256` -> `S = 7`).
    pub const IRT_SIZE_256: u8 = 7;
    pub const IRT_ENTRIES: usize = 256;

    // Queued Invalidation (QI) 128-bit descriptor types (Intel VT-d Spec §6.5.2).
    pub const QI_TYPE_CONTEXT: u64 = 0x1;
    pub const QI_TYPE_IOTLB: u64 = 0x2;
    pub const QI_TYPE_IEC: u64 = 0x4;
    pub const QI_TYPE_WAIT: u64 = 0x5;

    // Context Command bits.
    pub const CCMD_ICC: u64 = 1 << 63;
    pub const CCMD_CIRG_GLOBAL: u64 = 1 << 61;
    pub const CCMD_CIRG_DOMAIN: u64 = 2 << 61;

    // IOTLB Invalidate Register bits (at `iro_offset + 0x08`).
    pub const IOTLB_IVT: u64 = 1 << 63;
    pub const IOTLB_IIRG_GLOBAL: u64 = 1 << 60;
    pub const IOTLB_IIRG_DOMAIN: u64 = 2 << 60;
    pub const IOTLB_DR: u64 = 1 << 49;
    pub const IOTLB_DW: u64 = 1 << 48;

    // Fault Status bits.
    pub const FSTS_PFO: u32 = 1 << 0;
    pub const FSTS_PPF: u32 = 1 << 1;
    pub const FSTS_IQE: u32 = 1 << 4;

    // Interrupt Remapping fault reason codes (Intel VT-d Spec Table 7-1).
    pub const FAULT_IR_REQ_RESERVED: u8 = 0x20;
    pub const FAULT_IR_INDEX_OUT_OF_RANGE: u8 = 0x21;
    pub const FAULT_IR_NOT_PRESENT: u8 = 0x22;
    pub const FAULT_IR_ROOT_INVALID: u8 = 0x23;
    pub const FAULT_IR_IRTE_RESERVED: u8 = 0x24;
    pub const FAULT_IR_COMPAT_BLOCKED: u8 = 0x25;
    pub const FAULT_IR_SID_MISMATCH: u8 = 0x26;

    // SLPT entry bits.
    pub const SLPT_R: u64 = 1 << 0;
    pub const SLPT_W: u64 = 1 << 1;
    pub const SLPT_SNP: u64 = 1 << 11;
    const SLPT_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

    /// Decoded Intel VT-d `CAP` / `ECAP` register fields.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct VtdCaps {
        pub max_domains: u16,
        pub sagaw_39: bool,
        pub sagaw_48: bool,
        pub fro_offset: usize,
        pub nro_faults: usize,
        pub iro_offset: usize,
        pub caching_mode: bool,
        pub coherent_walk: bool,
        pub snoop_control: bool,
        pub qi: bool,
        pub ir: bool,
        pub eim: bool,
    }

    impl VtdCaps {
        /// Decode `CAP` (0x08) and `ECAP` (0x10) registers.
        pub const fn decode(cap: u64, ecap: u64) -> Self {
            let nd = (cap & 0x7) as u32;
            // ND: 0->16, 1->64, 2->256, 3->1024, 4->4096, 5->16384, 6->65536 (clamped to u16::MAX).
            let shift = 4 + 2 * nd;
            let max_domains = if shift >= 16 { u16::MAX } else { 1u16 << shift };
            let sagaw = ((cap >> 8) & 0x1F) as u8;
            let sagaw_39 = (sagaw & (1 << 1)) != 0;
            let sagaw_48 = (sagaw & (1 << 2)) != 0;
            let fro_offset = (((cap >> 24) & 0x3FF) as usize) * 16;
            let nro_faults = (((cap >> 40) & 0xFF) as usize) + 1;
            let caching_mode = ((cap >> 7) & 1) != 0;
            let coherent_walk = (ecap & ECAP_C) != 0;
            let qi = (ecap & ECAP_QI) != 0;
            let ir = (ecap & ECAP_IR) != 0;
            let eim = (ecap & ECAP_EIM) != 0;
            let snoop_control = ((ecap >> 7) & 1) != 0;
            let iro_offset = (((ecap >> 8) & 0x3FF) as usize) * 16;
            Self {
                max_domains,
                sagaw_39,
                sagaw_48,
                fro_offset,
                nro_faults,
                iro_offset,
                caching_mode,
                coherent_walk,
                snoop_control,
                qi,
                ir,
                eim,
            }
        }

        /// Pick supported SLPT depth (`4` for 48-bit AGAW, else `3` for 39-bit AGAW).
        pub const fn choose_levels(&self) -> Option<u8> {
            if self.sagaw_48 {
                Some(4)
            } else if self.sagaw_39 {
                Some(3)
            } else {
                None
            }
        }
    }

    /// Encode a 128-bit VT-d Root Entry pointing to a 4 KiB-aligned context table.
    pub const fn root_entry(context_table_pa: u64) -> (u64, u64) {
        ((context_table_pa & PAGE_MASK) | 1, 0)
    }

    /// Encode a 128-bit VT-d Context Entry for Second-Level translation.
    /// `levels` must be `3` (39-bit, `AW = 0b001`) or `4` (48-bit, `AW = 0b010`).
    pub const fn context_entry_slpt(slpt_pa: u64, domain_id: u16, levels: u8) -> (u64, u64) {
        // TranslationType = 0b00 (untranslated only), FPD = 0 (record faults), P = 1.
        let lo = (slpt_pa & PAGE_MASK) | 1;
        let aw: u64 = if levels == 4 { 0b010 } else { 0b001 };
        let hi = aw | ((domain_id as u64) << 8);
        (lo, hi)
    }

    /// Encode a non-present VT-d Context Entry (aborts all DMA with a fault).
    pub const fn context_entry_absent() -> (u64, u64) {
        (0, 0)
    }

    /// Build an IOTLB domain-selective invalidation register value.
    pub const fn iotlb_invalidate_domain(domain_id: u16) -> u64 {
        IOTLB_IVT | IOTLB_IIRG_DOMAIN | IOTLB_DR | IOTLB_DW | ((domain_id as u64) << 32)
    }

    /// Build a global IOTLB invalidation register value.
    pub const fn iotlb_invalidate_global() -> u64 {
        IOTLB_IVT | IOTLB_IIRG_GLOBAL | IOTLB_DR | IOTLB_DW
    }

    /// Build a domain-selective Context Cache invalidation command.
    pub const fn ccmd_invalidate_domain(domain_id: u16) -> u64 {
        CCMD_ICC | CCMD_CIRG_DOMAIN | (domain_id as u64)
    }

    /// Build a global Context Cache invalidation command.
    pub const fn ccmd_invalidate_global() -> u64 {
        CCMD_ICC | CCMD_CIRG_GLOBAL
    }

    pub fn max_iova_exclusive(levels: u8) -> Option<u64> {
        match levels {
            3 => Some(1u64 << 39),
            4 => Some(1u64 << 48),
            _ => None,
        }
    }

    /// Map a single 4 KiB page `iova -> pa` in a 3- or 4-level VT-d SLPT.
    #[allow(clippy::too_many_arguments)]
    pub fn slpt_map_4k(
        mem: &mut impl IommuTableMem,
        root_pa: u64,
        levels: u8,
        iova: u64,
        pa: u64,
        read: bool,
        write: bool,
        snoop: bool,
    ) -> Result<(), IommuMapError> {
        let max_va = max_iova_exclusive(levels).ok_or(IommuMapError::OutOfRange)?;
        if (iova & (PAGE_SIZE - 1)) != 0 || (pa & (PAGE_SIZE - 1)) != 0 {
            return Err(IommuMapError::Unaligned);
        }
        if iova >= max_va {
            return Err(IommuMapError::OutOfRange);
        }
        let mut table = root_pa;
        for level in (1..levels).rev() {
            let shift = 12 + usize::from(level) * 9;
            let idx = ((iova >> shift) & 0x1FF) as usize;
            let entry = mem.read_u64(table, idx);
            table = if (entry & (SLPT_R | SLPT_W)) != 0 {
                entry & SLPT_ADDR_MASK
            } else {
                let next = mem.alloc_table().ok_or(IommuMapError::OutOfMemory)?;
                mem.write_u64(table, idx, (next & SLPT_ADDR_MASK) | SLPT_R | SLPT_W);
                next
            };
        }
        if !read && !write {
            return Err(IommuMapError::OutOfRange);
        }
        let leaf_idx = ((iova >> 12) & 0x1FF) as usize;
        let existing = mem.read_u64(table, leaf_idx);
        if (existing & (SLPT_R | SLPT_W)) != 0 {
            return Err(IommuMapError::AlreadyMapped);
        }
        let mut pte = pa & SLPT_ADDR_MASK;
        if read {
            pte |= SLPT_R;
        }
        if write {
            pte |= SLPT_W;
        }
        if snoop {
            pte |= SLPT_SNP;
        }
        mem.write_u64(table, leaf_idx, pte);
        Ok(())
    }

    /// Look up the physical address mapped at `iova` in a VT-d SLPT, if present.
    pub fn slpt_lookup_4k(
        mem: &impl IommuTableMem,
        root_pa: u64,
        levels: u8,
        iova: u64,
    ) -> Option<u64> {
        let max_va = max_iova_exclusive(levels)?;
        if (iova & (PAGE_SIZE - 1)) != 0 || iova >= max_va {
            return None;
        }
        let mut table = root_pa;
        for level in (1..levels).rev() {
            let shift = 12 + usize::from(level) * 9;
            let idx = ((iova >> shift) & 0x1FF) as usize;
            let entry = mem.read_u64(table, idx);
            if (entry & (SLPT_R | SLPT_W)) == 0 {
                return None;
            }
            table = entry & SLPT_ADDR_MASK;
        }
        let leaf_idx = ((iova >> 12) & 0x1FF) as usize;
        let entry = mem.read_u64(table, leaf_idx);
        if (entry & (SLPT_R | SLPT_W)) == 0 {
            return None;
        }
        Some(entry & SLPT_ADDR_MASK)
    }

    /// Unmap a single 4 KiB page at `iova`, returning its previous `pa` if present.
    pub fn slpt_unmap_4k(
        mem: &mut impl IommuTableMem,
        root_pa: u64,
        levels: u8,
        iova: u64,
    ) -> Option<u64> {
        let max_va = max_iova_exclusive(levels)?;
        if (iova & (PAGE_SIZE - 1)) != 0 || iova >= max_va {
            return None;
        }
        let mut table = root_pa;
        for level in (1..levels).rev() {
            let shift = 12 + usize::from(level) * 9;
            let idx = ((iova >> shift) & 0x1FF) as usize;
            let entry = mem.read_u64(table, idx);
            if (entry & (SLPT_R | SLPT_W)) == 0 {
                return None;
            }
            table = entry & SLPT_ADDR_MASK;
        }
        let leaf_idx = ((iova >> 12) & 0x1FF) as usize;
        let entry = mem.read_u64(table, leaf_idx);
        if (entry & (SLPT_R | SLPT_W)) == 0 {
            return None;
        }
        mem.write_u64(table, leaf_idx, 0);
        Some(entry & SLPT_ADDR_MASK)
    }

    /// Translate `iova` through a VT-d SLPT, returning `(pa, read, write)`.
    pub fn slpt_translate(
        mem: &impl IommuTableMem,
        root_pa: u64,
        levels: u8,
        iova: u64,
    ) -> Option<(u64, bool, bool)> {
        let max_va = max_iova_exclusive(levels)?;
        if iova >= max_va {
            return None;
        }
        let mut table = root_pa;
        for level in (1..levels).rev() {
            let shift = 12 + usize::from(level) * 9;
            let idx = ((iova >> shift) & 0x1FF) as usize;
            let entry = mem.read_u64(table, idx);
            if (entry & (SLPT_R | SLPT_W)) == 0 {
                return None;
            }
            table = entry & SLPT_ADDR_MASK;
        }
        let leaf_idx = ((iova >> 12) & 0x1FF) as usize;
        let entry = mem.read_u64(table, leaf_idx);
        if (entry & (SLPT_R | SLPT_W)) == 0 {
            return None;
        }
        let pa = (entry & SLPT_ADDR_MASK) | (iova & (PAGE_SIZE - 1));
        Some((pa, (entry & SLPT_R) != 0, (entry & SLPT_W) != 0))
    }

    /// Recursively free all intermediate page tables and the root table of a
    /// VT-d SLPT (does not free leaf data pages).
    pub fn slpt_free_all(mem: &mut impl IommuTableMem, root_pa: u64, levels: u8) {
        fn free_level(mem: &mut impl IommuTableMem, table_pa: u64, level: u8) {
            if level > 1 {
                for idx in 0..512 {
                    let entry = mem.read_u64(table_pa, idx);
                    if (entry & (SLPT_R | SLPT_W)) != 0 {
                        free_level(mem, entry & SLPT_ADDR_MASK, level - 1);
                    }
                }
            }
            mem.free_table(table_pa);
        }
        if levels == 3 || levels == 4 {
            free_level(mem, root_pa, levels);
        }
    }

    /// Encode `IQA_REG` (`0x90`) for 128-bit descriptors (`DW = 0`) at
    /// 4 KiB-aligned `iq_pa` with queue size encoding `qs` (`2^(qs + 8)` entries).
    pub const fn iqa_reg(iq_pa: u64, qs: u8) -> u64 {
        (iq_pa & PAGE_MASK) | ((qs & 0x7) as u64)
    }

    /// Encode `IRTA_REG` (`0xB8`) at 4 KiB-aligned `irt_pa` with Extended
    /// Interrupt Mode (`eime`) and size encoding `size_enc` (`2^(size_enc + 1)`
    /// IRTEs).
    pub const fn irta_reg(irt_pa: u64, eime: bool, size_enc: u8) -> u64 {
        (irt_pa & PAGE_MASK) | (if eime { IRTA_EIME } else { 0 }) | ((size_enc & 0xF) as u64)
    }

    /// 128-bit QI Context-Cache Invalidate Descriptor (Global, `G = 0b01`).
    pub const fn qi_context_invalidate_global() -> (u64, u64) {
        (QI_TYPE_CONTEXT | (0b01 << 4), 0)
    }

    /// 128-bit QI Context-Cache Invalidate Descriptor (Domain-selective, `G = 0b10`).
    pub const fn qi_context_invalidate_domain(domain_id: u16) -> (u64, u64) {
        (
            QI_TYPE_CONTEXT | (0b10 << 4) | ((domain_id as u64) << 16),
            0,
        )
    }

    /// 128-bit QI IOTLB Invalidate Descriptor (Global, `G = 0b01`, `DW = 1`, `DR = 1`).
    pub const fn qi_iotlb_invalidate_global() -> (u64, u64) {
        (QI_TYPE_IOTLB | (0b01 << 4) | (1 << 6) | (1 << 7), 0)
    }

    /// 128-bit QI IOTLB Invalidate Descriptor (Domain-selective, `G = 0b10`, `DW = 1`, `DR = 1`).
    pub const fn qi_iotlb_invalidate_domain(domain_id: u16) -> (u64, u64) {
        (
            QI_TYPE_IOTLB | (0b10 << 4) | (1 << 6) | (1 << 7) | ((domain_id as u64) << 16),
            0,
        )
    }

    /// 128-bit QI Interrupt-Entry-Cache (IEC) Global Invalidate Descriptor (`G = 0`).
    pub const fn qi_iec_invalidate_global() -> (u64, u64) {
        (QI_TYPE_IEC, 0)
    }

    /// 128-bit QI Interrupt-Entry-Cache (IEC) Index-Selective Invalidate Descriptor
    /// (`G = 1`, invalidates `2^index_mask` entries starting at aligned `index`).
    pub const fn qi_iec_invalidate_index(index: u16, index_mask: u8) -> (u64, u64) {
        let lo =
            QI_TYPE_IEC | (1 << 4) | (((index_mask & 0x1F) as u64) << 27) | ((index as u64) << 32);
        (lo, 0)
    }

    /// 128-bit QI Invalidation Wait Descriptor (`SW = 1`, `FN = 1`, writes
    /// `status_data` to 4-byte-aligned `status_pa` upon completion).
    pub const fn qi_wait(status_pa: u64, status_data: u32) -> (u64, u64) {
        let lo = QI_TYPE_WAIT | (1 << 5) | (1 << 6) | ((status_data as u64) << 32);
        let hi = status_pa & !0x3;
        (lo, hi)
    }

    /// VT-d IRTE Delivery Mode (`DLM`, bits `[7:5]` of low 64 bits).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[repr(u8)]
    pub enum IrteDeliveryMode {
        Fixed = 0,
        LowestPriority = 1,
        Smi = 2,
        Nmi = 4,
        Init = 5,
        ExtInt = 7,
    }

    impl IrteDeliveryMode {
        const fn from_raw(raw: u8) -> Self {
            match raw & 0x7 {
                1 => Self::LowestPriority,
                2 => Self::Smi,
                4 => Self::Nmi,
                5 => Self::Init,
                7 => Self::ExtInt,
                _ => Self::Fixed,
            }
        }
    }

    /// VT-d IRTE Source-ID Validation Type (`SVT`, bits `[83:82]`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum SidVerify {
        /// No requester-ID verification (`SVT = 0b00, SQ = 0`).
        None,
        /// Exact 16-bit requester-ID verification (`SVT = 0b01, SQ = 0`).
        AllBits,
        /// Bus-range verification (`SVT = 0b10`, `StartBus = sid[15:8]`, `EndBus = sid[7:0]`).
        BusRange,
    }

    /// 128-bit Intel VT-d Interrupt Remapping Table Entry (Remapped Mode,
    /// Intel VT-d Architecture Spec §9.10 / Table 9-14).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct IrteConfig {
        pub present: bool,
        /// Physical Local APIC ID: 8-bit in xAPIC mode (`[47:40]`), 32-bit in
        /// x2APIC mode (`[63:32]`).
        pub dest_apic_id: u32,
        pub vector: u8,
        /// `false` = edge-triggered (`TM = 0`), `true` = level-triggered (`TM = 1`).
        pub level_triggered: bool,
        pub delivery_mode: IrteDeliveryMode,
        /// 16-bit Source-ID (`(bus << 8) | (dev << 3) | func`) or `(start_bus << 8) | end_bus`.
        pub sid: u16,
        pub svt: SidVerify,
    }

    impl IrteConfig {
        /// Encode this IRTE into `(lo, hi)` 64-bit words for `x2apic` (`IRTA.EIME`).
        pub const fn encode(self, x2apic: bool) -> (u64, u64) {
            if !self.present {
                return (0, 0);
            }
            let dst = if x2apic {
                (self.dest_apic_id as u64) << 32
            } else {
                ((self.dest_apic_id & 0xFF) as u64) << 40
            };
            let lo = 1u64
                | ((self.level_triggered as u64) << 4)
                | (((self.delivery_mode as u8) as u64) << 5)
                | ((self.vector as u64) << 16)
                | dst;
            let svt_bits: u64 = match self.svt {
                SidVerify::None => 0b00,
                SidVerify::AllBits => 0b01,
                SidVerify::BusRange => 0b10,
            };
            // SQ = 0 (bits [17:16] of hi) verifies all 16 SID bits when SVT = 0b01.
            let hi = (self.sid as u64) | (svt_bits << 18);
            (lo, hi)
        }

        /// Decode `(lo, hi)` 64-bit IRTE words under `x2apic` (`IRTA.EIME`).
        pub const fn decode(lo: u64, hi: u64, x2apic: bool) -> Self {
            let present = (lo & 1) != 0;
            let level_triggered = ((lo >> 4) & 1) != 0;
            let delivery_mode = IrteDeliveryMode::from_raw(((lo >> 5) & 0x7) as u8);
            let vector = ((lo >> 16) & 0xFF) as u8;
            let dest_apic_id = if x2apic {
                (lo >> 32) as u32
            } else {
                ((lo >> 40) & 0xFF) as u32
            };
            let sid = (hi & 0xFFFF) as u16;
            let svt = match (hi >> 18) & 0x3 {
                0b01 => SidVerify::AllBits,
                0b10 => SidVerify::BusRange,
                _ => SidVerify::None,
            };
            Self {
                present,
                dest_apic_id,
                vector,
                level_triggered,
                delivery_mode,
                sid,
                svt,
            }
        }
    }

    /// Encode a non-present IRTE (`P = 0`).
    pub const fn irte_absent() -> (u64, u64) {
        (0, 0)
    }

    /// Fixed-capacity bitmap allocator for 256 VT-d IRTE handles (`0..256`),
    /// supporting both single-slot and aligned contiguous multi-vector MSI blocks
    /// with zero heap allocation.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct IrteAllocator {
        used: [u64; 4],
    }

    impl Default for IrteAllocator {
        fn default() -> Self {
            Self::new()
        }
    }

    impl IrteAllocator {
        pub const fn new() -> Self {
            Self { used: [0; 4] }
        }

        pub const fn capacity(&self) -> usize {
            IRT_ENTRIES
        }

        pub fn is_allocated(&self, handle: u16) -> bool {
            let idx = usize::from(handle);
            if idx >= IRT_ENTRIES {
                return false;
            }
            (self.used[idx / 64] & (1u64 << (idx % 64))) != 0
        }

        fn set(&mut self, idx: usize, allocated: bool) {
            let mask = 1u64 << (idx % 64);
            if allocated {
                self.used[idx / 64] |= mask;
            } else {
                self.used[idx / 64] &= !mask;
            }
        }

        /// Total number of currently allocated IRTE handles.
        pub fn allocated_count(&self) -> usize {
            self.used.iter().map(|w| w.count_ones() as usize).sum()
        }

        /// Allocate one free IRTE handle.
        pub fn alloc(&mut self) -> Option<u16> {
            self.alloc_contiguous(1)
        }

        /// Allocate `count` contiguous free IRTE handles. When `count` is a
        /// power of two, the returned base handle is aligned to `count` so
        /// classic multi-vector MSI and index-selective IEC invalidation
        /// (`IM = log2(count)`) match naturally.
        pub fn alloc_contiguous(&mut self, count: usize) -> Option<u16> {
            if count == 0 || count > IRT_ENTRIES {
                return None;
            }
            let step = if count.is_power_of_two() { count } else { 1 };
            let mut base = 0usize;
            while base + count <= IRT_ENTRIES {
                if (base..base + count).all(|i| !self.is_allocated(i as u16)) {
                    for i in base..base + count {
                        self.set(i, true);
                    }
                    return Some(base as u16);
                }
                base += step;
            }
            None
        }

        /// Free one previously allocated IRTE handle. Returns `false` if out of
        /// range or not currently allocated.
        pub fn free(&mut self, handle: u16) -> bool {
            let idx = usize::from(handle);
            if idx >= IRT_ENTRIES || !self.is_allocated(handle) {
                return false;
            }
            self.set(idx, false);
            true
        }

        /// Find any currently unallocated (`P = 0`) IRTE handle without
        /// allocating it.
        pub fn find_unused(&self) -> Option<u16> {
            (0..IRT_ENTRIES as u16).find(|&h| !self.is_allocated(h))
        }
    }

    /// True if `reason` is an Intel VT-d Interrupt Remapping fault reason
    /// (`0x20..=0x26`, Intel VT-d Spec Table 7-1).
    pub const fn is_ir_fault_reason(reason: u8) -> bool {
        reason >= FAULT_IR_REQ_RESERVED && reason <= FAULT_IR_SID_MISMATCH
    }

    /// Human-readable description of a VT-d Interrupt Remapping fault reason.
    pub const fn ir_fault_reason_name(reason: u8) -> Option<&'static str> {
        match reason {
            FAULT_IR_REQ_RESERVED => Some("IR reserved field in interrupt request"),
            FAULT_IR_INDEX_OUT_OF_RANGE => Some("IR index out of range"),
            FAULT_IR_NOT_PRESENT => Some("IRTE not present"),
            FAULT_IR_ROOT_INVALID => Some("IRT root access error"),
            FAULT_IR_IRTE_RESERVED => Some("IRTE reserved field non-zero"),
            FAULT_IR_COMPAT_BLOCKED => Some("compatibility-format interrupt blocked (CFI=0)"),
            FAULT_IR_SID_MISMATCH => Some("IR Source-ID verification failure"),
            _ => None,
        }
    }

    /// Decoded 128-bit VT-d Fault Recording Register (`FRCD`) entry.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct VtdFaultRecord {
        pub is_read: bool,
        pub source_id: u16,
        pub reason: u8,
        pub address: u64,
    }

    impl VtdFaultRecord {
        /// Decode `(lo, hi)` of a VT-d `FRCD` register pair; returns `None` if
        /// the `F` (Fault, bit 63 of `hi`) bit is clear.
        pub const fn decode(lo: u64, hi: u64) -> Option<Self> {
            if (hi >> 63) == 0 {
                return None;
            }
            Some(Self {
                is_read: ((hi >> 62) & 1) != 0,
                source_id: (hi & 0xFFFF) as u16,
                reason: ((hi >> 32) & 0xFF) as u8,
                address: lo & PAGE_MASK,
            })
        }

        /// True if this fault record reports an Interrupt Remapping fault (`0x20..=0x26`).
        pub const fn is_ir_fault(&self) -> bool {
            is_ir_fault_reason(self.reason)
        }

        /// For an Interrupt Remapping fault, the 16-bit IRTE handle recorded in
        /// `FRCD_REG[63:48]`.
        pub const fn ir_fault_index(&self) -> u16 {
            (self.address >> 48) as u16
        }
    }
}

/// ARM SMMUv3 register offsets, capability decoding, linear Stream Table Entry
/// (`STE`), Stage-1 Context Descriptor (`CD`), AArch64 4 KiB Stage-1 page
/// table walker, Command Queue builders, and Event Queue decoder.
pub mod smmu {
    use super::{IommuMapError, IommuTableMem, PAGE_MASK, PAGE_SIZE};

    // SMMUv3 MMIO register offsets (ARM IHI 0070E).
    pub const REG_IDR0: usize = 0x0000;
    pub const REG_IDR1: usize = 0x0004;
    pub const REG_IDR5: usize = 0x0014;
    pub const REG_CR0: usize = 0x0020;
    pub const REG_CR0ACK: usize = 0x0024;
    pub const REG_CR1: usize = 0x0028;
    pub const REG_CR2: usize = 0x002C;
    pub const REG_GBPA: usize = 0x0044;
    pub const REG_GERROR: usize = 0x0060;
    pub const REG_GERRORN: usize = 0x0064;
    pub const REG_STRTAB_BASE: usize = 0x0080;
    pub const REG_STRTAB_BASE_CFG: usize = 0x0088;
    pub const REG_CMDQ_BASE: usize = 0x0090;
    pub const REG_CMDQ_PROD: usize = 0x0098;
    pub const REG_CMDQ_CONS: usize = 0x009C;
    pub const REG_EVENTQ_BASE: usize = 0x00A0;
    pub const REG_EVENTQ_PROD: usize = 0x00A8;
    pub const REG_EVENTQ_CONS: usize = 0x00AC;

    // CR0 bits.
    pub const CR0_SMMUEN: u32 = 1 << 0;
    pub const CR0_EVENTQEN: u32 = 1 << 2;
    pub const CR0_CMDQEN: u32 = 1 << 3;

    // CR1 table/queue cacheability & shareability: Inner Shareable, Write-Back.
    pub const CR1_DEFAULT: u32 = (3 << 10) | (1 << 8) | (1 << 6) | (3 << 4) | (1 << 2) | (1 << 0);

    // CR2: PTM=1 (participate in broadcast TLB maintenance not required; E2H=0).
    pub const CR2_PTM: u32 = 1 << 2;

    // GBPA: UPDATE (bit 31) | ABORT (bit 20) — abort all transactions if SMMUEN=0.
    pub const GBPA_UPDATE: u32 = 1 << 31;
    pub const GBPA_ABORT: u32 = 1 << 20;

    // Command opcodes.
    pub const CMD_CFGI_STE: u8 = 0x03;
    pub const CMD_CFGI_ALL: u8 = 0x04;
    pub const CMD_CFGI_CD: u8 = 0x05;
    pub const CMD_TLBI_NH_ALL: u8 = 0x10;
    pub const CMD_TLBI_NH_ASID: u8 = 0x11;
    pub const CMD_TLBI_NH_VA: u8 = 0x12;
    pub const CMD_TLBI_NSNH_ALL: u8 = 0x30;
    pub const CMD_SYNC: u8 = 0x46;

    // AArch64 4 KiB Stage-1 descriptor bits.
    const DESC_VALID: u64 = 1 << 0;
    const DESC_TABLE_OR_PAGE: u64 = 1 << 1;
    const DESC_ATTR_NORMAL_WB: u64 = 0 << 2; // MAIR0 index 0 = 0xFF
    const DESC_AP_RW: u64 = 0b00 << 6;
    const DESC_AP_RO: u64 = 0b10 << 6;
    const DESC_SH_ISH: u64 = 0b11 << 8;
    const DESC_AF: u64 = 1 << 10;
    const DESC_PXN: u64 = 1 << 53;
    const DESC_UXN: u64 = 1 << 54;
    const DESC_ADDR_MASK: u64 = 0x0000_FFFF_FFFF_F000;

    /// Decoded SMMUv3 hardware capabilities (`IDR0`, `IDR1`, `IDR5`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct SmmuCaps {
        pub s1p: bool,
        pub s2p: bool,
        pub ttf_aa64: bool,
        pub coherent: bool,
        pub two_level_strtab: bool,
        pub asid16: bool,
        pub sidsize: u8,
        pub oas_enc: u8,
        pub oas_bits: u8,
        pub cmdq_log2: u8,
        pub eventq_log2: u8,
    }

    impl SmmuCaps {
        /// Decode `IDR0`, `IDR1`, and `IDR5` 32-bit registers.
        pub const fn decode(idr0: u32, idr1: u32, idr5: u32) -> Self {
            let s2p = (idr0 & (1 << 0)) != 0;
            let s1p = (idr0 & (1 << 1)) != 0;
            let ttf_aa64 = ((idr0 >> 2) & 0b10) != 0;
            let coherent = (idr0 & (1 << 4)) != 0;
            let two_level_strtab = ((idr0 >> 27) & 0b11) == 0b01;
            let asid16 = (idr0 & (1 << 12)) != 0;
            let sidsize = (idr1 & 0x3F) as u8;
            let eventq_log2 = ((idr1 >> 16) & 0x1F) as u8;
            let cmdq_log2 = ((idr1 >> 21) & 0x1F) as u8;
            let oas_enc = (idr5 & 0x7) as u8;
            let oas_bits = match oas_enc {
                0 => 32,
                1 => 36,
                2 => 40,
                3 => 42,
                4 => 44,
                5 => 48,
                _ => 52,
            };
            Self {
                s1p,
                s2p,
                ttf_aa64,
                coherent,
                two_level_strtab,
                asid16,
                sidsize,
                oas_enc,
                oas_bits,
                cmdq_log2,
                eventq_log2,
            }
        }
    }

    /// Encode a 64-byte Stream Table Entry (`STE`) that aborts all DMA with an
    /// event-queue fault (`V = 1, Config = 0b000`).
    pub const fn ste_abort() -> [u64; 8] {
        [1, 0, 0, 0, 0, 0, 0, 0]
    }

    /// Encode a 64-byte `STE` configured for bypass (`V = 1, Config = 0b100`).
    pub const fn ste_bypass() -> [u64; 8] {
        [1 | (0b100 << 1), 0, 0, 0, 0, 0, 0, 0]
    }

    /// Encode a 64-byte `STE` configured for Stage-1 translation pointing to a
    /// 64-byte-aligned Context Descriptor (`CD`) at `cd_pa`.
    pub const fn ste_stage1(cd_pa: u64) -> [u64; 8] {
        // Word 0: V=1, Config=0b101 (Stage 1), S1Fmt=0b00 (linear),
        // S1ContextPtr[51:6] = cd_pa[51:6], S1CDMax=0 (single CD, no substreams).
        let w0 = 1 | (0b101 << 1) | (cd_pa & 0x000F_FFFF_FFFF_FFC0);
        // Word 1: S1DSS=0b10 (use CD0 for non-substreamed txns),
        // S1CIR=0b01 (WB), S1COR=0b01 (WB), S1CSH=0b11 (ISH), STRW=0b00 (NS-EL1).
        let w1 = 0b10 | (0b01 << 2) | (0b01 << 4) | (0b11 << 6);
        [w0, w1, 0, 0, 0, 0, 0, 0]
    }

    /// Encode a 64-byte Stage-1 Context Descriptor (`CD`) for 48-bit 4 KiB
    /// AArch64 translation rooted at `ttb0_pa` with `asid` and output address
    /// size encoding `ips_enc` (`IDR5.OAS`, e.g. `5` = 48-bit).
    pub const fn cd_stage1(ttb0_pa: u64, asid: u16, ips_enc: u8) -> [u64; 8] {
        // Word 0:
        //   T0SZ[5:0] = 16 (48-bit VA, 4-level 4 KiB walk starting at L0)
        //   TG0[7:6] = 0b00 (4 KiB granule)
        //   IR0[9:8] = 0b01 (WB-RA-WA)
        //   OR0[11:10] = 0b01 (WB-RA-WA)
        //   SH0[13:12] = 0b11 (Inner Shareable)
        //   EPD0[14] = 0 (enable TTBR0)
        //   ENDI[15] = 0 (little-endian)
        //   EPD1[30] = 1 (disable TTBR1)
        //   V[31] = 1 (valid)
        //   IPS[34:32] = ips_enc (capped to 5 = 48-bit)
        //   AFFD[35] = 0
        //   AA64[41] = 1 (AArch64 tables)
        //   R[45] = 1 (record faults in event queue)
        //   A[46] = 1 (abort faulting txns)
        //   ASET[47] = 0
        //   ASID[63:48] = asid
        let ips = if ips_enc > 5 { 5 } else { ips_enc } as u64;
        let w0 = 16u64
            | (0b01 << 8)
            | (0b01 << 10)
            | (0b11 << 12)
            | (1 << 30)
            | (1 << 31)
            | (ips << 32)
            | (1 << 41)
            | (1 << 45)
            | (1 << 46)
            | ((asid as u64) << 48);
        // Word 1: TTB0[51:4] (4 KiB aligned).
        let w1 = ttb0_pa & 0x000F_FFFF_FFFF_F000;
        // Word 3: MAIR0 (Attr0 = 0xFF Normal Inner/Outer Write-Back RW-Allocate).
        let w3 = 0x0000_00FFu64;
        [w0, w1, 0, w3, 0, 0, 0, 0]
    }

    /// Encode a 2-level Stream Table Level-1 descriptor (`L1STD`) pointing to
    /// an L2 STE array at `l2_pa` covering `2^span_log2` StreamIDs (`span = span_log2 + 1`).
    pub const fn strtab_l1_desc(l2_pa: u64, span_log2: u8) -> u64 {
        (l2_pa & 0x000F_FFFF_FFFF_FFC0) | ((span_log2 as u64 + 1) & 0x1F)
    }

    /// Map one 4 KiB page `iova -> pa` in a 4-level 48-bit AArch64 Stage-1 table.
    pub fn s1_map_4k(
        mem: &mut impl IommuTableMem,
        root_pa: u64,
        iova: u64,
        pa: u64,
        read: bool,
        write: bool,
    ) -> Result<(), IommuMapError> {
        if !read && !write {
            return Err(IommuMapError::OutOfRange);
        }
        if (iova & (PAGE_SIZE - 1)) != 0 || (pa & (PAGE_SIZE - 1)) != 0 {
            return Err(IommuMapError::Unaligned);
        }
        if iova >= (1u64 << 48) {
            return Err(IommuMapError::OutOfRange);
        }
        let mut table = root_pa;
        for level in (1..4u8).rev() {
            let shift = 12 + usize::from(level) * 9;
            let idx = ((iova >> shift) & 0x1FF) as usize;
            let entry = mem.read_u64(table, idx);
            table = if (entry & DESC_VALID) != 0 {
                entry & DESC_ADDR_MASK
            } else {
                let next = mem.alloc_table().ok_or(IommuMapError::OutOfMemory)?;
                mem.write_u64(
                    table,
                    idx,
                    (next & DESC_ADDR_MASK) | DESC_VALID | DESC_TABLE_OR_PAGE,
                );
                next
            };
        }
        let leaf_idx = ((iova >> 12) & 0x1FF) as usize;
        if (mem.read_u64(table, leaf_idx) & DESC_VALID) != 0 {
            return Err(IommuMapError::AlreadyMapped);
        }
        let ap = if write { DESC_AP_RW } else { DESC_AP_RO };
        let pte = (pa & DESC_ADDR_MASK)
            | DESC_VALID
            | DESC_TABLE_OR_PAGE
            | DESC_ATTR_NORMAL_WB
            | ap
            | DESC_SH_ISH
            | DESC_AF
            | DESC_PXN
            | DESC_UXN;
        mem.write_u64(table, leaf_idx, pte);
        Ok(())
    }

    /// Look up the physical address mapped at `iova` in a 4-level AArch64 Stage-1 table.
    pub fn s1_lookup_4k(mem: &impl IommuTableMem, root_pa: u64, iova: u64) -> Option<u64> {
        if (iova & (PAGE_SIZE - 1)) != 0 || iova >= (1u64 << 48) {
            return None;
        }
        let mut table = root_pa;
        for level in (1..4u8).rev() {
            let shift = 12 + usize::from(level) * 9;
            let idx = ((iova >> shift) & 0x1FF) as usize;
            let entry = mem.read_u64(table, idx);
            if (entry & DESC_VALID) == 0 {
                return None;
            }
            table = entry & DESC_ADDR_MASK;
        }
        let leaf_idx = ((iova >> 12) & 0x1FF) as usize;
        let entry = mem.read_u64(table, leaf_idx);
        if (entry & DESC_VALID) == 0 {
            return None;
        }
        Some(entry & DESC_ADDR_MASK)
    }

    /// Unmap one 4 KiB page at `iova` from a 4-level AArch64 Stage-1 table.
    pub fn s1_unmap_4k(mem: &mut impl IommuTableMem, root_pa: u64, iova: u64) -> Option<u64> {
        if (iova & (PAGE_SIZE - 1)) != 0 || iova >= (1u64 << 48) {
            return None;
        }
        let mut table = root_pa;
        for level in (1..4u8).rev() {
            let shift = 12 + usize::from(level) * 9;
            let idx = ((iova >> shift) & 0x1FF) as usize;
            let entry = mem.read_u64(table, idx);
            if (entry & DESC_VALID) == 0 {
                return None;
            }
            table = entry & DESC_ADDR_MASK;
        }
        let leaf_idx = ((iova >> 12) & 0x1FF) as usize;
        let entry = mem.read_u64(table, leaf_idx);
        if (entry & DESC_VALID) == 0 {
            return None;
        }
        mem.write_u64(table, leaf_idx, 0);
        Some(entry & DESC_ADDR_MASK)
    }

    /// Translate `iova` through a 4-level AArch64 Stage-1 table, returning
    /// `(pa, writable)`.
    pub fn s1_translate(mem: &impl IommuTableMem, root_pa: u64, iova: u64) -> Option<(u64, bool)> {
        if iova >= (1u64 << 48) {
            return None;
        }
        let mut table = root_pa;
        for level in (1..4u8).rev() {
            let shift = 12 + usize::from(level) * 9;
            let idx = ((iova >> shift) & 0x1FF) as usize;
            let entry = mem.read_u64(table, idx);
            if (entry & DESC_VALID) == 0 {
                return None;
            }
            table = entry & DESC_ADDR_MASK;
        }
        let leaf_idx = ((iova >> 12) & 0x1FF) as usize;
        let entry = mem.read_u64(table, leaf_idx);
        if (entry & DESC_VALID) == 0 {
            return None;
        }
        let pa = (entry & DESC_ADDR_MASK) | (iova & (PAGE_SIZE - 1));
        let writable = (entry & DESC_AP_RO) == 0;
        Some((pa, writable))
    }

    /// Recursively free all intermediate tables and root of a 4-level Stage-1 table.
    pub fn s1_free_all(mem: &mut impl IommuTableMem, root_pa: u64) {
        fn free_level(mem: &mut impl IommuTableMem, table_pa: u64, level: u8) {
            if level > 1 {
                for idx in 0..512 {
                    let entry = mem.read_u64(table_pa, idx);
                    if (entry & DESC_VALID) != 0 {
                        free_level(mem, entry & DESC_ADDR_MASK, level - 1);
                    }
                }
            }
            mem.free_table(table_pa);
        }
        free_level(mem, root_pa, 4);
    }

    /// Encode `CMD_CFGI_STE(sid, leaf)`.
    pub const fn cmd_cfgi_ste(stream_id: u32, leaf: bool) -> [u64; 2] {
        [
            (CMD_CFGI_STE as u64) | ((stream_id as u64) << 32),
            if leaf { 1 } else { 0 },
        ]
    }

    /// Encode `CMD_CFGI_ALL` (`Range = 31`).
    pub const fn cmd_cfgi_all() -> [u64; 2] {
        [CMD_CFGI_ALL as u64, 31]
    }

    /// Encode `CMD_CFGI_CD(sid, ssid=0, leaf=true)`.
    pub const fn cmd_cfgi_cd(stream_id: u32) -> [u64; 2] {
        [(CMD_CFGI_CD as u64) | ((stream_id as u64) << 32), 1]
    }

    /// Encode `CMD_TLBI_NH_ASID(asid)`.
    pub const fn cmd_tlbi_nh_asid(asid: u16) -> [u64; 2] {
        [(CMD_TLBI_NH_ASID as u64) | ((asid as u64) << 48), 0]
    }

    /// Encode `CMD_TLBI_NH_VA(asid, va)`.
    pub const fn cmd_tlbi_nh_va(asid: u16, va: u64) -> [u64; 2] {
        [
            (CMD_TLBI_NH_VA as u64) | ((asid as u64) << 48),
            va & PAGE_MASK,
        ]
    }

    /// Encode `CMD_TLBI_NSNH_ALL`.
    pub const fn cmd_tlbi_nsnh_all() -> [u64; 2] {
        [CMD_TLBI_NSNH_ALL as u64, 0]
    }

    /// Encode `CMD_SYNC` with `CS = 0b00` (no MSI/IRQ; poll `CMDQ_CONS`).
    pub const fn cmd_sync() -> [u64; 2] {
        [CMD_SYNC as u64, 0]
    }

    /// Decoded 32-byte SMMUv3 Event Queue record.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct SmmuEvent {
        pub code: u8,
        pub stream_id: u32,
        pub rnw: bool,
        pub input_addr: u64,
    }

    impl SmmuEvent {
        /// Decode a 32-byte (`[u64; 4]`) SMMUv3 Event Queue entry.
        pub const fn decode(raw: [u64; 4]) -> Self {
            Self {
                code: (raw[0] & 0xFF) as u8,
                stream_id: (raw[0] >> 32) as u32,
                rnw: ((raw[1] >> 33) & 1) != 0,
                input_addr: raw[2],
            }
        }
    }
}

/// AMD-Vi (AMD I/O Virtualization Technology): a unit's registers, device
/// table entries, the 4-level I/O page table, command buffer and event log
/// entries, and interrupt remapping table entries.
///
/// Layouts are those of the AMD I/O Virtualization Technology (IOMMU)
/// Specification (publication 48882), sections 2 and 3.
pub mod amdvi {
    use super::{IommuMapError, IommuTableMem, PAGE_SIZE};

    /// How much of a unit's register block NK maps: the control registers
    /// at its start through the pointer and status registers at `2000h`.
    pub const MMIO_SIZE: usize = 0x4000;

    pub const REG_DEV_TAB_BASE: usize = 0x0000;
    pub const REG_CMD_BUF_BASE: usize = 0x0008;
    pub const REG_EVT_LOG_BASE: usize = 0x0010;
    pub const REG_CONTROL: usize = 0x0018;
    /// Exclusion range base, with its enable and allow-all bits, and limit.
    pub const REG_EXCLUSION_BASE: usize = 0x0020;
    pub const REG_EXCLUSION_LIMIT: usize = 0x0028;
    pub const REG_EXT_FEATURES: usize = 0x0030;
    pub const REG_CMD_BUF_HEAD: usize = 0x2000;
    pub const REG_CMD_BUF_TAIL: usize = 0x2008;
    pub const REG_EVT_LOG_HEAD: usize = 0x2010;
    pub const REG_EVT_LOG_TAIL: usize = 0x2018;
    pub const REG_STATUS: usize = 0x2020;

    /// Control register bits. The interrupt enables stay clear: NK polls.
    pub const CTRL_IOMMU_EN: u64 = 1 << 0;
    pub const CTRL_HT_TUN_EN: u64 = 1 << 1;
    pub const CTRL_EVENT_LOG_EN: u64 = 1 << 2;
    pub const CTRL_PASS_PW: u64 = 1 << 8;
    pub const CTRL_RES_PASS_PW: u64 = 1 << 9;
    pub const CTRL_COHERENT: u64 = 1 << 10;
    pub const CTRL_ISOC: u64 = 1 << 11;
    pub const CTRL_CMD_BUF_EN: u64 = 1 << 12;
    /// Guest Virtual APIC Enable (`GAEn`): selects the 128-bit IRTE format.
    pub const CTRL_GA_EN: u64 = 1 << 17;
    /// x2APIC Mode Enable (`XTEn`): enables 32-bit x2APIC destination IDs in
    /// 128-bit GA IRTEs (`[31:8]` and `[127:120]`).
    pub const CTRL_XT_EN: u64 = 1 << 50;

    /// Status register bits. The overflow and interrupt bits clear when
    /// written 1; the two `RUN` bits are read-only.
    pub const STATUS_EVENT_OVERFLOW: u64 = 1 << 0;
    pub const STATUS_EVENT_LOG_INT: u64 = 1 << 1;
    pub const STATUS_EVENT_LOG_RUN: u64 = 1 << 3;
    pub const STATUS_CMD_BUF_RUN: u64 = 1 << 4;

    /// Extended Feature Register: x2APIC (`XTSup`), `INVALIDATE_IOMMU_ALL`
    /// (`IASup`), and Guest Virtual APIC (`GASup`, 128-bit IRTE format).
    pub const EFR_XT_SUP: u64 = 1 << 2;
    pub const EFR_IA_SUP: u64 = 1 << 6;
    pub const EFR_GA_SUP: u64 = 1 << 7;

    /// Capability header, the first register of the capability block in
    /// the unit's own PCI function: the Extended Feature Register exists,
    /// and the unit caches page table entries that are not present.
    pub const CAP_EFR_SUP: u32 = 1 << 27;
    pub const CAP_NP_CACHE: u32 = 1 << 26;

    /// True if `header` is the capability header of an IOMMU capability
    /// block: capability id `0Fh`, capability type `011b`.
    pub const fn cap_header_valid(header: u32) -> bool {
        (header & 0x0007_00FF) == 0x0003_000F
    }

    /// Bits `51:12` of a physical address, as table and ring pointers hold them.
    pub const PA_MASK: u64 = 0x000F_FFFF_FFFF_F000;

    /// 64-bit words in a device table entry.
    pub const DTE_WORDS: usize = 4;
    /// 64-bit words in a command or an event.
    pub const RING_ENTRY_WORDS: usize = 2;
    /// Entries in NK's command buffer and event log: one page, the
    /// shortest the base registers can name.
    pub const RING_ENTRIES: usize = 256;
    /// Entries in an interrupt remapping table NK builds: one for each
    /// vector a message can name with fixed delivery.
    pub const IRT_ENTRIES: usize = 256;

    /// The pages of a device table that reaches `max_source_id`.
    pub const fn dev_tab_pages(max_source_id: u16) -> usize {
        ((max_source_id as usize + 1) * DTE_WORDS * 8).div_ceil(PAGE_SIZE as usize)
    }

    /// The Device Table Base Address Register for a table of `pages` pages
    /// (1 to 512) at the page-aligned `pa`.
    pub const fn dev_tab_base(pa: u64, pages: usize) -> Option<u64> {
        if (pa & !PA_MASK) != 0 || pages == 0 || pages > 512 {
            return None;
        }
        Some(pa | (pages as u64 - 1))
    }

    /// The Command Buffer or Event Log Base Address Register for a ring of
    /// [`RING_ENTRIES`] at the page-aligned `pa`.
    pub const fn ring_base(pa: u64) -> Option<u64> {
        if (pa & !PA_MASK) != 0 {
            return None;
        }
        Some(pa | ((RING_ENTRIES.trailing_zeros() as u64) << 56))
    }

    /// What a head or tail pointer register holds for ring entry `index`.
    pub const fn ring_pointer(index: usize) -> u64 {
        ((index % RING_ENTRIES) as u64) << 4
    }

    /// The ring entry a head or tail pointer register names.
    pub const fn ring_index(pointer: u64) -> usize {
        ((pointer >> 4) as usize) % RING_ENTRIES
    }

    /// What a device table entry has the unit do with a device's fixed and
    /// arbitrated interrupt messages.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum DteInterrupts {
        /// Forward every interrupt as sent (`IV = 0`): what a unit NK does
        /// not remap interrupts on does.
        Forward,
        /// Abort them (`IV = 1`, `IntCtl = 00b`).
        Abort,
        /// Remap them through the table of [`IRT_ENTRIES`] at `table_pa`
        /// (`IV = 1`, `IntCtl = 10b`).
        Remap { table_pa: u64 },
    }

    /// A device table entry, as NK writes one.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Dte {
        /// The device's 4-level I/O page table and the domain it is cached
        /// under. `None`: every memory access the device makes is aborted.
        pub translation: Option<(u64, u16)>,
        pub interrupts: DteInterrupts,
        /// The `DTE setting` byte of the device's `IVHD` entry: the
        /// interrupt kinds firmware says the device raises, which are let
        /// through, and its `SysMgt` field.
        pub setting: u8,
    }

    impl Dte {
        /// The entry's four words. `V` and `TV` are always set: a clear
        /// `V` would forward the device's memory accesses untranslated.
        pub const fn encode(self) -> [u64; DTE_WORDS] {
            let mut q0 = (1 << 0) | (1 << 1);
            let mut q1 = (((self.setting >> 4) & 0x3) as u64) << 40;
            if let Some((root_pa, domain_id)) = self.translation {
                q0 |= (4 << 9) | (root_pa & PA_MASK) | PTE_IR | PTE_IW;
                q1 |= domain_id as u64;
            }
            let mut q2 = match self.interrupts {
                DteInterrupts::Forward => return [q0, q1, 0, 0],
                DteInterrupts::Abort => 1 << 0,
                DteInterrupts::Remap { table_pa } => {
                    (1 << 0)
                        | ((IRT_ENTRIES.trailing_zeros() as u64) << 1)
                        | (table_pa & 0x000F_FFFF_FFFF_FFC0)
                        | (0b10 << 60)
                }
            };
            // INITPass, EIntPass, NMIPass, then Lint0Pass and Lint1Pass.
            q2 |= ((self.setting & 0x07) as u64) << 56;
            q2 |= ((self.setting >> 6) as u64) << 62;
            [q0, q1, q2, 0]
        }
    }

    /// I/O page table entry bits: present, and the read and write
    /// permissions, which are the AND of those at every level.
    pub const PTE_PR: u64 = 1 << 0;
    pub const PTE_IR: u64 = 1 << 61;
    pub const PTE_IW: u64 = 1 << 62;
    /// The first address a 4-level table does not reach.
    pub const MAX_IOVA: u64 = 1 << 48;

    /// An entry that points at the level `next_level` table at `next_pa`.
    const fn pt_pointer(next_pa: u64, next_level: u8) -> u64 {
        (next_pa & PA_MASK) | PTE_PR | ((next_level as u64) << 9) | PTE_IR | PTE_IW
    }

    const fn pt_index(iova: u64, level: u8) -> usize {
        ((iova >> (12 + level as usize * 9)) & 0x1FF) as usize
    }

    /// The table of 4 KiB page entries that covers `iova`, if the tables
    /// above it exist.
    fn pt_leaf_table(mem: &impl IommuTableMem, root_pa: u64, iova: u64) -> Option<u64> {
        if (iova & (PAGE_SIZE - 1)) != 0 || iova >= MAX_IOVA {
            return None;
        }
        let mut table = root_pa;
        for level in (1..4u8).rev() {
            let entry = mem.read_u64(table, pt_index(iova, level));
            if (entry & PTE_PR) == 0 {
                return None;
            }
            table = entry & PA_MASK;
        }
        Some(table)
    }

    /// Map the 4 KiB page at `iova` to `pa` in the 4-level table at `root_pa`.
    pub fn pt_map_4k(
        mem: &mut impl IommuTableMem,
        root_pa: u64,
        iova: u64,
        pa: u64,
        read: bool,
        write: bool,
    ) -> Result<(), IommuMapError> {
        if (iova & (PAGE_SIZE - 1)) != 0 || (pa & (PAGE_SIZE - 1)) != 0 {
            return Err(IommuMapError::Unaligned);
        }
        if iova >= MAX_IOVA || (!read && !write) {
            return Err(IommuMapError::OutOfRange);
        }
        let mut table = root_pa;
        for level in (1..4u8).rev() {
            let index = pt_index(iova, level);
            let entry = mem.read_u64(table, index);
            table = if (entry & PTE_PR) != 0 {
                entry & PA_MASK
            } else {
                let next = mem.alloc_table().ok_or(IommuMapError::OutOfMemory)?;
                mem.write_u64(table, index, pt_pointer(next, level));
                next
            };
        }
        let index = pt_index(iova, 0);
        if (mem.read_u64(table, index) & PTE_PR) != 0 {
            return Err(IommuMapError::AlreadyMapped);
        }
        let mut pte = (pa & PA_MASK) | PTE_PR;
        if read {
            pte |= PTE_IR;
        }
        if write {
            pte |= PTE_IW;
        }
        mem.write_u64(table, index, pte);
        Ok(())
    }

    /// The physical page mapped at `iova`.
    pub fn pt_lookup_4k(mem: &impl IommuTableMem, root_pa: u64, iova: u64) -> Option<u64> {
        let table = pt_leaf_table(mem, root_pa, iova)?;
        let entry = mem.read_u64(table, pt_index(iova, 0));
        ((entry & PTE_PR) != 0).then_some(entry & PA_MASK)
    }

    /// Unmap the page at `iova`, giving the physical page it was mapped to.
    pub fn pt_unmap_4k(mem: &mut impl IommuTableMem, root_pa: u64, iova: u64) -> Option<u64> {
        let table = pt_leaf_table(mem, root_pa, iova)?;
        let entry = mem.read_u64(table, pt_index(iova, 0));
        if (entry & PTE_PR) == 0 {
            return None;
        }
        mem.write_u64(table, pt_index(iova, 0), 0);
        Some(entry & PA_MASK)
    }

    /// Free every table of the 4-level page table at `root_pa`.
    pub fn pt_free_all(mem: &mut impl IommuTableMem, root_pa: u64) {
        fn free_level(mem: &mut impl IommuTableMem, table_pa: u64, level: u8) {
            if level > 1 {
                for index in 0..512 {
                    let entry = mem.read_u64(table_pa, index);
                    if (entry & PTE_PR) != 0 {
                        free_level(mem, entry & PA_MASK, level - 1);
                    }
                }
            }
            mem.free_table(table_pa);
        }
        free_level(mem, root_pa, 4);
    }

    const fn command(opcode: u64, operand: u64, second: u64) -> [u64; RING_ENTRY_WORDS] {
        [(opcode << 60) | operand, second]
    }

    /// `COMPLETION_WAIT`: once every command before it has finished, store
    /// `value` at the 8-byte-aligned `store_pa`. Commands after it wait too.
    pub const fn cmd_completion_wait(store_pa: u64, value: u64) -> [u64; RING_ENTRY_WORDS] {
        command(
            0x1,
            (store_pa & 0x000F_FFFF_FFFF_FFF8) | (1 << 0) | (1 << 2),
            value,
        )
    }

    /// `INVALIDATE_DEVTAB_ENTRY`: forget the cached device table entry of `device_id`.
    pub const fn cmd_invalidate_devtab_entry(device_id: u16) -> [u64; RING_ENTRY_WORDS] {
        command(0x2, device_id as u64, 0)
    }

    /// `INVALIDATE_IOMMU_PAGES` for a whole domain: forget every cached
    /// translation and page directory entry under `domain_id`.
    pub const fn cmd_invalidate_domain_pages(domain_id: u16) -> [u64; RING_ENTRY_WORDS] {
        command(
            0x3,
            (domain_id as u64) << 32,
            0x7FFF_FFFF_FFFF_F000 | (1 << 0) | (1 << 1),
        )
    }

    /// `INVALIDATE_INTERRUPT_TABLE`: forget the cached interrupt remapping
    /// entries of `device_id`.
    pub const fn cmd_invalidate_interrupt_table(device_id: u16) -> [u64; RING_ENTRY_WORDS] {
        command(0x5, device_id as u64, 0)
    }

    /// `INVALIDATE_IOMMU_ALL`: forget everything cached. A command only
    /// where [`EFR_IA_SUP`] is set.
    pub const fn cmd_invalidate_all() -> [u64; RING_ENTRY_WORDS] {
        command(0x8, 0, 0)
    }

    /// Event code: a device's memory access or interrupt message was refused.
    pub const EVENT_IO_PAGE_FAULT: u8 = 0x2;

    /// An event log entry.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Event {
        pub code: u8,
        /// The source of the request, for the events that have one.
        pub device_id: u16,
        /// `RW` of an `IO_PAGE_FAULT`: the access was a write.
        pub write: bool,
        /// `I` of an `IO_PAGE_FAULT`: the request was an interrupt message.
        pub interrupt: bool,
        pub address: u64,
    }

    impl Event {
        pub const fn decode(raw: [u64; RING_ENTRY_WORDS]) -> Self {
            Self {
                code: (raw[0] >> 60) as u8,
                device_id: raw[0] as u16,
                write: (raw[0] & (1 << 53)) != 0,
                interrupt: (raw[0] & (1 << 51)) != 0,
                address: raw[1],
            }
        }
    }

    /// An interrupt remapping table entry that aborts the interrupt.
    pub const IRTE_ABSENT: u32 = 0;

    /// An interrupt remapping table entry (the 32-bit format) that
    /// delivers `vector`, fixed, to the processor whose APIC id is
    /// `destination`. `RqEoi` is clear: no EOI cycle is asked for, and
    /// the source of a level-triggered interrupt is told of its end by
    /// other means.
    pub const fn irte(vector: u8, destination: u8) -> u32 {
        (1 << 0) | ((destination as u32) << 8) | ((vector as u32) << 16)
    }

    /// Which 64-bit word of an interrupt remapping table holds entry `index`.
    pub const fn irte_word(index: u8) -> usize {
        index as usize / 2
    }

    /// `word` with entry `index`, one of the two it holds, replaced by `entry`.
    pub const fn irte_store(word: u64, index: u8, entry: u32) -> u64 {
        let shift = (index as u32 % 2) * 32;
        (word & !(0xFFFF_FFFF << shift)) | ((entry as u64) << shift)
    }

    /// A 128-bit GA / x2APIC interrupt remapping table entry (`GAEn = 1`,
    /// `XTEn = 1`, `GuestMode = 0`) that aborts the interrupt (`RemapEn = 0`).
    pub const IRTE_GA_ABSENT: [u64; 2] = [0, 0];

    /// A 128-bit GA / x2APIC interrupt remapping table entry (AMD IOMMU Spec
    /// 48882 §2.2.5.2, `GAEn = 1`, `XTEn = 1`, `GuestMode = 0`) that delivers
    /// `vector`, fixed, physical destination, to the processor whose 32-bit
    /// x2APIC ID is `destination`. `RqEoi` is clear.
    pub const fn irte_ga(vector: u8, destination: u32) -> [u64; 2] {
        let lo = (1u64 << 0) | (((destination & 0x00FF_FFFF) as u64) << 8);
        let hi = (vector as u64) | ((((destination >> 24) & 0xFF) as u64) << 56);
        [lo, hi]
    }

    /// Decode a 128-bit GA / x2APIC IRTE (`GuestMode = 0`), returning
    /// `Some((vector, destination))` if `RemapEn = 1` or `None` if absent.
    pub const fn irte_ga_decode(entry: [u64; 2]) -> Option<(u8, u32)> {
        if (entry[0] & 1) == 0 {
            return None;
        }
        let vector = (entry[1] & 0xFF) as u8;
        let lo_dest = ((entry[0] >> 8) & 0x00FF_FFFF) as u32;
        let hi_dest = ((entry[1] >> 56) & 0xFF) as u32;
        Some((vector, lo_dest | (hi_dest << 24)))
    }

    /// First 64-bit word index of 128-bit GA IRTE `index` inside a 4 KiB
    /// interrupt remapping table (256 entries * 16 bytes = 4096 bytes).
    pub const fn irte_ga_word(index: u8) -> usize {
        (index as usize) * 2
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;

    struct MockTables {
        next_pa: u64,
        tables: BTreeMap<u64, [u64; 512]>,
    }

    impl MockTables {
        fn new() -> Self {
            Self {
                next_pa: 0x0010_0000,
                tables: BTreeMap::new(),
            }
        }
    }

    impl IommuTableMem for MockTables {
        fn alloc_table(&mut self) -> Option<u64> {
            let pa = self.next_pa;
            self.next_pa += PAGE_SIZE;
            self.tables.insert(pa, [0u64; 512]);
            Some(pa)
        }

        fn read_u64(&self, table_pa: u64, index: usize) -> u64 {
            self.tables[&table_pa][index]
        }

        fn write_u64(&mut self, table_pa: u64, index: usize, value: u64) {
            self.tables.get_mut(&table_pa).unwrap()[index] = value;
        }

        fn free_table(&mut self, table_pa: u64) {
            assert!(self.tables.remove(&table_pa).is_some(), "double free");
        }
    }

    #[test]
    fn pci_bdf_from_pnp_and_requester_id() {
        let bdf = PciBdf::from_pnp(0, 1, (0x1F << 16) | 2).unwrap();
        assert_eq!(bdf.bus, 1);
        assert_eq!(bdf.device, 0x1F);
        assert_eq!(bdf.function, 2);
        assert_eq!(bdf.requester_id(), 0x01FA);
        assert_eq!(PciBdf::from_requester_id(0, 0x01FA), bdf);
        assert_eq!(PciBdf::from_requester_id(7, 0xFFFF).requester_id(), 0xFFFF);
        assert_eq!(bdf.devfn(), 0xFA);
        assert!(PciBdf::from_pnp(0, 0, u32::MAX).is_none());
        assert!(PciBdf::from_pnp(0, 0, 32 << 16).is_none());
        assert!(PciBdf::from_pnp(0, 0, (1 << 16) | 8).is_none());
    }

    #[test]
    fn iova_allocator_alloc_free_coalesce_and_reserve() {
        let mut alloc = IovaAllocator::new(0x8000_0000, 0x8010_0000).unwrap();
        assert!(alloc.reserve(0x8000_2000, 2)); // carve [0x2000, 0x4000)
        let a = alloc.alloc(2, u64::MAX, 1).unwrap();
        assert_eq!(a, 0x8000_0000);
        let b = alloc.alloc(3, u64::MAX, 1).unwrap();
        assert_eq!(b, 0x8000_4000);
        // Alignment to 4 pages (16 KiB)
        let c = alloc.alloc(1, u64::MAX, 4).unwrap();
        assert_eq!(c % (4 * PAGE_SIZE), 0);
        // Reject double-free and reserved free
        assert!(alloc.free(a, 2));
        assert!(!alloc.free(a, 2));
        assert!(alloc.free(b, 3));
        assert!(alloc.free(c, 1));
        // Coalesced [0x4000, 0x10_0000) can satisfy a large run.
        let big = alloc.alloc(200, u64::MAX, 1).unwrap();
        assert_eq!(big, 0x8000_4000);
        assert!(alloc.free(big, 200));
    }

    #[test]
    fn vtd_slpt_3level_and_4level_map_translate_unmap_free() {
        for levels in [3u8, 4u8] {
            let mut mem = MockTables::new();
            let root = mem.alloc_table().unwrap();
            vtd::slpt_map_4k(
                &mut mem,
                root,
                levels,
                0x8000_1000,
                0x0045_6000,
                true,
                true,
                true,
            )
            .unwrap();
            assert_eq!(
                vtd::slpt_map_4k(
                    &mut mem,
                    root,
                    levels,
                    0x8000_1000,
                    0x0045_6000,
                    true,
                    true,
                    false
                ),
                Err(IommuMapError::AlreadyMapped)
            );
            assert_eq!(
                vtd::slpt_translate(&mem, root, levels, 0x8000_1234),
                Some((0x0045_6234, true, true))
            );
            assert_eq!(
                vtd::slpt_unmap_4k(&mut mem, root, levels, 0x8000_1000),
                Some(0x0045_6000)
            );
            assert_eq!(vtd::slpt_translate(&mem, root, levels, 0x8000_1234), None);
            vtd::slpt_free_all(&mut mem, root, levels);
            assert!(mem.tables.is_empty(), "leaked page table frames");
        }
    }

    #[test]
    fn vtd_caps_and_fault_decode() {
        // QEMU intel-iommu default: ND=2 (256 domains), SAGAW=0b00010 (39-bit),
        // FRO=0x22 -> 0x220, NRO=0 (1 reg), IRO=0x10 -> 0x100.
        let cap = 2u64 | (0b00010 << 8) | (0x22 << 24);
        let ecap = vtd::ECAP_C | vtd::ECAP_QI | vtd::ECAP_IR | vtd::ECAP_EIM | (0x10 << 8);
        let caps = vtd::VtdCaps::decode(cap, ecap);
        assert_eq!(caps.max_domains, 256);
        assert!(caps.sagaw_39);
        assert!(!caps.sagaw_48);
        assert_eq!(caps.choose_levels(), Some(3));
        assert_eq!(caps.fro_offset, 0x220);
        assert_eq!(caps.iro_offset, 0x100);
        assert!(caps.coherent_walk);
        assert!(caps.qi);
        assert!(caps.ir);
        assert!(caps.eim);

        let rec =
            vtd::VtdFaultRecord::decode(0x8000_4000, (1 << 63) | (1 << 62) | (0x06 << 32) | 0x00FA)
                .unwrap();
        assert!(rec.is_read);
        assert_eq!(rec.reason, 0x06);
        assert!(!rec.is_ir_fault());
        assert_eq!(rec.source_id, 0x00FA);
        assert_eq!(rec.address, 0x8000_4000);
        assert!(vtd::VtdFaultRecord::decode(0x8000_4000, 0).is_none());

        // Interrupt remapping fault record carries handle in FRCD[63:48].
        let ir_rec = vtd::VtdFaultRecord::decode(
            0x002A_0000_0000_0000,
            (1 << 63) | (u64::from(vtd::FAULT_IR_SID_MISMATCH) << 32) | 0x00FA,
        )
        .unwrap();
        assert!(ir_rec.is_ir_fault());
        assert_eq!(ir_rec.reason, vtd::FAULT_IR_SID_MISMATCH);
        assert_eq!(ir_rec.ir_fault_index(), 0x002A);
        assert_eq!(ir_rec.source_id, 0x00FA);
        for reason in 0x20..=0x26 {
            assert!(vtd::is_ir_fault_reason(reason));
            assert!(vtd::ir_fault_reason_name(reason).is_some());
        }
        assert!(!vtd::is_ir_fault_reason(0x1F));
        assert!(!vtd::is_ir_fault_reason(0x27));
        assert!(vtd::ir_fault_reason_name(0x06).is_none());
    }

    #[test]
    fn vtd_qi_descriptors_and_ir_registers() {
        assert_eq!(vtd::iqa_reg(0x0012_3456, vtd::IQA_QS_256), 0x0012_3000);
        assert_eq!(
            vtd::irta_reg(0x0045_6789, false, vtd::IRT_SIZE_256),
            0x0045_6007
        );
        assert_eq!(
            vtd::irta_reg(0x0045_6000, true, vtd::IRT_SIZE_256),
            0x0045_6807
        );

        assert_eq!(vtd::qi_context_invalidate_global(), (0x11, 0));
        assert_eq!(vtd::qi_context_invalidate_domain(0x0015), (0x0015_0021, 0));
        assert_eq!(vtd::qi_iotlb_invalidate_global(), (0xD2, 0));
        assert_eq!(vtd::qi_iotlb_invalidate_domain(0x0007), (0x0007_00E2, 0));
        assert_eq!(vtd::qi_iec_invalidate_global(), (0x4, 0));
        assert_eq!(
            vtd::qi_iec_invalidate_index(0x0042, 3),
            (0x0000_0042_1800_0014, 0)
        );
        assert_eq!(
            vtd::qi_wait(0x00AB_CD03, 0xDEAD_BEEF),
            ((0xDEAD_BEEFu64 << 32) | 0x65, 0x00AB_CD00)
        );
    }

    #[test]
    fn vtd_irte_encode_decode_xapic_x2apic_and_sid_verify() {
        // xAPIC mode: 8-bit dest in bits [47:40].
        let cfg_xapic = vtd::IrteConfig {
            present: true,
            dest_apic_id: 0x05,
            vector: 0x61,
            level_triggered: true,
            delivery_mode: vtd::IrteDeliveryMode::Fixed,
            sid: 0x00FA,
            svt: vtd::SidVerify::AllBits,
        };
        let (lo, hi) = cfg_xapic.encode(false);
        assert_eq!(lo & 1, 1); // P=1
        assert_eq!((lo >> 4) & 1, 1); // TM=Level
        assert_eq!((lo >> 16) & 0xFF, 0x61); // Vector
        assert_eq!((lo >> 40) & 0xFF, 0x05); // xAPIC dest [47:40]
        assert_eq!((lo >> 32) & 0xFF, 0); // [39:32] reserved 0 in xAPIC
        assert_eq!(hi & 0xFFFF, 0x00FA); // SID
        assert_eq!((hi >> 16) & 0x3, 0); // SQ = 0
        assert_eq!((hi >> 18) & 0x3, 0b01); // SVT = AllBits
        assert_eq!(vtd::IrteConfig::decode(lo, hi, false), cfg_xapic);

        // x2APIC mode: 32-bit dest in bits [63:32].
        let cfg_x2apic = vtd::IrteConfig {
            present: true,
            dest_apic_id: 0x0001_0203,
            vector: 0x94,
            level_triggered: false,
            delivery_mode: vtd::IrteDeliveryMode::Fixed,
            sid: 0x0208,
            svt: vtd::SidVerify::BusRange,
        };
        let (lo2, hi2) = cfg_x2apic.encode(true);
        assert_eq!(lo2 >> 32, 0x0001_0203);
        assert_eq!((lo2 >> 4) & 1, 0); // TM=Edge
        assert_eq!((lo2 >> 16) & 0xFF, 0x94);
        assert_eq!(hi2 & 0xFFFF, 0x0208);
        assert_eq!((hi2 >> 18) & 0x3, 0b10); // SVT = BusRange
        assert_eq!(vtd::IrteConfig::decode(lo2, hi2, true), cfg_x2apic);

        // Non-present entry encodes to all zeroes.
        let absent = vtd::IrteConfig {
            present: false,
            ..cfg_x2apic
        };
        assert_eq!(absent.encode(true), vtd::irte_absent());
        assert!(!vtd::IrteConfig::decode(0, 0, true).present);
    }

    #[test]
    fn vtd_irte_allocator_single_contiguous_and_edge_cases() {
        let mut a = vtd::IrteAllocator::new();
        assert_eq!(a.capacity(), 256);
        assert_eq!(a.allocated_count(), 0);
        assert_eq!(a.alloc_contiguous(0), None);
        assert_eq!(a.alloc_contiguous(257), None);

        let h0 = a.alloc().unwrap();
        assert_eq!(h0, 0);
        assert!(a.is_allocated(0));
        // Power-of-two block of 4 must be aligned to 4 -> skips 0..4, returns 4.
        let h4 = a.alloc_contiguous(4).unwrap();
        assert_eq!(h4, 4);
        assert_eq!(h4 % 4, 0);
        assert_eq!(a.allocated_count(), 5);
        // Single alloc fills gap at 1.
        assert_eq!(a.alloc(), Some(1));
        // Freeing unallocated or out-of-range returns false.
        assert!(!a.free(2));
        assert!(!a.free(256));
        assert!(a.free(0));
        assert!(!a.free(0)); // double free rejected
        // Exhaust entire table cleanly.
        while a.alloc().is_some() {}
        assert_eq!(a.allocated_count(), 256);
        assert_eq!(a.find_unused(), None);
        assert_eq!(a.alloc(), None);
        assert!(a.free(42));
        assert_eq!(a.find_unused(), Some(42));
        assert_eq!(a.alloc(), Some(42));
    }

    #[test]
    fn smmu_stage1_map_translate_unmap_free_and_descriptors() {
        let mut mem = MockTables::new();
        let root = mem.alloc_table().unwrap();
        smmu::s1_map_4k(&mut mem, root, 0x8000_2000, 0x4123_4000, true, true).unwrap();
        smmu::s1_map_4k(&mut mem, root, 0x8000_3000, 0x4123_5000, true, false).unwrap();
        assert_eq!(
            smmu::s1_map_4k(&mut mem, root, 0x8000_4000, 0x4123_6000, false, false),
            Err(IommuMapError::OutOfRange)
        );
        assert_eq!(
            smmu::s1_lookup_4k(&mem, root, 0x8000_2000),
            Some(0x4123_4000)
        );
        assert_eq!(
            smmu::s1_translate(&mem, root, 0x8000_2ABC),
            Some((0x4123_4ABC, true))
        );
        assert_eq!(
            smmu::s1_translate(&mem, root, 0x8000_3010),
            Some((0x4123_5010, false))
        );
        assert_eq!(
            smmu::s1_unmap_4k(&mut mem, root, 0x8000_2000),
            Some(0x4123_4000)
        );
        assert_eq!(smmu::s1_translate(&mem, root, 0x8000_2000), None);
        smmu::s1_free_all(&mut mem, root);
        assert!(mem.tables.is_empty(), "leaked SMMU page table frames");

        let ste = smmu::ste_stage1(0x4000_1000);
        assert_eq!(ste[0] & 0xF, 1 | (0b101 << 1));
        assert_eq!(ste[0] & !0x3F, 0x4000_1000);
        let cd = smmu::cd_stage1(0x4000_2000, 7, 5);
        assert_eq!((cd[0] >> 48) as u16, 7);
        assert_eq!(cd[1], 0x4000_2000);
        let ev = smmu::SmmuEvent::decode([(0x10u64) | (0x00FAu64 << 32), 1 << 33, 0x8000_9000, 0]);
        assert_eq!(ev.code, 0x10);
        assert_eq!(ev.stream_id, 0x00FA);
        assert!(ev.rnw);
        assert_eq!(ev.input_addr, 0x8000_9000);
    }

    #[test]
    fn amdvi_registers() {
        assert_eq!(amdvi::dev_tab_pages(0), 1);
        assert_eq!(amdvi::dev_tab_pages(127), 1);
        assert_eq!(amdvi::dev_tab_pages(128), 2);
        assert_eq!(amdvi::dev_tab_pages(0x00FB), 2);
        assert_eq!(amdvi::dev_tab_pages(u16::MAX), 512);
        assert_eq!(amdvi::dev_tab_base(0x0020_0000, 512), Some(0x0020_01FF));
        assert_eq!(amdvi::dev_tab_base(0x0020_0000, 1), Some(0x0020_0000));
        assert_eq!(amdvi::dev_tab_base(0x0020_0800, 1), None);
        assert_eq!(amdvi::dev_tab_base(0x0020_0000, 0), None);
        assert_eq!(amdvi::dev_tab_base(0x0020_0000, 513), None);

        // 256 entries is length code 1000b, in bits 59:56.
        assert_eq!(amdvi::ring_base(0x0030_0000), Some(0x0800_0000_0030_0000));
        assert_eq!(amdvi::ring_base(0x0030_0100), None);
        assert_eq!(amdvi::ring_pointer(0), 0);
        assert_eq!(amdvi::ring_pointer(255), 0xFF0);
        assert_eq!(amdvi::ring_pointer(256), 0);
        assert_eq!(amdvi::ring_index(0xFF0), 255);
        assert_eq!(amdvi::ring_index(0x20), 2);

        assert!(amdvi::cap_header_valid(0x190B_640F));
        assert!(!amdvi::cap_header_valid(0x190B_6405));
        assert!(!amdvi::cap_header_valid(0x1909_640F));
    }

    #[test]
    fn amdvi_device_table_entries() {
        use amdvi::{Dte, DteInterrupts};

        // A device with nothing: valid, so its accesses are checked, with
        // no permission and no page table, and its interrupts aborted.
        let blocked = Dte {
            translation: None,
            interrupts: DteInterrupts::Abort,
            setting: 0,
        };
        assert_eq!(blocked.encode(), [0x3, 0, 0x1, 0]);

        // Where interrupts are not remapped only memory access is refused.
        let forward = Dte {
            interrupts: DteInterrupts::Forward,
            ..blocked
        };
        assert_eq!(forward.encode(), [0x3, 0, 0, 0]);

        // Attached: 4 levels, readable and writable, domain in the second word.
        let attached = Dte {
            translation: Some((0x0045_6000, 0x1234)),
            interrupts: DteInterrupts::Remap {
                table_pa: 0x0078_9000,
            },
            setting: 0,
        };
        assert_eq!(
            attached.encode(),
            [
                0x3 | (4 << 9) | 0x0045_6000 | (1 << 61) | (1 << 62),
                0x1234,
                0x1 | (8 << 1) | 0x0078_9000 | (0b10 << 60),
                0,
            ]
        );

        // Firmware's setting byte: INITPass, EIntPass, NMIPass, SysMgt,
        // Lint0Pass, Lint1Pass, each to its own field.
        let word = |setting: u8| Dte { setting, ..blocked }.encode();
        assert_eq!(word(1 << 0)[2], 0x1 | (1 << 56));
        assert_eq!(word(1 << 1)[2], 0x1 | (1 << 57));
        assert_eq!(word(1 << 2)[2], 0x1 | (1 << 58));
        assert_eq!(word(1 << 6)[2], 0x1 | (1 << 62));
        assert_eq!(word(1 << 7)[2], 0x1 | (1 << 63));
        assert_eq!(word(0b10 << 4), [0x3, 0b10 << 40, 0x1, 0]);
        // The reserved bit of the setting byte goes nowhere.
        assert_eq!(word(1 << 3), blocked.encode());
        // With interrupts forwarded the pass fields mean nothing and stay clear.
        let all = Dte {
            setting: 0xC7,
            ..forward
        };
        assert_eq!(all.encode()[2], 0);
    }

    #[test]
    fn amdvi_page_table_map_lookup_unmap_and_free() {
        let mut mem = MockTables::new();
        let root = mem.alloc_table().unwrap();

        amdvi::pt_map_4k(&mut mem, root, 0x8000_1000, 0x0045_6000, true, true).unwrap();
        amdvi::pt_map_4k(&mut mem, root, 0x8000_2000, 0x0045_7000, true, false).unwrap();
        assert_eq!(
            amdvi::pt_map_4k(&mut mem, root, 0x8000_1000, 0x0045_6000, true, true),
            Err(IommuMapError::AlreadyMapped)
        );
        assert_eq!(
            amdvi::pt_map_4k(&mut mem, root, 0x8000_3001, 0x0045_8000, true, true),
            Err(IommuMapError::Unaligned)
        );
        assert_eq!(
            amdvi::pt_map_4k(&mut mem, root, 1 << 48, 0x0045_8000, true, true),
            Err(IommuMapError::OutOfRange)
        );
        assert_eq!(
            amdvi::pt_map_4k(&mut mem, root, 0x8000_3000, 0x0045_8000, false, false),
            Err(IommuMapError::OutOfRange)
        );

        // Each level names the one below it and grants both permissions,
        // so the page entry alone decides; the page entry names level 0.
        let next_level = |entry: u64| (entry >> 9) & 0x7;
        let top = mem.read_u64(root, 0);
        assert_eq!(next_level(top), 3);
        assert_eq!(
            top & !amdvi::PA_MASK,
            amdvi::PTE_PR | (3 << 9) | amdvi::PTE_IR | amdvi::PTE_IW
        );
        let third = mem.read_u64(top & amdvi::PA_MASK, 2);
        assert_eq!(next_level(third), 2);
        let second = mem.read_u64(third & amdvi::PA_MASK, 0);
        assert_eq!(next_level(second), 1);
        let pages = second & amdvi::PA_MASK;
        assert_eq!(
            mem.read_u64(pages, 1),
            0x0045_6000 | amdvi::PTE_PR | amdvi::PTE_IR | amdvi::PTE_IW
        );
        assert_eq!(
            mem.read_u64(pages, 2),
            0x0045_7000 | amdvi::PTE_PR | amdvi::PTE_IR
        );

        assert_eq!(
            amdvi::pt_lookup_4k(&mem, root, 0x8000_1000),
            Some(0x0045_6000)
        );
        assert_eq!(amdvi::pt_lookup_4k(&mem, root, 0x8000_3000), None);
        assert_eq!(amdvi::pt_lookup_4k(&mem, root, 0x4000_0000_0000), None);
        assert_eq!(
            amdvi::pt_unmap_4k(&mut mem, root, 0x8000_1000),
            Some(0x0045_6000)
        );
        assert_eq!(amdvi::pt_unmap_4k(&mut mem, root, 0x8000_1000), None);
        assert_eq!(amdvi::pt_lookup_4k(&mem, root, 0x8000_1000), None);
        assert_eq!(
            amdvi::pt_lookup_4k(&mem, root, 0x8000_2000),
            Some(0x0045_7000)
        );

        amdvi::pt_free_all(&mut mem, root);
        assert!(mem.tables.is_empty());
    }

    #[test]
    fn amdvi_commands_events_and_interrupt_entries() {
        assert_eq!(
            amdvi::cmd_completion_wait(0x0012_3458, 0xCAFE_BABE_1234_5678),
            [(0x1 << 60) | 0x0012_3458 | 0x5, 0xCAFE_BABE_1234_5678]
        );
        assert_eq!(
            amdvi::cmd_invalidate_devtab_entry(0x0020),
            [(0x2 << 60) | 0x0020, 0]
        );
        assert_eq!(
            amdvi::cmd_invalidate_domain_pages(0x0007),
            [(0x3 << 60) | (0x0007 << 32), 0x7FFF_FFFF_FFFF_F003]
        );
        assert_eq!(
            amdvi::cmd_invalidate_interrupt_table(0x00A0),
            [(0x5 << 60) | 0x00A0, 0]
        );
        assert_eq!(amdvi::cmd_invalidate_all(), [0x8 << 60, 0]);

        // A write by 00:03.0 to a page it has no mapping for.
        let fault = amdvi::Event::decode([
            (0x2 << 60) | (1 << 53) | (0x0007 << 32) | 0x0018,
            0x8000_1000,
        ]);
        assert_eq!(
            fault,
            amdvi::Event {
                code: amdvi::EVENT_IO_PAGE_FAULT,
                device_id: 0x0018,
                write: true,
                interrupt: false,
                address: 0x8000_1000,
            }
        );
        // An interrupt message refused.
        let refused = amdvi::Event::decode([(0x2 << 60) | (1 << 51) | 0x00A0, 0xFEE0_0000]);
        assert!(refused.interrupt && !refused.write);
        assert_eq!(refused.device_id, 0x00A0);

        // RemapEn, RqEoi for a level line, destination, vector.
        assert_eq!(amdvi::irte(0x61, 0x02), 0x0061_0201);
        assert_eq!(amdvi::irte(0x94, 0x03), 0x0094_0301);
        assert_eq!(amdvi::IRTE_ABSENT & 1, 0);

        // Two entries to a word, the even one low.
        assert_eq!(amdvi::irte_word(0), 0);
        assert_eq!(amdvi::irte_word(1), 0);
        assert_eq!(amdvi::irte_word(0x61), 0x30);
        let word = amdvi::irte_store(0, 0x60, 0x1111_1111);
        let word = amdvi::irte_store(word, 0x61, 0x2222_2222);
        assert_eq!(word, 0x2222_2222_1111_1111);
        assert_eq!(
            amdvi::irte_store(word, 0x60, amdvi::IRTE_ABSENT),
            0x2222_2222_0000_0000
        );
    }

    #[test]
    fn amdvi_ga_x2apic_irte_encode_decode() {
        assert_eq!(amdvi::IRTE_GA_ABSENT, [0, 0]);
        assert_eq!(amdvi::irte_ga_decode(amdvi::IRTE_GA_ABSENT), None);
        assert_eq!(amdvi::irte_ga_word(0), 0);
        assert_eq!(amdvi::irte_ga_word(1), 2);
        assert_eq!(amdvi::irte_ga_word(255), 510);

        for (vec, dest) in [
            (0x30u8, 0u32),
            (0x61, 255),
            (0x62, 256),
            (0x94, 0x00FF_FFFF),
            (0xA5, 0xFF00_0000),
            (0xB0, 0x1234_5678),
            (0xFF, u32::MAX),
        ] {
            let entry = amdvi::irte_ga(vec, dest);
            // RemapEn=1, SupIOPF=0, IntType=0, RqEoi=0, DM=0, GuestMode=0, GATag=0.
            assert_eq!(entry[0] & 0xFF, 1);
            assert_eq!(entry[0] >> 32, 0);
            assert_eq!((entry[0] >> 8) & 0x00FF_FFFF, u64::from(dest & 0x00FF_FFFF));
            assert_eq!(entry[1] & 0xFF, u64::from(vec));
            assert_eq!((entry[1] >> 8) & 0x0000_FFFF_FFFF_FFFF, 0);
            assert_eq!(entry[1] >> 56, u64::from(dest >> 24));
            assert_eq!(amdvi::irte_ga_decode(entry), Some((vec, dest)));
        }
    }

    #[test]
    fn iova_allocator_widen_and_upper_window_preference() {
        // 32-bit device creates domain first, then a 24-bit legacy alias widens it.
        let mut alloc = IovaAllocator::for_limit(u64::from(u32::MAX)).unwrap();
        assert!(alloc.widen_for_limit(0x00FF_FFFF));
        // 32-bit allocation still comes from >= DEFAULT_IOVA_BASE, leaving legacy pool intact.
        let hi = alloc.alloc(2, u64::from(u32::MAX), 1).unwrap();
        assert!(hi >= DEFAULT_IOVA_BASE);
        // 24-bit legacy allocation comes from [LEGACY_IOVA_BASE, 16 MiB).
        let lo = alloc.alloc(2, 0x00FF_FFFF, 1).unwrap();
        assert!(lo >= LEGACY_IOVA_BASE && lo + 2 * PAGE_SIZE <= 0x0100_0000);
        // Gap [16 MiB, 2 GiB) is never allocated and cannot be freed.
        assert!(!alloc.free(0x0100_0000, 1));
        assert!(!alloc.free(0x4000_0000, 1));
        assert!(alloc.free(hi, 2));
        assert!(alloc.free(lo, 2));

        // Reverse order: 24-bit legacy device first, then 32-bit alias widens it.
        let mut rev = IovaAllocator::for_limit(0x00FF_FFFF).unwrap();
        assert!(rev.widen_for_limit(u64::MAX));
        let hi2 = rev.alloc(1, u64::MAX, 1).unwrap();
        assert!(hi2 >= DEFAULT_IOVA_BASE);
        let lo2 = rev.alloc(1, 0x00FF_FFFF, 1).unwrap();
        assert!(lo2 >= LEGACY_IOVA_BASE && lo2 + PAGE_SIZE <= 0x0100_0000);
        assert!(rev.free(hi2, 1));
        assert!(rev.free(lo2, 1));
    }

    struct MockBackend {
        groups: BTreeMap<PciBdf, MappingGroup>,
        reserved: BTreeMap<PciBdf, Vec<(u64, u64)>>,
        next_hw: u32,
        /// hw_domain -> (iova -> pa)
        mappings: BTreeMap<u32, BTreeMap<u64, u64>>,
        /// hw_domain -> attached BDFs
        attached: BTreeMap<u32, Vec<PciBdf>>,
        /// MappingGroup -> currently programmed hw_domain
        hw_group_domain: BTreeMap<MappingGroup, u32>,
        flushes: usize,
        fail_next_attach: bool,
    }

    impl MockBackend {
        fn new() -> Self {
            Self {
                groups: BTreeMap::new(),
                reserved: BTreeMap::new(),
                next_hw: 1,
                mappings: BTreeMap::new(),
                attached: BTreeMap::new(),
                hw_group_domain: BTreeMap::new(),
                flushes: 0,
                fail_next_attach: false,
            }
        }
    }

    impl IommuBackend for MockBackend {
        fn covers_bdf(&self, bdf: PciBdf) -> bool {
            self.groups.contains_key(&bdf)
        }

        fn mapping_group(&self, bdf: PciBdf) -> Option<MappingGroup> {
            self.groups.get(&bdf).copied()
        }

        fn max_iova_exclusive(&self) -> u64 {
            1u64 << 48
        }

        fn reserved_ranges_for(&self, bdf: PciBdf, out: &mut Vec<(u64, u64)>) -> bool {
            if let Some(ranges) = self.reserved.get(&bdf) {
                out.extend_from_slice(ranges);
            }
            true
        }

        fn create_domain(&mut self) -> Option<u32> {
            let id = self.next_hw;
            self.next_hw += 1;
            self.mappings.insert(id, BTreeMap::new());
            self.attached.insert(id, Vec::new());
            Some(id)
        }

        fn destroy_domain(&mut self, hw_domain: u32) {
            assert!(
                self.attached.get(&hw_domain).is_none_or(|v| v.is_empty()),
                "destroying domain with attached BDFs"
            );
            self.mappings.remove(&hw_domain);
            self.attached.remove(&hw_domain);
        }

        fn attach_bdf(&mut self, bdf: PciBdf, hw_domain: u32) -> bool {
            if self.fail_next_attach {
                self.fail_next_attach = false;
                return false;
            }
            let Some(&group) = self.groups.get(&bdf) else {
                return false;
            };
            // Mirror AMD-Vi / SMMUv3 hardware constraint: one MappingGroup
            // cannot be attached to two distinct hardware domains at once.
            if let Some(&existing) = self.hw_group_domain.get(&group)
                && existing != hw_domain
            {
                return false;
            }
            self.hw_group_domain.insert(group, hw_domain);
            let list = self.attached.get_mut(&hw_domain).unwrap();
            if !list.contains(&bdf) {
                list.push(bdf);
            }
            true
        }

        fn detach_bdf(&mut self, bdf: PciBdf) {
            let Some(&group) = self.groups.get(&bdf) else {
                return;
            };
            for (&hw_dom, list) in &mut self.attached {
                if let Some(pos) = list.iter().position(|&b| b == bdf) {
                    list.remove(pos);
                    let still_shared = list
                        .iter()
                        .any(|other| self.groups.get(other) == Some(&group));
                    if !still_shared && self.hw_group_domain.get(&group) == Some(&hw_dom) {
                        self.hw_group_domain.remove(&group);
                    }
                    break;
                }
            }
        }

        fn lookup_page(&self, hw_domain: u32, iova: u64) -> Option<u64> {
            self.mappings.get(&hw_domain)?.get(&iova).copied()
        }

        fn map_page(
            &mut self,
            hw_domain: u32,
            iova: u64,
            pa: u64,
            _read: bool,
            _write: bool,
        ) -> Result<(), IommuMapError> {
            let table = self
                .mappings
                .get_mut(&hw_domain)
                .ok_or(IommuMapError::OutOfRange)?;
            if table.contains_key(&iova) {
                return Err(IommuMapError::AlreadyMapped);
            }
            table.insert(iova, pa);
            Ok(())
        }

        fn unmap_page(&mut self, hw_domain: u32, iova: u64) -> Option<u64> {
            self.mappings.get_mut(&hw_domain)?.remove(&iova)
        }

        fn flush_domain(&mut self, _hw_domain: u32) {
            self.flushes += 1;
        }
    }

    #[test]
    fn coordinator_shares_default_domain_across_aliased_bdfs() {
        let bdf_a = PciBdf::new(0, 2, 0, 0).unwrap();
        let bdf_b = PciBdf::new(0, 2, 1, 0).unwrap();
        let bdf_other_unit = PciBdf::new(0, 3, 0, 0).unwrap();

        let shared_group = MappingGroup {
            unit: 0,
            id: 0x0100,
        };
        let other_unit_same_id = MappingGroup {
            unit: 1,
            id: 0x0100,
        };

        let mut backend = MockBackend::new();
        backend.groups.insert(bdf_a, shared_group);
        backend.groups.insert(bdf_b, shared_group);
        backend.groups.insert(bdf_other_unit, other_unit_same_id);
        // Device B has its own IVMD/RMRR region.
        backend
            .reserved
            .insert(bdf_b, alloc::vec![(0x000E_0000, 0x000E_1FFF)]);

        let mut coord = IommuCoordinator::new(backend);

        // First aliased device (32-bit) acquires default domain.
        let dom_a = coord
            .acquire_default_domain(bdf_a, u64::from(u32::MAX))
            .unwrap();
        // Second aliased device (24-bit legacy) behind the same source gets the SAME domain!
        let dom_b = coord.acquire_default_domain(bdf_b, 0x00FF_FFFF).unwrap();
        assert_eq!(dom_a, dom_b);

        // Device on a DIFFERENT unit with the same numeric source ID gets a distinct domain.
        let dom_other = coord
            .acquire_default_domain(bdf_other_unit, u64::from(u32::MAX))
            .unwrap();
        assert_ne!(dom_other, dom_a);

        // Device B's reserved pages were identity-mapped into the shared domain.
        let hw_a = coord.hw_domain(dom_a).unwrap();
        assert_eq!(
            coord.backend().lookup_page(hw_a, 0x000E_0000),
            Some(0x000E_0000)
        );
        assert_eq!(
            coord.backend().lookup_page(hw_a, 0x000E_1000),
            Some(0x000E_1000)
        );

        // Both 32-bit and 24-bit devices can map pages in the shared domain.
        let iova_a = coord
            .map_pages(dom_a, &[0x0040_0000], u64::from(u32::MAX), true, true)
            .unwrap();
        assert!(iova_a >= DEFAULT_IOVA_BASE);
        let iova_b = coord
            .map_pages(dom_b, &[0x0050_0000], 0x00FF_FFFF, true, true)
            .unwrap();
        assert!((LEGACY_IOVA_BASE..0x0100_0000).contains(&iova_b));

        // Duplicate acquire on bdf_a bumps its refcount; releasing once keeps it attached.
        assert_eq!(
            coord.acquire_default_domain(bdf_a, u64::from(u32::MAX)),
            Some(dom_a)
        );
        coord.release_default_domain(bdf_a, dom_a);
        assert!(coord.contains_domain(dom_a));
        assert!(!coord.destroy_domain(dom_a));

        // Releasing bdf_a's final reference detaches bdf_a, but hardware group stays attached for bdf_b!
        coord.release_default_domain(bdf_a, dom_a);
        assert!(coord.contains_domain(dom_a));
        assert_eq!(
            coord.backend().hw_group_domain.get(&shared_group),
            Some(&hw_a)
        );

        // Releasing bdf_b detaches the group and destroys the shared domain cleanly.
        coord.release_default_domain(bdf_b, dom_b);
        assert!(!coord.contains_domain(dom_a));
        assert_eq!(coord.backend().hw_group_domain.get(&shared_group), None);

        // Clean up the other unit's domain.
        coord.release_default_domain(bdf_other_unit, dom_other);
        assert!(!coord.contains_domain(dom_other));
    }

    #[test]
    fn coordinator_alias_join_failure_rolls_back_and_preserves_first_bdf() {
        let bdf_a = PciBdf::new(0, 4, 0, 0).unwrap();
        let bdf_b = PciBdf::new(0, 4, 1, 0).unwrap();
        let shared = MappingGroup {
            unit: 0,
            id: 0x0400,
        };

        let mut backend = MockBackend::new();
        backend.groups.insert(bdf_a, shared);
        backend.groups.insert(bdf_b, shared);
        // Simulate hardware attach failure when a legacy bdf_b tries to join
        // with an RMRR inside the default IOVA window.
        backend.reserved.insert(
            bdf_b,
            alloc::vec![
                (0x000F_0000, 0x000F_0FFF),
                (DEFAULT_IOVA_BASE, DEFAULT_IOVA_BASE + PAGE_SIZE - 1)
            ],
        );

        let mut coord = IommuCoordinator::new(backend);
        let dom_a = coord
            .acquire_default_domain(bdf_a, u64::from(u32::MAX))
            .unwrap();
        let hw_a = coord.hw_domain(dom_a).unwrap();

        coord.backend_mut().fail_next_attach = true;
        assert_eq!(coord.acquire_default_domain(bdf_b, 0x00FF_FFFF), None);
        // Newly mapped RMRR for bdf_b was rolled back, bdf_a stays live, and
        // the carved IOVA page at DEFAULT_IOVA_BASE was restored (no leak).
        assert_eq!(coord.backend().lookup_page(hw_a, 0x000F_0000), None);
        assert_eq!(coord.backend().lookup_page(hw_a, DEFAULT_IOVA_BASE), None);
        assert_eq!(coord.backend().hw_group_domain.get(&shared), Some(&hw_a));
        let restored_iova = coord
            .map_pages(dom_a, &[0x0040_0000], u64::from(u32::MAX), true, true)
            .unwrap();
        assert_eq!(restored_iova, DEFAULT_IOVA_BASE);
        assert!(coord.unmap_explicit_range(dom_a, restored_iova, 1));

        // Subsequent retry succeeds cleanly.
        assert_eq!(
            coord.acquire_default_domain(bdf_b, 0x00FF_FFFF),
            Some(dom_a)
        );
        assert_eq!(
            coord.backend().lookup_page(hw_a, 0x000F_0000),
            Some(0x000F_0000)
        );
        assert_eq!(
            coord.backend().lookup_page(hw_a, DEFAULT_IOVA_BASE),
            Some(DEFAULT_IOVA_BASE)
        );
        coord.release_default_domain(bdf_a, dom_a);
        coord.release_default_domain(bdf_b, dom_a);
        assert!(!coord.contains_domain(dom_a));
    }

    #[test]
    fn poll_until_wraparound_and_watchdog_and_start_rollback() {
        use poll::{
            ANSWER_MICROS, StallAction, UnitPhase, UnitWatchdog, WaitResult, poll_until,
            start_all_units,
        };

        // Immediate completion works even with timeout = 0.
        let mut clock = 100u64;
        assert_eq!(poll_until(0, || clock, || true), WaitResult::Completed);

        // Completes right on deadline wraparound across u64::MAX.
        clock = u64::MAX - 5;
        let mut checks = 0u32;
        assert_eq!(
            poll_until(
                10,
                || {
                    clock = clock.wrapping_add(4);
                    clock
                },
                || {
                    checks += 1;
                    checks >= 3
                }
            ),
            WaitResult::Completed
        );

        // Stalled hardware times out after ANSWER_MICROS (including across u64::MAX wrap).
        clock = u64::MAX - 500_000;
        assert_eq!(
            poll_until(
                ANSWER_MICROS,
                || {
                    clock = clock.wrapping_add(250_000);
                    clock
                },
                || false
            ),
            WaitResult::TimedOut
        );

        // UnitWatchdog classifies startup stall as AbandonStartup and transitions to Abandoned.
        let mut wd = UnitWatchdog::new();
        assert_eq!(wd.phase(), UnitPhase::Starting);
        assert_eq!(wd.on_wait(WaitResult::Completed), Ok(()));
        assert_eq!(
            wd.on_wait(WaitResult::TimedOut),
            Err(StallAction::AbandonStartup)
        );
        assert_eq!(wd.phase(), UnitPhase::Abandoned);
        // Once abandoned, mark_running is ignored.
        wd.mark_running();
        assert_eq!(wd.phase(), UnitPhase::Abandoned);

        // Running unit classifies stall as BugcheckRunning.
        let mut running = UnitWatchdog::new();
        running.mark_running();
        assert_eq!(running.phase(), UnitPhase::Running);
        assert_eq!(running.on_wait(WaitResult::Completed), Ok(()));
        assert_eq!(
            running.on_wait(WaitResult::TimedOut),
            Err(StallAction::BugcheckRunning)
        );

        // Multi-unit startup rollback runs in reverse order 2 -> 1 -> 0 when unit 2 stalls.
        struct SimUnit {
            id: usize,
            stalls_on_start: bool,
            enabled: bool,
            watchdog: UnitWatchdog,
        }
        let mut units = alloc::vec![
            SimUnit {
                id: 0,
                stalls_on_start: false,
                enabled: false,
                watchdog: UnitWatchdog::new(),
            },
            SimUnit {
                id: 1,
                stalls_on_start: false,
                enabled: false,
                watchdog: UnitWatchdog::new(),
            },
            SimUnit {
                id: 2,
                stalls_on_start: true,
                enabled: false,
                watchdog: UnitWatchdog::new(),
            },
            SimUnit {
                id: 3,
                stalls_on_start: false,
                enabled: false,
                watchdog: UnitWatchdog::new(),
            },
        ];
        let mut rolled_back = Vec::new();
        let res = start_all_units(
            &mut units,
            |_idx, u| {
                u.enabled = true;
                let mut t = 0u64;
                let outcome = poll_until(
                    ANSWER_MICROS,
                    || {
                        t += 500_000;
                        t
                    },
                    || !u.stalls_on_start,
                );
                u.watchdog.on_wait(outcome).is_ok()
            },
            |idx, u| {
                u.enabled = false;
                u.watchdog.mark_abandoned();
                rolled_back.push(idx);
            },
        );
        assert_eq!(res, Err(2));
        assert_eq!(rolled_back, alloc::vec![2, 1, 0]);
        assert!(units.iter().all(|u| !u.enabled));
        assert_eq!(units[0].watchdog.phase(), UnitPhase::Abandoned);
        assert_eq!(units[1].watchdog.phase(), UnitPhase::Abandoned);
        assert_eq!(units[2].watchdog.phase(), UnitPhase::Abandoned);
        // Unit 3 was never started.
        assert_eq!(units[3].id, 3);
        assert_eq!(units[3].watchdog.phase(), UnitPhase::Starting);

        // Clean startup across all units followed by post-startup stall on VT-d / AMD-Vi / SMMUv3
        // protocol registers classifies every backend's stall as BugcheckRunning.
        for backend in ["VT-d", "AMD-Vi", "SMMUv3"] {
            let mut wd_unit = UnitWatchdog::new();
            let ticks = core::cell::Cell::new(0u64);
            let init_wait = poll_until(
                ANSWER_MICROS,
                || {
                    let next = ticks.get() + 100;
                    ticks.set(next);
                    next
                },
                || ticks.get() >= 200,
            );
            assert_eq!(wd_unit.on_wait(init_wait), Ok(()), "{backend} init");
            wd_unit.mark_running();
            let runtime_stall = poll_until(
                ANSWER_MICROS,
                || {
                    let next = ticks.get() + 500_000;
                    ticks.set(next);
                    next
                },
                || false,
            );
            assert_eq!(
                wd_unit.on_wait(runtime_stall),
                Err(StallAction::BugcheckRunning),
                "{backend} runtime stall"
            );
        }
        assert!(WaitResult::Completed.is_completed());
        assert!(!WaitResult::TimedOut.is_completed());
        assert_eq!(UnitWatchdog::default().phase(), UnitPhase::Starting);
    }

    #[test]
    fn coordinator_explicit_contiguous_chunk_unmap_and_fault_reporting() {
        let bdf = PciBdf::new(0, 1, 0, 0).unwrap();
        let bdf2 = PciBdf::new(0, 1, 1, 0).unwrap();
        let unknown = PciBdf::new(0, 9, 0, 0).unwrap();
        let mut backend = MockBackend::new();
        backend.groups.insert(bdf, MappingGroup { unit: 0, id: 1 });
        backend.groups.insert(bdf2, MappingGroup { unit: 0, id: 2 });
        let mut coord = IommuCoordinator::new(backend);

        let dom = coord.create_domain(u64::from(u32::MAX)).unwrap();
        assert!(coord.attach_bdf(dom, bdf));
        assert!(!coord.attach_bdf(dom, unknown));
        assert!(!coord.attach_bdf(999, bdf));
        assert!(coord.set_fault_reporting_for_bdf(bdf, false));
        assert!(!coord.set_fault_reporting_for_bdf(unknown, true));
        assert!(coord.flush_domain(dom));
        assert!(!coord.flush_domain(999));

        // Contiguous mapping in explicit range + rollback on map failure.
        let iova = coord
            .map_contiguous_in_range(
                dom,
                0x0040_0000,
                3,
                DEFAULT_IOVA_BASE,
                DEFAULT_IOVA_BASE + 0x10_0000,
                true,
                true,
            )
            .unwrap();
        assert_eq!(iova, DEFAULT_IOVA_BASE);
        assert_eq!(
            coord.map_contiguous_in_range(dom, 0x0040_0000, 0, 0, u64::MAX, true, true),
            None
        );
        assert_eq!(
            coord.map_contiguous_in_range(dom, 0x0040_0000, 1, 0, u64::MAX, false, false),
            None
        );

        // Unmap in chunks across two calls.
        let mut pas = [0u64; 2];
        assert_eq!(
            coord.unmap_chunk(dom, iova, 0, 2, 3, &mut pas),
            Some((true, 2))
        );
        assert_eq!(pas, [0x0040_0000, 0x0040_1000]);
        let mut pas2 = [0u64; 2];
        assert_eq!(
            coord.unmap_chunk(dom, iova, 2, 3, 3, &mut pas2),
            Some((true, 1))
        );
        assert_eq!(pas2[0], 0x0040_2000);
        assert_eq!(coord.unmap_chunk(999, iova, 0, 1, 1, &mut pas2), None);

        // Explicit logical mapping, error validation, rollback on conflict, and unmap.
        let exp_base = DEFAULT_IOVA_BASE + 0x20_0000;
        coord
            .map_explicit_pages(dom, exp_base, &[0x0050_0000, 0x0050_1000], true, true)
            .unwrap();
        // Conflicting second page rolls back first page cleanly.
        assert_eq!(
            coord.map_explicit_pages(
                dom,
                exp_base - PAGE_SIZE,
                &[0x0060_0000, 0x0060_1000],
                true,
                true,
            ),
            Err(IommuMapError::AlreadyMapped)
        );
        let hw = coord.hw_domain(dom).unwrap();
        assert_eq!(coord.backend().lookup_page(hw, exp_base - PAGE_SIZE), None);
        assert_eq!(
            coord.map_explicit_pages(dom, exp_base + 1, &[0x0060_0000], true, true),
            Err(IommuMapError::Unaligned)
        );
        assert_eq!(
            coord.map_explicit_pages(dom, exp_base, &[], true, true),
            Err(IommuMapError::OutOfRange)
        );
        assert_eq!(
            coord.map_explicit_pages(dom, exp_base, &[0x0060_0000], false, false),
            Err(IommuMapError::OutOfRange)
        );
        assert_eq!(
            coord.map_explicit_pages(dom, 1u64 << 48, &[0x0060_0000], true, true),
            Err(IommuMapError::OutOfRange)
        );
        assert!(!coord.unmap_explicit_range(dom, exp_base, 0));
        assert!(!coord.unmap_explicit_range(dom, exp_base + 1, 1));
        assert!(!coord.unmap_explicit_range(dom, 1u64 << 48, 1));
        assert!(!coord.unmap_explicit_range(999, exp_base, 1));
        assert!(coord.unmap_explicit_range(dom, exp_base, 2));

        // Moving bdf to a second domain, detaching, and destroying domains.
        let dom2 = coord.create_domain(u64::from(u32::MAX)).unwrap();
        // Attach bdf2 to dom, then re-attach bdf2 to dom2 (removes it from dom's list).
        assert!(coord.attach_bdf(dom, bdf2));
        coord.backend_mut().detach_bdf(bdf2);
        assert!(coord.attach_bdf(dom2, bdf2));
        assert!(coord.detach_bdf_from(dom2, bdf2));

        // Rollback in map_pages_with and map_contiguous_in_range when page 1 fails in backend.
        let next_iova = coord
            .map_pages(dom2, &[0x0040_0000], u64::from(u32::MAX), true, true)
            .unwrap();
        assert!(coord.unmap_explicit_range(dom2, next_iova, 1));
        let hw2 = coord.hw_domain(dom2).unwrap();
        // Pre-populate second page in backend so 2-page map_pages and map_contiguous_in_range roll back.
        coord
            .backend_mut()
            .map_page(hw2, next_iova + PAGE_SIZE, 0x0090_0000, true, true)
            .unwrap();
        assert_eq!(
            coord.map_pages(
                dom2,
                &[0x0040_0000, 0x0040_1000],
                u64::from(u32::MAX),
                true,
                true
            ),
            None
        );
        assert_eq!(coord.backend().lookup_page(hw2, next_iova), None);
        assert_eq!(
            coord.map_contiguous_in_range(dom2, 0x0040_0000, 2, 0, u64::from(u32::MAX), true, true),
            None
        );
        assert_eq!(coord.backend().lookup_page(hw2, next_iova), None);
        assert_eq!(
            coord.map_pages(dom2, &[], u64::from(u32::MAX), true, true),
            None
        );
        coord.backend_mut().unmap_page(hw2, next_iova + PAGE_SIZE);

        // attach_bdf with existing matching identity RMRR succeeds; conflicting RMRR fails & rolls back.
        let bdf3 = PciBdf::new(0, 1, 2, 0).unwrap();
        coord
            .backend_mut()
            .groups
            .insert(bdf3, MappingGroup { unit: 0, id: 3 });
        coord
            .backend_mut()
            .reserved
            .insert(bdf3, alloc::vec![(0x000D_0000, 0x000D_0FFF)]);
        coord
            .backend_mut()
            .map_page(hw2, 0x000D_0000, 0x000D_0000, true, true)
            .unwrap();
        assert!(coord.attach_bdf(dom2, bdf3));
        assert!(coord.detach_bdf_from(dom2, bdf3));
        coord.backend_mut().unmap_page(hw2, 0x000D_0000);
        coord
            .backend_mut()
            .map_page(hw2, 0x000D_0000, 0x000E_0000, true, true)
            .unwrap();
        assert!(!coord.attach_bdf(dom2, bdf3));
        // Invalid (inverted) RMRR range fails attach cleanly.
        coord
            .backend_mut()
            .reserved
            .insert(bdf3, alloc::vec![(0x000E_0000, 0x000D_0000)]);
        assert!(!coord.attach_bdf(dom2, bdf3));

        // acquire_default_domain initial attach failure destroys domain cleanly,
        // and joining a group where existing BDF has RMRR reserves it.
        let bdf4 = PciBdf::new(0, 5, 0, 0).unwrap();
        let bdf5 = PciBdf::new(0, 5, 1, 0).unwrap();
        let g5 = MappingGroup { unit: 0, id: 5 };
        coord.backend_mut().groups.insert(bdf4, g5);
        coord.backend_mut().groups.insert(bdf5, g5);
        coord
            .backend_mut()
            .reserved
            .insert(bdf4, alloc::vec![(0x000C_0000, 0x000C_0FFF)]);
        coord.backend_mut().fail_next_attach = true;
        assert_eq!(
            coord.acquire_default_domain(bdf4, u64::from(u32::MAX)),
            None
        );
        let dom5 = coord
            .acquire_default_domain(bdf4, u64::from(u32::MAX))
            .unwrap();
        assert_eq!(coord.acquire_default_domain(bdf5, 0x00FF_FFFF), Some(dom5));
        coord.release_default_domain(bdf4, 999); // wrong domain ignored
        coord.release_default_domain(bdf4, dom5);
        coord.release_default_domain(bdf5, dom5);
        assert!(!coord.contains_domain(dom5));

        assert!(!coord.destroy_domain(dom)); // bdf still attached
        assert!(coord.detach_bdf_from(dom, bdf));
        assert!(!coord.detach_bdf_from(dom, bdf));
        assert!(!coord.detach_bdf_from(dom, unknown));
        assert!(!coord.detach_bdf_from(999, bdf));
        assert!(coord.destroy_domain(dom));
        assert!(!coord.destroy_domain(dom));
        assert!(coord.destroy_domain(dom2));
    }

    #[test]
    fn vtd_smmu_and_iova_helpers_cover_encoders_lookups_and_edge_cases() {
        // IovaAllocator edge cases: widen upward, reserve splits/trims, alignment & double-free.
        assert!(IovaAllocator::new(0x2000, 0x1000).is_none());
        let mut alloc = IovaAllocator::for_limit(0x0080_0000 - 1).unwrap();
        assert!(alloc.widen_for_limit(0x00FF_FFFF)); // extend legacy window upward
        assert!(alloc.widen_for_limit(0x0080_0000 - 1)); // already covered
        assert!(alloc.widen_for_limit(u64::from(u32::MAX))); // add default window
        assert!(alloc.reserve(0x0030_0000, 4)); // split middle
        assert!(alloc.reserve(0x0030_3000, 2)); // trim head
        assert!(alloc.reserve(0x002F_F000, 2)); // trim tail
        assert!(alloc.reserve(0x0000_0000, 1)); // outside window is no-op
        assert!(!alloc.free(0x0030_0001, 1)); // unaligned
        assert!(!alloc.free(0x0030_0000, 0)); // zero pages
        assert!(!alloc.free(0x1000, 1)); // outside window
        let a = alloc
            .alloc_in_range(2, 0x0020_1000, 0x00FF_FFFF, 2)
            .unwrap();
        assert_eq!(a % (2 * PAGE_SIZE), 0);
        assert!(alloc.free(a, 2));
        assert!(!alloc.free(a, 2)); // double free rejected
        assert!(alloc.alloc_in_range(0, 0, u64::MAX, 1).is_none());
        assert!(alloc.alloc_in_range(1, 0, u64::MAX, 3).is_none());

        // VT-d register helpers + slpt_lookup_4k + caps/IRTE edge cases.
        assert_eq!(vtd::VtdCaps::decode(1 << 9, 0).choose_levels(), Some(3));
        assert_eq!(vtd::VtdCaps::decode(0, 0).choose_levels(), None);
        assert_eq!(vtd::root_entry(0x0040_0000), (0x0040_0001, 0));
        assert_eq!(
            vtd::context_entry_slpt(0x0050_0000, 3, 3),
            (0x0050_0001, 0b001 | (3 << 8))
        );
        assert_eq!(
            vtd::context_entry_slpt(0x0050_0000, 4, 4),
            (0x0050_0001, 0b010 | (4 << 8))
        );
        assert_eq!(vtd::context_entry_absent(), (0, 0));
        assert_eq!(vtd::IrteAllocator::default().capacity(), vtd::IRT_ENTRIES);
        for mode in [
            vtd::IrteDeliveryMode::Fixed,
            vtd::IrteDeliveryMode::LowestPriority,
            vtd::IrteDeliveryMode::Smi,
            vtd::IrteDeliveryMode::Nmi,
            vtd::IrteDeliveryMode::Init,
            vtd::IrteDeliveryMode::ExtInt,
        ] {
            let cfg = vtd::IrteConfig {
                present: true,
                dest_apic_id: 2,
                vector: 0x50,
                level_triggered: false,
                delivery_mode: mode,
                sid: 0x0100,
                svt: vtd::SidVerify::None,
            };
            let (lo, hi) = cfg.encode(true);
            assert_eq!(vtd::IrteConfig::decode(lo, hi, true).delivery_mode, mode);
        }
        assert_eq!(
            vtd::IrteConfig {
                present: false,
                dest_apic_id: 0,
                vector: 0,
                level_triggered: false,
                delivery_mode: vtd::IrteDeliveryMode::Fixed,
                sid: 0,
                svt: vtd::SidVerify::None,
            }
            .encode(true),
            (0, 0)
        );
        assert_eq!(vtd::ir_fault_reason_name(0x99), None);
        assert_eq!(vtd::max_iova_exclusive(2), None);
        assert_eq!(
            vtd::iotlb_invalidate_domain(7),
            vtd::IOTLB_IVT | vtd::IOTLB_IIRG_DOMAIN | vtd::IOTLB_DR | vtd::IOTLB_DW | (7 << 32)
        );
        assert_eq!(
            vtd::iotlb_invalidate_global(),
            vtd::IOTLB_IVT | vtd::IOTLB_IIRG_GLOBAL | vtd::IOTLB_DR | vtd::IOTLB_DW
        );
        assert_eq!(
            vtd::ccmd_invalidate_domain(5),
            vtd::CCMD_ICC | vtd::CCMD_CIRG_DOMAIN | 5
        );
        assert_eq!(
            vtd::ccmd_invalidate_global(),
            vtd::CCMD_ICC | vtd::CCMD_CIRG_GLOBAL
        );
        let mut mem = MockTables::new();
        let root = mem.alloc_table().unwrap();
        assert_eq!(vtd::slpt_lookup_4k(&mem, root, 4, 0x8000_0000), None);
        assert_eq!(vtd::slpt_lookup_4k(&mem, root, 4, 0x8000_0001), None);
        assert_eq!(
            vtd::slpt_map_4k(
                &mut mem,
                root,
                4,
                0x8000_0001,
                0x0020_0000,
                true,
                true,
                false
            ),
            Err(IommuMapError::Unaligned)
        );
        assert_eq!(
            vtd::slpt_map_4k(
                &mut mem,
                root,
                4,
                1u64 << 48,
                0x0020_0000,
                true,
                true,
                false
            ),
            Err(IommuMapError::OutOfRange)
        );
        assert_eq!(
            vtd::slpt_map_4k(
                &mut mem,
                root,
                4,
                0x8000_0000,
                0x0020_0000,
                false,
                false,
                false
            ),
            Err(IommuMapError::OutOfRange)
        );
        vtd::slpt_map_4k(
            &mut mem,
            root,
            4,
            0x8000_0000,
            0x0020_0000,
            true,
            true,
            true,
        )
        .unwrap();
        assert_eq!(
            vtd::slpt_lookup_4k(&mem, root, 4, 0x8000_0000),
            Some(0x0020_0000)
        );
        assert_eq!(vtd::slpt_lookup_4k(&mem, root, 4, 0x8000_1000), None);
        assert_eq!(vtd::slpt_unmap_4k(&mut mem, root, 4, 0x8000_0001), None);
        assert_eq!(vtd::slpt_unmap_4k(&mut mem, root, 4, 0x8000_1000), None);
        assert_eq!(vtd::slpt_unmap_4k(&mut mem, root, 4, 0x9000_0000), None);
        assert_eq!(vtd::slpt_translate(&mem, root, 4, 1u64 << 48), None);
        assert_eq!(vtd::slpt_translate(&mem, root, 4, 0x8000_1000), None);
        assert_eq!(vtd::slpt_translate(&mem, root, 4, 0x9000_0000), None);
        vtd::slpt_free_all(&mut mem, root, 4);

        // SMMUv3 Stage-1 map/lookup/unmap/translate error & miss paths.
        let s1_root = mem.alloc_table().unwrap();
        assert_eq!(
            smmu::s1_map_4k(&mut mem, s1_root, 0x8000_0000, 0x0020_0000, false, false),
            Err(IommuMapError::OutOfRange)
        );
        assert_eq!(
            smmu::s1_map_4k(&mut mem, s1_root, 0x8000_0001, 0x0020_0000, true, false),
            Err(IommuMapError::Unaligned)
        );
        assert_eq!(
            smmu::s1_map_4k(&mut mem, s1_root, 1u64 << 48, 0x0020_0000, true, false),
            Err(IommuMapError::OutOfRange)
        );
        assert_eq!(smmu::s1_lookup_4k(&mem, s1_root, 0x8000_0001), None);
        assert_eq!(smmu::s1_lookup_4k(&mem, s1_root, 0x8000_0000), None);
        assert_eq!(smmu::s1_unmap_4k(&mut mem, s1_root, 0x8000_0001), None);
        assert_eq!(smmu::s1_unmap_4k(&mut mem, s1_root, 0x8000_0000), None);
        assert_eq!(smmu::s1_translate(&mem, s1_root, 1u64 << 48), None);
        assert_eq!(smmu::s1_translate(&mem, s1_root, 0x8000_0000), None);
        smmu::s1_map_4k(&mut mem, s1_root, 0x8000_0000, 0x0020_0000, true, false).unwrap();
        assert_eq!(
            smmu::s1_map_4k(&mut mem, s1_root, 0x8000_0000, 0x0020_0000, true, false),
            Err(IommuMapError::AlreadyMapped)
        );
        assert_eq!(smmu::s1_lookup_4k(&mem, s1_root, 0x8000_1000), None);
        assert_eq!(smmu::s1_unmap_4k(&mut mem, s1_root, 0x8000_1000), None);
        assert_eq!(smmu::s1_translate(&mem, s1_root, 0x8000_1000), None);
        smmu::s1_free_all(&mut mem, s1_root);

        // SMMUv3 descriptors, caps OAS decoding, commands, and event decoding.
        for (oas, bits) in [
            (0, 32),
            (1, 36),
            (2, 40),
            (3, 42),
            (4, 44),
            (5, 48),
            (6, 52),
        ] {
            assert_eq!(smmu::SmmuCaps::decode(0, 0, oas).oas_bits, bits);
        }
        assert_eq!(smmu::ste_abort()[0], 1);
        assert_eq!(smmu::ste_bypass()[0], 1 | (0b100 << 1));
        let ste = smmu::ste_stage1(0x0040_0040);
        assert_eq!(ste[0] & 0xF, 1 | (0b101 << 1));
        assert_eq!(smmu::cd_stage1(0x0050_0000, 7, 6)[1], 0x0050_0000);
        assert_eq!(smmu::strtab_l1_desc(0x0060_0000, 6), 0x0060_0007);
        assert_eq!(smmu::cmd_cfgi_ste(0x12, true), [0x03 | (0x12u64 << 32), 1]);
        assert_eq!(smmu::cmd_cfgi_ste(0x12, false)[1], 0);
        assert_eq!(smmu::cmd_cfgi_all(), [0x04, 31]);
        assert_eq!(smmu::cmd_cfgi_cd(0x34), [0x05 | (0x34u64 << 32), 1]);
        assert_eq!(smmu::cmd_tlbi_nh_asid(9), [0x11 | (9u64 << 48), 0]);
        assert_eq!(
            smmu::cmd_tlbi_nh_va(9, 0x8000_1234),
            [0x12 | (9u64 << 48), 0x8000_1000]
        );
        assert_eq!(smmu::cmd_tlbi_nsnh_all(), [0x30, 0]);
        assert_eq!(smmu::cmd_sync(), [0x46, 0]);
        let ev = smmu::SmmuEvent::decode([0x10 | (0x0102u64 << 32), 1u64 << 33, 0x8000_5000, 0]);
        assert_eq!(
            ev,
            smmu::SmmuEvent {
                code: 0x10,
                stream_id: 0x0102,
                rnw: true,
                input_addr: 0x8000_5000,
            }
        );
    }
}
