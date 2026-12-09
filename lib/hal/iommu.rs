//! Pure `#![no_std]` IOMMU core: PCI BDF identity, per-domain non-identity IOVA
//! allocation, Intel VT-d Second-Level Page Table (SLPT) & fault decoding, and
//! ARM SMMUv3 Stage-1 Stream Table / Context Descriptor / Page Table / Command
//! & Event Queue encoding.
//!
//! Host unit-tested on every architecture; MMIO register access and physical
//! frame allocation stay in `kernel/arch/{x86_64/vtd.rs, aarch64/smmu.rs}` and
//! `kernel/hal/iommu.rs`.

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

    /// PCI 16-bit Requester ID (`(bus << 8) | (device << 3) | function`).
    pub const fn requester_id(self) -> u16 {
        ((self.bus as u16) << 8) | ((self.device as u16) << 3) | (self.function as u16)
    }

    /// 8-bit `(device << 3) | function` devfn index into a bus context table.
    pub const fn devfn(self) -> u8 {
        (self.device << 3) | self.function
    }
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
/// multiples and supports carving out reserved regions (RMRR / identity maps)
/// plus coalescing on free.
pub struct IovaAllocator {
    /// Sorted free intervals `(start_byte, end_byte)` (page-aligned, `start < end`).
    free: Vec<(u64, u64)>,
    window_start: u64,
    window_end: u64,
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
            window_start: start,
            window_end: end,
        })
    }

    /// Create an allocator with the default non-identity window appropriate for
    /// a device that can drive addresses up to `max_addr` (inclusive).
    pub fn for_limit(max_addr: u64) -> Option<Self> {
        if max_addr >= DEFAULT_IOVA_BASE + PAGE_SIZE {
            let end = max_addr.saturating_add(1).min(DEFAULT_IOVA_LIMIT);
            Self::new(DEFAULT_IOVA_BASE, end)
        } else {
            let end = max_addr.saturating_add(1);
            Self::new(LEGACY_IOVA_BASE, end)
        }
    }

    /// Carve `[base, base + pages * PAGE_SIZE)` out of the free pool so dynamic
    /// allocations never collide with reserved/RMRR or explicit logical ranges.
    /// No-op for ranges outside this allocator's window.
    pub fn reserve(&mut self, base: u64, pages: usize) -> bool {
        let Some(bytes) = (pages as u64).checked_mul(PAGE_SIZE) else {
            return false;
        };
        let r_start = base & PAGE_MASK;
        let Some(r_end) = r_start.checked_add(bytes) else {
            return false;
        };
        if r_end <= self.window_start || r_start >= self.window_end {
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
        for i in 0..self.free.len() {
            let (s, e) = self.free[i];
            let floor = s.max(min_addr);
            if floor >= e {
                continue;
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
        if iova < self.window_start || end > self.window_end {
            return false;
        }
        let pos = self.free.partition_point(|&(s, _)| s < iova);
        if pos > 0 && self.free[pos - 1].1 > iova {
            return false;
        }
        if pos < self.free.len() && self.free[pos].0 < end {
            return false;
        }
        let merge_prev = pos > 0 && self.free[pos - 1].1 == iova;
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
                self.free[pos].0 = iova;
            }
            (false, false) => {
                if self.free.try_reserve(1).is_err() {
                    return false;
                }
                self.free.insert(pos, (iova, end));
            }
        }
        true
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

    // Global Command / Status bits.
    pub const GCMD_SRTP: u32 = 1 << 30;
    pub const GCMD_TE: u32 = 1 << 31;
    pub const GSTS_RTPS: u32 = 1 << 30;
    pub const GSTS_TES: u32 = 1 << 31;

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
            let coherent_walk = (ecap & 1) != 0;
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
        let ecap = 1u64 | (0x10 << 8);
        let caps = vtd::VtdCaps::decode(cap, ecap);
        assert_eq!(caps.max_domains, 256);
        assert!(caps.sagaw_39);
        assert!(!caps.sagaw_48);
        assert_eq!(caps.choose_levels(), Some(3));
        assert_eq!(caps.fro_offset, 0x220);
        assert_eq!(caps.iro_offset, 0x100);
        assert!(caps.coherent_walk);

        let rec =
            vtd::VtdFaultRecord::decode(0x8000_4000, (1 << 63) | (1 << 62) | (0x06 << 32) | 0x00FA)
                .unwrap();
        assert!(rec.is_read);
        assert_eq!(rec.reason, 0x06);
        assert_eq!(rec.source_id, 0x00FA);
        assert_eq!(rec.address, 0x8000_4000);
        assert!(vtd::VtdFaultRecord::decode(0x8000_4000, 0).is_none());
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
}
