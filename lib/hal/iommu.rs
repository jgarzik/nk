//! Pure `#![no_std]` IOMMU core: PCI BDF identity, per-domain non-identity IOVA
//! allocation, Intel VT-d Second-Level Page Table (SLPT) & fault decoding,
//! AMD-Vi Device Table / I/O Page Table / Command Buffer / Event Log / IRTE
//! logic, and ARM SMMUv3 Stage-1 Stream Table / Context Descriptor / Page Table
//! / Command & Event Queue encoding.
//!
//! Host unit-tested on every architecture; MMIO register access and physical
//! frame allocation stay in `kernel/arch/{x86_64/{vtd,amdvi}.rs, aarch64/smmu.rs}`
//! and `kernel/hal/iommu.rs`.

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

/// AMD-Vi (AMD I/O Virtualization Technology) MMIO register offsets, Device
/// Table Entry (`DTE`) encoding, 4-level I/O Page Table walker, Command Buffer
/// builders, Event Log decoder, and 32-bit Interrupt Remapping Table Entry
/// (`IRTE`) encoding.
///
/// Reference: AMD I/O Virtualization Technology (IOMMU) Specification Rev 3.0x.
pub mod amdvi {
    use super::{IommuMapError, IommuTableMem, PAGE_MASK, PAGE_SIZE};

    /// Standard AMD-Vi MMIO register window size (16 KiB: covers `0x0000..=0x3FFF`).
    pub const MMIO_SIZE: usize = 0x4000;

    // AMD-Vi MMIO register offsets (AMD IOMMU Spec §3.2).
    pub const REG_DEV_TAB_BASE: usize = 0x0000;
    pub const REG_CMD_BUF_BASE: usize = 0x0008;
    pub const REG_EVT_LOG_BASE: usize = 0x0010;
    pub const REG_CONTROL: usize = 0x0018;
    pub const REG_EXCL_BASE: usize = 0x0020;
    pub const REG_EXCL_LIMIT: usize = 0x0028;
    pub const REG_EXT_FEATURES: usize = 0x0030;
    pub const REG_CMD_BUF_HEAD: usize = 0x2000;
    pub const REG_CMD_BUF_TAIL: usize = 0x2008;
    pub const REG_EVT_LOG_HEAD: usize = 0x2010;
    pub const REG_EVT_LOG_TAIL: usize = 0x2018;
    pub const REG_STATUS: usize = 0x2020;

    // `REG_CONTROL` (`0x0018`) bits (AMD IOMMU Spec Table 82).
    pub const CTRL_IOMMU_EN: u64 = 1 << 0;
    pub const CTRL_HT_TUN_EN: u64 = 1 << 1;
    pub const CTRL_EVENT_LOG_EN: u64 = 1 << 2;
    pub const CTRL_EVENT_INT_EN: u64 = 1 << 3;
    pub const CTRL_COM_WAIT_INT_EN: u64 = 1 << 4;
    pub const CTRL_PASS_PW_EN: u64 = 1 << 8;
    pub const CTRL_RES_PASS_PW_EN: u64 = 1 << 9;
    pub const CTRL_COHERENT: u64 = 1 << 10;
    pub const CTRL_ISOC_EN: u64 = 1 << 11;
    pub const CTRL_CMD_BUF_EN: u64 = 1 << 12;
    pub const CTRL_PPR_LOG_EN: u64 = 1 << 13;
    pub const CTRL_PPR_INT_EN: u64 = 1 << 14;
    pub const CTRL_PPR_EN: u64 = 1 << 15;
    pub const CTRL_GT_EN: u64 = 1 << 16;
    pub const CTRL_GA_EN: u64 = 1 << 17;

    // `REG_STATUS` (`0x2020`) bits (AMD IOMMU Spec Table 92).
    pub const STATUS_EVENT_OVERFLOW: u64 = 1 << 0;
    pub const STATUS_EVENT_LOG_INT: u64 = 1 << 1;
    pub const STATUS_COM_WAIT_INT: u64 = 1 << 2;
    pub const STATUS_EVT_LOG_RUN: u64 = 1 << 3;
    pub const STATUS_CMD_BUF_RUN: u64 = 1 << 4;

    /// Physical address mask (`[51:12]`) for 4 KiB-aligned page tables, rings, and DTEs.
    pub const PA_MASK: u64 = 0x000F_FFFF_FFFF_F000;
    /// Physical address mask (`[51:6]`) for 64-byte-aligned Interrupt Remapping Tables.
    pub const IRT_PA_MASK: u64 = 0x000F_FFFF_FFFF_FFC0;

    /// Bytes per Device Table Entry (256-bit = 32 bytes).
    pub const DTE_BYTES: usize = 32;
    /// Bytes per Command Buffer / Event Log ring entry (128-bit = 16 bytes).
    pub const RING_ENTRY_BYTES: usize = 16;
    /// Ring length `log2(256) = 8` (256 entries * 16 bytes = 4 KiB).
    pub const RING_LEN_256_LOG2: u8 = 8;
    pub const RING_ENTRIES_256: usize = 256;

    /// Per-DeviceID Interrupt Remapping Table encoding: `IntTabLen = 8` -> `2^8 = 256` 32-bit IRTEs (1 KiB).
    pub const INT_TAB_LEN_256: u8 = 8;
    pub const IRT_ENTRIES_PER_DEV: usize = 256;

    // 4-level AMD-Vi I/O Page Table entry bits (AMD IOMMU Spec §2.2.6).
    pub const PTE_PR: u64 = 1 << 0;
    pub const PTE_IR: u64 = 1 << 61;
    pub const PTE_IW: u64 = 1 << 62;
    pub const MAX_IOVA_4LEVEL: u64 = 1u64 << 48;

    // Command Buffer opcodes (`q0[63:60]`, AMD IOMMU Spec §3.3).
    pub const CMD_COMPLETION_WAIT: u8 = 0x01;
    pub const CMD_INVALIDATE_DEVTAB_ENTRY: u8 = 0x02;
    pub const CMD_INVALIDATE_IOMMU_PAGES: u8 = 0x03;
    pub const CMD_INVALIDATE_IOTLB_PAGES: u8 = 0x04;
    pub const CMD_INVALIDATE_INTERRUPT_TABLE: u8 = 0x05;
    pub const CMD_PREFETCH_IOMMU_PAGES: u8 = 0x06;
    pub const CMD_COMPLETE_PPR_REQUEST: u8 = 0x07;
    pub const CMD_INVALIDATE_IOMMU_ALL: u8 = 0x08;

    /// Sentinel address for domain-wide `INVALIDATE_IOMMU_PAGES` (`S=1, PDE=1`).
    pub const INV_ALL_PAGES_ADDR: u64 = 0x7FFF_FFFF_FFFF_F000;

    // Event Log event codes (`q0[63:60]`, AMD IOMMU Spec §3.4).
    pub const EVENT_ILLEGAL_DEV_TABLE_ENTRY: u8 = 0x01;
    pub const EVENT_IO_PAGE_FAULT: u8 = 0x02;
    pub const EVENT_DEV_TAB_HARDWARE_ERROR: u8 = 0x03;
    pub const EVENT_PAGE_TAB_HARDWARE_ERROR: u8 = 0x04;
    pub const EVENT_ILLEGAL_COMMAND_ERROR: u8 = 0x05;
    pub const EVENT_COMMAND_HARDWARE_ERROR: u8 = 0x06;
    pub const EVENT_IOTLB_INV_TIMEOUT: u8 = 0x07;
    pub const EVENT_INVALID_DEVICE_REQUEST: u8 = 0x08;
    pub const EVENT_INVALID_PPR_REQUEST: u8 = 0x09;
    pub const EVENT_EVENT_COUNTER_ZERO: u8 = 0x0A;

    // `IO_PAGE_FAULT` event flags (12-bit field `q0[59:48]`, AMD IOMMU Spec §3.4.2).
    pub const EVENT_FLAG_GN: u16 = 1 << 0;
    pub const EVENT_FLAG_NX: u16 = 1 << 1;
    pub const EVENT_FLAG_US: u16 = 1 << 2;
    pub const EVENT_FLAG_I: u16 = 1 << 3;
    pub const EVENT_FLAG_PR: u16 = 1 << 4;
    pub const EVENT_FLAG_RW: u16 = 1 << 5;
    pub const EVENT_FLAG_PE: u16 = 1 << 6;
    pub const EVENT_FLAG_RZ: u16 = 1 << 7;
    pub const EVENT_FLAG_TR: u16 = 1 << 8;

    /// Decoded AMD-Vi Extended Feature Register (`REG_EXT_FEATURES`, `0x0030`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct AmdViFeatures {
        pub pre_f_sup: bool,
        pub ppr_sup: bool,
        pub xt_sup: bool,
        pub nx_sup: bool,
        pub gt_sup: bool,
        pub ia_sup: bool,
        pub ga_sup: bool,
        pub hats: u8,
        pub gats: u8,
        pub max_pasid: u8,
    }

    impl AmdViFeatures {
        pub const fn decode(efr: u64) -> Self {
            Self {
                pre_f_sup: (efr & (1 << 0)) != 0,
                ppr_sup: (efr & (1 << 1)) != 0,
                xt_sup: (efr & (1 << 2)) != 0,
                nx_sup: (efr & (1 << 3)) != 0,
                gt_sup: (efr & (1 << 4)) != 0,
                ia_sup: (efr & (1 << 6)) != 0,
                ga_sup: (efr & (1 << 7)) != 0,
                hats: ((efr >> 10) & 0x3) as u8,
                gats: ((efr >> 12) & 0x3) as u8,
                max_pasid: ((efr >> 16) & 0x1F) as u8,
            }
        }
    }

    /// Encode `REG_DEV_TAB_BASE` (`0x0000`): 4 KiB-aligned `pa` in `[51:12]`
    /// and `size_pages - 1` (`0..=511`, covering up to 2 MiB = 65,536 DTEs) in `[8:0]`.
    pub const fn encode_dev_tab_base(pa: u64, size_bytes: usize) -> Option<u64> {
        if (pa & !PA_MASK) != 0 || size_bytes == 0 || (size_bytes & 0xFFF) != 0 {
            return None;
        }
        let pages = size_bytes / (PAGE_SIZE as usize);
        if pages == 0 || pages > 512 {
            return None;
        }
        Some((pa & PA_MASK) | ((pages - 1) as u64))
    }

    /// Encode `REG_CMD_BUF_BASE` (`0x0008`) or `REG_EVT_LOG_BASE` (`0x0010`):
    /// 4 KiB-aligned `pa` in `[51:12]` and `len_log2` (`8..=15`, i.e., `256..=32768`
    /// 16-byte entries = `4 KiB..=512 KiB`) in `[59:56]`.
    pub const fn encode_ring_base(pa: u64, len_log2: u8) -> Option<u64> {
        if (pa & !PA_MASK) != 0 || len_log2 < 8 || len_log2 > 15 {
            return None;
        }
        Some((pa & PA_MASK) | ((len_log2 as u64) << 56))
    }

    /// DTE Interrupt Control (`IntCtl`, Qword 2 bits `[61:60]`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[repr(u8)]
    pub enum DteIntCtl {
        /// Abort all interrupts from this device.
        Abort = 0b00,
        /// Forward unmapped interrupts (compatibility pass-through).
        ForwardUnmapped = 0b01,
        /// Remap interrupts via the device's Interrupt Remapping Table (`IRT`).
        Remap = 0b10,
    }

    impl DteIntCtl {
        const fn from_raw(raw: u8) -> Self {
            match raw & 0x3 {
                0b01 => Self::ForwardUnmapped,
                0b10 => Self::Remap,
                _ => Self::Abort,
            }
        }
    }

    /// 256-bit AMD-Vi Device Table Entry (`DTE`) configuration.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct DteConfig {
        /// Qword 0 bit 0: Device Table Entry Valid (`V`).
        pub valid: bool,
        /// Qword 0 bit 1: Translation Information Valid (`TV`).
        pub translation_valid: bool,
        /// Qword 0 bits `[11:9]`: Host paging mode (`0` = no walk / direct perms, `1..=6` = levels).
        pub mode: u8,
        /// Qword 0 bits `[51:12]`: 4 KiB-aligned Host Page Table Root Pointer.
        pub host_pt_root: u64,
        /// Qword 0 bit 61: Host I/O Read Permission (`IR`).
        pub read: bool,
        /// Qword 0 bit 62: Host I/O Write Permission (`IW`).
        pub write: bool,
        /// Qword 1 bits `[15:0]`: 16-bit Domain ID.
        pub domain_id: u16,
        /// Qword 2 bit 0: Interrupt Map Valid (`IV`).
        pub int_valid: bool,
        /// Qword 2 bits `[4:1]`: `log2(IRT entries)` (`0..=11`; `8` = 256 entries).
        pub int_tab_len: u8,
        /// Qword 2 bit 5: Ignore Unmapped Interrupts (`IG`; `false` = abort + log fault).
        pub int_ignore_unmapped: bool,
        /// Qword 2 bits `[51:6]`: 64-byte-aligned Interrupt Remapping Table Root Pointer.
        pub int_tab_root: u64,
        /// Qword 2 bits `[61:60]`: Interrupt Control (`Abort` / `ForwardUnmapped` / `Remap`).
        pub int_ctl: DteIntCtl,
        /// Legacy interrupt pass-through flags (`InitPass`, `EIntPass`, `NMIPass`, `LINT0Pass`, `LINT1Pass`).
        pub init_pass: bool,
        pub eint_pass: bool,
        pub nmi_pass: bool,
        pub lint0_pass: bool,
        pub lint1_pass: bool,
    }

    impl DteConfig {
        /// Strict deny-all DTE (`V=1, TV=1, Mode=0, IR=0, IW=0, IV=0, IntCtl=Abort`).
        ///
        /// Unattached PCI devices receive this entry so neither DMA nor
        /// interrupts can ever bypass the IOMMU.
        pub const fn deny_all() -> Self {
            Self {
                valid: true,
                translation_valid: true,
                mode: 0,
                host_pt_root: 0,
                read: false,
                write: false,
                domain_id: 0,
                int_valid: false,
                int_tab_len: 0,
                int_ignore_unmapped: false,
                int_tab_root: 0,
                int_ctl: DteIntCtl::Abort,
                init_pass: false,
                eint_pass: false,
                nmi_pass: false,
                lint0_pass: false,
                lint1_pass: false,
            }
        }

        /// Encode into four little-endian 64-bit Qwords (`[q0, q1, q2, q3]`).
        pub const fn encode(self) -> [u64; 4] {
            let mut q0 = 0u64;
            if self.valid {
                q0 |= 1 << 0;
            }
            if self.translation_valid {
                q0 |= 1 << 1;
            }
            q0 |= ((self.mode & 0x7) as u64) << 9;
            q0 |= self.host_pt_root & PA_MASK;
            if self.read {
                q0 |= 1 << 61;
            }
            if self.write {
                q0 |= 1 << 62;
            }

            let q1 = self.domain_id as u64;

            let mut q2 = 0u64;
            if self.int_valid {
                q2 |= 1 << 0;
            }
            q2 |= ((self.int_tab_len & 0xF) as u64) << 1;
            if self.int_ignore_unmapped {
                q2 |= 1 << 5;
            }
            q2 |= self.int_tab_root & IRT_PA_MASK;
            if self.init_pass {
                q2 |= 1 << 56;
            }
            if self.eint_pass {
                q2 |= 1 << 57;
            }
            if self.nmi_pass {
                q2 |= 1 << 58;
            }
            q2 |= ((self.int_ctl as u8) as u64) << 60;
            if self.lint0_pass {
                q2 |= 1 << 62;
            }
            if self.lint1_pass {
                q2 |= 1 << 63;
            }

            [q0, q1, q2, 0]
        }

        /// Decode four 64-bit Qwords (`[q0, q1, q2, q3]`) into a [`DteConfig`].
        pub const fn decode(raw: [u64; 4]) -> Self {
            let q0 = raw[0];
            let q1 = raw[1];
            let q2 = raw[2];
            Self {
                valid: (q0 & (1 << 0)) != 0,
                translation_valid: (q0 & (1 << 1)) != 0,
                mode: ((q0 >> 9) & 0x7) as u8,
                host_pt_root: q0 & PA_MASK,
                read: (q0 & (1 << 61)) != 0,
                write: (q0 & (1 << 62)) != 0,
                domain_id: (q1 & 0xFFFF) as u16,
                int_valid: (q2 & (1 << 0)) != 0,
                int_tab_len: ((q2 >> 1) & 0xF) as u8,
                int_ignore_unmapped: (q2 & (1 << 5)) != 0,
                int_tab_root: q2 & IRT_PA_MASK,
                int_ctl: DteIntCtl::from_raw(((q2 >> 60) & 0x3) as u8),
                init_pass: (q2 & (1 << 56)) != 0,
                eint_pass: (q2 & (1 << 57)) != 0,
                nmi_pass: (q2 & (1 << 58)) != 0,
                lint0_pass: (q2 & (1 << 62)) != 0,
                lint1_pass: (q2 & (1 << 63)) != 0,
            }
        }
    }

    /// Encode a strict deny-all 256-bit DTE (`[q0, q1, q2, q3]`).
    pub const fn dte_deny_all() -> [u64; 4] {
        DteConfig::deny_all().encode()
    }

    /// Encode a 256-bit DTE from `cfg`.
    pub const fn encode_dte(cfg: DteConfig) -> [u64; 4] {
        cfg.encode()
    }

    /// Encode a non-leaf AMD-Vi I/O Page Table entry pointing to a level `next_level`
    /// (`1..=3`) table at 4 KiB-aligned `next_pa`.
    ///
    /// Per AMD IOMMU Spec §2.2.6, intermediate entries MUST set `IR=1` and `IW=1`
    /// because effective permissions are the bitwise AND of all walked levels.
    pub const fn pt_non_leaf(next_pa: u64, next_level: u8) -> u64 {
        (next_pa & PA_MASK) | PTE_PR | (((next_level & 0x7) as u64) << 9) | PTE_IR | PTE_IW
    }

    /// Encode a 4 KiB leaf (`NextLevel = 0`) AMD-Vi I/O Page Table entry.
    pub const fn pt_leaf_4k(pa: u64, read: bool, write: bool) -> u64 {
        let mut pte = (pa & PA_MASK) | PTE_PR;
        if read {
            pte |= PTE_IR;
        }
        if write {
            pte |= PTE_IW;
        }
        pte
    }

    /// 4-level (48-bit IOVA) AMD-Vi I/O Page Table operations backed by [`IommuTableMem`].
    pub struct AmdViPageTable;

    impl AmdViPageTable {
        /// Map a single 4 KiB page `iova -> pa` in a 4-level AMD-Vi I/O page table.
        pub fn map_4k(
            mem: &mut impl IommuTableMem,
            root_pa: u64,
            iova: u64,
            pa: u64,
            read: bool,
            write: bool,
        ) -> Result<(), IommuMapError> {
            pt_map_4k(mem, root_pa, iova, pa, read, write)
        }

        /// Look up the 4 KiB physical address mapped at `iova`, if present.
        pub fn lookup_4k(mem: &impl IommuTableMem, root_pa: u64, iova: u64) -> Option<u64> {
            pt_lookup_4k(mem, root_pa, iova)
        }

        /// Unmap a single 4 KiB page at `iova`, returning its previous `pa`.
        pub fn unmap_4k(mem: &mut impl IommuTableMem, root_pa: u64, iova: u64) -> Option<u64> {
            pt_unmap_4k(mem, root_pa, iova)
        }

        /// Translate any `iova` through a 4-level AMD-Vi page table, returning
        /// `(pa, read, write)` with effective permission intersection across levels.
        pub fn translate(
            mem: &impl IommuTableMem,
            root_pa: u64,
            iova: u64,
        ) -> Option<(u64, bool, bool)> {
            pt_translate(mem, root_pa, iova)
        }

        /// Recursively free all intermediate tables and the root table.
        pub fn free_all(mem: &mut impl IommuTableMem, root_pa: u64) {
            pt_free_all(mem, root_pa)
        }
    }

    /// Map one 4 KiB page `iova -> pa` in a 4-level (48-bit) AMD-Vi I/O Page Table.
    pub fn pt_map_4k(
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
        if iova >= MAX_IOVA_4LEVEL {
            return Err(IommuMapError::OutOfRange);
        }
        let mut table = root_pa;
        // Walk L4 (level=3, NextLevel=3) -> L3 (level=2, NextLevel=2) -> L2 (level=1, NextLevel=1).
        for level in (1..4u8).rev() {
            let shift = 12 + usize::from(level) * 9;
            let idx = ((iova >> shift) & 0x1FF) as usize;
            let entry = mem.read_u64(table, idx);
            table = if (entry & PTE_PR) != 0 {
                entry & PA_MASK
            } else {
                let next = mem.alloc_table().ok_or(IommuMapError::OutOfMemory)?;
                mem.write_u64(table, idx, pt_non_leaf(next, level));
                next
            };
        }
        let leaf_idx = ((iova >> 12) & 0x1FF) as usize;
        if (mem.read_u64(table, leaf_idx) & PTE_PR) != 0 {
            return Err(IommuMapError::AlreadyMapped);
        }
        mem.write_u64(table, leaf_idx, pt_leaf_4k(pa, read, write));
        Ok(())
    }

    /// Look up the 4 KiB physical address mapped at `iova` in a 4-level AMD-Vi page table.
    pub fn pt_lookup_4k(mem: &impl IommuTableMem, root_pa: u64, iova: u64) -> Option<u64> {
        if (iova & (PAGE_SIZE - 1)) != 0 || iova >= MAX_IOVA_4LEVEL {
            return None;
        }
        let mut table = root_pa;
        for level in (1..4u8).rev() {
            let shift = 12 + usize::from(level) * 9;
            let idx = ((iova >> shift) & 0x1FF) as usize;
            let entry = mem.read_u64(table, idx);
            if (entry & PTE_PR) == 0 || ((entry >> 9) & 0x7) != u64::from(level) {
                return None;
            }
            table = entry & PA_MASK;
        }
        let leaf_idx = ((iova >> 12) & 0x1FF) as usize;
        let entry = mem.read_u64(table, leaf_idx);
        if (entry & PTE_PR) == 0 || ((entry >> 9) & 0x7) != 0 {
            return None;
        }
        Some(entry & PA_MASK)
    }

    /// Unmap a single 4 KiB page at `iova` from a 4-level AMD-Vi page table.
    pub fn pt_unmap_4k(mem: &mut impl IommuTableMem, root_pa: u64, iova: u64) -> Option<u64> {
        if (iova & (PAGE_SIZE - 1)) != 0 || iova >= MAX_IOVA_4LEVEL {
            return None;
        }
        let mut table = root_pa;
        for level in (1..4u8).rev() {
            let shift = 12 + usize::from(level) * 9;
            let idx = ((iova >> shift) & 0x1FF) as usize;
            let entry = mem.read_u64(table, idx);
            if (entry & PTE_PR) == 0 {
                return None;
            }
            table = entry & PA_MASK;
        }
        let leaf_idx = ((iova >> 12) & 0x1FF) as usize;
        let entry = mem.read_u64(table, leaf_idx);
        if (entry & PTE_PR) == 0 {
            return None;
        }
        mem.write_u64(table, leaf_idx, 0);
        Some(entry & PA_MASK)
    }

    /// Translate `iova` through a 4-level AMD-Vi page table, returning `(pa, read, write)`.
    pub fn pt_translate(
        mem: &impl IommuTableMem,
        root_pa: u64,
        iova: u64,
    ) -> Option<(u64, bool, bool)> {
        if iova >= MAX_IOVA_4LEVEL {
            return None;
        }
        let mut table = root_pa;
        let mut can_read = true;
        let mut can_write = true;
        for level in (1..4u8).rev() {
            let shift = 12 + usize::from(level) * 9;
            let idx = ((iova >> shift) & 0x1FF) as usize;
            let entry = mem.read_u64(table, idx);
            if (entry & PTE_PR) == 0 || ((entry >> 9) & 0x7) != u64::from(level) {
                return None;
            }
            can_read &= (entry & PTE_IR) != 0;
            can_write &= (entry & PTE_IW) != 0;
            table = entry & PA_MASK;
        }
        let leaf_idx = ((iova >> 12) & 0x1FF) as usize;
        let entry = mem.read_u64(table, leaf_idx);
        if (entry & PTE_PR) == 0 || ((entry >> 9) & 0x7) != 0 {
            return None;
        }
        can_read &= (entry & PTE_IR) != 0;
        can_write &= (entry & PTE_IW) != 0;
        let pa = (entry & PA_MASK) | (iova & (PAGE_SIZE - 1));
        Some((pa, can_read, can_write))
    }

    /// Recursively free all intermediate tables and the root table of a 4-level AMD-Vi page table.
    pub fn pt_free_all(mem: &mut impl IommuTableMem, root_pa: u64) {
        fn free_level(mem: &mut impl IommuTableMem, table_pa: u64, level: u8) {
            if level > 1 {
                for idx in 0..512 {
                    let entry = mem.read_u64(table_pa, idx);
                    if (entry & PTE_PR) != 0 {
                        free_level(mem, entry & PA_MASK, level - 1);
                    }
                }
            }
            mem.free_table(table_pa);
        }
        free_level(mem, root_pa, 4);
    }

    // --- 128-bit Command Buffer Descriptors (`[u64; 2]`) ---

    /// Encode `COMPLETION_WAIT` (opcode `0x01`, `S=1`, `F=1`): flushes all
    /// prior commands and stores `store_val` to 8-byte-aligned `store_pa`.
    pub const fn cmd_completion_wait(store_pa: u64, store_val: u64) -> [u64; 2] {
        let q0 = ((CMD_COMPLETION_WAIT as u64) << 60)
            | (store_pa & 0x000F_FFFF_FFFF_FFF8)
            | (1 << 0) // S (Store)
            | (1 << 2); // F (Flush Queue)
        [q0, store_val]
    }

    /// Encode `INVALIDATE_DEVTAB_ENTRY` (opcode `0x02`) for `dev_id`.
    pub const fn cmd_invalidate_devtab_entry(dev_id: u16) -> [u64; 2] {
        let q0 = ((CMD_INVALIDATE_DEVTAB_ENTRY as u64) << 60) | (dev_id as u64);
        [q0, 0]
    }

    /// Encode `INVALIDATE_IOMMU_PAGES` (opcode `0x03`) for `domain_id` and `addr`.
    ///
    /// Pass `addr = INV_ALL_PAGES_ADDR`, `size_all = true`, `pde = true` for a
    /// full domain-wide IOTLB + paging-structure invalidation.
    pub const fn cmd_invalidate_iommu_pages(
        domain_id: u16,
        addr: u64,
        size_all: bool,
        pde: bool,
    ) -> [u64; 2] {
        let q0 = ((CMD_INVALIDATE_IOMMU_PAGES as u64) << 60) | ((domain_id as u64) << 32);
        let mut q1 = addr & PAGE_MASK;
        if size_all {
            q1 |= 1 << 0; // S (Size > 4 KiB)
        }
        if pde {
            q1 |= 1 << 1; // PDE (Invalidate Page Directory Entries)
        }
        [q0, q1]
    }

    /// Convenience builder for domain-wide `INVALIDATE_IOMMU_PAGES` (`S=1, PDE=1`).
    pub const fn cmd_invalidate_domain_all(domain_id: u16) -> [u64; 2] {
        cmd_invalidate_iommu_pages(domain_id, INV_ALL_PAGES_ADDR, true, true)
    }

    /// Encode `INVALIDATE_INTERRUPT_TABLE` (opcode `0x05`) for `dev_id`.
    pub const fn cmd_invalidate_interrupt_table(dev_id: u16) -> [u64; 2] {
        let q0 = ((CMD_INVALIDATE_INTERRUPT_TABLE as u64) << 60) | (dev_id as u64);
        [q0, 0]
    }

    /// Encode `INVALIDATE_IOMMU_ALL` (opcode `0x08`).
    pub const fn cmd_invalidate_iommu_all() -> [u64; 2] {
        [(CMD_INVALIDATE_IOMMU_ALL as u64) << 60, 0]
    }

    // --- 128-bit Event Log Entry Decoder ---

    /// Decoded 128-bit AMD-Vi Event Log record.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct AmdViEvent {
        pub code: u8,
        pub device_id: u16,
        pub domain_id: u16,
        /// Raw 12-bit event flags (`q0[59:48]`).
        pub flags: u16,
        /// True if `IO_PAGE_FAULT` (or similar event) had `RW = 1` (write access).
        pub is_write: bool,
        /// True if the `I` (Interrupt) flag (`EVENT_FLAG_I`) is set.
        pub is_interrupt: bool,
        pub address: u64,
    }

    impl AmdViEvent {
        /// Decode a 128-bit (`[u64; 2]`) AMD-Vi Event Log entry.
        pub const fn decode(raw: [u64; 2]) -> Self {
            let q0 = raw[0];
            let code = ((q0 >> 60) & 0xF) as u8;
            let flags = ((q0 >> 48) & 0xFFF) as u16;
            let domain_id = ((q0 >> 32) & 0xFFFF) as u16;
            let device_id = (q0 & 0xFFFF) as u16;
            let is_write = (flags & EVENT_FLAG_RW) != 0;
            let is_interrupt = (flags & EVENT_FLAG_I) != 0;
            Self {
                code,
                device_id,
                domain_id,
                flags,
                is_write,
                is_interrupt,
                address: raw[1],
            }
        }
    }

    /// Human-readable name of an AMD-Vi Event Log code (`0x01..=0x0A`).
    pub const fn event_code_name(code: u8) -> Option<&'static str> {
        match code {
            EVENT_ILLEGAL_DEV_TABLE_ENTRY => Some("ILLEGAL_DEV_TABLE_ENTRY"),
            EVENT_IO_PAGE_FAULT => Some("IO_PAGE_FAULT"),
            EVENT_DEV_TAB_HARDWARE_ERROR => Some("DEV_TAB_HARDWARE_ERROR"),
            EVENT_PAGE_TAB_HARDWARE_ERROR => Some("PAGE_TAB_HARDWARE_ERROR"),
            EVENT_ILLEGAL_COMMAND_ERROR => Some("ILLEGAL_COMMAND_ERROR"),
            EVENT_COMMAND_HARDWARE_ERROR => Some("COMMAND_HARDWARE_ERROR"),
            EVENT_IOTLB_INV_TIMEOUT => Some("IOTLB_INV_TIMEOUT"),
            EVENT_INVALID_DEVICE_REQUEST => Some("INVALID_DEVICE_REQUEST"),
            EVENT_INVALID_PPR_REQUEST => Some("INVALID_PPR_REQUEST"),
            EVENT_EVENT_COUNTER_ZERO => Some("EVENT_COUNTER_ZERO"),
            _ => None,
        }
    }

    // --- 32-bit Legacy Interrupt Remapping Table Entry (`GAEn = 0`) ---

    /// 32-bit AMD-Vi Interrupt Remapping Table Entry (`IRTE`, AMD IOMMU Spec §2.2.5.1).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct AmdViIrte {
        /// Bit 0: `RemapEn` (`true` = entry valid and active).
        pub remap_en: bool,
        /// Bit 1: `SupIOPF` (`false` = log faults into Event Log).
        pub sup_iopf: bool,
        /// Bits `[4:2]`: `IntType` (`0` = Fixed, `1` = Arbitrated, `2` = SMI, `4` = NMI, `5` = INIT, `7` = ExtINT).
        pub int_type: u8,
        /// Bit 5: `RqEoi` (`true` for level-triggered IOAPIC, `false` for edge/MSI).
        pub rq_eoi: bool,
        /// Bit 6: `DM` (`false` = Physical destination, `true` = Logical).
        pub logical_dest: bool,
        /// Bits `[15:8]`: 8-bit target APIC ID.
        pub destination: u8,
        /// Bits `[23:16]`: 8-bit target IDT vector.
        pub vector: u8,
    }

    impl AmdViIrte {
        /// Encode a fixed-delivery physical-destination 32-bit IRTE.
        pub const fn fixed(vector: u8, destination: u8, level_triggered: bool) -> Self {
            Self {
                remap_en: true,
                sup_iopf: false,
                int_type: 0,
                rq_eoi: level_triggered,
                logical_dest: false,
                destination,
                vector,
            }
        }

        pub const fn encode(self) -> u32 {
            encode_irte32(self)
        }

        pub const fn decode(raw: u32) -> Self {
            decode_irte32(raw)
        }
    }

    /// Encode a 32-bit AMD-Vi IRTE (`GAEn = 0`).
    pub const fn encode_irte32(irte: AmdViIrte) -> u32 {
        if !irte.remap_en {
            return 0;
        }
        let mut w = 1u32;
        if irte.sup_iopf {
            w |= 1 << 1;
        }
        w |= ((irte.int_type & 0x7) as u32) << 2;
        if irte.rq_eoi {
            w |= 1 << 5;
        }
        if irte.logical_dest {
            w |= 1 << 6;
        }
        w |= (irte.destination as u32) << 8;
        w |= (irte.vector as u32) << 16;
        w
    }

    /// Decode a 32-bit AMD-Vi IRTE (`GAEn = 0`).
    pub const fn decode_irte32(raw: u32) -> AmdViIrte {
        AmdViIrte {
            remap_en: (raw & (1 << 0)) != 0,
            sup_iopf: (raw & (1 << 1)) != 0,
            int_type: ((raw >> 2) & 0x7) as u8,
            rq_eoi: (raw & (1 << 5)) != 0,
            logical_dest: (raw & (1 << 6)) != 0,
            destination: ((raw >> 8) & 0xFF) as u8,
            vector: ((raw >> 16) & 0xFF) as u8,
        }
    }

    /// Encode a non-present 32-bit AMD-Vi IRTE (`RemapEn = 0`).
    pub const fn irte32_absent() -> u32 {
        0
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
    fn amdvi_base_registers_and_dte_encode_decode() {
        // DevTab base: 2 MiB (512 pages -> size field 511), 4 KiB (1 page -> 0).
        assert_eq!(
            amdvi::encode_dev_tab_base(0x0020_0000, 2 * 1024 * 1024),
            Some(0x0020_01FF)
        );
        assert_eq!(
            amdvi::encode_dev_tab_base(0x0020_0000, 4096),
            Some(0x0020_0000)
        );
        assert_eq!(amdvi::encode_dev_tab_base(0x0020_0001, 4096), None);
        assert_eq!(amdvi::encode_dev_tab_base(0x0020_0000, 0), None);
        assert_eq!(amdvi::encode_dev_tab_base(0x0020_0000, 513 * 4096), None);

        // Ring base: 256 entries (log2 = 8) -> [59:56] = 8.
        assert_eq!(
            amdvi::encode_ring_base(0x0030_0000, amdvi::RING_LEN_256_LOG2),
            Some((8u64 << 56) | 0x0030_0000)
        );
        assert_eq!(amdvi::encode_ring_base(0x0030_0000, 7), None);
        assert_eq!(amdvi::encode_ring_base(0x0030_0000, 16), None);
        assert_eq!(amdvi::encode_ring_base(0x0030_0100, 8), None);

        // Deny-all DTE: V=1, TV=1, Mode=0, IR=0, IW=0, IV=0, IntCtl=Abort.
        let deny = amdvi::dte_deny_all();
        assert_eq!(deny, [0x3, 0, 0, 0]);
        assert_eq!(amdvi::DteConfig::decode(deny), amdvi::DteConfig::deny_all());

        // Full 4-level translation + IRT remap DTE roundtrip.
        let cfg = amdvi::DteConfig {
            valid: true,
            translation_valid: true,
            mode: 4,
            host_pt_root: 0x0045_6000,
            read: true,
            write: true,
            domain_id: 0x002A,
            int_valid: true,
            int_tab_len: amdvi::INT_TAB_LEN_256,
            int_ignore_unmapped: false,
            int_tab_root: 0x0078_9040,
            int_ctl: amdvi::DteIntCtl::Remap,
            init_pass: false,
            eint_pass: false,
            nmi_pass: true,
            lint0_pass: false,
            lint1_pass: false,
        };
        let raw = amdvi::encode_dte(cfg);
        assert_eq!(raw[0] & 0x3, 0x3); // V=1, TV=1
        assert_eq!((raw[0] >> 9) & 0x7, 4); // Mode=4
        assert_eq!(raw[0] & amdvi::PA_MASK, 0x0045_6000);
        assert_eq!((raw[0] >> 61) & 0x3, 0x3); // IR=1, IW=1
        assert_eq!(raw[1], 0x002A);
        assert_eq!(raw[2] & 1, 1); // IV=1
        assert_eq!((raw[2] >> 1) & 0xF, 8); // IntTabLen=8
        assert_eq!(raw[2] & amdvi::IRT_PA_MASK, 0x0078_9040);
        assert_eq!((raw[2] >> 60) & 0x3, 0b10); // IntCtl=Remap
        assert_eq!(raw[3], 0);
        assert_eq!(amdvi::DteConfig::decode(raw), cfg);
    }

    #[test]
    fn amdvi_4level_page_table_map_translate_unmap_and_free() {
        let mut mem = MockTables::new();
        let root = mem.alloc_table().unwrap();

        amdvi::AmdViPageTable::map_4k(&mut mem, root, 0x8000_1000, 0x0045_6000, true, true)
            .unwrap();
        amdvi::AmdViPageTable::map_4k(&mut mem, root, 0x8000_2000, 0x0045_7000, true, false)
            .unwrap();
        assert_eq!(
            amdvi::AmdViPageTable::map_4k(&mut mem, root, 0x8000_1000, 0x0045_6000, true, true),
            Err(IommuMapError::AlreadyMapped)
        );
        assert_eq!(
            amdvi::AmdViPageTable::map_4k(&mut mem, root, 0x8000_3001, 0x0045_8000, true, true),
            Err(IommuMapError::Unaligned)
        );
        assert_eq!(
            amdvi::AmdViPageTable::map_4k(&mut mem, root, 1u64 << 48, 0x0045_8000, true, true),
            Err(IommuMapError::OutOfRange)
        );
        assert_eq!(
            amdvi::AmdViPageTable::map_4k(&mut mem, root, 0x8000_3000, 0x0045_8000, false, false),
            Err(IommuMapError::OutOfRange)
        );

        // Verify non-leaf entries set NextLevel = 3 -> 2 -> 1 and IR=1, IW=1.
        let l4_entry = mem.read_u64(root, 0);
        assert_eq!(l4_entry & amdvi::PTE_PR, amdvi::PTE_PR);
        assert_eq!((l4_entry >> 9) & 0x7, 3);
        assert_ne!(l4_entry & amdvi::PTE_IR, 0);
        assert_ne!(l4_entry & amdvi::PTE_IW, 0);
        let l3_pa = l4_entry & amdvi::PA_MASK;
        let l3_entry = mem.read_u64(l3_pa, 2); // 0x8000_0000 = 2 GiB -> L3 index 2
        assert_eq!((l3_entry >> 9) & 0x7, 2);
        let l2_pa = l3_entry & amdvi::PA_MASK;
        let l2_entry = mem.read_u64(l2_pa, 0);
        assert_eq!((l2_entry >> 9) & 0x7, 1);

        assert_eq!(
            amdvi::AmdViPageTable::lookup_4k(&mem, root, 0x8000_1000),
            Some(0x0045_6000)
        );
        assert_eq!(
            amdvi::AmdViPageTable::translate(&mem, root, 0x8000_1ABC),
            Some((0x0045_6ABC, true, true))
        );
        assert_eq!(
            amdvi::AmdViPageTable::translate(&mem, root, 0x8000_2010),
            Some((0x0045_7010, true, false))
        );
        assert_eq!(
            amdvi::AmdViPageTable::unmap_4k(&mut mem, root, 0x8000_1000),
            Some(0x0045_6000)
        );
        assert_eq!(
            amdvi::AmdViPageTable::translate(&mem, root, 0x8000_1000),
            None
        );
        amdvi::AmdViPageTable::free_all(&mut mem, root);
        assert!(mem.tables.is_empty(), "leaked AMD-Vi page table frames");
    }

    #[test]
    fn amdvi_commands_events_and_irte32() {
        // Command encodings.
        assert_eq!(
            amdvi::cmd_completion_wait(0x0012_3458, 0xCAFE_BABE_1234_5678),
            [(0x1u64 << 60) | 0x0012_3458 | 0x5, 0xCAFE_BABE_1234_5678]
        );
        assert_eq!(
            amdvi::cmd_invalidate_devtab_entry(0x0020),
            [(0x2u64 << 60) | 0x0020, 0]
        );
        assert_eq!(
            amdvi::cmd_invalidate_domain_all(0x0007),
            [
                (0x3u64 << 60) | (0x0007u64 << 32),
                amdvi::INV_ALL_PAGES_ADDR | 0x3,
            ]
        );
        assert_eq!(
            amdvi::cmd_invalidate_iommu_pages(0x0007, 0x8000_1000, false, false),
            [(0x3u64 << 60) | (0x0007u64 << 32), 0x8000_1000]
        );
        assert_eq!(
            amdvi::cmd_invalidate_interrupt_table(0x00A0),
            [(0x5u64 << 60) | 0x00A0, 0]
        );
        assert_eq!(amdvi::cmd_invalidate_iommu_all(), [0x8u64 << 60, 0]);

        // Event log decoder: IO_PAGE_FAULT (0x02), write (RW=1), dev=0x0020, dom=0x0003.
        let raw_ev = [
            (0x2u64 << 60)
                | (u64::from(amdvi::EVENT_FLAG_RW | amdvi::EVENT_FLAG_PR) << 48)
                | (0x0003u64 << 32)
                | 0x0020,
            0x8000_4000,
        ];
        let ev = amdvi::AmdViEvent::decode(raw_ev);
        assert_eq!(ev.code, amdvi::EVENT_IO_PAGE_FAULT);
        assert_eq!(ev.device_id, 0x0020);
        assert_eq!(ev.domain_id, 0x0003);
        assert!(ev.is_write);
        assert!(!ev.is_interrupt);
        assert_eq!(ev.address, 0x8000_4000);
        assert_eq!(amdvi::event_code_name(ev.code), Some("IO_PAGE_FAULT"));
        assert_eq!(amdvi::event_code_name(0x0F), None);

        // Interrupt fault event with I flag set.
        let raw_ir_ev = [
            (0x2u64 << 60) | (u64::from(amdvi::EVENT_FLAG_I) << 48) | 0x00A0,
            0xFEE0_0000,
        ];
        let ir_ev = amdvi::AmdViEvent::decode(raw_ir_ev);
        assert!(ir_ev.is_interrupt);
        assert!(!ir_ev.is_write);
        assert_eq!(ir_ev.device_id, 0x00A0);

        // 32-bit IRTE roundtrip (level IOAPIC and edge MSI).
        let ioapic_irte = amdvi::AmdViIrte::fixed(0x61, 0x02, true);
        let raw_io = ioapic_irte.encode();
        assert_eq!(raw_io, 1 | (1 << 5) | (0x02 << 8) | (0x61 << 16));
        assert_eq!(amdvi::decode_irte32(raw_io), ioapic_irte);

        let msi_irte = amdvi::AmdViIrte::fixed(0x94, 0x03, false);
        let raw_msi = msi_irte.encode();
        assert_eq!(raw_msi, 1 | (0x03 << 8) | (0x94 << 16));
        assert_eq!(amdvi::decode_irte32(raw_msi), msi_irte);

        assert_eq!(amdvi::irte32_absent(), 0);
        assert!(!amdvi::decode_irte32(0).remap_en);
    }
}
