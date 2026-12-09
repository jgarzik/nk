//! Intel VT-d (DMAR) hardware IOMMU backend for x86-64.
//!
//! 100% safe Rust (`#![forbid(unsafe_code)]`) built on NK's RAII `IoMapping`
//! and `OwnedFrame` capabilities and the host-tested `nk_acpi::dmar` and
//! `nk_hal::iommu::vtd` cores.

#![forbid(unsafe_code)]

use crate::hal::iommu::{FrameTablePool, HwDomainId, HwFault, ReservedRegion};
use crate::hal::platform;
use crate::memory::{OwnedFrame, PAGE_SIZE, Pa, io::IoMapping};
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use nk_acpi::dmar::{DeviceScopeKind, parse_dmar};
use nk_hal::iommu::{
    IommuMapError, IommuTableMem, PciBdf,
    vtd::{
        self, CCMD_ICC, FSTS_PFO, FSTS_PPF, GCMD_SRTP, GCMD_TE, GSTS_RTPS, GSTS_TES, IOTLB_IVT,
        REG_CAP, REG_CCMD, REG_ECAP, REG_FECTL, REG_FSTS, REG_GCMD, REG_GSTS, REG_RTADDR, VtdCaps,
        VtdFaultRecord,
    },
};

/// Bounded poll iterations for VT-d command completion (MMIO status bits).
const POLL_LIMIT: u32 = 1_000_000;

/// One Intel VT-d DMA Remapping Hardware Unit (`DRHD`).
struct VtdUnit {
    segment: u16,
    include_pci_all: bool,
    explicit_bdfs: Vec<(u8, u8, u8)>,
    mmio: IoMapping,
    caps: VtdCaps,
    levels: u8,
    root_table: OwnedFrame,
    /// Per-bus 4 KiB Context Tables allocated on demand (indexed by PCI bus `0..=255`).
    context_tables: BTreeMap<u8, OwnedFrame>,
}

impl VtdUnit {
    fn governs(&self, bdf: PciBdf) -> bool {
        if self.segment != bdf.segment {
            return false;
        }
        self.explicit_bdfs
            .iter()
            .any(|&(b, d, f)| b == bdf.bus && d == bdf.device && f == bdf.function)
            || self.include_pci_all
    }

    fn governs_explicitly(&self, bdf: PciBdf) -> bool {
        self.segment == bdf.segment
            && self
                .explicit_bdfs
                .iter()
                .any(|&(b, d, f)| b == bdf.bus && d == bdf.device && f == bdf.function)
    }

    fn write_gcmd(&self, set_bit: u32, wait_bit: u32) -> bool {
        let mmio = self.mmio.mmio();
        // Preserve sticky status bits per Intel VT-d spec (mask out one-shot command bits).
        let base = mmio.read32(REG_GSTS) & 0x96FF_FFFF;
        mmio.write32(REG_GCMD, base | set_bit);
        for _ in 0..POLL_LIMIT {
            if (mmio.read32(REG_GSTS) & wait_bit) != 0 {
                return true;
            }
            core::hint::spin_loop();
        }
        false
    }

    fn invalidate_context(&self, domain_id: Option<u16>) {
        let mmio = self.mmio.mmio();
        let cmd = match domain_id {
            Some(did) => vtd::ccmd_invalidate_domain(did),
            None => vtd::ccmd_invalidate_global(),
        };
        mmio.write64(REG_CCMD, cmd);
        for _ in 0..POLL_LIMIT {
            if (mmio.read64(REG_CCMD) & CCMD_ICC) == 0 {
                break;
            }
            core::hint::spin_loop();
        }
    }

    fn invalidate_iotlb(&self, domain_id: Option<u16>) {
        let mmio = self.mmio.mmio();
        let reg = self.caps.iro_offset + 8;
        let cmd = match domain_id {
            Some(did) => vtd::iotlb_invalidate_domain(did),
            None => vtd::iotlb_invalidate_global(),
        };
        mmio.write64(reg, cmd);
        for _ in 0..POLL_LIMIT {
            if (mmio.read64(reg) & IOTLB_IVT) == 0 {
                break;
            }
            core::hint::spin_loop();
        }
    }

    fn sync_table_frame(&self, pa: Pa) {
        if !self.caps.coherent_walk {
            crate::arch::dma_cache_sync_ram(pa, PAGE_SIZE, true);
        }
    }

    fn drain_faults(&self, unit_idx: usize, out: &mut Vec<HwFault>) {
        let mmio = self.mmio.mmio();
        for slot in 0..self.caps.nro_faults {
            let off = self.caps.fro_offset + slot * 16;
            if off + 16 > mmio.len() {
                break;
            }
            let lo = mmio.read64(off);
            let hi = mmio.read64(off + 8);
            if let Some(rec) = VtdFaultRecord::decode(lo, hi) {
                if out.try_reserve(1).is_ok() {
                    out.push(HwFault {
                        unit: unit_idx,
                        source_id: u32::from(rec.source_id),
                        is_read: rec.is_read,
                        reason: rec.reason,
                        address: rec.address,
                    });
                }
                // Clear Fault bit (bit 63 of high qword, RW1C).
                mmio.write64(off + 8, 1u64 << 63);
            }
        }
        let fsts = mmio.read32(REG_FSTS);
        if (fsts & (FSTS_PFO | FSTS_PPF)) != 0 {
            mmio.write32(REG_FSTS, fsts & (FSTS_PFO | FSTS_PPF));
        }
    }
}

struct VtdDomain {
    /// Hardware Domain ID (`1..max_domains`; 0 reserved).
    did: u16,
    levels: u8,
    root_pa: u64,
    tables: FrameTablePool,
    attached: Vec<(usize, PciBdf)>,
}

/// Active Intel VT-d hardware IOMMU state across all ACPI `DRHD` units.
pub(crate) struct HwIommu {
    units: Vec<VtdUnit>,
    reserved: Vec<ReservedRegion>,
    domains: BTreeMap<u32, VtdDomain>,
    next_domain_handle: u32,
    next_did: u16,
    max_did: u16,
    common_levels: u8,
    snoop_all: bool,
}

impl HwIommu {
    /// Probe ACPI `DMAR`, initialize every `DRHD` unit with deny-all root
    /// tables, enable DMA translation, and return `Some(Self)` if active.
    pub(crate) fn init() -> Option<Self> {
        let raw = platform::acpi_table(b"DMAR", None, None)?;
        let dmar = parse_dmar(&raw)?;

        let mut reserved = Vec::new();
        for rmrr in dmar.rmrrs() {
            let mut bdfs = Vec::new();
            for s in rmrr.scopes() {
                if matches!(
                    s.kind,
                    DeviceScopeKind::PciEndpoint | DeviceScopeKind::PciSubHierarchy
                ) && let Some((dev, func)) = s.path().next()
                    && let Some(bdf) = PciBdf::new(rmrr.segment, s.start_bus, dev, func)
                    && bdfs.try_reserve(1).is_ok()
                {
                    bdfs.push(bdf);
                }
            }
            if reserved.try_reserve(1).is_ok() {
                reserved.push(ReservedRegion {
                    segment: rmrr.segment,
                    base: rmrr.base,
                    limit: rmrr.limit,
                    bdfs,
                });
            }
        }

        let mut units = Vec::new();
        let mut max_did = u16::MAX;
        let mut common_levels: u8 = 4;
        let mut snoop_all = true;

        for drhd in dmar.drhds() {
            // Map initial 4 KiB to read CAP/ECAP; remap wider if FRO/IRO exceeds 4 KiB.
            let initial = platform::map_acpi_mmio(Pa::new(drhd.register_base), PAGE_SIZE)?;
            let cap = initial.mmio().read64(REG_CAP);
            let ecap = initial.mmio().read64(REG_ECAP);
            let caps = VtdCaps::decode(cap, ecap);
            let Some(levels) = caps.choose_levels() else {
                kprintln!(
                    "iommu: VT-d unit @{:#x} supports neither 39-bit nor 48-bit AGAW; skipping",
                    drhd.register_base
                );
                continue;
            };
            let needed_bytes = PAGE_SIZE
                .max(caps.fro_offset + caps.nro_faults * 16)
                .max(caps.iro_offset + 16)
                .next_multiple_of(PAGE_SIZE);
            let mmio = if needed_bytes > PAGE_SIZE {
                drop(initial);
                platform::map_acpi_mmio(Pa::new(drhd.register_base), needed_bytes)?
            } else {
                initial
            };

            let root_table = OwnedFrame::alloc()?;
            let mut explicit_bdfs = Vec::new();
            for s in drhd.scopes() {
                if matches!(
                    s.kind,
                    DeviceScopeKind::PciEndpoint | DeviceScopeKind::PciSubHierarchy
                ) && let Some((dev, func)) = s.path().next()
                    && explicit_bdfs.try_reserve(1).is_ok()
                {
                    explicit_bdfs.push((s.start_bus, dev, func));
                }
            }

            let unit = VtdUnit {
                segment: drhd.segment,
                include_pci_all: drhd.include_pci_all(),
                explicit_bdfs,
                mmio,
                caps,
                levels,
                root_table,
                context_tables: BTreeMap::new(),
            };
            unit.sync_table_frame(unit.root_table.pa());

            // Mask fault interrupts (we poll/drain synchronously) and clear stale faults.
            unit.mmio.mmio().write32(REG_FECTL, 1 << 31);
            let mut discarded = Vec::new();
            unit.drain_faults(units.len(), &mut discarded);

            // Install root table pointer (legacy root-table mode, bit 11 = 0).
            unit.mmio
                .mmio()
                .write64(REG_RTADDR, unit.root_table.pa().raw());
            if !unit.write_gcmd(GCMD_SRTP, GSTS_RTPS) {
                kprintln!(
                    "iommu: VT-d unit @{:#x} timed out on SRTP",
                    drhd.register_base
                );
                return None;
            }
            unit.invalidate_context(None);
            unit.invalidate_iotlb(None);
            if !unit.write_gcmd(GCMD_TE, GSTS_TES) {
                kprintln!(
                    "iommu: VT-d unit @{:#x} timed out on TE",
                    drhd.register_base
                );
                return None;
            }

            max_did = max_did.min(caps.max_domains);
            common_levels = common_levels.min(levels);
            snoop_all &= caps.snoop_control;
            if units.try_reserve(1).is_err() {
                return None;
            }
            units.push(unit);
        }

        if units.is_empty() {
            return None;
        }

        // If any unit only supports 39-bit AGAW, use 3-level SLPT across domains
        // (all units supporting 48-bit on Intel also support 39-bit or we pick per-unit).
        if units.iter().any(|u| u.levels == 3) && units.iter().all(|u| u.caps.sagaw_39) {
            common_levels = 3;
            for u in &mut units {
                u.levels = 3;
            }
        }

        Some(Self {
            units,
            reserved,
            domains: BTreeMap::new(),
            next_domain_handle: 1,
            next_did: 1,
            max_did,
            common_levels,
            snoop_all,
        })
    }

    pub(crate) fn backend_name(&self) -> &'static str {
        "Intel VT-d"
    }

    pub(crate) fn unit_count(&self) -> usize {
        self.units.len()
    }

    pub(crate) fn reserved_regions(&self) -> &[ReservedRegion] {
        &self.reserved
    }

    fn unit_index_for_bdf(&self, bdf: PciBdf) -> Option<usize> {
        if let Some(idx) = self.units.iter().position(|u| u.governs_explicitly(bdf)) {
            return Some(idx);
        }
        self.units.iter().position(|u| u.governs(bdf))
    }

    pub(crate) fn covers_bdf(&self, bdf: PciBdf) -> bool {
        self.unit_index_for_bdf(bdf).is_some()
    }

    fn alloc_did(&mut self) -> Option<u16> {
        let cap = self.max_did.max(2);
        for _ in 1..cap {
            let candidate = self.next_did;
            self.next_did = if candidate + 1 >= cap {
                1
            } else {
                candidate + 1
            };
            if !self.domains.values().any(|d| d.did == candidate) {
                return Some(candidate);
            }
        }
        None
    }

    pub(crate) fn create_domain(&mut self) -> Option<HwDomainId> {
        let did = self.alloc_did()?;
        let mut tables = FrameTablePool::new();
        let root_pa = tables.alloc_table()?;
        let id = self.next_domain_handle;
        self.next_domain_handle = self.next_domain_handle.checked_add(1)?;
        self.domains.insert(
            id,
            VtdDomain {
                did,
                levels: self.common_levels,
                root_pa,
                tables,
                attached: Vec::new(),
            },
        );
        Some(HwDomainId(id))
    }

    pub(crate) fn destroy_domain(&mut self, domain: HwDomainId) {
        let attached = self
            .domains
            .get(&domain.0)
            .map(|d| d.attached.clone())
            .unwrap_or_default();
        for (_, bdf) in attached {
            self.detach_bdf(bdf);
        }
        if let Some(mut dom) = self.domains.remove(&domain.0) {
            vtd::slpt_free_all(&mut dom.tables, dom.root_pa, dom.levels);
        }
    }

    pub(crate) fn attach_bdf(&mut self, bdf: PciBdf, domain: HwDomainId) -> bool {
        let Some(unit_idx) = self.unit_index_for_bdf(bdf) else {
            return false;
        };
        // Detach from any previous domain first.
        self.detach_bdf(bdf);
        let Some(dom) = self.domains.get_mut(&domain.0) else {
            return false;
        };
        let (did, slpt_pa, levels) = (dom.did, dom.root_pa, dom.levels);
        if dom.attached.try_reserve(1).is_err() {
            return false;
        }
        let unit = &mut self.units[unit_idx];
        let ctx_frame = if let Some(frame) = unit.context_tables.get_mut(&bdf.bus) {
            frame
        } else {
            let Some(fresh) = OwnedFrame::alloc() else {
                return false;
            };
            let ctx_pa = fresh.pa();
            unit.sync_table_frame(ctx_pa);
            let (r_lo, r_hi) = vtd::root_entry(ctx_pa.raw());
            let slot = usize::from(bdf.bus) * 2;
            unit.root_table.write_u64(slot + 1, r_hi);
            unit.root_table.write_u64(slot, r_lo);
            unit.sync_table_frame(unit.root_table.pa());
            unit.context_tables.insert(bdf.bus, fresh);
            unit.context_tables.get_mut(&bdf.bus).unwrap()
        };
        let (c_lo, c_hi) = vtd::context_entry_slpt(slpt_pa, did, levels);
        let cslot = usize::from(bdf.devfn()) * 2;
        ctx_frame.write_u64(cslot + 1, c_hi);
        ctx_frame.write_u64(cslot, c_lo);
        let ctx_pa = ctx_frame.pa();
        unit.sync_table_frame(ctx_pa);
        unit.invalidate_context(None);
        unit.invalidate_iotlb(Some(did));
        dom.attached.push((unit_idx, bdf));
        true
    }

    pub(crate) fn detach_bdf(&mut self, bdf: PciBdf) {
        let Some(unit_idx) = self.unit_index_for_bdf(bdf) else {
            return;
        };
        let mut prev_did = None;
        for dom in self.domains.values_mut() {
            if let Some(pos) = dom.attached.iter().position(|&(_, b)| b == bdf) {
                dom.attached.remove(pos);
                prev_did = Some(dom.did);
                break;
            }
        }
        let unit = &mut self.units[unit_idx];
        if let Some(ctx_frame) = unit.context_tables.get_mut(&bdf.bus) {
            let (c_lo, c_hi) = vtd::context_entry_absent();
            let cslot = usize::from(bdf.devfn()) * 2;
            ctx_frame.write_u64(cslot, c_lo);
            ctx_frame.write_u64(cslot + 1, c_hi);
            let ctx_pa = ctx_frame.pa();
            unit.sync_table_frame(ctx_pa);
            unit.invalidate_context(prev_did);
            unit.invalidate_iotlb(prev_did);
        }
    }

    pub(crate) fn map_page(
        &mut self,
        domain: HwDomainId,
        iova: u64,
        pa: Pa,
        read: bool,
        write: bool,
    ) -> Result<(), IommuMapError> {
        let snoop = self.snoop_all;
        let dom = self
            .domains
            .get_mut(&domain.0)
            .ok_or(IommuMapError::OutOfRange)?;
        vtd::slpt_map_4k(
            &mut dom.tables,
            dom.root_pa,
            dom.levels,
            iova,
            pa.raw(),
            read,
            write,
            snoop,
        )?;
        // Under VT-d Caching Mode (e.g. QEMU caching-mode=on), non-present ->
        // present transitions also require an IOTLB flush before DMA uses them.
        let did = dom.did;
        let needs_cm_flush = self.units.iter().any(|u| u.caps.caching_mode);
        if needs_cm_flush {
            for unit in &self.units {
                if unit.caps.caching_mode {
                    unit.invalidate_iotlb(Some(did));
                }
            }
        }
        Ok(())
    }

    pub(crate) fn unmap_page(&mut self, domain: HwDomainId, iova: u64) -> Option<Pa> {
        let dom = self.domains.get_mut(&domain.0)?;
        vtd::slpt_unmap_4k(&mut dom.tables, dom.root_pa, dom.levels, iova).map(Pa::new)
    }

    pub(crate) fn flush_domain(&mut self, domain: HwDomainId) {
        let Some(dom) = self.domains.get(&domain.0) else {
            return;
        };
        let did = dom.did;
        if dom.attached.is_empty() {
            for unit in &self.units {
                unit.invalidate_iotlb(Some(did));
            }
        } else {
            for &(unit_idx, _) in &dom.attached {
                self.units[unit_idx].invalidate_iotlb(Some(did));
            }
        }
    }

    pub(crate) fn drain_faults(&mut self, out: &mut Vec<HwFault>) {
        for (idx, unit) in self.units.iter().enumerate() {
            unit.drain_faults(idx, out);
        }
    }
}
