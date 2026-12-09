//! ARM SMMUv3 (ACPI `IORT`) hardware IOMMU backend for arm64.
//!
//! 100% safe Rust (`#![forbid(unsafe_code)]`) built on NK's RAII `IoMapping`,
//! `OwnedFrame`, and `OwnedFrames` capabilities and the host-tested
//! `nk_acpi::iort` and `nk_hal::iommu::smmu` cores.

#![forbid(unsafe_code)]

use crate::hal::iommu::{FrameTablePool, HwDomainId, HwFault, ReservedRegion};
use crate::hal::platform;
use crate::memory::{OwnedFrame, OwnedFrames, PAGE_SIZE, Pa, PageCount, Pfn, io::IoMapping};
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{Ordering, fence};
use nk_acpi::iort::{IdMapping, parse_iort};
use nk_hal::iommu::smmu::SmmuEvent;
use nk_hal::iommu::{
    IommuMapError, IommuTableMem, PciBdf,
    smmu::{
        self, CR0_CMDQEN, CR0_EVENTQEN, CR0_SMMUEN, CR1_DEFAULT, CR2_PTM, GBPA_ABORT, GBPA_UPDATE,
        REG_CMDQ_BASE, REG_CMDQ_CONS, REG_CMDQ_PROD, REG_CR0, REG_CR0ACK, REG_CR1, REG_CR2,
        REG_EVENTQ_BASE, REG_EVENTQ_CONS, REG_EVENTQ_PROD, REG_GBPA, REG_IDR0, REG_IDR1, REG_IDR5,
        REG_STRTAB_BASE, REG_STRTAB_BASE_CFG, SmmuCaps,
    },
};
use nk_memory::frames::Within;

/// Size of an ARM SMMUv3 register space (Page 0 + Page 1 = 128 KiB).
const SMMU_MMIO_BYTES: usize = 0x20000;
/// Bounded poll iterations for SMMUv3 `CR0ACK` / `GBPA` / `CMDQ_CONS`.
const POLL_LIMIT: u32 = 1_000_000;
/// Maximum linear stream table size: `2^11 = 2048` StreamIDs (128 KiB, covers PCI buses 0..7).
const MAX_STRTAB_LOG2: u8 = 11;

struct PciRoute {
    segment: u32,
    mapping: IdMapping,
    unit_idx: usize,
}

struct SmmuUnit {
    mmio: IoMapping,
    caps: SmmuCaps,
    strtab: OwnedFrames,
    strtab_entries: u32,
    cmdq: OwnedFrame,
    cmdq_log2: u8,
    cmdq_prod: u32,
    eventq: OwnedFrame,
    eventq_log2: u8,
    eventq_cons: u32,
}

impl SmmuUnit {
    fn sync_mem(&self, pa: Pa, bytes: usize) {
        fence(Ordering::Release);
        if !self.caps.coherent {
            crate::arch::dma_cache_sync_ram(pa, bytes, true);
        }
    }

    fn set_cr0(&self, value: u32) -> bool {
        let mmio = self.mmio.mmio();
        mmio.write32(REG_CR0, value);
        for _ in 0..POLL_LIMIT {
            if mmio.read32(REG_CR0ACK) == value {
                return true;
            }
            core::hint::spin_loop();
        }
        false
    }

    fn set_gbpa_abort(&self) -> bool {
        let mmio = self.mmio.mmio();
        mmio.write32(REG_GBPA, GBPA_UPDATE | GBPA_ABORT);
        for _ in 0..POLL_LIMIT {
            if (mmio.read32(REG_GBPA) & GBPA_UPDATE) == 0 {
                return true;
            }
            core::hint::spin_loop();
        }
        false
    }

    fn push_cmd(&mut self, cmd: [u64; 2]) {
        let entries = 1u32 << self.cmdq_log2;
        let mask = entries - 1;
        let idx = (self.cmdq_prod & mask) as usize;
        self.cmdq.write_u64(idx * 2, cmd[0]);
        self.cmdq.write_u64(idx * 2 + 1, cmd[1]);
        self.sync_mem(self.cmdq.pa(), PAGE_SIZE);
        // Advance producer index with wrap bit at bit `cmdq_log2`.
        let wrap_mask = (entries << 1) - 1;
        self.cmdq_prod = (self.cmdq_prod + 1) & wrap_mask;
        self.mmio.mmio().write32(REG_CMDQ_PROD, self.cmdq_prod);
    }

    fn sync_cmdq(&mut self) {
        self.push_cmd(smmu::cmd_sync());
        let mmio = self.mmio.mmio();
        let target = self.cmdq_prod;
        let wrap_mask = ((1u32 << self.cmdq_log2) << 1) - 1;
        for _ in 0..POLL_LIMIT {
            if (mmio.read32(REG_CMDQ_CONS) & wrap_mask) == target {
                break;
            }
            core::hint::spin_loop();
        }
    }

    fn write_ste(&mut self, stream_id: u32, ste: [u64; 8]) {
        let base_word = (stream_id as usize) * 8;
        // Write words 1..8 before word 0 (which carries Valid bit) for atomic STE publication.
        for (i, &w) in ste.iter().enumerate().skip(1) {
            self.strtab.write_u64(base_word + i, w);
        }
        fence(Ordering::Release);
        self.strtab.write_u64(base_word, ste[0]);
        self.sync_mem(
            Pa::new(self.strtab.pa().raw() + u64::from(stream_id) * 64),
            64,
        );
    }

    fn drain_events(&mut self, unit_idx: usize, out: &mut Vec<HwFault>) {
        let mmio = self.mmio.mmio();
        let entries = 1u32 << self.eventq_log2;
        let idx_mask = entries - 1;
        let wrap_mask = (entries << 1) - 1;
        let prod = mmio.read32(REG_EVENTQ_PROD) & wrap_mask;
        while self.eventq_cons != prod {
            fence(Ordering::Acquire);
            let idx = (self.eventq_cons & idx_mask) as usize;
            let raw = [
                self.eventq.read_u64(idx * 4),
                self.eventq.read_u64(idx * 4 + 1),
                self.eventq.read_u64(idx * 4 + 2),
                self.eventq.read_u64(idx * 4 + 3),
            ];
            let ev = SmmuEvent::decode(raw);
            if out.try_reserve(1).is_ok() {
                out.push(HwFault {
                    unit: unit_idx,
                    source_id: ev.stream_id,
                    is_read: ev.rnw,
                    reason: ev.code,
                    address: ev.input_addr,
                });
            }
            self.eventq_cons = (self.eventq_cons + 1) & wrap_mask;
            mmio.write32(REG_EVENTQ_CONS, self.eventq_cons);
        }
    }
}

struct SmmuDomain {
    asid: u16,
    cd_frame: OwnedFrame,
    root_pa: u64,
    tables: FrameTablePool,
    attached: Vec<(usize, PciBdf, u32)>,
}

/// Active ARM SMMUv3 hardware IOMMU state across all ACPI `IORT` SMMUv3 nodes.
pub(crate) struct HwIommu {
    units: Vec<SmmuUnit>,
    routes: Vec<PciRoute>,
    domains: BTreeMap<u32, SmmuDomain>,
    next_domain_handle: u32,
    next_asid: u16,
    max_asid: u16,
    common_oas_enc: u8,
}

impl HwIommu {
    /// Probe ACPI `IORT`, initialize every Stage-1-capable `SMMUv3` unit with
    /// aborting default STEs, enable translation, and return `Some(Self)` if active.
    pub(crate) fn init() -> Option<Self> {
        let raw = platform::acpi_table(b"IORT", None, None)?;
        let iort = parse_iort(&raw)?;

        let mut units = Vec::new();
        let mut node_offsets: Vec<(usize, usize)> = Vec::new();
        let mut max_asid = u16::MAX;
        let mut common_oas_enc = 5u8;

        for node in iort.smmuv3_nodes() {
            let Some(mmio) = platform::map_acpi_mmio(Pa::new(node.base_address), SMMU_MMIO_BYTES)
            else {
                continue;
            };
            let idr0 = mmio.mmio().read32(REG_IDR0);
            let idr1 = mmio.mmio().read32(REG_IDR1);
            let idr5 = mmio.mmio().read32(REG_IDR5);
            let caps = SmmuCaps::decode(idr0, idr1, idr5);
            if !caps.s1p || !caps.ttf_aa64 {
                kprintln!(
                    "iommu: SMMUv3 @{:#x} lacks Stage-1 AArch64 support; skipping",
                    node.base_address
                );
                continue;
            }
            let log2size = caps.sidsize.min(MAX_STRTAB_LOG2);
            let strtab_entries = 1u32 << log2size;
            let strtab_bytes = (strtab_entries as usize) * 64;
            let strtab_pages = strtab_bytes.div_ceil(PAGE_SIZE);
            // ARM IHI 0070E: linear stream table must be aligned to `max(64, strtab_bytes)`.
            let within = Within {
                lowest: Pfn::ZERO,
                highest: Pfn::new(u64::MAX / (PAGE_SIZE as u64)),
                align: PageCount::from_usize(strtab_pages.next_power_of_two()),
                boundary: PageCount::ZERO,
            };
            let mut strtab = OwnedFrames::alloc_within(strtab_pages, &within)?;
            // Initialize every STE to abort (`V=1, Config=0b000`).
            let abort_ste = smmu::ste_abort();
            for sid in 0..strtab_entries as usize {
                strtab.write_u64(sid * 8, abort_ste[0]);
            }

            let cmdq = OwnedFrame::alloc()?;
            let eventq = OwnedFrame::alloc()?;
            let cmdq_log2 = caps.cmdq_log2.min(8); // up to 256 * 16B = 4 KiB
            let eventq_log2 = caps.eventq_log2.min(7); // up to 128 * 32B = 4 KiB

            let mut unit = SmmuUnit {
                mmio,
                caps,
                strtab,
                strtab_entries,
                cmdq,
                cmdq_log2,
                cmdq_prod: 0,
                eventq,
                eventq_log2,
                eventq_cons: 0,
            };
            unit.sync_mem(unit.strtab.pa(), strtab_pages * PAGE_SIZE);

            // Disable SMMU cleanly while programming tables and queues.
            if !unit.set_cr0(0) || !unit.set_gbpa_abort() {
                kprintln!("iommu: SMMUv3 @{:#x} failed reset/GBPA", node.base_address);
                return None;
            }
            {
                let regs = unit.mmio.mmio();
                regs.write32(REG_CR1, CR1_DEFAULT);
                regs.write32(REG_CR2, CR2_PTM);
                // Linear stream table: FMT=0 (bits 17:16), LOG2SIZE (bits 5:0), RA=1 (bit 62).
                regs.write64(REG_STRTAB_BASE, unit.strtab.pa().raw() | (1u64 << 62));
                regs.write32(REG_STRTAB_BASE_CFG, u32::from(log2size));
                regs.write64(
                    REG_CMDQ_BASE,
                    unit.cmdq.pa().raw() | (1u64 << 62) | u64::from(cmdq_log2),
                );
                regs.write32(REG_CMDQ_PROD, 0);
                regs.write32(REG_CMDQ_CONS, 0);
                regs.write64(
                    REG_EVENTQ_BASE,
                    unit.eventq.pa().raw() | (1u64 << 62) | u64::from(eventq_log2),
                );
                regs.write32(REG_EVENTQ_PROD, 0);
                regs.write32(REG_EVENTQ_CONS, 0);
            }
            if !unit.set_cr0(CR0_CMDQEN | CR0_EVENTQEN) {
                kprintln!(
                    "iommu: SMMUv3 @{:#x} timed out enabling queues",
                    node.base_address
                );
                return None;
            }
            unit.push_cmd(smmu::cmd_cfgi_all());
            unit.push_cmd(smmu::cmd_tlbi_nsnh_all());
            unit.sync_cmdq();
            if !unit.set_cr0(CR0_SMMUEN | CR0_CMDQEN | CR0_EVENTQEN) {
                kprintln!(
                    "iommu: SMMUv3 @{:#x} timed out enabling SMMUEN",
                    node.base_address
                );
                return None;
            }

            let unit_idx = units.len();
            if units.try_reserve(1).is_err() || node_offsets.try_reserve(1).is_err() {
                return None;
            }
            max_asid = max_asid.min(if caps.asid16 { u16::MAX } else { 255 });
            common_oas_enc = common_oas_enc.min(caps.oas_enc);
            units.push(unit);
            node_offsets.push((node.offset, unit_idx));
        }

        if units.is_empty() {
            return None;
        }

        let mut routes = Vec::new();
        for rc in iort.pci_root_complexes() {
            for mapping in rc.id_mappings() {
                let target = mapping.output_reference as usize;
                if let Some(&(_, unit_idx)) = node_offsets.iter().find(|&&(off, _)| off == target)
                    && routes.try_reserve(1).is_ok()
                {
                    routes.push(PciRoute {
                        segment: rc.segment,
                        mapping,
                        unit_idx,
                    });
                }
            }
        }

        Some(Self {
            units,
            routes,
            domains: BTreeMap::new(),
            next_domain_handle: 1,
            next_asid: 1,
            max_asid,
            common_oas_enc,
        })
    }

    pub(crate) fn backend_name(&self) -> &'static str {
        "ARM SMMUv3"
    }

    pub(crate) fn unit_count(&self) -> usize {
        self.units.len()
    }

    pub(crate) fn reserved_regions(&self) -> &[ReservedRegion] {
        &[]
    }

    fn route_bdf(&self, bdf: PciBdf) -> Option<(usize, u32)> {
        let seg = u32::from(bdf.segment);
        let req = u32::from(bdf.requester_id());
        for r in &self.routes {
            if r.segment != seg {
                continue;
            }
            if let Some((stream_id, _)) = r.mapping.map(req)
                && stream_id < self.units[r.unit_idx].strtab_entries
            {
                return Some((r.unit_idx, stream_id));
            }
        }
        None
    }

    pub(crate) fn covers_bdf(&self, bdf: PciBdf) -> bool {
        self.route_bdf(bdf).is_some()
    }

    fn alloc_asid(&mut self) -> Option<u16> {
        let cap = self.max_asid.max(2);
        for _ in 1..cap {
            let candidate = self.next_asid;
            self.next_asid = if candidate + 1 >= cap {
                1
            } else {
                candidate + 1
            };
            if !self.domains.values().any(|d| d.asid == candidate) {
                return Some(candidate);
            }
        }
        None
    }

    pub(crate) fn create_domain(&mut self) -> Option<HwDomainId> {
        let asid = self.alloc_asid()?;
        let mut cd_frame = OwnedFrame::alloc()?;
        let mut tables = FrameTablePool::new();
        let root_pa = tables.alloc_table()?;
        let cd = smmu::cd_stage1(root_pa, asid, self.common_oas_enc);
        for (i, &w) in cd.iter().enumerate() {
            cd_frame.write_u64(i, w);
        }
        if let Some(u) = self.units.first() {
            u.sync_mem(cd_frame.pa(), 64);
        }
        let id = self.next_domain_handle;
        self.next_domain_handle = self.next_domain_handle.checked_add(1)?;
        self.domains.insert(
            id,
            SmmuDomain {
                asid,
                cd_frame,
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
        for (_, bdf, _) in attached {
            self.detach_bdf(bdf);
        }
        if let Some(mut dom) = self.domains.remove(&domain.0) {
            smmu::s1_free_all(&mut dom.tables, dom.root_pa);
        }
    }

    pub(crate) fn attach_bdf(&mut self, bdf: PciBdf, domain: HwDomainId) -> bool {
        let Some((unit_idx, stream_id)) = self.route_bdf(bdf) else {
            return false;
        };
        self.detach_bdf(bdf);
        let Some(dom) = self.domains.get_mut(&domain.0) else {
            return false;
        };
        if dom.attached.try_reserve(1).is_err() {
            return false;
        }
        let (cd_pa, asid) = (dom.cd_frame.pa(), dom.asid);
        let unit = &mut self.units[unit_idx];
        unit.sync_mem(cd_pa, 64);
        unit.write_ste(stream_id, smmu::ste_stage1(cd_pa.raw()));
        unit.push_cmd(smmu::cmd_cfgi_ste(stream_id, true));
        unit.push_cmd(smmu::cmd_cfgi_cd(stream_id));
        unit.push_cmd(smmu::cmd_tlbi_nh_asid(asid));
        unit.sync_cmdq();
        dom.attached.push((unit_idx, bdf, stream_id));
        true
    }

    pub(crate) fn detach_bdf(&mut self, bdf: PciBdf) {
        let Some((unit_idx, stream_id)) = self.route_bdf(bdf) else {
            return;
        };
        let mut prev_asid = None;
        for dom in self.domains.values_mut() {
            if let Some(pos) = dom.attached.iter().position(|&(_, b, _)| b == bdf) {
                dom.attached.remove(pos);
                prev_asid = Some(dom.asid);
                break;
            }
        }
        let unit = &mut self.units[unit_idx];
        unit.write_ste(stream_id, smmu::ste_abort());
        unit.push_cmd(smmu::cmd_cfgi_ste(stream_id, true));
        if let Some(asid) = prev_asid {
            unit.push_cmd(smmu::cmd_tlbi_nh_asid(asid));
        }
        unit.sync_cmdq();
    }

    pub(crate) fn map_page(
        &mut self,
        domain: HwDomainId,
        iova: u64,
        pa: Pa,
        _read: bool,
        write: bool,
    ) -> Result<(), IommuMapError> {
        let dom = self
            .domains
            .get_mut(&domain.0)
            .ok_or(IommuMapError::OutOfRange)?;
        smmu::s1_map_4k(&mut dom.tables, dom.root_pa, iova, pa.raw(), write)?;
        fence(Ordering::Release);
        Ok(())
    }

    pub(crate) fn unmap_page(&mut self, domain: HwDomainId, iova: u64) -> Option<Pa> {
        let dom = self.domains.get_mut(&domain.0)?;
        smmu::s1_unmap_4k(&mut dom.tables, dom.root_pa, iova).map(Pa::new)
    }

    pub(crate) fn flush_domain(&mut self, domain: HwDomainId) {
        let Some(dom) = self.domains.get(&domain.0) else {
            return;
        };
        let asid = dom.asid;
        if dom.attached.is_empty() {
            for unit in &mut self.units {
                unit.push_cmd(smmu::cmd_tlbi_nh_asid(asid));
                unit.sync_cmdq();
            }
        } else {
            for &(unit_idx, _, _) in &dom.attached {
                self.units[unit_idx].push_cmd(smmu::cmd_tlbi_nh_asid(asid));
                self.units[unit_idx].sync_cmdq();
            }
        }
    }

    pub(crate) fn drain_faults(&mut self, out: &mut Vec<HwFault>) {
        for (idx, unit) in self.units.iter_mut().enumerate() {
            unit.drain_events(idx, out);
        }
    }
}
