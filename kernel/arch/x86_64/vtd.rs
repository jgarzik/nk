//! Intel VT-d (DMAR) hardware IOMMU backend for x86-64.
//!
//! 100% safe Rust (`#![forbid(unsafe_code)]`) built on NK's RAII `IoMapping`
//! and `OwnedFrame` capabilities and the host-tested `nk_acpi::dmar` and
//! `nk_hal::iommu::vtd` cores.

#![forbid(unsafe_code)]

use crate::hal::iommu::{FrameTablePool, HwDomainId, HwFault, ReservedRegion};
use crate::hal::pci;
use crate::hal::platform;
use crate::memory::{OwnedFrame, PAGE_SIZE, Pa, io::IoMapping};
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use nk_acpi::dmar::{DeviceScope, DeviceScopeKind, parse_dmar};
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

/// Flush one 4 KiB page-table/root/context frame to DRAM for non-coherent
/// VT-d hardware (`ECAP.C == 0`).
fn flush_vtd_page(pa: Pa) {
    let va = crate::memory::phys_to_virt(pa).addr();
    crate::arch::invalidate_cache_range(va, PAGE_SIZE);
}

/// Resolve an ACPI `DMAR` Device Scope path through any intermediate PCIe
/// bridges (`Primary -> Secondary Bus` at config offset `0x19`) to its final
/// endpoint/bridge `(bus, dev, func)`.
fn resolve_scope_bdf(segment: u16, scope: &DeviceScope<'_>) -> Option<(u8, u8, u8)> {
    let mut path = scope.path();
    let (mut dev, mut func) = path.next()?;
    let mut bus = scope.start_bus;
    for (next_dev, next_func) in path {
        let bridge = pci::Function {
            segment,
            bus,
            device: dev,
            function: func,
        };
        let mut buses = [0u8; 3];
        if pci::read(bridge, 0x18, &mut buses) != 3 {
            return None;
        }
        bus = buses[1]; // Secondary Bus Number
        dev = next_dev;
        func = next_func;
    }
    Some((bus, dev, func))
}

/// Read a PCIe bridge's `(secondary_bus, subordinate_bus)` range (`0x19..=0x1A`)
/// for a `PciSubHierarchy` scope.
fn bridge_bus_range(segment: u16, bus: u8, dev: u8, func: u8) -> Option<(u8, u8)> {
    let bridge = pci::Function {
        segment,
        bus,
        device: dev,
        function: func,
    };
    let mut buses = [0u8; 3];
    if pci::read(bridge, 0x18, &mut buses) != 3 {
        return None;
    }
    let secondary = buses[1];
    let subordinate = buses[2];
    (secondary != 0 && secondary <= subordinate).then_some((secondary, subordinate))
}

/// One Intel VT-d DMA Remapping Hardware Unit (`DRHD`).
struct VtdUnit {
    segment: u16,
    include_pci_all: bool,
    explicit_bdfs: Vec<(u8, u8, u8)>,
    bus_ranges: Vec<(u8, u8)>,
    mmio: IoMapping,
    caps: VtdCaps,
    levels: u8,
    root_table: OwnedFrame,
    /// Per-bus 4 KiB Context Tables allocated on demand (indexed by PCI bus `0..=255`).
    context_tables: BTreeMap<u8, OwnedFrame>,
    translation_enabled: bool,
}

impl Drop for VtdUnit {
    fn drop(&mut self) {
        if self.translation_enabled {
            let mmio = self.mmio.mmio();
            let base = mmio.read32(REG_GSTS) & 0x96FF_FFFF;
            mmio.write32(REG_GCMD, base & !GCMD_TE);
            for _ in 0..POLL_LIMIT {
                if (mmio.read32(REG_GSTS) & GSTS_TES) == 0 {
                    break;
                }
                core::hint::spin_loop();
            }
            self.translation_enabled = false;
        }
    }
}

impl VtdUnit {
    fn governs(&self, bdf: PciBdf) -> bool {
        if self.segment != bdf.segment {
            return false;
        }
        self.governs_explicitly(bdf) || self.include_pci_all
    }

    fn governs_explicitly(&self, bdf: PciBdf) -> bool {
        if self.segment != bdf.segment {
            return false;
        }
        self.explicit_bdfs
            .iter()
            .any(|&(b, d, f)| b == bdf.bus && d == bdf.device && f == bdf.function)
            || self
                .bus_ranges
                .iter()
                .any(|&(lo, hi)| bdf.bus >= lo && bdf.bus <= hi)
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
            flush_vtd_page(pa);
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
    all_coherent: bool,
}

impl HwIommu {
    /// Probe ACPI `DMAR`, initialize every `DRHD` unit with deny-all root
    /// tables, enable DMA translation, and return `Some(Self)` if active.
    pub(crate) fn init() -> Option<Self> {
        let raw = platform::acpi_table(b"DMAR", None, None)?;
        let dmar = parse_dmar(&raw)?;

        // Parse RMRRs fail-closed so we never enable translation while silently
        // dropping a firmware-reserved DMA memory region.
        let mut reserved = Vec::new();
        for rmrr in dmar.rmrrs() {
            let mut bdfs = Vec::new();
            let mut bus_ranges = Vec::new();
            for s in rmrr.scopes() {
                if matches!(
                    s.kind,
                    DeviceScopeKind::PciEndpoint | DeviceScopeKind::PciSubHierarchy
                ) && let Some((bus, dev, func)) = resolve_scope_bdf(rmrr.segment, &s)
                {
                    if let Some(bdf) = PciBdf::new(rmrr.segment, bus, dev, func) {
                        bdfs.try_reserve(1).ok()?;
                        bdfs.push(bdf);
                    }
                    if s.kind == DeviceScopeKind::PciSubHierarchy
                        && let Some(range) = bridge_bus_range(rmrr.segment, bus, dev, func)
                    {
                        bus_ranges.try_reserve(1).ok()?;
                        bus_ranges.push(range);
                    }
                }
            }
            reserved.try_reserve(1).ok()?;
            reserved.push(ReservedRegion {
                segment: rmrr.segment,
                base: rmrr.base,
                limit: rmrr.limit,
                bdfs,
                bus_ranges,
            });
        }

        let mut units = Vec::new();
        let mut max_did = u16::MAX;
        let mut snoop_all = true;
        let mut all_coherent = true;

        for drhd in dmar.drhds() {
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
            let mut bus_ranges = Vec::new();
            for s in drhd.scopes() {
                if matches!(
                    s.kind,
                    DeviceScopeKind::PciEndpoint | DeviceScopeKind::PciSubHierarchy
                ) && let Some((bus, dev, func)) = resolve_scope_bdf(drhd.segment, &s)
                {
                    explicit_bdfs.try_reserve(1).ok()?;
                    explicit_bdfs.push((bus, dev, func));
                    if s.kind == DeviceScopeKind::PciSubHierarchy
                        && let Some(range) = bridge_bus_range(drhd.segment, bus, dev, func)
                    {
                        bus_ranges.try_reserve(1).ok()?;
                        bus_ranges.push(range);
                    }
                }
            }

            let unit = VtdUnit {
                segment: drhd.segment,
                include_pci_all: drhd.include_pci_all(),
                explicit_bdfs,
                bus_ranges,
                mmio,
                caps,
                levels,
                root_table,
                context_tables: BTreeMap::new(),
                translation_enabled: false,
            };
            unit.sync_table_frame(unit.root_table.pa());

            max_did = max_did.min(caps.max_domains);
            snoop_all &= caps.snoop_control;
            all_coherent &= caps.coherent_walk;
            units.try_reserve(1).ok()?;
            units.push(unit);
        }

        if units.is_empty() {
            return None;
        }

        // Intersect supported AGAWs across all units so every domain's SLPT
        // level count is guaranteed supported by every active DRHD.
        let common_levels = if units.iter().all(|u| u.caps.sagaw_48) {
            4
        } else if units.iter().all(|u| u.caps.sagaw_39) {
            3
        } else {
            kprintln!("iommu: VT-d DRHD units share no common 39/48-bit AGAW; aborting init");
            return None;
        };
        for u in &mut units {
            u.levels = common_levels;
        }

        // Enable translation across all units in a second pass; if any unit
        // fails, `Drop for VtdUnit` disables translation on already-enabled
        // units before freeing their root tables.
        for (idx, unit) in units.iter_mut().enumerate() {
            unit.mmio.mmio().write32(REG_FECTL, 1 << 31);
            let mut discarded = Vec::new();
            unit.drain_faults(idx, &mut discarded);

            unit.mmio
                .mmio()
                .write64(REG_RTADDR, unit.root_table.pa().raw());
            if !unit.write_gcmd(GCMD_SRTP, GSTS_RTPS) {
                kprintln!("iommu: VT-d unit {idx} timed out on SRTP");
                return None;
            }
            unit.invalidate_context(None);
            unit.invalidate_iotlb(None);
            if !unit.write_gcmd(GCMD_TE, GSTS_TES) {
                kprintln!("iommu: VT-d unit {idx} timed out on TE");
                return None;
            }
            unit.translation_enabled = true;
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
            all_coherent,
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

    pub(crate) fn max_iova_exclusive(&self) -> u64 {
        vtd::max_iova_exclusive(self.common_levels).unwrap_or(1u64 << 39)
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

    pub(crate) fn input_mapping_id(&self, bdf: PciBdf) -> Option<u32> {
        self.covers_bdf(bdf).then(|| u32::from(bdf.requester_id()))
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
        let sync = (!self.all_coherent).then_some(flush_vtd_page as fn(Pa));
        let mut tables = FrameTablePool::new_with_sync(sync);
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
            .get_mut(&domain.0)
            .map(|d| core::mem::take(&mut d.attached))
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
        // Pre-validate domain and reserve all fallible allocations BEFORE
        // detaching any previous domain so OOM never leaves the device stranded.
        let (did, slpt_pa, levels) = {
            let Some(dom) = self.domains.get_mut(&domain.0) else {
                return false;
            };
            if dom.attached.try_reserve(1).is_err() {
                return false;
            }
            (dom.did, dom.root_pa, dom.levels)
        };
        let needs_ctx = !self.units[unit_idx].context_tables.contains_key(&bdf.bus);
        let fresh_ctx = if needs_ctx {
            let Some(frame) = OwnedFrame::alloc() else {
                return false;
            };
            Some(frame)
        } else {
            None
        };

        // Now all fallible steps succeeded; detach any previous attachment cleanly.
        self.detach_bdf(bdf);

        let unit = &mut self.units[unit_idx];
        if let Some(fresh) = fresh_ctx {
            let ctx_pa = fresh.pa();
            unit.sync_table_frame(ctx_pa);
            let (r_lo, r_hi) = vtd::root_entry(ctx_pa.raw());
            let slot = usize::from(bdf.bus) * 2;
            unit.root_table.write_u64(slot + 1, r_hi);
            unit.root_table.write_u64(slot, r_lo);
            unit.sync_table_frame(unit.root_table.pa());
            unit.context_tables.insert(bdf.bus, fresh);
        }
        let Some(ctx_frame) = unit.context_tables.get_mut(&bdf.bus) else {
            return false;
        };
        let (c_lo, c_hi) = vtd::context_entry_slpt(slpt_pa, did, levels);
        let cslot = usize::from(bdf.devfn()) * 2;
        ctx_frame.write_u64(cslot + 1, c_hi);
        ctx_frame.write_u64(cslot, c_lo);
        let ctx_pa = ctx_frame.pa();
        unit.sync_table_frame(ctx_pa);
        unit.invalidate_context(None);
        unit.invalidate_iotlb(Some(did));
        if let Some(dom) = self.domains.get_mut(&domain.0) {
            dom.attached.push((unit_idx, bdf));
        }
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

    pub(crate) fn lookup_page(&self, domain: HwDomainId, iova: u64) -> Option<Pa> {
        let dom = self.domains.get(&domain.0)?;
        vtd::slpt_lookup_4k(&dom.tables, dom.root_pa, dom.levels, iova).map(Pa::new)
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
