//! Intel VT-d (DMAR) hardware IOMMU backend for x86-64.
//!
//! 100% safe Rust (`#![forbid(unsafe_code)]`) built on NK's RAII `IoMapping`
//! and `OwnedFrame` capabilities and the host-tested `crate::lib::acpi::dmar` and
//! `crate::lib::hal::iommu::vtd` cores.

#![forbid(unsafe_code)]

use crate::hal::iommu::{FrameTablePool, HwDomainId, HwFault, IrStatus, ReservedRegion};
use crate::hal::pci;
use crate::hal::platform;
use crate::kcore::time::spin_until;
use crate::lib::acpi::dmar::{DeviceScope, DeviceScopeKind, parse_dmar};
use crate::lib::hal::iommu::{
    IommuMapError, IommuTableMem, MappingGroup, PciBdf,
    poll::{ANSWER_MICROS, StallAction, UnitWatchdog, WaitResult, start_all_units},
    vtd::{
        self, CCMD_ICC, FSTS_IQE, FSTS_PFO, FSTS_PPF, GCMD_CFI, GCMD_IRE, GCMD_QIE, GCMD_SIRTP,
        GCMD_SRTP, GCMD_TE, GSTS_CFIS, GSTS_IRES, GSTS_IRTPS, GSTS_QIES, GSTS_RTPS, GSTS_TES,
        IOTLB_IVT, IQ_ENTRIES, IQA_QS_256, IRT_ENTRIES, IRT_SIZE_256, IrteAllocator, IrteConfig,
        IrteDeliveryMode, REG_CAP, REG_CCMD, REG_ECAP, REG_FECTL, REG_FSTS, REG_GCMD, REG_GSTS,
        REG_IQA, REG_IQT, REG_IRTA, REG_RTADDR, SidVerify, VtdCaps, VtdFaultRecord,
    },
};
use crate::memory::{OwnedFrame, PAGE_SIZE, Pa, io::IoMapping};
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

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

/// Queued Invalidation (QI) ring state for one VT-d unit.
struct QiRing {
    ring: OwnedFrame,
    status: OwnedFrame,
    tail: usize,
    seq: u32,
}

/// One Intel VT-d DMA Remapping Hardware Unit (`DRHD`).
struct VtdUnit {
    segment: u16,
    /// Where its registers are, to name it by.
    register_base: u64,
    include_pci_all: bool,
    explicit_bdfs: Vec<(u8, u8, u8)>,
    bus_ranges: Vec<(u8, u8)>,
    /// ACPI `DMAR` `DeviceScopeKind::IoApic` entries: `(ioapic_id, requester_sid)`.
    ioapic_sids: Vec<(u8, u16)>,
    mmio: IoMapping,
    caps: VtdCaps,
    levels: u8,
    root_table: OwnedFrame,
    /// Per-bus 4 KiB Context Tables allocated on demand (indexed by PCI bus `0..=255`).
    context_tables: BTreeMap<u8, OwnedFrame>,
    qi: Option<QiRing>,
    qi_enabled: bool,
    ir_enabled: bool,
    translation_enabled: bool,
    watchdog: UnitWatchdog,
}

impl Drop for VtdUnit {
    fn drop(&mut self) {
        self.disable();
    }
}

impl VtdUnit {
    fn disable(&mut self) {
        if self.ir_enabled {
            self.clear_gcmd(GCMD_IRE, GSTS_IRES);
            self.ir_enabled = false;
        }
        if self.qi_enabled {
            self.clear_gcmd(GCMD_QIE, GSTS_QIES);
            self.qi_enabled = false;
        }
        if self.translation_enabled {
            self.clear_gcmd(GCMD_TE, GSTS_TES);
            self.translation_enabled = false;
        }
    }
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
        spin_until(ANSWER_MICROS, || (mmio.read32(REG_GSTS) & wait_bit) != 0)
    }

    fn clear_gcmd(&self, clear_bit: u32, wait_bit: u32) -> bool {
        let mmio = self.mmio.mmio();
        let base = mmio.read32(REG_GSTS) & 0x96FF_FFFF;
        mmio.write32(REG_GCMD, base & !clear_bit);
        spin_until(ANSWER_MICROS, || (mmio.read32(REG_GSTS) & wait_bit) == 0)
    }

    fn enable_qi(&mut self) -> bool {
        if !self.caps.qi {
            return false;
        }
        let Some(ring) = OwnedFrame::alloc() else {
            return false;
        };
        let Some(status) = OwnedFrame::alloc() else {
            return false;
        };
        self.sync_table_frame(ring.pa());
        self.sync_table_frame(status.pa());
        let mmio = self.mmio.mmio();
        mmio.write64(REG_IQT, 0);
        mmio.write64(REG_IQA, vtd::iqa_reg(ring.pa().raw(), IQA_QS_256));
        if !self.write_gcmd(GCMD_QIE, GSTS_QIES) {
            return false;
        }
        self.qi = Some(QiRing {
            ring,
            status,
            tail: 0,
            seq: 0,
        });
        self.qi_enabled = true;
        true
    }

    /// Submit one 128-bit Queued Invalidation descriptor followed by a fenced
    /// Invalidation Wait Descriptor (`SW = 1, FN = 1`) and wait synchronously
    /// for hardware to write the completion sequence number.
    fn submit_qi(&mut self, desc: (u64, u64)) -> bool {
        let coherent = self.caps.coherent_walk;
        let Some(qi) = self.qi.as_mut() else {
            return false;
        };
        qi.seq = qi.seq.wrapping_add(1);
        if qi.seq == 0 {
            qi.seq = 1;
        }
        let seq = qi.seq;
        let wait = vtd::qi_wait(qi.status.pa().raw(), seq);

        let idx0 = qi.tail * 2;
        qi.ring.write_u64(idx0, desc.0);
        qi.ring.write_u64(idx0 + 1, desc.1);
        qi.tail = (qi.tail + 1) % IQ_ENTRIES;

        let idx1 = qi.tail * 2;
        qi.ring.write_u64(idx1, wait.0);
        qi.ring.write_u64(idx1 + 1, wait.1);
        qi.tail = (qi.tail + 1) % IQ_ENTRIES;

        let ring_pa = qi.ring.pa();
        let status_pa = qi.status.pa();
        let new_tail = (qi.tail as u64) << 4;

        if !coherent {
            flush_vtd_page(ring_pa);
        }
        crate::arch::store_barrier();
        self.mmio.mmio().write64(REG_IQT, new_tail);

        let target = u64::from(seq);
        let qi = self.qi.as_ref();
        if spin_until(ANSWER_MICROS, || {
            if !coherent {
                flush_vtd_page(status_pa);
            }
            qi.is_some_and(|qi| (qi.status.read_u64(0) & 0xFFFF_FFFF) == target)
        }) {
            return true;
        }
        let fsts = self.mmio.mmio().read32(REG_FSTS);
        kprintln!("iommu: VT-d QI wait timeout (seq={seq}, fsts={fsts:#x})");
        if (fsts & FSTS_IQE) != 0 {
            self.mmio.mmio().write32(REG_FSTS, FSTS_IQE);
        }
        false
    }

    fn enable_ir(&mut self, irt_pa: Pa, x2apic: bool) -> bool {
        if !self.qi_enabled || !self.caps.ir || (x2apic && !self.caps.eim) {
            return false;
        }
        let irta = vtd::irta_reg(irt_pa.raw(), x2apic, IRT_SIZE_256);
        self.mmio.mmio().write64(REG_IRTA, irta);
        if !self.write_gcmd(GCMD_SIRTP, GSTS_IRTPS) {
            return false;
        }
        if !self.invalidate_iec_global() {
            return false;
        }
        // Per Intel VT-d spec, change one GCMD bit at a time: ensure CFI=0
        // (block compatibility-format interrupts), then assert IRE=1.
        if (self.mmio.mmio().read32(REG_GSTS) & GSTS_CFIS) != 0
            && !self.clear_gcmd(GCMD_CFI, GSTS_CFIS)
        {
            return false;
        }
        if !self.write_gcmd(GCMD_IRE, GSTS_IRES) {
            return false;
        }
        if (self.mmio.mmio().read32(REG_GSTS) & GSTS_CFIS) != 0 {
            self.clear_gcmd(GCMD_IRE, GSTS_IRES);
            return false;
        }
        self.ir_enabled = true;
        true
    }

    fn invalidate_iec_global(&mut self) -> bool {
        self.submit_qi(vtd::qi_iec_invalidate_global())
    }

    fn invalidate_iec_index(&mut self, index: u16, index_mask: u8) -> bool {
        self.submit_qi(vtd::qi_iec_invalidate_index(index, index_mask))
    }

    /// Stop the machine unless a running unit `forgot` what it was told to.
    /// The caller goes on to free a table, or to hand an address or a vector
    /// to someone else, and a unit that did not finish the invalidation may
    /// still be translating with what it cached.
    fn must_have(&mut self, forgot: bool) {
        if let Err(StallAction::BugcheckRunning) =
            self.watchdog.on_wait(WaitResult::from_bool(forgot))
        {
            crate::debug::bugcheck(format_args!(
                "VT-d unit @{:#x} stopped completing invalidations",
                self.register_base
            ));
        }
    }

    /// [`Self::invalidate_context`] on a running unit.
    fn forget_context(&mut self, domain_id: Option<u16>) {
        let forgot = self.invalidate_context(domain_id);
        self.must_have(forgot);
    }

    /// [`Self::invalidate_iotlb`] on a running unit.
    fn forget_iotlb(&mut self, domain_id: Option<u16>) {
        let forgot = self.invalidate_iotlb(domain_id);
        self.must_have(forgot);
    }

    /// [`Self::invalidate_iec_index`] on a running unit.
    fn forget_iec_index(&mut self, index: u16, index_mask: u8) {
        let forgot = self.invalidate_iec_index(index, index_mask);
        self.must_have(forgot);
    }

    /// Have the unit forget its cached context entries. `false` if it did
    /// not finish.
    #[must_use]
    fn invalidate_context(&mut self, domain_id: Option<u16>) -> bool {
        // Per Intel VT-d Spec §6.5.2, once QI is enabled, all invalidations
        // must go through the Invalidation Queue rather than CCMD_REG.
        if self.qi_enabled {
            let desc = match domain_id {
                Some(did) => vtd::qi_context_invalidate_domain(did),
                None => vtd::qi_context_invalidate_global(),
            };
            let forgot = self.submit_qi(desc);
            return forgot;
        }
        let mmio = self.mmio.mmio();
        let cmd = match domain_id {
            Some(did) => vtd::ccmd_invalidate_domain(did),
            None => vtd::ccmd_invalidate_global(),
        };
        mmio.write64(REG_CCMD, cmd);
        spin_until(ANSWER_MICROS, || (mmio.read64(REG_CCMD) & CCMD_ICC) == 0)
    }

    /// Have the unit forget its cached translations. `false` if it did not
    /// finish.
    #[must_use]
    fn invalidate_iotlb(&mut self, domain_id: Option<u16>) -> bool {
        // Per Intel VT-d Spec §6.5.2, once QI is enabled, all invalidations
        // must go through the Invalidation Queue rather than IOTLB_REG.
        if self.qi_enabled {
            let desc = match domain_id {
                Some(did) => vtd::qi_iotlb_invalidate_domain(did),
                None => vtd::qi_iotlb_invalidate_global(),
            };
            let forgot = self.submit_qi(desc);
            return forgot;
        }
        let mmio = self.mmio.mmio();
        let reg = self.caps.iro_offset + 8;
        let cmd = match domain_id {
            Some(did) => vtd::iotlb_invalidate_domain(did),
            None => vtd::iotlb_invalidate_global(),
        };
        mmio.write64(reg, cmd);
        spin_until(ANSWER_MICROS, || (mmio.read64(reg) & IOTLB_IVT) == 0)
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

/// Shared 256-entry (4 KiB) Interrupt Remapping Table programmed into every
/// IR-capable VT-d unit.
struct InterruptRemapState {
    irt_frame: OwnedFrame,
    allocator: IrteAllocator,
    x2apic: bool,
}

/// Active Intel VT-d hardware IOMMU state across all ACPI `DRHD` units.
pub(crate) struct HwIommu {
    units: Vec<VtdUnit>,
    reserved: Vec<ReservedRegion>,
    domains: BTreeMap<u32, VtdDomain>,
    ir: Option<InterruptRemapState>,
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
            let mut ioapic_sids = Vec::new();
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
                } else if s.kind == DeviceScopeKind::IoApic
                    && let Some((bus, dev, func)) = resolve_scope_bdf(drhd.segment, &s)
                    && dev < 32
                    && func < 8
                {
                    let sid = (u16::from(bus) << 8) | (u16::from(dev) << 3) | u16::from(func);
                    ioapic_sids.try_reserve(1).ok()?;
                    ioapic_sids.push((s.enumeration_id, sid));
                }
            }

            let unit = VtdUnit {
                segment: drhd.segment,
                register_base: drhd.register_base,
                include_pci_all: drhd.include_pci_all(),
                explicit_bdfs,
                bus_ranges,
                ioapic_sids,
                mmio,
                caps,
                levels,
                root_table,
                context_tables: BTreeMap::new(),
                qi: None,
                qi_enabled: false,
                ir_enabled: false,
                translation_enabled: false,
                watchdog: UnitWatchdog::new(),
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

        // Enable Queued Invalidation (when supported) and DMA translation
        // across all units via `start_all_units`, rolling back in reverse
        // order if any unit stalls during startup.
        let started = start_all_units(
            &mut units,
            |idx, unit| {
                unit.mmio.mmio().write32(REG_FECTL, 1 << 31);
                let mut discarded = Vec::new();
                unit.drain_faults(idx, &mut discarded);

                if unit.caps.qi && !unit.enable_qi() {
                    kprintln!("iommu: VT-d unit {idx} failed to enable Queued Invalidation");
                }

                unit.mmio
                    .mmio()
                    .write64(REG_RTADDR, unit.root_table.pa().raw());
                let srtp_ok = unit.write_gcmd(GCMD_SRTP, GSTS_RTPS);
                if unit
                    .watchdog
                    .on_wait(WaitResult::from_bool(srtp_ok))
                    .is_err()
                {
                    kprintln!("iommu: VT-d unit {idx} timed out on SRTP");
                    return false;
                }
                let first_inv = unit.invalidate_context(None) && unit.invalidate_iotlb(None);
                if unit
                    .watchdog
                    .on_wait(WaitResult::from_bool(first_inv))
                    .is_err()
                {
                    kprintln!("iommu: VT-d unit {idx} did not finish its first invalidations");
                    return false;
                }
                let te_ok = unit.write_gcmd(GCMD_TE, GSTS_TES);
                if unit.watchdog.on_wait(WaitResult::from_bool(te_ok)).is_err() {
                    kprintln!("iommu: VT-d unit {idx} timed out on TE");
                    return false;
                }
                unit.translation_enabled = true;
                true
            },
            |_idx, unit| {
                unit.disable();
                unit.watchdog.mark_abandoned();
            },
        );
        if started.is_err() {
            return None;
        }

        // Enable Interrupt Remapping (with CFI=0) when firmware advertises
        // DMAR.INTR_REMAP and every DRHD unit supports QI + IR (+ EIM under x2APIC).
        let x2apic = super::apic::is_x2apic();
        // An I/O APIC no unit's device scope names has no source to verify
        // its interrupts by: remapping would leave its lines unroutable.
        let unnamed = platform::get().controllers.io_apics().iter().find(|io| {
            !units
                .iter()
                .any(|u| u.ioapic_sids.iter().any(|&(id, _)| id == io.id))
        });
        if let Some(io) = unnamed {
            kprintln!(
                "iommu: the DMAR names no source for I/O APIC {}; interrupts are not remapped",
                io.id
            );
        }
        let can_ir = unnamed.is_none()
            && dmar.interrupt_remapping_supported()
            && units
                .iter()
                .all(|u| u.qi_enabled && u.caps.ir && (!x2apic || u.caps.eim));
        let ir = if can_ir {
            if let Some(irt_frame) = OwnedFrame::alloc() {
                let irt_pa = irt_frame.pa();
                for u in &units {
                    u.sync_table_frame(irt_pa);
                }
                let mut ok = true;
                for (idx, u) in units.iter_mut().enumerate() {
                    if !u.enable_ir(irt_pa, x2apic) {
                        kprintln!("iommu: VT-d unit {idx} failed to enable Interrupt Remapping");
                        ok = false;
                        break;
                    }
                }
                if ok {
                    Some(InterruptRemapState {
                        irt_frame,
                        allocator: IrteAllocator::new(),
                        x2apic,
                    })
                } else {
                    for u in &mut units {
                        if u.ir_enabled {
                            u.clear_gcmd(GCMD_IRE, GSTS_IRES);
                            u.ir_enabled = false;
                        }
                    }
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        for unit in &mut units {
            unit.watchdog.mark_running();
        }

        Some(Self {
            units,
            reserved,
            domains: BTreeMap::new(),
            ir,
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

    pub(crate) fn mapping_group(&self, bdf: PciBdf) -> Option<MappingGroup> {
        Some(MappingGroup {
            unit: self.unit_index_for_bdf(bdf)?,
            id: u32::from(bdf.requester_id()),
        })
    }

    pub(crate) fn input_mapping_id(&self, bdf: PciBdf) -> Option<u32> {
        self.mapping_group(bdf).map(|g| g.id)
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
        unit.forget_context(None);
        unit.forget_iotlb(Some(did));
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
            unit.forget_context(prev_did);
            unit.forget_iotlb(prev_did);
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
            for unit in &mut self.units {
                if unit.caps.caching_mode {
                    unit.forget_iotlb(Some(did));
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
            for unit in &mut self.units {
                unit.forget_iotlb(Some(did));
            }
        } else {
            for &(unit_idx, _) in &dom.attached {
                self.units[unit_idx].forget_iotlb(Some(did));
            }
        }
    }

    pub(crate) fn drain_faults(&mut self, out: &mut Vec<HwFault>) {
        for (idx, unit) in self.units.iter().enumerate() {
            unit.drain_faults(idx, out);
        }
    }

    // --- Intel VT-d Interrupt Remapping (IRTE) ---

    pub(crate) fn ir_active(&self) -> bool {
        self.ir.is_some()
    }

    pub(crate) fn ir_status(&self) -> Option<IrStatus> {
        let ir = self.ir.as_ref()?;
        let ires = self
            .units
            .iter()
            .all(|u| (u.mmio.mmio().read32(REG_GSTS) & GSTS_IRES) != 0);
        let qies = self
            .units
            .iter()
            .all(|u| (u.mmio.mmio().read32(REG_GSTS) & GSTS_QIES) != 0);
        let cfis = self
            .units
            .iter()
            .any(|u| (u.mmio.mmio().read32(REG_GSTS) & GSTS_CFIS) != 0);
        let ioapic_count = self.units.iter().map(|u| u.ioapic_sids.len()).sum();
        Some(IrStatus {
            ires,
            qies,
            cfis,
            eime: ir.x2apic,
            active_irtes: ir.allocator.allocated_count(),
            total_irtes: IRT_ENTRIES,
            ioapic_count,
        })
    }

    fn ioapic_sid(&self, ioapic_id: u8) -> Option<u16> {
        self.units
            .iter()
            .flat_map(|u| u.ioapic_sids.iter())
            .find_map(|&(id, sid)| (id == ioapic_id).then_some(sid))
    }

    fn sync_irt_and_invalidate(&mut self, base: u16, index_mask: u8) {
        let Some(irt_pa) = self.ir.as_ref().map(|ir| ir.irt_frame.pa()) else {
            return;
        };
        for u in &self.units {
            u.sync_table_frame(irt_pa);
        }
        crate::arch::store_barrier();
        for u in &mut self.units {
            if u.ir_enabled {
                u.forget_iec_index(base, index_mask);
            }
        }
    }

    fn write_irte_slot(&mut self, handle: u16, cfg: IrteConfig) {
        let Some(ir) = self.ir.as_mut() else {
            return;
        };
        let (lo, hi) = cfg.encode(ir.x2apic);
        let idx = usize::from(handle) * 2;
        if cfg.present {
            ir.irt_frame.write_u64(idx + 1, hi);
            crate::arch::store_barrier();
            ir.irt_frame.write_u64(idx, lo);
        } else {
            ir.irt_frame.write_u64(idx, 0);
            ir.irt_frame.write_u64(idx + 1, 0);
        }
    }

    pub(crate) fn ir_alloc_ioapic(
        &mut self,
        ioapic_id: u8,
        vector: u8,
        dest_apic_id: u32,
        level_triggered: bool,
    ) -> Option<u16> {
        let sid = self.ioapic_sid(ioapic_id)?;
        let handle = self.ir.as_mut()?.allocator.alloc()?;
        let cfg = IrteConfig {
            present: true,
            dest_apic_id,
            vector,
            level_triggered,
            delivery_mode: IrteDeliveryMode::Fixed,
            sid,
            svt: SidVerify::AllBits,
        };
        self.write_irte_slot(handle, cfg);
        self.sync_irt_and_invalidate(handle, 0);
        Some(handle)
    }

    pub(crate) fn ir_alloc_msi(
        &mut self,
        bdf: Option<PciBdf>,
        vector: u8,
        dest_apic_id: u32,
    ) -> Option<u16> {
        let (sid, svt) = match bdf {
            Some(b) => (b.requester_id(), SidVerify::AllBits),
            None => (0, SidVerify::None),
        };
        self.ir_alloc_raw_sid(sid, svt, vector, dest_apic_id)
    }

    pub(crate) fn ir_alloc_msi_block(
        &mut self,
        bdf: Option<PciBdf>,
        first_vector: u8,
        count: usize,
        dest_apic_id: u32,
    ) -> Option<u16> {
        if count == 0 || count > IRT_ENTRIES || usize::from(first_vector) + count > 256 {
            return None;
        }
        let (sid, svt) = match bdf {
            Some(b) => (b.requester_id(), SidVerify::AllBits),
            None => (0, SidVerify::None),
        };
        let base = self.ir.as_mut()?.allocator.alloc_contiguous(count)?;
        for i in 0..count {
            let Ok(off) = u8::try_from(i) else {
                break;
            };
            let cfg = IrteConfig {
                present: true,
                dest_apic_id,
                vector: first_vector.wrapping_add(off),
                level_triggered: false,
                delivery_mode: IrteDeliveryMode::Fixed,
                sid,
                svt,
            };
            self.write_irte_slot(base + u16::from(off), cfg);
        }
        if count.is_power_of_two() {
            let mask = u8::try_from(count.trailing_zeros()).unwrap_or(0);
            self.sync_irt_and_invalidate(base, mask);
        } else {
            for i in 0..count {
                if let Ok(off) = u16::try_from(i) {
                    self.sync_irt_and_invalidate(base + off, 0);
                }
            }
        }
        Some(base)
    }

    pub(crate) fn ir_alloc_raw_sid(
        &mut self,
        sid: u16,
        svt: SidVerify,
        vector: u8,
        dest_apic_id: u32,
    ) -> Option<u16> {
        let handle = self.ir.as_mut()?.allocator.alloc()?;
        let cfg = IrteConfig {
            present: true,
            dest_apic_id,
            vector,
            level_triggered: false,
            delivery_mode: IrteDeliveryMode::Fixed,
            sid,
            svt,
        };
        self.write_irte_slot(handle, cfg);
        self.sync_irt_and_invalidate(handle, 0);
        Some(handle)
    }

    pub(crate) fn ir_free(&mut self, handle: u16) {
        let is_alloc = self
            .ir
            .as_ref()
            .is_some_and(|ir| ir.allocator.is_allocated(handle));
        if !is_alloc {
            return;
        }
        let absent = IrteConfig {
            present: false,
            dest_apic_id: 0,
            vector: 0,
            level_triggered: false,
            delivery_mode: IrteDeliveryMode::Fixed,
            sid: 0,
            svt: SidVerify::None,
        };
        self.write_irte_slot(handle, absent);
        self.sync_irt_and_invalidate(handle, 0);
        if let Some(ir) = self.ir.as_mut() {
            let _ = ir.allocator.free(handle);
        }
    }

    pub(crate) fn ir_find_unused_handle(&self) -> Option<u16> {
        self.ir.as_ref()?.allocator.find_unused()
    }
}
