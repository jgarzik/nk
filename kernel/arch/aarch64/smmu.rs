//! ARM SMMUv3 (ACPI `IORT`) hardware IOMMU backend for arm64.
//!
//! 100% safe Rust (`#![forbid(unsafe_code)]`) built on NK's RAII `IoMapping`,
//! `OwnedFrame`, and `OwnedFrames` capabilities and the host-tested
//! `crate::lib::acpi::iort` and `crate::lib::hal::iommu::smmu` cores.

#![forbid(unsafe_code)]

use crate::hal::iommu::{FrameTablePool, HwDomainId, HwFault, ReservedRegion};
use crate::hal::platform;
use crate::kcore::time::spin_until;
use crate::lib::acpi::iort::{IdMapping, parse_iort};
use crate::lib::hal::iommu::smmu::SmmuEvent;
use crate::lib::hal::iommu::{
    IommuMapError, IommuTableMem, MappingGroup, PciBdf,
    poll::{ANSWER_MICROS, StallAction, UnitWatchdog, WaitResult, start_all_units},
    smmu::{
        self, CR0_CMDQEN, CR0_EVENTQEN, CR0_SMMUEN, CR1_DEFAULT, CR2_PTM, GBPA_ABORT, GBPA_UPDATE,
        REG_CMDQ_BASE, REG_CMDQ_CONS, REG_CMDQ_PROD, REG_CR0, REG_CR0ACK, REG_CR1, REG_CR2,
        REG_EVENTQ_BASE, REG_EVENTQ_CONS, REG_EVENTQ_PROD, REG_GBPA, REG_IDR0, REG_IDR1, REG_IDR5,
        REG_STRTAB_BASE, REG_STRTAB_BASE_CFG, SmmuCaps,
    },
};
use crate::lib::memory::frames::Within;
use crate::memory::{OwnedFrame, OwnedFrames, PAGE_SIZE, Pa, PageCount, Pfn, io::IoMapping};
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{Ordering, fence};

/// Size of an ARM SMMUv3 register space (Page 0 + Page 1 = 128 KiB).
const SMMU_MMIO_BYTES: usize = 0x20000;
/// Maximum linear stream table size: `2^11 = 2048` StreamIDs (128 KiB).
const MAX_LINEAR_LOG2: u8 = 11;
/// 2-level Stream Table split (`SPLIT = 8`: 256 STEs = 16 KiB per L2 table).
const STRTAB_SPLIT: u8 = 8;
const L2_ENTRIES: usize = 1 << STRTAB_SPLIT;
const L2_BYTES: usize = L2_ENTRIES * 64;
const L2_PAGES: usize = L2_BYTES / PAGE_SIZE;

fn flush_smmu_page(pa: Pa) {
    fence(Ordering::Release);
    crate::arch::dma_cache_sync_ram(pa, PAGE_SIZE, true);
}

struct PciRoute {
    segment: u32,
    mapping: IdMapping,
    unit_idx: usize,
}

enum StreamTable {
    Linear {
        table: OwnedFrames,
        entries: u32,
    },
    TwoLevel {
        l1: OwnedFrames,
        l2: BTreeMap<usize, OwnedFrames>,
        entries: u32,
    },
}

impl StreamTable {
    fn entries(&self) -> u32 {
        match self {
            Self::Linear { entries, .. } | Self::TwoLevel { entries, .. } => *entries,
        }
    }

    fn base_pa(&self) -> Pa {
        match self {
            Self::Linear { table, .. } => table.pa(),
            Self::TwoLevel { l1, .. } => l1.pa(),
        }
    }
}

struct SmmuUnit {
    /// Where its registers are, to name it by.
    base_address: u64,
    mmio: IoMapping,
    caps: SmmuCaps,
    strtab: StreamTable,
    cmdq: OwnedFrame,
    cmdq_log2: u8,
    cmdq_prod: u32,
    eventq: OwnedFrame,
    eventq_log2: u8,
    eventq_cons: u32,
    enabled: bool,
    watchdog: UnitWatchdog,
}

impl Drop for SmmuUnit {
    fn drop(&mut self) {
        self.disable();
    }
}

impl SmmuUnit {
    fn disable(&mut self) {
        if self.enabled {
            let _ = self.set_cr0(0);
            self.enabled = false;
        }
    }
    fn sync_mem(&self, pa: Pa, bytes: usize, to_device: bool) {
        fence(Ordering::Release);
        if !self.caps.coherent {
            crate::arch::dma_cache_sync_ram(pa, bytes, to_device);
        }
    }

    fn set_cr0(&self, value: u32) -> bool {
        let mmio = self.mmio.mmio();
        mmio.write32(REG_CR0, value);
        spin_until(ANSWER_MICROS, || mmio.read32(REG_CR0ACK) == value)
    }

    fn set_gbpa_abort(&self) -> bool {
        let mmio = self.mmio.mmio();
        mmio.write32(REG_GBPA, GBPA_UPDATE | GBPA_ABORT);
        spin_until(ANSWER_MICROS, || (mmio.read32(REG_GBPA) & GBPA_UPDATE) == 0)
    }

    /// Queue `cmd`. `false`, with nothing queued, if the queue stayed full:
    /// the unit has stopped running commands.
    #[must_use]
    fn push_cmd(&mut self, cmd: [u64; 2]) -> bool {
        let entries = 1u32 << self.cmdq_log2;
        let idx_mask = entries - 1;
        let wrap_bit = entries;
        let wrap_mask = (entries << 1) - 1;

        // Wait for free space in the Command Queue (full when idx matches and
        // wrap bits differ per ARM IHI 0070E §3.5.1).
        let mmio = self.mmio.mmio();
        let prod = self.cmdq_prod;
        let has_room = spin_until(ANSWER_MICROS, || {
            let cons = mmio.read32(REG_CMDQ_CONS) & wrap_mask;
            (prod & idx_mask) != (cons & idx_mask) || (prod & wrap_bit) == (cons & wrap_bit)
        });
        if !has_room {
            return false;
        }

        let idx = (self.cmdq_prod & idx_mask) as usize;
        self.cmdq.write_u64(idx * 2, cmd[0]);
        self.cmdq.write_u64(idx * 2 + 1, cmd[1]);
        self.sync_mem(self.cmdq.pa(), PAGE_SIZE, true);
        self.cmdq_prod = (self.cmdq_prod + 1) & wrap_mask;
        self.mmio.mmio().write32(REG_CMDQ_PROD, self.cmdq_prod);
        true
    }

    /// Queue `commands` and a `CMD_SYNC` after them, and wait until the unit
    /// has run them all. `false` if it did not.
    #[must_use]
    fn submit(&mut self, commands: &[[u64; 2]]) -> bool {
        if !(commands.iter().all(|&cmd| self.push_cmd(cmd)) && self.push_cmd(smmu::cmd_sync())) {
            return false;
        }
        let mmio = self.mmio.mmio();
        let target = self.cmdq_prod;
        let wrap_mask = ((1u32 << self.cmdq_log2) << 1) - 1;
        spin_until(ANSWER_MICROS, || {
            (mmio.read32(REG_CMDQ_CONS) & wrap_mask) == target
        })
    }

    /// [`Self::submit`] on a running unit, for commands that make it forget
    /// what NK has just taken away. The caller goes on to free a table or
    /// hand an address to someone else, so a unit that does not run them
    /// stops the machine: it may still be translating with what it cached.
    fn forget(&mut self, commands: &[[u64; 2]]) {
        let outcome = WaitResult::from_bool(self.submit(commands));
        if let Err(StallAction::BugcheckRunning) = self.watchdog.on_wait(outcome) {
            crate::debug::bugcheck(format_args!(
                "SMMUv3 unit @{:#x} stopped running commands",
                self.base_address
            ));
        }
    }

    fn ensure_l2_for_stream(&mut self, stream_id: u32) -> bool {
        let StreamTable::TwoLevel { l1, l2, .. } = &mut self.strtab else {
            return true;
        };
        let l1_idx = (stream_id as usize) >> STRTAB_SPLIT;
        if l2.contains_key(&l1_idx) {
            return true;
        }
        let within = Within {
            lowest: Pfn::ZERO,
            highest: Pfn::new(u64::MAX / (PAGE_SIZE as u64)),
            align: PageCount::from_usize(L2_PAGES),
            boundary: PageCount::ZERO,
        };
        let Some(mut fresh) = OwnedFrames::alloc_within(L2_PAGES, &within) else {
            return false;
        };
        let abort_w0 = smmu::ste_abort()[0];
        for i in 0..L2_ENTRIES {
            fresh.write_u64(i * 8, abort_w0);
        }
        let fresh_pa = fresh.pa();
        fence(Ordering::Release);
        if !self.caps.coherent {
            crate::arch::dma_cache_sync_ram(fresh_pa, L2_BYTES, true);
        }
        l1.write_u64(l1_idx, smmu::strtab_l1_desc(fresh_pa.raw(), STRTAB_SPLIT));
        let l1_entry_pa = Pa::new(l1.pa().raw() + (l1_idx as u64) * 8);
        fence(Ordering::Release);
        if !self.caps.coherent {
            crate::arch::dma_cache_sync_ram(l1_entry_pa, 8, true);
        }
        l2.insert(l1_idx, fresh);
        true
    }

    fn ste_slot_mut(&mut self, stream_id: u32) -> Option<(&mut OwnedFrames, usize, Pa)> {
        match &mut self.strtab {
            StreamTable::Linear { table, entries } => {
                if stream_id >= *entries {
                    return None;
                }
                let pa = Pa::new(table.pa().raw() + u64::from(stream_id) * 64);
                Some((table, (stream_id as usize) * 8, pa))
            }
            StreamTable::TwoLevel { l2, entries, .. } => {
                if stream_id >= *entries {
                    return None;
                }
                let l1_idx = (stream_id as usize) >> STRTAB_SPLIT;
                let l2_idx = (stream_id as usize) & (L2_ENTRIES - 1);
                let frame = l2.get_mut(&l1_idx)?;
                let pa = Pa::new(frame.pa().raw() + (l2_idx as u64) * 64);
                Some((frame, l2_idx * 8, pa))
            }
        }
    }

    /// Tear-free Abort -> Stage-1 STE publication: write words `1..8`, flush
    /// to PoC, then publish `word0` (which arms `Config = 0b101`), then flush.
    fn install_ste_stage1(&mut self, stream_id: u32, ste: [u64; 8]) {
        let coherent = self.caps.coherent;
        let Some((frame, base_word, ste_pa)) = self.ste_slot_mut(stream_id) else {
            return;
        };
        for (i, &w) in ste.iter().enumerate().skip(1) {
            frame.write_u64(base_word + i, w);
        }
        fence(Ordering::Release);
        if !coherent {
            crate::arch::dma_cache_sync_ram(ste_pa, 64, true);
        }
        frame.write_u64(base_word, ste[0]);
        fence(Ordering::Release);
        if !coherent {
            crate::arch::dma_cache_sync_ram(ste_pa, 64, true);
        }
    }

    /// Tear-free Stage-1 -> Abort STE teardown: write `word0 = abort[0]` first,
    /// flush, invalidate hardware STE cache (`CFGI_STE + SYNC`), then zero
    /// words `1..8` and flush.
    fn clear_ste_abort(&mut self, stream_id: u32, prev_asid: Option<u16>) {
        let coherent = self.caps.coherent;
        let abort_w0 = smmu::ste_abort()[0];
        let Some(ste_pa) = ({
            let Some((frame, base_word, ste_pa)) = self.ste_slot_mut(stream_id) else {
                return;
            };
            frame.write_u64(base_word, abort_w0);
            Some(ste_pa)
        }) else {
            return;
        };
        fence(Ordering::Release);
        if !coherent {
            crate::arch::dma_cache_sync_ram(ste_pa, 64, true);
        }
        let reread = smmu::cmd_cfgi_ste(stream_id, true);
        match prev_asid {
            Some(asid) => self.forget(&[reread, smmu::cmd_tlbi_nh_asid(asid)]),
            None => self.forget(&[reread]),
        }

        if let Some((frame, base_word, ste_pa)) = self.ste_slot_mut(stream_id) {
            for i in 1..8 {
                frame.write_u64(base_word + i, 0);
            }
            fence(Ordering::Release);
            if !coherent {
                crate::arch::dma_cache_sync_ram(ste_pa, 64, true);
            }
        }
    }

    fn drain_events(&mut self, unit_idx: usize, out: &mut Vec<HwFault>) {
        let mmio = self.mmio.mmio();
        let entries = 1u32 << self.eventq_log2;
        let idx_mask = entries - 1;
        let wrap_mask = (entries << 1) - 1;
        let raw_prod = mmio.read32(REG_EVENTQ_PROD);
        let ovflg = raw_prod & (1u32 << 31);
        let prod = raw_prod & wrap_mask;
        if self.eventq_cons != prod && !self.caps.coherent {
            crate::arch::dma_cache_sync_ram(self.eventq.pa(), PAGE_SIZE, false);
        }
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
            // Mirror `OVFLG` into `OVACKFLG` (bit 31) per ARM IHI 0070E §7.4 so
            // EventQ resumes recording after any overflow.
            mmio.write32(REG_EVENTQ_CONS, self.eventq_cons | ovflg);
        }
        if ovflg != 0 {
            mmio.write32(REG_EVENTQ_CONS, self.eventq_cons | ovflg);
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
    all_coherent: bool,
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
        let mut all_coherent = true;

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

            let use_two_level = caps.two_level_strtab && caps.sidsize > MAX_LINEAR_LOG2;
            let (strtab, strtab_cfg, strtab_sync_bytes) = if use_two_level {
                let log2size = caps.sidsize.min(16);
                let entries = 1u32 << log2size;
                let l1_entries = 1usize << (log2size - STRTAB_SPLIT);
                let l1_bytes = (l1_entries * 8).max(64);
                let l1_pages = l1_bytes.div_ceil(PAGE_SIZE);
                let within = Within {
                    lowest: Pfn::ZERO,
                    highest: Pfn::new(u64::MAX / (PAGE_SIZE as u64)),
                    align: PageCount::from_usize(l1_pages.next_power_of_two()),
                    boundary: PageCount::ZERO,
                };
                let l1 = OwnedFrames::alloc_within(l1_pages, &within)?;
                // FMT = 0b01 (bits 17:16), SPLIT = 8 (bits 10:6), LOG2SIZE (bits 5:0).
                let cfg = (0b01u32 << 16) | (u32::from(STRTAB_SPLIT) << 6) | u32::from(log2size);
                (
                    StreamTable::TwoLevel {
                        l1,
                        l2: BTreeMap::new(),
                        entries,
                    },
                    cfg,
                    l1_pages * PAGE_SIZE,
                )
            } else {
                let log2size = caps.sidsize.min(MAX_LINEAR_LOG2);
                let entries = 1u32 << log2size;
                let strtab_bytes = (entries as usize) * 64;
                let strtab_pages = strtab_bytes.div_ceil(PAGE_SIZE);
                let within = Within {
                    lowest: Pfn::ZERO,
                    highest: Pfn::new(u64::MAX / (PAGE_SIZE as u64)),
                    align: PageCount::from_usize(strtab_pages.next_power_of_two()),
                    boundary: PageCount::ZERO,
                };
                let mut table = OwnedFrames::alloc_within(strtab_pages, &within)?;
                let abort_ste = smmu::ste_abort();
                for sid in 0..entries as usize {
                    table.write_u64(sid * 8, abort_ste[0]);
                }
                (
                    StreamTable::Linear { table, entries },
                    u32::from(log2size),
                    strtab_pages * PAGE_SIZE,
                )
            };

            let cmdq = OwnedFrame::alloc()?;
            let eventq = OwnedFrame::alloc()?;
            let cmdq_log2 = caps.cmdq_log2.min(8);
            let eventq_log2 = caps.eventq_log2.min(7);

            let unit = SmmuUnit {
                base_address: node.base_address,
                mmio,
                caps,
                strtab,
                cmdq,
                cmdq_log2,
                cmdq_prod: 0,
                eventq,
                eventq_log2,
                eventq_cons: 0,
                enabled: false,
                watchdog: UnitWatchdog::new(),
            };
            unit.sync_mem(unit.strtab.base_pa(), strtab_sync_bytes, true);
            unit.sync_mem(unit.cmdq.pa(), PAGE_SIZE, true);
            unit.sync_mem(unit.eventq.pa(), PAGE_SIZE, true);

            if !unit.set_cr0(0) || !unit.set_gbpa_abort() {
                kprintln!("iommu: SMMUv3 @{:#x} failed reset/GBPA", node.base_address);
                return None;
            }
            {
                let regs = unit.mmio.mmio();
                regs.write32(REG_CR1, CR1_DEFAULT);
                regs.write32(REG_CR2, CR2_PTM);
                regs.write64(REG_STRTAB_BASE, unit.strtab.base_pa().raw() | (1u64 << 62));
                regs.write32(REG_STRTAB_BASE_CFG, strtab_cfg);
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

            let unit_idx = units.len();
            units.try_reserve(1).ok()?;
            node_offsets.try_reserve(1).ok()?;
            max_asid = max_asid.min(if caps.asid16 { u16::MAX } else { 255 });
            common_oas_enc = common_oas_enc.min(caps.oas_enc);
            all_coherent &= caps.coherent;
            units.push(unit);
            node_offsets.push((node.offset, unit_idx));
        }

        if units.is_empty() {
            return None;
        }

        // Enable queues and translation via `start_all_units`, rolling back
        // already-enabled units in reverse order if any unit stalls on startup.
        let started = start_all_units(
            &mut units,
            |idx, unit| {
                let queues_ok = unit.set_cr0(CR0_CMDQEN | CR0_EVENTQEN);
                if unit
                    .watchdog
                    .on_wait(WaitResult::from_bool(queues_ok))
                    .is_err()
                {
                    kprintln!("iommu: SMMUv3 unit {idx} timed out enabling queues");
                    return false;
                }
                unit.enabled = true;
                let first_ok = unit.submit(&[smmu::cmd_cfgi_all(), smmu::cmd_tlbi_nsnh_all()]);
                if unit
                    .watchdog
                    .on_wait(WaitResult::from_bool(first_ok))
                    .is_err()
                {
                    kprintln!("iommu: SMMUv3 unit {idx} did not run its first commands");
                    return false;
                }
                let smmu_ok = unit.set_cr0(CR0_SMMUEN | CR0_CMDQEN | CR0_EVENTQEN);
                if unit
                    .watchdog
                    .on_wait(WaitResult::from_bool(smmu_ok))
                    .is_err()
                {
                    kprintln!("iommu: SMMUv3 unit {idx} timed out enabling SMMUEN");
                    return false;
                }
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
        for unit in &mut units {
            unit.watchdog.mark_running();
        }

        let mut routes = Vec::new();
        for rc in iort.pci_root_complexes() {
            for mapping in rc.id_mappings() {
                let target = mapping.output_reference as usize;
                if let Some(&(_, unit_idx)) = node_offsets.iter().find(|&&(off, _)| off == target) {
                    routes.try_reserve(1).ok()?;
                    routes.push(PciRoute {
                        segment: rc.segment,
                        mapping,
                        unit_idx,
                    });
                }
            }
        }
        if routes.is_empty() {
            return None;
        }

        Some(Self {
            units,
            routes,
            domains: BTreeMap::new(),
            next_domain_handle: 1,
            next_asid: 1,
            max_asid,
            common_oas_enc,
            all_coherent,
        })
    }

    pub(crate) fn backend_name(&self) -> &'static str {
        "ARM SMMUv3 (Stage-1)"
    }

    pub(crate) fn unit_count(&self) -> usize {
        self.units.len()
    }

    pub(crate) fn reserved_regions(&self) -> &[ReservedRegion] {
        &[]
    }

    pub(crate) fn max_iova_exclusive(&self) -> u64 {
        1u64 << 48
    }

    fn route_bdf(&self, bdf: PciBdf) -> Option<(usize, u32)> {
        let rid = u32::from(bdf.requester_id());
        let seg = u32::from(bdf.segment);
        for route in &self.routes {
            if route.segment == seg
                && let Some((stream_id, _)) = route.mapping.map(rid)
                && stream_id < self.units[route.unit_idx].strtab.entries()
            {
                return Some((route.unit_idx, stream_id));
            }
        }
        None
    }

    pub(crate) fn covers_bdf(&self, bdf: PciBdf) -> bool {
        self.route_bdf(bdf).is_some()
    }

    pub(crate) fn mapping_group(&self, bdf: PciBdf) -> Option<MappingGroup> {
        self.route_bdf(bdf)
            .map(|(unit, id)| MappingGroup { unit, id })
    }

    pub(crate) fn input_mapping_id(&self, bdf: PciBdf) -> Option<u32> {
        self.mapping_group(bdf).map(|g| g.id)
    }

    fn alloc_asid(&mut self) -> Option<u16> {
        let cap = self.max_asid.max(2);
        for _ in 1..cap {
            let candidate = self.next_asid;
            self.next_asid = if candidate >= cap { 1 } else { candidate + 1 };
            if !self.domains.values().any(|d| d.asid == candidate) {
                return Some(candidate);
            }
        }
        None
    }

    pub(crate) fn create_domain(&mut self) -> Option<HwDomainId> {
        let asid = self.alloc_asid()?;
        let sync = (!self.all_coherent).then_some(flush_smmu_page as fn(Pa));
        let mut tables = FrameTablePool::new_with_sync(sync);
        let root_pa = tables.alloc_table()?;
        let mut cd_frame = OwnedFrame::alloc()?;
        let cd = smmu::cd_stage1(root_pa, asid, self.common_oas_enc);
        for (i, &w) in cd.iter().enumerate() {
            cd_frame.write_u64(i, w);
        }
        fence(Ordering::Release);
        if !self.all_coherent {
            flush_smmu_page(cd_frame.pa());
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
            .get_mut(&domain.0)
            .map(|d| core::mem::take(&mut d.attached))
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
        // Devices sharing `(unit_idx, stream_id)` share one STE and must be in
        // the same domain.
        let shared_elsewhere = self.domains.iter().any(|(&handle, dom)| {
            handle != domain.0
                && dom
                    .attached
                    .iter()
                    .any(|&(u, other, sid)| u == unit_idx && sid == stream_id && other != bdf)
        });
        if shared_elsewhere {
            return false;
        }
        // Pre-validate and pre-allocate before detaching any previous domain so
        // OOM never strands a previously attached device in abort state.
        let (asid, cd_pa, already_on_stream) = {
            let Some(dom) = self.domains.get_mut(&domain.0) else {
                return false;
            };
            if dom.attached.try_reserve(1).is_err() {
                return false;
            }
            let same_stream = dom
                .attached
                .iter()
                .any(|&(u, _, sid)| u == unit_idx && sid == stream_id);
            (dom.asid, dom.cd_frame.pa().raw(), same_stream)
        };
        if already_on_stream {
            if let Some(dom) = self.domains.get_mut(&domain.0)
                && !dom.attached.iter().any(|&(_, other, _)| other == bdf)
            {
                dom.attached.push((unit_idx, bdf, stream_id));
            }
            return true;
        }
        if !self.units[unit_idx].ensure_l2_for_stream(stream_id) {
            return false;
        }

        self.detach_bdf(bdf);

        let unit = &mut self.units[unit_idx];
        let ste = smmu::ste_stage1(cd_pa);
        unit.install_ste_stage1(stream_id, ste);
        unit.forget(&[
            smmu::cmd_cfgi_ste(stream_id, true),
            smmu::cmd_cfgi_cd(stream_id),
            smmu::cmd_tlbi_nh_asid(asid),
        ]);
        if let Some(dom) = self.domains.get_mut(&domain.0) {
            dom.attached.push((unit_idx, bdf, stream_id));
        }
        true
    }

    pub(crate) fn detach_bdf(&mut self, bdf: PciBdf) {
        let Some((unit_idx, stream_id)) = self.route_bdf(bdf) else {
            return;
        };
        let mut prev_asid = None;
        let mut still_shared = false;
        for dom in self.domains.values_mut() {
            if let Some(pos) = dom.attached.iter().position(|&(_, b, _)| b == bdf) {
                dom.attached.remove(pos);
                still_shared = dom
                    .attached
                    .iter()
                    .any(|&(u, _, sid)| u == unit_idx && sid == stream_id);
                prev_asid = Some(dom.asid);
                break;
            }
        }
        if still_shared {
            return;
        }
        let unit = &mut self.units[unit_idx];
        unit.clear_ste_abort(stream_id, prev_asid);
    }

    pub(crate) fn lookup_page(&self, domain: HwDomainId, iova: u64) -> Option<Pa> {
        let dom = self.domains.get(&domain.0)?;
        smmu::s1_lookup_4k(&dom.tables, dom.root_pa, iova).map(Pa::new)
    }

    pub(crate) fn map_page(
        &mut self,
        domain: HwDomainId,
        iova: u64,
        pa: Pa,
        read: bool,
        write: bool,
    ) -> Result<(), IommuMapError> {
        let dom = self
            .domains
            .get_mut(&domain.0)
            .ok_or(IommuMapError::OutOfRange)?;
        smmu::s1_map_4k(&mut dom.tables, dom.root_pa, iova, pa.raw(), read, write)?;
        fence(Ordering::Release);
        Ok(())
    }

    pub(crate) fn unmap_page(&mut self, domain: HwDomainId, iova: u64) -> Option<Pa> {
        let dom = self.domains.get_mut(&domain.0)?;
        let out = smmu::s1_unmap_4k(&mut dom.tables, dom.root_pa, iova).map(Pa::new);
        fence(Ordering::Release);
        out
    }

    pub(crate) fn flush_domain(&mut self, domain: HwDomainId) {
        let Some(dom) = self.domains.get(&domain.0) else {
            return;
        };
        let asid = dom.asid;
        if dom.attached.is_empty() {
            for unit in &mut self.units {
                unit.forget(&[smmu::cmd_tlbi_nh_asid(asid)]);
            }
        } else {
            for &(unit_idx, _, _) in &dom.attached {
                self.units[unit_idx].forget(&[smmu::cmd_tlbi_nh_asid(asid)]);
            }
        }
    }

    pub(crate) fn drain_faults(&mut self, out: &mut Vec<HwFault>) {
        for (idx, unit) in self.units.iter_mut().enumerate() {
            unit.drain_events(idx, out);
        }
    }
}
