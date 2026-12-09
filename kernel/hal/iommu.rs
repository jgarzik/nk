//! Architecture-independent Hardware IOMMU coordinator (`kernel/hal/iommu.rs`).
//!
//! 100% safe Rust (`#![forbid(unsafe_code)]`). Auto-enables strict per-device
//! IOVA isolation whenever ACPI advertises `DMAR` (x86-64 Intel VT-d) or
//! `IORT` (arm64 ARM SMMUv3), unless disabled with `iommu=off` on the kernel
//! command line.
//!
//! - Unattached PCI devices stay in hardware deny-all / abort state.
//! - Each DMA adapter gets an isolated per-device domain with a non-identity
//!   IOVA window (`[2 GiB, 3.75 GiB)` for 32-bit+ devices) and any applicable
//!   ACPI `DMAR` RMRR ranges identity-mapped and carved out of dynamic IOVAs.
//! - Unmapping any buffer or scatter/gather transfer clears IOMMU PTEs and
//!   performs a synchronous IOTLB invalidation before returning.

#![forbid(unsafe_code)]

use crate::arch::iommu::HwIommu;
use crate::kcore::{Rank, SpinLock};
use crate::memory::{OwnedFrame, PAGE_SIZE, Pa};
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use nk_bootinfo::BootInfo;
use nk_hal::iommu::{IommuMapError, IommuTableMem, IovaAllocator, PciBdf};

/// Opaque hardware-backend domain identifier managed by `arch::iommu::HwIommu`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct HwDomainId(pub(crate) u32);

/// Kernel-level IOMMU domain identifier (wraps a hardware domain + IOVA
/// allocator + RMRR reservations).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct DomainId(pub(crate) u32);

/// Non-zero opaque handle tag for `PIOMMU_DMA_DOMAIN` values handed to drivers
/// (upper 28 bits; domain `u32` IDs occupy bits `4..=35`).
const HANDLE_TAG: usize = 0xD000_0000_0000_0000;
const HANDLE_TAG_MASK: usize = 0xFFFF_FFF0_0000_000F;

impl DomainId {
    /// Encode this domain identifier into a non-null opaque `PIOMMU_DMA_DOMAIN`
    /// address key (never dereferenced; validated via [`lookup_handle`]).
    #[inline]
    pub(crate) const fn to_handle_addr(self) -> usize {
        HANDLE_TAG | ((self.0 as usize) << 4)
    }
}

/// Hardware-recorded DMA fault event drained from VT-d `FRCD` or SMMUv3 EventQ.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HwFault {
    pub unit: usize,
    pub source_id: u32,
    pub is_read: bool,
    pub reason: u8,
    pub address: u64,
}

/// Firmware-declared reserved DMA memory region (ACPI `DMAR` RMRR).
#[derive(Debug, Clone)]
pub(crate) struct ReservedRegion {
    pub segment: u16,
    pub base: u64,
    pub limit: u64,
    pub bdfs: Vec<PciBdf>,
}

impl ReservedRegion {
    pub(crate) fn applies_to(&self, bdf: PciBdf) -> bool {
        self.segment == bdf.segment && self.bdfs.contains(&bdf)
    }
}

/// RAII page-table frame pool implementing [`IommuTableMem`] via `OwnedFrame`s
/// so both x86-64 VT-d and arm64 SMMUv3 page tables are 100% safe Rust and
/// cannot leak frames on domain destruction.
pub(crate) struct FrameTablePool {
    frames: BTreeMap<u64, OwnedFrame>,
}

impl FrameTablePool {
    pub(crate) fn new() -> Self {
        Self {
            frames: BTreeMap::new(),
        }
    }
}

impl IommuTableMem for FrameTablePool {
    fn alloc_table(&mut self) -> Option<u64> {
        let frame = OwnedFrame::alloc()?;
        let pa = frame.pa().raw();
        self.frames.insert(pa, frame);
        Some(pa)
    }

    fn read_u64(&self, table_pa: u64, index: usize) -> u64 {
        self.frames
            .get(&table_pa)
            .map_or(0, |frame| frame.read_u64(index))
    }

    fn write_u64(&mut self, table_pa: u64, index: usize, value: u64) {
        if let Some(frame) = self.frames.get_mut(&table_pa) {
            frame.write_u64(index, value);
        }
    }

    fn free_table(&mut self, table_pa: u64) {
        let _ = self.frames.remove(&table_pa);
    }
}

struct ManagedDomain {
    hw: HwDomainId,
    iova: IovaAllocator,
    attached_bdfs: Vec<PciBdf>,
    fault_reporting: bool,
}

struct IommuState {
    hw: HwIommu,
    domains: BTreeMap<u32, ManagedDomain>,
    next_id: u32,
}

/// Global hardware IOMMU coordinator lock (`Rank::Iommu = 56`, strictly inner to
/// `Rank::TableLeaf = 40` and strictly outer to `Rank::Pool = 100` / `Pfn = 120`).
static IOMMU: SpinLock<Option<IommuState>> = SpinLock::new(Rank::Iommu, None);

/// Probe firmware ACPI (`DMAR` / `IORT`) and initialize hardware IOMMU
/// translation unless `iommu=off` is set on the kernel command line.
pub(crate) fn init(info: &BootInfo) {
    if info.option("iommu") == Some("off") {
        kprintln!("iommu: disabled via iommu=off");
        return;
    }
    let Some(hw) = HwIommu::init() else {
        return;
    };
    let backend = hw.backend_name();
    let units = hw.unit_count();
    let rmrrs = hw.reserved_regions().len();
    *IOMMU.lock() = Some(IommuState {
        hw,
        domains: BTreeMap::new(),
        next_id: 1,
    });
    kprintln!("iommu: {backend} active ({units} unit(s), {rmrrs} reserved region(s); strict IOVA)");
}

/// True if at least one hardware IOMMU unit is active.
pub(crate) fn is_active() -> bool {
    IOMMU.lock().is_some()
}

/// True if `bdf` is governed by an active hardware IOMMU unit.
pub(crate) fn covers_bdf(bdf: PciBdf) -> bool {
    IOMMU.lock().as_ref().is_some_and(|s| s.hw.covers_bdf(bdf))
}

/// True if firmware reported at least one reserved DMA memory region (RMRR)
/// applying to `bdf` (used by `HalQuerySystemInformation(IOMMU_RESERVED_REGIONS)`).
pub(crate) fn has_reserved_regions(bdf: PciBdf) -> bool {
    IOMMU
        .lock()
        .as_ref()
        .is_some_and(|s| s.hw.reserved_regions().iter().any(|r| r.applies_to(bdf)))
}

/// Create a fresh empty IOMMU translation domain with an IOVA window compatible
/// with `max_addr`.
pub(crate) fn create_domain(max_addr: u64) -> Option<DomainId> {
    let mut guard = IOMMU.lock();
    let st = guard.as_mut()?;
    let iova = IovaAllocator::for_limit(max_addr)?;
    let hw = st.hw.create_domain()?;
    let id = st.next_id;
    let Some(next) = id.checked_add(1) else {
        st.hw.destroy_domain(hw);
        return None;
    };
    st.next_id = next;
    st.domains.insert(
        id,
        ManagedDomain {
            hw,
            iova,
            attached_bdfs: Vec::new(),
            fault_reporting: true,
        },
    );
    Some(DomainId(id))
}

/// Destroy `domain`, detaching any remaining PCI devices and freeing all
/// page-table frames.
pub(crate) fn destroy_domain(domain: DomainId) -> bool {
    let mut guard = IOMMU.lock();
    let Some(st) = guard.as_mut() else {
        return false;
    };
    let Some(dom) = st.domains.remove(&domain.0) else {
        return false;
    };
    st.hw.destroy_domain(dom.hw);
    true
}

/// Attach PCI device `bdf` to `domain`, identity-mapping any applicable ACPI
/// `DMAR` RMRR regions into `domain` first so firmware-reserved DMA continues
/// safely.
pub(crate) fn attach_bdf(domain: DomainId, bdf: PciBdf) -> bool {
    let mut guard = IOMMU.lock();
    let Some(st) = guard.as_mut() else {
        return false;
    };
    if !st.hw.covers_bdf(bdf) {
        return false;
    }
    let Some(hw_dom) = st.domains.get(&domain.0).map(|d| d.hw) else {
        return false;
    };
    // Collect any RMRR ranges applicable to `bdf` before mutating domain tables.
    let mut rmrr_ranges: Vec<(u64, u64)> = Vec::new();
    for r in st.hw.reserved_regions() {
        if r.applies_to(bdf) && rmrr_ranges.try_reserve(1).is_ok() {
            rmrr_ranges.push((r.base, r.limit));
        }
    }
    // Map each RMRR page identity-mapped and carve out of dynamic IOVA space.
    for (base, limit) in rmrr_ranges {
        let start = base & !(PAGE_SIZE as u64 - 1);
        let end = limit.saturating_add(PAGE_SIZE as u64) & !(PAGE_SIZE as u64 - 1);
        let pages = crate::rt::usize_from_u64(end.saturating_sub(start) / (PAGE_SIZE as u64));
        if let Some(dom) = st.domains.get_mut(&domain.0) {
            let _ = dom.iova.reserve(start, pages);
        }
        let mut page_pa = start;
        while page_pa < end {
            match st
                .hw
                .map_page(hw_dom, page_pa, Pa::new(page_pa), true, true)
            {
                Ok(()) | Err(IommuMapError::AlreadyMapped) => {}
                Err(_) => return false,
            }
            page_pa = page_pa.saturating_add(PAGE_SIZE as u64);
        }
    }
    // Remove `bdf` from any previous managed domain list.
    for d in st.domains.values_mut() {
        if let Some(pos) = d.attached_bdfs.iter().position(|&b| b == bdf) {
            d.attached_bdfs.remove(pos);
        }
    }
    if !st.hw.attach_bdf(bdf, hw_dom) {
        return false;
    }
    if let Some(dom) = st.domains.get_mut(&domain.0)
        && dom.attached_bdfs.try_reserve(1).is_ok()
    {
        dom.attached_bdfs.push(bdf);
    }
    true
}

/// Detach PCI device `bdf` from whatever domain it is attached to (returning it
/// to hardware deny-all / abort state).
pub(crate) fn detach_bdf(bdf: PciBdf) -> bool {
    let mut guard = IOMMU.lock();
    let Some(st) = guard.as_mut() else {
        return false;
    };
    if !st.hw.covers_bdf(bdf) {
        return false;
    }
    for d in st.domains.values_mut() {
        if let Some(pos) = d.attached_bdfs.iter().position(|&b| b == bdf) {
            d.attached_bdfs.remove(pos);
        }
    }
    st.hw.detach_bdf(bdf);
    true
}

/// Allocate a contiguous IOVA run in `domain` within `max_addr`, map the
/// sequence of physical pages `phys_pages` into it, and return the base IOVA.
/// Rolls back cleanly on any mapping failure.
pub(crate) fn map_pages(
    domain: DomainId,
    phys_pages: &[Pa],
    max_addr: u64,
    read: bool,
    write: bool,
) -> Option<u64> {
    if phys_pages.is_empty() {
        return None;
    }
    let mut guard = IOMMU.lock();
    let st = guard.as_mut()?;
    let (hw_dom, base_iova) = {
        let dom = st.domains.get_mut(&domain.0)?;
        let base_iova = dom.iova.alloc(phys_pages.len(), max_addr, 1)?;
        (dom.hw, base_iova)
    };
    for (i, &pa) in phys_pages.iter().enumerate() {
        let iova = base_iova + (i as u64) * (PAGE_SIZE as u64);
        if st.hw.map_page(hw_dom, iova, pa, read, write).is_err() {
            for j in 0..i {
                let undo = base_iova + (j as u64) * (PAGE_SIZE as u64);
                let _ = st.hw.unmap_page(hw_dom, undo);
            }
            st.hw.flush_domain(hw_dom);
            if let Some(dom) = st.domains.get_mut(&domain.0) {
                let _ = dom.iova.free(base_iova, phys_pages.len());
            }
            return None;
        }
    }
    Some(base_iova)
}

/// Allocate a contiguous IOVA run in `domain` and map `pages` contiguous
/// physical pages starting at `base_pa`.
pub(crate) fn map_contiguous(
    domain: DomainId,
    base_pa: Pa,
    pages: usize,
    max_addr: u64,
    read: bool,
    write: bool,
) -> Option<u64> {
    if pages == 0 {
        return None;
    }
    let mut guard = IOMMU.lock();
    let st = guard.as_mut()?;
    let (hw_dom, base_iova) = {
        let dom = st.domains.get_mut(&domain.0)?;
        let base_iova = dom.iova.alloc(pages, max_addr, 1)?;
        (dom.hw, base_iova)
    };
    for i in 0..pages {
        let iova = base_iova + (i as u64) * (PAGE_SIZE as u64);
        let pa = Pa::new(base_pa.raw() + (i as u64) * (PAGE_SIZE as u64));
        if st.hw.map_page(hw_dom, iova, pa, read, write).is_err() {
            for j in 0..i {
                let undo = base_iova + (j as u64) * (PAGE_SIZE as u64);
                let _ = st.hw.unmap_page(hw_dom, undo);
            }
            st.hw.flush_domain(hw_dom);
            if let Some(dom) = st.domains.get_mut(&domain.0) {
                let _ = dom.iova.free(base_iova, pages);
            }
            return None;
        }
    }
    Some(base_iova)
}

/// Unmap `[base_iova, base_iova + pages * PAGE_SIZE)` from `domain`,
/// synchronously flush the domain's IOTLB, optionally sync CPU caches for
/// incoming DMA (`sync_from_device`), and release the IOVA range back to
/// `domain`'s allocator.
pub(crate) fn unmap_range(
    domain: DomainId,
    base_iova: u64,
    pages: usize,
    sync_from_device: bool,
) -> bool {
    if pages == 0 {
        return false;
    }
    let mut guard = IOMMU.lock();
    let Some(st) = guard.as_mut() else {
        return false;
    };
    let Some(hw_dom) = st.domains.get(&domain.0).map(|d| d.hw) else {
        return false;
    };
    let mut unmapped_pas = Vec::new();
    for i in 0..pages {
        let iova = base_iova + (i as u64) * (PAGE_SIZE as u64);
        if let Some(pa) = st.hw.unmap_page(hw_dom, iova)
            && sync_from_device
            && unmapped_pas.try_reserve(1).is_ok()
        {
            unmapped_pas.push(pa);
        }
    }
    // Flush hardware IOTLB BEFORE releasing IOVA or syncing CPU caches.
    st.hw.flush_domain(hw_dom);
    if let Some(dom) = st.domains.get_mut(&domain.0) {
        let _ = dom.iova.free(base_iova, pages);
    }
    drop(guard);
    for pa in unmapped_pas {
        crate::arch::dma_cache_sync_ram(pa, PAGE_SIZE, false);
    }
    log_pending_faults();
    true
}

/// Drain any hardware-recorded DMA fault events from active IOMMU units and
/// return them (also logging each fault to the kernel console).
pub(crate) fn drain_faults() -> Vec<HwFault> {
    let mut out = Vec::new();
    let mut guard = IOMMU.lock();
    if let Some(st) = guard.as_mut() {
        st.hw.drain_faults(&mut out);
    }
    drop(guard);
    for f in &out {
        kprintln!(
            "iommu: DMA fault unit={} src={:#06x} {} addr={:#x} reason={:#04x}",
            f.unit,
            f.source_id,
            if f.is_read { "READ" } else { "WRITE" },
            f.address,
            f.reason,
        );
    }
    out
}

fn log_pending_faults() {
    let _ = drain_faults();
}

/// Validate a driver-supplied `PIOMMU_DMA_DOMAIN` handle address against live
/// domains in [`IOMMU`].
pub(crate) fn lookup_handle(handle_addr: usize) -> Option<DomainId> {
    if (handle_addr & HANDLE_TAG_MASK) != HANDLE_TAG {
        return None;
    }
    let raw_id = u32::try_from((handle_addr & !HANDLE_TAG_MASK) >> 4).ok()?;
    let guard = IOMMU.lock();
    let st = guard.as_ref()?;
    st.domains.contains_key(&raw_id).then_some(DomainId(raw_id))
}

/// Explicitly map a caller-chosen logical range `[logical_base, logical_base +
/// phys_pages.len() * PAGE_SIZE)` into `domain` (`MapLogicalRange` / `MapIdentityRange`).
pub(crate) fn map_explicit_pages(
    domain: DomainId,
    logical_base: u64,
    phys_pages: &[Pa],
    read: bool,
    write: bool,
) -> Result<(), IommuMapError> {
    if phys_pages.is_empty() {
        return Err(IommuMapError::OutOfRange);
    }
    if (logical_base & (PAGE_SIZE as u64 - 1)) != 0 {
        return Err(IommuMapError::Unaligned);
    }
    let mut guard = IOMMU.lock();
    let st = guard.as_mut().ok_or(IommuMapError::OutOfRange)?;
    let hw_dom = {
        let dom = st
            .domains
            .get_mut(&domain.0)
            .ok_or(IommuMapError::OutOfRange)?;
        let _ = dom.iova.reserve(logical_base, phys_pages.len());
        dom.hw
    };
    for (i, &pa) in phys_pages.iter().enumerate() {
        let iova = logical_base
            .checked_add((i as u64) * (PAGE_SIZE as u64))
            .ok_or(IommuMapError::OutOfRange)?;
        if let Err(e) = st.hw.map_page(hw_dom, iova, pa, read, write) {
            for j in 0..i {
                let undo = logical_base + (j as u64) * (PAGE_SIZE as u64);
                let _ = st.hw.unmap_page(hw_dom, undo);
            }
            st.hw.flush_domain(hw_dom);
            return Err(e);
        }
    }
    Ok(())
}

/// Explicitly unmap `[logical_base, logical_base + pages * PAGE_SIZE)` from
/// `domain` and synchronously flush the IOTLB.
pub(crate) fn unmap_explicit_range(domain: DomainId, logical_base: u64, pages: usize) -> bool {
    if pages == 0 || (logical_base & (PAGE_SIZE as u64 - 1)) != 0 {
        return false;
    }
    let mut guard = IOMMU.lock();
    let Some(st) = guard.as_mut() else {
        return false;
    };
    let Some(hw_dom) = st.domains.get(&domain.0).map(|d| d.hw) else {
        return false;
    };
    let mut any = false;
    for i in 0..pages {
        let iova = logical_base + (i as u64) * (PAGE_SIZE as u64);
        if st.hw.unmap_page(hw_dom, iova).is_some() {
            any = true;
        }
    }
    st.hw.flush_domain(hw_dom);
    any
}

/// Synchronously flush IOTLB entries for `domain`.
pub(crate) fn flush_domain(domain: DomainId) -> bool {
    let mut guard = IOMMU.lock();
    let Some(st) = guard.as_mut() else {
        return false;
    };
    let Some(hw_dom) = st.domains.get(&domain.0).map(|d| d.hw) else {
        return false;
    };
    st.hw.flush_domain(hw_dom);
    true
}

/// Record whether fault reporting is enabled for `bdf`'s attached domain (or
/// all domains if `bdf` is not currently attached).
pub(crate) fn set_fault_reporting_for_bdf(bdf: PciBdf, enabled: bool) -> bool {
    let mut guard = IOMMU.lock();
    let Some(st) = guard.as_mut() else {
        return false;
    };
    if !st.hw.covers_bdf(bdf) {
        return false;
    }
    for dom in st.domains.values_mut() {
        if dom.attached_bdfs.contains(&bdf) {
            dom.fault_reporting = enabled;
            let _ = dom.fault_reporting;
        }
    }
    true
}

/// Query the IOMMU input mapping ID (PCI Requester ID) for `bdf`, if governed.
pub(crate) fn query_input_mapping(bdf: PciBdf) -> Option<u32> {
    let guard = IOMMU.lock();
    let st = guard.as_ref()?;
    st.hw
        .covers_bdf(bdf)
        .then_some(u32::from(bdf.requester_id()))
}
