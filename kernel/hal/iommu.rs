//! Architecture-independent Hardware IOMMU coordinator (`kernel/hal/iommu.rs`).
//!
//! 100% safe Rust (`#![forbid(unsafe_code)]`). Auto-enables strict per-device
//! IOVA isolation whenever ACPI advertises `DMAR` (x86-64 Intel VT-d), `IVRS`
//! (x86-64 AMD-Vi) or `IORT` (arm64 ARM SMMUv3), unless disabled with
//! `iommu=off` on the kernel command line.
//!
//! - Unattached PCI devices stay in hardware deny-all / abort state.
//! - Each PCI BDF receives a refcounted default domain with a non-identity
//!   IOVA window (`[2 GiB, 3.75 GiB)` for 32-bit+ devices) and any applicable
//!   firmware-reserved ranges (ACPI `DMAR` RMRR, `IVRS` IVMD) identity-mapped
//!   and carved out of dynamic IOVAs.
//! - Unmapping any buffer or scatter/gather transfer clears IOMMU PTEs and
//!   performs a synchronous IOTLB invalidation before returning.

#![forbid(unsafe_code)]

use crate::arch::iommu::HwIommu;
use crate::kcore::{Rank, SpinLock};
use crate::lib::bootinfo::BootInfo;
use crate::lib::hal::iommu::{
    IommuBackend, IommuCoordinator, IommuMapError, IommuTableMem, MappingGroup, PciBdf,
};
use crate::memory::{OwnedFrame, PAGE_SIZE, Pa};
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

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

/// Upper bound on pages unmapped in one explicit `UnmapLogicalRange` call
/// (64 GiB / 4 KiB = 16M pages; prevents unbounded spinlock holds on bogus input).
const MAX_EXPLICIT_UNMAP_PAGES: usize = 16 * 1024 * 1024;

impl DomainId {
    /// Encode this domain identifier into a non-null opaque `PIOMMU_DMA_DOMAIN`
    /// address key (never dereferenced; validated via [`lookup_handle`]).
    #[inline]
    pub(crate) const fn to_handle_addr(self) -> usize {
        HANDLE_TAG | ((self.0 as usize) << 4)
    }
}

/// Hardware-recorded DMA or Interrupt Remapping fault event drained from VT-d
/// `FRCD`, the AMD-Vi event log or SMMUv3 EventQ. `reason` is the backend's
/// own code: a VT-d fault reason, an AMD-Vi event code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HwFault {
    pub unit: usize,
    pub source_id: u32,
    pub is_read: bool,
    pub reason: u8,
    pub address: u64,
}

/// Live hardware Interrupt Remapping status snapshot (Intel VT-d `GSTS` + IRT
/// accounting; AMD-Vi answers the same questions of its own registers).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct IrStatus {
    pub ires: bool,
    pub qies: bool,
    pub cfis: bool,
    pub eime: bool,
    pub active_irtes: usize,
    pub total_irtes: usize,
    pub ioapic_count: usize,
}

/// Firmware-declared reserved DMA memory region (ACPI `DMAR` RMRR, `IVRS` IVMD).
#[derive(Debug, Clone)]
pub(crate) struct ReservedRegion {
    pub segment: u16,
    pub base: u64,
    pub limit: u64,
    pub bdfs: Vec<PciBdf>,
    /// Bus ranges (`(secondary, subordinate)`) covered by `PciSubHierarchy` scopes.
    pub bus_ranges: Vec<(u8, u8)>,
}

impl ReservedRegion {
    pub(crate) fn applies_to(&self, bdf: PciBdf) -> bool {
        if self.segment != bdf.segment {
            return false;
        }
        self.bdfs.contains(&bdf)
            || self
                .bus_ranges
                .iter()
                .any(|&(lo, hi)| bdf.bus >= lo && bdf.bus <= hi)
    }
}

/// RAII page-table frame pool implementing [`IommuTableMem`] via `OwnedFrame`s
/// so both x86-64 VT-d and arm64 SMMUv3 page tables are 100% safe Rust and
/// cannot leak frames on domain destruction. When `sync_page` is `Some(f)`,
/// every allocated or modified page-table frame is flushed to memory for
/// non-coherent IOMMU page-table walkers.
pub(crate) struct FrameTablePool {
    frames: BTreeMap<u64, OwnedFrame>,
    sync_page: Option<fn(Pa)>,
}

impl FrameTablePool {
    pub(crate) fn new_with_sync(sync_page: Option<fn(Pa)>) -> Self {
        Self {
            frames: BTreeMap::new(),
            sync_page,
        }
    }
}

impl IommuTableMem for FrameTablePool {
    fn alloc_table(&mut self) -> Option<u64> {
        let frame = OwnedFrame::alloc()?;
        let pa = frame.pa();
        if let Some(sync) = self.sync_page {
            sync(pa);
        }
        self.frames.insert(pa.raw(), frame);
        Some(pa.raw())
    }

    fn read_u64(&self, table_pa: u64, index: usize) -> u64 {
        self.frames
            .get(&table_pa)
            .map_or(0, |frame| frame.read_u64(index))
    }

    fn write_u64(&mut self, table_pa: u64, index: usize, value: u64) {
        if let Some(frame) = self.frames.get_mut(&table_pa) {
            frame.write_u64(index, value);
            if let Some(sync) = self.sync_page {
                sync(frame.pa());
            }
        }
    }

    fn free_table(&mut self, table_pa: u64) {
        let _ = self.frames.remove(&table_pa);
    }
}

impl IommuBackend for HwIommu {
    fn covers_bdf(&self, bdf: PciBdf) -> bool {
        HwIommu::covers_bdf(self, bdf)
    }

    fn mapping_group(&self, bdf: PciBdf) -> Option<MappingGroup> {
        HwIommu::mapping_group(self, bdf)
    }

    fn max_iova_exclusive(&self) -> u64 {
        HwIommu::max_iova_exclusive(self)
    }

    fn reserved_ranges_for(&self, bdf: PciBdf, out: &mut Vec<(u64, u64)>) -> bool {
        for r in self.reserved_regions() {
            if r.applies_to(bdf) {
                if out.try_reserve(1).is_err() {
                    return false;
                }
                out.push((r.base, r.limit));
            }
        }
        true
    }

    fn create_domain(&mut self) -> Option<u32> {
        HwIommu::create_domain(self).map(|d| d.0)
    }

    fn destroy_domain(&mut self, hw_domain: u32) {
        HwIommu::destroy_domain(self, HwDomainId(hw_domain));
    }

    fn attach_bdf(&mut self, bdf: PciBdf, hw_domain: u32) -> bool {
        HwIommu::attach_bdf(self, bdf, HwDomainId(hw_domain))
    }

    fn detach_bdf(&mut self, bdf: PciBdf) {
        HwIommu::detach_bdf(self, bdf);
    }

    fn lookup_page(&self, hw_domain: u32, iova: u64) -> Option<u64> {
        HwIommu::lookup_page(self, HwDomainId(hw_domain), iova).map(Pa::raw)
    }

    fn map_page(
        &mut self,
        hw_domain: u32,
        iova: u64,
        pa: u64,
        read: bool,
        write: bool,
    ) -> Result<(), IommuMapError> {
        HwIommu::map_page(self, HwDomainId(hw_domain), iova, Pa::new(pa), read, write)
    }

    fn unmap_page(&mut self, hw_domain: u32, iova: u64) -> Option<u64> {
        HwIommu::unmap_page(self, HwDomainId(hw_domain), iova).map(Pa::raw)
    }

    fn flush_domain(&mut self, hw_domain: u32) {
        HwIommu::flush_domain(self, HwDomainId(hw_domain));
    }
}

type IommuState = IommuCoordinator<HwIommu>;

/// Global hardware IOMMU coordinator lock (`Rank::Iommu = 56`, strictly inner to
/// `Rank::TableLeaf = 40` and strictly outer to `Rank::Pool = 100` / `Pfn = 120`).
static IOMMU: SpinLock<Option<IommuState>> = SpinLock::new(Rank::Iommu, None);

/// Probe firmware ACPI (`DMAR` / `IVRS` / `IORT`) and initialize hardware IOMMU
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
    let ir_on = crate::arch::iommu_ir_active(&hw);
    *IOMMU.lock() = Some(IommuCoordinator::new(hw));
    if ir_on {
        kprintln!(
            "iommu: {backend} active ({units} unit(s), {rmrrs} reserved region(s); strict IOVA, interrupts remapped)"
        );
    } else {
        kprintln!(
            "iommu: {backend} active ({units} unit(s), {rmrrs} reserved region(s); strict IOVA)"
        );
    }
}

/// True if at least one hardware IOMMU unit is active.
pub(crate) fn is_active() -> bool {
    IOMMU.lock().is_some()
}

/// True if `bdf` is governed by an active hardware IOMMU unit.
pub(crate) fn covers_bdf(bdf: PciBdf) -> bool {
    IOMMU
        .lock()
        .as_ref()
        .is_some_and(|s| s.backend().covers_bdf(bdf))
}

/// True if firmware reported at least one reserved DMA memory region (RMRR)
/// applying to `bdf` (used by `HalQuerySystemInformation(IOMMU_RESERVED_REGIONS)`).
pub(crate) fn has_reserved_regions(bdf: PciBdf) -> bool {
    IOMMU.lock().as_ref().is_some_and(|s| {
        s.backend()
            .reserved_regions()
            .iter()
            .any(|r| r.applies_to(bdf))
    })
}

/// Create a fresh empty IOMMU translation domain with an IOVA window compatible
/// with `max_addr`.
pub(crate) fn create_domain(max_addr: u64) -> Option<DomainId> {
    let mut guard = IOMMU.lock();
    let st = guard.as_mut()?;
    st.create_domain(max_addr).map(DomainId)
}

/// Acquire (or share with an incremented reference count) the default
/// per-`MappingGroup` IOMMU domain for `IoGetDmaAdapter`.
pub(crate) fn acquire_default_domain(bdf: PciBdf, max_addr: u64) -> Option<DomainId> {
    let mut guard = IOMMU.lock();
    let st = guard.as_mut()?;
    st.acquire_default_domain(bdf, max_addr).map(DomainId)
}

/// Release one adapter reference to `bdf`'s default domain. Detaches `bdf`
/// (only if still attached to `domain`) and destroys `domain` once the last
/// referencing adapter in its `MappingGroup` drops.
pub(crate) fn release_default_domain(bdf: PciBdf, domain: DomainId) {
    let mut guard = IOMMU.lock();
    let Some(st) = guard.as_mut() else {
        return;
    };
    st.release_default_domain(bdf, domain.0);
}

/// Destroy `domain`, refusing while devices remain attached or while it is a
/// live adapter default domain.
pub(crate) fn destroy_domain(domain: DomainId) -> bool {
    let mut guard = IOMMU.lock();
    let Some(st) = guard.as_mut() else {
        return false;
    };
    st.destroy_domain(domain.0)
}

/// Attach PCI device `bdf` to `domain`, identity-mapping any applicable ACPI
/// `DMAR` RMRR / `IVRS` IVMD regions into `domain` first so firmware-reserved
/// DMA continues safely.
pub(crate) fn attach_bdf(domain: DomainId, bdf: PciBdf) -> bool {
    let mut guard = IOMMU.lock();
    let Some(st) = guard.as_mut() else {
        return false;
    };
    st.attach_bdf(domain.0, bdf)
}

/// Detach PCI device `bdf` from `domain`, failing if `bdf` is not attached to
/// `domain` (so one domain handle cannot detach a device owned by another).
pub(crate) fn detach_bdf_from(domain: DomainId, bdf: PciBdf) -> bool {
    let mut guard = IOMMU.lock();
    let Some(st) = guard.as_mut() else {
        return false;
    };
    st.detach_bdf_from(domain.0, bdf)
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
    let mut guard = IOMMU.lock();
    let st = guard.as_mut()?;
    st.map_pages_with(
        domain.0,
        phys_pages.len(),
        |i| phys_pages[i].raw(),
        max_addr,
        read,
        write,
    )
}

/// Allocate a contiguous IOVA run in `domain` within `[min_addr, max_addr]` and
/// map `pages` contiguous physical pages starting at `base_pa`.
pub(crate) fn map_contiguous_in_range(
    domain: DomainId,
    base_pa: Pa,
    pages: usize,
    min_addr: u64,
    max_addr: u64,
    read: bool,
    write: bool,
) -> Option<u64> {
    let mut guard = IOMMU.lock();
    let st = guard.as_mut()?;
    st.map_contiguous_in_range(
        domain.0,
        base_pa.raw(),
        pages,
        min_addr,
        max_addr,
        read,
        write,
    )
}

/// Unmap `[base_iova, base_iova + pages * PAGE_SIZE)` from `domain`,
/// synchronously invalidate the hardware IOTLB, free the IOVA range, and
/// optionally invalidate CPU data caches for the underlying physical pages
/// (`sync_from_device == true` after a device-to-memory transfer).
pub(crate) fn unmap_range(
    domain: DomainId,
    base_iova: u64,
    pages: usize,
    sync_from_device: bool,
) -> bool {
    if pages == 0 {
        return false;
    }
    // Sync physical pages using a fixed stack batch (zero heap allocation,
    // cannot fail under OOM) after clearing PTEs and flushing the IOTLB.
    let mut batch = [0u64; 32];
    let mut remaining_start = 0usize;
    let mut any = false;
    while remaining_start < pages {
        let chunk_end = (remaining_start + batch.len()).min(pages);
        let is_last = chunk_end == pages;
        let batch_len = {
            let mut guard = IOMMU.lock();
            let Some(st) = guard.as_mut() else {
                return false;
            };
            let Some((chunk_any, count)) = st.unmap_chunk(
                domain.0,
                base_iova,
                remaining_start,
                chunk_end,
                pages,
                if sync_from_device {
                    &mut batch
                } else {
                    &mut []
                },
            ) else {
                return false;
            };
            any |= chunk_any;
            count
        };
        // On final chunk IOTLB is already flushed; for multi-chunk transfers
        // flush CPU caches only after the IOTLB flush (perform flush per chunk
        // if sync_from_device is needed across >32 pages).
        if sync_from_device && batch_len > 0 {
            if !is_last {
                let mut guard = IOMMU.lock();
                if let Some(st) = guard.as_mut() {
                    let _ = st.flush_domain(domain.0);
                }
            }
            for &pa in &batch[..batch_len] {
                crate::arch::dma_cache_sync_ram(Pa::new(pa), PAGE_SIZE, false);
            }
        }
        remaining_start = chunk_end;
    }
    log_pending_faults();
    any
}

/// Drain any hardware DMA or Interrupt Remapping faults logged across all active IOMMU units.
pub(crate) fn drain_faults() -> Vec<HwFault> {
    let mut out = Vec::new();
    let mut ir_on = false;
    if let Some(st) = IOMMU.lock().as_mut() {
        ir_on = crate::arch::iommu_ir_active(st.backend());
        st.backend_mut().drain_faults(&mut out);
    }
    for f in &out {
        if ir_on && let Some(name) = crate::lib::hal::iommu::vtd::ir_fault_reason_name(f.reason) {
            kprintln!(
                "iommu: IR fault unit={} src={:#06x} handle={} reason={:#04x} ({name})",
                f.unit,
                f.source_id,
                f.address >> 48,
                f.reason,
            );
        } else {
            kprintln!(
                "iommu: DMA fault unit={} src={:#06x} {} addr={:#x} reason={:#04x}",
                f.unit,
                f.source_id,
                if f.is_read { "READ" } else { "WRITE" },
                f.address,
                f.reason
            );
        }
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
    st.contains_domain(raw_id).then_some(DomainId(raw_id))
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
    let mut guard = IOMMU.lock();
    let st = guard.as_mut().ok_or(IommuMapError::OutOfRange)?;
    st.map_explicit_pages_with(
        domain.0,
        logical_base,
        phys_pages.len(),
        |i| phys_pages[i].raw(),
        read,
        write,
    )
}

/// Explicitly unmap `[logical_base, logical_base + pages * PAGE_SIZE)` from
/// `domain`, synchronously flush the IOTLB, and release any dynamic IOVA span.
pub(crate) fn unmap_explicit_range(domain: DomainId, logical_base: u64, pages: usize) -> bool {
    if pages == 0 || pages > MAX_EXPLICIT_UNMAP_PAGES {
        return false;
    }
    let mut guard = IOMMU.lock();
    let Some(st) = guard.as_mut() else {
        return false;
    };
    st.unmap_explicit_range(domain.0, logical_base, pages)
}

/// Synchronously flush IOTLB entries for `domain`.
pub(crate) fn flush_domain(domain: DomainId) -> bool {
    let mut guard = IOMMU.lock();
    let Some(st) = guard.as_mut() else {
        return false;
    };
    st.flush_domain(domain.0)
}

/// Record whether fault reporting is enabled for `bdf`'s attached domain.
pub(crate) fn set_fault_reporting_for_bdf(bdf: PciBdf, enabled: bool) -> bool {
    let mut guard = IOMMU.lock();
    let Some(st) = guard.as_mut() else {
        return false;
    };
    st.set_fault_reporting_for_bdf(bdf, enabled)
}

/// Query the IOMMU input mapping ID (VT-d PCI Requester ID, AMD-Vi source ID,
/// or IORT-translated SMMUv3 StreamID) for `bdf`, if governed.
pub(crate) fn query_input_mapping(bdf: PciBdf) -> Option<u32> {
    let guard = IOMMU.lock();
    let st = guard.as_ref()?;
    st.backend().input_mapping_id(bdf)
}

/// Borrowed handle to the active Interrupt Remapping hardware backend while
/// holding `IOMMU` (`Rank::Iommu`, strictly outer to `Rank::InterruptRouting`).
pub(crate) struct IrHandle<'a>(&'a mut HwIommu);

impl IrHandle<'_> {
    /// Have the backend take whatever memory remapping an interrupt of
    /// `bdf` will need. Called before `Rank::InterruptRouting` is held:
    /// the allocations below, made under it, must take none.
    pub(crate) fn prepare(&mut self, bdf: PciBdf) {
        crate::arch::iommu_ir_prepare(self.0, bdf);
    }

    /// True if a remapped interrupt is requested by a message in a format
    /// of its own that carries the handle; false if by the message an
    /// unremapped one would use.
    pub(crate) fn uses_remappable_format(&self) -> bool {
        crate::arch::iommu_ir_uses_remappable_format(self.0)
    }

    pub(crate) fn alloc_ioapic(
        &mut self,
        ioapic_id: u8,
        vector: u8,
        dest_apic_id: u32,
        level_triggered: bool,
    ) -> Option<u16> {
        crate::arch::iommu_ir_alloc_ioapic(self.0, ioapic_id, vector, dest_apic_id, level_triggered)
    }

    pub(crate) fn alloc_msi(
        &mut self,
        bdf: Option<PciBdf>,
        vector: u8,
        dest_apic_id: u32,
    ) -> Option<u16> {
        crate::arch::iommu_ir_alloc_msi(self.0, bdf, vector, dest_apic_id)
    }

    pub(crate) fn alloc_msi_block(
        &mut self,
        bdf: Option<PciBdf>,
        first_vector: u8,
        count: usize,
        dest_apic_id: u32,
    ) -> Option<u16> {
        crate::arch::iommu_ir_alloc_msi_block(self.0, bdf, first_vector, count, dest_apic_id)
    }

    pub(crate) fn free(&mut self, handle: u16) {
        crate::arch::iommu_ir_free(self.0, handle);
    }
}

/// Run `f` while holding `IOMMU` (`Rank::Iommu`), passing `Some(&mut IrHandle)`
/// when hardware Interrupt Remapping is active.
pub(crate) fn with_ir<R>(f: impl FnOnce(Option<&mut IrHandle<'_>>) -> R) -> R {
    let mut guard = IOMMU.lock();
    if let Some(st) = guard.as_mut()
        && crate::arch::iommu_ir_active(st.backend())
    {
        let mut handle = IrHandle(st.backend_mut());
        f(Some(&mut handle))
    } else {
        drop(guard);
        f(None)
    }
}

/// True if hardware Interrupt Remapping (Intel VT-d IRTE) is active.
#[allow(dead_code)]
pub(crate) fn ir_active() -> bool {
    IOMMU
        .lock()
        .as_ref()
        .is_some_and(|s| crate::arch::iommu_ir_active(s.backend()))
}

/// The name of the hardware IOMMU in use, if one is.
#[allow(dead_code)]
pub(crate) fn backend_name() -> Option<&'static str> {
    IOMMU.lock().as_ref().map(|s| s.backend().backend_name())
}

/// True if a remapped interrupt's message carries its handle
/// ([`IrHandle::uses_remappable_format`]).
#[allow(dead_code)]
pub(crate) fn ir_uses_remappable_format() -> bool {
    IOMMU
        .lock()
        .as_ref()
        .is_some_and(|s| crate::arch::iommu_ir_uses_remappable_format(s.backend()))
}

/// Read live hardware Interrupt Remapping status (`GSTS.IRES/QIES/CFIS` and
/// IRTE allocation accounting), or `None` if IR is inactive.
#[allow(dead_code)]
pub(crate) fn ir_status() -> Option<IrStatus> {
    let guard = IOMMU.lock();
    let st = guard.as_ref()?;
    crate::arch::iommu_ir_status(st.backend())
}

/// Allocate an IRTE for an I/O APIC line governed by `ioapic_id`.
#[allow(dead_code)]
pub(crate) fn ir_alloc_ioapic(
    ioapic_id: u8,
    vector: u8,
    dest_apic_id: u32,
    level_triggered: bool,
) -> Option<u16> {
    let mut guard = IOMMU.lock();
    let st = guard.as_mut()?;
    crate::arch::iommu_ir_alloc_ioapic(
        st.backend_mut(),
        ioapic_id,
        vector,
        dest_apic_id,
        level_triggered,
    )
}

/// Allocate an IRTE for a PCI MSI/MSI-X vector with strict BDF SID verification.
#[allow(dead_code)]
pub(crate) fn ir_alloc_msi(bdf: Option<PciBdf>, vector: u8, dest_apic_id: u32) -> Option<u16> {
    let mut guard = IOMMU.lock();
    let st = guard.as_mut()?;
    crate::arch::iommu_ir_alloc_msi(st.backend_mut(), bdf, vector, dest_apic_id)
}

/// Allocate an IRTE with an explicit Source-ID and verification mode.
#[allow(dead_code)]
pub(crate) fn ir_alloc_raw_sid(
    sid: u16,
    svt: crate::lib::hal::iommu::vtd::SidVerify,
    vector: u8,
    dest_apic_id: u32,
) -> Option<u16> {
    let mut guard = IOMMU.lock();
    let st = guard.as_mut()?;
    crate::arch::iommu_ir_alloc_raw_sid(st.backend_mut(), sid, svt, vector, dest_apic_id)
}

/// Clear and free a previously allocated IRTE handle with synchronous IEC invalidation.
#[allow(dead_code)]
pub(crate) fn ir_free(handle: u16) {
    let mut guard = IOMMU.lock();
    if let Some(st) = guard.as_mut() {
        crate::arch::iommu_ir_free(st.backend_mut(), handle);
    }
}

/// Return any currently unallocated (`P = 0`) IRTE handle without allocating it.
#[allow(dead_code)]
pub(crate) fn ir_find_unused_handle() -> Option<u16> {
    let guard = IOMMU.lock();
    let st = guard.as_ref()?;
    crate::arch::iommu_ir_find_unused_handle(st.backend())
}
