//! The hardware IOMMU of an x86-64 machine: Intel VT-d where firmware
//! gives an ACPI `DMAR`, AMD-Vi where it gives an `IVRS`. The HAL's
//! coordinator sees one [`HwIommu`], whichever it is.

#![forbid(unsafe_code)]

use super::{amdvi, vtd};
use crate::hal::iommu::{HwDomainId, HwFault, IrStatus, ReservedRegion};
use crate::lib::hal::iommu::{IommuMapError, MappingGroup, PciBdf, vtd::SidVerify};
use crate::memory::Pa;
use alloc::vec::Vec;

pub(crate) enum HwIommu {
    Vtd(vtd::HwIommu),
    AmdVi(amdvi::HwIommu),
}

/// Call the same method on whichever backend `$self` holds.
macro_rules! backend {
    ($self:expr, $hw:ident => $call:expr) => {
        match $self {
            HwIommu::Vtd($hw) => $call,
            HwIommu::AmdVi($hw) => $call,
        }
    };
}

impl HwIommu {
    /// Start the IOMMU firmware describes, if it describes one.
    pub(crate) fn init() -> Option<Self> {
        vtd::HwIommu::init()
            .map(Self::Vtd)
            .or_else(|| amdvi::HwIommu::init().map(Self::AmdVi))
    }

    pub(crate) fn backend_name(&self) -> &'static str {
        backend!(self, hw => hw.backend_name())
    }

    pub(crate) fn unit_count(&self) -> usize {
        backend!(self, hw => hw.unit_count())
    }

    pub(crate) fn reserved_regions(&self) -> &[ReservedRegion] {
        backend!(self, hw => hw.reserved_regions())
    }

    pub(crate) fn max_iova_exclusive(&self) -> u64 {
        backend!(self, hw => hw.max_iova_exclusive())
    }

    pub(crate) fn covers_bdf(&self, bdf: PciBdf) -> bool {
        backend!(self, hw => hw.covers_bdf(bdf))
    }

    pub(crate) fn mapping_group(&self, bdf: PciBdf) -> Option<MappingGroup> {
        backend!(self, hw => hw.mapping_group(bdf))
    }

    pub(crate) fn input_mapping_id(&self, bdf: PciBdf) -> Option<u32> {
        backend!(self, hw => hw.input_mapping_id(bdf))
    }

    pub(crate) fn create_domain(&mut self) -> Option<HwDomainId> {
        backend!(self, hw => hw.create_domain())
    }

    pub(crate) fn destroy_domain(&mut self, domain: HwDomainId) {
        backend!(self, hw => hw.destroy_domain(domain))
    }

    pub(crate) fn attach_bdf(&mut self, bdf: PciBdf, domain: HwDomainId) -> bool {
        backend!(self, hw => hw.attach_bdf(bdf, domain))
    }

    pub(crate) fn detach_bdf(&mut self, bdf: PciBdf) {
        backend!(self, hw => hw.detach_bdf(bdf))
    }

    pub(crate) fn lookup_page(&self, domain: HwDomainId, iova: u64) -> Option<Pa> {
        backend!(self, hw => hw.lookup_page(domain, iova))
    }

    pub(crate) fn map_page(
        &mut self,
        domain: HwDomainId,
        iova: u64,
        pa: Pa,
        read: bool,
        write: bool,
    ) -> Result<(), IommuMapError> {
        backend!(self, hw => hw.map_page(domain, iova, pa, read, write))
    }

    pub(crate) fn unmap_page(&mut self, domain: HwDomainId, iova: u64) -> Option<Pa> {
        backend!(self, hw => hw.unmap_page(domain, iova))
    }

    pub(crate) fn flush_domain(&mut self, domain: HwDomainId) {
        backend!(self, hw => hw.flush_domain(domain))
    }

    pub(crate) fn drain_faults(&mut self, out: &mut Vec<HwFault>) {
        backend!(self, hw => hw.drain_faults(out))
    }

    pub(crate) fn ir_active(&self) -> bool {
        backend!(self, hw => hw.ir_active())
    }

    /// True if a remapped interrupt is requested by a message in a format
    /// of its own that carries the handle (VT-d's remappable format);
    /// false if by the message an unremapped one would use (AMD-Vi).
    pub(crate) fn ir_uses_remappable_format(&self) -> bool {
        match self {
            Self::Vtd(_) => true,
            Self::AmdVi(hw) => hw.ir_uses_remappable_format(),
        }
    }

    /// Do whatever remapping an interrupt of `bdf` will need that takes
    /// memory, ahead of the interrupt routing lock. AMD-Vi gives the
    /// device its table; VT-d has one table, made when it started.
    pub(crate) fn ir_prepare(&mut self, bdf: PciBdf) {
        match self {
            Self::Vtd(_) => {}
            Self::AmdVi(hw) => hw.ir_prepare(bdf),
        }
    }

    pub(crate) fn ir_status(&self) -> Option<IrStatus> {
        backend!(self, hw => hw.ir_status())
    }

    pub(crate) fn ir_alloc_ioapic(
        &mut self,
        ioapic_id: u8,
        vector: u8,
        dest_apic_id: u32,
        level_triggered: bool,
    ) -> Option<u16> {
        backend!(self, hw => hw.ir_alloc_ioapic(ioapic_id, vector, dest_apic_id, level_triggered))
    }

    pub(crate) fn ir_alloc_msi(
        &mut self,
        bdf: Option<PciBdf>,
        vector: u8,
        dest_apic_id: u32,
    ) -> Option<u16> {
        backend!(self, hw => hw.ir_alloc_msi(bdf, vector, dest_apic_id))
    }

    pub(crate) fn ir_alloc_msi_block(
        &mut self,
        bdf: Option<PciBdf>,
        first_vector: u8,
        count: usize,
        dest_apic_id: u32,
    ) -> Option<u16> {
        backend!(self, hw => hw.ir_alloc_msi_block(bdf, first_vector, count, dest_apic_id))
    }

    /// An entry with VT-d's choice of how the source is verified, for the
    /// self-test of that verification. AMD-Vi has a table for each source
    /// and nothing to choose: `None`.
    pub(crate) fn ir_alloc_raw_sid(
        &mut self,
        sid: u16,
        svt: SidVerify,
        vector: u8,
        dest_apic_id: u32,
    ) -> Option<u16> {
        match self {
            Self::Vtd(hw) => hw.ir_alloc_raw_sid(sid, svt, vector, dest_apic_id),
            Self::AmdVi(_) => None,
        }
    }

    pub(crate) fn ir_free(&mut self, handle: u16) {
        backend!(self, hw => hw.ir_free(handle))
    }

    /// A handle of VT-d's one table that names no entry, for the self-test
    /// of that refusal. An AMD-Vi handle names no entry a message can: `None`.
    pub(crate) fn ir_find_unused_handle(&self) -> Option<u16> {
        match self {
            Self::Vtd(hw) => hw.ir_find_unused_handle(),
            Self::AmdVi(_) => None,
        }
    }
}
