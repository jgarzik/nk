//! WDK driver DDI exports extracted from `kernel/hal/fatal.rs`.

#![allow(non_snake_case)]

use crate::kcore::bugcheck;
use crate::lib::hwerror::FatalSection;
use nk_ntabi::whea::{
    NMI_SECTION_GUID, WHEA_ERROR_RECORD_HEADER, WHEA_ERROR_RECORD_SECTION_DESCRIPTOR,
    WHEA_ERROR_SOURCE_DESCRIPTOR, WHEA_NMI_ERROR_SECTION_FLAGS, WHEA_XPF_MCA_SECTION_STATUS,
    XPF_MCA_SECTION_GUID,
};

/// The routine drivers import. It does not return.
///
/// # Safety
/// `source` is an error source's descriptor and `record` a whole error
/// record: its header, the section descriptors the header counts, and
/// the sections they place.
pub(crate) unsafe extern "C" fn HalBugCheckSystem(
    source: *const WHEA_ERROR_SOURCE_DESCRIPTOR,
    record: *const WHEA_ERROR_RECORD_HEADER,
) -> ! {
    let kind_ptr = source
        .wrapping_byte_add(core::mem::offset_of!(WHEA_ERROR_SOURCE_DESCRIPTOR, Type))
        .cast::<u32>();
    // SAFETY: `source` points to a valid `WHEA_ERROR_SOURCE_DESCRIPTOR` per `HalBugCheckSystem`'s contract.
    let kind = unsafe { kind_ptr.read_unaligned() };
    let count_ptr = record
        .wrapping_byte_add(core::mem::offset_of!(
            WHEA_ERROR_RECORD_HEADER,
            SectionCount
        ))
        .cast::<u16>();
    // SAFETY: `record` points to a valid `WHEA_ERROR_RECORD_HEADER` per `HalBugCheckSystem`'s contract.
    let count = unsafe { count_ptr.read_unaligned() };
    let sections = (0..usize::from(count)).map(|n| {
        let descriptor = record
            .wrapping_byte_add(
                size_of::<WHEA_ERROR_RECORD_HEADER>()
                    + n * size_of::<WHEA_ERROR_RECORD_SECTION_DESCRIPTOR>(),
            )
            .cast::<WHEA_ERROR_RECORD_SECTION_DESCRIPTOR>();
        // SAFETY: descriptor `n < count` lies immediately after the record header per `HalBugCheckSystem`'s contract.
        let desc = unsafe { descriptor.read_unaligned() };
        let section = record
            .cast::<u8>()
            .wrapping_byte_add(desc.SectionOffset as usize);
        let section_type = desc.SectionType;
        if section_type == NMI_SECTION_GUID {
            let flags_ptr = section.wrapping_add(WHEA_NMI_ERROR_SECTION_FLAGS);
            // SAFETY: NMI section descriptor's offset places a valid NMI section containing its flags byte.
            let flags = unsafe { flags_ptr.read() };
            FatalSection::Nmi {
                hypervisor: flags & 1 != 0,
            }
        } else if section_type == XPF_MCA_SECTION_GUID {
            let status_ptr = section
                .wrapping_add(WHEA_XPF_MCA_SECTION_STATUS)
                .cast::<u64>();
            // SAFETY: XPF MCA section descriptor's offset places a valid MCA section containing its 64-bit status.
            let status = unsafe { status_ptr.read_unaligned() };
            FatalSection::MachineCheck { status }
        } else {
            FatalSection::Other
        }
    });
    let (code, parameters) = crate::lib::hwerror::fatal_stop(kind, record.addr(), sections);
    bugcheck::stop(code, parameters)
}
