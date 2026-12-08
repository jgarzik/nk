//! `HalBugCheckSystem`: stop the system over a fatal hardware error.
//! The platform-specific hardware error driver (`pshed.dll`) and its
//! plug-ins call it with the error's source and record. Undocumented;
//! what it looks for in the record and how it stops are the pinned
//! kernel's (`nk_hwerror::fatal_stop`).

#![allow(non_snake_case)]

use crate::kcore::bugcheck;
use nk_hwerror::FatalSection;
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
    let (code, parameters) = nk_hwerror::fatal_stop(kind, record.addr(), sections);
    bugcheck::stop(code, parameters)
}

#[cfg(feature = "selftest")]
/// Stop the system as a driver does for a machine check: a record of
/// two sections, the second a machine check's. For the test that the
/// stop is Windows'.
pub(crate) fn stop_test() -> ! {
    const HEADER: usize = size_of::<WHEA_ERROR_RECORD_HEADER>();
    const DESCRIPTOR: usize = size_of::<WHEA_ERROR_RECORD_SECTION_DESCRIPTOR>();
    /// The machine-check section's place in the record, after a section
    /// of eight bytes of another kind.
    const CHECK: usize = HEADER + 2 * DESCRIPTOR + 8;
    let mut record = [0u8; CHECK + WHEA_XPF_MCA_SECTION_STATUS + 8];
    let count_off = core::mem::offset_of!(WHEA_ERROR_RECORD_HEADER, SectionCount);
    record[count_off..count_off + 2].copy_from_slice(&2u16.to_le_bytes());
    let off_field = core::mem::offset_of!(WHEA_ERROR_RECORD_SECTION_DESCRIPTOR, SectionOffset);
    let type_field = core::mem::offset_of!(WHEA_ERROR_RECORD_SECTION_DESCRIPTOR, SectionType);
    const { assert!(CHECK <= u32::MAX as usize) };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "CHECK is a small compile-time test record offset (asserted <= u32::MAX)"
    )]
    const D0_OFF: u32 = (CHECK - 8) as u32;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "CHECK is a small compile-time test record offset (asserted <= u32::MAX)"
    )]
    const D1_OFF: u32 = CHECK as u32;
    let d0 = HEADER + off_field;
    record[d0..d0 + 4].copy_from_slice(&D0_OFF.to_le_bytes());
    let d1_off = HEADER + DESCRIPTOR + off_field;
    record[d1_off..d1_off + 4].copy_from_slice(&D1_OFF.to_le_bytes());
    let d1_type = HEADER + DESCRIPTOR + type_field;
    record[d1_type..d1_type + 4].copy_from_slice(&XPF_MCA_SECTION_GUID.Data1.to_le_bytes());
    record[d1_type + 4..d1_type + 6].copy_from_slice(&XPF_MCA_SECTION_GUID.Data2.to_le_bytes());
    record[d1_type + 6..d1_type + 8].copy_from_slice(&XPF_MCA_SECTION_GUID.Data3.to_le_bytes());
    record[d1_type + 8..d1_type + 16].copy_from_slice(&XPF_MCA_SECTION_GUID.Data4);
    let status_off = CHECK + WHEA_XPF_MCA_SECTION_STATUS;
    record[status_off..status_off + 8].copy_from_slice(&0xDEAD_BEEF_1234_5678u64.to_le_bytes());
    let source = WHEA_ERROR_SOURCE_DESCRIPTOR {
        Length: 0,
        Version: 0,
        Type: nk_ntabi::whea::WHEA_ERR_SRC_TYPE_PCIE,
        State: 0,
        MaxRawDataLength: 0,
        NumRecordsToPreallocate: 0,
        MaxSectionsPerRecord: 0,
        ErrorSourceId: 0,
        PlatformErrorSourceId: 0,
        Flags: 0,
        Info: nk_ntabi::whea::WHEA_ERROR_SOURCE_DESCRIPTOR_INFO { Bytes: [0u8; 932] },
    };
    // SAFETY: `source` is an initialized local descriptor and `record` holds a valid
    // two-section error record matching its header and section descriptors.
    unsafe { HalBugCheckSystem(&raw const source, record.as_ptr().cast()) }
}
