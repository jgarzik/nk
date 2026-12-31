//! WDK driver DDI exports extracted from `kernel/memory/flush.rs`.

#![allow(non_snake_case)]

use super::super::flush::*;
use super::super::pfn::{self};
use super::super::section::{self, Sop};
use crate::lib::memory::section::{self as rule};
use nk_ntabi::io::{MDL, SECTION_OBJECT_POINTERS};

/// [`MmCanFileBeTruncated`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-mmcanfilebetruncated).
///
/// # Safety
/// `sop` is a file's section object pointers; `new_size` null or
/// readable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn MmCanFileBeTruncated(
    sop: *mut SECTION_OBJECT_POINTERS,
    new_size: *const i64,
) -> u8 {
    // SAFETY: `sop` is null or a live `SECTION_OBJECT_POINTERS` per caller contract.
    let sop = unsafe { Sop::from_driver(sop) };
    // SAFETY: `new_size` is null or readable per caller contract.
    let size = unsafe { new_size.as_ref() }.map(|&s| s.cast_unsigned());
    let Some(sop) = sop else {
        return 1;
    };
    u8::from(can_file_be_truncated(sop, size))
}

/// [`MmFlushImageSection`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-mmflushimagesection):
/// for `MmFlushForDelete` (0), false while the data section has user
/// references, is being made, or has pages locked, or while the image
/// section has active views or section references; for `MmFlushForWrite` (1),
/// false while the image section has active views or section references.
/// An idle image control area is scheduled for reaping and returns true.
///
/// # Safety
/// `sop` is a file's section object pointers.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn MmFlushImageSection(
    sop: *mut SECTION_OBJECT_POINTERS,
    flush_type: u32,
) -> u8 {
    const MM_FLUSH_FOR_DELETE: u32 = 0;
    // SAFETY: per the contract.
    let Some(sop) = (unsafe { Sop::from_driver(sop) }) else {
        return 1;
    };
    let mut reap_needed = false;
    let allowed = {
        let mut g = pfn::lock();
        if flush_type == MM_FLUSH_FOR_DELETE
            && let Some(ca) = section::control_area(&g, sop)
            && (ca.user_refs.read(&g) != 0
                || ca.flags.read(&g) & rule::flag::BEING_CREATED != 0
                || ca.locked_pages.read(&g) > 1)
        {
            return 0;
        }
        let ica_ptr =
            section::image_control_area(&g, sop).map(|ica| core::ptr::from_ref(ica).cast_mut());
        if let Some(ica_ptr) = ica_ptr {
            // SAFETY: `ica_ptr` is live under `pfn::lock()`.
            let ica = unsafe { &*ica_ptr };
            if ica.mapped_views.read(&g) != 0 || ica.section_refs.read(&g) != 0 {
                false
            } else {
                section::check_image(&mut g, ica);
                reap_needed = true;
                true
            }
        } else {
            true
        }
    };
    if reap_needed {
        section::reap();
    }
    u8::from(allowed)
}

/// [`MmForceSectionClosed`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-mmforcesectionclosed):
/// attempt to close and discard idle data and image sections attached to `sop`.
///
/// # Safety
/// `sop` is a file's section object pointers.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn MmForceSectionClosed(
    sop: *mut SECTION_OBJECT_POINTERS,
    _delay_close: u8,
) -> u8 {
    // SAFETY: per the contract.
    let Some(sop) = (unsafe { Sop::from_driver(sop) }) else {
        return 1;
    };
    u8::from(force_section_closed(sop))
}

/// [`MmForceSectionClosedEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-mmforcesectionclosedex):
/// extended variant of [`MmForceSectionClosed`]. Reclaims both idle data and
/// image sections via [`MmForceSectionClosed`]; `_flags` is ignored because NK
/// checks both section pointers together.
///
/// # Safety
/// `sop` is a file's section object pointers.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn MmForceSectionClosedEx(
    sop: *mut SECTION_OBJECT_POINTERS,
    _flags: u32,
) -> u8 {
    // SAFETY: per caller contract.
    let Some(sop) = (unsafe { Sop::from_driver(sop) }) else {
        return 1;
    };
    u8::from(force_section_closed(sop))
}

/// [`MmDoesFileHaveUserWritableReferences`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-mmdoesfilehaveuserwritablereferences):
/// whether the data section has writable user views, as 1 or 0.
///
/// # Safety
/// `sop` is a file's section object pointers.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn MmDoesFileHaveUserWritableReferences(
    sop: *mut SECTION_OBJECT_POINTERS,
) -> u32 {
    // SAFETY: per the contract.
    let Some(sop) = (unsafe { Sop::from_driver(sop) }) else {
        return 0;
    };
    let g = pfn::lock();
    u32::from(section::control_area(&g, sop).is_some_and(|ca| ca.writable_user_refs.read(&g) != 0))
}

/// [`MmQuerySystemSize`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmquerysystemsize):
/// always returns `MmLargeSystem` on modern 64-bit Windows systems.
#[allow(non_snake_case)]
pub(crate) extern "C" fn MmQuerySystemSize() -> u32 {
    2
}

/// `MmMdlPageContentsState`: with `MdlPageContentsQuery` (2), whether
/// the MDL says its pages' contents are known (flag 0x4000); else set
/// (`MdlPageContentsValid`, 1) or clear (any other) that flag and return
/// the state given (observed via `ntfs.sys` / `fastfat.sys`; WDK
/// `MM_MDL_ROUTINE_FLAGS`).
///
/// # Safety
/// `mdl` is a live MDL.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn MmMdlPageContentsState(mdl: *mut MDL, state: u32) -> u32 {
    const CONTENTS: i16 = 0x4000;
    // SAFETY: `mdl` is a live caller-owned `MDL` per caller contract.
    let mdl_ref = unsafe { &mut *mdl };
    if state == 2 {
        return u32::from(mdl_ref.MdlFlags & CONTENTS != 0);
    }
    if state == 1 {
        mdl_ref.MdlFlags |= CONTENTS;
    } else {
        mdl_ref.MdlFlags &= !CONTENTS;
    }
    state
}
