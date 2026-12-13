//! WDK driver DDI exports for kernel image/driver paging (`Mm*Pagable*`, `Mm*Driver*`).

#![allow(non_snake_case)]

use super::module_containing;
use core::ffi::c_void;

/// `MmPageEntireDriver`: make a driver's whole image pageable and return
/// its base address, or null if the address is in no driver.
///
/// NK never pages kernel memory out, so only the lookup has an effect.
/// That is within the contract: pageable memory may always stay resident.
///
/// # Safety
/// Callable with any pointer value; it is only compared.
pub(crate) unsafe extern "C" fn MmPageEntireDriver(
    address_within_section: *mut c_void,
) -> *mut c_void {
    module_containing(address_within_section as u64)
        .map_or(core::ptr::null_mut(), |module| module.base as *mut c_void)
}

/// [`MmResetDriverPaging`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmresetdriverpaging):
/// undo `MmPageEntireDriver` for the image the address is in.
///
/// # Safety
/// Callable with any pointer value; it is not used.
pub(crate) unsafe extern "C" fn MmResetDriverPaging(_address_within_section: *mut c_void) {}

/// [`MmLockPagableDataSection`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmlockpagabledatasection):
/// lock the image section holding `address_within_section` into memory and
/// return an opaque handle to it.
///
/// # Safety
/// Callable with any pointer value; it is only compared against loaded
/// image ranges.
pub(crate) unsafe extern "C" fn MmLockPagableDataSection(
    address_within_section: *mut c_void,
) -> *mut c_void {
    module_containing(address_within_section as u64)
        .map_or(core::ptr::null_mut(), |module| module.base as *mut c_void)
}

/// [`MmLockPagableSectionByHandle`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmlockpagablesectionbyhandle):
/// increment the lock count on a section previously locked with
/// [`MmLockPagableDataSection`].
///
/// # Safety
/// `image_section_handle` came from `MmLockPagableDataSection`.
pub(crate) unsafe extern "C" fn MmLockPagableSectionByHandle(_image_section_handle: *mut c_void) {}

/// [`MmUnlockPagableImageSection`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddm/nf-wdm-mmunlockpagableimagesection):
/// release a lock obtained from [`MmLockPagableDataSection`] or
/// [`MmLockPagableSectionByHandle`].
///
/// # Safety
/// `image_section_handle` came from `MmLockPagableDataSection`.
pub(crate) unsafe extern "C" fn MmUnlockPagableImageSection(_image_section_handle: *mut c_void) {}
