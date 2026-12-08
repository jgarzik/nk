//! Symbolic links to devices: `IoCreateSymbolicLink`, `IoDeleteSymbolicLink`.
//! A link is a symbolic-link object in the directory its name puts it
//! in (`ob`).

#![allow(non_snake_case)]

use crate::{object, rtl};
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::status::*;

/// `IoCreateSymbolicLink`: make `link_name` another name for the object
/// called `device_name`.
///
/// # Safety
/// Both arguments must point to valid counted strings.
pub(crate) unsafe extern "C" fn IoCreateSymbolicLink(
    link_name: *const UNICODE_STRING,
    device_name: *const UNICODE_STRING,
) -> NTSTATUS {
    // SAFETY: per the contract.
    let (link, target) = unsafe { (rtl::copy_unicode(link_name), rtl::copy_unicode(device_name)) };
    if !nk_rtl::is_valid_object_name(&target) {
        return STATUS_OBJECT_NAME_INVALID;
    }
    object::insert_link(&link, &target)
}

/// `IoDeleteSymbolicLink`.
///
/// # Safety
/// `link_name` must point to a valid counted string.
pub(crate) unsafe extern "C" fn IoDeleteSymbolicLink(link_name: *const UNICODE_STRING) -> NTSTATUS {
    // SAFETY: per the contract.
    object::remove_link(&unsafe { rtl::copy_unicode(link_name) })
}

/// [`IoCreateUnprotectedSymbolicLink`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iocreateunprotectedsymboliclink):
/// create a symbolic link from `link_name` to `device_name` without an
/// administrator-only DACL.
///
/// # Safety
/// Both arguments must point to valid counted strings.
pub(crate) unsafe extern "C" fn IoCreateUnprotectedSymbolicLink(
    link_name: *const UNICODE_STRING,
    device_name: *const UNICODE_STRING,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    unsafe { IoCreateSymbolicLink(link_name, device_name) }
}

/// `IoGetSymlinkSupportInformation`: return the 4-byte symbolic-link evaluation
/// policy bitmask (`rdbss.sys`, `L2L | L2R | R2R | R2L = 0x0F`).
///
/// # Safety
/// `buffer` is writable for `buffer_length` bytes.
pub(crate) unsafe extern "C" fn IoGetSymlinkSupportInformation(
    buffer: *mut core::ffi::c_void,
    buffer_length: u32,
) -> NTSTATUS {
    if buffer.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if buffer_length < 4 {
        return STATUS_BUFFER_TOO_SMALL;
    }
    // SAFETY: validated non-null and >= 4 bytes.
    unsafe { buffer.cast::<u32>().write_unaligned(0x0000_000F) };
    STATUS_SUCCESS
}
