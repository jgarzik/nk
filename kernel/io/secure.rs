//! `IoCreateDeviceSecure`: a device made with the security an SDDL
//! string describes, which Microsoft's device-security library
//! (`wdmsec.lib`) asks the kernel for by name before falling back on a
//! copy of its own.

#![allow(non_snake_case)]

use core::ffi::c_void;
use nk_ntabi::io::*;
use nk_ntabi::status::*;
use nk_security::sddl::{self, SddlError};

/// The parts of a descriptor `ObSetSecurityObjectByPointer` is told to
/// set.
const OWNER_SECURITY_INFORMATION: u32 = 0x1;
const GROUP_SECURITY_INFORMATION: u32 = 0x2;
const DACL_SECURITY_INFORMATION: u32 = 0x4;

/// [`IoCreateDeviceSecure`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdmsec/nf-wdmsec-wdmlibiocreatedevicesecure):
/// `IoCreateDevice`, then the descriptor `sddl` describes set on the new
/// device: those of its parts the string gives, as the pinned kernel's
/// `IopDevObjApplyPostCreationSettings` sets them. No string is
/// `STATUS_INVALID_PARAMETER`; one that is not SDDL is
/// `STATUS_INVALID_PARAMETER` and makes no device; SDDL NK does not
/// understand (`nk_security::sddl`) stops the system naming it.
///
/// With a class GUID, Windows first reads the class's settings
/// (`Control\Class\{guid}\Properties`), which may override the type
/// (`DeviceType`), characteristics (`DeviceCharacteristics`), exclusivity
/// (`Exclusive`) and self-relative security descriptor (`Security`).
///
/// # Safety
/// As `IoCreateDevice`; `sddl` and `class` are null or valid.
pub(crate) unsafe extern "C" fn IoCreateDeviceSecure(
    driver: *mut DRIVER_OBJECT,
    extension_size: u32,
    name: *const UNICODE_STRING,
    mut device_type: u32,
    mut characteristics: u32,
    mut exclusive: u8,
    sddl_string: *const UNICODE_STRING,
    class: *const nk_ntabi::rtl::GUID,
    device_out: *mut *mut DEVICE_OBJECT,
) -> NTSTATUS {
    const REG_BINARY: u32 = 3;
    const REG_DWORD: u32 = 4;
    // SAFETY: per the contract.
    unsafe { device_out.write(core::ptr::null_mut()) };
    if sddl_string.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mut class_security: Option<alloc::vec::Vec<u8>> = None;
    if !class.is_null() {
        // SAFETY: per the contract.
        let guid = unsafe { class.read_unaligned() };
        let text = nk_rtl::string::guid_text(guid.Data1, guid.Data2, guid.Data3, &guid.Data4);
        let key = alloc::format!(
            "Machine\\System\\CurrentControlSet\\Control\\Class\\{}\\Properties",
            alloc::string::String::from_utf16_lossy(&text)
        );
        if crate::registry::exists(&key) {
            if let Ok((REG_DWORD, data)) = crate::registry::read(&key, "DeviceType")
                && data.len() >= 4
            {
                device_type = u32::from_le_bytes(data[..4].try_into().unwrap_or([0; 4]));
            }
            if let Ok((REG_DWORD, data)) = crate::registry::read(&key, "DeviceCharacteristics")
                && data.len() >= 4
            {
                let override_chars = u32::from_le_bytes(data[..4].try_into().unwrap_or([0; 4]));
                characteristics |= override_chars;
            }
            if let Ok((REG_DWORD, data)) = crate::registry::read(&key, "Exclusive")
                && data.len() >= 4
            {
                exclusive =
                    u8::from(u32::from_le_bytes(data[..4].try_into().unwrap_or([0; 4])) != 0);
            }
            if let Ok((REG_BINARY, data)) = crate::registry::read(&key, "Security")
                && nk_security::parse_relative(&data).is_some()
            {
                class_security = Some(data);
            }
        }
    }
    // SAFETY: per the contract.
    let wide = unsafe { crate::rtl::copy_unicode(sddl_string) };
    let Ok(text) = alloc::string::String::from_utf16(&wide) else {
        return STATUS_INVALID_PARAMETER;
    };
    let mut descriptor = if let Some(override_sd) = class_security {
        override_sd
    } else {
        match sddl::parse(&text) {
            Ok(descriptor) => descriptor,
            Err(SddlError::Invalid) => return STATUS_INVALID_PARAMETER,
            Err(SddlError::Unsupported(part)) => crate::debug::bugcheck(format_args!(
                "IoCreateDeviceSecure: NK does not understand `{part}` in the SDDL string {text}"
            )),
        }
    };
    // Map generic rights in the SDDL DACL against `FILE_GENERIC_MAPPING`, as
    // Windows' `IopDevObjApplyPostCreationSettings` does via
    // `SeSetSecurityDescriptorInfo`.
    if let Some(parts) = nk_security::parse_relative(&descriptor)
        && let Some(dacl) = parts.dacl()
    {
        let map = FILE_GENERIC_MAPPING;
        let mapping = nk_security::access::GenericMapping {
            read: map.GenericRead,
            write: map.GenericWrite,
            execute: map.GenericExecute,
            all: map.GenericAll,
        };
        if let Some(mapped_dacl) = nk_security::acl::applied(dacl, &mapping)
            && let Some(mapped_ref) = nk_security::AclRef::parse(&mapped_dacl)
        {
            let updated = parts.with_dacl(Some(mapped_ref));
            let mut rebuilt = alloc::vec![0u8; updated.relative_length()];
            if updated.write_relative(&mut rebuilt).is_ok() {
                descriptor = rebuilt;
            }
        }
    }
    // SAFETY: `name` is valid per the contract.
    let wide = unsafe { crate::rtl::copy_unicode(name) };
    // SAFETY: per the contract.
    let device = match unsafe {
        super::device::create_device(
            driver,
            extension_size,
            &wide,
            device_type,
            characteristics,
            exclusive != 0,
        )
    } {
        Ok(d) => d,
        Err(status) => return status,
    };
    let parts = nk_security::parse_relative(&descriptor);
    let information = parts.map_or(0, |p| {
        (if p.owner().is_some() {
            OWNER_SECURITY_INFORMATION
        } else {
            0
        }) | (if p.group().is_some() {
            GROUP_SECURITY_INFORMATION
        } else {
            0
        }) | (if p.dacl().is_some() {
            DACL_SECURITY_INFORMATION
        } else {
            0
        })
    });
    // SAFETY: the device just made, referenced by its creation; the
    // descriptor is self-relative and whole.
    let status = unsafe {
        crate::security::set_object_security_by_pointer(
            device.cast(),
            information,
            descriptor.as_ptr().cast::<c_void>(),
        )
    };
    if status < 0 {
        // SAFETY: the device made above, which nothing else knows of.
        let dev = unsafe { super::device::DevPtr::from_raw(device) };
        super::device::delete_device(&dev);
        return status;
    }
    // SAFETY: per the contract.
    unsafe { device_out.write(device) };
    STATUS_SUCCESS
}
