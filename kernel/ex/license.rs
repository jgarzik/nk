//! Licence values: the product policy Windows keeps per edition, which
//! a driver reads by name to learn a limit or whether a feature is
//! licensed.
//!
//! NK holds no product policy. Every name is unknown, which is what
//! Windows answers for a value its policy lacks; the driver then takes
//! its own default. Each name asked for is printed, so that a boot log
//! shows which policies a binary would have read.

#![allow(non_snake_case)]
#![deny(unsafe_code)]

use crate::svc::capture::{CallerIn, CallerOut, CallerOutBuf};
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::status::{NTSTATUS, STATUS_INVALID_PARAMETER, STATUS_OBJECT_NAME_NOT_FOUND};

/// `ZwQueryLicenseValue` (undocumented; `NtQueryLicenseValue` of
/// `ntdll`): the type and data of the licence value `name`. There is
/// none of any name.
pub fn query_license_value(
    name: CallerIn<UNICODE_STRING>,
    _kind: CallerOut<u32>,
    _data: CallerOutBuf,
    _data_size: u32,
    _result_size: CallerOut<u32>,
) -> NTSTATUS {
    let name = match name.capture_unicode_string() {
        Ok(n) => n,
        Err(status) => return status,
    };
    if name.is_empty() {
        return STATUS_INVALID_PARAMETER;
    }
    kprintln!(
        "ex: licence value {} asked for: NK has no product policy",
        alloc::string::String::from_utf16_lossy(&name)
    );
    STATUS_OBJECT_NAME_NOT_FOUND
}

#[allow(unused_imports)]
pub use crate::svc::nt::NtQueryLicenseValue;
pub use crate::svc::zw::ZwQueryLicenseValue;

/// `ExQueryFastCacheDevLicense`: whether a developer-mode sideload license is
/// cached (`FALSE` on NK).
pub extern "C" fn ExQueryFastCacheDevLicense() -> u8 {
    0
}
