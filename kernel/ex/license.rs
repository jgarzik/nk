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

use crate::svc::capture::{Requestor, UserIn, UserOut, UserOutBuf};
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::status::{NTSTATUS, STATUS_INVALID_PARAMETER, STATUS_OBJECT_NAME_NOT_FOUND};

/// `ZwQueryLicenseValue` (undocumented; `NtQueryLicenseValue` of
/// `ntdll`): the type and data of the licence value `name`. There is
/// none of any name.
pub(crate) fn query_license_value(
    _rq: &Requestor<'_>,
    name: UserIn<'_, UNICODE_STRING>,
    _kind: UserOut<'_, u32>,
    _data: UserOutBuf<'_>,
    _data_size: u32,
    _result_size: UserOut<'_, u32>,
) -> Result<NTSTATUS, NTSTATUS> {
    let name = name.capture_unicode_string()?;
    if name.is_empty() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    kprintln!(
        "ex: licence value {} asked for: NK has no product policy",
        alloc::string::String::from_utf16_lossy(&name)
    );
    Err(STATUS_OBJECT_NAME_NOT_FOUND)
}

pub use crate::svc::zw::ZwQueryLicenseValue;

/// `ExQueryFastCacheDevLicense`: whether a developer-mode sideload license is
/// cached (`FALSE` on NK).
pub extern "C" fn ExQueryFastCacheDevLicense() -> u8 {
    0
}
