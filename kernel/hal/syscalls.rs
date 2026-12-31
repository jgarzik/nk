//! HAL / firmware environment system call adapters
//! (`NtQuerySystemEnvironmentValueEx`, `NtSetSystemEnvironmentValue`).

#![deny(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::EfiGuid as Guid;
use super::variables::{self, NAME_UNITS};
use crate::lib::hal::variables as rules;
use crate::syscall::capture::{Requestor, Unsupported, UserIn, UserOut, UserOutBuf};
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::status::{
    NtResult, NtSuccess, STATUS_INVALID_PARAMETER, STATUS_NOT_IMPLEMENTED, STATUS_NOT_SUPPORTED,
    STATUS_PRIVILEGE_NOT_HELD,
};

/// `NtQuerySystemEnvironmentValueEx`: query a UEFI runtime firmware variable
/// (`wininit.exe`, `lsass.exe`, `svchost.exe`). Requires
/// `SeSystemEnvironmentPrivilege` for user-mode callers.
pub(crate) fn query_system_environment_value_ex(
    rq: &Requestor<'_>,
    variable_name: UserIn<'_, UNICODE_STRING>,
    vendor_guid: UserIn<'_, Guid>,
    mut value: UserOutBuf<'_>,
    value_length: UserOut<'_, u32>,
    attributes: UserOut<'_, u32>,
) -> NtResult {
    if rq.is_user()
        && !crate::security::access::has_privilege_id(
            crate::lib::security::token::SE_SYSTEM_ENVIRONMENT_PRIVILEGE,
            rq,
        )
    {
        return Err(nk_ntabi::nt_err!(STATUS_PRIVILEGE_NOT_HELD));
    }
    if variable_name.is_null() || vendor_guid.is_null() || value_length.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    if !variables::has_firmware() {
        return Err(nk_ntabi::nt_err!(STATUS_NOT_IMPLEMENTED));
    }
    let name_units = variable_name.capture_unicode_string()?;
    if name_units.is_empty() || name_units.len() >= NAME_UNITS {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let mut name = [0u16; NAME_UNITS];
    if let Some(dst) = name.get_mut(..name_units.len()) {
        dst.copy_from_slice(&name_units);
    }
    let guid = vendor_guid.read()?;
    let req_len = value.len_checked()?;
    if req_len > 65536 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let mut kbuf = crate::rt::try_zeroed_bytes(req_len)?;
    let (efi_status, size, found_attrs) = if value.is_null() || req_len == 0 {
        variables::query_variable_into(&name, &guid, None)
    } else {
        variables::query_variable_into(&name, &guid, Some(&mut kbuf))
    };
    if efi_status == u64::MAX {
        return Err(nk_ntabi::nt_err!(STATUS_NOT_IMPLEMENTED));
    }
    let nt = rules::nt_status(efi_status);
    value_length.write(u32::try_from(size).unwrap_or(u32::MAX))?;
    if let Some(a) = found_attrs {
        attributes.write_opt(a)?;
    }
    if efi_status == 0 && size != 0 && !value.is_null() {
        let to_copy = size.min(req_len);
        if let Some(slice) = kbuf.get(..to_copy) {
            value.copy_from_slice(slice)?;
        }
    }
    NtSuccess::from_status(nt)
}

/// `NtSetSystemEnvironmentValue`: legacy ARC firmware environment write
/// (`services.exe`). Requires `SeSystemEnvironmentPrivilege`; returns
/// `STATUS_NOT_SUPPORTED` on UEFI platforms.
pub(crate) fn set_system_environment_value(
    rq: &Requestor<'_>,
    variable_name: Unsupported,
    variable_value: Unsupported,
) -> NtResult {
    variable_name.ignore("legacy ARC environment write is unsupported on UEFI");
    variable_value.ignore("legacy ARC environment write is unsupported on UEFI");
    if rq.is_user()
        && !crate::security::access::has_privilege_id(
            crate::lib::security::token::SE_SYSTEM_ENVIRONMENT_PRIVILEGE,
            rq,
        )
    {
        return Err(nk_ntabi::nt_err!(STATUS_PRIVILEGE_NOT_HELD));
    }
    Err(nk_ntabi::nt_err!(STATUS_NOT_SUPPORTED))
}
