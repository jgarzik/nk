//! Licence values: the product policy Windows keeps per edition, which
//! a driver or a service reads by name to learn a limit or whether a
//! feature is licensed.
//!
//! As in Windows, the policy is the `ProductPolicy` value of the SYSTEM
//! hive's `Control\ProductOptions`, read once the registry is up
//! ([`init`]); [`nk_executive::license`] reads the blob. A boot whose
//! hive has no policy, or one that does not hold together, knows no
//! names, which is what Windows answers for a value its policy lacks.
//! With `trace=miss`, each name the policy does not hold is printed.

#![allow(non_snake_case)]
#![deny(unsafe_code)]

use crate::syscall::capture::{Requestor, UserIn, UserOut, UserOutBuf};
use alloc::vec::Vec;
use nk_executive::license::ProductPolicy;
use nk_kcore::BootOnce;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::status::{
    NtResult, NtSuccess, STATUS_BUFFER_TOO_SMALL, STATUS_INSUFFICIENT_RESOURCES,
    STATUS_INVALID_PARAMETER, STATUS_OBJECT_NAME_NOT_FOUND,
};

const REG_BINARY: u32 = 3;

/// The most data a caller may ask for, as in Windows.
const MAX_DATA: u32 = 0x80_0000;

/// The boot's product policy: a blob [`ProductPolicy::parse`] accepted,
/// or empty.
static POLICY: BootOnce<Vec<u8>> = BootOnce::new();

/// Read the product policy from the SYSTEM hive.
pub(crate) fn init() {
    let blob = match crate::registry::read(
        "Machine\\System\\CurrentControlSet\\Control\\ProductOptions",
        "ProductPolicy",
    ) {
        Ok((REG_BINARY, blob)) => match ProductPolicy::parse(&blob) {
            Ok(_) => blob,
            Err(why) => {
                kprintln!("ex: the product policy is not usable ({why:?}); no licence values");
                Vec::new()
            }
        },
        Ok((kind, _)) => {
            kprintln!("ex: ProductPolicy is of type {kind}, not REG_BINARY; no licence values");
            Vec::new()
        }
        Err(_) => Vec::new(),
    };
    POLICY.init(blob);
}

/// `ZwQueryLicenseValue` (undocumented; `NtQueryLicenseValue` of
/// `ntdll`): the type and data of the licence value `name`. The rules
/// are the pinned kernel's: `name` and `result_size` are required, a
/// data length needs a buffer and is at most 8 MiB; the size (and type)
/// of a value is returned even when its data does not fit.
pub(crate) fn query_license_value(
    _rq: &Requestor<'_>,
    name: UserIn<'_, UNICODE_STRING>,
    kind: UserOut<'_, u32>,
    mut data: UserOutBuf<'_>,
    data_size: u32,
    result_size: UserOut<'_, u32>,
) -> NtResult {
    if name.is_null() || result_size.is_null() || (data.is_null() && data_size != 0) {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    if data_size > MAX_DATA {
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
    }
    let name = name.capture_unicode_string()?;
    if name.is_empty() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let blob = POLICY.try_get().map_or(&[][..], Vec::as_slice);
    let value = ProductPolicy::parse(blob)
        .ok()
        .and_then(|policy| policy.lookup(&name));
    let Some(value) = value else {
        if crate::debug::trace_miss() {
            kprintln!(
                "ex: licence value {} is not in the product policy",
                alloc::string::String::from_utf16_lossy(&name)
            );
        }
        return Err(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_NOT_FOUND));
    };
    let len = u32::try_from(value.data.len()).unwrap_or(u32::MAX);
    kind.write_opt(value.kind)?;
    result_size.write(len)?;
    if len > data_size {
        return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
    }
    if !data.is_null() {
        data.copy_from_slice(value.data)?;
    }
    Ok(NtSuccess::SUCCESS)
}

/// `ExQueryFastCacheDevLicense`: whether a developer-mode sideload license is
/// cached (`FALSE` on NK).
pub(crate) extern "C" fn ExQueryFastCacheDevLicense() -> u8 {
    0
}
