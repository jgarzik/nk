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

use alloc::vec::Vec;
use nk_executive::license::ProductPolicy;
use nk_kcore::BootOnce;
use nk_ntabi::status::{NTSTATUS, STATUS_OBJECT_NAME_NOT_FOUND};

const REG_BINARY: u32 = 3;

/// The most data a caller may ask for, as in Windows.
pub(super) const MAX_DATA: u32 = 0x80_0000;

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

/// Look up a product-policy license value by its UTF-16 name.
pub(super) fn lookup_license_value(name: &[u16]) -> Result<(u32, &'static [u8]), NTSTATUS> {
    let blob = POLICY.try_get().map_or(&[][..], Vec::as_slice);
    let value = ProductPolicy::parse(blob)
        .ok()
        .and_then(|policy| policy.lookup(name));
    let Some(value) = value else {
        if crate::debug::trace_miss() {
            kprintln!(
                "ex: licence value {} is not in the product policy",
                alloc::string::String::from_utf16_lossy(name)
            );
        }
        return Err(STATUS_OBJECT_NAME_NOT_FOUND);
    };
    Ok((value.kind, value.data))
}

/// `ExQueryFastCacheDevLicense`: whether a developer-mode sideload license is
/// cached (`FALSE` on NK).
pub(crate) extern "C" fn ExQueryFastCacheDevLicense() -> u8 {
    0
}
