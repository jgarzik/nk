//! WDK driver DDI exports extracted from `kernel/executive/license.rs`.

#![allow(non_snake_case)]
#![deny(unsafe_code)]

/// `ExQueryFastCacheDevLicense`: whether a developer-mode sideload license is
/// cached (`FALSE` on NK).
pub(crate) extern "C" fn ExQueryFastCacheDevLicense() -> u8 {
    0
}
