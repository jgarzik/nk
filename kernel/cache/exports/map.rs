//! WDK driver DDI exports extracted from `kernel/cache/map.rs`.

#![allow(non_snake_case)]

use super::super::map::*;
use core::ffi::c_void;
use nk_ntabi::cc::*;
use nk_ntabi::io::FILE_OBJECT;

/// [`CcInitializeCacheMapEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccinitializecachemapex):
/// initialize caching for `file`, returning `1` on success or `0` on failure
/// instead of raising an exception.
///
/// # Safety
/// As `CcInitializeCacheMap`.
pub(crate) unsafe extern "C" fn CcInitializeCacheMapEx(
    file: *mut FILE_OBJECT,
    sizes: *const CC_FILE_SIZES,
    pin_access: u8,
    callbacks: *const CACHE_MANAGER_CALLBACKS,
    context: *mut c_void,
    _flags: u32,
) -> u8 {
    if file.is_null() || sizes.is_null() {
        return 0;
    }
    // SAFETY: per caller contract.
    let sz = unsafe { sizes.read_unaligned() };
    // SAFETY: per caller contract.
    let r = unsafe { initialize(file, &sz, pin_access != 0, callbacks, context) };
    u8::from(r.is_ok())
}

/// # Safety
/// `file` is a live file object; `truncate` null or readable; `event`
/// null or an initialised `CACHE_UNINITIALIZE_EVENT` that stays valid
/// until signalled. At `PASSIVE_LEVEL`.
pub(crate) unsafe extern "C" fn CcUninitializeCacheMap(
    file: *mut FILE_OBJECT,
    truncate: *const i64,
    event: *mut CACHE_UNINITIALIZE_EVENT,
) -> u8 {
    // SAFETY: per the contract.
    let truncate = (!truncate.is_null()).then(|| unsafe { truncate.read_unaligned() });
    // SAFETY: per the contract.
    u8::from(unsafe { uninitialize_cache_map(file, truncate, event) })
}
