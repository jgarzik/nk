//! WDK driver DDI exports extracted from `kernel/rtl/feature.rs`.

#![allow(non_snake_case)]

use super::super::feature::*;
use crate::memory::pool;
use core::ffi::c_void;
use nk_ntabi::status::{
    NTSTATUS, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER, STATUS_NOT_FOUND,
    STATUS_SUCCESS,
};

/// `RtlQueryFeatureConfigurationChangeStamp` (`wdm.h`): the number of
/// times the store has changed. Never.
pub(crate) extern "C" fn RtlQueryFeatureConfigurationChangeStamp() -> u64 {
    0
}

/// `RtlQueryFeatureConfiguration` (`wdm.h`): the configuration of one
/// feature. The store has none: `STATUS_NOT_FOUND`, with the change
/// stamp given if asked for.
///
/// # Safety
/// `change_stamp` is null or points to eight writable bytes.
pub(crate) unsafe extern "C" fn RtlQueryFeatureConfiguration(
    _feature: u32,
    _kind: u32,
    change_stamp: *mut u64,
    _configuration: *mut c_void,
) -> NTSTATUS {
    if !change_stamp.is_null() {
        // SAFETY: the caller's.
        unsafe { change_stamp.write_unaligned(0) };
    }
    STATUS_NOT_FOUND
}

/// `RtlRegisterFeatureConfigurationChangeNotification` (`wdm.h`): have
/// `callback` called when the store changes. It is registered, and the
/// store never changes.
///
/// # Safety
/// `registration` points to a writable pointer; `change_stamp` is null
/// or points to eight writable bytes.
pub(crate) unsafe extern "C" fn RtlRegisterFeatureConfigurationChangeNotification(
    callback: *const c_void,
    _context: *mut c_void,
    change_stamp: *mut u64,
    registration: *mut *mut c_void,
) -> NTSTATUS {
    if callback.is_null() || registration.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Ok(handle_block) = pool::PoolBlock::try_alloc(size_of::<usize>(), TAG) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let handle = handle_block.into_raw();
    if !change_stamp.is_null() {
        // SAFETY: caller guarantees non-null `change_stamp` points to 8 writable bytes.
        unsafe { change_stamp.write_unaligned(0) };
    }
    // SAFETY: caller guarantees `registration` points to a writable pointer.
    unsafe { registration.write_unaligned(handle.cast()) };
    STATUS_SUCCESS
}

/// `RtlUnregisterFeatureConfigurationChangeNotification` (`wdm.h`).
///
/// # Safety
/// `registration` is what a registration gave, not yet unregistered.
pub(crate) unsafe extern "C" fn RtlUnregisterFeatureConfigurationChangeNotification(
    registration: *mut c_void,
) -> NTSTATUS {
    if registration.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract, `registration` came from
    // `RtlRegisterFeatureConfigurationChangeNotification` and is uniquely owned.
    drop(unsafe { pool::PoolBlock::adopt(registration.cast()) });
    STATUS_SUCCESS
}

/// `RtlNotifyFeatureUsage` (`wdm.h`): count a use of a feature, for
/// Windows' telemetry. NK keeps no such counts; the report is taken.
pub(crate) extern "C" fn RtlNotifyFeatureUsage(_report: *const c_void) -> NTSTATUS {
    STATUS_SUCCESS
}
