//! WDK driver DDI exports extracted from `kernel/executive/timezone.rs`.

#![allow(non_snake_case)]

use super::super::timezone::*;

/// [`ExSystemTimeToLocalTime`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exsystemtimetolocaltime):
/// convert UTC `system` time to local time (`system - bias`).
///
/// # Safety
/// `system` is readable and `local` writable.
pub(crate) unsafe extern "C" fn ExSystemTimeToLocalTime(system: *const i64, local: *mut i64) {
    let bias = BIAS_100NS.try_get().copied().unwrap_or(0);
    // SAFETY: caller guarantees `system` is readable.
    let utc = unsafe { system.read_unaligned() };
    // SAFETY: caller guarantees `local` is writable.
    unsafe { local.write_unaligned(utc.wrapping_sub(bias)) };
}

/// [`ExLocalTimeToSystemTime`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exlocaltimetosystemtime):
/// convert `local` time to UTC system time (`local + bias`).
///
/// # Safety
/// `local` is readable and `system` writable.
pub(crate) unsafe extern "C" fn ExLocalTimeToSystemTime(local: *const i64, system: *mut i64) {
    let bias = BIAS_100NS.try_get().copied().unwrap_or(0);
    // SAFETY: caller guarantees `local` is readable.
    let loc = unsafe { local.read_unaligned() };
    // SAFETY: caller guarantees `system` is writable.
    unsafe { system.write_unaligned(loc.wrapping_add(bias)) };
}
