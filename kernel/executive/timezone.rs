//! The time zone: what turns the system time (UTC) into local time and
//! back (`ExSystemTimeToLocalTime`, `ExLocalTimeToSystemTime`), which a
//! FAT file system uses for every time it stores.
//!
//! Reads `ActiveTimeBias` (falling back to `Bias`) in minutes from
//! `Machine\System\CurrentControlSet\Control\TimeZoneInformation` at boot,
//! converts it to 100 ns units (`bias * 60 * 10_000_000`), stores it for
//! kernel callers, and publishes it to `KUSER_SHARED_DATA.TimeZoneBias`.
//! Without that key, the bias stays zero (local time equals UTC).

#![allow(non_snake_case)]

use nk_kcore::BootOnce;

/// The key a configured time zone lives in.
const TIME_ZONE: &str = "Machine\\System\\CurrentControlSet\\Control\\TimeZoneInformation";
/// 100 ns ticks per minute (`60 * 10_000_000`).
const TICKS_PER_MINUTE: i64 = 600_000_000;

/// Active time-zone bias in 100 ns units (`LocalTime = SystemTime - BIAS`).
static BIAS_100NS: BootOnce<i64> = BootOnce::new();

fn read_bias_minutes(name: &str) -> Option<i32> {
    let (kind, data) = crate::registry::read(TIME_ZONE, name).ok()?;
    if kind != 4 || data.len() < 4 {
        return None;
    }
    Some(i32::from_le_bytes([data[0], data[1], data[2], data[3]]))
}

/// Load the configured time-zone bias from the registry and publish it to
/// `KUSER_SHARED_DATA.TimeZoneBias`.
pub(crate) fn init() {
    let minutes = read_bias_minutes("ActiveTimeBias")
        .or_else(|| read_bias_minutes("Bias"))
        .unwrap_or(0);
    let bias = i64::from(minutes).saturating_mul(TICKS_PER_MINUTE);
    BIAS_100NS.init(bias);
    crate::kcore::time::set_time_zone_bias(bias);
    if minutes != 0 {
        kprintln!("ex: time zone bias = {minutes} min");
    }
}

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
