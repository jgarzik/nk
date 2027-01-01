//! The time zone: what turns the system time (UTC) into local time and
//! back (`ExSystemTimeToLocalTime`, `ExLocalTimeToSystemTime`) and populates
//! `KUSER_SHARED_DATA.TimeZoneBias`, `SystemTimeOfDayInformation`,
//! `SystemTimeZoneInformation` (class 44), and
//! `SystemDynamicTimeZoneInformation` (class 102).
//!
//! Reads `Machine\System\CurrentControlSet\Control\TimeZoneInformation` at
//! boot (`ActiveTimeBias`, `Bias`, `StandardName`, `StandardStart`,
//! `StandardBias`, `DaylightName`, `DaylightStart`, `DaylightBias`,
//! `TimeZoneKeyName`, `DynamicDaylightTimeDisabled`). Without that key, the
//! configuration stays UTC (zero bias).

#![deny(unsafe_code)]
#![allow(non_snake_case)]

use crate::kcore::{Rank, SpinLock};
use crate::lib::executive::timezone::{
    self, RTL_DYNAMIC_TIME_ZONE_INFORMATION_SIZE, RTL_TIME_ZONE_INFORMATION_SIZE, TimeZoneInfo,
};
use core::sync::atomic::{AtomicI64, Ordering};

/// The key a configured time zone lives in.
const TIME_ZONE: &str = "Machine\\System\\CurrentControlSet\\Control\\TimeZoneInformation";

/// Current parsed time-zone snapshot, published at boot and reloadable.
static STATE: SpinLock<TimeZoneInfo> = SpinLock::new(Rank::TableLeaf, TimeZoneInfo::utc());
// ATOMIC(protocol(Lock-Free Publication and Claims)): active time-zone bias in 100 ns mirrored under STATE for lock-free ExSystemTimeToLocalTime/ExLocalTimeToSystemTime at any IRQL
static ACTIVE_BIAS_100NS: AtomicI64 = AtomicI64::new(0);

/// The local time at the system time `utc`.
pub(crate) fn local_time(utc: i64) -> i64 {
    timezone::local_time(utc, bias())
}

/// The system time at the local time `local`.
pub(super) fn system_time(local: i64) -> i64 {
    timezone::system_time(local, bias())
}

/// How far local time is behind the system time, in 100 ns (lock-free,
/// callable at any IRQL).
pub(super) fn bias() -> i64 {
    ACTIVE_BIAS_100NS.load(Ordering::Acquire)
}

/// Encode the active `RTL_TIME_ZONE_INFORMATION` (172 bytes) for
/// `NtQuerySystemInformation(SystemTimeZoneInformation)`.
pub(super) fn encode_static(out: &mut [u8; RTL_TIME_ZONE_INFORMATION_SIZE]) {
    let snap = *STATE.lock();
    snap.encode_static(out);
}

/// Encode the active `RTL_DYNAMIC_TIME_ZONE_INFORMATION` (432 bytes) for
/// `NtQuerySystemInformation(SystemDynamicTimeZoneInformation)`.
pub(super) fn encode_dynamic(out: &mut [u8; RTL_DYNAMIC_TIME_ZONE_INFORMATION_SIZE]) {
    let snap = *STATE.lock();
    snap.encode_dynamic(out);
}

fn read_dword(name: &str) -> Option<i32> {
    let (kind, data) = crate::registry::read(TIME_ZONE, name).ok()?;
    if kind != 4 || data.len() < 4 {
        return None;
    }
    Some(i32::from_le_bytes([data[0], data[1], data[2], data[3]]))
}

fn read_utf16<const N: usize>(name: &str) -> [u16; N] {
    let Ok((kind, data)) = crate::registry::read(TIME_ZONE, name) else {
        return [0u16; N];
    };
    if kind != 1 && kind != 2 {
        return [0u16; N];
    }
    timezone::copy_utf16_reg_bytes(&data)
}

fn read_start(name: &str) -> [u8; 16] {
    let Ok((kind, data)) = crate::registry::read(TIME_ZONE, name) else {
        return [0u8; 16];
    };
    if kind != 3 {
        return [0u8; 16];
    }
    timezone::copy_start_bytes(&data)
}

/// Read `TimeZoneInformation` from the registry, update the kernel's cached
/// snapshot, and publish `KUSER_SHARED_DATA.TimeZoneBias`.
pub(crate) fn reload() -> i64 {
    let active_min = read_dword("ActiveTimeBias");
    let bias_min = read_dword("Bias");
    let active_bias_100ns = timezone::bias(active_min, bias_min);
    let info = TimeZoneInfo {
        active_bias_100ns,
        bias_minutes: bias_min.unwrap_or(0),
        standard_name: read_utf16::<32>("StandardName"),
        standard_start: read_start("StandardStart"),
        standard_bias: read_dword("StandardBias").unwrap_or(0),
        daylight_name: read_utf16::<32>("DaylightName"),
        daylight_start: read_start("DaylightStart"),
        daylight_bias: read_dword("DaylightBias").unwrap_or(0),
        time_zone_key_name: read_utf16::<128>("TimeZoneKeyName"),
        dynamic_daylight_time_disabled: read_dword("DynamicDaylightTimeDisabled").unwrap_or(0) != 0,
    };
    let mut state = STATE.lock();
    *state = info;
    ACTIVE_BIAS_100NS.store(active_bias_100ns, Ordering::Release);
    // Publish `KUSER_SHARED_DATA.TimeZoneBias` while holding `STATE` so
    // concurrent `reload()` calls cannot reorder shared-page publication.
    crate::kcore::time::set_time_zone_bias(active_bias_100ns);
    drop(state);
    active_bias_100ns
}

/// Load the configured time zone from the registry and publish it to
/// `KUSER_SHARED_DATA.TimeZoneBias`.
pub(crate) fn init() {
    let bias = reload();
    if bias != 0 {
        kprintln!("ex: time zone bias = {bias} (100 ns)");
    }
}
