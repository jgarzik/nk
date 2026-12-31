//! The time zone: what turns the system time (UTC) into local time and
//! back (`ExSystemTimeToLocalTime`, `ExLocalTimeToSystemTime`), which a
//! FAT file system uses for every time it stores.
//!
//! Reads `ActiveTimeBias` (falling back to `Bias`) in minutes from
//! `Machine\System\CurrentControlSet\Control\TimeZoneInformation` at boot,
//! converts it to 100 ns units (`bias * 60 * 10_000_000`), stores it for
//! kernel callers, and publishes it to `KUSER_SHARED_DATA.TimeZoneBias`.
//! Without that key, the bias stays zero (local time equals UTC).

#![deny(unsafe_code)]
#![allow(non_snake_case)]

use crate::lib::executive::timezone;
use crate::lib::kcore::BootOnce;

/// The key a configured time zone lives in.
const TIME_ZONE: &str = "Machine\\System\\CurrentControlSet\\Control\\TimeZoneInformation";
/// Active time-zone bias in 100 ns units (`LocalTime = SystemTime - BIAS`).
static BIAS_100NS: BootOnce<i64> = BootOnce::new();

/// The local time at the system time `utc`.
pub(crate) fn local_time(utc: i64) -> i64 {
    timezone::local_time(utc, bias())
}

/// The system time at the local time `local`.
pub(super) fn system_time(local: i64) -> i64 {
    timezone::system_time(local, bias())
}

/// How far local time is behind the system time, in 100 ns.
pub(super) fn bias() -> i64 {
    BIAS_100NS.try_get().copied().unwrap_or(0)
}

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
    let bias = timezone::bias(
        read_bias_minutes("ActiveTimeBias"),
        read_bias_minutes("Bias"),
    );
    BIAS_100NS.init(bias);
    crate::kcore::time::set_time_zone_bias(bias);
    if bias != 0 {
        kprintln!("ex: time zone bias = {bias} (100 ns)");
    }
}
