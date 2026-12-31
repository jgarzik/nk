//! Local time from the time zone the registry configures.

/// 100 ns ticks per minute.
const TICKS_PER_MINUTE: i64 = 600_000_000;

/// How far local time is behind the system time, in 100 ns, given the
/// minutes of the `TimeZoneInformation` key: `ActiveTimeBias`, which has
/// daylight saving time in it, or else `Bias`.
pub fn bias(active: Option<i32>, standard: Option<i32>) -> i64 {
    i64::from(active.or(standard).unwrap_or(0)) * TICKS_PER_MINUTE
}

/// The local time at the system time `utc`.
pub fn local_time(utc: i64, bias: i64) -> i64 {
    utc.wrapping_sub(bias)
}

/// The system time at the local time `local`.
pub fn system_time(local: i64, bias: i64) -> i64 {
    local.wrapping_add(bias)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: i64 = 36_000_000_000;

    #[test]
    fn local_time_is_behind_utc_by_the_bias() {
        // New York in summer: 240 minutes, 300 without daylight saving time.
        let summer = bias(Some(240), Some(300));
        assert_eq!(summer, 4 * HOUR);
        assert_eq!(local_time(100 * HOUR, summer), 96 * HOUR);
        assert_eq!(system_time(96 * HOUR, summer), 100 * HOUR);
        // India is ahead of UTC.
        let india = bias(None, Some(-330));
        assert_eq!(local_time(100 * HOUR, india), 105 * HOUR + HOUR / 2);
        assert_eq!(bias(None, None), 0);
    }
}
