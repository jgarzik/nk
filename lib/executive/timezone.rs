//! Local time and `RTL_[DYNAMIC_]TIME_ZONE_INFORMATION` encoding from the
//! registry's `TimeZoneInformation` key.

/// 100 ns ticks per minute.
const TICKS_PER_MINUTE: i64 = 600_000_000;

/// Byte length of `RTL_TIME_ZONE_INFORMATION` (`SystemTimeZoneInformation` = 44).
pub const RTL_TIME_ZONE_INFORMATION_SIZE: usize = 172;

/// Byte length of `RTL_DYNAMIC_TIME_ZONE_INFORMATION`
/// (`SystemDynamicTimeZoneInformation` = 102).
pub const RTL_DYNAMIC_TIME_ZONE_INFORMATION_SIZE: usize = 432;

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

/// Decode a Windows `REG_SZ` UTF-16LE byte slice into a fixed-length NUL-terminated
/// `[u16; N]` buffer (matching `StandardName[32]`, `DaylightName[32]`, and
/// `TimeZoneKeyName[128]` in `RTL_DYNAMIC_TIME_ZONE_INFORMATION`).
pub fn copy_utf16_reg_bytes<const N: usize>(data: &[u8]) -> [u16; N] {
    let mut out = [0u16; N];
    if N == 0 {
        return out;
    }
    let max_chars = N - 1;
    let pairs = (data.len() / 2).min(max_chars);
    for (i, slot) in out.iter_mut().take(pairs).enumerate() {
        let code = u16::from_le_bytes([data[2 * i], data[2 * i + 1]]);
        if code == 0 {
            break;
        }
        *slot = code;
    }
    out
}

/// Copy a 16-byte `REG_BINARY` `TIME_FIELDS` / `SYSTEMTIME` transition date
/// (`StandardStart` or `DaylightStart`), or zero if absent/truncated.
pub fn copy_start_bytes(data: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    if data.len() >= 16 {
        out.copy_from_slice(&data[..16]);
    }
    out
}

/// Parsed snapshot of `CurrentControlSet\Control\TimeZoneInformation`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeZoneInfo {
    /// Active bias in 100 ns units (`ActiveTimeBias`, or fallback `Bias`).
    pub active_bias_100ns: i64,
    /// Standard base bias in minutes (`Bias` value).
    pub bias_minutes: i32,
    /// Standard time display name (`StandardName`, NUL-terminated UTF-16).
    pub standard_name: [u16; 32],
    /// Raw 16-byte `StandardStart` transition `SYSTEMTIME`.
    pub standard_start: [u8; 16],
    /// Standard offset bias in minutes (`StandardBias`).
    pub standard_bias: i32,
    /// Daylight saving time display name (`DaylightName`, NUL-terminated UTF-16).
    pub daylight_name: [u16; 32],
    /// Raw 16-byte `DaylightStart` transition `SYSTEMTIME`.
    pub daylight_start: [u8; 16],
    /// Daylight offset bias in minutes (`DaylightBias`).
    pub daylight_bias: i32,
    /// Registry time zone key name (`TimeZoneKeyName`, NUL-terminated UTF-16).
    pub time_zone_key_name: [u16; 128],
    /// Whether automatic daylight saving adjustments are disabled.
    pub dynamic_daylight_time_disabled: bool,
}

impl TimeZoneInfo {
    /// Default UTC (all zeros) time zone.
    pub const fn utc() -> Self {
        Self {
            active_bias_100ns: 0,
            bias_minutes: 0,
            standard_name: [0; 32],
            standard_start: [0; 16],
            standard_bias: 0,
            daylight_name: [0; 32],
            daylight_start: [0; 16],
            daylight_bias: 0,
            time_zone_key_name: [0; 128],
            dynamic_daylight_time_disabled: false,
        }
    }

    /// Encode into Windows' 172-byte `RTL_TIME_ZONE_INFORMATION` ABI layout
    /// (`SystemTimeZoneInformation`, class 44).
    pub fn encode_static(&self, out: &mut [u8; RTL_TIME_ZONE_INFORMATION_SIZE]) {
        out.fill(0);
        out[0..4].copy_from_slice(&self.bias_minutes.to_le_bytes());
        write_utf16(&mut out[4..68], &self.standard_name);
        out[68..84].copy_from_slice(&self.standard_start);
        out[84..88].copy_from_slice(&self.standard_bias.to_le_bytes());
        write_utf16(&mut out[88..152], &self.daylight_name);
        out[152..168].copy_from_slice(&self.daylight_start);
        out[168..172].copy_from_slice(&self.daylight_bias.to_le_bytes());
    }

    /// Encode into Windows' 432-byte `RTL_DYNAMIC_TIME_ZONE_INFORMATION` ABI
    /// layout (`SystemDynamicTimeZoneInformation`, class 102).
    pub fn encode_dynamic(&self, out: &mut [u8; RTL_DYNAMIC_TIME_ZONE_INFORMATION_SIZE]) {
        out.fill(0);
        let mut prefix = [0u8; RTL_TIME_ZONE_INFORMATION_SIZE];
        self.encode_static(&mut prefix);
        out[..RTL_TIME_ZONE_INFORMATION_SIZE].copy_from_slice(&prefix);
        write_utf16(&mut out[172..428], &self.time_zone_key_name);
        out[428] = u8::from(self.dynamic_daylight_time_disabled);
    }
}

fn write_utf16(dst: &mut [u8], src: &[u16]) {
    for (i, &code) in src.iter().enumerate() {
        let at = i * 2;
        dst[at..at + 2].copy_from_slice(&code.to_le_bytes());
    }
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

    #[test]
    fn utf16_and_start_decoding_handles_truncation_and_nul() {
        let mut raw = [0u8; 10];
        for (i, &c) in [b'E', b'S', b'T', 0, b'X'].iter().enumerate() {
            raw[2 * i..2 * i + 2].copy_from_slice(&u16::from(c).to_le_bytes());
        }
        let dec = copy_utf16_reg_bytes::<6>(&raw);
        assert_eq!(
            &dec[..4],
            &[u16::from(b'E'), u16::from(b'S'), u16::from(b'T'), 0]
        );
        assert_eq!(dec[4], 0);
        // Truncates cleanly while preserving trailing NUL.
        let tiny = copy_utf16_reg_bytes::<3>(&raw);
        assert_eq!(tiny, [u16::from(b'E'), u16::from(b'S'), 0]);
        assert_eq!(copy_utf16_reg_bytes::<0>(&raw), []);

        assert_eq!(copy_start_bytes(&[1, 2, 3]), [0u8; 16]);
        let full = [0x11u8; 20];
        assert_eq!(copy_start_bytes(&full), [0x11u8; 16]);
    }

    #[test]
    fn static_and_dynamic_encoding_match_windows_abi_offsets() {
        let mut info = TimeZoneInfo::utc();
        info.active_bias_100ns = bias(Some(240), Some(300));
        info.bias_minutes = 300;
        info.standard_name = copy_utf16_reg_bytes(b"E\0S\0T\0\0\0");
        info.standard_start = [1, 0, 11, 0, 0, 0, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0];
        info.standard_bias = 0;
        info.daylight_name = copy_utf16_reg_bytes(b"E\0D\0T\0\0\0");
        info.daylight_start = [1, 0, 3, 0, 0, 0, 2, 0, 2, 0, 0, 0, 0, 0, 0, 0];
        info.daylight_bias = -60;
        info.time_zone_key_name = copy_utf16_reg_bytes(b"E\0a\0s\0t\0\0\0");
        info.dynamic_daylight_time_disabled = true;

        let mut stat = [0u8; RTL_TIME_ZONE_INFORMATION_SIZE];
        info.encode_static(&mut stat);
        assert_eq!(i32::from_le_bytes(stat[0..4].try_into().unwrap()), 300);
        assert_eq!(
            u16::from_le_bytes(stat[4..6].try_into().unwrap()),
            u16::from(b'E')
        );
        assert_eq!(stat[68..84], info.standard_start);
        assert_eq!(i32::from_le_bytes(stat[84..88].try_into().unwrap()), 0);
        assert_eq!(
            u16::from_le_bytes(stat[88..90].try_into().unwrap()),
            u16::from(b'E')
        );
        assert_eq!(stat[152..168], info.daylight_start);
        assert_eq!(i32::from_le_bytes(stat[168..172].try_into().unwrap()), -60);

        let mut dyn_buf = [0u8; RTL_DYNAMIC_TIME_ZONE_INFORMATION_SIZE];
        info.encode_dynamic(&mut dyn_buf);
        assert_eq!(&dyn_buf[..172], &stat[..]);
        assert_eq!(
            u16::from_le_bytes(dyn_buf[172..174].try_into().unwrap()),
            u16::from(b'E')
        );
        assert_eq!(dyn_buf[428], 1);
        assert_eq!(&dyn_buf[429..432], &[0, 0, 0]);
    }
}
