//! Pure eligibility and clamping rules for cached fast-I/O and EOF-lock paths.

/// Maximum gap beyond `ValidDataLength` a fast write may start at before
/// falling back to the IRP path (8 KiB, matching Windows).
pub const ZERO_GAP: i64 = 0x2000;

/// Pre-lock validation outcome for a fast-I/O read request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadCheck {
    /// Zero-length read: succeeds immediately with 0 bytes transferred.
    Zero,
    /// Negative offset or `start + length` overflows `i64`.
    Invalid,
    /// Valid non-empty range; proceed under the FCB resource.
    Ok,
}

/// Validate a fast-I/O read's `(start, length)` before taking the FCB resource.
#[inline]
pub const fn check_read_request(start: i64, length: u32) -> ReadCheck {
    if length == 0 {
        return ReadCheck::Zero;
    }
    if start < 0 || start.checked_add(length as i64).is_none() {
        return ReadCheck::Invalid;
    }
    ReadCheck::Ok
}

/// Clamp a validated fast-I/O read `[start, start + length)` against `file_size`.
///
/// Returns `None` when `start >= file_size` (`STATUS_END_OF_FILE`), or
/// `Some(clamped_len)` (`1 <= clamped_len <= length`).
#[inline]
pub const fn clamp_read(start: i64, length: u32, file_size: i64) -> Option<u32> {
    if start >= file_size {
        return None;
    }
    let avail = file_size - start;
    let req = length as i64;
    let clamped = if req < avail { req } else { avail };
    Some(clamped as u32)
}

/// Decide whether a fast-I/O write at `requested` for `length` bytes needs the
/// FCB main resource exclusive (append `-1` or extending past `valid`).
///
/// Returns `None` when `requested + length` overflows `i64` (caller must fall
/// back to the IRP path).
#[inline]
pub const fn write_needs_exclusive(requested: i64, length: u32, valid: i64) -> Option<bool> {
    if requested == -1 {
        return Some(true);
    }
    match requested.checked_add(length as i64) {
        Some(end) => Some(end > valid),
        None => None,
    }
}

/// Decide whether contended I/O at `[starting_offset, starting_offset + length)`
/// requires acquiring the EOF lock against `valid_data_length`.
///
/// Matches `FsRtlGetIoAtEof`: non-negative I/O strictly within `valid_data_length`
/// does not need EOF serialization.
#[inline]
pub const fn eof_needs_lock(starting_offset: i64, length: u64, valid_data_length: i64) -> bool {
    if starting_offset < 0 {
        return true;
    }
    let len_i64 = if length > i64::MAX as u64 {
        i64::MAX
    } else {
        length as i64
    };
    let end_off = starting_offset.saturating_add(len_i64);
    end_off > valid_data_length
}

/// Check whether a fast-I/O write starting at `start` for `length` bytes is
/// eligible against the FCB header's `valid` (`ValidDataLength`), `allocation`
/// (`AllocationSize`), and whether the main resource is held `exclusive`.
///
/// Returns `Some(end)` when eligible, or `None` when the caller must fall back
/// to the IRP path. Uses checked/saturating arithmetic so sentinel header
/// values such as `ValidDataLength = i64::MAX` never overflow.
pub fn write_end(
    start: i64,
    length: u32,
    valid: i64,
    allocation: i64,
    exclusive: bool,
) -> Option<i64> {
    let end = start.checked_add(i64::from(length))?;
    if start < 0
        || start >= valid.saturating_add(ZERO_GAP)
        || end > allocation
        || (!exclusive && end > valid)
    {
        return None;
    }
    Some(end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_request_validation_and_clamping() {
        assert_eq!(check_read_request(0, 0), ReadCheck::Zero);
        assert_eq!(check_read_request(-1, 0), ReadCheck::Zero);
        assert_eq!(check_read_request(-1, 16), ReadCheck::Invalid);
        assert_eq!(check_read_request(i64::MAX, 1), ReadCheck::Invalid);
        assert_eq!(check_read_request(i64::MAX - 15, 16), ReadCheck::Invalid);
        assert_eq!(check_read_request(i64::MAX - 16, 16), ReadCheck::Ok);
        assert_eq!(check_read_request(0, 4096), ReadCheck::Ok);

        assert_eq!(clamp_read(100, 50, 100), None);
        assert_eq!(clamp_read(101, 50, 100), None);
        assert_eq!(clamp_read(90, 50, 100), Some(10));
        assert_eq!(clamp_read(50, 50, 100), Some(50));
        assert_eq!(clamp_read(0, 4096, 10_000), Some(4096));
    }

    #[test]
    fn write_exclusive_and_eof_lock_rules() {
        assert_eq!(write_needs_exclusive(-1, 16, 4096), Some(true));
        assert_eq!(write_needs_exclusive(0, 4096, 4096), Some(false));
        assert_eq!(write_needs_exclusive(0, 4097, 4096), Some(true));
        assert_eq!(write_needs_exclusive(i64::MAX, 1, i64::MAX), None);

        assert!(!eof_needs_lock(0, 4096, 4096));
        assert!(eof_needs_lock(0, 4097, 4096));
        assert!(eof_needs_lock(-1, 16, 4096));
        assert!(eof_needs_lock(100, u64::MAX, 4096));
        assert!(!eof_needs_lock(0, 0, 0));
    }

    #[test]
    fn valid_data_length_max_sentinel_does_not_overflow() {
        assert_eq!(write_end(0, 4096, i64::MAX, i64::MAX, true), Some(4096));
        assert_eq!(write_end(0, 4096, i64::MAX, i64::MAX, false), Some(4096));
        assert_eq!(
            write_end(i64::MAX - 0x100, 0x100, i64::MAX, i64::MAX, true),
            Some(i64::MAX)
        );
        assert_eq!(
            write_end(i64::MAX - 0x100, 0x101, i64::MAX, i64::MAX, true),
            None
        );
    }

    #[test]
    fn write_end_rejects_negative_and_out_of_bounds_ranges() {
        assert_eq!(write_end(-1, 16, 4096, 8192, true), None);
        assert_eq!(write_end(4096 + ZERO_GAP, 16, 4096, 65536, true), None);
        assert_eq!(
            write_end(4096 + ZERO_GAP - 1, 16, 4096, 65536, true),
            Some(4096 + ZERO_GAP - 1 + 16)
        );
        assert_eq!(write_end(4096, 16, 4096, 65536, false), None);
        assert_eq!(write_end(4096, 16, 4096, 4100, true), None);
        assert_eq!(write_end(0, 16, i64::MIN, 4096, true), None);
    }
}
