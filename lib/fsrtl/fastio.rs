//! Pure eligibility rules for cached fast-I/O paths.

/// Maximum gap beyond `ValidDataLength` a fast write may start at before
/// falling back to the IRP path (8 KiB, matching Windows).
pub const ZERO_GAP: i64 = 0x2000;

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
