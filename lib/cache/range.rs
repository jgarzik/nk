//! Strong newtypes for cache-manager file byte offsets and half-open ranges.
//!
//! Prevent mixing byte offsets with byte lengths, page indexes, or view
//! indexes across `nk-cache` and `kernel/cache`.

use crate::{PAGE_SIZE, VIEW_BYTES};
use core::fmt;

/// Byte offset within a cached file stream (`>= 0`).
#[repr(transparent)]
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FileOffset(u64);

impl FileOffset {
    pub const ZERO: Self = Self(0);
    pub const MAX: Self = Self(u64::MAX);

    #[inline]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }

    #[inline]
    pub const fn as_i64(self) -> i64 {
        self.0 as i64
    }

    #[inline]
    pub const fn checked_add(self, len: u64) -> Option<Self> {
        match self.0.checked_add(len) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    #[inline]
    pub const fn checked_sub(self, len: u64) -> Option<Self> {
        match self.0.checked_sub(len) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    #[inline]
    pub const fn saturating_add(self, len: u64) -> Self {
        Self(self.0.saturating_add(len))
    }

    #[inline]
    pub const fn saturating_sub(self, len: u64) -> Self {
        Self(self.0.saturating_sub(len))
    }

    #[inline]
    pub const fn checked_distance_from(self, start: Self) -> Option<u64> {
        self.0.checked_sub(start.0)
    }

    #[inline]
    pub const fn align_down(self, align: u64) -> Self {
        debug_assert!(align.is_power_of_two());
        Self(self.0 & !(align - 1))
    }

    #[inline]
    pub const fn checked_align_up(self, align: u64) -> Option<Self> {
        match self.0.checked_next_multiple_of(align) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    #[inline]
    pub const fn page_floor(self) -> Self {
        Self(self.0 & !(PAGE_SIZE - 1))
    }

    #[inline]
    pub const fn page_index(self) -> u64 {
        self.0 / PAGE_SIZE
    }

    #[inline]
    pub const fn view_index(self) -> u64 {
        self.0 / VIEW_BYTES
    }

    #[inline]
    pub const fn in_view_offset(self) -> usize {
        (self.0 % VIEW_BYTES) as usize
    }

    #[inline]
    pub const fn view_floor(self) -> Self {
        Self(self.0 & !(VIEW_BYTES - 1))
    }
}

impl fmt::Debug for FileOffset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FileOffset({:#x})", self.0)
    }
}

impl fmt::LowerHex for FileOffset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::LowerHex::fmt(&self.0, f)
    }
}

/// Half-open byte range `[start, end)` within a file stream (`start <= end`).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileRange {
    start: FileOffset,
    end: FileOffset,
}

impl FileRange {
    /// Construct `[start, end)` if `start <= end`.
    #[inline]
    pub const fn new(start: FileOffset, end: FileOffset) -> Option<Self> {
        if start.0 <= end.0 {
            Some(Self { start, end })
        } else {
            None
        }
    }

    /// Construct `[start, start + len)` with overflow checking.
    #[inline]
    pub const fn from_len(start: FileOffset, len: u64) -> Option<Self> {
        match start.checked_add(len) {
            Some(end) => Some(Self { start, end }),
            None => None,
        }
    }

    #[inline]
    pub const fn start(self) -> FileOffset {
        self.start
    }

    #[inline]
    pub const fn end(self) -> FileOffset {
        self.end
    }

    #[inline]
    pub const fn len(self) -> u64 {
        self.end.0 - self.start.0
    }

    #[inline]
    pub const fn is_empty(self) -> bool {
        self.start.0 == self.end.0
    }

    /// True if `self` wholly covers `other` (`self.start <= other.start && other.end <= self.end`).
    #[inline]
    pub const fn covers(self, other: Self) -> bool {
        self.start.0 <= other.start.0 && other.end.0 <= self.end.0
    }

    /// True if `self` and `other` share at least one byte.
    #[inline]
    pub const fn overlaps(self, other: Self) -> bool {
        self.start.0 < other.end.0 && other.start.0 < self.end.0
    }

    /// Number of 4 KiB pages touched by this range (`0` if empty).
    #[inline]
    pub const fn touched_pages(self) -> u64 {
        if self.is_empty() {
            return 0;
        }
        self.end.0.div_ceil(PAGE_SIZE) - self.start.0 / PAGE_SIZE
    }
}

impl fmt::Debug for FileRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{:#x}..{:#x})", self.start.0, self.end.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_offset_and_range_checked_ops() {
        let a = FileOffset::new(0x1234);
        assert_eq!(a.page_floor(), FileOffset::new(0x1000));
        assert_eq!(a.page_index(), 1);
        assert_eq!(a.view_index(), 0);
        assert_eq!(a.in_view_offset(), 0x1234);
        assert_eq!(FileOffset::MAX.checked_add(1), None);
        assert_eq!(FileOffset::ZERO.checked_sub(1), None);

        let r1 = FileRange::from_len(FileOffset::new(0x1000), 0x2000).unwrap();
        let r2 = FileRange::from_len(FileOffset::new(0x1800), 0x400).unwrap();
        let r3 = FileRange::from_len(FileOffset::new(0x3000), 0x100).unwrap();
        assert!(r1.covers(r2));
        assert!(!r2.covers(r1));
        assert!(r1.overlaps(r2));
        assert!(!r1.overlaps(r3));
        assert_eq!(r1.touched_pages(), 2);
        assert_eq!(r2.touched_pages(), 1);
        assert_eq!(
            FileRange::from_len(FileOffset::new(0x1000), 0)
                .unwrap()
                .touched_pages(),
            0
        );
        assert_eq!(FileRange::new(FileOffset::new(5), FileOffset::new(4)), None);
    }
}
