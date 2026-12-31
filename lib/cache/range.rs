//! Strong newtypes for cache-manager file byte offsets and half-open ranges.
//!
//! Prevent mixing byte offsets with byte lengths, page indexes, or view
//! indexes across `nk-cache` and `kernel/cache`.

use crate::lib::cache::{PAGE_SIZE, VIEW_BYTES};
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

    /// Iterate over this range split at 4 KiB page boundaries.
    #[inline]
    pub const fn page_chunks(self) -> PageChunks {
        PageChunks {
            at: self.start.0,
            end: self.end.0,
        }
    }

    /// Iterate over this range split at 256 KiB (`VIEW_BYTES`) view boundaries.
    #[inline]
    pub const fn view_slices(self) -> ViewSlices {
        ViewSlices {
            at: self.start.0,
            end: self.end.0,
        }
    }
}

/// One page-bounded slice yielded by [`FileRange::page_chunks`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageChunk {
    /// Byte range within the file covered by this chunk (`start < end`).
    pub range: FileRange,
    /// Page-aligned floor of `range.start()`.
    pub page_start: FileOffset,
    /// True iff `range` covers the entire 4 KiB page `[page_start, page_start + PAGE_SIZE)`.
    pub whole_page: bool,
}

/// Iterator over page-bounded slices of a [`FileRange`].
#[derive(Clone, Copy, Debug)]
pub struct PageChunks {
    at: u64,
    end: u64,
}

impl Iterator for PageChunks {
    type Item = PageChunk;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.at >= self.end {
            return None;
        }
        let page_start = self.at & !(PAGE_SIZE - 1);
        let page_end = page_start.saturating_add(PAGE_SIZE);
        let stop = page_end.min(self.end);
        let start = self.at;
        self.at = stop;
        Some(PageChunk {
            range: FileRange {
                start: FileOffset(start),
                end: FileOffset(stop),
            },
            page_start: FileOffset(page_start),
            whole_page: start == page_start && stop == page_end,
        })
    }
}

/// Iterator over 256 KiB view-bounded slices of a [`FileRange`].
#[derive(Clone, Copy, Debug)]
pub struct ViewSlices {
    at: u64,
    end: u64,
}

impl Iterator for ViewSlices {
    type Item = FileRange;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.at >= self.end {
            return None;
        }
        let view_rem = VIEW_BYTES - (self.at % VIEW_BYTES);
        let part = view_rem.min(self.end - self.at);
        let start = self.at;
        let stop = start + part;
        self.at = stop;
        Some(FileRange {
            start: FileOffset(start),
            end: FileOffset(stop),
        })
    }
}

/// Compute the byte extent a newly created BCB should cover for a single-view
/// pin request `req`.
///
/// When `whole_pages` is true (read-write pins on pinned metadata streams with
/// modified-write disabled), rounds `req` out to whole 4 KiB pages clamped to
/// the 256 KiB view containing `req.start()`.
#[inline]
pub const fn bcb_extent(req: FileRange, whole_pages: bool) -> FileRange {
    if !whole_pages {
        return req;
    }
    let view_start = req.start.view_floor().0;
    let view_end = view_start.saturating_add(VIEW_BYTES);
    let floored = req.start.page_floor().0;
    let start = if floored > view_start {
        floored
    } else {
        view_start
    };
    let ceiled = match req.end.checked_align_up(PAGE_SIZE) {
        Some(v) => v.0,
        None => view_end,
    };
    let end = if ceiled < view_end { ceiled } else { view_end };
    FileRange {
        start: FileOffset(start),
        end: FileOffset(end),
    }
}

/// Decoded range parameters for `CcPurgeCacheSection`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PurgeRange {
    /// Half-open byte range to wait on and discard (`end == FileOffset::MAX` for truncate-to-end).
    pub bytes: FileRange,
    /// First 256 KiB view index touched by `bytes`.
    pub first_view: usize,
    /// First 4 KiB page index touched by `bytes`.
    pub first_page: u64,
    /// Exclusive end 4 KiB page index for bounded purges, or `None` for truncate-to-end.
    pub end_page: Option<u64>,
}

/// Decode `CcPurgeCacheSection`'s optional `(offset, length)` into byte, view,
/// and page bounds.
#[inline]
pub const fn purge_range(range: Option<(u64, u32)>) -> PurgeRange {
    let offset = match range {
        Some((o, _)) => o,
        None => 0,
    };
    let (end, end_page) = match range {
        Some((o, len)) if len != 0 => {
            let e = o.saturating_add(len as u64);
            (e, Some(e.div_ceil(PAGE_SIZE)))
        }
        _ => (u64::MAX, None),
    };
    PurgeRange {
        bytes: FileRange {
            start: FileOffset(offset),
            end: FileOffset(end),
        },
        first_view: (offset / VIEW_BYTES) as usize,
        first_page: offset / PAGE_SIZE,
        end_page,
    }
}

/// A partial-sector read-modify-write zeroing step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartialSector {
    /// Sector-aligned file offset of the sector to read and write back.
    pub sector_offset: FileOffset,
    /// Byte offset inside the sector where zeroing begins.
    pub zero_offset: usize,
    /// Number of bytes to zero inside the sector.
    pub zero_len: usize,
}

/// Sector-aligned I/O plan for uncached `CcZeroData` over a non-empty range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SectorZeroPlan {
    /// `[start, end)` falls strictly inside one sector (partial RMW).
    SinglePartial(PartialSector),
    /// General case: optional leading partial sector RMW, optional aligned
    /// middle range of full sectors, and optional trailing partial sector RMW.
    Multi {
        lead: Option<PartialSector>,
        middle: Option<FileRange>,
        trail: Option<PartialSector>,
    },
}

/// Plan sector-aligned RMW and full-sector zero writes for uncached zeroing of
/// a non-empty `range` with power-of-two `sector` size (`>= 512`).
pub const fn sector_zero_plan(range: FileRange, sector: u64) -> SectorZeroPlan {
    debug_assert!(!range.is_empty());
    debug_assert!(sector.is_power_of_two());
    let start = range.start.0;
    let end = range.end.0;
    let head_sec = start & !(sector - 1);
    let tail_sec = (end - 1) & !(sector - 1);

    if head_sec == tail_sec && (start != head_sec || end != head_sec + sector) {
        return SectorZeroPlan::SinglePartial(PartialSector {
            sector_offset: FileOffset(head_sec),
            zero_offset: (start - head_sec) as usize,
            zero_len: (end - start) as usize,
        });
    }

    let (lead, mid_start) = if start != head_sec {
        let z_off = (start - head_sec) as usize;
        (
            Some(PartialSector {
                sector_offset: FileOffset(head_sec),
                zero_offset: z_off,
                zero_len: (sector as usize) - z_off,
            }),
            head_sec + sector,
        )
    } else {
        (None, start)
    };

    let mid_end = end & !(sector - 1);
    let middle = if mid_start < mid_end {
        Some(FileRange {
            start: FileOffset(mid_start),
            end: FileOffset(mid_end),
        })
    } else {
        None
    };

    let trail = if mid_end < end {
        Some(PartialSector {
            sector_offset: FileOffset(mid_end),
            zero_offset: 0,
            zero_len: (end - mid_end) as usize,
        })
    } else {
        None
    };

    SectorZeroPlan::Multi {
        lead,
        middle,
        trail,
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
    use alloc::vec::Vec;

    #[test]
    fn file_offset_and_range_checked_ops() {
        let a = FileOffset::new(0x1234);
        assert_eq!(a.page_floor(), FileOffset::new(0x1000));
        assert_eq!(a.page_index(), 1);
        assert_eq!(a.view_index(), 0);
        assert_eq!(a.in_view_offset(), 0x1234);
        assert_eq!(a.view_floor(), FileOffset::ZERO);
        assert_eq!(a.as_i64(), 0x1234);
        assert_eq!(a.checked_sub(0x234), Some(FileOffset::new(0x1000)));
        assert_eq!(FileOffset::MAX.checked_add(1), None);
        assert_eq!(FileOffset::ZERO.checked_sub(1), None);
        assert_eq!(FileOffset::MAX.saturating_add(1), FileOffset::MAX);
        assert_eq!(FileOffset::ZERO.saturating_sub(1), FileOffset::ZERO);
        assert_eq!(FileOffset::MAX.checked_align_up(PAGE_SIZE), None);
        assert_eq!(alloc::format!("{a:?}"), "FileOffset(0x1234)");
        assert_eq!(alloc::format!("{a:x}"), "1234");
        assert_eq!(FileRange::from_len(FileOffset::MAX, 1), None);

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

    #[test]
    fn page_chunks_splits_partial_and_whole_pages() {
        let r = FileRange::from_len(FileOffset::new(0x0800), 0x2200).unwrap();
        let chunks: Vec<PageChunk> = r.page_chunks().collect();
        assert_eq!(chunks.len(), 3);
        assert_eq!(
            chunks[0].range,
            FileRange::new(FileOffset::new(0x0800), FileOffset::new(0x1000)).unwrap()
        );
        assert!(!chunks[0].whole_page);
        assert_eq!(
            chunks[1].range,
            FileRange::new(FileOffset::new(0x1000), FileOffset::new(0x2000)).unwrap()
        );
        assert!(chunks[1].whole_page);
        assert_eq!(
            chunks[2].range,
            FileRange::new(FileOffset::new(0x2000), FileOffset::new(0x2A00)).unwrap()
        );
        assert!(!chunks[2].whole_page);
    }

    #[test]
    fn view_slices_crosses_256k_boundaries() {
        let r =
            FileRange::from_len(FileOffset::new(VIEW_BYTES - 0x1000), 0x3000 + VIEW_BYTES).unwrap();
        let slices: Vec<FileRange> = r.view_slices().collect();
        assert_eq!(slices.len(), 3);
        assert_eq!(slices[0].len(), 0x1000);
        assert_eq!(slices[1].len(), VIEW_BYTES);
        assert_eq!(slices[2].len(), 0x2000);
    }

    #[test]
    fn bcb_extent_rounds_within_view_when_whole_pages() {
        let req = FileRange::from_len(FileOffset::new(0x1200), 0x200).unwrap();
        assert_eq!(bcb_extent(req, false), req);
        assert_eq!(
            bcb_extent(req, true),
            FileRange::new(FileOffset::new(0x1000), FileOffset::new(0x2000)).unwrap()
        );
        // Near view end clamps to view boundary.
        let near_end = FileRange::from_len(FileOffset::new(VIEW_BYTES - 0x100), 0x100).unwrap();
        assert_eq!(
            bcb_extent(near_end, true),
            FileRange::new(
                FileOffset::new(VIEW_BYTES - PAGE_SIZE),
                FileOffset::new(VIEW_BYTES)
            )
            .unwrap()
        );
        // Range starting at view boundary and range overflowing align_up clamp cleanly.
        let at_start = FileRange::from_len(FileOffset::ZERO, 0x100).unwrap();
        assert_eq!(
            bcb_extent(at_start, true),
            FileRange::new(FileOffset::ZERO, FileOffset::new(PAGE_SIZE)).unwrap()
        );
        let at_max = FileRange::new(FileOffset::new(u64::MAX - 0x10), FileOffset::MAX).unwrap();
        assert_eq!(
            bcb_extent(at_max, true),
            FileRange::new(
                FileOffset::new(u64::MAX - 0x10).page_floor(),
                FileOffset::MAX
            )
            .unwrap()
        );
        assert_eq!(alloc::format!("{at_start:?}"), "[0x0..0x100)");
    }

    #[test]
    fn purge_range_modes() {
        let all = purge_range(None);
        assert_eq!(all.bytes.start(), FileOffset::ZERO);
        assert_eq!(all.bytes.end(), FileOffset::MAX);
        assert_eq!(all.end_page, None);

        let trunc = purge_range(Some((VIEW_BYTES + 0x1000, 0)));
        assert_eq!(trunc.first_view, 1);
        assert_eq!(trunc.first_page, (VIEW_BYTES + 0x1000) / PAGE_SIZE);
        assert_eq!(trunc.end_page, None);

        let bounded = purge_range(Some((0x1800, 0x1000)));
        assert_eq!(bounded.first_page, 1);
        assert_eq!(bounded.end_page, Some(3));
    }

    #[test]
    fn sector_zero_plan_covers_all_alignment_cases() {
        // Single partial sector.
        let single = sector_zero_plan(
            FileRange::new(FileOffset::new(100), FileOffset::new(300)).unwrap(),
            512,
        );
        assert_eq!(
            single,
            SectorZeroPlan::SinglePartial(PartialSector {
                sector_offset: FileOffset::ZERO,
                zero_offset: 100,
                zero_len: 200,
            })
        );

        // Full single sector uses Multi with middle only.
        let full_one = sector_zero_plan(
            FileRange::new(FileOffset::new(512), FileOffset::new(1024)).unwrap(),
            512,
        );
        assert_eq!(
            full_one,
            SectorZeroPlan::Multi {
                lead: None,
                middle: Some(FileRange::new(FileOffset::new(512), FileOffset::new(1024)).unwrap()),
                trail: None,
            }
        );

        // Lead + middle + trail.
        let general = sector_zero_plan(
            FileRange::new(FileOffset::new(100), FileOffset::new(1700)).unwrap(),
            512,
        );
        assert_eq!(
            general,
            SectorZeroPlan::Multi {
                lead: Some(PartialSector {
                    sector_offset: FileOffset::ZERO,
                    zero_offset: 100,
                    zero_len: 412,
                }),
                middle: Some(FileRange::new(FileOffset::new(512), FileOffset::new(1536)).unwrap()),
                trail: Some(PartialSector {
                    sector_offset: FileOffset::new(1536),
                    zero_offset: 0,
                    zero_len: 164,
                }),
            }
        );

        // Lead + trail with no aligned middle.
        let lead_and_trail = sector_zero_plan(
            FileRange::new(FileOffset::new(400), FileOffset::new(600)).unwrap(),
            512,
        );
        assert_eq!(
            lead_and_trail,
            SectorZeroPlan::Multi {
                lead: Some(PartialSector {
                    sector_offset: FileOffset::ZERO,
                    zero_offset: 400,
                    zero_len: 112,
                }),
                middle: None,
                trail: Some(PartialSector {
                    sector_offset: FileOffset::new(512),
                    zero_offset: 0,
                    zero_len: 88,
                }),
            }
        );
    }
}
