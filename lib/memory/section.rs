//! The decisions about a file's data section that need no memory: where
//! a file offset's page lives, whether the file can be truncated or its
//! pages purged, and how a failed write is treated.
//!
//! [`MmCanFileBeTruncated`] states what keeps a file from being truncated:
//! an image section, outstanding write probes, a view of what would go,
//! and references by users to a section no smaller than the new size.
//! Where [`can_truncate`] is more exact than that page, and the statuses
//! after which a write is tried again or given up, are not measured
//! (`doc/BUGS.md`).
//!
//! [`MmCanFileBeTruncated`]: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-mmcanfilebetruncated

use crate::lib::memory::{PAGE_SIZE, Pfn};

/// Bytes of a file one subsection covers: one system-cache view.
pub const SUBSECTION_BYTES: u64 = 256 * 1024;
/// Pages one subsection covers.
pub const SUBSECTION_PAGES: usize = (SUBSECTION_BYTES / PAGE_SIZE) as usize;

/// Which subsection holds the page at file offset `offset`, and which
/// of its pages it is.
#[cfg(any(test, feature = "selftest"))]
pub fn locate(offset: u64) -> (usize, usize) {
    (
        (offset / SUBSECTION_BYTES) as usize,
        (offset % SUBSECTION_BYTES / PAGE_SIZE) as usize,
    )
}

/// How many subsections a section of `size` bytes has.
pub fn subsections(size: u64) -> usize {
    size.div_ceil(SUBSECTION_BYTES) as usize
}

/// Compute `(aligned_offset, map_bytes)` for a kernel system-space or
/// session-space view into a section of `max_size` bytes.
///
/// Rounds `section_offset` down to [`PAGE_SIZE`], rounds
/// `max_size - aligned_offset` up to whole pages so unaligned tail bytes are
/// covered, and adds the sub-page delta `(section_offset - aligned_offset)`
/// when `req_size != 0`. Returns `None` (`STATUS_INVALID_VIEW_SIZE`) when
/// `section_offset >= max_size`, arithmetic overflows, or the requested span
/// exceeds the rounded section size.
pub fn kernel_view_range(max_size: u64, section_offset: u64, req_size: u64) -> Option<(u64, u64)> {
    if section_offset >= max_size {
        return None;
    }
    let aligned_offset = section_offset & !(PAGE_SIZE - 1);
    let delta = section_offset - aligned_offset;
    let remaining_pages_bytes = (max_size - aligned_offset).checked_next_multiple_of(PAGE_SIZE)?;
    let map_bytes = if req_size == 0 {
        remaining_pages_bytes
    } else {
        let aligned = req_size
            .checked_add(delta)?
            .checked_next_multiple_of(PAGE_SIZE)?;
        if aligned > remaining_pages_bytes {
            return None;
        }
        aligned
    };
    Some((aligned_offset, map_bytes))
}

/// `_MMSECTION_FLAGS` bits of a control area NK keeps.
pub mod flag {
    pub const BEING_DELETED: u32 = 1 << 0;
    pub const BEING_CREATED: u32 = 1 << 1;
    pub const NO_MODIFIED_WRITING: u32 = 1 << 3;
    pub const IMAGE: u32 = 1 << 5;
    pub const FILE: u32 = 1 << 7;
    pub const WAS_PURGED: u32 = 1 << 15;
}

/// The counts of a data control area the truncate and purge rules
/// read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Counts {
    pub flags: u32,
    pub locked_pages: u64,
    pub user_references: u64,
    pub mapped_views: u64,
    /// The section's size: where its last subsection ends.
    pub size: u64,
}

/// `MiCanFileBeTruncatedInternal` once the image section is dealt with
/// and a data section exists: whether a file whose data section has
/// `counts` may be cut to `new_size` (`None`: to no size the caller
/// names). With `purge`, as `MmPurgeSection` asks: mapped views refuse
/// too, unless `ignore_views`.
pub fn can_truncate(
    counts: &Counts,
    new_size: Option<u64>,
    purge: bool,
    ignore_views: bool,
) -> bool {
    if counts.flags & (flag::BEING_DELETED | flag::BEING_CREATED) != 0 {
        return false;
    }
    if counts.locked_pages > 1 && counts.flags & flag::NO_MODIFIED_WRITING == 0 {
        return false;
    }
    if purge && !ignore_views && counts.mapped_views != 0 {
        return false;
    }
    if counts.user_references == 0 {
        return true;
    }
    match new_size {
        None => false,
        Some(size) => size >= counts.size.next_multiple_of(PAGE_SIZE),
    }
}

/// `MiIsRetryIoStatus`: whether a flush write that failed with `status`
/// over `bytes` bytes is tried again: for want of memory; or, over more
/// than a page, for a failure that is not the whole device's (a bad
/// sector), page by page to find the page that fails.
pub fn is_retry_status(status: i32, bytes: u64) -> bool {
    const STATUS_NO_MEMORY: u32 = 0xC000_0017;
    const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xC000_009A;
    const STATUS_WORKING_SET_QUOTA: u32 = 0xC000_00A1;
    match status as u32 {
        STATUS_NO_MEMORY | STATUS_INSUFFICIENT_RESOURCES | STATUS_WORKING_SET_QUOTA => true,
        _ => bytes > PAGE_SIZE && !is_total_device_failure(status),
    }
}

/// `FsRtlIsTotalDeviceFailure`: an error that is not one of a bad
/// sector's (CRC, device data error, and 0xC0000470).
pub fn is_total_device_failure(status: i32) -> bool {
    status < 0 && !matches!(status as u32, 0xC000_003F | 0xC000_009C | 0xC000_0470)
}

/// `MmIsWriteErrorFatal(CacheManager, Remote, Status)`: whether data
/// that failed to be written with `status` is given up rather than kept
/// dirty. `cache_manager`: the cache manager asks; `remote`: the file
/// is on a remote device (`FILE_REMOTE_DEVICE`).
pub fn is_write_error_fatal(cache_manager: bool, remote: bool, status: i32) -> bool {
    const STATUS_FILE_LOCK_CONFLICT: u32 = 0xC000_0054;
    if status as u32 != STATUS_FILE_LOCK_CONFLICT && cache_manager && remote {
        return true;
    }
    match status as u32 {
        // Invalid, corrupt, dismounted, no such device.
        0xC000_0098 | 0xC000_0102 | 0xC000_026E | 0xC000_000E => true,
        // Device not connected.
        0xC000_009D if !cache_manager || !remote => true,
        // Media write protected.
        0xC000_00A2 if cache_manager => true,
        _ => !is_total_device_failure(status),
    }
}

/// The pages `range` (offset and length; `None`: all) covers of a section of
/// `size` bytes, as `(subsection, first_page, end_page)` runs.
pub fn subsection_runs(
    range: Option<(u64, u32)>,
    size: u64,
) -> impl Iterator<Item = (usize, usize, usize)> {
    let (start, end) = match range {
        Some((offset, 0)) => (offset, size),
        Some((offset, len)) => (offset, offset.saturating_add(u64::from(len)).min(size)),
        None => (0, size),
    };
    let first = start / PAGE_SIZE;
    let last = end.div_ceil(PAGE_SIZE);
    let per = SUBSECTION_PAGES as u64;
    let first_ss = first / per;
    let last_ss = last.div_ceil(per);
    (first_ss..last_ss).map(move |i| {
        let base = i.saturating_mul(per);
        let lo = first.max(base).saturating_sub(base);
        let hi = last.min(base.saturating_add(per)).saturating_sub(base);
        (i as usize, lo as usize, hi as usize)
    })
}

/// Classification of one subsection slot during write-cluster gathering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatherSlot {
    /// Page is absent, clean, or currently being read in (`READ_IN_PROGRESS`).
    Skip,
    /// Another flush already has `WRITE_IN_PROGRESS` on this page.
    WriteInProgress,
    /// Page is modified and eligible for flushing (`!READ_IN_PROGRESS && !WRITE_IN_PROGRESS`).
    Dirty(Pfn),
}

/// Pure result of [`select_write_cluster`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatherResult<const N: usize> {
    /// Contiguous run of `len` modified frames (`1..=N`) beginning at subsection
    /// page index `start`.
    Run {
        start: usize,
        frames: [Pfn; N],
        len: usize,
    },
    /// First page encountered was already `WRITE_IN_PROGRESS`; caller must wait
    /// on flush completion before retrying from this subsection page index.
    Busy(usize),
    /// No modified or in-flight pages remain in `lo..hi`.
    Clean,
}

/// Select the first contiguous run of up to `most.min(N)` dirty pages in
/// `lo..hi` for a single paging write cluster.
///
/// Stops immediately on the first non-dirty page after at least one dirty page
/// has been collected; if a `WriteInProgress` page is reached before any dirty
/// page has been collected, returns `GatherResult::Busy(index)` so the caller
/// waits for the in-flight flush instead of skipping over it.
pub fn select_write_cluster<const N: usize>(
    lo: usize,
    hi: usize,
    most: usize,
    mut inspect: impl FnMut(usize) -> GatherSlot,
) -> GatherResult<N> {
    let limit = most.min(N);
    let mut frames = [Pfn::ZERO; N];
    let mut len = 0usize;
    let mut start = lo;
    let mut j = lo;
    while j < hi && len < limit {
        match inspect(j) {
            GatherSlot::WriteInProgress => {
                if len == 0 {
                    return GatherResult::Busy(j);
                }
                break;
            }
            GatherSlot::Dirty(frame) => {
                if len == 0 {
                    start = j;
                }
                frames[len] = frame;
                len += 1;
            }
            GatherSlot::Skip if len == 0 => {}
            GatherSlot::Skip => break,
        }
        j += 1;
    }
    if len == 0 {
        GatherResult::Clean
    } else {
        GatherResult::Run { start, frames, len }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offsets_find_their_subsection() {
        assert_eq!(locate(0), (0, 0));
        assert_eq!(locate(0x3_FFFF), (0, 63));
        assert_eq!(locate(0x4_0000), (1, 0));
        assert_eq!(locate(0x30_1234), (12, 1));
        assert_eq!(subsections(0), 0);
        assert_eq!(subsections(1), 1);
        assert_eq!(subsections(0x10_0000), 4);
        assert_eq!(subsections(0x10_0001), 5);
    }

    #[test]
    fn the_truncate_rule_is_windows() {
        let cache_only = Counts {
            locked_pages: 1,
            size: 0x10_0000,
            ..Counts::default()
        };
        assert!(can_truncate(&cache_only, Some(0), false, false));
        assert!(can_truncate(&cache_only, None, false, false));
        let creating = Counts {
            flags: flag::BEING_CREATED,
            ..cache_only
        };
        assert!(!can_truncate(&creating, Some(0), false, false));
        let locked = Counts {
            locked_pages: 2,
            ..cache_only
        };
        assert!(!can_truncate(&locked, Some(0), false, false));
        let no_write = Counts {
            flags: flag::NO_MODIFIED_WRITING,
            ..locked
        };
        assert!(can_truncate(&no_write, Some(0), false, false));
        let mapped = Counts {
            user_references: 1,
            mapped_views: 1,
            size: 0x2345,
            ..cache_only
        };
        assert!(!can_truncate(&mapped, None, false, false));
        assert!(!can_truncate(&mapped, Some(0x2fff), false, false));
        assert!(can_truncate(&mapped, Some(0x3000), false, false));
        assert!(!can_truncate(&mapped, Some(0x3000), true, false));
        assert!(can_truncate(&mapped, Some(0x3000), true, true));
        let viewed = Counts {
            mapped_views: 1,
            ..cache_only
        };
        assert!(!can_truncate(&viewed, None, true, false));
        assert!(can_truncate(&viewed, None, false, false));
    }

    #[test]
    fn write_errors_are_sorted_as_windows_sorts_them() {
        let s = |v: u32| v as i32;
        assert!(is_retry_status(s(0xC000_009A), 0x1000));
        assert!(!is_retry_status(s(0xC000_0185), 0x1000));
        // A bad sector in a write of several pages: again, page by page.
        assert!(is_retry_status(s(0xC000_009C), 0x2000));
        assert!(!is_retry_status(s(0xC000_009C), 0x1000));
        assert!(!is_retry_status(s(0xC000_0185), 0x2000));
        assert!(is_total_device_failure(s(0xC000_0185)));
        assert!(!is_total_device_failure(s(0xC000_003F)));
        assert!(!is_total_device_failure(0));
        // A bad sector is fatal; a device that failed whole is not.
        assert!(is_write_error_fatal(false, false, s(0xC000_009C)));
        assert!(!is_write_error_fatal(false, false, s(0xC000_0185)));
        assert!(is_write_error_fatal(false, false, s(0xC000_026E)));
        assert!(is_write_error_fatal(true, true, s(0xC000_0185)));
        assert!(!is_write_error_fatal(true, true, s(0xC000_0054)));
        assert!(is_write_error_fatal(true, false, s(0xC000_00A2)));
        assert!(!is_write_error_fatal(false, false, s(0xC000_00A2)));
        assert!(is_write_error_fatal(false, true, s(0xC000_009D)));
    }

    #[test]
    fn subsection_runs_splits_ranges_across_256k_boundaries() {
        let all: alloc::vec::Vec<_> = subsection_runs(None, SUBSECTION_BYTES + PAGE_SIZE).collect();
        assert_eq!(all, alloc::vec![(0, 0, SUBSECTION_PAGES), (1, 0, 1)]);

        // Partial range straddling subsection 0 -> 1 boundary.
        let straddle: alloc::vec::Vec<_> = subsection_runs(
            Some((SUBSECTION_BYTES - PAGE_SIZE, (3 * PAGE_SIZE) as u32)),
            2 * SUBSECTION_BYTES,
        )
        .collect();
        assert_eq!(
            straddle,
            alloc::vec![(0, SUBSECTION_PAGES - 1, SUBSECTION_PAGES), (1, 0, 2)]
        );

        // Zero length means "to end of section".
        let to_end: alloc::vec::Vec<_> = subsection_runs(
            Some((SUBSECTION_BYTES, 0)),
            SUBSECTION_BYTES + 2 * PAGE_SIZE,
        )
        .collect();
        assert_eq!(to_end, alloc::vec![(1, 0, 2)]);

        // Offset past section size yields empty iterator.
        assert_eq!(
            subsection_runs(Some((SUBSECTION_BYTES, 4096)), PAGE_SIZE).count(),
            0
        );
    }

    #[test]
    fn write_cluster_selection_handles_dirty_runs_gaps_and_busy() {
        let slots = [
            GatherSlot::Skip,
            GatherSlot::Dirty(Pfn::new(10)),
            GatherSlot::Dirty(Pfn::new(11)),
            GatherSlot::WriteInProgress,
            GatherSlot::Dirty(Pfn::new(13)),
        ];
        // Leading skips ignored; run stops before WriteInProgress.
        let r = select_write_cluster::<4>(0, slots.len(), 4, |i| slots[i]);
        assert_eq!(
            r,
            GatherResult::Run {
                start: 1,
                frames: [Pfn::new(10), Pfn::new(11), Pfn::ZERO, Pfn::ZERO],
                len: 2,
            }
        );

        // Starting at WriteInProgress returns Busy(3).
        let busy = select_write_cluster::<4>(3, slots.len(), 4, |i| slots[i]);
        assert_eq!(busy, GatherResult::Busy(3));

        // Respects `most` cap (single-page retry mode).
        let capped = select_write_cluster::<4>(1, slots.len(), 1, |i| slots[i]);
        assert_eq!(
            capped,
            GatherResult::Run {
                start: 1,
                frames: [Pfn::new(10), Pfn::ZERO, Pfn::ZERO, Pfn::ZERO],
                len: 1,
            }
        );

        // All clean returns Clean.
        let clean = select_write_cluster::<4>(0, 3, 4, |_| GatherSlot::Skip);
        assert_eq!(clean, GatherResult::Clean);
    }

    #[test]
    fn kernel_view_range_handles_unaligned_tails_deltas_and_bounds() {
        // Unaligned file size (5000 bytes) rounds up to 2 pages when req_size == 0.
        assert_eq!(kernel_view_range(5000, 0, 0), Some((0, 2 * PAGE_SIZE)));
        assert_eq!(kernel_view_range(5000, 0, 5000), Some((0, 2 * PAGE_SIZE)));
        // Offset at or past max_size is rejected even if aligned_offset < max_size.
        assert_eq!(kernel_view_range(5000, 5000, 0), None);
        assert_eq!(kernel_view_range(0, 0, 0), None);
        // Sub-page offset rounds down and delta is added to req_size.
        assert_eq!(
            kernel_view_range(2 * PAGE_SIZE, PAGE_SIZE + 0x123, PAGE_SIZE - 0x123),
            Some((PAGE_SIZE, PAGE_SIZE))
        );
        // Requesting full PAGE_SIZE from PAGE_SIZE + 0x123 exceeds 2-page section.
        assert_eq!(
            kernel_view_range(2 * PAGE_SIZE, PAGE_SIZE + 0x123, PAGE_SIZE),
            None
        );
        // Arithmetic overflows return None.
        assert_eq!(kernel_view_range(u64::MAX, 0, 0), None);
        assert_eq!(kernel_view_range(2 * PAGE_SIZE, 1, u64::MAX), None);
        assert_eq!(kernel_view_range(2 * PAGE_SIZE, 0, u64::MAX - 1), None);
    }
}
