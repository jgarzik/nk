//! A file's buffer control blocks (BCBs): the ranges pinned through it,
//! kept sorted by offset as `CcFindBcb` and `CcAllocateInitializeBcb`
//! keep them; the BCB that covers a range; the dirty runs the lazy
//! writer and flushes take; and the three kinds of handle a file system
//! is given for a mapped or pinned range.
//!
//! BCBs may overlap: a pin of a range no BCB wholly covers gets a BCB of
//! its own, as on Windows.

use crate::lib::cache::{FileOffset, FileRange};

/// `NodeTypeCode` of a BCB.
pub const BCB_NODE: u16 = 0x2FD;
/// `NodeTypeCode` of an OBCB: the BCBs of a pin that spans views.
pub const OBCB_NODE: u16 = 0x2FA;

/// What a handle from `CcMapData`, `CcPinRead` or `CcPreparePinWrite`
/// is, by `CcUnpinData`'s tests: bit 0 set is a mapping (a VACB's
/// address plus one); otherwise the node type it points at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Handle {
    /// A mapping: the VACB's address.
    Mapped(usize),
    Bcb,
    Obcb,
    /// Neither: a file system's bug.
    Invalid(u16),
}

/// The kind of `handle`; `node_type` reads the node type at an address
/// (only called for a pointer with bit 0 clear).
pub fn handle_kind(handle: usize, node_type: impl FnOnce(usize) -> u16) -> Handle {
    if handle & 1 != 0 {
        return Handle::Mapped(handle - 1);
    }
    match node_type(handle) {
        BCB_NODE => Handle::Bcb,
        OBCB_NODE => Handle::Obcb,
        other => Handle::Invalid(other),
    }
}

/// A BCB as the list sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub offset: FileOffset,
    pub beyond: FileOffset,
    pub dirty: bool,
}

/// Zero-allocation read-only view over a sorted list of [`Entry`] records.
///
/// Implemented for slices and by the kernel directly over its live BCB pointer
/// table so `CcPinRead`/`CcPreparePinWrite` and `take_dirty_run` perform zero
/// temporary heap allocations under the BCB mutex.
pub trait BcbList {
    fn len(&self) -> usize;

    #[inline]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn get(&self, index: usize) -> Entry;
}

impl BcbList for [Entry] {
    #[inline]
    fn len(&self) -> usize {
        self.len()
    }

    #[inline]
    fn get(&self, index: usize) -> Entry {
        self[index]
    }
}

impl<const N: usize> BcbList for [Entry; N] {
    #[inline]
    fn len(&self) -> usize {
        N
    }

    #[inline]
    fn get(&self, index: usize) -> Entry {
        self[index]
    }
}

/// First index in `list` (sorted by `offset`) whose `offset > target`.
///
/// Used both by [`find`] and as the sorted insertion index for a new BCB at
/// `target`, with zero heap allocation.
pub fn partition_offset<L: BcbList + ?Sized>(list: &L, target: FileOffset) -> usize {
    let mut lo = 0usize;
    let mut hi = list.len();
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if list.get(mid).offset <= target {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    lo
}

/// Where `range` (`[offset, beyond)`) stands in `list` (sorted by offset):
/// `Ok(index)` of the latest-starting BCB that wholly covers it, or
/// `Err(insert_at)` where a new BCB starting at `range.start()` goes.
pub fn find<L: BcbList + ?Sized>(list: &L, range: FileRange) -> Result<usize, usize> {
    let at = partition_offset(list, range.start());
    let mut i = at;
    while i > 0 {
        i -= 1;
        if list.get(i).beyond >= range.end() {
            return Ok(i);
        }
    }
    Err(at)
}

/// Scan `list` for the next dirty run at or after `from`, delivering each
/// member BCB index to `emit` without allocating a temporary index vector.
///
/// If `emit` returns `false` (for example, caller hit OOM while reserving its
/// output buffer), scanning stops and `None` is returned.
pub fn dirty_run_into<L: BcbList + ?Sized>(
    list: &L,
    from: FileOffset,
    most: u64,
    mut emit: impl FnMut(usize) -> bool,
) -> Option<FileRange> {
    let len = list.len();
    let mut first = None;
    for i in 0..len {
        let e = list.get(i);
        if e.dirty && e.offset >= from {
            first = Some((i, e));
            break;
        }
    }
    let (first_idx, first_entry) = first?;
    let start = first_entry.offset;
    let mut end = first_entry.beyond;
    if !emit(first_idx) {
        return None;
    }
    for i in (first_idx + 1)..len {
        let e = list.get(i);
        if e.offset > end {
            break;
        }
        let candidate_end = e.beyond.max(end);
        if e.dirty && candidate_end.raw().saturating_sub(start.raw()) <= most {
            if !emit(i) {
                return None;
            }
            end = candidate_end;
        }
    }
    FileRange::new(start, end)
}

/// The next dirty run at or after `from`: the first dirty BCB that
/// starts there or later, and the dirty BCBs that overlap or adjoin
/// what is gathered, while the run stays within `most` bytes. Returns
/// the run's range and the indexes of its BCBs.
pub fn dirty_run<L: BcbList + ?Sized>(
    list: &L,
    from: FileOffset,
    most: u64,
) -> Option<(FileRange, alloc::vec::Vec<usize>)> {
    let mut members = alloc::vec::Vec::new();
    let range = dirty_run_into(list, from, most, |i| {
        if members.try_reserve(1).is_err() {
            return false;
        }
        members.push(i);
        true
    })?;
    Some((range, members))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(offset: u64, beyond: u64, dirty: bool) -> Entry {
        Entry {
            offset: FileOffset::new(offset),
            beyond: FileOffset::new(beyond),
            dirty,
        }
    }

    fn r(start: u64, end: u64) -> FileRange {
        FileRange::new(FileOffset::new(start), FileOffset::new(end)).unwrap()
    }

    #[test]
    fn handles_are_told_apart() {
        assert_eq!(
            handle_kind(0x1001, |_| unreachable!()),
            Handle::Mapped(0x1000)
        );
        assert_eq!(handle_kind(0x2000, |_| BCB_NODE), Handle::Bcb);
        assert_eq!(handle_kind(0x2000, |_| OBCB_NODE), Handle::Obcb);
        assert_eq!(handle_kind(0x2000, |_| 0x705), Handle::Invalid(0x705));
    }

    #[test]
    fn the_covering_bcb_is_found_or_a_place_given() {
        let list = [
            e(0, 0x200, false),
            e(0x1000, 0x2000, false),
            e(0x1800, 0x1A00, false),
        ];
        assert_eq!(find(&list, r(0x100, 0x200)), Ok(0));
        assert_eq!(
            find(&list, r(0x1800, 0x1900)),
            Ok(2),
            "the latest-starting cover"
        );
        assert_eq!(find(&list, r(0x1900, 0x1C00)), Ok(1));
        assert_eq!(
            find(&list, r(0x1900, 0x2100)),
            Err(3),
            "overlapping is not covering"
        );
        assert_eq!(find(&list, r(0x400, 0x600)), Err(1));
        assert_eq!(find(&[] as &[Entry], r(0, 1)), Err(0));
    }

    #[test]
    fn dirty_runs_gather_overlapping_and_adjoining_bcbs() {
        let list = [
            e(0, 0x200, false),
            e(0x1000, 0x1200, true),
            e(0x1200, 0x1400, true),
            e(0x1300, 0x1600, false),
            e(0x1500, 0x1800, true),
            e(0x4000, 0x4200, true),
        ];
        assert_eq!(
            dirty_run(&list, FileOffset::new(0), 0x10000),
            Some((r(0x1000, 0x1400), alloc::vec![1, 2]))
        );
        assert_eq!(
            dirty_run(&list, FileOffset::new(0), 0x200),
            Some((r(0x1000, 0x1200), alloc::vec![1])),
            "capped"
        );
        assert_eq!(
            dirty_run(&list, FileOffset::new(0x1001), 0x10000),
            Some((r(0x1200, 0x1400), alloc::vec![2]))
        );
        assert_eq!(
            dirty_run(&list, FileOffset::new(0x1201), 0x10000),
            Some((r(0x1500, 0x1800), alloc::vec![4])),
            "not across a clean gap"
        );
        assert_eq!(dirty_run(&list, FileOffset::new(0x4001), 0x10000), None);
    }

    #[test]
    fn dirty_run_into_aborts_cleanly_when_emitter_declines() {
        let list = [e(0x1000, 0x1200, true), e(0x1200, 0x1400, true)];
        let slice: &[Entry] = &list;
        assert!(!BcbList::is_empty(slice));
        assert!(BcbList::is_empty(&[][..]));
        assert_eq!(find(slice, r(0x1000, 0x1200)), Ok(0));
        assert_eq!(
            dirty_run_into(&list, FileOffset::ZERO, 0x1000, |_| false),
            None
        );
        // Decline on the second member of a coalesced run.
        let mut calls = 0usize;
        assert_eq!(
            dirty_run_into(&list, FileOffset::ZERO, 0x1000, |_| {
                calls += 1;
                calls == 1
            }),
            None
        );
    }
}
