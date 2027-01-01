//! Handing out a region of virtual address space.
//!
//! Address space is managed by a bump pointer backed by a sorted, coalescing
//! free-list of `(va, total_pages)` intervals (including each allocation's
//! trailing unmapped guard page). Exact-size matches are preferred first so a
//! driver loaded and unloaded repeatedly lands on the same address and page
//! tables; otherwise any larger free interval is split to satisfy the request,
//! and adjacent freed intervals coalesce (rewinding `next` when reaching the
//! high-water mark). Every range is followed by a guard page that stays
//! unmapped so running off the end of one mapping faults.

use crate::lib::memory::PAGE_SIZE;
use alloc::vec::Vec;

/// The allocator of one region, `[base, end)`.
#[derive(Debug)]
pub struct Space {
    next: u64,
    end: u64,
    /// Sorted, disjoint, coalesced `(va, total_pages)` free intervals, where
    /// `total_pages` includes the trailing guard page of each returned range.
    free: Vec<(u64, usize)>,
}

impl Space {
    /// A region of which nothing is handed out yet.
    pub const fn new(base: u64, end: u64) -> Self {
        Self {
            next: base,
            end,
            free: Vec::new(),
        }
    }

    /// Install a pre-allocated buffer for `free` (used by spinlock-guarded
    /// kernel spaces that cannot invoke `GlobalAlloc` while locked).
    pub fn install_free_buf(&mut self, mut buf: Vec<(u64, usize)>) {
        buf.clear();
        for &entry in &self.free {
            if buf.len() < buf.capacity() {
                buf.push(entry);
            }
        }
        self.free = buf;
    }

    /// Split and remove `need` pages starting at `aligned` from `self.free[idx]`,
    /// preserving any prefix/suffix remainders. If `allow_alloc` is false and
    /// splitting would need a new slot beyond `capacity()`, the smaller side is
    /// only retained when capacity allows.
    fn take_from_slot(&mut self, idx: usize, aligned: u64, need: usize, allow_alloc: bool) -> u64 {
        let (fva, fpages) = self.free[idx];
        let prefix_pages = ((aligned - fva) / PAGE_SIZE) as usize;
        let suffix_pages = fpages - prefix_pages - need;
        let suffix_va = aligned + need as u64 * PAGE_SIZE;

        match (prefix_pages > 0, suffix_pages > 0) {
            (false, false) => {
                self.free.remove(idx);
            }
            (true, false) => {
                self.free[idx] = (fva, prefix_pages);
            }
            (false, true) => {
                self.free[idx] = (suffix_va, suffix_pages);
            }
            (true, true) => {
                self.free[idx] = (fva, prefix_pages);
                let has_room = self.free.len() < self.free.capacity()
                    || (allow_alloc && self.free.try_reserve(1).is_ok());
                if has_room {
                    self.free.insert(idx + 1, (suffix_va, suffix_pages));
                }
            }
        }
        aligned
    }

    /// Find an aligned slot in `self.free` covering `need` pages (`pages + 1`),
    /// preferring an exact `(aligned == fva && fpages == need)` match first.
    fn find_free(&self, need: usize, align: u64) -> Option<(usize, u64)> {
        let need_bytes = u64::try_from(need).ok()?.checked_mul(PAGE_SIZE)?;
        if let Some((idx, &(fva, _))) = self
            .free
            .iter()
            .enumerate()
            .find(|&(_, &(fva, n))| n == need && fva.is_multiple_of(align))
        {
            return Some((idx, fva));
        }
        for (idx, &(fva, fpages)) in self.free.iter().enumerate() {
            if fpages < need {
                continue;
            }
            let Some(aligned) = fva.checked_next_multiple_of(align) else {
                continue;
            };
            let Some(end) = aligned.checked_add(need_bytes) else {
                continue;
            };
            let fend = fva + fpages as u64 * PAGE_SIZE;
            if end <= fend {
                return Some((idx, aligned));
            }
        }
        None
    }

    /// A range of `pages` pages at a multiple of `align` bytes (a power
    /// of two, at least a page): a freed interval of that size and alignment
    /// if there is one, else fresh space. `None` when the region cannot
    /// hold it; nothing is used up in that case.
    pub fn take(&mut self, pages: usize, align: u64) -> Option<u64> {
        self.take_inner(pages, align, true)
    }

    /// Like [`Self::take`], but never allocates from the heap when splitting a
    /// free interval (for callers holding a lock inner to `Rank::Pool`).
    pub fn take_no_alloc(&mut self, pages: usize, align: u64) -> Option<u64> {
        self.take_inner(pages, align, false)
    }

    fn take_inner(&mut self, pages: usize, align: u64, allow_alloc: bool) -> Option<u64> {
        let need = pages.checked_add(1)?;
        if let Some((idx, aligned)) = self.find_free(need, align) {
            return Some(self.take_from_slot(idx, aligned, need, allow_alloc));
        }
        let va = self.next.checked_next_multiple_of(align)?;
        // The page after the range stays unmapped.
        let bytes = u64::try_from(need).ok()?.checked_mul(PAGE_SIZE)?;
        let end = va.checked_add(bytes)?;
        if end > self.end {
            return None;
        }
        let gap_pages = ((va - self.next) / PAGE_SIZE) as usize;
        let old_next = self.next;
        self.next = end;
        if gap_pages > 0 {
            self.insert_coalesced(old_next, gap_pages, allow_alloc);
        }
        Some(va)
    }

    /// Insert `[va, va + total_pages * PAGE_SIZE)` into `self.free`, coalescing
    /// with adjacent intervals and rewinding `self.next` when touching it.
    fn insert_coalesced(&mut self, va: u64, total_pages: usize, allow_alloc: bool) {
        if total_pages == 0 {
            return;
        }
        let Some(end) = va.checked_add(total_pages as u64 * PAGE_SIZE) else {
            return;
        };
        let at = self.free.partition_point(|&(start, _)| start < va);
        let merge_prev = at > 0 && {
            let (pva, ppages) = self.free[at - 1];
            pva + ppages as u64 * PAGE_SIZE == va
        };
        let merge_next = at < self.free.len() && self.free[at].0 == end;

        match (merge_prev, merge_next) {
            (true, true) => {
                let next_pages = self.free[at].1;
                self.free[at - 1].1 += total_pages + next_pages;
                self.free.remove(at);
            }
            (true, false) => {
                self.free[at - 1].1 += total_pages;
            }
            (false, true) => {
                self.free[at].0 = va;
                self.free[at].1 += total_pages;
            }
            (false, false) => {
                if end == self.next {
                    self.next = va;
                    return;
                }
                let has_room = self.free.len() < self.free.capacity()
                    || (allow_alloc && self.free.try_reserve(1).is_ok());
                if has_room {
                    self.free.insert(at, (va, total_pages));
                }
            }
        }
        // Rewind `self.next` if the last free interval now reaches it.
        while let Some(&(lva, lpages)) = self.free.last() {
            if lva + lpages as u64 * PAGE_SIZE == self.next {
                self.free.pop();
                self.next = lva;
            } else {
                break;
            }
        }
    }

    /// Give back a range from `take`, coalescing adjacent freed intervals.
    pub fn give_back(&mut self, va: u64, pages: usize) {
        if let Some(total) = pages.checked_add(1) {
            self.insert_coalesced(va, total, true);
        }
    }

    /// Like [`Self::give_back`], without allocating from the heap (for callers
    /// holding a lock inner to `Rank::Pool` after [`Self::install_free_buf`]).
    pub fn give_back_no_alloc(&mut self, va: u64, pages: usize) {
        if let Some(total) = pages.checked_add(1) {
            self.insert_coalesced(va, total, false);
        }
    }
}

/// A range of pages: its address and how many.
pub type Range = (u64, usize);

/// The index of the range of `live` (sorted by start, disjoint) that
/// holds all of the `pages` pages at `va`; `None` if none does. No
/// pages are held only by a range of no pages at `va`: a mapping of
/// nothing (an empty MDL) still took an address, and gives it back.
pub fn holder(live: &[Range], va: u64, pages: usize) -> Option<usize> {
    let end = va.checked_add(u64::try_from(pages).ok()?.checked_mul(PAGE_SIZE)?)?;
    let at = live
        .partition_point(|&(start, _)| start <= va)
        .checked_sub(1)?;
    let (start, length) = live[at];
    let held_end = start + length as u64 * PAGE_SIZE;
    let held = if pages == 0 {
        (start, length) == (va, 0)
    } else {
        end <= held_end
    };
    held.then_some(at)
}

/// What is left of the live `range` once the `pages` pages at `va`,
/// which it holds, are given back: the part before them and the part
/// after, each if not empty.
pub fn remainder(range: Range, va: u64, pages: usize) -> (Option<Range>, Option<Range>) {
    let (start, length) = range;
    let before = ((va - start) / PAGE_SIZE) as usize;
    let after = length - before - pages;
    let piece = |at: u64, n: usize| (n != 0).then_some((at, n));
    (
        piece(start, before),
        piece(va + pages as u64 * PAGE_SIZE, after),
    )
}

#[cfg(test)]
mod tests {

    const P: u64 = PAGE_SIZE;

    #[test]
    fn a_release_must_lie_wholly_in_one_live_range() {
        let live = [(0x1000 * P, 4), (0x2000 * P, 2)];
        assert_eq!(holder(&live, 0x1000 * P, 4), Some(0));
        assert_eq!(holder(&live, 0x1001 * P, 2), Some(0));
        assert_eq!(holder(&live, 0x2001 * P, 1), Some(1));
        // One page too many, before the first, between, and nothing.
        assert_eq!(holder(&live, 0x1000 * P, 5), None);
        assert_eq!(holder(&live, 0x0FFF * P, 1), None);
        assert_eq!(holder(&live, 0x1800 * P, 1), None);
        assert_eq!(holder(&live, 0x1001 * P, 0), None);
        assert_eq!(holder(&[], 0x1000 * P, 1), None);
        assert_eq!(holder(&live, u64::MAX - P, 4), None);
    }

    #[test]
    fn an_empty_range_handed_out_is_given_back_as_it_was() {
        // A mapping of no pages (an empty MDL) still takes an address.
        let live = [(0x1000 * P, 0), (0x1002 * P, 3)];
        assert_eq!(holder(&live, 0x1000 * P, 0), Some(0));
        assert_eq!(remainder(live[0], 0x1000 * P, 0), (None, None));
        // No pages anywhere else, nor a page of the empty range.
        assert_eq!(holder(&live, 0x1003 * P, 0), None);
        assert_eq!(holder(&live, 0x1000 * P, 1), None);
    }

    #[test]
    fn a_partial_release_leaves_the_pieces_around_it() {
        let range = (0x1000 * P, 6);
        assert_eq!(remainder(range, 0x1000 * P, 6), (None, None));
        assert_eq!(
            remainder(range, 0x1000 * P, 2),
            (None, Some((0x1002 * P, 4)))
        );
        assert_eq!(
            remainder(range, 0x1004 * P, 2),
            (Some((0x1000 * P, 4)), None)
        );
        assert_eq!(
            remainder(range, 0x1002 * P, 1),
            (Some((0x1000 * P, 2)), Some((0x1003 * P, 3)))
        );
    }
    use super::*;

    const BASE: u64 = 0xFFFF_F880_0000_0000;
    const PAGE: u64 = PAGE_SIZE;

    fn space(pages: u64) -> Space {
        Space::new(BASE, BASE + pages * PAGE)
    }

    #[test]
    fn fresh_ranges_are_separated_by_one_page() {
        let mut s = space(100);
        assert_eq!(s.take(2, PAGE), Some(BASE));
        // Two pages and the gap page.
        assert_eq!(s.take(1, PAGE), Some(BASE + 3 * PAGE));
        assert_eq!(s.take(5, PAGE), Some(BASE + 5 * PAGE));
        assert_eq!(s.take(1, PAGE), Some(BASE + 11 * PAGE));
    }

    #[test]
    fn a_range_is_aligned_as_asked_and_space_goes_on_after_it() {
        let mut s = space(1000);
        assert_eq!(s.take(1, PAGE), Some(BASE));
        // The next free byte is two pages in; a 64 KiB alignment skips
        // to the next multiple.
        let aligned = s.take(4, 0x1_0000).unwrap();
        assert_eq!(aligned, BASE + 0x1_0000);
        // Alignment padding `[BASE + 2*PAGE, aligned)` is reclaimed into the
        // coalescing free list so subsequent small allocations reuse it.
        assert_eq!(s.take(1, PAGE), Some(BASE + 2 * PAGE));
        // Already aligned: nothing is skipped.
        let mut s = space(1000);
        assert_eq!(s.take(4, 0x1_0000), Some(BASE));
    }

    #[test]
    fn a_stack_and_its_guard_are_one_aligned_range() {
        // What `mm::stack` asks for: twice the stack, at a multiple of
        // twice the stack.
        let stack = 0x8000;
        let mut s = space(1000);
        s.take(3, PAGE);
        let low = s.take(16, 2 * stack).unwrap();
        assert_eq!(low % (2 * stack), 0);
        assert!(low >= BASE + 4 * PAGE);
        let second = s.take(16, 2 * stack).unwrap();
        assert_eq!(second % (2 * stack), 0);
        assert!(second >= low + 17 * PAGE, "ranges overlap");
    }

    #[test]
    fn a_freed_range_is_reused_by_same_size_or_split_for_smaller() {
        let mut s = space(100);
        let a = s.take(3, PAGE).unwrap();
        let b = s.take(3, PAGE).unwrap();
        s.give_back(a, 3);
        // Exact-size match reuses `a` cleanly.
        assert_eq!(s.take(3, PAGE), Some(a));
        // A bigger request skips `a` once re-freed and takes fresh space.
        s.give_back(a, 3);
        let bigger = s.take(4, PAGE).unwrap();
        assert!(bigger > b);
        // A smaller request can split the freed 4-page interval `[a, a+4P)`.
        assert_eq!(s.take(2, PAGE), Some(a));
    }

    #[test]
    fn a_freed_range_is_reused_only_at_the_alignment_asked() {
        let mut s = space(1000);
        s.take(1, PAGE);
        // Two pages in: not a multiple of 64 KiB.
        let odd = s.take(4, PAGE).unwrap();
        assert_ne!(odd % 0x1_0000, 0);
        s.give_back(odd, 4);
        let aligned = s.take(4, 0x1_0000).unwrap();
        assert_ne!(aligned, odd);
        assert_eq!(aligned % 0x1_0000, 0);
        // It is still there for a caller that does not care.
        assert_eq!(s.take(4, PAGE), Some(odd));
        // And an aligned freed range does serve an aligned request.
        s.give_back(aligned, 4);
        assert_eq!(s.take(4, 0x1_0000), Some(aligned));
    }

    #[test]
    fn of_two_freed_ranges_each_is_reused() {
        let mut s = space(100);
        let a = s.take(2, PAGE).unwrap();
        let b = s.take(2, PAGE).unwrap();
        s.give_back(b, 2);
        s.give_back(a, 2);
        let mut got = [s.take(2, PAGE).unwrap(), s.take(2, PAGE).unwrap()];
        got.sort_unstable();
        assert_eq!(got, [a, b]);
    }

    #[test]
    fn the_region_ends_where_it_ends() {
        // Room for exactly one page and its gap, twice.
        let mut s = space(4);
        assert_eq!(s.take(1, PAGE), Some(BASE));
        assert_eq!(s.take(1, PAGE), Some(BASE + 2 * PAGE));
        assert_eq!(s.take(1, PAGE), None);
        // One page short of fitting.
        let mut s = space(4);
        assert_eq!(s.take(4, PAGE), None);
        // A failure uses nothing up.
        assert_eq!(s.take(3, PAGE), Some(BASE));
        assert_eq!(s.take(0, PAGE), None);
        // What was freed can still be had when fresh space is gone.
        s.give_back(BASE, 3);
        assert_eq!(s.take(3, PAGE), Some(BASE));
    }

    #[test]
    fn alignment_that_leaves_the_region_fails_and_uses_nothing() {
        let mut s = space(16);
        s.take(1, PAGE);
        assert_eq!(s.take(1, 1 << 30), None);
        assert_eq!(s.take(1, PAGE), Some(BASE + 2 * PAGE));
    }

    #[test]
    fn sizes_that_overflow_are_refused() {
        let mut s = Space::new(BASE, u64::MAX);
        assert_eq!(s.take(usize::MAX, PAGE), None);
        assert_eq!(s.take((u64::MAX / PAGE) as usize, PAGE), None);
        // The range would run past the top of the address space.
        let mut s = Space::new(u64::MAX - 2 * PAGE + 1, u64::MAX);
        assert_eq!(s.take(1, PAGE), None);
        assert_eq!(s.take(2, PAGE), None);
        // Rounding up to the alignment would.
        let mut s = Space::new(u64::MAX - PAGE, u64::MAX);
        assert_eq!(s.take(1, 1 << 40), None);
        assert_eq!(s.take(0, PAGE), None);
    }

    #[test]
    fn coalescing_free_list_never_loses_ranges_past_32() {
        // Allocate 100 ranges separated by live pinned sentinels so none can
        // coalesce, free all 100, and verify every single one is remembered
        // and reused (no 32-slot drop).
        let mut s = space(20_000);
        let mut freed = Vec::new();
        for _ in 0..100usize {
            let v = s.take(2, PAGE).unwrap();
            let _pin = s.take(1, PAGE).unwrap();
            freed.push(v);
        }
        let high_water = s.next;
        for &va in &freed {
            s.give_back(va, 2);
        }
        assert_eq!(s.free.len(), 100);
        let mut reused = Vec::new();
        for _ in 0..100usize {
            reused.push(s.take(2, PAGE).unwrap());
        }
        reused.sort_unstable();
        freed.sort_unstable();
        assert_eq!(reused, freed);
        assert_eq!(
            s.next, high_water,
            "bump pointer must not advance while free list serves"
        );
    }

    #[test]
    fn adjacent_freed_ranges_coalesce_and_rewind_next() {
        let mut s = space(100);
        let a = s.take(2, PAGE).unwrap(); // [0..3P)
        let b = s.take(2, PAGE).unwrap(); // [3P..6P)
        let pin = s.take(1, PAGE).unwrap(); // [6P..8P)
        // Free `a` and `b` out of order: they coalesce into [0..6P), serving a 5-page request.
        s.give_back(b, 2);
        s.give_back(a, 2);
        assert_eq!(s.free, alloc::vec![(a, 6)]);
        assert_eq!(s.take(5, PAGE), Some(a));
        assert!(s.free.is_empty());
        // Freeing everything rewinds `next` all the way back to `BASE`.
        s.give_back(a, 5);
        s.give_back(pin, 1);
        assert!(s.free.is_empty());
        assert_eq!(s.next, BASE);
    }

    #[test]
    fn three_way_coalesce_middle_split_and_no_alloc_buffer() {
        let mut s = space(200);
        // Pre-populate one free interval, then install a pre-allocated buffer
        // via `install_free_buf` (exercising copy-over + no-alloc operations).
        let p0 = s.take(1, PAGE).unwrap();
        let p1 = s.take(1, PAGE).unwrap();
        s.give_back(p0, 1);
        let mut buf = Vec::new();
        buf.try_reserve_exact(8).unwrap();
        s.install_free_buf(buf);
        assert_eq!(s.free.len(), 1);
        assert_eq!(s.take_no_alloc(1, PAGE), Some(p0));
        s.give_back_no_alloc(p1, 1);
        s.give_back_no_alloc(p0, 1);
        assert_eq!(s.next, BASE);

        // Build three adjacent ranges [a, b, c] + pinned sentinel so freeing
        // a, then c, then b exercises `(true, true)` 3-way coalescing.
        let a = s.take_no_alloc(7, PAGE).unwrap(); // [0..8P)
        let b = s.take_no_alloc(7, PAGE).unwrap(); // [8P..16P)
        let c = s.take_no_alloc(15, PAGE).unwrap(); // [16P..32P)
        let pin = s.take_no_alloc(1, PAGE).unwrap();
        s.give_back_no_alloc(a, 7);
        s.give_back_no_alloc(c, 15);
        assert_eq!(s.free.len(), 2);
        s.give_back_no_alloc(b, 7);
        assert_eq!(s.free, alloc::vec![(a, 32)]);

        // Request an aligned range right in the middle of `[a, a+32P)` to
        // exercise `(true, true)` prefix+suffix split, then prefix-only split,
        // plus skipping an interval too small or mis-aligned.
        let mid = s.take_no_alloc(3, 0x1_0000).unwrap(); // aligned at BASE (0x0) -> suffix only
        assert_eq!(mid, a);
        // Now free list is [(BASE+4P, 28)]. Ask for 64 KiB aligned (BASE+16P):
        // prefix `[BASE+4P, BASE+16P)` and suffix `[BASE+20P, BASE+32P)`.
        let middle = s.take_no_alloc(3, 0x1_0000).unwrap();
        assert_eq!(middle, BASE + 16 * PAGE);
        assert_eq!(s.free.len(), 2);
        // Prefix-only split: take the aligned tail `[BASE+8P, BASE+16P)` of
        // `[BASE+4P, BASE+16P)` (leaving prefix `[BASE+4P, BASE+8P)`).
        let aligned_end = s.take_no_alloc(7, 0x8000).unwrap();
        assert_eq!(aligned_end, BASE + 8 * PAGE);
        // Take the remaining prefix `[BASE+4P, BASE+8P)` and suffix `[BASE+20P, BASE+32P)`.
        let tail = s.take_no_alloc(11, PAGE).unwrap();
        assert_eq!(tail, BASE + 20 * PAGE);
        let rem_prefix = s.take_no_alloc(3, PAGE).unwrap();
        assert_eq!(rem_prefix, BASE + 4 * PAGE);
        assert!(s.free.is_empty());
        // Clean up everything and rewind `next`.
        s.give_back_no_alloc(mid, 3);
        s.give_back_no_alloc(middle, 3);
        s.give_back_no_alloc(tail, 11);
        s.give_back_no_alloc(aligned_end, 7);
        s.give_back_no_alloc(rem_prefix, 3);
        s.give_back_no_alloc(pin, 1);
        assert!(s.free.is_empty());
        assert_eq!(s.next, BASE);
    }
}
