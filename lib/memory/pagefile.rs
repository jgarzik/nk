//! Pure paging-file slot and cluster allocator (up to 16 pagefiles, matching
//! Windows' 4-bit `PageFileLow` field in `_MMPTE_SOFTWARE`).
//!
//! Page 0 of every pagefile is permanently reserved so every handed-out
//! `page_offset` is `>= 1`, allowing `PageFileHigh == 0` in `UserSwPte` to
//! distinguish `DemandZero` from `Pagefile` unambiguously.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

/// Maximum simultaneous paging files supported by Windows x64 PTE encoding.
pub const MAX_PAGEFILES: usize = 16;

/// Minimum growth increment when extending a paging file past its current size
/// (1 MiB = 256 × 4 KiB pages, clamped to `max_pages`).
pub const MIN_GROW_PAGES: u32 = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PagefileError {
    TooManyFiles,
    TooSmall,
    InvalidRange,
    InUse,
    NotFound,
    OutOfMemory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PagefileStats {
    pub count: usize,
    pub total_pages: u64,
    pub max_pages: u64,
    pub used_pages: u64,
    pub peak_used_pages: u64,
}

/// Per-file usage snapshot returned by [`PagefilePool::entry_stats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PagefileEntryStats {
    pub index: u8,
    pub total_pages: u32,
    pub used_pages: u32,
    pub peak_used_pages: u32,
}

/// Bitmap allocator for one paging file. Bit = 1 means allocated/reserved.
struct SlotMap {
    total_pages: u32,
    max_pages: u32,
    used_pages: u32,
    peak_used_pages: u32,
    priority: u32,
    /// Next-fit scan hint (in 4 KiB pages, always `>= 1`).
    hint: u32,
    words: Vec<u64>,
    /// Active in-flight page-in pins: `page_offset -> (pin_count, pending_free)`.
    /// While `pin_count > 0`, the slot remains set in `words` and counted in
    /// `used_pages` so it cannot be recycled (preventing PTE ABA races) nor
    /// can the pagefile be removed until every in-flight read finishes.
    pins: BTreeMap<u32, (u32, bool)>,
}

impl SlotMap {
    fn new(initial_pages: u32, max_pages: u32, priority: u32) -> Self {
        let nwords = (initial_pages as usize).div_ceil(64);
        let mut words = vec![0u64; nwords];
        // Reserve page 0 permanently so every allocated slot has offset >= 1.
        if !words.is_empty() {
            words[0] |= 1;
        }
        Self {
            total_pages: initial_pages,
            max_pages,
            used_pages: 0,
            peak_used_pages: 0,
            priority,
            hint: 1,
            words,
            pins: BTreeMap::new(),
        }
    }

    /// Remaining growth headroom in 4 KiB pages (`max_pages - total_pages`).
    fn growable_pages(&self) -> u32 {
        self.max_pages.saturating_sub(self.total_pages)
    }

    /// Compute the next target total size (in 4 KiB pages) when extending for
    /// at least `needed_pages`, using chunked growth (`max(needed_pages,
    /// total_pages / 4, MIN_GROW_PAGES)`) clamped to `max_pages`.
    fn next_growth_target(&self, needed_pages: u32) -> Option<u32> {
        if self.total_pages >= self.max_pages {
            return None;
        }
        let delta = needed_pages.max(self.total_pages / 4).max(MIN_GROW_PAGES);
        let target = self.total_pages.saturating_add(delta).min(self.max_pages);
        (target > self.total_pages).then_some(target)
    }

    /// Extend the bitmap up to `new_total_pages` (<= `max_pages`), returning
    /// the number of newly added pages. Idempotent if `new_total_pages <=
    /// total_pages`.
    fn extend(&mut self, new_total_pages: u32) -> Result<u32, PagefileError> {
        if new_total_pages > self.max_pages {
            return Err(PagefileError::InvalidRange);
        }
        if new_total_pages <= self.total_pages {
            return Ok(0);
        }
        let nwords = (new_total_pages as usize).div_ceil(64);
        if nwords > self.words.len() {
            self.words
                .try_reserve(nwords - self.words.len())
                .map_err(|_| PagefileError::OutOfMemory)?;
            self.words.resize(nwords, 0);
        }
        let old_total = self.total_pages;
        self.total_pages = new_total_pages;
        if self.free_pages() == new_total_pages - old_total {
            self.hint = old_total;
        }
        Ok(new_total_pages - old_total)
    }

    fn is_set(&self, page: u32) -> bool {
        let w = (page / 64) as usize;
        let b = page % 64;
        (self.words[w] & (1u64 << b)) != 0
    }

    fn set(&mut self, page: u32) {
        let w = (page / 64) as usize;
        let b = page % 64;
        self.words[w] |= 1u64 << b;
    }

    fn clear(&mut self, page: u32) {
        let w = (page / 64) as usize;
        let b = page % 64;
        self.words[w] &= !(1u64 << b);
    }

    fn free_pages(&self) -> u32 {
        self.total_pages.saturating_sub(1 + self.used_pages)
    }

    /// Allocate a contiguous run of `1..=max_count` free slots starting at `>= 1`.
    fn alloc_cluster(&mut self, max_count: usize) -> Option<(u32, usize)> {
        if max_count == 0 || self.free_pages() == 0 {
            return None;
        }
        let limit = self.total_pages;
        let start_scan = self.hint.clamp(1, limit.saturating_sub(1).max(1));
        for pass in 0..2 {
            let (lo, hi) = if pass == 0 {
                (start_scan, limit)
            } else {
                (1, start_scan)
            };
            let mut p = lo;
            while p < hi {
                if !self.is_set(p) {
                    let mut len = 1usize;
                    while len < max_count
                        && p + (len as u32) < limit
                        && !self.is_set(p + len as u32)
                    {
                        len += 1;
                    }
                    for k in 0..len {
                        self.set(p + k as u32);
                    }
                    self.used_pages += len as u32;
                    if self.used_pages > self.peak_used_pages {
                        self.peak_used_pages = self.used_pages;
                    }
                    let next = p + len as u32;
                    self.hint = if next < limit { next } else { 1 };
                    return Some((p, len));
                }
                p += 1;
            }
        }
        None
    }

    /// Pin an allocated slot (`page >= 1`) so concurrent `free_slot` defers
    /// recycling it until every matching [`unpin_slot`] runs.
    fn pin_slot(&mut self, page: u32) -> bool {
        if page == 0 || page >= self.total_pages || !self.is_set(page) {
            return false;
        }
        let entry = self.pins.entry(page).or_insert((0, false));
        entry.0 = entry.0.saturating_add(1);
        true
    }

    /// Release one in-flight pin on `page`. Returns `true` if the last pin
    /// dropped and a deferred `free_slot` was finalized (bitmap cleared).
    fn unpin_slot(&mut self, page: u32) -> bool {
        let Some(entry) = self.pins.get_mut(&page) else {
            return false;
        };
        if entry.0 > 1 {
            entry.0 -= 1;
            return false;
        }
        let pending_free = entry.1;
        self.pins.remove(&page);
        if pending_free && page != 0 && page < self.total_pages && self.is_set(page) {
            self.clear(page);
            self.used_pages = self.used_pages.saturating_sub(1);
            if page < self.hint {
                self.hint = page;
            }
            return true;
        }
        false
    }

    /// Release one previously allocated slot (`page >= 1`). Returns `true` if
    /// the slot was actually cleared from the bitmap immediately; if pinned by
    /// an in-flight read, marks it `pending_free` and returns `false` so
    /// `total_used` is decremented when the last [`unpin_slot`] clears it.
    fn free_slot(&mut self, page: u32) -> (bool, bool) {
        if page == 0 || page >= self.total_pages || !self.is_set(page) {
            return (false, false);
        }
        if let Some(entry) = self.pins.get_mut(&page) {
            if entry.1 {
                return (false, false);
            }
            entry.1 = true;
            return (true, false);
        }
        self.clear(page);
        self.used_pages = self.used_pages.saturating_sub(1);
        if page < self.hint {
            self.hint = page;
        }
        (true, true)
    }
}

/// Manages up to [`MAX_PAGEFILES`] paging files and their slot bitmaps.
pub struct PagefilePool {
    slots: [Option<SlotMap>; MAX_PAGEFILES],
    total_used: u64,
    peak_used: u64,
}

impl Default for PagefilePool {
    fn default() -> Self {
        Self::new()
    }
}

/// Back off a failed paging-file growth target (`attempted_pages`) by halving
/// the delta above `current_pages` down to `min_needed_pages.max(1)`.
///
/// Returns `None` once the smallest useful step has already been tried so the
/// caller can fall back to the next paging file.
pub fn halve_growth_target(
    current_pages: u32,
    attempted_pages: u32,
    min_needed_pages: u32,
) -> Option<u32> {
    let min_step = min_needed_pages.max(1);
    let step = attempted_pages.saturating_sub(current_pages);
    if step <= min_step {
        return None;
    }
    let next_step = (step / 2).max(min_step);
    Some(current_pages.saturating_add(next_step))
}

impl PagefilePool {
    pub const fn new() -> Self {
        Self {
            slots: [const { None }; MAX_PAGEFILES],
            total_used: 0,
            peak_used: 0,
        }
    }

    /// Register a new paging file with `[initial_pages, max_pages]` 4 KiB pages.
    /// Returns its `pf_index` (`0..16`).
    pub fn add_pagefile(
        &mut self,
        initial_pages: u32,
        max_pages: u32,
        priority: u32,
    ) -> Result<u8, PagefileError> {
        if initial_pages < 2 {
            return Err(PagefileError::TooSmall);
        }
        if max_pages < initial_pages {
            return Err(PagefileError::InvalidRange);
        }
        let Some(idx) = self.slots.iter().position(Option::is_none) else {
            return Err(PagefileError::TooManyFiles);
        };
        self.slots[idx] = Some(SlotMap::new(initial_pages, max_pages, priority));
        Ok(idx as u8)
    }

    /// Select the best paging file below its `max_pages` limit (excluding any
    /// indices set in `skip_mask`) and compute its current and next target
    /// sizes in 4 KiB pages: `(pf_index, current_pages, target_total_pages)`.
    /// Prefers lower priority number, then greater remaining growth headroom.
    pub fn plan_extend(&self, needed_pages: u32, skip_mask: u16) -> Option<(u8, u32, u32)> {
        let mut best: Option<(usize, u32, u32)> = None;
        for (i, slot) in self.slots.iter().enumerate() {
            if skip_mask & (1u16 << i) != 0 {
                continue;
            }
            if let Some(m) = slot {
                let headroom = m.growable_pages();
                if headroom == 0 {
                    continue;
                }
                let better = match best {
                    None => true,
                    Some((_, b_prio, b_headroom)) => {
                        m.priority < b_prio || (m.priority == b_prio && headroom > b_headroom)
                    }
                };
                if better {
                    best = Some((i, m.priority, headroom));
                }
            }
        }
        let (idx, _, _) = best?;
        let map = self.slots[idx].as_ref()?;
        let target = map.next_growth_target(needed_pages)?;
        Some((idx as u8, map.total_pages, target))
    }

    /// Extend paging file `pf_index`'s slot bitmap to `new_total_pages`
    /// (called after the backing file's EOF has been extended on disk).
    pub fn extend_pagefile(
        &mut self,
        pf_index: u8,
        new_total_pages: u32,
    ) -> Result<u32, PagefileError> {
        let Some(Some(map)) = self.slots.get_mut(pf_index as usize) else {
            return Err(PagefileError::NotFound);
        };
        map.extend(new_total_pages)
    }

    /// Remove a paging file when none of its slots are in use.
    pub fn remove_pagefile(&mut self, pf_index: u8) -> Result<(), PagefileError> {
        let Some(slot) = self.slots.get_mut(pf_index as usize) else {
            return Err(PagefileError::NotFound);
        };
        let Some(map) = slot.as_ref() else {
            return Err(PagefileError::NotFound);
        };
        if map.used_pages != 0 {
            return Err(PagefileError::InUse);
        }
        *slot = None;
        Ok(())
    }

    /// True if at least one paging file is registered.
    #[cfg(test)]
    pub fn has_pagefile(&self) -> bool {
        self.slots.iter().any(Option::is_some)
    }

    /// Allocate a contiguous run of `1..=max_count` pages in the best available
    /// pagefile (preferring lower priority number, then most free pages).
    /// Returns `(pf_index, first_page_offset, count)`.
    pub fn alloc_cluster(&mut self, max_count: usize) -> Option<(u8, u32, usize)> {
        let mut best: Option<(usize, u32, u32)> = None;
        for (i, slot) in self.slots.iter().enumerate() {
            if let Some(m) = slot {
                let free = m.free_pages();
                if free == 0 {
                    continue;
                }
                let better = match best {
                    None => true,
                    Some((_, b_prio, b_free)) => {
                        m.priority < b_prio || (m.priority == b_prio && free > b_free)
                    }
                };
                if better {
                    best = Some((i, m.priority, free));
                }
            }
        }
        let (idx, _, _) = best?;
        let map = self.slots[idx].as_mut()?;
        let (first, count) = map.alloc_cluster(max_count)?;
        self.total_used += count as u64;
        if self.total_used > self.peak_used {
            self.peak_used = self.total_used;
        }
        Some((idx as u8, first, count))
    }

    /// Allocate a single swap slot `(pf_index, page_offset)`.
    #[cfg(test)]
    pub fn alloc_slot(&mut self) -> Option<(u8, u32)> {
        let (pf, off, _) = self.alloc_cluster(1)?;
        Some((pf, off))
    }

    /// Pin an allocated swap slot during an in-flight disk page-in so it cannot
    /// be recycled by a concurrent decommit or swap-out until [`unpin_slot`].
    pub fn pin_slot(&mut self, pf_index: u8, page_offset: u32) -> bool {
        self.slots
            .get_mut(pf_index as usize)
            .and_then(Option::as_mut)
            .is_some_and(|map| map.pin_slot(page_offset))
    }

    /// Release an in-flight pin acquired by [`pin_slot`], finalizing any
    /// deferred free once the last pin drops.
    pub fn unpin_slot(&mut self, pf_index: u8, page_offset: u32) {
        if let Some(Some(map)) = self.slots.get_mut(pf_index as usize)
            && map.unpin_slot(page_offset)
        {
            self.total_used = self.total_used.saturating_sub(1);
        }
    }

    /// Free a previously allocated swap slot (or defer recycling if pinned).
    pub fn free_slot(&mut self, pf_index: u8, page_offset: u32) -> bool {
        let Some(Some(map)) = self.slots.get_mut(pf_index as usize) else {
            return false;
        };
        let (accepted, cleared_now) = map.free_slot(page_offset);
        if cleared_now {
            self.total_used = self.total_used.saturating_sub(1);
        }
        accepted
    }

    /// Per-file usage statistics for `SystemPageFileInformation`.
    pub fn entry_stats(&self, pf_index: u8) -> Option<PagefileEntryStats> {
        let m = self.slots.get(pf_index as usize)?.as_ref()?;
        Some(PagefileEntryStats {
            index: pf_index,
            total_pages: m.total_pages.saturating_sub(1),
            used_pages: m.used_pages,
            peak_used_pages: m.peak_used_pages,
        })
    }

    /// Aggregate statistics across all active paging files.
    pub fn stats(&self) -> PagefileStats {
        let mut count = 0usize;
        let mut total_pages = 0u64;
        let mut max_pages = 0u64;
        for m in self.slots.iter().flatten() {
            count += 1;
            total_pages += u64::from(m.total_pages.saturating_sub(1));
            max_pages += u64::from(m.max_pages.saturating_sub(1));
        }
        PagefileStats {
            count,
            total_pages,
            max_pages,
            used_pages: self.total_used,
            peak_used_pages: self.peak_used,
        }
    }

    /// Total remaining usable growth headroom across all active paging files.
    #[cfg(test)]
    pub fn growable_pages(&self) -> u64 {
        let st = self.stats();
        st.max_pages.saturating_sub(st.total_pages)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_sizes_and_slot_zero_reserved() {
        let mut pool = PagefilePool::new();
        assert_eq!(pool.add_pagefile(1, 4, 0), Err(PagefileError::TooSmall));
        assert_eq!(pool.add_pagefile(8, 4, 0), Err(PagefileError::InvalidRange));

        let pf = pool.add_pagefile(5, 16, 0).unwrap();
        assert_eq!(pf, 0);
        // 5 total pages minus reserved page 0 = 4 usable slots (1..=4).
        let (p0, off, len) = pool.alloc_cluster(16).unwrap();
        assert_eq!((p0, off, len), (0, 1, 4));
        assert!(pool.alloc_slot().is_none());
        assert_eq!(pool.remove_pagefile(pf), Err(PagefileError::InUse));

        // Free all and remove cleanly.
        for s in 1..=4 {
            assert!(pool.free_slot(pf, s));
        }
        assert!(!pool.free_slot(pf, 0));
        assert!(!pool.free_slot(pf, 1));
        assert_eq!(pool.stats().used_pages, 0);
        assert_eq!(pool.stats().peak_used_pages, 4);
        assert_eq!(pool.remove_pagefile(pf), Ok(()));
    }

    #[test]
    fn enforces_max_16_pagefiles_and_priority() {
        let mut pool = PagefilePool::new();
        for i in 0..MAX_PAGEFILES {
            let idx = pool.add_pagefile(4, 4, (MAX_PAGEFILES - i) as u32).unwrap();
            assert_eq!(idx as usize, i);
        }
        assert_eq!(pool.add_pagefile(4, 4, 0), Err(PagefileError::TooManyFiles));
        // Lowest priority value (1) lives at slot 15.
        let (pf, off) = pool.alloc_slot().unwrap();
        assert_eq!(pf, 15);
        assert_eq!(off, 1);
    }

    #[test]
    fn pinned_slot_is_not_recycled_until_last_unpin() {
        let mut pool = PagefilePool::new();
        // 3 total pages -> 2 usable slots: 1 and 2.
        let pf = pool.add_pagefile(3, 3, 0).unwrap();
        let (p0, off0) = pool.alloc_slot().unwrap();
        assert_eq!((p0, off0), (pf, 1));

        // Two concurrent page-in faults pin slot 1.
        assert!(pool.pin_slot(pf, 1));
        assert!(pool.pin_slot(pf, 1));

        // Decommit or winning fault frees slot 1 while both reads are in flight.
        assert!(pool.free_slot(pf, 1));
        // Duplicate free while pending_free is rejected.
        assert!(!pool.free_slot(pf, 1));
        // Slot 1 MUST NOT be recycled; next allocation must pick slot 2.
        assert_eq!(pool.alloc_slot(), Some((pf, 2)));
        assert_eq!(pool.alloc_slot(), None);
        assert_eq!(pool.stats().used_pages, 2);

        // First unpin still leaves one reader active; slot 1 still held.
        pool.unpin_slot(pf, 1);
        assert_eq!(pool.alloc_slot(), None);
        assert_eq!(pool.remove_pagefile(pf), Err(PagefileError::InUse));

        // Second unpin finalizes the deferred free -> slot 1 is now reusable.
        pool.unpin_slot(pf, 1);
        assert_eq!(pool.stats().used_pages, 1);
        assert_eq!(pool.alloc_slot(), Some((pf, 1)));
    }

    #[test]
    fn edge_cases_and_pin_unpin_hint() {
        let mut pool = PagefilePool::default();
        assert!(!pool.has_pagefile());
        assert_eq!(pool.remove_pagefile(0), Err(PagefileError::NotFound));
        assert_eq!(pool.remove_pagefile(16), Err(PagefileError::NotFound));
        assert!(!pool.free_slot(0, 1));
        assert!(!pool.free_slot(16, 1));
        assert!(!pool.pin_slot(0, 1));

        // Add two pagefiles with same priority; alloc picks the one with more free pages.
        pool.add_pagefile(10, 128, 1).unwrap();
        let pf1 = pool.add_pagefile(20, 20, 1).unwrap();
        assert!(pool.has_pagefile());
        assert_eq!(pool.alloc_cluster(0), None);
        let (picked, first, count) = pool.alloc_cluster(2).unwrap();
        assert_eq!((picked, first, count), (pf1, 1, 2));

        // Freeing a slot below the current hint pulls hint back down.
        assert!(pool.free_slot(pf1, 1));
        assert_eq!(pool.alloc_slot(), Some((pf1, 1)));

        // Pin/unpin edge cases: invalid slot, unpinned slot, unpin without free,
        // and deferred free pulling hint down on last unpin.
        assert!(!pool.pin_slot(pf1, 0));
        assert!(!pool.pin_slot(pf1, 99));
        assert!(!pool.pin_slot(pf1, 5)); // not allocated
        pool.unpin_slot(pf1, 5); // not pinned: no-op
        assert!(pool.pin_slot(pf1, 1));
        pool.unpin_slot(pf1, 1); // unpinned without pending_free
        assert_eq!(pool.stats().used_pages, 2);

        // Pin slot 1 while hint > 1, defer-free slot 1, then unpin so hint rewinds.
        assert_eq!(pool.alloc_slot(), Some((pf1, 3)));
        assert!(pool.pin_slot(pf1, 1));
        assert!(pool.free_slot(pf1, 1));
        pool.unpin_slot(pf1, 1);
        assert_eq!(pool.alloc_slot(), Some((pf1, 1)));

        assert_eq!(pool.stats().total_pages, (10 - 1) + (20 - 1));
        let st1 = pool.entry_stats(pf1).unwrap();
        assert_eq!(st1.total_pages, 19);
        assert_eq!(st1.used_pages, 3);
        assert_eq!(st1.peak_used_pages, 3);
        assert!(pool.free_slot(pf1, 1));
        let st1_after = pool.entry_stats(pf1).unwrap();
        assert_eq!(st1_after.used_pages, 2);
        assert_eq!(st1_after.peak_used_pages, 3);
    }

    #[test]
    fn dynamic_extension_grows_in_chunks_up_to_max() {
        let mut pool = PagefilePool::new();
        // Two pagefiles: pf0 (prio 1, 10..=10, fixed), pf1 (prio 2, 512..=2048),
        // pf2 (prio 2, 512..=4096, more headroom than pf1).
        let pf0 = pool.add_pagefile(10, 10, 1).unwrap();
        let pf1 = pool.add_pagefile(512, 2048, 2).unwrap();
        let pf2 = pool.add_pagefile(512, 4096, 2).unwrap();

        // pf0 cannot grow; pf2 beats pf1 at same priority due to larger headroom.
        // 25% of 512 = 128 < MIN_GROW_PAGES (256), so chunk is 256 -> 768.
        assert_eq!(
            pool.plan_extend(16, 0),
            Some((pf2, 512, 512 + MIN_GROW_PAGES))
        );
        // Skipping pf2 falls back to pf1 (e.g. when pf2's volume is full).
        assert_eq!(
            pool.plan_extend(16, 1u16 << pf2),
            Some((pf1, 512, 512 + MIN_GROW_PAGES))
        );
        // Halving a failed step shrinks delta down to needed before giving up.
        assert_eq!(halve_growth_target(2000, 2500, 16), Some(2250));
        assert_eq!(halve_growth_target(2000, 2020, 16), Some(2016));
        assert_eq!(halve_growth_target(2000, 2016, 16), None);
        assert_eq!(halve_growth_target(2000, 2001, 0), None);
        assert_eq!(pool.extend_pagefile(pf2, 768), Ok(256));
        // Idempotent if another caller already reached >= target.
        assert_eq!(pool.extend_pagefile(pf2, 768), Ok(0));
        assert_eq!(pool.extend_pagefile(pf2, 600), Ok(0));
        // Rejects growth beyond max_pages and unknown indices.
        assert_eq!(
            pool.extend_pagefile(pf0, 11),
            Err(PagefileError::InvalidRange)
        );
        assert_eq!(pool.extend_pagefile(15, 100), Err(PagefileError::NotFound));
        assert_eq!(pool.extend_pagefile(99, 100), Err(PagefileError::NotFound));

        // Exhaust pf0, then grow pf1 via a single-file pool and allocate across
        // the old/new boundary (crossing 64-page bitmap word boundaries).
        let mut single = PagefilePool::new();
        let pf = single.add_pagefile(64, 160, 0).unwrap();
        let (_, off, len) = single.alloc_cluster(64).unwrap();
        assert_eq!((off, len), (1, 63));
        assert_eq!(single.alloc_cluster(1), None);
        // Growth clamped to max_pages (160).
        assert_eq!(single.plan_extend(16, 0), Some((pf, 64, 160)));
        assert_eq!(single.extend_pagefile(pf, 160), Ok(96));
        assert_eq!(single.stats().total_pages, 159);
        let (p_ext, off_ext, len_ext) = single.alloc_cluster(16).unwrap();
        assert_eq!((p_ext, off_ext, len_ext), (pf, 64, 16));
        // Once at max_pages, plan_extend returns None.
        assert_eq!(single.plan_extend(1, 0), None);
        // Larger file (> 1024 pages): 25% beats MIN_GROW_PAGES.
        let mut big = PagefilePool::new();
        let pfb = big.add_pagefile(2000, 10000, 0).unwrap();
        assert_eq!(big.plan_extend(16, 0), Some((pfb, 2000, 2500)));
        // Requested cluster larger than 25% and MIN_GROW_PAGES drives delta.
        assert_eq!(big.plan_extend(800, 0), Some((pfb, 2000, 2800)));
        let _ = (pf0, pf1, pf2);
    }

    #[test]
    fn stats_track_max_pages_and_growable_headroom() {
        let mut pool = PagefilePool::new();
        assert_eq!(pool.growable_pages(), 0);
        let pf0 = pool.add_pagefile(512, 2048, 0).unwrap();
        let pf1 = pool.add_pagefile(256, 1024, 1).unwrap();
        let st = pool.stats();
        assert_eq!(st.count, 2);
        assert_eq!(st.total_pages, 511 + 255);
        assert_eq!(st.max_pages, 2047 + 1023);
        assert_eq!(pool.growable_pages(), (2048 - 512) + (1024 - 256));

        assert_eq!(pool.extend_pagefile(pf0, 1024), Ok(512));
        assert_eq!(pool.growable_pages(), (2048 - 1024) + (1024 - 256));
        assert_eq!(pool.remove_pagefile(pf1), Ok(()));
        assert_eq!(pool.stats().max_pages, 2047);
        assert_eq!(pool.growable_pages(), 1024);
    }
}
