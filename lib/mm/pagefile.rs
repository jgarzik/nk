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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PagefileError {
    TooManyFiles,
    TooSmall,
    InvalidRange,
    InUse,
    NotFound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PagefileStats {
    pub count: usize,
    pub total_pages: u64,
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

    /// Extend the slot map up to `new_total_pages` (capped at `max_pages`).
    fn extend(&mut self, new_total_pages: u32) -> bool {
        if new_total_pages <= self.total_pages || new_total_pages > self.max_pages {
            return false;
        }
        let needed_words = (new_total_pages as usize).div_ceil(64);
        if needed_words > self.words.len() {
            self.words.resize(needed_words, 0);
        }
        self.total_pages = new_total_pages;
        true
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
    pub fn has_pagefile(&self) -> bool {
        self.slots.iter().any(Option::is_some)
    }

    /// Extend `pf_index` to `new_total_pages` (after backing file EOF grew).
    pub fn extend_pagefile(&mut self, pf_index: u8, new_total_pages: u32) -> bool {
        self.slots
            .get_mut(pf_index as usize)
            .and_then(Option::as_mut)
            .is_some_and(|m| m.extend(new_total_pages))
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
        for m in self.slots.iter().flatten() {
            count += 1;
            total_pages += u64::from(m.total_pages.saturating_sub(1));
        }
        PagefileStats {
            count,
            total_pages,
            used_pages: self.total_used,
            peak_used_pages: self.peak_used,
        }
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

        // Extend to 9 pages -> 4 new slots (5..=8).
        assert!(pool.extend_pagefile(pf, 9));
        let (p1, off1, len1) = pool.alloc_cluster(8).unwrap();
        assert_eq!((p1, off1, len1), (0, 5, 4));

        // Free all and remove cleanly.
        for s in 1..=8 {
            assert!(pool.free_slot(pf, s));
        }
        assert!(!pool.free_slot(pf, 0));
        assert!(!pool.free_slot(pf, 1));
        assert_eq!(pool.stats().used_pages, 0);
        assert_eq!(pool.stats().peak_used_pages, 8);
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
    fn edge_cases_extend_across_word_and_pin_unpin_hint() {
        let mut pool = PagefilePool::default();
        assert!(!pool.has_pagefile());
        assert_eq!(pool.remove_pagefile(0), Err(PagefileError::NotFound));
        assert_eq!(pool.remove_pagefile(16), Err(PagefileError::NotFound));
        assert!(!pool.free_slot(0, 1));
        assert!(!pool.free_slot(16, 1));
        assert!(!pool.pin_slot(0, 1));
        assert!(!pool.extend_pagefile(0, 8));

        // Add two pagefiles with same priority; alloc picks the one with more free pages.
        let pf0 = pool.add_pagefile(10, 128, 1).unwrap();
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

        // Extend rejections (shrinking, same size, > max_pages) and growth across 64-bit word.
        assert!(!pool.extend_pagefile(pf0, 10));
        assert!(!pool.extend_pagefile(pf0, 5));
        assert!(!pool.extend_pagefile(pf0, 129));
        assert!(pool.extend_pagefile(pf0, 80));
        assert_eq!(pool.stats().total_pages, (80 - 1) + (20 - 1));
        let st1 = pool.entry_stats(pf1).unwrap();
        assert_eq!(st1.total_pages, 19);
        assert_eq!(st1.used_pages, 3);
        assert_eq!(st1.peak_used_pages, 3);
        assert!(pool.free_slot(pf1, 1));
        let st1_after = pool.entry_stats(pf1).unwrap();
        assert_eq!(st1_after.used_pages, 2);
        assert_eq!(st1_after.peak_used_pages, 3);
    }
}
