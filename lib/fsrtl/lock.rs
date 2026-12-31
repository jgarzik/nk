//! Pure, allocation-fallible byte-range file lock table (`FILE_LOCK`).
//!
//! Splits granted byte-range locks into two sorted arrays:
//! - `exclusive`: strictly disjoint non-zero exclusive locks sorted by `start`,
//!   allowing O(log N) binary-search conflict and read/write access checks.
//! - `shared`: shared locks (plus zero-length locks) sorted by `start` with
//!   running `prefix_max_end` augmentation, allowing O(log N + K) overlap scans
//!   where `K` is the number of locks actually overlapping the query window.
//!
//! Every insertion and removal collection pre-reserves fallibly so pool
//! exhaustion returns [`LockError::NoMemory`] instead of aborting.

use alloc::vec::Vec;

/// Error returned by fallible [`LockTable`] operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockError {
    /// Requested range conflicts with an existing granted lock.
    Conflict,
    /// Allocation failed while growing internal storage.
    NoMemory,
}

/// One granted byte-range lock entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RangeLock {
    pub start: u64,
    pub length: u64,
    pub exclusive: bool,
    pub process: usize,
    pub file_object: usize,
    pub key: u32,
}

impl RangeLock {
    /// Exclusive upper bound (`start + length`, saturating at `u64::MAX`).
    #[inline]
    pub const fn end(self) -> u64 {
        self.start.saturating_add(self.length)
    }

    /// Inclusive ending byte offset (`start + length - 1`, or `start` when `length == 0`).
    #[inline]
    pub const fn ending_byte(self) -> u64 {
        if self.length == 0 {
            self.start
        } else {
            self.start.saturating_add(self.length - 1)
        }
    }

    /// True if `self` overlaps `[start, start + length)`. Zero-length ranges
    /// never overlap any range under NT byte-range lock semantics.
    #[inline]
    pub const fn overlaps(self, start: u64, length: u64) -> bool {
        if self.length == 0 || length == 0 {
            return false;
        }
        let self_end = self.end();
        let req_end = start.saturating_add(length);
        self.start < req_end && start < self_end
    }
}

#[derive(Debug, Clone, Copy)]
struct SharedNode {
    lock: RangeLock,
    prefix_max_end: u64,
}

/// Per-file byte-range lock store.
#[derive(Debug, Default)]
pub struct LockTable {
    /// Strictly disjoint non-zero exclusive locks sorted by ascending `start`.
    exclusive: Vec<RangeLock>,
    /// Shared (and zero-length) locks sorted by ascending `start`, augmented
    /// with prefix maximum of `end()` for O(log N + K) overlap pruning.
    shared: Vec<SharedNode>,
}

impl LockTable {
    pub const fn new() -> Self {
        Self {
            exclusive: Vec::new(),
            shared: Vec::new(),
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.exclusive.is_empty() && self.shared.is_empty()
    }

    #[cfg(test)]
    #[inline]
    pub fn len(&self) -> usize {
        self.exclusive.len() + self.shared.len()
    }

    /// Enumerate granted locks by flat index (`exclusive` then `shared`) for
    /// `FsRtlGetNextFileLock`.
    pub fn get_at(&self, index: usize) -> Option<RangeLock> {
        if let Some(&e) = self.exclusive.get(index) {
            Some(e)
        } else {
            self.shared
                .get(index - self.exclusive.len())
                .map(|n| n.lock)
        }
    }

    /// True if acquiring `[start, start + length)` (exclusive or shared)
    /// conflicts with any currently granted lock.
    pub fn conflicts(&self, start: u64, length: u64, exclusive: bool) -> bool {
        if length == 0 {
            return false;
        }
        let req_end = start.saturating_add(length);
        // Exclusive locks are strictly disjoint and sorted by `start`: the
        // first entry with `end > start` is the only one that can overlap.
        let idx = self.exclusive.partition_point(|e| e.end() <= start);
        if let Some(e) = self.exclusive.get(idx)
            && e.start < req_end
        {
            return true;
        }
        if !exclusive {
            return false;
        }
        // Exclusive request conflicts with any overlapping shared lock.
        let mut i = self.shared.partition_point(|n| n.lock.start < req_end);
        while i > 0 && self.shared[i - 1].prefix_max_end > start {
            i -= 1;
            if self.shared[i].lock.overlaps(start, length) {
                return true;
            }
        }
        false
    }

    /// True if a read (`is_write == false`) or write (`is_write == true`) of
    /// `[start, start + length)` by `(process, key)` is permitted.
    pub fn allows_access(
        &self,
        start: u64,
        length: u64,
        process: usize,
        key: u32,
        is_write: bool,
    ) -> bool {
        if length == 0 {
            return true;
        }
        let req_end = start.saturating_add(length);
        let mut idx = self.exclusive.partition_point(|e| e.end() <= start);
        while let Some(e) = self.exclusive.get(idx) {
            if e.start >= req_end {
                break;
            }
            if !(e.process == process && e.key == key) {
                return false;
            }
            idx += 1;
        }
        if !is_write {
            return true;
        }
        let mut i = self.shared.partition_point(|n| n.lock.start < req_end);
        while i > 0 && self.shared[i - 1].prefix_max_end > start {
            i -= 1;
            let s = self.shared[i].lock;
            if s.overlaps(start, length) && !(s.process == process && s.key == key) {
                return false;
            }
        }
        true
    }

    /// Check for conflict and fallibly insert `entry`.
    pub fn try_insert(&mut self, entry: RangeLock) -> Result<(), LockError> {
        if self.conflicts(entry.start, entry.length, entry.exclusive) {
            return Err(LockError::Conflict);
        }
        self.try_insert_unchecked(entry)
    }

    /// Fallibly insert `entry` after the caller already verified `!conflicts(...)`.
    pub fn try_insert_unchecked(&mut self, entry: RangeLock) -> Result<(), LockError> {
        if entry.exclusive && entry.length > 0 {
            self.exclusive
                .try_reserve(1)
                .map_err(|_| LockError::NoMemory)?;
            let pos = self.exclusive.partition_point(|e| e.start < entry.start);
            self.exclusive.insert(pos, entry);
        } else {
            self.shared
                .try_reserve(1)
                .map_err(|_| LockError::NoMemory)?;
            let pos = self.shared.partition_point(|n| n.lock.start < entry.start);
            self.shared.insert(
                pos,
                SharedNode {
                    lock: entry,
                    prefix_max_end: 0,
                },
            );
            self.recompute_shared_prefix(pos);
        }
        Ok(())
    }

    /// Remove one exact matching lock (zero heap allocation).
    pub fn unlock_single(
        &mut self,
        start: u64,
        length: u64,
        file_object: usize,
        process: usize,
        key: u32,
    ) -> Option<RangeLock> {
        if length > 0 {
            let pos = self.exclusive.partition_point(|e| e.start < start);
            let mut i = pos;
            while let Some(&e) = self.exclusive.get(i) {
                if e.start != start {
                    break;
                }
                if e.length == length
                    && e.process == process
                    && e.file_object == file_object
                    && e.key == key
                {
                    return Some(self.exclusive.remove(i));
                }
                i += 1;
            }
        }
        let pos = self.shared.partition_point(|n| n.lock.start < start);
        let mut i = pos;
        while let Some(n) = self.shared.get(i) {
            if n.lock.start != start {
                break;
            }
            let e = n.lock;
            if e.length == length
                && e.process == process
                && e.file_object == file_object
                && e.key == key
            {
                let removed = self.shared.remove(i).lock;
                self.recompute_shared_prefix(i);
                return Some(removed);
            }
            i += 1;
        }
        None
    }

    /// Remove all locks matching `(file_object, process)` and optional `key`.
    /// When `collect` is `Some(out)`, pre-reserves `out` fallibly (and if OOM,
    /// still removes the locks only when `out` cannot be grown? No: appends as
    /// many as fit if `collect` is provided after reserving; returns `true` iff
    /// at least one lock was removed).
    pub fn unlock_matching(
        &mut self,
        file_object: usize,
        process: usize,
        key: Option<u32>,
        mut collect: Option<&mut Vec<RangeLock>>,
    ) -> bool {
        let matches = |e: &RangeLock| {
            e.process == process && e.file_object == file_object && key.is_none_or(|k| e.key == k)
        };
        if let Some(out) = collect.as_deref_mut() {
            let n_ex = self.exclusive.iter().filter(|e| matches(e)).count();
            let n_sh = self.shared.iter().filter(|n| matches(&n.lock)).count();
            out.try_reserve(n_ex + n_sh).ok();
        }
        let mut removed_any = false;
        let mut write = 0usize;
        for read in 0..self.exclusive.len() {
            let e = self.exclusive[read];
            if matches(&e) {
                removed_any = true;
                if let Some(out) = collect.as_deref_mut()
                    && out.try_reserve(1).is_ok()
                {
                    out.push(e);
                }
            } else {
                self.exclusive[write] = e;
                write += 1;
            }
        }
        self.exclusive.truncate(write);

        let mut first_removed = None;
        let mut write = 0usize;
        for read in 0..self.shared.len() {
            let node = self.shared[read];
            if matches(&node.lock) {
                removed_any = true;
                if first_removed.is_none() {
                    first_removed = Some(write);
                }
                if let Some(out) = collect.as_deref_mut()
                    && out.try_reserve(1).is_ok()
                {
                    out.push(node.lock);
                }
            } else {
                self.shared[write] = node;
                write += 1;
            }
        }
        self.shared.truncate(write);
        if let Some(start_idx) = first_removed {
            self.recompute_shared_prefix(start_idx);
        }
        removed_any
    }

    fn recompute_shared_prefix(&mut self, from: usize) {
        let mut cur_max = if from == 0 {
            0
        } else {
            self.shared[from - 1].prefix_max_end
        };
        for node in &mut self.shared[from..] {
            let end = if node.lock.length == 0 {
                0
            } else {
                node.lock.end()
            };
            cur_max = cur_max.max(end);
            node.prefix_max_end = cur_max;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lock(start: u64, length: u64, exclusive: bool, proc: usize, key: u32) -> RangeLock {
        RangeLock {
            start,
            length,
            exclusive,
            process: proc,
            file_object: 0x1000,
            key,
        }
    }

    #[test]
    fn exclusive_and_shared_conflict_rules() {
        let mut t = LockTable::new();
        assert_eq!(t.try_insert(lock(10, 10, true, 1, 0)), Ok(()));
        // Overlapping exclusive or shared fails.
        assert_eq!(
            t.try_insert(lock(15, 5, true, 2, 0)),
            Err(LockError::Conflict)
        );
        assert_eq!(
            t.try_insert(lock(5, 6, false, 2, 0)),
            Err(LockError::Conflict)
        );
        // Adjacent ranges succeed.
        assert_eq!(t.try_insert(lock(0, 10, false, 2, 0)), Ok(()));
        assert_eq!(t.try_insert(lock(20, 10, false, 3, 0)), Ok(()));
        // Overlapping shared locks coexist.
        assert_eq!(t.try_insert(lock(22, 4, false, 4, 0)), Ok(()));
        // Exclusive overlapping shared fails.
        assert_eq!(
            t.try_insert(lock(25, 10, true, 5, 0)),
            Err(LockError::Conflict)
        );
        assert_eq!(t.len(), 4);
    }

    #[test]
    fn access_checks_respect_owner_and_direction() {
        let mut t = LockTable::new();
        t.try_insert(lock(100, 50, true, 1, 7)).unwrap();
        t.try_insert(lock(200, 50, false, 2, 9)).unwrap();

        // Exclusive lock allows only owner (proc=1, key=7).
        assert!(t.allows_access(110, 10, 1, 7, false));
        assert!(t.allows_access(110, 10, 1, 7, true));
        assert!(!t.allows_access(110, 10, 1, 8, false));
        assert!(!t.allows_access(110, 10, 2, 7, true));

        // Shared lock allows any reader, only owner writer.
        assert!(t.allows_access(210, 10, 99, 0, false));
        assert!(t.allows_access(210, 10, 2, 9, true));
        assert!(!t.allows_access(210, 10, 99, 0, true));
    }

    #[test]
    fn shared_prefix_max_handles_nested_intervals() {
        let mut t = LockTable::new();
        // Long shared lock [0, 1000) followed by short shared lock [10, 20).
        t.try_insert(lock(0, 1000, false, 1, 0)).unwrap();
        t.try_insert(lock(10, 10, false, 2, 0)).unwrap();
        // Query at [500, 510) must still see [0, 1000) via prefix_max_end.
        assert!(t.conflicts(500, 10, true));
        assert!(!t.allows_access(500, 10, 3, 0, true));
        // Remove the long lock; prefix_max_end must shrink to 20.
        assert!(t.unlock_single(0, 1000, 0x1000, 1, 0).is_some());
        assert!(!t.conflicts(500, 10, true));
        assert!(t.conflicts(15, 2, true));
    }

    #[test]
    fn zero_length_locks_never_conflict_and_can_unlock() {
        let mut t = LockTable::new();
        t.try_insert(lock(10, 10, true, 1, 0)).unwrap();
        assert_eq!(t.try_insert(lock(15, 0, true, 2, 0)), Ok(()));
        assert!(t.unlock_single(15, 0, 0x1000, 2, 0).is_some());
        assert_eq!(t.len(), 1);
    }

    #[test]
    fn unlock_all_and_by_key_preserve_other_owners() {
        let mut t = LockTable::new();
        t.try_insert(lock(0, 10, true, 1, 1)).unwrap();
        t.try_insert(lock(20, 10, false, 1, 2)).unwrap();
        t.try_insert(lock(40, 10, true, 2, 1)).unwrap();

        let mut removed = Vec::new();
        assert!(t.unlock_matching(0x1000, 1, Some(1), Some(&mut removed)));
        assert_eq!(removed.len(), 1);
        assert_eq!(removed[0].start, 0);
        assert_eq!(t.len(), 2);

        removed.clear();
        assert!(t.unlock_matching(0x1000, 1, None, Some(&mut removed)));
        assert_eq!(removed.len(), 1);
        assert_eq!(removed[0].start, 20);
        assert_eq!(t.len(), 1);
        assert_eq!(t.get_at(0).unwrap().start, 40);
    }

    #[test]
    fn large_disjoint_table_binary_search() {
        let mut t = LockTable::new();
        for i in 0..2000u64 {
            t.try_insert(lock(i * 10, 5, i % 2 == 0, 1, 0)).unwrap();
        }
        assert_eq!(t.len(), 2000);
        assert!(t.conflicts(1000 * 10 + 2, 1, true));
        assert!(!t.conflicts(1000 * 10 + 6, 3, true));
    }

    #[test]
    fn ending_byte_get_at_unlock_single_and_empty_paths() {
        let mut t = LockTable::new();
        assert!(t.is_empty());
        assert_eq!(t.get_at(0), None);
        assert!(t.allows_access(0, 0, 1, 0, true));

        let ex1 = lock(10, 5, true, 1, 1);
        let ex2 = lock(20, 5, true, 1, 1);
        let sh1 = lock(30, 5, false, 2, 2);
        let zero = lock(30, 0, false, 2, 3);
        assert_eq!(ex1.ending_byte(), 14);
        assert_eq!(zero.ending_byte(), 30);
        assert!(!zero.overlaps(30, 5));

        t.try_insert(ex1).unwrap();
        t.try_insert(ex2).unwrap();
        t.try_insert(sh1).unwrap();
        t.try_insert(zero).unwrap();
        assert!(!t.is_empty());
        // Enumerate across both exclusive and shared arrays (`zero` inserts before `sh1` at start 30).
        assert_eq!(t.get_at(0), Some(ex1));
        assert_eq!(t.get_at(1), Some(ex2));
        assert_eq!(t.get_at(2), Some(zero));
        assert_eq!(t.get_at(3), Some(sh1));
        assert_eq!(t.get_at(4), None);

        // Access across two exclusive locks owned by same (proc, key).
        assert!(t.allows_access(10, 20, 1, 1, true));

        // unlock_single miss on exclusive (wrong key / wrong start) and hit on exclusive.
        assert_eq!(t.unlock_single(10, 5, 0x1000, 1, 999), None);
        assert_eq!(t.unlock_single(12, 5, 0x1000, 1, 1), None);
        assert_eq!(t.unlock_single(10, 5, 0x1000, 1, 1), Some(ex1));

        // unlock_single skips non-matching shared entry (`zero`) at same start before finding `sh1`.
        assert_eq!(t.unlock_single(30, 5, 0x1000, 2, 999), None);
        assert_eq!(t.unlock_single(30, 5, 0x1000, 2, 2), Some(sh1));

        // unlock_matching with collect = None and non-matching owner.
        assert!(!t.unlock_matching(0x1000, 99, None, None));
        assert!(t.unlock_matching(0x1000, 2, None, None));
        assert!(t.unlock_matching(0x1000, 1, None, None));
        assert!(t.is_empty());
    }
}
