//! Pure region-heap span allocator (`RegionSpans`) backing `RtlCreateHeap`
//! / `RtlAllocateHeap` / `RtlFreeHeap` region-backed heaps.
//!
//! Manages 16-byte-aligned allocations strictly inside `[0, reserved)` with
//! first-fit free-list reuse, bidirectional coalescing, and on-demand commit
//! planning.

use alloc::vec::Vec;

/// Alignment of every region-heap allocation.
pub const ALIGN: usize = 16;

/// One free byte span `[offset, offset + size)` inside a region heap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FreeSpan {
    pub offset: usize,
    pub size: usize,
}

/// One live byte span `[offset, offset + size)` inside a region heap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AllocSpan {
    pub offset: usize,
    pub size: usize,
}

/// Outcome of requesting an allocation from [`RegionSpans::try_alloc`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AllocAction {
    /// Allocated at `offset` within already-committed space.
    Allocated(usize),
    /// Caller must commit `[old_committed, new_committed)` via `CommitRoutine`,
    /// call [`RegionSpans::note_committed`], and retry.
    NeedCommit {
        old_committed: usize,
        new_committed: usize,
    },
    /// Out of reserved space or out of metadata memory.
    OutOfMemory,
}

/// Checked alignment round-up to a multiple of `align`.
#[inline]
pub fn align_up(v: usize, align: usize) -> Option<usize> {
    v.checked_next_multiple_of(align)
}

/// Pure span table for one region-backed kernel heap.
pub struct RegionSpans {
    pub reserved: usize,
    pub committed: usize,
    pub cursor: usize,
    pub has_commit_routine: bool,
    pub free_list: Vec<FreeSpan>,
    pub live: Vec<AllocSpan>,
}

impl RegionSpans {
    pub const fn new(
        reserved: usize,
        committed: usize,
        cursor: usize,
        has_commit_routine: bool,
    ) -> Self {
        Self {
            reserved,
            committed,
            cursor,
            has_commit_routine,
            free_list: Vec::new(),
            live: Vec::new(),
        }
    }

    /// Record that pages up to `new_committed` are now committed.
    pub fn note_committed(&mut self, new_committed: usize) {
        if new_committed > self.committed {
            self.committed = new_committed.min(self.reserved);
        }
    }

    /// Allocate an aligned block of `alloc_size` bytes (already rounded up to
    /// [`ALIGN`]).
    pub fn try_alloc(&mut self, alloc_size: usize) -> AllocAction {
        // 1. First-fit from coalesced free list.
        if let Some(pos) = self.free_list.iter().position(|f| f.size >= alloc_size) {
            if self.live.try_reserve(1).is_err() {
                return AllocAction::OutOfMemory;
            }
            let span = self.free_list.swap_remove(pos);
            if span.size > alloc_size {
                self.insert_free_coalesced(span.offset + alloc_size, span.size - alloc_size);
            }
            self.live.push(AllocSpan {
                offset: span.offset,
                size: alloc_size,
            });
            return AllocAction::Allocated(span.offset);
        }

        // 2. Bump from cursor; plan commit if crossing `committed`.
        let Some(offset) = align_up(self.cursor, ALIGN) else {
            return AllocAction::OutOfMemory;
        };
        let Some(end) = offset.checked_add(alloc_size) else {
            return AllocAction::OutOfMemory;
        };
        if end > self.reserved {
            return AllocAction::OutOfMemory;
        }
        if end > self.committed {
            let new_committed =
                align_up(end, 0x1000).map_or(self.reserved, |n| n.min(self.reserved));
            if self.has_commit_routine {
                return AllocAction::NeedCommit {
                    old_committed: self.committed,
                    new_committed,
                };
            }
            self.committed = new_committed;
        }
        if self.live.try_reserve(1).is_err() {
            return AllocAction::OutOfMemory;
        }
        self.cursor = end;
        self.live.push(AllocSpan {
            offset,
            size: alloc_size,
        });
        AllocAction::Allocated(offset)
    }

    /// Free the live allocation starting at `offset` (relative to region base).
    /// Returns `true` if `offset` was within `[0, reserved)`.
    pub fn free_offset(&mut self, offset: usize) -> bool {
        if offset >= self.reserved {
            return false;
        }
        if let Some(pos) = self.live.iter().position(|a| a.offset == offset) {
            let span = self.live.swap_remove(pos);
            self.insert_free_coalesced(span.offset, span.size);
        }
        true
    }

    /// Insert `[offset, offset + size)` into `free_list`, coalescing with any
    /// adjacent free spans so repeated alloc/free cycles do not fragment.
    pub fn insert_free_coalesced(&mut self, mut offset: usize, mut size: usize) {
        let mut i = 0;
        while i < self.free_list.len() {
            let f_offset = self.free_list[i].offset;
            let f_size = self.free_list[i].size;
            if f_offset.checked_add(f_size) == Some(offset) {
                offset = f_offset;
                size += f_size;
                self.free_list.swap_remove(i);
            } else if offset.checked_add(size) == Some(f_offset) {
                size += f_size;
                self.free_list.swap_remove(i);
            } else {
                i += 1;
            }
        }
        if self.free_list.try_reserve(1).is_ok() {
            self.free_list.push(FreeSpan { offset, size });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_fit_coalescing_and_commit_growth() {
        let mut spans = RegionSpans::new(0x4000, 0x1000, 0, true);
        assert_eq!(spans.try_alloc(0x800), AllocAction::Allocated(0));
        assert_eq!(spans.try_alloc(0x800), AllocAction::Allocated(0x800));
        assert_eq!(
            spans.try_alloc(0x400),
            AllocAction::NeedCommit {
                old_committed: 0x1000,
                new_committed: 0x2000,
            }
        );
        spans.note_committed(0x2000);
        assert_eq!(spans.try_alloc(0x400), AllocAction::Allocated(0x1000));

        // Free both adjacent 0x800 blocks; they must coalesce into one 0x1000 span.
        assert!(spans.free_offset(0));
        assert!(spans.free_offset(0x800));
        assert_eq!(spans.free_list.len(), 1);
        assert_eq!(
            spans.free_list[0],
            FreeSpan {
                offset: 0,
                size: 0x1000
            }
        );
        // Reallocate a 0xC00 block out of the coalesced span, leaving 0x400 free.
        assert_eq!(spans.try_alloc(0xC00), AllocAction::Allocated(0));
        assert_eq!(
            spans.free_list,
            vec![FreeSpan {
                offset: 0xC00,
                size: 0x400
            }]
        );
        // Overflowing size returns OutOfMemory cleanly.
        assert_eq!(align_up(usize::MAX, ALIGN), None);
        assert_eq!(spans.try_alloc(0x10000), AllocAction::OutOfMemory);
        assert_eq!(spans.try_alloc(usize::MAX), AllocAction::OutOfMemory);

        // Exact-size reuse consumes the free span without splitting.
        assert_eq!(spans.try_alloc(0x400), AllocAction::Allocated(0xC00));
        assert!(spans.free_list.is_empty());

        // `note_committed` with `<= committed` is a no-op.
        spans.note_committed(0x1000);
        assert_eq!(spans.committed, 0x2000);

        // `free_offset` out of reserved range returns false; unknown in-range returns true.
        assert!(!spans.free_offset(0x4000));
        assert!(spans.free_offset(0x1800));

        // Coalescing in both directions (bridging two non-adjacent free blocks)
        // and auto-commit (`has_commit_routine = false`).
        let mut auto = RegionSpans::new(0x4000, 0x1000, 0, false);
        assert_eq!(auto.try_alloc(0x800), AllocAction::Allocated(0));
        assert_eq!(auto.try_alloc(0x800), AllocAction::Allocated(0x800));
        assert_eq!(auto.try_alloc(0x800), AllocAction::Allocated(0x1000));
        assert_eq!(auto.committed, 0x2000);
        // Free outer blocks first (non-adjacent -> 2 entries), then middle to bridge.
        assert!(auto.free_offset(0x1000));
        assert!(auto.free_offset(0));
        assert_eq!(auto.free_list.len(), 2);
        assert!(auto.free_offset(0x800));
        assert_eq!(
            auto.free_list,
            vec![FreeSpan {
                offset: 0,
                size: 0x1800
            }]
        );

        // Overflowing cursor alignment returns OutOfMemory.
        let mut bad_cursor = RegionSpans::new(usize::MAX, usize::MAX, usize::MAX, false);
        assert_eq!(bad_cursor.try_alloc(16), AllocAction::OutOfMemory);
    }
}
