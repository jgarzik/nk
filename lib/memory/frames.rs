//! Physical frame allocator: one bit per 4 KiB frame.
//!
//! Next-fit over a bitmap with a cursor (`next_hint`) and word-level
//! `trailing_ones` scanning for single-frame allocations, plus contiguous
//! runs for callers that need them (page tables need one frame; driver
//! images and pool arenas need many).

use crate::lib::memory::PAGE_SIZE;
use crate::lib::memory::addr::{Pa, PageCount, Pfn};

/// A bitmap over frames `0..nframes`. A set bit means "in use".
pub struct FrameBitmap<'a> {
    bits: &'a mut [u64],
    nframes: PageCount,
    free: PageCount,
    /// Next-fit scan cursor (in frames) to avoid O(n) rescan from frame 0.
    next_hint: u64,
}

impl<'a> FrameBitmap<'a> {
    /// Words of storage needed to track `nframes` frames.
    pub fn words_for(nframes: PageCount) -> usize {
        nframes.raw().div_ceil(64) as usize
    }

    /// A bitmap in which every frame starts out in use. Call
    /// [`release`](Self::release) for each range of usable RAM.
    pub fn new(bits: &'a mut [u64], nframes: PageCount) -> Self {
        let nframes = PageCount::new(nframes.raw().min(bits.len() as u64 * 64));
        bits.fill(u64::MAX);
        Self {
            bits,
            nframes,
            free: PageCount::ZERO,
            next_hint: 0,
        }
    }

    fn used(&self, pfn: Pfn) -> bool {
        let raw = pfn.raw();
        self.bits[(raw / 64) as usize] & 1 << (raw % 64) != 0
    }

    pub fn free_frames(&self) -> PageCount {
        self.free
    }

    /// Whether frame `pfn` is free: false for frames beyond the bitmap.
    pub fn is_free(&self, pfn: Pfn) -> bool {
        pfn.raw() < self.nframes.raw() && !self.used(pfn)
    }

    /// Build a bitmask covering `[lo_bit, hi_bit_excl)` inside one 64-bit word.
    #[inline]
    fn word_mask(lo_bit: u32, hi_bit_excl: u32) -> u64 {
        let hi = if hi_bit_excl == 64 {
            u64::MAX
        } else {
            (1u64 << hi_bit_excl) - 1
        };
        hi & !((1u64 << lo_bit) - 1)
    }

    /// Mark `count` frames starting at `pfn` free. Frames beyond the
    /// bitmap, and frames already free, are ignored.
    pub fn release(&mut self, pfn: Pfn, count: PageCount) {
        let start = pfn.raw();
        let end = start.saturating_add(count.raw()).min(self.nframes.raw());
        if start >= end {
            return;
        }
        let first_w = (start / 64) as usize;
        let last_w = ((end - 1) / 64) as usize;
        let lo_bit = (start % 64) as u32;
        let hi_bit = ((end - 1) % 64) as u32 + 1;
        let mut freed = 0u64;
        if first_w == last_w {
            let mask = Self::word_mask(lo_bit, hi_bit);
            let old = self.bits[first_w];
            freed = u64::from((old & mask).count_ones());
            self.bits[first_w] = old & !mask;
        } else {
            let first_mask = Self::word_mask(lo_bit, 64);
            let old_first = self.bits[first_w];
            freed += u64::from((old_first & first_mask).count_ones());
            self.bits[first_w] = old_first & !first_mask;
            for word in &mut self.bits[first_w + 1..last_w] {
                freed += u64::from(word.count_ones());
                *word = 0;
            }
            let last_mask = Self::word_mask(0, hi_bit);
            let old_last = self.bits[last_w];
            freed += u64::from((old_last & last_mask).count_ones());
            self.bits[last_w] = old_last & !last_mask;
        }
        self.free = PageCount::new(self.free.raw() + freed);
    }

    /// Mark `count` frames starting at `pfn` in use (for memory someone
    /// else already occupies). Frames already in use are ignored.
    pub fn reserve(&mut self, pfn: Pfn, count: PageCount) {
        let start = pfn.raw();
        let end = start.saturating_add(count.raw()).min(self.nframes.raw());
        if start >= end {
            return;
        }
        let first_w = (start / 64) as usize;
        let last_w = ((end - 1) / 64) as usize;
        let lo_bit = (start % 64) as u32;
        let hi_bit = ((end - 1) % 64) as u32 + 1;
        let mut taken = 0u64;
        if first_w == last_w {
            let mask = Self::word_mask(lo_bit, hi_bit);
            let old = self.bits[first_w];
            taken = u64::from(((!old) & mask).count_ones());
            self.bits[first_w] = old | mask;
        } else {
            let first_mask = Self::word_mask(lo_bit, 64);
            let old_first = self.bits[first_w];
            taken += u64::from(((!old_first) & first_mask).count_ones());
            self.bits[first_w] = old_first | first_mask;
            for word in &mut self.bits[first_w + 1..last_w] {
                taken += u64::from((!*word).count_ones());
                *word = u64::MAX;
            }
            let last_mask = Self::word_mask(0, hi_bit);
            let old_last = self.bits[last_w];
            taken += u64::from(((!old_last) & last_mask).count_ones());
            self.bits[last_w] = old_last | last_mask;
        }
        self.free = PageCount::new(self.free.raw() - taken);
    }

    /// Allocate `count` contiguous frames using next-fit from `next_hint`.
    /// Returns the first frame number.
    pub fn alloc(&mut self, count: PageCount) -> Option<Pfn> {
        let n = count.raw();
        let nframes = self.nframes.raw();
        if n == 0 || n > self.free.raw() || nframes == 0 {
            return None;
        }
        let hint = self.next_hint % nframes;
        if n == 1 {
            let nwords = Self::words_for(self.nframes);
            let start_word = (hint / 64) as usize;
            let start_bit = (hint % 64) as u32;
            // First word, masking bits below `start_bit` as used.
            let first_masked = self.bits[start_word] | ((1u64 << start_bit) - 1);
            if first_masked != u64::MAX {
                let pfn = (start_word as u64) * 64 + u64::from(first_masked.trailing_ones());
                if pfn < nframes {
                    let p = Pfn::new(pfn);
                    self.reserve(p, PageCount::ONE);
                    self.next_hint = (pfn + 1) % nframes;
                    return Some(p);
                }
            }
            for step in 1..=nwords {
                let w = (start_word + step) % nwords;
                let word = self.bits[w];
                if word != u64::MAX {
                    let pfn = (w as u64) * 64 + u64::from(word.trailing_ones());
                    if pfn < nframes {
                        let p = Pfn::new(pfn);
                        self.reserve(p, PageCount::ONE);
                        self.next_hint = (pfn + 1) % nframes;
                        return Some(p);
                    }
                }
            }
            return None;
        }
        // Contiguous multi-frame allocations scan downward from the top of RAM
        // so single-frame page-fault churn at the low end never fragments large
        // contiguous runs (hive loads, pool arenas, large pool allocations).
        let mut end = nframes;
        while end >= n {
            let start = end - n;
            if end % 64 == 0 && self.bits[((end / 64) - 1) as usize] == u64::MAX {
                end -= 64;
                continue;
            }
            match (start..end).rfind(|&p| self.used(Pfn::new(p))) {
                Some(busy) => end = busy,
                None => {
                    let p = Pfn::new(start);
                    self.reserve(p, count);
                    return Some(p);
                }
            }
        }
        None
    }

    /// Return frames from [`alloc`](Self::alloc). Returns false, changing
    /// nothing, if any of them is not currently allocated (a double free).
    pub fn dealloc(&mut self, pfn: Pfn, count: PageCount) -> bool {
        let start = pfn.raw();
        let end = start.saturating_add(count.raw());
        if end > self.nframes.raw() || (start..end).any(|p| !self.used(Pfn::new(p))) {
            return false;
        }
        self.release(pfn, count);
        if count == PageCount::ONE && start < self.next_hint {
            self.next_hint = start;
        }
        true
    }

    /// Allocate `count` contiguous frames where `within` allows: the
    /// lowest such run. Returns the first frame number.
    pub fn alloc_within(&mut self, count: PageCount, within: &Within) -> Option<Pfn> {
        let n = count.raw();
        if n == 0 || n > self.free.raw() {
            return None;
        }
        let align = within.align.raw().max(1);
        let boundary = within.boundary.raw();
        // The last frame a run may hold.
        let top = within.highest.raw().min(self.nframes.raw().checked_sub(1)?);
        let mut start = within.lowest.raw().checked_next_multiple_of(align)?;
        while start.checked_add(n - 1)? <= top {
            let last = start + n - 1;
            if boundary != 0 && start / boundary != last / boundary {
                // The run would cross a boundary: begin at it instead.
                start = (last / boundary * boundary).checked_next_multiple_of(align)?;
                continue;
            }
            if start.is_multiple_of(64) && self.bits[(start / 64) as usize] == u64::MAX {
                start = (start + 64).checked_next_multiple_of(align)?;
                continue;
            }
            match (start..=last).find(|&p| self.used(Pfn::new(p))) {
                Some(busy) => start = (busy + 1).checked_next_multiple_of(align)?,
                None => {
                    let p = Pfn::new(start);
                    self.reserve(p, count);
                    return Some(p);
                }
            }
        }
        None
    }
}

/// Where a run of frames may lie in physical memory, in frame numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Within {
    /// The lowest frame the run may hold.
    pub lowest: Pfn,
    /// The highest frame the run may hold.
    pub highest: Pfn,
    /// The run begins at a multiple of this many frames; 0 and 1 both
    /// mean any frame.
    pub align: PageCount,
    /// The run does not cross a multiple of this many frames; 0 for no
    /// such boundary. A run longer than the boundary cannot be had.
    pub boundary: PageCount,
}

impl Within {
    /// Anywhere.
    #[cfg(test)]
    pub const ANYWHERE: Self = Self {
        lowest: Pfn::ZERO,
        highest: Pfn::new(u64::MAX),
        align: PageCount::ONE,
        boundary: PageCount::ZERO,
    };

    /// The frames whose every byte lies in the physical addresses
    /// `lowest..=highest`, with the run not crossing a multiple of
    /// `boundary` bytes (0 for none) and beginning at a multiple of
    /// `align` bytes. `None` if no whole frame lies in the range, or a
    /// boundary or alignment is not a whole number of frames.
    pub fn bytes(lowest: Pa, highest: Pa, boundary: u64, align: u64) -> Option<Self> {
        if !boundary.is_multiple_of(PAGE_SIZE) || !align.is_multiple_of(PAGE_SIZE) {
            return None;
        }
        let first = lowest.raw().div_ceil(PAGE_SIZE);
        // The frame holding `highest` counts only if `highest` is its
        // last byte.
        let end = highest
            .raw()
            .checked_add(1)
            .map_or(u64::MAX / PAGE_SIZE + 1, |e| e / PAGE_SIZE);
        if first >= end {
            return None;
        }
        Some(Self {
            lowest: Pfn::new(first),
            highest: Pfn::new(end - 1),
            align: PageCount::from_bytes_floor(align),
            boundary: PageCount::from_bytes_floor(boundary),
        })
    }
}

/// Frames below 1 MiB are never allocated: legacy firmware and devices
/// make assumptions about that range that are not worth discovering.
pub const LOW_RESERVED_FRAMES: PageCount = PageCount::new(256);

/// Why the frame allocator cannot be set up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayoutError {
    /// The memory map has no usable memory.
    NoMemory,
    /// No usable region can hold the bitmap and still have a frame left.
    NoRoom,
}

/// How the frame allocator is laid out over a machine's usable memory:
/// how many frames the bitmap tracks, and where the bitmap itself lives.
/// Usable memory is given as `(physical address, pages)` regions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    /// Frames tracked: up to the end of the highest usable region.
    pub nframes: PageCount,
    /// The bitmap's size, in 64-bit words.
    pub words: usize,
    /// Frames the bitmap occupies.
    pub bitmap_frames: PageCount,
    /// Physical address of the bitmap: the start of the largest usable
    /// region.
    pub home: Pa,
}

/// Visit each maximal contiguous `(Pa, PageCount)` sub-run of `usable` that
/// does not overlap any region in `excluded`, with zero heap allocation.
///
/// Excluded ranges are conservatively rounded outward to whole 4 KiB pages so
/// any frame even partially covered by a reserved/MMIO/loader descriptor is
/// never handed to the frame allocator or used to host the frame bitmap.
pub fn for_each_clean_run<I, J, E, F>(usable: I, excluded: E, mut visit: F)
where
    I: IntoIterator<Item = (Pa, PageCount)>,
    J: IntoIterator<Item = (Pa, PageCount)>,
    E: Fn() -> J,
    F: FnMut(Pa, PageCount),
{
    const MAX_STACK_EXCLUDED: usize = 256;

    let excluded_bounds = |phys: Pa, pages: PageCount| -> Option<(u64, u64)> {
        if pages.raw() == 0 {
            return None;
        }
        let ex_start = phys.raw() / PAGE_SIZE;
        let bytes = pages.raw().saturating_mul(PAGE_SIZE);
        let ex_end = phys.raw().saturating_add(bytes).div_ceil(PAGE_SIZE);
        (ex_end > ex_start).then_some((ex_start, ex_end))
    };

    // Fast path: collect, sort, and merge up to `MAX_STACK_EXCLUDED` excluded
    // ranges on the stack once (zero heap allocation), turning the per-usable
    // scan from O(U * E^2) into O(E log E + U log E).
    let mut stack = [(0u64, 0u64); MAX_STACK_EXCLUDED];
    let mut len = 0usize;
    let mut overflow = false;
    for (ex_phys, ex_pages) in excluded() {
        let Some(bounds) = excluded_bounds(ex_phys, ex_pages) else {
            continue;
        };
        if len == MAX_STACK_EXCLUDED {
            overflow = true;
            break;
        }
        stack[len] = bounds;
        len += 1;
    }

    if !overflow {
        stack[..len].sort_unstable_by_key(|&(s, _)| s);
        let mut merged_len = 0usize;
        for i in 0..len {
            let (s, e) = stack[i];
            if merged_len > 0 && s <= stack[merged_len - 1].1 {
                stack[merged_len - 1].1 = stack[merged_len - 1].1.max(e);
            } else {
                stack[merged_len] = (s, e);
                merged_len += 1;
            }
        }
        let merged = &stack[..merged_len];
        for (phys, pages) in usable {
            let start = phys.pfn().raw();
            let end = start.saturating_add(pages.raw());
            let mut cursor = start;
            let mut idx = merged.partition_point(|&(_, ex_end)| ex_end <= cursor);
            while cursor < end {
                while idx < merged.len() && merged[idx].1 <= cursor {
                    idx += 1;
                }
                if idx < merged.len() && merged[idx].0 <= cursor {
                    cursor = merged[idx].1;
                    idx += 1;
                    continue;
                }
                let next_cut = if idx < merged.len() && merged[idx].0 < end {
                    merged[idx].0
                } else {
                    end
                };
                visit(Pfn::new(cursor).pa(), PageCount::new(next_cut - cursor));
                cursor = next_cut;
            }
        }
        return;
    }

    // Fallback when more than `MAX_STACK_EXCLUDED` excluded ranges exist.
    for (phys, pages) in usable {
        let start = phys.pfn().raw();
        let end = start.saturating_add(pages.raw());
        let mut cursor = start;
        while cursor < end {
            // Skip past all excluded ranges covering `cursor`, looping until
            // fixed point to handle adjacent or overlapping excluded entries.
            loop {
                let mut advanced = false;
                for (ex_phys, ex_pages) in excluded() {
                    let Some((ex_start, ex_end)) = excluded_bounds(ex_phys, ex_pages) else {
                        continue;
                    };
                    if ex_start <= cursor && cursor < ex_end {
                        cursor = ex_end;
                        advanced = true;
                        if cursor >= end {
                            break;
                        }
                    }
                }
                if !advanced || cursor >= end {
                    break;
                }
            }
            if cursor >= end {
                break;
            }
            let mut next_cut = end;
            for (ex_phys, ex_pages) in excluded() {
                let Some((ex_start, _)) = excluded_bounds(ex_phys, ex_pages) else {
                    continue;
                };
                if ex_start > cursor && ex_start < next_cut {
                    next_cut = ex_start;
                }
            }
            visit(Pfn::new(cursor).pa(), PageCount::new(next_cut - cursor));
            cursor = next_cut;
        }
    }
}

impl Layout {
    /// Lay the allocator out over `usable`.
    #[cfg(test)]
    pub fn of(usable: impl Iterator<Item = (Pa, PageCount)>) -> Result<Self, LayoutError> {
        Self::of_excluding(usable, core::iter::empty)
    }

    /// Lay the allocator out over `usable`, excluding any frames overlapped by
    /// `excluded` (such as overlapping firmware-reserved, MMIO, or loader
    /// descriptors).
    pub fn of_excluding<J>(
        usable: impl Iterator<Item = (Pa, PageCount)>,
        excluded: impl Fn() -> J,
    ) -> Result<Self, LayoutError>
    where
        J: IntoIterator<Item = (Pa, PageCount)>,
    {
        let mut saw_any = false;
        let (mut top, mut largest) = (None::<u64>, (Pa::ZERO, PageCount::ZERO));
        for_each_clean_run(
            usable.inspect(|_| saw_any = true),
            excluded,
            |phys, pages| {
                let end = phys.pfn().raw().saturating_add(pages.raw());
                top = Some(top.map_or(end, |t| t.max(end)));
                // Of regions equally large, the last.
                if pages >= largest.1 {
                    largest = (phys, pages);
                }
            },
        );
        if !saw_any {
            return Err(LayoutError::NoMemory);
        }
        let nframes = PageCount::new(top.ok_or(LayoutError::NoRoom)?);
        let words = FrameBitmap::words_for(nframes);
        let bitmap_frames = PageCount::from_bytes_ceil(words as u64 * 8);
        if largest.1 <= bitmap_frames {
            return Err(LayoutError::NoRoom);
        }
        Ok(Self {
            nframes,
            words,
            bitmap_frames,
            home: largest.0,
        })
    }

    /// Build the bitmap in `bits`, the storage at [`Layout::home`]: the
    /// frames of `usable` are free, except those the bitmap occupies and
    /// the low ones nothing may have.
    #[cfg(test)]
    pub fn build<'a>(
        &self,
        bits: &'a mut [u64],
        usable: impl Iterator<Item = (Pa, PageCount)>,
    ) -> FrameBitmap<'a> {
        self.build_excluding(bits, usable, core::iter::empty)
    }

    /// Build the bitmap in `bits`, freeing only frames in `usable` that do not
    /// overlap any region in `excluded`.
    pub fn build_excluding<'a, J>(
        &self,
        bits: &'a mut [u64],
        usable: impl Iterator<Item = (Pa, PageCount)>,
        excluded: impl Fn() -> J,
    ) -> FrameBitmap<'a>
    where
        J: IntoIterator<Item = (Pa, PageCount)>,
    {
        let mut frames = FrameBitmap::new(bits, self.nframes);
        for_each_clean_run(usable, excluded, |phys, pages| {
            frames.release(phys.pfn(), pages);
        });
        frames.reserve(self.home.pfn(), self.bitmap_frames);
        frames.reserve(Pfn::ZERO, LOW_RESERVED_FRAMES);
        frames
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(n: u64) -> Pfn {
        Pfn::new(n)
    }

    fn c(n: u64) -> PageCount {
        PageCount::new(n)
    }

    fn all_free(bits: &mut [u64]) -> FrameBitmap<'_> {
        let frames = c(bits.len() as u64 * 64);
        let mut f = FrameBitmap::new(bits, frames);
        f.release(Pfn::ZERO, frames);
        f
    }

    #[test]
    fn a_run_within_a_range_is_the_lowest_that_fits() {
        let mut bits = [0u64; 4];
        let mut f = all_free(&mut bits);
        let range = |lowest, highest| Within {
            lowest: p(lowest),
            highest: p(highest),
            ..Within::ANYWHERE
        };
        assert_eq!(f.alloc_within(c(4), &range(100, 200)), Some(p(100)));
        assert_eq!(f.alloc_within(c(4), &range(100, 200)), Some(p(104)));
        // The highest frame is one the run may hold, and the last it may.
        assert_eq!(f.alloc_within(c(2), &range(199, 200)), Some(p(199)));
        assert_eq!(f.alloc_within(c(1), &range(199, 200)), None);
        assert_eq!(f.alloc_within(c(3), &range(201, 202)), None);
        // Past the end of memory there is nothing.
        assert_eq!(f.alloc_within(c(1), &range(256, 300)), None);
        assert_eq!(f.alloc_within(c(2), &range(255, 300)), None);
        assert_eq!(f.alloc_within(c(1), &range(255, 300)), Some(p(255)));
        // Anywhere: as `alloc`.
        assert_eq!(f.alloc_within(c(8), &Within::ANYWHERE), Some(p(0)));
        assert_eq!(f.alloc_within(c(0), &Within::ANYWHERE), None);
        assert_eq!(f.free_frames(), c(256 - 4 - 4 - 2 - 1 - 8));
        assert!(f.dealloc(p(100), c(4)));
        assert_eq!(f.alloc_within(c(4), &range(90, 200)), Some(p(90)));
    }

    #[test]
    fn a_run_within_a_range_skips_frames_in_use() {
        let mut bits = [0u64; 2];
        let mut f = all_free(&mut bits);
        f.reserve(p(10), c(1));
        f.reserve(p(13), c(1));
        let from = |lowest| Within {
            lowest: p(lowest),
            ..Within::ANYWHERE
        };
        assert_eq!(f.alloc_within(c(3), &from(8)), Some(p(14)));
        assert_eq!(f.alloc_within(c(2), &from(8)), Some(p(8)));
        assert_eq!(f.alloc_within(c(2), &from(8)), Some(p(11)));
        // More than is free anywhere.
        assert_eq!(f.alloc_within(c(200), &Within::ANYWHERE), None);
    }

    #[test]
    fn a_run_begins_at_its_alignment() {
        let mut bits = [0u64; 2];
        let mut f = all_free(&mut bits);
        let aligned = |lowest, align| Within {
            lowest: p(lowest),
            align: c(align),
            ..Within::ANYWHERE
        };
        assert_eq!(f.alloc_within(c(1), &aligned(1, 16)), Some(p(16)));
        // 16 is taken: the next multiple.
        assert_eq!(f.alloc_within(c(3), &aligned(1, 16)), Some(p(32)));
        assert_eq!(f.alloc_within(c(1), &aligned(33, 4)), Some(p(36)));
        // An alignment of zero is none.
        assert_eq!(f.alloc_within(c(1), &aligned(5, 0)), Some(p(5)));
        // No aligned run below the top.
        let top = Within {
            lowest: p(113),
            highest: p(127),
            align: c(16),
            boundary: c(0),
        };
        assert_eq!(f.alloc_within(c(1), &top), None);
        assert_eq!(f.alloc_within(c(1), &aligned(u64::MAX, 16)), None);
    }

    #[test]
    fn a_run_does_not_cross_its_boundary() {
        let mut bits = [0u64; 2];
        let mut f = all_free(&mut bits);
        let bounded = |lowest, boundary| Within {
            lowest: p(lowest),
            boundary: c(boundary),
            ..Within::ANYWHERE
        };
        // 14..18 would cross 16: the run begins at the boundary.
        assert_eq!(f.alloc_within(c(4), &bounded(14, 16)), Some(p(16)));
        // 12..16 ends at the boundary without crossing it.
        assert_eq!(f.alloc_within(c(4), &bounded(12, 16)), Some(p(12)));
        // A run as long as the boundary fits exactly between two.
        assert_eq!(f.alloc_within(c(16), &bounded(20, 16)), Some(p(32)));
        // One longer than the boundary crosses wherever it lies.
        assert_eq!(f.alloc_within(c(17), &bounded(0, 16)), None);
        // Boundary and alignment together.
        let both = Within {
            lowest: p(49),
            highest: Pfn::new(u64::MAX),
            align: c(2),
            boundary: c(8),
        };
        assert_eq!(f.alloc_within(c(6), &both), Some(p(50)));
        assert_eq!(f.alloc_within(c(6), &both), Some(p(56)));
        assert_eq!(f.alloc_within(c(8), &both), Some(p(64)));
    }

    #[test]
    fn a_range_of_addresses_is_the_frames_wholly_inside_it() {
        let w = |lowest, highest, boundary, align| {
            Within::bytes(Pa::new(lowest), Pa::new(highest), boundary, align)
        };
        // Below 4 GiB: frames 0 to 0xFFFFF.
        assert_eq!(
            w(0, 0xFFFF_FFFF, 0, PAGE_SIZE),
            Some(Within {
                lowest: p(0),
                highest: p(0xF_FFFF),
                align: c(1),
                boundary: c(0)
            })
        );
        // A highest address inside a frame leaves that frame out; a
        // lowest address inside one leaves that one out too.
        assert_eq!(
            w(0x1001, 0x4FFE, 0x1_0000, 0x2000),
            Some(Within {
                lowest: p(2),
                highest: p(3),
                align: c(2),
                boundary: c(16)
            })
        );
        assert_eq!(
            w(0x1000, 0x1FFF, 0, 0).map(|w| (w.lowest, w.highest)),
            Some((p(1), p(1)))
        );
        assert_eq!(w(0x1000, 0x1FFE, 0, 0), None);
        assert_eq!(w(0x2000, 0x1000, 0, 0), None);
        // The top of the address space is a highest address like another.
        assert_eq!(
            w(0, u64::MAX, 0, 0).map(|w| w.highest),
            Some(p(u64::MAX / PAGE_SIZE))
        );
        // Boundaries and alignments are whole frames.
        assert_eq!(w(0, u64::MAX, 0x1800, 0), None);
        assert_eq!(w(0, u64::MAX, 0, 0x800), None);
    }

    #[test]
    fn a_run_is_refused_when_the_free_frames_are_not_adjacent() {
        let mut bits = [0u64; 2];
        let mut f = FrameBitmap::new(&mut bits, c(128));
        // Every other frame of the first sixteen.
        for pfn in (0..16).step_by(2) {
            f.release(p(pfn), c(1));
        }
        assert_eq!(f.free_frames(), c(8));
        // Eight frames are free and no two of them touch.
        assert_eq!(f.alloc(c(2)), None);
        assert_eq!(f.alloc(c(8)), None);
        assert_eq!(f.free_frames(), c(8), "a refused run takes nothing");
        assert_eq!(f.alloc(c(1)), Some(p(0)));
        // A run that ends with the bitmap is found; one that would have
        // to go past its end is not.
        f.release(p(126), c(2));
        assert_eq!(f.alloc(c(3)), None);
        assert_eq!(f.alloc(c(2)), Some(p(126)));
    }

    const MIB: u64 = 1 << 20;

    fn regions(list: &[(u64, u64)]) -> impl Iterator<Item = (Pa, PageCount)> + '_ {
        list.iter().map(|&(a, n)| (Pa::new(a), PageCount::new(n)))
    }

    #[test]
    fn the_bitmap_tracks_up_to_the_top_of_usable_memory() {
        // 1 MiB at 1 MiB, and 64 MiB at 16 MiB.
        let layout = Layout::of(regions(&[(MIB, 256), (16 * MIB, 16384)])).unwrap();
        assert_eq!(layout.nframes, c(80 * MIB / PAGE_SIZE));
        assert_eq!(layout.words, 320);
        // 320 words are 2560 bytes: one frame.
        assert_eq!(layout.bitmap_frames, c(1));
        assert_eq!(layout.home, Pa::new(16 * MIB));
        // The order of the regions does not change the top.
        let reversed = Layout::of(regions(&[(16 * MIB, 16384), (MIB, 256)])).unwrap();
        assert_eq!(reversed, layout);
    }

    #[test]
    fn the_bitmap_grows_a_frame_for_every_128_mib() {
        // 4096 bytes of bitmap track 32768 frames: 128 MiB.
        let frames = 128 * MIB / PAGE_SIZE;
        assert_eq!(
            Layout::of(regions(&[(0, frames)])).unwrap().bitmap_frames,
            c(1)
        );
        let one_more = Layout::of(regions(&[(0, frames + 1)])).unwrap();
        assert_eq!(one_more.bitmap_frames, c(2));
        assert_eq!(one_more.words, 513);
        // 4 GiB: 32 frames of bitmap.
        let big = Layout::of(regions(&[(0, 4096 * MIB / PAGE_SIZE)])).unwrap();
        assert_eq!((big.words, big.bitmap_frames), (16384, c(32)));
    }

    #[test]
    fn the_bitmap_lives_in_the_largest_region_the_last_of_equals() {
        let home = |r: &[(u64, u64)]| Layout::of(regions(r)).map(|l| l.home);
        assert_eq!(
            home(&[(MIB, 16), (8 * MIB, 512), (32 * MIB, 64)]),
            Ok(Pa::new(8 * MIB))
        );
        assert_eq!(home(&[(MIB, 512), (8 * MIB, 512)]), Ok(Pa::new(8 * MIB)));
        assert_eq!(home(&[(8 * MIB, 512), (MIB, 512)]), Ok(Pa::new(MIB)));
    }

    #[test]
    fn a_machine_without_room_for_the_bitmap_is_refused() {
        assert_eq!(Layout::of(regions(&[])), Err(LayoutError::NoMemory));
        // One frame at 4 GiB needs a 32-frame bitmap.
        assert_eq!(
            Layout::of(regions(&[(4096 * MIB, 1)])),
            Err(LayoutError::NoRoom)
        );
        // A region exactly the bitmap's size leaves nothing to allocate.
        assert_eq!(
            Layout::of(regions(&[(4096 * MIB - 32 * PAGE_SIZE, 32)])),
            Err(LayoutError::NoRoom)
        );
        assert!(Layout::of(regions(&[(4096 * MIB - 33 * PAGE_SIZE, 33)])).is_ok());
        // Regions with no pages are no memory to live in.
        assert_eq!(Layout::of(regions(&[(MIB, 0)])), Err(LayoutError::NoRoom));
    }

    #[test]
    fn usable_frames_are_free_but_for_the_bitmap_and_low_memory() {
        // Low memory (160 frames, all below 1 MiB), 1 MiB at 1 MiB, a
        // hole, and 8 MiB at 16 MiB where the bitmap goes.
        let usable = [(0, 160), (MIB, 256), (16 * MIB, 2048)];
        let layout = Layout::of(regions(&usable)).unwrap();
        assert_eq!(
            (layout.home, layout.bitmap_frames),
            (Pa::new(16 * MIB), c(1))
        );
        let mut bits = vec![0u64; layout.words];
        let mut frames = layout.build(&mut bits, regions(&usable));
        // Everything usable above 1 MiB, less the bitmap's frame.
        assert_eq!(frames.free_frames(), c(256 + 2048 - 1));
        // The first frame handed out is the first above 1 MiB.
        assert_eq!(frames.alloc(c(1)), Some(p(256)));
        // Nothing below 1 MiB, in the hole, or under the bitmap can be
        // had: a multi-frame run allocates top-down from the high region.
        let bitmap_pfn = 16 * MIB / PAGE_SIZE;
        assert_eq!(frames.alloc(c(256)), Some(p(bitmap_pfn + 2048 - 256)));
        // Take everything: no frame handed out is one that must not be.
        let mut taken = 0;
        while let Some(pfn) = frames.alloc(c(1)) {
            assert!(
                pfn.raw() >= LOW_RESERVED_FRAMES.raw(),
                "frame {pfn:?} is below 1 MiB"
            );
            assert_ne!(pfn, p(bitmap_pfn), "the bitmap's own frame was handed out");
            assert!(
                (256..512).contains(&pfn.raw())
                    || (bitmap_pfn..bitmap_pfn + 2048).contains(&pfn.raw()),
                "frame {pfn:?} is not usable memory"
            );
            taken += 1;
        }
        assert_eq!(taken, 256 + 2048 - 1 - 1 - 256);
    }

    #[test]
    fn a_bitmap_in_low_memory_is_reserved_only_once() {
        // The largest region starts below 1 MiB: its low frames are
        // reserved as the bitmap's and as low memory, and counted once.
        let usable = [(0x8_0000, 1024)];
        let layout = Layout::of(regions(&usable)).unwrap();
        assert_eq!(layout.home, Pa::new(0x8_0000));
        let mut bits = vec![0u64; layout.words];
        let mut frames = layout.build(&mut bits, regions(&usable));
        // The region covers frames 128 to 1151; those below 256 are gone.
        assert_eq!(frames.free_frames(), c(1152 - 256));
        assert_eq!(frames.alloc(c(1)), Some(p(256)));
    }

    #[test]
    fn starts_full_then_releases() {
        let mut bits = [0u64; 4];
        let mut f = FrameBitmap::new(&mut bits, c(200));
        assert_eq!(f.free_frames(), c(0));
        assert_eq!(f.alloc(c(1)), None);
        f.release(p(10), c(50));
        f.release(p(40), c(40)); // overlaps: frames 40..60 are not counted twice
        assert_eq!(f.free_frames(), c(70));
        f.release(p(190), c(100)); // clipped to the bitmap
        assert_eq!(f.free_frames(), c(80));
    }

    #[test]
    fn contiguous_top_down_and_single_bottom_up() {
        let mut bits = [0u64; 4];
        let mut f = FrameBitmap::new(&mut bits, c(256));
        f.release(p(8), c(4)); // a hole too small for 8
        f.release(p(100), c(32));
        // Multi-frame runs carve top-down from the high region (`100..132`).
        assert_eq!(f.alloc(c(8)), Some(p(124)));
        assert_eq!(f.alloc(c(4)), Some(p(120)));
        // Single-frame allocs carve bottom-up from the lowest free frame (`8`).
        assert_eq!(f.alloc(c(1)), Some(p(8)));
        assert_eq!(f.alloc(c(64)), None, "no run that long");
        // Remaining 20 frames in `100..120` satisfy a 20-frame run; 3 singles
        // remain in `9..12`.
        assert_eq!(f.alloc(c(20)), Some(p(100)));
        assert_eq!(f.alloc(c(3)), Some(p(9)));
        assert_eq!(f.free_frames(), c(0));
        assert_eq!(f.alloc(c(0)), None);
    }

    #[test]
    fn single_frame_churn_preserves_contiguous_runs() {
        let mut bits = [0u64; 8];
        let mut f = FrameBitmap::new(&mut bits, c(512));
        f.release(p(0), c(512));
        // Simulate heavy single-page allocate/free churn: freeing pulls
        // `next_hint` back down so high memory stays unfragmented.
        let mut held = Vec::new();
        for _ in 0..4 {
            for _ in 0..100 {
                held.push(f.alloc(c(1)).unwrap());
            }
            for pf in held.drain(..) {
                assert!(f.dealloc(pf, c(1)));
            }
        }
        // A 256-frame contiguous run still succeeds cleanly from high memory.
        assert_eq!(f.alloc(c(256)), Some(p(256)));
    }

    #[test]
    fn run_may_cross_word_boundary() {
        let mut bits = [0u64; 4];
        let mut f = FrameBitmap::new(&mut bits, c(256));
        f.release(p(60), c(10));
        assert_eq!(f.alloc(c(10)), Some(p(60)));
        assert!(f.dealloc(p(60), c(10)));
        assert_eq!(f.alloc(c(10)), Some(p(60)));
    }

    #[test]
    fn double_free_is_refused() {
        let mut bits = [0u64; 2];
        let mut f = FrameBitmap::new(&mut bits, c(128));
        f.release(p(0), c(128));
        let pf = f.alloc(c(4)).unwrap();
        assert!(f.dealloc(pf, c(4)));
        assert!(!f.dealloc(pf, c(4)), "second free");
        assert!(!f.dealloc(p(126), c(4)), "runs off the end");
        assert_eq!(f.free_frames(), c(128));
    }

    #[test]
    fn reserve_carves_out_used_memory() {
        let mut bits = [0u64; 2];
        let mut f = FrameBitmap::new(&mut bits, c(128));
        f.release(p(0), c(128));
        f.reserve(p(0), c(16));
        f.reserve(p(8), c(16)); // overlap counted once
        assert_eq!(f.free_frames(), c(104));
        assert_eq!(f.alloc(c(1)), Some(p(24)));
    }

    #[test]
    fn storage_smaller_than_requested_is_clipped() {
        let mut bits = [0u64; 1];
        let mut f = FrameBitmap::new(&mut bits, c(1000));
        f.release(p(0), c(1000));
        assert_eq!(f.free_frames(), c(64));
        assert_eq!(FrameBitmap::words_for(c(65)), 2);
    }

    #[test]
    fn layout_excluding_carves_out_overlapping_non_ram_and_relocates_home() {
        let mib = 1024 * 1024;
        // One 2 MiB conventional range at 2 MiB..4 MiB, overlapped by:
        // - a 4 KiB MMIO descriptor at its start (2 MiB),
        // - two overlapping reserved descriptors in the middle (2.5 MiB),
        // - a zero-page descriptor (ignored),
        // - a descriptor covering an entire second conventional range at 6 MiB.
        let usable = [(2 * mib, 512), (6 * mib, 64)];
        let excluded = [
            (2 * mib, 1),
            (2 * mib + 200 * PAGE_SIZE, 10),
            (2 * mib + 205 * PAGE_SIZE, 15),
            (2 * mib + 50 * PAGE_SIZE, 0),
            (6 * mib, 64),
        ];
        let to_iter = |s: &[(u64, u64)]| {
            s.iter()
                .map(|&(a, n)| (Pa::new(a), PageCount::new(n)))
                .collect::<Vec<_>>()
                .into_iter()
        };
        let layout = Layout::of_excluding(to_iter(&usable), || to_iter(&excluded)).unwrap();
        // Largest clean sub-run is [2 MiB + 220 pages, 4 MiB) = 292 pages.
        assert_eq!(layout.home, Pa::new(2 * mib + 220 * PAGE_SIZE));
        assert_eq!(layout.nframes, c((4 * mib) / PAGE_SIZE));
        let mut bits = vec![0u64; layout.words];
        let mut f = layout.build_excluding(&mut bits, to_iter(&usable), || to_iter(&excluded));
        // Clean pages: 199 (pages 1..200) + 292 (pages 220..512) - bitmap_frames (1).
        assert_eq!(f.free_frames(), c(199 + 292 - layout.bitmap_frames.raw()));
        // Every allocated frame must avoid the excluded PFNs.
        let mut count = 0u64;
        while let Some(pf) = f.alloc(c(1)) {
            let n = pf.raw();
            assert_ne!(n, 512, "MMIO-overlapped start page handed out");
            assert!(
                !(712..732).contains(&n),
                "reserved-overlapped page {n} handed out"
            );
            assert!(
                !(1536..1600).contains(&n),
                "fully-excluded range page {n} handed out"
            );
            count += 1;
        }
        assert_eq!(count, 199 + 292 - layout.bitmap_frames.raw());
    }

    #[test]
    fn for_each_clean_run_overflow_fallback_matches_many_exclusions() {
        // 260 non-empty excluded descriptors exceed the 256-entry stack fast path
        // and exercise the zero-allocation streaming fallback, including a
        // trailing exclusion that spans past `end` and adjacent/overlapping runs.
        let usable = [
            (Pa::new(0x10_0000), PageCount::new(1024)),
            (Pa::new(0x50_0000), PageCount::new(4)),
        ];
        let mut excluded = Vec::new();
        excluded.push((Pa::new(0x10_0000), PageCount::new(0)));
        for i in 0..260u64 {
            excluded.push((Pa::new(0x10_0000 + i * 2 * PAGE_SIZE), PageCount::new(1)));
        }
        // Cover the entire second usable run and extend past its end.
        excluded.push((Pa::new(0x50_0000), PageCount::new(8)));
        let mut clean_pages = 0u64;
        for_each_clean_run(
            usable.iter().copied(),
            || excluded.iter().copied(),
            |_, pages| clean_pages += pages.raw(),
        );
        assert_eq!(clean_pages, 1024 - 260);

        // Multi-word release/reserve edge cases: empty, single-word, multi-word.
        let mut bits = [0u64; 4];
        let mut f = FrameBitmap::new(&mut bits, c(256));
        f.release(p(0), c(0));
        f.reserve(p(0), c(0));
        assert_eq!(f.free_frames(), c(0));
        f.release(p(10), c(20));
        assert_eq!(f.free_frames(), c(20));
        f.reserve(p(15), c(10));
        assert_eq!(f.free_frames(), c(10));
        f.release(p(0), c(256));
        assert_eq!(f.free_frames(), c(256));
        // Reserve full word 0 so `alloc_within` exercises its full-word skip.
        f.reserve(p(0), c(64));
        assert_eq!(f.alloc_within(c(4), &Within::ANYWHERE), Some(p(64)));
    }
}
