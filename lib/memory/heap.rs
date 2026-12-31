//! A small-block allocator over one contiguous arena: the arithmetic
//! behind the executive pool.
//!
//! Blocks carry a 16-byte header and sit back to back, so the arena can be
//! walked from either end of a block (boundary tags). Free neighbours are
//! merged on free. Free blocks are linked into bins by size, and a bitmap
//! says which bins hold any, so the cost of an allocation or a free does not
//! depend on how many blocks there are. The links are in the free block's
//! header, never in its payload, where a driver may still write.
//!
//! Built to catch driver bugs rather than hide them:
//! - every block ends in at least 8 guard bytes, checked on free, so a
//!   write past the end of an allocation is reported;
//! - a free of an address that is not a live block is reported, not
//!   obeyed;
//! - `tag` and requested size are kept per block for leak reports.
//!
//! The arena manages a raw byte range `[base, base + len)` and returns
//! payload offsets. Block headers and guard bytes are read and written via
//! raw pointers rather than a `&mut [u8]` over the whole arena, so live
//! allocations (Rust `GlobalAlloc` objects or driver pool buffers) never
//! alias an exclusive Rust reference held by the allocator.

/// Allocation granularity and payload alignment.
pub const ALIGN: usize = 16;
const HEADER: usize = 16;
const GUARD: usize = 8;
const GUARD_BYTE: u8 = 0xC5;
/// Small allocations stay within a single 4 KiB page, matching Windows'
/// executive pool (which drivers such as KMDF rely on: a small block's
/// payload is never page-aligned, nor is `payload + 16`).
const PAGE_SIZE: usize = 4096;
/// Top bit of the `req` header field: the block is allocated.
const USED: u32 = 1 << 31;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeapError {
    /// The offset is not the payload of a live allocation.
    NotAllocated,
    /// Bytes past the end of the allocation were overwritten.
    Overrun { tag: u32, size: usize },
    /// Block headers are inconsistent: the arena is corrupt.
    Corrupt,
}

/// Counts of live allocations.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Usage {
    pub blocks: usize,
    pub bytes: usize,
}

/// Header fields, all `u32`: block size and previous block's size in
/// `ALIGN` units, the caller's tag, and the requested size with `USED`. In a
/// free block the last two are links: the next and the previous block of its
/// bin, as [`link_to`] encodes them.
struct Block {
    units: u32,
    prev_units: u32,
    tag: u32,
    req: u32,
}

/// Bins of free blocks: one for each size below `EXACT` units, then eight
/// for each doubling. The last also takes everything bigger.
const BINS: usize = u128::BITS as usize;
const EXACT: usize = 32;
/// The longest arena: a link must leave the `USED` bit clear.
const MAX_LEN: usize = 1 << 30;
/// How many blocks of one bin are tried. Only in the bins up to twice the
/// size asked for can a block fail to fit, for its page boundary or for a few
/// units; any block of a bin beyond them fits.
const PROBES: usize = 4;
/// How many blocks are tried in all before only bins that must fit are used.
const ALL_PROBES: usize = 8;

/// The bin of a free block of `units`.
fn bin_of(units: usize) -> usize {
    if units < EXACT {
        return units;
    }
    let log = units.ilog2() as usize;
    let eighth = (units >> (log - 3)) & 7;
    (EXACT + (log - EXACT.ilog2() as usize) * 8 + eighth).min(BINS - 1)
}

/// The link to the block at `off`; zero links to none.
fn link_to(off: usize) -> u32 {
    (off / ALIGN) as u32 + 1
}

/// Coalescing binned pool arena over a contiguous caller-supplied memory
/// backing.
///
/// # Invariants
/// - `[base, base + len)` is exclusively owned, writable, `ALIGN`-aligned
///   memory for the lifetime of the `Arena` (or `len == 0` for an empty arena).
/// - Every `Block` header in the arena forms a valid contiguous chain whose
///   unit sizes sum to `len / ALIGN`, with `usage` matching allocated blocks.
/// - Every free block is on the list of its bin, `free_blocks` counts them,
///   and bit `n` of `filled` is set exactly when `bins[n]` is not zero.
pub struct Arena {
    base: *mut u8,
    len: usize,
    usage: Usage,
    bins: [u32; BINS],
    filled: u128,
    free_blocks: usize,
    /// Headers read, for the tests that bound the cost of an operation.
    #[cfg(test)]
    reads: core::cell::Cell<usize>,
}

// SAFETY: `Arena` owns the block metadata inside `[base, base + len)` and is
// synchronized by its owning lock (e.g., the kernel pool's `SpinLock`).
unsafe impl Send for Arena {}

impl Arena {
    /// Take over `[base, base + len)` as one free block. Its length is rounded
    /// down to a multiple of `ALIGN`; an arena too small to hold a block is
    /// useless but harmless.
    ///
    /// # Safety
    /// - When `len >= ALIGN`, `base` must be valid for reads and writes of
    ///   `len & !(ALIGN - 1)` bytes for the entire lifetime of the returned
    ///   `Arena`.
    /// - No external code may access block headers, free space, or guard bytes
    ///   concurrently with `Arena` methods. External callers may hold live
    ///   references (`&T` / `&mut T`) to allocated payload ranges returned by
    ///   [`alloc`](Self::alloc) until they pass that offset to
    ///   [`free`](Self::free); `Arena` never dereferences live payload bytes.
    pub unsafe fn from_raw_parts(base: *mut u8, len: usize) -> Self {
        let len = len.min(MAX_LEN) & !(ALIGN - 1);
        let mut a = Self {
            base,
            len,
            usage: Usage::default(),
            bins: [0; BINS],
            filled: 0,
            free_blocks: 0,
            #[cfg(test)]
            reads: core::cell::Cell::new(0),
        };
        if len >= HEADER {
            a.link(0, (len / ALIGN) as u32, 0);
        }
        a
    }

    pub fn base(&self) -> *mut u8 {
        self.base
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn len(&self) -> usize {
        self.len
    }

    #[cfg(any(test, feature = "selftest"))]
    pub fn usage(&self) -> Usage {
        self.usage
    }

    /// The header at `off`: `HEADER` bytes read via raw pointer as four
    /// little-endian words without forming a slice over the arena.
    fn get(&self, off: usize) -> Block {
        assert!(off.checked_add(HEADER).is_some_and(|e| e <= self.len));
        #[cfg(test)]
        self.reads.set(self.reads.get() + 1);
        let mut h = [0u8; HEADER];
        let src = self.base.wrapping_add(off);
        // SAFETY: `off + HEADER <= self.len` was asserted above, `src` is inside
        // the arena, and block headers are exclusively owned by `Arena`
        // (disjoint from live payloads).
        unsafe {
            core::ptr::copy_nonoverlapping(src, h.as_mut_ptr(), HEADER);
        }
        let word =
            |i: usize| u32::from_le_bytes([h[4 * i], h[4 * i + 1], h[4 * i + 2], h[4 * i + 3]]);
        Block {
            units: word(0),
            prev_units: word(1),
            tag: word(2),
            req: word(3),
        }
    }

    /// Write `b` as the header at `off` via raw pointer.
    fn put(&mut self, off: usize, b: &Block) {
        assert!(off.checked_add(HEADER).is_some_and(|e| e <= self.len));
        let mut h = [0u8; HEADER];
        for (i, v) in [b.units, b.prev_units, b.tag, b.req]
            .into_iter()
            .enumerate()
        {
            h[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
        }
        let dst = self.base.wrapping_add(off);
        // SAFETY: `off + HEADER <= self.len` was asserted above, `dst` is inside
        // the arena, and block headers are exclusively owned by `Arena`
        // (disjoint from live payloads).
        unsafe {
            core::ptr::copy_nonoverlapping(h.as_ptr(), dst, HEADER);
        }
    }

    /// Fill guard bytes `[off, off + count)` via raw pointer.
    fn fill_guard(&mut self, off: usize, count: usize) {
        assert!(off.checked_add(count).is_some_and(|e| e <= self.len));
        let dst = self.base.wrapping_add(off);
        // SAFETY: `off + count <= self.len` was asserted above, and guard bytes
        // lie outside live payload ranges and inside the arena.
        unsafe {
            core::ptr::write_bytes(dst, GUARD_BYTE, count);
        }
    }

    /// Verify all guard bytes in `[off, off + count)` still hold `GUARD_BYTE`.
    fn guard_intact(&self, off: usize, count: usize) -> bool {
        assert!(off.checked_add(count).is_some_and(|e| e <= self.len));
        for i in 0..count {
            let slot = self.base.wrapping_add(off + i);
            // SAFETY: `off + i < off + count <= self.len` was asserted above,
            // and guard bytes lie outside live payload ranges inside the arena.
            if unsafe { slot.read() } != GUARD_BYTE {
                return false;
            }
        }
        true
    }

    /// A block header is plausible: nonzero size, inside the arena.
    fn sane(&self, off: usize, b: &Block) -> bool {
        b.units != 0 && off + b.units as usize * ALIGN <= self.len
    }

    /// Write the header of a free block and put it first in its bin.
    fn link(&mut self, off: usize, units: u32, prev_units: u32) {
        let bin = bin_of(units as usize);
        let next = self.bins[bin];
        self.put(
            off,
            &Block {
                units,
                prev_units,
                tag: next,
                req: 0,
            },
        );
        if let Some((next_off, mut b)) = self.linked(next) {
            b.req = link_to(off);
            self.put(next_off, &b);
        }
        self.bins[bin] = link_to(off);
        self.filled |= 1 << bin;
        self.free_blocks += 1;
    }

    /// The free block `link` leads to, if it leads to one.
    fn linked(&self, link: u32) -> Option<(usize, Block)> {
        let off = (link as usize).checked_sub(1)? * ALIGN;
        if off + HEADER > self.len {
            return None;
        }
        let b = self.get(off);
        (b.req & USED == 0 && self.sane(off, &b)).then_some((off, b))
    }

    /// Take the free block `b` at `off` out of its bin. False, with nothing
    /// changed, unless its bin and the blocks its links lead to agree.
    fn unlink(&mut self, off: usize, b: &Block) -> bool {
        if b.units == 0 {
            return false;
        }
        let (me, bin) = (link_to(off), bin_of(b.units as usize));
        let next = match b.tag {
            0 => None,
            link => match self.linked(link) {
                Some(n) if n.1.req == me => Some(n),
                _ => return false,
            },
        };
        match b.req {
            0 if self.bins[bin] == me => {
                self.bins[bin] = b.tag;
                if b.tag == 0 {
                    self.filled &= !(1 << bin);
                }
            }
            0 => return false,
            link => match self.linked(link) {
                Some((prev_off, mut p)) if p.tag == me => {
                    p.tag = b.tag;
                    self.put(prev_off, &p);
                }
                _ => return false,
            },
        }
        if let Some((next_off, mut n)) = next {
            n.req = b.req;
            self.put(next_off, &n);
        }
        self.free_blocks -= 1;
        true
    }

    /// Whether the blocks either side of `b` at `off` agree about its size.
    fn neighbours_agree(&self, off: usize, b: &Block) -> bool {
        let end = off + b.units as usize * ALIGN;
        if end < self.len && self.get(end).prev_units != b.units {
            return false;
        }
        if off == 0 {
            return b.prev_units == 0;
        }
        let prev = b.prev_units as usize * ALIGN;
        prev != 0 && prev <= off && self.get(off - prev).units == b.prev_units
    }

    /// How far into the free block of `total` bytes at `off` an allocation of
    /// `need` bytes starts: a small one never crosses a page boundary. None
    /// when it does not fit.
    fn skip_in(off: usize, total: usize, need: usize) -> Option<usize> {
        let page_rem = PAGE_SIZE - (off & (PAGE_SIZE - 1));
        let skip = if need <= PAGE_SIZE && need > page_rem {
            page_rem
        } else {
            0
        };
        (total >= skip + need).then_some(skip)
    }

    /// A free block with room for `need` bytes, and where in it they go. None
    /// when there is none, or when a block looked at is corrupt.
    fn find(&self, need: usize) -> Option<(usize, Block, usize)> {
        let mut filled = self.filled & (u128::MAX << bin_of(need / ALIGN));
        let mut left = ALL_PROBES;
        while filled != 0 {
            let bin = filled.trailing_zeros() as usize;
            filled &= filled - 1;
            let mut link = self.bins[bin];
            for _ in 0..PROBES.min(left) {
                if link == 0 {
                    break;
                }
                let (off, b) = self.linked(link)?;
                if let Some(skip) = Self::skip_in(off, b.units as usize * ALIGN, need) {
                    return Some((off, b, skip));
                }
                link = b.tag;
                left -= 1;
            }
            if left == 0 {
                // Twice the size holds the block whichever way pages fall.
                filled &= u128::MAX << (bin_of(2 * need / ALIGN) + 1).min(BINS - 1);
                left = PROBES;
            }
        }
        None
    }

    /// Allocate `size` bytes labelled `tag`. Returns the payload offset,
    /// which is a multiple of `ALIGN` plus `HEADER`. None when there is no
    /// room, or none was found among the blocks tried, or the arena is
    /// corrupt.
    pub fn alloc(&mut self, size: usize, tag: u32) -> Option<usize> {
        if size >= self.len {
            return None;
        }
        let need = (HEADER + size + GUARD).next_multiple_of(ALIGN);
        let (mut off, b, skip) = self.find(need)?;
        // A corrupt arena: refuse rather than guess.
        if !self.neighbours_agree(off, &b) || !self.unlink(off, &b) {
            return None;
        }
        let end = off + b.units as usize * ALIGN;
        let mut prev_units = b.prev_units;
        if skip > 0 {
            self.link(off, (skip / ALIGN) as u32, prev_units);
            prev_units = (skip / ALIGN) as u32;
            off += skip;
        }
        // Split unless the remainder could not hold a block.
        let take = if end - off - need >= HEADER + GUARD {
            need
        } else {
            end - off
        };
        let mut last_units = (take / ALIGN) as u32;
        if off + take < end {
            let rest = ((end - off - take) / ALIGN) as u32;
            self.link(off + take, rest, last_units);
            last_units = rest;
        }
        if end < self.len {
            let mut next = self.get(end);
            next.prev_units = last_units;
            self.put(end, &next);
        }
        self.put(
            off,
            &Block {
                units: (take / ALIGN) as u32,
                prev_units,
                tag,
                req: size as u32 | USED,
            },
        );
        self.fill_guard(off + HEADER + size, take - HEADER - size);
        self.usage.blocks += 1;
        self.usage.bytes += size;
        Some(off + HEADER)
    }

    /// Validate that `payload` is a live block; return its header offset.
    fn live(&self, payload: usize) -> Result<(usize, Block), HeapError> {
        if payload < HEADER || !payload.is_multiple_of(ALIGN) || payload > self.len {
            return Err(HeapError::NotAllocated);
        }
        let off = payload - HEADER;
        let b = self.get(off);
        if b.req & USED == 0 || !self.sane(off, &b) {
            return Err(HeapError::NotAllocated);
        }
        let total = b.units as usize * ALIGN;
        let size = (b.req & !USED) as usize;
        if HEADER + size + GUARD > total {
            return Err(HeapError::NotAllocated);
        }
        // The neighbours must agree about this block, or it is not one.
        if !self.neighbours_agree(off, &b) {
            return Err(HeapError::NotAllocated);
        }
        Ok((off, b))
    }

    /// Size and tag of the live allocation at `payload`.
    pub fn info(&self, payload: usize) -> Result<(usize, u32), HeapError> {
        self.live(payload)
            .map(|(_, b)| ((b.req & !USED) as usize, b.tag))
    }

    /// Free the allocation at `payload`. On `Overrun` the block is still
    /// freed; the error reports the damage. On `Corrupt` a free neighbour's
    /// links are damaged and the block stays allocated. Returns the size and
    /// tag.
    pub fn free(&mut self, payload: usize) -> Result<(usize, u32), HeapError> {
        let (mut off, b) = self.live(payload)?;
        let size = (b.req & !USED) as usize;
        let mut total = b.units as usize * ALIGN;
        let intact = self.guard_intact(off + HEADER + size, total - HEADER - size);

        let mut prev_units = b.prev_units;
        // Merge with a free successor, then a free predecessor.
        if off + total < self.len {
            let next = self.get(off + total);
            if next.req & USED == 0 {
                if !self.sane(off + total, &next) || !self.unlink(off + total, &next) {
                    return Err(HeapError::Corrupt);
                }
                total += next.units as usize * ALIGN;
            }
        }
        if off > 0 {
            let prev_off = off - b.prev_units as usize * ALIGN;
            let prev = self.get(prev_off);
            if prev.req & USED == 0 {
                if !self.unlink(prev_off, &prev) {
                    return Err(HeapError::Corrupt);
                }
                total += off - prev_off;
                off = prev_off;
                prev_units = prev.prev_units;
            }
        }
        self.usage.blocks -= 1;
        self.usage.bytes -= size;
        self.link(off, (total / ALIGN) as u32, prev_units);
        if off + total < self.len {
            let mut next = self.get(off + total);
            next.prev_units = (total / ALIGN) as u32;
            self.put(off + total, &next);
        }
        if intact {
            Ok((size, b.tag))
        } else {
            Err(HeapError::Overrun { tag: b.tag, size })
        }
    }

    /// Walk the whole arena, checking every header and guard, and call
    /// `each(tag, size)` for every live allocation.
    #[cfg(any(test, feature = "selftest"))]
    pub fn walk(&self, mut each: impl FnMut(u32, usize)) -> Result<(), HeapError> {
        let (mut off, mut prev_units, mut seen) = (0, 0, Usage::default());
        let mut free_blocks = 0;
        while off < self.len {
            let b = self.get(off);
            if !self.sane(off, &b) || b.prev_units != prev_units {
                return Err(HeapError::Corrupt);
            }
            let total = b.units as usize * ALIGN;
            if b.req & USED != 0 {
                let size = (b.req & !USED) as usize;
                if HEADER + size + GUARD > total {
                    return Err(HeapError::Corrupt);
                }
                if !self.guard_intact(off + HEADER + size, total - HEADER - size) {
                    return Err(HeapError::Overrun { tag: b.tag, size });
                }
                seen.blocks += 1;
                seen.bytes += size;
                each(b.tag, size);
            } else {
                free_blocks += 1;
            }
            prev_units = b.units;
            off += total;
        }
        if seen == self.usage && free_blocks == self.free_blocks {
            Ok(())
        } else {
            Err(HeapError::Corrupt)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TAG: u32 = u32::from_le_bytes(*b"Test");

    fn arena_over(mem: &mut [u8]) -> Arena {
        // SAFETY: `mem` outlives the returned `Arena` in each test.
        unsafe { Arena::from_raw_parts(mem.as_mut_ptr(), mem.len()) }
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "host unit test borrowing a test-owned Arena payload"
    )]
    fn payload(a: &mut Arena, off: usize, len: usize) -> &mut [u8] {
        let ptr = a.base().wrapping_add(off);
        // SAFETY: `off..off + len` is a live payload owned exclusively for `'m`.
        unsafe { core::slice::from_raw_parts_mut(ptr, len) }
    }

    fn write_bytes_at(a: &mut Arena, off: usize, bytes: &[u8]) {
        let dst = a.base().wrapping_add(off);
        // SAFETY: test helper writing inside `[0, a.len())`.
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len());
        }
    }

    #[test]
    fn live_payload_reference_survives_allocator_operations() {
        let mut mem = vec![0u8; 4096];
        let mut a = arena_over(&mut mem);
        let p = a.alloc(64, TAG).unwrap();
        // Hold a live exclusive Rust reference to `p`'s payload across further
        // allocator operations on sibling blocks (would be Stacked Borrows UB
        // if `Arena` held `&mut [u8]` over the whole backing buffer).
        let ptr = a.base().wrapping_add(p);
        #[expect(
            clippy::disallowed_methods,
            reason = "host unit test verifying disjoint Arena payload aliasing"
        )]
        // SAFETY: `p..p + 64` is a live disjoint allocation never touched by
        // `Arena` until `a.free(p)` after `live_p` is dropped.
        let live_p: &mut [u8] = unsafe { core::slice::from_raw_parts_mut(ptr, 64) };
        live_p.fill(0xA5);
        let q = a.alloc(32, TAG).unwrap();
        assert_eq!(a.info(p), Ok((64, TAG)));
        assert_eq!(a.walk(|_, _| {}), Ok(()));
        assert_eq!(a.free(q), Ok((32, TAG)));
        assert!(live_p.iter().all(|&b| b == 0xA5));
        live_p[0] = 0x5A;
        assert_eq!(live_p[0], 0x5A);
        let _ = live_p;
        assert_eq!(a.free(p), Ok((64, TAG)));
        assert_eq!(a.usage(), Usage::default());
    }

    #[test]
    fn alloc_is_aligned_and_accounted() {
        let mut mem = vec![0u8; 4096];
        let mut a = arena_over(&mut mem);
        let p = a.alloc(100, TAG).unwrap();
        let q = a.alloc(1, TAG).unwrap();
        assert_eq!((p % ALIGN, q % ALIGN), (0, 0));
        assert!(q >= p + 100 + GUARD);
        assert_eq!(
            a.usage(),
            Usage {
                blocks: 2,
                bytes: 101
            }
        );
        assert_eq!(a.info(p), Ok((100, TAG)));
        payload(&mut a, p, 100).fill(0xFF);
        assert_eq!(
            a.walk(|_, _| {}),
            Ok(()),
            "writing the whole payload is legal"
        );
        assert_eq!(a.free(p), Ok((100, TAG)));
        assert_eq!(a.free(q), Ok((1, TAG)));
        assert_eq!(a.usage(), Usage::default());
    }

    #[test]
    fn zero_size_allocations_are_distinct() {
        let mut mem = vec![0u8; 256];
        let mut a = arena_over(&mut mem);
        let (p, q) = (a.alloc(0, TAG).unwrap(), a.alloc(0, TAG).unwrap());
        assert_ne!(p, q);
        assert_eq!(a.free(p), Ok((0, TAG)));
        assert_eq!(a.free(q), Ok((0, TAG)));
    }

    #[test]
    fn free_merges_neighbours_so_the_arena_is_whole_again() {
        let mut mem = vec![0u8; 1024];
        let mut a = arena_over(&mut mem);
        let big = 1024 - HEADER - GUARD;
        let blocks: Vec<usize> = (0..6).map(|_| a.alloc(100, TAG).unwrap()).collect();
        assert_eq!(a.alloc(big, TAG), None);
        // Free in an order that exercises merge-with-next, merge-with-prev and both.
        for i in [1, 3, 2, 5, 0, 4] {
            assert!(a.free(blocks[i]).is_ok());
            assert_eq!(a.walk(|_, _| {}), Ok(()));
        }
        assert!(
            a.alloc(big, TAG).is_some(),
            "all free space merged back into one block"
        );
    }

    #[test]
    fn overrun_is_detected_on_free_and_on_walk() {
        let mut mem = vec![0u8; 1024];
        let mut a = arena_over(&mut mem);
        let p = a.alloc(24, TAG).unwrap();
        write_bytes_at(&mut a, p + 24, &[0]); // one byte past the end
        assert_eq!(
            a.walk(|_, _| {}),
            Err(HeapError::Overrun { tag: TAG, size: 24 })
        );
        assert_eq!(a.free(p), Err(HeapError::Overrun { tag: TAG, size: 24 }));
        assert_eq!(a.usage(), Usage::default(), "the block is released even so");
    }

    #[test]
    fn bad_frees_are_refused() {
        let mut mem = vec![0u8; 1024];
        let mut a = arena_over(&mut mem);
        let p = a.alloc(64, TAG).unwrap();
        for bad in [0, 8, p + 16, p + 1, 4096, usize::MAX & !15] {
            assert_eq!(a.free(bad), Err(HeapError::NotAllocated), "offset {bad:#x}");
        }
        assert!(a.free(p).is_ok());
        assert_eq!(a.free(p), Err(HeapError::NotAllocated), "double free");
        assert_eq!(a.usage(), Usage::default());
    }

    #[test]
    fn forged_header_inside_a_payload_is_not_a_block() {
        let mut mem = vec![0u8; 1024];
        let mut a = arena_over(&mut mem);
        let p = a.alloc(128, TAG).unwrap();
        // Write something shaped like a used header into the payload.
        let fake = p + 32;
        write_bytes_at(&mut a, fake, &3u32.to_le_bytes());
        write_bytes_at(&mut a, fake + 12, &(8 | USED).to_le_bytes());
        assert_eq!(a.free(fake + HEADER), Err(HeapError::NotAllocated));
        assert!(a.free(p).is_ok());
    }

    /// Header fields, by position.
    const UNITS: usize = 0;
    const PREV_UNITS: usize = 1;
    const REQ: usize = 3;

    /// Overwrite one header field of the block whose payload is at
    /// `payload`, as an overrun of the block before it would.
    fn smash(a: &mut Arena, payload: usize, field: usize, value: u32) {
        let at = payload - HEADER + 4 * field;
        write_bytes_at(a, at, &value.to_le_bytes());
    }

    #[test]
    fn a_block_whose_header_was_overwritten_is_refused_not_freed() {
        // Three 64-byte blocks of six units each; the middle one's
        // header is damaged in each way that leaves the `USED` bit set.
        let corrupt = HeapError::Corrupt;
        let cases = [
            // It claims more bytes than it has room for.
            (REQ, USED | 4000, corrupt),
            // It is smaller than what it claims to hold.
            (UNITS, 3, corrupt),
            // It has no size, or runs off the arena.
            (UNITS, 0, corrupt),
            (UNITS, 60_000, corrupt),
            // It swallows the next block, whose header then lies where
            // guard bytes should, and whose successor disagrees.
            (UNITS, 12, HeapError::Overrun { tag: TAG, size: 64 }),
            // It denies having a predecessor, puts it before the start
            // of the arena, or puts it where no block begins.
            (PREV_UNITS, 0, corrupt),
            (PREV_UNITS, 1000, corrupt),
            (PREV_UNITS, 2, corrupt),
        ];
        for (field, value, walk) in cases {
            let mut mem = vec![0u8; 1024];
            let mut a = arena_over(&mut mem);
            let blocks: Vec<usize> = (0..3).map(|_| a.alloc(64, TAG).unwrap()).collect();
            assert_eq!(a.walk(|_, _| {}), Ok(()));
            smash(&mut a, blocks[1], field, value);
            let case = format!("field {field} = {value:#x}");
            assert_eq!(a.info(blocks[1]), Err(HeapError::NotAllocated), "{case}");
            assert_eq!(a.free(blocks[1]), Err(HeapError::NotAllocated), "{case}");
            // Nothing was released on the damaged header's word.
            assert_eq!(
                a.usage(),
                Usage {
                    blocks: 3,
                    bytes: 192
                },
                "{case}"
            );
            assert_eq!(a.walk(|_, _| {}), Err(walk), "{case}");
        }
    }

    #[test]
    fn the_first_block_has_no_predecessor() {
        let mut mem = vec![0u8; 1024];
        let mut a = arena_over(&mut mem);
        let p = a.alloc(64, TAG).unwrap();
        smash(&mut a, p, PREV_UNITS, 6);
        assert_eq!(a.free(p), Err(HeapError::NotAllocated));
        assert_eq!(a.walk(|_, _| {}), Err(HeapError::Corrupt));
    }

    #[test]
    fn a_corrupt_arena_refuses_to_allocate() {
        // A block of no size would be walked for ever; one that runs off
        // the arena would be read past its end.
        for units in [0, 60_000] {
            let mut mem = vec![0u8; 1024];
            let mut a = arena_over(&mut mem);
            a.alloc(64, TAG).unwrap();
            let q = a.alloc(64, TAG).unwrap();
            smash(&mut a, q, UNITS, units);
            // There is room after the damaged block, but no way to it.
            assert_eq!(a.alloc(8, TAG), None, "units {units}");
            assert_eq!(a.usage().blocks, 2);
        }
    }

    #[test]
    fn the_walk_notices_an_allocation_that_went_missing() {
        let mut mem = vec![0u8; 1024];
        let mut a = arena_over(&mut mem);
        a.alloc(64, 1).unwrap();
        let q = a.alloc(64, 2).unwrap();
        // The header chain stays consistent; only the `USED` bit goes.
        smash(&mut a, q, REQ, 64);
        let mut seen = Vec::new();
        assert_eq!(
            a.walk(|tag, size| seen.push((tag, size))),
            Err(HeapError::Corrupt),
            "one block fewer than were allocated"
        );
        assert_eq!(seen, [(1, 64)]);
        assert_eq!(a.free(q), Err(HeapError::NotAllocated));
    }

    #[test]
    fn walk_reports_tags() {
        let mut mem = vec![0u8; 1024];
        let mut a = arena_over(&mut mem);
        a.alloc(10, 1).unwrap();
        let q = a.alloc(20, 2).unwrap();
        a.alloc(30, 3).unwrap();
        a.free(q).unwrap();
        let mut seen = Vec::new();
        a.walk(|tag, size| seen.push((tag, size))).unwrap();
        assert_eq!(seen, [(1, 10), (3, 30)]);
    }

    #[test]
    fn exhaustion_and_tiny_arenas() {
        let mut mem = vec![0u8; 64];
        let mut a = arena_over(&mut mem);
        assert_eq!(a.alloc(64, TAG), None);
        let p = a.alloc(40, TAG).unwrap();
        assert_eq!(a.alloc(1, TAG), None);
        assert!(a.free(p).is_ok());
        let mut tiny = [0u8; 8];
        let mut t = arena_over(&mut tiny);
        assert_eq!(t.alloc(0, TAG), None);
        assert!(t.is_empty());
        assert_eq!(t.walk(|_, _| {}), Ok(()));
    }

    /// Random alloc/free against a model, checking contents and the walk.
    #[test]
    fn stress_against_model() {
        let mut mem = vec![0u8; 16 * 1024];
        let mut a = arena_over(&mut mem);
        let mut live: Vec<(usize, usize, u8)> = Vec::new();
        let mut seed = 0x1234_5678_9ABC_DEF0u64;
        let mut rnd = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for step in 0..4000u32 {
            if rnd() % 3 != 0 || live.is_empty() {
                let size = (rnd() % 300) as usize;
                if let Some(p) = a.alloc(size, step) {
                    let fill = step as u8;
                    payload(&mut a, p, size).fill(fill);
                    live.push((p, size, fill));
                }
            } else {
                let (p, size, fill) = live.swap_remove((rnd() % live.len() as u64) as usize);
                assert!(
                    payload(&mut a, p, size).iter().all(|&b| b == fill),
                    "payload intact"
                );
                assert_eq!(a.free(p).map(|r| r.0), Ok(size));
            }
            if step % 97 == 0 {
                assert_eq!(a.walk(|_, _| {}), Ok(()));
            }
        }
        assert_eq!(a.usage().blocks, live.len());
        for (p, _, _) in live {
            assert!(a.free(p).is_ok());
        }
        assert_eq!(a.usage(), Usage::default());
        assert!(a.alloc(16 * 1024 - HEADER - GUARD, 0).is_some());
    }

    /// Windows small-pool invariant: allocations smaller than a page never
    /// cross a 4 KiB page boundary and never land at a page-aligned offset or
    /// 16 bytes before a page boundary (which KMDF `FxPoolFree` relies on).
    #[test]
    fn small_allocations_stay_within_one_page() {
        const PAGE: usize = 4096;
        let mut mem = vec![0u8; 4 * PAGE];
        let mut a = arena_over(&mut mem);
        let mut live = Vec::new();
        // Fill near the end of page 0 so the next small allocation would cross
        // the 0x1000 page boundary (or land at 0xFF0 where ptr + 0x10 == 0x1000).
        for size in [
            4000usize, 32, 48, 64, 16, 24, 100, 3900, 128, 4031, 16, 16, 16,
        ] {
            let p = a.alloc(size, TAG).expect("allocation fits in 4-page arena");
            assert_ne!(
                p & (PAGE - 1),
                0,
                "small block {p:#x} must not be page-aligned"
            );
            assert!(
                (p & (PAGE - 1)) + size <= PAGE,
                "small block {p:#x}..{:#x} crossed a 4 KiB page boundary",
                p + size
            );
            if size >= 16 {
                assert_ne!(
                    (p + 16) & (PAGE - 1),
                    0,
                    "small block {p:#x} + 0x10 must not be page-aligned (KMDF FxPoolFree)"
                );
            }
            live.push(p);
        }
        assert_eq!(a.walk(|_, _| {}), Ok(()));
        for p in live {
            assert!(a.free(p).is_ok());
        }
        assert_eq!(a.usage(), Usage::default());
        assert_eq!(a.walk(|_, _| {}), Ok(()));
    }

    /// Headers `op` reads.
    fn cost<R>(a: &mut Arena, op: impl FnOnce(&mut Arena) -> R) -> (R, usize) {
        let before = a.reads.get();
        let r = op(a);
        (r, a.reads.get() - before)
    }

    /// The cost of an operation does not grow with the number of blocks: not
    /// when the arena has no room, and not when its room lies past thousands
    /// of live blocks.
    #[test]
    fn cost_does_not_grow_with_the_number_of_blocks() {
        const MOST: usize = 16;
        let mut mem = vec![0u8; 1 << 20];
        let mut a = arena_over(&mut mem);
        let mut live = Vec::new();
        loop {
            let (p, reads) = cost(&mut a, |a| a.alloc(16, TAG));
            assert!(reads <= MOST, "{reads} reads after {} blocks", live.len());
            let Some(p) = p else { break };
            live.push(p);
        }
        assert!(live.len() > 20_000, "the arena was full");
        let last = live.pop().unwrap();
        let (freed, reads) = cost(&mut a, |a| a.free(last));
        assert_eq!(freed, Ok((16, TAG)));
        assert!(reads <= MOST, "{reads} reads to free");
        let (again, reads) = cost(&mut a, |a| a.alloc(16, TAG));
        assert_eq!(again, Some(last));
        assert!(reads <= MOST, "{reads} reads to find the one free block");
        // Thousands of free blocks, each too small.
        for p in live.iter().step_by(2) {
            a.free(*p).unwrap();
        }
        let (none, reads) = cost(&mut a, |a| a.alloc(200, TAG));
        assert_eq!(none, None);
        assert!(reads <= MOST, "{reads} reads to refuse");
        assert_eq!(a.walk(|_, _| {}), Ok(()));
    }

    /// A write through a dangling pointer can land on a free block's header.
    /// The links there are checked, not followed.
    #[test]
    fn a_free_block_whose_links_were_overwritten_is_not_followed() {
        const NEXT: usize = 2;
        for (field, value) in [
            (NEXT, 1),
            (NEXT, u32::MAX),
            (REQ, 1),
            (REQ, USED - 1),
            (REQ, 9),
        ] {
            let mut mem = vec![0u8; 1024];
            let mut a = arena_over(&mut mem);
            let blocks: Vec<usize> = (0..3).map(|_| a.alloc(64, TAG).unwrap()).collect();
            a.free(blocks[1]).unwrap();
            smash(&mut a, blocks[1], field, value);
            let case = format!("field {field} = {value:#x}");
            // Taking it, or merging it with a neighbour, is refused.
            assert_eq!(a.alloc(64, TAG), None, "{case}");
            assert_eq!(a.free(blocks[0]), Err(HeapError::Corrupt), "{case}");
            assert_eq!(a.free(blocks[2]), Err(HeapError::Corrupt), "{case}");
            assert_eq!(a.usage().blocks, 2, "{case}");
        }
    }
}
