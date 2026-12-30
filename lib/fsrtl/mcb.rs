//! The mapping control block (`BASE_MCB`, inside `LARGE_MCB`): runs of a
//! file's virtual block numbers (VBNs) and the logical block numbers
//! (LBNs) of the volume where each run lies, or a hole.
//!
//! # As Windows keeps it
//!
//! Windows keeps an array of pairs, `{ NextVbn, Lbn }`, both
//! 32-bit: run `i` covers the VBNs from the previous pair's `NextVbn`
//! (0 for the first) up to its own, and starts at `Lbn`; an `Lbn` of
//! `0xFFFFFFFF` is a hole. The 64-bit numbers of the exports are cut to
//! their low 32 bits, as Windows cuts them. What the exports report is
//! fixed by the map itself, because Windows keeps it in one form:
//!
//! - runs are never empty;
//! - two neighbouring runs are never both holes, and never both mapped
//!   with the second continuing the first's LBNs: such runs are one;
//! - the map never ends in a hole: removing or truncating the last runs
//!   drops a hole left at the end.
//!
//! Read-only lookups ([`lookup`], [`last`], [`run`]) operate directly over any
//! [`McbPairs`] view with zero heap allocation.

use alloc::vec::Vec;
use core::fmt;

/// The `Lbn` sentinel representing a sparse hole in a `BASE_MCB` pair array.
pub const HOLE: u32 = u32::MAX;

/// Virtual Block Number (32-bit, matching Windows `BASE_MCB`).
#[repr(transparent)]
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Vbn(u32);

impl Vbn {
    pub const ZERO: Self = Self(0);

    #[inline]
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    /// Truncate a 64-bit Windows `LARGE_MCB` VBN argument to its low 32 bits,
    /// matching Windows' `FsRtl*LargeMcb*` behavior.
    #[inline]
    pub const fn from_i64_trunc(raw: i64) -> Self {
        Self(raw as u32)
    }

    #[inline]
    pub const fn raw(self) -> u32 {
        self.0
    }

    #[inline]
    pub const fn checked_add(self, count: u32) -> Option<Self> {
        match self.0.checked_add(count) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    #[inline]
    pub const fn saturating_add(self, count: u32) -> Self {
        Self(self.0.saturating_add(count))
    }

    #[inline]
    pub const fn wrapping_sub(self, other: Self) -> u32 {
        self.0.wrapping_sub(other.0)
    }

    #[inline]
    pub const fn checked_sub_u32(self, count: u32) -> Option<Self> {
        match self.0.checked_sub(count) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }
}

impl fmt::Debug for Vbn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Vbn({:#x})", self.0)
    }
}

/// Logical Block Number (32-bit, matching Windows `BASE_MCB`).
#[repr(transparent)]
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Lbn(u32);

impl Lbn {
    pub const ZERO: Self = Self(0);
    pub const HOLE: Self = Self(HOLE);

    #[inline]
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    /// Truncate a 64-bit Windows `LARGE_MCB` LBN argument to its low 32 bits.
    #[inline]
    pub const fn from_i64_trunc(raw: i64) -> Self {
        Self(raw as u32)
    }

    #[inline]
    pub const fn raw(self) -> u32 {
        self.0
    }

    #[inline]
    pub const fn is_hole(self) -> bool {
        self.0 == HOLE
    }

    #[inline]
    pub const fn checked_add(self, count: u32) -> Option<Self> {
        match self.0.checked_add(count) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    #[inline]
    pub const fn wrapping_add(self, count: u32) -> Self {
        Self(self.0.wrapping_add(count))
    }
}

impl fmt::Debug for Lbn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_hole() {
            f.write_str("Lbn(HOLE)")
        } else {
            write!(f, "Lbn({:#x})", self.0)
        }
    }
}

/// One pair of the array, as Windows lays it out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Pair {
    pub next_vbn: u32,
    pub lbn: u32,
}

impl Pair {
    #[inline]
    pub const fn next_vbn(self) -> Vbn {
        Vbn::new(self.next_vbn)
    }

    #[inline]
    pub const fn mapped_lbn(self) -> Option<Lbn> {
        if self.lbn == HOLE {
            None
        } else {
            Some(Lbn::new(self.lbn))
        }
    }
}

/// Zero-allocation read-only view over a `BASE_MCB` pair array.
///
/// Implemented for slices and directly over kernel pool arrays so all MCB
/// query exports (`FsRtlLookupLargeMcbEntry`, `FsRtlLookupLastLargeMcbEntry*`,
/// `FsRtlGetNextLargeMcbEntry`, and their `BaseMcb` counterparts) perform zero
/// heap allocation.
pub trait McbPairs {
    fn len(&self) -> usize;

    #[inline]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn get(&self, index: usize) -> Pair;
}

impl McbPairs for [Pair] {
    #[inline]
    fn len(&self) -> usize {
        self.len()
    }

    #[inline]
    fn get(&self, index: usize) -> Pair {
        self[index]
    }
}

impl McbPairs for Vec<Pair> {
    #[inline]
    fn len(&self) -> usize {
        self.len()
    }

    #[inline]
    fn get(&self, index: usize) -> Pair {
        self[index]
    }
}

/// A run: `count` VBNs from `vbn`, at `lbn` (or a hole).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Run {
    vbn: Vbn,
    count: u32,
    lbn: Option<Lbn>,
}

fn runs<P: McbPairs + ?Sized>(pairs: &P) -> Vec<Run> {
    let mut out = Vec::new();
    let len = pairs.len();
    out.try_reserve_exact(len).ok();
    let mut start = Vbn::ZERO;
    for i in 0..len {
        let p = pairs.get(i);
        let next = p.next_vbn();
        out.push(Run {
            vbn: start,
            count: next.wrapping_sub(start),
            lbn: p.mapped_lbn(),
        });
        start = next;
    }
    out
}

/// Whether `b` is the run that would follow `a` if they were one.
fn continues(a: &Run, b: &Run) -> bool {
    match (a.lbn, b.lbn) {
        (None, None) => true,
        (Some(x), Some(y)) => x.wrapping_add(a.count) == y,
        _ => false,
    }
}

/// The pairs of `runs`, which must lie end to end from VBN 0: empty
/// runs gone, runs that continue each other merged, a hole at the end
/// dropped.
fn pairs_of(runs: Vec<Run>) -> Vec<Pair> {
    let mut merged: Vec<Run> = Vec::new();
    merged.try_reserve_exact(runs.len()).ok();
    for run in runs.into_iter().filter(|r| r.count != 0) {
        match merged.last_mut() {
            Some(last) if continues(last, &run) => last.count += run.count,
            _ => merged.push(run),
        }
    }
    if merged.last().is_some_and(|r| r.lbn.is_none()) {
        merged.pop();
    }
    merged
        .iter()
        .map(|r| Pair {
            next_vbn: r.vbn.raw() + r.count,
            lbn: r.lbn.map_or(HOLE, Lbn::raw),
        })
        .collect()
}

/// The pieces of `runs` before `vbn`, and from `vbn` on: a run that
/// spans it is cut in two.
fn split(runs: &[Run], vbn: Vbn) -> (Vec<Run>, Vec<Run>) {
    let (mut before, mut after) = (Vec::new(), Vec::new());
    for r in runs {
        if r.vbn.raw() + r.count <= vbn.raw() {
            before.push(*r);
        } else if r.vbn >= vbn {
            after.push(*r);
        } else {
            let head = vbn.wrapping_sub(r.vbn);
            before.push(Run { count: head, ..*r });
            after.push(Run {
                vbn,
                count: r.count - head,
                lbn: r.lbn.map(|l| l.wrapping_add(head)),
            });
        }
    }
    (before, after)
}

/// The end of the map: the VBN after its last run.
fn end<P: McbPairs + ?Sized>(pairs: &P) -> Vbn {
    let len = pairs.len();
    if len == 0 {
        Vbn::ZERO
    } else {
        pairs.get(len - 1).next_vbn()
    }
}

/// What a look-up finds (`FsRtlLookupLargeMcbEntry`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Found {
    /// The LBN of the VBN asked about, `None` in a hole.
    pub lbn: Option<Lbn>,
    /// The VBNs from the one asked about to the end of its run.
    pub count_from_lbn: u32,
    /// The LBN the run starts at, `None` for a hole.
    pub starting_lbn: Option<Lbn>,
    /// The whole run's VBNs.
    pub count_from_starting_lbn: u32,
    /// The run's index.
    pub index: u32,
}

/// Binary search for the first pair with `next_vbn > vbn` (zero allocation).
fn partition_vbn<P: McbPairs + ?Sized>(pairs: &P, vbn: Vbn) -> usize {
    let mut lo = 0usize;
    let mut hi = pairs.len();
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if pairs.get(mid).next_vbn() <= vbn {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    lo
}

/// The run holding `vbn`, if the map reaches it (zero allocation).
pub fn lookup<P: McbPairs + ?Sized>(pairs: &P, vbn: Vbn) -> Option<Found> {
    let index = partition_vbn(pairs, vbn);
    if index >= pairs.len() {
        return None;
    }
    let pair = pairs.get(index);
    let start = if index == 0 {
        Vbn::ZERO
    } else {
        pairs.get(index - 1).next_vbn()
    };
    let starting_lbn = pair.mapped_lbn();
    Some(Found {
        lbn: starting_lbn.map(|l| l.wrapping_add(vbn.wrapping_sub(start))),
        count_from_lbn: pair.next_vbn().wrapping_sub(vbn),
        starting_lbn,
        count_from_starting_lbn: pair.next_vbn().wrapping_sub(start),
        index: index as u32,
    })
}

/// The last VBN the map holds, its LBN (`None` in a hole: the map never
/// ends in one, so never), and its run's index
/// (`FsRtlLookupLastLargeMcbEntryAndIndex`), in O(1) with zero allocation.
pub fn last<P: McbPairs + ?Sized>(pairs: &P) -> Option<(Vbn, Option<Lbn>, u32)> {
    let index = pairs.len().checked_sub(1)?;
    let last_vbn = pairs.get(index).next_vbn().checked_sub_u32(1)?;
    let found = lookup(pairs, last_vbn)?;
    Some((last_vbn, found.lbn, index as u32))
}

/// Run `index`: its first VBN, its LBN (`None` for a hole) and its
/// length (`FsRtlGetNextLargeMcbEntry`), in O(1) with zero allocation.
pub fn run<P: McbPairs + ?Sized>(pairs: &P, index: u32) -> Option<(Vbn, Option<Lbn>, u32)> {
    let idx = index as usize;
    if idx >= pairs.len() {
        return None;
    }
    let pair = pairs.get(idx);
    let start = if idx == 0 {
        Vbn::ZERO
    } else {
        pairs.get(idx - 1).next_vbn()
    };
    Some((
        start,
        pair.mapped_lbn(),
        pair.next_vbn().wrapping_sub(start),
    ))
}

/// The map with `count` VBNs from `vbn` at the LBNs from `lbn` added
/// (`FsRtlAddLargeMcbEntry`); `None` if any of them is already mapped
/// elsewhere, or the range passes the last 32-bit VBN.
pub fn add<P: McbPairs + ?Sized>(pairs: &P, vbn: Vbn, lbn: Lbn, count: u32) -> Option<Vec<Pair>> {
    let stop = vbn.checked_add(count)?;
    lbn.checked_add(count)?;
    let mut all = runs(pairs);
    let end = end(pairs);
    if end < vbn {
        all.push(Run {
            vbn: end,
            count: vbn.wrapping_sub(end),
            lbn: None,
        });
    }
    let (before, rest) = split(&all, vbn);
    let (middle, after) = split(&rest, stop);
    for r in &middle {
        if let Some(l) = r.lbn
            && l != lbn.wrapping_add(r.vbn.wrapping_sub(vbn))
        {
            return None;
        }
    }
    let mut out = before;
    out.push(Run {
        vbn,
        count,
        lbn: Some(lbn),
    });
    out.extend(after);
    Some(pairs_from(out))
}

/// The map with `count` VBNs from `vbn` made a hole
/// (`FsRtlRemoveLargeMcbEntry`); what lies past the end stays absent.
pub fn remove<P: McbPairs + ?Sized>(pairs: &P, vbn: Vbn, count: u32) -> Vec<Pair> {
    let stop = vbn.saturating_add(count);
    let (before, rest) = split(&runs(pairs), vbn);
    let (middle, after) = split(&rest, stop);
    let mut out = before;
    out.extend(middle.iter().map(|r| Run { lbn: None, ..*r }));
    out.extend(after);
    pairs_from(out)
}

/// The map with every VBN from `vbn` on gone (`FsRtlTruncateLargeMcb`).
pub fn truncate<P: McbPairs + ?Sized>(pairs: &P, vbn: Vbn) -> Vec<Pair> {
    pairs_from(split(&runs(pairs), vbn).0)
}

/// [`pairs_of`] of runs that may be out of order where an addition put a
/// run among them: they are sorted first.
fn pairs_from(mut runs: Vec<Run>) -> Vec<Pair> {
    runs.sort_by_key(|r| r.vbn);
    pairs_of(runs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(next_vbn: u32, lbn: u32) -> Pair {
        Pair { next_vbn, lbn }
    }

    fn v(raw: u32) -> Vbn {
        Vbn::new(raw)
    }

    fn l(raw: u32) -> Lbn {
        Lbn::new(raw)
    }

    #[test]
    fn empty_finds_nothing() {
        let empty: &[Pair] = &[];
        assert_eq!(lookup(empty, v(0)), None);
        assert_eq!(last(empty), None);
        assert_eq!(run(empty, 0), None);
    }

    #[test]
    fn first_run_at_zero() {
        let empty: &[Pair] = &[];
        let m = add(empty, v(0), l(100), 8).unwrap();
        assert_eq!(m, [p(8, 100)]);
        let f = lookup(&m, v(3)).unwrap();
        assert_eq!(f.lbn, Some(l(103)));
        assert_eq!(f.count_from_lbn, 5);
        assert_eq!(f.starting_lbn, Some(l(100)));
        assert_eq!(f.count_from_starting_lbn, 8);
        assert_eq!(f.index, 0);
        assert_eq!(lookup(&m, v(8)), None);
    }

    #[test]
    fn a_gap_becomes_a_hole() {
        let empty: &[Pair] = &[];
        let m = add(empty, v(10), l(50), 5).unwrap();
        assert_eq!(m, [p(10, HOLE), p(15, 50)]);
        let hole = lookup(&m, v(4)).unwrap();
        assert_eq!(hole.lbn, None);
        assert_eq!(hole.count_from_lbn, 6);
        assert_eq!(hole.starting_lbn, None);
        assert_eq!(hole.count_from_starting_lbn, 10);
        assert_eq!(hole.index, 0);
        assert_eq!(run(&m, 0), Some((v(0), None, 10)));
        assert_eq!(run(&m, 1), Some((v(10), Some(l(50)), 5)));
        assert_eq!(run(&m, 2), None);
        assert_eq!(last(&m), Some((v(14), Some(l(54)), 1)));
    }

    #[test]
    fn contiguous_runs_merge_and_conflicting_ones_fail() {
        let empty: &[Pair] = &[];
        let m = add(empty, v(0), l(100), 4).unwrap();
        let m = add(&m, v(4), l(104), 6).unwrap();
        assert_eq!(m, [p(10, 100)]);
        // Re-adding the same mapping is idempotent.
        assert_eq!(add(&m, v(2), l(102), 3), Some(m.clone()));
        // Conflicting LBN is refused.
        assert_eq!(add(&m, v(2), l(200), 3), None);
        // Adding a non-contiguous continuation keeps separate runs.
        let m = add(&m, v(10), l(500), 5).unwrap();
        assert_eq!(m, [p(10, 100), p(15, 500)]);
    }

    #[test]
    fn remove_and_truncate_drop_trailing_holes() {
        let empty: &[Pair] = &[];
        let m = add(empty, v(0), l(100), 10).unwrap();
        // Punching a hole in the middle splits into 3 runs.
        let m = remove(&m, v(3), 4);
        assert_eq!(m, [p(3, 100), p(7, HOLE), p(10, 107)]);
        // Removing the tail drops both the tail and the now-trailing hole.
        let m2 = remove(&m, v(7), 3);
        assert_eq!(m2, [p(3, 100)]);
        // Truncating into a hole drops the trailing hole as well.
        let m3 = truncate(&m, v(5));
        assert_eq!(m3, [p(3, 100)]);
        assert_eq!(truncate(&m, v(0)), alloc::vec![]);
    }

    #[test]
    fn custom_mcb_pairs_trait_works_zero_alloc() {
        struct Table([Pair; 2]);
        impl McbPairs for Table {
            fn len(&self) -> usize {
                self.0.len()
            }
            fn get(&self, index: usize) -> Pair {
                self.0[index]
            }
        }
        let t = Table([p(4, HOLE), p(10, 50)]);
        assert!(!t.is_empty());
        assert!(McbPairs::is_empty(&[][..]));
        assert_eq!(lookup(&t, v(6)).unwrap().lbn, Some(l(52)));
        assert_eq!(last(&t), Some((v(9), Some(l(55)), 1)));
        assert_eq!(run(&t, 0), Some((v(0), None, 4)));
        assert_eq!(run(&t, 1), Some((v(4), Some(l(50)), 6)));

        // Slice McbPairs, truncation from i64, overflow, Debug, and adjacent hole merging.
        let slice: &[Pair] = &[p(4, HOLE), p(10, 50)];
        assert_eq!(lookup(slice, v(6)).unwrap().lbn, Some(l(52)));
        assert_eq!(Vbn::from_i64_trunc(0x1_0000_0005), v(5));
        assert_eq!(Lbn::from_i64_trunc(0x2_0000_0007), l(7));
        assert_eq!(v(u32::MAX).checked_add(1), None);
        assert_eq!(l(u32::MAX).checked_add(1), None);
        assert_eq!(v(0).checked_sub_u32(1), None);
        assert_eq!(add(slice, v(u32::MAX), l(0), 2), None);
        assert_eq!(add(slice, v(0), l(u32::MAX), 2), None);
        assert_eq!(alloc::format!("{:?}", v(0x10)), "Vbn(0x10)");
        assert_eq!(alloc::format!("{:?}", l(0x20)), "Lbn(0x20)");
        assert_eq!(alloc::format!("{:?}", Lbn::HOLE), "Lbn(HOLE)");
        // Removing next to an existing hole merges the two holes.
        let merged_holes = remove(slice, v(4), 2);
        assert_eq!(merged_holes, [p(6, HOLE), p(10, 52)]);
    }
}
