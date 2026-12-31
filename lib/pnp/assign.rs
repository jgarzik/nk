//! Which resources a device gets: one list of its requirements turned
//! into a resource list, against what other devices hold.
//!
//! A requirements list states each requirement as a descriptor,
//! optionally followed by alternatives to it
//! (`IO_RESOURCE_ALTERNATIVE`), in the order the driver prefers them.
//! Each requirement is given the first of its choices that can be had:
//! where firmware left the device if that satisfies the choice,
//! otherwise the lowest place the choice allows that nobody holds.
//!
//! NK's own rules, where Windows leaves the choice to a bus driver's
//! arbiter:
//!
//! - One table of claims for the whole machine ([`Claims`]) instead of
//!   an arbiter per bus. A device's ancestors do not stand in its way:
//!   what a bus holds is what its children are given out of.
//! - A line interrupt is given only where the requirement names one
//!   line or firmware configured one: NK routes no interrupts itself.
//! - Message-signalled interrupts are not claimed: the vectors are the
//!   hardware layer's to give out.

use crate::lib::pnp::resources::*;
use alloc::vec::Vec;

/// The kinds of numbers devices compete for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Space {
    Port,
    Memory,
    Interrupt,
    BusNumber,
}

/// The space a resource type's numbers are in.
pub const fn space_of(kind: u8) -> Option<Space> {
    match kind {
        TYPE_PORT => Some(Space::Port),
        TYPE_MEMORY | TYPE_MEMORY_LARGE => Some(Space::Memory),
        TYPE_INTERRUPT => Some(Space::Interrupt),
        TYPE_BUS_NUMBER => Some(Space::BusNumber),
        _ => None,
    }
}

/// Numbers `start` to `end` inclusive of one space.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Range {
    pub space: Space,
    pub start: u64,
    pub end: u64,
    /// Whether the holder lets others have the same numbers
    /// (`CmResourceShareShared`), if they share them too.
    pub shared: bool,
}

impl Range {
    fn overlaps(&self, other: &Range) -> bool {
        self.space == other.space && self.start <= other.end && other.start <= self.end
    }

    /// Whether the two cannot both be held.
    fn excludes(&self, other: &Range) -> bool {
        self.overlaps(other) && !(self.shared && other.shared)
    }
}

/// What a descriptor of a resource list holds, as a claim: nothing
/// (`Some(None)`) for a kind that is not numbers devices compete for,
/// for a message-signalled interrupt and for an empty range. `None`
/// if the descriptor names a range that runs past the end of its
/// space: a driver's error.
pub fn held_by(partial: &Partial) -> Option<Option<Range>> {
    let Some(space) = space_of(partial.kind) else {
        return Some(None);
    };
    let (start, length) = match partial.as_interrupt() {
        Some(_) if partial.is_message() => return Some(None),
        Some((_, _, vector, _)) => (u64::from(vector), 1),
        None => partial.as_range()?,
    };
    if length == 0 {
        return Some(None);
    }
    Some(Some(Range {
        space,
        start,
        end: start.checked_add(length - 1)?,
        shared: partial.share == SHARE_SHARED,
    }))
}

/// What every device of the machine holds. A holder is known by a
/// number of the caller's choosing.
#[derive(Debug, Default, Clone)]
pub struct Claims {
    /// The holder, the range, and whether the range is only kept for
    /// the holder (its boot configuration) rather than assigned to it.
    held: Vec<(usize, Range, bool)>,
}

impl Claims {
    pub const fn new() -> Self {
        Self { held: Vec::new() }
    }

    /// The claim that keeps `range` from being had, if there is one.
    /// Holders `exempt` says so of do not count; nor, with
    /// `over_kept`, do ranges that are only kept for a device.
    pub fn obstacle(
        &self,
        range: &Range,
        exempt: &dyn Fn(usize) -> bool,
        over_kept: bool,
    ) -> Option<Range> {
        self.held
            .iter()
            .find(|(holder, held, kept)| {
                held.excludes(range) && !exempt(*holder) && !(over_kept && *kept)
            })
            .map(|(_, held, _)| *held)
    }

    /// Record that `holder` holds `ranges`. `false`, and nothing
    /// recorded, if there is no memory.
    pub fn claim(&mut self, holder: usize, ranges: &[Range]) -> bool {
        self.record(holder, ranges, false)
    }

    /// Record that `ranges` are kept for `holder`: what firmware
    /// configured it with, until it is assigned its resources. A kept
    /// range sends a device that could go elsewhere elsewhere, and
    /// gives way to one that can go nowhere else, as Windows' arbiters
    /// let a fixed requirement overlap a boot allocation.
    pub fn keep(&mut self, holder: usize, ranges: &[Range]) -> bool {
        self.record(holder, ranges, true)
    }

    fn record(&mut self, holder: usize, ranges: &[Range], kept: bool) -> bool {
        if self.held.try_reserve_exact(ranges.len()).is_err() {
            return false;
        }
        self.held
            .extend(ranges.iter().map(|range| (holder, *range, kept)));
        true
    }

    /// Forget what `holder` holds. Returns how many claims that was.
    pub fn release(&mut self, holder: usize) -> usize {
        let before = self.held.len();
        self.held.retain(|(h, _, _)| *h != holder);
        // What is no longer held takes no memory.
        self.held.shrink_to_fit();
        before - self.held.len()
    }

    /// How many claims `holder` has.
    pub fn count(&self, holder: usize) -> usize {
        self.held.iter().filter(|(h, _, _)| *h == holder).count()
    }

    /// Assigned (non-kept) ranges currently held by `holder`: used to constrain
    /// child allocations behind a PCI-to-PCI bridge to the bridge's decoded
    /// forwarding windows.
    pub fn assigned_ranges(&self, holder: usize) -> Vec<Range> {
        self.held
            .iter()
            .filter_map(|&(h, range, kept)| (h == holder && !kept).then_some(range))
            .collect()
    }

    /// Unique non-exempt holders whose assigned or kept claims exclude `range`.
    pub fn conflicting_holders(
        &self,
        range: &Range,
        exempt: &dyn Fn(usize) -> bool,
        over_kept: bool,
    ) -> Vec<usize> {
        let mut out = Vec::new();
        for &(holder, held, kept) in &self.held {
            if held.excludes(range)
                && !exempt(holder)
                && !(over_kept && kept)
                && !out.contains(&holder)
            {
                out.push(holder);
            }
        }
        out
    }
}

/// Why a list of requirements could not be satisfied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// None of the choices of the requirement that starts at this
    /// descriptor can be had.
    Conflict(usize),
    /// The descriptor at this index is of a kind NK assigns nothing
    /// for.
    Unsupported(usize),
    NoMemory,
}

/// What a device was given.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Assignment {
    /// The partial descriptors of its raw resource list, in the order
    /// of the requirements.
    pub partials: Vec<Partial>,
    /// What it now holds, to be recorded in the [`Claims`].
    pub ranges: Vec<Range>,
    /// Indices into `partials` of multi-message MSI-X descriptors whose
    /// requirement requested `IrqPolicySpreadMessagesAcrossAllProcessors`.
    pub spread_interrupts: Vec<usize>,
}

/// The first multiple of `alignment` at or above `value`.
fn align_up(value: u64, alignment: u64) -> Option<u64> {
    match value % alignment {
        0 => Some(value),
        rest => value.checked_add(alignment - rest),
    }
}

/// One choice for one requirement: where it would go.
struct Choice<'a> {
    descriptor: &'a IoDescriptor,
    space: Space,
    wanted: Wanted,
}

impl Choice<'_> {
    fn shared(&self) -> bool {
        self.descriptor.share == SHARE_SHARED
    }

    fn range(&self, start: u64) -> Range {
        Range {
            space: self.space,
            start,
            end: start + (self.wanted.length - 1),
            shared: self.shared(),
        }
    }

    /// Whether the choice allows `length` numbers from `start`.
    fn allows(&self, start: u64, length: u64) -> bool {
        length == self.wanted.length
            && start % self.wanted.alignment == 0
            && start >= self.wanted.minimum
            && start
                .checked_add(length - 1)
                .is_some_and(|end| end <= self.wanted.maximum)
    }

    /// The descriptor of the device's raw resource list for this
    /// choice placed at `start`.
    fn partial(&self, start: u64) -> Partial {
        let d = self.descriptor;
        if self.space == Space::Interrupt {
            // A line: level and vector are its number; any processor.
            Partial::interrupt(d.share, d.flags, start as u16, 0, start as u32, 0xFFFF_FFFF)
        } else {
            Partial::range(d.kind, d.share, d.flags, start, self.wanted.length)
        }
    }
}

/// Satisfy `list` for a device. `boot` is what firmware configured the
/// device with (its boot configuration), `claims` what the machine's
/// devices hold, and `exempt` says which holders do not stand in this
/// device's way (its ancestors, and itself).
pub fn assign(
    list: &IoList,
    boot: &[Partial],
    claims: &Claims,
    exempt: &dyn Fn(usize) -> bool,
) -> Result<Assignment, Failure> {
    assign_in_windows(list, boot, claims, exempt, &[])
}

/// Like [`assign`], constraining `Memory`, `Port`, and `BusNumber` allocations
/// to lie inside `parent_windows` whenever `parent_windows` contains at least
/// one window for that resource space (PCIe bridge-window arbitration).
pub fn assign_in_windows(
    list: &IoList,
    boot: &[Partial],
    claims: &Claims,
    exempt: &dyn Fn(usize) -> bool,
    parent_windows: &[Range],
) -> Result<Assignment, Failure> {
    let mut result = Assignment::default();
    let descriptors = &list.descriptors;
    let mut at = 0;
    while at < descriptors.len() {
        // A requirement: a descriptor and the alternatives behind it.
        let mut end = at + 1;
        while end < descriptors.len() && descriptors[end].is_alternative() {
            end += 1;
        }
        let first = &descriptors[at];
        match first.kind {
            TYPE_NULL | TYPE_CONFIG_DATA => {}
            TYPE_DEVICE_PRIVATE => {
                let mut partial = Partial::new(TYPE_DEVICE_PRIVATE, first.share, first.flags);
                partial.data[..12].copy_from_slice(&first.data[..12]);
                push(&mut result.partials, partial)?;
            }
            _ => {
                let placed = descriptors[at..end].iter().find_map(|descriptor| {
                    place(
                        descriptor,
                        boot,
                        claims,
                        exempt,
                        &result.ranges,
                        parent_windows,
                    )
                });
                match placed {
                    Some(Placed::Unsupported) => return Err(Failure::Unsupported(at)),
                    Some(Placed::At(partial, range, spread)) => {
                        let idx = result.partials.len();
                        push(&mut result.partials, partial)?;
                        if spread {
                            push(&mut result.spread_interrupts, idx)?;
                        }
                        if let Some(range) = range {
                            push(&mut result.ranges, range)?;
                        }
                    }
                    None => return Err(Failure::Conflict(at)),
                }
            }
        }
        at = end;
    }
    Ok(result)
}

fn push<T>(list: &mut Vec<T>, item: T) -> Result<(), Failure> {
    list.try_reserve(1).map_err(|_| Failure::NoMemory)?;
    list.push(item);
    Ok(())
}

enum Placed {
    /// The descriptor, its claim (if any), and whether a multi-message
    /// interrupt requested `IrqPolicySpreadMessagesAcrossAllProcessors`.
    At(Partial, Option<Range>, bool),
    Unsupported,
}

/// Return sorted inclusive `[start, end]` parent windows matching `space`.
fn windows_for(parent_windows: &[Range], space: Space) -> Vec<(u64, u64)> {
    let mut out: Vec<(u64, u64)> = parent_windows
        .iter()
        .filter(|w| w.space == space && w.start <= w.end)
        .map(|w| (w.start, w.end))
        .collect();
    out.sort_unstable_by_key(|&(start, _)| start);
    out
}

/// Whether `[start, end]` fits within `windows` (or `windows` is empty).
fn inside_windows(windows: &[(u64, u64)], start: u64, end: u64) -> bool {
    windows.is_empty() || windows.iter().any(|&(ws, we)| ws <= start && end <= we)
}

/// Find the lowest aligned non-overlapping range in `[lo, hi]`.
fn scan_interval(
    choice: &Choice<'_>,
    lo: u64,
    hi: u64,
    claims: &Claims,
    exempt: &dyn Fn(usize) -> bool,
    own: &[Range],
    fixed: bool,
) -> Option<(u64, Range)> {
    if lo > hi {
        return None;
    }
    let mut start = align_up(lo, choice.wanted.alignment)?;
    loop {
        let end = start.checked_add(choice.wanted.length - 1)?;
        if end > hi {
            return None;
        }
        let range = choice.range(start);
        let obstacle = claims
            .obstacle(&range, exempt, fixed)
            .or_else(|| own.iter().find(|held| held.excludes(&range)).copied());
        match obstacle {
            None => return Some((start, range)),
            Some(held) => start = align_up(held.end.checked_add(1)?, choice.wanted.alignment)?,
        }
    }
}

/// Try one choice of a requirement. `None` if it cannot be had.
fn place(
    descriptor: &IoDescriptor,
    boot: &[Partial],
    claims: &Claims,
    exempt: &dyn Fn(usize) -> bool,
    own: &[Range],
    parent_windows: &[Range],
) -> Option<Placed> {
    let (Some(space), Some(wanted)) = (space_of(descriptor.kind), descriptor.wanted()) else {
        return Some(Placed::Unsupported);
    };
    let choice = Choice {
        descriptor,
        space,
        wanted,
    };
    if space == Space::Interrupt && descriptor.flags & INTERRUPT_MESSAGE != 0 {
        // As many messages as the range of tokens is long.
        let count = wanted.maximum.checked_sub(wanted.minimum)? + 1;
        // `IO_RESOURCE_DESCRIPTOR.u.Interrupt`: AffinityPolicy at data[8..12],
        // TargetedProcessors (KAFFINITY) at data[16..24]. Preserve an explicit
        // target mask (`IrqPolicySpecifiedProcessors` = 4) and record spread
        // requests (`IrqPolicySpreadMessagesAcrossAllProcessors` = 5).
        const IRQ_POLICY_SPECIFIED_PROCESSORS: u32 = 4;
        const IRQ_POLICY_SPREAD_MESSAGES_ACROSS_ALL_PROCESSORS: u32 = 5;
        let policy = u32::from_le_bytes(descriptor.data[8..12].try_into().unwrap());
        let affinity = if policy == IRQ_POLICY_SPECIFIED_PROCESSORS {
            u64::from_le_bytes(descriptor.data[16..24].try_into().unwrap())
        } else {
            0
        };
        let spread = count > 1 && policy == IRQ_POLICY_SPREAD_MESSAGES_ACROSS_ALL_PROCESSORS;
        let partial = Partial::raw_messages(
            descriptor.share,
            descriptor.flags,
            u16::try_from(count).ok()?,
            affinity,
        );
        return Some(Placed::At(partial, None, spread));
    }
    if wanted.length == 0 {
        // Nothing is asked for: the descriptor is passed on.
        return Some(Placed::At(choice.partial(wanted.minimum), None, false));
    }
    // A choice that names one place may have it though it is kept for
    // another device.
    let fixed = wanted
        .minimum
        .checked_add(wanted.length - 1)
        .is_some_and(|end| end == wanted.maximum);
    let windows = if space == Space::Interrupt {
        Vec::new()
    } else {
        windows_for(parent_windows, space)
    };
    let free = |range: &Range| {
        inside_windows(&windows, range.start, range.end)
            && claims.obstacle(range, exempt, fixed).is_none()
            && !own.iter().any(|held| held.excludes(range))
    };
    // Where firmware left the device, if this choice allows it and it lies
    // inside the parent bridge's decoded window (when one applies).
    let configured = boot.iter().find_map(|partial| {
        let (start, length) = match (space, partial.as_interrupt()) {
            (Space::Interrupt, Some((_, _, vector, _))) if !partial.is_message() => {
                (u64::from(vector), 1)
            }
            (Space::Interrupt, _) => return None,
            _ if space_of(partial.kind) == Some(space) => partial.as_range()?,
            _ => return None,
        };
        (choice.allows(start, length) && free(&choice.range(start))).then_some(start)
    });
    if let Some(start) = configured {
        return Some(Placed::At(
            choice.partial(start),
            Some(choice.range(start)),
            false,
        ));
    }
    if space == Space::Interrupt && wanted.minimum != wanted.maximum {
        // A line of the driver's or the bus's choosing: NK chooses none.
        return None;
    }
    // The lowest place the choice allows that nobody holds (and inside a
    // parent bridge window when the parent is a bridge with windows for this
    // space). For 64-bit memory requirements (`maximum > 4 GiB`), prefer
    // windows above 4 GiB first so large 64-bit BARs do not exhaust scarce
    // 32-bit MMIO space, falling back to below-4 GiB windows if needed.
    let found = if windows.is_empty() {
        scan_interval(
            &choice,
            wanted.minimum,
            wanted.maximum,
            claims,
            exempt,
            own,
            fixed,
        )
    } else if space == Space::Memory && wanted.maximum > u64::from(u32::MAX) {
        let try_win = |&(ws, we): &(u64, u64)| {
            scan_interval(
                &choice,
                wanted.minimum.max(ws),
                wanted.maximum.min(we),
                claims,
                exempt,
                own,
                fixed,
            )
        };
        windows
            .iter()
            .filter(|&&(ws, _)| ws > u64::from(u32::MAX))
            .find_map(try_win)
            .or_else(|| {
                windows
                    .iter()
                    .filter(|&&(ws, _)| ws <= u64::from(u32::MAX))
                    .find_map(try_win)
            })
    } else {
        windows.iter().find_map(|&(ws, we)| {
            scan_interval(
                &choice,
                wanted.minimum.max(ws),
                wanted.maximum.min(we),
                claims,
                exempt,
                own,
                fixed,
            )
        })
    };
    found.map(|(start, range)| Placed::At(choice.partial(start), Some(range), false))
}

/// Candidate started device that may be stopped and assigned relocated
/// resources during dynamic PnP resource rebalancing.
#[derive(Debug, Clone)]
pub struct RebalancePeer {
    /// Device identifier (PDO address).
    pub holder: usize,
    /// Filtered alternative `IO_RESOURCE_LIST`s for this device.
    pub lists: Vec<IoList>,
    /// Firmware boot configuration (preferred only when conflict-free).
    pub boot: Vec<Partial>,
    /// Parent PCI/PCIe bridge forwarding windows constraining this device.
    pub parent_windows: Vec<Range>,
    /// Holders exempt from conflicting with this device (itself and ancestors).
    pub exempt_holders: Vec<usize>,
}

/// One device's newly computed assignment inside a rebalance plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedAssignment {
    pub holder: usize,
    pub assignment: Assignment,
}

/// Conflict-free peer rebalance plan computed before sending any stop IRPs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RebalancePlan {
    /// Existing started peers that must be stopped and restarted with updated
    /// resources (only peers whose claims actually had to move).
    pub moved_peers: Vec<PlannedAssignment>,
    /// Newly computed assignment for the triggering device.
    pub target: Assignment,
}

/// Conflict-free parent bridge-window expansion/relocation rebalance plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeRebalancePlan {
    /// Expanded/relocated assignment for the parent PCI-to-PCI bridge.
    pub bridge: PlannedAssignment,
    /// Any sibling peers of the bridge that had to relocate to make room for
    /// the expanded bridge window.
    pub moved_siblings: Vec<PlannedAssignment>,
    /// Re-assigned resources for the bridge's existing started children inside
    /// the bridge's new forwarding windows.
    pub children: Vec<PlannedAssignment>,
    /// Newly computed assignment for the triggering child device.
    pub target: Assignment,
}

/// Assign the first satisfiable `IoList` of `peer` against `claims`, optionally
/// overriding its `parent_windows`.
fn assign_peer(
    peer: &RebalancePeer,
    claims: &Claims,
    windows_override: Option<&[Range]>,
) -> Option<Assignment> {
    let windows = windows_override.unwrap_or(&peer.parent_windows);
    let exempt = |h: usize| h == peer.holder || peer.exempt_holders.contains(&h);
    peer.lists
        .iter()
        .find_map(|list| assign_in_windows(list, &peer.boot, claims, &exempt, windows).ok())
}

/// Heuristic tightness score for ordering peers during joint bin-packing:
/// fixed/narrow-range or large-length devices are placed before flexible ones.
fn peer_priority_key(peer: &RebalancePeer) -> (bool, u64, core::cmp::Reverse<u64>) {
    let mut has_fixed = false;
    let mut min_span = u64::MAX;
    let mut max_len = 0u64;
    if let Some(list) = peer.lists.first() {
        for d in &list.descriptors {
            if let Some(w) = d.wanted()
                && w.length > 0
                && space_of(d.kind).is_some_and(|s| s != Space::Interrupt)
            {
                let span = w.maximum.saturating_sub(w.minimum);
                if span < w.length {
                    has_fixed = true;
                }
                min_span = min_span.min(span);
                max_len = max_len.max(w.length);
            }
        }
    }
    (!has_fixed, min_span, core::cmp::Reverse(max_len))
}

/// Collect all peers in `peers` whose current assigned claims overlap any
/// requirement envelope of `list` (within `parent_windows`).
fn overlapping_peers(
    list: &IoList,
    parent_windows: &[Range],
    claims: &Claims,
    peers: &[RebalancePeer],
) -> Vec<usize> {
    let mut out = Vec::new();
    for d in &list.descriptors {
        let Some(space) = space_of(d.kind) else {
            continue;
        };
        if space == Space::Interrupt {
            continue;
        }
        let Some(w) = d.wanted() else {
            continue;
        };
        if w.length == 0 {
            continue;
        }
        let wins = windows_for(parent_windows, space);
        let envelopes: Vec<(u64, u64)> = if wins.is_empty() {
            alloc::vec![(w.minimum, w.maximum)]
        } else {
            wins.into_iter()
                .filter_map(|(ws, we)| {
                    let lo = w.minimum.max(ws);
                    let hi = w.maximum.min(we);
                    (lo <= hi).then_some((lo, hi))
                })
                .collect()
        };
        for peer in peers {
            if out.contains(&peer.holder) {
                continue;
            }
            let held = claims.assigned_ranges(peer.holder);
            let touches = held.iter().any(|r| {
                r.space == space
                    && envelopes
                        .iter()
                        .any(|&(lo, hi)| r.start <= hi && lo <= r.end)
            });
            if touches {
                out.push(peer.holder);
            }
        }
    }
    out
}

/// Compute a minimal, conflict-free peer rebalance plan allowing `target` to
/// claim its required resources alongside a displaced subset of `peers`.
///
/// Returns `None` if no valid conflict-free placement exists (in which case
/// callers leave live claims and devices completely untouched).
pub fn plan_rebalance(
    target: &RebalancePeer,
    claims: &Claims,
    peers: &[RebalancePeer],
) -> Option<RebalancePlan> {
    if peers.is_empty() || target.lists.is_empty() {
        return None;
    }

    let mut base_claims = claims.clone();
    base_claims.release(target.holder);

    // Fast path: try single-peer displacement first (minimal disruption).
    let mut single_candidates = Vec::new();
    for list in &target.lists {
        for h in overlapping_peers(list, &target.parent_windows, &base_claims, peers) {
            if !single_candidates.contains(&h) {
                single_candidates.push(h);
            }
        }
    }
    for &cand in &single_candidates {
        let Some(peer) = peers.iter().find(|p| p.holder == cand) else {
            continue;
        };
        let mut trial = base_claims.clone();
        trial.release(peer.holder);
        let Some(target_assign) = assign_peer(target, &trial, None) else {
            continue;
        };
        if !trial.claim(target.holder, &target_assign.ranges) {
            continue;
        }
        if let Some(peer_assign) = assign_peer(peer, &trial, None) {
            return Some(RebalancePlan {
                moved_peers: alloc::vec![PlannedAssignment {
                    holder: peer.holder,
                    assignment: peer_assign,
                }],
                target: target_assign,
            });
        }
    }

    // Multi-peer path: release all overlapping relocatable peers to place
    // `target`, then transitively expand the strictly minimal displaced set
    // whose old claims collide with `target` or with relocated peers.
    for list in &target.lists {
        let overlap = overlapping_peers(list, &target.parent_windows, &base_claims, peers);
        if overlap.len() < 2 {
            continue;
        }
        let mut wide = base_claims.clone();
        for &h in &overlap {
            wide.release(h);
        }
        let target_exempt = |h: usize| h == target.holder || target.exempt_holders.contains(&h);
        let Ok(target_assign) = assign_in_windows(
            list,
            &target.boot,
            &wide,
            &target_exempt,
            &target.parent_windows,
        ) else {
            continue;
        };

        // Start displaced set with peers colliding directly with `target_assign`.
        let mut displaced: Vec<usize> = Vec::new();
        for r in &target_assign.ranges {
            for h in base_claims.conflicting_holders(r, &target_exempt, false) {
                if peers.iter().any(|p| p.holder == h) && !displaced.contains(&h) {
                    displaced.push(h);
                }
            }
        }

        // Iteratively try to place all displaced peers; if one fails, widen
        // `displaced` by one more overlapping peer (bounded by `overlap.len()`).
        loop {
            let mut ordered: Vec<&RebalancePeer> = displaced
                .iter()
                .filter_map(|&h| peers.iter().find(|p| p.holder == h))
                .collect();
            ordered.sort_by_key(|p| peer_priority_key(p));

            let mut trial = base_claims.clone();
            for &h in &displaced {
                trial.release(h);
            }
            if !trial.claim(target.holder, &target_assign.ranges) {
                break;
            }

            let mut placed = Vec::new();
            let mut all_ok = true;
            for peer in &ordered {
                let Some(a) = assign_peer(peer, &trial, None) else {
                    all_ok = false;
                    break;
                };
                if !trial.claim(peer.holder, &a.ranges) {
                    all_ok = false;
                    break;
                }
                placed.push(PlannedAssignment {
                    holder: peer.holder,
                    assignment: a,
                });
            }
            if all_ok {
                return Some(RebalancePlan {
                    moved_peers: placed,
                    target: target_assign,
                });
            }

            // Pull in one more overlapping peer that isn't displaced yet.
            let Some(&next) = overlap.iter().find(|h| !displaced.contains(h)) else {
                break;
            };
            displaced.push(next);
        }
    }

    None
}

/// Minimum aggregate space needed in `space` for a list of devices.
fn required_space_total(devices: &[&RebalancePeer], space: Space) -> (u64, u64) {
    let mut total = 0u64;
    let mut max_align = 1u64;
    for dev in devices {
        let Some(list) = dev.lists.first() else {
            continue;
        };
        let mut at = 0;
        while at < list.descriptors.len() {
            let mut end = at + 1;
            while end < list.descriptors.len() && list.descriptors[end].is_alternative() {
                end += 1;
            }
            // Pick the smallest non-zero matching choice in this requirement group.
            if let Some((len, align)) = list.descriptors[at..end]
                .iter()
                .filter_map(|d| {
                    (space_of(d.kind) == Some(space))
                        .then(|| d.wanted())
                        .flatten()
                        .filter(|w| w.length > 0)
                        .map(|w| (w.length, w.alignment.max(1)))
                })
                .min_by_key(|&(len, _)| len)
            {
                total = total.saturating_add(len);
                max_align = max_align.max(align);
            }
            at = end;
        }
    }
    (total, max_align)
}

/// Build an expanded copy of `list` where non-fixed `Memory` / `Port` bridge
/// window descriptors are grown to at least `(needed_mem, needed_port)`,
/// aligned to each descriptor's own window alignment (e.g. 1 MiB for PCI
/// memory windows, 4 KiB for PCI I/O windows).
fn expanded_bridge_list(list: &IoList, needed_mem: u64, needed_port: u64) -> Option<IoList> {
    let mut changed = false;
    let mut descriptors = Vec::new();
    for d in &list.descriptors {
        let mut copy = d.clone();
        if let Some(space) = space_of(d.kind)
            && matches!(space, Space::Memory | Space::Port)
            && let Some(w) = d.wanted()
            && w.length > 0
        {
            let need = if space == Space::Memory {
                needed_mem
            } else {
                needed_port
            };
            let is_fixed = w
                .minimum
                .checked_add(w.length - 1)
                .is_some_and(|end| end == w.maximum);
            let span = w.maximum.saturating_sub(w.minimum).saturating_add(1);
            if !is_fixed && need > w.length {
                let align = w.alignment.max(1);
                if let Some(grown) = align_up(need, align)
                    && grown <= span
                    && grown <= u64::from(u32::MAX)
                {
                    copy = IoDescriptor::range(
                        d.option & !OPTION_PREFERRED,
                        d.kind,
                        d.share,
                        d.flags,
                        Wanted {
                            length: grown,
                            alignment: align,
                            minimum: w.minimum,
                            maximum: w.maximum,
                        },
                    );
                    changed = true;
                }
            }
        }
        descriptors.push(copy);
    }
    changed.then_some(IoList {
        version: list.version,
        revision: list.revision,
        descriptors,
    })
}

/// Plan a parent PCI-to-PCI bridge window expansion/relocation when `target`
/// cannot fit inside `bridge`'s currently assigned forwarding windows.
///
/// Computes expanded/relocated bridge windows inside `bridge.parent_windows`
/// (optionally relocating `bridge_siblings` if needed), then jointly places
/// all `bridge_children` and `target` inside the bridge's new windows.
pub fn plan_bridge_rebalance(
    bridge: &RebalancePeer,
    bridge_children: &[RebalancePeer],
    target: &RebalancePeer,
    claims: &Claims,
    bridge_siblings: &[RebalancePeer],
) -> Option<BridgeRebalancePlan> {
    if bridge.lists.is_empty() || target.lists.is_empty() {
        return None;
    }

    let mut all_children: Vec<&RebalancePeer> = bridge_children.iter().collect();
    all_children.push(target);
    let (needed_mem, mem_align) = required_space_total(&all_children, Space::Memory);
    let (needed_port, port_align) = required_space_total(&all_children, Space::Port);
    // Add one extra alignment quantum as headroom for alignment padding between
    // differently sized child BARs (also try exact first, then padded).
    let mem_candidates = [needed_mem, needed_mem.saturating_add(mem_align)];
    let port_candidates = [needed_port, needed_port.saturating_add(port_align)];

    // Base claims without bridge, its children, or target.
    let mut base_claims = claims.clone();
    base_claims.release(bridge.holder);
    base_claims.release(target.holder);
    for child in bridge_children {
        base_claims.release(child.holder);
    }

    // Build candidate bridge requirement lists: first unmodified (in case
    // bridge has a larger alternative), then expanded to exact/padded needs.
    let mut candidate_lists: Vec<IoList> = bridge.lists.clone();
    for &m in &mem_candidates {
        for &p in &port_candidates {
            for list in &bridge.lists {
                if let Some(expanded) = expanded_bridge_list(list, m, p)
                    && !candidate_lists.contains(&expanded)
                {
                    candidate_lists.push(expanded);
                }
            }
        }
    }

    for cand_list in candidate_lists {
        let expanded_bridge = RebalancePeer {
            holder: bridge.holder,
            lists: alloc::vec![cand_list],
            boot: Vec::new(), // Do not stick to the too-small boot window.
            parent_windows: bridge.parent_windows.clone(),
            exempt_holders: bridge.exempt_holders.clone(),
        };

        // Try placing the expanded bridge directly, or by rebalancing its siblings.
        let (bridge_assign, moved_siblings) =
            if let Some(a) = assign_peer(&expanded_bridge, &base_claims, None) {
                (a, Vec::new())
            } else if let Some(sib_plan) =
                plan_rebalance(&expanded_bridge, &base_claims, bridge_siblings)
            {
                (sib_plan.target, sib_plan.moved_peers)
            } else {
                continue;
            };

        let mut trial = base_claims.clone();
        for sib in &moved_siblings {
            trial.release(sib.holder);
        }
        if !trial.claim(bridge.holder, &bridge_assign.ranges) {
            continue;
        }
        let mut sibs_ok = true;
        for sib in &moved_siblings {
            if !trial.claim(sib.holder, &sib.assignment.ranges) {
                sibs_ok = false;
                break;
            }
        }
        if !sibs_ok {
            continue;
        }

        let new_windows = bridge_assign.ranges.clone();
        let mut ordered_children: Vec<&RebalancePeer> = bridge_children.iter().collect();
        ordered_children.push(target);
        ordered_children.sort_by_key(|p| peer_priority_key(p));

        let mut child_assignments = Vec::new();
        let mut target_assignment = None;
        let mut all_fit = true;
        for dev in ordered_children {
            // Clear boot preference so children pack cleanly inside the new window.
            let fresh = RebalancePeer {
                boot: Vec::new(),
                ..dev.clone()
            };
            let Some(a) = assign_peer(&fresh, &trial, Some(&new_windows)) else {
                all_fit = false;
                break;
            };
            if !trial.claim(dev.holder, &a.ranges) {
                all_fit = false;
                break;
            }
            if dev.holder == target.holder {
                target_assignment = Some(a);
            } else {
                child_assignments.push(PlannedAssignment {
                    holder: dev.holder,
                    assignment: a,
                });
            }
        }

        if all_fit && let Some(target_assign) = target_assignment {
            return Some(BridgeRebalancePlan {
                bridge: PlannedAssignment {
                    holder: bridge.holder,
                    assignment: bridge_assign,
                },
                moved_siblings,
                children: child_assignments,
                target: target_assign,
            });
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOBODY: &dyn Fn(usize) -> bool = &|_| false;

    fn list(descriptors: Vec<IoDescriptor>) -> IoList {
        IoList {
            version: 1,
            revision: 1,
            descriptors,
        }
    }

    fn private(index: u32) -> IoDescriptor {
        let mut descriptor = IoDescriptor::interrupt(0, 0, 0, 1, index);
        descriptor.kind = TYPE_DEVICE_PRIVATE;
        descriptor
    }

    /// The AHCI controller of the reference machine: its requirements
    /// (`BasicConfigVector`), with the device-private descriptors
    /// pci.sys puts behind each address range.
    fn ahci() -> IoList {
        list(vec![
            IoDescriptor::range(
                1,
                TYPE_PORT,
                1,
                0x131,
                Wanted {
                    length: 0x20,
                    alignment: 0x20,
                    minimum: 0x6040,
                    maximum: 0x605F,
                },
            ),
            IoDescriptor::range(
                8,
                TYPE_PORT,
                1,
                0x131,
                Wanted {
                    length: 0x20,
                    alignment: 0x20,
                    minimum: 0,
                    maximum: 0xFFFF_FFFF,
                },
            ),
            private(4),
            IoDescriptor::range(
                1,
                TYPE_MEMORY,
                1,
                0x80,
                Wanted {
                    length: 0x1000,
                    alignment: 0x1000,
                    minimum: 0x8101_0000,
                    maximum: 0x8101_0FFF,
                },
            ),
            IoDescriptor::range(
                8,
                TYPE_MEMORY,
                1,
                0x80,
                Wanted {
                    length: 0x1000,
                    alignment: 0x1000,
                    minimum: 0,
                    maximum: 0xFFFF_FFFF,
                },
            ),
            private(5),
            IoDescriptor::interrupt(1, 1, 3, MESSAGE_TOKEN, MESSAGE_TOKEN),
            IoDescriptor::interrupt(8, 3, 0, 0, 0xFFFF_FFFF),
        ])
    }

    /// What Windows gave it (`Control\AllocConfig`).
    #[test]
    fn the_ahci_controller_gets_what_windows_gave_it() {
        let assignment = assign(&ahci(), &[], &Claims::new(), NOBODY).unwrap();
        let mut bar4 = Partial::new(TYPE_DEVICE_PRIVATE, 0, 0);
        bar4.data[..8].copy_from_slice(&[1, 0, 0, 0, 4, 0, 0, 0]);
        let mut bar5 = Partial::new(TYPE_DEVICE_PRIVATE, 0, 0);
        bar5.data[..8].copy_from_slice(&[1, 0, 0, 0, 5, 0, 0, 0]);
        assert_eq!(
            assignment.partials,
            [
                Partial::range(TYPE_PORT, 1, 0x131, 0x6040, 0x20),
                bar4,
                Partial::range(TYPE_MEMORY, 1, 0x80, 0x8101_0000, 0x1000),
                bar5,
                Partial::raw_messages(1, 3, 1, 0),
            ]
        );
        // The message interrupt claims nothing.
        assert_eq!(
            assignment.ranges,
            [
                Range {
                    space: Space::Port,
                    start: 0x6040,
                    end: 0x605F,
                    shared: false
                },
                Range {
                    space: Space::Memory,
                    start: 0x8101_0000,
                    end: 0x8101_0FFF,
                    shared: false
                },
            ]
        );
    }

    #[test]
    fn a_held_range_sends_the_device_to_its_alternative() {
        let mut claims = Claims::new();
        assert!(claims.claim(
            7,
            &[Range {
                space: Space::Port,
                start: 0x6050,
                end: 0x6050,
                shared: false
            }]
        ));
        let assignment = assign(&ahci(), &[], &claims, NOBODY).unwrap();
        // The lowest aligned place of the alternative: port 0.
        assert_eq!(assignment.partials[0].as_range(), Some((0, 0x20)));
        // Unless the holder is one that does not count.
        let assignment = assign(&ahci(), &[], &claims, &|holder| holder == 7).unwrap();
        assert_eq!(assignment.partials[0].as_range(), Some((0x6040, 0x20)));
        assert_eq!(claims.count(7), 1);
        assert_eq!(claims.release(7), 1);
        assert_eq!(claims.release(7), 0);
    }

    #[test]
    fn the_search_steps_over_what_is_held() {
        let mut claims = Claims::new();
        let held = |start, end| Range {
            space: Space::Memory,
            start,
            end,
            shared: false,
        };
        claims.claim(1, &[held(0x1000, 0x2FFF), held(0x4000, 0x4010)]);
        let wanted = list(vec![IoDescriptor::range(
            0,
            TYPE_MEMORY,
            1,
            0,
            Wanted {
                length: 0x1000,
                alignment: 0x1000,
                minimum: 0x1800,
                maximum: 0xFFFF,
            },
        )]);
        let assignment = assign(&wanted, &[], &claims, NOBODY).unwrap();
        assert_eq!(assignment.partials[0].as_range(), Some((0x3000, 0x1000)));
        // Nothing left below the maximum.
        claims.claim(2, &[held(0x3000, 0xFFFF)]);
        assert_eq!(
            assign(&wanted, &[], &claims, NOBODY),
            Err(Failure::Conflict(0))
        );
    }

    #[test]
    fn two_requirements_of_one_device_do_not_overlap() {
        let wanted = list(vec![
            IoDescriptor::range(
                0,
                TYPE_PORT,
                1,
                1,
                Wanted {
                    length: 0x10,
                    alignment: 0x10,
                    minimum: 0x100,
                    maximum: 0x1FF,
                },
            ),
            IoDescriptor::range(
                0,
                TYPE_PORT,
                1,
                1,
                Wanted {
                    length: 0x10,
                    alignment: 0x10,
                    minimum: 0x100,
                    maximum: 0x1FF,
                },
            ),
        ]);
        let assignment = assign(&wanted, &[], &Claims::new(), NOBODY).unwrap();
        assert_eq!(assignment.partials[0].as_range(), Some((0x100, 0x10)));
        assert_eq!(assignment.partials[1].as_range(), Some((0x110, 0x10)));
    }

    #[test]
    fn shared_ranges_may_be_held_twice() {
        let mut claims = Claims::new();
        let line = |shared| Range {
            space: Space::Interrupt,
            start: 10,
            end: 10,
            shared,
        };
        claims.claim(1, &[line(true)]);
        let shared = list(vec![IoDescriptor::interrupt(0, SHARE_SHARED, 0, 10, 10)]);
        let assignment = assign(&shared, &[], &claims, NOBODY).unwrap();
        assert_eq!(
            assignment.partials[0].as_interrupt(),
            Some((10, 0, 10, 0xFFFF_FFFF))
        );
        let exclusive = list(vec![IoDescriptor::interrupt(0, 1, 0, 10, 10)]);
        assert_eq!(
            assign(&exclusive, &[], &claims, NOBODY),
            Err(Failure::Conflict(0))
        );
    }

    /// Without the message alternative, the controller's interrupt is
    /// the line firmware configured (10 on the reference machine).
    #[test]
    fn a_line_comes_from_the_boot_configuration() {
        let wanted = list(vec![IoDescriptor::interrupt(
            0,
            SHARE_SHARED,
            0,
            0,
            0xFFFF_FFFF,
        )]);
        assert_eq!(
            assign(&wanted, &[], &Claims::new(), NOBODY),
            Err(Failure::Conflict(0))
        );
        let boot = [
            Partial::range(TYPE_PORT, 1, 1, 0x6040, 0x20),
            Partial::raw_messages(1, 3, 1, 0),
            Partial::interrupt(SHARE_SHARED, 0, 10, 0, 10, u64::MAX),
        ];
        let assignment = assign(&wanted, &boot, &Claims::new(), NOBODY).unwrap();
        assert_eq!(
            assignment.partials[0].as_interrupt(),
            Some((10, 0, 10, 0xFFFF_FFFF))
        );
        assert_eq!(assignment.ranges[0].start, 10);
    }

    #[test]
    fn the_boot_configuration_is_preferred_where_a_choice_allows_it() {
        let wanted = list(vec![IoDescriptor::range(
            0,
            TYPE_MEMORY,
            1,
            0,
            Wanted {
                length: 0x1000,
                alignment: 0x1000,
                minimum: 0,
                maximum: 0xFFFF_FFFF,
            },
        )]);
        let boot = [Partial::range(TYPE_MEMORY, 1, 0, 0x8101_0000, 0x1000)];
        let assignment = assign(&wanted, &boot, &Claims::new(), NOBODY).unwrap();
        assert_eq!(
            assignment.partials[0].as_range(),
            Some((0x8101_0000, 0x1000))
        );
        // A boot range of another length, or one that is held, is not
        // used.
        let other = [Partial::range(TYPE_MEMORY, 1, 0, 0x8101_0000, 0x2000)];
        let assignment = assign(&wanted, &other, &Claims::new(), NOBODY).unwrap();
        assert_eq!(assignment.partials[0].as_range(), Some((0, 0x1000)));
        let mut claims = Claims::new();
        claims.claim(
            1,
            &[Range {
                space: Space::Memory,
                start: 0x8101_0800,
                end: 0x8101_0900,
                shared: false,
            }],
        );
        let assignment = assign(&wanted, &boot, &claims, NOBODY).unwrap();
        assert_eq!(assignment.partials[0].as_range(), Some((0, 0x1000)));
    }

    #[test]
    fn what_asks_for_nothing_and_what_is_not_assigned() {
        let mut config = IoDescriptor::interrupt(1, 0, 0, 1, 0);
        config.kind = TYPE_CONFIG_DATA;
        let mut null = IoDescriptor::interrupt(0, 0, 0, 0, 0);
        null.kind = TYPE_NULL;
        let empty = IoDescriptor::range(
            0,
            TYPE_MEMORY,
            1,
            0,
            Wanted {
                length: 0,
                alignment: 1,
                minimum: 0x5000,
                maximum: 0x5000,
            },
        );
        let assignment = assign(
            &list(vec![config, null, empty]),
            &[],
            &Claims::new(),
            NOBODY,
        )
        .unwrap();
        assert_eq!(assignment.partials.len(), 1);
        assert_eq!(assignment.partials[0].as_range(), Some((0x5000, 0)));
        assert!(assignment.ranges.is_empty());
        let mut dma = IoDescriptor::interrupt(0, 0, 0, 0, 0);
        dma.kind = TYPE_DMA;
        assert_eq!(
            assign(&list(vec![private(1), dma]), &[], &Claims::new(), NOBODY),
            Err(Failure::Unsupported(1))
        );
    }

    #[test]
    fn requirements_that_cannot_be_met_at_all() {
        // Longer than the range it must lie in.
        let wanted = list(vec![IoDescriptor::range(
            0,
            TYPE_PORT,
            1,
            0,
            Wanted {
                length: 0x20,
                alignment: 1,
                minimum: 0x10,
                maximum: 0x1F,
            },
        )]);
        assert_eq!(
            assign(&wanted, &[], &Claims::new(), NOBODY),
            Err(Failure::Conflict(0))
        );
        // At the very top of the address space.
        let wanted = list(vec![IoDescriptor::range(
            0,
            TYPE_MEMORY,
            1,
            0,
            Wanted {
                length: 0x1000,
                alignment: 0x1000,
                minimum: u64::MAX - 0x10,
                maximum: u64::MAX,
            },
        )]);
        assert_eq!(
            assign(&wanted, &[], &Claims::new(), NOBODY),
            Err(Failure::Conflict(0))
        );
        // More messages than a count holds.
        let wanted = list(vec![IoDescriptor::interrupt(0, 1, 3, 0, MESSAGE_TOKEN)]);
        assert_eq!(
            assign(&wanted, &[], &Claims::new(), NOBODY),
            Err(Failure::Conflict(0))
        );
    }

    #[test]
    fn several_messages() {
        let wanted = list(vec![IoDescriptor::interrupt(
            0,
            1,
            3,
            MESSAGE_TOKEN - 3,
            MESSAGE_TOKEN,
        )]);
        let assignment = assign(&wanted, &[], &Claims::new(), NOBODY).unwrap();
        assert_eq!(
            assignment.partials[0].as_interrupt(),
            Some((0, 4, MESSAGE_TOKEN, 0))
        );
    }

    /// The reference machine's PCI root requires ports 0 to 0xCF7,
    /// which hold the clock's ports that firmware configured another
    /// device with: the root gets them all the same, while a device
    /// that could go anywhere is sent past what is kept.
    #[test]
    fn a_fixed_requirement_overlaps_what_is_kept_for_another() {
        let mut claims = Claims::new();
        let clock = Range {
            space: Space::Port,
            start: 0x70,
            end: 0x71,
            shared: false,
        };
        assert!(claims.keep(9, &[clock]));
        let wanted = |length, minimum, maximum| Wanted {
            length,
            alignment: 1,
            minimum,
            maximum,
        };
        let root = list(vec![IoDescriptor::range(
            0,
            TYPE_PORT,
            1,
            0,
            wanted(0xCF8, 0, 0xCF7),
        )]);
        let assignment = assign(&root, &[], &claims, NOBODY).unwrap();
        assert_eq!(assignment.partials[0].as_range(), Some((0, 0xCF8)));
        let anywhere = list(vec![IoDescriptor::range(
            0,
            TYPE_PORT,
            1,
            0,
            wanted(2, 0x70, 0xFFFF),
        )]);
        let assignment = assign(&anywhere, &[], &claims, NOBODY).unwrap();
        assert_eq!(assignment.partials[0].as_range(), Some((0x72, 2)));
        // What is assigned, not merely kept, gives way to nobody.
        claims.release(9);
        assert!(claims.claim(9, &[clock]));
        assert_eq!(
            assign(&root, &[], &claims, NOBODY),
            Err(Failure::Conflict(0))
        );
    }

    #[test]
    fn what_a_descriptor_holds() {
        let port = Partial::range(TYPE_PORT, 1, 1, 0x6040, 0x20);
        assert_eq!(
            held_by(&port),
            Some(Some(Range {
                space: Space::Port,
                start: 0x6040,
                end: 0x605F,
                shared: false
            }))
        );
        let line = Partial::interrupt(SHARE_SHARED, 0, 10, 0, 10, u64::MAX);
        assert_eq!(
            held_by(&line),
            Some(Some(Range {
                space: Space::Interrupt,
                start: 10,
                end: 10,
                shared: true
            }))
        );
        assert_eq!(held_by(&Partial::raw_messages(1, 3, 1, 0)), Some(None));
        assert_eq!(
            held_by(&Partial::new(TYPE_DEVICE_PRIVATE, 0, 0)),
            Some(None)
        );
        assert_eq!(
            held_by(&Partial::range(TYPE_MEMORY, 1, 0, 0x1000, 0)),
            Some(None)
        );
        // To the last byte of the space, and one past it.
        let last = Partial::range(TYPE_MEMORY, 1, 0, u64::MAX - 0xFFF, 0x1000);
        assert_eq!(held_by(&last).unwrap().unwrap().end, u64::MAX);
        let beyond = Partial::range(TYPE_MEMORY, 1, 0, u64::MAX - 0xFFF, 0x1001);
        assert_eq!(held_by(&beyond), None);
        let large = Partial::range(TYPE_MEMORY_LARGE, 1, MEMORY_LARGE_64, u64::MAX, 1 << 40);
        assert_eq!(held_by(&large), None);
    }

    #[test]
    fn bus_numbers_and_spaces() {
        let mut bus = IoDescriptor::interrupt(0, 1, 0, 0, 0);
        bus.kind = TYPE_BUS_NUMBER;
        bus.data[..4].copy_from_slice(&0x100u32.to_le_bytes());
        bus.data[8..12].copy_from_slice(&0xFFu32.to_le_bytes());
        let assignment = assign(&list(vec![bus]), &[], &Claims::new(), NOBODY).unwrap();
        assert_eq!(assignment.partials[0].as_range(), Some((0, 0x100)));
        assert_eq!(assignment.ranges[0].space, Space::BusNumber);
        assert_eq!(space_of(TYPE_MEMORY_LARGE), Some(Space::Memory));
        assert_eq!(space_of(TYPE_DEVICE_PRIVATE), None);
    }

    #[test]
    fn specified_processor_affinity_is_preserved_for_messages() {
        let mut msg = IoDescriptor::interrupt(
            0,
            1,
            INTERRUPT_LATCHED | INTERRUPT_MESSAGE,
            0xFFFF_FFFE,
            0xFFFF_FFFE,
        );
        // IrqPolicySpecifiedProcessors (4) targeting CPU 2 (mask 0x4).
        msg.data[8..12].copy_from_slice(&4u32.to_le_bytes());
        msg.data[16..24].copy_from_slice(&0x4u64.to_le_bytes());
        let assignment = assign(&list(vec![msg]), &[], &Claims::new(), NOBODY).unwrap();
        assert_eq!(
            assignment.partials[0].as_interrupt(),
            Some((0, 1, MESSAGE_TOKEN, 0x4))
        );
    }

    #[test]
    fn bridge_window_arbitration_constrains_and_relocates_child_bars() {
        let bridge = 100usize;
        let sibling = 101usize;
        let mut claims = Claims::new();
        let win1 = Range {
            space: Space::Memory,
            start: 0xFE80_0000,
            end: 0xFE8F_FFFF,
            shared: false,
        };
        let win2 = Range {
            space: Space::Memory,
            start: 0x0000_0008_0000_0000,
            end: 0x0000_0008_001F_FFFF,
            shared: false,
        };
        let bus_win = Range {
            space: Space::BusNumber,
            start: 1,
            end: 2,
            shared: false,
        };
        // Kept boot claim should NOT appear in assigned_ranges.
        assert!(claims.keep(
            bridge,
            &[Range {
                space: Space::Port,
                start: 0x2000,
                end: 0x2FFF,
                shared: false,
            }]
        ));
        assert!(claims.claim(bridge, &[win2, win1, bus_win]));
        let windows = claims.assigned_ranges(bridge);
        assert_eq!(windows.len(), 3);
        let exempt = |h: usize| h == bridge;

        // 1. Relocatable BAR with no boot config allocates at the start of win1,
        //    NOT at 0x0000_0000 outside the bridge window.
        let bar_req = IoDescriptor::range(
            0,
            TYPE_MEMORY,
            1,
            0,
            Wanted {
                length: 0x4000,
                alignment: 0x4000,
                minimum: 0,
                maximum: 0xFFFF_FFFF,
            },
        );
        let a1 = assign_in_windows(
            &list(vec![bar_req.clone()]),
            &[],
            &claims,
            &exempt,
            &windows,
        )
        .unwrap();
        assert_eq!(a1.partials[0].as_range(), Some((0xFE80_0000, 0x4000)));

        // 2. Sibling already claims the start of win1; child skips sibling inside win1.
        assert!(claims.claim(sibling, &a1.ranges));
        let a2 = assign_in_windows(
            &list(vec![bar_req.clone()]),
            &[],
            &claims,
            &exempt,
            &windows,
        )
        .unwrap();
        assert_eq!(a2.partials[0].as_range(), Some((0xFE80_4000, 0x4000)));

        // 3. Boot BAR outside the bridge window is rejected and relocated inside win1.
        let bad_boot = [Partial::range(TYPE_MEMORY, 1, 0, 0xE000_0000, 0x4000)];
        let a3 = assign_in_windows(
            &list(vec![bar_req.clone()]),
            &bad_boot,
            &claims,
            &exempt,
            &windows,
        )
        .unwrap();
        assert_eq!(a3.partials[0].as_range(), Some((0xFE80_4000, 0x4000)));

        // 4. Boot BAR inside win1 (free slot) is kept.
        let good_boot = [Partial::range(TYPE_MEMORY, 1, 0, 0xFE81_0000, 0x4000)];
        let a4 = assign_in_windows(&list(vec![bar_req]), &good_boot, &claims, &exempt, &windows)
            .unwrap();
        assert_eq!(a4.partials[0].as_range(), Some((0xFE81_0000, 0x4000)));

        // 5. 64-bit BAR above 4 GiB selects win2 (skipping win1 where lo > hi).
        let bar64 = IoDescriptor::range(
            0,
            TYPE_MEMORY,
            1,
            0,
            Wanted {
                length: 0x1_0000,
                alignment: 0x1_0000,
                minimum: 0x1_0000_0000,
                maximum: 0x0000_00FF_FFFF_FFFF,
            },
        );
        let a5 = assign_in_windows(&list(vec![bar64]), &[], &claims, &exempt, &windows).unwrap();
        assert_eq!(
            a5.partials[0].as_range(),
            Some((0x0000_0008_0000_0000, 0x1_0000))
        );

        // 6. BAR larger than any bridge window returns Conflict rather than escaping.
        let huge = IoDescriptor::range(
            0,
            TYPE_MEMORY,
            1,
            0,
            Wanted {
                length: 0x40_0000,
                alignment: 0x10_0000,
                minimum: 0,
                maximum: u64::MAX,
            },
        );
        assert_eq!(
            assign_in_windows(&list(vec![huge]), &[], &claims, &exempt, &windows),
            Err(Failure::Conflict(0))
        );
    }

    #[test]
    fn message_spread_policy_is_recorded_only_for_multi_message_spread() {
        let mut spread_req = IoDescriptor::interrupt(0, 1, INTERRUPT_MESSAGE, 0, 3);
        spread_req.data[8..12].copy_from_slice(&5u32.to_le_bytes()); // IrqPolicySpreadMessagesAcrossAllProcessors

        let mut single_spread = IoDescriptor::interrupt(0, 1, INTERRUPT_MESSAGE, 0, 0);
        single_spread.data[8..12].copy_from_slice(&5u32.to_le_bytes());

        let mut default_req = IoDescriptor::interrupt(0, 1, INTERRUPT_MESSAGE, 0, 3);
        default_req.data[8..12].copy_from_slice(&0u32.to_le_bytes());

        let claims = Claims::new();
        let assigned = assign(
            &list(vec![default_req, spread_req, single_spread]),
            &[],
            &claims,
            NOBODY,
        )
        .unwrap();
        assert_eq!(assigned.partials.len(), 3);
        assert_eq!(assigned.spread_interrupts, vec![1]);
    }

    #[test]
    fn wide_64bit_bar_prefers_above_4g_bridge_window_over_32bit() {
        let bridge = 200usize;
        let mut claims = Claims::new();
        let win32 = Range {
            space: Space::Memory,
            start: 0xC000_0000,
            end: 0xC0FF_FFFF,
            shared: false,
        };
        let win64 = Range {
            space: Space::Memory,
            start: 0x0000_0008_0000_0000,
            end: 0x0000_0008_00FF_FFFF,
            shared: false,
        };
        assert!(claims.claim(bridge, &[win32, win64]));
        let windows = claims.assigned_ranges(bridge);
        let exempt = |h: usize| h == bridge;

        // 64-bit relocatable BAR with minimum=0, maximum=u64::MAX picks win64 first.
        let bar64_any = IoDescriptor::range(
            0,
            TYPE_MEMORY,
            1,
            0,
            Wanted {
                length: 0x10_0000,
                alignment: 0x10_0000,
                minimum: 0,
                maximum: u64::MAX,
            },
        );
        let a = assign_in_windows(
            &list(vec![bar64_any.clone()]),
            &[],
            &claims,
            &exempt,
            &windows,
        )
        .unwrap();
        assert_eq!(
            a.partials[0].as_range(),
            Some((0x0000_0008_0000_0000, 0x10_0000))
        );

        // If win64 is full, the same 64-bit BAR falls back into win32.
        assert!(claims.claim(201, &[win64]));
        let b = assign_in_windows(&list(vec![bar64_any]), &[], &claims, &exempt, &windows).unwrap();
        assert_eq!(b.partials[0].as_range(), Some((0xC000_0000, 0x10_0000)));
    }

    #[test]
    fn seeded_ram_and_firmware_claims_block_relocatable_bars_but_allow_fixed_acpi() {
        let system = usize::MAX;
        let mut claims = Claims::new();
        // Hard RAM claim [0x0000_0000 ..= 0x7FFF_FFFF]
        assert!(claims.claim(
            system,
            &[Range {
                space: Space::Memory,
                start: 0,
                end: 0x7FFF_FFFF,
                shared: false,
            }]
        ));
        // Soft firmware reservation for ECAM [0xB000_0000 ..= 0xBFFF_FFFF]
        assert!(claims.keep(
            system,
            &[Range {
                space: Space::Memory,
                start: 0xB000_0000,
                end: 0xBFFF_FFFF,
                shared: false,
            }]
        ));
        // Relocatable BAR starting at 0 skips RAM and skips kept ECAM.
        let bar = IoDescriptor::range(
            0,
            TYPE_MEMORY,
            1,
            0,
            Wanted {
                length: 0x10_0000,
                alignment: 0x10_0000,
                minimum: 0xB000_0000,
                maximum: 0xD000_0000,
            },
        );
        let assigned = assign(&list(vec![bar]), &[], &claims, NOBODY).unwrap();
        assert_eq!(
            assigned.partials[0].as_range(),
            Some((0xC000_0000, 0x10_0000))
        );
        // Fixed ACPI motherboard resource at ECAM base still succeeds over kept range.
        let acpi_ecam = IoDescriptor::range(
            0,
            TYPE_MEMORY,
            1,
            0,
            Wanted {
                length: 0x1000_0000,
                alignment: 1,
                minimum: 0xB000_0000,
                maximum: 0xBFFF_FFFF,
            },
        );
        let assigned_acpi = assign(&list(vec![acpi_ecam]), &[], &claims, NOBODY).unwrap();
        assert_eq!(
            assigned_acpi.partials[0].as_range(),
            Some((0xB000_0000, 0x1000_0000))
        );
    }

    #[test]
    fn peer_rebalance_relocates_overlapping_device_for_fixed_newcomer() {
        let mut claims = Claims::new();
        // Started peer 10 holds relocatable 1 MiB BAR at 0x8000_0000..0x800F_FFFF.
        let peer_req = IoDescriptor::range(
            0,
            TYPE_MEMORY,
            1,
            0,
            Wanted {
                length: 0x10_0000,
                alignment: 0x10_0000,
                minimum: 0x8000_0000,
                maximum: 0x80FF_FFFF,
            },
        );
        let peer_first = assign(&list(vec![peer_req.clone()]), &[], &claims, NOBODY).unwrap();
        assert!(claims.claim(10, &peer_first.ranges));
        assert_eq!(
            peer_first.partials[0].as_range(),
            Some((0x8000_0000, 0x10_0000))
        );

        // Newcomer 20 requires a FIXED 1 MiB range at 0x8000_0000..0x800F_FFFF.
        let newcomer_req = IoDescriptor::range(
            0,
            TYPE_MEMORY,
            1,
            0,
            Wanted {
                length: 0x10_0000,
                alignment: 0x10_0000,
                minimum: 0x8000_0000,
                maximum: 0x800F_FFFF,
            },
        );
        // Direct assignment fails with conflict.
        assert_eq!(
            assign(&list(vec![newcomer_req.clone()]), &[], &claims, NOBODY),
            Err(Failure::Conflict(0))
        );

        let peer = RebalancePeer {
            holder: 10,
            lists: vec![list(vec![peer_req])],
            boot: vec![],
            parent_windows: vec![],
            exempt_holders: vec![],
        };
        let target = RebalancePeer {
            holder: 20,
            lists: vec![list(vec![newcomer_req])],
            boot: vec![],
            parent_windows: vec![],
            exempt_holders: vec![],
        };

        let plan = plan_rebalance(&target, &claims, &[peer]).unwrap();
        assert_eq!(
            plan.target.partials[0].as_range(),
            Some((0x8000_0000, 0x10_0000))
        );
        assert_eq!(plan.moved_peers.len(), 1);
        assert_eq!(plan.moved_peers[0].holder, 10);
        assert_eq!(
            plan.moved_peers[0].assignment.partials[0].as_range(),
            Some((0x8010_0000, 0x10_0000))
        );
    }

    #[test]
    fn peer_rebalance_fails_cleanly_when_only_blocker_is_not_stoppable() {
        let mut claims = Claims::new();
        assert!(claims.claim(
            10,
            &[Range {
                space: Space::Memory,
                start: 0x8000_0000,
                end: 0x800F_FFFF,
                shared: false,
            }]
        ));
        let newcomer_req = IoDescriptor::range(
            0,
            TYPE_MEMORY,
            1,
            0,
            Wanted {
                length: 0x10_0000,
                alignment: 0x10_0000,
                minimum: 0x8000_0000,
                maximum: 0x800F_FFFF,
            },
        );
        let target = RebalancePeer {
            holder: 20,
            lists: vec![list(vec![newcomer_req])],
            boot: vec![],
            parent_windows: vec![],
            exempt_holders: vec![],
        };
        // Peer 10 is excluded (e.g. NOT_DISABLEABLE) -> no plan.
        assert!(plan_rebalance(&target, &claims, &[]).is_none());
    }

    #[test]
    fn bridge_rebalance_expands_forwarding_window_and_repacks_children() {
        let root_bridge = 1usize;
        let pci_bridge = 100usize;
        let child_a = 101usize;
        let child_b = 102usize;

        let mut claims = Claims::new();
        let root_win = Range {
            space: Space::Memory,
            start: 0x9000_0000,
            end: 0x90FF_FFFF, // 16 MiB root window
            shared: false,
        };
        assert!(claims.claim(root_bridge, &[root_win]));

        // Bridge initially has a 1 MiB window at 0x9000_0000..0x900F_FFFF.
        let bridge_req = IoDescriptor::range(
            0,
            TYPE_MEMORY,
            1,
            0,
            Wanted {
                length: 0x10_0000,
                alignment: 0x10_0000,
                minimum: 0x9000_0000,
                maximum: 0x90FF_FFFF,
            },
        );
        let bridge_init = Range {
            space: Space::Memory,
            start: 0x9000_0000,
            end: 0x900F_FFFF,
            shared: false,
        };
        assert!(claims.claim(pci_bridge, &[bridge_init]));

        // Existing child A occupies the entire 1 MiB bridge window.
        let child_bar = IoDescriptor::range(
            0,
            TYPE_MEMORY,
            1,
            0,
            Wanted {
                length: 0x10_0000,
                alignment: 0x10_0000,
                minimum: 0,
                maximum: 0xFFFF_FFFF,
            },
        );
        assert!(claims.claim(child_a, &[bridge_init]));

        // New child B behind the same bridge also wants a 1 MiB BAR -> fails in 1 MiB window!
        let exempt_b = |h: usize| h == child_b || h == pci_bridge || h == root_bridge;
        assert_eq!(
            assign_in_windows(
                &list(vec![child_bar.clone()]),
                &[],
                &claims,
                &exempt_b,
                &[bridge_init],
            ),
            Err(Failure::Conflict(0))
        );

        let bridge_peer = RebalancePeer {
            holder: pci_bridge,
            lists: vec![list(vec![bridge_req])],
            boot: vec![],
            parent_windows: vec![root_win],
            exempt_holders: vec![root_bridge],
        };
        let child_a_peer = RebalancePeer {
            holder: child_a,
            lists: vec![list(vec![child_bar.clone()])],
            boot: vec![],
            parent_windows: vec![bridge_init],
            exempt_holders: vec![pci_bridge, root_bridge],
        };
        let child_b_peer = RebalancePeer {
            holder: child_b,
            lists: vec![list(vec![child_bar])],
            boot: vec![],
            parent_windows: vec![bridge_init],
            exempt_holders: vec![pci_bridge, root_bridge],
        };

        let plan =
            plan_bridge_rebalance(&bridge_peer, &[child_a_peer], &child_b_peer, &claims, &[])
                .unwrap();
        // Bridge window expanded to 2 MiB [0x9000_0000, 0x901F_FFFF].
        assert_eq!(
            plan.bridge.assignment.partials[0].as_range(),
            Some((0x9000_0000, 0x20_0000))
        );
        assert_eq!(plan.children.len(), 1);
        assert_eq!(plan.children[0].holder, child_a);
        let a_range = plan.children[0].assignment.partials[0].as_range().unwrap();
        let b_range = plan.target.partials[0].as_range().unwrap();
        assert_ne!(a_range.0, b_range.0);
        assert!(a_range.0 >= 0x9000_0000 && a_range.0 + a_range.1 <= 0x9020_0000);
        assert!(b_range.0 >= 0x9000_0000 && b_range.0 + b_range.1 <= 0x9020_0000);
    }

    #[test]
    fn bridge_rebalance_relocates_sibling_when_bridge_cannot_grow_in_place() {
        let root_bridge = 1usize;
        let pci_bridge = 100usize;
        let sibling = 200usize;
        let child_a = 101usize;
        let child_b = 102usize;

        let mut claims = Claims::new();
        let root_win = Range {
            space: Space::Memory,
            start: 0x9000_0000,
            end: 0x902F_FFFF, // 3 MiB total: tight!
            shared: false,
        };
        assert!(claims.claim(root_bridge, &[root_win]));

        // Bridge holds 1 MiB at 0x9000_0000, sibling sits right next to it at 0x9010_0000.
        let bridge_init = Range {
            space: Space::Memory,
            start: 0x9000_0000,
            end: 0x900F_FFFF,
            shared: false,
        };
        let sib_init = Range {
            space: Space::Memory,
            start: 0x9010_0000,
            end: 0x901F_FFFF,
            shared: false,
        };
        assert!(claims.claim(pci_bridge, &[bridge_init]));
        assert!(claims.claim(sibling, &[sib_init]));
        assert!(claims.claim(child_a, &[bridge_init]));

        let mem_1m = IoDescriptor::range(
            0,
            TYPE_MEMORY,
            1,
            0,
            Wanted {
                length: 0x10_0000,
                alignment: 0x10_0000,
                minimum: 0x9000_0000,
                maximum: 0x902F_FFFF,
            },
        );
        let bridge_peer = RebalancePeer {
            holder: pci_bridge,
            lists: vec![list(vec![mem_1m.clone()])],
            boot: vec![],
            parent_windows: vec![root_win],
            exempt_holders: vec![root_bridge],
        };
        let sib_peer = RebalancePeer {
            holder: sibling,
            lists: vec![list(vec![mem_1m.clone()])],
            boot: vec![],
            parent_windows: vec![root_win],
            exempt_holders: vec![root_bridge],
        };
        let child_a_peer = RebalancePeer {
            holder: child_a,
            lists: vec![list(vec![mem_1m.clone()])],
            boot: vec![],
            parent_windows: vec![bridge_init],
            exempt_holders: vec![pci_bridge, root_bridge],
        };
        let child_b_peer = RebalancePeer {
            holder: child_b,
            lists: vec![list(vec![mem_1m])],
            boot: vec![],
            parent_windows: vec![bridge_init],
            exempt_holders: vec![pci_bridge, root_bridge],
        };

        let plan = plan_bridge_rebalance(
            &bridge_peer,
            &[child_a_peer],
            &child_b_peer,
            &claims,
            &[sib_peer],
        )
        .unwrap();
        assert_eq!(
            plan.bridge.assignment.partials[0].as_range(),
            Some((0x9000_0000, 0x20_0000))
        );
        assert_eq!(plan.moved_siblings.len(), 1);
        assert_eq!(plan.moved_siblings[0].holder, sibling);
        assert_eq!(
            plan.moved_siblings[0].assignment.partials[0].as_range(),
            Some((0x9020_0000, 0x10_0000))
        );
    }

    #[test]
    fn multi_peer_rebalance_displaces_two_overlapping_peers_within_window() {
        let bridge = 10usize;
        let peer_a = 11usize;
        let peer_b = 12usize;
        let target_h = 13usize;
        let mut claims = Claims::new();
        let win = Range {
            space: Space::Memory,
            start: 0xA000_0000,
            end: 0xA003_FFFF,
            shared: false,
        };
        assert!(claims.claim(bridge, &[win]));
        // Two 64 KiB peers sit at 0xA000_0000 and 0xA001_0000, blocking a
        // 128 KiB aligned fixed-range target at 0xA000_0000..0xA001_FFFF.
        let r_a = Range {
            space: Space::Memory,
            start: 0xA000_0000,
            end: 0xA000_FFFF,
            shared: false,
        };
        let r_b = Range {
            space: Space::Memory,
            start: 0xA001_0000,
            end: 0xA001_FFFF,
            shared: false,
        };
        assert!(claims.claim(peer_a, &[r_a]));
        assert!(claims.claim(peer_b, &[r_b]));

        let req_64k = IoDescriptor::range(
            0,
            TYPE_MEMORY,
            1,
            0,
            Wanted {
                length: 0x1_0000,
                alignment: 0x1_0000,
                minimum: 0xA000_0000,
                maximum: 0xA003_FFFF,
            },
        );
        let req_128k_fixed = IoDescriptor::range(
            0,
            TYPE_MEMORY,
            1,
            0,
            Wanted {
                length: 0x2_0000,
                alignment: 0x2_0000,
                minimum: 0xA000_0000,
                maximum: 0xA001_FFFF,
            },
        );
        let pa = RebalancePeer {
            holder: peer_a,
            lists: vec![list(vec![req_64k.clone()])],
            boot: vec![],
            parent_windows: vec![win],
            exempt_holders: vec![bridge],
        };
        let pb = RebalancePeer {
            holder: peer_b,
            lists: vec![list(vec![req_64k])],
            boot: vec![],
            parent_windows: vec![win],
            exempt_holders: vec![bridge],
        };
        let target = RebalancePeer {
            holder: target_h,
            lists: vec![list(vec![req_128k_fixed])],
            boot: vec![],
            parent_windows: vec![win],
            exempt_holders: vec![bridge],
        };

        let plan = plan_rebalance(&target, &claims, &[pa, pb]).unwrap();
        assert_eq!(
            plan.target.partials[0].as_range(),
            Some((0xA000_0000, 0x2_0000))
        );
        assert_eq!(plan.moved_peers.len(), 2);
        let starts: Vec<u64> = plan
            .moved_peers
            .iter()
            .map(|p| p.assignment.partials[0].as_range().unwrap().0)
            .collect();
        assert!(starts.contains(&0xA002_0000));
        assert!(starts.contains(&0xA003_0000));
    }
}
