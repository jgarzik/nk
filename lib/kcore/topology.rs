//! How processors are named: by index, and by group and number within
//! the group (`PROCESSOR_NUMBER`), with the sets Windows makes of them.
//!
//! NK has one group, number 0, as every Windows system of up to 64
//! processors has, and one NUMA node, number 0. A processor's index and
//! its number in the group are the same. No processor is added while
//! the system runs, so the most a group can have is what it has.
//!
//! NK reads no topology from the processors or the firmware: every
//! logical processor is a core of its own in a package of its own, all
//! of one efficiency class, and no cache is known.

use core::sync::atomic::{AtomicU32, Ordering};
use nk_ntabi::interrupt::GROUP_AFFINITY;
use nk_ntabi::ke::MAXIMUM_GROUPS;
use nk_ntabi::status::{
    NTSTATUS, STATUS_INFO_LENGTH_MISMATCH, STATUS_SUCCESS, STATUS_UNSUCCESSFUL,
};
use nk_ntabi::sysinfo::{
    GROUP_RELATIONSHIP_ENTRY, GROUP_RELATIONSHIP_HEADER, NUMA_NODE_RELATIONSHIP_ENTRY,
    PROCESSOR_GROUP_INFO, PROCESSOR_RELATIONSHIP_ENTRY, RELATION_ALL, RELATION_GROUP,
    RELATION_NUMA_NODE, RELATION_PROCESSOR_CORE, RELATION_PROCESSOR_PACKAGE,
};

/// `ALL_PROCESSOR_GROUPS`.
pub const ALL_GROUPS: u16 = 0xFFFF;
/// `INVALID_PROCESSOR_INDEX`.
pub const INVALID_INDEX: u32 = u32::MAX;
/// Maximum logical processors supported by NK (`4` full 64-CPU groups;
/// `CpuSet` covers all [`MAXIMUM_GROUPS`] = 20 Windows 10 ABI groups).
pub const MAX_CPUS: usize = 256;

/// Copyable multi-group bitset of logical processor indices (`0..MAXIMUM_GROUPS * 64`).
///
/// Word `i` covers flat processor indices `i * 64 .. (i + 1) * 64` (note: this
/// is indexed by *flat system processor index*, not group number, because a
/// [`GroupTopology`] configured with `groupsize < 64` has fewer than 64 CPUs
/// per group). Use [`GroupTopology`] to map between flat indices and Windows
/// `(group, number)` coordinates.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CpuSet([u64; MAXIMUM_GROUPS]);

impl CpuSet {
    /// Empty processor set.
    pub const EMPTY: Self = Self([0; MAXIMUM_GROUPS]);

    /// Set containing only flat processor index `index` (empty if out of bounds).
    #[inline]
    pub const fn single(index: usize) -> Self {
        let mut set = Self::EMPTY;
        if index < MAXIMUM_GROUPS * 64 {
            set.0[index / 64] = 1u64 << (index % 64);
        }
        set
    }

    /// Set containing every flat processor index `0..count` (clamped to capacity).
    #[inline]
    pub const fn all_up_to(count: usize) -> Self {
        let mut set = Self::EMPTY;
        let max = if count > MAXIMUM_GROUPS * 64 {
            MAXIMUM_GROUPS * 64
        } else {
            count
        };
        let full_words = max / 64;
        let rem = max % 64;
        let mut i = 0;
        while i < full_words {
            set.0[i] = u64::MAX;
            i += 1;
        }
        if rem > 0 {
            set.0[full_words] = (1u64 << rem) - 1;
        }
        set
    }

    /// Construct from a legacy group-0 64-bit mask (flat indices `0..64`).
    #[inline]
    pub const fn from_low64(mask: u64) -> Self {
        let mut set = Self::EMPTY;
        set.0[0] = mask;
        set
    }

    /// Underlying words (`word[i]` holds flat indices `i*64..(i+1)*64`).
    #[inline]
    pub const fn words(&self) -> &[u64; MAXIMUM_GROUPS] {
        &self.0
    }

    /// Construct directly from raw words.
    #[inline]
    pub const fn from_words(words: [u64; MAXIMUM_GROUPS]) -> Self {
        Self(words)
    }

    /// Insert flat processor index `index` (no-op if out of bounds).
    #[inline]
    pub fn set(&mut self, index: usize) {
        if let Some(word) = self.0.get_mut(index / 64) {
            *word |= 1u64 << (index % 64);
        }
    }

    /// Remove flat processor index `index` (no-op if out of bounds).
    #[inline]
    pub fn clear(&mut self, index: usize) {
        if let Some(word) = self.0.get_mut(index / 64) {
            *word &= !(1u64 << (index % 64));
        }
    }

    /// True if flat processor index `index` is present.
    #[inline]
    pub const fn contains(&self, index: usize) -> bool {
        let word = index / 64;
        if word >= MAXIMUM_GROUPS {
            return false;
        }
        (self.0[word] & (1u64 << (index % 64))) != 0
    }

    /// True if no processor is in this set.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        let mut i = 0;
        while i < MAXIMUM_GROUPS {
            if self.0[i] != 0 {
                return false;
            }
            i += 1;
        }
        true
    }

    /// Number of processors in this set.
    #[inline]
    pub const fn count(&self) -> u32 {
        let mut total = 0u32;
        let mut i = 0;
        while i < MAXIMUM_GROUPS {
            total += self.0[i].count_ones();
            i += 1;
        }
        total
    }

    /// Lowest flat processor index in this set, if non-empty.
    #[inline]
    pub const fn first(&self) -> Option<usize> {
        let mut i = 0;
        while i < MAXIMUM_GROUPS {
            let w = self.0[i];
            if w != 0 {
                return Some(i * 64 + w.trailing_zeros() as usize);
            }
            i += 1;
        }
        None
    }

    /// Highest flat processor index in this set, if non-empty.
    #[inline]
    pub const fn last(&self) -> Option<usize> {
        let mut i = MAXIMUM_GROUPS;
        while i > 0 {
            i -= 1;
            let w = self.0[i];
            if w != 0 {
                return Some(i * 64 + (63 - w.leading_zeros() as usize));
            }
        }
        None
    }

    /// Set union (`self | other`).
    #[inline]
    pub const fn union(self, other: Self) -> Self {
        let mut out = [0u64; MAXIMUM_GROUPS];
        let mut i = 0;
        while i < MAXIMUM_GROUPS {
            out[i] = self.0[i] | other.0[i];
            i += 1;
        }
        Self(out)
    }

    /// Set intersection (`self & other`).
    #[inline]
    pub const fn intersection(self, other: Self) -> Self {
        let mut out = [0u64; MAXIMUM_GROUPS];
        let mut i = 0;
        while i < MAXIMUM_GROUPS {
            out[i] = self.0[i] & other.0[i];
            i += 1;
        }
        Self(out)
    }

    /// Set difference (`self & !other`).
    #[inline]
    pub const fn difference(self, other: Self) -> Self {
        let mut out = [0u64; MAXIMUM_GROUPS];
        let mut i = 0;
        while i < MAXIMUM_GROUPS {
            out[i] = self.0[i] & !other.0[i];
            i += 1;
        }
        Self(out)
    }

    /// Return a copy without flat processor `index`.
    #[inline]
    pub const fn without(mut self, index: usize) -> Self {
        let word = index / 64;
        if word < MAXIMUM_GROUPS {
            self.0[word] &= !(1u64 << (index % 64));
        }
        self
    }

    /// Iterate over flat processor indices in ascending order.
    pub fn iter(self) -> CpuSetIter {
        CpuSetIter {
            words: self.0,
            word_idx: 0,
        }
    }
}

/// Ascending iterator over flat processor indices in a [`CpuSet`].
#[derive(Clone, Debug)]
pub struct CpuSetIter {
    words: [u64; MAXIMUM_GROUPS],
    word_idx: usize,
}

impl Iterator for CpuSetIter {
    type Item = usize;

    fn next(&mut self) -> Option<usize> {
        while self.word_idx < MAXIMUM_GROUPS {
            let w = self.words[self.word_idx];
            if w != 0 {
                let bit = w.trailing_zeros() as usize;
                self.words[self.word_idx] = w & (w - 1);
                return Some(self.word_idx * 64 + bit);
            }
            self.word_idx += 1;
        }
        None
    }
}

/// Typed Rust representation of Windows [`GROUP_AFFINITY`]: a non-empty mask of
/// processors within a single processor group (`0..MAXIMUM_GROUPS`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct GroupAffinity {
    pub group: u16,
    pub mask: u64,
}

impl GroupAffinity {
    /// Empty group-0 affinity.
    pub const EMPTY: Self = Self { group: 0, mask: 0 };

    /// Construct from group and within-group bitmask.
    #[inline]
    pub const fn new(group: u16, mask: u64) -> Self {
        Self { group, mask }
    }

    /// Construct from a single processor's `(group, number)` pair.
    #[inline]
    pub const fn single(group: u16, number: u8) -> Self {
        if number < 64 {
            Self {
                group,
                mask: 1u64 << number,
            }
        } else {
            Self::EMPTY
        }
    }

    /// Convert to ABI [`GROUP_AFFINITY`] (zeroing `Reserved`).
    #[inline]
    pub const fn to_abi(self) -> GROUP_AFFINITY {
        GROUP_AFFINITY {
            Mask: self.mask as usize,
            Group: self.group,
            Reserved: [0; 3],
        }
    }

    /// Convert from ABI [`GROUP_AFFINITY`].
    #[inline]
    pub const fn from_abi(abi: GROUP_AFFINITY) -> Self {
        Self {
            group: abi.Group,
            mask: abi.Mask as u64,
        }
    }

    /// True if no processor bit is set.
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.mask == 0
    }
}

/// Four-byte lock-free sequence counter for tear-free reads of multi-field
/// atomic records (such as `KTHREAD.Affinity.{Group, Mask}`).
///
/// Readers (`read`) never take a spinlock and are safe at any IRQL; writers
/// (`write`) must be externally serialized (e.g., under the owning object's
/// `ObjectLock`). The protected fields themselves must be accessed via
/// atomic `Release` stores in `write` and atomic `Acquire` loads in `read`.
pub struct AffinitySeq {
    seq: AtomicU32,
}

impl AffinitySeq {
    /// Create a sequence counter at even generation `0`.
    #[inline]
    pub const fn new() -> Self {
        Self {
            seq: AtomicU32::new(0),
        }
    }

    /// Execute `read_fields` repeatedly until a consistent even-generation
    /// snapshot is observed.
    #[inline]
    pub fn read<T>(&self, mut read_fields: impl FnMut() -> T) -> T {
        loop {
            let s1 = self.seq.load(Ordering::Acquire);
            if s1 & 1 != 0 {
                core::hint::spin_loop();
                continue;
            }
            let value = read_fields();
            let s2 = self.seq.load(Ordering::Acquire);
            if s1 == s2 {
                return value;
            }
            core::hint::spin_loop();
        }
    }

    /// Bracket an externally serialized multi-field atomic update between an
    /// odd transition (`AcqRel`) and the next even generation (`Release`).
    #[inline]
    pub fn write(&self, write_fields: impl FnOnce()) {
        let prev = self.seq.fetch_add(1, Ordering::AcqRel);
        debug_assert!(
            prev & 1 == 0,
            "AffinitySeq::write requires serialized writers"
        );
        write_fields();
        self.seq.store(prev.wrapping_add(2), Ordering::Release);
    }
}

impl Default for AffinitySeq {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// Static Windows processor-group assignment computed once at boot from
/// `(total_cpus, max_group_size)`.
///
/// Matches Windows 10 `KiComputeGroupAssignments`: given `N` processors and
/// `max_group_size` in `1..=64`, partitions `0..N` evenly across
/// `G = ceil(N / max_group_size)` groups (`1..=MAXIMUM_GROUPS`). Each active
/// group `g` also corresponds to NUMA node `g` (Windows 10 never splits a
/// single NUMA node across multiple processor groups).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct GroupTopology {
    total_cpus: u32,
    group_count: u16,
    group_sizes: [u8; MAXIMUM_GROUPS],
    group_starts: [u32; MAXIMUM_GROUPS],
}

impl GroupTopology {
    /// Compute the balanced group assignment for `total_cpus` processors with
    /// at most `max_group_size` (`1..=64`) processors per group.
    pub const fn new(total_cpus: usize, max_group_size: u8) -> Self {
        let cap = MAX_CPUS;
        let total = if total_cpus == 0 {
            1
        } else if total_cpus > cap {
            cap
        } else {
            total_cpus
        };
        let gs = if max_group_size == 0 || max_group_size > 64 {
            64usize
        } else {
            max_group_size as usize
        };
        let raw_groups = total.div_ceil(gs);
        let group_count = if raw_groups > MAXIMUM_GROUPS {
            MAXIMUM_GROUPS
        } else {
            raw_groups
        };
        let base = total / group_count;
        let extra = total % group_count;
        let mut group_sizes = [0u8; MAXIMUM_GROUPS];
        let mut group_starts = [0u32; MAXIMUM_GROUPS];
        let mut start = 0u32;
        let mut g = 0usize;
        while g < group_count {
            let sz = base + if g < extra { 1 } else { 0 };
            group_sizes[g] = sz as u8;
            group_starts[g] = start;
            start += sz as u32;
            g += 1;
        }
        Self {
            total_cpus: start,
            group_count: group_count as u16,
            group_sizes,
            group_starts,
        }
    }

    /// Total processors configured in this topology (`1..=MAX_CPUS`).
    #[inline]
    pub const fn total_cpus(&self) -> u32 {
        self.total_cpus
    }

    /// Number of active processor groups (`1..=MAXIMUM_GROUPS`).
    #[inline]
    pub const fn group_count(&self) -> u16 {
        self.group_count
    }

    /// Maximum/configured processor count in `group` (`0` if `group >= group_count`).
    #[inline]
    pub const fn group_size(&self, group: u16) -> u8 {
        if (group as usize) < self.group_count as usize {
            self.group_sizes[group as usize]
        } else {
            0
        }
    }

    /// First flat system processor index belonging to `group`.
    #[inline]
    pub const fn group_start(&self, group: u16) -> u32 {
        if (group as usize) < self.group_count as usize {
            self.group_starts[group as usize]
        } else {
            self.total_cpus
        }
    }

    /// Full configured bitmask for `group` (`(1 << size) - 1`, or `0` if absent).
    #[inline]
    pub const fn group_full_mask(&self, group: u16) -> u64 {
        let sz = self.group_size(group);
        if sz == 0 {
            0
        } else if sz >= 64 {
            u64::MAX
        } else {
            (1u64 << sz) - 1
        }
    }

    /// `KeGetProcessorIndexFromNumber`: map `(group, number, reserved)` to flat
    /// system processor index, or [`INVALID_INDEX`].
    #[inline]
    pub const fn index_from_number(&self, group: u16, number: u8, reserved: u8) -> u32 {
        if reserved != 0 || group >= self.group_count {
            return INVALID_INDEX;
        }
        let sz = self.group_sizes[group as usize];
        if number >= sz {
            return INVALID_INDEX;
        }
        self.group_starts[group as usize] + number as u32
    }

    /// `KeGetProcessorNumberFromIndex`: map flat system processor `index` to
    /// `(group, number)` within that group.
    #[inline]
    pub const fn number_from_index(&self, index: u32) -> Option<(u16, u8)> {
        if index >= self.total_cpus {
            return None;
        }
        let mut g = 0usize;
        while g < self.group_count as usize {
            let start = self.group_starts[g];
            let end = start + self.group_sizes[g] as u32;
            if index < end {
                return Some((g as u16, (index - start) as u8));
            }
            g += 1;
        }
        None
    }

    /// Active processor bitmask within `group` given the flat `online` [`CpuSet`].
    pub const fn group_affinity(&self, group: u16, online: &CpuSet) -> u64 {
        if group >= self.group_count {
            return 0;
        }
        let start = self.group_starts[group as usize] as usize;
        let sz = self.group_sizes[group as usize] as usize;
        let mut mask = 0u64;
        let mut i = 0usize;
        while i < sz {
            if online.contains(start + i) {
                mask |= 1u64 << i;
            }
            i += 1;
        }
        mask
    }

    /// Active processor count in `group`, or across all groups for [`ALL_GROUPS`].
    pub const fn active_count_in_group(&self, group: u16, online: &CpuSet) -> u32 {
        if group == ALL_GROUPS {
            online.count()
        } else {
            self.group_affinity(group, online).count_ones()
        }
    }

    /// Maximum processor count in `group`, or across all groups for [`ALL_GROUPS`].
    pub const fn max_count_in_group(&self, group: u16) -> u32 {
        if group == ALL_GROUPS {
            self.total_cpus
        } else {
            self.group_size(group) as u32
        }
    }

    /// `KeQueryNodeActiveAffinity`: returns `(group_affinity, count)` for NUMA
    /// node `node` (1:1 with active groups on Windows 10 without SRAT).
    pub const fn node_affinity(&self, node: u16, online: &CpuSet) -> (GroupAffinity, u16) {
        if node >= self.group_count {
            return (GroupAffinity::EMPTY, 0);
        }
        let mask = self.group_affinity(node, online);
        (GroupAffinity::new(node, mask), mask.count_ones() as u16)
    }

    /// Expand a [`GroupAffinity`] (masked to the group's valid processors) into
    /// a flat [`CpuSet`].
    pub const fn expand_group_affinity(&self, ga: GroupAffinity) -> CpuSet {
        if ga.group >= self.group_count {
            return CpuSet::EMPTY;
        }
        let start = self.group_starts[ga.group as usize] as usize;
        let sz = self.group_sizes[ga.group as usize] as usize;
        let mut set = CpuSet::EMPTY;
        let mut i = 0usize;
        while i < sz {
            if (ga.mask & (1u64 << i)) != 0 {
                let flat = start + i;
                set.0[flat / 64] |= 1u64 << (flat % 64);
            }
            i += 1;
        }
        set
    }

    /// Intersect a [`GroupAffinity`] with `online`, returning the effective
    /// [`GroupAffinity`] (empty mask if invalid group or no online processor).
    pub const fn clamp_group_affinity(&self, ga: GroupAffinity, online: &CpuSet) -> GroupAffinity {
        let mask = ga.mask & self.group_affinity(ga.group, online);
        GroupAffinity::new(ga.group, mask)
    }

    /// Highest valid NUMA node number (`group_count - 1`).
    #[inline]
    pub const fn highest_node(&self) -> u16 {
        self.group_count.saturating_sub(1)
    }
}

/// One record of multi-group `SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MultiRecord<'a> {
    Processor(PROCESSOR_RELATIONSHIP_ENTRY),
    NumaNode(NUMA_NODE_RELATIONSHIP_ENTRY),
    Group {
        header: GROUP_RELATIONSHIP_HEADER,
        infos: &'a [PROCESSOR_GROUP_INFO],
    },
}

impl MultiRecord<'_> {
    /// Total serialized byte length of this record.
    pub const fn length(&self) -> u32 {
        match self {
            MultiRecord::Processor(e) => e.Size,
            MultiRecord::NumaNode(e) => e.Size,
            MultiRecord::Group { header, .. } => header.Size,
        }
    }
}

/// Multi-group [`KeQueryLogicalProcessorRelationship`] /
/// `NtQuerySystemInformationEx(SystemLogicalProcessorInformationEx)`.
///
/// Emits package + core entries per matching online processor (with each
/// processor's true `(group, number)` mask), one `RelationNumaNode` entry per
/// active group (or the target processor's group when `processor.is_some()`),
/// and one variable-length `RelationGroup` entry covering all active groups.
pub fn relationships_multi(
    topology: &GroupTopology,
    online: &CpuSet,
    processor: Option<u32>,
    relationship: u32,
    given: u32,
    mut write: impl FnMut(u32, &MultiRecord<'_>),
) -> (NTSTATUS, u32) {
    let wants = |one: u32| relationship == one || relationship == RELATION_ALL;
    let mut needed = 0u32;
    let mut status = STATUS_SUCCESS;
    let mut add = |record: MultiRecord<'_>| {
        let offset = needed;
        needed += record.length();
        if needed > given {
            status = STATUS_INFO_LENGTH_MISMATCH;
        } else {
            write(offset, &record);
        }
    };
    let single_group = match processor {
        Some(index) => {
            if !online.contains(index as usize) {
                return (STATUS_UNSUCCESSFUL, 0);
            }
            let Some((g, _)) = topology.number_from_index(index) else {
                return (STATUS_UNSUCCESSFUL, 0);
            };
            Some(g)
        }
        None => None,
    };
    let about = match processor {
        Some(index) => CpuSet::single(index as usize),
        None => *online,
    };
    for flat in about.iter() {
        let Some((group, number)) = topology.number_from_index(flat as u32) else {
            continue;
        };
        let mask = GroupAffinity::single(group, number).to_abi();
        if wants(RELATION_PROCESSOR_PACKAGE) {
            add(MultiRecord::Processor(PROCESSOR_RELATIONSHIP_ENTRY {
                Relationship: RELATION_PROCESSOR_PACKAGE,
                Size: size_of::<PROCESSOR_RELATIONSHIP_ENTRY>() as u32,
                Flags: 0,
                EfficiencyClass: 0,
                Reserved: [0; 20],
                GroupCount: 1,
                GroupMask: mask,
            }));
        }
        if wants(RELATION_PROCESSOR_CORE) {
            add(MultiRecord::Processor(PROCESSOR_RELATIONSHIP_ENTRY {
                Relationship: RELATION_PROCESSOR_CORE,
                Size: size_of::<PROCESSOR_RELATIONSHIP_ENTRY>() as u32,
                Flags: 0,
                EfficiencyClass: 0,
                Reserved: [0; 20],
                GroupCount: 1,
                GroupMask: mask,
            }));
        }
    }
    if wants(RELATION_NUMA_NODE) {
        for g in 0..topology.group_count() {
            if let Some(only) = single_group
                && only != g
            {
                continue;
            }
            let (ga, _) = topology.node_affinity(g, online);
            if ga.is_empty() {
                continue;
            }
            add(MultiRecord::NumaNode(NUMA_NODE_RELATIONSHIP_ENTRY {
                Relationship: RELATION_NUMA_NODE,
                Size: size_of::<NUMA_NODE_RELATIONSHIP_ENTRY>() as u32,
                NodeNumber: u32::from(g),
                Reserved: [0; 20],
                GroupMask: ga.to_abi(),
            }));
        }
    }
    if relationship == RELATION_GROUP || relationship == RELATION_ALL && processor.is_none() {
        let mut infos = [PROCESSOR_GROUP_INFO {
            MaximumProcessorCount: 0,
            ActiveProcessorCount: 0,
            Reserved: [0; 38],
            ActiveProcessorMask: 0,
        }; MAXIMUM_GROUPS];
        let mut active_groups = 0usize;
        for g in 0..topology.group_count() {
            let mask = topology.group_affinity(g, online);
            if mask == 0 {
                continue;
            }
            infos[active_groups] = PROCESSOR_GROUP_INFO {
                MaximumProcessorCount: topology.group_size(g),
                ActiveProcessorCount: mask.count_ones() as u8,
                Reserved: [0; 38],
                ActiveProcessorMask: mask as usize,
            };
            active_groups += 1;
        }
        if active_groups > 0 {
            let total_size = size_of::<GROUP_RELATIONSHIP_HEADER>()
                + active_groups * size_of::<PROCESSOR_GROUP_INFO>();
            add(MultiRecord::Group {
                header: GROUP_RELATIONSHIP_HEADER {
                    Relationship: RELATION_GROUP,
                    Size: total_size as u32,
                    MaximumGroupCount: topology.group_count(),
                    ActiveGroupCount: active_groups as u16,
                    Reserved: [0; 20],
                },
                infos: &infos[..active_groups],
            });
        }
    }
    if status == STATUS_SUCCESS && needed == 0 {
        status = STATUS_UNSUCCESSFUL;
    }
    (status, needed)
}

/// `KeGetProcessorIndexFromNumber`: the index of the processor
/// `number` of `group`, or [`INVALID_INDEX`] if there is none or the
/// reserved byte is not zero.
pub fn index_from_number(group: u16, number: u8, reserved: u8, processors: u32) -> u32 {
    if group == 0 && reserved == 0 && u32::from(number) < processors {
        u32::from(number)
    } else {
        INVALID_INDEX
    }
}

/// `KeGetProcessorNumberFromIndex`: the group and number of the
/// processor at `index`; `None` is `STATUS_INVALID_PARAMETER`.
pub fn number_from_index(index: u32, processors: u32) -> Option<(u16, u8)> {
    (index < processors).then_some((0, index as u8))
}

/// `KeQueryActiveProcessorCountEx`, `KeQueryMaximumProcessorCountEx`:
/// the processors of `group`, or of all groups.
pub fn count_in_group(group: u16, processors: u32) -> u32 {
    match group {
        0 | ALL_GROUPS => processors,
        _ => 0,
    }
}

/// `KeQueryGroupAffinity`: the running processors of `group`, as a
/// mask; none for a group there is not.
pub fn group_affinity(group: u16, online: u64) -> u64 {
    if group == 0 { online } else { 0 }
}

/// `KeQueryNodeActiveAffinity`: the running processors of NUMA node
/// `node`, as a mask of group 0, and how many they are.
pub fn node_affinity(node: u16, online: u64) -> (u64, u16) {
    if node == 0 {
        (online, online.count_ones() as u16)
    } else {
        (0, 0)
    }
}

/// What a `KDPC`'s `Number` is from when the DPC has a target
/// processor: the target's index is added to this. Below it, the field
/// is the processor that last queued the DPC.
const DPC_TARGETED: u16 = 0x500;

/// `KeSetTargetProcessorDpcEx`: the `Number` of a DPC whose target is
/// the processor at `index`; `None`, `STATUS_INVALID_PARAMETER`, for
/// [`INVALID_INDEX`].
pub fn dpc_number(index: u32) -> Option<u16> {
    (index != INVALID_INDEX).then(|| DPC_TARGETED + index as u16)
}

/// The index of the processor a DPC with `number` in its `Number` is
/// to run on, or `None` if it runs wherever it is queued.
pub fn dpc_target(number: u16) -> Option<u32> {
    number.checked_sub(DPC_TARGETED).map(u32::from)
}

/// One record of `SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX`, whole.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Record {
    /// A core or a package.
    Processor(PROCESSOR_RELATIONSHIP_ENTRY),
    NumaNode(NUMA_NODE_RELATIONSHIP_ENTRY),
    Group(GROUP_RELATIONSHIP_ENTRY),
}

impl Record {
    /// The bytes of the record.
    pub fn length(&self) -> u32 {
        match self {
            Record::Processor(e) => e.Size,
            Record::NumaNode(e) => e.Size,
            Record::Group(e) => e.Size,
        }
    }
}

fn of_group_0(mask: u64) -> GROUP_AFFINITY {
    GROUP_AFFINITY {
        Mask: mask as usize,
        Group: 0,
        Reserved: [0; 3],
    }
}

fn processor_record(relationship: u32, processor: u32) -> Record {
    Record::Processor(PROCESSOR_RELATIONSHIP_ENTRY {
        Relationship: relationship,
        Size: size_of::<PROCESSOR_RELATIONSHIP_ENTRY>() as u32,
        // No other logical processor shares the core.
        Flags: 0,
        EfficiencyClass: 0,
        Reserved: [0; 20],
        GroupCount: 1,
        GroupMask: of_group_0(1 << processor),
    })
}

/// [`KeQueryLogicalProcessorRelationship`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kequerylogicalprocessorrelationship),
/// and `NtQuerySystemInformationEx` of the same records: the records
/// of `relationship` (a `LOGICAL_PROCESSOR_RELATIONSHIP`, or "all") for
/// the processor at index `processor`, or for all the processors
/// `online`. Each record that fits within `given` bytes is handed to
/// `write` with its offset. Returns the status and the bytes all the
/// records take, which is what the caller reports as the length
/// whatever the status.
///
/// As the pinned kernel orders them: for each processor its package,
/// then its core; then the NUMA node; then the groups, which a query
/// about one processor gets only by asking for them alone.
///
/// | Query | Status |
/// | --- | --- |
/// | every record fits | `STATUS_SUCCESS` |
/// | they take more than `given` | `STATUS_INFO_LENGTH_MISMATCH`; the records before the first that does not fit are written |
/// | there is no record: caches, a relationship Windows 10 has not | `STATUS_UNSUCCESSFUL` |
///
/// The caller has checked that `processor` is a running processor.
pub fn relationships(
    processor: Option<u32>,
    relationship: u32,
    online: u64,
    given: u32,
    mut write: impl FnMut(u32, &Record),
) -> (NTSTATUS, u32) {
    let wants = |one: u32| relationship == one || relationship == RELATION_ALL;
    let mut needed = 0u32;
    let mut status = STATUS_SUCCESS;
    let mut add = |record: Record| {
        let offset = needed;
        needed += record.length();
        if needed > given {
            status = STATUS_INFO_LENGTH_MISMATCH;
        } else {
            write(offset, &record);
        }
    };
    let about = match processor {
        Some(index) => 1 << index,
        None => online,
    };
    for index in (0..64).filter(|n| about & 1 << n != 0) {
        if wants(RELATION_PROCESSOR_PACKAGE) {
            add(processor_record(RELATION_PROCESSOR_PACKAGE, index));
        }
        if wants(RELATION_PROCESSOR_CORE) {
            add(processor_record(RELATION_PROCESSOR_CORE, index));
        }
    }
    if wants(RELATION_NUMA_NODE) {
        add(Record::NumaNode(NUMA_NODE_RELATIONSHIP_ENTRY {
            Relationship: RELATION_NUMA_NODE,
            Size: size_of::<NUMA_NODE_RELATIONSHIP_ENTRY>() as u32,
            NodeNumber: 0,
            Reserved: [0; 20],
            GroupMask: of_group_0(online),
        }));
    }
    if relationship == RELATION_GROUP || relationship == RELATION_ALL && processor.is_none() {
        let count = online.count_ones() as u8;
        add(Record::Group(GROUP_RELATIONSHIP_ENTRY {
            Relationship: RELATION_GROUP,
            Size: size_of::<GROUP_RELATIONSHIP_ENTRY>() as u32,
            MaximumGroupCount: 1,
            ActiveGroupCount: 1,
            Reserved: [0; 20],
            MaximumProcessorCount: count,
            ActiveProcessorCount: count,
            Reserved2: [0; 38],
            ActiveProcessorMask: online as usize,
        }));
    }
    if status == STATUS_SUCCESS && needed == 0 {
        status = STATUS_UNSUCCESSFUL;
    }
    (status, needed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nk_ntabi::sysinfo::RELATION_CACHE;

    #[test]
    fn a_dpcs_number_is_its_target_or_where_it_was_queued() {
        assert_eq!(dpc_number(0), Some(0x500));
        assert_eq!(dpc_number(63), Some(0x53F));
        assert_eq!(dpc_number(INVALID_INDEX), None);
        assert_eq!(dpc_target(0x500), Some(0));
        assert_eq!(dpc_target(0x53F), Some(63));
        // As initialised, or as left by the processor that queued it.
        assert_eq!(dpc_target(0), None);
        assert_eq!(dpc_target(63), None);
        assert_eq!(dpc_target(0x4FF), None);
        for index in 0..256 {
            assert_eq!(dpc_target(dpc_number(index).unwrap()), Some(index));
        }
    }

    #[test]
    fn cpuset_operations_across_multiple_words() {
        let mut s = CpuSet::EMPTY;
        assert!(s.is_empty());
        assert_eq!(s.count(), 0);
        assert_eq!(s.first(), None);
        s.set(0);
        s.set(63);
        s.set(64);
        s.set(127);
        s.set(255);
        assert!(!s.is_empty());
        assert_eq!(s.count(), 5);
        assert_eq!(s.first(), Some(0));
        assert!(s.contains(64));
        assert!(s.contains(255));
        assert!(!s.contains(65));
        assert_eq!(s.iter().collect::<Vec<_>>(), vec![0, 63, 64, 127, 255]);

        let s2 = s.without(0).without(64);
        assert_eq!(s2.first(), Some(63));
        assert_eq!(s2.iter().collect::<Vec<_>>(), vec![63, 127, 255]);

        let all68 = CpuSet::all_up_to(68);
        assert_eq!(all68.count(), 68);
        assert!(all68.contains(67));
        assert!(!all68.contains(68));
        assert_eq!(
            all68.intersection(s).iter().collect::<Vec<_>>(),
            vec![0, 63, 64]
        );
        assert_eq!(all68.difference(CpuSet::all_up_to(64)).count(), 4);
    }

    #[test]
    fn group_topology_balances_evenly_across_groups() {
        // Single group (default 4 CPUs, groupsize 64).
        let t1 = GroupTopology::new(4, 64);
        assert_eq!(t1.group_count(), 1);
        assert_eq!(t1.group_size(0), 4);
        assert_eq!(t1.group_size(1), 0);
        assert_eq!(t1.number_from_index(3), Some((0, 3)));
        assert_eq!(t1.index_from_number(0, 3, 0), 3);
        assert_eq!(t1.index_from_number(1, 0, 0), INVALID_INDEX);

        // 4 CPUs with groupsize=2 -> 2 groups of 2 CPUs each.
        let t2 = GroupTopology::new(4, 2);
        assert_eq!(t2.group_count(), 2);
        assert_eq!(t2.group_size(0), 2);
        assert_eq!(t2.group_size(1), 2);
        assert_eq!(t2.number_from_index(0), Some((0, 0)));
        assert_eq!(t2.number_from_index(1), Some((0, 1)));
        assert_eq!(t2.number_from_index(2), Some((1, 0)));
        assert_eq!(t2.number_from_index(3), Some((1, 1)));
        assert_eq!(t2.index_from_number(1, 0, 0), 2);
        assert_eq!(t2.index_from_number(1, 1, 0), 3);
        assert_eq!(t2.index_from_number(1, 2, 0), INVALID_INDEX);
        assert_eq!(t2.index_from_number(1, 0, 1), INVALID_INDEX);

        let online = CpuSet::all_up_to(4);
        assert_eq!(t2.group_affinity(0, &online), 0b11);
        assert_eq!(t2.group_affinity(1, &online), 0b11);
        assert_eq!(t2.group_affinity(2, &online), 0);
        assert_eq!(t2.active_count_in_group(0, &online), 2);
        assert_eq!(t2.active_count_in_group(1, &online), 2);
        assert_eq!(t2.active_count_in_group(ALL_GROUPS, &online), 4);
        assert_eq!(
            t2.expand_group_affinity(GroupAffinity::new(1, 0b10)),
            CpuSet::single(3)
        );

        // 68 CPUs with default groupsize=64 -> 2 balanced groups of 34 CPUs each.
        let t68 = GroupTopology::new(68, 64);
        assert_eq!(t68.group_count(), 2);
        assert_eq!(t68.group_size(0), 34);
        assert_eq!(t68.group_size(1), 34);
        assert_eq!(t68.number_from_index(33), Some((0, 33)));
        assert_eq!(t68.number_from_index(34), Some((1, 0)));
        assert_eq!(t68.number_from_index(67), Some((1, 33)));
        assert_eq!(t68.index_from_number(1, 33, 0), 67);
        let online68 = CpuSet::all_up_to(68);
        assert_eq!(t68.group_affinity(0, &online68), (1u64 << 34) - 1);
        assert_eq!(t68.group_affinity(1, &online68), (1u64 << 34) - 1);
        assert_eq!(t68.active_count_in_group(ALL_GROUPS, &online68), 68);

        // 256 CPUs -> 4 full groups of 64 CPUs each.
        let t256 = GroupTopology::new(256, 64);
        assert_eq!(t256.group_count(), 4);
        for g in 0..4u16 {
            assert_eq!(t256.group_size(g), 64);
            assert_eq!(t256.group_full_mask(g), u64::MAX);
        }
        assert_eq!(t256.number_from_index(255), Some((3, 63)));
        assert_eq!(t256.index_from_number(3, 63, 0), 255);
    }

    #[test]
    fn relationships_multi_serializes_two_groups() {
        let topo = GroupTopology::new(4, 2);
        let online = CpuSet::all_up_to(4);
        let mut group_records = Vec::new();
        let (st, needed) = relationships_multi(
            &topo,
            &online,
            None,
            RELATION_GROUP,
            0x100,
            |off, rec| match *rec {
                MultiRecord::Group { header, infos } => {
                    group_records.push((off, header, infos.to_vec()));
                }
                other => panic!("unexpected record: {other:?}"),
            },
        );
        assert_eq!(st, STATUS_SUCCESS);
        // Header (0x20) + 2 * PROCESSOR_GROUP_INFO (2 * 0x30) = 0x80.
        assert_eq!(needed, 0x80);
        assert_eq!(group_records.len(), 1);
        let (_, header, infos) = &group_records[0];
        assert_eq!(header.MaximumGroupCount, 2);
        assert_eq!(header.ActiveGroupCount, 2);
        assert_eq!(header.Size, 0x80);
        assert_eq!(infos.len(), 2);
        assert_eq!(infos[0].ActiveProcessorCount, 2);
        assert_eq!(infos[0].ActiveProcessorMask, 0b11);
        assert_eq!(infos[1].ActiveProcessorCount, 2);
        assert_eq!(infos[1].ActiveProcessorMask, 0b11);

        // Targeted processor in group 1 reports group 1 in Processor + NumaNode records.
        let mut p_recs = Vec::new();
        let (st_p, len_p) = relationships_multi(
            &topo,
            &online,
            Some(3),
            RELATION_ALL,
            0x200,
            |off, rec| match *rec {
                MultiRecord::Processor(e) => p_recs.push((off, e.Relationship, e.GroupMask)),
                MultiRecord::NumaNode(e) => p_recs.push((off, e.Relationship, e.GroupMask)),
                MultiRecord::Group { .. } => panic!("unexpected Group record"),
            },
        );
        assert_eq!(st_p, STATUS_SUCCESS);
        // Package (0x30) + Core (0x30) + NumaNode 1 (0x30) = 0x90.
        assert_eq!(len_p, 0x90);
        assert_eq!(p_recs.len(), 3);
        assert_eq!(p_recs[0].2.Group, 1);
        assert_eq!(p_recs[0].2.Mask, 0b10);
        assert_eq!(p_recs[2].1, RELATION_NUMA_NODE);
        assert_eq!(p_recs[2].2.Group, 1);
        assert_eq!(p_recs[2].2.Mask, 0b11);
    }

    type Written = Vec<(u32, u32, u64)>;

    /// The status, the length, and the records written as (offset,
    /// relationship, mask).
    fn ask(
        processor: Option<u32>,
        relationship: u32,
        online: u64,
        given: u32,
    ) -> (NTSTATUS, u32, Written) {
        let mut written = Vec::new();
        let (status, needed) = relationships(processor, relationship, online, given, |at, r| {
            assert!(at + r.length() <= given, "written past the buffer");
            written.push(match r {
                Record::Processor(e) => {
                    assert_eq!(
                        (e.Size, e.GroupCount, e.Flags, e.EfficiencyClass),
                        (0x30, 1, 0, 0)
                    );
                    assert_eq!((e.GroupMask.Group, e.Reserved), (0, [0; 20]));
                    (at, e.Relationship, e.GroupMask.Mask as u64)
                }
                Record::NumaNode(e) => {
                    assert_eq!((e.Size, e.NodeNumber, e.GroupMask.Group), (0x30, 0, 0));
                    (at, e.Relationship, e.GroupMask.Mask as u64)
                }
                Record::Group(e) => {
                    assert_eq!(
                        (e.Size, e.MaximumGroupCount, e.ActiveGroupCount),
                        (0x50, 1, 1)
                    );
                    assert_eq!(e.MaximumProcessorCount, e.ActiveProcessorCount);
                    assert_eq!(u32::from(e.ActiveProcessorCount), online.count_ones());
                    (at, e.Relationship, e.ActiveProcessorMask as u64)
                }
            });
        });
        (status, needed, written)
    }

    #[test]
    fn each_processor_is_a_core_and_a_package() {
        assert_eq!(
            ask(None, RELATION_PROCESSOR_CORE, 0b111, 0x90),
            (
                STATUS_SUCCESS,
                0x90,
                vec![(0, 0, 1), (0x30, 0, 2), (0x60, 0, 4)]
            )
        );
        assert_eq!(
            ask(None, RELATION_PROCESSOR_PACKAGE, 0b11, 0x1000),
            (STATUS_SUCCESS, 0x60, vec![(0, 3, 1), (0x30, 3, 2)])
        );
        assert_eq!(
            ask(Some(2), RELATION_PROCESSOR_CORE, 0b1111, 0x30),
            (STATUS_SUCCESS, 0x30, vec![(0, 0, 4)])
        );
        assert_eq!(
            ask(None, RELATION_PROCESSOR_CORE, 1 << 63, 0x30),
            (STATUS_SUCCESS, 0x30, vec![(0, 0, 1 << 63)])
        );
    }

    #[test]
    fn the_node_and_the_group_have_every_processor() {
        for processor in [None, Some(3)] {
            assert_eq!(
                ask(processor, RELATION_NUMA_NODE, 0b1011, 0x30),
                (STATUS_SUCCESS, 0x30, vec![(0, 1, 0b1011)])
            );
            assert_eq!(
                ask(processor, RELATION_GROUP, 0b1011, 0x50),
                (STATUS_SUCCESS, 0x50, vec![(0, 4, 0b1011)])
            );
        }
    }

    #[test]
    fn all_is_package_and_core_of_each_then_node_then_group() {
        assert_eq!(
            ask(None, RELATION_ALL, 0b11, 0x140),
            (
                STATUS_SUCCESS,
                0x140,
                vec![
                    (0, 3, 1),
                    (0x30, 0, 1),
                    (0x60, 3, 2),
                    (0x90, 0, 2),
                    (0xC0, 1, 3),
                    (0xF0, 4, 3)
                ]
            )
        );
        // About one processor: not the groups.
        assert_eq!(
            ask(Some(1), RELATION_ALL, 0b11, 0x1000),
            (
                STATUS_SUCCESS,
                0x90,
                vec![(0, 3, 2), (0x30, 0, 2), (0x60, 1, 3)]
            )
        );
    }

    #[test]
    fn a_short_buffer_gets_the_length_and_the_records_before_the_one_that_does_not_fit() {
        assert_eq!(
            ask(None, RELATION_ALL, 0b11, 0),
            (STATUS_INFO_LENGTH_MISMATCH, 0x140, vec![])
        );
        assert_eq!(
            ask(None, RELATION_ALL, 0b11, 0x13F),
            (
                STATUS_INFO_LENGTH_MISMATCH,
                0x140,
                vec![
                    (0, 3, 1),
                    (0x30, 0, 1),
                    (0x60, 3, 2),
                    (0x90, 0, 2),
                    (0xC0, 1, 3)
                ]
            )
        );
        assert_eq!(
            ask(None, RELATION_PROCESSOR_CORE, 0b11, 0x5F),
            (STATUS_INFO_LENGTH_MISMATCH, 0x60, vec![(0, 0, 1)])
        );
        assert_eq!(
            ask(None, RELATION_GROUP, 1, 0x4F),
            (STATUS_INFO_LENGTH_MISMATCH, 0x50, vec![])
        );
    }

    #[test]
    fn a_relationship_with_no_record_fails() {
        // No cache is known; 5 and up are not Windows 10's.
        for relationship in [RELATION_CACHE, 5, 6, 7, 0xFFFE, 0x1_0000] {
            for given in [0, 0x1000] {
                assert_eq!(
                    ask(None, relationship, 0b11, given),
                    (STATUS_UNSUCCESSFUL, 0, vec![]),
                    "{relationship}"
                );
            }
        }
    }

    #[test]
    fn an_index_is_a_number_in_group_zero() {
        assert_eq!(index_from_number(0, 0, 0, 4), 0);
        assert_eq!(index_from_number(0, 3, 0, 4), 3);
        assert_eq!(index_from_number(0, 4, 0, 4), INVALID_INDEX);
        assert_eq!(index_from_number(1, 0, 0, 4), INVALID_INDEX);
        assert_eq!(index_from_number(0, 0, 1, 4), INVALID_INDEX);
        assert_eq!(index_from_number(0, 0, 0, 0), INVALID_INDEX);
        assert_eq!(number_from_index(0, 4), Some((0, 0)));
        assert_eq!(number_from_index(3, 4), Some((0, 3)));
        assert_eq!(number_from_index(4, 4), None);
        assert_eq!(number_from_index(INVALID_INDEX, 4), None);
        for index in 0..64 {
            let (group, number) = number_from_index(index, 64).unwrap();
            assert_eq!(index_from_number(group, number, 0, 64), index);
        }
    }

    #[test]
    fn group_zero_and_node_zero_have_every_processor() {
        assert_eq!(count_in_group(0, 4), 4);
        assert_eq!(count_in_group(ALL_GROUPS, 4), 4);
        assert_eq!(count_in_group(1, 4), 0);
        assert_eq!(group_affinity(0, 0b1011), 0b1011);
        assert_eq!(group_affinity(1, 0b1011), 0);
        assert_eq!(group_affinity(ALL_GROUPS, 0b1011), 0);
        assert_eq!(node_affinity(0, 0b1011), (0b1011, 3));
        assert_eq!(node_affinity(1, 0b1011), (0, 0));
        assert_eq!(node_affinity(0, u64::MAX), (u64::MAX, 64));
    }

    #[test]
    fn affinity_seq_reads_and_writes_pairs_cleanly() {
        use core::sync::atomic::{AtomicU16, AtomicU64};
        let seq = AffinitySeq::new();
        let group = AtomicU16::new(0);
        let mask = AtomicU64::new(0b11);
        let read = || {
            seq.read(|| {
                let g = group.load(Ordering::Acquire);
                let m = mask.load(Ordering::Acquire);
                GroupAffinity::new(g, m)
            })
        };
        assert_eq!(read(), GroupAffinity::new(0, 0b11));
        seq.write(|| {
            group.store(3, Ordering::Release);
            mask.store(0xA5A5_0001, Ordering::Release);
        });
        assert_eq!(read(), GroupAffinity::new(3, 0xA5A5_0001));
        seq.write(|| {
            group.store(19, Ordering::Release);
            mask.store(1u64 << 63, Ordering::Release);
        });
        assert_eq!(read(), GroupAffinity::new(19, 1u64 << 63));
    }

    #[test]
    fn relationships_multi_rejects_offline_processor_and_tracks_partial_groups() {
        let topo = GroupTopology::new(4, 2); // 2 groups: {0,1} and {2,3}
        // Only Group 0's CPUs are online (Group 1 failed AP bring-up).
        let online = CpuSet::all_up_to(2);

        // Querying an offline or out-of-range processor must fail cleanly without emitting NUMA records.
        let mut emitted = 0usize;
        assert_eq!(
            relationships_multi(&topo, &online, Some(2), RELATION_ALL, 512, |_, _| {
                emitted += 1
            }),
            (STATUS_UNSUCCESSFUL, 0)
        );
        assert_eq!(
            relationships_multi(&topo, &online, Some(99), RELATION_NUMA_NODE, 512, |_, _| {
                emitted += 1
            }),
            (STATUS_UNSUCCESSFUL, 0)
        );
        assert_eq!(emitted, 0);

        // RELATION_GROUP must report MaximumGroupCount = 2, ActiveGroupCount = 1, and only Group 0's slot.
        let mut got_group = None;
        let (st, len) =
            relationships_multi(&topo, &online, None, RELATION_GROUP, 512, |off, rec| {
                if let MultiRecord::Group { header, infos } = rec {
                    got_group = Some((
                        off,
                        header.MaximumGroupCount,
                        header.ActiveGroupCount,
                        infos.len(),
                    ));
                }
            });
        assert_eq!(st, STATUS_SUCCESS);
        // Header (0x20) + 1 active PROCESSOR_GROUP_INFO (0x30) = 0x50.
        assert_eq!(len, 0x50);
        assert_eq!(got_group, Some((0, 2, 1, 1)));
    }
}
