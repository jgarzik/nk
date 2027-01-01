//! Hardware TLB address-space identifier logic: x86-64 per-CPU PCID caches
//! and arm64 global generation-tagged ASID allocation.
//!
//! Kept in `lib/memory/` with `#![deny(unsafe_code)]` so rollover, LRU
//! eviction, generation mismatch detection, and register encodings are proved
//! exhaustively by host unit tests.

#![deny(unsafe_code)]

/// x86-64 `CR3` bit 63: when `CR4.PCIDE = 1`, setting this bit skips flushing
/// translations tagged with the loaded PCID.
#[cfg(any(test, target_arch = "x86_64"))]
pub const X86_CR3_NOFLUSH: u64 = 1 << 63;

/// Mask extracting the 4 KiB-aligned PML4 physical address from x86-64 `CR3`.
#[cfg(any(test, target_arch = "x86_64"))]
pub const X86_CR3_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

/// Mask extracting the 12-bit PCID from x86-64 `CR3[11:0]`.
#[cfg(any(test, target_arch = "x86_64"))]
pub const X86_CR3_PCID_MASK: u64 = 0x0FFF;

/// Mask extracting the 4 KiB-aligned L0 physical address from arm64 `TTBR0_EL1`.
#[cfg(any(test, target_arch = "aarch64"))]
pub const ARM64_TTBR_ADDR_MASK: u64 = 0x0000_FFFF_FFFF_F000;

/// Mask extracting `VA[55:12]` for arm64 `TLBI VAE1IS` / `VAAE1IS` operands.
#[cfg(any(test, target_arch = "aarch64"))]
pub const ARM64_TLBI_VA_MASK: u64 = 0x0000_0FFF_FFFF_FFFF;

/// Maximum 8-bit arm64 ASID (`ID_AA64MMFR0_EL1.ASIDBits == 0b0000`).
#[cfg(any(test, target_arch = "aarch64"))]
pub const ARM64_ASID_MAX_8BIT: u16 = 255;

/// Maximum 16-bit arm64 ASID (`ID_AA64MMFR0_EL1.ASIDBits == 0b0010`).
#[cfg(any(test, target_arch = "aarch64"))]
pub const ARM64_ASID_MAX_16BIT: u16 = 65_535;

/// Result of consulting a CPU's local x86-64 PCID cache for a context switch.
#[cfg(any(test, target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PcidDecision {
    /// 12-bit PCID (`0` for the System root, `1..=N` for cached user roots).
    pub pcid: u16,
    /// `true` when this CPU's TLB entries for `pcid` match `space_gen` and
    /// `CR3` may be loaded with [`X86_CR3_NOFLUSH`].
    pub no_flush: bool,
}

#[cfg(any(test, target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default)]
struct PcidSlot {
    root_pa: u64,
    tlb_gen: u64,
    last_used: u64,
}

/// Per-CPU x86-64 PCID cache holding up to `N` warm user address spaces
/// (PCIDs `1..=N`; PCID `0` is reserved for `system_root`).
///
/// Each address space has an external monotonic `tlb_gen` bumped on every
/// shootdown and on address-space teardown. If a CPU returns to a cached
/// `root_pa` whose `tlb_gen` has not changed since this CPU last loaded it,
/// [`Self::select`] sets `no_flush = true`; otherwise it clears `no_flush`
/// so hardware flushes only that single PCID.
#[cfg(any(test, target_arch = "x86_64"))]
pub struct CpuPcidCache<const N: usize> {
    slots: [PcidSlot; N],
    clock: u64,
}

#[cfg(any(test, target_arch = "x86_64"))]
impl<const N: usize> CpuPcidCache<N> {
    /// Create an empty per-CPU PCID cache.
    pub const fn new() -> Self {
        Self {
            slots: [PcidSlot {
                root_pa: 0,
                tlb_gen: 0,
                last_used: 0,
            }; N],
            clock: 0,
        }
    }

    /// Select the PCID and flush policy for switching to `root_pa` whose
    /// authoritative TLB generation is `space_gen`.
    pub fn select(&mut self, root_pa: u64, space_gen: u64, system_root: u64) -> PcidDecision {
        if N == 0 || root_pa == 0 || root_pa == system_root {
            return PcidDecision {
                pcid: 0,
                no_flush: true,
            };
        }
        self.clock = self.clock.wrapping_add(1);
        let now = self.clock;

        let mut free_idx: Option<usize> = None;
        let mut lru_idx = 0usize;
        let mut lru_tick = u64::MAX;

        for (i, slot) in self.slots.iter_mut().enumerate() {
            if slot.root_pa == root_pa {
                slot.last_used = now;
                let pcid = pcid_for_slot(i);
                if slot.tlb_gen == space_gen {
                    return PcidDecision {
                        pcid,
                        no_flush: true,
                    };
                }
                slot.tlb_gen = space_gen;
                return PcidDecision {
                    pcid,
                    no_flush: false,
                };
            }
            if slot.root_pa == 0 {
                if free_idx.is_none() {
                    free_idx = Some(i);
                }
            } else if slot.last_used < lru_tick {
                lru_tick = slot.last_used;
                lru_idx = i;
            }
        }

        let chosen = free_idx.unwrap_or(lru_idx);
        self.slots[chosen] = PcidSlot {
            root_pa,
            tlb_gen: space_gen,
            last_used: now,
        };
        PcidDecision {
            pcid: pcid_for_slot(chosen),
            no_flush: false,
        }
    }

    /// Return the currently cached PCID for `root_pa` on this CPU, if present.
    #[cfg(test)]
    pub fn lookup(&self, root_pa: u64, system_root: u64) -> Option<u16> {
        if root_pa == 0 || root_pa == system_root {
            return Some(0);
        }
        self.slots
            .iter()
            .position(|slot| slot.root_pa == root_pa)
            .map(pcid_for_slot)
    }

    /// Invalidate all cached slots on this CPU (e.g. after a global flush).
    #[cfg(test)]
    pub fn clear(&mut self) {
        for slot in &mut self.slots {
            *slot = PcidSlot::default();
        }
    }
}

#[cfg(any(test, target_arch = "x86_64"))]
impl<const N: usize> Default for CpuPcidCache<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(any(test, target_arch = "x86_64"))]
#[inline]
fn pcid_for_slot(slot_idx: usize) -> u16 {
    debug_assert!(slot_idx < X86_CR3_PCID_MASK as usize);
    #[expect(
        clippy::cast_possible_truncation,
        reason = "slot_idx + 1 is bounded by 12-bit PCID max (4095)"
    )]
    ((slot_idx + 1) as u16)
}

/// Encode an x86-64 `CR3` value from `root_pa`, `decision`, and whether
/// `CR4.PCIDE` is enabled on this CPU.
#[cfg(any(test, target_arch = "x86_64"))]
#[inline]
pub const fn encode_x86_cr3(root_pa: u64, decision: PcidDecision, pcid_enabled: bool) -> u64 {
    let base = root_pa & X86_CR3_ADDR_MASK;
    if !pcid_enabled {
        return base;
    }
    let pcid = (decision.pcid as u64) & X86_CR3_PCID_MASK;
    let noflush = if decision.no_flush {
        X86_CR3_NOFLUSH
    } else {
        0
    };
    base | pcid | noflush
}

/// Build the 128-bit memory operand for x86-64 `INVPCID`.
#[cfg(any(test, target_arch = "x86_64"))]
#[inline]
pub const fn invpcid_descriptor(pcid: u16, va: u64) -> [u64; 2] {
    [(pcid as u64) & X86_CR3_PCID_MASK, va]
}

/// Map a page-aligned `root_pa` into a power-of-two `buckets` generation table
/// using a multiplicative Fibonacci hash over the PFN.
#[cfg(any(test, target_arch = "x86_64"))]
#[inline]
pub const fn space_gen_bucket(root_pa: u64, buckets: usize) -> usize {
    debug_assert!(buckets.is_power_of_two());
    let pfn = root_pa >> 12;
    let mixed = pfn.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 48;
    (mixed as usize) & (buckets - 1)
}

/// Result of assigning or looking up an arm64 global ASID for an address space.
#[cfg(any(test, target_arch = "aarch64"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AsidAssignment {
    /// Assigned ASID (`0` for `system_root`, `1..=max_asid` for user spaces).
    pub asid: u16,
    /// `true` when the ASID generation rolled over and the caller must execute
    /// `tlbi vmalle1is` before activating `asid`.
    pub rollover_flush: bool,
    /// When the fixed table evicted an active current-generation address space,
    /// its ASID that the caller must flush via `tlbi aside1is` (unless
    /// `rollover_flush` already flushed everything).
    pub evicted_asid: Option<u16>,
}

#[cfg(any(test, target_arch = "aarch64"))]
#[derive(Clone, Copy, Debug, Default)]
struct AsidEntry {
    root_pa: u64,
    asid: u16,
    generation: u64,
    last_used: u64,
}

/// Global generation-tagged arm64 ASID allocator tracking up to `SLOTS` live
/// user address spaces simultaneously (`ASID 0` is reserved for `system_root`).
#[cfg(any(test, target_arch = "aarch64"))]
pub struct AsidAllocator<const SLOTS: usize> {
    max_asid: u16,
    generation: u64,
    next_asid: u16,
    clock: u64,
    entries: [AsidEntry; SLOTS],
}

#[cfg(any(test, target_arch = "aarch64"))]
impl<const SLOTS: usize> AsidAllocator<SLOTS> {
    /// Construct an allocator with `max_asid` (`255` for 8-bit, `65535` for 16-bit).
    pub const fn new(max_asid: u16) -> Self {
        let clamped = if max_asid == 0 { 1 } else { max_asid };
        Self {
            max_asid: clamped,
            generation: 1,
            next_asid: 1,
            clock: 0,
            entries: [AsidEntry {
                root_pa: 0,
                asid: 0,
                generation: 0,
                last_used: 0,
            }; SLOTS],
        }
    }

    /// Update `max_asid` once during early boot after probing
    /// `ID_AA64MMFR0_EL1.ASIDBits`.
    pub fn set_max_asid(&mut self, max_asid: u16) {
        self.max_asid = max_asid.max(1);
    }

    /// Configured maximum non-zero ASID.
    #[cfg(test)]
    #[inline]
    pub const fn max_asid(&self) -> u16 {
        self.max_asid
    }

    /// Current ASID generation (starts at `1` and increments on each wrap).
    #[cfg(test)]
    #[inline]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Return the current-generation ASID for `root_pa`, assigning a fresh one
    /// (and advancing the generation if wrapped) when absent or stale.
    pub fn assign(&mut self, root_pa: u64, system_root: u64) -> AsidAssignment {
        if SLOTS == 0 || root_pa == 0 || root_pa == system_root {
            return AsidAssignment {
                asid: 0,
                rollover_flush: false,
                evicted_asid: None,
            };
        }
        self.clock = self.clock.wrapping_add(1);
        let now = self.clock;

        let mut hit_stale: Option<usize> = None;
        let mut free_idx: Option<usize> = None;
        let mut lru_idx = 0usize;
        let mut lru_tick = u64::MAX;

        for (i, entry) in self.entries.iter_mut().enumerate() {
            if entry.root_pa == root_pa {
                if entry.generation == self.generation {
                    entry.last_used = now;
                    return AsidAssignment {
                        asid: entry.asid,
                        rollover_flush: false,
                        evicted_asid: None,
                    };
                }
                hit_stale = Some(i);
                break;
            }
            if entry.root_pa == 0 || entry.generation != self.generation {
                if free_idx.is_none() {
                    free_idx = Some(i);
                }
            } else if entry.last_used < lru_tick {
                lru_tick = entry.last_used;
                lru_idx = i;
            }
        }

        let mut rollover_flush = false;
        let asid = if self.next_asid > self.max_asid || self.next_asid == 0 {
            self.generation = self.generation.wrapping_add(1);
            if self.generation == 0 {
                self.generation = 1;
            }
            self.next_asid = 2;
            rollover_flush = true;
            for entry in &mut self.entries {
                *entry = AsidEntry::default();
            }
            1
        } else {
            let a = self.next_asid;
            self.next_asid = if a == self.max_asid { 0 } else { a + 1 };
            a
        };

        let slot_idx = if rollover_flush {
            0
        } else {
            hit_stale.or(free_idx).unwrap_or(lru_idx)
        };
        let evicted_asid = (!rollover_flush
            && self.entries[slot_idx].root_pa != 0
            && self.entries[slot_idx].root_pa != root_pa
            && self.entries[slot_idx].generation == self.generation)
            .then_some(self.entries[slot_idx].asid);

        self.entries[slot_idx] = AsidEntry {
            root_pa,
            asid,
            generation: self.generation,
            last_used: now,
        };
        AsidAssignment {
            asid,
            rollover_flush,
            evicted_asid,
        }
    }

    /// Look up the live current-generation ASID for `root_pa` without
    /// allocating one.
    pub fn lookup(&self, root_pa: u64, system_root: u64) -> Option<u16> {
        if root_pa == 0 || root_pa == system_root {
            return Some(0);
        }
        self.entries.iter().find_map(|entry| {
            (entry.root_pa == root_pa && entry.generation == self.generation).then_some(entry.asid)
        })
    }

    /// Remove `root_pa` on address-space destruction, returning its active
    /// current-generation ASID if the caller should issue `tlbi aside1is`.
    pub fn release(&mut self, root_pa: u64) -> Option<u16> {
        if root_pa == 0 {
            return None;
        }
        for entry in &mut self.entries {
            if entry.root_pa == root_pa {
                let active = (entry.generation == self.generation).then_some(entry.asid);
                *entry = AsidEntry::default();
                return active;
            }
        }
        None
    }
}

/// Decode `ID_AA64MMFR0_EL1.ASIDBits` (`bits [7:4]`): `0b0010` selects 16-bit
/// ASIDs (`65535`), any other value falls back to 8-bit ASIDs (`255`).
#[cfg(any(test, target_arch = "aarch64"))]
#[inline]
pub const fn arm64_max_asid_from_mmfr0(id_aa64mmfr0_el1: u64) -> u16 {
    if ((id_aa64mmfr0_el1 >> 4) & 0xF) == 0b0010 {
        ARM64_ASID_MAX_16BIT
    } else {
        ARM64_ASID_MAX_8BIT
    }
}

/// Encode arm64 `TTBR0_EL1` with `asid` in bits `[63:48]` and `root_pa` in
/// bits `[47:12]`.
#[cfg(any(test, target_arch = "aarch64"))]
#[inline]
pub const fn encode_arm64_ttbr0(root_pa: u64, asid: u16) -> u64 {
    ((asid as u64) << 48) | (root_pa & ARM64_TTBR_ADDR_MASK)
}

/// Encode the operand of arm64 `TLBI VAE1IS` / `VAE1` (`ASID << 48 | VA[55:12]`).
#[cfg(any(test, target_arch = "aarch64"))]
#[inline]
pub const fn arm64_tlbi_va_operand(asid: u16, va: u64) -> u64 {
    ((asid as u64) << 48) | ((va >> 12) & ARM64_TLBI_VA_MASK)
}

/// Encode the operand of arm64 `TLBI ASIDE1IS` / `ASIDE1` (`ASID << 48`).
#[cfg(any(test, target_arch = "aarch64"))]
#[inline]
pub const fn arm64_tlbi_asid_operand(asid: u16) -> u64 {
    (asid as u64) << 48
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pcid_cache_hit_gen_mismatch_and_lru_eviction() {
        let sys = 0x1000;
        let mut cache = CpuPcidCache::<3>::default();
        assert_eq!(
            cache.select(sys, 1, sys),
            PcidDecision {
                pcid: 0,
                no_flush: true
            }
        );
        assert_eq!(cache.lookup(sys, sys), Some(0));
        assert_eq!(cache.lookup(0x2000, sys), None);

        // First touch allocates PCID 1 with flush.
        let d1 = cache.select(0x2000, 10, sys);
        assert_eq!(
            d1,
            PcidDecision {
                pcid: 1,
                no_flush: false
            }
        );
        assert_eq!(cache.lookup(0x2000, sys), Some(1));

        // Same generation hits with no_flush = true.
        assert_eq!(
            cache.select(0x2000, 10, sys),
            PcidDecision {
                pcid: 1,
                no_flush: true
            }
        );

        // Bumped generation reuses PCID 1 with no_flush = false.
        assert_eq!(
            cache.select(0x2000, 11, sys),
            PcidDecision {
                pcid: 1,
                no_flush: false
            }
        );
        assert_eq!(
            cache.select(0x2000, 11, sys),
            PcidDecision {
                pcid: 1,
                no_flush: true
            }
        );

        // Fill remaining 2 slots.
        assert_eq!(
            cache.select(0x3000, 1, sys),
            PcidDecision {
                pcid: 2,
                no_flush: false
            }
        );
        assert_eq!(
            cache.select(0x4000, 1, sys),
            PcidDecision {
                pcid: 3,
                no_flush: false
            }
        );

        // Touch 0x2000 so 0x3000 becomes LRU.
        assert!(cache.select(0x2000, 11, sys).no_flush);
        let d4 = cache.select(0x5000, 5, sys);
        assert_eq!(
            d4,
            PcidDecision {
                pcid: 2,
                no_flush: false
            }
        );
        assert_eq!(cache.lookup(0x3000, sys), None);
        assert_eq!(cache.lookup(0x5000, sys), Some(2));

        // Clear resets every slot.
        cache.clear();
        assert_eq!(cache.lookup(0x2000, sys), None);
        assert_eq!(
            cache.select(0x2000, 11, sys),
            PcidDecision {
                pcid: 1,
                no_flush: false
            }
        );
    }

    #[test]
    fn x86_cr3_invpcid_and_bucket_helpers() {
        let d_noflush = PcidDecision {
            pcid: 7,
            no_flush: true,
        };
        let d_flush = PcidDecision {
            pcid: 7,
            no_flush: false,
        };
        assert_eq!(encode_x86_cr3(0x1234_5000, d_noflush, false), 0x1234_5000);
        assert_eq!(
            encode_x86_cr3(0x1234_5000, d_noflush, true),
            X86_CR3_NOFLUSH | 0x1234_5007
        );
        assert_eq!(encode_x86_cr3(0x1234_5000, d_flush, true), 0x1234_5007);
        assert_eq!(invpcid_descriptor(7, 0x7FFE_0000), [7, 0x7FFE_0000]);
        let b = space_gen_bucket(0x1234_5000, 1024);
        assert!(b < 1024);
    }

    #[test]
    fn asid_allocator_assign_reuse_release_evict_and_rollover() {
        let sys = 0x1000;
        let mut alloc = AsidAllocator::<4>::new(0);
        assert_eq!(alloc.max_asid(), 1);
        alloc.set_max_asid(3);
        assert_eq!(alloc.max_asid(), 3);
        assert_eq!(alloc.generation(), 1);

        // System root always gets ASID 0.
        assert_eq!(
            alloc.assign(sys, sys),
            AsidAssignment {
                asid: 0,
                rollover_flush: false,
                evicted_asid: None
            }
        );
        assert_eq!(alloc.lookup(sys, sys), Some(0));
        assert_eq!(alloc.lookup(0x2000, sys), None);
        assert_eq!(alloc.release(0), None);
        assert_eq!(alloc.release(0x2000), None);

        // Allocate ASIDs 1, 2, 3 in generation 1.
        let a1 = alloc.assign(0x2000, sys);
        let a2 = alloc.assign(0x3000, sys);
        let a3 = alloc.assign(0x4000, sys);
        assert_eq!((a1.asid, a2.asid, a3.asid), (1, 2, 3));
        assert!(!a1.rollover_flush && !a2.rollover_flush && !a3.rollover_flush);
        // Re-assigning existing root returns same ASID with no flush.
        assert_eq!(alloc.assign(0x2000, sys).asid, 1);
        assert_eq!(alloc.lookup(0x3000, sys), Some(2));

        // Next distinct root wraps generation 1 -> 2 and requests rollover flush.
        let a4 = alloc.assign(0x5000, sys);
        assert_eq!(
            a4,
            AsidAssignment {
                asid: 1,
                rollover_flush: true,
                evicted_asid: None,
            }
        );
        assert_eq!(alloc.generation(), 2);
        assert_eq!(alloc.lookup(0x2000, sys), None);
        assert_eq!(alloc.lookup(0x5000, sys), Some(1));

        // Release returns active ASID once, then None.
        assert_eq!(alloc.release(0x5000), Some(1));
        assert_eq!(alloc.release(0x5000), None);

        // Slot eviction when max_asid > SLOTS.
        let mut small = AsidAllocator::<2>::new(16);
        let s1 = small.assign(0xA000, sys);
        let s2 = small.assign(0xB000, sys);
        assert_eq!((s1.asid, s2.asid), (1, 2));
        // Touch 0xA000 so 0xB000 is LRU.
        assert_eq!(small.assign(0xA000, sys).asid, 1);
        let s3 = small.assign(0xC000, sys);
        assert_eq!(
            s3,
            AsidAssignment {
                asid: 3,
                rollover_flush: false,
                evicted_asid: Some(2),
            }
        );
        assert_eq!(small.lookup(0xB000, sys), None);
    }

    #[test]
    fn arm64_ttbr0_and_tlbi_encodings() {
        assert_eq!(arm64_max_asid_from_mmfr0(0x00), ARM64_ASID_MAX_8BIT);
        assert_eq!(arm64_max_asid_from_mmfr0(0x20), ARM64_ASID_MAX_16BIT);
        assert_eq!(
            encode_arm64_ttbr0(0x0040_1234, 42),
            (42u64 << 48) | 0x0040_1000
        );
        assert_eq!(
            arm64_tlbi_va_operand(7, 0x0000_0001_2345_6789),
            (7u64 << 48) | 0x0012_3456
        );
        assert_eq!(arm64_tlbi_asid_operand(99), 99u64 << 48);
    }
}
