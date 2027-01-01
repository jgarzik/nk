//! Per-process user address space (`AddressSpace`): owns the root page table,
//! low-half intermediate page-table hierarchy, and Virtual Address Descriptor
//! (`VadTree`) for a non-System process.
//!
//! On x86-64, slots `256..512` of the PML4 are copied once from `SYSTEM_CR3`
//! (whose high-half PDPTs were pre-allocated in `arch::low_half_init`), so all
//! kernel mappings are shared automatically without PML4 synchronization.
//! Slots `0..256` belong exclusively to this process and are freed on
//! [`AddressSpace::destroy`] / `Drop`.
//!
//! On arm64, `TTBR1_EL1` holds the kernel half independently, so the root
//! table (`TTBR0_EL1`) belongs wholly to this process and all `0..512` slots
//! are freed on teardown.

use super::{PAGE_SIZE, Pa, alloc_frames, free_frames, phys_to_virt};
use crate::arch;
use crate::executive::pushlock::{PassiveRank, PushLock, ReadGuard, WriteGuard};
use crate::lib::memory::pt::{self, Arch, MapError, Prot, TableMem};
use crate::lib::memory::pte::UserSwPte;
use crate::lib::memory::vad::{SecureRange, VadKind, VadTree};
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

/// Page-table memory backed by individual frames that belong to one process
/// and will be freed when its [`AddressSpace`] is destroyed (unlike
/// `mm::map::Tables`, which accounts permanent kernel tables in `TABLE_FRAMES`).
struct UserTables;

impl TableMem for UserTables {
    fn alloc_table(&mut self) -> Option<Pa> {
        let frame = alloc_frames(1)?;
        // Ensure zeroing stores to `frame` are visible to hardware page-table
        // walkers before the caller publishes a parent descriptor.
        arch::page_table_publish_barrier();
        Some(frame)
    }

    fn read(&self, table: Pa, index: usize) -> u64 {
        // SAFETY: `table` is a live page-table frame in the direct map and `index < 512`.
        unsafe { AtomicU64::from_ptr(phys_to_virt(table).cast::<u64>().wrapping_add(index)) }
            .load(Ordering::Acquire)
    }

    fn write(&mut self, table: Pa, index: usize, entry: u64) {
        // SAFETY: `table` is a live page-table frame in the direct map and `index < 512`.
        unsafe { AtomicU64::from_ptr(phys_to_virt(table).cast::<u64>().wrapping_add(index)) }
            .store(entry, Ordering::Release);
    }
}

use crate::arch::USER_ROOT_SLOTS;

/// Per-page working-set lock state (`NtLockVirtualMemory` / `NtUnlockVirtualMemory`).
///
/// Process locks (`MAP_PROCESS`, `VirtualLock`) are idempotent per page (matching
/// Windows' `VirtualLock` contract: repeated locks require only one unlock), while
/// system locks (`MAP_SYSTEM`) track an explicit count.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct PageLockState {
    pub process: bool,
    pub system_count: u32,
}

impl PageLockState {
    pub(crate) fn is_locked(self) -> bool {
        self.process || self.system_count > 0
    }
}

/// Maximum secured ranges (`MmSecureVirtualMemory`) per process.
const MAX_SECURED_RANGES: usize = 4096;

/// Pre-allocated per-VAD bitmap for `MEM_WRITE_WATCH` dirty-page tracking.
/// Allocated once when the VAD is created so page faults and
/// working-set trims record dirty pages in O(1) with zero heap allocation.
pub(crate) struct WriteWatchBitmap {
    base: u64,
    pages: usize,
    words: Vec<u64>,
}

impl WriteWatchBitmap {
    /// Fallibly allocate a zeroed bitmap covering `[start, end)`.
    pub(crate) fn try_new(start: u64, end: u64) -> Result<Self, nk_ntabi::status::NtError> {
        let pages = crate::rt::usize_from_u64((end.saturating_sub(start)) / PAGE_SIZE as u64);
        let nwords = pages.div_ceil(64);
        let mut words = crate::rt::try_vec_with_capacity::<u64>(nwords)?;
        words.resize(nwords, 0);
        Ok(Self {
            base: start,
            pages,
            words,
        })
    }

    /// Record a write to `page` (O(1), zero heap allocation).
    #[inline]
    pub(crate) fn mark(&mut self, page: u64) {
        if page < self.base {
            return;
        }
        let idx = crate::rt::usize_from_u64((page - self.base) / PAGE_SIZE as u64);
        if idx < self.pages {
            self.words[idx >> 6] |= 1u64 << (idx & 63);
        }
    }

    /// Clear recorded writes in `[start, end)` (zero heap allocation).
    pub(crate) fn clear_range(&mut self, start: u64, end: u64) {
        let lo = start.max(self.base);
        let hi = end.min(self.base + (self.pages as u64) * PAGE_SIZE as u64);
        if lo >= hi {
            return;
        }
        let first = crate::rt::usize_from_u64((lo - self.base) / PAGE_SIZE as u64);
        let last = crate::rt::usize_from_u64((hi - self.base) / PAGE_SIZE as u64);
        for idx in first..last {
            self.words[idx >> 6] &= !(1u64 << (idx & 63));
        }
    }

    /// Collect up to `limit` dirty page addresses in `[start, end)` in ascending
    /// order, optionally clearing each collected bit when `reset` is true.
    pub(crate) fn collect(
        &mut self,
        start: u64,
        end: u64,
        limit: usize,
        reset: bool,
    ) -> Result<Vec<u64>, nk_ntabi::status::NtError> {
        let mut out = Vec::new();
        let lo = start.max(self.base);
        let hi = end.min(self.base + (self.pages as u64) * PAGE_SIZE as u64);
        if lo >= hi || limit == 0 {
            return Ok(out);
        }
        let first = crate::rt::usize_from_u64((lo - self.base) / PAGE_SIZE as u64);
        let last = crate::rt::usize_from_u64((hi - self.base) / PAGE_SIZE as u64);
        let first_word = first >> 6;
        let last_word = (last - 1) >> 6;
        for w in first_word..=last_word {
            let mut bits = self.words[w];
            if bits == 0 {
                continue;
            }
            if w == first_word {
                bits &= u64::MAX << (first & 63);
            }
            if w == last_word && (last & 63) != 0 {
                bits &= (1u64 << (last & 63)) - 1;
            }
            let mut cleared = 0u64;
            while bits != 0 {
                if out.len() >= limit {
                    if reset && cleared != 0 {
                        self.words[w] &= !cleared;
                    }
                    return Ok(out);
                }
                let tz = bits.trailing_zeros();
                let bit = 1u64 << tz;
                bits &= !bit;
                let idx = (w << 6) + tz as usize;
                let page = self.base + (idx as u64) * PAGE_SIZE as u64;
                if out.try_reserve(1).is_err() {
                    return Err(nk_ntabi::nt_err!(
                        nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES
                    ));
                }
                out.push(page);
                cleared |= bit;
            }
            if reset && cleared != 0 {
                self.words[w] &= !cleared;
            }
        }
        Ok(out)
    }

    /// Fallibly slice `[new_start, new_end)` into a fresh bitmap when partial
    /// `MEM_RELEASE` splits a `MEM_WRITE_WATCH` VAD.
    pub(crate) fn try_slice(
        &self,
        new_start: u64,
        new_end: u64,
    ) -> Result<Self, nk_ntabi::status::NtError> {
        let mut sliced = Self::try_new(new_start, new_end)?;
        let lo = new_start.max(self.base);
        let hi = new_end.min(self.base + (self.pages as u64) * PAGE_SIZE as u64);
        if lo < hi {
            let first = crate::rt::usize_from_u64((lo - self.base) / PAGE_SIZE as u64);
            let last = crate::rt::usize_from_u64((hi - self.base) / PAGE_SIZE as u64);
            for idx in first..last {
                if (self.words[idx >> 6] & (1u64 << (idx & 63))) != 0 {
                    sliced.mark(self.base + (idx as u64) * PAGE_SIZE as u64);
                }
            }
        }
        Ok(sliced)
    }
}

/// A mapped section view detached from an [`AddressSpace`] after its leaf PTEs
/// have been cleared and shot down. Owns the view's counted [`Section`]
/// reference and MUST be consumed by [`DetachedView::finish`] after releasing
/// [`AddressSpace::lock`]; dropping it unfinished bugchecks so control-area
/// view counts can never leak.
#[must_use = "call DetachedView::finish after releasing AddressSpace::lock"]
pub(crate) struct DetachedView {
    vad: crate::lib::memory::vad::Vad,
    section: Option<crate::object::object::ObRef<super::section::Section>>,
}

impl DetachedView {
    /// Complete teardown of this detached mapped view after releasing
    /// [`AddressSpace::lock`]: decrement `ControlArea` / `ImageControlArea`
    /// view counts and drop the view's owned `ObRef<Section>`.
    pub(crate) fn finish(mut self) {
        if let Some(section) = self.section.take() {
            super::view::finish_detached_view(self.vad, section);
        }
    }
}

impl Drop for DetachedView {
    fn drop(&mut self) {
        if self.section.is_some() {
            crate::debug::bugcheck(format_args!(
                "0x0000001A MEMORY_MANAGEMENT: DetachedView dropped without finish ({:#x}..{:#x})",
                self.vad.start, self.vad.end
            ));
        }
    }
}

/// Mutable virtual-memory state protected by [`AddressSpace::lock`].
pub(crate) struct AddressSpaceInner {
    /// Physical address of the owning address space's root page table (immutable).
    root: Pa,
    /// User VAD tree; private so every structural edit maintains the
    /// `mapped_sections` / `VadKind::Mapped` bijection.
    vads: VadTree,
    /// Owned section references for every `VadKind::Mapped` VAD in `vads`,
    /// keyed by `vad.start`.
    mapped_sections: BTreeMap<u64, crate::object::object::ObRef<super::section::Section>>,
    pub committed_pages: u64,
    pub peak_commit: u64,
    /// Ranges secured via `MmSecureVirtualMemory`.
    pub secured: Vec<SecureRange>,
    next_secure_id: u64,
    /// Working-set locked pages (`NtLockVirtualMemory` page VA -> lock state).
    pub locked_pages: BTreeMap<u64, PageLockState>,
    /// Pre-allocated dirty-page bitmaps for `MEM_WRITE_WATCH` private regions (VAD base -> bitmap).
    pub write_watch: BTreeMap<u64, WriteWatchBitmap>,
    /// Set once exit-time address-space teardown (`clean_user_mappings`) has run;
    /// subsequent VM syscalls fail with `STATUS_PROCESS_IS_TERMINATING`.
    pub torn_down: bool,
    /// Set when process termination had to defer `clean_user_mappings` because
    /// a sibling thread was still alive; rejects new VM allocations/maps while
    /// keeping existing mappings intact until `AddressSpace::drop`.
    pub terminating: bool,
}

impl AddressSpaceInner {
    /// Physical address of this address space's root page table.
    pub(crate) fn root(&self) -> Pa {
        self.root
    }

    /// Borrow the owned [`Section`](super::section::Section) backing the mapped
    /// VAD at `vad_start`, tied to the lifetime of this lock guard.
    pub(crate) fn section_of(&self, vad_start: u64) -> Option<&super::section::Section> {
        self.mapped_sections.get(&vad_start).map(|r| &**r)
    }

    /// Clone a counted reference to the [`Section`](super::section::Section)
    /// backing the mapped VAD at `vad_start` so callers can drop the lock
    /// safely before performing blocking I/O.
    pub(crate) fn section_ref_of(
        &self,
        vad_start: u64,
    ) -> Option<crate::object::object::ObRef<super::section::Section>> {
        self.mapped_sections.get(&vad_start).cloned()
    }

    /// True if `vad_start` is backed by the exact same `Section` object as
    /// `other` (pointer-identity check using [`ObRef::ptr_eq`] while both
    /// references are alive, preventing ABA on address reuse).
    pub(crate) fn has_same_section(
        &self,
        vad_start: u64,
        other: &crate::object::object::ObRef<super::section::Section>,
    ) -> bool {
        self.mapped_sections
            .get(&vad_start)
            .is_some_and(|cur| cur.ptr_eq(other))
    }

    /// Number of VADs currently in this address space.
    pub(crate) fn vad_len(&self) -> usize {
        self.vads.len()
    }

    /// Find the VAD containing `va`, if any.
    pub(crate) fn vad_containing(&self, va: u64) -> Option<&crate::lib::memory::vad::Vad> {
        self.vads.find_containing(va)
    }

    /// Find the first VAD whose `start >= va`.
    pub(crate) fn vad_next(&self, va: u64) -> Option<&crate::lib::memory::vad::Vad> {
        self.vads.find_next(va)
    }

    /// True if `[start, end)` overlaps any existing VAD or the reserved
    /// `KUSER_SHARED_DATA` window.
    pub(crate) fn vad_overlaps(&self, start: u64, end: u64) -> bool {
        self.vads.overlaps(start, end)
    }

    /// Find a free aligned gap of `size` bytes within `[min_va, max_va]`.
    pub(crate) fn vad_find_gap(
        &self,
        size: u64,
        align: u64,
        top_down: bool,
        min_va: u64,
        max_va: u64,
    ) -> Option<u64> {
        self.vads.find_gap(size, align, top_down, min_va, max_va)
    }

    /// Iterate over all VADs in ascending start-VA order.
    pub(crate) fn vad_iter(&self) -> impl Iterator<Item = &crate::lib::memory::vad::Vad> {
        self.vads.iter()
    }

    /// Fallibly reserve space for `additional` extra VAD entries.
    pub(crate) fn vad_try_reserve(
        &mut self,
        additional: usize,
    ) -> Result<(), crate::lib::memory::vad::VadError> {
        self.vads.try_reserve(additional)
    }

    /// Mark the VAD containing `va` as lazily whole-committed.
    pub(crate) fn commit_whole_vad(&mut self, va: u64, protect: u32, committed_pages: u64) -> bool {
        self.vads.commit_whole(va, protect, committed_pages)
    }

    /// Mark the VAD containing `va` as fully decommitted (reserved only).
    pub(crate) fn decommit_whole_vad(&mut self, va: u64) -> bool {
        self.vads.decommit_whole(va)
    }

    /// Increment `committed_pages` on the VAD containing `va` by `delta`.
    pub(crate) fn add_vad_committed_pages(&mut self, va: u64, delta: u64) -> bool {
        self.vads.add_committed_pages(va, delta)
    }

    /// Decrement `committed_pages` on the VAD containing `va` by `delta`.
    pub(crate) fn sub_vad_committed_pages(&mut self, va: u64, delta: u64) -> bool {
        self.vads.sub_committed_pages(va, delta)
    }

    /// Insert a `VadKind::Private` VAD into this address space.
    pub(crate) fn insert_private(
        &mut self,
        vad: crate::lib::memory::vad::Vad,
    ) -> Result<u64, crate::lib::memory::vad::VadError> {
        debug_assert!(matches!(vad.kind, VadKind::Private));
        if !matches!(vad.kind, VadKind::Private) {
            return Err(crate::lib::memory::vad::VadError::BadRange);
        }
        self.vads.insert_with_gen(vad)
    }

    /// Remove a `VadKind::Private` VAD starting at `start`.
    pub(crate) fn remove_private(&mut self, start: u64) -> Option<crate::lib::memory::vad::Vad> {
        if !matches!(self.vads.get(start)?.kind, VadKind::Private) {
            return None;
        }
        debug_assert!(!self.mapped_sections.contains_key(&start));
        self.vads.remove(start)
    }

    /// Split/release `[release_start, release_end)` from the `VadKind::Private`
    /// VAD starting at `vad_start`, keeping any surviving prefix and/or suffix.
    pub(crate) fn split_private(
        &mut self,
        vad_start: u64,
        release_start: u64,
        release_end: u64,
        prefix_committed: u64,
        suffix_committed: u64,
    ) -> Result<(), crate::lib::memory::vad::VadError> {
        if !self
            .vads
            .get(vad_start)
            .is_some_and(|v| matches!(v.kind, VadKind::Private))
        {
            return Err(crate::lib::memory::vad::VadError::BadRange);
        }
        debug_assert!(!self.mapped_sections.contains_key(&vad_start));
        self.vads.split_release(
            vad_start,
            release_start,
            release_end,
            prefix_committed,
            suffix_committed,
        )
    }

    /// Insert a `VadKind::Mapped` VAD together with its owned section reference,
    /// returning the unique monotonic
    /// [`crate::lib::memory::vad::Vad::generation`] assigned to the VAD.
    pub(crate) fn insert_mapped(
        &mut self,
        vad: crate::lib::memory::vad::Vad,
        section: crate::object::object::ObRef<super::section::Section>,
    ) -> Result<u64, crate::lib::memory::vad::VadError> {
        debug_assert!(matches!(vad.kind, VadKind::Mapped { .. }));
        if !matches!(vad.kind, VadKind::Mapped { .. }) {
            return Err(crate::lib::memory::vad::VadError::BadRange);
        }
        let generation = self.vads.insert_with_gen(vad)?;
        self.mapped_sections.insert(vad.start, section);
        Ok(generation)
    }

    /// Detach the `VadKind::Mapped` VAD starting at `start`, clear and flush
    /// all of its leaf PTEs while `AddressSpace::lock` is held, and return a
    /// `#[must_use]` [`DetachedView`] whose [`DetachedView::finish`] must be
    /// called after dropping the lock.
    pub(crate) fn detach_mapped(&mut self, start: u64, flush_tlb: bool) -> Option<DetachedView> {
        if !matches!(self.vads.get(start)?.kind, VadKind::Mapped { .. }) {
            return None;
        }
        let vad = self.vads.remove(start)?;
        let section = self.mapped_sections.remove(&start)?;
        super::view::unmap_vad_ptes(self, vad, &section, flush_tlb);
        Some(DetachedView {
            vad,
            section: Some(section),
        })
    }

    /// Read the raw leaf PTE for low-half `va`.
    pub(crate) fn read_pte(&self, va: u64) -> u64 {
        debug_assert!(va >> 63 == 0);
        read_leaf_raw(self.root, va)
    }

    /// Ensure all intermediate user page tables exist for low-half `va` without
    /// modifying the leaf PTE.
    pub(crate) fn ensure_pt(&mut self, va: u64) -> Result<(), MapError> {
        debug_assert!(va >> 63 == 0);
        ensure_leaf_table(self.root, va)
    }

    /// Write raw leaf PTE `entry` for low-half `va`.
    pub(crate) fn write_pte(&mut self, va: u64, entry: u64) -> Result<(), MapError> {
        debug_assert!(va >> 63 == 0);
        write_leaf_raw(self.root, va, entry)
    }

    /// Atomically clear bits in an existing leaf PTE (`entry &= mask`) without
    /// racing against concurrent hardware `Accessed`/`Dirty` bit updates.
    /// Returns the previous raw PTE if the leaf table exists.
    pub(crate) fn fetch_and_pte(&self, va: u64, mask: u64) -> Option<u64> {
        debug_assert!(va >> 63 == 0);
        leaf_atomic(self.root, va).map(|slot| slot.fetch_and(mask, Ordering::AcqRel))
    }

    /// Atomically set bits in an existing leaf PTE (`entry |= bits`) without
    /// racing against concurrent hardware `Accessed`/`Dirty` bit updates.
    /// Returns the previous raw PTE if the leaf table exists.
    pub(crate) fn fetch_or_pte(&self, va: u64, bits: u64) -> Option<u64> {
        debug_assert!(va >> 63 == 0);
        leaf_atomic(self.root, va).map(|slot| slot.fetch_or(bits, Ordering::AcqRel))
    }

    /// Replace an existing leaf PTE for low-half `va` with `new`, obeying
    /// architecture Break-Before-Make rules (`arch::REQUIRES_BBM`): on arm64,
    /// replacing one valid descriptor with another first clears the entry to
    /// invalid (`0`), broadcasts `tlbi vaae1is` + `dsb ish; isb`, and only then
    /// writes `new` + `dsb ishst; isb` so real silicon never takes a TLB
    /// conflict abort. Returns `(previous_raw_pte, flushed_tlb)`.
    pub(crate) fn replace_pte_bbm(&mut self, va: u64, new: u64) -> Option<(u64, bool)> {
        debug_assert!(va >> 63 == 0);
        let slot = leaf_atomic(self.root, va)?;
        let arch_pt = arch::pt_arch();
        if arch::REQUIRES_BBM && arch_pt.present(new) {
            let old = slot.swap(0, Ordering::AcqRel);
            if arch_pt.present(old) {
                arch::flush_tlb_page_in(self.root, va);
            }
            slot.store(new, Ordering::Release);
            arch::mapping_sync();
            Some((old, true))
        } else {
            let old = slot.swap(new, Ordering::AcqRel);
            Some((old, false))
        }
    }

    /// Visit every non-zero leaf PTE in low-half `[start, end)`, skipping
    /// absent PML4/PDPT/PD subtrees in O(1). Stops early if `f(va, slot)`
    /// returns `false`.
    pub(crate) fn walk_ptes(
        &self,
        start: u64,
        end: u64,
        mut f: impl FnMut(u64, &AtomicU64) -> bool,
    ) {
        if self.root.is_zero() || start >= end {
            return;
        }
        debug_assert!(end <= crate::lib::memory::vad::USER_PROBE_VA);
        let arch_pt = arch::pt_arch();
        walk_ptes_level(&arch_pt, self.root, 3, 0, start, end, &mut f);
    }

    /// Walk every non-zero leaf PTE in low-half `[start, end)` while passing a
    /// mutable reference to the write-watch bitmap for `vad_start` (if any),
    /// enabling O(1) dirty-bit harvesting without extra allocation.
    pub(crate) fn walk_ptes_with_write_watch(
        &mut self,
        vad_start: u64,
        start: u64,
        end: u64,
        mut f: impl FnMut(u64, &AtomicU64, Option<&mut WriteWatchBitmap>) -> bool,
    ) {
        if self.root.is_zero() || start >= end {
            return;
        }
        debug_assert!(end <= crate::lib::memory::vad::USER_PROBE_VA);
        let arch_pt = arch::pt_arch();
        let root = self.root;
        let mut bm = self.write_watch.get_mut(&vad_start);
        walk_ptes_level(&arch_pt, root, 3, 0, start, end, &mut |va, slot| {
            f(va, slot, bm.as_deref_mut())
        });
    }

    /// Return the first virtual address in `[start, end)` whose leaf PTE is
    /// non-zero, skipping absent page-table subtrees in O(1).
    pub(crate) fn find_first_nonzero_pte(&self, start: u64, end: u64) -> Option<u64> {
        let mut found = None;
        self.walk_ptes(start, end, |va, _| {
            found = Some(va);
            false
        });
        found
    }

    /// Atomically swap every non-zero leaf PTE in low-half `[start, end)` to
    /// `0`, skipping absent subtrees in O(1), and invoke `on_old(va, old_raw)`
    /// for each non-zero entry cleared.
    pub(crate) fn clear_range(&mut self, start: u64, end: u64, mut on_old: impl FnMut(u64, u64)) {
        self.walk_ptes(start, end, |va, slot| {
            let old = slot.swap(0, Ordering::AcqRel);
            if old != 0 {
                on_old(va, old);
            }
            true
        });
    }

    /// Detach and free any completely empty intermediate user page tables
    /// (PT/PD/PDPT) touching `[start, end)`. When `flush_tlb` is true, shoots
    /// down cached paging-structure entries across CPUs BEFORE freeing detached
    /// table frames.
    pub(crate) fn prune_empty_tables(&mut self, start: u64, end: u64, flush_tlb: bool) {
        if self.root.is_zero() || start >= end {
            return;
        }
        debug_assert!(end <= crate::lib::memory::vad::USER_PROBE_VA);
        let arch_pt = arch::pt_arch();
        let mut batch = PruneBatch {
            frames: [Pa::ZERO; 64],
            len: 0,
            root: self.root,
            flush_tlb,
        };
        prune_level(&arch_pt, self.root, 3, 0, start, end, &mut batch);
        batch.flush();
    }

    /// True once the process is terminating or its user mappings have been torn down.
    pub(crate) fn is_closing(&self) -> bool {
        self.torn_down || self.terminating
    }
    /// Charge `pages` against both the system-wide commit limit and this
    /// address space's commit counter. Returns `false` if the global commit
    /// limit would be exceeded.
    pub(crate) fn try_charge_commit(&mut self, pages: u64) -> bool {
        if !super::try_charge_commit(pages) {
            return false;
        }
        self.committed_pages = self.committed_pages.saturating_add(pages);
        if self.committed_pages > self.peak_commit {
            self.peak_commit = self.committed_pages;
        }
        true
    }

    pub(crate) fn uncharge_commit(&mut self, pages: u64) {
        let actual = pages.min(self.committed_pages);
        self.committed_pages -= actual;
        super::uncharge_commit(actual);
    }

    /// True if any secured range overlaps `[start, end)`.
    pub(crate) fn is_secured(&self, start: u64, end: u64) -> bool {
        self.secured.iter().any(|r| r.overlaps(start, end))
    }

    /// True if changing `[start, end)` to `new_protect` violates any overlapping
    /// `MmSecureVirtualMemory` range.
    pub(crate) fn protect_blocked_by_secure(&self, start: u64, end: u64, new_protect: u32) -> bool {
        self.secured
            .iter()
            .any(|r| r.overlaps(start, end) && !r.allows_protect(new_protect))
    }

    /// Register a new secured range and return its unique id, or `None` on
    /// quota/allocation failure.
    pub(crate) fn add_secure(&mut self, start: u64, end: u64, probe_mode: u32) -> Option<u64> {
        if self.secured.len() >= MAX_SECURED_RANGES || self.secured.try_reserve(1).is_err() {
            return None;
        }
        self.next_secure_id = self.next_secure_id.wrapping_add(1).max(1);
        let id = self.next_secure_id;
        self.secured.push(SecureRange {
            id,
            start,
            end,
            probe_mode,
        });
        Some(id)
    }

    /// Remove a secured range by id.
    pub(crate) fn remove_secure(&mut self, id: u64) -> bool {
        if let Some(pos) = self.secured.iter().position(|r| r.id == id) {
            self.secured.swap_remove(pos);
            true
        } else {
            false
        }
    }

    /// True if `page` is locked in the working set via `NtLockVirtualMemory`.
    pub(crate) fn is_page_locked(&self, page: u64) -> bool {
        self.locked_pages
            .get(&page)
            .is_some_and(|state| state.is_locked())
    }

    /// Drop any working-set lock records inside `[start, end)` without allocating.
    pub(crate) fn clear_locks_in(&mut self, start: u64, end: u64) {
        if self.locked_pages.is_empty() {
            return;
        }
        self.locked_pages.retain(|&k, _| !(start..end).contains(&k));
    }

    /// Record a write to `page` inside a `MEM_WRITE_WATCH` VAD rooted at
    /// `vad_start` (O(1), zero heap allocation on page fault / trim).
    pub(crate) fn record_write_watch(&mut self, vad_start: u64, page: u64) {
        if let Some(bm) = self.write_watch.get_mut(&vad_start) {
            bm.mark(page);
        }
    }
}

/// One non-System process's page-table hierarchy and VAD tree.
pub(crate) struct AddressSpace {
    /// Typed root page-table capability (CR3 / TTBR0_EL1), or `None` once
    /// destroyed. Immutable while live so context switch and attach can read
    /// it lock-free at `DISPATCH_LEVEL`.
    root: Option<arch::PageTableRoot>,
    /// Serialises VAD and page-table edits within this address space at
    /// `PASSIVE_LEVEL` / `APC_LEVEL` (in a critical region).
    lock: PushLock<AddressSpaceInner>,
    /// Serialises multi-phase working-set swap-out passes on this address space
    /// so concurrent trimmers do not race across Phase 1 / Phase 2 / Phase 3.
    swap_lock: PushLock<()>,
}

/// Construct a valid user-mode 4 KiB hardware PTE, optionally setting the
/// architecture's OS-available copy-on-write bit.
pub(crate) fn valid_user_pte(pa: Pa, prot: Prot, cow: bool) -> u64 {
    let arch_pt = arch::pt_arch();
    let mut entry = arch_pt.leaf(pa, 0, prot);
    if cow {
        entry |= arch_pt.cow_bit();
    }
    entry
}

/// Walk the 4-level page table rooted at `root` and return the raw 64-bit leaf
/// PTE for `va`, or `0` if any intermediate table is absent.
fn read_leaf_raw(root: Pa, va: u64) -> u64 {
    let arch_pt = arch::pt_arch();
    let tables = UserTables;
    let mut table = root;
    for level in (1..=3).rev() {
        let idx = ((va >> (12 + 9 * level)) & 0x1FF) as usize;
        let entry = tables.read(table, idx);
        if !arch_pt.present(entry) || arch_pt.is_leaf(entry, level) {
            return 0;
        }
        table = arch_pt.addr(entry);
    }
    let idx = ((va >> 12) & 0x1FF) as usize;
    tables.read(table, idx)
}

/// Walk the 4-level page table rooted at `root`, allocating missing user
/// intermediate tables (with `U/S = 1`) for `va` without modifying the leaf PTE.
fn ensure_leaf_table(root: Pa, va: u64) -> Result<(), MapError> {
    let arch_pt = arch::pt_arch();
    let mut tables = UserTables;
    let mut table = root;
    for level in (1..=3).rev() {
        let idx = ((va >> (12 + 9 * level)) & 0x1FF) as usize;
        let cur = tables.read(table, idx);
        if !arch_pt.present(cur) {
            let child = tables.alloc_table().ok_or(MapError::NoMemory)?;
            tables.write(table, idx, arch_pt.table_for(child, true));
            table = child;
        } else if arch_pt.is_leaf(cur, level) {
            return Err(MapError::AlreadyMapped);
        } else {
            let user_bit = arch_pt.user_table_bit();
            if user_bit != 0 && (cur & user_bit) == 0 {
                tables.write(table, idx, cur | user_bit);
            }
            table = arch_pt.addr(cur);
        }
    }
    Ok(())
}

/// Walk the 4-level page table rooted at `root`, allocating missing user
/// intermediate tables (with `U/S = 1`), and write raw `entry` at leaf `va`.
fn write_leaf_raw(root: Pa, va: u64, entry: u64) -> Result<(), MapError> {
    let arch_pt = arch::pt_arch();
    let mut tables = UserTables;
    let mut table = root;
    for level in (1..=3).rev() {
        let idx = ((va >> (12 + 9 * level)) & 0x1FF) as usize;
        let cur = tables.read(table, idx);
        if !arch_pt.present(cur) {
            let child = tables.alloc_table().ok_or(MapError::NoMemory)?;
            tables.write(table, idx, arch_pt.table_for(child, true));
            table = child;
        } else if arch_pt.is_leaf(cur, level) {
            return Err(MapError::AlreadyMapped);
        } else {
            let user_bit = arch_pt.user_table_bit();
            if user_bit != 0 && (cur & user_bit) == 0 {
                tables.write(table, idx, cur | user_bit);
            }
            table = arch_pt.addr(cur);
        }
    }
    let idx = ((va >> 12) & 0x1FF) as usize;
    tables.write(table, idx, entry);
    Ok(())
}

/// Walk the 4-level page table rooted at `root` without allocating and return
/// a reference to the leaf PTE's atomic slot, if all intermediate tables exist.
fn leaf_atomic(root: Pa, va: u64) -> Option<&'static AtomicU64> {
    let arch_pt = arch::pt_arch();
    let tables = UserTables;
    let mut table = root;
    for level in (1..=3).rev() {
        let idx = ((va >> (12 + 9 * level)) & 0x1FF) as usize;
        let entry = tables.read(table, idx);
        if !arch_pt.present(entry) || arch_pt.is_leaf(entry, level) {
            return None;
        }
        table = arch_pt.addr(entry);
    }
    let idx = ((va >> 12) & 0x1FF) as usize;
    // SAFETY: `table` is a live page-table frame in the direct map while `AddressSpace::lock`
    // is held, and `idx < 512`.
    Some(unsafe { AtomicU64::from_ptr(phys_to_virt(table).cast::<u64>().wrapping_add(idx)) })
}

impl AddressSpace {
    /// Allocate a fresh user address space with an empty low half, the shared
    /// kernel half, and a read-only user mapping of `KUSER_SHARED_DATA` at
    /// `0x7FFE_0000`.
    pub(crate) fn new() -> Option<Self> {
        let frame = super::OwnedFrame::alloc()?;
        let root_cap = arch::PageTableRoot::from_owned_frame(&frame);
        let root = frame.into_pa();
        // SAFETY: `root_cap` is a freshly allocated, zeroed page-table frame.
        unsafe { arch::copy_kernel_half(root_cap) };
        let space = Self {
            root: Some(root_cap),
            lock: PushLock::ranked(
                PassiveRank::AddressSpace,
                AddressSpaceInner {
                    root,
                    vads: VadTree::new(),
                    mapped_sections: BTreeMap::new(),
                    committed_pages: 0,
                    peak_commit: 0,
                    secured: Vec::new(),
                    next_secure_id: 0,
                    locked_pages: BTreeMap::new(),
                    write_watch: BTreeMap::new(),
                    torn_down: false,
                    terminating: false,
                },
            ),
            swap_lock: PushLock::ranked(PassiveRank::AddressSpaceSwap, ()),
        };
        let kusd_frame = crate::kcore::time::shared_data_frame();
        if !kusd_frame.is_zero() {
            // SAFETY: `kusd_frame` is the permanent, page-aligned physical frame
            // backing `KUSER_SHARED_DATA` for the lifetime of the kernel, and
            // `space` is freshly created with no existing mapping at
            // `USER_SHARED_DATA`.
            if unsafe { space.map_page(nk_ntabi::ke::USER_SHARED_DATA, kusd_frame, Prot::USER_RO) }
                .is_err()
            {
                // Drop frees intermediate tables and `root` cleanly.
                return None;
            }
        }
        Some(space)
    }

    /// Build the [`AddressSpace`] for `PsInitialSystemProcess` (`pid=4`),
    /// wrapping `arch::kernel_address_space()` so kernel drivers such as
    /// `dxgmms2.sys` can map and unmap section views into the System process's
    /// lower-half virtual address space (`MmMapViewOfSection` /
    /// `MmUnmapViewOfSection`).
    ///
    /// Every UEFI runtime firmware region mapped in the low half is
    /// pre-reserved and secured in the VAD tree so dynamic allocations never
    /// collide with firmware identity mappings.
    pub(crate) fn for_system() -> Self {
        use crate::lib::memory::protect::PAGE_NOACCESS;
        use crate::lib::memory::vad::{ALLOC_GRANULARITY, MIN_USER_VA, USER_PROBE_VA, Vad};

        let mut ranges: Vec<(u64, u64)> = Vec::new();
        for (region, _) in super::firmware_regions() {
            let raw_start = region.phys;
            let raw_end = region
                .phys
                .saturating_add(region.pages.saturating_mul(PAGE_SIZE as u64));
            let start = (raw_start & !(ALLOC_GRANULARITY - 1)).max(MIN_USER_VA);
            let end = raw_end
                .saturating_add(ALLOC_GRANULARITY - 1)
                .saturating_sub(raw_end.saturating_add(ALLOC_GRANULARITY - 1) % ALLOC_GRANULARITY)
                .min(USER_PROBE_VA);
            if start < end {
                ranges.push((start, end));
            }
        }
        ranges.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::new();
        for (start, end) in ranges {
            if let Some(last) = merged.last_mut()
                && start <= last.1
            {
                last.1 = last.1.max(end);
            } else {
                merged.push((start, end));
            }
        }
        let kernel_root = arch::kernel_address_space();
        let mut inner = AddressSpaceInner {
            root: kernel_root.map_or(Pa::ZERO, arch::PageTableRoot::pa),
            vads: VadTree::new(),
            mapped_sections: BTreeMap::new(),
            committed_pages: 0,
            peak_commit: 0,
            secured: Vec::new(),
            next_secure_id: 0,
            locked_pages: BTreeMap::new(),
            write_watch: BTreeMap::new(),
            torn_down: false,
            terminating: false,
        };
        for (start, end) in merged {
            inner
                .vads
                .insert(Vad {
                    start,
                    end,
                    protect: PAGE_NOACCESS,
                    kind: VadKind::Private,
                    committed_pages: 0,
                    write_watch: false,
                    default_committed: false,
                    generation: 0,
                })
                .ok();
            let _ = inner.add_secure(start, end, PAGE_NOACCESS);
        }
        Self {
            root: kernel_root,
            lock: PushLock::ranked(PassiveRank::AddressSpace, inner),
            swap_lock: PushLock::ranked(PassiveRank::AddressSpaceSwap, ()),
        }
    }

    /// Typed root page-table capability of this live address space.
    pub(crate) fn root_cap(&self) -> arch::PageTableRoot {
        self.root.expect("AddressSpace::root_cap after destroy")
    }

    /// Physical address of this address space's root page table (`Pa::ZERO` once destroyed).
    pub(crate) fn root(&self) -> Pa {
        self.root.map_or(Pa::ZERO, arch::PageTableRoot::pa)
    }

    /// Acquire the address-space lock exclusively for VAD + PTE updates.
    pub(crate) fn lock(&self) -> WriteGuard<'_, AddressSpaceInner> {
        self.lock.lock()
    }

    /// Acquire the address-space lock shared for read-only queries.
    pub(crate) fn read(&self) -> ReadGuard<'_, AddressSpaceInner> {
        self.lock.read()
    }

    /// Serialize multi-phase swap-out operations on this address space.
    pub(crate) fn lock_swap(&self) -> WriteGuard<'_, ()> {
        self.swap_lock.lock()
    }

    /// Map one 4 KiB page at low-half virtual address `va` to physical frame
    /// `pa` with protection `prot`.
    ///
    /// # Safety
    /// `pa` must be a valid, page-aligned physical frame whose lifetime and
    /// ownership outlive this mapping (or is reclaimed only after unmapping and
    /// TLB shootdown), and `va` must not alias an existing live mapping or
    /// violate Rust aliasing guarantees in this address space.
    pub(crate) unsafe fn map_page(&self, va: u64, pa: Pa, prot: Prot) -> Result<(), MapError> {
        assert!(
            va >> 63 == 0,
            "AddressSpace::map_page on kernel address {va:#x}"
        );
        let _guard = self.lock.lock();
        let arch_pt = arch::pt_arch();
        pt::map(&mut UserTables, &arch_pt, self.root(), va, pa, 0, prot)?;
        arch::mapping_sync();
        Ok(())
    }

    /// Unmap the 4 KiB page at low-half virtual address `va`, returning its
    /// physical frame if mapped, and flush the TLB across processors.
    #[cfg(feature = "selftest")]
    pub(crate) fn unmap_page(&self, va: u64) -> Option<Pa> {
        assert!(
            va >> 63 == 0,
            "AddressSpace::unmap_page on kernel address {va:#x}"
        );
        let _guard = self.lock.lock();
        let arch_pt = arch::pt_arch();
        let pa = pt::unmap(&mut UserTables, &arch_pt, self.root(), va)?;
        arch::flush_tlb_page_in(self.root(), va);
        Some(pa)
    }

    /// Translate `va` in this address space.
    #[cfg(feature = "selftest")]
    pub(crate) fn translate(&self, va: u64) -> Option<Pa> {
        let _guard = self.lock.read();
        let arch_pt = arch::pt_arch();
        pt::translate(&UserTables, &arch_pt, self.root(), va)
    }

    /// Mark the address space terminating without freeing live user mappings
    /// yet. Used when a sibling thread did not finish exiting before the exit
    /// wait timeout, deferring frame/page-table teardown to [`Self::destroy`]
    /// once every thread has exited and dropped its process reference.
    pub(crate) fn mark_terminating(&self) {
        self.lock.lock().terminating = true;
    }

    /// Tear down all user-mode VADs, private frames, pagefile slots, mapped
    /// views, and emptied intermediate user page tables at process exit
    /// (`MmCleanProcessAddressSpace`, `M-04`), leaving only `root` and the
    /// `KUSER_SHARED_DATA` mapping alive until `Drop`. Safe to call even from
    /// the exiting process's own last thread; idempotent.
    pub(crate) fn clean_user_mappings(&self) {
        self.clean_user_mappings_inner(true);
    }

    fn clean_user_mappings_inner(&self, flush_tlb: bool) {
        let root = self.root();
        if root.is_zero() {
            return;
        }
        let arch_pt = arch::pt_arch();
        let detached_views = {
            let mut inner = self.lock.lock();
            if inner.torn_down {
                return;
            }
            inner.terminating = true;
            inner.torn_down = true;
            let committed = inner.committed_pages;
            inner.uncharge_commit(committed);
            inner.locked_pages.clear();
            inner.write_watch.clear();
            inner.secured.clear();
            let vads = inner.vads.drain_all();
            let mut sections = core::mem::take(&mut inner.mapped_sections);
            let mut detached_views = Vec::new();
            let had_vads = !vads.is_empty();

            for vad in vads {
                match vad.kind {
                    VadKind::Private => {
                        let mut batch = [Pa::ZERO; 64];
                        let mut batch_len = 0usize;
                        let mut tlb =
                            super::TlbBatch::for_space_conditional(inner.root(), flush_tlb);

                        let flush_and_free =
                            |batch: &[Pa], len: &mut usize, tlb: &mut super::TlbBatch| {
                                tlb.flush();
                                for &pa in &batch[..*len] {
                                    // SAFETY: physical frames are unmapped and no longer referenced.
                                    unsafe { super::free_private_user_frame(pa) };
                                }
                                *len = 0;
                            };

                        inner.clear_range(vad.start, vad.end, |va, old| {
                            let pa_opt = if arch_pt.present(old) {
                                tlb.note_page(va);
                                Some(arch_pt.addr(old))
                            } else {
                                match UserSwPte::decode(old) {
                                    UserSwPte::Transition { pfn, .. } => Some(pfn.pa()),
                                    UserSwPte::Pagefile {
                                        pf_index,
                                        page_offset,
                                        ..
                                    } => {
                                        super::pagefile::free_slot(pf_index, page_offset);
                                        None
                                    }
                                    _ => None,
                                }
                            };
                            if let Some(pa) = pa_opt {
                                batch[batch_len] = pa;
                                batch_len += 1;
                                if batch_len == batch.len() {
                                    flush_and_free(&batch, &mut batch_len, &mut tlb);
                                }
                            }
                        });
                        flush_and_free(&batch, &mut batch_len, &mut tlb);
                    }
                    VadKind::Mapped { .. } => {
                        if let Some(sec) = sections.remove(&vad.start) {
                            super::view::unmap_vad_ptes(&mut inner, vad, &sec, flush_tlb);
                            detached_views.push(DetachedView {
                                vad,
                                section: Some(sec),
                            });
                        }
                    }
                }
            }
            if had_vads {
                inner.prune_empty_tables(0, crate::lib::memory::vad::USER_PROBE_VA, flush_tlb);
            }
            detached_views
        };
        for view in detached_views {
            view.finish();
        }
    }

    /// Free all remaining private committed frames tracked by VADs, all user
    /// intermediate page-table frames, and the root table. No processor may be
    /// executing in this address space.
    pub(crate) fn destroy(&mut self) {
        let Some(root_cap) = self.root else {
            return;
        };
        assert_ne!(
            Some(root_cap),
            arch::kernel_address_space(),
            "cannot destroy the System address space"
        );
        assert_ne!(
            root_cap,
            arch::current_address_space(),
            "cannot destroy the currently active address space"
        );
        self.clean_user_mappings_inner(false);
        arch::release_address_space(root_cap);
        let arch_pt = arch::pt_arch();
        self.root = None;
        free_subtables(&arch_pt, root_cap.pa(), 3, USER_ROOT_SLOTS);
        // SAFETY: physical frames are unmapped and no longer referenced.
        unsafe { free_frames(root_cap.pa(), 1) };
    }
}

impl Drop for AddressSpace {
    fn drop(&mut self) {
        self.destroy();
    }
}

/// Recursively walk non-zero leaf PTEs in `[lo, hi)` under `table` at `level`,
/// skipping non-present intermediate tables in O(1).
fn walk_ptes_level(
    arch_pt: &impl Arch,
    table: Pa,
    level: u8,
    table_base: u64,
    lo: u64,
    hi: u64,
    f: &mut impl FnMut(u64, &AtomicU64) -> bool,
) -> bool {
    let shift = 12 + 9 * u32::from(level);
    let span = 1u64 << shift;
    let first_idx = crate::rt::usize_from_u64((lo - table_base) >> shift);
    let last_idx = crate::rt::usize_from_u64((hi - 1 - table_base) >> shift);
    if level == 0 {
        let base_ptr = phys_to_virt(table).cast::<u64>();
        for idx in first_idx..=last_idx {
            // SAFETY: `table` is a live page-table frame in the direct map while
            // `AddressSpace::lock` is held, and `idx < 512`.
            let slot = unsafe { AtomicU64::from_ptr(base_ptr.wrapping_add(idx)) };
            if slot.load(Ordering::Relaxed) != 0 {
                let va = table_base + (idx as u64) * span;
                if !f(va, slot) {
                    return false;
                }
            }
        }
        return true;
    }
    let tables = UserTables;
    for idx in first_idx..=last_idx {
        let entry = tables.read(table, idx);
        if !arch_pt.present(entry) || arch_pt.is_leaf(entry, level) {
            continue;
        }
        let slot_base = table_base + (idx as u64) * span;
        let sub_lo = lo.max(slot_base);
        let sub_hi = hi.min(slot_base + span);
        if !walk_ptes_level(
            arch_pt,
            arch_pt.addr(entry),
            level - 1,
            slot_base,
            sub_lo,
            sub_hi,
            f,
        ) {
            return false;
        }
    }
    true
}

struct PruneBatch {
    frames: [Pa; 64],
    len: usize,
    root: Pa,
    flush_tlb: bool,
}

impl PruneBatch {
    fn push(&mut self, pa: Pa) {
        self.frames[self.len] = pa;
        self.len += 1;
        if self.len == self.frames.len() {
            self.flush();
        }
    }

    fn flush(&mut self) {
        if self.len == 0 {
            return;
        }
        if self.flush_tlb {
            // Exceeds `USER_FULL_TLB_FLUSH_THRESHOLD` (32) with low-half VA so
            // active CPUs in `self.root` flush cached paging-structure entries
            // before frames are reused without disturbing unrelated spaces.
            arch::flush_tlb_range_in(self.root, 0, 64);
        }
        for &pa in &self.frames[..self.len] {
            // SAFETY: physical frames are unmapped and no longer referenced.
            unsafe { free_frames(pa, 1) };
        }
        self.len = 0;
    }
}

fn table_all_zero(table: Pa) -> bool {
    let tables = UserTables;
    for idx in 0..512 {
        if tables.read(table, idx) != 0 {
            return false;
        }
    }
    true
}

/// Recursively detach empty child page tables overlapping `[lo, hi)` under
/// `table` at `level`. Returns `true` if `table` itself (for `level < 3`) is
/// now completely empty and can be detached by its parent.
fn prune_level(
    arch_pt: &impl Arch,
    table: Pa,
    level: u8,
    table_base: u64,
    lo: u64,
    hi: u64,
    batch: &mut PruneBatch,
) -> bool {
    if level == 0 {
        return table_all_zero(table);
    }
    let shift = 12 + 9 * u32::from(level);
    let span = 1u64 << shift;
    let first_idx = crate::rt::usize_from_u64((lo - table_base) >> shift);
    let last_idx = crate::rt::usize_from_u64((hi - 1 - table_base) >> shift);
    let mut tables = UserTables;
    let mut detached_any = false;
    for idx in first_idx..=last_idx {
        let entry = tables.read(table, idx);
        if !arch_pt.present(entry) || arch_pt.is_leaf(entry, level) {
            continue;
        }
        let child = arch_pt.addr(entry);
        let slot_base = table_base + (idx as u64) * span;
        let sub_lo = lo.max(slot_base);
        let sub_hi = hi.min(slot_base + span);
        if prune_level(arch_pt, child, level - 1, slot_base, sub_lo, sub_hi, batch) {
            tables.write(table, idx, 0);
            batch.push(child);
            detached_any = true;
        }
    }
    level < 3 && detached_any && table_all_zero(table)
}

/// Recursively free all non-leaf child page tables under `table` (at `level`,
/// inspecting slots `0..slots`). Leaf data frames are NOT freed here.
fn free_subtables(arch_pt: &impl Arch, table: Pa, level: u8, slots: usize) {
    if level == 0 {
        return;
    }
    let tables = UserTables;
    for slot in 0..slots {
        let entry = tables.read(table, slot);
        if !arch_pt.present(entry) || arch_pt.is_leaf(entry, level) {
            continue;
        }
        let child = arch_pt.addr(entry);
        free_subtables(arch_pt, child, level - 1, 512);
        // SAFETY: physical frames are unmapped and no longer referenced.
        unsafe { free_frames(child, 1) };
    }
}
