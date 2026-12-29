//! System-cache views: the 256 KiB windows onto files that the cache
//! manager maps (`MmReserveViewInSystemCache`, `MmMapViewInSystemCache`,
//! `MmUnmapViewInSystemCache`), and the calls it makes on their pages.
//!
//! The views live in a region of kernel address space of their own.
//! Its page tables are made when slots are reserved and never freed,
//! and its entries are written here directly, under the PFN lock, never
//! through `mm::map` (whose lock ranks below this one). Mapping a view
//! writes prototype pointers and does no I/O; a page becomes valid when
//! it is touched (`fault`) or when the cache manager asks for it
//! ([`make_resident`]). Unmapping moves each valid entry's dirty bit to
//! the page's PFN entry, so no write is lost, and the page goes to a
//! list when nothing else holds it.
//!
//! Each slot maps at most one subsection, and each subsection is mapped
//! by at most one slot, as the cache manager keeps one view per 256 KiB
//! of a file; [`OWNER`] is the way back from a slot to its subsection.

pub(super) use super::fault::{self, Got, Mode};
pub(super) use super::pfn::{self, Guard, PfnLock};
pub(super) use super::section::{self, SectionRef, Subsection};
pub(super) use super::{PAGE_SIZE, Pa, Pfn, map};
pub(super) use crate::arch;
use alloc::vec::Vec;
pub(super) use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use nk_kcore::PeekPtr;
use nk_memory::pt::{Arch, Prot};
use nk_memory::pte::{self, Proto};
use nk_memory::section::{SUBSECTION_BYTES, SUBSECTION_PAGES};
pub(super) use nk_ntabi::status::*;

/// A view's size.
pub(crate) const VIEW_BYTES: usize = crate::rt::usize_from_u64(SUBSECTION_BYTES);
/// The region, and how many slots it holds: 4 GiB of views.
const BASE: u64 = 0xFFFF_F980_0000_0000;
const MAX_SLOTS: usize = 16384;
/// Slots per table of 4 KiB entries (2 MiB).
const SLOTS_PER_TABLE: usize = 8;

/// One uniquely owned slot of reserved system-cache address space, 256 KiB
/// aligned and sized. Non-`Copy` with a private address so slots cannot be
/// forged or concurrently mapped/unmapped by two owners.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct CacheSlot {
    va: usize,
}

impl CacheSlot {
    /// Base virtual address of this reserved system-cache slot.
    #[inline]
    pub(crate) const fn va(&self) -> usize {
        self.va
    }
}

/// `MmCheckCachedPageStates`' modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub(crate) enum Resident {
    /// Make every page valid, reading what is in the file only.
    FaultIn = 0,
    /// The caller overwrites the range: a page wholly inside it that is
    /// in the file only gets a zeroed frame, with no read.
    WillOverwrite = 1,
    /// Make valid what is in memory; stop at the first page that needs
    /// a read.
    NoIo = 2,
}

// ATOMIC(protocol(Lock-Free Publication and Claims)): monotonic cache-slot allocator cursor
static NEXT_SLOT: AtomicUsize = AtomicUsize::new(0);
// ATOMIC(stat): live count of valid PTEs currently mapped in system cache views
static RESIDENT_PAGES: AtomicUsize = AtomicUsize::new(0);
// ATOMIC(stat): high-water mark of resident system cache view pages
static PEAK_RESIDENT_PAGES: AtomicUsize = AtomicUsize::new(0);
// ATOMIC(stat): high-water mark of resident + transition file-cache pages
static PEAK_TOTAL_PAGES: AtomicU64 = AtomicU64::new(0);
// ATOMIC(stat): cumulative system cache view page-fault count
static CACHE_FAULTS: AtomicUsize = AtomicUsize::new(0);
/// The physical address of each table of entries made for the region.
// ATOMIC(protocol(Lock-Free Publication and Claims)): cache page-table physical addresses published via CAS
static TABLES: [AtomicU64; MAX_SLOTS / SLOTS_PER_TABLE] =
    [const { AtomicU64::new(0) }; MAX_SLOTS / SLOTS_PER_TABLE];
/// The subsection each slot maps, or null.
static OWNER: [PeekPtr<Subsection, PfnLock>; MAX_SLOTS] =
    [const { PeekPtr::new(core::ptr::null_mut()) }; MAX_SLOTS];

/// Whether `va` is in a reserved slot.
pub(crate) fn is_cache_va(va: u64) -> bool {
    va >= BASE && va < BASE + (NEXT_SLOT.load(Ordering::Acquire) * VIEW_BYTES) as u64
}

fn slot_index(va: u64) -> usize {
    crate::rt::usize_from_u64((va - BASE) / VIEW_BYTES as u64)
}

/// The page-table entry of `va`, an address in a reserved slot.
fn entry(va: u64) -> &'static AtomicU64 {
    let table = Pa::new(TABLES[slot_index(va) / SLOTS_PER_TABLE].load(Ordering::Acquire));
    let index = (va >> 12 & 511) as usize;
    // SAFETY: `table` is a live page-table frame in the direct map, `index < 512`,
    // and entries are accessed atomically for the lifetime of the kernel.
    unsafe { AtomicU64::from_ptr(super::phys_to_virt(table).cast::<u64>().wrapping_add(index)) }
}

/// The page-table entry of `va`, an address in a reserved slot, for
/// the memory manager's other parts.
pub(super) fn entry_of(va: u64) -> &'static AtomicU64 {
    entry(va)
}

/// Snapshot of system file-cache sizes, high-water marks, and fault count for
/// `NtQuerySystemInformation(SystemFileCacheInformation)`.
pub(crate) struct CacheStats {
    pub(crate) current_pages: usize,
    pub(crate) peak_pages: usize,
    pub(crate) page_faults: usize,
    pub(crate) current_including_transition: u64,
    pub(crate) peak_including_transition: u64,
}

/// Record a system-cache view PTE becoming valid (from a cache fault or zero-fill).
pub(super) fn note_page_mapped(g: &mut Guard, was_present: bool) {
    CACHE_FAULTS.fetch_add(1, Ordering::Relaxed);
    let cur = if was_present {
        RESIDENT_PAGES.load(Ordering::Relaxed)
    } else {
        let next = RESIDENT_PAGES.fetch_add(1, Ordering::Relaxed) + 1;
        PEAK_RESIDENT_PAGES.fetch_max(next, Ordering::Relaxed);
        next
    };
    let [_, standby, modified, no_write] = pfn::counts_locked(g);
    let total = cur as u64 + standby + modified + no_write;
    PEAK_TOTAL_PAGES.fetch_max(total, Ordering::Relaxed);
}

/// Record `count` valid system-cache view PTEs being cleared (unmap or purge).
pub(super) fn note_pages_unmapped(count: usize) {
    if count != 0 {
        RESIDENT_PAGES.fetch_sub(count, Ordering::Relaxed);
    }
}

/// Return current and peak file-cache statistics.
pub(crate) fn stats() -> CacheStats {
    let current_pages = RESIDENT_PAGES.load(Ordering::Relaxed);
    let peak_pages = PEAK_RESIDENT_PAGES
        .fetch_max(current_pages, Ordering::Relaxed)
        .max(current_pages);
    let [_, standby, modified, no_write] = pfn::counts();
    let current_including_transition = current_pages as u64 + standby + modified + no_write;
    let peak_including_transition = PEAK_TOTAL_PAGES
        .fetch_max(current_including_transition, Ordering::Relaxed)
        .max(current_including_transition);
    CacheStats {
        current_pages,
        peak_pages,
        page_faults: CACHE_FAULTS.load(Ordering::Relaxed),
        current_including_transition,
        peak_including_transition,
    }
}

/// How many pages the cache's views hold valid.
#[allow(dead_code)] // Kept for diagnostic parity alongside `stats()`.
pub(crate) fn resident_pages() -> usize {
    RESIDENT_PAGES.load(Ordering::Relaxed)
}

/// The subsection a slot maps, and the index of `va`'s page in it.
fn owner(va: u64) -> (*mut Subsection, usize) {
    (
        OWNER[slot_index(va)].peek_acquire(),
        (crate::rt::usize_from_u64(va) % VIEW_BYTES) / PAGE_SIZE,
    )
}

/// The valid entry that maps frame `pfn` read-write.
pub(super) fn valid_entry(pfn: Pfn) -> u64 {
    arch::pt_arch().leaf(pfn.pa(), 0, Prot::RW)
}

/// `MmReserveViewInSystemCache`, `count` times, once, as the cache
/// manager reserves its views when it starts: the slots, each with its
/// page table made.
pub(crate) fn reserve_cache_slots(count: usize) -> Result<Vec<CacheSlot>, NTSTATUS> {
    let mut slots = Vec::new();
    slots
        .try_reserve_exact(count)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    let first = NEXT_SLOT.load(Ordering::Acquire);
    if first + count > MAX_SLOTS {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    for slot in first..first + count {
        let table = &TABLES[slot / SLOTS_PER_TABLE];
        if table.load(Ordering::Acquire) == 0 {
            let va = BASE + (slot * VIEW_BYTES) as u64;
            let pa = map::leaf_table(va).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
            table.store(pa.raw(), Ordering::Release);
        }
        slots.push(CacheSlot {
            va: crate::rt::usize_from_u64(BASE) + slot * VIEW_BYTES,
        });
    }
    NEXT_SLOT.store(first + count, Ordering::Release);
    Ok(slots)
}

/// `MmMapViewInSystemCache`: map the `size` bytes (at most 256 KiB) of
/// the section at `offset` (a multiple of 256 KiB, inside the section)
/// in `slot`. The entries point at the prototype PTEs; nothing is read.
pub(crate) fn map_cache_view(
    s: &SectionRef,
    slot: &mut CacheSlot,
    offset: u64,
    size: u32,
) -> Result<(), NTSTATUS> {
    let va = slot.va as u64;
    if !is_cache_va(va) || va % VIEW_BYTES as u64 != 0 {
        crate::debug::bugcheck(format_args!("mm: {va:#x} is no system-cache slot"));
    }
    if offset % SUBSECTION_BYTES != 0 || size as usize > VIEW_BYTES || offset >= s.size() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let pages = crate::rt::usize_from_u64(
        u64::from(size)
            .min(s.size() - offset)
            .div_ceil(PAGE_SIZE as u64),
    );
    let index = crate::rt::usize_from_u64(offset / SUBSECTION_BYTES);
    let mut spare = section::SpareSubsection::empty();
    let ss_ptr = loop {
        let mut g = pfn::lock();
        let ca = s.ca().as_ref();
        if let Some(ss) = section::subsection_or(&mut g, ca, index, &mut spare) {
            map_entries(&mut g, ss, va, pages);
            ca.mapped_views.update(&mut g, |v| v + 1);
            ca.cache_views.update(&mut g, |v| v + 1);
            break core::ptr::from_ref(ss);
        }
        drop(g);
        if spare.is_some() {
            return Err(STATUS_INVALID_PARAMETER);
        }
        spare = section::SpareSubsection::alloc();
        if !spare.is_some() {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
    };
    drop(spare);
    section::trace(format_args!(
        "map view {va:#x} of {:p} at {offset:#x}, {pages} pages, subsection {ss_ptr:p}",
        s.ca().as_ptr()
    ));
    Ok(())
}

/// Point the `pages` entries at `va` at the prototype PTEs of `ss`.
fn map_entries(g: &mut Guard, ss: &Subsection, va: u64, pages: usize) {
    let ss_ptr = core::ptr::from_ref(ss).cast_mut();
    if !OWNER[slot_index(va)].replace_release(g, ss_ptr).is_null() || ss.view_va.read(g) != 0 {
        crate::debug::bugcheck(format_args!(
            "mm: a system-cache slot or subsection is mapped twice"
        ));
    }
    ss.views.update(g, |v| v + 1);
    ss.view_va.set(g, va);
    for (i, proto) in ss.protos.iter().enumerate().take(pages) {
        let e = entry(va + (i * PAGE_SIZE) as u64);
        if e.swap(
            pte::prototype_pointer(core::ptr::from_ref(proto).addr() as u64),
            Ordering::AcqRel,
        ) != 0
        {
            crate::debug::bugcheck(format_args!("mm: a system-cache slot held a mapping"));
        }
    }
}

/// `MmUnmapViewInSystemCache`: unmap `slot`, which maps part of `s`.
/// Each valid entry's dirty bit goes to its page's PFN entry; a page
/// nothing else holds goes onto standby (at the head with
/// `front_of_list`, to be reused first) or modified.
pub(crate) fn unmap_cache_view(s: &SectionRef, slot: &mut CacheSlot, front_of_list: bool) {
    let va = slot.va as u64;
    let a = arch::pt_arch();
    let mut old = [0u64; SUBSECTION_PAGES];
    let mut dirty = 0usize;
    let (ss_ptr, ca_ptr) = {
        let mut g = pfn::lock();
        let ss = OWNER[slot_index(va)].replace_release(&mut g, core::ptr::null_mut());
        // SAFETY: a mapped view keeps its subsection; null is a slot never
        // mapped, a caller's bug.
        let Some(ss_ref) = (unsafe { ss.as_ref() }) else {
            crate::debug::bugcheck(format_args!(
                "mm: unmapping system-cache slot {va:#x}, which maps nothing"
            ));
        };
        let ca = ss_ref.ca;
        if !core::ptr::eq(ca, s.ca().as_ptr()) {
            crate::debug::bugcheck(format_args!("mm: slot {va:#x} maps another section"));
        }
        // Detach `view_va` and transfer hardware dirty bits + pin every present
        // frame BEFORE dropping `pfn::lock()` for cross-CPU TLB shootdown:
        // concurrent `flush::gather` sees every dirty bit without
        // touching the vacated slot, and concurrent `purge_section` sees
        // `ref_count > 1` so it cannot free/unshare frames mid-shootdown.
        ss_ref.view_va.set(&mut g, 0);
        let db = &mut pfn::frames(&mut g).db;
        let mut unmapped = 0usize;
        for (i, slot_entry) in old.iter_mut().enumerate() {
            let e = entry(va + (i * PAGE_SIZE) as u64).swap(0, Ordering::AcqRel);
            *slot_entry = e;
            if a.present(e) {
                unmapped += 1;
                let frame = a.addr(e).pfn();
                if a.dirty(e) {
                    db.mark_modified(frame);
                    dirty += 1;
                }
                if let Err(err) = db.reference(frame) {
                    crate::debug::bugcheck(format_args!(
                        "mm: pinning cache frame {frame:#x} during unmap: {}",
                        err.0
                    ));
                }
            }
        }
        note_pages_unmapped(unmapped);
        (ss, ca)
    };
    // Perform cross-CPU TLB shootdown outside `pfn::lock()` (`M-13`).
    // `ss.views`, `ca.mapped_views`, and each present frame's Phase-1
    // `db.reference()` pin remain elevated until Phase 2 below.
    arch::flush_tlb_range(va, SUBSECTION_PAGES);
    {
        let mut g = pfn::lock();
        // SAFETY: `ss_ptr` and `ca_ptr` remain pinned by `ss.views`/`ca.mapped_views`.
        let ss = unsafe { &*ss_ptr };
        // SAFETY: as above.
        let ca = unsafe { &*ca_ptr };
        let no_write = ca.no_write(&g);
        for (i, &e) in old.iter().enumerate() {
            if !a.present(e) {
                continue;
            }
            let frame = a.addr(e).pfn();
            let unshared = pfn::frames(&mut g)
                .db
                .unshare(frame, no_write, front_of_list);
            match unshared {
                Ok(nk_memory::pfn::Unshared::Transition | nk_memory::pfn::Unshared::Listed(_)) => {
                    ss.protos[i].set(&mut g, Proto::Transition(frame).encode());
                }
                Ok(nk_memory::pfn::Unshared::StillMapped) => {}
                Err(e) => crate::debug::bugcheck(format_args!("mm: unmapping a view: {}", e.0)),
            }
            // Drop the Phase-1 shootdown pin, moving unmapped frames to their
            // standby/modified list once all references reach zero.
            if let Err(err) = pfn::frames(&mut g)
                .db
                .dereference(frame, no_write, front_of_list)
            {
                crate::debug::bugcheck(format_args!(
                    "mm: unpinning cache frame {frame:#x} after unmap: {}",
                    err.0
                ));
            }
        }
        ss.views.update(&mut g, |v| v - 1);
        ca.mapped_views.update(&mut g, |v| v - 1);
        ca.cache_views.update(&mut g, |v| v - 1);
        section::unused_subsection(&mut g, ss);
        section::check(&mut g, ca);
    }
    section::reap();
    section::trace(format_args!(
        "unmap view {va:#x} of {ca_ptr:p}, {dirty} pages dirty"
    ));
}

/// `MmCheckCachedPageStates`: make the `len` bytes at `va`, in a mapped
/// view, valid. `Ok(false)` only with [`Resident::NoIo`]: a page needs a
/// read, and nothing was waited for. `Err` is the status of a read that
/// failed, for the cache manager to raise.
pub(crate) fn make_resident(va: usize, len: usize, mode: Resident) -> Result<bool, NTSTATUS> {
    let raw_end = va.checked_add(len).ok_or(STATUS_INVALID_PARAMETER)?;
    let end = raw_end
        .checked_next_multiple_of(PAGE_SIZE)
        .ok_or(STATUS_INVALID_PARAMETER)?;
    let start = va & !(PAGE_SIZE - 1);
    for page in (start..end).step_by(PAGE_SIZE) {
        let whole = page >= va && page + PAGE_SIZE <= va + len;
        let mode = match mode {
            Resident::FaultIn => Mode::FaultIn,
            Resident::WillOverwrite if whole => Mode::NoRead,
            Resident::WillOverwrite => Mode::FaultIn,
            Resident::NoIo => Mode::NoIo,
        };
        if resolve(page as u64, mode)? == Got::NeedsIo {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Resolve the page at `va` of a mapped view.
fn resolve(va: u64, mode: Mode) -> Result<Got, NTSTATUS> {
    if !is_cache_va(va) {
        crate::debug::bugcheck(format_args!("mm: {va:#x} is not in the system cache"));
    }
    let index = (crate::rt::usize_from_u64(va - BASE) % VIEW_BYTES) / PAGE_SIZE;
    let hold = {
        let mut g = pfn::lock();
        let ss = OWNER[slot_index(va)].get(&g);
        // SAFETY: `OWNER[slot]` is cleared under `pfn::lock()` before reaping.
        let Some(ss_ref) = (unsafe { ss.as_ref() }) else {
            crate::debug::bugcheck(format_args!("mm: {va:#x} is in no mapped view"));
        };
        section::SubsectionHold::from_locked(ss_ref, &mut g)
    };
    crate::kcore::seh::drop_on_unwind(hold, |hold| {
        fault::resolve(hold, index, Some(entry(va)), mode)
    })
}

/// What the trap handler asks of a fault on `va` by an `access` made
/// in user mode or not: `None` if the memory manager has nothing to
/// resolve there (not a view's page, a user-mode access, an execution,
/// a protection fault on a valid entry: `pte::view_fault`); else the
/// page made valid, or the status of the read that failed.
pub(crate) fn fault(va: u64, access: pte::Access, user_mode: bool) -> Option<Result<(), NTSTATUS>> {
    if !is_cache_va(va) {
        return None;
    }
    let va = va & !(PAGE_SIZE as u64 - 1);
    let e = entry(va).load(Ordering::Acquire);
    let a = arch::pt_arch();
    let seen = if a.present(e) {
        pte::ViewEntry::Valid {
            writable: a.writable(e),
        }
    } else if pte::prototype_target(e).is_some() && !owner(va).0.is_null() {
        pte::ViewEntry::Prototype
    } else {
        pte::ViewEntry::Empty
    };
    match pte::view_fault(seen, access, user_mode) {
        pte::ViewFault::Refuse => None,
        pte::ViewFault::Again => Some(Ok(())),
        pte::ViewFault::Resolve => Some(resolve(va, Mode::FaultIn).map(|_| ())),
    }
}

/// The frame behind `va`, a page of a mapped view, made valid and
/// locked for I/O (`MmProbeAndLockPages`): the frame stays in memory
/// until [`unlock_page`].
pub(crate) fn lock_page(va: u64) -> Result<Pfn, NTSTATUS> {
    loop {
        resolve(va & !(PAGE_SIZE as u64 - 1), Mode::FaultIn)?;
        let mut g = pfn::lock();
        let e = entry(va).load(Ordering::Acquire);
        let a = arch::pt_arch();
        if !a.present(e) {
            continue; // trimmed meanwhile: again
        }
        let frame = a.addr(e).pfn();
        if let Err(e) = pfn::frames(&mut g).db.reference(frame) {
            crate::debug::bugcheck(format_args!("mm: locking a cache page: {}", e.0));
        }
        let (ss, _) = owner(va);
        // SAFETY: a mapped view keeps its subsection alive.
        let ca_ptr = unsafe { (*ss).ca };
        // SAFETY: a live subsection keeps its control area alive.
        let ca = unsafe { &*ca_ptr };
        ca.locked_pages.update(&mut g, |n| n + 1);
        return Ok(frame);
    }
}

/// If `frame` is a managed `PROTOTYPE` section page (e.g. from a system-space
/// or session-space section view locked by `MmProbeAndLockPages`), take a PFN
/// reference and increment its control area's `locked_pages` so [`unlock_page`]
/// balances symmetrically. No-op for non-prototype or MMIO frames.
///
/// # Safety
/// `frame` must name a currently resident frame whose mapping cannot be torn
/// down concurrently without synchronization, and every call on a prototype
/// frame must be paired with [`unlock_page`].
pub(crate) unsafe fn lock_if_prototype(frame: Pfn) {
    let mut g = pfn::lock();
    let e = {
        let db = &mut pfn::frames(&mut g).db;
        if frame.raw() >= db.len().raw() {
            return;
        }
        let e = *db.get(frame);
        if !e.has(nk_memory::pfn::flag::PROTOTYPE) {
            return;
        }
        if let Err(err) = db.reference(frame) {
            crate::debug::bugcheck(format_args!(
                "mm: locking a prototype section page: {}",
                err.0
            ));
        }
        e
    };
    let Some(backing) = e.proto_backing() else {
        return;
    };
    let (ss, _) = section::locate_proto(backing);
    // SAFETY: a resident prototype page keeps its subsection alive.
    let ca_ptr = unsafe { (*ss).ca };
    // SAFETY: a live subsection keeps its control area alive.
    let ca = unsafe { &*ca_ptr };
    ca.locked_pages.update(&mut g, |n| n + 1);
}

/// Undo [`lock_page`] or [`lock_if_prototype`] for frame `frame`. False,
/// changing nothing, if the frame is not a managed section page.
///
/// # Safety
/// If `frame` is a managed `PROTOTYPE` section page, the caller must own one
/// live pin from [`lock_page`] or [`lock_if_prototype`], and must not unlock
/// the same pin twice.
pub(crate) unsafe fn unlock_page(frame: Pfn) -> bool {
    let mut g = pfn::lock();
    let e = {
        let db = &pfn::frames(&mut g).db;
        if frame.raw() >= db.len().raw() {
            return false;
        }
        let e = *db.get(frame);
        if !e.has(nk_memory::pfn::flag::PROTOTYPE) {
            return false;
        }
        e
    };
    let Some(backing) = e.proto_backing() else {
        return false;
    };
    let (ss, _) = section::locate_proto(backing);
    // SAFETY: a page in memory keeps its subsection alive.
    let ca_ptr = unsafe { (*ss).ca };
    // SAFETY: a live subsection keeps its control area alive.
    let ca = unsafe { &*ca_ptr };
    ca.locked_pages.update(&mut g, |n| n - 1);
    let no_write = ca.no_write(&g);
    if let Err(e) = pfn::frames(&mut g).db.dereference(frame, no_write, false) {
        crate::debug::bugcheck(format_args!("mm: unlocking a cache page: {}", e.0));
    }
    true
}

/// `MmCopyToCachedPage`: put the `len` bytes at `src` at
/// `offset_in_page` in the page of a mapped view at `va`, with no read:
/// a page that is in the file only gets a zeroed frame first, so its
/// bytes outside the range are zero; a page in memory keeps them.
/// `Err(STATUS_ACCESS_VIOLATION)` if `src` is a user buffer that is not
/// all there.
///
/// # Safety
/// `src` is readable for `len` bytes, or is in the user range.
pub(crate) unsafe fn copy_to_cached_page(
    va: usize,
    src: *const u8,
    offset_in_page: u32,
    len: u32,
) -> Result<(), NTSTATUS> {
    let page = va & !(PAGE_SIZE - 1);
    if offset_in_page as usize + len as usize > PAGE_SIZE {
        return Err(STATUS_INVALID_PARAMETER);
    }
    resolve(page as u64, Mode::NoRead)?;
    let dst = (page + offset_in_page as usize) as *mut u8;
    let count = len as usize;
    if (src.addr() as u64) < super::user::SYSTEM_RANGE_START {
        let range =
            super::user::UserRange::new(src.addr(), count).ok_or(STATUS_ACCESS_VIOLATION)?;
        // SAFETY: the page was just made valid in a view the caller holds;
        // `range` is a validated user range.
        unsafe { super::user::copy_from_user_raw(dst, range) }.map_err(|_| STATUS_ACCESS_VIOLATION)
    } else {
        src.addr()
            .checked_add(count)
            .ok_or(STATUS_ACCESS_VIOLATION)?;
        // SAFETY: the page was just made valid in a view the caller holds;
        // `src` is a non-wrapping readable kernel range per caller contract.
        unsafe { core::ptr::copy_nonoverlapping(src, dst, count) };
        Ok(())
    }
}

#[cfg(feature = "selftest")]
/// `MmHardFaultBytesRequired`: how many of the `len` bytes at `va`, in a
/// mapped view, are in pages that only the file holds.
pub(crate) fn hard_fault_bytes(va: usize, len: usize) -> usize {
    let (start, end) = (
        va & !(PAGE_SIZE - 1),
        (va + len).next_multiple_of(PAGE_SIZE),
    );
    let g = pfn::lock();
    (start..end)
        .step_by(PAGE_SIZE)
        .filter(|&page| {
            let (ss, index) = owner(page as u64);
            // SAFETY: a mapped view keeps its subsection; the lock guards
            // the prototype PTEs.
            !ss.is_null()
                && matches!(
                    Proto::decode(unsafe { (*ss).protos[index].read(&g) }),
                    Proto::Subsection(_)
                )
        })
        .count()
        * PAGE_SIZE
}

/// `MmSetAddressRangeModified`: the valid pages of the `len` bytes at
/// `va`, in a mapped view, are modified: their PFN entries say so, and
/// the next flush writes them. Returns `true` if at least one valid page
/// was marked modified.
pub(crate) fn set_range_modified(va: usize, len: usize) -> bool {
    if len == 0 {
        return false;
    }
    let Some(raw_end) = va.checked_add(len) else {
        return false;
    };
    let Some(end) = raw_end.checked_next_multiple_of(PAGE_SIZE) else {
        return false;
    };
    let start = va & !(PAGE_SIZE - 1);
    let a = arch::pt_arch();
    let mut marked = false;
    let mut g = pfn::lock();
    for page in (start..end).step_by(PAGE_SIZE) {
        if !is_cache_va(page as u64) {
            continue;
        }
        let e = entry(page as u64).load(Ordering::Acquire);
        if a.present(e) {
            pfn::frames(&mut g).db.mark_modified(a.addr(e).pfn());
            marked = true;
        }
    }
    marked
}

/// Mark every resident/transition PFN in `[offset, offset + len)` of `sop`'s
/// data section as `MODIFIED` directly via its `ControlArea` prototype PTEs
/// (fallback when a dirty BCB's VACB has already been unmapped before flush).
pub(crate) fn set_section_range_modified(sop: section::Sop, offset: u64, len: usize) -> bool {
    if len == 0 {
        return false;
    }
    let Some(end) = offset.checked_add(len as u64) else {
        return false;
    };
    let mut marked = false;
    let mut kick_writer = false;
    {
        let mut g = pfn::lock();
        let Some(ca_ptr) =
            section::control_area(&g, sop).map(|ca| core::ptr::from_ref(ca).cast_mut())
        else {
            return false;
        };
        // SAFETY: `ca_ptr` is live under `pfn::lock()`.
        let ca = unsafe { &*ca_ptr };
        let (size, no_write) = (ca.size.read(&g), ca.no_write(&g));
        let stop = end.min(size);
        if stop <= offset {
            return false;
        }
        let first_page = offset / PAGE_SIZE as u64;
        let last_page = stop.div_ceil(PAGE_SIZE as u64);
        let per = SUBSECTION_PAGES as u64;
        for ss_idx in (first_page / per)..last_page.div_ceil(per) {
            // SAFETY: `ca_ptr` is live under `pfn::lock()`, and non-null subsection
            // pointers remain valid for the duration of the PFN lock hold.
            let ss_ptr = unsafe { (*ca_ptr).subsection(&g, crate::rt::usize_from_u64(ss_idx)) };
            // SAFETY: `ss_ptr` is either null or a live `Subsection` under `pfn::lock()`.
            let Some(ss) = (unsafe { ss_ptr.as_ref() }) else {
                continue;
            };
            let lo = crate::rt::usize_from_u64(first_page.max(ss_idx * per) - ss_idx * per);
            let hi = crate::rt::usize_from_u64(last_page.min((ss_idx + 1) * per) - ss_idx * per);
            for proto in &ss.protos[lo..hi] {
                match Proto::decode(proto.read(&g)) {
                    Proto::Valid(frame) => {
                        pfn::frames(&mut g).db.mark_modified(frame);
                        marked = true;
                    }
                    Proto::Transition(frame) => {
                        // Relist Standby -> Modified/ModifiedNoWrite so `PfnDb::check()`
                        // holds and the mapped page writer sees the dirty frame.
                        if pfn::frames(&mut g).db.mark_modified_relist(frame, no_write) {
                            kick_writer = true;
                        }
                        marked = true;
                    }
                    _ => {}
                }
            }
        }
    }
    if kick_writer {
        super::writer::kick();
    }
    marked
}

/// A read-ahead's result (`MmPrefetchForCacheManager`).
pub(crate) struct Prefetch(NTSTATUS);

/// `MmPrefetchForCacheManager`: read the pages of the `len` bytes of `s`
/// at `offset` that only the file holds into memory, onto standby, for a
/// later view to find. NK reads them before returning; the result is
/// what [`wait_prefetch`] gives.
pub(crate) fn prefetch_for_cc(
    s: &SectionRef,
    offset: u64,
    len: u32,
    _priority: u8,
) -> Result<Prefetch, NTSTATUS> {
    let end = (offset + u64::from(len)).min(s.size());
    let mut at = offset & !(PAGE_SIZE as u64 - 1);
    while at < end {
        let index = (at / SUBSECTION_BYTES) as usize;
        let ss = section::SubsectionHold::acquire(s.ca(), index)?;
        let stop = end.min((index as u64 + 1) * SUBSECTION_BYTES);
        let result = crate::kcore::seh::drop_on_unwind(ss, |ss| {
            let mut result = Ok(());
            while at < stop && result.is_ok() {
                let page = ((at % SUBSECTION_BYTES) / PAGE_SIZE as u64) as usize;
                result = fault::resolve(ss, page, None, Mode::FaultIn).map(|_| ());
                at += PAGE_SIZE as u64;
            }
            result
        });
        if let Err(status) = result {
            return Ok(Prefetch(status));
        }
        at = stop;
    }
    Ok(Prefetch(STATUS_SUCCESS))
}

/// `MmWaitForCacheManagerPrefetch`: the read-ahead's status.
pub(crate) fn wait_prefetch(p: Prefetch) -> NTSTATUS {
    p.0
}

/// `READ_LIST` (`ntifs.h`): a file and the page-aligned offsets of it to
/// read, `FILE_SEGMENT_ELEMENT`s after the header.
#[repr(C)]
pub(super) struct ReadList {
    pub(super) file: *mut nk_ntabi::io::FILE_OBJECT,
    pub(super) entries: u32,
    pub(super) is_image: u32,
}
