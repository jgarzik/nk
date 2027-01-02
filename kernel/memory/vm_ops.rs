//! Safe user-mode virtual memory operations extracted from `kernel/memory/vm.rs`:
//! allocation, free/decommit, protection updates, queries, working-set
//! lock/unlock, write-watch tracking, partition helpers, and icache flush.

#![deny(unsafe_code)]
#![allow(non_snake_case)]

use super::space::{AddressSpace, AddressSpaceInner};
use super::vm::{
    KUSD_PAGE_END, MAX_PROCESS_LOCKED_PAGES, MAX_VADS_PER_PROCESS, PAGE_MASK, TargetProcess,
    UserFault, decommit_private_range, downgrade_shared_write_prot, gran_down, is_page_committed,
    is_page_committed_at, page_down, page_up, resolve_in_space, valid_user_pte_for_vad,
    zero_bits_ceiling,
};
use super::{PAGE_SIZE, Pa, phys_to_virt};
use crate::arch;
use crate::lib::memory::protect::{
    self, MEM_COMMIT, MEM_DECOMMIT, MEM_FREE, MEM_LARGE_PAGES, MEM_RELEASE, MEM_RESERVE, MEM_RESET,
    MEM_TOP_DOWN, MEM_WRITE_WATCH, PAGE_NOACCESS, downgrade_mm_for_cow, mm_to_user_hw, mm_to_win32,
    user_hw_to_mm, win32_to_mm,
};
use crate::lib::memory::pt::Arch;
use crate::lib::memory::pte::{Access, UserSwPte};
use crate::lib::memory::vad::{
    ALLOC_GRANULARITY, KUSD_WINDOW_END, KUSD_WINDOW_START, MIN_USER_VA, USER_PROBE_VA, Vad, VadKind,
};
use crate::object::handle;
use crate::process::process;
use crate::syscall::capture::{Requestor, UserVa};
use nk_ntabi::mm::{MEMORY_BASIC_INFORMATION, MEMORY_REGION_INFORMATION};
use nk_ntabi::status::*;

/// Extract `(state, win32_protect)` of one page inside a known VAD from its raw PTE.
fn pte_state_and_protect(inner: &AddressSpaceInner, vad: Vad, page: u64, raw: u64) -> (u32, u32) {
    let arch_pt = arch::pt_arch();
    if raw == 0 {
        if !vad.default_committed {
            if let VadKind::Mapped { offset, .. } = vad.kind
                && let Some(sec) = inner.section_of(vad.start)
            {
                let sec_page = (offset + (page - vad.start)) / PAGE_SIZE as u64;
                if super::view::section_is_page_committed(sec, sec_page) {
                    return (
                        MEM_COMMIT,
                        super::view::prototype_page_protect(inner, vad, page),
                    );
                }
            }
            return (MEM_RESERVE, 0);
        }
        return match vad.kind {
            VadKind::Private => (MEM_COMMIT, vad.protect),
            VadKind::Mapped { .. } => (
                MEM_COMMIT,
                super::view::prototype_page_protect(inner, vad, page),
            ),
        };
    }
    if arch_pt.present(raw) {
        let mm = user_hw_to_mm(
            arch_pt.logical_writable(raw),
            arch_pt.executable(raw),
            (raw & arch_pt.cow_bit()) != 0,
        );
        return (MEM_COMMIT, mm_to_win32(mm));
    }
    match UserSwPte::decode(raw) {
        UserSwPte::Zero | UserSwPte::Decommitted => (MEM_RESERVE, 0),
        UserSwPte::DemandZero { mm_prot }
        | UserSwPte::Pagefile { mm_prot, .. }
        | UserSwPte::Transition { mm_prot, .. } => (MEM_COMMIT, mm_to_win32(mm_prot)),
        UserSwPte::Prototype { mm_prot, .. } => {
            let w32 = if mm_prot != 0 {
                mm_to_win32(mm_prot)
            } else {
                super::view::prototype_page_protect(inner, vad, page)
            };
            (MEM_COMMIT, w32)
        }
    }
}

/// Update one committed page's PTE to `new_mm_prot`. Returns `Err(nk_ntabi::nt_err!(STATUS_NOT_COMMITTED))`
/// if the page is uncommitted, or `Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))` if page
/// tables cannot be allocated. Also returns `(old_win32_prot, needs_tlb_flush)`.
fn protect_one_page(
    inner: &mut AddressSpaceInner,
    vad: Vad,
    va: u64,
    new_mm_prot: u8,
) -> Result<(u32, bool), NtError> {
    let arch_pt = arch::pt_arch();
    let old = inner.read_pte(va);
    if old == 0 {
        if !is_page_committed_at(inner, vad, va, 0) {
            return Err(nk_ntabi::nt_err!(STATUS_NOT_COMMITTED));
        }
        return match vad.kind {
            VadKind::Private => {
                let dz = UserSwPte::DemandZero {
                    mm_prot: new_mm_prot,
                }
                .encode();
                inner
                    .write_pte(va, dz)
                    .map_err(|_| nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
                Ok((vad.protect, false))
            }
            VadKind::Mapped { share_write, .. } => {
                let old_w32 = super::view::prototype_page_protect(inner, vad, va);
                let eff_mm = if share_write {
                    new_mm_prot
                } else {
                    downgrade_mm_for_cow(new_mm_prot)
                };
                let proto = UserSwPte::Prototype {
                    proto_va: 0,
                    mm_prot: eff_mm,
                }
                .encode();
                inner
                    .write_pte(va, proto)
                    .map_err(|_| nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
                Ok((old_w32, false))
            }
        };
    }
    if arch_pt.present(old) {
        let old_mm = user_hw_to_mm(
            arch_pt.logical_writable(old),
            arch_pt.executable(old),
            (old & arch_pt.cow_bit()) != 0,
        );
        let pa = arch_pt.addr(old);
        // Never grant direct write access to a shared prototype frame on a CoW
        // or image view (even combined with `PAGE_GUARD`): downgrade RW/RWX to
        // WRITECOPY/EXECUTE_WRITECOPY so the first write breaks CoW cleanly.
        let eff_mm = downgrade_shared_write_prot(inner, vad, va, pa, new_mm_prot);
        let new_entry = if let Some((hw_prot, cow)) = mm_to_user_hw(eff_mm) {
            valid_user_pte_for_vad(pa, hw_prot, cow, vad.write_watch)
        } else {
            // `PAGE_NOACCESS` or `PAGE_GUARD` on a resident frame: preserve the
            // physical frame in a Transition software PTE!
            UserSwPte::Transition {
                pfn: pa.pfn(),
                mm_prot: eff_mm,
            }
            .encode()
        };
        // Replace the live PTE using Break-Before-Make where required (arm64),
        // atomically capturing any hardware Dirty bit set by a concurrent write
        // so it is preserved in the PFN database and write-watch set.
        let (swapped, flushed) = inner
            .replace_pte_bbm(va, new_entry)
            .ok_or(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
        if arch_pt.dirty(swapped) {
            super::pfn::discard_private_swap_slot(pa.pfn());
            if vad.write_watch {
                inner.record_write_watch(vad.start, va);
            }
            if matches!(
                vad.kind,
                VadKind::Mapped {
                    share_write: true,
                    ..
                }
            ) {
                super::pfn::mark_modified_if_prototype(pa.pfn());
            }
        }
        Ok((mm_to_win32(old_mm), !flushed))
    } else {
        match UserSwPte::decode(old) {
            UserSwPte::Zero | UserSwPte::Decommitted => {
                Err(nk_ntabi::nt_err!(STATUS_NOT_COMMITTED))
            }
            UserSwPte::DemandZero { mm_prot } => {
                let new_entry = UserSwPte::DemandZero {
                    mm_prot: new_mm_prot,
                }
                .encode();
                inner
                    .write_pte(va, new_entry)
                    .map_err(|_| nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
                Ok((mm_to_win32(mm_prot), false))
            }
            UserSwPte::Pagefile {
                pf_index,
                page_offset,
                mm_prot,
            } => {
                let new_entry = UserSwPte::Pagefile {
                    pf_index,
                    page_offset,
                    mm_prot: new_mm_prot,
                }
                .encode();
                inner
                    .write_pte(va, new_entry)
                    .map_err(|_| nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
                Ok((mm_to_win32(mm_prot), false))
            }
            UserSwPte::Transition { pfn, mm_prot } => {
                let pa = pfn.pa();
                let eff_mm = downgrade_shared_write_prot(inner, vad, va, pa, new_mm_prot);
                let new_entry = if let Some((hw_prot, cow)) = mm_to_user_hw(eff_mm) {
                    valid_user_pte_for_vad(pa, hw_prot, cow, vad.write_watch)
                } else {
                    UserSwPte::Transition {
                        pfn,
                        mm_prot: eff_mm,
                    }
                    .encode()
                };
                inner
                    .write_pte(va, new_entry)
                    .map_err(|_| nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
                Ok((mm_to_win32(mm_prot), false))
            }
            UserSwPte::Prototype { proto_va, mm_prot } => {
                let old_w32 = if mm_prot != 0 {
                    mm_to_win32(mm_prot)
                } else {
                    super::view::prototype_page_protect(inner, vad, va)
                };
                let eff_mm = match vad.kind {
                    VadKind::Mapped {
                        share_write: false, ..
                    } => downgrade_mm_for_cow(new_mm_prot),
                    _ => new_mm_prot,
                };
                let new_entry = UserSwPte::Prototype {
                    proto_va,
                    mm_prot: eff_mm,
                }
                .encode();
                inner
                    .write_pte(va, new_entry)
                    .map_err(|_| nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
                Ok((old_w32, false))
            }
        }
    }
}

/// Count committed pages in `[lo, hi)` inside `vad` using the subtree-skipping
/// page-table range walker (O(populated PTEs), never O(VA span)).
fn count_committed_in_vad(inner: &AddressSpaceInner, vad: Vad, lo: u64, hi: u64) -> u64 {
    if lo >= hi {
        return 0;
    }
    let total = (hi - lo) / PAGE_SIZE as u64;
    let arch_pt = arch::pt_arch();
    if vad.default_committed {
        let mut decommitted = 0u64;
        inner.walk_ptes(lo, hi, |_, slot| {
            let raw = slot.load(core::sync::atomic::Ordering::Relaxed);
            if !arch_pt.present(raw) && matches!(UserSwPte::decode(raw), UserSwPte::Decommitted) {
                decommitted += 1;
            }
            true
        });
        total.saturating_sub(decommitted)
    } else {
        let mut committed = 0u64;
        inner.walk_ptes(lo, hi, |_, slot| {
            let raw = slot.load(core::sync::atomic::Ordering::Relaxed);
            if arch_pt.present(raw)
                || !matches!(
                    UserSwPte::decode(raw),
                    UserSwPte::Zero | UserSwPte::Decommitted
                )
            {
                committed += 1;
            }
            true
        });
        committed
    }
}

/// Core virtual memory allocator shared by `NtAllocateVirtualMemory` and
/// `NtAllocateVirtualMemoryEx`.
#[allow(clippy::too_many_arguments)]
pub(super) fn allocate_vm(
    target: &TargetProcess<'_>,
    req_base: u64,
    req_size: u64,
    alloc_type: u32,
    protect: u32,
    min_va: u64,
    max_va: u64,
    alignment: u64,
) -> Result<(u64, u64), NtError> {
    let valid_flags =
        MEM_COMMIT | MEM_RESERVE | MEM_RESET | MEM_TOP_DOWN | MEM_WRITE_WATCH | MEM_LARGE_PAGES;
    if (alloc_type & !valid_flags) != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_5));
    }
    if (alloc_type & MEM_LARGE_PAGES) != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_NOT_SUPPORTED));
    }
    let do_reserve = (alloc_type & MEM_RESERVE) != 0;
    let do_commit = (alloc_type & MEM_COMMIT) != 0;
    let do_reset = (alloc_type & MEM_RESET) != 0;
    let do_write_watch = (alloc_type & MEM_WRITE_WATCH) != 0;
    if !do_reserve && !do_commit && !do_reset {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_5));
    }
    if do_reset && (do_reserve || do_commit) {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_5));
    }
    if do_write_watch && !do_reserve {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_5));
    }
    if req_size == 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_4));
    }
    let Some(mm_prot) = win32_to_mm(protect) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PAGE_PROTECTION));
    };
    let space = target.space()?;
    let align = if alignment == 0 {
        ALLOC_GRANULARITY
    } else if !alignment.is_power_of_two() || alignment < ALLOC_GRANULARITY {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    } else {
        alignment
    };

    const MAX_COMMIT_GROW_RETRIES: usize = 8;
    for _ in 0..MAX_COMMIT_GROW_RETRIES {
        // Declared before `inner` so Rust's LIFO drop order always releases
        // `space.lock()` before dropping any retained section reference.
        let mut _held_sec_ref: Option<crate::object::object::ObRef<super::section::Section>> = None;
        let mut inner = space.lock();
        if inner.is_closing() {
            return Err(nk_ntabi::nt_err!(STATUS_PROCESS_IS_TERMINATING));
        }

        if do_reset {
            if req_base == 0 {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_2));
            }
            let start = page_down(req_base);
            let end = page_up(
                req_base
                    .checked_add(req_size)
                    .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_4))?,
            )
            .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_4))?;
            let Some(vad) = inner.vad_containing(start) else {
                return Err(nk_ntabi::nt_err!(STATUS_MEMORY_NOT_ALLOCATED));
            };
            if end > vad.end {
                return Err(nk_ntabi::nt_err!(STATUS_MEMORY_NOT_ALLOCATED));
            }
            return Ok((start, end - start));
        }

        // Commit-only on an already-reserved VAD (when `req_base != 0` and `!do_reserve`).
        if do_commit && !do_reserve && req_base != 0 {
            let start = page_down(req_base);
            let end = page_up(
                req_base
                    .checked_add(req_size)
                    .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_4))?,
            )
            .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_4))?;
            if start < MIN_USER_VA || end > USER_PROBE_VA || start >= end {
                return Err(nk_ntabi::nt_err!(STATUS_CONFLICTING_ADDRESSES));
            }
            let Some(&vad) = inner.vad_containing(start) else {
                return Err(nk_ntabi::nt_err!(STATUS_CONFLICTING_ADDRESSES));
            };
            if end > vad.end {
                return Err(nk_ntabi::nt_err!(STATUS_CONFLICTING_ADDRESSES));
            }
            // Reject `MEM_COMMIT` on image views and non-`SEC_RESERVE` mapped views (`M-14`).
            // For `SEC_RESERVE` pagefile views, commit the backing section pages
            // *outside* `space.lock()` so disk paging I/O and `section::reap()`
            // never run while holding `PassiveRank::AddressSpace`.
            if let VadKind::Mapped {
                offset, is_image, ..
            } = vad.kind
            {
                let Some(sec_ref) = inner.section_ref_of(vad.start) else {
                    return Err(nk_ntabi::nt_err!(STATUS_CONFLICTING_ADDRESSES));
                };
                if is_image || !super::view::is_reserve_section(&sec_ref) {
                    drop(inner);
                    drop(sec_ref);
                    return Err(nk_ntabi::nt_err!(STATUS_CONFLICTING_ADDRESSES));
                }
                let vad_start = vad.start;
                let vad_end = vad.end;
                let vad_gen = vad.generation;
                drop(inner);
                let mut commit_va = start;
                while commit_va < end {
                    let sec_page = (offset + (commit_va - vad_start)) / PAGE_SIZE as u64;
                    match super::view::section_commit_page(&sec_ref, sec_page) {
                        Ok(()) => {}
                        Err(e) if e == nk_ntabi::nt_err!(STATUS_NOT_SUPPORTED) => {}
                        Err(st) => {
                            drop(sec_ref);
                            return Err(st);
                        }
                    }
                    commit_va += PAGE_SIZE as u64;
                }
                // Keep `sec_ref` alive across `space.lock()` so `has_same_section`
                // compares live `ObRef` identity (`ObRef::ptr_eq`) with no ABA on
                // recycled section addresses. `_held_sec_ref` drops after `inner`.
                let held = _held_sec_ref.insert(sec_ref);
                inner = space.lock();
                if inner.is_closing() {
                    return Err(nk_ntabi::nt_err!(STATUS_PROCESS_IS_TERMINATING));
                }
                let Some(&rechecked) = inner.vad_containing(start) else {
                    return Err(nk_ntabi::nt_err!(STATUS_CONFLICTING_ADDRESSES));
                };
                if end > rechecked.end
                    || rechecked.start != vad_start
                    || rechecked.end != vad_end
                    || rechecked.generation != vad_gen
                    || !matches!(
                        rechecked.kind,
                        VadKind::Mapped {
                            offset: o,
                            is_image: false,
                            ..
                        } if o == offset
                    )
                    || !inner.has_same_section(rechecked.start, held)
                {
                    return Err(nk_ntabi::nt_err!(STATUS_CONFLICTING_ADDRESSES));
                }
            }
            let Some(&vad) = inner.vad_containing(start) else {
                return Err(nk_ntabi::nt_err!(STATUS_CONFLICTING_ADDRESSES));
            };
            let total_pages = (end - start) / PAGE_SIZE as u64;
            // O(1) lazy whole-VAD commit when committing an entire untouched reserved private VAD.
            if matches!(vad.kind, VadKind::Private)
                && !vad.default_committed
                && vad.committed_pages == 0
                && start == vad.start
                && end == vad.end
            {
                if !inner.try_charge_commit(total_pages) {
                    drop(inner);
                    drop(_held_sec_ref);
                    if super::grow_commit_for(total_pages) {
                        continue;
                    }
                    return Err(nk_ntabi::nt_err!(STATUS_COMMITMENT_LIMIT));
                }
                inner.commit_whole_vad(start, protect, total_pages);
                return Ok((start, end - start));
            }

            // Charge global commit BEFORE allocating any intermediate page tables (`M-01`).
            let to_charge = if matches!(vad.kind, VadKind::Private) {
                let already = count_committed_in_vad(&inner, vad, start, end);
                total_pages.saturating_sub(already)
            } else {
                0
            };
            if to_charge > 0 && !inner.try_charge_commit(to_charge) {
                drop(inner);
                drop(_held_sec_ref);
                if super::grow_commit_for(to_charge) {
                    continue;
                }
                return Err(nk_ntabi::nt_err!(STATUS_COMMITMENT_LIMIT));
            }

            // Pre-allocate intermediate page tables for `[start, end)` before
            // mutating any leaf PTE so an OOM cannot leave a partial commit or
            // wipe already-committed resident pages.
            let mut pt_va = start;
            while pt_va < end {
                if inner.ensure_pt(pt_va).is_err() {
                    inner.uncharge_commit(to_charge);
                    inner.prune_empty_tables(start, pt_va, false);
                    return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
                }
                let next_pt = (pt_va & !0x1F_FFFF).saturating_add(0x20_0000);
                pt_va = next_pt.min(end);
            }
            let mut newly_committed = 0u64;
            let mut flushed = false;
            let mut va = start;
            while va < end {
                let raw = inner.read_pte(va);
                if !is_page_committed(vad, raw) {
                    let sw_pte = match vad.kind {
                        VadKind::Private => UserSwPte::DemandZero { mm_prot }.encode(),
                        VadKind::Mapped { .. } => UserSwPte::Prototype {
                            proto_va: 0,
                            mm_prot,
                        }
                        .encode(),
                    };
                    if inner.write_pte(va, sw_pte).is_err() {
                        inner.uncharge_commit(to_charge.saturating_sub(newly_committed));
                        inner.add_vad_committed_pages(start, newly_committed);
                        if flushed && va > start {
                            arch::flush_tlb_range_in(
                                inner.root(),
                                start,
                                crate::rt::usize_from_u64((va - start) / PAGE_SIZE as u64),
                            );
                        }
                        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
                    }
                    newly_committed += 1;
                } else {
                    // Already committed: Windows updates its protection to `protect`.
                    match protect_one_page(&mut inner, vad, va, mm_prot) {
                        Ok((_, need_flush)) => flushed |= need_flush,
                        Err(st) => {
                            inner.uncharge_commit(to_charge.saturating_sub(newly_committed));
                            inner.add_vad_committed_pages(start, newly_committed);
                            if flushed && va > start {
                                arch::flush_tlb_range_in(
                                    inner.root(),
                                    start,
                                    crate::rt::usize_from_u64((va - start) / PAGE_SIZE as u64),
                                );
                            }
                            return Err(st);
                        }
                    }
                }
                va += PAGE_SIZE as u64;
            }
            if newly_committed < to_charge {
                inner.uncharge_commit(to_charge - newly_committed);
            }
            inner.add_vad_committed_pages(start, newly_committed);
            if flushed {
                arch::flush_tlb_range_in(
                    inner.root(),
                    start,
                    crate::rt::usize_from_u64((end - start) / PAGE_SIZE as u64),
                );
            }
            return Ok((start, end - start));
        }

        // Reserve a brand-new VAD (with optional lazy immediate commit).
        // Note: Windows treats `MEM_COMMIT` with `BaseAddress == 0` as `MEM_RESERVE | MEM_COMMIT`.
        if inner.vad_len() >= MAX_VADS_PER_PROCESS {
            return Err(nk_ntabi::nt_err!(STATUS_COMMITMENT_LIMIT));
        }
        let (start, size) = if req_base == 0 {
            let size = page_up(req_size).ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_4))?;
            let top_down = (alloc_type & MEM_TOP_DOWN) != 0;
            let Some(base) = inner.vad_find_gap(size, align, top_down, min_va, max_va) else {
                return Err(nk_ntabi::nt_err!(STATUS_NO_MEMORY));
            };
            (base, size)
        } else {
            let start = gran_down(req_base);
            let raw_end = req_base
                .checked_add(req_size)
                .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_4))?;
            let end = page_up(raw_end).ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_4))?;
            if start < MIN_USER_VA || end > USER_PROBE_VA || start >= end {
                return Err(nk_ntabi::nt_err!(STATUS_CONFLICTING_ADDRESSES));
            }
            if inner.vad_overlaps(start, end) {
                return Err(nk_ntabi::nt_err!(STATUS_CONFLICTING_ADDRESSES));
            }
            (start, end - start)
        };
        let end = start + size;
        let pages = size / PAGE_SIZE as u64;

        // Enforce global commit limit BEFORE inserting the VAD; untouched pages
        // stay lazy (`default_committed: do_commit`) with zero eager page tables (`M-01`).
        if do_commit && !inner.try_charge_commit(pages) {
            drop(inner);
            drop(_held_sec_ref);
            if super::grow_commit_for(pages) {
                continue;
            }
            return Err(nk_ntabi::nt_err!(STATUS_COMMITMENT_LIMIT));
        }

        let vad = Vad {
            start,
            end,
            protect,
            kind: VadKind::Private,
            committed_pages: if do_commit { pages } else { 0 },
            write_watch: do_write_watch,
            default_committed: do_commit,
            generation: 0,
        };
        let ww_bitmap = if do_write_watch {
            match super::space::WriteWatchBitmap::try_new(start, end) {
                Ok(bm) => Some(bm),
                Err(st) => {
                    if do_commit {
                        inner.uncharge_commit(pages);
                    }
                    return Err(st);
                }
            }
        } else {
            None
        };
        if let Err(e) = inner.insert_private(vad) {
            if do_commit {
                inner.uncharge_commit(pages);
            }
            return Err(match e {
                crate::lib::memory::vad::VadError::NoMemory => {
                    nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES)
                }
                _ => nk_ntabi::nt_err!(STATUS_CONFLICTING_ADDRESSES),
            });
        }
        if let Some(bm) = ww_bitmap {
            inner.write_watch.insert(start, bm);
        }
        return Ok((start, size));
    }
    Err(nk_ntabi::nt_err!(STATUS_COMMITMENT_LIMIT))
}

/// Kernel-internal private VM allocation in the currently attached process.
pub(crate) fn allocate_in_current_process(
    req_base: u64,
    req_size: u64,
    allocation_type: u32,
    protect: u32,
) -> Result<(u64, u64), NtError> {
    let target = TargetProcess::current();
    let max_va = zero_bits_ceiling(0)?;
    allocate_vm(
        &target,
        req_base,
        req_size,
        allocation_type,
        protect,
        MIN_USER_VA,
        max_va,
        ALLOC_GRANULARITY,
    )
}

/// Core of `NtAllocateVirtualMemory` / `NtAllocateVirtualMemoryEx` operating on
/// already-captured parameters.
#[allow(clippy::too_many_arguments)]
pub(super) fn allocate_virtual_memory_core(
    rq: &Requestor<'_>,
    process_handle: nk_ntabi::ob::Handle,
    req_base: u64,
    req_size: u64,
    allocation_type: u32,
    protect: u32,
    min_va: u64,
    max_va: u64,
    align: u64,
    name_tag: &'static str,
) -> Result<(u64, u64), NtError> {
    let target = TargetProcess::resolve::<process::ProcessVmOperation>(rq, process_handle)?;
    match allocate_vm(
        &target,
        req_base,
        req_size,
        allocation_type,
        protect,
        min_va,
        max_va,
        align,
    ) {
        Ok(res) => Ok(res),
        Err(st) => {
            if crate::debug::trace_miss() && !rq.is_user() {
                kprintln!(
                    "mm-miss: {name_tag}(base={req_base:#x} sz={req_size:#x} type={allocation_type:#x} prot={protect:#x}) -> {:#x}",
                    st.as_raw()
                );
            }
            Err(st)
        }
    }
}

/// [`NtFreeVirtualMemory`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntfreevirtualmemory).
/// Kernel-internal private VM free/decommit in the currently attached process.
pub(crate) fn free_in_current_process(
    req_base: u64,
    req_size: u64,
    free_type: u32,
) -> Result<(u64, u64), NtError> {
    if free_type != MEM_DECOMMIT && free_type != MEM_RELEASE {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_4));
    }
    let target = TargetProcess::current();
    free_vm(&target, req_base, req_size, free_type)
}

/// Core of `NtFreeVirtualMemory` on already-captured parameters.
pub(super) fn free_virtual_memory_core(
    rq: &Requestor<'_>,
    process_handle: nk_ntabi::ob::Handle,
    req_base: u64,
    req_size: u64,
    free_type: u32,
) -> Result<(u64, u64), NtError> {
    if free_type != MEM_DECOMMIT && free_type != MEM_RELEASE {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_4));
    }
    let target = TargetProcess::resolve::<process::ProcessVmOperation>(rq, process_handle)?;
    free_vm(&target, req_base, req_size, free_type)
}

fn free_vm(
    target: &TargetProcess<'_>,
    req_base: u64,
    req_size: u64,
    free_type: u32,
) -> Result<(u64, u64), NtError> {
    let space = target.space()?;

    let start = page_down(req_base);
    let mut inner = space.lock();
    if inner.is_closing() {
        return Err(nk_ntabi::nt_err!(STATUS_PROCESS_IS_TERMINATING));
    }
    let Some(vad) = inner.vad_containing(start).copied() else {
        return Err(nk_ntabi::nt_err!(STATUS_MEMORY_NOT_ALLOCATED));
    };
    if !matches!(vad.kind, VadKind::Private) {
        return Err(nk_ntabi::nt_err!(STATUS_UNABLE_TO_FREE_VM));
    }

    let (out_base, out_size) = if free_type == MEM_RELEASE {
        if req_size == 0 {
            if start != vad.start {
                return Err(nk_ntabi::nt_err!(STATUS_FREE_VM_NOT_AT_BASE));
            }
            if inner.is_secured(vad.start, vad.end) {
                return Err(nk_ntabi::nt_err!(STATUS_UNABLE_TO_FREE_VM));
            }
            let decommitted = decommit_private_range(&mut inner, vad, vad.start, vad.end, false)?;
            inner.clear_locks_in(vad.start, vad.end);
            inner.write_watch.remove(&vad.start);
            inner.remove_private(vad.start);
            inner.uncharge_commit(decommitted);
            (vad.start, vad.len())
        } else {
            let Some(end) = req_base.checked_add(req_size).and_then(page_up) else {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_3));
            };
            if end > vad.end {
                return Err(nk_ntabi::nt_err!(STATUS_UNABLE_TO_FREE_VM));
            }
            if inner.is_secured(start, end) {
                return Err(nk_ntabi::nt_err!(STATUS_UNABLE_TO_FREE_VM));
            }
            // Splitting a private VAD in the middle adds one net VAD entry;
            // verify capacity, reserve the extra VAD slot, and pre-allocate any
            // split write-watch bitmaps before mutating PTEs or the VAD tree.
            if start > vad.start && end < vad.end {
                if inner.vad_len() >= MAX_VADS_PER_PROCESS {
                    return Err(nk_ntabi::nt_err!(STATUS_COMMITMENT_LIMIT));
                }
                if inner.vad_try_reserve(1).is_err() {
                    return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
                }
            }
            let (prefix_ww, suffix_ww) = if let Some(old_bm) = inner.write_watch.get(&vad.start) {
                let p = if start > vad.start {
                    Some(old_bm.try_slice(vad.start, start)?)
                } else {
                    None
                };
                let s = if end < vad.end {
                    Some(old_bm.try_slice(end, vad.end)?)
                } else {
                    None
                };
                (p, s)
            } else {
                (None, None)
            };
            let decommitted = decommit_private_range(&mut inner, vad, start, end, false)?;
            inner.clear_locks_in(start, end);
            inner.write_watch.remove(&vad.start);
            let prefix_committed = if start > vad.start {
                count_committed_in_vad(&inner, vad, vad.start, start)
            } else {
                0
            };
            let suffix_committed = if end < vad.end {
                count_committed_in_vad(&inner, vad, end, vad.end)
            } else {
                0
            };
            // Capacity was pre-reserved above so `split_private` is total here.
            if inner
                .split_private(vad.start, start, end, prefix_committed, suffix_committed)
                .is_err()
            {
                return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
            }
            if let Some(bm) = prefix_ww {
                inner.write_watch.insert(vad.start, bm);
            }
            if let Some(bm) = suffix_ww {
                inner.write_watch.insert(end, bm);
            }
            inner.uncharge_commit(decommitted);
            (start, end - start)
        }
    } else {
        // MEM_DECOMMIT: `req_size == 0` decommits from `start` through `vad.end`.
        let end = if req_size == 0 {
            vad.end
        } else {
            let Some(e) = req_base.checked_add(req_size).and_then(page_up) else {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_3));
            };
            if e > vad.end {
                return Err(nk_ntabi::nt_err!(STATUS_UNABLE_TO_FREE_VM));
            }
            e
        };
        if inner.is_secured(start, end) {
            return Err(nk_ntabi::nt_err!(STATUS_UNABLE_TO_FREE_VM));
        }
        let whole_vad = start == vad.start && end == vad.end;
        let mark_decommitted = vad.default_committed && !whole_vad;
        let decommitted = decommit_private_range(&mut inner, vad, start, end, mark_decommitted)?;
        inner.clear_locks_in(start, end);
        if let Some(bm) = inner.write_watch.get_mut(&vad.start) {
            bm.clear_range(start, end);
        }
        if whole_vad {
            inner.decommit_whole_vad(start);
        } else {
            inner.sub_vad_committed_pages(start, decommitted);
        }
        inner.uncharge_commit(decommitted);
        (start, end - start)
    };
    drop(inner);
    Ok((out_base, out_size))
}

/// Core of `NtProtectVirtualMemory`: update protections and return
/// `(aligned_base, aligned_size, old_protect)`.
pub(super) fn protect_virtual_memory_core(
    rq: &Requestor<'_>,
    process_handle: nk_ntabi::ob::Handle,
    req_base: u64,
    req_size: u64,
    new_protect: u32,
) -> Result<(u64, u64, u32), NtError> {
    if req_size == 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_3));
    }
    let Some(new_mm) = win32_to_mm(new_protect) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PAGE_PROTECTION));
    };
    let start = page_down(req_base);
    let Some(raw_end) = req_base.checked_add(req_size) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_3));
    };
    let Some(end) = page_up(raw_end) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_3));
    };
    let target = TargetProcess::resolve::<process::ProcessVmOperation>(rq, process_handle)?;
    let space = target.space()?;

    let mut inner = space.lock();
    if inner.torn_down {
        return Err(nk_ntabi::nt_err!(STATUS_PROCESS_IS_TERMINATING));
    }
    let Some(&vad) = inner.vad_containing(start) else {
        return Err(nk_ntabi::nt_err!(STATUS_CONFLICTING_ADDRESSES));
    };
    if end > vad.end {
        return Err(nk_ntabi::nt_err!(STATUS_CONFLICTING_ADDRESSES));
    }
    if !super::view::section_protect_allows(&inner, vad, new_protect) {
        return Err(nk_ntabi::nt_err!(STATUS_SECTION_PROTECTION));
    }
    if inner.protect_blocked_by_secure(start, end, new_protect) {
        return Err(nk_ntabi::nt_err!(STATUS_CONFLICTING_ADDRESSES));
    }
    // Verify every page in the range is committed before mutating any PTE.
    if vad.default_committed {
        let arch_pt = arch::pt_arch();
        let mut all_committed = true;
        inner.walk_ptes(start, end, |_, slot| {
            let raw = slot.load(core::sync::atomic::Ordering::Relaxed);
            if !arch_pt.present(raw) && matches!(UserSwPte::decode(raw), UserSwPte::Decommitted) {
                all_committed = false;
                return false;
            }
            true
        });
        if !all_committed {
            return Err(nk_ntabi::nt_err!(STATUS_NOT_COMMITTED));
        }
    } else {
        let mut check = start;
        while check < end {
            if !is_page_committed_at(&inner, vad, check, inner.read_pte(check)) {
                return Err(nk_ntabi::nt_err!(STATUS_NOT_COMMITTED));
            }
            check += PAGE_SIZE as u64;
        }
    }

    let mut first_old = 0u32;
    let mut flushed = false;
    let mut va = start;
    while va < end {
        let (old_w32, need_flush) = match protect_one_page(&mut inner, vad, va, new_mm) {
            Ok(v) => v,
            Err(st) => {
                if flushed && va > start {
                    arch::flush_tlb_range_in(
                        inner.root(),
                        start,
                        crate::rt::usize_from_u64((va - start) / PAGE_SIZE as u64),
                    );
                }
                return Err(st);
            }
        };
        if va == start {
            first_old = old_w32;
        }
        flushed |= need_flush;
        va += PAGE_SIZE as u64;
    }
    if flushed {
        arch::flush_tlb_range_in(
            inner.root(),
            start,
            crate::rt::usize_from_u64((end - start) / PAGE_SIZE as u64),
        );
    }
    drop(inner);

    Ok((start, end - start, first_old))
}

/// Query `MEMORY_BASIC_INFORMATION` at page-aligned `va` in `space`.
pub(super) fn query_basic_info(space: &AddressSpace, va: u64) -> MEMORY_BASIC_INFORMATION {
    let inner = space.read();
    if (KUSD_WINDOW_START..KUSD_PAGE_END).contains(&va) {
        // Only the first 4 KiB page of the 64 KiB KUSD window is mapped
        // read-only; the remaining 60 KiB stay reserved/inaccessible (`M-07`).
        MEMORY_BASIC_INFORMATION {
            BaseAddress: va,
            AllocationBase: KUSD_WINDOW_START,
            AllocationProtect: protect::PAGE_READONLY,
            PartitionId: 0,
            _pad0: 0,
            RegionSize: KUSD_PAGE_END - va,
            State: MEM_COMMIT,
            Protect: protect::PAGE_READONLY,
            Type: protect::MEM_PRIVATE,
            _pad1: 0,
        }
    } else if (KUSD_PAGE_END..KUSD_WINDOW_END).contains(&va) {
        MEMORY_BASIC_INFORMATION {
            BaseAddress: va,
            AllocationBase: KUSD_WINDOW_START,
            AllocationProtect: PAGE_NOACCESS,
            PartitionId: 0,
            _pad0: 0,
            RegionSize: KUSD_WINDOW_END - va,
            State: MEM_RESERVE,
            Protect: 0,
            Type: protect::MEM_PRIVATE,
            _pad1: 0,
        }
    } else if let Some(&vad) = inner.vad_containing(va) {
        let (state, prot) = pte_state_and_protect(&inner, vad, va, inner.read_pte(va));
        let uniform_zero = !matches!(vad.kind, VadKind::Mapped { is_image: true, .. });
        let default_zero = uniform_zero.then(|| pte_state_and_protect(&inner, vad, va, 0));
        let mut end = va + PAGE_SIZE as u64;
        while end < vad.end {
            if default_zero == Some((state, prot)) {
                // Skip empty page-table subtrees in O(1) (`M-02`).
                match inner.find_first_nonzero_pte(end, vad.end) {
                    Some(next_nz) => {
                        let (s2, p2) =
                            pte_state_and_protect(&inner, vad, next_nz, inner.read_pte(next_nz));
                        if s2 != state || p2 != prot {
                            end = next_nz;
                            break;
                        }
                        end = next_nz + PAGE_SIZE as u64;
                        continue;
                    }
                    None => {
                        end = vad.end;
                        break;
                    }
                }
            }
            let (s2, p2) = pte_state_and_protect(&inner, vad, end, inner.read_pte(end));
            if s2 != state || p2 != prot {
                break;
            }
            end += PAGE_SIZE as u64;
        }
        MEMORY_BASIC_INFORMATION {
            BaseAddress: va,
            AllocationBase: vad.start,
            AllocationProtect: vad.protect,
            PartitionId: 0,
            _pad0: 0,
            RegionSize: end - va,
            State: state,
            Protect: prot,
            Type: vad.kind.mem_type(),
            _pad1: 0,
        }
    } else {
        // Free region up to the next VAD, KUSD window, or USER_PROBE_VA.
        let mut end = inner.vad_next(va).map_or(USER_PROBE_VA, |next| next.start);
        if va < KUSD_WINDOW_START && KUSD_WINDOW_START < end {
            end = KUSD_WINDOW_START;
        }
        MEMORY_BASIC_INFORMATION {
            BaseAddress: va,
            AllocationBase: 0,
            AllocationProtect: 0,
            PartitionId: 0,
            _pad0: 0,
            RegionSize: end - va,
            State: MEM_FREE,
            Protect: PAGE_NOACCESS,
            Type: 0,
            _pad1: 0,
        }
    }
}

/// Query `MEMORY_REGION_INFORMATION` at page-aligned `va` in `space`.
pub(super) fn query_region_info(
    space: &AddressSpace,
    va: u64,
) -> Result<MEMORY_REGION_INFORMATION, NtError> {
    let inner = space.read();
    let Some(vad) = inner.vad_containing(va) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_ADDRESS));
    };
    Ok(MEMORY_REGION_INFORMATION {
        AllocationBase: vad.start,
        AllocationProtect: vad.protect,
        RegionType: if matches!(vad.kind, VadKind::Private) {
            1 // Private
        } else {
            2 // MappedDataFile
        },
        RegionSize: vad.len(),
        CommitSize: vad.committed_pages * PAGE_SIZE as u64,
        PartitionId: 0,
        NodePreference: 0,
    })
}

/// Fill `MemoryWorkingSetExInformation` entries in-place on `raw`.
pub(super) fn fill_working_set_ex(space: &AddressSpace, raw: &mut [u8]) {
    const ENTRY_SZ: usize = 16;
    let arch_pt = arch::pt_arch();
    let guard = space.read();
    for chunk in raw.as_chunks_mut::<ENTRY_SZ>().0 {
        let entry_va = u64::from_le_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
        let pva = page_down(entry_va);
        let attrs = if pva < USER_PROBE_VA {
            let pte = guard.read_pte(pva);
            u64::from(arch_pt.present(pte))
        } else {
            0
        };
        chunk[8..16].copy_from_slice(&attrs.to_le_bytes());
    }
}

/// Query `MEMORY_IMAGE_INFORMATION` at page-aligned `va` in `space`.
pub(super) fn query_image_info(
    space: &AddressSpace,
    va: u64,
) -> Result<nk_ntabi::mm::MEMORY_IMAGE_INFORMATION, NtError> {
    let inner = space.read();
    let Some(vad) = inner.vad_containing(va).copied() else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_ADDRESS));
    };
    drop(inner);
    if !matches!(vad.kind, VadKind::Mapped { is_image: true, .. }) {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_ADDRESS));
    }
    Ok(nk_ntabi::mm::MEMORY_IMAGE_INFORMATION {
        ImageBase: vad.start,
        SizeOfImage: vad.len(),
        ImageFlags: 0,
        _pad0: 0,
    })
}

/// Query the mapped filename UTF-16 units at page-aligned `va` in `space`.
pub(super) fn query_mapped_filename(
    space: &AddressSpace,
    va: u64,
) -> Result<alloc::vec::Vec<u16>, NtError> {
    let inner = space.read();
    inner
        .vad_containing(va)
        .copied()
        .and_then(|vad| super::view::mapped_filename(&inner, vad))
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_ADDRESS))
}

/// Lock (`lock == true`) or unlock (`lock == false`) a committed user virtual
/// range in `target`'s working set, returning `(aligned_base, aligned_size)`.
pub(super) fn lock_or_unlock_range_core(
    target: &TargetProcess<'_>,
    raw_base: u64,
    raw_size: u64,
    map_type: u32,
    lock: bool,
) -> Result<(u64, u64), NtError> {
    const MAP_PROCESS: u32 = 1;
    const MAP_SYSTEM: u32 = 2;

    if raw_size == 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let start = raw_base & !PAGE_MASK;
    let Some(raw_end) = raw_base.checked_add(raw_size) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    };
    let Some(end) = raw_end.checked_next_multiple_of(PAGE_SIZE as u64) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    };
    if start < MIN_USER_VA || end > USER_PROBE_VA || start >= end {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let space = target.space()?;
    let arch_pt = arch::pt_arch();
    let max_locked = if (map_type & MAP_SYSTEM) != 0 {
        ((super::total_usable_frames() / 2) as usize).max(MAX_PROCESS_LOCKED_PAGES)
    } else {
        MAX_PROCESS_LOCKED_PAGES
    };
    if lock {
        // Check working-set lock quota upfront before faulting in huge ranges (`M-03`).
        {
            let inner = space.read();
            if inner.torn_down {
                return Err(nk_ntabi::nt_err!(STATUS_PROCESS_IS_TERMINATING));
            }
            let pages_req = crate::rt::usize_from_u64((end - start) / PAGE_SIZE as u64);
            if pages_req > max_locked {
                return Err(nk_ntabi::nt_err!(STATUS_WORKING_SET_QUOTA));
            }
            let already_locked = inner.locked_pages.range(start..end).count();
            let new_entries = pages_req.saturating_sub(already_locked);
            if inner.locked_pages.len().saturating_add(new_entries) > max_locked {
                return Err(nk_ntabi::nt_err!(STATUS_WORKING_SET_QUOTA));
            }
        }
        // Fault in every committed page in `[start, end)` and verify residency
        // atomically under `space.lock()` before committing lock flags so no
        // demand-zero, paged-out, or inaccessible page can be marked locked.
        let mut locked = false;
        for _ in 0..8 {
            let mut fault_va: Option<u64> = None;
            {
                let mut inner = space.lock();
                if inner.torn_down {
                    return Err(nk_ntabi::nt_err!(STATUS_PROCESS_IS_TERMINATING));
                }
                let pages_req = crate::rt::usize_from_u64((end - start) / PAGE_SIZE as u64);
                let already_locked = inner.locked_pages.range(start..end).count();
                let new_entries = pages_req.saturating_sub(already_locked);
                if inner.locked_pages.len().saturating_add(new_entries) > max_locked {
                    return Err(nk_ntabi::nt_err!(STATUS_WORKING_SET_QUOTA));
                }
                let mut va = start;
                while va < end {
                    let Some(&vad) = inner.vad_containing(va) else {
                        return Err(nk_ntabi::nt_err!(STATUS_NOT_COMMITTED));
                    };
                    let pte = inner.read_pte(va);
                    if !is_page_committed(vad, pte) {
                        return Err(nk_ntabi::nt_err!(STATUS_NOT_COMMITTED));
                    }
                    if !arch_pt.present(pte) {
                        fault_va = Some(va);
                        break;
                    }
                    va += PAGE_SIZE as u64;
                }
                if fault_va.is_none() {
                    let mut va = start;
                    while va < end {
                        let entry = inner.locked_pages.entry(va).or_default();
                        if (map_type & MAP_PROCESS) != 0 {
                            entry.process = true;
                        }
                        if (map_type & MAP_SYSTEM) != 0 {
                            entry.system_count = entry.system_count.saturating_add(1);
                        }
                        va += PAGE_SIZE as u64;
                    }
                    locked = true;
                }
            }
            if locked {
                break;
            }
            if let Some(mut va) = fault_va {
                while va < end {
                    let need_fault = {
                        let inner = space.lock();
                        if inner.torn_down {
                            return Err(nk_ntabi::nt_err!(STATUS_PROCESS_IS_TERMINATING));
                        }
                        let Some(&vad) = inner.vad_containing(va) else {
                            return Err(nk_ntabi::nt_err!(STATUS_NOT_COMMITTED));
                        };
                        let pte = inner.read_pte(va);
                        if !is_page_committed(vad, pte) {
                            return Err(nk_ntabi::nt_err!(STATUS_NOT_COMMITTED));
                        }
                        !arch_pt.present(pte)
                    };
                    if need_fault {
                        match resolve_in_space(space, va, Access::Read, false) {
                            UserFault::Resolved => {}
                            UserFault::GuardViolation | UserFault::StackOverflow => {
                                return Err(nk_ntabi::nt_err!(STATUS_GUARD_PAGE_VIOLATION));
                            }
                            UserFault::AccessViolation | UserFault::NotUser => {
                                return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
                            }
                            UserFault::InPageError(st) => return Err(st),
                        }
                    }
                    va += PAGE_SIZE as u64;
                }
            }
        }
        if !locked {
            return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
        }
    } else {
        let mut inner = space.lock();
        if inner.torn_down {
            return Err(nk_ntabi::nt_err!(STATUS_PROCESS_IS_TERMINATING));
        }
        let mut va = start;
        while va < end {
            let Some(&vad) = inner.vad_containing(va) else {
                return Err(nk_ntabi::nt_err!(STATUS_NOT_COMMITTED));
            };
            if !is_page_committed(vad, inner.read_pte(va)) {
                return Err(nk_ntabi::nt_err!(STATUS_NOT_COMMITTED));
            }
            let state = inner.locked_pages.get(&va).copied().unwrap_or_default();
            if ((map_type & MAP_PROCESS) != 0 && !state.process)
                || ((map_type & MAP_SYSTEM) != 0 && state.system_count == 0)
            {
                return Err(nk_ntabi::nt_err!(STATUS_NOT_LOCKED));
            }
            va += PAGE_SIZE as u64;
        }
        let mut va = start;
        while va < end {
            if let Some(state) = inner.locked_pages.get_mut(&va) {
                if (map_type & MAP_PROCESS) != 0 {
                    state.process = false;
                }
                if (map_type & MAP_SYSTEM) != 0 {
                    state.system_count = state.system_count.saturating_sub(1);
                }
                if !state.is_locked() {
                    inner.locked_pages.remove(&va);
                }
            }
            va += PAGE_SIZE as u64;
        }
    }

    Ok((start, end - start))
}

/// Arm write-watch tracking directly on one present leaf PTE `slot` (clears
/// hardware dirty on x86-64 via atomic `fetch_and` observing its exact previous
/// value, or transitions to `AP_RO | WW` via Break-Before-Make on arm64,
/// `M-12`). Returns `(was_dirty, needs_tlb_flush)`.
fn arm_write_watch_slot(
    root: Pa,
    slot: &core::sync::atomic::AtomicU64,
    va: u64,
    pte: u64,
) -> (bool, bool) {
    use core::sync::atomic::Ordering;
    let arch_pt = arch::pt_arch();
    let armed = arch_pt.arm_write_watch(pte);
    if armed == pte {
        return (arch_pt.dirty(pte), false);
    }
    let set_bits = armed & !pte;
    let clear_bits = pte & !armed;
    let (was_dirty, need_flush) = if set_bits == 0 {
        let prev = slot.fetch_and(!clear_bits, Ordering::AcqRel);
        (arch_pt.dirty(prev), true)
    } else if arch::REQUIRES_BBM && arch_pt.present(armed) {
        let prev = slot.swap(0, Ordering::AcqRel);
        if arch_pt.present(prev) {
            arch::flush_tlb_page_in(root, va);
        }
        slot.store(armed, Ordering::Release);
        arch::mapping_sync();
        (arch_pt.dirty(prev), false)
    } else {
        let prev = slot.swap(armed, Ordering::AcqRel);
        (arch_pt.dirty(prev), true)
    };
    if was_dirty {
        super::pfn::discard_private_swap_slot(arch_pt.addr(pte).pfn());
    }
    (was_dirty, need_flush)
}

/// Core of `NtGetWriteWatch`: harvest dirty pages (optionally re-arming) up to
/// `capacity` entries and return their base addresses.
pub(super) fn get_write_watch_core(
    rq: &Requestor<'_>,
    process_handle: nk_ntabi::ob::Handle,
    reset: bool,
    base_address: UserVa,
    region_size: usize,
    capacity: usize,
) -> Result<alloc::vec::Vec<u64>, NtError> {
    let target = TargetProcess::resolve::<process::ProcessVmOperation>(rq, process_handle)?;
    let req_base = base_address.addr() as u64;
    let start = page_down(req_base);
    let Some(end) = req_base.checked_add(region_size as u64).and_then(page_up) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_4));
    };
    if start < MIN_USER_VA || end > USER_PROBE_VA || start >= end {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let space = target.space()?;
    let arch_pt = arch::pt_arch();
    let mut inner = space.lock();
    if inner.torn_down {
        return Err(nk_ntabi::nt_err!(STATUS_PROCESS_IS_TERMINATING));
    }
    let Some(&vad) = inner.vad_containing(start) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    };
    if end > vad.end || !vad.write_watch {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    // Harvest dirty pages and, when resetting, re-arm write-watch tracking
    // across `[start, end)` using the subtree-skipping range walker (`M-02`, `M-12`).
    let root = inner.root();
    let mut tlb = super::TlbBatch::for_space(root);
    let vad_start = vad.start;
    inner.walk_ptes_with_write_watch(vad_start, start, end, |va, slot, bm| {
        let pte = slot.load(core::sync::atomic::Ordering::Relaxed);
        if arch_pt.present(pte) {
            if reset {
                let (was_dirty, need_flush) = arm_write_watch_slot(root, slot, va, pte);
                if was_dirty && let Some(b) = bm {
                    b.mark(va);
                }
                if need_flush {
                    tlb.note_page(va);
                }
            } else if arch_pt.dirty(pte)
                && let Some(b) = bm
            {
                b.mark(va);
            }
        }
        true
    });
    drop(tlb);
    if let Some(bm) = inner.write_watch.get_mut(&vad.start) {
        Ok(bm.collect(start, end, capacity, reset)?)
    } else {
        Ok(alloc::vec::Vec::new())
    }
}

/// [`NtResetWriteWatch`](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-resetwritewatch):
/// reset the write-tracking state for pages in `[base_address, base_address + region_size)`.
pub(super) fn reset_write_watch(
    rq: &Requestor<'_>,
    process_handle: nk_ntabi::ob::Handle,
    base_address: UserVa,
    region_size: usize,
) -> NtResult {
    if region_size == 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_3));
    }
    let target = TargetProcess::resolve::<process::ProcessVmOperation>(rq, process_handle)?;
    let req_base = base_address.addr() as u64;
    let start = page_down(req_base);
    let Some(end) = req_base.checked_add(region_size as u64).and_then(page_up) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_3));
    };
    if start < MIN_USER_VA || end > USER_PROBE_VA || start >= end {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let space = target.space()?;
    let arch_pt = arch::pt_arch();
    let mut inner = space.lock();
    if inner.torn_down {
        return Err(nk_ntabi::nt_err!(STATUS_PROCESS_IS_TERMINATING));
    }
    let Some(&vad) = inner.vad_containing(start) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    };
    if end > vad.end || !vad.write_watch {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let root = inner.root();
    let mut tlb = super::TlbBatch::for_space(root);
    inner.walk_ptes(start, end, |va, slot| {
        let pte = slot.load(core::sync::atomic::Ordering::Relaxed);
        if arch_pt.present(pte) {
            let (_, need_flush) = arm_write_watch_slot(root, slot, va, pte);
            if need_flush {
                tlb.note_page(va);
            }
        }
        true
    });
    drop(tlb);
    if let Some(bm) = inner.write_watch.get_mut(&vad.start) {
        bm.clear_range(start, end);
    }
    Ok(NtSuccess::SUCCESS)
}

/// Core of `NtOpenPartition`: create a `PARTITION_TYPE` object and reserve a handle.
pub(super) fn open_partition_core(
    rq: &Requestor<'_>,
    desired_access: u32,
    kernel_h: bool,
) -> Result<handle::PendingHandle, NtError> {
    let Some(part) = crate::object::object::create_in_place(crate::object::object::InitValue(
        crate::object::object::PartitionBody::zeroed(),
    )) else {
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
    };
    crate::object::handle::PendingHandle::reserve_typed(
        &part,
        desired_access,
        crate::lib::object::handles::Attributes::default(),
        crate::object::handle::is_kernel_handle_open(
            rq,
            if kernel_h {
                crate::object::handle::OBJ_KERNEL_HANDLE
            } else {
                0
            },
        ),
    )
}

/// `NtFlushInstructionCache`: synchronize instruction and data caches for
/// `[base_address, base_address + length)` in `process_handle` (`ARCH-C4`).
pub(crate) fn flush_instruction_cache(
    rq: &Requestor<'_>,
    process_handle: nk_ntabi::ob::Handle,
    base_address: UserVa,
    length: usize,
) -> NtResult {
    use crate::lib::memory::pt::Arch;
    let target = TargetProcess::resolve::<process::ProcessVmWrite>(rq, process_handle)?;
    if base_address.is_null() || length == 0 {
        crate::arch::flush_icache_all();
        return Ok(NtSuccess::SUCCESS);
    }
    let start = base_address.addr() as u64;
    let Some(end) = start.checked_add(length as u64) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    };
    if !super::is_user_range(base_address.addr(), length) {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
    }
    if let Ok(space) = target.space() {
        let arch_pt = crate::arch::pt_arch();
        let page_size = PAGE_SIZE as u64;
        let guard = space.read();
        let mut va = start & !(page_size - 1);
        while va < end {
            let pte = guard.read_pte(va);
            if arch_pt.present(pte) {
                let pa = arch_pt.addr(pte);
                let lo = va.max(start) - va;
                let hi = (va + page_size).min(end) - va;
                let kva = phys_to_virt(pa.saturating_add(lo));
                crate::arch::sync_icache(kva.addr(), crate::rt::usize_from_u64(hi - lo));
            }
            va = va.saturating_add(page_size);
        }
    } else {
        crate::arch::flush_icache_all();
    }
    Ok(NtSuccess::SUCCESS)
}

/// Validate partition handles for `NtManagePartition`.
pub(super) fn validate_manage_partition(
    rq: &Requestor<'_>,
    target_handle: nk_ntabi::ob::Handle,
    source_handle: nk_ntabi::ob::Handle,
    partition_information_class: u32,
) -> NtResult {
    const MAX_PARTITION_INFO_CLASS: u32 = 13;
    let is_partition_pseudo = |h: nk_ntabi::ob::Handle| {
        let raw = h.as_usize();
        raw == usize::MAX || raw == usize::MAX - 1
    };
    if partition_information_class > MAX_PARTITION_INFO_CLASS {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS));
    }
    let is_query = matches!(partition_information_class, 0 | 5 | 7);
    if !target_handle.is_null() && !is_partition_pseudo(target_handle) {
        if is_query {
            crate::object::handle::lookup::<
                crate::object::object::PartitionBody,
                crate::object::object::PartitionQueryAccess,
            >(target_handle, rq)?;
        } else {
            crate::object::handle::lookup::<
                crate::object::object::PartitionBody,
                crate::object::object::PartitionModifyAccess,
            >(target_handle, rq)?;
        }
    }
    if !source_handle.is_null() && !is_partition_pseudo(source_handle) {
        crate::object::handle::lookup::<
            crate::object::object::PartitionBody,
            crate::object::object::PartitionQueryAccess,
        >(source_handle, rq)?;
    }
    Ok(NtSuccess::SUCCESS)
}
