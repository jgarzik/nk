//! Per-process working-set trimmer (`MiWorkingSetManager`): ages user-mode
//! hardware `Accessed` bits on mapped data-file views and demotes cold (or
//! under memory pressure, active) PTEs back to `UserSwPte::Prototype`, moving
//! clean unmapped frames to `Location::Standby` and dirty frames to
//! `Location::Modified` (waking the mapped-page writer).

use super::space::AddressSpace;
use super::view::{self, UserSection};
use super::writer;
use super::{PAGE_SIZE, free_frames, pagefile, pfn};
use crate::arch;
use crate::ps::{cid, process};
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use nk_mm::protect::user_hw_to_mm;
use nk_mm::pt::Arch;
use nk_mm::pte::UserSwPte;
use nk_mm::vad::VadKind;
use nk_ntabi::ke::KEVENT;
use nk_ntabi::status::nt_error;

/// Low-water threshold (`free + standby` frames) that triggers active trimming.
pub const LOW_WATER_FRAMES: u64 = 512; // 2 MiB
/// High-water threshold (`free + standby` frames) for background aging.
const HIGH_WATER_FRAMES: u64 = 1024; // 4 MiB
/// Priority 16 (`LOW_REALTIME_PRIORITY`), matching Windows' balance set manager.
const TRIMMER_PRIORITY: u8 = 16;

/// If `pte` has the hardware Accessed / Access Flag bit set (x86-64 bit 5,
/// arm64 AF bit 10), atomically clear it without clobbering concurrent
/// hardware Dirty bit updates and return `true`. On arm64 the next EL0 access
/// takes an Access Flag fault handled in `mm::vm::handle_user_fault`.
#[inline]
fn try_age_pte(space: &AddressSpace, va: u64, pte: u64) -> bool {
    let accessed = arch::PTE_ACCESSED_BIT;
    if (pte & accessed) != 0 {
        let _ = space.fetch_and_pte(va, !accessed);
        true
    } else {
        false
    }
}

/// One page demoted from a user PTE back to `Prototype`, waiting for TLB
/// shootdown before its PFN share count is released to Standby/Modified.
#[derive(Clone, Copy)]
struct EvictEntry {
    ca: *mut super::section::ControlArea,
    file_offset: u64,
    pa: u64,
    dirty: bool,
}

struct TrimEvent(UnsafeCell<MaybeUninit<KEVENT>>);

// SAFETY: initialized once in `init()` before starting the trimmer thread.
unsafe impl Sync for TrimEvent {}

static TRIM_EVENT: TrimEvent = TrimEvent(UnsafeCell::new(MaybeUninit::uninit()));
static STARTED: AtomicBool = AtomicBool::new(false);
static TRIMMED_PAGES: AtomicU64 = AtomicU64::new(0);

/// Start the working-set trimmer system thread. Called once during boot.
pub fn init() -> Result<(), &'static str> {
    if STARTED.swap(true, Ordering::AcqRel) {
        return Ok(());
    }
    // SAFETY: static event initialized once before the thread runs.
    unsafe {
        crate::ke::wait::KeInitializeEvent(TRIM_EVENT.0.get().cast(), 1, 0);
    }
    crate::ke::thread::create(
        trimmer_thread,
        0,
        TRIMMER_PRIORITY,
        crate::ke::thread::ANYWHERE,
    )
    .map(|_| ())
}

/// Total user mapped pages demoted back to `Prototype` by the trimmer.
#[allow(dead_code)]
pub fn trimmed_pages() -> u64 {
    TRIMMED_PAGES.load(Ordering::Acquire)
}

/// Trim up to `target_pages` resident data-file PTEs across `space`.
/// When `force_hot` is `false`, pages with the hardware `Accessed` bit set have
/// their `Accessed` bit cleared instead of being evicted on the first pass.
fn trim_space(space: &AddressSpace, target_pages: usize, force_hot: bool) -> (usize, bool) {
    let arch_pt = arch::pt_arch();
    let inner = space.lock();
    if inner.torn_down {
        return (0, false);
    }
    let mut trimmed = 0usize;
    let mut dirtied_any = false;
    let mut flush_lo = u64::MAX;
    let mut flush_hi = 0u64;
    let mut batch = [EvictEntry {
        ca: core::ptr::null_mut(),
        file_offset: 0,
        pa: 0,
        dirty: false,
    }; 64];
    let mut batch_len = 0usize;

    let flush_batch = |batch: &[EvictEntry],
                       batch_len: &mut usize,
                       flush_lo: &mut u64,
                       flush_hi: &mut u64,
                       dirtied_any: &mut bool| {
        if *flush_hi > *flush_lo {
            let pages = ((*flush_hi - *flush_lo) / PAGE_SIZE as u64) as usize;
            arch::flush_tlb_range(*flush_lo, pages);
            *flush_lo = u64::MAX;
            *flush_hi = 0;
        }
        // TLB entries are now shot down across all CPUs; safe to move frames
        // to Standby/Modified without risking stale-TLB writes.
        for entry in &batch[..*batch_len] {
            *dirtied_any |=
                view::trim_data_page(entry.ca, entry.file_offset, entry.pa, entry.dirty);
        }
        *batch_len = 0;
    };

    for vad in inner.vads.iter() {
        if trimmed >= target_pages {
            break;
        }
        let VadKind::Mapped {
            section: sec_addr,
            offset,
            is_image: false,
            share_write,
        } = vad.kind
        else {
            continue;
        };
        let sec_body = core::ptr::with_exposed_provenance_mut::<u8>(sec_addr);
        // SAFETY: `vad` holds a live reference to `sec_body` under `space.lock()`.
        let user_sec = unsafe { super::section::user_section(sec_body) };
        if !matches!(user_sec, Some(UserSection::DataFile(_))) {
            continue;
        }
        // SAFETY: `sec_body` is a live data-file section.
        let ca = unsafe { super::section::section_ca(sec_body) };
        if ca.is_null() {
            continue;
        }

        let vad_copy = *vad;
        space.walk_ptes(vad_copy.start, vad_copy.end, |va, slot| {
            if trimmed >= target_pages {
                return false;
            }
            let pte = slot.load(Ordering::Relaxed);
            if !arch_pt.present(pte) {
                return true;
            }
            if !force_hot && try_age_pte(space, va, pte) {
                // Two-hand clock aging: atomically cleared Accessed bit.
                flush_lo = flush_lo.min(va);
                flush_hi = flush_hi.max(va + PAGE_SIZE as u64);
                return true;
            }
            let pa = arch_pt.addr(pte);
            // Only demote unpinned, unlocked shared prototype frames (leave
            // MDL-pinned, NtLockVirtualMemory-locked, and private CoW frames resident).
            if !inner.is_page_locked(va)
                && !pfn::is_pinned(pa / PAGE_SIZE as u64)
                && view::is_shared_frame(vad_copy, va, pa)
            {
                // Preserve per-page protection in `UserSwPte::Prototype` (`M-06`)
                // so `NtProtectVirtualMemory` restrictions survive working-set trim.
                let mm_prot = user_hw_to_mm(
                    arch_pt.logical_writable(pte),
                    arch_pt.executable(pte),
                    (pte & arch_pt.cow_bit()) != 0,
                );
                let proto = UserSwPte::Prototype {
                    proto_va: 0,
                    mm_prot,
                }
                .encode();
                let old = slot.swap(proto, Ordering::AcqRel);
                let dirty = share_write && arch_pt.dirty(old);
                let old_pa = arch_pt.addr(old);
                flush_lo = flush_lo.min(va);
                flush_hi = flush_hi.max(va + PAGE_SIZE as u64);
                batch[batch_len] = EvictEntry {
                    ca,
                    file_offset: offset + (va - vad_copy.start),
                    pa: old_pa,
                    dirty,
                };
                batch_len += 1;
                trimmed += 1;
                if batch_len == batch.len() {
                    flush_batch(
                        &batch,
                        &mut batch_len,
                        &mut flush_lo,
                        &mut flush_hi,
                        &mut dirtied_any,
                    );
                }
            }
            trimmed < target_pages
        });
    }
    flush_batch(
        &batch,
        &mut batch_len,
        &mut flush_lo,
        &mut flush_hi,
        &mut dirtied_any,
    );
    drop(inner);

    if trimmed > 0 {
        TRIMMED_PAGES.fetch_add(trimmed as u64, Ordering::Relaxed);
    }
    (trimmed, dirtied_any)
}

/// Candidate anonymous private page transitioned to `UserSwPte::Transition` and
/// PFN-pinned while its contents are written to a disk paging file.
#[derive(Clone, Copy)]
struct SwapCandidate {
    va: u64,
    pfn: u64,
    mm_prot: u8,
    trans_raw: u64,
    slot: Option<(u8, u32)>,
}

/// Swap out up to `target_pages` resident anonymous private pages in `space` to
/// an active disk paging file in contiguous clusters (`MiModifiedPageWriter`).
///
/// Three-phase race-free protocol:
/// 1. Under `space.lock()`: PFN-pin each frame, atomically replace its present
///    PTE with `UserSwPte::Transition`, and shoot down TLBs.
/// 2. Without `space.lock()`: allocate contiguous pagefile clusters and write
///    each cluster synchronously via `pagefile::write_cluster`.
/// 3. Under `space.lock()`: for each page whose PTE is STILL the exact same
///    `Transition` entry, install `UserSwPte::Pagefile`, unpin, and free the
///    frame; otherwise release the unused swap slot and unpin (preserving any
///    concurrent fault/write or deferred free).
pub fn swap_out_space(space: &AddressSpace, target_pages: usize, force_hot: bool) -> usize {
    if target_pages == 0 || !pagefile::has_pagefile() {
        return 0;
    }
    let _swap_guard = space.lock_swap();
    let arch_pt = arch::pt_arch();
    let mut swapped_total = 0usize;
    let mut cursor_va = 0u64;

    while swapped_total < target_pages {
        let want = (target_pages - swapped_total).min(pagefile::SWAP_WRITE_CLUSTER);
        let mut cands = [SwapCandidate {
            va: 0,
            pfn: 0,
            mm_prot: 0,
            trans_raw: 0,
            slot: None,
        }; pagefile::SWAP_WRITE_CLUSTER];
        let mut ncands = 0usize;

        // Phase 1: gather candidates under `space.lock()`.
        {
            let mut inner = space.lock();
            if inner.torn_down {
                break;
            }
            let mut flush_lo = u64::MAX;
            let mut flush_hi = 0u64;
            let mut dirty_ww = [(0u64, 0u64); pagefile::SWAP_WRITE_CLUSTER];
            let mut n_dirty_ww = 0usize;

            for vad in inner.vads.iter() {
                if ncands >= want {
                    break;
                }
                if !matches!(vad.kind, VadKind::Private) || vad.end <= cursor_va {
                    continue;
                }
                let scan_start = vad.start.max(cursor_va);
                let vad_start = vad.start;
                let vad_ww = vad.write_watch;
                let vad_end = vad.end;
                space.walk_ptes(scan_start, vad_end, |va, slot| {
                    if ncands >= want {
                        return false;
                    }
                    cursor_va = va + PAGE_SIZE as u64;
                    let pte = slot.load(Ordering::Relaxed);
                    if arch_pt.present(pte) && !inner.is_page_locked(va) {
                        if !force_hot && try_age_pte(space, va, pte) {
                            flush_lo = flush_lo.min(va);
                            flush_hi = flush_hi.max(va + PAGE_SIZE as u64);
                        } else {
                            let pa = arch_pt.addr(pte);
                            let pfn = pa / PAGE_SIZE as u64;
                            if !pfn::is_pinned(pfn) && pfn::pin_frame(pfn, false).is_ok() {
                                let mm_prot = user_hw_to_mm(
                                    arch_pt.logical_writable(pte),
                                    arch_pt.executable(pte),
                                    (pte & arch_pt.cow_bit()) != 0,
                                );
                                let trans_raw = UserSwPte::Transition { pfn, mm_prot }.encode();
                                let old = slot.swap(trans_raw, Ordering::AcqRel);
                                if vad_ww && arch_pt.dirty(old) {
                                    dirty_ww[n_dirty_ww] = (vad_start, va);
                                    n_dirty_ww += 1;
                                }
                                flush_lo = flush_lo.min(va);
                                flush_hi = flush_hi.max(va + PAGE_SIZE as u64);
                                cands[ncands] = SwapCandidate {
                                    va,
                                    pfn,
                                    mm_prot,
                                    trans_raw,
                                    slot: None,
                                };
                                ncands += 1;
                            }
                        }
                    }
                    ncands < want
                });
                if ncands < want {
                    cursor_va = cursor_va.max(vad_end);
                }
            }
            for &(vad_start, va) in &dirty_ww[..n_dirty_ww] {
                inner.record_write_watch(vad_start, va);
            }
            if flush_hi > flush_lo {
                arch::flush_tlb_range(
                    flush_lo,
                    ((flush_hi - flush_lo) / PAGE_SIZE as u64) as usize,
                );
            }
        }

        if ncands == 0 {
            break;
        }

        // Phase 2: write candidate clusters to disk without holding `space.lock()`.
        let mut written_any = false;
        let mut off = 0usize;
        while off < ncands {
            let Some((pf_idx, first_page, run_len)) = pagefile::alloc_cluster(ncands - off) else {
                break;
            };
            let mut pfns = [0u64; pagefile::SWAP_WRITE_CLUSTER];
            for k in 0..run_len {
                pfns[k] = cands[off + k].pfn;
            }
            let st = pagefile::write_cluster(pf_idx, first_page, &pfns[..run_len]);
            if !nt_error(st) {
                for k in 0..run_len {
                    cands[off + k].slot = Some((pf_idx, first_page + k as u32));
                }
                written_any = true;
            } else {
                for k in 0..run_len {
                    pagefile::free_slot(pf_idx, first_page + k as u32);
                }
            }
            off += run_len;
        }

        // Phase 3: install `UserSwPte::Pagefile` PTEs and reclaim frames.
        let mut round_swapped = 0usize;
        {
            let _inner = space.lock();
            for c in &cands[..ncands] {
                if let Some((pf_idx, pg_off)) = c.slot
                    && space.read_pte(c.va) == c.trans_raw
                {
                    let pf_pte = UserSwPte::Pagefile {
                        pf_index: pf_idx,
                        page_offset: pg_off,
                        mm_prot: c.mm_prot,
                    }
                    .encode();
                    if space.write_pte(c.va, pf_pte).is_ok() {
                        pfn::unpin_frame(c.pfn);
                        free_frames(c.pfn * PAGE_SIZE as u64, 1);
                        round_swapped += 1;
                        continue;
                    }
                }
                if let Some((pf_idx, pg_off)) = c.slot {
                    pagefile::free_slot(pf_idx, pg_off);
                }
                pfn::unpin_frame(c.pfn);
            }
        }
        swapped_total += round_swapped;
        if !written_any && round_swapped == 0 {
            break;
        }
    }

    if swapped_total > 0 {
        TRIMMED_PAGES.fetch_add(swapped_total as u64, Ordering::Relaxed);
    }
    swapped_total
}

/// Sweep all live user processes (mapped data-file views, anonymous private
/// pages when a paging file is active) and inactive system-cache views.
pub fn trim_pass(target_pages: usize, force_hot: bool) -> usize {
    let procs = cid::snapshot_user_processes();
    let mut total_trimmed = 0usize;
    let mut any_dirty = false;
    for proc_ref in &procs {
        if total_trimmed >= target_pages {
            break;
        }
        // SAFETY: `proc_ref` keeps `EPROCESS` alive.
        let Some(space) = (unsafe { process::address_space(proc_ref.body()) }) else {
            continue;
        };
        let (t, d) = trim_space(space, target_pages - total_trimmed, force_hot);
        total_trimmed += t;
        any_dirty |= d;
    }
    // Under memory pressure, also trim inactive system-cache views first, then
    // swap cold private anonymous pages out to any active disk paging file.
    if total_trimmed < target_pages && (force_hot || pfn::free_plus_standby() < LOW_WATER_FRAMES) {
        let views_trimmed = crate::cc::vacb::trim_inactive(4);
        total_trimmed += views_trimmed * 64;
    }
    if total_trimmed < target_pages && pagefile::has_pagefile() {
        for proc_ref in &procs {
            if total_trimmed >= target_pages {
                break;
            }
            // SAFETY: `proc_ref` keeps `EPROCESS` alive.
            let Some(space) = (unsafe { process::address_space(proc_ref.body()) }) else {
                continue;
            };
            total_trimmed += swap_out_space(space, target_pages - total_trimmed, force_hot);
        }
    }
    if any_dirty || pfn::modified_count() >= 64 {
        writer::kick();
    }
    total_trimmed
}

/// Called at `PASSIVE_LEVEL` (with no locks held) before faulting in a new page
/// when `free + standby` drops below `min_free`: trims mapped views, wakes the
/// mapped-page writer, and waits briefly for cleaned pages to land on `Standby`.
pub fn ensure_free_frames(min_free: u64) {
    if pfn::free_plus_standby() >= min_free {
        return;
    }
    for attempt in 0..16 {
        let trimmed = trim_pass(512, attempt > 0);
        if pfn::free_plus_standby() >= min_free {
            return;
        }
        if pfn::modified_count() > 0 {
            writer::kick();
            writer::wait_progress(-2_000_000); // up to 200 ms
        } else if trimmed == 0 {
            break;
        }
    }
}

fn trimmer_thread(_arg: usize) {
    loop {
        let avail = pfn::free_plus_standby();
        if avail < LOW_WATER_FRAMES {
            let _ = trim_pass(512, true);
        } else if avail < HIGH_WATER_FRAMES {
            let _ = trim_pass(128, false);
        }
        if pfn::modified_count() >= 64 {
            writer::kick();
        }
        // SAFETY: initialized in `init()`.
        unsafe {
            crate::ke::wait::wait(Some(TRIM_EVENT.0.get().cast()), Some(-5_000_000));
        }
    }
}
