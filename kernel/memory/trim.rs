//! Per-process working-set trimmer (`MiWorkingSetManager`): ages user-mode
//! hardware `Accessed` bits on mapped data-file views and demotes cold (or
//! under memory pressure, active) PTEs back to `UserSwPte::Prototype`, moving
//! clean unmapped frames to `Location::Standby` and dirty frames to
//! `Location::Modified` (waking the mapped-page writer).

use super::space::{AddressSpace, AddressSpaceInner};
use super::view::{self, UserSection};
use super::writer;
use super::{PAGE_SIZE, Pa, Pfn, free_frames, pagefile, pfn, section};
use crate::arch;
use crate::lib::memory::pfn::{Location, flag};
use crate::lib::memory::protect::user_hw_to_mm;
use crate::lib::memory::pt::Arch;
use crate::lib::memory::pte::{Proto, UserSwPte};
use crate::lib::memory::vad::VadKind;
use crate::process::cid;
use core::sync::atomic::{AtomicU64, Ordering};
use nk_ntabi::status::nt_error;

/// Minimum low-water threshold (`free + standby` frames) on small-RAM systems.
const MIN_LOW_WATER_FRAMES: u64 = 512; // 2 MiB
/// Maximum low-water threshold (`free + standby` frames) on large-RAM systems.
const MAX_LOW_WATER_FRAMES: u64 = 8192; // 32 MiB
/// Priority 16 (`LOW_REALTIME_PRIORITY`), matching Windows' balance set manager.
const TRIMMER_PRIORITY: u8 = 16;

/// RAM-proportional low-water threshold (`free + standby` frames, ~3.1% of
/// usable RAM clamped to `[2 MiB, 32 MiB]`) that triggers active trimming.
pub(crate) fn low_water_frames() -> u64 {
    (super::total_usable_frames() / 32).clamp(MIN_LOW_WATER_FRAMES, MAX_LOW_WATER_FRAMES)
}

/// RAM-proportional high-water threshold (`2 * low_water_frames`, clamped to
/// `[4 MiB, 64 MiB]`) for background working-set aging.
fn high_water_frames() -> u64 {
    (low_water_frames().saturating_mul(2)).clamp(MIN_LOW_WATER_FRAMES * 2, MAX_LOW_WATER_FRAMES * 2)
}

/// If `pte` has the hardware Accessed / Access Flag bit set (x86-64 bit 5,
/// arm64 AF bit 10), atomically clear it without clobbering concurrent
/// hardware Dirty bit updates and return `true`. On arm64 the next EL0 access
/// takes an Access Flag fault handled in `mm::vm::handle_user_fault`.
#[inline]
fn try_age_pte(inner: &AddressSpaceInner, va: u64, pte: u64) -> bool {
    let accessed = arch::PTE_ACCESSED_BIT;
    if (pte & accessed) != 0 {
        let _ = inner.fetch_and_pte(va, !accessed);
        true
    } else {
        false
    }
}

/// One page demoted from a user PTE back to `Prototype`, waiting for TLB
/// shootdown before its PFN share count is released to Standby/Modified/ModifiedNoWrite.
#[derive(Clone, Copy)]
struct EvictEntry<'a> {
    ca: Option<&'a section::CaRef>,
    page_idx: u64,
    pa: Pa,
    dirty: bool,
}

static TRIM_EVENT: crate::kcore::StaticEvent = crate::kcore::StaticEvent::new();
static STARTED: crate::lib::kcore::BootOnce<()> = crate::lib::kcore::BootOnce::new();
// ATOMIC(stat): cumulative trimmed page counter
static TRIMMED_PAGES: AtomicU64 = AtomicU64::new(0);
// ATOMIC(stat): round-robin PID cursor for fair working-set trimming across processes
static LAST_TRIM_PID: AtomicU64 = AtomicU64::new(0);

/// Start the working-set trimmer system thread. Called once during boot.
pub(crate) fn init() -> Result<(), &'static str> {
    if STARTED.try_init(()).is_err() {
        return Ok(());
    }
    let _ = TRIM_EVENT.init(crate::kcore::EventKind::Synchronization, false);
    crate::kcore::thread::create(
        trimmer_thread,
        0,
        TRIMMER_PRIORITY,
        crate::kcore::thread::ANYWHERE,
    )
    .map(|_| ())
}

/// Total user mapped pages demoted back to `Prototype` by the trimmer.
#[allow(dead_code)]
pub(crate) fn trimmed_pages() -> u64 {
    TRIMMED_PAGES.load(Ordering::Acquire)
}

/// Trim up to `target_pages` resident mapped section PTEs (`DataFile`,
/// `Pagefile`, and preferred-base `Image`) across `space` (`M-10`).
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
    let mut tlb = super::TlbBatch::for_space(inner.root());
    let mut batch = [EvictEntry {
        ca: None,
        page_idx: 0,
        pa: Pa::ZERO,
        dirty: false,
    }; 64];
    let mut batch_len = 0usize;

    let flush_batch = |batch: &[EvictEntry<'_>],
                       batch_len: &mut usize,
                       tlb: &mut super::TlbBatch,
                       dirtied_any: &mut bool| {
        tlb.flush();
        // TLB entries are now shot down across all CPUs; safe to move frames
        // to Standby/Modified/ModifiedNoWrite without risking stale-TLB writes.
        for entry in &batch[..*batch_len] {
            // SAFETY: TLBs were flushed above, so `entry.pa` is unmapped from the
            // user PTE whose prototype share count is being released.
            *dirtied_any |=
                unsafe { view::trim_proto_page(entry.ca, entry.page_idx, entry.pa, entry.dirty) };
        }
        *batch_len = 0;
    };

    for vad in inner.vad_iter() {
        if trimmed >= target_pages {
            break;
        }
        let VadKind::Mapped {
            offset,
            share_write,
            ..
        } = vad.kind
        else {
            continue;
        };
        let Some(sec_body) = inner.section_of(vad.start) else {
            continue;
        };
        let track_dirty =
            matches!(sec_body.user_section(), Some(UserSection::DataFile(_))) && share_write;
        let Some(ca) = view::section_backing_ca_ref(sec_body) else {
            continue;
        };

        let vad_copy = *vad;
        inner.walk_ptes(vad_copy.start, vad_copy.end, |va, slot| {
            if trimmed >= target_pages {
                return false;
            }
            let pte = slot.load(Ordering::Relaxed);
            if !arch_pt.present(pte) {
                return true;
            }
            if !force_hot && try_age_pte(&inner, va, pte) {
                // Two-hand clock aging: atomically cleared Accessed bit.
                tlb.note_page(va);
                return true;
            }
            let pa = arch_pt.addr(pte);
            // Only demote unpinned, unlocked shared prototype frames (leave
            // MDL-pinned, NtLockVirtualMemory-locked, relocated image, and
            // private CoW frames resident).
            if !inner.is_page_locked(va)
                && !pfn::is_pinned(pa.pfn())
                && view::is_shared_frame(&inner, vad_copy, va, pa)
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
                let dirty = track_dirty && arch_pt.dirty(old);
                let old_pa = arch_pt.addr(old);
                tlb.note_page(va);
                batch[batch_len] = EvictEntry {
                    ca: Some(ca),
                    page_idx: (offset + (va - vad_copy.start)) / PAGE_SIZE as u64,
                    pa: old_pa,
                    dirty,
                };
                batch_len += 1;
                trimmed += 1;
                if batch_len == batch.len() {
                    flush_batch(&batch, &mut batch_len, &mut tlb, &mut dirtied_any);
                }
            }
            trimmed < target_pages
        });
    }
    flush_batch(&batch, &mut batch_len, &mut tlb, &mut dirtied_any);
    drop(tlb);
    drop(inner);

    if trimmed > 0 {
        TRIMMED_PAGES.fetch_add(trimmed as u64, Ordering::Relaxed);
    }
    (trimmed, dirtied_any)
}

/// Candidate private, COW, or relocated-image page transitioned to
/// `UserSwPte::Transition` and PFN-pinned while its contents are written to a
/// disk paging file (or reused directly when `clean_reuse` is `true`).
struct SwapCandidate {
    va: u64,
    pin: pfn::FramePin,
    mm_prot: u8,
    trans_raw: u64,
    slot: Option<(u8, u32)>,
    clean_reuse: bool,
}

/// Swap out up to `target_pages` resident private, COW, or relocated-image user
/// pages in `space` to an active disk paging file in contiguous clusters
/// (`MiModifiedPageWriter`). Clean pages that retained their paging-file slot
/// from a prior read-only swap-in are evicted with zero disk I/O.
///
/// Three-phase race-free protocol:
/// 1. Under `space.lock()`: PFN-pin each unpinned private frame, atomically
///    replace its present PTE with `UserSwPte::Transition`, check whether a
///    clean retained swap slot can be reused, and shoot down TLBs.
/// 2. Without `space.lock()`: allocate contiguous pagefile clusters and write
///    only dirty/new candidates via `pagefile::write_cluster`.
/// 3. Under `space.lock()`: for each page whose PTE is STILL the exact same
///    `Transition` entry, install `UserSwPte::Pagefile`, clear its PFN private
///    tag, unpin, and free the frame; otherwise release any newly allocated
///    unused swap slot and unpin.
pub(crate) fn swap_out_space(space: &AddressSpace, target_pages: usize, force_hot: bool) -> usize {
    if target_pages == 0 || !pagefile::has_pagefile() {
        return 0;
    }
    crate::kcore::seh::drop_on_unwind(space.lock_swap(), |_| {
        let arch_pt = arch::pt_arch();
        let mut swapped_total = 0usize;
        let mut cursor_va = 0u64;

        while swapped_total < target_pages {
            let want = (target_pages - swapped_total).min(pagefile::SWAP_WRITE_CLUSTER);
            let mut cands: [Option<SwapCandidate>; pagefile::SWAP_WRITE_CLUSTER] =
                [const { None }; pagefile::SWAP_WRITE_CLUSTER];
            let mut ncands = 0usize;
            let mut stale_slots = [(0u8, 0u32); pagefile::SWAP_WRITE_CLUSTER];
            let mut n_stale = 0usize;

            // Phase 1: gather private, COW, and relocated-image candidates under `space.lock()`.
            {
                let mut inner = space.lock();
                if inner.torn_down {
                    break;
                }
                let mut tlb = super::TlbBatch::for_space(inner.root());
                let mut dirty_ww = [(0u64, 0u64); pagefile::SWAP_WRITE_CLUSTER];
                let mut n_dirty_ww = 0usize;

                for vad in inner.vad_iter() {
                    if ncands >= want {
                        break;
                    }
                    if vad.end <= cursor_va {
                        continue;
                    }
                    let vad_copy = *vad;
                    let is_mapped = matches!(vad_copy.kind, VadKind::Mapped { .. });
                    let scan_start = vad_copy.start.max(cursor_va);
                    let vad_start = vad_copy.start;
                    let vad_ww = vad_copy.write_watch;
                    let vad_end = vad_copy.end;
                    inner.walk_ptes(scan_start, vad_end, |va, slot| {
                        if ncands >= want {
                            return false;
                        }
                        cursor_va = va + PAGE_SIZE as u64;
                        let pte = slot.load(Ordering::Relaxed);
                        if arch_pt.present(pte) && !inner.is_page_locked(va) {
                            let pa = arch_pt.addr(pte);
                            // For mapped VADs, only swap out private COW or
                            // relocated-image pages (shared prototype frames are
                            // handled by `trim_space`).
                            if is_mapped && view::is_shared_frame(&inner, vad_copy, va, pa) {
                                return true;
                            }
                            if !force_hot && try_age_pte(&inner, va, pte) {
                                tlb.note_page(va);
                            } else {
                                let pfn = pa.pfn();
                                if let Some(pin) =
                                    pfn::FramePin::try_present_if_unpinned(&inner, va, false)
                                {
                                    let mm_prot = user_hw_to_mm(
                                        arch_pt.logical_writable(pte),
                                        arch_pt.executable(pte),
                                        (pte & arch_pt.cow_bit()) != 0,
                                    );
                                    let trans_raw = UserSwPte::Transition { pfn, mm_prot }.encode();
                                    let old = slot.swap(trans_raw, Ordering::AcqRel);
                                    let hw_dirty = arch_pt.dirty(old);
                                    if vad_ww && hw_dirty {
                                        dirty_ww[n_dirty_ww] = (vad_start, va);
                                        n_dirty_ww += 1;
                                    }
                                    let retained = pfn::private_swap_slot(pfn, space.root(), va);
                                    let (cand_slot, clean_reuse) =
                                        if !hw_dirty && let Some(prev_slot) = retained {
                                            (Some(prev_slot), true)
                                        } else {
                                            if let Some(prev_slot) = retained {
                                                let _ = pfn::clear_private_user(pfn);
                                                pfn::tag_private_user(pfn, space.root(), va, None);
                                                stale_slots[n_stale] = prev_slot;
                                                n_stale += 1;
                                            }
                                            (None, false)
                                        };
                                    tlb.note_page(va);
                                    cands[ncands] = Some(SwapCandidate {
                                        va,
                                        pin,
                                        mm_prot,
                                        trans_raw,
                                        slot: cand_slot,
                                        clean_reuse,
                                    });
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
                drop(tlb);
            }

            for &(pf_idx, pg_off) in &stale_slots[..n_stale] {
                pagefile::free_slot(pf_idx, pg_off);
            }

            if ncands == 0 {
                break;
            }

            // Phase 2: write only dirty/new candidates to disk without holding
            // `space.lock()`. Clean candidates with retained slots skip I/O.
            let mut dirty_indices = [0usize; pagefile::SWAP_WRITE_CLUSTER];
            let mut n_dirty = 0usize;
            for (idx, cand) in cands[..ncands].iter().enumerate() {
                if let Some(c) = cand
                    && !c.clean_reuse
                {
                    dirty_indices[n_dirty] = idx;
                    n_dirty += 1;
                }
            }
            let mut written_any = false;
            let mut off = 0usize;
            while off < n_dirty {
                let Some((pf_idx, first_page, run_len)) = pagefile::alloc_cluster(n_dirty - off)
                else {
                    break;
                };
                let mut pfns = [Pfn::ZERO; pagefile::SWAP_WRITE_CLUSTER];
                for k in 0..run_len {
                    let ci = dirty_indices[off + k];
                    pfns[k] = cands[ci].as_ref().map_or(Pfn::ZERO, |c| c.pin.pfn());
                }
                let st = pagefile::write_cluster(pf_idx, first_page, &pfns[..run_len]);
                if !nt_error(st) {
                    for (k, &ci) in (0u32..).zip(&dirty_indices[off..off + run_len]) {
                        if let Some(c) = cands[ci].as_mut() {
                            c.slot = Some((pf_idx, first_page + k));
                        }
                    }
                    written_any = true;
                } else {
                    for (k, _) in (0u32..).zip(0..run_len) {
                        pagefile::free_slot(pf_idx, first_page + k);
                    }
                }
                off += run_len;
            }

            // Phase 3: install `UserSwPte::Pagefile` PTEs and reclaim frames.
            let mut round_swapped = 0usize;
            let mut free_after_lock = [(0u8, 0u32); pagefile::SWAP_WRITE_CLUSTER];
            let mut n_free_after = 0usize;
            {
                let mut inner = space.lock();
                for cand in &mut cands[..ncands] {
                    let Some(c) = cand.take() else {
                        continue;
                    };
                    if let Some((pf_idx, pg_off)) = c.slot
                        && inner.read_pte(c.va) == c.trans_raw
                    {
                        let pf_pte = UserSwPte::Pagefile {
                            pf_index: pf_idx,
                            page_offset: pg_off,
                            mm_prot: c.mm_prot,
                        }
                        .encode();
                        if inner.write_pte(c.va, pf_pte).is_ok() {
                            let pfn = c.pin.pfn();
                            let pa = c.pin.pa();
                            // Detach private tag & retained slot (now owned by
                            // `pf_pte` rather than the RAM frame) before freeing.
                            let _ = pfn::clear_private_user(pfn);
                            drop(c.pin);
                            // SAFETY: physical frames are unmapped and no longer referenced.
                            unsafe { free_frames(pa, 1) };
                            round_swapped += 1;
                            continue;
                        }
                    }
                    if !c.clean_reuse
                        && let Some((pf_idx, pg_off)) = c.slot
                    {
                        free_after_lock[n_free_after] = (pf_idx, pg_off);
                        n_free_after += 1;
                    }
                    drop(c.pin);
                }
            }
            for &(pf_idx, pg_off) in &free_after_lock[..n_free_after] {
                pagefile::free_slot(pf_idx, pg_off);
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
    })
}

/// Swap out up to `target_pages` unmapped `PagefileBacking` prototype frames
/// sitting on `Location::ModifiedNoWrite` to an active disk paging file
/// (`Proto::Transition(pfn)` -> `Proto::Pagefile { pf_index, page_offset }`),
/// freeing their physical frames back to the allocator (`M-10`).
pub(crate) fn swap_out_pagefile_sections(target_pages: usize) -> usize {
    if target_pages == 0 || !pagefile::has_pagefile() {
        return 0;
    }
    struct PfSwapCand {
        ca: section::FlushHold,
        ss: section::SubsectionHold,
        pg_idx: usize,
        pfn: Pfn,
        slot: Option<(u8, u32)>,
    }

    let mut swapped_total = 0usize;
    while swapped_total < target_pages {
        let want = (target_pages - swapped_total).min(pagefile::SWAP_WRITE_CLUSTER);
        let mut cands: [Option<PfSwapCand>; pagefile::SWAP_WRITE_CLUSTER] =
            [const { None }; pagefile::SWAP_WRITE_CLUSTER];
        let mut ncands = 0usize;

        // Phase 1: gather unmapped `Pagefile` prototype frames under `pfn::lock()`.
        {
            let mut g = pfn::lock();
            let max_scan = pfn::frames(&mut g)
                .db
                .count(Location::ModifiedNoWrite)
                .raw();
            for _ in 0..max_scan {
                if ncands >= want {
                    break;
                }
                let Some((head_pfn, backing)) = pfn::frames(&mut g).db.first_modified_no_write()
                else {
                    break;
                };
                let (ss_ptr, pg_idx) = section::locate_proto(backing);
                // SAFETY: resident prototype frame keeps `ss_ptr` and `ca` live.
                let ss = unsafe { &*ss_ptr };
                // SAFETY: as above.
                let ca = unsafe { &*ss.ca };
                let e = *pfn::frames(&mut g).db.get(head_pfn);
                let ca_closing = ca.section_refs.read(&g) == 0 && ca.mapped_views.read(&g) == 0;
                if !ca.is_pagefile(&g)
                    || ca_closing
                    || e.has(flag::WRITE_IN_PROGRESS)
                    || e.has(flag::READ_IN_PROGRESS)
                    || !matches!(
                        Proto::decode(ss.protos[pg_idx].read(&g)),
                        Proto::Transition(f) if f == head_pfn
                    )
                {
                    pfn::frames(&mut g).db.rotate_modified_no_write(head_pfn);
                    continue;
                }
                // Clear `MODIFIED` when starting the disk write so any
                // concurrent fault/write during Phase 2 re-sets `MODIFIED`
                // and prevents Phase 3 from evicting fresh RAM writes behind
                // a stale disk copy.
                if pfn::frames(&mut g).db.begin_write(head_pfn, true).is_err() {
                    pfn::frames(&mut g).db.rotate_modified_no_write(head_pfn);
                    continue;
                }
                let ca_hold = section::FlushHold::acquire_locked(ca, &mut g);
                let ss_hold = section::SubsectionHold::from_locked(ss, &mut g);
                cands[ncands] = Some(PfSwapCand {
                    ca: ca_hold,
                    ss: ss_hold,
                    pg_idx,
                    pfn: head_pfn,
                    slot: None,
                });
                ncands += 1;
            }
        }

        if ncands == 0 {
            break;
        }

        // Phase 2: write candidate frames to disk paging file without `pfn::lock()`.
        let mut written_any = false;
        let mut off = 0usize;
        while off < ncands {
            let Some((pf_idx, first_page, run_len)) = pagefile::alloc_cluster(ncands - off) else {
                break;
            };
            let mut pfns = [Pfn::ZERO; pagefile::SWAP_WRITE_CLUSTER];
            for k in 0..run_len {
                pfns[k] = cands[off + k].as_ref().map_or(Pfn::ZERO, |c| c.pfn);
            }
            let st = pagefile::write_cluster(pf_idx, first_page, &pfns[..run_len]);
            if !nt_error(st) {
                for (k, cand) in (0u32..).zip(&mut cands[off..off + run_len]) {
                    if let Some(c) = cand.as_mut() {
                        c.slot = Some((pf_idx, first_page + k));
                    }
                }
                written_any = true;
            } else {
                for (k, _) in (0u32..).zip(0..run_len) {
                    pagefile::free_slot(pf_idx, first_page + k);
                }
            }
            off += run_len;
        }

        // Phase 3: install `Proto::Pagefile` and release physical frames under `pfn::lock()`.
        let mut round_swapped = 0usize;
        let mut unused_slots = [(0u8, 0u32); pagefile::SWAP_WRITE_CLUSTER];
        let mut n_unused = 0usize;
        {
            let mut g = pfn::lock();
            for slot in &mut cands[..ncands] {
                let Some(c) = slot.take() else {
                    continue;
                };
                let ss = c.ss.as_ref();
                let ca = c.ca.as_ref();
                let proto = &ss.protos[c.pg_idx];
                let ca_closing = ca.section_refs.read(&g) == 0 && ca.mapped_views.read(&g) == 0;
                let e_now = {
                    let db = &mut pfn::frames(&mut g).db;
                    db.finish_write(c.pfn, false);
                    *db.get(c.pfn)
                };
                let is_our_transition = e_now.share_count() == 0
                    && e_now.ref_count() == 1
                    && matches!(
                        Proto::decode(proto.read(&g)),
                        Proto::Transition(f) if f == c.pfn
                    );
                let will_evict = !ca_closing
                    && !e_now.has(flag::MODIFIED)
                    && is_our_transition
                    && c.slot.is_some();
                // Any still-live pagefile page that is NOT evicted to disk
                // keeps its sole authoritative copy in RAM: restore `MODIFIED`
                // BEFORE `dereference` so it returns to `ModifiedNoWrite` (not
                // `Standby`) even if a concurrent read-only mapper later drops
                // the last share count.
                if !ca_closing && !will_evict {
                    pfn::frames(&mut g).db.mark_modified(c.pfn);
                }
                pfn::frames(&mut g).db.dereference(c.pfn, true, false).ok();
                if ca_closing && is_our_transition {
                    // Section was torn down while Phase 2 was in flight: drop
                    // the RAM frame and discard the swap slot instead of
                    // installing `Proto::Pagefile` on a dying subsection.
                    if let Ok((_, orig)) = pfn::frames(&mut g).db.release(c.pfn) {
                        pfn::give_back_released(&mut g, c.pfn);
                        proto.set(&mut g, orig);
                        section::page_left(&mut g, ss);
                    }
                    if let Some(slot) = c.slot {
                        unused_slots[n_unused] = slot;
                        n_unused += 1;
                    }
                } else if will_evict && let Some((pf_idx, pg_off)) = c.slot {
                    if pfn::frames(&mut g).db.release(c.pfn).is_ok() {
                        pfn::give_back_released(&mut g, c.pfn);
                        proto.set(
                            &mut g,
                            Proto::Pagefile {
                                pf_index: pf_idx,
                                page_offset: pg_off,
                            }
                            .encode(),
                        );
                        ss.swapped.update(&mut g, |s| s + 1);
                        section::page_left(&mut g, ss);
                        round_swapped += 1;
                    } else {
                        pfn::frames(&mut g).db.mark_modified_relist(c.pfn, true);
                        unused_slots[n_unused] = (pf_idx, pg_off);
                        n_unused += 1;
                    }
                } else if let Some(slot) = c.slot {
                    unused_slots[n_unused] = slot;
                    n_unused += 1;
                }
                c.ss.release_locked(&mut g);
                c.ca.release_locked(&mut g);
            }
        }
        for &(pf_idx, pg_off) in &unused_slots[..n_unused] {
            pagefile::free_slot(pf_idx, pg_off);
        }
        section::reap();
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

/// Visit live user processes starting after `start_pid` and wrapping around
/// so working-set trimming advances fairly across processes instead of always
/// draining the lowest PID first.
fn for_each_user_process_rotating(
    start_pid: u64,
    mut f: impl FnMut(&crate::object::object::ObRef<crate::process::process::Process>) -> bool,
) -> u64 {
    let mut last_pid = start_pid;
    let mut stopped = false;
    cid::for_each_user_process(|proc_ref| {
        let pid = proc_ref.pid();
        if pid <= start_pid {
            return true;
        }
        last_pid = pid;
        if !f(proc_ref) {
            stopped = true;
            return false;
        }
        true
    });
    if !stopped {
        cid::for_each_user_process(|proc_ref| {
            let pid = proc_ref.pid();
            if pid > start_pid {
                return false;
            }
            last_pid = pid;
            f(proc_ref)
        });
    }
    last_pid
}

/// Sweep all live user processes (mapped views, private/COW/relocated pages,
/// and unmapped pagefile sections when a paging file is active) and inactive
/// system-cache views.
pub(crate) fn trim_pass(target_pages: usize, force_hot: bool) -> usize {
    let mut total_trimmed = 0usize;
    let mut any_dirty = false;
    let start_pid = LAST_TRIM_PID.load(Ordering::Relaxed);
    let next_pid = for_each_user_process_rotating(start_pid, |proc_ref| {
        if total_trimmed >= target_pages {
            return false;
        }
        if let Some(space) = proc_ref.space() {
            let (t, d) = trim_space(space, target_pages - total_trimmed, force_hot);
            total_trimmed += t;
            any_dirty |= d;
        }
        total_trimmed < target_pages
    });
    LAST_TRIM_PID.store(next_pid, Ordering::Relaxed);
    // Under memory pressure, also trim inactive system-cache views first, then
    // swap unmapped pagefile-section frames and cold private/COW/relocated pages
    // out to any active disk paging file.
    if total_trimmed < target_pages && (force_hot || pfn::free_plus_standby() < low_water_frames())
    {
        let views_trimmed = crate::cache::vacb::trim_inactive(4);
        total_trimmed += views_trimmed * 64;
    }
    if total_trimmed < target_pages && pagefile::has_pagefile() {
        total_trimmed += swap_out_pagefile_sections(target_pages - total_trimmed);
        if total_trimmed < target_pages {
            let _ = for_each_user_process_rotating(start_pid, |proc_ref| {
                if total_trimmed >= target_pages {
                    return false;
                }
                if let Some(space) = proc_ref.space() {
                    total_trimmed += swap_out_space(space, target_pages - total_trimmed, force_hot);
                }
                total_trimmed < target_pages
            });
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
pub(crate) fn ensure_free_frames(min_free: u64) {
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
        let low = low_water_frames();
        let high = high_water_frames();
        if avail < low {
            let _ = trim_pass(512, true);
        } else if avail < high {
            let _ = trim_pass(128, false);
        }
        if pfn::modified_count() >= 64 {
            writer::kick();
        }
        TRIM_EVENT.get().wait(Some(-5_000_000));
    }
}
