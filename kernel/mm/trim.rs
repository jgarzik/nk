//! Per-process working-set trimmer (`MiWorkingSetManager`): ages user-mode
//! hardware `Accessed` bits on mapped data-file views and demotes cold (or
//! under memory pressure, active) PTEs back to `UserSwPte::Prototype`, moving
//! clean unmapped frames to `Location::Standby` and dirty frames to
//! `Location::Modified` (waking the mapped-page writer).

use super::space::{AddressSpace, AddressSpaceInner};
use super::view::{self, UserSection};
use super::writer;
use super::{PAGE_SIZE, free_frames, pagefile, pfn, section};
use crate::arch;
use crate::ps::{cid, process};
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use nk_mm::pfn::{Location, flag};
use nk_mm::protect::user_hw_to_mm;
use nk_mm::pt::Arch;
use nk_mm::pte::{Proto, UserSwPte};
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
struct EvictEntry {
    ca: *mut section::ControlArea,
    page_idx: u64,
    pa: u64,
    dirty: bool,
}

struct TrimEvent(UnsafeCell<MaybeUninit<KEVENT>>);

// SAFETY: initialized once in `init()` before starting the trimmer thread.
unsafe impl Sync for TrimEvent {}

static TRIM_EVENT: TrimEvent = TrimEvent(UnsafeCell::new(MaybeUninit::uninit()));
// ATOMIC(debt(BootOnce)): one-shot working-set trimmer startup latch
static STARTED: AtomicBool = AtomicBool::new(false);
// ATOMIC(stat): cumulative trimmed page counter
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
    let mut flush_lo = u64::MAX;
    let mut flush_hi = 0u64;
    let mut batch = [EvictEntry {
        ca: core::ptr::null_mut(),
        page_idx: 0,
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
        // to Standby/Modified/ModifiedNoWrite without risking stale-TLB writes.
        for entry in &batch[..*batch_len] {
            // SAFETY: `inner` holds `space.lock()`, keeping each VAD's section
            // and `ControlArea` alive, and TLBs were flushed above.
            *dirtied_any |=
                unsafe { view::trim_proto_page(entry.ca, entry.page_idx, entry.pa, entry.dirty) };
        }
        *batch_len = 0;
    };

    for vad in inner.vads.iter() {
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
        let ca = view::section_backing_ca_ref(sec_body);
        if ca.is_null() {
            continue;
        }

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
                flush_lo = flush_lo.min(va);
                flush_hi = flush_hi.max(va + PAGE_SIZE as u64);
                return true;
            }
            let pa = arch_pt.addr(pte);
            // Only demote unpinned, unlocked shared prototype frames (leave
            // MDL-pinned, NtLockVirtualMemory-locked, relocated image, and
            // private CoW frames resident).
            if !inner.is_page_locked(va)
                && !pfn::is_pinned(pa / PAGE_SIZE as u64)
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
                flush_lo = flush_lo.min(va);
                flush_hi = flush_hi.max(va + PAGE_SIZE as u64);
                batch[batch_len] = EvictEntry {
                    ca,
                    page_idx: (offset + (va - vad_copy.start)) / PAGE_SIZE as u64,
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
struct SwapCandidate {
    va: u64,
    pin: pfn::FramePin,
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
    crate::ke::seh::drop_on_unwind(space.lock_swap(), |_| {
        let arch_pt = arch::pt_arch();
        let mut swapped_total = 0usize;
        let mut cursor_va = 0u64;

        while swapped_total < target_pages {
            let want = (target_pages - swapped_total).min(pagefile::SWAP_WRITE_CLUSTER);
            let mut cands: [Option<SwapCandidate>; pagefile::SWAP_WRITE_CLUSTER] =
                [const { None }; pagefile::SWAP_WRITE_CLUSTER];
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
                    inner.walk_ptes(scan_start, vad_end, |va, slot| {
                        if ncands >= want {
                            return false;
                        }
                        cursor_va = va + PAGE_SIZE as u64;
                        let pte = slot.load(Ordering::Relaxed);
                        if arch_pt.present(pte) && !inner.is_page_locked(va) {
                            if !force_hot && try_age_pte(&inner, va, pte) {
                                flush_lo = flush_lo.min(va);
                                flush_hi = flush_hi.max(va + PAGE_SIZE as u64);
                            } else {
                                let pa = arch_pt.addr(pte);
                                let pfn = pa / PAGE_SIZE as u64;
                                if let Some(pin) = pfn::FramePin::try_if_unpinned(pfn, false) {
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
                                    cands[ncands] = Some(SwapCandidate {
                                        va,
                                        pin,
                                        mm_prot,
                                        trans_raw,
                                        slot: None,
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
                let Some((pf_idx, first_page, run_len)) = pagefile::alloc_cluster(ncands - off)
                else {
                    break;
                };
                let mut pfns = [0u64; pagefile::SWAP_WRITE_CLUSTER];
                for k in 0..run_len {
                    pfns[k] = cands[off + k].as_ref().map_or(0, |c| c.pin.pfn());
                }
                let st = pagefile::write_cluster(pf_idx, first_page, &pfns[..run_len]);
                if !nt_error(st) {
                    for k in 0..run_len {
                        if let Some(c) = cands[off + k].as_mut() {
                            c.slot = Some((pf_idx, first_page + k as u32));
                        }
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
                            let pa = c.pin.pa();
                            drop(c.pin);
                            // SAFETY: physical frames are unmapped and no longer referenced.
                            unsafe { free_frames(pa, 1) };
                            round_swapped += 1;
                            continue;
                        }
                    }
                    if let Some((pf_idx, pg_off)) = c.slot {
                        pagefile::free_slot(pf_idx, pg_off);
                    }
                    drop(c.pin);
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
    })
}

/// Swap out up to `target_pages` unmapped `PagefileBacking` prototype frames
/// sitting on `Location::ModifiedNoWrite` to an active disk paging file
/// (`Proto::Transition(pfn)` -> `Proto::Pagefile { pf_index, page_offset }`),
/// freeing their physical frames back to the allocator (`M-10`).
pub fn swap_out_pagefile_sections(target_pages: usize) -> usize {
    if target_pages == 0 || !pagefile::has_pagefile() {
        return 0;
    }
    #[derive(Clone, Copy)]
    struct PfSwapCand {
        ca: *mut section::ControlArea,
        ss: *mut section::Subsection,
        pg_idx: usize,
        pfn: u64,
        slot: Option<(u8, u32)>,
    }

    let mut swapped_total = 0usize;
    while swapped_total < target_pages {
        let want = (target_pages - swapped_total).min(pagefile::SWAP_WRITE_CLUSTER);
        let mut cands = [PfSwapCand {
            ca: core::ptr::null_mut(),
            ss: core::ptr::null_mut(),
            pg_idx: 0,
            pfn: 0,
            slot: None,
        }; pagefile::SWAP_WRITE_CLUSTER];
        let mut ncands = 0usize;

        // Phase 1: gather unmapped `Pagefile` prototype frames under `pfn::lock()`.
        {
            let mut g = pfn::lock();
            let max_scan = pfn::frames(&mut g).db.count(Location::ModifiedNoWrite);
            for _ in 0..max_scan {
                if ncands >= want {
                    break;
                }
                let Some((head_pfn, pte, original)) =
                    pfn::frames(&mut g).db.first_modified_no_write()
                else {
                    break;
                };
                let (ss_ptr, pg_idx) = section::locate_proto(original, pte);
                // SAFETY: resident prototype frame keeps `ss_ptr` and `ca` live.
                let ss = unsafe { &*ss_ptr };
                let ca_ptr = ss.ca;
                // SAFETY: as above.
                let ca = unsafe { &*ca_ptr };
                let e = *pfn::frames(&mut g).db.get(head_pfn);
                if !ca.is_pagefile(&g)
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
                if pfn::frames(&mut g).db.reference(head_pfn).is_err() {
                    pfn::frames(&mut g).db.rotate_modified_no_write(head_pfn);
                    continue;
                }
                pfn::frames(&mut g).db.get_mut(head_pfn).flags |= flag::WRITE_IN_PROGRESS;
                ca.flushes.update(&mut g, |f| f + 1);
                ss.views.update(&mut g, |v| v + 1);
                cands[ncands] = PfSwapCand {
                    ca: ca_ptr,
                    ss: ss_ptr,
                    pg_idx,
                    pfn: head_pfn,
                    slot: None,
                };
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

        // Phase 3: install `Proto::Pagefile` and release physical frames under `pfn::lock()`.
        let mut round_swapped = 0usize;
        let mut unused_slots = [(0u8, 0u32); pagefile::SWAP_WRITE_CLUSTER];
        let mut n_unused = 0usize;
        {
            let mut g = pfn::lock();
            for c in &cands[..ncands] {
                // SAFETY: pinned by `ca.flushes` and `ss.views` until released below.
                let ss = unsafe { &*c.ss };
                // SAFETY: as above.
                let ca = unsafe { &*c.ca };
                let proto = &ss.protos[c.pg_idx];
                let e_now = {
                    let db = &mut pfn::frames(&mut g).db;
                    db.get_mut(c.pfn).flags &= !flag::WRITE_IN_PROGRESS;
                    *db.get(c.pfn)
                };
                let can_evict = c.slot.is_some()
                    && e_now.share_count == 0
                    && e_now.ref_count == 1
                    && matches!(
                        Proto::decode(proto.read(&g)),
                        Proto::Transition(f) if f == c.pfn
                    );
                let _ = pfn::frames(&mut g).db.dereference(c.pfn, true, false);
                if can_evict && let Some((pf_idx, pg_off)) = c.slot {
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
                        unused_slots[n_unused] = (pf_idx, pg_off);
                        n_unused += 1;
                    }
                } else if let Some(slot) = c.slot {
                    unused_slots[n_unused] = slot;
                    n_unused += 1;
                }
                ss.views.update(&mut g, |v| v.saturating_sub(1));
                ca.flushes.update(&mut g, |f| f.saturating_sub(1));
                section::unused_subsection(&mut g, ss);
                section::check(&mut g, ca);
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

/// Sweep all live user processes (mapped views, anonymous private pages, and
/// unmapped pagefile sections when a paging file is active) and inactive
/// system-cache views.
pub fn trim_pass(target_pages: usize, force_hot: bool) -> usize {
    let mut total_trimmed = 0usize;
    let mut any_dirty = false;
    cid::for_each_user_process(|proc_ref| {
        if total_trimmed >= target_pages {
            return false;
        }
        // SAFETY: `proc_ref` keeps `EPROCESS` alive.
        if let Some(space) = unsafe { process::address_space(proc_ref.as_ptr()) } {
            let (t, d) = trim_space(space, target_pages - total_trimmed, force_hot);
            total_trimmed += t;
            any_dirty |= d;
        }
        total_trimmed < target_pages
    });
    // Under memory pressure, also trim inactive system-cache views first, then
    // swap unmapped pagefile-section frames and cold private anonymous pages out
    // to any active disk paging file.
    if total_trimmed < target_pages && (force_hot || pfn::free_plus_standby() < LOW_WATER_FRAMES) {
        let views_trimmed = crate::cc::vacb::trim_inactive(4);
        total_trimmed += views_trimmed * 64;
    }
    if total_trimmed < target_pages && pagefile::has_pagefile() {
        total_trimmed += swap_out_pagefile_sections(target_pages - total_trimmed);
        if total_trimmed < target_pages {
            cid::for_each_user_process(|proc_ref| {
                if total_trimmed >= target_pages {
                    return false;
                }
                // SAFETY: `proc_ref` keeps `EPROCESS` alive.
                if let Some(space) = unsafe { process::address_space(proc_ref.as_ptr()) } {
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
