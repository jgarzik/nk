//! The page-frame-number database (`crate::lib::memory::pfn`) and the frame
//! bitmap beside it, behind one lock.
//!
//! The bitmap hands out frames, contiguous runs included; the database
//! records what each frame is. A frame the kernel takes (pool, stacks,
//! page tables, driver images) is active and owned by no section; a page
//! of a file is owned by its prototype PTE and lives on the lists when
//! nothing maps it. When the bitmap has no frame left, the oldest
//! standby page is taken from its file.
//!
//! The database is allocated once, at boot, from the bitmap: one entry
//! per frame up to the highest usable one.

use super::{Pa, PageCount, Pfn, phys_to_virt};
use crate::kcore::spinlock::Guard as LockGuard;
use crate::kcore::{Rank, SpinLock};
use crate::lib::kcore::CachePadded;
use crate::lib::memory::frames::{FrameBitmap, Within};
use crate::lib::memory::pfn::{Location, PfnDb, PfnEntry};
use crate::lib::memory::pt::Arch as _;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// Number of per-CPU single-frame cache shards (one cache line per shard).
const FRAME_SHARDS: usize = 16;
/// Maximum frames cached per shard magazine.
const MAG_CAP: usize = 32;
/// Batch size refilled/spilled between a shard magazine and global `PFN`.
const MAG_BATCH: usize = 16;
/// Emergency physical frames reserved exclusively for paging-path writeout/readin.
pub(crate) const PAGING_FRAME_RESERVE: usize = 32;

/// Per-CPU single-frame magazine storing kernel-allocated (`Active`) PFNs so
/// single-frame alloc/free bypasses the global `PFN` lock on the hot path.
struct FrameMagazine {
    pfns: [Pfn; MAG_CAP],
    len: usize,
}

impl FrameMagazine {
    const fn new() -> Self {
        Self {
            pfns: [Pfn::ZERO; MAG_CAP],
            len: 0,
        }
    }
}

static FRAME_MAGS: [CachePadded<SpinLock<FrameMagazine>>; FRAME_SHARDS] =
    [const { CachePadded::new(SpinLock::new(Rank::FrameCache, FrameMagazine::new())) };
        FRAME_SHARDS];
// ATOMIC(stat): total frames currently sitting in per-CPU `FRAME_MAGS`
static CACHED_FRAMES: AtomicU64 = AtomicU64::new(0);
// ATOMIC(protocol(PFN Fast Frame Cache)): live non-prototype FramePin count; fast-path free requires 0
static ACTIVE_KERNEL_PINS: AtomicU32 = AtomicU32::new(0);

/// The allocator and the database.
pub(crate) struct Frames {
    pub bitmap: FrameBitmap<'static>,
    pub db: PfnDb<'static>,
    /// Emergency frames reserved for paging-path allocations under OOM.
    reserve: [Pfn; PAGING_FRAME_RESERVE],
    reserve_len: usize,
}

/// Guards every PFN entry, the page lists, the frame bitmap, and what
/// `lib/mm` and `doc/LOCKING.md` say `Rank::Pfn` guards.
static PFN: SpinLock<Option<Frames>> = SpinLock::new(Rank::Pfn, None);

/// Lock witness tag for [`PFN`] (`Rank::Pfn`).
pub(crate) struct PfnLock;

/// The lock held: the allocator and the database.
///
/// Private newtype over `LockGuard` so safe code cannot forge a `PfnLock`
/// witness by locking a separate `SpinLock<Option<Frames>>`.
#[must_use = "dropping the guard immediately releases the PFN lock"]
pub(crate) struct Guard(LockGuard<'static, Option<Frames>>);

impl core::ops::Deref for Guard {
    type Target = Option<Frames>;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl core::ops::DerefMut for Guard {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

// SAFETY: `Guard` can only be constructed by [`lock`], which exclusively locks
// the private singleton `PFN`.
unsafe impl crate::lib::kcore::LockRead<PfnLock> for Guard {}
// SAFETY: as above.
unsafe impl crate::lib::kcore::LockWrite<PfnLock> for Guard {}

/// Take the PFN lock. Stops the system if called before [`init`].
pub(crate) fn lock() -> Guard {
    Guard(PFN.lock())
}

/// What the lock guards, once [`init`] has run.
pub(crate) fn frames(guard: &mut Guard) -> &mut Frames {
    match guard.as_mut() {
        Some(frames) => frames,
        None => crate::debug::bugcheck(format_args!("the PFN database is used before it exists")),
    }
}

/// Build the database over the `nframes` frames `bitmap` tracks, in
/// frames taken from `bitmap`, and put both behind the lock.
pub(crate) fn init(
    mut bitmap: FrameBitmap<'static>,
    nframes: PageCount,
) -> Result<(), &'static str> {
    let pages = PageCount::from_bytes_ceil(nframes.raw() * size_of::<PfnEntry>() as u64);
    let first = bitmap
        .alloc(pages)
        .ok_or("no room for the page-frame-number database")?;
    let base = phys_to_virt(first.pa()).cast::<PfnEntry>();
    for pfn in Pfn::ZERO.range(nframes) {
        let entry = if bitmap.is_free(pfn) {
            PfnEntry::FREE
        } else {
            PfnEntry::IN_USE
        };
        // SAFETY: `pfn` is below `nframes` in the freshly allocated direct-map run
        // owned exclusively by this boot initialization loop.
        unsafe { base.wrapping_add(pfn.as_usize()).write(entry) };
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "NK-owned PFN database array allocated for the kernel's lifetime"
    )]
    // SAFETY: every entry was written above; the storage is this
    // database's for good.
    let entries = unsafe { core::slice::from_raw_parts_mut(base, nframes.as_usize()) };
    let mut reserve = [Pfn::ZERO; PAGING_FRAME_RESERVE];
    let mut reserve_len = 0usize;
    let mut db = PfnDb::new(entries);
    // Reserve emergency paging frames only when RAM has comfortable headroom.
    if bitmap.free_frames().raw() > (PAGING_FRAME_RESERVE as u64) * 8 {
        while reserve_len < PAGING_FRAME_RESERVE {
            let Some(pfn) = bitmap.alloc(PageCount::ONE) else {
                break;
            };
            db.kernel_allocate(pfn);
            reserve[reserve_len] = pfn;
            reserve_len += 1;
        }
    }
    *PFN.lock() = Some(Frames {
        bitmap,
        db,
        reserve,
        reserve_len,
    });
    Ok(())
}

/// Number of frames currently cached in per-CPU frame magazines.
#[inline]
pub(crate) fn cached_frame_count() -> u64 {
    CACHED_FRAMES.load(Ordering::Relaxed)
}

/// Number of frames currently held in the emergency paging-path reserve.
#[inline]
pub(crate) fn reserve_frame_count(guard: &mut Guard) -> u64 {
    frames(guard).reserve_len as u64
}

/// Drain every per-CPU frame magazine back to the global `PFN` bitmap.
/// Called before OOM fallback and before PFN invariant/state inspection.
pub(crate) fn drain_frame_caches() {
    if CACHED_FRAMES.load(Ordering::Acquire) == 0 {
        return;
    }
    for shard in &FRAME_MAGS {
        let mut drained = [Pfn::ZERO; MAG_CAP];
        let count = {
            let mut mag = shard.lock();
            let n = mag.len;
            if n > 0 {
                drained[..n].copy_from_slice(&mag.pfns[..n]);
                mag.len = 0;
                CACHED_FRAMES.fetch_sub(n as u64, Ordering::Release);
            }
            n
        };
        if count > 0 {
            let mut g = lock();
            for &pfn in &drained[..count] {
                give_back(&mut g, pfn, PageCount::ONE);
            }
        }
    }
}

/// Allocate one unzeroed kernel frame from the current CPU's per-CPU magazine,
/// refilling a batch from global `PFN` only on magazine miss. Never holds a
/// magazine lock across `PFN` lock acquisition.
pub(crate) fn take_single_cached() -> Option<Pfn> {
    let idx = (crate::kcore::pcr::current_processor() as usize) % FRAME_SHARDS;
    {
        let mut mag = FRAME_MAGS[idx].lock();
        if mag.len > 0 {
            mag.len -= 1;
            let pfn = mag.pfns[mag.len];
            CACHED_FRAMES.fetch_sub(1, Ordering::Relaxed);
            return Some(pfn);
        }
    }
    // Magazine empty: refill a batch under `PFN` lock without holding `mag`.
    let mut batch = [Pfn::ZERO; MAG_BATCH];
    let mut got = 0usize;
    {
        let mut g = lock();
        while got < MAG_BATCH {
            if let Some(pfn) = take(&mut g, PageCount::ONE, None) {
                batch[got] = pfn;
                got += 1;
            } else {
                break;
            }
        }
    }
    if got == 0 {
        drain_frame_caches();
        return take(&mut lock(), PageCount::ONE, None);
    }
    let first = batch[0];
    let mut overflow = [Pfn::ZERO; MAG_BATCH];
    let mut n_overflow = 0usize;
    if got > 1 {
        let mut mag = FRAME_MAGS[idx].lock();
        let cur = mag.len;
        let space = MAG_CAP - cur;
        let stash = (got - 1).min(space);
        if stash > 0 {
            mag.pfns[cur..cur + stash].copy_from_slice(&batch[1..1 + stash]);
            mag.len = cur + stash;
            CACHED_FRAMES.fetch_add(stash as u64, Ordering::Relaxed);
        }
        let rem = (got - 1) - stash;
        if rem > 0 {
            overflow[..rem].copy_from_slice(&batch[1 + stash..got]);
            n_overflow = rem;
        }
    }
    if n_overflow > 0 {
        let mut g = lock();
        for &pfn in &overflow[..n_overflow] {
            give_back(&mut g, pfn, PageCount::ONE);
        }
    }
    Some(first)
}

/// Return one unpinned kernel frame to the current CPU's per-CPU magazine,
/// spilling half back to global `PFN` in one batch only when full. Falls back
/// to global `give_back` whenever any non-prototype `FramePin` is live.
pub(crate) fn free_single_cached(pfn: Pfn) {
    if ACTIVE_KERNEL_PINS.load(Ordering::Acquire) != 0 {
        give_back(&mut lock(), pfn, PageCount::ONE);
        return;
    }
    let idx = (crate::kcore::pcr::current_processor() as usize) % FRAME_SHARDS;
    let mut spill = [Pfn::ZERO; MAG_BATCH];
    let mut n_spill = 0usize;
    {
        let mut mag = FRAME_MAGS[idx].lock();
        if mag.len == MAG_CAP {
            let keep = MAG_CAP - MAG_BATCH;
            spill.copy_from_slice(&mag.pfns[keep..MAG_CAP]);
            mag.len = keep;
            n_spill = MAG_BATCH;
            CACHED_FRAMES.fetch_sub(MAG_BATCH as u64, Ordering::Relaxed);
        }
        let cur = mag.len;
        mag.pfns[cur] = pfn;
        mag.len = cur + 1;
        CACHED_FRAMES.fetch_add(1, Ordering::Relaxed);
    }
    if n_spill > 0 {
        let mut g = lock();
        for &sp in &spill[..n_spill] {
            give_back(&mut g, sp, PageCount::ONE);
        }
    }
}

/// Allocate one unzeroed frame for paging I/O (swap-out / modified-page write /
/// page-in), falling back to the dedicated [`PAGING_FRAME_RESERVE`] when
/// general RAM and Standby are exhausted.
#[allow(
    dead_code,
    reason = "used by paging-path emergency allocation and tests"
)]
pub(crate) fn take_for_paging() -> Option<Pfn> {
    if let Some(pfn) = take_single_cached() {
        return Some(pfn);
    }
    take_from_paging_reserve_only()
}

/// Allocate one frame directly from the emergency [`PAGING_FRAME_RESERVE`]
/// (used by selftests to prove reserve draw and automatic refill).
#[allow(dead_code, reason = "queried by testhooks for reserve verification")]
pub(crate) fn take_from_paging_reserve_only() -> Option<Pfn> {
    let mut g = lock();
    let f = frames(&mut g);
    (f.reserve_len > 0).then(|| {
        f.reserve_len -= 1;
        f.reserve[f.reserve_len]
    })
}

/// Take `count` frames where `within` allows, recording them as the
/// kernel's. When none are free, standby pages are taken from their
/// files ([`super::section::reclaim`]), oldest first, in batches until
/// the run can be had or standby is empty. Returns the first frame
/// number. Not zeroed.
pub(crate) fn take(guard: &mut Guard, count: PageCount, within: Option<&Within>) -> Option<Pfn> {
    if count == PageCount::ONE && within.is_none() {
        let f = frames(guard);
        if let Some(pfn) = f.bitmap.alloc(PageCount::ONE) {
            f.db.kernel_allocate(pfn);
            return Some(pfn);
        }
        if let Some(pfn) = super::section::reclaim_one(guard) {
            frames(guard).db.kernel_allocate(pfn);
            return Some(pfn);
        }
        return None;
    }
    let batch = count.raw().clamp(1, 64);
    loop {
        let f = frames(guard);
        let run = match within {
            Some(within) => f.bitmap.alloc_within(count, within),
            None => f.bitmap.alloc(count),
        };
        if let Some(first) = run {
            for pfn in first.range(count) {
                f.db.kernel_allocate(pfn);
            }
            return Some(first);
        }
        let mut reclaimed = 0u64;
        while reclaimed < batch && super::section::reclaim(guard) {
            reclaimed += 1;
        }
        if reclaimed == 0 {
            return None;
        }
    }
}

/// Give back to the allocator a page of a section that the database
/// has released (`PfnDb::release`).
pub(crate) fn give_back_released(guard: &mut Guard, pfn: Pfn) {
    let freed = frames(guard).bitmap.dealloc(pfn, PageCount::ONE);
    assert!(freed, "a released frame {pfn:#x} was not allocated");
}

/// Total immediately reclaimable frames (`Free + Reserve + Cached + Standby`).
pub(crate) fn free_plus_standby() -> u64 {
    let mut guard = lock();
    let f = frames(&mut guard);
    f.bitmap.free_frames().raw()
        + f.reserve_len as u64
        + CACHED_FRAMES.load(Ordering::Relaxed)
        + f.db.count(Location::Standby).raw()
}

/// Number of unmapped dirty frames waiting on `Location::Modified`.
pub(crate) fn modified_count() -> u64 {
    let mut guard = lock();
    frames(&mut guard).db.count(Location::Modified).raw()
}

/// How many frames are free, and on standby, modified and
/// modified-no-write.
/// Read `[free, standby, modified, modified_no_write]` frame counts while
/// holding the PFN lock.
pub(crate) fn counts_locked(guard: &mut Guard) -> [u64; 4] {
    let f = frames(guard);
    [
        f.bitmap.free_frames().raw() + f.reserve_len as u64 + CACHED_FRAMES.load(Ordering::Relaxed),
        f.db.count(Location::Standby).raw(),
        f.db.count(Location::Modified).raw(),
        f.db.count(Location::ModifiedNoWrite).raw(),
    ]
}

pub(crate) fn counts() -> [u64; 4] {
    let mut guard = lock();
    counts_locked(&mut guard)
}

/// Give back frames [`take`] handed out. A double free is a kernel bug.
/// Frames still pinned by an active MDL or cross-process copy remain in
/// `Location::Transition` until [`unpin_frame`] drops the last reference.
pub(crate) fn give_back(guard: &mut Guard, first: Pfn, count: PageCount) {
    let f = frames(guard);
    for pfn in first.range(count) {
        if f.reserve_len < PAGING_FRAME_RESERVE
            && !f.db.is_pinned(pfn)
            && !f
                .db
                .get(pfn)
                .has(crate::lib::memory::pfn::flag::PRIVATE_USER)
        {
            f.reserve[f.reserve_len] = pfn;
            f.reserve_len += 1;
            continue;
        }
        match f.db.kernel_free(pfn) {
            Ok(true) => {
                let ok = f.bitmap.dealloc(pfn, PageCount::ONE);
                assert!(ok, "free of frame not allocated: frame {pfn:#x}");
            }
            Ok(false) => {}
            Err(e) => {
                panic!("free of frames not allocated: frame {pfn:#x}: {}", e.0);
            }
        }
    }
}

/// Pin physical frame `pfn` (either a prototype section frame or an active
/// non-prototype frame) so concurrent unmap/free/reclaim cannot recycle it
/// until [`unpin_frame`]. When `mark_dirty_if_proto` is true and `pfn` is a
/// prototype frame, sets `flag::MODIFIED` so direct-map or DMA writes are not
/// lost when hardware PTE dirty bits are bypassed.
fn pin_frame(
    pfn: Pfn,
    mark_dirty_if_proto: bool,
) -> Result<Option<(u8, u32)>, nk_ntabi::status::NtError> {
    let mut guard = lock();
    let db = &mut frames(&mut guard).db;
    if pfn.raw() >= db.len().raw() {
        return Err(nk_ntabi::nt_err!(nk_ntabi::status::STATUS_ACCESS_VIOLATION));
    }
    let e = *db.get(pfn);
    if let Some(backing) = e.proto_backing() {
        db.reference(pfn)
            .map_err(|_| nk_ntabi::nt_err!(nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES))?;
        if mark_dirty_if_proto {
            db.mark_modified(pfn);
        }
        let (ss, _) = super::section::locate_proto(backing);
        // SAFETY: a resident prototype frame keeps its subsection live.
        let ca_ptr = unsafe { (*ss).ca };
        // SAFETY: a live subsection keeps its control area live.
        let ca = unsafe { &*ca_ptr };
        ca.locked_pages.update(&mut guard, |n| n + 1);
        Ok(None)
    } else {
        db.pin_kernel(pfn)
            .map_err(|_| nk_ntabi::nt_err!(nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES))?;
        ACTIVE_KERNEL_PINS.fetch_add(1, Ordering::AcqRel);
        let stale = if mark_dirty_if_proto {
            db.take_private_swap_slot(pfn)
        } else {
            None
        };
        Ok(stale)
    }
}

/// Selftest helper to pin a known test frame directly.
#[cfg(feature = "selftest")]
pub(crate) fn pin_frame_for_test(
    pfn: Pfn,
    mark_dirty_if_proto: bool,
) -> Result<(), nk_ntabi::status::NtError> {
    if let Some((pf_idx, pg_off)) = pin_frame(pfn, mark_dirty_if_proto)? {
        super::pagefile::free_slot(pf_idx, pg_off);
    }
    Ok(())
}

/// Atomically check that `pfn` is currently unpinned and pin it under a single
/// `PFN` lock acquisition (eliminating check-then-pin races in `mm::trim`).
fn try_pin_if_unpinned(pfn: Pfn, mark_dirty_if_proto: bool) -> bool {
    let mut guard = lock();
    let db = &mut frames(&mut guard).db;
    if pfn.raw() >= db.len().raw() || db.is_pinned(pfn) {
        return false;
    }
    let e = *db.get(pfn);
    if let Some(backing) = e.proto_backing() {
        if db.reference(pfn).is_err() {
            return false;
        }
        if mark_dirty_if_proto {
            db.mark_modified(pfn);
        }
        let (ss, _) = super::section::locate_proto(backing);
        // SAFETY: a resident prototype frame keeps its subsection live.
        let ca_ptr = unsafe { (*ss).ca };
        // SAFETY: a live subsection keeps its control area live.
        let ca = unsafe { &*ca_ptr };
        ca.locked_pages.update(&mut guard, |n| n + 1);
        true
    } else if db.pin_kernel(pfn).is_ok() {
        ACTIVE_KERNEL_PINS.fetch_add(1, Ordering::AcqRel);
        true
    } else {
        false
    }
}

/// RAII guard owning one PFN pin acquired from a live present PTE under an
/// [`AddressSpaceInner`](super::space::AddressSpaceInner) lock. Non-`Copy` so
/// the pin is released exactly once on drop (or transferred to a driver MDL
/// via [`Self::into_raw`]).
#[must_use]
pub(crate) struct FramePin {
    pfn: Pfn,
}

/// Result of pinning a currently-present user page via [`FramePin::of_present`].
pub(crate) struct PresentPin {
    /// RAII PFN pin keeping [`Self::pa`] resident until dropped.
    pub(crate) pin: FramePin,
    /// Page-aligned physical address of the pinned frame.
    pub(crate) pa: Pa,
    /// Any retained clean paging-file swap slot `(pf_index, page_offset)`
    /// detached during a write-pin; caller must release it via
    /// `pagefile::free_slot` after dropping both `space.lock()` and `pin`.
    pub(crate) stale_swap: Option<(u8, u32)>,
}

impl FramePin {
    /// Pin the physical frame currently mapped by a present PTE at `page_va`
    /// in `inner`, returning `Ok(None)` if the PTE is absent (or read-only
    /// when `require_write` is true). On success returns a [`PresentPin`].
    pub(crate) fn of_present(
        inner: &super::space::AddressSpaceInner,
        page_va: u64,
        require_write: bool,
        mark_dirty_if_proto: bool,
    ) -> Result<Option<PresentPin>, nk_ntabi::status::NtError> {
        let arch_pt = crate::arch::pt_arch();
        let raw = inner.read_pte(page_va);
        if !arch_pt.present(raw) || (require_write && !arch_pt.writable(raw)) {
            return Ok(None);
        }
        let page_pa = arch_pt.addr(raw);
        let pfn = page_pa.pfn();
        let stale_swap = pin_frame(pfn, mark_dirty_if_proto)?;
        Ok(Some(PresentPin {
            pin: Self { pfn },
            pa: page_pa,
            stale_swap,
        }))
    }

    /// Atomically pin the physical frame mapped by the present PTE at
    /// `page_va` in `inner` only if currently unpinned.
    pub(crate) fn try_present_if_unpinned(
        inner: &super::space::AddressSpaceInner,
        page_va: u64,
        mark_dirty_if_proto: bool,
    ) -> Option<Self> {
        let arch_pt = crate::arch::pt_arch();
        let raw = inner.read_pte(page_va);
        if !arch_pt.present(raw) {
            return None;
        }
        let pfn = arch_pt.addr(raw).pfn();
        try_pin_if_unpinned(pfn, mark_dirty_if_proto).then_some(Self { pfn })
    }

    /// The pinned page frame number.
    pub(crate) fn pfn(&self) -> Pfn {
        self.pfn
    }

    /// The page-aligned physical address of the pinned frame.
    pub(crate) fn pa(&self) -> Pa {
        self.pfn.pa()
    }

    /// Consume the guard without unpinning, returning the pinned PFN for
    /// hand-off to an MDL array whose unlock path will call [`unpin_frame`].
    pub(crate) fn into_raw(self) -> Pfn {
        let this = core::mem::ManuallyDrop::new(self);
        this.pfn
    }
}

impl Drop for FramePin {
    fn drop(&mut self) {
        // SAFETY: `self` owns one live pin acquired in `FramePin::of_present`
        // or `FramePin::try_present_if_unpinned`.
        unsafe { unpin_frame(self.pfn) };
    }
}

/// Undo [`pin_frame`]. For prototype frames, decrements `ControlArea.locked_pages`
/// and dereferences the frame (moving unmapped frames to Standby/Modified). For
/// non-prototype frames already freed by their owner, returns the frame to the
/// bitmap once the last pin leaves.
///
/// # Safety
/// The caller must own one live pin on `pfn` previously acquired by
/// [`pin_frame`] or [`try_pin_if_unpinned`] (or extracted via
/// [`FramePin::into_raw`]), and must not unpin the same pin more than once.
pub(crate) unsafe fn unpin_frame(pfn: Pfn) {
    let mut kick_writer = false;
    {
        let mut guard = lock();
        let e = {
            let f = frames(&mut guard);
            if pfn.raw() >= f.db.len().raw() {
                return;
            }
            *f.db.get(pfn)
        };
        if let Some(backing) = e.proto_backing() {
            let (ss, _) = super::section::locate_proto(backing);
            // SAFETY: a pinned prototype frame keeps its subsection live.
            let ca_ptr = unsafe { (*ss).ca };
            // SAFETY: a live subsection keeps its control area live.
            let ca = unsafe { &*ca_ptr };
            ca.locked_pages.update(&mut guard, |n| n.saturating_sub(1));
            let no_write = ca.no_write(&guard);
            match frames(&mut guard).db.dereference(pfn, no_write, false) {
                Ok(Some(Location::Modified)) => kick_writer = true,
                Ok(_) => {}
                Err(err) => {
                    crate::debug::bugcheck(format_args!(
                        "mm: unpinning prototype frame: {}",
                        err.0
                    ));
                }
            }
        } else {
            let f = frames(&mut guard);
            match f.db.unpin_kernel(pfn) {
                Ok(true) => {
                    ACTIVE_KERNEL_PINS.fetch_sub(1, Ordering::Release);
                    if f.reserve_len < PAGING_FRAME_RESERVE {
                        f.db.kernel_allocate(pfn);
                        f.reserve[f.reserve_len] = pfn;
                        f.reserve_len += 1;
                    } else {
                        let ok = f.bitmap.dealloc(pfn, PageCount::ONE);
                        assert!(ok, "deferred free of frame {pfn:#x} was not allocated");
                    }
                }
                Ok(false) => {
                    ACTIVE_KERNEL_PINS.fetch_sub(1, Ordering::Release);
                }
                Err(err) => {
                    crate::debug::bugcheck(format_args!("mm: unpinning frame {pfn:#x}: {}", err.0));
                }
            }
        }
    }
    if kick_writer {
        super::writer::kick();
    }
}

/// Mark a prototype frame `MODIFIED` in the PFN database (no-op for private frames),
/// relisting any `Standby` frame onto `Modified` so `PfnDb` invariants hold.
pub(crate) fn mark_modified_if_prototype(pfn: Pfn) {
    let kick_writer = {
        let mut guard = lock();
        let db = &mut frames(&mut guard).db;
        if pfn.raw() < db.len().raw() && db.get(pfn).has(crate::lib::memory::pfn::flag::PROTOTYPE) {
            db.mark_modified_relist(pfn, false)
        } else {
            false
        }
    };
    if kick_writer {
        super::writer::kick();
    }
}

/// True if physical frame `pfn` currently holds an external pin.
pub(crate) fn is_pinned(pfn: Pfn) -> bool {
    let mut guard = lock();
    let db = &frames(&mut guard).db;
    pfn.raw() < db.len().raw() && db.is_pinned(pfn)
}

/// Encode `(space_root_pfn, page_va)` into a compact 64-bit owner identity for
/// [`crate::lib::memory::pfn::PfnDb::tag_private_user`].
#[inline]
pub(crate) const fn private_owner_id(root: Pa, page_va: u64) -> u64 {
    ((root.pfn().raw() & 0x0FFF_FFFF) << 36) | ((page_va >> 12) & 0x000F_FFFF_FFFF)
}

/// Tag `pfn` as a private/COW/relocated user frame owned by `(root, page_va)`
/// with an optional retained clean paging-file swap slot.
pub(crate) fn tag_private_user(pfn: Pfn, root: Pa, page_va: u64, swap_slot: Option<(u8, u32)>) {
    let owner = private_owner_id(root, page_va);
    let mut guard = lock();
    let db = &mut frames(&mut guard).db;
    if pfn.raw() < db.len().raw() {
        db.tag_private_user(pfn, owner, swap_slot).ok();
    }
}

/// Return any retained clean paging-file swap slot stored on private frame
/// `pfn` if its recorded owner matches `(root, page_va)`.
pub(crate) fn private_swap_slot(pfn: Pfn, root: Pa, page_va: u64) -> Option<(u8, u32)> {
    let expected = private_owner_id(root, page_va);
    let mut guard = lock();
    let db = &frames(&mut guard).db;
    if pfn.raw() < db.len().raw() {
        let entry = db.get(pfn);
        if entry.private_owner() == Some(expected) {
            return entry.private_swap_slot();
        }
    }
    None
}

/// Discard and free any retained clean paging-file swap slot on `pfn` (e.g.
/// when the page is modified or written via direct map).
pub(crate) fn discard_private_swap_slot(pfn: Pfn) {
    let slot = {
        let mut guard = lock();
        let db = &mut frames(&mut guard).db;
        if pfn.raw() < db.len().raw() {
            db.take_private_swap_slot(pfn)
        } else {
            None
        }
    };
    if let Some((pf_idx, pg_off)) = slot {
        super::pagefile::free_slot(pf_idx, pg_off);
    }
}

/// Clear `PRIVATE_USER` identity and detach any retained clean paging-file
/// swap slot from `pfn` before freeing the physical frame.
pub(crate) fn clear_private_user(pfn: Pfn) -> Option<(u8, u32)> {
    let mut guard = lock();
    let db = &mut frames(&mut guard).db;
    if pfn.raw() < db.len().raw() {
        db.clear_private_user(pfn)
    } else {
        None
    }
}

#[cfg(feature = "selftest")]
/// The state of the frame at physical address `pa`: where it is, and
/// its reference and share counts. Drains per-CPU frame magazines first so
/// recently freed single frames report their authoritative `PfnDb` state.
pub(crate) fn state(pa: Pa) -> (Location, u16, u32) {
    drain_frame_caches();
    let mut guard = lock();
    let e = *frames(&mut guard).db.get(pa.pfn());
    (e.location(), e.ref_count(), e.share_count())
}

#[cfg(feature = "selftest")]
/// Check the database's invariants (`PfnDb::check`).
pub(crate) fn check() -> Result<(), &'static str> {
    drain_frame_caches();
    let mut guard = lock();
    frames(&mut guard).db.check().map_err(|e| e.0)
}
