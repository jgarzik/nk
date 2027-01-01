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
use crate::lib::memory::frames::{FrameBitmap, Within};
use crate::lib::memory::pfn::{Location, PfnDb, PfnEntry};
use crate::lib::memory::pt::Arch as _;

/// The allocator and the database.
pub(crate) struct Frames {
    pub bitmap: FrameBitmap<'static>,
    pub db: PfnDb<'static>,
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
    *PFN.lock() = Some(Frames {
        bitmap,
        db: PfnDb::new(entries),
    });
    Ok(())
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

/// Total immediately reclaimable frames (`Free + Standby`).
pub(crate) fn free_plus_standby() -> u64 {
    let mut guard = lock();
    let f = frames(&mut guard);
    f.bitmap.free_frames().raw() + f.db.count(Location::Standby).raw()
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
        f.bitmap.free_frames().raw(),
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
fn pin_frame(pfn: Pfn, mark_dirty_if_proto: bool) -> Result<(), nk_ntabi::status::NtError> {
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
        Ok(())
    } else {
        db.pin_kernel(pfn)
            .map_err(|_| nk_ntabi::nt_err!(nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES))
    }
}

/// Selftest helper to pin a known test frame directly.
#[cfg(feature = "selftest")]
pub(crate) fn pin_frame_for_test(
    pfn: Pfn,
    mark_dirty_if_proto: bool,
) -> Result<(), nk_ntabi::status::NtError> {
    pin_frame(pfn, mark_dirty_if_proto)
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
    } else {
        db.pin_kernel(pfn).is_ok()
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

impl FramePin {
    /// Pin the physical frame currently mapped by a present PTE at `page_va`
    /// in `inner`, returning `Ok(None)` if the PTE is absent (or read-only
    /// when `require_write` is true). On success returns `(FramePin, page_pa)`.
    pub(crate) fn of_present(
        inner: &super::space::AddressSpaceInner,
        page_va: u64,
        require_write: bool,
        mark_dirty_if_proto: bool,
    ) -> Result<Option<(Self, Pa)>, nk_ntabi::status::NtError> {
        let arch_pt = crate::arch::pt_arch();
        let raw = inner.read_pte(page_va);
        if !arch_pt.present(raw) || (require_write && !arch_pt.writable(raw)) {
            return Ok(None);
        }
        let page_pa = arch_pt.addr(raw);
        let pfn = page_pa.pfn();
        pin_frame(pfn, mark_dirty_if_proto)?;
        Ok(Some((Self { pfn }, page_pa)))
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
                    let ok = f.bitmap.dealloc(pfn, PageCount::ONE);
                    assert!(ok, "deferred free of frame {pfn:#x} was not allocated");
                }
                Ok(false) => {}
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
/// its reference and share counts.
pub(crate) fn state(pa: Pa) -> (Location, u16, u32) {
    let mut guard = lock();
    let e = *frames(&mut guard).db.get(pa.pfn());
    (e.location(), e.ref_count(), e.share_count())
}

#[cfg(feature = "selftest")]
/// Check the database's invariants (`PfnDb::check`).
pub(crate) fn check() -> Result<(), &'static str> {
    let mut guard = lock();
    frames(&mut guard).db.check().map_err(|e| e.0)
}
