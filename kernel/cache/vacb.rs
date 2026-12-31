//! Views (VACBs): the slots of the system cache the cache manager maps
//! 256 KiB of a file in, each through the memory manager
//! (`MmMapViewInSystemCache`), as `CcGetVirtualAddress` and
//! `CcFreeVirtualAddress` hand them out.
//!
//! A pool of VACBs is made at start; a view in use counts its users
//! (`ActiveCount`). A view nobody uses stays mapped until its VACB is
//! needed for another view, the least recently used first. A VACB being
//! mapped or unmapped is in neither state: whoever finds it waits.
//!
//! [`VACBS`] guards every VACB and every shared cache map's VACB index;
//! the memory manager is called with it dropped.

use super::{Scm, cache_manager_bugcheck};
use crate::kcore::spinlock::{Rank, SpinLock};
use crate::kcore::wait;
use crate::lib::cache::VIEW_BYTES;
use crate::lib::cache::vacbidx::Leaf;
use crate::memory::cache::{self, CacheSlot};
use crate::memory::section::SectionRef;
use alloc::vec::Vec;
use core::mem::{ManuallyDrop, MaybeUninit};
use nk_ntabi::ke::KEVENT;
use nk_ntabi::status::*;

/// A thread waiting on a VACB transition (mapping, eviction, or release),
/// living on the sleeper's stack until its event is signalled.
struct Waiter {
    next: *mut Waiter,
    event: *mut KEVENT,
}

/// One view.
pub(crate) struct Vacb {
    /// Exclusively owned system-cache slot, checked out (`None`) while this
    /// VACB is mid-transition (`!ready`) outside `VACBS`.
    slot: Option<CacheSlot>,
    /// The map whose view it is, or null.
    scm: *const Scm,
    view: usize,
    /// Its users (`ActiveCount`).
    active: u32,
    /// When it was last handed out, for reuse in that order.
    used: u64,
    /// Mapped and usable; false while it is being mapped or unmapped.
    ready: bool,
    /// The section it maps, held while it does.
    section: Option<SectionRef>,
}

/// The pool of views.
pub(crate) struct Vacbs {
    vacbs: Vec<Vacb>,
    tick: u64,
    waiters: *mut Waiter,
}

// SAFETY: the raw pointers name shared cache maps and stack-pinned waiters,
// reached only under the lock.
unsafe impl Send for Vacbs {}

/// The views and every map's index of them.
pub(crate) static VACBS: SpinLock<Option<Vacbs>> = SpinLock::new(Rank::CcVacbs, None);

/// Signal every waiter detached from `Vacbs::waiters`, with `VACBS` dropped.
///
/// # Safety
/// Every node reachable from `head` is a live `Waiter` exclusively owned by
/// this wake pass.
unsafe fn wake_waiters(mut head: *mut Waiter) {
    while !head.is_null() {
        // SAFETY: `head` is a live `Waiter` owned by this wake pass; read `next` before waking.
        let next = unsafe { (*head).next };
        // SAFETY: `head` remains live until its event is signalled.
        let event = unsafe { (*head).event };
        // SAFETY: `event` is the live waiter event owned by `head`.
        unsafe { wait::set_event_raw(event, 0) };
        head = next;
    }
}

/// Non-`Copy` RAII handle for one active VACB view reference (`active >= 1`).
///
/// Dropping releases the VACB active count via [`free_va`]. Call
/// [`Self::into_raw_vacb`] or [`Self::into_driver_handle`] to transfer
/// ownership to a pinned BCB or driver mapping handle.
///
/// # Invariants
/// `vacb` is a valid index in [`VACBS`] with `active >= 1` owned by this
/// handle, and `[va, va + left)` lies inside that mapped view.
pub(crate) struct MappedView {
    va: usize,
    left: u32,
    vacb: usize,
}

impl MappedView {
    /// Virtual address of the requested file offset within this view.
    #[inline]
    pub(crate) fn va(&self) -> usize {
        self.va
    }

    /// Bytes remaining from `va` to the end of this view (clamped to section size).
    #[inline]
    pub(crate) fn left(&self) -> u32 {
        self.left
    }

    /// Consume this handle without decrementing `active`, returning the raw
    /// VACB index to store in a [`super::pin::Bcb`].
    #[inline]
    pub(crate) fn into_raw_vacb(self) -> usize {
        let this = ManuallyDrop::new(self);
        this.vacb
    }

    /// Consume this handle without decrementing `active`, returning the driver
    /// mapping handle (`&vacbs[i] + 1`) returned by `CcMapData`.
    pub(crate) fn into_driver_handle(self) -> usize {
        let vacb = self.into_raw_vacb();
        with(|p| p.handle(vacb))
    }
}

impl Drop for MappedView {
    fn drop(&mut self) {
        free_va(self.vacb);
    }
}

/// Make the pool of `count` views (`CcInitializePartitionVacbs`).
pub(crate) fn init(count: usize) -> Result<(), &'static str> {
    let slots = cache::reserve_cache_slots(count).map_err(|_| "no system-cache slots")?;
    let mut vacbs = Vec::new();
    vacbs
        .try_reserve_exact(count)
        .map_err(|_| "no memory for the views")?;
    vacbs.extend(slots.into_iter().map(|slot| Vacb {
        slot: Some(slot),
        scm: core::ptr::null(),
        view: 0,
        active: 0,
        used: 0,
        ready: true,
        section: None,
    }));
    *VACBS.lock() = Some(Vacbs {
        vacbs,
        tick: 0,
        waiters: core::ptr::null_mut(),
    });
    Ok(())
}

impl Vacbs {
    /// # Safety
    /// `waiter` points to a live `Waiter` that stays valid until detached and
    /// signalled via [`wake_waiters`].
    unsafe fn enqueue_waiter(&mut self, waiter: *mut Waiter) {
        // SAFETY: per caller contract.
        unsafe { (*waiter).next = self.waiters };
        self.waiters = waiter;
    }

    fn take_waiters(&mut self) -> *mut Waiter {
        core::mem::replace(&mut self.waiters, core::ptr::null_mut())
    }

    /// The view to reuse: unmapped ones first, then the least recently
    /// used of those nobody uses.
    fn victim(&self) -> Option<usize> {
        self.vacbs
            .iter()
            .enumerate()
            .filter(|(_, v)| v.active == 0 && v.ready)
            .min_by_key(|(_, v)| (!v.scm.is_null(), v.used))
            .map(|(i, _)| i)
    }

    /// The handle `CcMapData` gives for VACB `i`: its address plus one.
    pub(crate) fn handle(&self, i: usize) -> usize {
        core::ptr::from_ref(&self.vacbs[i]).addr() + 1
    }

    /// The VACB a mapping handle names, if it names one.
    pub(crate) fn vacb_of_handle(&self, address: usize) -> Option<usize> {
        let base = self.vacbs.as_ptr().addr();
        let offset = address.checked_sub(base)?;
        (offset % size_of::<Vacb>() == 0 && offset / size_of::<Vacb>() < self.vacbs.len())
            .then_some(offset / size_of::<Vacb>())
    }
}

fn view_of(v: &Vacb, offset: u64, section_size: u64, i: usize) -> MappedView {
    let base = v.view as u64 * VIEW_BYTES;
    let end = (base + VIEW_BYTES).min(section_size);
    let slot_va = v.slot.as_ref().expect("ready VACB owns its CacheSlot").va();
    #[expect(
        clippy::cast_possible_truncation,
        reason = "end <= base + VIEW_BYTES (256 KiB) and offset >= base"
    )]
    let left = (end - offset) as u32;
    MappedView {
        va: slot_va + crate::rt::usize_from_u64(offset - base),
        left,
        vacb: i,
    }
}

/// `CcGetVirtualAddress`: the view of `scm` holding `offset`, mapped if
/// it is not, with one more user. Waits for an in-flight mapping or
/// eviction of that range.
pub(crate) fn get_va(scm: &Scm, offset: u64) -> Result<MappedView, NTSTATUS> {
    get_va_wait(scm, offset, true).map(|v| v.expect("waiting get_va always yields a view"))
}

/// As [`get_va`], honoring `wait` when the requested range is currently
/// being mapped or evicted on another processor: returns `Ok(None)` when
/// `!wait` rather than sleeping.
pub(crate) fn get_va_wait(
    scm: &Scm,
    offset: u64,
    wait_ok: bool,
) -> Result<Option<MappedView>, NTSTATUS> {
    let section_size = scm.section_size.peek_acquire();
    if offset >= section_size {
        cache_manager_bugcheck(format_args!(
            "offset {offset:#x} is beyond the section ({section_size:#x}) of the map at {:p}",
            core::ptr::from_ref(scm)
        ));
    }
    let view = (offset / VIEW_BYTES) as usize;
    let mut leaf = None;
    let (i, mut slot) = loop {
        let mut g = VACBS.lock();
        let v = g.as_mut().expect("the cache manager has started");
        // SAFETY: the index is guarded by this lock.
        let index = unsafe { &mut *scm.index.get() }
            .as_mut()
            .expect("a shared cache map with no index");
        if let Some(i) = index.get(view) {
            let i = i as usize;
            if !v.vacbs[i].ready {
                if !wait_ok {
                    return Ok(None);
                }
                let mut event = MaybeUninit::<KEVENT>::uninit();
                // SAFETY: stack event, signalled before this block ends.
                unsafe {
                    wait::init_event_raw(
                        event.as_mut_ptr(),
                        crate::kcore::EventKind::Notification,
                        false,
                    )
                };
                let mut waiter = Waiter {
                    next: core::ptr::null_mut(),
                    event: event.as_mut_ptr(),
                };
                // SAFETY: `waiter` lives on this stack frame until signalled below.
                unsafe { v.enqueue_waiter(&raw mut waiter) };
                drop(g);
                // SAFETY: as above.
                unsafe { wait::wait(Some(event.as_mut_ptr().cast()), None) };
                continue;
            }
            v.tick += 1;
            let tick = v.tick;
            let e = &mut v.vacbs[i];
            e.active += 1;
            e.used = tick;
            return Ok(Some(view_of(e, offset, section_size, i)));
        }
        if index.needs_leaf(view) {
            match leaf.take() {
                Some(l) => {
                    let _unused = index.insert_leaf(view, l);
                    debug_assert!(_unused.is_none());
                }
                None => {
                    drop(g);
                    leaf = Some(Leaf::new().map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?);
                    continue;
                }
            }
        }
        let Some(i) = v.victim() else {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        };
        let e = &mut v.vacbs[i];
        if !e.scm.is_null() {
            // Two-phase eviction: keep `previous.index[old_view]` pointing at
            // this `!ready` VACB until MM finishes unmapping `slot`, so any
            // concurrent lookup of the evicted range waits (or declines)
            // instead of double-mapping the subsection. `unmap_views(...,
            // Busy::Wait)` also waits on `!ready`, keeping `previous` alive.
            let old = e.section.take();
            let mut old_slot = e
                .slot
                .take()
                .expect("ready victim VACB must own its CacheSlot");
            e.active = 1;
            e.ready = false;
            drop(g);
            if let Some(old) = old {
                cache::unmap_cache_view(&old, &mut old_slot, false);
            }
            let waiters = {
                let mut g = VACBS.lock();
                let v = g.as_mut().expect("started");
                let e = &mut v.vacbs[i];
                // SAFETY: `previous` kept its index while our `!ready` entry
                // remained registered in it.
                if let Some(previous) = unsafe { e.scm.as_ref() } {
                    // SAFETY: guarded by `VACBS`.
                    unsafe { &mut *previous.index.get() }
                        .as_mut()
                        .expect("a mapped map has an index")
                        .set(e.view, None);
                }
                e.slot = Some(old_slot);
                e.scm = core::ptr::null();
                e.view = 0;
                e.active = 0;
                e.ready = true;
                v.take_waiters()
            };
            // SAFETY: waiters were detached exclusively by `take_waiters`.
            unsafe { wake_waiters(waiters) };
            continue;
        }
        v.tick += 1;
        let tick = v.tick;
        e.scm = scm;
        e.view = view;
        e.active = 1;
        e.used = tick;
        e.ready = false;
        index.set(
            view,
            Some(u32::try_from(i).expect("VACB index fits in u32")),
        );
        let slot = e
            .slot
            .take()
            .expect("ready free VACB must own its CacheSlot");
        break (i, slot);
    };
    drop(leaf);
    let section = scm.section().clone();
    let base = view as u64 * VIEW_BYTES;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "clamped to VIEW_BYTES (256 KiB)"
    )]
    let size = VIEW_BYTES.min(section_size - base) as u32;
    let mapped = cache::map_cache_view(&section, &mut slot, base, size);
    super::trace(format_args!(
        "view {:#x} of {:p} at {base:#x}: {mapped:x?}",
        slot.va(),
        core::ptr::from_ref(scm)
    ));
    let (result, waiters, drop_section) = {
        let mut g = VACBS.lock();
        let v = g.as_mut().expect("started");
        let e = &mut v.vacbs[i];
        e.slot = Some(slot);
        match mapped {
            Ok(()) => {
                e.section = Some(section);
                e.ready = true;
                let view_out = view_of(e, offset, section_size, i);
                let waiters = v.take_waiters();
                (Ok(Some(view_out)), waiters, None)
            }
            Err(status) => {
                e.scm = core::ptr::null();
                e.view = 0;
                e.active = 0;
                e.ready = true;
                // SAFETY: as above.
                unsafe { &mut *scm.index.get() }
                    .as_mut()
                    .expect("index")
                    .set(view, None);
                let waiters = v.take_waiters();
                (
                    Err(crate::lib::fsrtl::status::normalize(
                        status.cast_unsigned(),
                        STATUS_UNEXPECTED_MM_MAP_ERROR.cast_unsigned(),
                    ) as NTSTATUS),
                    waiters,
                    Some(section),
                )
            }
        }
    };
    // SAFETY: waiters were detached exclusively by `take_waiters`.
    unsafe { wake_waiters(waiters) };
    drop(drop_section);
    result
}

/// Increment the active user count of an already-pinned VACB `i`.
fn add_ref(i: usize) {
    let mut g = VACBS.lock();
    let v = g.as_mut().expect("started");
    v.vacbs[i].active += 1;
}

/// Duplicate a driver mapping handle (`CcRemapBcb` on `Handle::Mapped`).
pub(super) fn dup_mapped_handle(address: usize) -> Option<()> {
    let mut g = VACBS.lock();
    let v = g.as_mut().expect("started");
    let i = v.vacb_of_handle(address)?;
    v.vacbs[i].active += 1;
    Some(())
}

/// Duplicate an already-pinned BCB's VACB as a driver mapping handle (`CcRemapBcb`).
pub(super) fn remap_bcb_vacb(i: usize) -> usize {
    add_ref(i);
    with(|p| p.handle(i))
}

/// Release a driver mapping handle (`CcUnpinData` on `Handle::Mapped`).
pub(super) fn release_mapped_handle(address: usize) -> bool {
    let Some(i) = with(|p| p.vacb_of_handle(address)) else {
        return false;
    };
    free_va(i);
    true
}

/// Release a raw VACB index owned by a pinned BCB on unpin/discard.
pub(super) fn release_bcb_vacb(i: usize) {
    free_va(i);
}

/// `CcFreeVirtualAddress`: one user fewer of VACB `i`.
fn free_va(i: usize) {
    let waiters = {
        let mut g = VACBS.lock();
        let v = g.as_mut().expect("started");
        let e = &mut v.vacbs[i];
        if e.active == 0 {
            drop(g);
            cache_manager_bugcheck(format_args!("a view nobody uses is given back (VACB {i})"));
        }
        e.active -= 1;
        if e.active == 0 {
            v.take_waiters()
        } else {
            core::ptr::null_mut()
        }
    };
    // SAFETY: waiters were detached exclusively by `take_waiters`.
    unsafe { wake_waiters(waiters) };
}

/// Whether to wait for views in use, or fail.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Busy {
    Fail,
    Wait,
}

/// Unmap up to `max_views` oldest inactive (`active == 0 && ready`) system-cache
/// views under memory pressure so their pages move onto Standby/Modified.
/// Uses the same two-phase unmap protocol as LRU eviction.
pub(crate) fn trim_inactive(max_views: usize) -> usize {
    let mut trimmed = 0usize;
    while trimmed < max_views {
        let picked = {
            let mut g = VACBS.lock();
            let Some(v) = g.as_mut() else {
                break;
            };
            let victim = v
                .vacbs
                .iter()
                .enumerate()
                .filter(|(_, e)| e.ready && e.active == 0 && !e.scm.is_null())
                .min_by_key(|(_, e)| e.used)
                .map(|(i, _)| i);
            let Some(i) = victim else {
                break;
            };
            let e = &mut v.vacbs[i];
            e.active = 1;
            e.ready = false;
            (
                i,
                e.slot
                    .take()
                    .expect("ready trim victim VACB must own its CacheSlot"),
                e.section.take(),
            )
        };
        let (i, mut slot, section) = picked;
        if let Some(section) = section {
            cache::unmap_cache_view(&section, &mut slot, false);
        }
        let waiters = {
            let mut g = VACBS.lock();
            let v = g.as_mut().expect("started");
            let e = &mut v.vacbs[i];
            if !e.scm.is_null() {
                // SAFETY: `e.scm` stays alive while mapped by this VACB (`!ready`).
                let index_ptr = unsafe { (*e.scm).index.get() };
                // SAFETY: `VACBS` is held, giving exclusive access to `e.scm`'s VACB index.
                if let Some(index) = (unsafe { &mut *index_ptr }).as_mut() {
                    index.set(e.view, None);
                }
            }
            e.slot = Some(slot);
            e.scm = core::ptr::null();
            e.view = 0;
            e.active = 0;
            e.ready = true;
            v.take_waiters()
        };
        // SAFETY: waiters were detached exclusively by `take_waiters`.
        unsafe { wake_waiters(waiters) };
        trimmed += 1;
    }
    trimmed
}

/// `CcUnmapVacbArray`: take back every view of `scm` from view
/// `first` on. A view in use fails the call (with [`Busy::Fail`],
/// unmapping nothing) or is waited for.
pub(crate) fn unmap_views(scm: &Scm, first: usize, busy: Busy) -> bool {
    let room = VACBS.lock().as_ref().map_or(0, |v| v.vacbs.len());
    #[expect(
        clippy::disallowed_methods,
        reason = "bounded VACB teardown scratch vector sized to fixed VACB table"
    )]
    let mut taken: Vec<(usize, usize, CacheSlot, Option<SectionRef>)> = Vec::with_capacity(room);
    loop {
        let mut g = VACBS.lock();
        let v = g.as_mut().expect("started");
        // SAFETY: the index is guarded by this lock.
        let Some(index) = (unsafe { &mut *scm.index.get() }).as_mut() else {
            return true;
        };
        let in_use = index
            .mapped()
            .filter(|&(view, _)| view >= first)
            .any(|(_, i)| v.vacbs[i as usize].active != 0 || !v.vacbs[i as usize].ready);
        if in_use {
            if busy == Busy::Fail {
                return false;
            }
            let mut event = MaybeUninit::<KEVENT>::uninit();
            // SAFETY: stack event, signalled before this block ends.
            unsafe {
                wait::init_event_raw(
                    event.as_mut_ptr(),
                    crate::kcore::EventKind::Notification,
                    false,
                )
            };
            let mut waiter = Waiter {
                next: core::ptr::null_mut(),
                event: event.as_mut_ptr(),
            };
            // SAFETY: `waiter` lives on this stack frame until signalled below.
            unsafe { v.enqueue_waiter(&raw mut waiter) };
            drop(g);
            // SAFETY: as above.
            unsafe { wait::wait(Some(event.as_mut_ptr().cast()), None) };
            continue;
        }
        for view in first..index.views() {
            let Some(i) = index.get(view) else { continue };
            // Keep `index[view]` pointing at this `!ready` VACB until MM
            // finishes unmapping `slot`, so a racing `get_va` cannot map
            // the same subsection into another slot meanwhile.
            let e = &mut v.vacbs[i as usize];
            e.active = 1;
            e.ready = false;
            let slot = e
                .slot
                .take()
                .expect("ready VACB in unmap_views must own its CacheSlot");
            taken.push((i as usize, view, slot, e.section.take()));
        }
        break;
    }
    for (i, view, mut slot, section) in taken {
        if let Some(section) = section {
            cache::unmap_cache_view(&section, &mut slot, false);
        }
        let waiters = {
            let mut g = VACBS.lock();
            let v = g.as_mut().expect("started");
            // SAFETY: guarded by `VACBS`.
            if let Some(index) = (unsafe { &mut *scm.index.get() }).as_mut() {
                index.set(view, None);
            }
            let e = &mut v.vacbs[i];
            e.slot = Some(slot);
            e.scm = core::ptr::null();
            e.view = 0;
            e.active = 0;
            e.ready = true;
            v.take_waiters()
        };
        // SAFETY: waiters were detached exclusively by `take_waiters`.
        unsafe { wake_waiters(waiters) };
    }
    true
}

/// Run `f` on the pool with its lock held.
pub(crate) fn with<R>(f: impl FnOnce(&Vacbs) -> R) -> R {
    f(VACBS.lock().as_ref().expect("started"))
}

/// The index of a map's views, made for a section of `size` bytes and
/// installed, or `STATUS_INSUFFICIENT_RESOURCES`.
pub(crate) fn make_index(scm: &Scm, size: u64) -> Result<(), NTSTATUS> {
    let index = crate::lib::cache::vacbidx::VacbIndex::new(size)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    let old = {
        let _g = VACBS.lock();
        // SAFETY: guarded by the lock.
        unsafe { (*scm.index.get()).replace(index) }
    };
    drop(old);
    Ok(())
}

/// Grow a map's index for a section of `size` bytes, keeping its views.
pub(crate) fn grow_index(scm: &Scm, size: u64) -> Result<(), NTSTATUS> {
    let mut index = crate::lib::cache::vacbidx::VacbIndex::new(size)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    let old_views = {
        let _g = VACBS.lock();
        // SAFETY: guarded by the lock.
        unsafe { (*scm.index.get()).as_ref().map_or(0, |i| i.views()) }
    };
    if index.needs_leaf_to_adopt(old_views) {
        let leaf = Leaf::new().map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        let _ = index.insert_leaf(0, leaf);
    }
    let old = {
        let _g = VACBS.lock();
        // SAFETY: guarded by the lock.
        let slot = unsafe { &mut *scm.index.get() };
        match slot.as_mut() {
            Some(old) if old.views() > index.views() => None,
            Some(old) => {
                index.adopt(old);
                slot.replace(index)
            }
            None => slot.replace(index),
        }
    };
    drop(old);
    Ok(())
}

/// Drop a map's index once its views are taken back.
pub(crate) fn drop_index(scm: &Scm) {
    let old = {
        let _g = VACBS.lock();
        // SAFETY: guarded by the lock.
        unsafe { (*scm.index.get()).take() }
    };
    if let Some(old) = &old
        && old.mapped().next().is_some()
    {
        cache_manager_bugcheck(format_args!("a map is deleted with views mapped"));
    }
    drop(old);
}

// ---- tests --------------------------------------------------------------

#[cfg(feature = "selftest")]
mod embedded_tests {
    use super::*;

    /// Exercise concurrent VACB eviction (both `get_va` recycling and
    /// `unmap_views`) against waiting and no-wait lookups of the evicted view
    /// from another processor.
    pub(crate) fn evict_race_test(scm: &Scm) -> Result<(), &'static str> {
        use crate::kcore::thread;
        use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

        struct Shared {
            scm: *const Scm,
            stop: AtomicBool,
            acquired: AtomicU32,
            declined: AtomicU32,
            bad: AtomicBool,
        }

        fn reader(arg: usize) {
            // SAFETY: `arg` points to `Shared` on the test's stack until this
            // thread exits.
            let s = unsafe { &*(arg as *const Shared) };
            // SAFETY: `scm` stays cached for the whole test.
            let scm = unsafe { &*s.scm };
            while !s.stop.load(Ordering::Acquire) {
                match get_va_wait(scm, 0, false) {
                    Ok(Some(v)) => {
                        s.acquired.fetch_add(1, Ordering::Relaxed);
                        drop(v);
                    }
                    Ok(None) => {
                        s.declined.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(STATUS_INSUFFICIENT_RESOURCES) => {}
                    Err(_) => s.bad.store(true, Ordering::Release),
                }
                match get_va_wait(scm, 0, true) {
                    Ok(Some(v)) => {
                        s.acquired.fetch_add(1, Ordering::Relaxed);
                        drop(v);
                    }
                    Ok(None) | Err(STATUS_INSUFFICIENT_RESOURCES) => {}
                    Err(_) => s.bad.store(true, Ordering::Release),
                }
                thread::yield_now();
            }
        }

        // Start clean, then map view 0 and keep only its VACB unpinned so every
        // `get_va(scm, VIEW_BYTES)` must evict view 0.
        unmap_views(scm, 0, Busy::Wait);
        let v0 = get_va(scm, 0).map_err(|_| "could not map view 0")?;
        let keep_vacb = v0.vacb;
        drop(v0);

        let room = VACBS.lock().as_ref().map_or(0, |v| v.vacbs.len());
        #[expect(
            clippy::disallowed_methods,
            reason = "bounded VACB selftest/teardown scratch vector sized to fixed VACB table"
        )]
        let mut pinned = Vec::with_capacity(room);
        {
            let mut g = VACBS.lock();
            let v = g.as_mut().expect("started");
            for (i, e) in v.vacbs.iter_mut().enumerate() {
                if i != keep_vacb {
                    e.active += 1;
                    pinned.push(i);
                }
            }
        }
        let shared = Shared {
            scm: core::ptr::from_ref(scm),
            stop: AtomicBool::new(false),
            acquired: AtomicU32::new(0),
            declined: AtomicU32::new(0),
            bad: AtomicBool::new(false),
        };
        let before = thread::count();
        let worker = thread::create_referenced(
            reader,
            core::ptr::from_ref(&shared).addr(),
            thread::NORMAL_PRIORITY,
            thread::ANYWHERE,
        );
        let worker = match worker {
            Ok(w) => w,
            Err(why) => {
                let mut g = VACBS.lock();
                let v = g.as_mut().expect("started");
                for &i in &pinned {
                    v.vacbs[i].active -= 1;
                }
                drop(g);
                return Err(why);
            }
        };

        // Phase 1: recycle the single unpinned VACB between view 0 and view 1
        // while another CPU concurrently looks up view 0 (wait and no-wait).
        for _ in 0..32 {
            get_va(scm, VIEW_BYTES).ok();
            thread::yield_now();
        }

        // Phase 2: release one extra slot so a racing lookup could claim a
        // second slot if eviction hid the index entry before MM unmapped, and
        // stress `unmap_views` against concurrent lookups.
        let unpin_extra = pinned.last().copied();
        if let Some(extra) = unpin_extra {
            let waiters = {
                let mut g = VACBS.lock();
                let v = g.as_mut().expect("started");
                v.vacbs[extra].active -= 1;
                v.take_waiters()
            };
            // SAFETY: waiters were detached exclusively by `take_waiters`.
            unsafe { wake_waiters(waiters) };
        }
        for _ in 0..32 {
            get_va(scm, 0).ok();
            let _ = unmap_views(scm, 0, Busy::Wait);
            thread::yield_now();
        }
        // Under heavy SMP soak load, ensure the reader thread has completed at
        // least one acquisition (two VACB slots are free here) before stopping.
        while shared.acquired.load(Ordering::Acquire) == 0 && !shared.bad.load(Ordering::Acquire) {
            thread::yield_now();
        }

        shared.stop.store(true, Ordering::Release);
        // SAFETY: `worker` is a live referenced thread object.
        unsafe { wait::wait(Some(worker.cast()), None) };
        // SAFETY: release our reference on `worker` after it has terminated.
        unsafe { crate::object::object::dereference(worker.cast()) };
        thread::settle(before);

        // Restore all temporarily pinned VACBs and unmap test views cleanly.
        let waiters = {
            let mut g = VACBS.lock();
            let v = g.as_mut().expect("started");
            for &i in &pinned {
                if Some(i) != unpin_extra {
                    v.vacbs[i].active -= 1;
                }
            }
            v.take_waiters()
        };
        // SAFETY: waiters were detached exclusively by `take_waiters`.
        unsafe { wake_waiters(waiters) };
        unmap_views(scm, 0, Busy::Wait);

        if shared.bad.load(Ordering::Acquire) {
            return Err("concurrent lookup during VACB eviction failed unexpectedly");
        }
        if shared.acquired.load(Ordering::Relaxed) == 0 {
            return Err("concurrent reader never acquired view 0 during eviction test");
        }
        Ok(())
    }
}
#[cfg(feature = "selftest")]
pub(crate) use embedded_tests::*;
