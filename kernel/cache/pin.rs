//! Mapping and pinning: `CcMapData` hands a file system a view of a
//! range and a handle that is the view's VACB plus one; `CcPinRead`,
//! `CcPinMappedData` and `CcPreparePinWrite` a buffer control block
//! (BCB) that keeps the range's view while it is pinned and records
//! whether the range is dirty. `CcUnpinData` tells the handles apart as
//! Windows does (`nk_cache::bcblist::handle_kind`).
//!
//! On a stream whose modified writing is disabled (the file system's
//! metadata), a pin takes the BCB's resource, shared or with
//! `PIN_EXCLUSIVE` exclusive, and an unpin gives it back, so the lazy
//! writer, which takes it exclusive, never writes a range while it is
//! being changed; on other streams the resource is not used, as in
//! `CcPinFileData`.
//!
//! A dirty BCB's pages are not marked modified in the memory manager
//! until the range is written (`MmSetAddressRangeModified`, then a flush):
//! Windows' order. A BCB nobody pins goes away when it is clean; a dirty
//! one stays on the list for the lazy writer.
//!
//! Partial: a map or pin of a range that crosses a view (256 KiB)
//! boundary stops the system by name; Windows reads past the view for
//! a map, and gives an OBCB for a pin, which no file system of the set
//! needs.

use super::vacb::{self, MappedView};
use super::{
    CcDirtyLock, DIRTY, MASTER, Scm, TAG_BCB, alloc_in_pool, cache_manager_bugcheck, cached, flag,
};
use super::{free_in_pool, or_raise};
use crate::arch::seh::{Context, fourth_argument, stack_argument};
use crate::executive::resource;
use crate::kcore::seh;
use crate::memory::cache::{self, Resident};
use crate::memory::{PAGE_SIZE, flush, map};
use alloc::vec::Vec;
use core::cell::{Cell, UnsafeCell};
use core::ffi::c_void;
use core::mem::ManuallyDrop;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use nk_cache::bcblist::{self, BCB_NODE, BcbList, Entry, Handle, OBCB_NODE};
use nk_cache::{FileOffset, FileRange};
use nk_kcore::{LockedCell, PeekBool};
use nk_memory::pt::Prot;
use nk_ntabi::cc::*;
use nk_ntabi::ex::ERESOURCE;
use nk_ntabi::io::{FILE_OBJECT, IO_STATUS_BLOCK};
use nk_ntabi::status::*;
use nk_ntabi::thread::DISABLE_PAGE_FAULT_CLUSTERING;

/// No VACB.
const NO_VACB: usize = usize::MAX;

/// A buffer control block. Begins with Windows' driver-visible [`PUBLIC_BCB`]
/// prefix (`NodeTypeCode`, `NodeByteSize`, `MappedLength`, `MappedFileOffset`)
/// at offset 0.
#[repr(C)]
pub(crate) struct Bcb {
    pub public: PUBLIC_BCB,
    /// Under [`DIRTY`].
    pub(super) dirty: PeekBool<CcDirtyLock>,
    pub beyond_last_byte: FileOffset,
    pub oldest_lsn: LockedCell<i64, CcDirtyLock>,
    pub newest_lsn: LockedCell<i64, CcDirtyLock>,
    // Under the map's BCB mutex.
    pin_count: Cell<u32>,
    /// Whether active single-BCB pins on this BCB hold its resource, latched
    /// under `Scm.bcb_lock` on the `pin_count` `0 -> 1` transition so a
    /// concurrent `CcSetAdditionalCacheAttributes` can never unbalance pin and
    /// unpin.
    uses_resource: Cell<bool>,
    /// VACB index (`NO_VACB` when unmapped), paired with `base_address` via
    /// Acquire/Release ordering so `take_dirty_run` can read them race-free.
    // ATOMIC(protocol(Lock-Free Publication and Claims)): VACB index published Release with base_address for take_dirty_run
    vacb: AtomicUsize,
    // ATOMIC(protocol(Lock-Free Publication and Claims)): mapped VA published Release with vacb for take_dirty_run
    base_address: AtomicUsize,
    pub scm: *const Scm,
    resource: UnsafeCell<ERESOURCE>,
}

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(offset_of!(Bcb, public) == 0);
    assert!(offset_of!(PUBLIC_BCB, NodeTypeCode) == 0x00);
    assert!(offset_of!(PUBLIC_BCB, NodeByteSize) == 0x02);
    assert!(offset_of!(PUBLIC_BCB, MappedLength) == 0x04);
    assert!(offset_of!(PUBLIC_BCB, MappedFileOffset) == 0x08);
    assert!(size_of::<Bcb>() <= i16::MAX as usize);
};

/// Zero-allocation [`BcbList`] adapter over a live `BcbSlot` slice borrowed
/// under `Scm::with_bcbs`.
struct LiveBcbs<'a>(&'a [super::BcbSlot]);

impl BcbList for LiveBcbs<'_> {
    #[inline]
    fn len(&self) -> usize {
        self.0.len()
    }

    #[inline]
    fn get(&self, index: usize) -> Entry {
        // SAFETY: `LiveBcbs` is only constructed inside `Scm::with_bcbs`, where
        // every `BcbSlot` in `self.0` points to a live `Bcb`.
        unsafe { (*self.0[index].as_ptr()).entry() }
    }
}

impl Bcb {
    #[inline]
    pub(crate) fn file_offset(&self) -> FileOffset {
        FileOffset::new(self.public.MappedFileOffset.cast_unsigned())
    }

    #[inline]
    pub(crate) fn byte_length(&self) -> u32 {
        self.public.MappedLength
    }

    fn resource(&self) -> *mut ERESOURCE {
        self.resource.get()
    }

    pub(crate) fn is_dirty(&self) -> bool {
        self.dirty.peek_acquire()
    }

    fn entry(&self) -> Entry {
        Entry {
            offset: self.file_offset(),
            beyond: self.beyond_last_byte,
            dirty: self.is_dirty(),
        }
    }

    /// Pages the BCB's range touches.
    fn pages(&self) -> u64 {
        FileRange::new(self.file_offset(), self.beyond_last_byte)
            .map_or(0, FileRange::touched_pages)
    }

    /// Its address while pinned: where its first byte is mapped.
    pub(crate) fn base(&self) -> usize {
        self.base_address.load(Ordering::Acquire)
    }
}

/// Whether pins of `scm` take their BCB's resource: its stream is one
/// whose modified writing is disabled.
fn uses_resource(scm: &Scm) -> bool {
    scm.flags() & flag::MODIFIED_WRITE_DISABLED != 0
}

/// Multi-view overlapped buffer control block (`OBCB_NODE = 0x2FA`), used when
/// a `CcMapData`, `CcPinRead`, `CcPinMappedData`, or `CcPreparePinWrite` range
/// spans a 256 KiB view boundary. `node_type` comes first so `handle_kind`
/// distinguishes it from `Bcb` and mapped VACB handles.
#[repr(C)]
struct Obcb {
    node_type: u16,
    holds_resource: crate::kcore::SpinLock<bool>,
    // ATOMIC(lock): pin reference count gating BCB unpin and resource release
    ref_count: AtomicU32,
    scm: *const Scm,
    /// Non-null when created by `CcRemapBcb`: holds one reference on `parent`
    /// so `parent`'s `va_base` mapping and child BCB pins stay alive regardless
    /// of whether the original or remapped handle is unpinned first.
    parent: *mut Obcb,
    /// Temporary contiguous kernel VA mapping of all pinned pages across views.
    va_base: usize,
    va_pages: usize,
    /// Child single-view BCBs (in file-offset order) paired with whether this
    /// `Obcb` acquired that child's `ERESOURCE`.
    bcbs: Vec<(*mut Bcb, AtomicBool)>,
}

/// Commit a `CcPinMappedData` promotion of `ob` under `ob.holds_resource`,
/// returning `true` if this caller won the promotion or `false` if another
/// thread already promoted `ob` (in which case the caller must release its
/// duplicate child `ERESOURCE` acquisitions).
fn try_commit_obcb_promotion(ob: &Obcb, is_remapped: bool) -> bool {
    let mut held = ob.holds_resource.lock();
    if *held {
        return false;
    }
    if !is_remapped {
        for item in &ob.bcbs {
            item.1.store(true, Ordering::Release);
        }
    }
    *held = true;
    true
}

/// Follow any `CcRemapBcb` parent chain to the root `Obcb` that owns the
/// child BCB list and contiguous VA mapping.
fn obcb_root(mut ob: &Obcb) -> &Obcb {
    while !ob.parent.is_null() {
        // SAFETY: `ob` holds a live reference on `ob.parent` until `ob` is freed.
        ob = unsafe { &*ob.parent };
    }
    ob
}

/// Pin a range that spans one or more 256 KiB view boundaries by pinning each
/// view slice and mapping its resident physical frames into a contiguous VA.
fn pin_multi_view(
    scm: &Scm,
    offset: u64,
    length: u32,
    flags: u32,
    how: Use,
    routine: &str,
) -> Result<Option<(usize, usize)>, NTSTATUS> {
    let end = offset.saturating_add(u64::from(length));
    let full_range = FileRange::new(FileOffset::new(offset), FileOffset::new(end))
        .expect("validated multi-view range");
    let mut slices: Vec<(*mut Bcb, usize, usize, bool)> = Vec::new();
    for slice in full_range.view_slices() {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "each view slice is at most VIEW_BYTES (256 KiB)"
        )]
        let part = slice.len() as u32;
        match pin_file_data(scm, slice.start().raw(), part, flags, how, routine) {
            Ok(Some((bcb, va, took_res))) => slices.push((bcb, va, part as usize, took_res)),
            Ok(None) => {
                for (b, _, _, took_res) in slices {
                    // SAFETY: `b` was just pinned by us.
                    unsafe { unpin(b, took_res) };
                }
                return Ok(None);
            }
            Err(st) => {
                for (b, _, _, took_res) in slices {
                    // SAFETY: `b` was just pinned by us.
                    unsafe { unpin(b, took_res) };
                }
                return Err(st);
            }
        }
    }

    // Map every resident page across all slices contiguously into kernel VA.
    let total_pages = crate::rt::usize_from_u64(full_range.touched_pages());
    let Some(mut mapping) = map::KernelMapping::reserve(total_pages) else {
        for (b, _, _, took_res) in slices {
            // SAFETY: `b` was just pinned by us.
            unsafe { unpin(b, took_res) };
        }
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    };
    let mut mapped = 0usize;
    let mut ok = true;
    for &(_, slice_va, slice_len, _) in &slices {
        let mut p = slice_va & !(PAGE_SIZE - 1);
        let limit = (slice_va + slice_len).next_multiple_of(PAGE_SIZE);
        while p < limit {
            let Some(pa) = map::translate(p as u64) else {
                ok = false;
                break;
            };
            if mapping.map_page(mapped, pa, Prot::RW).is_err() {
                ok = false;
                break;
            }
            mapped += 1;
            p += PAGE_SIZE;
        }
        if !ok {
            break;
        }
    }
    if !ok || mapped != total_pages {
        drop(mapping);
        for (b, _, _, took_res) in slices {
            // SAFETY: `b` was just pinned by us.
            unsafe { unpin(b, took_res) };
        }
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    let va_base_u64 = mapping.va();
    let holds_resource = slices.iter().any(|&(_, _, _, took_res)| took_res);
    let bcbs: Vec<(*mut Bcb, AtomicBool)> = slices
        .into_iter()
        .map(|(b, _, _, took_res)| (b, AtomicBool::new(took_res)))
        .collect();
    let obcb = alloc_in_pool(
        Obcb {
            node_type: OBCB_NODE,
            holds_resource: crate::kcore::SpinLock::new(
                crate::kcore::Rank::TableLeaf,
                holds_resource,
            ),
            ref_count: AtomicU32::new(1),
            scm,
            parent: core::ptr::null_mut(),
            va_base: crate::rt::usize_from_u64(va_base_u64),
            va_pages: total_pages,
            bcbs: Vec::new(),
        },
        TAG_BCB,
    );
    if obcb.is_null() {
        drop(mapping);
        for (b, took_res) in bcbs {
            // SAFETY: `b` was just pinned by us.
            unsafe { unpin(b, took_res.into_inner()) };
        }
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    let _ = mapping.into_raw();
    // SAFETY: `obcb` was just allocated exclusively for us and is not yet published.
    unsafe { (*obcb).bcbs = bcbs };
    let buf_va = crate::rt::usize_from_u64(va_base_u64)
        + (crate::rt::usize_from_u64(offset) & (PAGE_SIZE - 1));
    Ok(Some((obcb.addr(), buf_va)))
}

/// Pin `[offset, offset + length)` on `scm`, transparently returning a single
/// `Bcb` handle within a view or an `Obcb` handle across view boundaries.
fn pin_range_any(
    scm: &Scm,
    offset: u64,
    length: u32,
    flags: u32,
    how: Use,
    routine: &str,
) -> Result<Option<(usize, usize)>, NTSTATUS> {
    let view_bytes = cache::VIEW_BYTES as u64;
    let crosses = length > 0
        && (offset / view_bytes) != (offset.saturating_add(u64::from(length) - 1) / view_bytes);
    if crosses {
        pin_multi_view(scm, offset, length, flags, how, routine)
    } else {
        Ok(pin_file_data(scm, offset, length, flags, how, routine)?
            .map(|(b, va, _)| (b.addr(), va)))
    }
}

/// Read an `Obcb` pointer after `kind(addr) == Handle::Obcb`.
///
/// # Safety
/// `address` points to a live `Obcb` that remains valid for `'a`.
unsafe fn obcb_of<'a>(address: usize) -> &'a Obcb {
    // SAFETY: per caller contract; `kind` verified `OBCB_NODE` at `address`.
    unsafe { &*(address as *const Obcb) }
}

/// Unpin (or decrement repin count on) an `Obcb`.
///
/// # Safety
/// `address` points to a live `Obcb` owned by the caller's pin/repin; no
/// `&Obcb` reference to `address` may remain live across this call.
unsafe fn unpin_obcb(address: usize, release_resources: bool) {
    let obcb_ptr = address as *mut Obcb;
    let teardown = {
        // SAFETY: `obcb_ptr` is a live `Obcb` owned by this pin/repin; this
        // shared borrow ends before any mutable teardown or `free_in_pool`.
        let ob = unsafe { &*obcb_ptr };
        // Release child resources on every `CcUnpinData` call (not on
        // `CcUnpinRepinnedBcb`, which passes `release_resources = false`) so
        // repinned `Obcb`s do not deadlock when `CcUnpinRepinnedBcb(...,
        // write_through=1)` acquires exclusive resources.
        if release_resources && core::mem::replace(&mut *ob.holds_resource.lock(), false) {
            if !ob.bcbs.is_empty() {
                for (b, took_res) in &ob.bcbs {
                    if took_res.load(Ordering::Acquire) {
                        // SAFETY: child BCBs stay live while `ob` is pinned.
                        let res = unsafe { (**b).resource() };
                        // SAFETY: `res` was acquired when `ob` pinned or promoted this child.
                        drop(unsafe {
                            resource::ResourceGuard::from_raw_for_thread(
                                res,
                                crate::kcore::thread::current_id(),
                            )
                        });
                    }
                }
            } else if !ob.parent.is_null() {
                // Remapped `Obcb` promoted via `CcPinMappedData` acquired each
                // child BCB's resource on the root `Obcb`.
                let root = obcb_root(ob);
                for (b, _) in &root.bcbs {
                    // SAFETY: root's child BCBs stay live while `ob` holds its parent ref.
                    let res = unsafe { (**b).resource() };
                    // SAFETY: `res` was acquired when `ob` was promoted.
                    drop(unsafe {
                        resource::ResourceGuard::from_raw_for_thread(
                            res,
                            crate::kcore::thread::current_id(),
                        )
                    });
                }
            }
        }
        let prev = ob.ref_count.fetch_sub(1, Ordering::AcqRel);
        if prev > 1 {
            None
        } else {
            // Propagate dirty state into `PfnDb` BEFORE unmapping the contiguous
            // `Obcb` alias (`va_base`) and releasing child VACBs: writes through
            // `va_base` set dirty bits on `va_base`'s PTEs (not the cache view
            // PTEs), so without marking each dirty child's PFNs `MODIFIED` here,
            // `unpin()` clearing `b.vacb` would lose all multi-view dirty writes.
            for (b, _) in &ob.bcbs {
                // SAFETY: child BCBs stay live until unpinned below.
                let child = unsafe { &**b };
                if child.is_dirty() && child.vacb.load(Ordering::Acquire) != NO_VACB {
                    cache::set_range_modified(child.base(), child.byte_length() as usize);
                }
            }
            Some((ob.parent, ob.va_base, ob.va_pages))
        }
    };
    let Some((parent, va_base, va_pages)) = teardown else {
        return;
    };
    if va_pages > 0 {
        // SAFETY: `va_base..va_base+va_pages` is this `Obcb`'s exclusive contiguous alias.
        drop(unsafe { map::KernelMapping::from_raw(va_base as u64, va_pages, true) });
    }
    let bcbs = {
        // SAFETY: `ref_count` reached 0 and all `&Obcb` borrows ended above.
        let ob_mut = unsafe { &mut *obcb_ptr };
        let bcbs = core::mem::take(&mut ob_mut.bcbs);
        // Poison node_type before free so stale handle reuse fails closed.
        ob_mut.node_type = 0;
        bcbs
    };
    // SAFETY: `obcb_ptr` is unreferenced and all borrows ended above.
    unsafe { free_in_pool(obcb_ptr) };
    for (b, _) in bcbs {
        // SAFETY: each child BCB was pinned by this `Obcb`.
        unsafe { unpin(b, false) };
    }
    if !parent.is_null() {
        // SAFETY: `parent` was referenced by this remapped `Obcb`.
        unsafe { unpin_obcb(parent.addr(), false) };
    }
}

/// Stop the system if `[offset, offset + len)` leaves the view that
/// holds `offset` (used only inside single-view [`pin_file_data`]).
fn within_view(v: &MappedView, offset: u64, len: u32, routine: &str) {
    if len > v.left() {
        cache_manager_bugcheck(format_args!(
            "{routine} of {len:#x} bytes at {offset:#x} crosses a view's end"
        ));
    }
}

/// `ETHREAD.DisablePageFaultClustering` set to `on` around `f`, restoring the
/// previous value on both normal return and SEH unwind.
fn with_clustering_off<R>(on: bool, f: impl FnOnce() -> R) -> R {
    struct ClusteringGuard {
        thread: *mut u8,
        was: u8,
    }
    impl Drop for ClusteringGuard {
        fn drop(&mut self) {
            // SAFETY: restores the current thread's own clustering byte.
            unsafe {
                self.thread
                    .wrapping_add(DISABLE_PAGE_FAULT_CLUSTERING)
                    .write(self.was)
            };
        }
    }
    let thread = crate::kcore::pcr::current_thread();
    // SAFETY: reads the current thread's own clustering byte.
    let was = unsafe { thread.wrapping_add(DISABLE_PAGE_FAULT_CLUSTERING).read() };
    let guard = ClusteringGuard { thread, was };
    if on {
        // SAFETY: sets the current thread's own clustering byte.
        unsafe { thread.wrapping_add(DISABLE_PAGE_FAULT_CLUSTERING).write(1) };
    }
    crate::kcore::seh::drop_on_unwind(guard, |_| f())
}

/// What `CcMapData` is entered as: the fourth argument is the flags,
/// the fifth where the handle goes, the sixth where the buffer does.
///
/// # Safety
/// Called by a file system as `CcMapData` on a cached file, with
/// `context` from `nk_with_caller_context`.
#[unsafe(no_mangle)]
unsafe extern "C" fn nk_cc_map_data(
    file: *mut FILE_OBJECT,
    offset: *const i64,
    length: u32,
    context: *mut Context,
) -> u8 {
    // SAFETY: `context` is the live caller frame from `nk_with_caller_context`.
    let ctx = unsafe { &*context };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "ULONG flags ABI argument occupies the low 32 bits of the register"
    )]
    let flags = fourth_argument(ctx) as u32;
    // SAFETY: `CcMapData` passes `Bcb` as the 5th argument on the caller stack.
    let bcb_out = unsafe { stack_argument(ctx, 4) as *mut usize };
    // SAFETY: `CcMapData` passes `Buffer` as the 6th argument on the caller stack.
    let buffer_out = unsafe { stack_argument(ctx, 5) as *mut usize };
    // SAFETY: `file` is a live cached `FILE_OBJECT` from `CcMapData`.
    let scm = unsafe { cached(file, "CcMapData") };
    // SAFETY: `offset` is a readable `LARGE_INTEGER` pointer from `CcMapData`.
    let off = unsafe { offset.read_unaligned() }.cast_unsigned();
    if flags & MAP_WAIT == 0 {
        // SAFETY: `buffer_out` is writable per contract (CcPinFileData clears it first).
        unsafe { buffer_out.write(0) };
    }
    let r = map_data(scm, off, length, flags);
    // SAFETY: `context` is the live caller frame from `nk_with_caller_context`.
    match unsafe { or_raise(context, r) } {
        Some((mapped, va)) => {
            let handle = mapped.into_driver_handle();
            // SAFETY: `bcb_out` and `buffer_out` are writable output pointers from `CcMapData`.
            unsafe { bcb_out.write(handle) };
            // SAFETY: `buffer_out` is a writable output pointer from `CcMapData`.
            unsafe { buffer_out.write(va) };
            1
        }
        None => 0,
    }
}

/// RAII owner of a mapped cache range (`vacb::MappedView` or cross-view OBCB)
/// that automatically unmaps/unpins on error or SEH unwind until handed to a
/// driver via [`Self::into_driver_handle`].
enum MappedInner {
    View(vacb::MappedView),
    Obcb(usize),
}

struct MappedHandle(Option<MappedInner>);

impl MappedHandle {
    fn view(v: vacb::MappedView) -> Self {
        Self(Some(MappedInner::View(v)))
    }

    fn obcb(h: usize) -> Self {
        Self(Some(MappedInner::Obcb(h)))
    }

    fn into_driver_handle(mut self) -> usize {
        match self.0.take().expect("MappedHandle still owned") {
            MappedInner::View(v) => v.into_driver_handle(),
            MappedInner::Obcb(h) => h,
        }
    }
}

impl Drop for MappedHandle {
    fn drop(&mut self) {
        if let Some(MappedInner::Obcb(h)) = self.0.take() {
            // SAFETY: `h` is an owned OBCB handle produced by `pin_multi_view`.
            unsafe { unpin_obcb(h, true) };
        }
    }
}

/// `CcMapData` core: returns `Ok(Some((mapped, va)))` on success or `Ok(None)`
/// when non-blocking wait is refused.
fn map_data(
    scm: &Scm,
    offset: u64,
    length: u32,
    flags: u32,
) -> Result<Option<(MappedHandle, usize)>, NTSTATUS> {
    let wait = flags & MAP_WAIT != 0;
    let Some(v) = vacb::get_va_wait(scm, offset, wait)? else {
        return Ok(None);
    };
    if length > v.left() {
        // Cross-view map: release single VACB and return a contiguous `Obcb`.
        drop(v);
        return Ok(
            pin_multi_view(scm, offset, length, flags, Use::ReadOnly, "CcMapData")?
                .map(|(h, va)| (MappedHandle::obcb(h), va)),
        );
    }
    let va = v.va();
    seh::drop_on_unwind(Cell::new(Some(v)), |view_slot| {
        let resident = if wait && flags & MAP_NO_READ != 0 {
            Ok(true)
        } else {
            let mode = if wait {
                Resident::FaultIn
            } else {
                Resident::NoIo
            };
            with_clustering_off(flags & MAP_DISABLE_PAGEFAULT_CLUSTERING != 0, || {
                cache::make_resident(va, length as usize, mode)
            })
        };
        match resident {
            Ok(true) => {
                let view = view_slot.take().expect("MappedView held");
                Ok(Some((MappedHandle::view(view), va)))
            }
            Ok(false) => Ok(None),
            Err(status) => Err(status),
        }
    })
}

/// How a pin uses its range.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Use {
    /// It reads, and takes no resource.
    ReadOnly,
    /// It may change the range: the resource is taken where the stream
    /// uses it.
    ReadWrite,
    /// It overwrites the range: pages wholly inside are not read.
    WriteOnly,
}

/// Owned RAII guard for one active BCB pin (and optional `ERESOURCE` hold),
/// ensuring [`unpin`] runs on error or SEH unwind across paging I/O.
///
/// # Invariants
/// `bcb` points to a live [`Bcb`] with one pin count owned by this handle, plus
/// one `ERESOURCE` acquisition when `release_resource` is true.
struct PinnedBcb {
    bcb: NonNull<Bcb>,
    release_resource: bool,
}

impl PinnedBcb {
    fn into_raw(self) -> *mut Bcb {
        ManuallyDrop::new(self).bcb.as_ptr()
    }
}

impl Drop for PinnedBcb {
    fn drop(&mut self) {
        // SAFETY: `self` owns this pin and no `&Bcb` reference is live here.
        unsafe { unpin(self.bcb.as_ptr(), self.release_resource) };
    }
}

/// `CcPinFileData`: pin `[offset, offset + length)` of `scm`. `None`
/// when, without waiting, the BCB's resource or the pages are not to be
/// had, or with `PIN_IF_BCB` no BCB covers the range; nothing is held
/// then.
fn pin_file_data(
    scm: &Scm,
    offset: u64,
    length: u32,
    flags: u32,
    how: Use,
    routine: &str,
) -> Result<Option<(*mut Bcb, usize, bool)>, NTSTATUS> {
    let wait = flags & PIN_WAIT != 0;
    let section_size = scm.section_size.peek_acquire();
    let end = match offset.checked_add(u64::from(length)) {
        Some(e) if e <= section_size => e,
        _ => cache_manager_bugcheck(format_args!(
            "{routine} of {length:#x} bytes at {offset:#x} is beyond the section ({section_size:#x})"
        )),
    };
    let Some(v) = vacb::get_va_wait(scm, offset, wait)? else {
        return Ok(None);
    };
    within_view(&v, offset, length, routine);
    // A new BCB of a pinned metadata stream covers whole pages, within
    // the view.
    let whole_pages = how == Use::ReadWrite
        && scm.flags() & (flag::PIN_ACCESS | flag::MODIFIED_WRITE_DISABLED)
            == flag::PIN_ACCESS | flag::MODIFIED_WRITE_DISABLED;
    let req_range =
        FileRange::new(FileOffset::new(offset), FileOffset::new(end)).expect("validated pin range");
    let bcb_range = nk_cache::range::bcb_extent(req_range, whole_pages);
    let (bcb_offset, bcb_end) = (bcb_range.start().raw(), bcb_range.end().raw());
    const { assert!(size_of::<Bcb>() <= i16::MAX as usize) };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "size_of::<Bcb>() is compile-time asserted to fit in i16"
    )]
    let node_byte_size = size_of::<Bcb>() as i16;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "single-view BCB extent is at most VIEW_BYTES (256 KiB)"
    )]
    let mapped_length = (bcb_end - bcb_offset) as u32;
    let fresh = alloc_in_pool(
        Bcb {
            public: PUBLIC_BCB {
                NodeTypeCode: BCB_NODE as i16,
                NodeByteSize: node_byte_size,
                MappedLength: mapped_length,
                MappedFileOffset: bcb_offset as i64,
            },
            dirty: PeekBool::new(false),
            beyond_last_byte: FileOffset::new(bcb_end),
            oldest_lsn: LockedCell::new(0),
            newest_lsn: LockedCell::new(0),
            pin_count: Cell::new(0),
            uses_resource: Cell::new(false),
            vacb: AtomicUsize::new(NO_VACB),
            base_address: AtomicUsize::new(0),
            scm,
            #[expect(
                clippy::disallowed_methods,
                reason = "ERESOURCE is an all-zero-valid C ABI struct initialized by ExInitializeResourceLite below"
            )]
            // SAFETY: initialised below, before the BCB is seen.
            resource: UnsafeCell::new(unsafe { core::mem::zeroed() }),
        },
        TAG_BCB,
    );
    let Some(fresh_nn) = NonNull::new(fresh) else {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    };
    // SAFETY: `fresh` is uniquely owned and not yet published.
    let fresh_res = unsafe { (*fresh).resource() };
    // SAFETY: `fresh_res` is the pinned `ERESOURCE` inside `fresh`.
    let _ = resource::init(unsafe { &mut *fresh_res.cast::<core::mem::MaybeUninit<_>>() });
    let mut view_opt = Some(v);
    let (bcb_nn, used_fresh, takes_resource) = scm.with_bcbs(|bcbs, _| {
        let view = LiveBcbs(bcbs);
        let (bcb, used_fresh) = match bcblist::find(&view, req_range) {
            Ok(i) => (bcbs[i], false),
            Err(_) if flags & PIN_IF_BCB != 0 => {
                return (None, false, false);
            }
            Err(_) => {
                let at = bcblist::partition_offset(&view, FileOffset::new(bcb_offset));
                if bcbs.try_reserve(1).is_err() {
                    return (None, false, false);
                }
                let slot = super::BcbSlot::new(fresh_nn);
                bcbs.insert(at, slot);
                (slot, true)
            }
        };
        // SAFETY: BCBs on the list are live under the mutex.
        let b = unsafe { &*bcb.as_ptr() };
        let prev = b.pin_count.get();
        b.pin_count.set(prev + 1);
        // Sample `MODIFIED_WRITE_DISABLED` once inside `bcb_lock` and latch
        // `b.uses_resource` on the `0 -> 1` pin transition so every single-BCB
        // pin (`how != Use::ReadOnly`) agrees with `CcUnpinData`.
        if prev == 0 {
            b.uses_resource.set(uses_resource(scm));
        }
        let takes_resource = how != Use::ReadOnly && b.uses_resource.get();
        if b.vacb.load(Ordering::Relaxed) == NO_VACB {
            let adopted = view_opt.take().expect("MappedView held");
            b.base_address.store(
                adopted.va() - crate::rt::usize_from_u64(offset - b.file_offset().raw()),
                Ordering::Relaxed,
            );
            b.vacb.store(adopted.into_raw_vacb(), Ordering::Release);
        }
        (NonNull::new(bcb.as_ptr()), used_fresh, takes_resource)
    });
    if !used_fresh {
        // SAFETY: `fresh` was never published to `bcbs`.
        unsafe { resource::delete(fresh_res) };
        // SAFETY: `fresh` is uniquely owned and its resource was deleted above.
        unsafe { free_in_pool(fresh) };
    }
    drop(view_opt);
    let Some(bcb_nn) = bcb_nn else {
        return if flags & PIN_IF_BCB != 0 {
            Ok(None)
        } else {
            Err(STATUS_INSUFFICIENT_RESOURCES)
        };
    };
    let mut pinned = PinnedBcb {
        bcb: bcb_nn,
        release_resource: false,
    };
    let buffer = {
        // SAFETY: pinned by `pinned`, so live.
        let b = unsafe { bcb_nn.as_ref() };
        if takes_resource {
            let how = if flags & PIN_EXCLUSIVE != 0 {
                None
            } else {
                Some(nk_executive::resource::Shared::StarveExclusive)
            };
            let crit = crate::kcore::mutex::CriticalRegionGuard::enter();
            // SAFETY: `b.resource()` was initialized when `b` was created.
            let Some(guard) =
                (unsafe { resource::ResourceGuard::acquire(b.resource(), wait, how, &crit) })
            else {
                return Ok(None);
            };
            let _ = guard.into_raw();
            pinned.release_resource = true;
        }
        b.base() + crate::rt::usize_from_u64(offset - b.file_offset().raw())
    };
    let bcb_ptr = if flags & PIN_NO_READ == 0 {
        let mode = match how {
            Use::WriteOnly => Resident::WillOverwrite,
            _ if wait => Resident::FaultIn,
            _ => Resident::NoIo,
        };
        let ok = seh::drop_on_unwind(Cell::new(Some(pinned)), |slot| {
            match cache::make_resident(buffer, length as usize, mode) {
                Ok(true) => Ok(Some(slot.take().expect("PinnedBcb held").into_raw())),
                Ok(false) => Ok(None),
                Err(status) => Err(status),
            }
        })?;
        let Some(ptr) = ok else {
            return Ok(None);
        };
        ptr
    } else {
        pinned.into_raw()
    };
    super::trace(format_args!(
        "{routine} {:p} {offset:#x}+{length:#x}: bcb {bcb_ptr:p}",
        core::ptr::from_ref(scm)
    ));
    Ok(Some((bcb_ptr, buffer, takes_resource)))
}

/// `CcUnpinFileData`: one pin fewer, the resource given back if the pin
/// took it. A BCB nobody pins gives its view back, and goes if clean.
///
/// # Safety
/// `bcb` points to a live `Bcb` owned by the caller's pin; no `&Bcb`
/// reference to `bcb` may remain live across this call.
unsafe fn unpin(bcb: *mut Bcb, release_resource: bool) {
    let (view, free) = {
        // SAFETY: `bcb` is live until `free_in_pool` after this scope ends.
        let b = unsafe { &*bcb };
        if release_resource {
            // SAFETY: the pin took it on this thread.
            drop(unsafe {
                resource::ResourceGuard::from_raw_for_thread(
                    b.resource(),
                    crate::kcore::thread::current_id(),
                )
            });
        }
        // SAFETY: a BCB names its live map.
        let scm = unsafe { &*b.scm };
        scm.with_bcbs(|bcbs, _| {
            let count = b.pin_count.get();
            if count == 0 {
                cache_manager_bugcheck(format_args!("a BCB nobody pins is unpinned ({bcb:p})"));
            }
            b.pin_count.set(count - 1);
            if count > 1 {
                return (NO_VACB, false);
            }
            // Mark dirty pages modified in PfnDb before releasing the VACB so a
            // subsequent flush never loses writes even after `b.vacb` is cleared.
            if b.is_dirty() && b.vacb.load(Ordering::Acquire) != NO_VACB {
                cache::set_range_modified(b.base(), b.byte_length() as usize);
            }
            let view = b.vacb.swap(NO_VACB, Ordering::AcqRel);
            b.base_address.store(0, Ordering::Release);
            let free = !b.is_dirty();
            if free {
                bcbs.retain(|&x| x.as_ptr() != bcb);
            }
            (view, free)
        })
    };
    if view != NO_VACB {
        vacb::release_bcb_vacb(view);
    }
    if free {
        let res = {
            // SAFETY: off the list, pinned by nobody, and all `&Bcb` borrows ended above.
            let b_mut = unsafe { &mut *bcb };
            // Poison node_type before free so stale handle reuse fails closed.
            b_mut.public.NodeTypeCode = 0;
            b_mut.resource()
        };
        // SAFETY: `res` is the initialized `ERESOURCE` of unreferenced `bcb`.
        unsafe { resource::delete(res) };
        // SAFETY: `bcb` is off the list, unpinned, and its resource was deleted above.
        unsafe { free_in_pool(bcb) };
    }
}

/// The kind of a handle a file system gives back.
///
/// # Safety
/// If `handle` is non-zero with bit 0 clear, `handle` must be readable as a
/// `u16` node type.
unsafe fn kind(handle: usize) -> Handle {
    bcblist::handle_kind(handle, |address| {
        // SAFETY: per caller contract, a handle with bit 0 clear points at a node type.
        unsafe { (address as *const u16).read() }
    })
}

/// The BCB a handle is, or stop: `routine` was given something else.
///
/// # Safety
/// `handle` is a live BCB handle that remains valid for `'a`.
unsafe fn bcb_of<'a>(handle: usize, routine: &str) -> &'a Bcb {
    // SAFETY: per caller contract.
    match unsafe { kind(handle) } {
        // SAFETY: a BCB handle points at a live BCB.
        Handle::Bcb => unsafe { &*(handle as *const Bcb) },
        other => cache_manager_bugcheck(format_args!(
            "{routine} was given {handle:#x}, which is not a BCB ({other:?})"
        )),
    }
}

/// What `CcPinRead` is entered as: the fourth argument is the flags,
/// the fifth where the BCB goes, the sixth where the buffer does.
///
/// # Safety
/// As [`nk_cc_map_data`], for `CcPinRead`.
#[unsafe(no_mangle)]
unsafe extern "C" fn nk_cc_pin_read(
    file: *mut FILE_OBJECT,
    offset: *const i64,
    length: u32,
    context: *mut Context,
) -> u8 {
    // SAFETY: `context` is the live caller frame from `nk_with_caller_context`.
    let ctx = unsafe { &*context };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "ULONG flags ABI argument occupies the low 32 bits of the register"
    )]
    let flags = fourth_argument(ctx) as u32;
    // SAFETY: `CcPinRead` passes `Bcb` as the 5th argument on the caller stack.
    let bcb_out = unsafe { stack_argument(ctx, 4) as *mut usize };
    // SAFETY: `CcPinRead` passes `Buffer` as the 6th argument on the caller stack.
    let buffer_out = unsafe { stack_argument(ctx, 5) as *mut usize };
    // SAFETY: `file` is a live cached `FILE_OBJECT` from `CcPinRead`.
    let scm = unsafe { cached(file, "CcPinRead") };
    // SAFETY: `offset` is a readable `LARGE_INTEGER` pointer from `CcPinRead`.
    let off = unsafe { offset.read_unaligned() }.cast_unsigned();
    let r = pin_range_any(scm, off, length, flags, Use::ReadWrite, "CcPinRead");
    // SAFETY: `context` is the live caller frame from `nk_with_caller_context`.
    match unsafe { or_raise(context, r) } {
        Some((handle, buffer)) => {
            // SAFETY: `bcb_out` is a writable output pointer from `CcPinRead`.
            unsafe { bcb_out.write(handle) };
            // SAFETY: `buffer_out` is a writable output pointer from `CcPinRead`.
            unsafe { buffer_out.write(buffer) };
            1
        }
        None => 0,
    }
}

/// What `CcPinMappedData` is entered as: the fourth argument is the
/// flags, the fifth the handle `CcMapData` gave, replaced by a BCB.
///
/// # Safety
/// As [`nk_cc_map_data`], for `CcPinMappedData`.
#[unsafe(no_mangle)]
unsafe extern "C" fn nk_cc_pin_mapped_data(
    file: *mut FILE_OBJECT,
    offset: *const i64,
    length: u32,
    context: *mut Context,
) -> u8 {
    // SAFETY: `context` is the live caller frame from `nk_with_caller_context`.
    let ctx = unsafe { &*context };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "ULONG flags ABI argument occupies the low 32 bits of the register"
    )]
    let flags = fourth_argument(ctx) as u32;
    // SAFETY: `CcPinMappedData` passes `Bcb` as the 5th argument on the caller stack.
    let bcb_io = unsafe { stack_argument(ctx, 4) as *mut usize };
    // SAFETY: `file` is a live cached `FILE_OBJECT` from `CcPinMappedData`.
    let scm = unsafe { cached(file, "CcPinMappedData") };
    // SAFETY: `bcb_io` is a readable/writable handle pointer from `CcPinMappedData`.
    let old_handle = unsafe { bcb_io.read() };
    // Matching Windows' CcPinMappedData (`testb $1, %al; je return_true`):
    // a null or already-pinned BCB handle succeeds immediately without
    // dereferencing.
    if old_handle == 0 {
        return 1;
    }
    // SAFETY: `old_handle` is a non-null cache manager handle from `CcPinMappedData`.
    let old_kind = unsafe { kind(old_handle) };
    if matches!(old_kind, Handle::Bcb) {
        return 1;
    }
    if matches!(old_kind, Handle::Obcb) {
        // Promote a cross-view `CcMapData` (or `CcRemapBcb`) `Obcb`
        // in-place so the caller's existing contiguous `Buffer` VA stays
        // mapped while acquiring every child BCB's `ERESOURCE`.
        // Use shared `&Obcb` + `holds_resource` spin lock to avoid `&mut`
        // aliasing UB and serialize concurrent promotions without holding
        // a spin lock across blocking `ExAcquireResource*` calls.
        // SAFETY: `old_handle` was verified to be `Handle::Obcb` above.
        let ob = unsafe { obcb_of(old_handle) };
        if *ob.holds_resource.lock() {
            return 1;
        }
        if uses_resource(scm) {
            let wait = flags & PIN_WAIT != 0;
            let exclusive = flags & PIN_EXCLUSIVE != 0;
            let is_remapped = !ob.parent.is_null() && ob.bcbs.is_empty();
            let targets: &[(*mut Bcb, AtomicBool)] = if is_remapped {
                &obcb_root(ob).bcbs
            } else {
                &ob.bcbs
            };
            let mut held: Vec<resource::ResourceGuard> = Vec::new();
            let crit = crate::kcore::mutex::CriticalRegionGuard::enter();
            for &(child, _) in targets {
                // SAFETY: child BCBs stay live while `ob` is pinned.
                let res = unsafe { (*child).resource() };
                let how = if exclusive {
                    None
                } else {
                    Some(nk_executive::resource::Shared::StarveExclusive)
                };
                // SAFETY: `res` is the initialized `ERESOURCE` of live child BCB `child`.
                let Some(guard) =
                    (unsafe { resource::ResourceGuard::acquire(res, wait, how, &crit) })
                else {
                    for g in held.into_iter().rev() {
                        drop(g);
                    }
                    return 0;
                };
                held.push(guard);
            }
            if try_commit_obcb_promotion(ob, is_remapped) {
                for g in held {
                    let _ = g.into_raw();
                }
            } else {
                // Another thread promoted this `Obcb` while we were
                // acquiring child resources; release our duplicate holds
                // so `CcUnpinData` never leaks a shared acquisition.
                for g in held.into_iter().rev() {
                    drop(g);
                }
            }
        }
        return 1;
    }
    if !matches!(old_kind, Handle::Mapped(_)) {
        cache_manager_bugcheck(format_args!(
            "CcPinMappedData was given {old_handle:#x}, which is not a mapping"
        ));
    }
    // SAFETY: `offset` is a readable `LARGE_INTEGER` pointer from `CcPinMappedData`.
    let off = unsafe { offset.read_unaligned() }.cast_unsigned();
    let r = pin_range_any(scm, off, length, flags, Use::ReadWrite, "CcPinMappedData");
    // SAFETY: `context` is the live caller frame from `nk_with_caller_context`.
    match unsafe { or_raise(context, r) } {
        Some((handle, _)) => {
            match old_kind {
                Handle::Mapped(address) => {
                    let _ = vacb::release_mapped_handle(address);
                }
                Handle::Obcb => {
                    // SAFETY: `old_handle` is a live OBCB handle replaced by `handle`.
                    unsafe { unpin_obcb(old_handle, true) };
                }
                _ => {}
            }
            // SAFETY: `bcb_io` is a writable output pointer from `CcPinMappedData`.
            unsafe { bcb_io.write(handle) };
            1
        }
        None => 0,
    }
}

/// What `CcPreparePinWrite` is entered as: the fourth argument is
/// `Zero`, the fifth the flags, the sixth where the BCB goes, the
/// seventh where the buffer does.
///
/// # Safety
/// As [`nk_cc_map_data`], for `CcPreparePinWrite`.
#[unsafe(no_mangle)]
unsafe extern "C" fn nk_cc_prepare_pin_write(
    file: *mut FILE_OBJECT,
    offset: *const i64,
    length: u32,
    context: *mut Context,
) -> u8 {
    // SAFETY: `context` is the live caller frame from `nk_with_caller_context`.
    let ctx = unsafe { &*context };
    let zero = (fourth_argument(ctx) & 0xff) != 0;
    // SAFETY: `CcPreparePinWrite` passes `Flags` as the 5th argument on the caller stack.
    let flags_raw = unsafe { stack_argument(ctx, 4) };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "ULONG flags ABI argument occupies the low 32 bits of the stack slot"
    )]
    let flags = flags_raw as u32;
    // SAFETY: `CcPreparePinWrite` passes `Bcb` as the 6th argument on the caller stack.
    let bcb_out = unsafe { stack_argument(ctx, 5) as *mut usize };
    // SAFETY: `CcPreparePinWrite` passes `Buffer` as the 7th argument on the caller stack.
    let buffer_out = unsafe { stack_argument(ctx, 6) as *mut usize };
    // SAFETY: `file` is a live cached `FILE_OBJECT` from `CcPreparePinWrite`.
    let scm = unsafe { cached(file, "CcPreparePinWrite") };
    // SAFETY: `offset` is a readable `LARGE_INTEGER` pointer from `CcPreparePinWrite`.
    let off = unsafe { offset.read_unaligned() }.cast_unsigned();
    if flags & PIN_CALLER_TRACKS_DIRTY_DATA != 0 {
        // Matching Windows `CcPreparePinWrite` (`flags & 0x20`): map the
        // range without creating a BCB or acquiring a BCB resource so the
        // caller (e.g. NTFS LFS) tracks dirty state itself and may call
        // `CcUnpinData` from any thread.
        let map_flags = (flags & MAP_WAIT) | MAP_NO_READ;
        let map_res = map_data(scm, off, length, map_flags);
        // SAFETY: `context` is the live caller frame from `nk_with_caller_context`.
        let Some((mapped, buffer)) = (unsafe { or_raise(context, map_res) }) else {
            return 0;
        };
        let prep_res = seh::drop_on_unwind(Cell::new(Some(mapped)), |slot| {
            if flags & PIN_NO_READ == 0 {
                let mode = if flags & PIN_WAIT != 0 {
                    Resident::WillOverwrite
                } else {
                    Resident::NoIo
                };
                match cache::make_resident(buffer, length as usize, mode) {
                    Ok(true) => {}
                    Ok(false) => return Ok(None),
                    Err(status) => return Err(status),
                }
            }
            if zero {
                // SAFETY: `buffer` is a mapped cache view of at least `length` writable bytes.
                unsafe { core::ptr::write_bytes(buffer as *mut u8, 0, length as usize) };
            }
            let handle = slot.take().expect("MappedHandle held").into_driver_handle();
            Ok(Some(handle))
        });
        // SAFETY: `context` is the live caller frame from `nk_with_caller_context`.
        let Some(handle) = (unsafe { or_raise(context, prep_res) }) else {
            return 0;
        };
        // SAFETY: `bcb_out` is a writable output pointer from `CcPreparePinWrite`.
        unsafe { bcb_out.write(handle) };
        // SAFETY: `buffer_out` is a writable output pointer from `CcPreparePinWrite`.
        unsafe { buffer_out.write(buffer) };
        return 1;
    }
    let r = pin_range_any(scm, off, length, flags, Use::WriteOnly, "CcPreparePinWrite");
    // SAFETY: `context` is the live caller frame from `nk_with_caller_context`.
    match unsafe { or_raise(context, r) } {
        Some((handle, buffer)) => {
            if zero {
                // SAFETY: `buffer` is a pinned cache view of at least `length` writable bytes.
                unsafe { core::ptr::write_bytes(buffer as *mut u8, 0, length as usize) };
            }
            // SAFETY: `handle` was pinned above.
            unsafe { set_dirty_pinned_data(handle, None) };
            // SAFETY: `bcb_out` is a writable output pointer from `CcPreparePinWrite`.
            unsafe { bcb_out.write(handle) };
            // SAFETY: `buffer_out` is a writable output pointer from `CcPreparePinWrite`.
            unsafe { buffer_out.write(buffer) };
            1
        }
        None => 0,
    }
}

/// Mark `b` dirty and charge its pages, `lsn` (if given) its newest log
/// sequence number.
fn set_dirty(b: &Bcb, lsn: Option<i64>) {
    // SAFETY: a BCB names its live map.
    let scm = unsafe { &*b.scm };
    let became_dirty = {
        let _m = MASTER.lock();
        let mut d = DIRTY.lock();
        if let Some(lsn) = lsn {
            if b.oldest_lsn.read(&d) == 0 {
                b.oldest_lsn.set(&mut d, lsn);
            }
            b.newest_lsn.set(&mut d, lsn);
        }
        if !b.dirty.replace_release(&mut d, true) {
            let pages = b.pages();
            scm.dirty_pages.update_release(&mut d, |p| p + pages);
            d.pages += pages;
            true
        } else {
            false
        }
    };
    if became_dirty {
        super::lazy::schedule_scan();
    }
}

/// Restore `b` to dirty after a transient flush failure, preserving both
/// `oldest_lsn` and `newest_lsn` captured before [`set_clean`].
fn restore_dirty_lsns(b: &Bcb, oldest_lsn: i64, newest_lsn: i64) {
    // SAFETY: a BCB names its live map.
    let scm = unsafe { &*b.scm };
    let became_dirty = {
        let _m = MASTER.lock();
        let mut d = DIRTY.lock();
        let cur_oldest = b.oldest_lsn.read(&d);
        if oldest_lsn != 0 && (cur_oldest == 0 || oldest_lsn < cur_oldest) {
            b.oldest_lsn.set(&mut d, oldest_lsn);
        }
        let cur_newest = b.newest_lsn.read(&d);
        if newest_lsn != 0 && newest_lsn > cur_newest {
            b.newest_lsn.set(&mut d, newest_lsn);
        }
        if !b.dirty.replace_release(&mut d, true) {
            let pages = b.pages();
            scm.dirty_pages.update_release(&mut d, |p| p + pages);
            d.pages += pages;
            true
        } else {
            false
        }
    };
    if became_dirty {
        super::lazy::schedule_scan();
    }
}

/// Mark `b` clean, take its pages off the counts, and atomically return
/// `(was_dirty, oldest_lsn, newest_lsn)` under `DIRTY` so flushing paths
/// cannot race or lose a concurrent LSN update before clearing.
pub(crate) fn set_clean(b: &Bcb) -> (bool, i64, i64) {
    // SAFETY: a BCB names its live map.
    let scm = unsafe { &*b.scm };
    let mut d = DIRTY.lock();
    let was_dirty = b.dirty.replace_release(&mut d, false);
    if was_dirty {
        let pages = b.pages();
        scm.dirty_pages.update_release(&mut d, |p| p - pages);
        d.pages -= pages;
    }
    let oldest = b.oldest_lsn.replace(&mut d, 0);
    let newest = b.newest_lsn.replace(&mut d, 0);
    (was_dirty, oldest, newest)
}

/// Mark a pinned BCB or OBCB handle dirty, optionally recording `lsn`.
///
/// # Safety
/// `handle` is a live BCB or OBCB handle returned by pin routines.
unsafe fn set_dirty_pinned_data(handle: usize, lsn: Option<i64>) {
    // SAFETY: caller guarantees `handle` is a live BCB or OBCB handle.
    match unsafe { kind(handle) } {
        Handle::Bcb => {
            // SAFETY: `handle` is a live BCB handle.
            set_dirty(unsafe { bcb_of(handle, "CcSetDirtyPinnedData") }, lsn);
        }
        Handle::Obcb => {
            // SAFETY: `handle` is a live OBCB handle.
            let ob = obcb_root(unsafe { obcb_of(handle) });
            for (child, _) in &ob.bcbs {
                // SAFETY: child BCBs live while `ob` is pinned.
                set_dirty(unsafe { &**child }, lsn);
            }
        }
        other => cache_manager_bugcheck(format_args!(
            "CcSetDirtyPinnedData was given {handle:#x} ({other:?})"
        )),
    }
}

/// [`CcSetDirtyPinnedData`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccsetdirtypinneddata):
/// the pinned range is dirty. Nothing reaches the memory manager until
/// the range is written.
///
/// # Safety
/// `bcb` is a handle from a pin (`Bcb` or `Obcb`); `lsn` null or readable.
pub(crate) unsafe extern "C" fn CcSetDirtyPinnedData(bcb: *mut c_void, lsn: *const i64) {
    // SAFETY: per caller contract.
    let lsn = (!lsn.is_null()).then(|| unsafe { lsn.read_unaligned() });
    // SAFETY: per caller contract.
    unsafe { set_dirty_pinned_data(bcb.addr(), lsn) };
}

/// [`CcUnpinData`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccunpindata):
/// give back a mapping or a pin.
///
/// # Safety
/// `bcb` is a handle from `CcMapData` or a pin, not given back yet.
pub(crate) unsafe extern "C" fn CcUnpinData(bcb: *mut c_void) {
    // SAFETY: per caller contract.
    match unsafe { kind(bcb.addr()) } {
        Handle::Mapped(address) => {
            if !vacb::release_mapped_handle(address) {
                cache_manager_bugcheck(format_args!(
                    "CcUnpinData was given {bcb:p}, which is no mapping"
                ));
            }
        }
        Handle::Bcb => {
            let release_resource = {
                // SAFETY: `bcb` is a live BCB handle; borrow ends before `unpin`.
                let b = unsafe { bcb_of(bcb.addr(), "CcUnpinData") };
                // SAFETY: a BCB names its live `Scm`.
                let scm = unsafe { &*b.scm };
                scm.with_bcbs(|_, _| b.uses_resource.get())
            };
            // SAFETY: `bcb` is a live BCB handle owned by this unpin.
            unsafe { unpin(bcb.cast(), release_resource) };
        }
        Handle::Obcb => {
            // SAFETY: `bcb` is a live OBCB handle owned by this unpin.
            unsafe { unpin_obcb(bcb.addr(), true) };
        }
        other => cache_manager_bugcheck(format_args!(
            "CcUnpinData was given {bcb:p}, which is no handle the cache manager gave ({other:?})"
        )),
    }
}

/// [`CcRemapBcb`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccremapbcb):
/// return a read-only mapped handle (`Handle::Mapped`) referencing the same
/// underlying VACB without acquiring the BCB's resource, so another thread
/// may release it later with `CcUnpinData` (matching Windows `CcRemapBcb`).
///
/// # Safety
/// `bcb` is a live mapped or pinned BCB handle.
pub(crate) unsafe extern "C" fn CcRemapBcb(bcb: *mut c_void) -> *mut c_void {
    // SAFETY: per caller contract.
    match unsafe { kind(bcb.addr()) } {
        Handle::Mapped(address) => match vacb::dup_mapped_handle(address) {
            Some(()) => bcb,
            None => cache_manager_bugcheck(format_args!(
                "CcRemapBcb was given {bcb:p}, which is no mapping"
            )),
        },
        Handle::Bcb => {
            // SAFETY: `bcb` is a live BCB handle.
            let b = unsafe { bcb_of(bcb.addr(), "CcRemapBcb") };
            // SAFETY: a pinned BCB names its live map and holds a live VACB.
            let scm = unsafe { &*b.scm };
            let v = scm.with_bcbs(|_, _| b.vacb.load(Ordering::Acquire));
            if v == NO_VACB {
                cache_manager_bugcheck(format_args!(
                    "CcRemapBcb was given {bcb:p}, whose BCB has no active VACB"
                ));
            }
            vacb::remap_bcb_vacb(v) as *mut c_void
        }
        Handle::Obcb => {
            let parent_ptr = bcb.cast::<Obcb>();
            let scm = {
                // SAFETY: `bcb` is a live OBCB handle; borrow ends before any `unpin_obcb`.
                let ob = unsafe { obcb_of(bcb.addr()) };
                // Hold a reference on the parent `Obcb` so its contiguous `va_base`
                // mapping and child BCB pins remain valid even if the caller unpins
                // the original handle before unpinning this remapped handle.
                ob.ref_count.fetch_add(1, Ordering::AcqRel);
                ob.scm
            };
            let clone = alloc_in_pool(
                Obcb {
                    node_type: OBCB_NODE,
                    holds_resource: crate::kcore::SpinLock::new(
                        crate::kcore::Rank::TableLeaf,
                        false,
                    ),
                    ref_count: AtomicU32::new(1),
                    scm,
                    parent: parent_ptr,
                    va_base: 0,
                    va_pages: 0,
                    bcbs: Vec::new(),
                },
                TAG_BCB,
            );
            if clone.is_null() {
                // SAFETY: releasing the ref incremented above.
                unsafe { unpin_obcb(parent_ptr.addr(), false) };
                cache_manager_bugcheck(format_args!("CcRemapBcb: out of pool for OBCB clone"));
            }
            clone.cast()
        }
        other => cache_manager_bugcheck(format_args!("CcRemapBcb was given {bcb:p} ({other:?})")),
    }
}

/// [`CcRepinBcb`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccrepinbcb):
/// one more pin, kept past `CcUnpinData` until `CcUnpinRepinnedBcb`;
/// the resource is not touched.
///
/// # Safety
/// `bcb` is a pinned BCB (`Bcb` or `Obcb`).
pub(crate) unsafe extern "C" fn CcRepinBcb(bcb: *mut c_void) {
    // SAFETY: per caller contract.
    match unsafe { kind(bcb.addr()) } {
        Handle::Bcb => {
            // SAFETY: `bcb` is a live BCB handle.
            let b = unsafe { bcb_of(bcb.addr(), "CcRepinBcb (0x2072)") };
            // SAFETY: a BCB names its live map.
            let scm = unsafe { &*b.scm };
            scm.with_bcbs(|_, _| b.pin_count.set(b.pin_count.get() + 1));
        }
        Handle::Obcb => {
            // SAFETY: `bcb` is a live OBCB handle.
            let ob = unsafe { obcb_of(bcb.addr()) };
            ob.ref_count.fetch_add(1, Ordering::AcqRel);
        }
        other => cache_manager_bugcheck(format_args!(
            "CcRepinBcb (0x2072) was given {bcb:p} ({other:?})"
        )),
    }
}

/// Flush one BCB synchronously during `CcUnpinRepinnedBcb(..., write_through=1)`.
/// Returns `Some(result)` when the BCB was dirty and flushed, or `None` if clean.
fn flush_repinned_one(b: &Bcb) -> Option<IO_STATUS_BLOCK> {
    struct DirtyGuard<'a> {
        b: &'a Bcb,
        restore: Cell<Option<(i64, i64)>>,
    }
    impl Drop for DirtyGuard<'_> {
        fn drop(&mut self) {
            if let Some((oldest, lsn)) = self.restore.take() {
                restore_dirty_lsns(self.b, oldest, lsn);
            }
        }
    }
    // SAFETY: a BCB names its live map.
    let scm = unsafe { &*b.scm };
    let crit = uses_resource(scm).then(crate::kcore::mutex::CriticalRegionGuard::enter);
    // SAFETY: a BCB names its live map and resource; `crit` enforces the critical region.
    let res = crit
        .as_ref()
        .and_then(|c| unsafe { resource::ResourceGuard::acquire(b.resource(), true, None, c) });
    crate::kcore::seh::drop_on_unwind(
        (
            DirtyGuard {
                b,
                restore: Cell::new(None),
            },
            res,
            crit,
        ),
        |(dirty_guard, _res, _crit)| {
            let (was_dirty, oldest, lsn) = set_clean(b);
            was_dirty.then(|| {
                dirty_guard.restore.set(Some((oldest, lsn)));
                if lsn != 0 {
                    scm.flush_log_to_lsn(lsn);
                }
                cache::set_range_modified(b.base(), b.byte_length() as usize);
                let result = flush::flush_section(
                    scm.sop,
                    Some((b.file_offset().raw(), b.byte_length())),
                    Some(crate::fsrtl::acquire::CC_FLUSH),
                );
                if !(nt_error(result.Status)
                    && !nk_memory::section::is_write_error_fatal(true, false, result.Status))
                {
                    dirty_guard.restore.set(None);
                }
                result
            })
        },
    )
}

/// [`CcUnpinRepinnedBcb`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccunpinrepinnedbcb):
/// give back a repin; with `write_through`, write the range first if it
/// is dirty, synchronously. For a multi-view `Obcb`, every dirty child is
/// flushed and every pin released, preserving the first failing status if
/// any child flush fails.
///
/// # Safety
/// `bcb` is a repinned BCB (`Bcb` or `Obcb`); `iosb` writable.
pub(crate) unsafe extern "C" fn CcUnpinRepinnedBcb(
    bcb: *mut c_void,
    write_through: u8,
    iosb: *mut IO_STATUS_BLOCK,
) {
    // SAFETY: `iosb` is a writable `IO_STATUS_BLOCK` pointer from `CcUnpinRepinnedBcb`.
    unsafe { (*iosb).Status = STATUS_SUCCESS };
    // SAFETY: `bcb` is a live repinned handle from `CcUnpinRepinnedBcb`.
    match unsafe { kind(bcb.addr()) } {
        Handle::Bcb => {
            if write_through != 0 {
                // SAFETY: `bcb` is a live BCB handle; borrow ends before `unpin`.
                let b = unsafe { bcb_of(bcb.addr(), "CcUnpinRepinnedBcb") };
                if let Some(res) = flush_repinned_one(b) {
                    // SAFETY: `iosb` is a writable `IO_STATUS_BLOCK` pointer from `CcUnpinRepinnedBcb`.
                    unsafe { (*iosb).Status = res.Status };
                }
            } else {
                // SAFETY: `bcb` is a live BCB handle; validate node type before unpinning.
                let _ = unsafe { bcb_of(bcb.addr(), "CcUnpinRepinnedBcb") };
            }
            // SAFETY: `bcb` is a live BCB handle owned by this unpin.
            unsafe { unpin(bcb.cast::<Bcb>(), false) };
            if write_through != 0 {
                super::throttle::post_deferred();
            }
        }
        Handle::Obcb => {
            if write_through != 0 {
                // SAFETY: `bcb` is a live OBCB handle; borrow ends before `unpin_obcb`.
                let ob = obcb_root(unsafe { obcb_of(bcb.addr()) });
                let mut first_error: Option<NTSTATUS> = None;
                for (child, _) in &ob.bcbs {
                    // SAFETY: child BCBs live while `ob` is pinned.
                    if let Some(res) = flush_repinned_one(unsafe { &**child })
                        && nt_error(res.Status)
                        && first_error.is_none()
                    {
                        first_error = Some(res.Status);
                    }
                }
                if let Some(err) = first_error {
                    // SAFETY: `iosb` is a writable `IO_STATUS_BLOCK` pointer from `CcUnpinRepinnedBcb`.
                    unsafe { (*iosb).Status = err };
                }
            }
            // SAFETY: `bcb` is a live OBCB handle owned by this unpin.
            unsafe { unpin_obcb(bcb.addr(), false) };
            if write_through != 0 {
                super::throttle::post_deferred();
            }
        }
        other => cache_manager_bugcheck(format_args!(
            "CcUnpinRepinnedBcb was given {bcb:p} ({other:?})"
        )),
    }
}

/// [`CcGetFileObjectFromBcb`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccgetfileobjectfrombcb):
/// the file object the cache manager holds for the BCB's file (the first
/// that cached it, not necessarily the caller's).
///
/// # Safety
/// `bcb` is a pinned BCB (`Bcb` or `Obcb`).
pub(crate) unsafe extern "C" fn CcGetFileObjectFromBcb(bcb: *mut c_void) -> *mut FILE_OBJECT {
    // SAFETY: per caller contract.
    match unsafe { kind(bcb.addr()) } {
        Handle::Bcb => {
            // SAFETY: `bcb` is a live BCB handle.
            let b = unsafe { bcb_of(bcb.addr(), "CcGetFileObjectFromBcb") };
            // SAFETY: a BCB names its live map.
            unsafe { (*b.scm).file_object.peek_acquire() }
        }
        Handle::Obcb => {
            // SAFETY: `bcb` is a live OBCB handle.
            let ob = unsafe { obcb_of(bcb.addr()) };
            // SAFETY: `ob` names its live map.
            unsafe { (*ob.scm).file_object.peek_acquire() }
        }
        other => cache_manager_bugcheck(format_args!(
            "CcGetFileObjectFromBcb was given {bcb:p} ({other:?})"
        )),
    }
}

/// Free every BCB of a map being deleted. None may be pinned or dirty.
pub(crate) fn delete_bcbs(scm: &Scm) {
    let bcbs = scm.with_bcbs(|bcbs, _| core::mem::take(bcbs));
    for bcb_nn in bcbs {
        let bcb = bcb_nn.as_ptr();
        let res = {
            // SAFETY: the deletion uniquely owns `bcb` after taking `bcbs`.
            let b = unsafe { &mut *bcb };
            if b.pin_count.get() != 0 || b.is_dirty() {
                cache_manager_bugcheck(format_args!(
                    "a map is deleted with BCB {bcb:p} pinned or dirty"
                ));
            }
            b.public.NodeTypeCode = 0;
            b.resource()
        };
        // SAFETY: `res` is the initialized `ERESOURCE` of unreferenced `bcb`.
        unsafe { resource::delete(res) };
        // SAFETY: `bcb` is off the list and its resource was deleted above.
        unsafe { free_in_pool(bcb) };
    }
}

/// A run of dirty BCBs taken for writing: its range and its BCBs, each
/// held by one more pin (and its resource, where the stream uses it)
/// until [`finish_run`].
pub(crate) struct DirtyRun {
    pub offset: u64,
    pub length: u32,
    pub max_lsn: i64,
    bcbs: alloc::vec::Vec<(*mut Bcb, bool, i64, i64)>,
}

/// `CcAcquireByteRangeForWrite` for pins: the next dirty run of `scm`
/// at or after `from` and before `end`, of at most `most` bytes. Its
/// BCBs' resources are taken exclusive, waiting for their pinners; the
/// BCBs are clean from now on, their pages handed to the memory manager
/// as modified. `on_take` runs under the BCB mutex once the run is
/// chosen, so the caller can publish the in-flight range before another
/// flush can observe the BCBs clean.
pub(crate) fn take_dirty_run(
    scm: &Scm,
    from: u64,
    end: u64,
    most: u64,
    on_take: impl FnOnce(u64, u64),
) -> Option<DirtyRun> {
    let run = scm.with_bcbs(|bcbs, _| {
        let want_resource = uses_resource(scm);
        let view = LiveBcbs(bcbs);
        let mut taken: alloc::vec::Vec<(*mut Bcb, bool, i64, i64)> = alloc::vec::Vec::new();
        let range = bcblist::dirty_run_into(&view, FileOffset::new(from), most, |i| {
            if taken.try_reserve(1).is_err() {
                return false;
            }
            taken.push((bcbs[i].as_ptr(), false, 0, 0));
            true
        })?;
        let (start, stop) = (range.start().raw(), range.end().raw());
        if start >= end {
            return None;
        }
        for &mut (ptr, ref mut takes, _, _) in &mut taken {
            // SAFETY: BCBs on the list are live under the mutex.
            let b = unsafe { &*ptr };
            let prev = b.pin_count.get();
            b.pin_count.set(prev + 1);
            if prev == 0 {
                b.uses_resource.set(want_resource);
            }
            *takes = b.uses_resource.get();
        }
        on_take(start, stop);
        Some(DirtyRun {
            offset: start,
            length: u32::try_from(stop - start).unwrap_or(u32::MAX),
            max_lsn: 0,
            bcbs: taken,
        })
    })?;
    let mut run = run;
    for &mut (ptr, takes, ref mut oldest_saved, ref mut newest_saved) in &mut run.bcbs {
        // SAFETY: held by the run's pin.
        let b = unsafe { &*ptr };
        if takes {
            let crit = crate::kcore::mutex::CriticalRegionGuard::enter();
            let guard =
                // SAFETY: `b.resource()` is the initialized `ERESOURCE` of live BCB `b`.
                unsafe { resource::ResourceGuard::acquire(b.resource(), true, None, &crit) };
            if let Some(guard) = guard {
                let _ = guard.into_raw();
            }
        }
        if b.vacb.load(Ordering::Acquire) != NO_VACB {
            cache::set_range_modified(b.base(), b.byte_length() as usize);
        } else {
            cache::set_section_range_modified(
                scm.sop,
                b.file_offset().raw(),
                b.byte_length() as usize,
            );
        }
        let (_, oldest, lsn) = set_clean(b);
        *oldest_saved = oldest;
        *newest_saved = lsn;
        if lsn > run.max_lsn {
            run.max_lsn = lsn;
        }
    }
    Some(run)
}

/// `CcReleaseByteRangeFromWrite` for pins: the run's write is over;
/// after a failure that is not fatal its BCBs are dirty again, with their
/// pre-flush LSNs restored.
pub(crate) fn finish_run(run: DirtyRun, redirty: bool) {
    for (ptr, takes, oldest_lsn, newest_lsn) in run.bcbs {
        if redirty {
            // SAFETY: held by the run's pin; borrow ends before `unpin`.
            restore_dirty_lsns(unsafe { &*ptr }, oldest_lsn, newest_lsn);
        }
        // SAFETY: held by the run's pin; no `&Bcb` reference is alive.
        unsafe { unpin(ptr, takes) };
    }
}

/// Forget the dirt of the BCBs of `scm` that reach `from` or beyond (a
/// file cut or purged there): they are clean, and those nobody pins go.
pub(crate) fn discard_from(scm: &Scm, from: u64) {
    discard_range(scm, from, u64::MAX);
}

/// Forget the dirt of every BCB of `scm` overlapping `[from, to)`: they are
/// marked clean, and those nobody currently pins are freed.
pub(crate) fn discard_range(scm: &Scm, from: u64, to: u64) {
    if from >= to {
        return;
    }
    let gone = scm.with_bcbs(|bcbs, _| {
        let mut gone = alloc::vec::Vec::new();
        bcbs.retain(|&b| {
            // SAFETY: BCBs on the list are live under the mutex.
            let bcb = unsafe { &*b.as_ptr() };
            if bcb.beyond_last_byte.raw() <= from || bcb.file_offset().raw() >= to {
                return true;
            }
            set_clean(bcb);
            if bcb.pin_count.get() != 0 {
                return true;
            }
            gone.push(b.as_ptr());
            false
        });
        gone
    });
    for b in gone {
        let res = {
            // SAFETY: `b` is off the list and pinned by nobody.
            let b_mut = unsafe { &mut *b };
            b_mut.public.NodeTypeCode = 0;
            b_mut.resource()
        };
        // SAFETY: `res` is the initialized `ERESOURCE` of unreferenced `b`.
        unsafe { resource::delete(res) };
        // SAFETY: `b` is off the list and its resource was deleted above.
        unsafe { free_in_pool(b) };
    }
}
