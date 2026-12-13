//! Cache maps: `CcInitializeCacheMap` makes a file's shared cache map and
//! a file object's private one; `CcUninitializeCacheMap` takes the
//! private one away and deletes the shared one as Windows decides
//! (`nk_cache::uninit`).
//!
//! A shared cache map is put in `SharedCacheMap` before its section is
//! made, marked as being created; whoever finds it so waits. Its
//! creator then makes the section with no lock held, takes a reference
//! on the file object (kept until the map is deleted), and, for a stream
//! file object whose header does not ask for the modified-page writer,
//! has the memory manager leave its pages to the cache manager alone.

use super::vacb::{self, Busy};
use super::{
    MASTER, MasterGuard, Pcm, Scm, TAG_PCM, TAG_SCM, cache_manager_bugcheck, flag, free_in_pool,
    or_raise, trace, wait_lifecycle, wake_lifecycle_waiters,
};
use crate::arch::seh::{Context, fourth_argument, stack_argument};
use crate::memory::pool::PoolBox;
use crate::memory::{flush, section};
use crate::object::object;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use nk_cache::mbcb::Mbcb;
use nk_cache::uninit::{self, Outcome};
use nk_kcore::{LockedCell, PeekI64, PeekPtr, PeekU32, PeekU64};
use nk_ntabi::cc::*;
use nk_ntabi::io::FILE_OBJECT;
use nk_ntabi::status::*;

/// The read-ahead granularity a private map starts with, minus one.
const READ_AHEAD_MASK: u32 = 0xFFFF;

struct PcmInit {
    file: *mut FILE_OBJECT,
    scm: *mut Scm,
}

fn new_pcm(init: PcmInit) -> Pcm {
    Pcm {
        node_type_code: CACHE_NTC_PRIVATE_CACHE_MAP,
        flags: 0,
        read_ahead_mask: LockedCell::new(READ_AHEAD_MASK),
        file_object: LockedCell::new(init.file),
        history: LockedCell::new(nk_cache::readahead::History::default()),
        _abi_pad: [0; 72],
        scm: LockedCell::new(init.scm),
        next: LockedCell::new(core::ptr::null_mut()),
    }
}

struct ScmInit {
    sop: section::Sop,
    callbacks: *const CACHE_MANAGER_CALLBACKS,
    context: *mut c_void,
}

/// A fresh shared cache map for `init.sop`, being created, owned by a [`PoolBox`].
fn new_scm(init: ScmInit) -> Result<PoolBox<Scm>, NTSTATUS> {
    let ScmInit {
        sop,
        callbacks,
        context,
    } = init;
    let mut scm = PoolBox::try_new(
        TAG_SCM,
        Scm {
            node_type_code: CACHE_NTC_SHARED_CACHE_MAP,
            node_byte_size: u16::try_from(core::mem::size_of::<Scm>()).unwrap_or(u16::MAX),
            open_count: LockedCell::new(0),
            file_size: PeekI64::new(0),
            _bcb_list_abi: [0; 2],
            section_size: PeekU64::new(0),
            valid_data_length: PeekI64::new(0),
            valid_data_goal: PeekI64::new(0),
            refs: LockedCell::new(1),
            flags: PeekU32::new(flag::BEING_CREATED),
            next: LockedCell::new(core::ptr::null_mut()),
            prev: LockedCell::new(core::ptr::null_mut()),
            privates: LockedCell::new(core::ptr::null_mut()),
            uninit_events: LockedCell::new(core::ptr::null_mut()),
            inflight: LockedCell::new(core::ptr::null_mut()),
            flush_waiters: LockedCell::new(core::ptr::null_mut()),
            drain: LockedCell::new(nk_cache::drain::MapDrainState::new()),
            log_handle: LockedCell::new(core::ptr::null_mut()),
            flush_to_lsn: LockedCell::new(None),
            query_log_flags: LockedCell::new(0),
            sop,
            file_object: PeekPtr::new(core::ptr::null_mut()),
            callbacks,
            lazy_write_context: context,
            pages_to_write: PeekU64::new(0),
            section: UnsafeCell::new(None),
            index: UnsafeCell::new(None),
            dirty_pages: PeekU64::new(0),
            bcb_lock: crate::executive::pushlock::RankedGuardedMutex::new_zeroed(
                crate::executive::pushlock::PassiveRank::CcBcb,
            ),
            bcbs: UnsafeCell::new(alloc::vec::Vec::new()),
            mbcb: UnsafeCell::new(Mbcb::new()),
            pcm: new_pcm(PcmInit {
                file: core::ptr::null_mut(),
                scm: core::ptr::null_mut(),
            }),
            pcm_used: LockedCell::new(false),
        },
    )?;
    scm.bcb_lock.init();
    let raw = scm.as_mut_ptr();
    let pcm_ptr = raw
        .wrapping_byte_add(core::mem::offset_of!(Scm, pcm))
        .cast::<Pcm>();
    // SAFETY: `scm` is uniquely owned and `pcm_ptr` points to its embedded `pcm` field.
    unsafe {
        core::ptr::write(
            pcm_ptr,
            new_pcm(PcmInit {
                file: core::ptr::null_mut(),
                scm: raw,
            }),
        )
    };
    Ok(scm)
}

/// Link `scm` at the head of the list of maps.
fn link(m: &mut MasterGuard, scm: &Scm) {
    let ptr = core::ptr::from_ref(scm).cast_mut();
    let head_ptr = m.head;
    scm.prev.set(m, core::ptr::null_mut());
    scm.next.set(m, head_ptr);
    // SAFETY: maps on the list are live under the lock.
    if let Some(head) = unsafe { head_ptr.as_ref() } {
        head.prev.set(m, ptr);
    } else {
        m.tail = ptr;
    }
    m.head = ptr;
}

/// Every published (no longer `BEING_CREATED`) shared cache map, under `MASTER`.
pub(crate) fn each(m: &MasterGuard, mut f: impl FnMut(&MasterGuard, &Scm)) {
    let mut at = m.head;
    // SAFETY: maps on the list are live under the lock.
    while let Some(scm) = unsafe { at.as_ref() } {
        if scm.flags.get(m) & flag::BEING_CREATED == 0 {
            f(m, scm);
        }
        at = scm.next.read(m);
    }
}

/// Move `scm` to the tail of `m`'s list so subsequent scans visit other
/// maps before retrying `scm`.
pub(crate) fn move_to_tail(m: &mut MasterGuard, scm: &Scm) {
    let ptr = core::ptr::from_ref(scm).cast_mut();
    if m.tail == ptr {
        return;
    }
    let (prev, next) = (scm.prev.read(m), scm.next.read(m));
    // SAFETY: `prev` is null or a live map on `MASTER`'s list.
    match unsafe { prev.as_ref() } {
        Some(p) => p.next.set(m, next),
        None => m.head = next,
    }
    // SAFETY: `next` is null or a live map on `MASTER`'s list.
    if let Some(n) = unsafe { next.as_ref() } {
        n.prev.set(m, prev);
    }
    let old_tail = m.tail;
    // SAFETY: `old_tail` is null or a live map on `MASTER`'s list.
    if let Some(t) = unsafe { old_tail.as_ref() } {
        t.next.set(m, ptr);
    } else {
        m.head = ptr;
    }
    scm.prev.set(m, old_tail);
    scm.next.set(m, core::ptr::null_mut());
    m.tail = ptr;
}

/// Traverse every map currently on `m`'s list at most once, rotating any
/// map for which `f` returns `true` to the tail for round-robin fairness.
pub(crate) fn scan_fair(m: &mut MasterGuard, mut f: impl FnMut(&mut MasterGuard, &Scm) -> bool) {
    let orig_tail = m.tail;
    if orig_tail.is_null() {
        return;
    }
    let mut at = m.head;
    // SAFETY: maps on the list are live under the lock; reading `next`
    // before moving `scm` to the tail preserves the snapshot order.
    while let Some(scm) = unsafe { at.as_ref() } {
        let next = scm.next.read(m);
        let is_last = core::ptr::eq(scm, orig_tail);
        if f(m, scm) {
            move_to_tail(m, scm);
        }
        if is_last {
            break;
        }
        at = next;
    }
}

/// Take `scm` off the list.
fn unlink(m: &mut MasterGuard, scm: &Scm) {
    let (prev, next) = (scm.prev.read(m), scm.next.read(m));
    // SAFETY: `prev` is null or a live map on `MASTER`'s list.
    match unsafe { prev.as_ref() } {
        Some(p) => p.next.set(m, next),
        None => m.head = next,
    }
    // SAFETY: `next` is null or a live map on `MASTER`'s list.
    match unsafe { next.as_ref() } {
        Some(n) => n.prev.set(m, prev),
        None => m.tail = prev,
    }
    scm.next.set(m, core::ptr::null_mut());
    scm.prev.set(m, core::ptr::null_mut());
}

/// [`CcInitializeCacheMapEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccinitializecachemapex):
/// initialize caching for `file`, returning `1` on success or `0` on failure
/// instead of raising an exception.
///
/// # Safety
/// As `CcInitializeCacheMap`.
pub(crate) unsafe extern "C" fn CcInitializeCacheMapEx(
    file: *mut FILE_OBJECT,
    sizes: *const CC_FILE_SIZES,
    pin_access: u8,
    callbacks: *const CACHE_MANAGER_CALLBACKS,
    context: *mut c_void,
    _flags: u32,
) -> u8 {
    if file.is_null() || sizes.is_null() {
        return 0;
    }
    // SAFETY: per caller contract.
    let sz = unsafe { sizes.read_unaligned() };
    // SAFETY: per caller contract.
    let r = unsafe { initialize(file, &sz, pin_access != 0, callbacks, context) };
    u8::from(r.is_ok())
}

/// What `CcInitializeCacheMap` is entered as (`nk_with_caller_context`):
/// the fourth argument is the callbacks, the fifth the lazy-write
/// context.
///
/// # Safety
/// Called by a file system as `CcInitializeCacheMap`, at
/// `PASSIVE_LEVEL`, with `context` from `nk_with_caller_context`.
#[unsafe(no_mangle)]
unsafe extern "C" fn nk_cc_initialize_cache_map(
    file: *mut FILE_OBJECT,
    sizes: *const CC_FILE_SIZES,
    pin_access: u8,
    context: *mut Context,
) {
    // SAFETY: `context` is the live caller frame from `nk_with_caller_context`.
    let ctx = unsafe { &*context };
    let callbacks = fourth_argument(ctx) as *const CACHE_MANAGER_CALLBACKS;
    // SAFETY: `CcInitializeCacheMap` passes `LazyWriteContext` as the 5th argument on the caller stack.
    let lazy = unsafe { stack_argument(ctx, 4) as *mut c_void };
    // SAFETY: `sizes` is a readable `CC_FILE_SIZES` pointer from `CcInitializeCacheMap`.
    let sizes = unsafe { sizes.read_unaligned() };
    // SAFETY: `file` and `callbacks` are live `CcInitializeCacheMap` caller arguments.
    let r = unsafe { initialize(file, &sizes, pin_access != 0, callbacks, lazy) };
    // SAFETY: `context` is the live caller frame from `nk_with_caller_context`.
    unsafe { or_raise(context, r) };
}

/// `CcInitializeCacheMap`.
///
/// # Safety
/// `file` is a live file object whose section object pointers and FCB
/// header the file system set up.
unsafe fn initialize(
    file: *mut FILE_OBJECT,
    sizes: &CC_FILE_SIZES,
    pin_access: bool,
    callbacks: *const CACHE_MANAGER_CALLBACKS,
    lazy_context: *mut c_void,
) -> Result<(), NTSTATUS> {
    crate::kcore::irql::expect_passive("CcInitializeCacheMap");
    if sizes.AllocationSize < 0 || sizes.FileSize < 0 || sizes.ValidDataLength < 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    // SAFETY: `file` is a live `FILE_OBJECT` from the caller.
    let sop_ptr = unsafe { (*file).SectionObjectPointer.cast() };
    // SAFETY: `sop_ptr` is null or a live `SECTION_OBJECT_POINTERS` attached to `file`.
    let Some(sop) = (unsafe { section::Sop::from_driver(sop_ptr) }) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    let mut fresh = Some(new_scm(ScmInit {
        sop,
        callbacks,
        context: lazy_context,
    })?);
    let mut spare = Some(PoolBox::try_new(
        TAG_PCM,
        new_pcm(PcmInit {
            file,
            scm: core::ptr::null_mut(),
        }),
    )?);
    // Find the map, or install the fresh one, holding a reference.
    let (scm_ptr, created) = loop {
        let mut m = MASTER.lock();
        // SAFETY: the file system's block; the field is the cache
        // manager's, under the lock.
        let existing = unsafe { (*sop.as_ptr()).SharedCacheMap }.cast::<Scm>();
        // SAFETY: a map named by the pointer is live under the lock.
        match unsafe { existing.as_ref() } {
            None => {
                let raw = fresh.take().expect("fresh Scm available").into_raw();
                // SAFETY: `raw` is the fresh map, not yet seen by anyone else.
                let s = unsafe { &*raw };
                if pin_access {
                    let f = s.flags.get(&m) | flag::PIN_ACCESS;
                    s.set_flags(&mut m, f);
                }
                link(&mut m, s);
                // SAFETY: `sop` is live; `SharedCacheMap` is synchronized by `MASTER`.
                unsafe { (*sop.as_ptr()).SharedCacheMap = raw.cast() };
                break (raw, true);
            }
            Some(s) if s.flags.get(&m) & (flag::BEING_CREATED | flag::BEING_DELETED) != 0 => {
                wait_lifecycle(m, sop);
            }
            Some(s) => {
                s.refs.update(&mut m, |r| r + 1);
                break (existing, false);
            }
        }
    };
    let result = {
        // SAFETY: `scm_ptr` is either freshly installed (`BEING_CREATED`) or
        // pinned by our `refs` increment above.
        let scm = unsafe { &*scm_ptr };
        if created {
            // SAFETY: `file` is a live `FILE_OBJECT` per caller contract.
            let file_ref = unsafe { object::ObRef::<FILE_OBJECT>::new_typed(file) };
            create(scm, file_ref, sizes)
        } else {
            extend_for(scm, sizes.AllocationSize.cast_unsigned())
        }
    };
    if let Err(status) = result {
        if created {
            // SAFETY: no `&Scm` reference is alive; we own the `BEING_CREATED` map.
            unsafe { abandon(scm_ptr) };
        } else {
            // SAFETY: `scm_ptr` is still pinned by our `refs` increment.
            release(unsafe { &*scm_ptr });
        }
        return Err(status);
    }
    // SAFETY: `scm_ptr` is live (`BEING_CREATED` cleared or pinned by our ref).
    let scm = unsafe { &*scm_ptr };
    // The file object's private map.
    let open_count = {
        let mut m = MASTER.lock();
        // SAFETY: the file object's field is the cache manager's.
        let has = unsafe { !(*file).PrivateCacheMap.is_null() };
        if !has {
            let pcm = if scm.pcm_used.read(&m) {
                spare.take().expect("spare Pcm available").into_raw()
            } else {
                scm.pcm_used.set(&mut m, true);
                core::ptr::from_ref(&scm.pcm).cast_mut()
            };
            // SAFETY: a private map not yet on any list, ours.
            let p = unsafe { &*pcm };
            p.file_object.set(&mut m, file);
            p.scm.set(&mut m, core::ptr::from_ref(scm).cast_mut());
            let prev_head = scm.privates.read(&m);
            p.next.set(&mut m, prev_head);
            scm.privates.set(&mut m, pcm);
            // SAFETY: `file` is a live `FILE_OBJECT`; `PrivateCacheMap` is ours under `MASTER`.
            unsafe { (*file).PrivateCacheMap = pcm.cast() };
            scm.open_count.update(&mut m, |c| c + 1);
        }
        let open_count = scm.open_count.read(&m);
        scm.refs.update(&mut m, |r| r - 1);
        open_count
    };
    drop((fresh, spare));
    trace(format_args!(
        "initialize {file:p}: map {:p}{}, open {open_count}",
        core::ptr::from_ref(scm),
        if created { " (new)" } else { "" },
    ));
    Ok(())
}

/// Make a fresh map's section and the rest, with no lock held.
fn create(
    scm: &Scm,
    file: object::ObRef<FILE_OBJECT>,
    sizes: &CC_FILE_SIZES,
) -> Result<(), NTSTATUS> {
    let raw_file = file.as_ptr();
    // SAFETY: `file` owns a live `FILE_OBJECT`.
    let write_access = unsafe { (*raw_file).WriteAccess } != 0;
    let size = nk_cache::first_section_size(sizes.AllocationSize.cast_unsigned(), write_access);
    let section = section::create_cache_manager_section(&file, size).map_err(|status| {
        nk_fsrtl::status::normalize(
            status.cast_unsigned(),
            STATUS_UNEXPECTED_MM_CREATE_ERR.cast_unsigned(),
        ) as NTSTATUS
    })?;
    let size = section.size();
    // SAFETY: the map is ours until it is no longer being created.
    unsafe { *scm.section.get() = Some(section) };
    vacb::make_index(scm, size)?;
    let (flags2, stream) = Scm::file_kind(&file);
    // Transfer `file`'s counted OB reference to `scm.file_object` (released on
    // `abandon` or `delete`).
    let _ = file.into_typed_raw();
    let mut flags = 0;
    if flags2 & FSRTL_FLAG2_DO_MODIFIED_WRITE == 0 && stream {
        section::disable_modified_write(scm.sop);
        flags |= flag::MODIFIED_WRITE_DISABLED;
    }
    let waiters = {
        let mut m = MASTER.lock();
        scm.file_object.set_release(&mut m, raw_file);
        scm.section_size.set_release(&mut m, size);
        scm.file_size.set_release(&mut m, sizes.FileSize);
        scm.valid_data_length
            .set_release(&mut m, sizes.ValidDataLength);
        scm.valid_data_goal
            .set_release(&mut m, sizes.ValidDataLength);
        let next_flags = (scm.flags.get(&m) | flags) & !flag::BEING_CREATED;
        scm.set_flags(&mut m, next_flags);
        // SAFETY: queued waiters are live under `MASTER`.
        unsafe { m.take_waiters_for(scm.sop) }
    };
    // SAFETY: waiters were detached exclusively by `take_waiters_for`.
    unsafe { wake_lifecycle_waiters(waiters) };
    Ok(())
}

/// Undo a map whose creation failed: out of `SharedCacheMap` and freed.
///
/// # Safety
/// `scm_ptr` is a `BEING_CREATED` `Scm` owned exclusively by this call; no
/// `&Scm` reference may be live across this call.
unsafe fn abandon(scm_ptr: *mut Scm) {
    let (waiters, file) = {
        // SAFETY: `scm_ptr` is live until `free_in_pool` below.
        let scm = unsafe { &*scm_ptr };
        let waiters = {
            let mut m = MASTER.lock();
            unlink(&mut m, scm);
            // SAFETY: the file system's block; the field is ours, under the
            // lock.
            unsafe { (*scm.sop.as_ptr()).SharedCacheMap = core::ptr::null_mut() };
            // SAFETY: queued waiters are live under `MASTER`.
            unsafe { m.take_waiters_for(scm.sop) }
        };
        let file = scm.file_object.peek_acquire();
        vacb::drop_index(scm);
        (waiters, file)
    };
    // SAFETY: nobody finds the map any more and all `&Scm` borrows ended above.
    unsafe { free_in_pool(scm_ptr) };
    // SAFETY: waiters were detached exclusively by `take_waiters_for`.
    unsafe { wake_lifecycle_waiters(waiters) };
    if !file.is_null() {
        // SAFETY: adopts and drops the `FILE_OBJECT` reference that `create` took.
        drop(unsafe { object::ObRef::adopt(file.cast()) });
    }
}

/// Give back a reference a call took on a map.
fn release(scm: &Scm) {
    let mut m = MASTER.lock();
    scm.refs.update(&mut m, |r| r - 1);
}

/// Grow `scm`'s section for an allocation size, as `CcSetFileSizes`
/// does: to the size rounded up to 1 MiB, when it is larger.
pub(crate) fn extend_for(scm: &Scm, allocation: u64) -> Result<(), NTSTATUS> {
    if allocation <= scm.section_size.peek_acquire() {
        return Ok(());
    }
    let size = nk_cache::extended_section_size(allocation);
    let grown = section::extend_section(scm.section(), size).map_err(|status| {
        nk_fsrtl::status::normalize(
            status.cast_unsigned(),
            STATUS_UNEXPECTED_MM_EXTEND_ERR.cast_unsigned(),
        ) as NTSTATUS
    })?;
    vacb::grow_index(scm, grown)?;
    let mut m = MASTER.lock();
    scm.section_size
        .update_release(&mut m, |cur| cur.max(grown));
    Ok(())
}

/// [`CcUninitializeCacheMap`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccuninitializecachemap):
/// the file object no longer caches the file. TRUE only when the shared
/// cache map was deleted in this call; `event`, if given, is signalled
/// once, when the shared cache map is deleted (at once if the file was
/// not cached).
///
/// Uninitialize the private cache map of a live `ObRef<FILE_OBJECT>` with no
/// truncation size or completion event.
pub(crate) fn uninitialize_cache_map_ref(
    file_ref: &crate::object::object::ObRef<FILE_OBJECT>,
) -> bool {
    // SAFETY: `file_ref` holds a live reference to the `FILE_OBJECT`.
    unsafe { uninitialize_cache_map(file_ref.as_ptr(), None, core::ptr::null_mut()) }
}

/// Uninitialize the cache map for `file`.
///
/// # Safety
/// `file` is a live file object; `event` is null or a live
/// `CACHE_UNINITIALIZE_EVENT` valid until signalled. At `PASSIVE_LEVEL`.
unsafe fn uninitialize_cache_map(
    file: *mut FILE_OBJECT,
    truncate: Option<i64>,
    event: *mut CACHE_UNINITIALIZE_EVENT,
) -> bool {
    crate::kcore::irql::expect_passive("CcUninitializeCacheMap");
    // SAFETY: `file` is a live `FILE_OBJECT`.
    let sop_ptr = unsafe { (*file).SectionObjectPointer.cast() };
    // SAFETY: `sop_ptr` is null or a live `SECTION_OBJECT_POINTERS` attached to `file`.
    let sop = unsafe { section::Sop::from_driver(sop_ptr) };
    let mut freed_pcm = core::ptr::null_mut();
    let outcome = loop {
        let mut m = MASTER.lock();
        let scm = match sop {
            None => core::ptr::null_mut(),
            // SAFETY: `sop` is a live `SECTION_OBJECT_POINTERS` attached to `file`.
            Some(sop) => unsafe { (*sop.as_ptr()).SharedCacheMap.cast::<Scm>() },
        };
        // SAFETY: as in `initialize`.
        match unsafe { scm.as_ref() } {
            None => break None,
            Some(s) if s.flags.get(&m) & (flag::BEING_CREATED | flag::BEING_DELETED) != 0 => {
                if let Some(sop) = sop {
                    wait_lifecycle(m, sop);
                }
                continue;
            }
            Some(scm) => {
                // SAFETY: the file object's field is the cache manager's.
                let pcm = unsafe { (*file).PrivateCacheMap }.cast::<Pcm>();
                // SAFETY: a private map the field names is live.
                if let Some(p) = unsafe { pcm.as_ref() } {
                    if !core::ptr::eq(p.scm.read(&m), scm) || p.file_object.read(&m) != file {
                        let p_scm = p.scm.read(&m);
                        let p_file = p.file_object.read(&m);
                        let sop_raw = sop.map_or(core::ptr::null_mut(), |s| s.as_ptr());
                        drop(m);
                        cache_manager_bugcheck(format_args!(
                            "the private cache map of {file:p} is not its file's (0x994: pcm={pcm:p} p.scm={p_scm:p} scm={scm:p} p.file={p_file:p} sop={sop_raw:p})"
                        ));
                    }
                    unlink_pcm(&mut m, scm, pcm.addr());
                    // SAFETY: as above.
                    unsafe { (*file).PrivateCacheMap = core::ptr::null_mut() };
                    scm.open_count.update(&mut m, |c| c - 1);
                    if core::ptr::eq(pcm, &raw const scm.pcm) {
                        scm.pcm_used.set(&mut m, false);
                    } else {
                        freed_pcm = pcm;
                    }
                }
                if let Some(t) = truncate
                    && scm.file_size.get(&m) > t
                {
                    scm.file_size.set_release(&mut m, t);
                    let f = scm.flags.get(&m) | flag::TRUNCATE_REQUIRED;
                    scm.set_flags(&mut m, f);
                }
                let dirty_pages = {
                    let d = super::DIRTY.lock();
                    scm.dirty_pages.get(&d)
                };
                let f = scm.flags.get(&m);
                let state = uninit::State {
                    open_count: scm.open_count.read(&m),
                    dirty_pages,
                    write_queued: f & flag::WRITE_QUEUED != 0,
                    pin_access: f & flag::PIN_ACCESS != 0,
                    truncate: truncate.is_some(),
                };
                let outcome = match uninit::decide(&state) {
                    Outcome::DeleteNow if scm.refs.read(&m) == 0 => {
                        begin_delete(&mut m, scm);
                        Outcome::DeleteNow
                    }
                    Outcome::DeleteNow => Outcome::Lazy,
                    other => other,
                };
                if outcome != Outcome::DeleteNow && !event.is_null() {
                    let prev_events = scm.uninit_events.read(&m);
                    // SAFETY: the caller's event, valid until signalled.
                    unsafe { (*event).Next = prev_events };
                    scm.uninit_events.set(&mut m, event);
                }
                break Some((core::ptr::from_ref(scm).cast_mut(), outcome));
            }
        }
    };
    if !freed_pcm.is_null() {
        // SAFETY: off every list, nothing names it.
        unsafe { free_in_pool(freed_pcm) };
    }
    let deleted = match outcome {
        None => {
            if let (Some(t), Some(sop)) = (truncate, sop) {
                flush::purge_section(sop, Some((t.cast_unsigned(), 0)), false);
            }
            if !event.is_null() {
                // SAFETY: the caller's event is live until signalled.
                unsafe { signal(event) };
            }
            false
        }
        Some((scm_ptr, Outcome::DeleteNow)) => {
            // SAFETY: `begin_delete` detached `scm_ptr` under `MASTER` and no
            // `&Scm` reference survives into `delete`.
            unsafe { delete(scm_ptr) };
            if !event.is_null() {
                // SAFETY: the caller's event is live until signalled.
                unsafe { signal(event) };
            }
            true
        }
        Some((_, Outcome::Lazy)) => {
            super::lazy::schedule_scan();
            false
        }
        Some(_) => false,
    };
    trace(format_args!(
        "uninitialize {file:p}: {}",
        if deleted { "deleted" } else { "kept" }
    ));
    deleted
}

/// # Safety
/// `file` is a live file object; `truncate` null or readable; `event`
/// null or an initialised `CACHE_UNINITIALIZE_EVENT` that stays valid
/// until signalled. At `PASSIVE_LEVEL`.
pub(crate) unsafe extern "C" fn CcUninitializeCacheMap(
    file: *mut FILE_OBJECT,
    truncate: *const i64,
    event: *mut CACHE_UNINITIALIZE_EVENT,
) -> u8 {
    // SAFETY: per the contract.
    let truncate = (!truncate.is_null()).then(|| unsafe { truncate.read_unaligned() });
    // SAFETY: per the contract.
    u8::from(unsafe { uninitialize_cache_map(file, truncate, event) })
}

/// Signal an uninitialize event.
///
/// # Safety
/// `event` is a live `CACHE_UNINITIALIZE_EVENT` valid until signalled.
unsafe fn signal(event: *mut CACHE_UNINITIALIZE_EVENT) {
    let ev = event
        .wrapping_byte_add(core::mem::offset_of!(CACHE_UNINITIALIZE_EVENT, Event))
        .cast();
    // SAFETY: `event` is a live `CACHE_UNINITIALIZE_EVENT` valid until signalled.
    unsafe { crate::kcore::wait::set_event_raw(ev, 0) };
}

/// Take the private cache map at `pcm_addr` off `scm`'s list, under the lock.
fn unlink_pcm(m: &mut MasterGuard, scm: &Scm, pcm_addr: usize) {
    let mut at = &scm.privates;
    // SAFETY: private maps on the list are live under the lock.
    while let Some(p) = unsafe { at.read(m).as_ref() } {
        if core::ptr::from_ref(p).addr() == pcm_addr {
            let next = p.next.read(m);
            at.set(m, next);
            return;
        }
        at = &p.next;
    }
}

/// Start deleting `scm`, under the lock: nobody else finds it to use.
pub(crate) fn begin_delete(m: &mut MasterGuard, scm: &Scm) {
    let f = scm.flags.get(m) | flag::BEING_DELETED;
    scm.set_flags(m, f);
    unlink(m, scm);
}

/// `CcDeleteSharedCacheMap`, once [`begin_delete`] ran: take back the
/// views, purge from the file size if it was truncated, free the BCBs,
/// clear `SharedCacheMap`, signal the uninitialize events, free the
/// map, and drop the reference on the file object last (which may send
/// its file system the close).
///
/// # Safety
/// `scm_ptr` was detached via [`begin_delete`] and is exclusively owned by
/// this deletion; no `&Scm` reference may remain live across this call.
pub(crate) unsafe fn delete(scm_ptr: *mut Scm) {
    let (waiters, file) = {
        // SAFETY: `scm_ptr` is live until `free_in_pool` after this scope ends.
        let scm = unsafe { &*scm_ptr };
        vacb::unmap_views(scm, 0, Busy::Wait);
        if scm.flags() & flag::TRUNCATE_REQUIRED != 0 {
            flush::purge_section(
                scm.sop,
                Some((scm.file_size.peek_acquire().cast_unsigned(), 0)),
                false,
            );
        }
        super::pin::delete_bcbs(scm);
        vacb::drop_index(scm);
        // SAFETY: the deletion owns the map now; nothing maps it.
        let section = unsafe { (*scm.section.get()).take() };
        drop(section);
        let (events, waiters) = {
            let mut m = MASTER.lock();
            // SAFETY: the file system's block; the field is ours.
            unsafe { (*scm.sop.as_ptr()).SharedCacheMap = core::ptr::null_mut() };
            (
                scm.uninit_events.replace(&mut m, core::ptr::null_mut()),
                // SAFETY: queued waiters are live under `MASTER`.
                unsafe { m.take_waiters_for(scm.sop) },
            )
        };
        let mut event = events;
        while !event.is_null() {
            // SAFETY: `event` is a live `CACHE_UNINITIALIZE_EVENT` until signalled; read `Next` first.
            let next = unsafe { (*event).Next };
            // SAFETY: `event` is a live `CACHE_UNINITIALIZE_EVENT` detached from `scm.uninit_events`.
            unsafe { signal(event) };
            event = next;
        }
        let file = scm.file_object.peek_acquire();
        trace(format_args!("delete map {scm_ptr:p} of {file:p}"));
        (waiters, file)
    };
    // SAFETY: off the list, out of `SharedCacheMap`, and all `&Scm` borrows ended above.
    unsafe { free_in_pool(scm_ptr) };
    // Wake lifecycle waiters before dropping the file reference (which may
    // call into the file system for IRP_MJ_CLOSE) so waiters never block on
    // file-system callbacks or FCB locks.
    // SAFETY: waiters were detached exclusively by `take_waiters_for`.
    unsafe { wake_lifecycle_waiters(waiters) };
    // SAFETY: adopts and drops the `FILE_OBJECT` reference that `create` took.
    drop(unsafe { object::ObRef::adopt(file.cast()) });
}
