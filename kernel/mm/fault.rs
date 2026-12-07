//! Resolving a page of a section: the one path by which a page becomes
//! valid, for a touch of a view (the trap handler), for the cache
//! manager's own calls and for read-ahead.
//!
//! The prototype PTE decides:
//! - valid: the frame gains a mapping;
//! - transition: the frame is on a list (a soft fault: it comes off) or
//!   under I/O; a read in flight is waited for (a collided fault) and
//!   the resolution starts again;
//! - subsection: the page is in the file only (a hard fault). Frames are
//!   taken for it and for up to 15 more pages after it that are in the
//!   file only too, within its subsection and the section, unless the
//!   thread's paging I/O is the cache manager's own flush
//!   (`MmIsRecursiveIoFault`); each prototype PTE becomes a transition
//!   PTE whose frame is being read, and one synchronous paging read
//!   (`io::paging`) fills them all. On success the faulting page is
//!   mapped and the others go to standby. On failure the frames are
//!   freed, the prototype PTEs are as they were, and every thread that
//!   waited gets the read's status.
//!
//! Nothing waits or allocates under the PFN lock: the in-page block is
//! allocated before it is taken, and the lock is dropped across the
//! read and every wait.

use super::cache::valid_entry;
use super::pfn::{self, Guard, PfnLock};
use super::section::{self, Subsection, SubsectionHold};
use super::{PAGE_SIZE, phys_to_virt, pool};
use crate::io::paging;
use crate::ke::wait;
use crate::ob::object::Opaque;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, Ordering};
use nk_ke::LockedCell;
use nk_mm::pfn::flag;
use nk_mm::pte::Proto;
use nk_mm::section::SUBSECTION_PAGES;
use nk_ntabi::io::{
    IO_STATUS_BLOCK, MDL, MDL_IO_PAGE_READ, MDL_MAPPED_TO_SYSTEM_VA, MDL_PAGES_LOCKED,
};
use nk_ntabi::ke::KEVENT;
use nk_ntabi::status::*;

const TAG_IN_PAGE: u32 = u32::from_le_bytes(*b"MmIn");
/// The largest read: the faulting page and fifteen after it, as many as
/// Windows' in-page block (`_MMINPAGE_SUPPORT`) has room for.
pub const CLUSTER: usize = 16;

/// How a page is wanted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// In memory, reading it if need be.
    FaultIn,
    /// In memory, with no read: a page in the file only gets a zeroed
    /// frame (its caller overwrites it).
    NoRead,
    /// Only if it is in memory.
    NoIo,
}

/// What became of the page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Got {
    Resident,
    /// [`Mode::NoIo`], and the page is in the file only.
    NeedsIo,
}

/// What the trap handler asks of a page fault on `va` by an `access`
/// (`seh::ACCESS_*`) made in user mode or not, by code that ran with
/// interrupts on (`interrupts`): `None` if the memory manager has
/// nothing there to resolve (`cache::fault`), or the fault may not wait
/// (interrupts off, or `DISPATCH_LEVEL` and above: the caller's rules
/// then stop the system); else the page made valid, or the status of the
/// read that failed, which the faulting code gets as
/// `STATUS_IN_PAGE_ERROR`.
pub fn page_fault(
    va: u64,
    access: u64,
    user_mode: bool,
    interrupts: bool,
) -> Option<Result<(), NTSTATUS>> {
    use crate::ke::seh::{ACCESS_EXECUTE, ACCESS_WRITE};
    if !interrupts || crate::ke::irql::current() >= crate::ke::irql::DISPATCH_LEVEL {
        return None;
    }
    let access = match access {
        ACCESS_WRITE => nk_mm::pte::Access::Write,
        ACCESS_EXECUTE => nk_mm::pte::Access::Execute,
        _ => nk_mm::pte::Access::Read,
    };
    // Run a fault resolver with interrupts re-enabled (safe because the fault
    // arrived below DISPATCH_LEVEL with interrupts previously enabled).
    let with_interrupts = |f: &mut dyn FnMut()| {
        // SAFETY: `interrupts` was true and IRQL < DISPATCH_LEVEL at fault entry.
        unsafe { crate::arch::enable_interrupts() };
        f();
        crate::arch::disable_interrupts();
    };
    if super::cache::is_cache_va(va) {
        let mut outcome = None;
        with_interrupts(&mut || outcome = super::cache::fault(va, access, user_mode));
        return outcome;
    }
    if super::session::is_session_va(va) {
        let mut outcome = None;
        with_interrupts(&mut || outcome = super::session::fault(va, user_mode));
        return outcome;
    }
    if super::map::is_dynamic_va(va) && super::session::has_system_views() {
        let mut outcome = None;
        with_interrupts(&mut || outcome = super::session::fault_system_view(va, user_mode));
        if outcome.is_some() {
            return outcome;
        }
    }
    if va < super::user::USER_PROBE_ADDRESS {
        let mut outcome = None;
        with_interrupts(&mut || {
            outcome = match super::vm::handle_fault(va, access, user_mode) {
                super::vm::UserFault::Resolved => Some(Ok(())),
                super::vm::UserFault::GuardViolation => Some(Err(STATUS_GUARD_PAGE_VIOLATION)),
                super::vm::UserFault::StackOverflow => Some(Err(STATUS_STACK_OVERFLOW)),
                super::vm::UserFault::InPageError(st) => Some(Err(st)),
                super::vm::UserFault::AccessViolation | super::vm::UserFault::NotUser => None,
            };
        });
        return outcome;
    }
    None
}

/// One read in flight: what its waiters wait on, and the MDL it reads
/// into, with room for a cluster.
#[repr(C)]
struct InPage {
    /// Signalled once the pages are settled, for the waiters.
    event: Opaque<KEVENT>,
    /// The paging request's own event.
    io_event: Opaque<KEVENT>,
    iosb: IO_STATUS_BLOCK,
    /// The reader's reference and each waiter's.
    // ATOMIC(lock): ReadInFlight shared reader and waiter reference count
    refs: AtomicU32,
    // ATOMIC(protocol(Lock-Free Publication and Claims)): ReadInFlight completion status published before waking waiters
    status: AtomicI32,
    mdl: MDL,
    pages: [u64; CLUSTER],
}

/// Owned reference to one [`InPage`] block (initial `refs == 1`, decremented
/// and freed on [`Drop`]).
///
/// # Invariants
/// `0` points to a live pool-allocated `InPage` block whose caller owns one
/// count in `InPage::refs`.
struct InPageOwned(NonNull<InPage>);

impl InPageOwned {
    fn new() -> Option<Self> {
        let block = pool::alloc_zeroed(size_of::<InPage>(), TAG_IN_PAGE).cast::<InPage>();
        let nn = NonNull::new(block)?;
        // SAFETY: `block` is a fresh zeroed `InPage` block not yet shared.
        unsafe {
            wait::init_event_raw(
                (*block).event.as_ptr(),
                crate::ke::EventKind::Notification,
                false,
            );
            wait::init_event_raw(
                (*block).io_event.as_ptr(),
                crate::ke::EventKind::Notification,
                false,
            );
            (*block).refs.store(1, Ordering::Relaxed);
        }
        Some(Self(nn))
    }

    #[inline]
    fn as_ptr(&self) -> *mut InPage {
        self.0.as_ptr()
    }
}

impl Drop for InPageOwned {
    fn drop(&mut self) {
        let block = self.0.as_ptr();
        // SAFETY: `self` owns one count in `(*block).refs`.
        if unsafe { (*block).refs.fetch_sub(1, Ordering::AcqRel) } == 1
            // SAFETY: last reference dropped; pool block is uniquely owned.
            && let Err(e) = unsafe { pool::free(block.cast()) }
        {
            crate::kd::bugcheck(format_args!("mm: freeing an in-page block: {e:?}"));
        }
    }
}

/// What [`resolve_inner`] does with the resident frame while still holding the
/// PFN lock.
enum ResolveTarget<'a> {
    /// Leave the frame resident (on Standby/Active) without taking a new share.
    None,
    /// Map the frame into a system-cache view PTE.
    CacheView(&'a AtomicU64),
    /// Increment the frame's PFN share count and return its PFN atomically
    /// before releasing the PFN lock (eliminating the reclaim window for user
    /// data-file faults).
    ShareFrame(&'a mut u64),
}

/// Make page `index` of subsection `ss` resident as `mode` asks and, with
/// `view` (the page-table entry of a mapped view of it), valid there.
/// `Err` is the status of a read that failed.
pub fn resolve(
    ss: &SubsectionHold,
    index: usize,
    view: Option<&AtomicU64>,
    mode: Mode,
) -> Result<Got, NTSTATUS> {
    let target = match view {
        Some(v) => ResolveTarget::CacheView(v),
        None => ResolveTarget::None,
    };
    resolve_inner(ss, index, target, mode)
}

/// Make page `index` of subsection `ss` resident (`Mode::FaultIn`) and
/// atomically take a PFN share count under the PFN lock before returning its
/// PFN, preventing concurrent standby reclaim between resolution and sharing.
pub fn resolve_and_share(ss: &SubsectionHold, index: usize) -> Result<u64, NTSTATUS> {
    let mut frame = 0u64;
    resolve_inner(
        ss,
        index,
        ResolveTarget::ShareFrame(&mut frame),
        Mode::FaultIn,
    )?;
    Ok(frame)
}

fn resolve_inner(
    ss: &SubsectionHold,
    index: usize,
    mut target: ResolveTarget<'_>,
    mode: Mode,
) -> Result<Got, NTSTATUS> {
    let mut block: Option<InPageOwned> = None;
    let result = loop {
        let mut g = pfn::lock();
        let a = crate::arch::pt_arch();
        if let ResolveTarget::CacheView(v) = target
            && nk_mm::pt::Arch::present(&a, v.load(Ordering::Acquire))
        {
            break Ok(Got::Resident);
        }
        let ss_ref = ss.as_ref();
        let proto = &ss_ref.protos[index];
        match Proto::decode(proto.read(&g)) {
            Proto::Valid(frame) => {
                match &mut target {
                    ResolveTarget::CacheView(v) => map(&mut g, frame, proto, v),
                    ResolveTarget::ShareFrame(out) => {
                        share_only(&mut g, frame, proto);
                        **out = frame;
                    }
                    ResolveTarget::None => {}
                }
                break Ok(Got::Resident);
            }
            Proto::Transition(frame) => {
                let e = *pfn::frames(&mut g).db.get(frame);
                if e.has(flag::READ_IN_PROGRESS) {
                    let reading = e.io() as *mut InPage;
                    // SAFETY: the reader's reference keeps `reading` live while
                    // `READ_IN_PROGRESS` is set under `pfn::lock()`; increment
                    // `refs` and adopt into `InPageOwned`.
                    let waiter_ref = unsafe {
                        (*reading).refs.fetch_add(1, Ordering::AcqRel);
                        InPageOwned(NonNull::new_unchecked(reading))
                    };
                    drop(g);
                    let status = collided(waiter_ref);
                    if nt_error(status) {
                        break Err(status);
                    }
                    continue;
                }
                match &mut target {
                    ResolveTarget::CacheView(v) => map(&mut g, frame, proto, v),
                    ResolveTarget::ShareFrame(out) => {
                        share_only(&mut g, frame, proto);
                        **out = frame;
                    }
                    ResolveTarget::None => {}
                }
                break Ok(Got::Resident);
            }
            Proto::Subsection(_) => match mode {
                Mode::NoIo => break Ok(Got::NeedsIo),
                Mode::NoRead => {
                    let view = match target {
                        ResolveTarget::CacheView(v) => Some(v),
                        _ => None,
                    };
                    break zero_fill(&mut g, ss_ref, index, view);
                }
                Mode::FaultIn if block.is_none() => {
                    drop(g);
                    let Some(fresh) = InPageOwned::new() else {
                        break Err(STATUS_INSUFFICIENT_RESOURCES);
                    };
                    block = Some(fresh);
                }
                Mode::FaultIn => {
                    let taken = block.take().expect("InPageOwned allocated above");
                    break hard_fault(g, ss_ref, index, target, taken);
                }
            },
            Proto::Zero | Proto::Pagefile { .. } => crate::kd::bugcheck(format_args!(
                "mm: a prototype PTE of file subsection {:p} is empty or pagefile",
                ss.as_ptr()
            )),
        }
    };
    drop(block);
    section::reap();
    result
}

/// Take a PFN share count on `frame` and mark `proto` valid without writing a
/// system-cache PTE (used by user data-file faults).
fn share_only(g: &mut Guard, frame: u64, proto: &LockedCell<u64, PfnLock>) {
    match pfn::frames(g).db.share(frame) {
        Ok(soft) => {
            if soft {
                section::trace(format_args!("soft fault frame {frame:#x}"));
            }
        }
        Err(e) => crate::kd::bugcheck(format_args!("mm: sharing a section's page: {}", e.0)),
    }
    proto.set(g, Proto::Valid(frame).encode());
}

/// Map `frame`, which `proto` owns, at the view entry `v`: one more
/// valid mapping, a soft fault if it was on a list.
fn map(g: &mut Guard, frame: u64, proto: &LockedCell<u64, PfnLock>, v: &AtomicU64) {
    share_only(g, frame, proto);
    v.store(valid_entry(frame), Ordering::Release);
    crate::arch::mapping_sync();
}

/// Wait for a read in flight; returns its status and drops our reference.
fn collided(block: InPageOwned) -> NTSTATUS {
    let ptr = block.as_ptr();
    // SAFETY: `block` owns a live reference in `InPage::refs`.
    let event = unsafe { &(*ptr).event };
    wait_for(event);
    // SAFETY: `block` still owns its reference until dropped below.
    unsafe { (*ptr).status.load(Ordering::Acquire) }
}

fn wait_for(event: &Opaque<KEVENT>) {
    // SAFETY: `event` is a live initialized `KEVENT`; Executive, kernel-mode,
    // non-alertable wait with no time-out.
    unsafe { wait::wait(Some(event.as_ptr().cast()), None) as i32 };
}

/// Undo the system mapping a driver made of a paging request's MDL
/// (`MmGetSystemAddressForMdlSafe`), as the memory manager does when the
/// request is over: the MDL is the memory manager's.
///
/// # Safety
/// `mdl` is a live MDL no driver holds any more.
pub unsafe fn unmap_system(mdl: *mut MDL) {
    // SAFETY: per the contract.
    unsafe {
        if (*mdl).MdlFlags & MDL_MAPPED_TO_SYSTEM_VA != 0 {
            crate::io::mdl::MmUnmapLockedPages((*mdl).MappedSystemVa, mdl);
        }
    }
}

/// A frame for a page, from the allocator or standby; the lock stays
/// held throughout.
fn take_frame(g: &mut Guard) -> Option<u64> {
    pfn::take(g, 1, None)
}

/// A page in the file only becomes a zeroed frame, mapped at `view`.
fn zero_fill(
    g: &mut Guard,
    ss: &Subsection,
    index: usize,
    view: Option<&AtomicU64>,
) -> Result<Got, NTSTATUS> {
    let Some(view) = view else {
        crate::kd::bugcheck(format_args!("mm: a page is zero-filled with no view"));
    };
    let frame = take_frame(g).ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
    // SAFETY: the frame is ours; the direct map covers it.
    unsafe { core::ptr::write_bytes(phys_to_virt(frame * PAGE_SIZE as u64), 0, PAGE_SIZE) };
    let proto = &ss.protos[index];
    let original = proto.read(g);
    // SAFETY: `proto` is a live prototype PTE inside `ss`, whose `original`
    // descriptor encodes `ss` and stays live while this frame is resident.
    let backing = unsafe {
        nk_mm::pfn::ProtoBacking::new(core::ptr::from_ref(proto).addr() as u64, original)
    };
    pfn::frames(g).db.allocate(frame, backing, false);
    proto.set(g, Proto::Valid(frame).encode());
    view.store(valid_entry(frame), Ordering::Release);
    crate::arch::mapping_sync();
    page_entered(g, ss, 1);
    Ok(Got::Resident)
}

/// `pages` frames now hold pages of `ss`.
fn page_entered(g: &mut Guard, ss: &Subsection, pages: u32) {
    ss.resident.update(g, |r| r + pages);
    // SAFETY: a subsection's control area outlives it.
    let ca = unsafe { &*ss.ca };
    ca.pfn_refs.update(g, |r| r + u64::from(pages));
}

/// Read page `index` of `ss`, and a cluster after it, with `block`;
/// map or share it per `target`.
fn hard_fault(
    mut g: Guard,
    ss: &Subsection,
    index: usize,
    mut target: ResolveTarget<'_>,
    block_owned: InPageOwned,
) -> Result<Got, NTSTATUS> {
    let block = block_owned.as_ptr();
    // SAFETY: a subsection's control area outlives it.
    let ca = unsafe { &*ss.ca };
    let in_section = ((ca.size.read(&g) / PAGE_SIZE as u64).saturating_sub(ss.first_page) as usize)
        .min(SUBSECTION_PAGES);
    let most = if section::is_recursive_io_fault() {
        1
    } else {
        CLUSTER
    };
    let mut count = 0;
    while count < most && index + count < in_section {
        let proto = &ss.protos[index + count];
        let original = proto.read(&g);
        if !matches!(Proto::decode(original), Proto::Subsection(_)) {
            break;
        }
        let Some(frame) = take_frame(&mut g) else {
            break;
        };
        {
            // SAFETY: `proto` is a live prototype PTE inside `ss`, whose
            // `original` descriptor encodes `ss` and stays live while resident.
            let backing = unsafe {
                nk_mm::pfn::ProtoBacking::new(core::ptr::from_ref(proto).addr() as u64, original)
            };
            let db = &mut pfn::frames(&mut g).db;
            db.allocate(frame, backing, true);
            db.set_read_io(frame, block.addr() as u64);
        }
        proto.set(&mut g, Proto::Transition(frame).encode());
        // SAFETY: the block is this read's alone until the lock drops.
        unsafe { (*block).pages[count] = frame };
        count += 1;
    }
    if count == 0 {
        drop(g);
        drop(block_owned);
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    page_entered(&mut g, ss, count as u32);
    let file = ca
        .file_ref()
        .expect("file-backed hard_fault always has a FILE_OBJECT")
        .as_ptr();
    let offset = (ss.first_page + index as u64) * PAGE_SIZE as u64;
    let bytes = count * PAGE_SIZE;
    let view_va = ss.view_va.read(&g);
    // SAFETY: the block is ours; its MDL describes the frames just
    // taken, which the read's reference keeps.
    unsafe {
        let mdl = &raw mut (*block).mdl;
        (*mdl).Size = (size_of::<MDL>() + count * 8) as i16;
        (*mdl).MdlFlags = MDL_PAGES_LOCKED | MDL_IO_PAGE_READ;
        (*mdl).StartVa = (view_va + (index * PAGE_SIZE) as u64) as *mut _;
        (*mdl).ByteCount = bytes as u32;
    }
    drop(g);
    section::trace(format_args!("read {file:p} at {offset:#x}, {count} pages"));
    // `block_owned` is intentionally not wrapped in `drop_on_unwind` across
    // `paging::page_read`: an in-flight read IRP references `(*block).mdl`,
    // `io_event`, and `iosb`, so freeing `block` on unwind would be a UAF.
    // SAFETY: the file is referenced by the control area; the MDL,
    // event and status block are the block's, which lives until the
    // event is signalled and seen.
    let status = unsafe {
        let sent = paging::page_read(
            file,
            &raw mut (*block).mdl,
            offset as i64,
            (*block).io_event.as_ptr(),
            &raw mut (*block).iosb,
        );
        if sent == STATUS_PENDING {
            wait_for(&(*block).io_event);
        }
        unmap_system(&raw mut (*block).mdl);
        let iosb = (*block).iosb;
        if !nt_error(iosb.Status) && iosb.Information < bytes {
            // What the file did not give is zero.
            for (k, &frame) in (&(*block).pages)[..count].iter().enumerate() {
                let start = (k * PAGE_SIZE).max(iosb.Information) - k * PAGE_SIZE;
                if start < PAGE_SIZE {
                    core::ptr::write_bytes(
                        phys_to_virt(frame * PAGE_SIZE as u64).add(start),
                        0,
                        PAGE_SIZE - start,
                    );
                }
            }
        }
        iosb.Status
    };
    let mut g = pfn::lock();
    let no_write = ca.no_write(&g);
    for k in 0..count {
        // SAFETY: the block is ours again: no read is in flight.
        let frame = unsafe { (*block).pages[k] };
        let proto = &ss.protos[index + k];
        if nt_error(status) {
            let original = {
                let db = &mut pfn::frames(&mut g).db;
                db.mark_in_page_error(frame);
                match db.release(frame) {
                    Ok((_, original)) => original,
                    Err(e) => crate::kd::bugcheck(format_args!("mm: a failed read: {}", e.0)),
                }
            };
            proto.set(&mut g, original);
            pfn::give_back_released(&mut g, frame);
            section::page_left(&mut g, ss);
            continue;
        }
        pfn::frames(&mut g).db.read_done(frame);
        if k == 0 {
            match &mut target {
                ResolveTarget::CacheView(v) => map(&mut g, frame, proto, v),
                ResolveTarget::ShareFrame(out) => {
                    share_only(&mut g, frame, proto);
                    **out = frame;
                }
                ResolveTarget::None => {}
            }
        }
        if let Err(e) = pfn::frames(&mut g).db.dereference(frame, no_write, false) {
            crate::kd::bugcheck(format_args!("mm: a read finished: {}", e.0));
        }
    }
    // SAFETY: `block_owned` keeps `block` live until dropped below.
    unsafe {
        (*block).status.store(status, Ordering::Release);
    }
    drop(g);
    // SAFETY: `block_owned` keeps `block` live while signalling waiters
    // outside `pfn::lock()` to preserve dispatcher/PFN lock ordering.
    unsafe {
        wait::set_event_raw((*block).event.as_ptr(), 0);
    }
    drop(block_owned);
    if nt_error(status) {
        section::trace(format_args!(
            "read {file:p} at {offset:#x} failed: {status:#x}"
        ));
        return Err(status);
    }
    Ok(Got::Resident)
}
