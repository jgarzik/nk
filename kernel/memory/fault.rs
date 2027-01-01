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
use super::{PAGE_SIZE, PageCount, Pfn, ProtoPte, phys_to_virt, pool};
use crate::io::paging;
use crate::kcore::wait;
use crate::lib::kcore::LockedCell;
use crate::lib::memory::pfn::flag;
use crate::lib::memory::pt::Arch as _;
use crate::lib::memory::pte::Proto;
use crate::lib::memory::section::SUBSECTION_PAGES;
use crate::object::object::Opaque;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, Ordering};
use nk_ntabi::io::{
    IO_STATUS_BLOCK, MDL, MDL_IO_PAGE_READ, MDL_MAPPED_TO_SYSTEM_VA, MDL_PAGES_LOCKED,
};
use nk_ntabi::ke::KEVENT;
use nk_ntabi::status::*;

const TAG_IN_PAGE: u32 = u32::from_le_bytes(*b"MmIn");
/// The largest read: the faulting page and fifteen after it, as many as
/// Windows' in-page block (`_MMINPAGE_SUPPORT`) has room for.
pub(crate) const CLUSTER: usize = 16;

/// How a page is wanted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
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
pub(crate) enum Got {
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
pub(crate) fn page_fault(
    va: u64,
    access: u64,
    user_mode: bool,
    interrupts: bool,
) -> Option<Result<(), NTSTATUS>> {
    use crate::kcore::seh::{ACCESS_EXECUTE, ACCESS_WRITE};
    if !interrupts || crate::kcore::irql::current() >= crate::kcore::irql::DISPATCH_LEVEL {
        return None;
    }
    let access = match access {
        ACCESS_WRITE => crate::lib::memory::pte::Access::Write,
        ACCESS_EXECUTE => crate::lib::memory::pte::Access::Execute,
        _ => crate::lib::memory::pte::Access::Read,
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
    if va < super::USER_PROBE_ADDRESS {
        let mut outcome = None;
        with_interrupts(&mut || {
            outcome = match super::vm::handle_fault(va, access, user_mode) {
                super::vm::UserFault::Resolved => Some(Ok(())),
                super::vm::UserFault::GuardViolation => Some(Err(STATUS_GUARD_PAGE_VIOLATION)),
                super::vm::UserFault::StackOverflow => Some(Err(STATUS_STACK_OVERFLOW)),
                super::vm::UserFault::InPageError(st) => Some(Err(st.as_raw())),
                super::vm::UserFault::AccessViolation | super::vm::UserFault::NotUser => None,
            };
        });
        return outcome;
    }
    None
}

/// ABI-layout `MDL` header immediately followed by `N` trailing PFN slots.
#[repr(C)]
struct AbiMdl<const N: usize> {
    mdl: MDL,
    pfns: [u64; N],
}

const _: () = {
    assert!(core::mem::offset_of!(AbiMdl<1>, pfns) == size_of::<MDL>());
};

/// Owned paging-I/O MDL describing up to `N` locked physical frames.
///
/// Stores NK's authoritative PFN list (`owned_pfns`) outside the
/// driver-writable ABI `MDL` + PFN array (`abi`) and automatically unmaps any
/// temporary system mapping (`MmUnmapLockedPages`) on [`Drop`].
///
/// # Invariants
/// `count <= N`; `owned_pfns[..count]` holds the authoritative locked frame
/// numbers passed at initialization/preparation; `abi.mdl` is initialized with
/// `MDL_PAGES_LOCKED` whenever `count > 0`.
#[repr(C)]
pub(crate) struct PagingMdl<const N: usize> {
    abi: AbiMdl<N>,
    owned_pfns: [Pfn; N],
    count: usize,
}

impl<const N: usize> PagingMdl<N> {
    /// Create an empty zeroed paging MDL ready for [`prepare_read`] or [`prepare_write`].
    pub(crate) fn new_zeroed() -> Self {
        Self {
            abi: AbiMdl {
                mdl: MDL {
                    Next: core::ptr::null_mut(),
                    Size: 0,
                    MdlFlags: 0,
                    AllocationProcessorNumber: 0,
                    Reserved: 0,
                    Process: core::ptr::null_mut(),
                    MappedSystemVa: core::ptr::null_mut(),
                    StartVa: core::ptr::null_mut(),
                    ByteCount: 0,
                    ByteOffset: 0,
                },
                pfns: [0; N],
            },
            owned_pfns: [Pfn::ZERO; N],
            count: 0,
        }
    }

    /// Build a paging-read MDL (`MDL_PAGES_LOCKED | MDL_IO_PAGE_READ`) for `pfns`.
    pub(crate) fn new_read(start_va: u64, pfns: &[Pfn]) -> Self {
        let mut mdl = Self::new_zeroed();
        mdl.prepare_read(start_va, pfns);
        mdl
    }

    /// Build a paging-write MDL (`MDL_PAGES_LOCKED`) for `pfns`.
    pub(crate) fn new_write(start_va: u64, pfns: &[Pfn]) -> Self {
        let mut mdl = Self::new_zeroed();
        mdl.prepare_write(start_va, pfns);
        mdl
    }

    /// Reinitialize this MDL for a paging read of `pfns` at `start_va`.
    pub(crate) fn prepare_read(&mut self, start_va: u64, pfns: &[Pfn]) {
        self.prepare_inner(start_va, MDL_PAGES_LOCKED | MDL_IO_PAGE_READ, pfns);
    }

    /// Reinitialize this MDL for a paging write of `pfns` at `start_va`.
    pub(crate) fn prepare_write(&mut self, start_va: u64, pfns: &[Pfn]) {
        self.prepare_inner(start_va, MDL_PAGES_LOCKED, pfns);
    }

    fn prepare_inner(&mut self, start_va: u64, flags: i16, pfns: &[Pfn]) {
        assert!(
            pfns.len() <= N,
            "PagingMdl<{N}>: {} frames exceeds capacity",
            pfns.len()
        );
        self.unmap_system();
        const {
            assert!(size_of::<MDL>() + N * 8 <= i16::MAX.cast_unsigned() as usize);
            assert!(N * PAGE_SIZE <= u32::MAX as usize);
        }
        #[expect(
            clippy::cast_possible_truncation,
            reason = "pfns.len() <= N and size_of::<MDL>() + N * 8 <= i16::MAX (compile-time asserted)"
        )]
        let size = (size_of::<MDL>() + pfns.len() * 8) as i16;
        #[expect(
            clippy::cast_possible_truncation,
            reason = "pfns.len() <= N and N * PAGE_SIZE <= u32::MAX (compile-time asserted)"
        )]
        let byte_count = (pfns.len() * PAGE_SIZE) as u32;
        self.abi.mdl = MDL {
            Next: core::ptr::null_mut(),
            Size: size,
            MdlFlags: flags,
            AllocationProcessorNumber: 0,
            Reserved: 0,
            Process: core::ptr::null_mut(),
            MappedSystemVa: core::ptr::null_mut(),
            StartVa: start_va as *mut _,
            ByteCount: byte_count,
            ByteOffset: 0,
        };
        self.abi.pfns = [0; N];
        for (dst, &pfn) in self.abi.pfns.iter_mut().zip(pfns.iter()) {
            *dst = pfn.raw();
        }
        self.owned_pfns[..pfns.len()].copy_from_slice(pfns);
        self.count = pfns.len();
    }

    /// Raw ABI `*mut MDL` pointer for `io::paging::{page_read, synchronous_page_write}`.
    pub(crate) fn as_mdl_ptr(&mut self) -> *mut MDL {
        &raw mut self.abi.mdl
    }

    /// Authoritative NK-owned PFN list (immune to driver edits of the ABI array).
    pub(crate) fn owned_pfns(&self) -> &[Pfn] {
        &self.owned_pfns[..self.count]
    }

    /// Release any temporary system mapping a driver created via
    /// `MmGetSystemAddressForMdlSafe`.
    pub(crate) fn unmap_system(&mut self) {
        let mdl = &raw mut self.abi.mdl;
        if self.abi.mdl.MdlFlags & MDL_MAPPED_TO_SYSTEM_VA != 0 {
            let va = self.abi.mdl.MappedSystemVa;
            // SAFETY: `self.abi.mdl` is live and no driver holds it anymore.
            unsafe { crate::io::mdl::unmap_locked_pages(Some(va), mdl) };
        }
    }
}

impl<const N: usize> Drop for PagingMdl<N> {
    fn drop(&mut self) {
        self.unmap_system();
    }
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
    mdl: PagingMdl<CLUSTER>,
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
        let block = pool::PoolBlock::try_alloc_zeroed(size_of::<InPage>(), TAG_IN_PAGE).ok()?;
        let raw = block.into_raw().cast::<InPage>();
        // SAFETY: `PoolBlock::into_raw` is non-null.
        let nn = unsafe { NonNull::new_unchecked(raw) };
        // SAFETY: `raw` is a fresh zeroed `InPage` block not yet shared.
        let in_page = unsafe { &*raw };
        // SAFETY: `in_page.event` is uninitialized inline `KEVENT` storage.
        unsafe {
            wait::init_event_raw(
                in_page.event.as_ptr(),
                crate::kcore::EventKind::Notification,
                false,
            );
        }
        // SAFETY: `in_page.io_event` is uninitialized inline `KEVENT` storage.
        unsafe {
            wait::init_event_raw(
                in_page.io_event.as_ptr(),
                crate::kcore::EventKind::Notification,
                false,
            );
        }
        in_page.refs.store(1, Ordering::Relaxed);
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
        if unsafe { (*block).refs.fetch_sub(1, Ordering::AcqRel) } == 1 {
            // SAFETY: last reference dropped; `block` is exclusively owned here.
            unsafe { &mut *block }.mdl.unmap_system();
            // SAFETY: `block` was allocated via `PoolBlock::try_alloc_zeroed` and has no remaining refs.
            drop(unsafe { pool::PoolBlock::adopt(block.cast()) });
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
    ShareFrame(&'a mut Pfn),
}

/// Make page `index` of subsection `ss` resident as `mode` asks and, with
/// `view` (the page-table entry of a mapped view of it), valid there.
/// `Err` is the status of a read that failed.
pub(crate) fn resolve(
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
pub(crate) fn resolve_and_share(ss: &SubsectionHold, index: usize) -> Result<Pfn, NTSTATUS> {
    let mut frame = Pfn::ZERO;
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
    let mut zero_frame: Option<super::OwnedFrame> = None;
    let result = loop {
        let mut g = pfn::lock();
        let a = crate::arch::pt_arch();
        if let ResolveTarget::CacheView(v) = target
            && crate::lib::memory::pt::Arch::present(&a, v.load(Ordering::Acquire))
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
                    // `READ_IN_PROGRESS` is set under `pfn::lock()`.
                    unsafe { (*reading).refs.fetch_add(1, Ordering::AcqRel) };
                    // SAFETY: `reading` is a live non-null `InPage` whose refcount was just incremented.
                    let waiter_ref = InPageOwned(unsafe { NonNull::new_unchecked(reading) });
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
                Mode::NoRead if zero_frame.is_none() => {
                    drop(g);
                    // Allocate and zero the 4 KiB frame OUTSIDE `pfn::lock()`.
                    let Some(fresh) = super::OwnedFrame::alloc() else {
                        break Err(STATUS_INSUFFICIENT_RESOURCES);
                    };
                    zero_frame = Some(fresh);
                }
                Mode::NoRead => {
                    let view = match target {
                        ResolveTarget::CacheView(v) => Some(v),
                        _ => None,
                    };
                    let taken = zero_frame.take().expect("OwnedFrame allocated above");
                    break zero_fill(&mut g, ss_ref, index, view, taken);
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
            Proto::Zero | Proto::Pagefile { .. } => crate::debug::bugcheck(format_args!(
                "mm: a prototype PTE of file subsection {:p} is empty or pagefile",
                ss.as_ptr()
            )),
        }
    };
    drop(zero_frame);
    drop(block);
    section::reap();
    result
}

/// Take a PFN share count on `frame` and mark `proto` valid without writing a
/// system-cache PTE (used by user data-file faults).
fn share_only(g: &mut Guard, frame: Pfn, proto: &LockedCell<ProtoPte, PfnLock>) {
    match pfn::frames(g).db.share(frame) {
        Ok(soft) => {
            if soft {
                section::trace(format_args!("soft fault frame {frame:#x}"));
            }
        }
        Err(e) => crate::debug::bugcheck(format_args!("mm: sharing a section's page: {}", e.0)),
    }
    proto.set(g, Proto::Valid(frame).encode());
}

/// Map `frame`, which `proto` owns, at the view entry `v`: one more
/// valid mapping, a soft fault if it was on a list.
fn map(g: &mut Guard, frame: Pfn, proto: &LockedCell<ProtoPte, PfnLock>, v: &AtomicU64) {
    share_only(g, frame, proto);
    let old = v.swap(valid_entry(frame), Ordering::AcqRel);
    super::cache::note_page_mapped(g, crate::arch::pt_arch().present(old));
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

/// A frame for a page, from the allocator or standby; the lock stays
/// held throughout.
fn take_frame(g: &mut Guard) -> Option<Pfn> {
    pfn::take(g, PageCount::ONE, None)
}

/// Install an already-zeroed frame (allocated and cleared outside `pfn::lock()`)
/// into `ss.protos[index]` and `view`.
fn zero_fill(
    g: &mut Guard,
    ss: &Subsection,
    index: usize,
    view: Option<&AtomicU64>,
    owned: super::OwnedFrame,
) -> Result<Got, NTSTATUS> {
    let Some(view) = view else {
        crate::debug::bugcheck(format_args!("mm: a page is zero-filled with no view"));
    };
    let frame = owned.pfn();
    let _ = owned.into_pa();
    let proto = &ss.protos[index];
    let original = proto.read(g);
    // SAFETY: `proto` is a live prototype PTE inside `ss`, whose `original`
    // descriptor encodes `ss` and stays live while this frame is resident.
    let backing = unsafe {
        crate::lib::memory::pfn::ProtoBacking::new(
            core::ptr::from_ref(proto).addr() as u64,
            original,
        )
    };
    pfn::frames(g).db.allocate(frame, backing, false);
    proto.set(g, Proto::Valid(frame).encode());
    let old = view.swap(valid_entry(frame), Ordering::AcqRel);
    super::cache::note_page_mapped(g, crate::arch::pt_arch().present(old));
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
    let in_section = crate::rt::usize_from_u64(
        (ca.size.read(&g) / PAGE_SIZE as u64).saturating_sub(ss.first_page),
    )
    .min(SUBSECTION_PAGES);
    let most = if section::is_recursive_io_fault() {
        1
    } else {
        CLUSTER
    };
    let mut count = 0;
    let mut pfns = [Pfn::ZERO; CLUSTER];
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
                crate::lib::memory::pfn::ProtoBacking::new(
                    core::ptr::from_ref(proto).addr() as u64,
                    original,
                )
            };
            let db = &mut pfn::frames(&mut g).db;
            db.allocate(frame, backing, true);
            db.set_read_io(frame, block.addr() as u64);
        }
        proto.set(&mut g, Proto::Transition(frame).encode());
        pfns[count] = frame;
        count += 1;
    }
    if count == 0 {
        drop(g);
        drop(block_owned);
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    const { assert!(CLUSTER <= u32::MAX as usize) };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "count <= CLUSTER (compile-time asserted to fit in u32)"
    )]
    let entered = count as u32;
    page_entered(&mut g, ss, entered);
    let file = ca
        .file_ref()
        .expect("file-backed hard_fault always has a FILE_OBJECT")
        .as_ptr();
    let offset = (ss.first_page + index as u64) * PAGE_SIZE as u64;
    let bytes = count * PAGE_SIZE;
    let view_va = ss.view_va.read(&g);
    // SAFETY: `block` is exclusively owned by this reader prior to I/O dispatch.
    let mdl_ref = unsafe { &mut (*block).mdl };
    mdl_ref.prepare_read(view_va + (index * PAGE_SIZE) as u64, &pfns[..count]);
    let mdl_ptr = mdl_ref.as_mdl_ptr();
    drop(g);
    section::trace(format_args!("read {file:p} at {offset:#x}, {count} pages"));
    // `block_owned` is intentionally not wrapped in `drop_on_unwind` across
    // `paging::page_read`: an in-flight read IRP references `(*block).mdl`,
    // `io_event`, and `iosb`, so freeing `block` on unwind would be a UAF.
    // Never form `&mut *block` after publishing `block` in the PFN database:
    // collided-fault waiters concurrently access `(*block).refs` and `(*block).event`.
    // SAFETY: `block_owned` keeps `block` live; only this reader accesses `io_event`.
    let io_event_ptr = unsafe { (*block).io_event.as_ptr() };
    let iosb_ptr = block
        .wrapping_byte_add(core::mem::offset_of!(InPage, iosb))
        .cast::<IO_STATUS_BLOCK>();
    // SAFETY: the file is referenced by the control area; the MDL, event, and
    // status block live inside `block` until the event is signalled and seen.
    let sent = unsafe { paging::page_read(file, mdl_ptr, offset as i64, io_event_ptr, iosb_ptr) };
    if sent == STATUS_PENDING {
        // SAFETY: `block_owned` keeps `block` live across the wait.
        let io_event_ref = unsafe { &(*block).io_event };
        wait_for(io_event_ref);
    }
    // SAFETY: I/O has completed; `mdl` is exclusively owned by this faulting reader.
    let mdl_done = unsafe { &mut (*block).mdl };
    mdl_done.unmap_system();
    // SAFETY: I/O has completed; `iosb_ptr` was written by the IRP before signalling `io_event`.
    let iosb = unsafe { iosb_ptr.read() };
    if !nt_error(iosb.Status) && iosb.Information < bytes {
        // What the file did not give is zero, using NK's authoritative PFN list.
        for (k, &frame) in mdl_done.owned_pfns().iter().enumerate() {
            let start = (k * PAGE_SIZE).max(iosb.Information) - k * PAGE_SIZE;
            if start < PAGE_SIZE {
                // SAFETY: `frame` is pinned by `READ_IN_PROGRESS`, `start < PAGE_SIZE`,
                // and we own its tail zero-fill.
                unsafe {
                    core::ptr::write_bytes(
                        phys_to_virt(frame.pa()).wrapping_add(start),
                        0,
                        PAGE_SIZE - start,
                    );
                }
            }
        }
    }
    let status = iosb.Status;
    let mut g = pfn::lock();
    let no_write = ca.no_write(&g);
    for (k, &frame) in pfns[..count].iter().enumerate() {
        let proto = &ss.protos[index + k];
        if nt_error(status) {
            let original = {
                let db = &mut pfn::frames(&mut g).db;
                db.mark_in_page_error(frame);
                match db.release(frame) {
                    Ok((_, original)) => original,
                    Err(e) => crate::debug::bugcheck(format_args!("mm: a failed read: {}", e.0)),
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
            crate::debug::bugcheck(format_args!("mm: a read finished: {}", e.0));
        }
    }
    // SAFETY: `block_owned` keeps `block` live until dropped below.
    unsafe {
        (*block).status.store(status, Ordering::Release);
    }
    drop(g);
    // SAFETY: `block_owned` keeps `block` live while taking its event pointer.
    let event_ptr = unsafe { (*block).event.as_ptr() };
    // SAFETY: `event_ptr` was initialized in `InPageOwned::new` and `block_owned` keeps it live.
    unsafe { wait::set_event_raw(event_ptr, 0) };
    drop(block_owned);
    if nt_error(status) {
        section::trace(format_args!(
            "read {file:p} at {offset:#x} failed: {status:#x}"
        ));
        return Err(status);
    }
    Ok(Got::Resident)
}
