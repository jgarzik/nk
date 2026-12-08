//! Memory descriptor lists: describing a buffer by its physical pages so
//! a driver can reach it through its own mapping (direct I/O).
//!
//! A buffer is the kernel's, or lies in the user range and is probed
//! as user memory (`mm::user`). `MmProbeAndLockPages` raises
//! `STATUS_ACCESS_VIOLATION` in its caller for a buffer that is not all
//! there, as Windows does.
//!
//! `MmProbeAndLockPages` holds its caller to the operation it names:
//! pages mapped read-only are not locked for writing. The system
//! mapping `MmMapLockedPagesSpecifyCache` makes of locked pages can be
//! written whatever they were locked for, as on Windows.
//!
//! Limits:
//! - A page of a file in a system-cache view (`mm::cache::lock_page`) and any
//!   user-mode page in a non-System process (`mm::vm::probe_and_lock_user_pin`)
//!   are pinned in the PFN database until unlocked (deferring frame reuse if
//!   the user unmaps or frees the VA while the MDL is locked). NK-owned
//!   direct-I/O IRPs carry [`IoLockedMdl`] in `Private.owned_mdl` so unlock
//!   never reads back driver-writable `MDL.Process` or the MDL PFN array.
//! - System mappings are always non-executable, whatever the caller's
//!   priority flags say.
//! - `MmAllocatePagesForMdlEx` gives all the pages asked for or none,
//!   where Windows may give some.

#![allow(non_snake_case)]

use crate::debug;
use crate::kcore::seh;
use crate::memory::{self, PAGE_SIZE, map, pool, user};
use crate::syscall::capture::PreviousMode;
use core::ffi::c_void;
use core::ptr::NonNull;
use nk_memory::frames::Within;
use nk_memory::protect;
use nk_memory::pt::Prot;
use nk_ntabi::io::*;
use nk_ntabi::status::{
    NTSTATUS, STATUS_ACCESS_VIOLATION, STATUS_INSUFFICIENT_RESOURCES,
    STATUS_INVALID_PAGE_PROTECTION, STATUS_INVALID_PARAMETER, STATUS_NOT_MAPPED_VIEW,
    STATUS_SUCCESS,
};

const TAG_MDL: u32 = u32::from_le_bytes(*b"Mdl ");
/// The size of the block every MDL of up to seventeen pages gets, as
/// `IoAllocateMdl` of the pinned kernel sizes its list of small MDLs.
const FIXED_MDL_BYTES: usize = size_of::<MDL>() + 17 * 8;
/// Largest buffer one MDL can describe: its `Size` field is 16 bits.
const MAX_MDL_BYTES: usize = i16::MAX as usize;

/// The page-frame-number array that follows an MDL header.
///
/// # Safety
/// `mdl` must be a live MDL from `IoAllocateMdl`.
unsafe fn pfns(mdl: *mut MDL) -> *mut u64 {
    // SAFETY: the array starts right after the header, in the same block.
    unsafe { mdl.add(1).cast() }
}

/// Pages the MDL's buffer spans.
///
/// # Safety
/// `mdl` must be a live MDL.
unsafe fn pages(mdl: *mut MDL) -> usize {
    // SAFETY: per the contract.
    unsafe { span_pages((*mdl).ByteOffset as usize, (*mdl).ByteCount as usize) }
}

/// [`MmSizeOfMdl`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmsizeofmdl):
/// number of bytes required for an MDL describing `length` bytes starting at `base`.
pub(crate) extern "C" fn MmSizeOfMdl(base: *mut c_void, length: usize) -> usize {
    mdl_size(base as usize, length)
}

/// [`MmMdlPagesAreZero`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmmdlpagesarezero):
/// inspect the physical pages described by `mdl` via the direct map and return
/// `1` if every byte across the MDL's byte range is zero, `0` otherwise.
///
/// # Safety
/// `mdl` is a live MDL whose PFN array has been populated (locked or built for
/// non-paged pool / allocated pages).
pub(crate) unsafe extern "C" fn MmMdlPagesAreZero(mdl: *const MDL) -> u8 {
    if mdl.is_null() {
        return 1;
    }
    // SAFETY: per the contract; `mdl` is live with valid PFN entries.
    unsafe {
        let mut remaining = (*mdl).ByteCount as usize;
        if remaining == 0 {
            return 1;
        }
        let mut off = (*mdl).ByteOffset as usize;
        if off >= PAGE_SIZE {
            return 0;
        }
        let pfn_arr = mdl.add(1).cast::<u64>();
        let mut idx = 0usize;
        while remaining > 0 {
            let chunk = remaining.min(PAGE_SIZE - off);
            let pfn = memory::Pfn::new(pfn_arr.add(idx).read());
            let ptr = memory::phys_to_virt(pfn.pa()).add(off);
            for i in 0..chunk {
                if ptr.add(i).read() != 0 {
                    return 0;
                }
            }
            remaining -= chunk;
            off = 0;
            idx += 1;
        }
        1
    }
}

/// [`MmCreateMdl`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmcreatemdl):
/// initialize a caller-supplied MDL buffer or allocate one from pool if `mdl` is null.
///
/// # Safety
/// `mdl` is null or writable for `MmSizeOfMdl(base, length)` bytes.
pub(crate) unsafe extern "C" fn MmCreateMdl(
    mdl: *mut MDL,
    base: *mut c_void,
    length: usize,
) -> *mut MDL {
    let Ok(len32) = u32::try_from(length) else {
        return core::ptr::null_mut();
    };
    if mdl.is_null() {
        return allocate_mdl(base as usize, len32, false, None);
    }
    let size = mdl_size(base as usize, length);
    if size > MAX_MDL_BYTES {
        return core::ptr::null_mut();
    }
    // SAFETY: per the contract.
    unsafe {
        (*mdl).Next = core::ptr::null_mut();
        (*mdl).Size = size as i16;
        (*mdl).MdlFlags = 0;
        (*mdl).Process = core::ptr::null_mut();
        (*mdl).MappedSystemVa = core::ptr::null_mut();
        (*mdl).StartVa = (base as usize & !(PAGE_SIZE - 1)) as PVOID;
        (*mdl).ByteOffset = (base as usize & (PAGE_SIZE - 1)) as u32;
        (*mdl).ByteCount = len32;
    }
    mdl
}

/// Allocate an MDL describing `length` bytes at `virtual_address`, optionally
/// attaching it to `irp`.
pub(crate) fn allocate_mdl(
    virtual_address: usize,
    length: u32,
    secondary_buffer: bool,
    irp: Option<&super::irp::DrvIrp<'_>>,
) -> *mut MDL {
    let size = mdl_size(virtual_address, length as usize);
    if size > MAX_MDL_BYTES {
        return core::ptr::null_mut();
    }
    // An MDL of up to seventeen pages is one of a fixed size, with
    // room for all seventeen, and says so in its flags: Windows takes
    // it from a list of such blocks. Its `Size` is still the buffer's
    // own. Storport counts on the room: it describes a longer buffer
    // with an MDL it allocated for a shorter one.
    let fixed = size <= FIXED_MDL_BYTES;
    let mdl = pool::alloc_zeroed(size.max(FIXED_MDL_BYTES), TAG_MDL).cast::<MDL>();
    if mdl.is_null() {
        return mdl;
    }
    // SAFETY: `mdl` is a fresh zeroed block of at least `size` bytes.
    unsafe {
        if fixed {
            (*mdl).MdlFlags = MDL_ALLOCATED_FIXED_SIZE;
        }
        (*mdl).Size = size as i16;
        (*mdl).StartVa = (virtual_address & !(PAGE_SIZE - 1)) as PVOID;
        (*mdl).ByteOffset = (virtual_address & (PAGE_SIZE - 1)) as u32;
        (*mdl).ByteCount = length;
        if let Some(view) = irp {
            if !secondary_buffer {
                view.set_mdl_address(mdl);
            } else {
                // A secondary buffer goes at the end of the IRP's chain.
                let mut tail = view.mdl_address();
                while !tail.is_null() && !(*tail).Next.is_null() {
                    tail = (*tail).Next;
                }
                if tail.is_null() {
                    view.set_mdl_address(mdl);
                } else {
                    (*tail).Next = mdl;
                }
            }
        }
    }
    mdl
}

/// `IoAllocateMdl`: allocate an MDL describing `length` bytes at
/// `virtual_address`, and optionally attach it to an IRP.
///
/// # Safety
/// `irp` must be null or a live IRP.
#[deprecated(note = "NT export shim; interior code must call `io::mdl::allocate_mdl`")]
pub(crate) unsafe extern "C" fn IoAllocateMdl(
    virtual_address: *mut c_void,
    length: u32,
    secondary_buffer: u8,
    _charge_quota: u8,
    irp: *mut IRP,
) -> *mut MDL {
    // SAFETY: per the contract.
    let view = unsafe { super::irp::DrvIrp::try_from_driver(irp) };
    allocate_mdl(
        virtual_address as usize,
        length,
        secondary_buffer != 0,
        view.as_ref(),
    )
}

/// Take down the system mapping made of the MDL's pages. When `base_address` is
/// `Some(addr)`, validates `addr` against `MDL.MappedSystemVa` and clears
/// `MDL_MAPPED_TO_SYSTEM_VA | MDL_PARTIAL_HAS_BEEN_MAPPED` (the
/// `MmUnmapLockedPages` contract); when `None`, unconditionally tears down the
/// mapping during unlock/free.
///
/// # Safety
/// `mdl` is a live MDL.
pub(crate) unsafe fn unmap_locked_pages(base_address: Option<*mut c_void>, mdl: *mut MDL) {
    // SAFETY: caller guarantees `mdl` is a live MDL.
    unsafe {
        if let Some(base) = base_address {
            let flags = (*mdl).MdlFlags;
            if flags & MDL_SOURCE_IS_NONPAGED_POOL != 0 {
                return;
            }
            let shared = flags & (MDL_PARTIAL | MDL_PARTIAL_HAS_BEEN_MAPPED) == MDL_PARTIAL;
            if flags & MDL_MAPPED_TO_SYSTEM_VA != 0 && (*mdl).MappedSystemVa == base && !shared {
                let va = base as u64 & !(PAGE_SIZE as u64 - 1);
                // Checked before anything is unmapped.
                map::check_held(va, pages(mdl));
                map::unmap(va, pages(mdl));
                map::free_va(va, pages(mdl));
                (*mdl).MappedSystemVa = core::ptr::null_mut();
                (*mdl).MdlFlags &= !(MDL_MAPPED_TO_SYSTEM_VA | MDL_PARTIAL_HAS_BEEN_MAPPED);
            } else {
                debug::bugcheck(format_args!(
                    "MmUnmapLockedPages: {base:p} is not where MDL {mdl:p} is mapped"
                ));
            }
            return;
        }
        let va = (*mdl).MappedSystemVa as u64 & !(PAGE_SIZE as u64 - 1);
        if map::is_reserved(va) {
            map::unmap(va, pages(mdl));
            (*mdl).MappedSystemVa = core::ptr::null_mut();
            return;
        }
        // Checked before anything is unmapped: an MDL whose length has
        // changed must not take down a neighbour's pages.
        map::check_held(va, pages(mdl));
        map::unmap(va, pages(mdl));
        map::free_va(va, pages(mdl));
        (*mdl).MappedSystemVa = core::ptr::null_mut();
    }
}

/// Free an unlocked MDL previously allocated via [`allocate_mdl`], tearing down
/// any partial system mapping first.
///
/// # Safety
/// `mdl` must be a live MDL from [`allocate_mdl`] with no locked pages.
pub(crate) unsafe fn free_mdl(mdl: *mut MDL) {
    // SAFETY: caller guarantees `mdl` is a live MDL.
    unsafe {
        if (*mdl).MdlFlags & MDL_PAGES_LOCKED != 0 {
            debug::bugcheck(format_args!(
                "IoFreeMdl: MDL {mdl:p} still has locked pages"
            ));
        }
        if (*mdl).MdlFlags & MDL_PARTIAL_HAS_BEEN_MAPPED != 0 {
            unmap_locked_pages(None, mdl);
        }
    }
    // SAFETY: pool block is uniquely owned and no longer referenced.
    if let Err(e) = unsafe { pool::free(mdl.cast()) } {
        debug::bugcheck(format_args!("IoFreeMdl: {mdl:p}: {e:?}"));
    }
}

/// `IoFreeMdl`. The pages must have been unlocked first. A partial
/// MDL's own system mapping goes with it, as Windows' `IoFreeMdl`
/// prepares the MDL for reuse.
///
/// # Safety
/// `mdl` must be a live MDL from `IoAllocateMdl`.
#[deprecated(note = "NT export shim; interior code must call `io::mdl::free_mdl`")]
pub(crate) unsafe extern "C" fn IoFreeMdl(mdl: *mut MDL) {
    // SAFETY: per the contract.
    unsafe { free_mdl(mdl) };
}

/// RAII pin for a system-cache or kernel-prototype page locked via
/// `mm::cache::lock_page` or `mm::cache::lock_if_prototype`.
struct CacheProtoPin(memory::Pfn);

impl CacheProtoPin {
    fn into_raw(self) -> memory::Pfn {
        let frame = self.0;
        let _disarmed = core::mem::ManuallyDrop::new(self);
        frame
    }
}

impl Drop for CacheProtoPin {
    fn drop(&mut self) {
        // SAFETY: `self.0` was locked by `mm::cache::lock_page` or
        // `mm::cache::lock_if_prototype` when this `CacheProtoPin` was created.
        unsafe { memory::cache::unlock_page(self.0) };
    }
}

/// Authoritative NK-owned pin record for one locked page inside an
/// [`IoLockedMdl`]. Dropping a `LockedPage` releases its PFN pin without
/// trusting driver-writable `MDL.Process` or the MDL PFN array.
enum LockedPage {
    /// User-mode page locked via `mm::vm::probe_and_lock_user_pin`.
    User(memory::pfn::FramePin),
    /// System-cache or kernel-prototype page locked via `mm::cache::lock_page`
    /// or `mm::cache::lock_if_prototype`.
    CacheOrProto(CacheProtoPin),
}

impl LockedPage {
    /// Disarm RAII release and return the locked page-frame number for
    /// driver-facing `MmProbeAndLockPages` / `MmUnlockPages` transfers.
    fn into_raw_frame(self) -> u64 {
        match self {
            Self::User(pin) => pin.into_raw().raw(),
            Self::CacheOrProto(pin) => pin.into_raw().raw(),
        }
    }
}

/// Probe and lock one page at `va`, returning its RAII [`LockedPage`] pin and
/// page-frame number.
fn lock_one_page(
    va: u64,
    is_user_range: bool,
    mode: PreviousMode,
    operation: u32,
) -> Result<(LockedPage, u64), NTSTATUS> {
    let allowed = |writable: bool| writable || operation == IO_READ_ACCESS;
    if is_user_range {
        if va >= user::USER_PROBE_ADDRESS {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        return memory::vm::probe_and_lock_user_pin(va, operation != IO_READ_ACCESS)
            .map(|(pin, pa)| (LockedPage::User(pin), pa.pfn().raw()));
    }
    if mode.is_user() && user::frame_of(va).is_none() {
        return Err(STATUS_ACCESS_VIOLATION);
    }
    if memory::cache::is_cache_va(va) {
        let frame = memory::cache::lock_page(va)?;
        return Ok((LockedPage::CacheOrProto(CacheProtoPin(frame)), frame.raw()));
    }
    let Some((pa, _)) = map::lookup(va).filter(|(_, writable)| allowed(*writable)) else {
        return Err(STATUS_ACCESS_VIOLATION);
    };
    let frame = pa.pfn();
    // SAFETY: `va` is a resident kernel mapping whose prototype PFN pin is
    // paired with `mm::cache::unlock_page` in `CacheProtoPin::drop`.
    unsafe { memory::cache::lock_if_prototype(frame) };
    Ok((LockedPage::CacheOrProto(CacheProtoPin(frame)), frame.raw()))
}

/// RAII cleanup guard freeing a freshly allocated unlocked MDL if probing fails.
struct FreshMdlGuard(NonNull<MDL>);

impl FreshMdlGuard {
    fn into_non_null(self) -> NonNull<MDL> {
        let ptr = self.0;
        let _disarmed = core::mem::ManuallyDrop::new(self);
        ptr
    }
}

impl Drop for FreshMdlGuard {
    fn drop(&mut self) {
        let mdl = self.0.as_ptr();
        // SAFETY: `self.0` is an unlocked MDL allocated by `IoAllocateMdl` that
        // has not been exposed to any driver.
        unsafe {
            (*mdl).Process = core::ptr::null_mut();
            free_mdl(mdl);
        }
    }
}

/// NK-owned direct-I/O `MDL` paired with NK's authoritative per-page pin
/// records.
///
/// Attached to `Private.owned_mdl` on NK-owned direct-I/O IRPs so discard and
/// final completion ([`release_chain`]) unmap any dynamic system VA using NK's
/// recorded `page_count` and drop every PFN pin from NK-private storage without
/// trusting driver-writable `MDL.Process`, `MDL.ByteCount`, or the MDL PFN
/// array.
///
/// # Invariants
/// - `mdl` points to a live `MDL` allocated by `IoAllocateMdl` with
///   `MDL_PAGES_LOCKED` set by this `IoLockedMdl`.
/// - `pins` holds NK's exact per-page pin ownership (`LockedPage`) matching
///   the `page_count` pages locked into `mdl`.
pub(crate) struct IoLockedMdl {
    mdl: NonNull<MDL>,
    page_count: usize,
    pins: pool::PoolVec<LockedPage>,
}

impl IoLockedMdl {
    /// Allocate an MDL describing `len` bytes at `va` and probe/lock its pages
    /// for `mode` and `operation` (`IO_READ_ACCESS` / `IO_WRITE_ACCESS` /
    /// `IO_MODIFY_ACCESS`).
    ///
    /// # Safety
    /// For `PreviousMode::Kernel`, the buffer at `va..va + len` must remain
    /// valid until this `IoLockedMdl` is dropped.
    pub(crate) unsafe fn probe_and_lock(
        va: *mut c_void,
        len: u32,
        mode: PreviousMode,
        operation: u32,
    ) -> Result<Self, NTSTATUS> {
        let raw = allocate_mdl(va as usize, len, false, None);
        let Some(mdl_nn) = NonNull::new(raw) else {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        };
        let guard = FreshMdlGuard(mdl_nn);
        let mdl = mdl_nn.as_ptr();
        let page_count = span_pages(va as usize & (PAGE_SIZE - 1), len as usize);
        let mut pins = pool::PoolVec::try_with_capacity(page_count)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        let start = (va as usize & !(PAGE_SIZE - 1)) as u64;
        let in_user_process =
            Some(crate::arch::current_address_space()) != crate::arch::kernel_address_space();
        let is_user_range =
            start < user::USER_PROBE_ADDRESS && (in_user_process || memory::vm::has_vad_at(start));
        if is_user_range {
            // SAFETY: `mdl` is freshly allocated and exclusively owned here.
            unsafe { (*mdl).Process = crate::process::process::current_ptr().cast() };
        }
        for i in 0..page_count {
            let Some(page_va) = start.checked_add((i * PAGE_SIZE) as u64) else {
                return Err(STATUS_ACCESS_VIOLATION);
            };
            let (pin, frame) = lock_one_page(page_va, is_user_range, mode, operation)?;
            pins.try_push(pin)
                .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
            // SAFETY: `mdl` was sized for `page_count` PFNs and `i < page_count`.
            unsafe { pfns(mdl).add(i).write(frame) };
        }
        // SAFETY: all `page_count` frames are locked and recorded.
        unsafe { (*mdl).MdlFlags |= MDL_PAGES_LOCKED };
        Ok(Self {
            mdl: guard.into_non_null(),
            page_count,
            pins,
        })
    }

    /// Allocate and probe/lock a scatter/gather MDL for page-aligned `segs`
    /// totaling `total_len` bytes.
    ///
    /// # Safety
    /// For `PreviousMode::Kernel`, every segment page in `segs` must remain
    /// valid until this `IoLockedMdl` is dropped.
    pub(crate) unsafe fn probe_and_lock_scatter(
        segs: &[usize],
        total_len: u32,
        mode: PreviousMode,
        operation: u32,
    ) -> Result<Self, NTSTATUS> {
        let first_va = segs.first().copied().unwrap_or(0);
        let page_count = span_pages(first_va & (PAGE_SIZE - 1), total_len as usize);
        if page_count != segs.len() {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let in_user_process =
            Some(crate::arch::current_address_space()) != crate::arch::kernel_address_space();
        let any_user = segs
            .iter()
            .any(|&va| (va as u64) < user::USER_PROBE_ADDRESS);
        let all_user = segs
            .iter()
            .all(|&va| (va as u64) < user::USER_PROBE_ADDRESS);
        if mode.is_user() && !all_user {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        if in_user_process && any_user && !all_user {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let is_user_range = in_user_process && all_user && !segs.is_empty();
        let raw = allocate_mdl(first_va, total_len, false, None);
        let Some(mdl_nn) = NonNull::new(raw) else {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        };
        let guard = FreshMdlGuard(mdl_nn);
        let mdl = mdl_nn.as_ptr();
        let mut pins = pool::PoolVec::try_with_capacity(page_count)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        if is_user_range {
            // SAFETY: `mdl` is freshly allocated and exclusively owned here.
            unsafe { (*mdl).Process = crate::process::process::current_ptr().cast() };
        }
        for (i, &seg_va) in segs.iter().enumerate() {
            let (pin, frame) = lock_one_page(seg_va as u64, is_user_range, mode, operation)?;
            pins.try_push(pin)
                .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
            // SAFETY: `mdl` was sized for `page_count` PFNs and `i < page_count`.
            unsafe { pfns(mdl).add(i).write(frame) };
        }
        // SAFETY: all `page_count` frames are locked and recorded.
        unsafe { (*mdl).MdlFlags |= MDL_PAGES_LOCKED };
        Ok(Self {
            mdl: guard.into_non_null(),
            page_count,
            pins,
        })
    }

    /// Raw ABI pointer to the underlying `MDL`.
    pub(crate) fn as_ptr(&self) -> *mut MDL {
        self.mdl.as_ptr()
    }

    /// Map this locked MDL into cached system space, returning the mapped VA
    /// or null on VA exhaustion. The mapping is released automatically on `Drop`.
    pub(crate) fn map_system_cached(&self) -> *mut c_void {
        // SAFETY: `self.mdl` is a live locked MDL owned by `self`.
        unsafe { map_locked_pages(self.mdl.as_ptr(), PreviousMode::Kernel, 1, false) }
    }
}

impl Drop for IoLockedMdl {
    fn drop(&mut self) {
        let mdl = self.mdl.as_ptr();
        // SAFETY: `self.mdl` is a live MDL uniquely owned by this `IoLockedMdl`.
        unsafe {
            let flags = (*mdl).MdlFlags;
            if flags & MDL_PAGES_LOCKED == 0 {
                debug::bugcheck(format_args!(
                    "IoLockedMdl::drop: NK-owned MDL {mdl:p} was unlocked prematurely"
                ));
            }
            if flags & MDL_MAPPED_TO_SYSTEM_VA != 0 && flags & MDL_SOURCE_IS_NONPAGED_POOL == 0 {
                let va = (*mdl).MappedSystemVa as u64 & !(PAGE_SIZE as u64 - 1);
                if map::is_reserved(va) {
                    map::unmap(va, self.page_count);
                } else {
                    map::check_held(va, self.page_count);
                    map::unmap(va, self.page_count);
                    map::free_va(va, self.page_count);
                }
                (*mdl).MappedSystemVa = core::ptr::null_mut();
            }
            (*mdl).Process = core::ptr::null_mut();
            (*mdl).MdlFlags &= !(MDL_PAGES_LOCKED | MDL_MAPPED_TO_SYSTEM_VA);
        }
        // Release every PFN pin from NK-private `self.pins` before freeing the MDL.
        self.pins.clear();
        // SAFETY: `MDL_PAGES_LOCKED` has been cleared and no system VA remains.
        unsafe { free_mdl(mdl) };
    }
}

/// Check that the MDL's buffer is all there for `access_mode` and for
/// `operation` (`IoReadAccess`, `IoWriteAccess`, `IoModifyAccess`), and
/// record the physical pages behind it: `MmProbeAndLockPages` without
/// the exception. A user-mode buffer must lie in the user range. `Err`
/// is the status Windows raises: a page is not mapped, the range is not
/// the mode's to name, or the caller means to write pages whose mapping
/// is read-only.
///
/// # Safety
/// `mdl` must be a live MDL whose pages are not already locked.
pub(crate) unsafe fn probe_and_lock(
    mdl: *mut MDL,
    mode: PreviousMode,
    operation: u32,
) -> Result<(), NTSTATUS> {
    // SAFETY: per the contract.
    unsafe {
        if (*mdl).MdlFlags & MDL_PAGES_LOCKED != 0 {
            debug::bugcheck(format_args!(
                "MmProbeAndLockPages: MDL {mdl:p} is already locked"
            ));
        }
        let start = (*mdl).StartVa as u64;
        let page_count = pages(mdl);
        let in_user_process =
            Some(crate::arch::current_address_space()) != crate::arch::kernel_address_space();
        let is_user_range =
            start < user::USER_PROBE_ADDRESS && (in_user_process || memory::vm::has_vad_at(start));
        if is_user_range {
            (*mdl).Process = crate::process::process::current_ptr().cast();
        }
        for i in 0..page_count {
            let Some(va) = start.checked_add((i * PAGE_SIZE) as u64) else {
                unlock_locked_pages(mdl, i, true);
                return Err(STATUS_ACCESS_VIOLATION);
            };
            match lock_one_page(va, is_user_range, mode, operation) {
                Ok((pin, _)) => pfns(mdl).add(i).write(pin.into_raw_frame()),
                Err(status) => {
                    unlock_locked_pages(mdl, i, true);
                    return Err(status);
                }
            }
        }
        (*mdl).MdlFlags |= MDL_PAGES_LOCKED;
    }
    Ok(())
}

/// Release the PFN pins [`probe_and_lock`] took for the first `count` pages
/// recorded in a driver-owned `mdl`. Clears `MDL.Process` only when
/// `clear_process` is true (a full unlock), preserving it across partial
/// advances in [`MmAdvanceMdl`].
///
/// **D-boundary contract:** Driver-allocated MDLs (`MmProbeAndLockPages` /
/// `MmUnlockPages`) have no NK-private sidecar, so this driver-boundary path
/// relies on `MDL.Process` and the MDL PFN array remaining intact until
/// `MmUnlockPages` (fail-stopping on corruption in `pfn::unpin_frame` /
/// `map::check_held`). NK-owned direct-I/O IRPs instead hold [`IoLockedMdl`]
/// in `Private.owned_mdl` and never read back driver-writable MDL fields on
/// unlock.
///
/// # Safety
/// `mdl` must be a live MDL whose first `count` frame numbers are
/// recorded.
unsafe fn unlock_locked_pages(mdl: *mut MDL, count: usize, clear_process: bool) {
    // SAFETY: per the contract.
    let user_locked = unsafe { !(*mdl).Process.is_null() };
    for i in 0..count {
        // SAFETY: per the contract.
        let frame = memory::Pfn::new(unsafe { pfns(mdl).add(i).read() });
        if user_locked {
            // SAFETY: `frame` was pinned by `probe_and_lock` for this MDL entry.
            unsafe { memory::pfn::unpin_frame(frame) };
        } else {
            // SAFETY: `frame` was locked by `lock_if_prototype` for this MDL entry.
            unsafe { memory::cache::unlock_page(frame) };
        }
    }
    if user_locked && clear_process {
        // SAFETY: per the contract.
        unsafe { (*mdl).Process = core::ptr::null_mut() };
    }
}

/// What [`MmProbeAndLockPages`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmprobeandlockpages)
/// is entered as: probe and lock, and raise in the caller if the buffer
/// is not all there.
///
/// # Safety
/// Called through `nk_with_caller_context`; `mdl` as for
/// [`probe_and_lock`].
#[unsafe(no_mangle)]
unsafe extern "C" fn nk_probe_and_lock_pages(
    mdl: *mut MDL,
    access_mode: i8,
    operation: u32,
    context: *mut seh::Context,
) {
    // SAFETY: per the contract; the context is the caller's.
    unsafe {
        if let Err(status) = probe_and_lock(
            mdl,
            crate::syscall::capture::PreviousMode::from_raw(access_mode),
            operation,
        ) {
            seh::raise(context, status as u32, seh::EXCEPTION_NONCONTINUABLE, &[]);
        }
    }
}

/// Unlock pages locked in `mdl`, removing any system mapping first.
///
/// # Safety
/// `mdl` must be a live MDL with locked pages.
pub(crate) unsafe fn unlock_pages(mdl: *mut MDL) {
    // SAFETY: caller guarantees `mdl` is a live MDL with locked pages.
    unsafe {
        if (*mdl).MdlFlags & MDL_PAGES_LOCKED == 0 {
            debug::bugcheck(format_args!("MmUnlockPages: MDL {mdl:p} is not locked"));
        }
        if (*mdl).MdlFlags & MDL_MAPPED_TO_SYSTEM_VA != 0 {
            unmap_locked_pages(None, mdl);
        }
        unlock_locked_pages(mdl, pages(mdl), true);
        (*mdl).MdlFlags &= !(MDL_PAGES_LOCKED | MDL_MAPPED_TO_SYSTEM_VA);
    }
}

/// `MmUnlockPages`: undo `MmProbeAndLockPages`, removing any system
/// mapping made from the MDL.
///
/// # Safety
/// `mdl` must be a live MDL with locked pages.
#[deprecated(note = "NT export shim; interior code must call `io::mdl::unlock_pages`")]
pub(crate) unsafe extern "C" fn MmUnlockPages(mdl: *mut MDL) {
    // SAFETY: per the contract.
    unsafe { unlock_pages(mdl) };
}

/// [`IoBuildPartialMdl`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iobuildpartialmdl):
/// make `target` describe the part of `source`'s buffer that starts at
/// `virtual_address` and is `length` bytes long (to the end of the
/// buffer, if zero). The part shares the source's pages and, if the
/// source is mapped, its system mapping; one mapped on its own
/// (`MmMapLockedPagesSpecifyCache`) keeps that mapping until it is
/// freed.
///
/// A part that does not lie within the source's buffer, or a target too
/// small for its pages, stops the system: Windows would describe memory
/// that is not the source's.
///
/// # Safety
/// `source` is a live MDL whose page array is filled in; `target` is an
/// MDL from `IoAllocateMdl` that describes no pages of its own.
pub(crate) unsafe extern "C" fn IoBuildPartialMdl(
    source: *mut MDL,
    target: *mut MDL,
    virtual_address: *mut c_void,
    length: u32,
) {
    // SAFETY: per the contract; the target's room is checked before
    // its page array is written.
    unsafe {
        let source_va = (*source).StartVa as usize + (*source).ByteOffset as usize;
        let va = virtual_address as usize;
        let Some(part) = partial_mdl(source_va, (*source).ByteCount, va, length) else {
            debug::bugcheck(format_args!(
                "IoBuildPartialMdl: {length:#x} bytes at {va:#x} are not within the buffer of \
                 MDL {source:p}"
            ));
        };
        let room = ((*target).Size as usize).saturating_sub(size_of::<MDL>()) / 8;
        if part.pages > room {
            debug::bugcheck(format_args!(
                "IoBuildPartialMdl: MDL {target:p} has room for {room} pages, not {}",
                part.pages
            ));
        }
        let kept = (*target).MdlFlags & (MDL_ALLOCATED_FIXED_SIZE | MDL_ALLOCATED_MUST_SUCCEED);
        let inherited = (*source).MdlFlags
            & (MDL_SOURCE_IS_NONPAGED_POOL | MDL_MAPPED_TO_SYSTEM_VA | MDL_IO_PAGE_READ);
        (*target).MdlFlags = kept | inherited | MDL_PARTIAL;
        (*target).Process = (*source).Process;
        (*target).StartVa = (va & !(PAGE_SIZE - 1)) as PVOID;
        (*target).ByteOffset = part.byte_offset;
        (*target).ByteCount = part.byte_count;
        // Meaningful only where the source is mapped, as on Windows.
        (*target).MappedSystemVa = (*source)
            .MappedSystemVa
            .cast::<u8>()
            .wrapping_add(part.skipped)
            .cast();
        core::ptr::copy_nonoverlapping(pfns(source).add(part.first_page), pfns(target), part.pages);
    }
}

/// Serializes the publish of `MDL.MappedSystemVa` / `MDL_MAPPED_TO_SYSTEM_VA`
/// so concurrent `MmMapLockedPagesSpecifyCache` calls on one MDL cannot both
/// leak system VA or expose a partially published mapping.
static MDL_MAP_LOCK: crate::kcore::SpinLock<()> =
    crate::kcore::SpinLock::new(crate::kcore::Rank::TableLeaf, ());

/// Raise an SEH status into the caller's exception handler (never returns).
///
/// Caller must hold no Rust RAII locks or heap allocations across this call.
#[inline(never)]
fn raise_status(status: NTSTATUS) -> ! {
    // SAFETY: raises an SEH exception into the caller's handler.
    unsafe { crate::arch::seh::nk_entry_ExRaiseStatus(status) };
    debug::bugcheck(format_args!("ExRaiseStatus({status:#x}) returned"))
}

/// Map `mdl`'s locked/partial pages into system space with `cache_type`.
///
/// # Safety
/// `mdl` must be a live MDL with locked pages, a partial MDL, or one built over
/// non-paged memory.
pub(crate) unsafe fn map_locked_pages(
    mdl: *mut MDL,
    mode: PreviousMode,
    cache_type: u32,
    bug_check_on_failure: bool,
) -> *mut c_void {
    // SAFETY: caller guarantees `mdl` is a live MDL with valid PFNs.
    unsafe {
        if !mode.is_kernel() {
            raise_status(nk_ntabi::status::STATUS_NOT_SUPPORTED);
        }
        if (*mdl).MdlFlags & MDL_SOURCE_IS_NONPAGED_POOL != 0 {
            return (*mdl).MappedSystemVa;
        }
        if (*mdl).MdlFlags & (MDL_PAGES_LOCKED | MDL_PARTIAL) == 0 {
            debug::bugcheck(format_args!(
                "MmMapLockedPagesSpecifyCache: MDL {mdl:p} is not locked"
            ));
        }
        {
            let _guard = MDL_MAP_LOCK.lock();
            if (*mdl).MdlFlags & MDL_MAPPED_TO_SYSTEM_VA != 0 {
                return (*mdl).MappedSystemVa;
            }
        }
        let count = pages(mdl);
        let cache = protect::cache_type(cache_type).unwrap_or(nk_memory::pt::Cache::Cached);
        let prot = Prot {
            write: true,
            exec: false,
            user: false,
            cache,
        };
        let mapped = map::KernelMapping::reserve(count).and_then(|mut mapping| {
            for i in 0..count {
                let pa = memory::Pfn::new(pfns(mdl).add(i).read()).pa();
                mapping.map_page(i, pa, prot).ok()?;
            }
            Some(mapping)
        });
        let Some(mapping) = mapped else {
            if bug_check_on_failure {
                debug::bugcheck(format_args!(
                    "MmMapLockedPagesSpecifyCache: out of system address space"
                ));
            }
            return core::ptr::null_mut();
        };
        let va = mapping.va();
        let winner = {
            let _guard = MDL_MAP_LOCK.lock();
            if (*mdl).MdlFlags & MDL_MAPPED_TO_SYSTEM_VA != 0 {
                Some((*mdl).MappedSystemVa)
            } else {
                (*mdl).MappedSystemVa = (va + u64::from((*mdl).ByteOffset)) as PVOID;
                (*mdl).MdlFlags |= MDL_MAPPED_TO_SYSTEM_VA;
                if (*mdl).MdlFlags & MDL_PARTIAL != 0 {
                    // Its own mapping, which goes when the MDL is freed.
                    (*mdl).MdlFlags |= MDL_PARTIAL_HAS_BEEN_MAPPED;
                }
                None
            }
        };
        if let Some(existing) = winner {
            drop(mapping);
            return existing;
        }
        let _ = mapping.into_raw();
        (*mdl).MappedSystemVa
    }
}

/// `MmMapLockedPagesSpecifyCache`: map the MDL's pages into system space
/// and return the address of the buffer's first byte there, or null. An
/// MDL built over non-paged memory (`MmBuildMdlForNonPagedPool`) is in
/// system space already: the address it has there is returned.
///
/// # Safety
/// `mdl` must be a live MDL with locked pages, a part of one
/// (`IoBuildPartialMdl`), or one built over non-paged memory.
#[deprecated(note = "NT export shim; interior code must call `io::mdl::map_locked_pages`")]
pub(crate) unsafe extern "C" fn MmMapLockedPagesSpecifyCache(
    mdl: *mut MDL,
    access_mode: i8,
    cache_type: u32,
    _requested_address: *mut c_void,
    bug_check_on_failure: u32,
    _priority: u32,
) -> *mut c_void {
    // SAFETY: per the contract.
    unsafe {
        map_locked_pages(
            mdl,
            PreviousMode::from_raw(access_mode),
            cache_type,
            bug_check_on_failure != 0,
        )
    }
}

/// [`MmMapLockedPages`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmmaplockedpages):
/// legacy wrapper over [`MmMapLockedPagesSpecifyCache`] with cached mapping
/// and bugcheck-on-failure semantics.
///
/// # Safety
/// As [`MmMapLockedPagesSpecifyCache`].
pub(crate) unsafe extern "C" fn MmMapLockedPages(mdl: *mut MDL, access_mode: i8) -> *mut c_void {
    const MM_CACHED: u32 = 1;
    // SAFETY: per the contract.
    unsafe { map_locked_pages(mdl, PreviousMode::from_raw(access_mode), MM_CACHED, true) }
}

/// [`MmUnmapLockedPages`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmunmaplockedpages):
/// remove the system mapping `MmMapLockedPagesSpecifyCache` made of the
/// MDL's pages; the MDL is then as before it was mapped, a partial MDL
/// included (`MmPrepareMdlForReuse`, which class drivers do between
/// the pieces of a transfer). For an MDL built over non-paged memory
/// there is none to remove. Unmapping what is not the MDL's own
/// mapping stops the system: another address, or the mapping a partial
/// MDL shares with its source.
///
/// # Safety
/// `mdl` must be a live MDL.
#[deprecated(note = "NT export shim; interior code must call `io::mdl::unmap_locked_pages`")]
pub(crate) unsafe extern "C" fn MmUnmapLockedPages(base_address: *mut c_void, mdl: *mut MDL) {
    // SAFETY: per the contract.
    unsafe { unmap_locked_pages(Some(base_address), mdl) };
}

/// Populate `mdl`'s PFN array for a non-paged system buffer.
///
/// # Safety
/// `mdl` must be a live MDL from [`allocate_mdl`], not locked or mapped.
pub(crate) unsafe fn build_mdl_for_non_paged_pool(mdl: *mut MDL) {
    // SAFETY: caller guarantees `mdl` is a live MDL over non-paged memory.
    unsafe {
        let start = (*mdl).StartVa as u64;
        for i in 0..pages(mdl) {
            let Some(pa) = map::physical(start + (i * PAGE_SIZE) as u64) else {
                debug::bugcheck(format_args!(
                    "MmBuildMdlForNonPagedPool: MDL {mdl:p} describes memory that is not mapped"
                ));
            };
            pfns(mdl).add(i).write(pa.pfn().raw());
        }
        (*mdl).MappedSystemVa = (start + u64::from((*mdl).ByteOffset)) as PVOID;
        (*mdl).Process = core::ptr::null_mut();
        (*mdl).MdlFlags |= MDL_SOURCE_IS_NONPAGED_POOL;
    }
}

/// [`MmBuildMdlForNonPagedPool`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmbuildmdlfornonpagedpool):
/// fill in the pages of an MDL whose buffer is system memory that is
/// never paged: pool, contiguous memory, a mapping of device memory.
/// The buffer's own address is its system address. A buffer that is not
/// all mapped stops the system.
///
/// # Safety
/// `mdl` must be a live MDL from `IoAllocateMdl`, not locked or mapped.
#[deprecated(
    note = "NT export shim; interior code must call `io::mdl::build_mdl_for_non_paged_pool`"
)]
pub(crate) unsafe extern "C" fn MmBuildMdlForNonPagedPool(mdl: *mut MDL) {
    // SAFETY: per the contract.
    unsafe { build_mdl_for_non_paged_pool(mdl) };
}

/// `MM_ALLOCATE_REQUIRE_CONTIGUOUS_CHUNKS` and the flags NK has nothing
/// to do for: memory is always zeroed, there is one node, nothing waits.
const MM_ALLOCATE_REQUIRE_CONTIGUOUS_CHUNKS: u32 = 0x20;

/// Allocate zeroed physical pages within `[low_address, high_address]` and
/// return an MDL describing them, or null if the request cannot be satisfied.
pub(crate) fn allocate_pages_for_mdl(
    low_address: i64,
    high_address: i64,
    skip_bytes: i64,
    total_bytes: usize,
    cache_type: u32,
    flags: u32,
) -> *mut MDL {
    let page = PAGE_SIZE as u64;
    if skip_bytes < 0 {
        return core::ptr::null_mut();
    }
    let (skip, total) = (skip_bytes as u64, total_bytes.div_ceil(PAGE_SIZE));
    if skip != 0 && skip % page != 0 {
        return core::ptr::null_mut();
    }
    let run = if skip == 0 { 1 } else { (skip / page) as usize };
    let within = Within::bytes(
        memory::Pa::new(low_address as u64),
        memory::Pa::new(high_address as u64),
        0,
        skip.max(page),
    );
    let (Some(within), Some(_)) = (within, protect::cache_type(cache_type)) else {
        return core::ptr::null_mut();
    };
    if total == 0 || u32::try_from(total * PAGE_SIZE).is_err() {
        return core::ptr::null_mut();
    }
    // A power of two is what the chunks flag is documented to require.
    if flags & MM_ALLOCATE_REQUIRE_CONTIGUOUS_CHUNKS != 0 && !skip.is_power_of_two() {
        return core::ptr::null_mut();
    }
    let mdl = allocate_mdl(0, (total * PAGE_SIZE) as u32, false, None);
    if mdl.is_null() {
        return mdl;
    }
    let mut done = 0;
    while done < total {
        let count = run.min(total - done);
        let Some(pa) = memory::alloc_frames_within(count, &within) else {
            if crate::debug::trace_miss() {
                kprintln!(
                    "mm-miss: MmAllocatePagesForMdlEx OOM total={total} done={done} low={low_address:#x} high={high_address:#x} skip={skip:#x}"
                );
            }
            // SAFETY: the first `done` entries were written below, and
            // the MDL is the one just allocated.
            unsafe {
                for i in 0..done {
                    memory::free_frames(memory::Pfn::new(pfns(mdl).add(i).read()).pa(), 1);
                }
                free_mdl(mdl);
            }
            return core::ptr::null_mut();
        };
        let base_pfn = pa.pfn().raw();
        for i in 0..count {
            // SAFETY: the MDL has room for `total` frame numbers.
            unsafe { pfns(mdl).add(done + i).write(base_pfn + i as u64) };
        }
        done += count;
    }
    // SAFETY: the MDL just allocated.
    unsafe { (*mdl).MdlFlags |= MDL_PAGES_LOCKED };
    mdl
}

/// `MmAllocatePagesForMdl`: legacy wrapper around [`MmAllocatePagesForMdlEx`]
/// with `MmCached` and `flags = 0` (imported by `dxgmms1.sys` / `dxgmms2.sys`).
///
/// # Safety
/// As [`MmAllocatePagesForMdlEx`].
pub(crate) unsafe extern "C" fn MmAllocatePagesForMdl(
    low_address: i64,
    high_address: i64,
    skip_bytes: i64,
    total_bytes: usize,
) -> *mut MDL {
    allocate_pages_for_mdl(low_address, high_address, skip_bytes, total_bytes, 1, 0)
}

/// [`MmAllocatePagesForMdlEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmallocatepagesformdlex):
/// allocate zeroed physical pages in a range of physical addresses,
/// mapped nowhere, and an MDL describing them. With a `skip_bytes`, the
/// pages come in runs of that many bytes, each beginning at a multiple
/// of it.
///
/// All of `total_bytes` or null: where Windows may return an MDL for
/// fewer pages than asked, NK returns none. The caching type is checked
/// and otherwise unused: it describes a mapping, and none is made here.
///
/// # Safety
/// None beyond being called as a driver calls it; unsafe because it
/// hands out memory the caller must give back with `MmFreePagesFromMdl`.
#[deprecated(note = "NT export shim; interior code must call `io::mdl::allocate_pages_for_mdl`")]
pub(crate) unsafe extern "C" fn MmAllocatePagesForMdlEx(
    low_address: i64,
    high_address: i64,
    skip_bytes: i64,
    total_bytes: usize,
    cache_type: u32,
    flags: u32,
) -> *mut MDL {
    allocate_pages_for_mdl(
        low_address,
        high_address,
        skip_bytes,
        total_bytes,
        cache_type,
        flags,
    )
}

/// [`MmFreePagesFromMdl`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmfreepagesfrommdl):
/// give back the pages `MmAllocatePagesForMdlEx` allocated. The MDL
/// itself is the caller's to free, with `ExFreePool`. Pages still
/// mapped stop the system.
///
/// # Safety
/// `mdl` came from `MmAllocatePagesForMdlEx` and its pages are not used
/// afterwards.
pub(crate) unsafe extern "C" fn MmFreePagesFromMdl(mdl: *mut MDL) {
    // SAFETY: per the contract.
    unsafe {
        if (*mdl).MdlFlags & MDL_MAPPED_TO_SYSTEM_VA != 0 {
            debug::bugcheck(format_args!(
                "MmFreePagesFromMdl: the pages of MDL {mdl:p} are still mapped"
            ));
        }
        for i in 0..pages(mdl) {
            memory::free_frames(memory::Pfn::new(pfns(mdl).add(i).read()).pa(), 1);
        }
        (*mdl).MdlFlags &= !MDL_PAGES_LOCKED;
        (*mdl).ByteCount = 0;
    }
}

/// [`MmProtectMdlSystemAddress`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmprotectmdlsystemaddress):
/// change the protection of the system mapping
/// `MmMapLockedPagesSpecifyCache` made of the MDL's pages.
/// `STATUS_NOT_MAPPED_VIEW` for an MDL with no such mapping (one built
/// over non-paged memory has none of its own);
/// `STATUS_INVALID_PAGE_PROTECTION` for a protection that is not one.
///
/// # Safety
/// `mdl` must be a live MDL.
pub(crate) unsafe extern "C" fn MmProtectMdlSystemAddress(
    mdl: *mut MDL,
    new_protect: u32,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe {
        if (*mdl).MdlFlags & MDL_MAPPED_TO_SYSTEM_VA == 0 {
            return STATUS_NOT_MAPPED_VIEW;
        }
        let Some(protection) = protect::protection(new_protect) else {
            return STATUS_INVALID_PAGE_PROTECTION;
        };
        let prot = protection.access.then_some(Prot {
            write: protection.write,
            exec: protection.exec,
            user: false,
            cache: protection.cache,
        });
        let va = (*mdl).MappedSystemVa as u64 & !(PAGE_SIZE as u64 - 1);
        let frame = |i: usize| memory::Pfn::new(pfns(mdl).add(i).read()).pa();
        match map::remap(va, pages(mdl), frame, prot) {
            Ok(()) => STATUS_SUCCESS,
            Err(_) => STATUS_INSUFFICIENT_RESOURCES,
        }
    }
}

/// Unlock and free every MDL attached to an IRP. Part of final completion and
/// unsent IRP discard.
///
/// When the IRP owns an [`IoLockedMdl`] in `Private.owned_mdl`, that MDL is
/// unmapped, unpinned, and freed strictly from NK's private pin records (never
/// reading back driver-writable `MDL.Process` or PFN entries), even if a driver
/// replaced or cleared `IRP.MdlAddress`. Any driver-allocated MDLs remaining on
/// the chain fall back to `MmUnlockPages` + `IoFreeMdl`.
pub(crate) fn release_chain(view: &super::irp::DrvIrp<'_>) {
    let mut owned = super::irp::take_owned_mdl(view);
    let mut mdl = view.mdl_address();
    view.clear_mdl_address();
    // SAFETY: each MDL in the chain came from `IoAllocateMdl` (either NK's
    // `owned_mdl` or a driver-allocated MDL attached to this completing IRP).
    unsafe {
        while !mdl.is_null() {
            let next = (*mdl).Next;
            if owned.as_ref().is_some_and(|o| o.as_ptr() == mdl) {
                drop(owned.take());
            } else {
                if (*mdl).MdlFlags & MDL_PAGES_LOCKED != 0 {
                    unlock_pages(mdl);
                }
                free_mdl(mdl);
            }
            mdl = next;
        }
    }
    drop(owned);
}

/// [`MmAllocateNodePagesForMdlEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmallocatenodepagesformdlex):
/// NUMA-aware page allocation for an MDL (NK has a single node).
///
/// # Safety
/// As [`MmAllocatePagesForMdlEx`].
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn MmAllocateNodePagesForMdlEx(
    low_address: i64,
    high_address: i64,
    skip_bytes: i64,
    total_bytes: usize,
    cache_type: u32,
    _ideal_node: u32,
    flags: u32,
) -> *mut MDL {
    allocate_pages_for_mdl(
        low_address,
        high_address,
        skip_bytes,
        total_bytes,
        cache_type,
        flags,
    )
}

/// [`MmAllocateMappingAddress`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmallocatemappingaddress):
/// reserve system virtual address space for later use by
/// [`MmMapLockedPagesWithReservedMapping`].
pub(crate) extern "C" fn MmAllocateMappingAddress(
    number_of_bytes: usize,
    pool_tag: u32,
) -> *mut c_void {
    if number_of_bytes == 0 {
        return core::ptr::null_mut();
    }
    let pages = number_of_bytes.div_ceil(PAGE_SIZE);
    map::alloc_reserved(pages, pool_tag).map_or(core::ptr::null_mut(), |va| va as *mut c_void)
}

/// [`MmFreeMappingAddress`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmfreemappingaddress):
/// release system virtual address space reserved by [`MmAllocateMappingAddress`].
///
/// # Safety
/// `base_address` came from `MmAllocateMappingAddress` with `pool_tag` and is
/// no longer in use.
pub(crate) unsafe extern "C" fn MmFreeMappingAddress(base_address: *mut c_void, pool_tag: u32) {
    if base_address.is_null() {
        return;
    }
    // SAFETY: per the contract.
    unsafe { map::free_reserved(base_address as u64, pool_tag) };
}

/// [`MmMapLockedPagesWithReservedMapping`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmmaplockedpageswithreservedmapping):
/// map `mdl`'s physical pages into the pre-reserved VA range at
/// `mapping_address`.
///
/// # Safety
/// `mapping_address` came from `MmAllocateMappingAddress` with `pool_tag`;
/// `mdl` is a live MDL whose pages are locked, partial, or non-paged pool.
pub(crate) unsafe extern "C" fn MmMapLockedPagesWithReservedMapping(
    mapping_address: *mut c_void,
    pool_tag: u32,
    mdl: *mut MDL,
    cache_type: u32,
) -> *mut c_void {
    if mapping_address.is_null() || mdl.is_null() {
        return core::ptr::null_mut();
    }
    let va = mapping_address as u64;
    let Some(reserved_pages) = map::reserved_pages(va, pool_tag) else {
        debug::bugcheck(format_args!(
            "MmMapLockedPagesWithReservedMapping: {va:#x} (tag {pool_tag:#x}) is not reserved"
        ));
    };
    let Some(cache) = protect::cache_type(cache_type) else {
        return core::ptr::null_mut();
    };
    // SAFETY: per the contract.
    unsafe {
        let count = pages(mdl);
        if count > reserved_pages {
            return core::ptr::null_mut();
        }
        let prot = Prot {
            write: true,
            exec: false,
            user: false,
            cache,
        };
        let frame = |i: usize| memory::Pfn::new(pfns(mdl).add(i).read()).pa();
        if map::remap(va, count, frame, Some(prot)).is_err() {
            return core::ptr::null_mut();
        }
        let mapped = (va + u64::from((*mdl).ByteOffset)) as PVOID;
        // Reserved mappings do NOT set `MDL_MAPPED_TO_SYSTEM_VA` or overwrite
        // `MDL.MappedSystemVa`: callers must pair them with `MmUnmapReservedMapping`,
        // and `MmUnlockPages` must never hand a reserved VA back to `map::free_va`.
        mapped
    }
}

/// [`MmUnmapReservedMapping`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmunmapreservedmapping):
/// unmap the pages previously mapped by [`MmMapLockedPagesWithReservedMapping`]
/// while keeping the VA range reserved for reuse.
///
/// # Safety
/// `base_address` came from `MmMapLockedPagesWithReservedMapping` with
/// `pool_tag` and `mdl`.
pub(crate) unsafe extern "C" fn MmUnmapReservedMapping(
    base_address: *mut c_void,
    pool_tag: u32,
    mdl: *mut MDL,
) {
    if base_address.is_null() || mdl.is_null() {
        return;
    }
    let va = base_address as u64 & !(PAGE_SIZE as u64 - 1);
    let Some(reserved_pages) = map::reserved_pages(va, pool_tag) else {
        debug::bugcheck(format_args!(
            "MmUnmapReservedMapping: {va:#x} (tag {pool_tag:#x}) is not reserved"
        ));
    };
    // SAFETY: per the contract.
    unsafe {
        let count = pages(mdl).min(reserved_pages);
        map::unmap(va, count);
    }
}

/// [`MmProbeAndLockProcessPages`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmprobeandlockprocesspages):
/// probe and lock `mdl`'s buffer in `process`'s address space, raising the
/// failure status as an SEH exception on error.
///
/// # Safety
/// `mdl` is a live unlocked MDL; `process` is a live `EPROCESS`.
pub(crate) unsafe extern "C" fn MmProbeAndLockProcessPages(
    mdl: *mut MDL,
    process: *mut crate::process::process::Process,
    access_mode: i8,
    operation: u32,
) {
    if process.is_null() {
        crate::debug::bugcheck(format_args!(
            "0x00000005 INVALID_PROCESS_ATTACH_ATTEMPT: MmProbeAndLockProcessPages with null process"
        ));
    }
    // SAFETY: `process` is a non-null live `Process` (`SafeBody`) and `mdl` is a live
    // unlocked MDL per the contract; `with_attached_process` guarantees detach
    // before we raise.
    let result = unsafe {
        crate::process::process::with_attached_process(&*process, |_| {
            probe_and_lock(
                mdl,
                crate::syscall::capture::PreviousMode::from_raw(access_mode),
                operation,
            )
        })
    };
    if let Err(status) = result {
        raise_status(status);
    }
}

/// [`MmAreMdlPagesCached`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmaremdlpagescached):
/// return `1` (`TRUE`) if all physical pages described by `mdl` are cacheable
/// RAM, `0` otherwise (`fvevol.sys`).
///
/// # Safety
/// `mdl` is a live MDL whose PFN array is populated.
pub(crate) unsafe extern "C" fn MmAreMdlPagesCached(mdl: *mut MDL) -> u8 {
    if mdl.is_null() {
        return 0;
    }
    // SAFETY: per caller contract.
    unsafe {
        let count = pages(mdl);
        let pfn_ptr = pfns(mdl);
        for i in 0..count {
            let pfn = memory::Pfn::new(pfn_ptr.add(i).read_unaligned());
            if !crate::memory::is_ram(pfn.pa(), PAGE_SIZE as u64) {
                return 0;
            }
        }
    }
    1
}

/// [`MmProbeAndLockSelectedPages`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmprobeandlockselectedpages):
/// probe and lock a list of `FILE_SEGMENT_ELEMENT` page addresses into `mdl`
/// (`fvevol.sys`), raising SEH on failure.
///
/// # Safety
/// `mdl` is an unlocked MDL; `segment_array` holds `pages(mdl)` `u64` page VAs.
pub(crate) unsafe extern "C" fn MmProbeAndLockSelectedPages(
    mdl: *mut MDL,
    segment_array: *const u64,
    access_mode: i8,
    operation: u32,
) {
    if mdl.is_null() || segment_array.is_null() {
        raise_status(STATUS_INVALID_PARAMETER);
    }
    // SAFETY: `mdl` checked non-null.
    let count = unsafe { pages(mdl) };
    let seg_bytes = match count.checked_mul(core::mem::size_of::<u64>()) {
        Some(n) => {
            // SAFETY: `segment_array` has at least `count` entries; `UserInBuf`
            // probes and fault-copies when `access_mode != KERNEL_MODE`.
            match unsafe {
                crate::syscall::capture::UserInBuf::new_result(
                    segment_array.cast::<u8>(),
                    Ok(n),
                    &crate::syscall::capture::Requestor::from_mode(
                        crate::syscall::capture::PreviousMode::from_raw(access_mode),
                    ),
                )
                .capture_all()
            } {
                Ok(b) => b,
                Err(st) => raise_status(st),
            }
        }
        None => raise_status(STATUS_INSUFFICIENT_RESOURCES),
    };
    let mut segs = alloc::vec::Vec::new();
    if segs.try_reserve_exact(count).is_err() {
        drop(seg_bytes);
        drop(segs);
        raise_status(STATUS_INSUFFICIENT_RESOURCES);
    }
    for chunk in seg_bytes.as_chunks::<8>().0 {
        segs.push(u64::from_le_bytes(*chunk) as usize);
    }
    drop(seg_bytes);
    let mode = PreviousMode::from_raw(access_mode);
    let in_user_process =
        Some(crate::arch::current_address_space()) != crate::arch::kernel_address_space();
    let any_user = segs
        .iter()
        .any(|&va| (va as u64) < user::USER_PROBE_ADDRESS);
    let all_user = segs
        .iter()
        .all(|&va| (va as u64) < user::USER_PROBE_ADDRESS);
    let res = if mode.is_user() && !all_user {
        Err(STATUS_ACCESS_VIOLATION)
    } else if in_user_process && any_user && !all_user {
        Err(STATUS_INVALID_PARAMETER)
    } else {
        let is_user_range = in_user_process && all_user && !segs.is_empty();
        // SAFETY: `mdl` is a live unlocked MDL per caller contract.
        unsafe {
            if (*mdl).MdlFlags & MDL_PAGES_LOCKED != 0 {
                debug::bugcheck(format_args!(
                    "MmProbeAndLockSelectedPages: MDL {mdl:p} is already locked"
                ));
            }
            if is_user_range {
                (*mdl).Process = crate::process::process::current_ptr().cast();
            }
            let mut result = Ok(());
            for (i, &seg_va) in segs.iter().enumerate() {
                match lock_one_page(seg_va as u64, is_user_range, mode, operation) {
                    Ok((pin, _)) => pfns(mdl).add(i).write(pin.into_raw_frame()),
                    Err(status) => {
                        unlock_locked_pages(mdl, i, true);
                        result = Err(status);
                        break;
                    }
                }
            }
            if result.is_ok() {
                (*mdl).MdlFlags |= MDL_PAGES_LOCKED;
            }
            result
        }
    };
    // Drop `segs` before raising SEH so the `Vec` buffer never leaks on unwind.
    drop(segs);
    if let Err(st) = res {
        raise_status(st);
    }
}

/// [`MmMapMdl`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmmapmdl):
/// create a private temporary system-space mapping of `mdl` with `protect`,
/// invoke optional `PMM_MDL_ROUTINE(DriverContext, MappedVa)`, and unmap the
/// temporary mapping before returning without mutating `mdl`'s shared flags
/// or `MappedSystemVa` (race-free under concurrent callers).
///
/// # Safety
/// `mdl` is a live locked/built MDL; `callback` is null or a valid `PMM_MDL_ROUTINE`.
pub(crate) unsafe extern "C" fn MmMapMdl(
    mdl: *mut MDL,
    protect: u32,
    callback: Option<unsafe extern "C" fn(*mut c_void, *mut c_void)>,
    context: *mut c_void,
) -> NTSTATUS {
    if mdl.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per caller contract; `mdl` is a live built/locked MDL.
    let (flags, count, mapped_sys, byte_offset) = unsafe {
        (
            (*mdl).MdlFlags,
            pages(mdl),
            (*mdl).MappedSystemVa,
            (*mdl).ByteOffset,
        )
    };
    if flags & (MDL_PAGES_LOCKED | MDL_PARTIAL | MDL_SOURCE_IS_NONPAGED_POOL) == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let callback = crate::kcore::seh::DriverFn::new(callback);
    if count == 0 {
        use crate::kcore::seh::{DriverCall, Guard};
        // SAFETY: per caller contract.
        let _ = unsafe { callback.call((context, mapped_sys), &Guard::Nothing) };
        return STATUS_SUCCESS;
    }
    let cache_type = if protect & 0x200 != 0 {
        0 // MmNonCached
    } else if protect & 0x400 != 0 {
        2 // MmWriteCombined
    } else {
        1 // MmCached
    };
    let cache = protect::cache_type(cache_type).unwrap_or(nk_memory::pt::Cache::Cached);
    let write = protect & (0x04 | 0x08 | 0x40 | 0x80) != 0;
    let prot = Prot {
        write,
        exec: false,
        user: false,
        cache,
    };
    let Some(mut mapping) = map::KernelMapping::reserve(count) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    for i in 0..count {
        // SAFETY: `mdl` has `count` locked PFNs.
        let pa = memory::Pfn::new(unsafe { pfns(mdl).add(i).read() }).pa();
        if mapping.map_page(i, pa, prot).is_err() {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
    }
    let mapped_va = (mapping.va() + u64::from(byte_offset)) as *mut c_void;
    crate::kcore::seh::drop_on_unwind(mapping, |_| {
        use crate::kcore::seh::{DriverCall, Guard};
        // SAFETY: `mapped_va` stays mapped until `mapping` drops.
        let _ = unsafe { callback.call((context, mapped_va), &Guard::Nothing) };
    });
    STATUS_SUCCESS
}

/// `MmMapMemoryDumpMdlEx`: crash-dump MDL mapping helper (`pmem.sys`). NK has
/// no crash-dump channel; returns `STATUS_NOT_SUPPORTED`. Parameters are unused
/// while crash-dump I/O is absent.
pub(crate) extern "C" fn MmMapMemoryDumpMdlEx(
    _va: *mut c_void,
    _page_count: usize,
    _mdl: *mut MDL,
    _flags: u32,
) -> NTSTATUS {
    nk_ntabi::status::STATUS_NOT_SUPPORTED
}

/// [`MmAdvanceMdl`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmadvancemdl):
/// advance the start of `mdl`'s virtual memory range by `number_of_bytes`,
/// unlocking any completely skipped pages and shifting the PFN array.
///
/// # Safety
/// `mdl` is a live MDL.
pub(crate) unsafe extern "C" fn MmAdvanceMdl(mdl: *mut MDL, number_of_bytes: u32) -> NTSTATUS {
    if mdl.is_null() {
        return nk_ntabi::status::STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    unsafe {
        if number_of_bytes > (*mdl).ByteCount {
            return nk_ntabi::status::STATUS_INVALID_PARAMETER;
        }
        if number_of_bytes == 0 {
            return STATUS_SUCCESS;
        }
        let old_pages = pages(mdl);
        let new_offset_total = (*mdl).ByteOffset as usize + number_of_bytes as usize;
        let skip_pages = new_offset_total / PAGE_SIZE;
        let rem_offset = (new_offset_total % PAGE_SIZE) as u32;
        let new_count = (*mdl).ByteCount - number_of_bytes;
        let flags = (*mdl).MdlFlags;
        let mapped_dynamic = flags & MDL_MAPPED_TO_SYSTEM_VA != 0
            && flags & MDL_SOURCE_IS_NONPAGED_POOL == 0
            && flags & (MDL_PARTIAL | MDL_PARTIAL_HAS_BEEN_MAPPED) != MDL_PARTIAL;

        if new_count == 0 {
            // Advancing past the entire MDL must unmap any dynamic system
            // mapping and unlock ALL previously locked pages — including tail
            // pages when `skip_pages < old_pages`.
            if mapped_dynamic {
                unmap_locked_pages(None, mdl);
                (*mdl).MdlFlags &= !(MDL_MAPPED_TO_SYSTEM_VA | MDL_PARTIAL_HAS_BEEN_MAPPED);
                (*mdl).MappedSystemVa = core::ptr::null_mut();
            } else if flags & (MDL_MAPPED_TO_SYSTEM_VA | MDL_SOURCE_IS_NONPAGED_POOL) != 0
                && !(*mdl).MappedSystemVa.is_null()
            {
                (*mdl).MappedSystemVa = (*mdl)
                    .MappedSystemVa
                    .cast::<u8>()
                    .wrapping_add(number_of_bytes as usize)
                    .cast();
            }
            if flags & MDL_PAGES_LOCKED != 0 {
                unlock_locked_pages(mdl, old_pages, true);
                (*mdl).MdlFlags &= !MDL_PAGES_LOCKED;
            }
            if skip_pages > 0 {
                (*mdl).StartVa = (*mdl)
                    .StartVa
                    .cast::<u8>()
                    .wrapping_add(skip_pages * PAGE_SIZE)
                    .cast();
            }
            (*mdl).ByteOffset = rem_offset;
            (*mdl).ByteCount = 0;
        } else if skip_pages > 0 {
            if mapped_dynamic {
                unmap_locked_pages(None, mdl);
                (*mdl).MdlFlags &= !(MDL_MAPPED_TO_SYSTEM_VA | MDL_PARTIAL_HAS_BEEN_MAPPED);
            }
            if flags & MDL_PAGES_LOCKED != 0 {
                unlock_locked_pages(mdl, skip_pages.min(old_pages), false);
            }
            let keep_pages = old_pages.saturating_sub(skip_pages);
            if keep_pages > 0 {
                core::ptr::copy(pfns(mdl).add(skip_pages), pfns(mdl), keep_pages);
            }
            (*mdl).StartVa = (*mdl)
                .StartVa
                .cast::<u8>()
                .wrapping_add(skip_pages * PAGE_SIZE)
                .cast();
            (*mdl).ByteOffset = rem_offset;
            (*mdl).ByteCount = new_count;
            if mapped_dynamic {
                let mapped = map_locked_pages(mdl, PreviousMode::Kernel, 1, false);
                if mapped.is_null() {
                    return STATUS_INSUFFICIENT_RESOURCES;
                }
            } else if flags & (MDL_MAPPED_TO_SYSTEM_VA | MDL_SOURCE_IS_NONPAGED_POOL) != 0
                && !(*mdl).MappedSystemVa.is_null()
            {
                (*mdl).MappedSystemVa = (*mdl)
                    .MappedSystemVa
                    .cast::<u8>()
                    .wrapping_add(number_of_bytes as usize)
                    .cast();
            }
        } else {
            (*mdl).ByteOffset = rem_offset;
            (*mdl).ByteCount = new_count;
            if flags & (MDL_MAPPED_TO_SYSTEM_VA | MDL_SOURCE_IS_NONPAGED_POOL) != 0
                && !(*mdl).MappedSystemVa.is_null()
            {
                (*mdl).MappedSystemVa = (*mdl)
                    .MappedSystemVa
                    .cast::<u8>()
                    .wrapping_add(number_of_bytes as usize)
                    .cast();
            }
        }
    }
    STATUS_SUCCESS
}
