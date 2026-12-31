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

pub(super) use crate::debug;
pub(super) use crate::kcore::seh;
pub(super) use crate::lib::memory::frames::Within;
pub(super) use crate::lib::memory::protect;
pub(super) use crate::lib::memory::pt::Prot;
pub(super) use crate::memory::{self, PAGE_SIZE, map, pool, user};
pub(super) use crate::syscall::capture::PreviousMode;
pub(super) use core::ffi::c_void;
pub(super) use core::ptr::NonNull;
pub(super) use nk_ntabi::io::*;
pub(super) use nk_ntabi::status::{
    NTSTATUS, NtError, STATUS_ACCESS_VIOLATION, STATUS_INSUFFICIENT_RESOURCES,
    STATUS_INVALID_PARAMETER,
};

const TAG_MDL: u32 = u32::from_le_bytes(*b"Mdl ");
/// The size of the block every MDL of up to seventeen pages gets, as
/// `IoAllocateMdl` of the pinned kernel sizes its list of small MDLs.
const FIXED_MDL_BYTES: usize = size_of::<MDL>() + 17 * 8;
/// Largest buffer one MDL can describe: its `Size` field is 16 bits.
pub(super) const MAX_MDL_BYTES: usize = i16::MAX as usize;

/// Pages the MDL's buffer spans.
///
/// # Safety
/// `mdl` must be a live MDL.
pub(super) unsafe fn pages(mdl: *mut MDL) -> usize {
    // SAFETY: `mdl` is a live MDL per caller contract.
    let byte_offset = unsafe { (*mdl).ByteOffset } as usize;
    // SAFETY: `mdl` is a live MDL per caller contract.
    let byte_count = unsafe { (*mdl).ByteCount } as usize;
    span_pages(byte_offset, byte_count)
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
    let Ok(size_i16) = i16::try_from(size) else {
        return core::ptr::null_mut();
    };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "page offset masked with PAGE_SIZE - 1 (0xFFF) fits in u32"
    )]
    let byte_offset = (virtual_address & (PAGE_SIZE - 1)) as u32;
    // An MDL of up to seventeen pages is one of a fixed size, with
    // room for all seventeen, and says so in its flags: Windows takes
    // it from a list of such blocks. Its `Size` is still the buffer's
    // own. Storport counts on the room: it describes a longer buffer
    // with an MDL it allocated for a shorter one.
    let fixed = size <= FIXED_MDL_BYTES;
    let Ok(block) = pool::PoolBlock::try_alloc_zeroed(size.max(FIXED_MDL_BYTES), TAG_MDL) else {
        return core::ptr::null_mut();
    };
    let mdl = block.into_raw().cast::<MDL>();
    if fixed {
        // SAFETY: `mdl` is a fresh zeroed block of at least `size` bytes.
        unsafe { (*mdl).MdlFlags = MDL_ALLOCATED_FIXED_SIZE };
    }
    // SAFETY: `mdl` is a fresh zeroed block of at least `size` bytes.
    unsafe { (*mdl).Size = size_i16 };
    // SAFETY: `mdl` is a fresh zeroed block of at least `size` bytes.
    unsafe { (*mdl).StartVa = (virtual_address & !(PAGE_SIZE - 1)) as PVOID };
    // SAFETY: `mdl` is a fresh zeroed block of at least `size` bytes.
    unsafe { (*mdl).ByteOffset = byte_offset };
    // SAFETY: `mdl` is a fresh zeroed block of at least `size` bytes.
    unsafe { (*mdl).ByteCount = length };
    if let Some(view) = irp {
        if !secondary_buffer {
            // SAFETY: `mdl` is a newly allocated live MDL owned by `view`.
            unsafe { view.set_mdl_address(mdl) };
        } else {
            // A secondary buffer goes at the end of the IRP's chain.
            let mut tail = view.mdl_address();
            while !tail.is_null() {
                // SAFETY: `tail` is a live MDL on `view`'s chain.
                let next = unsafe { (*tail).Next };
                if next.is_null() {
                    break;
                }
                tail = next;
            }
            if tail.is_null() {
                // SAFETY: `mdl` is a newly allocated live MDL owned by `view`.
                unsafe { view.set_mdl_address(mdl) };
            } else {
                // SAFETY: `tail` is the last live MDL on `view`'s chain.
                unsafe { (*tail).Next = mdl };
            }
        }
    }
    mdl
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
    if let Some(base) = base_address {
        // SAFETY: `mdl` is a live MDL per caller contract.
        let flags = unsafe { (*mdl).MdlFlags };
        if flags & MDL_SOURCE_IS_NONPAGED_POOL != 0 {
            return;
        }
        let shared = flags & (MDL_PARTIAL | MDL_PARTIAL_HAS_BEEN_MAPPED) == MDL_PARTIAL;
        // SAFETY: `mdl` is a live MDL per caller contract.
        let mapped_va = unsafe { (*mdl).MappedSystemVa };
        if flags & MDL_MAPPED_TO_SYSTEM_VA != 0 && mapped_va == base && !shared {
            let va = base as u64 & !(PAGE_SIZE as u64 - 1);
            // SAFETY: `mdl` is a live MDL per caller contract.
            let page_count = unsafe { pages(mdl) };
            // Checked before anything is unmapped.
            map::check_held(va, page_count);
            // SAFETY: `va` is the MDL's own dynamic system mapping verified by `check_held`.
            drop(unsafe { map::KernelMapping::from_raw(va, page_count, true) });
            // SAFETY: `mdl` is a live MDL whose mapping has been torn down.
            unsafe { (*mdl).MappedSystemVa = core::ptr::null_mut() };
            // SAFETY: `mdl` is a live MDL whose mapping flags are now cleared.
            unsafe { (*mdl).MdlFlags &= !(MDL_MAPPED_TO_SYSTEM_VA | MDL_PARTIAL_HAS_BEEN_MAPPED) };
        } else {
            debug::bugcheck(format_args!(
                "MmUnmapLockedPages: {base:p} is not where MDL {mdl:p} is mapped"
            ));
        }
        return;
    }
    // SAFETY: `mdl` is a live MDL per caller contract.
    let va = unsafe { (*mdl).MappedSystemVa } as u64 & !(PAGE_SIZE as u64 - 1);
    // SAFETY: `mdl` is a live MDL per caller contract.
    let page_count = unsafe { pages(mdl) };
    if map::is_reserved(va) {
        // SAFETY: `va` is a reserved system mapping belonging to this MDL.
        drop(unsafe { map::KernelMapping::from_raw(va, page_count, false) });
        // SAFETY: `mdl` is a live MDL whose mapping was just unmapped.
        unsafe { (*mdl).MappedSystemVa = core::ptr::null_mut() };
        return;
    }
    // Checked before anything is unmapped: an MDL whose length has
    // changed must not take down a neighbour's pages.
    map::check_held(va, page_count);
    // SAFETY: `va` is this MDL's dynamic system mapping verified by `check_held`.
    drop(unsafe { map::KernelMapping::from_raw(va, page_count, true) });
    // SAFETY: `mdl` is a live MDL whose mapping has been torn down.
    unsafe { (*mdl).MappedSystemVa = core::ptr::null_mut() };
}

/// Free an unlocked MDL previously allocated via [`allocate_mdl`], tearing down
/// any partial system mapping first.
///
/// # Safety
/// `mdl` must be a live MDL from [`allocate_mdl`] with no locked pages.
pub(crate) unsafe fn free_mdl(mdl: *mut MDL) {
    // SAFETY: `mdl` is a live MDL per caller contract.
    let flags = unsafe { (*mdl).MdlFlags };
    if flags & MDL_PAGES_LOCKED != 0 {
        debug::bugcheck(format_args!(
            "IoFreeMdl: MDL {mdl:p} still has locked pages"
        ));
    }
    if flags & MDL_PARTIAL_HAS_BEEN_MAPPED != 0 {
        // SAFETY: `mdl` is a live partial MDL with an active system mapping.
        unsafe { unmap_locked_pages(None, mdl) };
    }
    // SAFETY: pool block is uniquely owned and no longer referenced.
    drop(unsafe { pool::PoolBlock::adopt(mdl.cast()) });
}

/// RAII pin for a system-cache or kernel-prototype page locked via
/// `mm::cache::lock_page` or `mm::cache::lock_if_prototype`.
pub(super) struct CacheProtoPin(memory::Pfn);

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
pub(super) enum LockedPage {
    /// User-mode page locked via `mm::vm::probe_and_lock_user_pin`.
    User(memory::pfn::FramePin),
    /// System-cache or kernel-prototype page locked via `mm::cache::lock_page`
    /// or `mm::cache::lock_if_prototype`.
    CacheOrProto(CacheProtoPin),
}

impl LockedPage {
    /// Disarm RAII release and return the locked page-frame number for
    /// driver-facing `MmProbeAndLockPages` / `MmUnlockPages` transfers.
    pub(super) fn into_raw_frame(self) -> u64 {
        match self {
            Self::User(pin) => pin.into_raw().raw(),
            Self::CacheOrProto(pin) => pin.into_raw().raw(),
        }
    }
}

/// Probe and lock one page at `va`, returning its RAII [`LockedPage`] pin and
/// page-frame number.
pub(super) fn lock_one_page(
    va: u64,
    is_user_range: bool,
    mode: PreviousMode,
    operation: u32,
) -> Result<(LockedPage, u64), NtError> {
    let allowed = |writable: bool| writable || operation == IO_READ_ACCESS;
    if is_user_range {
        if va >= user::USER_PROBE_ADDRESS {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
        }
        return memory::vm::probe_and_lock_user_pin(va, operation != IO_READ_ACCESS)
            .map(|(pin, pa)| (LockedPage::User(pin), pa.pfn().raw()));
    }
    if mode.is_user() && user::frame_of(va).is_none() {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
    }
    if memory::cache::is_cache_va(va) {
        let frame = memory::cache::lock_page(va).map_err(|st| {
            NtError::try_from(st)
                .unwrap_or(nk_ntabi::nt_err!(nk_ntabi::status::STATUS_IN_PAGE_ERROR))
        })?;
        return Ok((LockedPage::CacheOrProto(CacheProtoPin(frame)), frame.raw()));
    }
    let Some((pa, _)) = map::lookup(va).filter(|(_, writable)| allowed(*writable)) else {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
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
        // SAFETY: `self.0` is an unlocked MDL allocated by `allocate_mdl` that
        // has not been exposed to any driver.
        unsafe { (*mdl).Process = core::ptr::null_mut() };
        // SAFETY: `self.0` is exclusively owned, unlocked, and no longer referenced.
        unsafe { free_mdl(mdl) };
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
    ) -> Result<Self, NtError> {
        let raw = allocate_mdl(va as usize, len, false, None);
        let Some(mdl_nn) = NonNull::new(raw) else {
            return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
        };
        let guard = FreshMdlGuard(mdl_nn);
        let mdl = mdl_nn.as_ptr();
        let page_count = span_pages(va as usize & (PAGE_SIZE - 1), len as usize);
        let mut pins = pool::PoolVec::try_with_capacity(page_count)
            .map_err(|_| nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
        let start = (va as usize & !(PAGE_SIZE - 1)) as u64;
        let in_user_process =
            Some(crate::arch::current_address_space()) != crate::arch::kernel_address_space();
        let is_user_range =
            start < user::USER_PROBE_ADDRESS && (in_user_process || memory::vm::has_vad_at(start));
        if is_user_range {
            let proc_abi = crate::process::process::with_active_address_space(|p| {
                core::ptr::from_ref(p).cast_mut().cast()
            })
            .unwrap_or(core::ptr::null_mut());
            // SAFETY: `mdl` is freshly allocated and exclusively owned here.
            unsafe { (*mdl).Process = proc_abi };
        }
        for i in 0..page_count {
            let Some(page_va) = start.checked_add((i * PAGE_SIZE) as u64) else {
                return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
            };
            let (pin, frame) = lock_one_page(page_va, is_user_range, mode, operation)?;
            pins.try_push(pin)
                .map_err(|_| nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
            let pfn_slot = mdl.wrapping_add(1).cast::<u64>().wrapping_add(i);
            // SAFETY: `mdl` was sized for `page_count` PFNs and `i < page_count`.
            unsafe { pfn_slot.write(frame) };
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
    ) -> Result<Self, NtError> {
        let first_va = segs.first().copied().unwrap_or(0);
        let page_count = span_pages(first_va & (PAGE_SIZE - 1), total_len as usize);
        if page_count != segs.len() {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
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
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
        }
        if in_user_process && any_user && !all_user {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
        }
        let is_user_range = in_user_process && all_user && !segs.is_empty();
        let raw = allocate_mdl(first_va, total_len, false, None);
        let Some(mdl_nn) = NonNull::new(raw) else {
            return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
        };
        let guard = FreshMdlGuard(mdl_nn);
        let mdl = mdl_nn.as_ptr();
        let mut pins = pool::PoolVec::try_with_capacity(page_count)
            .map_err(|_| nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
        if is_user_range {
            let proc_abi = crate::process::process::with_active_address_space(|p| {
                core::ptr::from_ref(p).cast_mut().cast()
            })
            .unwrap_or(core::ptr::null_mut());
            // SAFETY: `mdl` is freshly allocated and exclusively owned here.
            unsafe { (*mdl).Process = proc_abi };
        }
        for (i, &seg_va) in segs.iter().enumerate() {
            let (pin, frame) = lock_one_page(seg_va as u64, is_user_range, mode, operation)?;
            pins.try_push(pin)
                .map_err(|_| nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
            let pfn_slot = mdl.wrapping_add(1).cast::<u64>().wrapping_add(i);
            // SAFETY: `mdl` was sized for `page_count` PFNs and `i < page_count`.
            unsafe { pfn_slot.write(frame) };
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

/// Resolve a kernel-accessible destination pointer for an async worker read
/// (`CcAsyncCopyRead`), mapping a caller-locked MDL directly or privately
/// probing, locking, and mapping an unlocked MDL or user-space buffer in the
/// calling thread's address space.
///
/// # Safety
/// `mdl` is null or a live `MDL`; `buffer` is valid for `length` bytes in the
/// calling thread's address space under `requestor_mode`.
pub(crate) unsafe fn resolve_async_read_buffer(
    mdl: *mut MDL,
    buffer: *mut u8,
    length: u32,
    mode: PreviousMode,
) -> Option<(*mut u8, Option<IoLockedMdl>)> {
    if length == 0 {
        return Some((buffer, None));
    }
    if !mdl.is_null() {
        // SAFETY: `mdl` is a live `MDL` per caller contract.
        let flags = unsafe { (*mdl).MdlFlags };
        // SAFETY: `mdl` is a live `MDL` per caller contract.
        let byte_count = unsafe { (*mdl).ByteCount } as usize;
        // SAFETY: `mdl` is a live `MDL` per caller contract.
        let mdl_va_base = unsafe { (*mdl).StartVa }
            .addr()
            .checked_add(unsafe { (*mdl).ByteOffset } as usize)?;
        let locked_or_nonpaged =
            flags & (MDL_SOURCE_IS_NONPAGED_POOL | MDL_PAGES_LOCKED | MDL_PARTIAL) != 0;
        let mapped_to_sys = flags & MDL_MAPPED_TO_SYSTEM_VA != 0;
        if locked_or_nonpaged || mapped_to_sys {
            let len_usize = length as usize;
            if !buffer.is_null() && (buffer.addr() as u64) >= user::USER_PROBE_ADDRESS {
                // Validate bounds when `buffer` lies in or at the end of this
                // MDL's system mapping or base VA range (`off <= byte_count` so
                // `off == byte_count` and zero-length MDLs are never bypassed).
                if mapped_to_sys {
                    // SAFETY: `MDL_MAPPED_TO_SYSTEM_VA` is set on `mdl`.
                    let sys_base = unsafe { (*mdl).MappedSystemVa }.addr();
                    if let Some(off) = buffer.addr().checked_sub(sys_base)
                        && off <= byte_count
                    {
                        if off.checked_add(len_usize)? > byte_count {
                            return None;
                        }
                        return Some((buffer, None));
                    }
                }
                if let Some(off) = buffer.addr().checked_sub(mdl_va_base)
                    && off <= byte_count
                {
                    if off.checked_add(len_usize)? > byte_count {
                        return None;
                    }
                    return Some((buffer, None));
                }
                // Never allow a UserMode request to fall through to an
                // arbitrary kernel VA outside the MDL's own mapped range.
                if mode.is_user() {
                    return None;
                }
                return Some((buffer, None));
            }
            let sub_offset = if buffer.is_null() {
                0
            } else {
                buffer.addr().checked_sub(mdl_va_base)?
            };
            if sub_offset.checked_add(len_usize)? > byte_count {
                return None;
            }
            let mapped = if locked_or_nonpaged {
                // SAFETY: `mdl` is locked/nonpaged/partial so `map_locked_pages` is valid.
                unsafe { map_locked_pages(mdl, PreviousMode::Kernel, 1, false) }
            } else {
                // SAFETY: `MDL_MAPPED_TO_SYSTEM_VA` is set on `mdl`.
                unsafe { (*mdl).MappedSystemVa }
            };
            if mapped.is_null() {
                return None;
            }
            return Some((mapped.cast::<u8>().wrapping_add(sub_offset), None));
        }
        let va = if !buffer.is_null() {
            buffer
        } else {
            // SAFETY: `mdl` is a live `MDL`.
            let start = unsafe { (*mdl).StartVa };
            // SAFETY: `mdl` is a live `MDL`.
            let off = unsafe { (*mdl).ByteOffset } as usize;
            start.cast::<u8>().wrapping_add(off)
        };
        if va.is_null() {
            return None;
        }
        // SAFETY: `va..va + length` is the caller's target buffer in the active process.
        let locked = unsafe {
            IoLockedMdl::probe_and_lock(va.cast(), length, mode, nk_ntabi::io::IO_WRITE_ACCESS)
        }
        .ok()?;
        let mapped = locked.map_system_cached();
        if mapped.is_null() {
            return None;
        }
        return Some((mapped.cast::<u8>(), Some(locked)));
    }
    if buffer.is_null() {
        return None;
    }
    if mode.is_user() || (buffer.addr() as u64) < user::USER_PROBE_ADDRESS {
        // SAFETY: `buffer..buffer + length` is a user-space buffer in the active process.
        let locked = unsafe {
            IoLockedMdl::probe_and_lock(buffer.cast(), length, mode, nk_ntabi::io::IO_WRITE_ACCESS)
        }
        .ok()?;
        let mapped = locked.map_system_cached();
        if mapped.is_null() {
            return None;
        }
        return Some((mapped.cast::<u8>(), Some(locked)));
    }
    Some((buffer, None))
}

impl Drop for IoLockedMdl {
    fn drop(&mut self) {
        let mdl = self.mdl.as_ptr();
        // SAFETY: `self.mdl` is a live MDL uniquely owned by this `IoLockedMdl`.
        let flags = unsafe { (*mdl).MdlFlags };
        if flags & MDL_PAGES_LOCKED == 0 {
            debug::bugcheck(format_args!(
                "IoLockedMdl::drop: NK-owned MDL {mdl:p} was unlocked prematurely"
            ));
        }
        if flags & MDL_MAPPED_TO_SYSTEM_VA != 0 && flags & MDL_SOURCE_IS_NONPAGED_POOL == 0 {
            // SAFETY: `self.mdl` is uniquely owned by this `IoLockedMdl`.
            let va = unsafe { (*mdl).MappedSystemVa } as u64 & !(PAGE_SIZE as u64 - 1);
            if map::is_reserved(va) {
                // SAFETY: `va` is this MDL's reserved mapping covering `self.page_count` pages.
                drop(unsafe { map::KernelMapping::from_raw(va, self.page_count, false) });
            } else {
                map::check_held(va, self.page_count);
                // SAFETY: `va` is this MDL's dynamic mapping verified by `check_held`.
                drop(unsafe { map::KernelMapping::from_raw(va, self.page_count, true) });
            }
            // SAFETY: `self.mdl` is uniquely owned and its mapping has been torn down.
            unsafe { (*mdl).MappedSystemVa = core::ptr::null_mut() };
        }
        // SAFETY: `self.mdl` is uniquely owned by this `IoLockedMdl`.
        unsafe { (*mdl).Process = core::ptr::null_mut() };
        // SAFETY: `self.mdl` is uniquely owned; clearing lock and mapping flags before free.
        unsafe { (*mdl).MdlFlags &= !(MDL_PAGES_LOCKED | MDL_MAPPED_TO_SYSTEM_VA) };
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
) -> Result<(), NtError> {
    // SAFETY: `mdl` is a live MDL per caller contract.
    if unsafe { (*mdl).MdlFlags } & MDL_PAGES_LOCKED != 0 {
        debug::bugcheck(format_args!(
            "MmProbeAndLockPages: MDL {mdl:p} is already locked"
        ));
    }
    // SAFETY: `mdl` is a live MDL per caller contract.
    let start = unsafe { (*mdl).StartVa } as u64;
    // SAFETY: `mdl` is a live MDL per caller contract.
    let page_count = unsafe { pages(mdl) };
    let in_user_process =
        Some(crate::arch::current_address_space()) != crate::arch::kernel_address_space();
    let is_user_range =
        start < user::USER_PROBE_ADDRESS && (in_user_process || memory::vm::has_vad_at(start));
    if is_user_range {
        let proc_abi = crate::process::process::with_active_address_space(|p| {
            core::ptr::from_ref(p).cast_mut().cast()
        })
        .unwrap_or(core::ptr::null_mut());
        // SAFETY: `mdl` is a live unlocked MDL owned by this probe.
        unsafe { (*mdl).Process = proc_abi };
    }
    let pfn_base = mdl.wrapping_add(1).cast::<u64>();
    for i in 0..page_count {
        let Some(va) = start.checked_add((i * PAGE_SIZE) as u64) else {
            // SAFETY: the first `i` PFNs were locked and written into `mdl` above.
            unsafe { unlock_locked_pages(mdl, i, true) };
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
        };
        match lock_one_page(va, is_user_range, mode, operation) {
            Ok((pin, _)) => {
                let pfn_slot = pfn_base.wrapping_add(i);
                // SAFETY: `mdl` has trailing PFN room for `page_count` entries and `i < page_count`.
                unsafe { pfn_slot.write(pin.into_raw_frame()) };
            }
            Err(status) => {
                // SAFETY: the first `i` PFNs were locked and written into `mdl` above.
                unsafe { unlock_locked_pages(mdl, i, true) };
                return Err(status);
            }
        }
    }
    // SAFETY: all `page_count` frames are locked and recorded in `mdl`.
    unsafe { (*mdl).MdlFlags |= MDL_PAGES_LOCKED };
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
pub(super) unsafe fn unlock_locked_pages(mdl: *mut MDL, count: usize, clear_process: bool) {
    // SAFETY: `mdl` is a live MDL per caller contract.
    let user_locked = !unsafe { (*mdl).Process }.is_null();
    let pfn_base = mdl.wrapping_add(1).cast::<u64>();
    for i in 0..count {
        let pfn_slot = pfn_base.wrapping_add(i);
        // SAFETY: `mdl`'s first `count` trailing PFN slots are populated.
        let frame = memory::Pfn::new(unsafe { pfn_slot.read() });
        if user_locked {
            // SAFETY: `frame` was pinned by `probe_and_lock` for this MDL entry.
            unsafe { memory::pfn::unpin_frame(frame) };
        } else {
            // SAFETY: `frame` was locked by `lock_if_prototype` for this MDL entry.
            unsafe { memory::cache::unlock_page(frame) };
        }
    }
    if user_locked && clear_process {
        // SAFETY: `mdl` is a live MDL whose user page pins have been released.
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
    // SAFETY: `mdl` is a live unlocked MDL per caller contract.
    let res = unsafe {
        probe_and_lock(
            mdl,
            crate::syscall::capture::PreviousMode::from_raw(access_mode),
            operation,
        )
    };
    if let Err(status) = res {
        // SAFETY: `context` is the caller's live SEH dispatch context.
        unsafe {
            seh::raise(
                context,
                status.as_raw().cast_unsigned(),
                seh::EXCEPTION_NONCONTINUABLE,
                &[],
            )
        };
    }
}

/// Unlock pages locked in `mdl`, removing any system mapping first.
///
/// # Safety
/// `mdl` must be a live MDL with locked pages.
pub(crate) unsafe fn unlock_pages(mdl: *mut MDL) {
    // SAFETY: `mdl` is a live MDL per caller contract.
    let flags = unsafe { (*mdl).MdlFlags };
    if flags & MDL_PAGES_LOCKED == 0 {
        debug::bugcheck(format_args!("MmUnlockPages: MDL {mdl:p} is not locked"));
    }
    if flags & MDL_MAPPED_TO_SYSTEM_VA != 0 {
        // SAFETY: `mdl` is a live mapped MDL whose system mapping must be torn down.
        unsafe { unmap_locked_pages(None, mdl) };
    }
    // SAFETY: `mdl` is a live MDL per caller contract.
    let page_count = unsafe { pages(mdl) };
    // SAFETY: `mdl`'s `page_count` PFNs were locked by `probe_and_lock`.
    unsafe { unlock_locked_pages(mdl, page_count, true) };
    // SAFETY: `mdl` is live; clear locked and mapped flags after teardown.
    unsafe { (*mdl).MdlFlags &= !(MDL_PAGES_LOCKED | MDL_MAPPED_TO_SYSTEM_VA) };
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
pub(super) fn raise_status(status: NTSTATUS) -> ! {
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
    if !mode.is_kernel() {
        raise_status(nk_ntabi::status::STATUS_NOT_SUPPORTED);
    }
    // SAFETY: `mdl` is a live MDL per caller contract.
    let initial_flags = unsafe { (*mdl).MdlFlags };
    if initial_flags & MDL_SOURCE_IS_NONPAGED_POOL != 0 {
        // SAFETY: `mdl` is a live non-paged-pool MDL with `MappedSystemVa` populated.
        return unsafe { (*mdl).MappedSystemVa };
    }
    if initial_flags & (MDL_PAGES_LOCKED | MDL_PARTIAL) == 0 {
        debug::bugcheck(format_args!(
            "MmMapLockedPagesSpecifyCache: MDL {mdl:p} is not locked"
        ));
    }
    {
        let _guard = MDL_MAP_LOCK.lock();
        // SAFETY: `mdl` is live and `MDL_MAP_LOCK` serializes mapping publication.
        if unsafe { (*mdl).MdlFlags } & MDL_MAPPED_TO_SYSTEM_VA != 0 {
            // SAFETY: `MDL_MAPPED_TO_SYSTEM_VA` was observed set under `MDL_MAP_LOCK`.
            return unsafe { (*mdl).MappedSystemVa };
        }
    }
    // SAFETY: `mdl` is a live MDL per caller contract.
    let count = unsafe { pages(mdl) };
    let cache = protect::cache_type(cache_type).unwrap_or(crate::lib::memory::pt::Cache::Cached);
    let prot = Prot {
        write: true,
        exec: false,
        user: false,
        cache,
    };
    let pfn_base = mdl.wrapping_add(1).cast::<u64>();
    let mapped = map::KernelMapping::reserve(count).and_then(|mut mapping| {
        for i in 0..count {
            let pfn_slot = pfn_base.wrapping_add(i);
            // SAFETY: `mdl` has `count` populated trailing PFN entries.
            let pa = memory::Pfn::new(unsafe { pfn_slot.read() }).pa();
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
    // SAFETY: `mdl` is a live MDL per caller contract.
    let byte_offset = unsafe { (*mdl).ByteOffset };
    let published_va = (va + u64::from(byte_offset)) as PVOID;
    let winner = {
        let _guard = MDL_MAP_LOCK.lock();
        // SAFETY: `mdl` is live and `MDL_MAP_LOCK` serializes mapping publication.
        let flags = unsafe { (*mdl).MdlFlags };
        if flags & MDL_MAPPED_TO_SYSTEM_VA != 0 {
            // SAFETY: `MDL_MAPPED_TO_SYSTEM_VA` was observed set under `MDL_MAP_LOCK`.
            Some(unsafe { (*mdl).MappedSystemVa })
        } else {
            // SAFETY: publishing the new system mapping under `MDL_MAP_LOCK`.
            unsafe { (*mdl).MappedSystemVa = published_va };
            let new_flags = flags
                | MDL_MAPPED_TO_SYSTEM_VA
                | if flags & MDL_PARTIAL != 0 {
                    // Its own mapping, which goes when the MDL is freed.
                    MDL_PARTIAL_HAS_BEEN_MAPPED
                } else {
                    0
                };
            // SAFETY: publishing mapping flags under `MDL_MAP_LOCK`.
            unsafe { (*mdl).MdlFlags = new_flags };
            None
        }
    };
    if let Some(existing) = winner {
        drop(mapping);
        return existing;
    }
    let _ = mapping.into_raw();
    published_va
}

/// Populate `mdl`'s PFN array for a non-paged system buffer.
///
/// # Safety
/// `mdl` must be a live MDL from [`allocate_mdl`], not locked or mapped.
pub(crate) unsafe fn build_mdl_for_non_paged_pool(mdl: *mut MDL) {
    // SAFETY: `mdl` is a live MDL per caller contract.
    let start = unsafe { (*mdl).StartVa } as u64;
    // SAFETY: `mdl` is a live MDL per caller contract.
    let count = unsafe { pages(mdl) };
    let pfn_base = mdl.wrapping_add(1).cast::<u64>();
    for i in 0..count {
        let Some(pa) = map::physical(start + (i * PAGE_SIZE) as u64) else {
            debug::bugcheck(format_args!(
                "MmBuildMdlForNonPagedPool: MDL {mdl:p} describes memory that is not mapped"
            ));
        };
        let pfn_slot = pfn_base.wrapping_add(i);
        // SAFETY: `mdl` has trailing PFN room for `count` entries and `i < count`.
        unsafe { pfn_slot.write(pa.pfn().raw()) };
    }
    // SAFETY: `mdl` is a live MDL per caller contract.
    let byte_offset = unsafe { (*mdl).ByteOffset };
    // SAFETY: `mdl` is a live writable MDL over non-paged memory.
    unsafe { (*mdl).MappedSystemVa = (start + u64::from(byte_offset)) as PVOID };
    // SAFETY: `mdl` is a live writable MDL over non-paged memory.
    unsafe { (*mdl).Process = core::ptr::null_mut() };
    // SAFETY: `mdl` is a live writable MDL over non-paged memory.
    unsafe { (*mdl).MdlFlags |= MDL_SOURCE_IS_NONPAGED_POOL };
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
    let (skip, total) = (skip_bytes.cast_unsigned(), total_bytes.div_ceil(PAGE_SIZE));
    if skip != 0 && skip % page != 0 {
        return core::ptr::null_mut();
    }
    let run = if skip == 0 {
        1
    } else {
        crate::rt::usize_from_u64(skip / page)
    };
    let within = Within::bytes(
        memory::Pa::new(low_address.cast_unsigned()),
        memory::Pa::new(high_address.cast_unsigned()),
        0,
        skip.max(page),
    );
    let (Some(within), Some(_)) = (within, protect::cache_type(cache_type)) else {
        return core::ptr::null_mut();
    };
    let Ok(mdl_bytes) = u32::try_from(total * PAGE_SIZE) else {
        return core::ptr::null_mut();
    };
    if total == 0 {
        return core::ptr::null_mut();
    }
    // A power of two is what the chunks flag is documented to require.
    if flags & MM_ALLOCATE_REQUIRE_CONTIGUOUS_CHUNKS != 0 && !skip.is_power_of_two() {
        return core::ptr::null_mut();
    }
    let mdl = allocate_mdl(0, mdl_bytes, false, None);
    if mdl.is_null() {
        return mdl;
    }
    let pfn_base = mdl.wrapping_add(1).cast::<u64>();
    let mut done = 0;
    while done < total {
        let count = run.min(total - done);
        let Some(run_frames) = memory::OwnedFrames::alloc_within(count, &within) else {
            if crate::debug::trace_miss() {
                kprintln!(
                    "mm-miss: MmAllocatePagesForMdlEx OOM total={total} done={done} low={low_address:#x} high={high_address:#x} skip={skip:#x}"
                );
            }
            for i in 0..done {
                let pfn_slot = pfn_base.wrapping_add(i);
                // SAFETY: the first `done` trailing PFN entries were written below.
                let pa = memory::Pfn::new(unsafe { pfn_slot.read() }).pa();
                // SAFETY: `pa` was allocated above and is being rolled back on OOM.
                drop(unsafe { memory::OwnedFrames::adopt(pa, 1) });
            }
            // SAFETY: `mdl` is the fresh unlocked MDL just allocated above.
            unsafe { free_mdl(mdl) };
            return core::ptr::null_mut();
        };
        let base_pfn = run_frames.into_pa().pfn().raw();
        for i in 0..count {
            let pfn_slot = pfn_base.wrapping_add(done + i);
            // SAFETY: the MDL has room for `total` frame numbers and `done + i < total`.
            unsafe { pfn_slot.write(base_pfn + i as u64) };
        }
        done += count;
    }
    // SAFETY: the MDL just allocated.
    unsafe { (*mdl).MdlFlags |= MDL_PAGES_LOCKED };
    mdl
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
    while !mdl.is_null() {
        // SAFETY: `mdl` is a live MDL on this completing IRP's chain.
        let next = unsafe { (*mdl).Next };
        if owned.as_ref().is_some_and(|o| o.as_ptr() == mdl) {
            drop(owned.take());
        } else {
            // SAFETY: `mdl` is a live driver-allocated MDL on this completing IRP.
            let locked = unsafe { (*mdl).MdlFlags } & MDL_PAGES_LOCKED != 0;
            if locked {
                // SAFETY: `mdl` is live with `MDL_PAGES_LOCKED` set.
                unsafe { unlock_pages(mdl) };
            }
            // SAFETY: `mdl` is unlocked and uniquely owned by final completion.
            unsafe { free_mdl(mdl) };
        }
        mdl = next;
    }
    drop(owned);
}
