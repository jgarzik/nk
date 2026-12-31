//! User-mode virtual address validation and fault-protected access primitives
//! for pages below `MmUserProbeAddress` in the low half of the address space.
//!
//! Hardware SMAP (`CR4.SMAP` on x86-64) and PAN (`PSTATE.PAN` on arm64) are
//! enabled on every processor that supports them: kernel code runs with
//! supervisor user-page access disabled (`AC = 0` / `PAN = 1`), and only the
//! validated user-access leaves here (`copy_from_user`, `copy_to_user`,
//! `read_pod_user`, `write_pod_user`, `probe_range`, `UserStackWriter`) and
//! driver callbacks inside `ke::seh::call` temporarily permit user-page access.
//!
//! The low half of the System process also holds firmware's runtime regions at
//! their physical addresses, mapped and writable. They are not part of the user
//! range: a range that touches one is refused by every `UserRange` constructor
//! and probe. So is the lowest 64 KiB for mapping, as on Windows: a null
//! pointer with a small offset faults.

#[cfg(feature = "selftest")]
use super::{OwnedFrame, Pa, free_frames};
use super::{PAGE_SIZE, map};
#[cfg(feature = "selftest")]
use crate::lib::memory::pt::{MapError, Prot};

/// Windows' `MmUserProbeAddress`: the first address beyond the user
/// range. The same value on both architectures; either's low half is
/// larger.
pub(crate) const USER_PROBE_ADDRESS: u64 = 0x7FFF_FFFF_0000;
/// The lowest address of the user range.
pub(crate) const LOWEST_USER_ADDRESS: u64 = 0x1_0000;

/// `MmUserProbeAddress`: the first address beyond the user range, which
/// a driver's in-line probes compare with.
#[allow(non_upper_case_globals)]
pub(crate) static MmUserProbeAddress: crate::export::Variable<u64> =
    crate::export::Variable::new(USER_PROBE_ADDRESS);

/// `MmHighestUserAddress`: the last byte of the user range, as Windows
/// x64 has it: the 64 KiB below `MmUserProbeAddress` are never part of
/// the range.
#[allow(non_upper_case_globals)]
pub(crate) static MmHighestUserAddress: crate::export::Variable<u64> =
    crate::export::Variable::new(USER_PROBE_ADDRESS - 0x1_0001);

/// `MmBadPointer`: a pointer value guaranteed to cause an access violation if
/// dereferenced (in the permanently unmapped lowest 64 KiB guard region).
#[allow(non_upper_case_globals)]
pub(crate) static MmBadPointer: crate::export::Variable<u64> = crate::export::Variable::new(0x1000);

/// Lowest canonical kernel-space virtual address on x86-64 and aarch64.
pub(crate) const SYSTEM_RANGE_START: u64 = 0xFFFF_8000_0000_0000;

/// `MmSystemRangeStart`: lowest virtual address of kernel/system space.
#[allow(non_upper_case_globals)]
pub(crate) static MmSystemRangeStart: crate::export::Variable<u64> =
    crate::export::Variable::new(SYSTEM_RANGE_START);

#[cfg(feature = "selftest")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UserError {
    /// Not whole pages inside the user range.
    BadRange,
    /// The range touches memory firmware's runtime services use.
    Firmware,
    /// A page of the range is already mapped.
    AlreadyMapped,
    NoMemory,
}

#[cfg(feature = "selftest")]
/// The end of the `pages` pages at `va`, if they are whole pages inside
/// the user range.
fn range_end(va: u64, pages: usize) -> Option<u64> {
    let len = u64::try_from(pages).ok()?.checked_mul(PAGE_SIZE as u64)?;
    let end = va.checked_add(len)?;
    let ok = pages != 0
        && va.is_multiple_of(PAGE_SIZE as u64)
        && va >= LOWEST_USER_ADDRESS
        && end <= USER_PROBE_ADDRESS;
    ok.then_some(end)
}

/// Whether any of the `len` bytes at `address`, a range that does not
/// wrap, are memory firmware's runtime services use.
#[inline]
fn firmware(address: u64, len: u64) -> bool {
    super::overlaps_firmware(address, len)
}

#[cfg(feature = "selftest")]
/// Whether the `pages` pages at `va` may hold user pages.
fn check(va: u64, pages: usize) -> Result<(), UserError> {
    let end = range_end(va, pages).ok_or(UserError::BadRange)?;
    if firmware(va, end - va) {
        return Err(UserError::Firmware);
    }
    Ok(())
}

#[cfg(feature = "selftest")]
/// Map `pages` zeroed pages at `va`. On failure nothing is left mapped.
pub(crate) fn map_pages(va: u64, pages: usize) -> Result<(), UserError> {
    check(va, pages)?;
    for page in 0..pages {
        let at = va + (page * PAGE_SIZE) as u64;
        let mapped = OwnedFrame::alloc()
            .ok_or(UserError::NoMemory)
            .and_then(|frame| {
                map::map(at, frame.pa(), 1, Prot::RW)
                    .map(|()| {
                        frame.into_pa();
                    })
                    .map_err(|e| match e {
                        MapError::AlreadyMapped => UserError::AlreadyMapped,
                        _ => UserError::NoMemory,
                    })
            });
        if let Err(e) = mapped {
            release(va, page);
            return Err(e);
        }
    }
    Ok(())
}

#[cfg(feature = "selftest")]
/// Unmap the `pages` pages at `va` that `map_pages` mapped and free
/// their frames. Every processor drops the translations before the
/// frames can be used again. A range `map_pages` would have refused is a
/// kernel bug: what is mapped there is not this module's to free.
pub(crate) fn unmap_pages(va: u64, pages: usize) {
    assert!(
        check(va, pages).is_ok(),
        "unmap of {pages} pages at {va:#x}: not a user range"
    );
    release(va, pages);
}

#[cfg(feature = "selftest")]
fn release(va: u64, pages: usize) {
    for page in 0..pages {
        let at = va + (page * PAGE_SIZE) as u64;
        if let Some(frame) = frame_of(at) {
            // SAFETY: the region is being given up; nothing uses it.
            unsafe { map::unmap(at, 1) };
            // SAFETY: physical frames are unmapped and no longer referenced.
            unsafe { free_frames(frame, 1) };
        }
    }
}

/// The frame behind the page that holds `va`, an address in the user
/// range, if one is mapped there. A page of firmware's is not a user
/// page.
pub(crate) fn frame_of(va: u64) -> Option<super::Pa> {
    let page = va & !(PAGE_SIZE as u64 - 1);
    if !(LOWEST_USER_ADDRESS..USER_PROBE_ADDRESS).contains(&va) {
        return None;
    }
    if Some(crate::arch::current_address_space()) == crate::arch::kernel_address_space()
        && firmware(page, PAGE_SIZE as u64)
    {
        return None;
    }
    map::translate(va).map(super::Pa::page_floor)
}

/// Whether the `len` bytes at `address` lie in the user range: what
/// Windows' `ProbeForRead` asks, and that none of them is firmware's,
/// which Windows has no need to ask. An empty range always does.
fn in_range(address: usize, len: usize) -> bool {
    if len == 0 {
        return true;
    }
    let user = address
        .checked_add(len)
        .is_some_and(|end| end as u64 <= USER_PROBE_ADDRESS);
    if !user {
        return false;
    }
    // Only the System process maps firmware runtime regions in the low half;
    // user processes have isolated low-half address spaces.
    if Some(crate::arch::current_address_space()) == crate::arch::kernel_address_space()
        && firmware(address as u64, len as u64)
    {
        return false;
    }
    true
}

/// A validated, non-wrapping byte range `[addr, addr + len)` guaranteed to lie
/// strictly inside the user address range (below [`USER_PROBE_ADDRESS`],
/// excluding firmware runtime regions in the System process).
///
/// # Invariants
/// - `addr + len` does not overflow `usize` and is `<= USER_PROBE_ADDRESS`
///   whenever `len > 0`.
/// - When constructed in the System process address space, `[addr, addr + len)`
///   does not overlap any firmware runtime region.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UserRange {
    addr: usize,
    len: usize,
}

impl UserRange {
    /// Validate `[addr, addr + len)` lies inside the user address range.
    pub(crate) fn new(addr: usize, len: usize) -> Option<Self> {
        in_range(addr, len).then_some(Self { addr, len })
    }

    /// Construct a [`UserRange`] for a kernel-allocated user-space region
    /// (TEB, PEB, user stack, or mapped section), validating the range.
    pub(crate) fn from_allocation(va: u64, len: usize) -> Option<Self> {
        usize::try_from(va)
            .ok()
            .and_then(|addr| Self::new(addr, len))
    }

    /// Return a validated sub-range `[offset..offset + sub_len)` within `self`.
    pub(crate) fn subrange(self, offset: usize, sub_len: usize) -> Option<Self> {
        let end = offset.checked_add(sub_len)?;
        if end > self.len {
            return None;
        }
        Some(Self {
            addr: self.addr + offset,
            len: sub_len,
        })
    }

    /// Start virtual address of this validated user range.
    #[inline]
    pub(crate) const fn start(self) -> usize {
        self.addr
    }

    /// Byte length of this validated user range.
    #[inline]
    pub(crate) const fn len(self) -> usize {
        self.len
    }

    #[inline]
    fn as_mut_ptr(self) -> *mut u8 {
        core::ptr::with_exposed_provenance_mut(self.addr)
    }
}

/// A validated typed user pointer covering `size_of::<T>()` bytes in the user
/// address range.
///
/// # Invariants
/// `self.range` is a valid [`UserRange`] of length `size_of::<T>()`.
#[derive(Debug)]
pub(crate) struct UserPtr<T> {
    range: UserRange,
    _marker: core::marker::PhantomData<*mut T>,
}

impl<T> Clone for UserPtr<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for UserPtr<T> {}

impl<T> UserPtr<T> {
    /// Validate `[addr, addr + size_of::<T>())` lies in the user address range.
    pub(crate) fn new(addr: usize) -> Option<Self> {
        let range = UserRange::new(addr, core::mem::size_of::<T>())?;
        Some(Self {
            range,
            _marker: core::marker::PhantomData,
        })
    }

    /// Validate a `u64` virtual address for `T` in the user address range.
    /// Used on aarch64 trap handling (`arch/aarch64/trap.rs`) and selftests.
    pub(crate) fn from_u64(va: u64) -> Option<Self> {
        usize::try_from(va).ok().and_then(Self::new)
    }
}

/// Verify IRQL, spin-lock depth, and passive push-lock rank permit a faultable
/// user-memory access (which may enter `mm::fault::page_fault` and acquire
/// `PassiveRank::AddressSpace`).
#[inline]
fn assert_copy_context() {
    debug_assert!(
        crate::kcore::irql::current() <= nk_ntabi::pcr::APC_LEVEL
            && crate::kcore::spinlock::held_depth() == 0
            && crate::kcore::thread::passive_ranks_max_rank()
                < crate::executive::pushlock::PassiveRank::AddressSpace as u8,
        "mm::user copy called at raised IRQL, under a spin lock, or while holding an AddressSpace-or-higher push lock"
    );
}

/// Read and write back one byte of every page of `range`: what Windows'
/// `ProbeForWrite` does. `Err` is the first fault.
pub(crate) fn probe_range(range: UserRange) -> Result<(), Fault> {
    if range.len == 0 {
        return Ok(());
    }
    assert_copy_context();
    let end = range.addr + range.len;
    let mut at = range.addr;
    while at < end {
        let ptr = core::ptr::with_exposed_provenance_mut::<u8>(at);
        // SAFETY: `range` is validated in user space; copying 1 byte to itself
        // reads and writes back the byte in a single `nk_fault_copy` SMAP/PAN
        // window and converts any unmapped/read-only fault into `Err(Fault)`.
        unsafe { crate::arch::seh::fault_copy(ptr, ptr, 1) }
            .map_err(|(address, access)| Fault { address, access })?;
        at = (at & !(PAGE_SIZE - 1)).saturating_add(PAGE_SIZE);
    }
    Ok(())
}

/// Where a copy met memory that is not there, and what it was doing:
/// `ke::seh::ACCESS_READ` or `ACCESS_WRITE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Fault {
    pub address: u64,
    pub access: u64,
}

/// Fault-protected copy from a validated [`UserRange`] into a kernel byte slice.
pub(crate) fn copy_from_user(dst: &mut [u8], src: UserRange) -> Result<(), Fault> {
    if dst.len() != src.len {
        return Err(Fault {
            address: src.addr as u64,
            access: crate::kcore::seh::ACCESS_READ,
        });
    }
    // SAFETY: `dst` is a live mutable kernel slice of `src.len` bytes.
    unsafe { copy_from_user_raw(dst.as_mut_ptr(), src) }
}

/// Fault-protected copy from a kernel byte slice into a validated [`UserRange`].
pub(crate) fn copy_to_user(dst: UserRange, src: &[u8]) -> Result<(), Fault> {
    if dst.len != src.len() {
        return Err(Fault {
            address: dst.addr as u64,
            access: crate::kcore::seh::ACCESS_WRITE,
        });
    }
    // SAFETY: `src` is a live kernel slice of `dst.len` bytes.
    unsafe { copy_to_user_raw(dst, src.as_ptr()) }
}

/// Fault-protected copy from a validated [`UserRange`] into raw kernel memory
/// `dst` (for pinned frames or `MaybeUninit` without forming a Rust slice).
///
/// # Safety
/// `dst` must be writable kernel memory for `src.len` bytes.
pub(crate) unsafe fn copy_from_user_raw(dst: *mut u8, src: UserRange) -> Result<(), Fault> {
    if src.len == 0 {
        return Ok(());
    }
    assert_copy_context();
    // SAFETY: `dst` is writable kernel memory and `src` is a validated user range.
    unsafe { crate::arch::seh::fault_copy(dst, src.as_mut_ptr().cast_const(), src.len) }
        .map_err(|(address, access)| Fault { address, access })
}

/// Fault-protected copy from raw kernel memory `src` into a validated [`UserRange`].
///
/// # Safety
/// `src` must be readable kernel memory for `dst.len` bytes with no
/// uninitialized padding bytes exposed to user mode.
pub(crate) unsafe fn copy_to_user_raw(dst: UserRange, src: *const u8) -> Result<(), Fault> {
    if dst.len == 0 {
        return Ok(());
    }
    assert_copy_context();
    // SAFETY: `src` is readable kernel memory and `dst` is a validated user range.
    unsafe { crate::arch::seh::fault_copy(dst.as_mut_ptr(), src, dst.len) }
        .map_err(|(address, access)| Fault { address, access })
}

/// Fault-protected read of a [`FromBytes`](crate::syscall::pod::FromBytes) value
/// from a validated [`UserPtr<T>`].
pub(crate) fn read_pod_user<T: crate::syscall::pod::FromBytes>(
    src: UserPtr<T>,
) -> Result<T, Fault> {
    let mut slot = core::mem::MaybeUninit::<T>::uninit();
    // SAFETY: `slot` is writable kernel stack memory for `size_of::<T>()` bytes.
    unsafe { copy_from_user_raw(slot.as_mut_ptr().cast::<u8>(), src.range) }?;
    // SAFETY: `copy_from_user_raw` initialized every byte of `slot` and `T: FromBytes`.
    Ok(unsafe { slot.assume_init() })
}

/// Fault-protected write of a padding-free [`IntoBytes`](crate::syscall::pod::IntoBytes)
/// value to a validated [`UserPtr<T>`].
pub(crate) fn write_pod_user<T: crate::syscall::pod::IntoBytes>(
    dst: UserPtr<T>,
    value: &T,
) -> Result<(), Fault> {
    copy_to_user(dst.range, value.as_bytes())
}

/// Validated, 16-byte-aligned reservation carved downward from a user-mode
/// stack pointer, used to push APC, exception, and callback frames safely.
#[derive(Debug, Clone, Copy)]
pub(crate) struct UserStackWriter {
    range: UserRange,
}

impl UserStackWriter {
    /// Reserve `bytes` (rounded up to a 16-byte boundary) below `current_sp`,
    /// align the resulting stack pointer down to 16 bytes, and validate that
    /// `[new_sp, new_sp + aligned_bytes)` lies inside the user address range.
    pub(crate) fn reserve(current_sp: u64, bytes: usize) -> Option<Self> {
        let aligned = bytes.checked_add(15)? & !15;
        if aligned == 0 {
            return None;
        }
        let new_sp = current_sp.checked_sub(aligned as u64)? & !15;
        let range = UserRange::from_allocation(new_sp, aligned)?;
        Some(Self { range })
    }

    /// The 16-byte-aligned base address (`new_sp`) of this reserved frame.
    #[inline]
    pub(crate) const fn new_sp(&self) -> u64 {
        self.range.addr as u64
    }

    /// Touch every page of `[new_sp, new_sp + len)` in strict top-down order so
    /// any `PAGE_GUARD` user-stack expansion fires descending from the active
    /// stack tip (without touching `current_sp` itself).
    pub(crate) fn probe_top_down(&self) -> Result<(), Fault> {
        let base = self.range.addr as u64;
        let top_page = (base + self.range.len as u64 - 1) & !(PAGE_SIZE as u64 - 1);
        let bot_page = base & !(PAGE_SIZE as u64 - 1);
        let mut page = top_page;
        loop {
            let mut probe_byte = [0u8; 1];
            let probe_addr = page.max(base);
            let probe_range = self
                .range
                .subrange(crate::rt::usize_from_u64(probe_addr - base), 1)
                .ok_or(Fault {
                    address: probe_addr,
                    access: crate::kcore::seh::ACCESS_READ,
                })?;
            copy_from_user(&mut probe_byte, probe_range)?;
            if page == bot_page {
                break;
            }
            page -= PAGE_SIZE as u64;
        }
        Ok(())
    }

    /// Write a padding-free [`IntoBytes`](crate::syscall::pod::IntoBytes) value at
    /// `offset` within the reserved user stack frame.
    pub(crate) fn write_pod<T: crate::syscall::pod::IntoBytes>(
        &self,
        offset: usize,
        value: &T,
    ) -> Result<(), Fault> {
        let dst = self
            .range
            .subrange(offset, core::mem::size_of::<T>())
            .ok_or(Fault {
                address: self.new_sp().wrapping_add(offset as u64),
                access: crate::kcore::seh::ACCESS_WRITE,
            })?;
        copy_to_user(dst, value.as_bytes())
    }

    /// Copy `len` raw bytes from kernel pointer `src` to `offset` within the
    /// reserved user stack frame.
    ///
    /// # Safety
    /// `src` must be readable kernel memory for `len` bytes with no
    /// uninitialized padding bytes exposed to user mode.
    pub(crate) unsafe fn write_raw(
        &self,
        offset: usize,
        src: *const u8,
        len: usize,
    ) -> Result<(), Fault> {
        if len == 0 {
            return Ok(());
        }
        let dst = self.range.subrange(offset, len).ok_or(Fault {
            address: self.new_sp().wrapping_add(offset as u64),
            access: crate::kcore::seh::ACCESS_WRITE,
        })?;
        // SAFETY: per caller contract; `dst` is a validated user sub-range.
        unsafe { copy_to_user_raw(dst, src) }
    }
}

// ---- tests --------------------------------------------------------------

#[cfg(feature = "selftest")]
mod embedded_tests {
    use super::*;

    use crate::kcore::{ipi, smp};
    use core::sync::atomic::{AtomicU64, Ordering};

    /// Where the tests map: the bottom and the top of the range.
    const LOW: u64 = LOWEST_USER_ADDRESS;
    const HIGH: u64 = USER_PROBE_ADDRESS - 2 * PAGE_SIZE as u64;

    /// Pages map at both ends of the range, start zeroed, hold what is
    /// written through them, and are the frames the tables name; unmapped,
    /// the tables name nothing and the frames are back.
    pub(crate) fn map_test() -> Result<(), &'static str> {
        // Page tables for the two places stay; make them before counting.
        for va in [LOW, HIGH] {
            map_pages(va, 2).map_err(|_| "cannot map user pages")?;
            unmap_pages(va, 2);
        }
        let before = super::super::free_frame_count();
        for va in [LOW, HIGH] {
            map_pages(va, 2).map_err(|_| "cannot map user pages")?;
            let second = va + PAGE_SIZE as u64;
            let (Some(a), Some(b)) = (frame_of(va + 0x123), frame_of(second)) else {
                return Err("the tables do not name a mapped user page");
            };
            let p0 = UserPtr::<u64>::from_u64(va).ok_or("user page pointer invalid")?;
            let p1 = UserPtr::<u64>::from_u64(second).ok_or("second user page pointer invalid")?;
            if read_pod_user(p0) != Ok(0) || read_pod_user(p1) != Ok(0) {
                return Err("a fresh user page is not zeroed");
            }
            if write_pod_user(p0, &0x1122_3344_5566_7788u64).is_err()
                || write_pod_user(p1, &0x99AA_BBCC_DDEE_FF00u64).is_err()
            {
                return Err("writing mapped user pages failed");
            }
            // SAFETY: `a` is the physical frame backing the first mapped page.
            let dm_a = unsafe { super::super::phys_to_virt(a).cast::<u64>().read_volatile() };
            // SAFETY: `b` is the physical frame backing the second mapped page.
            let dm_b = unsafe { super::super::phys_to_virt(b).cast::<u64>().read_volatile() };
            if read_pod_user(p0) != Ok(0x1122_3344_5566_7788)
                || dm_a != 0x1122_3344_5566_7788
                || dm_b != 0x99AA_BBCC_DDEE_FF00
            {
                return Err("a user page does not hold what was written to it");
            }
            if super::super::free_frame_count() != before - 2 {
                return Err("two user pages did not take two frames");
            }
            unmap_pages(va, 2);
            if frame_of(va).is_some() || frame_of(second).is_some() {
                return Err("a user page is still mapped after unmap");
            }
            if super::super::free_frame_count() != before {
                return Err("unmapping user pages did not return their frames");
            }
        }
        Ok(())
    }

    /// Ranges outside the user range, ranges that touch firmware's memory
    /// and pages already mapped are refused, and a refusal maps nothing.
    pub(crate) fn refuse_test() -> Result<(), &'static str> {
        let page = PAGE_SIZE as u64;
        let bad = [
            (0, 1),
            (LOWEST_USER_ADDRESS - page, 2),
            (LOW + 1, 1),
            (LOW, 0),
            (USER_PROBE_ADDRESS - page, 2),
            (USER_PROBE_ADDRESS, 1),
            (0xFFFF_F880_0000_0000, 1),
            (LOW, usize::MAX),
        ];
        for (va, pages) in bad {
            if map_pages(va, pages) != Err(UserError::BadRange) {
                return Err("a range outside the user range was not refused");
            }
        }
        if frame_of(USER_PROBE_ADDRESS - page).is_some() {
            return Err("a refused range was left partly mapped");
        }

        // A firmware region inside the user range, and the page before it.
        let region = super::super::firmware_regions()
            .map(|(region, _)| region)
            .find(|r| r.phys > LOWEST_USER_ADDRESS && r.end() <= USER_PROBE_ADDRESS)
            .ok_or("firmware has no runtime region in the user range")?;
        for (va, pages) in [
            (region.phys, 1),
            (region.phys - page, 2),
            (region.end() - page, 2),
        ] {
            if map_pages(va, pages) != Err(UserError::Firmware) {
                return Err("a range over firmware's memory was not refused");
            }
        }
        if map::translate(region.phys) != Some(Pa::new(region.phys)) {
            return Err("firmware's memory is no longer mapped at its own address");
        }

        // A page already mapped: refused, and the mapping before it undone.
        let before = super::super::free_frame_count();
        map_pages(HIGH + page, 1).map_err(|_| "cannot map a user page")?;
        let first = frame_of(HIGH + page);
        let again = map_pages(HIGH, 2);
        let kept = frame_of(HIGH + page) == first && frame_of(HIGH).is_none();
        unmap_pages(HIGH + page, 1);
        if again != Err(UserError::AlreadyMapped) {
            return Err("mapping a mapped user page was not refused");
        }
        if !kept {
            return Err("a refused mapping changed what was mapped");
        }
        if super::super::free_frame_count() != before {
            return Err("a refused mapping leaked frames");
        }
        Ok(())
    }

    /// What the other processor read, and where it read it.
    static READ: AtomicU64 = AtomicU64::new(0);

    fn read_there(va: usize) {
        // SAFETY: the caller mapped the page and waits for this routine.
        READ.store(
            unsafe { (va as *const u64).read_volatile() },
            Ordering::Release,
        );
    }

    /// A user page is every processor's: another one reads what this one
    /// wrote. Returns the processor that read.
    pub(crate) fn other_cpu_test() -> Result<usize, &'static str> {
        const VALUE: u64 = 0x0123_4567_89AB_CDEF;
        map_pages(HIGH, 1).map_err(|_| "cannot map a user page")?;
        // SAFETY: the page was just mapped read-write and is this test's.
        unsafe { (HIGH as *mut u64).write_volatile(VALUE) };
        let target = smp::online_count() - 1;
        READ.store(0, Ordering::Release);
        ipi::call_on(target, read_there, crate::rt::usize_from_u64(HIGH));
        unmap_pages(HIGH, 1);
        if READ.load(Ordering::Acquire) != VALUE {
            return Err("another processor did not read what was written to a user page");
        }
        Ok(target)
    }

    /// A copy to or from memory that is not there fails, saying where and
    /// how, without disturbing the system; between mapped pages it copies.
    pub(crate) fn copy_test() -> Result<(), &'static str> {
        use crate::kcore::seh::{ACCESS_READ, ACCESS_WRITE};
        let page = PAGE_SIZE as u64;
        map_pages(HIGH, 1).map_err(|_| "cannot map a user page")?;
        let mapped = crate::rt::usize_from_u64(HIGH);
        let source = [0x5Au8; 32];
        let mut sink = [0u8; 32];
        let r0 = UserRange::new(mapped, 32).ok_or("mapped user range rejected")?;
        let r1 = UserRange::new(mapped + 16, 16).ok_or("mapped user subrange rejected")?;
        let r2 =
            UserRange::new(mapped + PAGE_SIZE - 16, 32).ok_or("boundary user range rejected")?;
        let r3 =
            UserRange::new(mapped + PAGE_SIZE - 8, 16).ok_or("write boundary range rejected")?;
        let r4 = UserRange::new(0, 1).ok_or("null user range rejected")?;
        let results = [
            copy_to_user(r0, &source),
            copy_from_user(&mut sink[..16], r1),
            // The last sixteen bytes of the page, then into the void.
            copy_from_user(&mut sink, r2),
            copy_to_user(r3, &source[..16]),
            copy_from_user(&mut sink[..1], r4),
        ];
        let landed_ptr =
            UserPtr::<u64>::new(mapped + PAGE_SIZE - 8).ok_or("tail user pointer invalid")?;
        let landed = read_pod_user(landed_ptr).map_err(|_| "reading tail of mapped page failed")?;
        let stack_writer = UserStackWriter::reserve(HIGH + 0x208, 24)
            .ok_or("UserStackWriter::reserve failed on mapped user stack")?;
        let stack_val: u64 = 0xCAFE_BABE_1234_5678;
        let stack_ok = stack_writer.new_sp().is_multiple_of(16)
            && stack_writer.probe_top_down().is_ok()
            && stack_writer.write_pod(8, &stack_val).is_ok()
            && UserPtr::<u64>::from_u64(stack_writer.new_sp() + 8)
                .and_then(|p| read_pod_user(p).ok())
                == Some(stack_val)
            && UserStackWriter::reserve(16, 64).is_none()
            && UserStackWriter::reserve(USER_PROBE_ADDRESS + 0x100, 32).is_none();
        unmap_pages(HIGH, 1);
        if !stack_ok {
            return Err("UserStackWriter alignment/write/rejection check failed");
        }
        if UserRange::new(crate::rt::usize_from_u64(USER_PROBE_ADDRESS), 1).is_some()
            || UserRange::new(0xFFFF_8000_0000_0000usize, 8).is_some()
        {
            return Err("UserRange accepted kernel address");
        }
        let fault = |address, access| Err(Fault { address, access });
        if results[0].is_err() || results[1].is_err() {
            return Err("a copy between mapped pages failed");
        }
        if results[2] != fault(HIGH + page, ACCESS_READ) {
            return Err(
                "a read that ran off a mapped page did not fail at the next page, as a read",
            );
        }
        if results[3] != fault(HIGH + page, ACCESS_WRITE) {
            return Err(
                "a write that ran off a mapped page did not fail at the next page, as a write",
            );
        }
        if landed != 0x5A5A_5A5A_5A5A_5A5A {
            return Err("the bytes before a fault were not copied");
        }
        if results[4] != fault(0, ACCESS_READ) {
            return Err("a read of address zero did not fail there");
        }
        Ok(())
    }
}
#[cfg(feature = "selftest")]
pub(crate) use embedded_tests::*;
