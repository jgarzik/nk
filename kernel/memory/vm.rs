//! User-mode virtual memory manager: `NtAllocateVirtualMemory(Ex)`,
//! `NtFreeVirtualMemory`, `NtProtectVirtualMemory`, `NtQueryVirtualMemory`,
//! `NtSetInformationVirtualMemory`, `NtReadVirtualMemory`,
//! `NtWriteVirtualMemory`, and user-mode page-fault resolution (demand-zero,
//! copy-on-write, one-shot `PAGE_GUARD`, and automatic user stack growth).

#![allow(non_snake_case)]

pub(super) use super::space::{AddressSpace, AddressSpaceInner, valid_user_pte};
pub(crate) use super::vm_ops::{
    allocate_in_current_process, flush_instruction_cache, free_in_current_process,
};
pub(super) use super::vm_ops::{
    allocate_virtual_memory_core, allocate_vm, fill_working_set_ex, free_virtual_memory_core,
    get_write_watch_core, lock_or_unlock_range_core, open_partition_core,
    protect_virtual_memory_core, query_basic_info, query_image_info, query_mapped_filename,
    query_region_info, reset_write_watch, validate_manage_partition,
};
pub(super) use super::{OwnedFrame, PAGE_SIZE, Pa, phys_to_virt};
pub(super) use crate::arch;
pub(super) use crate::kcore::thread;
pub(super) use crate::lib::memory::protect::{
    self, MEM_COMMIT, MM_PROT_EMPTY, MM_PROT_GUARD, MM_PROT_NOACCESS, MM_PROT_READWRITE,
    downgrade_mm_for_cow, mm_break_cow, mm_is_cow, mm_is_guard, mm_to_user_hw, user_hw_to_mm,
    win32_to_mm,
};
pub(super) use crate::lib::memory::pt::Arch;
pub(super) use crate::lib::memory::pte::{Access, UserSwPte, access_allowed};
pub(super) use crate::lib::memory::vad::{
    ALLOC_GRANULARITY, KUSD_WINDOW_END, KUSD_WINDOW_START, MIN_USER_VA, USER_PROBE_VA, Vad, VadKind,
};
pub(super) use crate::object::{handle, object};
pub(super) use crate::process::process;
pub(super) use crate::syscall::capture::Requestor;
use nk_ntabi::status::*;
use nk_ntabi::thread as thread_layout;

pub(super) const PAGE_MASK: u64 = PAGE_SIZE as u64 - 1;
pub(super) const GRAN_MASK: u64 = ALLOC_GRANULARITY - 1;
/// Exclusive end of the single mapped `KUSER_SHARED_DATA` 4 KiB page (`M-07`);
/// the remaining 60 KiB up to `KUSD_WINDOW_END` stay reserved/inaccessible.
pub(super) const KUSD_PAGE_END: u64 = KUSD_WINDOW_START + PAGE_SIZE as u64;
/// Per-process VAD count quota (`M-03`).
pub(super) const MAX_VADS_PER_PROCESS: usize = 65_536;
/// Default per-process `VirtualLock` (`MAP_PROCESS`) working-set quota in pages (`M-03`).
pub(super) const MAX_PROCESS_LOCKED_PAGES: usize = 256;

/// Offsets into user-mode `TEB` (`_NT_TIB` + `DeallocationStack`), verified in `ntdll.x64.pdb`.
const TEB_STACK_BASE: u64 = 0x0008;
const TEB_STACK_LIMIT: u64 = 0x0010;
const TEB_DEALLOCATION_STACK: u64 = 0x1478;

/// Outcome of resolving a page fault on a user-mode virtual address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UserFault {
    /// Page is now valid and satisfies the faulting access; resume execution.
    Resolved,
    /// Non-stack `PAGE_GUARD` was cleared; raise `STATUS_GUARD_PAGE_VIOLATION`.
    GuardViolation,
    /// Stack guard hit the bottom of the stack VAD; raise `STATUS_STACK_OVERFLOW`.
    StackOverflow,
    /// Invalid or forbidden access; raise `STATUS_ACCESS_VIOLATION`.
    AccessViolation,
    /// Backing I/O or memory allocation failed; raise `STATUS_IN_PAGE_ERROR`.
    InPageError(NtError),
    /// Current process has no user `AddressSpace` (System process).
    NotUser,
}

/// Target process referenced by a VM system call (`NtCurrentProcess`, a
/// borrowed `&Process`, or an opened `Process` handle).
pub(crate) enum TargetProcess<'a> {
    None,
    Borrowed(&'a process::Process),
    Owned(object::ObRef<process::Process>),
}

pub(super) fn resolve_target_process<R: handle::Right<process::Process>>(
    rq: &Requestor<'_>,
    process_handle: nk_ntabi::ob::Handle,
) -> Result<TargetProcess<'static>, NtError> {
    TargetProcess::resolve::<R>(rq, process_handle)
}

impl<'a> TargetProcess<'a> {
    pub(crate) fn current() -> TargetProcess<'static> {
        match process::active_address_space_ref() {
            Some(ob) => TargetProcess::Owned(ob),
            None => TargetProcess::None,
        }
    }

    pub(crate) fn resolve<R: handle::Right<process::Process>>(
        rq: &Requestor<'_>,
        process_handle: nk_ntabi::ob::Handle,
    ) -> Result<TargetProcess<'static>, NtError> {
        if process_handle == nk_ntabi::ob::Handle::CURRENT_PROCESS {
            return Ok(Self::current());
        }
        let ob = handle::lookup::<process::Process, R>(process_handle, rq)?.into_inner();
        Ok(TargetProcess::Owned(ob))
    }

    fn as_process(&self) -> Option<&process::Process> {
        match self {
            TargetProcess::None => None,
            TargetProcess::Borrowed(p) => Some(p),
            TargetProcess::Owned(ob) => Some(ob),
        }
    }

    pub(crate) fn space(&self) -> Result<&AddressSpace, NtError> {
        self.as_process()
            .and_then(process::Process::space)
            .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_HANDLE))
    }

    pub(super) fn pid(&self) -> u64 {
        self.as_process().map_or(0, process::Process::pid)
    }

    pub(super) fn is_current(&self) -> bool {
        self.as_process().is_some_and(process::in_address_space)
    }
}

pub(super) fn page_down(va: u64) -> u64 {
    va & !PAGE_MASK
}

pub(super) fn page_up(size: u64) -> Option<u64> {
    size.checked_add(PAGE_MASK).map(|v| v & !PAGE_MASK)
}

pub(super) fn gran_down(va: u64) -> u64 {
    va & !GRAN_MASK
}

/// Convert a `ZeroBits` parameter into an upper exclusive VA ceiling.
pub(super) fn zero_bits_ceiling(zero_bits: usize) -> Result<u64, NtError> {
    crate::lib::memory::vad::zero_bits_ceiling(zero_bits)
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_3))
}

/// Build a valid user leaf PTE, arming write-watch tracking when `arm_ww` is
/// set (no-op on fresh x86-64 PTEs; sets `AP_RO | ARM64_WW_BIT` on writable
/// arm64 pages).
pub(super) fn valid_user_pte_for_vad(
    pa: Pa,
    prot: crate::lib::memory::pt::Prot,
    cow: bool,
    arm_ww: bool,
) -> u64 {
    let pte = valid_user_pte(pa, prot, cow);
    if arm_ww {
        arch::pt_arch().arm_write_watch(pte)
    } else {
        pte
    }
}

/// True if `raw` at `va` represents a committed page inside `vad` (honoring
/// lazy VAD-level commit, explicit `UserSwPte::Decommitted` markers, and
/// section-wide prototype-PTE commit state for `SEC_RESERVE` mapped views).
pub(super) fn is_page_committed_at(inner: &AddressSpaceInner, vad: Vad, va: u64, raw: u64) -> bool {
    if raw == 0 {
        if vad.default_committed {
            return true;
        }
        if let VadKind::Mapped { offset, .. } = vad.kind
            && let Some(sec) = inner.section_of(vad.start)
        {
            let sec_page = (offset + (va - vad.start)) / PAGE_SIZE as u64;
            return super::view::section_is_page_committed(sec, sec_page);
        }
        false
    } else if arch::pt_arch().present(raw) {
        true
    } else {
        !matches!(
            UserSwPte::decode(raw),
            UserSwPte::Zero | UserSwPte::Decommitted
        )
    }
}

/// True if `raw` represents a committed page inside a private `vad`.
pub(super) fn is_page_committed(vad: Vad, raw: u64) -> bool {
    if raw == 0 {
        vad.default_committed
    } else if arch::pt_arch().present(raw) {
        true
    } else {
        !matches!(
            UserSwPte::decode(raw),
            UserSwPte::Zero | UserSwPte::Decommitted
        )
    }
}

/// Downgrade direct-write protection to copy-on-write (preserving `MM_PROT_GUARD`
/// if present) whenever `pa` is a shared prototype frame on a `!share_write`
/// mapped view (`SEC_IMAGE` or `PAGE_WRITECOPY`).
pub(super) fn downgrade_shared_write_prot(
    inner: &AddressSpaceInner,
    vad: Vad,
    va: u64,
    pa: Pa,
    mm_prot: u8,
) -> u8 {
    if matches!(
        vad.kind,
        VadKind::Mapped {
            share_write: false,
            ..
        }
    ) && super::view::is_shared_frame(inner, vad, va, pa)
    {
        downgrade_mm_for_cow(mm_prot)
    } else {
        mm_prot
    }
}

/// Zero PTEs across `[start, end)` of a private VAD using the subtree-skipping
/// range walker, shoot down TLBs, free resident frames and swap slots, and
/// optionally mark `[start, end)` with `UserSwPte::Decommitted` (for partial
/// `MEM_DECOMMIT` inside a `default_committed` VAD) or prune emptied user page
/// tables. When `mark_decommitted` is true, page tables for `[start, end)` are
/// pre-allocated before any PTE is cleared so OOM fails cleanly without losing
/// decommit markers or drifting commit accounting.
pub(super) fn decommit_private_range(
    inner: &mut AddressSpaceInner,
    vad: Vad,
    start: u64,
    end: u64,
    mark_decommitted: bool,
) -> Result<u64, NtError> {
    if mark_decommitted {
        const PT_SPAN: u64 = 512 * PAGE_SIZE as u64;
        let mut pt_va = start & !(PT_SPAN - 1);
        while pt_va < end {
            if inner.ensure_pt(pt_va).is_err() {
                if pt_va > start {
                    inner.prune_empty_tables(start, pt_va, true);
                }
                return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
            }
            let Some(next) = pt_va.checked_add(PT_SPAN) else {
                break;
            };
            pt_va = next;
        }
    }

    let arch_pt = arch::pt_arch();
    let total_pages = (end - start) / PAGE_SIZE as u64;
    let mut non_default_decommitted = 0u64;
    let mut already_decommitted = 0u64;
    let mut batch = [Pa::ZERO; 64];
    let mut batch_len = 0usize;
    let mut tlb = super::TlbBatch::for_space(inner.root());

    let flush_and_free = |batch: &[Pa], batch_len: &mut usize, tlb: &mut super::TlbBatch| {
        tlb.flush();
        for &pa in &batch[..*batch_len] {
            // SAFETY: physical frames are unmapped and no longer referenced.
            unsafe { super::free_private_user_frame(pa) };
        }
        *batch_len = 0;
    };

    inner.clear_range(start, end, |va, old| {
        let pa_to_free = if arch_pt.present(old) {
            non_default_decommitted += 1;
            tlb.note_page(va);
            Some(arch_pt.addr(old))
        } else {
            match UserSwPte::decode(old) {
                UserSwPte::Decommitted => {
                    already_decommitted += 1;
                    None
                }
                UserSwPte::Zero => None,
                UserSwPte::Transition { pfn, .. } => {
                    non_default_decommitted += 1;
                    Some(pfn.pa())
                }
                UserSwPte::Pagefile {
                    pf_index,
                    page_offset,
                    ..
                } => {
                    non_default_decommitted += 1;
                    super::pagefile::free_slot(pf_index, page_offset);
                    None
                }
                _ => {
                    non_default_decommitted += 1;
                    None
                }
            }
        };
        if let Some(pa) = pa_to_free {
            batch[batch_len] = pa;
            batch_len += 1;
            if batch_len == batch.len() {
                flush_and_free(&batch, &mut batch_len, &mut tlb);
            }
        }
    });
    flush_and_free(&batch, &mut batch_len, &mut tlb);

    if mark_decommitted {
        let marker = UserSwPte::Decommitted.encode();
        let mut va = start;
        while va < end {
            let ok = inner.write_pte(va, marker);
            debug_assert!(ok.is_ok(), "pre-allocated page table missing for {va:#x}");
            va += PAGE_SIZE as u64;
        }
    } else {
        inner.prune_empty_tables(start, end, true);
    }

    Ok(if vad.default_committed {
        total_pages.saturating_sub(already_decommitted)
    } else {
        non_default_decommitted
    })
}

/// Core of `NtReadVirtualMemory`: copy pages from `target` via a bounce buffer
/// into `write_dst`, returning `(status, bytes_copied)`.
pub(super) fn read_virtual_memory_core(
    target: &TargetProcess<'_>,
    src_va: u64,
    total_len: usize,
    mut write_dst: impl FnMut(usize, &[u8]) -> Result<(), NtError>,
) -> Result<(NTSTATUS, usize), NtError> {
    let space = target.space()?;
    let mut bounce = crate::rt::try_zeroed_bytes(total_len.min(PAGE_SIZE))?;
    let mut copied = 0usize;
    let mut status = STATUS_SUCCESS;
    let mut rem = total_len;
    let mut cur_src = src_va;

    while rem > 0 {
        let off = (cur_src & PAGE_MASK) as usize;
        let chunk = rem.min(PAGE_SIZE - off);
        let Ok((_pin, pa)) = fault_and_pin(space, cur_src, false, target.is_current()) else {
            status = STATUS_PARTIAL_COPY;
            break;
        };
        // SAFETY: `_pin` pins `pa` in the PFN database for this copy; `chunk`
        // fits within both the page and `bounce`.
        unsafe { core::ptr::copy_nonoverlapping(phys_to_virt(pa), bounce.as_mut_ptr(), chunk) };
        drop(_pin);
        if write_dst(copied, &bounce[..chunk]).is_err() {
            status = STATUS_ACCESS_VIOLATION;
            break;
        }
        copied += chunk;
        cur_src += chunk as u64;
        rem -= chunk;
    }

    Ok((status, copied))
}

/// Core of `NtWriteVirtualMemory`: read chunks via `read_src` into a bounce
/// buffer and write them into pinned pages of `target`, returning
/// `(status, bytes_copied)`.
pub(super) fn write_virtual_memory_core(
    target: &TargetProcess<'_>,
    dst_va: u64,
    total_len: usize,
    mut read_src: impl FnMut(usize, &mut [u8]) -> Result<(), NtError>,
) -> Result<(NTSTATUS, usize), NtError> {
    let space = target.space()?;
    let mut bounce = crate::rt::try_zeroed_bytes(total_len.min(PAGE_SIZE))?;
    let mut copied = 0usize;
    let mut status = STATUS_SUCCESS;
    let mut rem = total_len;
    let mut cur_dst = dst_va;

    while rem > 0 {
        let off = (cur_dst & PAGE_MASK) as usize;
        let chunk = rem.min(PAGE_SIZE - off);
        let Ok((_pin, pa)) = fault_and_pin(space, cur_dst, true, target.is_current()) else {
            status = STATUS_PARTIAL_COPY;
            break;
        };
        if read_src(copied, &mut bounce[..chunk]).is_err() {
            drop(_pin);
            status = STATUS_ACCESS_VIOLATION;
            break;
        }
        // SAFETY: `_pin` pins `pa` in the PFN database for this copy; `chunk`
        // fits within both `bounce` and the page.
        unsafe { core::ptr::copy_nonoverlapping(bounce.as_ptr(), phys_to_virt(pa), chunk) };
        drop(_pin);
        copied += chunk;
        cur_dst += chunk as u64;
        rem -= chunk;
    }

    Ok((status, copied))
}

/// Resolve any demand-zero/CoW/prototype fault on `va` inside `space`, pin its
/// physical frame in the PFN database while holding `space.lock()`, and return
/// `(FramePin, byte_pa)` where `byte_pa = pa + (va & 0xFFF)`. Dropping `FramePin`
/// releases the pin automatically.
pub(super) fn fault_and_pin(
    space: &AddressSpace,
    va: u64,
    write: bool,
    is_current: bool,
) -> Result<(super::pfn::FramePin, Pa), NtError> {
    let access = if write { Access::Write } else { Access::Read };
    let page = page_down(va);
    for _ in 0..8 {
        match resolve_in_space(space, va, access, is_current) {
            UserFault::Resolved => {
                let pinned = {
                    let mut inner = space.lock();
                    let Some(pinned) =
                        super::pfn::FramePin::of_present(&inner, page, write, write)?
                    else {
                        // Concurrent trim or protect raced between resolve and lock; retry.
                        continue;
                    };
                    if write
                        && let Some(&vad) = inner.vad_containing(page)
                        && vad.write_watch
                    {
                        inner.record_write_watch(vad.start, page);
                    }
                    pinned
                };
                if let Some((pf_idx, pg_off)) = pinned.stale_swap {
                    // Drop `pin` (and `inner` above) before calling `free_slot`
                    // so no RAII destructor is live across `PAGEFILES` PushLock.
                    drop(pinned.pin);
                    super::pagefile::free_slot(pf_idx, pg_off);
                    continue;
                }
                return Ok((pinned.pin, pinned.pa.saturating_add(va & PAGE_MASK)));
            }
            UserFault::InPageError(st) => return Err(st),
            _ => return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION)),
        }
    }
    Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))
}

/// Resolve and PFN-pin a user page (faulting in demand-zero / CoW / mapped
/// pages if needed), returning the RAII [`super::pfn::FramePin`] alongside its
/// physical page address.
pub(crate) fn probe_and_lock_user_pin(
    va: u64,
    write: bool,
) -> Result<(super::pfn::FramePin, Pa), NtError> {
    process::with_active_address_space(|proc| {
        let Some(space) = proc.space() else {
            return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
        };
        let page = page_down(va);
        fault_and_pin(space, page, write, true)
    })
    .unwrap_or(Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION)))
}

/// PFN-pinned array of contiguous user virtual pages accessible safely from
/// any process context via the kernel direct physical map (`phys_to_virt`).
///
/// Dropping `PinnedUserPages` releases every [`super::pfn::FramePin`]; drop
/// outside spinlocks / high-rank pushlocks.
pub(crate) struct PinnedUserPages {
    pages: alloc::vec::Vec<(super::pfn::FramePin, Pa)>,
    writable: bool,
}

impl PinnedUserPages {
    /// Total pinned byte length (`pages.len() * PAGE_SIZE`).
    #[inline]
    pub(crate) fn len_bytes(&self) -> usize {
        self.pages.len().saturating_mul(PAGE_SIZE)
    }

    /// Resolve a byte offset within `[0, len_bytes())` to `(page_pa, page_off)`.
    #[inline]
    fn resolve(&self, off: usize) -> Option<(Pa, usize)> {
        let page_idx = off / PAGE_SIZE;
        let page_off = off % PAGE_SIZE;
        let (_, pa) = self.pages.get(page_idx)?;
        Some((*pa, page_off))
    }

    /// Write `src` starting at byte offset `off` across pinned pages.
    pub(crate) fn write_bytes(&self, off: usize, src: &[u8]) -> bool {
        if !self.writable {
            return false;
        }
        let Some(end) = off.checked_add(src.len()) else {
            return false;
        };
        if end > self.len_bytes() {
            return false;
        }
        let mut cur = off;
        let mut copied = 0usize;
        while copied < src.len() {
            let Some((pa, page_off)) = self.resolve(cur) else {
                return false;
            };
            let chunk = (src.len() - copied).min(PAGE_SIZE - page_off);
            let dst = phys_to_virt(pa.saturating_add(page_off as u64));
            // SAFETY: `pa` is PFN-pinned and writable for `PAGE_SIZE` bytes;
            // `page_off + chunk <= PAGE_SIZE`.
            unsafe {
                core::ptr::copy_nonoverlapping(src[copied..copied + chunk].as_ptr(), dst, chunk);
            }
            cur += chunk;
            copied += chunk;
        }
        true
    }

    /// Zero `len` bytes starting at byte offset `off`.
    pub(crate) fn zero_range(&self, off: usize, len: usize) -> bool {
        if !self.writable {
            return false;
        }
        let Some(end) = off.checked_add(len) else {
            return false;
        };
        if end > self.len_bytes() {
            return false;
        }
        let mut cur = off;
        let mut rem = len;
        while rem > 0 {
            let Some((pa, page_off)) = self.resolve(cur) else {
                return false;
            };
            let chunk = rem.min(PAGE_SIZE - page_off);
            let dst = phys_to_virt(pa.saturating_add(page_off as u64));
            // SAFETY: `pa` is PFN-pinned and writable; `page_off + chunk <= PAGE_SIZE`.
            unsafe { core::ptr::write_bytes(dst, 0, chunk) };
            cur += chunk;
            rem -= chunk;
        }
        true
    }

    /// Fill `count` 4-byte-aligned `u32` words starting at `off` with `val`.
    pub(crate) fn fill_u32(&self, off: usize, count: usize, val: u32) -> bool {
        if !self.writable || (off & 3) != 0 {
            return false;
        }
        let Some(total) = count.checked_mul(4) else {
            return false;
        };
        let Some(end) = off.checked_add(total) else {
            return false;
        };
        if end > self.len_bytes() {
            return false;
        }
        let mut cur = off;
        let mut rem_words = count;
        while rem_words > 0 {
            let Some((pa, page_off)) = self.resolve(cur) else {
                return false;
            };
            let words_in_page = ((PAGE_SIZE - page_off) / 4).min(rem_words);
            let dst = phys_to_virt(pa.saturating_add(page_off as u64)).cast::<u32>();
            for i in 0..words_in_page {
                let slot = dst.wrapping_add(i);
                // SAFETY: 4-byte aligned, writable, PFN-pinned within one page.
                unsafe { slot.write(val) };
            }
            cur += words_in_page * 4;
            rem_words -= words_in_page;
        }
        true
    }

    /// Atomic `Acquire` load of an 8-byte aligned `u64` at `off`.
    pub(crate) fn load_u64(&self, off: usize) -> Option<u64> {
        use core::sync::atomic::{AtomicU64, Ordering};
        if (off & 7) != 0 {
            return None;
        }
        let (pa, page_off) = self.resolve(off)?;
        // SAFETY: 8-byte aligned within one PFN-pinned page (`PAGE_SIZE` is a multiple of 8).
        let atom =
            unsafe { AtomicU64::from_ptr(phys_to_virt(pa.saturating_add(page_off as u64)).cast()) };
        Some(atom.load(Ordering::Acquire))
    }

    /// Atomic `AcqRel`/`Acquire` compare-exchange on an 8-byte aligned `u64` at `off`.
    /// Returns `None` if not writable, misaligned, or out of bounds.
    pub(crate) fn cas_u64(&self, off: usize, cur: u64, new: u64) -> Option<Result<u64, u64>> {
        use core::sync::atomic::{AtomicU64, Ordering};
        if !self.writable || (off & 7) != 0 {
            return None;
        }
        let (pa, page_off) = self.resolve(off)?;
        // SAFETY: 8-byte aligned, writable, PFN-pinned within one page.
        let atom =
            unsafe { AtomicU64::from_ptr(phys_to_virt(pa.saturating_add(page_off as u64)).cast()) };
        Some(atom.compare_exchange(cur, new, Ordering::AcqRel, Ordering::Acquire))
    }

    /// Atomic `Acquire` load of a 4-byte aligned `u32` at `off`.
    pub(crate) fn load_u32(&self, off: usize) -> Option<u32> {
        use core::sync::atomic::{AtomicU32, Ordering};
        if (off & 3) != 0 {
            return None;
        }
        let (pa, page_off) = self.resolve(off)?;
        // SAFETY: 4-byte aligned within one PFN-pinned page.
        let atom =
            unsafe { AtomicU32::from_ptr(phys_to_virt(pa.saturating_add(page_off as u64)).cast()) };
        Some(atom.load(Ordering::Acquire))
    }

    /// Atomic `AcqRel`/`Acquire` compare-exchange on a 4-byte aligned `u32` at `off`.
    /// Returns `None` if not writable, misaligned, or out of bounds.
    pub(crate) fn cas_u32(&self, off: usize, cur: u32, new: u32) -> Option<Result<u32, u32>> {
        use core::sync::atomic::{AtomicU32, Ordering};
        if !self.writable || (off & 3) != 0 {
            return None;
        }
        let (pa, page_off) = self.resolve(off)?;
        // SAFETY: 4-byte aligned, writable, PFN-pinned within one page.
        let atom =
            unsafe { AtomicU32::from_ptr(phys_to_virt(pa.saturating_add(page_off as u64)).cast()) };
        Some(atom.compare_exchange(cur, new, Ordering::AcqRel, Ordering::Acquire))
    }

    /// Atomic `AcqRel` fetch-add on a 4-byte aligned `u32` at `off`.
    pub(crate) fn fetch_add_u32(&self, off: usize, delta: u32) -> Option<u32> {
        use core::sync::atomic::{AtomicU32, Ordering};
        if !self.writable || (off & 3) != 0 {
            return None;
        }
        let (pa, page_off) = self.resolve(off)?;
        // SAFETY: 4-byte aligned, writable, PFN-pinned within one page.
        let atom =
            unsafe { AtomicU32::from_ptr(phys_to_virt(pa.saturating_add(page_off as u64)).cast()) };
        Some(atom.fetch_add(delta, Ordering::AcqRel))
    }
}

/// Fault and PFN-pin a page-aligned user virtual range `[base_va, base_va + size)`.
pub(crate) fn pin_user_pages(
    base_va: u64,
    size: usize,
    write: bool,
) -> Result<PinnedUserPages, NtError> {
    if size == 0
        || (base_va & PAGE_MASK) != 0
        || (size & (PAGE_SIZE - 1)) != 0
        || base_va < MIN_USER_VA
        || base_va
            .checked_add(size as u64)
            .is_none_or(|end| end > USER_PROBE_VA)
    {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let num_pages = size / PAGE_SIZE;
    let mut pages = alloc::vec::Vec::new();
    pages
        .try_reserve_exact(num_pages)
        .map_err(|_| nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
    for i in 0..num_pages {
        let va = base_va.saturating_add((i * PAGE_SIZE) as u64);
        pages.push(probe_and_lock_user_pin(va, write)?);
    }
    Ok(PinnedUserPages {
        pages,
        writable: write,
    })
}

/// Attempt Windows-style automatic user stack growth after a `PAGE_GUARD`
/// fault at `page` inside `vad`, consuming `inner` so the next guard page can
/// drop `AddressSpace` lock and grow the paging file if commit is exhausted.
/// Returns `Some(UserFault::Resolved)` if stack grew transparently,
/// `Some(UserFault::StackOverflow)` if the stack hit its bottom limit, or
/// `None` if `page` is not inside the current thread's stack.
fn try_grow_user_stack(
    space: &AddressSpace,
    page: u64,
    vad: Vad,
    mut inner: crate::executive::pushlock::WriteGuard<'_, AddressSpaceInner>,
) -> Option<UserFault> {
    let me = thread::CurrentThread::get()?.ptr();
    // SAFETY: `me` is the running thread.
    let teb = unsafe { thread::object_field!(me, thread_layout::TEB, u64).read() };
    if teb == 0 || teb >= USER_PROBE_VA {
        return None;
    }
    // Read TEB.StackBase, TEB.StackLimit, TEB.DeallocationStack directly from
    // the address space (via `translate` + `phys_to_virt` so we don't recurse
    // into page faults while holding `space.lock()`!).
    let read_u64 = |inner: &AddressSpaceInner, offset: u64| -> Option<u64> {
        let addr = teb.checked_add(offset)?;
        let pte = inner.read_pte(page_down(addr));
        let arch_pt = arch::pt_arch();
        if !arch_pt.present(pte) {
            return None;
        }
        let pa = arch_pt.addr(pte).saturating_add(addr & PAGE_MASK);
        // SAFETY: `pa` is a valid resident page of the current process's TEB.
        Some(unsafe { phys_to_virt(pa).cast::<u64>().read_unaligned() })
    };
    let write_u64 = |inner: &AddressSpaceInner, offset: u64, val: u64| {
        if let Some(addr) = teb.checked_add(offset) {
            let pte = inner.read_pte(page_down(addr));
            let arch_pt = arch::pt_arch();
            if arch_pt.present(pte) && arch_pt.writable(pte) {
                let pa = arch_pt.addr(pte).saturating_add(addr & PAGE_MASK);
                // SAFETY: `pa` is a valid writable resident page of the TEB.
                unsafe { phys_to_virt(pa).cast::<u64>().write_unaligned(val) };
            }
        }
    };

    let stack_base = read_u64(&inner, TEB_STACK_BASE)?;
    let stack_limit = read_u64(&inner, TEB_STACK_LIMIT)?;
    let dealloc = read_u64(&inner, TEB_DEALLOCATION_STACK)?;
    if dealloc == 0 || page < dealloc || page >= stack_base {
        return None;
    }
    if page < stack_limit {
        write_u64(&inner, TEB_STACK_LIMIT, page);
    }
    // Leave at least one page above `dealloc` so the final page triggers
    // `STATUS_STACK_OVERFLOW` before running off the bottom of the stack VAD.
    let next_guard = page.checked_sub(PAGE_SIZE as u64)?;
    if next_guard >= dealloc + PAGE_SIZE as u64 && vad.contains(next_guard) {
        if !is_page_committed(vad, inner.read_pte(next_guard)) {
            let dz = UserSwPte::DemandZero {
                mm_prot: MM_PROT_READWRITE | MM_PROT_GUARD,
            }
            .encode();
            if inner.try_charge_commit(1) {
                if inner.write_pte(next_guard, dz).is_ok() {
                    inner.add_vad_committed_pages(next_guard, 1);
                } else {
                    inner.uncharge_commit(1);
                }
            } else {
                drop(inner);
                if super::grow_commit_for(1) {
                    let mut relocked = space.lock();
                    if !relocked.is_closing()
                        && let Some(&cur_vad) = relocked.vad_containing(next_guard)
                        && cur_vad.start == vad.start
                        && cur_vad.generation == vad.generation
                        && !is_page_committed(cur_vad, relocked.read_pte(next_guard))
                        && relocked.try_charge_commit(1)
                    {
                        if relocked.write_pte(next_guard, dz).is_ok() {
                            relocked.add_vad_committed_pages(next_guard, 1);
                        } else {
                            relocked.uncharge_commit(1);
                        }
                    }
                }
            }
        }
        Some(UserFault::Resolved)
    } else {
        Some(UserFault::StackOverflow)
    }
}

/// Core fault handler for a user-mode virtual address inside `space`.
pub(super) fn resolve_in_space(
    space: &AddressSpace,
    va: u64,
    access: Access,
    allow_stack_growth: bool,
) -> UserFault {
    if !(MIN_USER_VA..USER_PROBE_VA).contains(&va) {
        return UserFault::AccessViolation;
    }
    if (KUSD_WINDOW_START..KUSD_WINDOW_END).contains(&va) {
        // Only the first 4 KiB page of the 64 KiB KUSD window is mapped
        // read-only; the remaining 60 KiB are reserved/inaccessible (`M-07`).
        return if va < KUSD_PAGE_END && access == Access::Read {
            UserFault::Resolved
        } else {
            UserFault::AccessViolation
        };
    }

    // Proactively reclaim/write-back under low physical memory BEFORE acquiring
    // `space.lock()`, covering private demand-zero, CoW, page-in, and all
    // section fault paths (`M-11`). Only run at `PASSIVE_LEVEL` when APCs are
    // enabled and no ranked passive locks are held, because `ensure_free_frames`
    // acquires other processes' `AddressSpace` push locks (rank 5) and may wait
    // on the modified-page writer (which could deadlock on FS resources/fast
    // mutexes or trigger a passive-lock rank violation).
    if crate::kcore::irql::current() == crate::kcore::irql::PASSIVE_LEVEL
        && !crate::kcore::mutex::apcs_disabled()
        && crate::kcore::thread::passive_ranks_depth() == 0
    {
        super::trim::ensure_free_frames(super::trim::low_water_frames());
    }

    let page = page_down(va);
    let arch_pt = arch::pt_arch();
    let mut inner = space.lock();
    if inner.torn_down {
        return UserFault::AccessViolation;
    }
    let Some(vad) = inner.vad_containing(page).copied() else {
        return UserFault::AccessViolation;
    };

    let raw = inner.read_pte(page);
    if arch_pt.present(raw) {
        let writable = arch_pt.writable(raw);
        let executable = arch_pt.executable(raw);
        let already_ok = match access {
            Access::Read => true,
            Access::Write => writable,
            Access::Execute => executable,
        };
        if already_ok {
            // Re-set the hardware Access Flag (`AF` on arm64) if the working-set
            // trimmer cleared it for page aging.
            if (raw & arch::PTE_ACCESSED_BIT) == 0 {
                let _ = inner.fetch_or_pte(page, arch::PTE_ACCESSED_BIT);
                arch::mapping_sync();
            }
            if access == Access::Write && vad.write_watch {
                inner.record_write_watch(vad.start, page);
            }
            return UserFault::Resolved;
        }
        // Software write-watch trap (arm64): clean writable page in a
        // `MEM_WRITE_WATCH` VAD was write-protected via `arm_write_watch`.
        if access == Access::Write
            && !writable
            && vad.write_watch
            && arch_pt.is_write_watch_armed(raw)
        {
            let disarmed = arch_pt.disarm_write_watch(raw) | arch::PTE_ACCESSED_BIT;
            let _ = inner.replace_pte_bbm(page, disarmed);
            if !arch::REQUIRES_BBM {
                arch::flush_tlb_page_in(inner.root(), page);
            }
            inner.record_write_watch(vad.start, page);
            return UserFault::Resolved;
        }
        // Copy-on-Write break on write fault to a COW-marked valid page.
        // Pin the source frame, drop `space.lock()`, allocate an unzeroed
        // replacement frame and copy 4 KiB unlocked, then re-lock and verify
        // the PTE was unchanged before installing the private copy.
        if access == Access::Write && (raw & arch_pt.cow_bit()) != 0 {
            let old_mm = user_hw_to_mm(false, executable, true);
            let new_mm = mm_break_cow(old_mm);
            let Some((hw_prot, _)) = mm_to_user_hw(new_mm) else {
                return UserFault::AccessViolation;
            };
            let Ok(Some(old_pinned)) = super::pfn::FramePin::of_present(&inner, page, false, false)
            else {
                return UserFault::Resolved;
            };
            let (old_pin, old_pa) = (old_pinned.pin, old_pinned.pa);
            drop(inner);
            let Some(new_frame) = OwnedFrame::alloc_unzeroed() else {
                drop(old_pin);
                return UserFault::InPageError(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
            };
            let new_pa = new_frame.pa();
            // SAFETY: `old_pin` keeps `old_pa` pinned and `new_frame` is uniquely owned;
            // both are valid 4 KiB frames in the direct map.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    phys_to_virt(old_pa),
                    phys_to_virt(new_pa),
                    PAGE_SIZE,
                );
            }
            if executable {
                arch::sync_icache(phys_to_virt(new_pa).addr(), PAGE_SIZE);
            }
            let mut inner = space.lock();
            if inner.read_pte(page) != raw {
                drop(inner);
                drop(old_pin);
                return UserFault::Resolved;
            }
            let Some(vad) = inner.vad_containing(page).copied() else {
                drop(inner);
                drop(old_pin);
                return UserFault::Resolved;
            };
            let charge_cow = matches!(vad.kind, VadKind::Mapped { .. })
                && super::view::is_shared_frame(&inner, vad, page, old_pa);
            if charge_cow && !inner.try_charge_commit(1) {
                drop(inner);
                drop(old_pin);
                drop(new_frame);
                if super::grow_commit_for(1) {
                    return UserFault::Resolved;
                }
                return UserFault::InPageError(nk_ntabi::nt_err!(STATUS_COMMITMENT_LIMIT));
            }
            let new_pte = valid_user_pte(new_pa, hw_prot, false);
            match inner.replace_pte_bbm(page, new_pte) {
                Some((_, flushed)) => {
                    let new_pfn = new_frame.pfn();
                    new_frame.into_pa();
                    super::pfn::tag_private_user(new_pfn, space.root(), page, None);
                    if !flushed {
                        arch::flush_tlb_page_in(inner.root(), page);
                    }
                }
                None => {
                    if charge_cow {
                        inner.uncharge_commit(1);
                    }
                    drop(inner);
                    drop(old_pin);
                    return UserFault::InPageError(nk_ntabi::nt_err!(
                        STATUS_INSUFFICIENT_RESOURCES
                    ));
                }
            }
            // Release old frame ownership per VAD kind; `old_pin` is dropped
            // after `inner` so any deferred release/writer kick runs unlocked.
            match vad.kind {
                // SAFETY: physical frames are unmapped and no longer referenced.
                VadKind::Private => unsafe { super::free_private_user_frame(old_pa) },
                // SAFETY: `old_pa` was replaced in the PTE and TLB-flushed above.
                VadKind::Mapped { .. } => unsafe {
                    super::view::cow_released_frame(&inner, vad, page, old_pa);
                },
            }
            drop(inner);
            drop(old_pin);
            return UserFault::Resolved;
        }
        return UserFault::AccessViolation;
    }

    let decoded = match UserSwPte::decode(raw) {
        UserSwPte::Zero => match vad.kind {
            VadKind::Private => {
                if !vad.default_committed {
                    return UserFault::AccessViolation;
                }
                let Some(mm_prot) = win32_to_mm(vad.protect) else {
                    return UserFault::AccessViolation;
                };
                UserSwPte::DemandZero { mm_prot }
            }
            // For mapped views (including `SEC_RESERVE` pagefile sections),
            // commit state lives section-wide in the prototype PTE so a page
            // committed via `CommitSize`, `MEM_COMMIT`, or another process's
            // view faults in cleanly while uncommitted pages return
            // `UserFault::AccessViolation` inside `fault_mapped_vad`.
            VadKind::Mapped { .. } => UserSwPte::Prototype {
                proto_va: 0,
                mm_prot: 0,
            },
        },
        other => other,
    };

    match decoded {
        UserSwPte::Zero | UserSwPte::Decommitted => UserFault::AccessViolation,
        UserSwPte::DemandZero { mm_prot } => {
            if mm_prot == MM_PROT_EMPTY || mm_prot == MM_PROT_NOACCESS {
                return UserFault::AccessViolation;
            }
            let is_guard = mm_is_guard(mm_prot);
            if !is_guard && !access_allowed(mm_prot, access) {
                return UserFault::AccessViolation;
            }
            // Allocate and zero the 4 KiB frame OUTSIDE `space.lock()`, then
            // re-lock and verify the PTE and VAD did not change under us.
            drop(inner);
            let Some(frame) = OwnedFrame::alloc() else {
                return UserFault::InPageError(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
            };
            let mut inner = space.lock();
            if inner.read_pte(page) != raw {
                return UserFault::Resolved;
            }
            let Some(vad) = inner.vad_containing(page).copied() else {
                return UserFault::Resolved;
            };
            if raw == 0
                && (!matches!(vad.kind, VadKind::Private)
                    || !vad.default_committed
                    || win32_to_mm(vad.protect) != Some(mm_prot))
            {
                return UserFault::Resolved;
            }
            if is_guard {
                let base_prot = mm_prot & !MM_PROT_GUARD;
                let eff_prot = if access == Access::Write && mm_is_cow(base_prot) {
                    mm_break_cow(base_prot)
                } else {
                    base_prot
                };
                let new_entry = if let Some((hw_prot, cow)) = mm_to_user_hw(eff_prot) {
                    valid_user_pte_for_vad(frame.pa(), hw_prot, cow, vad.write_watch)
                } else {
                    UserSwPte::Transition {
                        pfn: frame.pfn(),
                        mm_prot: eff_prot,
                    }
                    .encode()
                };
                if inner.write_pte(page, new_entry).is_err() {
                    return UserFault::InPageError(nk_ntabi::nt_err!(
                        STATUS_INSUFFICIENT_RESOURCES
                    ));
                }
                let pfn = frame.pfn();
                frame.into_pa();
                super::pfn::tag_private_user(pfn, space.root(), page, None);
                arch::mapping_sync();
                if allow_stack_growth
                    && let Some(outcome) = try_grow_user_stack(space, page, vad, inner)
                {
                    return outcome;
                }
                return UserFault::GuardViolation;
            }
            // Writing a demand-zero WRITECOPY page breaks CoW immediately.
            let eff_prot = if access == Access::Write && mm_is_cow(mm_prot) {
                mm_break_cow(mm_prot)
            } else {
                mm_prot
            };
            let Some((hw_prot, cow)) = mm_to_user_hw(eff_prot) else {
                return UserFault::AccessViolation;
            };
            let new_pte = valid_user_pte_for_vad(
                frame.pa(),
                hw_prot,
                cow,
                vad.write_watch && access != Access::Write,
            );
            if inner.write_pte(page, new_pte).is_err() {
                return UserFault::InPageError(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
            }
            let pfn = frame.pfn();
            frame.into_pa();
            super::pfn::tag_private_user(pfn, space.root(), page, None);
            if access == Access::Write && vad.write_watch {
                inner.record_write_watch(vad.start, page);
            }
            arch::mapping_sync();
            UserFault::Resolved
        }
        UserSwPte::Pagefile {
            pf_index,
            page_offset,
            mm_prot,
        } => {
            if mm_prot == MM_PROT_EMPTY || mm_prot == MM_PROT_NOACCESS {
                return UserFault::AccessViolation;
            }
            let is_guard = mm_is_guard(mm_prot);
            let base_prot = mm_prot & !MM_PROT_GUARD;
            if !is_guard && !access_allowed(base_prot, access) {
                return UserFault::AccessViolation;
            }
            // Pin the swap slot while holding `space.lock()` so a concurrent
            // decommit or competing fault cannot free and recycle this slot
            // before our final PTE validation completes.
            if !super::pagefile::pin_slot(pf_index, page_offset) {
                return UserFault::InPageError(nk_ntabi::nt_err!(STATUS_IO_DEVICE_ERROR));
            }
            struct SlotPin(u8, u32);
            impl Drop for SlotPin {
                fn drop(&mut self) {
                    super::pagefile::unpin_slot(self.0, self.1);
                }
            }
            let _slot_pin = SlotPin(pf_index, page_offset);
            // Drop `space.lock()` before performing synchronous paging-file disk read.
            drop(inner);
            let Some(frame) = OwnedFrame::alloc() else {
                return UserFault::InPageError(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
            };
            let st = super::pagefile::read_page(pf_index, page_offset, frame.pa());
            if let Err(err) = NtSuccess::from_status(st)
                && nt_error(err.as_raw())
            {
                return UserFault::InPageError(err);
            }
            let mut inner = space.lock();
            // Re-verify PTE is still the exact same Pagefile slot. Because
            // `_slot_pin` keeps `(pf_index, page_offset)` allocated in the
            // bitmap, no newly swapped page can reuse it and cause an ABA match.
            if inner.read_pte(page) != raw {
                return UserFault::Resolved;
            }
            let eff_prot = if access == Access::Write && mm_is_cow(base_prot) {
                mm_break_cow(base_prot)
            } else {
                base_prot
            };
            let new_entry = if let Some((hw_prot, cow)) = mm_to_user_hw(eff_prot) {
                valid_user_pte_for_vad(
                    frame.pa(),
                    hw_prot,
                    cow,
                    vad.write_watch && (is_guard || access != Access::Write),
                )
            } else {
                UserSwPte::Transition {
                    pfn: frame.pfn(),
                    mm_prot: eff_prot,
                }
                .encode()
            };
            if inner.write_pte(page, new_entry).is_err() {
                return UserFault::InPageError(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
            }
            let pfn = frame.pfn();
            frame.into_pa();
            if !is_guard && access == Access::Write && vad.write_watch {
                inner.record_write_watch(vad.start, page);
            }
            // Retain the clean paging-file slot on read/execute swap-in so a
            // subsequent clean eviction skips disk writes; release immediately
            // if the faulting access is already a write or guard-page fault.
            if !is_guard && access != Access::Write {
                super::pfn::tag_private_user(
                    pfn,
                    space.root(),
                    page,
                    Some((pf_index, page_offset)),
                );
            } else {
                super::pfn::tag_private_user(pfn, space.root(), page, None);
                super::pagefile::free_slot(pf_index, page_offset);
            }
            arch::mapping_sync();
            if is_guard {
                if allow_stack_growth
                    && let Some(outcome) = try_grow_user_stack(space, page, vad, inner)
                {
                    return outcome;
                }
                UserFault::GuardViolation
            } else {
                UserFault::Resolved
            }
        }
        UserSwPte::Transition { pfn, mm_prot } => {
            let pa = pfn.pa();
            let is_shared = matches!(
                vad.kind,
                VadKind::Mapped {
                    share_write: false,
                    ..
                }
            ) && super::view::is_shared_frame(&inner, vad, page, pa);
            if !mm_is_guard(mm_prot) {
                // Soft transition fault (e.g., private page demoted to Transition
                // during swap-out, or PAGE_NOACCESS): validate access and promote
                // back to a valid hardware PTE with zero disk I/O!
                if mm_prot == MM_PROT_EMPTY
                    || mm_prot == MM_PROT_NOACCESS
                    || !access_allowed(mm_prot, access)
                {
                    return UserFault::AccessViolation;
                }
                // Never break CoW in place on a shared prototype frame: keep
                // `cow = true` so the hardware write retry allocates a private copy.
                let safe_prot = if is_shared {
                    downgrade_shared_write_prot(&inner, vad, page, pa, mm_prot)
                } else {
                    mm_prot
                };
                let eff_prot = if !is_shared && access == Access::Write && mm_is_cow(safe_prot) {
                    mm_break_cow(safe_prot)
                } else {
                    safe_prot
                };
                let Some((hw_prot, cow)) = mm_to_user_hw(eff_prot) else {
                    return UserFault::AccessViolation;
                };
                let new_entry = valid_user_pte_for_vad(
                    pa,
                    hw_prot,
                    cow,
                    vad.write_watch && access != Access::Write,
                );
                if inner.write_pte(page, new_entry).is_err() {
                    return UserFault::InPageError(nk_ntabi::nt_err!(
                        STATUS_INSUFFICIENT_RESOURCES
                    ));
                }
                if access == Access::Write {
                    if vad.write_watch {
                        inner.record_write_watch(vad.start, page);
                    }
                    if !is_shared {
                        super::pfn::discard_private_swap_slot(pfn);
                    }
                }
                arch::mapping_sync();
                return UserFault::Resolved;
            }
            let base_prot = if is_shared {
                downgrade_shared_write_prot(&inner, vad, page, pa, mm_prot & !MM_PROT_GUARD)
            } else {
                mm_prot & !MM_PROT_GUARD
            };
            let eff_prot = if !is_shared && access == Access::Write && mm_is_cow(base_prot) {
                mm_break_cow(base_prot)
            } else {
                base_prot
            };
            let new_entry = if let Some((hw_prot, cow)) = mm_to_user_hw(eff_prot) {
                valid_user_pte_for_vad(pa, hw_prot, cow, vad.write_watch)
            } else {
                UserSwPte::Transition {
                    pfn,
                    mm_prot: eff_prot,
                }
                .encode()
            };
            if inner.write_pte(page, new_entry).is_err() {
                return UserFault::InPageError(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
            }
            arch::flush_tlb_page_in(inner.root(), page);
            if allow_stack_growth
                && let Some(outcome) = try_grow_user_stack(space, page, vad, inner)
            {
                return outcome;
            }
            UserFault::GuardViolation
        }
        UserSwPte::Prototype { mm_prot, .. } => {
            if !matches!(vad.kind, VadKind::Mapped { .. }) {
                return UserFault::AccessViolation;
            }
            // Clone the section's `ObRef<Section>` WHILE still holding
            // `space.lock()` so a concurrent `NtUnmapViewOfSection` cannot
            // drop the section before `fault_mapped_page` runs.
            let Some(section_ref) = inner.section_ref_of(vad.start) else {
                return UserFault::AccessViolation;
            };
            // Drop `space.lock()` before resolving a mapped section page so
            // data-file paging I/O can block freely without holding the VAD lock.
            drop(inner);
            super::view::fault_mapped_page(space, vad, &section_ref, page, access, mm_prot, raw)
        }
    }
}

/// True if `va` falls inside a VAD of the current (or attached) process's [`AddressSpace`].
pub(crate) fn has_vad_at(va: u64) -> bool {
    process::with_active_address_space(|proc| {
        proc.space()
            .is_some_and(|space| space.read().vad_containing(va).is_some())
    })
    .unwrap_or(false)
}

/// Entry point from `mm::fault::page_fault` for any low-half virtual address.
pub(crate) fn handle_fault(va: u64, access: Access, _user_mode: bool) -> UserFault {
    process::with_active_address_space(|proc| {
        let Some(space) = proc.space() else {
            return UserFault::NotUser;
        };
        // Allow automatic user stack growth even when kernel mode touches the
        // thread's stack guard page on its behalf (e.g. `mm::user::copy`,
        // `ProbeForWrite`), matching Windows' `MmAccessFault`.
        resolve_in_space(space, va, access, true)
    })
    .unwrap_or(UserFault::NotUser)
}

/// Heap-owned handle returned by [`MmSecureVirtualMemory`] and freed by
/// [`MmUnsecureVirtualMemory`].
pub(super) struct SecureHandle {
    /// Referenced `Process` owning the secured address space (`None` for System sentinel).
    pub(super) process: Option<object::ObRef<process::Process>>,
    pub(super) id: u64,
}

/// Commit a reserved user virtual range `[base_va, base_va + size)` as
/// `PAGE_READWRITE` in `proc`'s address space.
pub(crate) fn commit_process_range(
    proc: &process::Process,
    base_va: u64,
    size: u64,
) -> Result<(), NtError> {
    if size == 0
        || base_va < MIN_USER_VA
        || base_va.checked_add(size).is_none_or(|e| e > USER_PROBE_VA)
    {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let target = TargetProcess::Borrowed(proc);
    let _ = allocate_vm(
        &target,
        base_va,
        size,
        MEM_COMMIT,
        protect::PAGE_READWRITE,
        MIN_USER_VA,
        USER_PROBE_VA,
        ALLOC_GRANULARITY,
    )?;
    Ok(())
}

/// Read `dst.len()` bytes from `src_va` in `proc`'s address space.
pub(crate) fn read_process_bytes(
    proc: &process::Process,
    src_va: u64,
    dst: &mut [u8],
) -> Result<(), NtError> {
    if dst.is_empty() {
        return Ok(());
    }
    if src_va < MIN_USER_VA
        || src_va
            .checked_add(dst.len() as u64)
            .is_none_or(|e| e > USER_PROBE_VA)
    {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
    }
    let is_cur = process::in_address_space(proc);
    let space = proc
        .space()
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_HANDLE))?;
    let mut cur = src_va;
    let mut off_dst = 0usize;
    while off_dst < dst.len() {
        let page_off = (cur & PAGE_MASK) as usize;
        let chunk = (dst.len() - off_dst).min(PAGE_SIZE - page_off);
        let (_pin, pa) = fault_and_pin(space, cur, false, is_cur)
            .map_err(|_| nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))?;
        let src_ptr = phys_to_virt(pa);
        let dst_slice = &mut dst[off_dst..off_dst + chunk];
        // SAFETY: `_pin` pins `pa` for this iteration; `chunk` fits in one page.
        unsafe { core::ptr::copy_nonoverlapping(src_ptr, dst_slice.as_mut_ptr(), chunk) };
        drop(_pin);
        cur += chunk as u64;
        off_dst += chunk;
    }
    Ok(())
}

/// Write `src` to `dst_va` in `proc`'s address space.
pub(crate) fn write_process_bytes(
    proc: &process::Process,
    dst_va: u64,
    src: &[u8],
) -> Result<(), NtError> {
    if src.is_empty() {
        return Ok(());
    }
    if dst_va < MIN_USER_VA
        || dst_va
            .checked_add(src.len() as u64)
            .is_none_or(|e| e > USER_PROBE_VA)
    {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
    }
    let is_cur = process::in_address_space(proc);
    let space = proc
        .space()
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_HANDLE))?;
    let mut cur = dst_va;
    let mut off_src = 0usize;
    while off_src < src.len() {
        let page_off = (cur & PAGE_MASK) as usize;
        let chunk = (src.len() - off_src).min(PAGE_SIZE - page_off);
        let (_pin, pa) = fault_and_pin(space, cur, true, is_cur)
            .map_err(|_| nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))?;
        let dst_ptr = phys_to_virt(pa);
        let src_slice = &src[off_src..off_src + chunk];
        // SAFETY: `_pin` pins `pa` for this iteration; `chunk` fits in one page.
        unsafe { core::ptr::copy_nonoverlapping(src_slice.as_ptr(), dst_ptr, chunk) };
        drop(_pin);
        cur += chunk as u64;
        off_src += chunk;
    }
    Ok(())
}

/// Atomically push `entry_va` onto a user-mode `SINGLE_LIST_ENTRY` head at
/// `head_va` in `proc`'s address space (`*entry_va = old; *head_va = entry_va`),
/// returning the previous head value `old` (`0` when the list was empty).
pub(crate) fn atomic_push_slist_u64(
    proc: &process::Process,
    head_va: u64,
    entry_va: u64,
) -> Result<u64, NtError> {
    use core::sync::atomic::{AtomicU64, Ordering};
    if (head_va & 7) != 0
        || (entry_va & 7) != 0
        || head_va == entry_va
        || head_va < MIN_USER_VA
        || entry_va < MIN_USER_VA
        || head_va.checked_add(8).is_none_or(|e| e > USER_PROBE_VA)
        || entry_va.checked_add(8).is_none_or(|e| e > USER_PROBE_VA)
    {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
    }
    let is_cur = process::in_address_space(proc);
    let space = proc
        .space()
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_HANDLE))?;
    let (_head_pin, head_pa) = fault_and_pin(space, head_va, true, is_cur)
        .map_err(|_| nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))?;
    let (_entry_pin, entry_pa) = fault_and_pin(space, entry_va, true, is_cur)
        .map_err(|_| nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))?;
    let mut prev_head = None;
    // SAFETY: `head_pa` is 8-byte aligned, writable, and pinned in PFN by `_head_pin`.
    let head_atom = unsafe { &*phys_to_virt(head_pa).cast::<AtomicU64>() };
    // SAFETY: `entry_pa` is 8-byte aligned, writable, and pinned in PFN by `_entry_pin`.
    let entry_atom = unsafe { &*phys_to_virt(entry_pa).cast::<AtomicU64>() };
    for _ in 0..4096 {
        let old = head_atom.load(Ordering::Acquire);
        entry_atom.store(old, Ordering::Release);
        if head_atom
            .compare_exchange_weak(old, entry_va, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            prev_head = Some(old);
            break;
        }
        core::hint::spin_loop();
    }
    prev_head.ok_or(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))
}

/// Atomically increment a 4-byte aligned `u32` at `va` in `proc`'s address space.
pub(crate) fn atomic_inc_u32(proc: &process::Process, va: u64) -> Result<u32, NtError> {
    use core::sync::atomic::{AtomicU32, Ordering};
    if (va & 3) != 0 || va < MIN_USER_VA || va.checked_add(4).is_none_or(|e| e > USER_PROBE_VA) {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
    }
    let is_cur = process::in_address_space(proc);
    let space = proc
        .space()
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_HANDLE))?;
    let (_pin, pa) = fault_and_pin(space, va, true, is_cur)
        .map_err(|_| nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))?;
    // SAFETY: 4-byte aligned, writable, pinned frame.
    let prev = unsafe { (&*phys_to_virt(pa).cast::<AtomicU32>()).fetch_add(1, Ordering::AcqRel) };
    Ok(prev)
}

/// Atomically OR `mask` into a 4-byte aligned `u32` at `va` in `proc`'s
/// address space, returning the previous value.
pub(crate) fn atomic_or_u32(proc: &process::Process, va: u64, mask: u32) -> Result<u32, NtError> {
    use core::sync::atomic::{AtomicU32, Ordering};
    if (va & 3) != 0 || va < MIN_USER_VA || va.checked_add(4).is_none_or(|e| e > USER_PROBE_VA) {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
    }
    let is_cur = process::in_address_space(proc);
    let space = proc
        .space()
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_HANDLE))?;
    let (_pin, pa) = fault_and_pin(space, va, true, is_cur)
        .map_err(|_| nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))?;
    // SAFETY: 4-byte aligned, writable, pinned frame.
    let prev = unsafe { (&*phys_to_virt(pa).cast::<AtomicU32>()).fetch_or(mask, Ordering::AcqRel) };
    Ok(prev)
}

/// Atomically AND `mask` into a 4-byte aligned `u32` at `va` in `proc`'s
/// address space, returning the previous value.
pub(crate) fn atomic_and_u32(proc: &process::Process, va: u64, mask: u32) -> Result<u32, NtError> {
    use core::sync::atomic::{AtomicU32, Ordering};
    if (va & 3) != 0 || va < MIN_USER_VA || va.checked_add(4).is_none_or(|e| e > USER_PROBE_VA) {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
    }
    let is_cur = process::in_address_space(proc);
    let space = proc
        .space()
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_HANDLE))?;
    let (_pin, pa) = fault_and_pin(space, va, true, is_cur)
        .map_err(|_| nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))?;
    // SAFETY: 4-byte aligned, writable, pinned frame.
    let prev =
        unsafe { (&*phys_to_virt(pa).cast::<AtomicU32>()).fetch_and(mask, Ordering::AcqRel) };
    Ok(prev)
}
