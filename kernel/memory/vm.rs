//! User-mode virtual memory manager: `NtAllocateVirtualMemory(Ex)`,
//! `NtFreeVirtualMemory`, `NtProtectVirtualMemory`, `NtQueryVirtualMemory`,
//! `NtSetInformationVirtualMemory`, `NtReadVirtualMemory`,
//! `NtWriteVirtualMemory`, and user-mode page-fault resolution (demand-zero,
//! copy-on-write, one-shot `PAGE_GUARD`, and automatic user stack growth).

#![allow(non_snake_case)]

pub(super) use super::space::{AddressSpace, AddressSpaceInner, valid_user_pte};
pub(super) use super::{OwnedFrame, PAGE_SIZE, Pa, phys_to_virt};
pub(super) use crate::arch;
pub(super) use crate::kcore::thread;
pub(super) use crate::lib::memory::protect::{
    self, MEM_COMMIT, MEM_DECOMMIT, MEM_FREE, MEM_LARGE_PAGES, MEM_RELEASE, MEM_RESERVE, MEM_RESET,
    MEM_TOP_DOWN, MEM_WRITE_WATCH, MM_PROT_EMPTY, MM_PROT_EXECUTE, MM_PROT_EXECUTE_READ,
    MM_PROT_EXECUTE_READWRITE, MM_PROT_EXECUTE_WRITECOPY, MM_PROT_GUARD, MM_PROT_NOACCESS,
    MM_PROT_READONLY, MM_PROT_READWRITE, MM_PROT_WRITECOPY, PAGE_NOACCESS, mm_break_cow, mm_is_cow,
    mm_is_guard, mm_to_user_hw, mm_to_win32, user_hw_to_mm, win32_to_mm,
};
pub(super) use crate::lib::memory::pt::Arch;
pub(super) use crate::lib::memory::pte::{Access, UserSwPte};
pub(super) use crate::lib::memory::vad::{
    ALLOC_GRANULARITY, KUSD_WINDOW_END, KUSD_WINDOW_START, MIN_USER_VA, USER_PROBE_VA, Vad, VadKind,
};
pub(super) use crate::object::{handle, object};
pub(super) use crate::process::process;
pub(super) use crate::syscall::capture::{Requestor, UserVa};
use nk_ntabi::mm::{MEMORY_BASIC_INFORMATION, MEMORY_REGION_INFORMATION};
use nk_ntabi::status::*;
use nk_ntabi::thread as thread_layout;

pub(super) const PAGE_MASK: u64 = PAGE_SIZE as u64 - 1;
const GRAN_MASK: u64 = ALLOC_GRANULARITY - 1;
/// Exclusive end of the single mapped `KUSER_SHARED_DATA` 4 KiB page (`M-07`);
/// the remaining 60 KiB up to `KUSD_WINDOW_END` stay reserved/inaccessible.
const KUSD_PAGE_END: u64 = KUSD_WINDOW_START + PAGE_SIZE as u64;
/// Per-process VAD count quota (`M-03`).
pub(super) const MAX_VADS_PER_PROCESS: usize = 65_536;
/// Default per-process `VirtualLock` (`MAP_PROCESS`) working-set quota in pages (`M-03`).
const MAX_PROCESS_LOCKED_PAGES: usize = 256;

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

    fn is_current(&self) -> bool {
        self.as_process().is_some_and(process::in_address_space)
    }
}

pub(super) fn page_down(va: u64) -> u64 {
    va & !PAGE_MASK
}

pub(super) fn page_up(size: u64) -> Option<u64> {
    size.checked_add(PAGE_MASK).map(|v| v & !PAGE_MASK)
}

fn gran_down(va: u64) -> u64 {
    va & !GRAN_MASK
}

/// Convert a `ZeroBits` parameter into an upper exclusive VA ceiling.
pub(super) fn zero_bits_ceiling(zero_bits: usize) -> Result<u64, NtError> {
    if zero_bits == 0 {
        return Ok(USER_PROBE_VA);
    }
    let bits = zero_bits as u64;
    if bits <= 21 {
        // Count of required leading zero bits in a 32-bit-ish or 64-bit mask:
        // Windows defines `ZeroBits <= 21` as number of high-order zero bits
        // in the lower 32 bits (i.e. max address `< 1 << (32 - bits)`).
        let shift = 32 - bits;
        let limit = 1u64 << shift;
        Ok(limit.min(USER_PROBE_VA))
    } else {
        // Windows 64-bit extension: `ZeroBits > 21` is a bitmask of the highest
        // allowed address (like `0x7FFF_FFFF` for 2 GiB).
        let limit = bits.saturating_add(1).min(USER_PROBE_VA);
        if limit <= MIN_USER_VA {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_3));
        }
        Ok(limit)
    }
}

/// Build a valid user leaf PTE, arming write-watch tracking when `arm_ww` is
/// set (no-op on fresh x86-64 PTEs; sets `AP_RO | ARM64_WW_BIT` on writable
/// arm64 pages).
fn valid_user_pte_for_vad(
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
fn is_page_committed_at(inner: &AddressSpaceInner, vad: Vad, va: u64, raw: u64) -> bool {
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
fn is_page_committed(vad: Vad, raw: u64) -> bool {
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

/// Extract `(state, win32_protect)` of one page inside a known VAD from its raw PTE.
fn pte_state_and_protect(inner: &AddressSpaceInner, vad: Vad, page: u64, raw: u64) -> (u32, u32) {
    let arch_pt = arch::pt_arch();
    if raw == 0 {
        if !vad.default_committed {
            if let VadKind::Mapped { offset, .. } = vad.kind
                && let Some(sec) = inner.section_of(vad.start)
            {
                let sec_page = (offset + (page - vad.start)) / PAGE_SIZE as u64;
                if super::view::section_is_page_committed(sec, sec_page) {
                    return (
                        MEM_COMMIT,
                        super::view::prototype_page_protect(inner, vad, page),
                    );
                }
            }
            return (MEM_RESERVE, 0);
        }
        return match vad.kind {
            VadKind::Private => (MEM_COMMIT, vad.protect),
            VadKind::Mapped { .. } => (
                MEM_COMMIT,
                super::view::prototype_page_protect(inner, vad, page),
            ),
        };
    }
    if arch_pt.present(raw) {
        let mm = user_hw_to_mm(
            arch_pt.logical_writable(raw),
            arch_pt.executable(raw),
            (raw & arch_pt.cow_bit()) != 0,
        );
        return (MEM_COMMIT, mm_to_win32(mm));
    }
    match UserSwPte::decode(raw) {
        UserSwPte::Zero | UserSwPte::Decommitted => (MEM_RESERVE, 0),
        UserSwPte::DemandZero { mm_prot }
        | UserSwPte::Pagefile { mm_prot, .. }
        | UserSwPte::Transition { mm_prot, .. } => (MEM_COMMIT, mm_to_win32(mm_prot)),
        UserSwPte::Prototype { mm_prot, .. } => {
            let w32 = if mm_prot != 0 {
                mm_to_win32(mm_prot)
            } else {
                super::view::prototype_page_protect(inner, vad, page)
            };
            (MEM_COMMIT, w32)
        }
    }
}

/// True if `access` is permitted by non-guard `mm_prot`.
fn access_allowed(mm_prot: u8, access: Access) -> bool {
    match mm_prot {
        MM_PROT_READONLY => access == Access::Read,
        MM_PROT_READWRITE => matches!(access, Access::Read | Access::Write),
        MM_PROT_WRITECOPY => matches!(access, Access::Read | Access::Write),
        MM_PROT_EXECUTE | MM_PROT_EXECUTE_READ => {
            matches!(access, Access::Read | Access::Execute)
        }
        MM_PROT_EXECUTE_READWRITE | MM_PROT_EXECUTE_WRITECOPY => true,
        _ => false,
    }
}

/// Convert direct-write protection to copy-on-write (preserving `MM_PROT_GUARD`).
fn downgrade_mm_for_cow(mm_prot: u8) -> u8 {
    let guard = mm_prot & MM_PROT_GUARD;
    let base = mm_prot & !MM_PROT_GUARD;
    let cow_base = match base {
        MM_PROT_READWRITE => MM_PROT_WRITECOPY,
        MM_PROT_EXECUTE_READWRITE => MM_PROT_EXECUTE_WRITECOPY,
        other => other,
    };
    cow_base | guard
}

/// Downgrade direct-write protection to copy-on-write (preserving `MM_PROT_GUARD`
/// if present) whenever `pa` is a shared prototype frame on a `!share_write`
/// mapped view (`SEC_IMAGE` or `PAGE_WRITECOPY`).
fn downgrade_shared_write_prot(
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

/// Update one committed page's PTE to `new_mm_prot`. Returns `Err(nk_ntabi::nt_err!(STATUS_NOT_COMMITTED))`
/// if the page is uncommitted, or `Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))` if page
/// tables cannot be allocated. Also returns `(old_win32_prot, needs_tlb_flush)`.
fn protect_one_page(
    inner: &mut AddressSpaceInner,
    vad: Vad,
    va: u64,
    new_mm_prot: u8,
) -> Result<(u32, bool), NtError> {
    let arch_pt = arch::pt_arch();
    let old = inner.read_pte(va);
    if old == 0 {
        if !is_page_committed_at(inner, vad, va, 0) {
            return Err(nk_ntabi::nt_err!(STATUS_NOT_COMMITTED));
        }
        return match vad.kind {
            VadKind::Private => {
                let dz = UserSwPte::DemandZero {
                    mm_prot: new_mm_prot,
                }
                .encode();
                inner
                    .write_pte(va, dz)
                    .map_err(|_| nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
                Ok((vad.protect, false))
            }
            VadKind::Mapped { share_write, .. } => {
                let old_w32 = super::view::prototype_page_protect(inner, vad, va);
                let eff_mm = if share_write {
                    new_mm_prot
                } else {
                    downgrade_mm_for_cow(new_mm_prot)
                };
                let proto = UserSwPte::Prototype {
                    proto_va: 0,
                    mm_prot: eff_mm,
                }
                .encode();
                inner
                    .write_pte(va, proto)
                    .map_err(|_| nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
                Ok((old_w32, false))
            }
        };
    }
    if arch_pt.present(old) {
        let old_mm = user_hw_to_mm(
            arch_pt.logical_writable(old),
            arch_pt.executable(old),
            (old & arch_pt.cow_bit()) != 0,
        );
        let pa = arch_pt.addr(old);
        // Never grant direct write access to a shared prototype frame on a CoW
        // or image view (even combined with `PAGE_GUARD`): downgrade RW/RWX to
        // WRITECOPY/EXECUTE_WRITECOPY so the first write breaks CoW cleanly.
        let eff_mm = downgrade_shared_write_prot(inner, vad, va, pa, new_mm_prot);
        let new_entry = if let Some((hw_prot, cow)) = mm_to_user_hw(eff_mm) {
            valid_user_pte_for_vad(pa, hw_prot, cow, vad.write_watch)
        } else {
            // `PAGE_NOACCESS` or `PAGE_GUARD` on a resident frame: preserve the
            // physical frame in a Transition software PTE!
            UserSwPte::Transition {
                pfn: pa.pfn(),
                mm_prot: eff_mm,
            }
            .encode()
        };
        // Replace the live PTE using Break-Before-Make where required (arm64),
        // atomically capturing any hardware Dirty bit set by a concurrent write
        // so it is preserved in the PFN database and write-watch set.
        let (swapped, flushed) = inner
            .replace_pte_bbm(va, new_entry)
            .ok_or(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
        if arch_pt.dirty(swapped) {
            super::pfn::discard_private_swap_slot(pa.pfn());
            if vad.write_watch {
                inner.record_write_watch(vad.start, va);
            }
            if matches!(
                vad.kind,
                VadKind::Mapped {
                    share_write: true,
                    ..
                }
            ) {
                super::pfn::mark_modified_if_prototype(pa.pfn());
            }
        }
        Ok((mm_to_win32(old_mm), !flushed))
    } else {
        match UserSwPte::decode(old) {
            UserSwPte::Zero | UserSwPte::Decommitted => {
                Err(nk_ntabi::nt_err!(STATUS_NOT_COMMITTED))
            }
            UserSwPte::DemandZero { mm_prot } => {
                let new_entry = UserSwPte::DemandZero {
                    mm_prot: new_mm_prot,
                }
                .encode();
                inner
                    .write_pte(va, new_entry)
                    .map_err(|_| nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
                Ok((mm_to_win32(mm_prot), false))
            }
            UserSwPte::Pagefile {
                pf_index,
                page_offset,
                mm_prot,
            } => {
                let new_entry = UserSwPte::Pagefile {
                    pf_index,
                    page_offset,
                    mm_prot: new_mm_prot,
                }
                .encode();
                inner
                    .write_pte(va, new_entry)
                    .map_err(|_| nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
                Ok((mm_to_win32(mm_prot), false))
            }
            UserSwPte::Transition { pfn, mm_prot } => {
                let pa = pfn.pa();
                let eff_mm = downgrade_shared_write_prot(inner, vad, va, pa, new_mm_prot);
                let new_entry = if let Some((hw_prot, cow)) = mm_to_user_hw(eff_mm) {
                    valid_user_pte_for_vad(pa, hw_prot, cow, vad.write_watch)
                } else {
                    UserSwPte::Transition {
                        pfn,
                        mm_prot: eff_mm,
                    }
                    .encode()
                };
                inner
                    .write_pte(va, new_entry)
                    .map_err(|_| nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
                Ok((mm_to_win32(mm_prot), false))
            }
            UserSwPte::Prototype { proto_va, mm_prot } => {
                let old_w32 = if mm_prot != 0 {
                    mm_to_win32(mm_prot)
                } else {
                    super::view::prototype_page_protect(inner, vad, va)
                };
                let eff_mm = match vad.kind {
                    VadKind::Mapped {
                        share_write: false, ..
                    } => downgrade_mm_for_cow(new_mm_prot),
                    _ => new_mm_prot,
                };
                let new_entry = UserSwPte::Prototype {
                    proto_va,
                    mm_prot: eff_mm,
                }
                .encode();
                inner
                    .write_pte(va, new_entry)
                    .map_err(|_| nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
                Ok((old_w32, false))
            }
        }
    }
}

/// Count committed pages in `[lo, hi)` inside `vad` using the subtree-skipping
/// page-table range walker (O(populated PTEs), never O(VA span)).
fn count_committed_in_vad(inner: &AddressSpaceInner, vad: Vad, lo: u64, hi: u64) -> u64 {
    if lo >= hi {
        return 0;
    }
    let total = (hi - lo) / PAGE_SIZE as u64;
    let arch_pt = arch::pt_arch();
    if vad.default_committed {
        let mut decommitted = 0u64;
        inner.walk_ptes(lo, hi, |_, slot| {
            let raw = slot.load(core::sync::atomic::Ordering::Relaxed);
            if !arch_pt.present(raw) && matches!(UserSwPte::decode(raw), UserSwPte::Decommitted) {
                decommitted += 1;
            }
            true
        });
        total.saturating_sub(decommitted)
    } else {
        let mut committed = 0u64;
        inner.walk_ptes(lo, hi, |_, slot| {
            let raw = slot.load(core::sync::atomic::Ordering::Relaxed);
            if arch_pt.present(raw)
                || !matches!(
                    UserSwPte::decode(raw),
                    UserSwPte::Zero | UserSwPte::Decommitted
                )
            {
                committed += 1;
            }
            true
        });
        committed
    }
}

/// Core virtual memory allocator shared by `NtAllocateVirtualMemory` and
/// `NtAllocateVirtualMemoryEx`.
#[allow(clippy::too_many_arguments)]
fn allocate_vm(
    target: &TargetProcess<'_>,
    req_base: u64,
    req_size: u64,
    alloc_type: u32,
    protect: u32,
    min_va: u64,
    max_va: u64,
    alignment: u64,
) -> Result<(u64, u64), NtError> {
    let valid_flags =
        MEM_COMMIT | MEM_RESERVE | MEM_RESET | MEM_TOP_DOWN | MEM_WRITE_WATCH | MEM_LARGE_PAGES;
    if (alloc_type & !valid_flags) != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_5));
    }
    if (alloc_type & MEM_LARGE_PAGES) != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_NOT_SUPPORTED));
    }
    let do_reserve = (alloc_type & MEM_RESERVE) != 0;
    let do_commit = (alloc_type & MEM_COMMIT) != 0;
    let do_reset = (alloc_type & MEM_RESET) != 0;
    let do_write_watch = (alloc_type & MEM_WRITE_WATCH) != 0;
    if !do_reserve && !do_commit && !do_reset {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_5));
    }
    if do_reset && (do_reserve || do_commit) {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_5));
    }
    if do_write_watch && !do_reserve {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_5));
    }
    if req_size == 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_4));
    }
    let Some(mm_prot) = win32_to_mm(protect) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PAGE_PROTECTION));
    };
    let space = target.space()?;
    let align = if alignment == 0 {
        ALLOC_GRANULARITY
    } else if !alignment.is_power_of_two() || alignment < ALLOC_GRANULARITY {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    } else {
        alignment
    };

    const MAX_COMMIT_GROW_RETRIES: usize = 8;
    for _ in 0..MAX_COMMIT_GROW_RETRIES {
        // Declared before `inner` so Rust's LIFO drop order always releases
        // `space.lock()` before dropping any retained section reference.
        let mut _held_sec_ref: Option<crate::object::object::ObRef<super::section::Section>> = None;
        let mut inner = space.lock();
        if inner.is_closing() {
            return Err(nk_ntabi::nt_err!(STATUS_PROCESS_IS_TERMINATING));
        }

        if do_reset {
            if req_base == 0 {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_2));
            }
            let start = page_down(req_base);
            let end = page_up(
                req_base
                    .checked_add(req_size)
                    .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_4))?,
            )
            .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_4))?;
            let Some(vad) = inner.vad_containing(start) else {
                return Err(nk_ntabi::nt_err!(STATUS_MEMORY_NOT_ALLOCATED));
            };
            if end > vad.end {
                return Err(nk_ntabi::nt_err!(STATUS_MEMORY_NOT_ALLOCATED));
            }
            return Ok((start, end - start));
        }

        // Commit-only on an already-reserved VAD (when `req_base != 0` and `!do_reserve`).
        if do_commit && !do_reserve && req_base != 0 {
            let start = page_down(req_base);
            let end = page_up(
                req_base
                    .checked_add(req_size)
                    .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_4))?,
            )
            .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_4))?;
            if start < MIN_USER_VA || end > USER_PROBE_VA || start >= end {
                return Err(nk_ntabi::nt_err!(STATUS_CONFLICTING_ADDRESSES));
            }
            let Some(&vad) = inner.vad_containing(start) else {
                return Err(nk_ntabi::nt_err!(STATUS_CONFLICTING_ADDRESSES));
            };
            if end > vad.end {
                return Err(nk_ntabi::nt_err!(STATUS_CONFLICTING_ADDRESSES));
            }
            // Reject `MEM_COMMIT` on image views and non-`SEC_RESERVE` mapped views (`M-14`).
            // For `SEC_RESERVE` pagefile views, commit the backing section pages
            // *outside* `space.lock()` so disk paging I/O and `section::reap()`
            // never run while holding `PassiveRank::AddressSpace`.
            if let VadKind::Mapped {
                offset, is_image, ..
            } = vad.kind
            {
                let Some(sec_ref) = inner.section_ref_of(vad.start) else {
                    return Err(nk_ntabi::nt_err!(STATUS_CONFLICTING_ADDRESSES));
                };
                if is_image || !super::view::is_reserve_section(&sec_ref) {
                    drop(inner);
                    drop(sec_ref);
                    return Err(nk_ntabi::nt_err!(STATUS_CONFLICTING_ADDRESSES));
                }
                let vad_start = vad.start;
                let vad_end = vad.end;
                let vad_gen = vad.generation;
                drop(inner);
                let mut commit_va = start;
                while commit_va < end {
                    let sec_page = (offset + (commit_va - vad_start)) / PAGE_SIZE as u64;
                    match super::view::section_commit_page(&sec_ref, sec_page) {
                        Ok(()) => {}
                        Err(e) if e == nk_ntabi::nt_err!(STATUS_NOT_SUPPORTED) => {}
                        Err(st) => {
                            drop(sec_ref);
                            return Err(st);
                        }
                    }
                    commit_va += PAGE_SIZE as u64;
                }
                // Keep `sec_ref` alive across `space.lock()` so `has_same_section`
                // compares live `ObRef` identity (`ObRef::ptr_eq`) with no ABA on
                // recycled section addresses. `_held_sec_ref` drops after `inner`.
                let held = _held_sec_ref.insert(sec_ref);
                inner = space.lock();
                if inner.is_closing() {
                    return Err(nk_ntabi::nt_err!(STATUS_PROCESS_IS_TERMINATING));
                }
                let Some(&rechecked) = inner.vad_containing(start) else {
                    return Err(nk_ntabi::nt_err!(STATUS_CONFLICTING_ADDRESSES));
                };
                if end > rechecked.end
                    || rechecked.start != vad_start
                    || rechecked.end != vad_end
                    || rechecked.generation != vad_gen
                    || !matches!(
                        rechecked.kind,
                        VadKind::Mapped {
                            offset: o,
                            is_image: false,
                            ..
                        } if o == offset
                    )
                    || !inner.has_same_section(rechecked.start, held)
                {
                    return Err(nk_ntabi::nt_err!(STATUS_CONFLICTING_ADDRESSES));
                }
            }
            let Some(&vad) = inner.vad_containing(start) else {
                return Err(nk_ntabi::nt_err!(STATUS_CONFLICTING_ADDRESSES));
            };
            let total_pages = (end - start) / PAGE_SIZE as u64;
            // O(1) lazy whole-VAD commit when committing an entire untouched reserved private VAD.
            if matches!(vad.kind, VadKind::Private)
                && !vad.default_committed
                && vad.committed_pages == 0
                && start == vad.start
                && end == vad.end
            {
                if !inner.try_charge_commit(total_pages) {
                    drop(inner);
                    drop(_held_sec_ref);
                    if super::grow_commit_for(total_pages) {
                        continue;
                    }
                    return Err(nk_ntabi::nt_err!(STATUS_COMMITMENT_LIMIT));
                }
                inner.commit_whole_vad(start, protect, total_pages);
                return Ok((start, end - start));
            }

            // Charge global commit BEFORE allocating any intermediate page tables (`M-01`).
            let to_charge = if matches!(vad.kind, VadKind::Private) {
                let already = count_committed_in_vad(&inner, vad, start, end);
                total_pages.saturating_sub(already)
            } else {
                0
            };
            if to_charge > 0 && !inner.try_charge_commit(to_charge) {
                drop(inner);
                drop(_held_sec_ref);
                if super::grow_commit_for(to_charge) {
                    continue;
                }
                return Err(nk_ntabi::nt_err!(STATUS_COMMITMENT_LIMIT));
            }

            // Pre-allocate intermediate page tables for `[start, end)` before
            // mutating any leaf PTE so an OOM cannot leave a partial commit or
            // wipe already-committed resident pages.
            let mut pt_va = start;
            while pt_va < end {
                if inner.ensure_pt(pt_va).is_err() {
                    inner.uncharge_commit(to_charge);
                    inner.prune_empty_tables(start, pt_va, false);
                    return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
                }
                let next_pt = (pt_va & !0x1F_FFFF).saturating_add(0x20_0000);
                pt_va = next_pt.min(end);
            }
            let mut newly_committed = 0u64;
            let mut flushed = false;
            let mut va = start;
            while va < end {
                let raw = inner.read_pte(va);
                if !is_page_committed(vad, raw) {
                    let sw_pte = match vad.kind {
                        VadKind::Private => UserSwPte::DemandZero { mm_prot }.encode(),
                        VadKind::Mapped { .. } => UserSwPte::Prototype {
                            proto_va: 0,
                            mm_prot,
                        }
                        .encode(),
                    };
                    if inner.write_pte(va, sw_pte).is_err() {
                        inner.uncharge_commit(to_charge.saturating_sub(newly_committed));
                        inner.add_vad_committed_pages(start, newly_committed);
                        if flushed && va > start {
                            arch::flush_tlb_range_in(
                                inner.root(),
                                start,
                                crate::rt::usize_from_u64((va - start) / PAGE_SIZE as u64),
                            );
                        }
                        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
                    }
                    newly_committed += 1;
                } else {
                    // Already committed: Windows updates its protection to `protect`.
                    match protect_one_page(&mut inner, vad, va, mm_prot) {
                        Ok((_, need_flush)) => flushed |= need_flush,
                        Err(st) => {
                            inner.uncharge_commit(to_charge.saturating_sub(newly_committed));
                            inner.add_vad_committed_pages(start, newly_committed);
                            if flushed && va > start {
                                arch::flush_tlb_range_in(
                                    inner.root(),
                                    start,
                                    crate::rt::usize_from_u64((va - start) / PAGE_SIZE as u64),
                                );
                            }
                            return Err(st);
                        }
                    }
                }
                va += PAGE_SIZE as u64;
            }
            if newly_committed < to_charge {
                inner.uncharge_commit(to_charge - newly_committed);
            }
            inner.add_vad_committed_pages(start, newly_committed);
            if flushed {
                arch::flush_tlb_range_in(
                    inner.root(),
                    start,
                    crate::rt::usize_from_u64((end - start) / PAGE_SIZE as u64),
                );
            }
            return Ok((start, end - start));
        }

        // Reserve a brand-new VAD (with optional lazy immediate commit).
        // Note: Windows treats `MEM_COMMIT` with `BaseAddress == 0` as `MEM_RESERVE | MEM_COMMIT`.
        if inner.vad_len() >= MAX_VADS_PER_PROCESS {
            return Err(nk_ntabi::nt_err!(STATUS_COMMITMENT_LIMIT));
        }
        let (start, size) = if req_base == 0 {
            let size = page_up(req_size).ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_4))?;
            let top_down = (alloc_type & MEM_TOP_DOWN) != 0;
            let Some(base) = inner.vad_find_gap(size, align, top_down, min_va, max_va) else {
                return Err(nk_ntabi::nt_err!(STATUS_NO_MEMORY));
            };
            (base, size)
        } else {
            let start = gran_down(req_base);
            let raw_end = req_base
                .checked_add(req_size)
                .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_4))?;
            let end = page_up(raw_end).ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_4))?;
            if start < MIN_USER_VA || end > USER_PROBE_VA || start >= end {
                return Err(nk_ntabi::nt_err!(STATUS_CONFLICTING_ADDRESSES));
            }
            if inner.vad_overlaps(start, end) {
                return Err(nk_ntabi::nt_err!(STATUS_CONFLICTING_ADDRESSES));
            }
            (start, end - start)
        };
        let end = start + size;
        let pages = size / PAGE_SIZE as u64;

        // Enforce global commit limit BEFORE inserting the VAD; untouched pages
        // stay lazy (`default_committed: do_commit`) with zero eager page tables (`M-01`).
        if do_commit && !inner.try_charge_commit(pages) {
            drop(inner);
            drop(_held_sec_ref);
            if super::grow_commit_for(pages) {
                continue;
            }
            return Err(nk_ntabi::nt_err!(STATUS_COMMITMENT_LIMIT));
        }

        let vad = Vad {
            start,
            end,
            protect,
            kind: VadKind::Private,
            committed_pages: if do_commit { pages } else { 0 },
            write_watch: do_write_watch,
            default_committed: do_commit,
            generation: 0,
        };
        let ww_bitmap = if do_write_watch {
            match super::space::WriteWatchBitmap::try_new(start, end) {
                Ok(bm) => Some(bm),
                Err(st) => {
                    if do_commit {
                        inner.uncharge_commit(pages);
                    }
                    return Err(st);
                }
            }
        } else {
            None
        };
        if let Err(e) = inner.insert_private(vad) {
            if do_commit {
                inner.uncharge_commit(pages);
            }
            return Err(match e {
                crate::lib::memory::vad::VadError::NoMemory => {
                    nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES)
                }
                _ => nk_ntabi::nt_err!(STATUS_CONFLICTING_ADDRESSES),
            });
        }
        if let Some(bm) = ww_bitmap {
            inner.write_watch.insert(start, bm);
        }
        return Ok((start, size));
    }
    Err(nk_ntabi::nt_err!(STATUS_COMMITMENT_LIMIT))
}

/// Kernel-internal private VM allocation in the currently attached process.
pub(crate) fn allocate_in_current_process(
    req_base: u64,
    req_size: u64,
    allocation_type: u32,
    protect: u32,
) -> Result<(u64, u64), NtError> {
    let target = TargetProcess::current();
    let max_va = zero_bits_ceiling(0)?;
    allocate_vm(
        &target,
        req_base,
        req_size,
        allocation_type,
        protect,
        MIN_USER_VA,
        max_va,
        ALLOC_GRANULARITY,
    )
}

/// Core of `NtAllocateVirtualMemory` / `NtAllocateVirtualMemoryEx` operating on
/// already-captured parameters.
#[allow(clippy::too_many_arguments)]
pub(super) fn allocate_virtual_memory_core(
    rq: &Requestor<'_>,
    process_handle: nk_ntabi::ob::Handle,
    req_base: u64,
    req_size: u64,
    allocation_type: u32,
    protect: u32,
    min_va: u64,
    max_va: u64,
    align: u64,
    name_tag: &'static str,
) -> Result<(u64, u64), NtError> {
    let target = TargetProcess::resolve::<process::ProcessVmOperation>(rq, process_handle)?;
    match allocate_vm(
        &target,
        req_base,
        req_size,
        allocation_type,
        protect,
        min_va,
        max_va,
        align,
    ) {
        Ok(res) => Ok(res),
        Err(st) => {
            if crate::debug::trace_miss() && !rq.is_user() {
                kprintln!(
                    "mm-miss: {name_tag}(base={req_base:#x} sz={req_size:#x} type={allocation_type:#x} prot={protect:#x}) -> {:#x}",
                    st.as_raw()
                );
            }
            Err(st)
        }
    }
}

/// Zero PTEs across `[start, end)` of a private VAD using the subtree-skipping
/// range walker, shoot down TLBs, free resident frames and swap slots, and
/// optionally mark `[start, end)` with `UserSwPte::Decommitted` (for partial
/// `MEM_DECOMMIT` inside a `default_committed` VAD) or prune emptied user page
/// tables. When `mark_decommitted` is true, page tables for `[start, end)` are
/// pre-allocated before any PTE is cleared so OOM fails cleanly without losing
/// decommit markers or drifting commit accounting.
fn decommit_private_range(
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

/// [`NtFreeVirtualMemory`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntfreevirtualmemory).
/// Kernel-internal private VM free/decommit in the currently attached process.
pub(crate) fn free_in_current_process(
    req_base: u64,
    req_size: u64,
    free_type: u32,
) -> Result<(u64, u64), NtError> {
    if free_type != MEM_DECOMMIT && free_type != MEM_RELEASE {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_4));
    }
    let target = TargetProcess::current();
    free_vm(&target, req_base, req_size, free_type)
}

/// Core of `NtFreeVirtualMemory` on already-captured parameters.
pub(super) fn free_virtual_memory_core(
    rq: &Requestor<'_>,
    process_handle: nk_ntabi::ob::Handle,
    req_base: u64,
    req_size: u64,
    free_type: u32,
) -> Result<(u64, u64), NtError> {
    if free_type != MEM_DECOMMIT && free_type != MEM_RELEASE {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_4));
    }
    let target = TargetProcess::resolve::<process::ProcessVmOperation>(rq, process_handle)?;
    free_vm(&target, req_base, req_size, free_type)
}

fn free_vm(
    target: &TargetProcess<'_>,
    req_base: u64,
    req_size: u64,
    free_type: u32,
) -> Result<(u64, u64), NtError> {
    let space = target.space()?;

    let start = page_down(req_base);
    let mut inner = space.lock();
    if inner.is_closing() {
        return Err(nk_ntabi::nt_err!(STATUS_PROCESS_IS_TERMINATING));
    }
    let Some(vad) = inner.vad_containing(start).copied() else {
        return Err(nk_ntabi::nt_err!(STATUS_MEMORY_NOT_ALLOCATED));
    };
    if !matches!(vad.kind, VadKind::Private) {
        return Err(nk_ntabi::nt_err!(STATUS_UNABLE_TO_FREE_VM));
    }

    let (out_base, out_size) = if free_type == MEM_RELEASE {
        if req_size == 0 {
            if start != vad.start {
                return Err(nk_ntabi::nt_err!(STATUS_FREE_VM_NOT_AT_BASE));
            }
            if inner.is_secured(vad.start, vad.end) {
                return Err(nk_ntabi::nt_err!(STATUS_UNABLE_TO_FREE_VM));
            }
            let decommitted = decommit_private_range(&mut inner, vad, vad.start, vad.end, false)?;
            inner.clear_locks_in(vad.start, vad.end);
            inner.write_watch.remove(&vad.start);
            inner.remove_private(vad.start);
            inner.uncharge_commit(decommitted);
            (vad.start, vad.len())
        } else {
            let Some(end) = req_base.checked_add(req_size).and_then(page_up) else {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_3));
            };
            if end > vad.end {
                return Err(nk_ntabi::nt_err!(STATUS_UNABLE_TO_FREE_VM));
            }
            if inner.is_secured(start, end) {
                return Err(nk_ntabi::nt_err!(STATUS_UNABLE_TO_FREE_VM));
            }
            // Splitting a private VAD in the middle adds one net VAD entry;
            // verify capacity, reserve the extra VAD slot, and pre-allocate any
            // split write-watch bitmaps before mutating PTEs or the VAD tree.
            if start > vad.start && end < vad.end {
                if inner.vad_len() >= MAX_VADS_PER_PROCESS {
                    return Err(nk_ntabi::nt_err!(STATUS_COMMITMENT_LIMIT));
                }
                if inner.vad_try_reserve(1).is_err() {
                    return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
                }
            }
            let (prefix_ww, suffix_ww) = if let Some(old_bm) = inner.write_watch.get(&vad.start) {
                let p = if start > vad.start {
                    Some(old_bm.try_slice(vad.start, start)?)
                } else {
                    None
                };
                let s = if end < vad.end {
                    Some(old_bm.try_slice(end, vad.end)?)
                } else {
                    None
                };
                (p, s)
            } else {
                (None, None)
            };
            let decommitted = decommit_private_range(&mut inner, vad, start, end, false)?;
            inner.clear_locks_in(start, end);
            inner.write_watch.remove(&vad.start);
            let prefix_committed = if start > vad.start {
                count_committed_in_vad(&inner, vad, vad.start, start)
            } else {
                0
            };
            let suffix_committed = if end < vad.end {
                count_committed_in_vad(&inner, vad, end, vad.end)
            } else {
                0
            };
            // Capacity was pre-reserved above so `split_private` is total here.
            if inner
                .split_private(vad.start, start, end, prefix_committed, suffix_committed)
                .is_err()
            {
                return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
            }
            if let Some(bm) = prefix_ww {
                inner.write_watch.insert(vad.start, bm);
            }
            if let Some(bm) = suffix_ww {
                inner.write_watch.insert(end, bm);
            }
            inner.uncharge_commit(decommitted);
            (start, end - start)
        }
    } else {
        // MEM_DECOMMIT: `req_size == 0` decommits from `start` through `vad.end`.
        let end = if req_size == 0 {
            vad.end
        } else {
            let Some(e) = req_base.checked_add(req_size).and_then(page_up) else {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_3));
            };
            if e > vad.end {
                return Err(nk_ntabi::nt_err!(STATUS_UNABLE_TO_FREE_VM));
            }
            e
        };
        if inner.is_secured(start, end) {
            return Err(nk_ntabi::nt_err!(STATUS_UNABLE_TO_FREE_VM));
        }
        let whole_vad = start == vad.start && end == vad.end;
        let mark_decommitted = vad.default_committed && !whole_vad;
        let decommitted = decommit_private_range(&mut inner, vad, start, end, mark_decommitted)?;
        inner.clear_locks_in(start, end);
        if let Some(bm) = inner.write_watch.get_mut(&vad.start) {
            bm.clear_range(start, end);
        }
        if whole_vad {
            inner.decommit_whole_vad(start);
        } else {
            inner.sub_vad_committed_pages(start, decommitted);
        }
        inner.uncharge_commit(decommitted);
        (start, end - start)
    };
    drop(inner);
    Ok((out_base, out_size))
}

/// Core of `NtProtectVirtualMemory`: update protections and return
/// `(aligned_base, aligned_size, old_protect)`.
pub(super) fn protect_virtual_memory_core(
    rq: &Requestor<'_>,
    process_handle: nk_ntabi::ob::Handle,
    req_base: u64,
    req_size: u64,
    new_protect: u32,
) -> Result<(u64, u64, u32), NtError> {
    if req_size == 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_3));
    }
    let Some(new_mm) = win32_to_mm(new_protect) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PAGE_PROTECTION));
    };
    let start = page_down(req_base);
    let Some(raw_end) = req_base.checked_add(req_size) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_3));
    };
    let Some(end) = page_up(raw_end) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_3));
    };
    let target = TargetProcess::resolve::<process::ProcessVmOperation>(rq, process_handle)?;
    let space = target.space()?;

    let mut inner = space.lock();
    if inner.torn_down {
        return Err(nk_ntabi::nt_err!(STATUS_PROCESS_IS_TERMINATING));
    }
    let Some(&vad) = inner.vad_containing(start) else {
        return Err(nk_ntabi::nt_err!(STATUS_CONFLICTING_ADDRESSES));
    };
    if end > vad.end {
        return Err(nk_ntabi::nt_err!(STATUS_CONFLICTING_ADDRESSES));
    }
    if !super::view::section_protect_allows(&inner, vad, new_protect) {
        return Err(nk_ntabi::nt_err!(STATUS_SECTION_PROTECTION));
    }
    if inner.protect_blocked_by_secure(start, end, new_protect) {
        return Err(nk_ntabi::nt_err!(STATUS_CONFLICTING_ADDRESSES));
    }
    // Verify every page in the range is committed before mutating any PTE.
    if vad.default_committed {
        let arch_pt = arch::pt_arch();
        let mut all_committed = true;
        inner.walk_ptes(start, end, |_, slot| {
            let raw = slot.load(core::sync::atomic::Ordering::Relaxed);
            if !arch_pt.present(raw) && matches!(UserSwPte::decode(raw), UserSwPte::Decommitted) {
                all_committed = false;
                return false;
            }
            true
        });
        if !all_committed {
            return Err(nk_ntabi::nt_err!(STATUS_NOT_COMMITTED));
        }
    } else {
        let mut check = start;
        while check < end {
            if !is_page_committed_at(&inner, vad, check, inner.read_pte(check)) {
                return Err(nk_ntabi::nt_err!(STATUS_NOT_COMMITTED));
            }
            check += PAGE_SIZE as u64;
        }
    }

    let mut first_old = 0u32;
    let mut flushed = false;
    let mut va = start;
    while va < end {
        let (old_w32, need_flush) = match protect_one_page(&mut inner, vad, va, new_mm) {
            Ok(v) => v,
            Err(st) => {
                if flushed && va > start {
                    arch::flush_tlb_range_in(
                        inner.root(),
                        start,
                        crate::rt::usize_from_u64((va - start) / PAGE_SIZE as u64),
                    );
                }
                return Err(st);
            }
        };
        if va == start {
            first_old = old_w32;
        }
        flushed |= need_flush;
        va += PAGE_SIZE as u64;
    }
    if flushed {
        arch::flush_tlb_range_in(
            inner.root(),
            start,
            crate::rt::usize_from_u64((end - start) / PAGE_SIZE as u64),
        );
    }
    drop(inner);

    Ok((start, end - start, first_old))
}

/// Query `MEMORY_BASIC_INFORMATION` at page-aligned `va` in `space`.
pub(super) fn query_basic_info(space: &AddressSpace, va: u64) -> MEMORY_BASIC_INFORMATION {
    let inner = space.read();
    if (KUSD_WINDOW_START..KUSD_PAGE_END).contains(&va) {
        // Only the first 4 KiB page of the 64 KiB KUSD window is mapped
        // read-only; the remaining 60 KiB stay reserved/inaccessible (`M-07`).
        MEMORY_BASIC_INFORMATION {
            BaseAddress: va,
            AllocationBase: KUSD_WINDOW_START,
            AllocationProtect: protect::PAGE_READONLY,
            PartitionId: 0,
            _pad0: 0,
            RegionSize: KUSD_PAGE_END - va,
            State: MEM_COMMIT,
            Protect: protect::PAGE_READONLY,
            Type: protect::MEM_PRIVATE,
            _pad1: 0,
        }
    } else if (KUSD_PAGE_END..KUSD_WINDOW_END).contains(&va) {
        MEMORY_BASIC_INFORMATION {
            BaseAddress: va,
            AllocationBase: KUSD_WINDOW_START,
            AllocationProtect: PAGE_NOACCESS,
            PartitionId: 0,
            _pad0: 0,
            RegionSize: KUSD_WINDOW_END - va,
            State: MEM_RESERVE,
            Protect: 0,
            Type: protect::MEM_PRIVATE,
            _pad1: 0,
        }
    } else if let Some(&vad) = inner.vad_containing(va) {
        let (state, prot) = pte_state_and_protect(&inner, vad, va, inner.read_pte(va));
        let uniform_zero = !matches!(vad.kind, VadKind::Mapped { is_image: true, .. });
        let default_zero = uniform_zero.then(|| pte_state_and_protect(&inner, vad, va, 0));
        let mut end = va + PAGE_SIZE as u64;
        while end < vad.end {
            if default_zero == Some((state, prot)) {
                // Skip empty page-table subtrees in O(1) (`M-02`).
                match inner.find_first_nonzero_pte(end, vad.end) {
                    Some(next_nz) => {
                        let (s2, p2) =
                            pte_state_and_protect(&inner, vad, next_nz, inner.read_pte(next_nz));
                        if s2 != state || p2 != prot {
                            end = next_nz;
                            break;
                        }
                        end = next_nz + PAGE_SIZE as u64;
                        continue;
                    }
                    None => {
                        end = vad.end;
                        break;
                    }
                }
            }
            let (s2, p2) = pte_state_and_protect(&inner, vad, end, inner.read_pte(end));
            if s2 != state || p2 != prot {
                break;
            }
            end += PAGE_SIZE as u64;
        }
        MEMORY_BASIC_INFORMATION {
            BaseAddress: va,
            AllocationBase: vad.start,
            AllocationProtect: vad.protect,
            PartitionId: 0,
            _pad0: 0,
            RegionSize: end - va,
            State: state,
            Protect: prot,
            Type: vad.kind.mem_type(),
            _pad1: 0,
        }
    } else {
        // Free region up to the next VAD, KUSD window, or USER_PROBE_VA.
        let mut end = inner.vad_next(va).map_or(USER_PROBE_VA, |next| next.start);
        if va < KUSD_WINDOW_START && KUSD_WINDOW_START < end {
            end = KUSD_WINDOW_START;
        }
        MEMORY_BASIC_INFORMATION {
            BaseAddress: va,
            AllocationBase: 0,
            AllocationProtect: 0,
            PartitionId: 0,
            _pad0: 0,
            RegionSize: end - va,
            State: MEM_FREE,
            Protect: PAGE_NOACCESS,
            Type: 0,
            _pad1: 0,
        }
    }
}

/// Query `MEMORY_REGION_INFORMATION` at page-aligned `va` in `space`.
pub(super) fn query_region_info(
    space: &AddressSpace,
    va: u64,
) -> Result<MEMORY_REGION_INFORMATION, NtError> {
    let inner = space.read();
    let Some(vad) = inner.vad_containing(va) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_ADDRESS));
    };
    Ok(MEMORY_REGION_INFORMATION {
        AllocationBase: vad.start,
        AllocationProtect: vad.protect,
        RegionType: if matches!(vad.kind, VadKind::Private) {
            1 // Private
        } else {
            2 // MappedDataFile
        },
        RegionSize: vad.len(),
        CommitSize: vad.committed_pages * PAGE_SIZE as u64,
        PartitionId: 0,
        NodePreference: 0,
    })
}

/// Fill `MemoryWorkingSetExInformation` entries in-place on `raw`.
pub(super) fn fill_working_set_ex(space: &AddressSpace, raw: &mut [u8]) {
    const ENTRY_SZ: usize = 16;
    let arch_pt = arch::pt_arch();
    let guard = space.read();
    for chunk in raw.as_chunks_mut::<ENTRY_SZ>().0 {
        let entry_va = u64::from_le_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
        let pva = page_down(entry_va);
        let attrs = if pva < USER_PROBE_VA {
            let pte = guard.read_pte(pva);
            u64::from(arch_pt.present(pte))
        } else {
            0
        };
        chunk[8..16].copy_from_slice(&attrs.to_le_bytes());
    }
}

/// Query `MEMORY_IMAGE_INFORMATION` at page-aligned `va` in `space`.
pub(super) fn query_image_info(
    space: &AddressSpace,
    va: u64,
) -> Result<nk_ntabi::mm::MEMORY_IMAGE_INFORMATION, NtError> {
    let inner = space.read();
    let Some(vad) = inner.vad_containing(va).copied() else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_ADDRESS));
    };
    drop(inner);
    if !matches!(vad.kind, VadKind::Mapped { is_image: true, .. }) {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_ADDRESS));
    }
    Ok(nk_ntabi::mm::MEMORY_IMAGE_INFORMATION {
        ImageBase: vad.start,
        SizeOfImage: vad.len(),
        ImageFlags: 0,
        _pad0: 0,
    })
}

/// Query the mapped filename UTF-16 units at page-aligned `va` in `space`.
pub(super) fn query_mapped_filename(
    space: &AddressSpace,
    va: u64,
) -> Result<alloc::vec::Vec<u16>, NtError> {
    let inner = space.read();
    inner
        .vad_containing(va)
        .copied()
        .and_then(|vad| super::view::mapped_filename(&inner, vad))
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_ADDRESS))
}

/// Lock (`lock == true`) or unlock (`lock == false`) a committed user virtual
/// range in `target`'s working set, returning `(aligned_base, aligned_size)`.
pub(super) fn lock_or_unlock_range_core(
    target: &TargetProcess<'_>,
    raw_base: u64,
    raw_size: u64,
    map_type: u32,
    lock: bool,
) -> Result<(u64, u64), NtError> {
    const MAP_PROCESS: u32 = 1;
    const MAP_SYSTEM: u32 = 2;

    if raw_size == 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let start = raw_base & !PAGE_MASK;
    let Some(raw_end) = raw_base.checked_add(raw_size) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    };
    let Some(end) = raw_end.checked_next_multiple_of(PAGE_SIZE as u64) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    };
    if start < MIN_USER_VA || end > USER_PROBE_VA || start >= end {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let space = target.space()?;
    let arch_pt = arch::pt_arch();
    let max_locked = if (map_type & MAP_SYSTEM) != 0 {
        ((super::total_usable_frames() / 2) as usize).max(MAX_PROCESS_LOCKED_PAGES)
    } else {
        MAX_PROCESS_LOCKED_PAGES
    };
    if lock {
        // Check working-set lock quota upfront before faulting in huge ranges (`M-03`).
        {
            let inner = space.read();
            if inner.torn_down {
                return Err(nk_ntabi::nt_err!(STATUS_PROCESS_IS_TERMINATING));
            }
            let pages_req = crate::rt::usize_from_u64((end - start) / PAGE_SIZE as u64);
            if pages_req > max_locked {
                return Err(nk_ntabi::nt_err!(STATUS_WORKING_SET_QUOTA));
            }
            let already_locked = inner.locked_pages.range(start..end).count();
            let new_entries = pages_req.saturating_sub(already_locked);
            if inner.locked_pages.len().saturating_add(new_entries) > max_locked {
                return Err(nk_ntabi::nt_err!(STATUS_WORKING_SET_QUOTA));
            }
        }
        // Fault in every committed page in `[start, end)` and verify residency
        // atomically under `space.lock()` before committing lock flags so no
        // demand-zero, paged-out, or inaccessible page can be marked locked.
        let mut locked = false;
        for _ in 0..8 {
            let mut fault_va: Option<u64> = None;
            {
                let mut inner = space.lock();
                if inner.torn_down {
                    return Err(nk_ntabi::nt_err!(STATUS_PROCESS_IS_TERMINATING));
                }
                let pages_req = crate::rt::usize_from_u64((end - start) / PAGE_SIZE as u64);
                let already_locked = inner.locked_pages.range(start..end).count();
                let new_entries = pages_req.saturating_sub(already_locked);
                if inner.locked_pages.len().saturating_add(new_entries) > max_locked {
                    return Err(nk_ntabi::nt_err!(STATUS_WORKING_SET_QUOTA));
                }
                let mut va = start;
                while va < end {
                    let Some(&vad) = inner.vad_containing(va) else {
                        return Err(nk_ntabi::nt_err!(STATUS_NOT_COMMITTED));
                    };
                    let pte = inner.read_pte(va);
                    if !is_page_committed(vad, pte) {
                        return Err(nk_ntabi::nt_err!(STATUS_NOT_COMMITTED));
                    }
                    if !arch_pt.present(pte) {
                        fault_va = Some(va);
                        break;
                    }
                    va += PAGE_SIZE as u64;
                }
                if fault_va.is_none() {
                    let mut va = start;
                    while va < end {
                        let entry = inner.locked_pages.entry(va).or_default();
                        if (map_type & MAP_PROCESS) != 0 {
                            entry.process = true;
                        }
                        if (map_type & MAP_SYSTEM) != 0 {
                            entry.system_count = entry.system_count.saturating_add(1);
                        }
                        va += PAGE_SIZE as u64;
                    }
                    locked = true;
                }
            }
            if locked {
                break;
            }
            if let Some(mut va) = fault_va {
                while va < end {
                    let need_fault = {
                        let inner = space.lock();
                        if inner.torn_down {
                            return Err(nk_ntabi::nt_err!(STATUS_PROCESS_IS_TERMINATING));
                        }
                        let Some(&vad) = inner.vad_containing(va) else {
                            return Err(nk_ntabi::nt_err!(STATUS_NOT_COMMITTED));
                        };
                        let pte = inner.read_pte(va);
                        if !is_page_committed(vad, pte) {
                            return Err(nk_ntabi::nt_err!(STATUS_NOT_COMMITTED));
                        }
                        !arch_pt.present(pte)
                    };
                    if need_fault {
                        match resolve_in_space(space, va, Access::Read, false) {
                            UserFault::Resolved => {}
                            UserFault::GuardViolation | UserFault::StackOverflow => {
                                return Err(nk_ntabi::nt_err!(STATUS_GUARD_PAGE_VIOLATION));
                            }
                            UserFault::AccessViolation | UserFault::NotUser => {
                                return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
                            }
                            UserFault::InPageError(st) => return Err(st),
                        }
                    }
                    va += PAGE_SIZE as u64;
                }
            }
        }
        if !locked {
            return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
        }
    } else {
        let mut inner = space.lock();
        if inner.torn_down {
            return Err(nk_ntabi::nt_err!(STATUS_PROCESS_IS_TERMINATING));
        }
        let mut va = start;
        while va < end {
            let Some(&vad) = inner.vad_containing(va) else {
                return Err(nk_ntabi::nt_err!(STATUS_NOT_COMMITTED));
            };
            if !is_page_committed(vad, inner.read_pte(va)) {
                return Err(nk_ntabi::nt_err!(STATUS_NOT_COMMITTED));
            }
            let state = inner.locked_pages.get(&va).copied().unwrap_or_default();
            if ((map_type & MAP_PROCESS) != 0 && !state.process)
                || ((map_type & MAP_SYSTEM) != 0 && state.system_count == 0)
            {
                return Err(nk_ntabi::nt_err!(STATUS_NOT_LOCKED));
            }
            va += PAGE_SIZE as u64;
        }
        let mut va = start;
        while va < end {
            if let Some(state) = inner.locked_pages.get_mut(&va) {
                if (map_type & MAP_PROCESS) != 0 {
                    state.process = false;
                }
                if (map_type & MAP_SYSTEM) != 0 {
                    state.system_count = state.system_count.saturating_sub(1);
                }
                if !state.is_locked() {
                    inner.locked_pages.remove(&va);
                }
            }
            va += PAGE_SIZE as u64;
        }
    }

    Ok((start, end - start))
}

/// Arm write-watch tracking directly on one present leaf PTE `slot` (clears
/// hardware dirty on x86-64 via atomic `fetch_and` observing its exact previous
/// value, or transitions to `AP_RO | WW` via Break-Before-Make on arm64,
/// `M-12`). Returns `(was_dirty, needs_tlb_flush)`.
fn arm_write_watch_slot(
    root: Pa,
    slot: &core::sync::atomic::AtomicU64,
    va: u64,
    pte: u64,
) -> (bool, bool) {
    use core::sync::atomic::Ordering;
    let arch_pt = arch::pt_arch();
    let armed = arch_pt.arm_write_watch(pte);
    if armed == pte {
        return (arch_pt.dirty(pte), false);
    }
    let set_bits = armed & !pte;
    let clear_bits = pte & !armed;
    let (was_dirty, need_flush) = if set_bits == 0 {
        let prev = slot.fetch_and(!clear_bits, Ordering::AcqRel);
        (arch_pt.dirty(prev), true)
    } else if arch::REQUIRES_BBM && arch_pt.present(armed) {
        let prev = slot.swap(0, Ordering::AcqRel);
        if arch_pt.present(prev) {
            arch::flush_tlb_page_in(root, va);
        }
        slot.store(armed, Ordering::Release);
        arch::mapping_sync();
        (arch_pt.dirty(prev), false)
    } else {
        let prev = slot.swap(armed, Ordering::AcqRel);
        (arch_pt.dirty(prev), true)
    };
    if was_dirty {
        super::pfn::discard_private_swap_slot(arch_pt.addr(pte).pfn());
    }
    (was_dirty, need_flush)
}

/// Core of `NtGetWriteWatch`: harvest dirty pages (optionally re-arming) up to
/// `capacity` entries and return their base addresses.
pub(super) fn get_write_watch_core(
    rq: &Requestor<'_>,
    process_handle: nk_ntabi::ob::Handle,
    reset: bool,
    base_address: UserVa,
    region_size: usize,
    capacity: usize,
) -> Result<alloc::vec::Vec<u64>, NtError> {
    let target = TargetProcess::resolve::<process::ProcessVmOperation>(rq, process_handle)?;
    let req_base = base_address.addr() as u64;
    let start = page_down(req_base);
    let Some(end) = req_base.checked_add(region_size as u64).and_then(page_up) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_4));
    };
    if start < MIN_USER_VA || end > USER_PROBE_VA || start >= end {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let space = target.space()?;
    let arch_pt = arch::pt_arch();
    let mut inner = space.lock();
    if inner.torn_down {
        return Err(nk_ntabi::nt_err!(STATUS_PROCESS_IS_TERMINATING));
    }
    let Some(&vad) = inner.vad_containing(start) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    };
    if end > vad.end || !vad.write_watch {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    // Harvest dirty pages and, when resetting, re-arm write-watch tracking
    // across `[start, end)` using the subtree-skipping range walker (`M-02`, `M-12`).
    let root = inner.root();
    let mut tlb = super::TlbBatch::for_space(root);
    let vad_start = vad.start;
    inner.walk_ptes_with_write_watch(vad_start, start, end, |va, slot, bm| {
        let pte = slot.load(core::sync::atomic::Ordering::Relaxed);
        if arch_pt.present(pte) {
            if reset {
                let (was_dirty, need_flush) = arm_write_watch_slot(root, slot, va, pte);
                if was_dirty && let Some(b) = bm {
                    b.mark(va);
                }
                if need_flush {
                    tlb.note_page(va);
                }
            } else if arch_pt.dirty(pte)
                && let Some(b) = bm
            {
                b.mark(va);
            }
        }
        true
    });
    drop(tlb);
    if let Some(bm) = inner.write_watch.get_mut(&vad.start) {
        Ok(bm.collect(start, end, capacity, reset)?)
    } else {
        Ok(alloc::vec::Vec::new())
    }
}

/// [`NtResetWriteWatch`](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-resetwritewatch):
/// reset the write-tracking state for pages in `[base_address, base_address + region_size)`.
pub(super) fn reset_write_watch(
    rq: &Requestor<'_>,
    process_handle: nk_ntabi::ob::Handle,
    base_address: UserVa,
    region_size: usize,
) -> NtResult {
    if region_size == 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_3));
    }
    let target = TargetProcess::resolve::<process::ProcessVmOperation>(rq, process_handle)?;
    let req_base = base_address.addr() as u64;
    let start = page_down(req_base);
    let Some(end) = req_base.checked_add(region_size as u64).and_then(page_up) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_3));
    };
    if start < MIN_USER_VA || end > USER_PROBE_VA || start >= end {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let space = target.space()?;
    let arch_pt = arch::pt_arch();
    let mut inner = space.lock();
    if inner.torn_down {
        return Err(nk_ntabi::nt_err!(STATUS_PROCESS_IS_TERMINATING));
    }
    let Some(&vad) = inner.vad_containing(start) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    };
    if end > vad.end || !vad.write_watch {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let root = inner.root();
    let mut tlb = super::TlbBatch::for_space(root);
    inner.walk_ptes(start, end, |va, slot| {
        let pte = slot.load(core::sync::atomic::Ordering::Relaxed);
        if arch_pt.present(pte) {
            let (_, need_flush) = arm_write_watch_slot(root, slot, va, pte);
            if need_flush {
                tlb.note_page(va);
            }
        }
        true
    });
    drop(tlb);
    if let Some(bm) = inner.write_watch.get_mut(&vad.start) {
        bm.clear_range(start, end);
    }
    Ok(NtSuccess::SUCCESS)
}

/// Core of `NtOpenPartition`: create a `PARTITION_TYPE` object and reserve a handle.
pub(super) fn open_partition_core(
    rq: &Requestor<'_>,
    desired_access: u32,
    kernel_h: bool,
) -> Result<handle::PendingHandle, NtError> {
    let Some(part) = crate::object::object::create_in_place(crate::object::object::InitValue(
        crate::object::object::PartitionBody::zeroed(),
    )) else {
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
    };
    crate::object::handle::PendingHandle::reserve_typed(
        &part,
        desired_access,
        crate::lib::object::handles::Attributes::default(),
        crate::object::handle::is_kernel_handle_open(
            rq,
            if kernel_h {
                crate::object::handle::OBJ_KERNEL_HANDLE
            } else {
                0
            },
        ),
    )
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
fn resolve_in_space(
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

/// `NtFlushInstructionCache`: synchronize instruction and data caches for
/// `[base_address, base_address + length)` in `process_handle` (`ARCH-C4`).
pub(crate) fn flush_instruction_cache(
    rq: &Requestor<'_>,
    process_handle: nk_ntabi::ob::Handle,
    base_address: UserVa,
    length: usize,
) -> NtResult {
    use crate::lib::memory::pt::Arch;
    let target = TargetProcess::resolve::<process::ProcessVmWrite>(rq, process_handle)?;
    if base_address.is_null() || length == 0 {
        crate::arch::flush_icache_all();
        return Ok(NtSuccess::SUCCESS);
    }
    let start = base_address.addr() as u64;
    let Some(end) = start.checked_add(length as u64) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    };
    if !super::is_user_range(base_address.addr(), length) {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
    }
    if let Ok(space) = target.space() {
        let arch_pt = crate::arch::pt_arch();
        let page_size = PAGE_SIZE as u64;
        let guard = space.read();
        let mut va = start & !(page_size - 1);
        while va < end {
            let pte = guard.read_pte(va);
            if arch_pt.present(pte) {
                let pa = arch_pt.addr(pte);
                let lo = va.max(start) - va;
                let hi = (va + page_size).min(end) - va;
                let kva = phys_to_virt(pa.saturating_add(lo));
                crate::arch::sync_icache(kva.addr(), crate::rt::usize_from_u64(hi - lo));
            }
            va = va.saturating_add(page_size);
        }
    } else {
        crate::arch::flush_icache_all();
    }
    Ok(NtSuccess::SUCCESS)
}

/// Validate partition handles for `NtManagePartition`.
pub(super) fn validate_manage_partition(
    rq: &Requestor<'_>,
    target_handle: nk_ntabi::ob::Handle,
    source_handle: nk_ntabi::ob::Handle,
    partition_information_class: u32,
) -> NtResult {
    const MAX_PARTITION_INFO_CLASS: u32 = 13;
    let is_partition_pseudo = |h: nk_ntabi::ob::Handle| {
        let raw = h.as_usize();
        raw == usize::MAX || raw == usize::MAX - 1
    };
    if partition_information_class > MAX_PARTITION_INFO_CLASS {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS));
    }
    let is_query = matches!(partition_information_class, 0 | 5 | 7);
    if !target_handle.is_null() && !is_partition_pseudo(target_handle) {
        if is_query {
            crate::object::handle::lookup::<
                crate::object::object::PartitionBody,
                crate::object::object::PartitionQueryAccess,
            >(target_handle, rq)?;
        } else {
            crate::object::handle::lookup::<
                crate::object::object::PartitionBody,
                crate::object::object::PartitionModifyAccess,
            >(target_handle, rq)?;
        }
    }
    if !source_handle.is_null() && !is_partition_pseudo(source_handle) {
        crate::object::handle::lookup::<
            crate::object::object::PartitionBody,
            crate::object::object::PartitionQueryAccess,
        >(source_handle, rq)?;
    }
    Ok(NtSuccess::SUCCESS)
}
