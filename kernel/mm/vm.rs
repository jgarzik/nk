//! User-mode virtual memory manager: `NtAllocateVirtualMemory(Ex)`,
//! `NtFreeVirtualMemory`, `NtProtectVirtualMemory`, `NtQueryVirtualMemory`,
//! `NtSetInformationVirtualMemory`, `NtReadVirtualMemory`,
//! `NtWriteVirtualMemory`, and user-mode page-fault resolution (demand-zero,
//! copy-on-write, one-shot `PAGE_GUARD`, and automatic user stack growth).

#![allow(non_snake_case)]

use super::space::{AddressSpace, AddressSpaceInner, valid_user_pte};
use super::{PAGE_SIZE, alloc_frames, free_frames, phys_to_virt};
use crate::arch;
use crate::ke::thread;
use crate::ob::{handle, object};
use crate::ps::process;
use crate::svc::capture;
use core::ffi::c_void;
use nk_mm::protect::{
    self, MEM_COMMIT, MEM_DECOMMIT, MEM_FREE, MEM_LARGE_PAGES, MEM_RELEASE, MEM_RESERVE, MEM_RESET,
    MEM_TOP_DOWN, MEM_WRITE_WATCH, MM_PROT_EMPTY, MM_PROT_EXECUTE, MM_PROT_EXECUTE_READ,
    MM_PROT_EXECUTE_READWRITE, MM_PROT_EXECUTE_WRITECOPY, MM_PROT_GUARD, MM_PROT_NOACCESS,
    MM_PROT_READONLY, MM_PROT_READWRITE, MM_PROT_WRITECOPY, PAGE_NOACCESS, mm_break_cow, mm_is_cow,
    mm_is_guard, mm_to_user_hw, mm_to_win32, user_hw_to_mm, win32_to_mm,
};
use nk_mm::pt::Arch;
use nk_mm::pte::{Access, UserSwPte};
use nk_mm::vad::{
    ALLOC_GRANULARITY, KUSD_WINDOW_END, KUSD_WINDOW_START, MIN_USER_VA, USER_PROBE_VA, Vad, VadKind,
};
use nk_ntabi::mm::{
    MEM_ADDRESS_REQUIREMENTS, MEM_EXTENDED_PARAMETER, MEM_EXTENDED_PARAMETER_ADDRESS_REQUIREMENTS,
    MEMORY_BASIC_INFORMATION, MEMORY_BASIC_INFORMATION_CLASS, MEMORY_IMAGE_INFORMATION_CLASS,
    MEMORY_MAPPED_FILENAME_INFORMATION_CLASS, MEMORY_RANGE_ENTRY, MEMORY_REGION_INFORMATION,
    MEMORY_REGION_INFORMATION_CLASS, VM_CFG_CALL_TARGET_INFORMATION, VM_PREFETCH_INFORMATION,
};
use nk_ntabi::status::*;
use nk_ntabi::thread as thread_layout;

const PAGE_MASK: u64 = PAGE_SIZE as u64 - 1;
const GRAN_MASK: u64 = ALLOC_GRANULARITY - 1;
/// Exclusive end of the single mapped `KUSER_SHARED_DATA` 4 KiB page (`M-07`);
/// the remaining 60 KiB up to `KUSD_WINDOW_END` stay reserved/inaccessible.
const KUSD_PAGE_END: u64 = KUSD_WINDOW_START + PAGE_SIZE as u64;
/// Per-process VAD count quota (`M-03`).
pub(super) const MAX_VADS_PER_PROCESS: usize = 65_536;
/// Default per-process `VirtualLock` (`MAP_PROCESS`) working-set quota in pages (`M-03`).
const MAX_PROCESS_LOCKED_PAGES: usize = 256;

/// Process access rights required by VM services.
const PROCESS_VM_OPERATION: u32 = 0x0008;
const PROCESS_VM_READ: u32 = 0x0010;
const PROCESS_VM_WRITE: u32 = 0x0020;
const PROCESS_QUERY_INFORMATION: u32 = 0x0400;

/// Offsets into user-mode `TEB` (`_NT_TIB` + `DeallocationStack`), verified in `ntdll.x64.pdb`.
const TEB_STACK_BASE: u64 = 0x0008;
const TEB_STACK_LIMIT: u64 = 0x0010;
const TEB_DEALLOCATION_STACK: u64 = 0x1478;

/// Outcome of resolving a page fault on a user-mode virtual address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserFault {
    /// Page is now valid and satisfies the faulting access; resume execution.
    Resolved,
    /// Non-stack `PAGE_GUARD` was cleared; raise `STATUS_GUARD_PAGE_VIOLATION`.
    GuardViolation,
    /// Stack guard hit the bottom of the stack VAD; raise `STATUS_STACK_OVERFLOW`.
    StackOverflow,
    /// Invalid or forbidden access; raise `STATUS_ACCESS_VIOLATION`.
    AccessViolation,
    /// Backing I/O or memory allocation failed; raise `STATUS_IN_PAGE_ERROR`.
    InPageError(NTSTATUS),
    /// Current process has no user `AddressSpace` (System process).
    NotUser,
}

/// Target process referenced by a VM system call (`NtCurrentProcess` or an
/// opened `Process` handle).
pub(crate) struct TargetProcess {
    proc: *mut process::Process,
    _owned: Option<object::ObRef<process::Process>>,
}

pub(super) fn resolve_target_process(
    process_handle: nk_ntabi::ob::Handle,
    desired_access: u32,
    mode: i8,
) -> Result<TargetProcess, NTSTATUS> {
    TargetProcess::resolve(process_handle, desired_access, mode)
}

impl TargetProcess {
    pub(crate) fn resolve(
        process_handle: nk_ntabi::ob::Handle,
        desired_access: u32,
        mode: i8,
    ) -> Result<Self, NTSTATUS> {
        if process_handle == nk_ntabi::ob::Handle::CURRENT_PROCESS {
            let proc = process::PsGetCurrentProcess();
            return Ok(Self { proc, _owned: None });
        }
        let (ob, _) = handle::reference_typed::<process::Process>(
            process_handle,
            desired_access,
            capture::handle_mode(mode),
        )?;
        let proc = ob.as_ptr();
        Ok(Self {
            proc,
            _owned: Some(ob),
        })
    }

    pub(crate) fn space(&self) -> Result<&AddressSpace, NTSTATUS> {
        // SAFETY: `self.proc` is either the current process or kept alive by `self._owned`.
        unsafe { process::address_space(self.proc) }.ok_or(STATUS_INVALID_HANDLE)
    }

    fn is_current(&self) -> bool {
        self.proc == process::PsGetCurrentProcess()
    }
}

fn page_down(va: u64) -> u64 {
    va & !PAGE_MASK
}

fn page_up(size: u64) -> Option<u64> {
    size.checked_add(PAGE_MASK).map(|v| v & !PAGE_MASK)
}

fn gran_down(va: u64) -> u64 {
    va & !GRAN_MASK
}

/// Convert a `ZeroBits` parameter into an upper exclusive VA ceiling.
pub(super) fn zero_bits_ceiling(zero_bits: usize) -> Result<u64, NTSTATUS> {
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
            return Err(STATUS_INVALID_PARAMETER_3);
        }
        Ok(limit)
    }
}

/// Build a valid user leaf PTE, arming write-watch tracking when `arm_ww` is
/// set (no-op on fresh x86-64 PTEs; sets `AP_RO | ARM64_WW_BIT` on writable
/// arm64 pages).
fn valid_user_pte_for_vad(pa: u64, prot: nk_mm::pt::Prot, cow: bool, arm_ww: bool) -> u64 {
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
fn is_page_committed_at(vad: Vad, va: u64, raw: u64) -> bool {
    if raw == 0 {
        if vad.default_committed {
            return true;
        }
        if let VadKind::Mapped {
            section, offset, ..
        } = vad.kind
        {
            let sec_ptr = core::ptr::with_exposed_provenance::<super::section::Section>(section);
            let sec_page = (offset + (va - vad.start)) / PAGE_SIZE as u64;
            // SAFETY: `vad` holds a counted reference on `sec_ptr` under `space.lock()`.
            return unsafe { super::view::section_is_page_committed(sec_ptr, sec_page) };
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
fn pte_state_and_protect(vad: Vad, page: u64, raw: u64) -> (u32, u32) {
    let arch_pt = arch::pt_arch();
    if raw == 0 {
        if !vad.default_committed {
            if let VadKind::Mapped {
                section, offset, ..
            } = vad.kind
            {
                let sec_ptr =
                    core::ptr::with_exposed_provenance::<super::section::Section>(section);
                let sec_page = (offset + (page - vad.start)) / PAGE_SIZE as u64;
                // SAFETY: `vad` holds a counted reference on `sec_ptr` under `space.lock()`.
                if unsafe { super::view::section_is_page_committed(sec_ptr, sec_page) } {
                    return (MEM_COMMIT, super::view::prototype_page_protect(vad, page));
                }
            }
            return (MEM_RESERVE, 0);
        }
        return match vad.kind {
            VadKind::Private => (MEM_COMMIT, vad.protect),
            VadKind::Mapped { .. } => (MEM_COMMIT, super::view::prototype_page_protect(vad, page)),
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
                super::view::prototype_page_protect(vad, page)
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
fn downgrade_shared_write_prot(vad: Vad, va: u64, pa: u64, mm_prot: u8) -> u8 {
    if matches!(
        vad.kind,
        VadKind::Mapped {
            share_write: false,
            ..
        }
    ) && super::view::is_shared_frame(vad, va, pa)
    {
        downgrade_mm_for_cow(mm_prot)
    } else {
        mm_prot
    }
}

/// Update one committed page's PTE to `new_mm_prot`. Returns `Err(STATUS_NOT_COMMITTED)`
/// if the page is uncommitted, or `Err(STATUS_INSUFFICIENT_RESOURCES)` if page
/// tables cannot be allocated. Also returns `(old_win32_prot, needs_tlb_flush)`.
fn protect_one_page(
    space: &AddressSpace,
    inner: &mut AddressSpaceInner,
    vad: Vad,
    va: u64,
    new_mm_prot: u8,
) -> Result<(u32, bool), NTSTATUS> {
    let arch_pt = arch::pt_arch();
    let old = space.read_pte(va);
    if old == 0 {
        if !is_page_committed_at(vad, va, 0) {
            return Err(STATUS_NOT_COMMITTED);
        }
        return match vad.kind {
            VadKind::Private => {
                let dz = UserSwPte::DemandZero {
                    mm_prot: new_mm_prot,
                }
                .encode();
                space
                    .write_pte(va, dz)
                    .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
                Ok((vad.protect, false))
            }
            VadKind::Mapped { share_write, .. } => {
                let old_w32 = super::view::prototype_page_protect(vad, va);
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
                space
                    .write_pte(va, proto)
                    .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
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
        let eff_mm = downgrade_shared_write_prot(vad, va, pa, new_mm_prot);
        let new_entry = if let Some((hw_prot, cow)) = mm_to_user_hw(eff_mm) {
            valid_user_pte_for_vad(pa, hw_prot, cow, vad.write_watch)
        } else {
            // `PAGE_NOACCESS` or `PAGE_GUARD` on a resident frame: preserve the
            // physical frame in a Transition software PTE!
            UserSwPte::Transition {
                pfn: pa / PAGE_SIZE as u64,
                mm_prot: eff_mm,
            }
            .encode()
        };
        // Replace the live PTE using Break-Before-Make where required (arm64),
        // atomically capturing any hardware Dirty bit set by a concurrent write
        // so it is preserved in the PFN database and write-watch set.
        let (swapped, flushed) = space
            .replace_pte_bbm(va, new_entry)
            .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
        if vad.write_watch && arch_pt.dirty(swapped) {
            inner.record_write_watch(vad.start, va);
        }
        if arch_pt.dirty(swapped)
            && matches!(
                vad.kind,
                VadKind::Mapped {
                    share_write: true,
                    ..
                }
            )
        {
            super::pfn::mark_modified_if_prototype(pa / PAGE_SIZE as u64);
        }
        Ok((mm_to_win32(old_mm), !flushed))
    } else {
        match UserSwPte::decode(old) {
            UserSwPte::Zero | UserSwPte::Decommitted => Err(STATUS_NOT_COMMITTED),
            UserSwPte::DemandZero { mm_prot } => {
                let new_entry = UserSwPte::DemandZero {
                    mm_prot: new_mm_prot,
                }
                .encode();
                space
                    .write_pte(va, new_entry)
                    .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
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
                space
                    .write_pte(va, new_entry)
                    .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
                Ok((mm_to_win32(mm_prot), false))
            }
            UserSwPte::Transition { pfn, mm_prot } => {
                let pa = pfn * PAGE_SIZE as u64;
                let eff_mm = downgrade_shared_write_prot(vad, va, pa, new_mm_prot);
                let new_entry = if let Some((hw_prot, cow)) = mm_to_user_hw(eff_mm) {
                    valid_user_pte_for_vad(pa, hw_prot, cow, vad.write_watch)
                } else {
                    UserSwPte::Transition {
                        pfn,
                        mm_prot: eff_mm,
                    }
                    .encode()
                };
                space
                    .write_pte(va, new_entry)
                    .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
                Ok((mm_to_win32(mm_prot), false))
            }
            UserSwPte::Prototype { proto_va, mm_prot } => {
                let old_w32 = if mm_prot != 0 {
                    mm_to_win32(mm_prot)
                } else {
                    super::view::prototype_page_protect(vad, va)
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
                space
                    .write_pte(va, new_entry)
                    .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
                Ok((old_w32, false))
            }
        }
    }
}

/// Count committed pages in `[lo, hi)` inside `vad` using the subtree-skipping
/// page-table range walker (O(populated PTEs), never O(VA span)).
fn count_committed_in_vad(space: &AddressSpace, vad: Vad, lo: u64, hi: u64) -> u64 {
    if lo >= hi {
        return 0;
    }
    let total = (hi - lo) / PAGE_SIZE as u64;
    let arch_pt = arch::pt_arch();
    if vad.default_committed {
        let mut decommitted = 0u64;
        space.walk_ptes(lo, hi, |_, slot| {
            let raw = slot.load(core::sync::atomic::Ordering::Relaxed);
            if !arch_pt.present(raw) && matches!(UserSwPte::decode(raw), UserSwPte::Decommitted) {
                decommitted += 1;
            }
            true
        });
        total.saturating_sub(decommitted)
    } else {
        let mut committed = 0u64;
        space.walk_ptes(lo, hi, |_, slot| {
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
    target: &TargetProcess,
    req_base: u64,
    req_size: u64,
    alloc_type: u32,
    protect: u32,
    min_va: u64,
    max_va: u64,
    alignment: u64,
) -> Result<(u64, u64), NTSTATUS> {
    let valid_flags =
        MEM_COMMIT | MEM_RESERVE | MEM_RESET | MEM_TOP_DOWN | MEM_WRITE_WATCH | MEM_LARGE_PAGES;
    if (alloc_type & !valid_flags) != 0 {
        return Err(STATUS_INVALID_PARAMETER_5);
    }
    let do_reserve = (alloc_type & MEM_RESERVE) != 0;
    let do_commit = (alloc_type & MEM_COMMIT) != 0;
    let do_reset = (alloc_type & MEM_RESET) != 0;
    let do_write_watch = (alloc_type & MEM_WRITE_WATCH) != 0;
    if !do_reserve && !do_commit && !do_reset {
        return Err(STATUS_INVALID_PARAMETER_5);
    }
    if do_reset && (do_reserve || do_commit) {
        return Err(STATUS_INVALID_PARAMETER_5);
    }
    if do_write_watch && !do_reserve {
        return Err(STATUS_INVALID_PARAMETER_5);
    }
    if req_size == 0 {
        return Err(STATUS_INVALID_PARAMETER_4);
    }
    let Some(mm_prot) = win32_to_mm(protect) else {
        return Err(STATUS_INVALID_PAGE_PROTECTION);
    };
    let space = target.space()?;
    let align = if alignment == 0 {
        ALLOC_GRANULARITY
    } else if !alignment.is_power_of_two() || alignment < ALLOC_GRANULARITY {
        return Err(STATUS_INVALID_PARAMETER);
    } else {
        alignment
    };

    let mut inner = space.lock();
    if inner.is_closing() {
        return Err(STATUS_PROCESS_IS_TERMINATING);
    }

    if do_reset {
        if req_base == 0 {
            return Err(STATUS_INVALID_PARAMETER_2);
        }
        let start = page_down(req_base);
        let end = page_up(
            req_base
                .checked_add(req_size)
                .ok_or(STATUS_INVALID_PARAMETER_4)?,
        )
        .ok_or(STATUS_INVALID_PARAMETER_4)?;
        let Some(vad) = inner.vads.find_containing(start) else {
            return Err(STATUS_MEMORY_NOT_ALLOCATED);
        };
        if end > vad.end {
            return Err(STATUS_MEMORY_NOT_ALLOCATED);
        }
        return Ok((start, end - start));
    }

    // Commit-only on an already-reserved VAD (when `req_base != 0` and `!do_reserve`).
    if do_commit && !do_reserve && req_base != 0 {
        let start = page_down(req_base);
        let end = page_up(
            req_base
                .checked_add(req_size)
                .ok_or(STATUS_INVALID_PARAMETER_4)?,
        )
        .ok_or(STATUS_INVALID_PARAMETER_4)?;
        if start < MIN_USER_VA || end > USER_PROBE_VA || start >= end {
            return Err(STATUS_CONFLICTING_ADDRESSES);
        }
        let Some(&vad) = inner.vads.find_containing(start) else {
            return Err(STATUS_CONFLICTING_ADDRESSES);
        };
        if end > vad.end {
            return Err(STATUS_CONFLICTING_ADDRESSES);
        }
        // Reject `MEM_COMMIT` on image views and non-`SEC_RESERVE` mapped views (`M-14`).
        // For `SEC_RESERVE` pagefile views, commit the backing section pages
        // *outside* `space.lock()` so disk paging I/O and `section::reap()`
        // never run while holding `PassiveRank::AddressSpace`.
        if let VadKind::Mapped {
            section,
            offset,
            is_image,
            ..
        } = vad.kind
        {
            let sec_ptr = core::ptr::with_exposed_provenance::<super::section::Section>(section);
            // SAFETY: `vad` holds a counted section reference while `space.lock()` is held.
            if is_image || !unsafe { super::view::is_reserve_section(sec_ptr) } {
                return Err(STATUS_CONFLICTING_ADDRESSES);
            }
            let vad_start = vad.start;
            let vad_end = vad.end;
            // SAFETY: `vad` holds a live section reference while `space.lock()` is held.
            let sec_ref = unsafe { crate::ob::object::ObRef::new_typed(sec_ptr.cast_mut()) };
            drop(inner);
            let mut commit_va = start;
            while commit_va < end {
                let sec_page = (offset + (commit_va - vad_start)) / PAGE_SIZE as u64;
                // SAFETY: `sec_ref` keeps the section alive outside `space.lock()`.
                match unsafe { super::view::section_commit_page(sec_ref.as_ptr(), sec_page) } {
                    Ok(()) | Err(STATUS_NOT_SUPPORTED) => {}
                    Err(st) => {
                        drop(sec_ref);
                        return Err(st);
                    }
                }
                commit_va += PAGE_SIZE as u64;
            }
            drop(sec_ref);
            inner = space.lock();
            if inner.is_closing() {
                return Err(STATUS_PROCESS_IS_TERMINATING);
            }
            let Some(&rechecked) = inner.vads.find_containing(start) else {
                return Err(STATUS_CONFLICTING_ADDRESSES);
            };
            if end > rechecked.end
                || rechecked.start != vad_start
                || rechecked.end != vad_end
                || !matches!(
                    rechecked.kind,
                    VadKind::Mapped {
                        section: s,
                        offset: o,
                        is_image: false,
                        ..
                    } if s == section && o == offset
                )
            {
                return Err(STATUS_CONFLICTING_ADDRESSES);
            }
        }
        let Some(&vad) = inner.vads.find_containing(start) else {
            return Err(STATUS_CONFLICTING_ADDRESSES);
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
                return Err(STATUS_COMMITMENT_LIMIT);
            }
            if let Some(vad_mut) = inner.vads.find_containing_mut(start) {
                vad_mut.default_committed = true;
                vad_mut.protect = protect;
                vad_mut.committed_pages = total_pages;
            }
            return Ok((start, end - start));
        }

        // Charge global commit BEFORE allocating any intermediate page tables (`M-01`).
        let to_charge = if matches!(vad.kind, VadKind::Private) {
            let already = count_committed_in_vad(space, vad, start, end);
            total_pages.saturating_sub(already)
        } else {
            0
        };
        if to_charge > 0 && !inner.try_charge_commit(to_charge) {
            return Err(STATUS_COMMITMENT_LIMIT);
        }

        // Pre-allocate intermediate page tables for `[start, end)` before
        // mutating any leaf PTE so an OOM cannot leave a partial commit or
        // wipe already-committed resident pages.
        let mut pt_va = start;
        while pt_va < end {
            if space.ensure_pt(pt_va).is_err() {
                inner.uncharge_commit(to_charge);
                space.prune_empty_tables(start, pt_va, false);
                return Err(STATUS_INSUFFICIENT_RESOURCES);
            }
            let next_pt = (pt_va & !0x1F_FFFF).saturating_add(0x20_0000);
            pt_va = next_pt.min(end);
        }
        let mut newly_committed = 0u64;
        let mut flushed = false;
        let mut va = start;
        while va < end {
            let raw = space.read_pte(va);
            if !is_page_committed(vad, raw) {
                let sw_pte = match vad.kind {
                    VadKind::Private => UserSwPte::DemandZero { mm_prot }.encode(),
                    VadKind::Mapped { .. } => UserSwPte::Prototype {
                        proto_va: 0,
                        mm_prot,
                    }
                    .encode(),
                };
                if space.write_pte(va, sw_pte).is_err() {
                    inner.uncharge_commit(to_charge.saturating_sub(newly_committed));
                    if let Some(vad_mut) = inner.vads.find_containing_mut(start) {
                        vad_mut.committed_pages += newly_committed;
                    }
                    if flushed && va > start {
                        arch::flush_tlb_range(start, ((va - start) / PAGE_SIZE as u64) as usize);
                    }
                    return Err(STATUS_INSUFFICIENT_RESOURCES);
                }
                newly_committed += 1;
            } else {
                // Already committed: Windows updates its protection to `protect`.
                match protect_one_page(space, &mut inner, vad, va, mm_prot) {
                    Ok((_, need_flush)) => flushed |= need_flush,
                    Err(st) => {
                        inner.uncharge_commit(to_charge.saturating_sub(newly_committed));
                        if let Some(vad_mut) = inner.vads.find_containing_mut(start) {
                            vad_mut.committed_pages += newly_committed;
                        }
                        if flushed && va > start {
                            arch::flush_tlb_range(
                                start,
                                ((va - start) / PAGE_SIZE as u64) as usize,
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
        if let Some(vad_mut) = inner.vads.find_containing_mut(start) {
            vad_mut.committed_pages += newly_committed;
        }
        if flushed {
            arch::flush_tlb_range(start, ((end - start) / PAGE_SIZE as u64) as usize);
        }
        return Ok((start, end - start));
    }

    // Reserve a brand-new VAD (with optional lazy immediate commit).
    // Note: Windows treats `MEM_COMMIT` with `BaseAddress == 0` as `MEM_RESERVE | MEM_COMMIT`.
    if inner.vads.len() >= MAX_VADS_PER_PROCESS {
        return Err(STATUS_COMMITMENT_LIMIT);
    }
    let (start, size) = if req_base == 0 {
        let size = page_up(req_size).ok_or(STATUS_INVALID_PARAMETER_4)?;
        let top_down = (alloc_type & MEM_TOP_DOWN) != 0;
        let Some(base) = inner.vads.find_gap(size, align, top_down, min_va, max_va) else {
            return Err(STATUS_NO_MEMORY);
        };
        (base, size)
    } else {
        let start = gran_down(req_base);
        let raw_end = req_base
            .checked_add(req_size)
            .ok_or(STATUS_INVALID_PARAMETER_4)?;
        let end = page_up(raw_end).ok_or(STATUS_INVALID_PARAMETER_4)?;
        if start < MIN_USER_VA || end > USER_PROBE_VA || start >= end {
            return Err(STATUS_CONFLICTING_ADDRESSES);
        }
        if inner.vads.overlaps(start, end) {
            return Err(STATUS_CONFLICTING_ADDRESSES);
        }
        (start, end - start)
    };
    let end = start + size;
    let pages = size / PAGE_SIZE as u64;

    // Enforce global commit limit BEFORE inserting the VAD; untouched pages
    // stay lazy (`default_committed: do_commit`) with zero eager page tables (`M-01`).
    if do_commit && !inner.try_charge_commit(pages) {
        return Err(STATUS_COMMITMENT_LIMIT);
    }

    let vad = Vad {
        start,
        end,
        protect,
        kind: VadKind::Private,
        committed_pages: if do_commit { pages } else { 0 },
        write_watch: do_write_watch,
        default_committed: do_commit,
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
    if inner.vads.insert(vad).is_err() {
        if do_commit {
            inner.uncharge_commit(pages);
        }
        return Err(STATUS_CONFLICTING_ADDRESSES);
    }
    if let Some(bm) = ww_bitmap {
        inner.write_watch.insert(start, bm);
    }
    Ok((start, size))
}

/// [`NtAllocateVirtualMemory`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntallocatevirtualmemory).
///
/// # Safety
/// `base_address` and `region_size` must be valid pointers per `PreviousMode`.
pub unsafe extern "C" fn NtAllocateVirtualMemory(
    process_handle: nk_ntabi::ob::Handle,
    base_address: *mut *mut c_void,
    zero_bits: usize,
    region_size: *mut usize,
    allocation_type: u32,
    protect: u32,
) -> NTSTATUS {
    let mode = capture::mode();
    // SAFETY: per the contract; `capture::read` probes and fault-protects user pointers.
    let req_base = match unsafe { capture::read(base_address, mode) } {
        Ok(p) => p.addr() as u64,
        Err(st) => return st,
    };
    // SAFETY: as above.
    let req_size = match unsafe { capture::read(region_size, mode) } {
        Ok(s) => s as u64,
        Err(st) => return st,
    };
    let max_va = match zero_bits_ceiling(zero_bits) {
        Ok(v) => v,
        Err(st) => return st,
    };
    let target = match TargetProcess::resolve(process_handle, PROCESS_VM_OPERATION, mode) {
        Ok(t) => t,
        Err(st) => return st,
    };
    let (out_base, out_size) = match allocate_vm(
        &target,
        req_base,
        req_size,
        allocation_type,
        protect,
        MIN_USER_VA,
        max_va,
        ALLOC_GRANULARITY,
    ) {
        Ok(res) => res,
        Err(st) => {
            if crate::kd::trace_miss() && !capture::is_user(mode) {
                kprintln!(
                    "mm-miss: NtAllocateVirtualMemory(base={req_base:#x} sz={req_size:#x} type={allocation_type:#x} prot={protect:#x}) -> {st:#x}"
                );
            }
            return st;
        }
    };
    // SAFETY: per the contract; `capture::write` probes and fault-protects user pointers.
    if let Err(st) = unsafe {
        capture::write(
            base_address,
            core::ptr::with_exposed_provenance_mut(out_base as usize),
            mode,
        )
    } {
        return st;
    }
    // SAFETY: as above.
    if let Err(st) = unsafe { capture::write(region_size, out_size as usize, mode) } {
        return st;
    }
    STATUS_SUCCESS
}

/// [`NtAllocateVirtualMemoryEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntallocatevirtualmemoryex).
///
/// # Safety
/// Pointer parameters must satisfy the NT service contract for `PreviousMode`.
pub unsafe extern "C" fn NtAllocateVirtualMemoryEx(
    process_handle: nk_ntabi::ob::Handle,
    base_address: *mut *mut c_void,
    region_size: *mut usize,
    allocation_type: u32,
    page_protection: u32,
    extended_parameters: *mut MEM_EXTENDED_PARAMETER,
    extended_parameter_count: u32,
) -> NTSTATUS {
    let mode = capture::mode();
    // SAFETY: per the contract; `capture::read` probes and fault-protects user pointers.
    let req_base = match unsafe { capture::read(base_address, mode) } {
        Ok(p) => p.addr() as u64,
        Err(st) => return st,
    };
    // SAFETY: as above.
    let req_size = match unsafe { capture::read(region_size, mode) } {
        Ok(s) => s as u64,
        Err(st) => return st,
    };

    let mut min_va = MIN_USER_VA;
    let mut max_va = USER_PROBE_VA;
    let mut align = ALLOC_GRANULARITY;

    if extended_parameter_count > 0 {
        if extended_parameters.is_null() || extended_parameter_count > 16 {
            return STATUS_INVALID_PARAMETER_6;
        }
        for i in 0..extended_parameter_count as usize {
            // SAFETY: `i < extended_parameter_count`; `capture::read` fault-protects user pointers.
            let param = match unsafe { capture::read(extended_parameters.add(i), mode) } {
                Ok(p) => p,
                Err(st) => return st,
            };
            let kind = param.Type & 0xFF;
            if kind == MEM_EXTENDED_PARAMETER_ADDRESS_REQUIREMENTS {
                let req_ptr = core::ptr::with_exposed_provenance::<MEM_ADDRESS_REQUIREMENTS>(
                    param.Value as usize,
                );
                // SAFETY: `capture::read` probes and fault-protects user pointers.
                let req = match unsafe { capture::read(req_ptr, mode) } {
                    Ok(r) => r,
                    Err(st) => return st,
                };
                if req.LowestStartingAddress != 0 {
                    min_va = req.LowestStartingAddress.max(MIN_USER_VA);
                }
                if req.HighestEndingAddress != 0 {
                    let hi = req
                        .HighestEndingAddress
                        .saturating_add(1)
                        .min(USER_PROBE_VA);
                    max_va = hi;
                }
                if req.Alignment != 0 {
                    align = req.Alignment;
                }
            }
        }
    }

    let target = match TargetProcess::resolve(process_handle, PROCESS_VM_OPERATION, mode) {
        Ok(t) => t,
        Err(st) => return st,
    };
    let (out_base, out_size) = match allocate_vm(
        &target,
        req_base,
        req_size,
        allocation_type,
        page_protection,
        min_va,
        max_va,
        align,
    ) {
        Ok(res) => res,
        Err(st) => {
            if crate::kd::trace_miss() && !capture::is_user(mode) {
                kprintln!(
                    "mm-miss: NtAllocateVirtualMemoryEx(base={req_base:#x} sz={req_size:#x} type={allocation_type:#x} prot={page_protection:#x}) -> {st:#x}"
                );
            }
            return st;
        }
    };
    // SAFETY: per the contract; `capture::write` probes and fault-protects user pointers.
    if let Err(st) = unsafe {
        capture::write(
            base_address,
            core::ptr::with_exposed_provenance_mut(out_base as usize),
            mode,
        )
    } {
        return st;
    }
    // SAFETY: as above.
    if let Err(st) = unsafe { capture::write(region_size, out_size as usize, mode) } {
        return st;
    }
    STATUS_SUCCESS
}

/// Zero PTEs across `[start, end)` of a private VAD using the subtree-skipping
/// range walker, shoot down TLBs, free resident frames and swap slots, and
/// optionally mark `[start, end)` with `UserSwPte::Decommitted` (for partial
/// `MEM_DECOMMIT` inside a `default_committed` VAD) or prune emptied user page
/// tables. When `mark_decommitted` is true, page tables for `[start, end)` are
/// pre-allocated before any PTE is cleared so OOM fails cleanly without losing
/// decommit markers or drifting commit accounting.
fn decommit_private_range(
    space: &AddressSpace,
    vad: Vad,
    start: u64,
    end: u64,
    mark_decommitted: bool,
) -> Result<u64, NTSTATUS> {
    if mark_decommitted {
        const PT_SPAN: u64 = 512 * PAGE_SIZE as u64;
        let mut pt_va = start & !(PT_SPAN - 1);
        while pt_va < end {
            if space.ensure_pt(pt_va).is_err() {
                if pt_va > start {
                    space.prune_empty_tables(start, pt_va, true);
                }
                return Err(STATUS_INSUFFICIENT_RESOURCES);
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
    let mut batch = [0u64; 64];
    let mut batch_len = 0usize;
    let mut flush_lo = u64::MAX;
    let mut flush_hi = 0u64;

    let flush_and_free = |batch: &[u64], batch_len: &mut usize, lo: &mut u64, hi: &mut u64| {
        if *hi > *lo {
            let pages = ((*hi - *lo) / PAGE_SIZE as u64) as usize;
            arch::flush_tlb_range(*lo, pages);
            *lo = u64::MAX;
            *hi = 0;
        }
        for &pa in &batch[..*batch_len] {
            // SAFETY: physical frames are unmapped and no longer referenced.
            unsafe { free_frames(pa, 1) };
        }
        *batch_len = 0;
    };

    space.clear_range(start, end, |va, old| {
        let pa_to_free = if arch_pt.present(old) {
            non_default_decommitted += 1;
            flush_lo = flush_lo.min(va);
            flush_hi = flush_hi.max(va + PAGE_SIZE as u64);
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
                    Some(pfn * PAGE_SIZE as u64)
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
                flush_and_free(&batch, &mut batch_len, &mut flush_lo, &mut flush_hi);
            }
        }
    });
    flush_and_free(&batch, &mut batch_len, &mut flush_lo, &mut flush_hi);

    if mark_decommitted {
        let marker = UserSwPte::Decommitted.encode();
        let mut va = start;
        while va < end {
            let ok = space.write_pte(va, marker);
            debug_assert!(ok.is_ok(), "pre-allocated page table missing for {va:#x}");
            va += PAGE_SIZE as u64;
        }
    } else {
        space.prune_empty_tables(start, end, true);
    }

    Ok(if vad.default_committed {
        total_pages.saturating_sub(already_decommitted)
    } else {
        non_default_decommitted
    })
}

/// [`NtFreeVirtualMemory`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntfreevirtualmemory).
///
/// # Safety
/// `base_address` and `region_size` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtFreeVirtualMemory(
    process_handle: nk_ntabi::ob::Handle,
    base_address: *mut *mut c_void,
    region_size: *mut usize,
    free_type: u32,
) -> NTSTATUS {
    let mode = capture::mode();
    // SAFETY: per the contract; `capture::read` probes and fault-protects user pointers.
    let req_base = match unsafe { capture::read(base_address, mode) } {
        Ok(p) => p.addr() as u64,
        Err(st) => return st,
    };
    // SAFETY: as above.
    let req_size = match unsafe { capture::read(region_size, mode) } {
        Ok(s) => s as u64,
        Err(st) => return st,
    };
    if free_type != MEM_DECOMMIT && free_type != MEM_RELEASE {
        return STATUS_INVALID_PARAMETER_4;
    }
    let target = match TargetProcess::resolve(process_handle, PROCESS_VM_OPERATION, mode) {
        Ok(t) => t,
        Err(st) => return st,
    };
    let space = match target.space() {
        Ok(s) => s,
        Err(st) => return st,
    };

    let start = page_down(req_base);
    let mut inner = space.lock();
    if inner.is_closing() {
        return STATUS_PROCESS_IS_TERMINATING;
    }
    let Some(vad) = inner.vads.find_containing(start).copied() else {
        return STATUS_MEMORY_NOT_ALLOCATED;
    };
    if !matches!(vad.kind, VadKind::Private) {
        return STATUS_UNABLE_TO_FREE_VM;
    }

    let (out_base, out_size) = if free_type == MEM_RELEASE {
        if req_size == 0 {
            if start != vad.start {
                return STATUS_FREE_VM_NOT_AT_BASE;
            }
            if inner.is_secured(vad.start, vad.end) {
                return STATUS_UNABLE_TO_FREE_VM;
            }
            let decommitted = match decommit_private_range(space, vad, vad.start, vad.end, false) {
                Ok(n) => n,
                Err(st) => return st,
            };
            inner.clear_locks_in(vad.start, vad.end);
            inner.write_watch.remove(&vad.start);
            inner.vads.remove(vad.start);
            inner.uncharge_commit(decommitted);
            (vad.start, vad.len())
        } else {
            let Some(end) = req_base.checked_add(req_size).and_then(page_up) else {
                return STATUS_INVALID_PARAMETER_3;
            };
            if end > vad.end {
                return STATUS_UNABLE_TO_FREE_VM;
            }
            if inner.is_secured(start, end) {
                return STATUS_UNABLE_TO_FREE_VM;
            }
            // Splitting a private VAD in the middle adds one net VAD entry;
            // verify capacity and pre-allocate any split write-watch bitmaps
            // before mutating PTEs or removing the parent VAD.
            if start > vad.start && end < vad.end && inner.vads.len() >= MAX_VADS_PER_PROCESS {
                return STATUS_COMMITMENT_LIMIT;
            }
            let (prefix_ww, suffix_ww) = if let Some(old_bm) = inner.write_watch.get(&vad.start) {
                let p = if start > vad.start {
                    match old_bm.try_slice(vad.start, start) {
                        Ok(bm) => Some(bm),
                        Err(st) => return st,
                    }
                } else {
                    None
                };
                let s = if end < vad.end {
                    match old_bm.try_slice(end, vad.end) {
                        Ok(bm) => Some(bm),
                        Err(st) => return st,
                    }
                } else {
                    None
                };
                (p, s)
            } else {
                (None, None)
            };
            let decommitted = match decommit_private_range(space, vad, start, end, false) {
                Ok(n) => n,
                Err(st) => return st,
            };
            inner.clear_locks_in(start, end);
            inner.write_watch.remove(&vad.start);
            inner.vads.remove(vad.start);
            // Re-insert any surviving prefix and/or suffix of the private VAD
            // (Windows' `ntdll` heap manager trims alignment slack via partial `MEM_RELEASE`).
            if start > vad.start {
                let inserted = inner.vads.insert(Vad {
                    start: vad.start,
                    end: start,
                    protect: vad.protect,
                    kind: VadKind::Private,
                    committed_pages: count_committed_in_vad(space, vad, vad.start, start),
                    write_watch: vad.write_watch,
                    default_committed: vad.default_committed,
                });
                debug_assert!(inserted.is_ok(), "prefix VAD re-insert after split failed");
                if let Some(bm) = prefix_ww {
                    inner.write_watch.insert(vad.start, bm);
                }
            }
            if end < vad.end {
                let inserted = inner.vads.insert(Vad {
                    start: end,
                    end: vad.end,
                    protect: vad.protect,
                    kind: VadKind::Private,
                    committed_pages: count_committed_in_vad(space, vad, end, vad.end),
                    write_watch: vad.write_watch,
                    default_committed: vad.default_committed,
                });
                debug_assert!(inserted.is_ok(), "suffix VAD re-insert after split failed");
                if let Some(bm) = suffix_ww {
                    inner.write_watch.insert(end, bm);
                }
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
                return STATUS_INVALID_PARAMETER_3;
            };
            if e > vad.end {
                return STATUS_UNABLE_TO_FREE_VM;
            }
            e
        };
        if inner.is_secured(start, end) {
            return STATUS_UNABLE_TO_FREE_VM;
        }
        let whole_vad = start == vad.start && end == vad.end;
        let mark_decommitted = vad.default_committed && !whole_vad;
        let decommitted = match decommit_private_range(space, vad, start, end, mark_decommitted) {
            Ok(n) => n,
            Err(st) => return st,
        };
        inner.clear_locks_in(start, end);
        if let Some(bm) = inner.write_watch.get_mut(&vad.start) {
            bm.clear_range(start, end);
        }
        if let Some(vad_mut) = inner.vads.find_containing_mut(start) {
            if whole_vad {
                vad_mut.default_committed = false;
                vad_mut.committed_pages = 0;
            } else {
                vad_mut.committed_pages = vad_mut.committed_pages.saturating_sub(decommitted);
            }
        }
        inner.uncharge_commit(decommitted);
        (start, end - start)
    };
    drop(inner);

    // SAFETY: per the contract; `capture::write` probes and fault-protects user pointers.
    if let Err(st) = unsafe {
        capture::write(
            base_address,
            core::ptr::with_exposed_provenance_mut(out_base as usize),
            mode,
        )
    } {
        return st;
    }
    // SAFETY: as above.
    if let Err(st) = unsafe { capture::write(region_size, out_size as usize, mode) } {
        return st;
    }
    STATUS_SUCCESS
}

/// [`NtProtectVirtualMemory`](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotectex).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtProtectVirtualMemory(
    process_handle: nk_ntabi::ob::Handle,
    base_address: *mut *mut c_void,
    region_size: *mut usize,
    new_protect: u32,
    old_protect: *mut u32,
) -> NTSTATUS {
    let mode = capture::mode();
    // SAFETY: per the contract; `capture::read` probes and fault-protects user pointers.
    let req_base = match unsafe { capture::read(base_address, mode) } {
        Ok(p) => p.addr() as u64,
        Err(st) => return st,
    };
    // SAFETY: as above.
    let req_size = match unsafe { capture::read(region_size, mode) } {
        Ok(s) => s as u64,
        Err(st) => return st,
    };
    if req_size == 0 {
        return STATUS_INVALID_PARAMETER_3;
    }
    let Some(new_mm) = win32_to_mm(new_protect) else {
        return STATUS_INVALID_PAGE_PROTECTION;
    };
    let start = page_down(req_base);
    let Some(raw_end) = req_base.checked_add(req_size) else {
        return STATUS_INVALID_PARAMETER_3;
    };
    let Some(end) = page_up(raw_end) else {
        return STATUS_INVALID_PARAMETER_3;
    };
    let target = match TargetProcess::resolve(process_handle, PROCESS_VM_OPERATION, mode) {
        Ok(t) => t,
        Err(st) => return st,
    };
    let space = match target.space() {
        Ok(s) => s,
        Err(st) => return st,
    };

    let mut inner = space.lock();
    if inner.torn_down {
        return STATUS_PROCESS_IS_TERMINATING;
    }
    let Some(&vad) = inner.vads.find_containing(start) else {
        return STATUS_CONFLICTING_ADDRESSES;
    };
    if end > vad.end {
        return STATUS_CONFLICTING_ADDRESSES;
    }
    if !super::view::section_protect_allows(vad, new_protect) {
        return STATUS_SECTION_PROTECTION;
    }
    if inner.protect_blocked_by_secure(start, end, new_protect) {
        return STATUS_CONFLICTING_ADDRESSES;
    }
    // Verify every page in the range is committed before mutating any PTE.
    if vad.default_committed {
        let arch_pt = arch::pt_arch();
        let mut all_committed = true;
        space.walk_ptes(start, end, |_, slot| {
            let raw = slot.load(core::sync::atomic::Ordering::Relaxed);
            if !arch_pt.present(raw) && matches!(UserSwPte::decode(raw), UserSwPte::Decommitted) {
                all_committed = false;
                return false;
            }
            true
        });
        if !all_committed {
            return STATUS_NOT_COMMITTED;
        }
    } else {
        let mut check = start;
        while check < end {
            if !is_page_committed_at(vad, check, space.read_pte(check)) {
                return STATUS_NOT_COMMITTED;
            }
            check += PAGE_SIZE as u64;
        }
    }

    let mut first_old = 0u32;
    let mut flushed = false;
    let mut va = start;
    while va < end {
        let (old_w32, need_flush) = match protect_one_page(space, &mut inner, vad, va, new_mm) {
            Ok(v) => v,
            Err(st) => {
                if flushed && va > start {
                    arch::flush_tlb_range(start, ((va - start) / PAGE_SIZE as u64) as usize);
                }
                return st;
            }
        };
        if va == start {
            first_old = old_w32;
        }
        flushed |= need_flush;
        va += PAGE_SIZE as u64;
    }
    if flushed {
        arch::flush_tlb_range(start, ((end - start) / PAGE_SIZE as u64) as usize);
    }
    drop(inner);

    // SAFETY: per the contract; `capture::write` probes and fault-protects user pointers.
    if let Err(st) = unsafe {
        capture::write(
            base_address,
            core::ptr::with_exposed_provenance_mut(start as usize),
            mode,
        )
    } {
        return st;
    }
    // SAFETY: as above.
    if let Err(st) = unsafe { capture::write(region_size, (end - start) as usize, mode) } {
        return st;
    }
    // SAFETY: as above.
    if let Err(st) = unsafe { capture::write(old_protect, first_old, mode) } {
        return st;
    }
    STATUS_SUCCESS
}

/// [`NtQueryVirtualMemory`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntqueryvirtualmemory).
///
/// # Safety
/// Output buffer and `return_length` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtQueryVirtualMemory(
    process_handle: nk_ntabi::ob::Handle,
    base_address: *const c_void,
    memory_information_class: u32,
    memory_information: *mut c_void,
    memory_information_length: usize,
    return_length: *mut usize,
) -> NTSTATUS {
    let mode = capture::mode();
    let va = page_down(base_address.addr() as u64);
    if va >= USER_PROBE_VA {
        return STATUS_INVALID_PARAMETER_2;
    }
    let target = match TargetProcess::resolve(process_handle, PROCESS_QUERY_INFORMATION, mode) {
        Ok(t) => t,
        Err(st) => return st,
    };
    let space = match target.space() {
        Ok(s) => s,
        Err(st) => return st,
    };

    match memory_information_class {
        MEMORY_BASIC_INFORMATION_CLASS => {
            let needed = size_of::<MEMORY_BASIC_INFORMATION>();
            if memory_information_length < needed {
                if !return_length.is_null() {
                    // SAFETY: per the contract; `capture::write` probes user pointers.
                    let _ = unsafe { capture::write(return_length, needed, mode) };
                }
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let inner = space.read();
            let info = if (KUSD_WINDOW_START..KUSD_PAGE_END).contains(&va) {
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
            } else if let Some(&vad) = inner.vads.find_containing(va) {
                let (state, prot) = pte_state_and_protect(vad, va, space.read_pte(va));
                let uniform_zero = !matches!(vad.kind, VadKind::Mapped { is_image: true, .. });
                let default_zero = uniform_zero.then(|| pte_state_and_protect(vad, va, 0));
                let mut end = va + PAGE_SIZE as u64;
                while end < vad.end {
                    if default_zero == Some((state, prot)) {
                        // Skip empty page-table subtrees in O(1) (`M-02`).
                        match space.find_first_nonzero_pte(end, vad.end) {
                            Some(next_nz) => {
                                let (s2, p2) =
                                    pte_state_and_protect(vad, next_nz, space.read_pte(next_nz));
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
                    let (s2, p2) = pte_state_and_protect(vad, end, space.read_pte(end));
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
                let mut end = inner
                    .vads
                    .find_next(va)
                    .map_or(USER_PROBE_VA, |next| next.start);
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
            };
            drop(inner);
            // SAFETY: per the contract; `capture::write` probes user pointers.
            if let Err(st) = unsafe {
                capture::write(
                    memory_information.cast::<MEMORY_BASIC_INFORMATION>(),
                    info,
                    mode,
                )
            } {
                return st;
            }
            if !return_length.is_null() {
                // SAFETY: as above.
                if let Err(st) = unsafe { capture::write(return_length, needed, mode) } {
                    return st;
                }
            }
            STATUS_SUCCESS
        }
        MEMORY_REGION_INFORMATION_CLASS => {
            let needed = size_of::<MEMORY_REGION_INFORMATION>();
            if memory_information_length < needed {
                if !return_length.is_null() {
                    // SAFETY: per the contract; `capture::write` probes user pointers.
                    let _ = unsafe { capture::write(return_length, needed, mode) };
                }
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let inner = space.read();
            let Some(vad) = inner.vads.find_containing(va) else {
                return STATUS_INVALID_ADDRESS;
            };
            let info = MEMORY_REGION_INFORMATION {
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
            };
            drop(inner);
            // SAFETY: per the contract; `capture::write` probes user pointers.
            if let Err(st) = unsafe {
                capture::write(
                    memory_information.cast::<MEMORY_REGION_INFORMATION>(),
                    info,
                    mode,
                )
            } {
                return st;
            }
            if !return_length.is_null() {
                // SAFETY: as above.
                if let Err(st) = unsafe { capture::write(return_length, needed, mode) } {
                    return st;
                }
            }
            STATUS_SUCCESS
        }
        4 => {
            // `MemoryWorkingSetExInformation` (class 4): array of
            // `MEMORY_WORKING_SET_EX_INFORMATION { VirtualAddress: u64, VirtualAttributes: u64 }`.
            #[repr(C)]
            #[derive(Clone, Copy)]
            struct WsExEntry {
                va: u64,
                attrs: u64,
            }
            let entry_sz = size_of::<WsExEntry>();
            if memory_information_length < entry_sz
                || !memory_information_length.is_multiple_of(entry_sz)
            {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let count = (memory_information_length / entry_sz).min(4096);
            let mut entries = alloc::vec::Vec::new();
            if entries.try_reserve_exact(count).is_err() {
                return STATUS_INSUFFICIENT_RESOURCES;
            }
            for i in 0..count {
                // SAFETY: per the contract; `capture::read` probes user pointers.
                let e = match unsafe {
                    capture::read(memory_information.cast::<WsExEntry>().add(i), mode)
                } {
                    Ok(v) => v,
                    Err(st) => return st,
                };
                entries.push(e);
            }
            let arch_pt = arch::pt_arch();
            {
                let _guard = space.read();
                for e in &mut entries {
                    let pva = page_down(e.va);
                    if pva < USER_PROBE_VA {
                        let pte = space.read_pte(pva);
                        e.attrs = u64::from(arch_pt.present(pte));
                    } else {
                        e.attrs = 0;
                    }
                }
            }
            for (i, e) in entries.into_iter().enumerate() {
                // SAFETY: per the contract; `capture::write` probes user pointers.
                if let Err(st) = unsafe {
                    capture::write(memory_information.cast::<WsExEntry>().add(i), e, mode)
                } {
                    return st;
                }
            }
            if !return_length.is_null() {
                // SAFETY: as above.
                if let Err(st) = unsafe { capture::write(return_length, count * entry_sz, mode) } {
                    return st;
                }
            }
            STATUS_SUCCESS
        }
        MEMORY_IMAGE_INFORMATION_CLASS => {
            let needed = size_of::<nk_ntabi::mm::MEMORY_IMAGE_INFORMATION>();
            if memory_information_length < needed {
                if !return_length.is_null() {
                    // SAFETY: per the contract; `capture::write` probes user pointers.
                    let _ = unsafe { capture::write(return_length, needed, mode) };
                }
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let inner = space.read();
            let Some(vad) = inner.vads.find_containing(va).copied() else {
                return STATUS_INVALID_ADDRESS;
            };
            drop(inner);
            if !matches!(vad.kind, VadKind::Mapped { is_image: true, .. }) {
                return STATUS_INVALID_ADDRESS;
            }
            let info = nk_ntabi::mm::MEMORY_IMAGE_INFORMATION {
                ImageBase: vad.start,
                SizeOfImage: vad.len(),
                ImageFlags: 0,
                _pad0: 0,
            };
            // SAFETY: per the contract; `capture::write` probes user pointers.
            if let Err(st) = unsafe {
                capture::write(
                    memory_information.cast::<nk_ntabi::mm::MEMORY_IMAGE_INFORMATION>(),
                    info,
                    mode,
                )
            } {
                return st;
            }
            if !return_length.is_null() {
                // SAFETY: as above.
                if let Err(st) = unsafe { capture::write(return_length, needed, mode) } {
                    return st;
                }
            }
            STATUS_SUCCESS
        }
        MEMORY_MAPPED_FILENAME_INFORMATION_CLASS => {
            let name_opt = {
                let inner = space.read();
                inner
                    .vads
                    .find_containing(va)
                    .copied()
                    .and_then(super::view::mapped_filename)
            };
            let Some(name) = name_opt else {
                return STATUS_INVALID_ADDRESS;
            };
            let byte_len = name.len() * 2;
            let needed = size_of::<nk_ntabi::io::UNICODE_STRING>() + byte_len + 2;
            if !return_length.is_null() {
                // SAFETY: per the contract; `capture::write` probes user pointers.
                let _ = unsafe { capture::write(return_length, needed, mode) };
            }
            if memory_information_length < needed {
                return STATUS_BUFFER_OVERFLOW;
            }
            if capture::is_user(mode)
                && !crate::mm::user::in_range(memory_information.addr(), needed)
            {
                return STATUS_ACCESS_VIOLATION;
            }
            let Some(buf_va) = memory_information
                .addr()
                .checked_add(size_of::<nk_ntabi::io::UNICODE_STRING>())
            else {
                return STATUS_ACCESS_VIOLATION;
            };
            let hdr = nk_ntabi::io::UNICODE_STRING {
                Length: byte_len as u16,
                MaximumLength: (byte_len + 2) as u16,
                Buffer: core::ptr::with_exposed_provenance_mut(buf_va),
            };
            // SAFETY: per the contract; `capture::write_unicode_string` probes user pointers
            // and zeroes the 4-byte inter-field padding.
            if let Err(st) = unsafe {
                capture::write_unicode_string(
                    memory_information.cast::<nk_ntabi::io::UNICODE_STRING>(),
                    hdr,
                    mode,
                )
            } {
                return st;
            }
            let mut wide = name;
            if wide.try_reserve(1).is_err() {
                return STATUS_INSUFFICIENT_RESOURCES;
            }
            wide.push(0);
            let dst = memory_information
                .cast::<u8>()
                .wrapping_add(size_of::<nk_ntabi::io::UNICODE_STRING>());
            // SAFETY: `wide` is `byte_len + 2` bytes; `mm::user::copy` fault-protects `dst`.
            if unsafe { crate::mm::user::copy(dst, wide.as_ptr().cast::<u8>(), wide.len() * 2) }
                .is_err()
            {
                return STATUS_ACCESS_VIOLATION;
            }
            STATUS_SUCCESS
        }
        _ => STATUS_INVALID_INFO_CLASS,
    }
}

/// [`NtSetInformationVirtualMemory`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntsetinformationvirtualmemory).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtSetInformationVirtualMemory(
    process_handle: nk_ntabi::ob::Handle,
    vm_information_class: u32,
    number_of_entries: usize,
    virtual_addresses: *const MEMORY_RANGE_ENTRY,
    _vm_information: *const c_void,
    _vm_information_length: usize,
) -> NTSTATUS {
    let mode = capture::mode();
    let _target = match TargetProcess::resolve(process_handle, PROCESS_VM_OPERATION, mode) {
        Ok(t) => t,
        Err(st) => return st,
    };
    if number_of_entries > 0 && !virtual_addresses.is_null() {
        // SAFETY: per the contract; `capture::read` fault-protects user pointers.
        if let Err(st) = unsafe { capture::read(virtual_addresses, mode) } {
            return st;
        }
    }
    match vm_information_class {
        VM_PREFETCH_INFORMATION | VM_CFG_CALL_TARGET_INFORMATION => STATUS_SUCCESS,
        4 => STATUS_NOT_SUPPORTED,
        _ => STATUS_INVALID_INFO_CLASS,
    }
}

/// Lock (`lock == true`) or unlock (`lock == false`) a committed user virtual
/// range in the process's working set, writing back page-aligned `[base, size)`.
///
/// # Safety
/// `base_address` and `region_size` must satisfy `PreviousMode`.
unsafe fn lock_or_unlock_range(
    process_handle: nk_ntabi::ob::Handle,
    base_address: *mut *mut c_void,
    region_size: *mut usize,
    map_type: u32,
    lock: bool,
) -> NTSTATUS {
    const MAP_PROCESS: u32 = 1;
    const MAP_SYSTEM: u32 = 2;

    if map_type == 0 || (map_type & !(MAP_PROCESS | MAP_SYSTEM)) != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    if base_address.is_null() || region_size.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mode = capture::mode();
    if (map_type & MAP_SYSTEM) != 0 {
        let luid = nk_ntabi::se::LUID {
            LowPart: 4, // SeLockMemoryPrivilege
            HighPart: 0,
        };
        if crate::se::access::SeSinglePrivilegeCheck(luid, mode) == 0 {
            return STATUS_PRIVILEGE_NOT_HELD;
        }
    }
    let target = match TargetProcess::resolve(process_handle, PROCESS_VM_OPERATION, mode) {
        Ok(t) => t,
        Err(st) => return st,
    };
    // SAFETY: per the contract; `capture::read` probes user pointers.
    let raw_base = match unsafe { capture::read(base_address, mode) } {
        Ok(p) => p.addr() as u64,
        Err(st) => return st,
    };
    // SAFETY: per the contract.
    let raw_size = match unsafe { capture::read(region_size, mode) } {
        Ok(s) => s as u64,
        Err(st) => return st,
    };
    if raw_size == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let start = raw_base & !PAGE_MASK;
    let Some(raw_end) = raw_base.checked_add(raw_size) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Some(end) = raw_end.checked_next_multiple_of(PAGE_SIZE as u64) else {
        return STATUS_INVALID_PARAMETER;
    };
    if start < MIN_USER_VA || end > USER_PROBE_VA || start >= end {
        return STATUS_INVALID_PARAMETER;
    }
    let space = match target.space() {
        Ok(s) => s,
        Err(st) => return st,
    };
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
                return STATUS_PROCESS_IS_TERMINATING;
            }
            let pages_req = ((end - start) / PAGE_SIZE as u64) as usize;
            if pages_req > max_locked {
                return STATUS_WORKING_SET_QUOTA;
            }
            let already_locked = inner.locked_pages.range(start..end).count();
            let new_entries = pages_req.saturating_sub(already_locked);
            if inner.locked_pages.len().saturating_add(new_entries) > max_locked {
                return STATUS_WORKING_SET_QUOTA;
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
                    return STATUS_PROCESS_IS_TERMINATING;
                }
                let pages_req = ((end - start) / PAGE_SIZE as u64) as usize;
                let already_locked = inner.locked_pages.range(start..end).count();
                let new_entries = pages_req.saturating_sub(already_locked);
                if inner.locked_pages.len().saturating_add(new_entries) > max_locked {
                    return STATUS_WORKING_SET_QUOTA;
                }
                let mut va = start;
                while va < end {
                    let Some(&vad) = inner.vads.find_containing(va) else {
                        return STATUS_NOT_COMMITTED;
                    };
                    let pte = space.read_pte(va);
                    if !is_page_committed(vad, pte) {
                        return STATUS_NOT_COMMITTED;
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
                            return STATUS_PROCESS_IS_TERMINATING;
                        }
                        let Some(&vad) = inner.vads.find_containing(va) else {
                            return STATUS_NOT_COMMITTED;
                        };
                        let pte = space.read_pte(va);
                        if !is_page_committed(vad, pte) {
                            return STATUS_NOT_COMMITTED;
                        }
                        !arch_pt.present(pte)
                    };
                    if need_fault {
                        match resolve_in_space(space, va, Access::Read, false) {
                            UserFault::Resolved => {}
                            UserFault::GuardViolation | UserFault::StackOverflow => {
                                return STATUS_GUARD_PAGE_VIOLATION;
                            }
                            UserFault::AccessViolation | UserFault::NotUser => {
                                return STATUS_ACCESS_VIOLATION;
                            }
                            UserFault::InPageError(st) => return st,
                        }
                    }
                    va += PAGE_SIZE as u64;
                }
            }
        }
        if !locked {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
    } else {
        let mut inner = space.lock();
        if inner.torn_down {
            return STATUS_PROCESS_IS_TERMINATING;
        }
        let mut va = start;
        while va < end {
            let Some(&vad) = inner.vads.find_containing(va) else {
                return STATUS_NOT_COMMITTED;
            };
            if !is_page_committed(vad, space.read_pte(va)) {
                return STATUS_NOT_COMMITTED;
            }
            let state = inner.locked_pages.get(&va).copied().unwrap_or_default();
            if ((map_type & MAP_PROCESS) != 0 && !state.process)
                || ((map_type & MAP_SYSTEM) != 0 && state.system_count == 0)
            {
                return STATUS_NOT_LOCKED;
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

    // SAFETY: per the contract; fault-protected write-back of aligned range.
    if let Err(st) = unsafe {
        capture::write(
            base_address,
            core::ptr::with_exposed_provenance_mut(start as usize),
            mode,
        )
    } {
        return st;
    }
    // SAFETY: per the contract.
    if let Err(st) = unsafe { capture::write(region_size, (end - start) as usize, mode) } {
        return st;
    }
    STATUS_SUCCESS
}

/// [`NtLockVirtualMemory`](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtuallock):
/// lock committed virtual pages in the working set so the trimmer keeps them
/// resident until [`NtUnlockVirtualMemory`].
///
/// # Safety
/// `base_address` and `region_size` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtLockVirtualMemory(
    process_handle: nk_ntabi::ob::Handle,
    base_address: *mut *mut c_void,
    region_size: *mut usize,
    map_type: u32,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { lock_or_unlock_range(process_handle, base_address, region_size, map_type, true) }
}

/// [`NtUnlockVirtualMemory`](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualunlock):
/// unlock committed virtual pages previously locked by [`NtLockVirtualMemory`].
///
/// # Safety
/// `base_address` and `region_size` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtUnlockVirtualMemory(
    process_handle: nk_ntabi::ob::Handle,
    base_address: *mut *mut c_void,
    region_size: *mut usize,
    map_type: u32,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { lock_or_unlock_range(process_handle, base_address, region_size, map_type, false) }
}

/// Arm write-watch tracking on one present PTE (clears hardware dirty on
/// x86-64 via atomic `fetch_and_pte` observing its exact previous value, or
/// transitions to `AP_RO | WW` via Break-Before-Make `replace_pte_bbm` on
/// arm64, `M-12`). Returns `(was_dirty, needs_tlb_flush)`.
fn arm_write_watch_pte(space: &AddressSpace, va: u64, pte: u64) -> (bool, bool) {
    let arch_pt = arch::pt_arch();
    let armed = arch_pt.arm_write_watch(pte);
    if armed == pte {
        return (arch_pt.dirty(pte), false);
    }
    let set_bits = armed & !pte;
    let clear_bits = pte & !armed;
    if set_bits == 0 {
        let prev = space.fetch_and_pte(va, !clear_bits).unwrap_or(pte);
        (arch_pt.dirty(prev), true)
    } else if let Some((prev, flushed)) = space.replace_pte_bbm(va, armed) {
        (arch_pt.dirty(prev), !flushed)
    } else {
        (arch_pt.dirty(pte), false)
    }
}

/// [`NtGetWriteWatch`](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-getwritewatch):
/// retrieve the addresses of pages written in a `MEM_WRITE_WATCH` private region
/// since allocation or last reset, optionally resetting the watch state.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtGetWriteWatch(
    process_handle: nk_ntabi::ob::Handle,
    flags: u32,
    base_address: *mut c_void,
    region_size: usize,
    user_address_array: *mut *mut c_void,
    entries_in_user_address_array: *mut usize,
    granularity: *mut u32,
) -> NTSTATUS {
    const WRITE_WATCH_FLAG_RESET: u32 = 1;
    if (flags & !WRITE_WATCH_FLAG_RESET) != 0 {
        return STATUS_INVALID_PARAMETER_2;
    }
    if user_address_array.is_null()
        || entries_in_user_address_array.is_null()
        || granularity.is_null()
        || region_size == 0
    {
        return STATUS_INVALID_PARAMETER;
    }
    let mode = capture::mode();
    let target = match TargetProcess::resolve(process_handle, PROCESS_VM_OPERATION, mode) {
        Ok(t) => t,
        Err(st) => return st,
    };
    // SAFETY: per the contract.
    let capacity = match unsafe { capture::read(entries_in_user_address_array, mode) } {
        Ok(c) => c,
        Err(st) => return st,
    };
    let req_base = base_address.addr() as u64;
    let start = page_down(req_base);
    let Some(end) = req_base.checked_add(region_size as u64).and_then(page_up) else {
        return STATUS_INVALID_PARAMETER_4;
    };
    if start < MIN_USER_VA || end > USER_PROBE_VA || start >= end {
        return STATUS_INVALID_PARAMETER;
    }
    let space = match target.space() {
        Ok(s) => s,
        Err(st) => return st,
    };
    let reset = (flags & WRITE_WATCH_FLAG_RESET) != 0;
    let arch_pt = arch::pt_arch();
    let collected: alloc::vec::Vec<u64> = {
        let mut inner = space.lock();
        if inner.torn_down {
            return STATUS_PROCESS_IS_TERMINATING;
        }
        let Some(&vad) = inner.vads.find_containing(start) else {
            return STATUS_INVALID_PARAMETER;
        };
        if end > vad.end || !vad.write_watch {
            return STATUS_INVALID_PARAMETER;
        }
        // Harvest dirty pages and, when resetting, re-arm write-watch tracking
        // across `[start, end)` using the subtree-skipping range walker (`M-02`, `M-12`).
        let mut flush_lo = u64::MAX;
        let mut flush_hi = 0u64;
        let vad_start = vad.start;
        space.walk_ptes(start, end, |va, slot| {
            let pte = slot.load(core::sync::atomic::Ordering::Relaxed);
            if arch_pt.present(pte) {
                if reset {
                    let (was_dirty, need_flush) = arm_write_watch_pte(space, va, pte);
                    if was_dirty {
                        inner.record_write_watch(vad_start, va);
                    }
                    if need_flush {
                        flush_lo = flush_lo.min(va);
                        flush_hi = flush_hi.max(va + PAGE_SIZE as u64);
                    }
                } else if arch_pt.dirty(pte) {
                    inner.record_write_watch(vad_start, va);
                }
            }
            true
        });
        if flush_hi > flush_lo {
            arch::flush_tlb_range(
                flush_lo,
                ((flush_hi - flush_lo) / PAGE_SIZE as u64) as usize,
            );
        }
        if let Some(bm) = inner.write_watch.get_mut(&vad.start) {
            match bm.collect(start, end, capacity, reset) {
                Ok(out) => out,
                Err(st) => return st,
            }
        } else {
            alloc::vec::Vec::new()
        }
    };

    for (i, &addr) in collected.iter().enumerate() {
        let slot = user_address_array.wrapping_add(i);
        // SAFETY: `capture::write` probes each element for user mode.
        if let Err(st) = unsafe {
            capture::write(
                slot,
                core::ptr::with_exposed_provenance_mut(addr as usize),
                mode,
            )
        } {
            return st;
        }
    }
    // SAFETY: per the contract.
    if let Err(st) = unsafe { capture::write(entries_in_user_address_array, collected.len(), mode) }
    {
        return st;
    }
    // SAFETY: per the contract.
    if let Err(st) = unsafe { capture::write(granularity, PAGE_SIZE as u32, mode) } {
        return st;
    }
    STATUS_SUCCESS
}

/// [`NtResetWriteWatch`](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-resetwritewatch):
/// reset the write-tracking state for pages in `[base_address, base_address + region_size)`.
pub extern "C" fn NtResetWriteWatch(
    process_handle: nk_ntabi::ob::Handle,
    base_address: *mut c_void,
    region_size: usize,
) -> NTSTATUS {
    if region_size == 0 {
        return STATUS_INVALID_PARAMETER_3;
    }
    let mode = capture::mode();
    let target = match TargetProcess::resolve(process_handle, PROCESS_VM_OPERATION, mode) {
        Ok(t) => t,
        Err(st) => return st,
    };
    let req_base = base_address.addr() as u64;
    let start = page_down(req_base);
    let Some(end) = req_base.checked_add(region_size as u64).and_then(page_up) else {
        return STATUS_INVALID_PARAMETER_3;
    };
    if start < MIN_USER_VA || end > USER_PROBE_VA || start >= end {
        return STATUS_INVALID_PARAMETER;
    }
    let space = match target.space() {
        Ok(s) => s,
        Err(st) => return st,
    };
    let arch_pt = arch::pt_arch();
    let mut inner = space.lock();
    if inner.torn_down {
        return STATUS_PROCESS_IS_TERMINATING;
    }
    let Some(&vad) = inner.vads.find_containing(start) else {
        return STATUS_INVALID_PARAMETER;
    };
    if end > vad.end || !vad.write_watch {
        return STATUS_INVALID_PARAMETER;
    }
    let mut flush_lo = u64::MAX;
    let mut flush_hi = 0u64;
    space.walk_ptes(start, end, |va, slot| {
        let pte = slot.load(core::sync::atomic::Ordering::Relaxed);
        if arch_pt.present(pte) {
            let (_, need_flush) = arm_write_watch_pte(space, va, pte);
            if need_flush {
                flush_lo = flush_lo.min(va);
                flush_hi = flush_hi.max(va + PAGE_SIZE as u64);
            }
        }
        true
    });
    if flush_hi > flush_lo {
        arch::flush_tlb_range(
            flush_lo,
            ((flush_hi - flush_lo) / PAGE_SIZE as u64) as usize,
        );
    }
    if let Some(bm) = inner.write_watch.get_mut(&vad.start) {
        bm.clear_range(start, end);
    }
    STATUS_SUCCESS
}

/// `NtOpenPartition`: open a memory partition object (imported by `dxgmms2.sys`).
/// Creates a handle to a minimal `PARTITION_TYPE` object representing the
/// system memory partition.
///
/// # Safety
/// `partition_handle` and `object_attributes` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtOpenPartition(
    partition_handle: *mut nk_ntabi::ob::Handle,
    desired_access: u32,
    object_attributes: *const nk_ntabi::ob::OBJECT_ATTRIBUTES,
) -> NTSTATUS {
    let mode = capture::mode();
    if partition_handle.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let kernel_h = if !object_attributes.is_null() {
        // SAFETY: per the contract.
        match unsafe { capture::capture_object_attributes(object_attributes, mode) } {
            Ok(Some(oa)) => oa.attributes & 0x200 != 0,
            Ok(None) => false,
            Err(st) => return st,
        }
    } else {
        false
    };
    let Some(body) = crate::ob::object::create(&crate::ob::object::PARTITION_TYPE, 16) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    // SAFETY: `body` is a live referenced `PARTITION_TYPE` object.
    let opened = unsafe {
        crate::ob::handle::open_with(
            body,
            desired_access,
            nk_ob::handles::Attributes {
                inherit: false,
                protect_from_close: false,
            },
            crate::ob::handle::is_kernel_handle_open(
                mode,
                if kernel_h {
                    crate::ob::handle::OBJ_KERNEL_HANDLE
                } else {
                    0
                },
            ),
        )
    };
    // SAFETY: release creation reference (handle retains one on success).
    unsafe { crate::ob::object::dereference(body) };
    match opened {
        Ok(h) => {
            // SAFETY: per the contract.
            match unsafe {
                capture::write(partition_handle, nk_ntabi::ob::Handle::from_u64(h), mode)
            } {
                Ok(()) => STATUS_SUCCESS,
                Err(st) => {
                    let _ = crate::ob::handle::close_for(h, capture::handle_mode(mode));
                    st
                }
            }
        }
        Err(st) => st,
    }
}

/// [`NtReadVirtualMemory`](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-readprocessmemory).
///
/// # Safety
/// `buffer` and `bytes_read` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtReadVirtualMemory(
    process_handle: nk_ntabi::ob::Handle,
    base_address: *const c_void,
    buffer: *mut c_void,
    number_of_bytes_to_read: usize,
    number_of_bytes_read: *mut usize,
) -> NTSTATUS {
    let mode = capture::mode();
    let target = match TargetProcess::resolve(process_handle, PROCESS_VM_READ, mode) {
        Ok(t) => t,
        Err(st) => return st,
    };
    let src_va = base_address.addr() as u64;
    if src_va
        .checked_add(number_of_bytes_to_read as u64)
        .is_none_or(|end| end > USER_PROBE_VA)
    {
        return STATUS_ACCESS_VIOLATION;
    }
    if capture::is_user(mode) && !crate::mm::user::in_range(buffer.addr(), number_of_bytes_to_read)
    {
        return STATUS_ACCESS_VIOLATION;
    }

    let mut copied = 0usize;
    let mut status = STATUS_SUCCESS;
    let mut rem = number_of_bytes_to_read;
    let mut cur_src = src_va;
    let mut cur_dst = buffer.cast::<u8>();

    let space = match target.space() {
        Ok(s) => s,
        Err(st) => return st,
    };

    while rem > 0 {
        let off = (cur_src & PAGE_MASK) as usize;
        let chunk = rem.min(PAGE_SIZE - off);
        let Ok(pa) = fault_and_pin(space, cur_src, false, target.is_current()) else {
            status = STATUS_PARTIAL_COPY;
            break;
        };
        let src_ptr = phys_to_virt(pa).cast_const();
        // SAFETY: `pa` is pinned in the PFN database until `unpin_frame` below;
        // `cur_dst` is fault-protected for user mode.
        let copy_res = unsafe { crate::mm::user::copy(cur_dst, src_ptr, chunk) };
        super::pfn::unpin_frame(pa / PAGE_SIZE as u64);
        if copy_res.is_err() {
            status = STATUS_ACCESS_VIOLATION;
            break;
        }
        copied += chunk;
        cur_src += chunk as u64;
        cur_dst = cur_dst.wrapping_add(chunk);
        rem -= chunk;
    }

    if !number_of_bytes_read.is_null() {
        // SAFETY: per the contract; `capture::write` probes user pointers.
        let _ = unsafe { capture::write(number_of_bytes_read, copied, mode) };
    }
    status
}

/// [`NtWriteVirtualMemory`](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-writeprocessmemory).
///
/// # Safety
/// `buffer` and `bytes_written` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtWriteVirtualMemory(
    process_handle: nk_ntabi::ob::Handle,
    base_address: *mut c_void,
    buffer: *const c_void,
    number_of_bytes_to_write: usize,
    number_of_bytes_written: *mut usize,
) -> NTSTATUS {
    let mode = capture::mode();
    let target = match TargetProcess::resolve(process_handle, PROCESS_VM_WRITE, mode) {
        Ok(t) => t,
        Err(st) => return st,
    };
    let dst_va = base_address.addr() as u64;
    if dst_va
        .checked_add(number_of_bytes_to_write as u64)
        .is_none_or(|end| end > USER_PROBE_VA)
    {
        return STATUS_ACCESS_VIOLATION;
    }
    if capture::is_user(mode) && !crate::mm::user::in_range(buffer.addr(), number_of_bytes_to_write)
    {
        return STATUS_ACCESS_VIOLATION;
    }

    let mut copied = 0usize;
    let mut status = STATUS_SUCCESS;
    let mut rem = number_of_bytes_to_write;
    let mut cur_dst = dst_va;
    let mut cur_src = buffer.cast::<u8>();

    let space = match target.space() {
        Ok(s) => s,
        Err(st) => return st,
    };

    while rem > 0 {
        let off = (cur_dst & PAGE_MASK) as usize;
        let chunk = rem.min(PAGE_SIZE - off);
        let Ok(pa) = fault_and_pin(space, cur_dst, true, target.is_current()) else {
            status = STATUS_PARTIAL_COPY;
            break;
        };
        let dst_ptr = phys_to_virt(pa);
        // SAFETY: `pa` is pinned in the PFN database until `unpin_frame` below;
        // `cur_src` is fault-protected for user mode.
        let copy_res = unsafe { crate::mm::user::copy(dst_ptr, cur_src, chunk) };
        super::pfn::unpin_frame(pa / PAGE_SIZE as u64);
        if copy_res.is_err() {
            status = STATUS_ACCESS_VIOLATION;
            break;
        }
        copied += chunk;
        cur_dst += chunk as u64;
        cur_src = cur_src.wrapping_add(chunk);
        rem -= chunk;
    }

    if !number_of_bytes_written.is_null() {
        // SAFETY: per the contract; `capture::write` probes user pointers.
        let _ = unsafe { capture::write(number_of_bytes_written, copied, mode) };
    }
    status
}

/// [`MmCopyVirtualMemory`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/):
/// copy `buffer_size` bytes from `from_address` in `from_process` to
/// `to_address` in `to_process`, writing bytes copied into `return_size`.
///
/// # Safety
/// `from_process` and `to_process` are live `EPROCESS` pointers; `return_size`
/// is a valid writable kernel pointer (or null).
#[allow(non_snake_case, clippy::too_many_arguments)]
pub unsafe extern "C" fn MmCopyVirtualMemory(
    from_process: *mut process::Process,
    from_address: *const c_void,
    to_process: *mut process::Process,
    to_address: *mut c_void,
    buffer_size: usize,
    previous_mode: i8,
    return_size: *mut usize,
) -> NTSTATUS {
    if !return_size.is_null() {
        // SAFETY: per the contract.
        unsafe { return_size.write(0) };
    }
    if from_process.is_null() || to_process.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if buffer_size == 0 {
        return STATUS_SUCCESS;
    }
    let cur_proc = process::PsGetCurrentProcess();
    let src_proc = from_process;
    let dst_proc = to_process;
    let src_va = from_address.addr() as u64;
    let dst_va = to_address.addr() as u64;

    if previous_mode != 0
        && (src_va
            .checked_add(buffer_size as u64)
            .is_none_or(|e| e > USER_PROBE_VA)
            || dst_va
                .checked_add(buffer_size as u64)
                .is_none_or(|e| e > USER_PROBE_VA))
    {
        return STATUS_ACCESS_VIOLATION;
    }

    // SAFETY: callers pass live referenced `EPROCESS` pointers.
    let src_space = unsafe { process::address_space(src_proc) };
    // SAFETY: as above.
    let dst_space = unsafe { process::address_space(dst_proc) };

    let mut copied = 0usize;
    let mut status = STATUS_SUCCESS;
    let mut rem = buffer_size;
    let mut cur_src = src_va;
    let mut cur_dst = dst_va;
    let src_is_current = src_proc == cur_proc;
    let dst_is_current = dst_proc == cur_proc;

    while rem > 0 {
        let src_off = (cur_src & PAGE_MASK) as usize;
        let dst_off = (cur_dst & PAGE_MASK) as usize;
        let chunk = rem.min(PAGE_SIZE - src_off).min(PAGE_SIZE - dst_off);

        let src_pin = if cur_src < USER_PROBE_VA {
            let Some(sp) = src_space else {
                status = STATUS_PARTIAL_COPY;
                break;
            };
            match fault_and_pin(sp, cur_src, false, src_is_current) {
                Ok(pa) => Some(pa),
                Err(_) => {
                    status = STATUS_PARTIAL_COPY;
                    break;
                }
            }
        } else {
            if previous_mode != 0 {
                status = STATUS_ACCESS_VIOLATION;
                break;
            }
            None
        };

        let dst_pin = if cur_dst < USER_PROBE_VA {
            let Some(sp) = dst_space else {
                if let Some(pa) = src_pin {
                    super::pfn::unpin_frame(pa / PAGE_SIZE as u64);
                }
                status = STATUS_PARTIAL_COPY;
                break;
            };
            match fault_and_pin(sp, cur_dst, true, dst_is_current) {
                Ok(pa) => Some(pa),
                Err(_) => {
                    if let Some(pa) = src_pin {
                        super::pfn::unpin_frame(pa / PAGE_SIZE as u64);
                    }
                    status = STATUS_PARTIAL_COPY;
                    break;
                }
            }
        } else {
            if previous_mode != 0 {
                if let Some(pa) = src_pin {
                    super::pfn::unpin_frame(pa / PAGE_SIZE as u64);
                }
                status = STATUS_ACCESS_VIOLATION;
                break;
            }
            None
        };

        let src_ptr = match src_pin {
            Some(pa) => phys_to_virt(pa).cast_const(),
            None => core::ptr::with_exposed_provenance::<u8>(cur_src as usize),
        };
        let dst_ptr = match dst_pin {
            Some(pa) => phys_to_virt(pa),
            None => core::ptr::with_exposed_provenance_mut::<u8>(cur_dst as usize),
        };

        // SAFETY: user endpoints are pinned in PFN database until unpin below;
        // kernel endpoints are trusted per `previous_mode == 0`. Use `copy` in
        // case `from_process == to_process` and ranges overlap.
        unsafe { core::ptr::copy(src_ptr, dst_ptr, chunk) };

        if let Some(pa) = dst_pin {
            super::pfn::unpin_frame(pa / PAGE_SIZE as u64);
        }
        if let Some(pa) = src_pin {
            super::pfn::unpin_frame(pa / PAGE_SIZE as u64);
        }

        copied += chunk;
        cur_src += chunk as u64;
        cur_dst += chunk as u64;
        rem -= chunk;
    }

    if !return_size.is_null() {
        // SAFETY: per the contract.
        unsafe { return_size.write(copied) };
    }
    status
}

/// Resolve any demand-zero/CoW/prototype fault on `va` inside `space`, pin its
/// physical frame in the PFN database while holding `space.lock()`, and return
/// the byte-exact physical address `pa + (va & 0xFFF)`. Caller MUST balance with
/// `pfn::unpin_frame(pa / PAGE_SIZE as u64)`.
fn fault_and_pin(
    space: &AddressSpace,
    va: u64,
    write: bool,
    is_current: bool,
) -> Result<u64, NTSTATUS> {
    let access = if write { Access::Write } else { Access::Read };
    let page = page_down(va);
    let arch_pt = arch::pt_arch();
    for _ in 0..8 {
        match resolve_in_space(space, va, access, is_current) {
            UserFault::Resolved => {
                let mut inner = space.lock();
                let raw = space.read_pte(page);
                if !arch_pt.present(raw) || (write && !arch_pt.writable(raw)) {
                    // Concurrent trim or protect raced between resolve and lock; retry.
                    continue;
                }
                let page_pa = arch_pt.addr(raw);
                super::pfn::pin_frame(page_pa / PAGE_SIZE as u64, write)?;
                if write
                    && let Some(&vad) = inner.vads.find_containing(page)
                    && vad.write_watch
                {
                    inner.record_write_watch(vad.start, page);
                }
                return Ok(page_pa + (va & PAGE_MASK));
            }
            UserFault::InPageError(st) => return Err(st),
            _ => return Err(STATUS_ACCESS_VIOLATION),
        }
    }
    Err(STATUS_ACCESS_VIOLATION)
}

/// Resolve and PFN-pin a user page for `MmProbeAndLockPages` (faulting in
/// demand-zero / CoW / mapped pages if needed) and return its physical page
/// address. Balanced by `pfn::unpin_frame` in `MmUnlockPages`.
pub fn probe_and_lock_user_page(va: u64, write: bool) -> Result<u64, NTSTATUS> {
    let proc = process::PsGetCurrentProcess();
    // SAFETY: current process is always live.
    let Some(space) = (unsafe { process::address_space(proc) }) else {
        return Err(STATUS_ACCESS_VIOLATION);
    };
    let page = page_down(va);
    fault_and_pin(space, page, write, true)
}

/// Attempt Windows-style automatic user stack growth after a `PAGE_GUARD`
/// fault at `page` inside `vad`. Returns `Some(UserFault::Resolved)` if stack
/// grew transparently, `Some(UserFault::StackOverflow)` if the stack hit its
/// bottom limit, or `None` if `page` is not inside the current thread's stack.
fn try_grow_user_stack(
    page: u64,
    vad: Vad,
    space: &AddressSpace,
    inner: &mut AddressSpaceInner,
) -> Option<UserFault> {
    let me = thread::current();
    if me.is_null() {
        return None;
    }
    // SAFETY: `me` is the running thread.
    let teb = unsafe { thread::object_field::<u64>(me, thread_layout::TEB).read() };
    if teb == 0 || teb >= USER_PROBE_VA {
        return None;
    }
    // Read TEB.StackBase, TEB.StackLimit, TEB.DeallocationStack directly from
    // the address space (via `translate` + `phys_to_virt` so we don't recurse
    // into page faults while holding `space.lock()`!).
    let read_u64 = |offset: u64| -> Option<u64> {
        let addr = teb.checked_add(offset)?;
        let pte = space.read_pte(page_down(addr));
        let arch_pt = arch::pt_arch();
        if !arch_pt.present(pte) {
            return None;
        }
        let pa = arch_pt.addr(pte) + (addr & PAGE_MASK);
        // SAFETY: `pa` is a valid resident page of the current process's TEB.
        Some(unsafe { phys_to_virt(pa).cast::<u64>().read_unaligned() })
    };
    let write_u64 = |offset: u64, val: u64| {
        if let Some(addr) = teb.checked_add(offset) {
            let pte = space.read_pte(page_down(addr));
            let arch_pt = arch::pt_arch();
            if arch_pt.present(pte) && arch_pt.writable(pte) {
                let pa = arch_pt.addr(pte) + (addr & PAGE_MASK);
                // SAFETY: `pa` is a valid writable resident page of the TEB.
                unsafe { phys_to_virt(pa).cast::<u64>().write_unaligned(val) };
            }
        }
    };

    let stack_base = read_u64(TEB_STACK_BASE)?;
    let stack_limit = read_u64(TEB_STACK_LIMIT)?;
    let dealloc = read_u64(TEB_DEALLOCATION_STACK)?;
    if dealloc == 0 || page < dealloc || page >= stack_base {
        return None;
    }
    if page < stack_limit {
        write_u64(TEB_STACK_LIMIT, page);
    }
    // Leave at least one page above `dealloc` so the final page triggers
    // `STATUS_STACK_OVERFLOW` before running off the bottom of the stack VAD.
    let next_guard = page.checked_sub(PAGE_SIZE as u64)?;
    if next_guard >= dealloc + PAGE_SIZE as u64 && vad.contains(next_guard) {
        if !is_page_committed(vad, space.read_pte(next_guard)) && inner.try_charge_commit(1) {
            let dz = UserSwPte::DemandZero {
                mm_prot: MM_PROT_READWRITE | MM_PROT_GUARD,
            }
            .encode();
            if space.write_pte(next_guard, dz).is_ok() {
                if let Some(v) = inner.vads.find_containing_mut(next_guard) {
                    v.committed_pages += 1;
                }
            } else {
                inner.uncharge_commit(1);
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
    if crate::ke::irql::current() == crate::ke::irql::PASSIVE_LEVEL
        && crate::ke::mutex::KeAreApcsDisabled() == 0
        && crate::ke::thread::with_passive_ranks(|h| h.depth() == 0).unwrap_or(true)
    {
        super::trim::ensure_free_frames(super::trim::LOW_WATER_FRAMES);
    }

    let page = page_down(va);
    let arch_pt = arch::pt_arch();
    let mut inner = space.lock();
    if inner.torn_down {
        return UserFault::AccessViolation;
    }
    let Some(vad) = inner.vads.find_containing(page).copied() else {
        return UserFault::AccessViolation;
    };

    let raw = space.read_pte(page);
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
                let _ = space.fetch_or_pte(page, arch::PTE_ACCESSED_BIT);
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
            let _ = space.replace_pte_bbm(page, disarmed);
            if !arch::REQUIRES_BBM {
                arch::flush_tlb_page(page);
            }
            inner.record_write_watch(vad.start, page);
            return UserFault::Resolved;
        }
        // Copy-on-Write break on write fault to a COW-marked valid page.
        if access == Access::Write && (raw & arch_pt.cow_bit()) != 0 {
            let old_pa = arch_pt.addr(raw);
            let Some(new_pa) = alloc_frames(1) else {
                return UserFault::InPageError(STATUS_INSUFFICIENT_RESOURCES);
            };
            // SAFETY: both `old_pa` and `new_pa` are valid 4 KiB frames in the direct map.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    phys_to_virt(old_pa),
                    phys_to_virt(new_pa),
                    PAGE_SIZE,
                );
            }
            let old_mm = user_hw_to_mm(false, executable, true);
            let new_mm = mm_break_cow(old_mm);
            let Some((hw_prot, _)) = mm_to_user_hw(new_mm) else {
                // SAFETY: physical frames are unmapped and no longer referenced.
                unsafe { free_frames(new_pa, 1) };
                return UserFault::AccessViolation;
            };
            if executable {
                arch::sync_icache(phys_to_virt(new_pa), PAGE_SIZE);
            }
            let new_pte = valid_user_pte(new_pa, hw_prot, false);
            match space.replace_pte_bbm(page, new_pte) {
                Some((_, flushed)) => {
                    if !flushed {
                        arch::flush_tlb_page(page);
                    }
                }
                None => {
                    // SAFETY: physical frames are unmapped and no longer referenced.
                    unsafe { free_frames(new_pa, 1) };
                    return UserFault::InPageError(STATUS_INSUFFICIENT_RESOURCES);
                }
            }
            // Release old frame ownership per VAD kind.
            match vad.kind {
                // SAFETY: physical frames are unmapped and no longer referenced.
                VadKind::Private => unsafe { free_frames(old_pa, 1) },
                VadKind::Mapped { .. } => super::view::cow_released_frame(vad, page, old_pa),
            }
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
            if mm_is_guard(mm_prot) {
                let base_prot = mm_prot & !MM_PROT_GUARD;
                let Some(pa) = alloc_frames(1) else {
                    return UserFault::InPageError(STATUS_INSUFFICIENT_RESOURCES);
                };
                let eff_prot = if access == Access::Write && mm_is_cow(base_prot) {
                    mm_break_cow(base_prot)
                } else {
                    base_prot
                };
                let new_entry = if let Some((hw_prot, cow)) = mm_to_user_hw(eff_prot) {
                    valid_user_pte_for_vad(pa, hw_prot, cow, vad.write_watch)
                } else {
                    UserSwPte::Transition {
                        pfn: pa / PAGE_SIZE as u64,
                        mm_prot: eff_prot,
                    }
                    .encode()
                };
                if space.write_pte(page, new_entry).is_err() {
                    // SAFETY: physical frames are unmapped and no longer referenced.
                    unsafe { free_frames(pa, 1) };
                    return UserFault::InPageError(STATUS_INSUFFICIENT_RESOURCES);
                }
                arch::mapping_sync();
                if allow_stack_growth
                    && let Some(outcome) = try_grow_user_stack(page, vad, space, &mut inner)
                {
                    return outcome;
                }
                return UserFault::GuardViolation;
            }
            if !access_allowed(mm_prot, access) {
                return UserFault::AccessViolation;
            }
            let Some(pa) = alloc_frames(1) else {
                return UserFault::InPageError(STATUS_INSUFFICIENT_RESOURCES);
            };
            // Writing a demand-zero WRITECOPY page breaks CoW immediately.
            let eff_prot = if access == Access::Write && mm_is_cow(mm_prot) {
                mm_break_cow(mm_prot)
            } else {
                mm_prot
            };
            let Some((hw_prot, cow)) = mm_to_user_hw(eff_prot) else {
                // SAFETY: physical frames are unmapped and no longer referenced.
                unsafe { free_frames(pa, 1) };
                return UserFault::AccessViolation;
            };
            let new_pte = valid_user_pte_for_vad(
                pa,
                hw_prot,
                cow,
                vad.write_watch && access != Access::Write,
            );
            if space.write_pte(page, new_pte).is_err() {
                // SAFETY: physical frames are unmapped and no longer referenced.
                unsafe { free_frames(pa, 1) };
                return UserFault::InPageError(STATUS_INSUFFICIENT_RESOURCES);
            }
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
                return UserFault::InPageError(STATUS_IO_DEVICE_ERROR);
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
            let Some(pa) = alloc_frames(1) else {
                return UserFault::InPageError(STATUS_INSUFFICIENT_RESOURCES);
            };
            let st = super::pagefile::read_page(pf_index, page_offset, pa);
            if nt_error(st) {
                // SAFETY: physical frames are unmapped and no longer referenced.
                unsafe { free_frames(pa, 1) };
                return UserFault::InPageError(st);
            }
            let mut inner = space.lock();
            // Re-verify PTE is still the exact same Pagefile slot. Because
            // `_slot_pin` keeps `(pf_index, page_offset)` allocated in the
            // bitmap, no newly swapped page can reuse it and cause an ABA match.
            if space.read_pte(page) != raw {
                // SAFETY: physical frames are unmapped and no longer referenced.
                unsafe { free_frames(pa, 1) };
                return UserFault::Resolved;
            }
            let eff_prot = if access == Access::Write && mm_is_cow(base_prot) {
                mm_break_cow(base_prot)
            } else {
                base_prot
            };
            let new_entry = if let Some((hw_prot, cow)) = mm_to_user_hw(eff_prot) {
                valid_user_pte_for_vad(
                    pa,
                    hw_prot,
                    cow,
                    vad.write_watch && (is_guard || access != Access::Write),
                )
            } else {
                UserSwPte::Transition {
                    pfn: pa / PAGE_SIZE as u64,
                    mm_prot: eff_prot,
                }
                .encode()
            };
            if space.write_pte(page, new_entry).is_err() {
                // SAFETY: physical frames are unmapped and no longer referenced.
                unsafe { free_frames(pa, 1) };
                return UserFault::InPageError(STATUS_INSUFFICIENT_RESOURCES);
            }
            if !is_guard && access == Access::Write && vad.write_watch {
                inner.record_write_watch(vad.start, page);
            }
            super::pagefile::free_slot(pf_index, page_offset);
            arch::mapping_sync();
            if is_guard {
                if allow_stack_growth
                    && let Some(outcome) = try_grow_user_stack(page, vad, space, &mut inner)
                {
                    return outcome;
                }
                UserFault::GuardViolation
            } else {
                UserFault::Resolved
            }
        }
        UserSwPte::Transition { pfn, mm_prot } => {
            let pa = pfn * PAGE_SIZE as u64;
            let is_shared = matches!(
                vad.kind,
                VadKind::Mapped {
                    share_write: false,
                    ..
                }
            ) && super::view::is_shared_frame(vad, page, pa);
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
                    downgrade_shared_write_prot(vad, page, pa, mm_prot)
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
                if space.write_pte(page, new_entry).is_err() {
                    return UserFault::InPageError(STATUS_INSUFFICIENT_RESOURCES);
                }
                if access == Access::Write && vad.write_watch {
                    inner.record_write_watch(vad.start, page);
                }
                arch::mapping_sync();
                return UserFault::Resolved;
            }
            let base_prot = if is_shared {
                downgrade_shared_write_prot(vad, page, pa, mm_prot & !MM_PROT_GUARD)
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
            if space.write_pte(page, new_entry).is_err() {
                return UserFault::InPageError(STATUS_INSUFFICIENT_RESOURCES);
            }
            arch::flush_tlb_page(page);
            if allow_stack_growth
                && let Some(outcome) = try_grow_user_stack(page, vad, space, &mut inner)
            {
                return outcome;
            }
            UserFault::GuardViolation
        }
        UserSwPte::Prototype { mm_prot, .. } => {
            let VadKind::Mapped {
                section: sec_addr, ..
            } = vad.kind
            else {
                return UserFault::AccessViolation;
            };
            let section_body =
                core::ptr::with_exposed_provenance_mut::<super::section::Section>(sec_addr);
            // Take a section reference WHILE still holding `space.lock()` so a
            // concurrent `NtUnmapViewOfSection` cannot free `section_body` in
            // the gap before `fault_mapped_page` runs.
            // SAFETY: `vad` in `inner.vads` owns a live reference to `section_body`.
            let section_ref = unsafe { crate::ob::object::ObRef::new_typed(section_body) };
            // Drop `space.lock()` before resolving a mapped section page so
            // data-file paging I/O can block freely without holding the VAD lock.
            drop(inner);
            super::view::fault_mapped_page(space, vad, &section_ref, page, access, mm_prot, raw)
        }
    }
}

/// True if `va` falls inside a VAD of the current process's [`AddressSpace`].
pub fn has_vad_at(va: u64) -> bool {
    let proc = process::PsGetCurrentProcess();
    if proc.is_null() {
        return false;
    }
    // SAFETY: current process is live.
    let Some(space) = (unsafe { process::address_space(proc) }) else {
        return false;
    };
    space.read().vads.find_containing(va).is_some()
}

/// Entry point from `mm::fault::page_fault` for any low-half virtual address.
pub fn handle_fault(va: u64, access: Access, _user_mode: bool) -> UserFault {
    let proc = process::PsGetCurrentProcess();
    if proc.is_null() {
        return UserFault::NotUser;
    }
    // SAFETY: current process is live for the duration of the fault.
    let Some(space) = (unsafe { process::address_space(proc) }) else {
        return UserFault::NotUser;
    };
    // Allow automatic user stack growth even when kernel mode touches the
    // thread's stack guard page on its behalf (e.g. `mm::user::copy`,
    // `ProbeForWrite`), matching Windows' `MmAccessFault`.
    resolve_in_space(space, va, access, true)
}

/// [`NtCreatePagingFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/)
/// (slot 181, 4 args): create and activate a disk-backed OS paging file.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtCreatePagingFile(
    page_file_name: *const nk_ntabi::io::UNICODE_STRING,
    minimum_size: *const i64,
    maximum_size: *const i64,
    priority: u32,
) -> NTSTATUS {
    if page_file_name.is_null() || minimum_size.is_null() || maximum_size.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mode = capture::mode();
    let priv_luid = nk_ntabi::se::LUID {
        LowPart: 15, // SeCreatePagefilePrivilege
        HighPart: 0,
    };
    if crate::se::access::SeSinglePrivilegeCheck(priv_luid, mode) == 0 {
        return STATUS_PRIVILEGE_NOT_HELD;
    }
    // SAFETY: per the contract; `capture` probes user pointers.
    let name = match unsafe { capture::capture_unicode_string(page_file_name, mode) } {
        Ok(s) => s,
        Err(st) => return st,
    };
    // SAFETY: per the contract.
    let min_val = match unsafe { capture::read(minimum_size, mode) } {
        Ok(v) if v <= 0 => return STATUS_INVALID_PARAMETER_2,
        Ok(v) => v as u64,
        Err(st) => return st,
    };
    // SAFETY: per the contract.
    let max_val = match unsafe { capture::read(maximum_size, mode) } {
        Ok(v) if v < min_val as i64 => return STATUS_INVALID_PARAMETER_3,
        Ok(v) => v as u64,
        Err(st) => return st,
    };
    super::pagefile::create_paging_file(&name, min_val, max_val, priority)
}

/// Heap-owned handle returned by [`MmSecureVirtualMemory`] and freed by
/// [`MmUnsecureVirtualMemory`].
struct SecureHandle {
    /// Referenced `EPROCESS` owning the secured address space (null for System sentinel).
    process: *mut process::Process,
    id: u64,
}

/// [`MmSecureVirtualMemory`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmsecurevirtualmemory):
/// pin `[address, address + size)` in the current process's address space so it
/// cannot be freed, unmapped, or protected below `probe_mode` until
/// [`MmUnsecureVirtualMemory`].
#[allow(non_snake_case)]
pub extern "C" fn MmSecureVirtualMemory(
    address: *mut c_void,
    size: usize,
    probe_mode: u32,
) -> *mut c_void {
    if address.is_null() || size == 0 || !super::user::in_range(address.addr(), size) {
        return core::ptr::null_mut();
    }
    let start = page_down(address.addr() as u64);
    let Some(end) = (address.addr() as u64)
        .checked_add(size as u64)
        .and_then(page_up)
    else {
        return core::ptr::null_mut();
    };
    let proc = process::PsGetCurrentProcess();
    if proc.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: current process is live.
    let Some(space) = (unsafe { process::address_space(proc) }) else {
        let Ok(h) = crate::rt::try_box(SecureHandle {
            process: core::ptr::null_mut(),
            id: 0,
        }) else {
            return core::ptr::null_mut();
        };
        return alloc::boxed::Box::into_raw(h).cast();
    };
    let id = {
        let mut inner = space.lock();
        if inner.torn_down {
            return core::ptr::null_mut();
        }
        let probe_check = nk_mm::vad::SecureRange {
            id: 0,
            start,
            end,
            probe_mode,
        };
        // Verify range is currently covered by VADs with compatible protection.
        let mut va = start;
        while va < end {
            let Some(&vad) = inner.vads.find_containing(va) else {
                return core::ptr::null_mut();
            };
            if !probe_check.allows_protect(vad.protect) {
                return core::ptr::null_mut();
            }
            va = vad.end.min(end);
        }
        let Some(id) = inner.add_secure(start, end, probe_mode) else {
            return core::ptr::null_mut();
        };
        id
    };
    let Ok(h) = crate::rt::try_box(SecureHandle { process: proc, id }) else {
        space.lock().remove_secure(id);
        return core::ptr::null_mut();
    };
    // SAFETY: keep `proc` alive until `MmUnsecureVirtualMemory`.
    unsafe { crate::ob::object::reference(proc.cast()) };
    alloc::boxed::Box::into_raw(h).cast()
}

/// [`MmUnsecureVirtualMemory`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmunsecurevirtualmemory):
/// release a handle returned by [`MmSecureVirtualMemory`].
///
/// # Safety
/// `secure_handle` must have been returned by [`MmSecureVirtualMemory`] and not
/// already released.
#[allow(non_snake_case)]
pub unsafe extern "C" fn MmUnsecureVirtualMemory(secure_handle: *mut c_void) {
    if secure_handle.is_null() {
        return;
    }
    // SAFETY: per the contract; exclusive ownership of `SecureHandle`.
    let h = unsafe { alloc::boxed::Box::from_raw(secure_handle.cast::<SecureHandle>()) };
    if !h.process.is_null() {
        // SAFETY: `h.process` holds an `ob::object` reference taken in `MmSecureVirtualMemory`.
        if let Some(space) = unsafe { process::address_space(h.process) } {
            space.lock().remove_secure(h.id);
        }
        // SAFETY: balanced against `object::reference` in `MmSecureVirtualMemory`.
        unsafe { crate::ob::object::dereference(h.process.cast()) };
    }
}

/// [`MmRotatePhysicalView`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmrotatephysicalview):
/// rotate physical backing pages of a user virtual range (used by WDDM aperture
/// managers on discrete GPUs; unsupported on linear GOP/WARP adapters).
#[allow(non_snake_case)]
pub extern "C" fn MmRotatePhysicalView(
    _virtual_address: *mut c_void,
    _number_of_bytes: *mut usize,
    _new_mdl: *mut c_void,
    _direction: u32,
    _copy_function: *mut c_void,
    _context: *mut c_void,
) -> NTSTATUS {
    STATUS_NOT_SUPPORTED
}

/// Commit a reserved user virtual range `[base_va, base_va + size)` as
/// `PAGE_READWRITE` in `proc_body`'s address space.
///
/// # Safety
/// `proc_body` must point to a live referenced `PROCESS_TYPE` body.
pub(crate) unsafe fn commit_process_range(
    proc_body: *mut process::Process,
    base_va: u64,
    size: u64,
) -> Result<(), NTSTATUS> {
    if size == 0
        || base_va < MIN_USER_VA
        || base_va.checked_add(size).is_none_or(|e| e > USER_PROBE_VA)
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let target = TargetProcess {
        proc: proc_body,
        _owned: None,
    };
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

/// Read `dst.len()` bytes from `src_va` in `proc_body`'s address space.
///
/// # Safety
/// `proc_body` must point to a live referenced `PROCESS_TYPE` body.
pub(crate) unsafe fn read_process_bytes(
    proc_body: *mut process::Process,
    src_va: u64,
    dst: &mut [u8],
) -> Result<(), NTSTATUS> {
    if dst.is_empty() {
        return Ok(());
    }
    if src_va < MIN_USER_VA
        || src_va
            .checked_add(dst.len() as u64)
            .is_none_or(|e| e > USER_PROBE_VA)
    {
        return Err(STATUS_ACCESS_VIOLATION);
    }
    let is_cur = proc_body == process::PsGetCurrentProcess();
    // SAFETY: `proc_body` is a live `EPROCESS`.
    let space = unsafe { process::address_space(proc_body) }.ok_or(STATUS_INVALID_HANDLE)?;
    let mut cur = src_va;
    let mut off_dst = 0usize;
    while off_dst < dst.len() {
        let page_off = (cur & PAGE_MASK) as usize;
        let chunk = (dst.len() - off_dst).min(PAGE_SIZE - page_off);
        let pa = fault_and_pin(space, cur, false, is_cur).map_err(|_| STATUS_ACCESS_VIOLATION)?;
        let src_ptr = phys_to_virt(pa);
        // SAFETY: `pa` is pinned until `unpin_frame`; `chunk` fits in one page.
        unsafe {
            core::ptr::copy_nonoverlapping(src_ptr, dst.as_mut_ptr().add(off_dst), chunk);
        }
        super::pfn::unpin_frame(pa / PAGE_SIZE as u64);
        cur += chunk as u64;
        off_dst += chunk;
    }
    Ok(())
}

/// Write `src` to `dst_va` in `proc_body`'s address space.
///
/// # Safety
/// `proc_body` must point to a live referenced `PROCESS_TYPE` body.
pub(crate) unsafe fn write_process_bytes(
    proc_body: *mut process::Process,
    dst_va: u64,
    src: &[u8],
) -> Result<(), NTSTATUS> {
    if src.is_empty() {
        return Ok(());
    }
    if dst_va < MIN_USER_VA
        || dst_va
            .checked_add(src.len() as u64)
            .is_none_or(|e| e > USER_PROBE_VA)
    {
        return Err(STATUS_ACCESS_VIOLATION);
    }
    let is_cur = proc_body == process::PsGetCurrentProcess();
    // SAFETY: `proc_body` is a live `EPROCESS`.
    let space = unsafe { process::address_space(proc_body) }.ok_or(STATUS_INVALID_HANDLE)?;
    let mut cur = dst_va;
    let mut off_src = 0usize;
    while off_src < src.len() {
        let page_off = (cur & PAGE_MASK) as usize;
        let chunk = (src.len() - off_src).min(PAGE_SIZE - page_off);
        let pa = fault_and_pin(space, cur, true, is_cur).map_err(|_| STATUS_ACCESS_VIOLATION)?;
        let dst_ptr = phys_to_virt(pa);
        // SAFETY: `pa` is pinned until `unpin_frame`; `chunk` fits in one page.
        unsafe {
            core::ptr::copy_nonoverlapping(src.as_ptr().add(off_src), dst_ptr, chunk);
        }
        super::pfn::unpin_frame(pa / PAGE_SIZE as u64);
        cur += chunk as u64;
        off_src += chunk;
    }
    Ok(())
}

/// Atomically push `entry_va` onto a user-mode `SINGLE_LIST_ENTRY` head at
/// `head_va` in `proc_body`'s address space (`*entry_va = old; *head_va = entry_va`),
/// returning the previous head value `old` (`0` when the list was empty).
///
/// # Safety
/// `proc_body` must point to a live referenced `PROCESS_TYPE` body.
pub(crate) unsafe fn atomic_push_slist_u64(
    proc_body: *mut process::Process,
    head_va: u64,
    entry_va: u64,
) -> Result<u64, NTSTATUS> {
    use core::sync::atomic::{AtomicU64, Ordering};
    if (head_va & 7) != 0
        || (entry_va & 7) != 0
        || head_va == entry_va
        || head_va < MIN_USER_VA
        || entry_va < MIN_USER_VA
        || head_va.checked_add(8).is_none_or(|e| e > USER_PROBE_VA)
        || entry_va.checked_add(8).is_none_or(|e| e > USER_PROBE_VA)
    {
        return Err(STATUS_ACCESS_VIOLATION);
    }
    let is_cur = proc_body == process::PsGetCurrentProcess();
    // SAFETY: `proc_body` is a live `EPROCESS`.
    let space = unsafe { process::address_space(proc_body) }.ok_or(STATUS_INVALID_HANDLE)?;
    let head_pa =
        fault_and_pin(space, head_va, true, is_cur).map_err(|_| STATUS_ACCESS_VIOLATION)?;
    let Ok(entry_pa) = fault_and_pin(space, entry_va, true, is_cur) else {
        super::pfn::unpin_frame(head_pa / PAGE_SIZE as u64);
        return Err(STATUS_ACCESS_VIOLATION);
    };
    let mut prev_head = None;
    // SAFETY: both addresses are 8-byte aligned, writable, and pinned in PFN.
    unsafe {
        let head_atom = &*phys_to_virt(head_pa).cast::<AtomicU64>();
        let entry_atom = &*phys_to_virt(entry_pa).cast::<AtomicU64>();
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
    }
    super::pfn::unpin_frame(entry_pa / PAGE_SIZE as u64);
    super::pfn::unpin_frame(head_pa / PAGE_SIZE as u64);
    prev_head.ok_or(STATUS_INSUFFICIENT_RESOURCES)
}

/// Atomically increment a 4-byte aligned `u32` at `va` in `proc_body`'s address space.
///
/// # Safety
/// `proc_body` must point to a live referenced `PROCESS_TYPE` body.
pub(crate) unsafe fn atomic_inc_u32(
    proc_body: *mut process::Process,
    va: u64,
) -> Result<u32, NTSTATUS> {
    use core::sync::atomic::{AtomicU32, Ordering};
    if (va & 3) != 0 || va < MIN_USER_VA || va.checked_add(4).is_none_or(|e| e > USER_PROBE_VA) {
        return Err(STATUS_ACCESS_VIOLATION);
    }
    let is_cur = proc_body == process::PsGetCurrentProcess();
    // SAFETY: `proc_body` is a live `EPROCESS`.
    let space = unsafe { process::address_space(proc_body) }.ok_or(STATUS_INVALID_HANDLE)?;
    let pa = fault_and_pin(space, va, true, is_cur).map_err(|_| STATUS_ACCESS_VIOLATION)?;
    // SAFETY: 4-byte aligned, writable, pinned frame.
    let prev = unsafe { (&*phys_to_virt(pa).cast::<AtomicU32>()).fetch_add(1, Ordering::AcqRel) };
    super::pfn::unpin_frame(pa / PAGE_SIZE as u64);
    Ok(prev)
}

/// Atomically OR `mask` into a 4-byte aligned `u32` at `va` in `proc_body`'s
/// address space, returning the previous value.
///
/// # Safety
/// `proc_body` must point to a live referenced `PROCESS_TYPE` body.
pub(crate) unsafe fn atomic_or_u32(
    proc_body: *mut process::Process,
    va: u64,
    mask: u32,
) -> Result<u32, NTSTATUS> {
    use core::sync::atomic::{AtomicU32, Ordering};
    if (va & 3) != 0 || va < MIN_USER_VA || va.checked_add(4).is_none_or(|e| e > USER_PROBE_VA) {
        return Err(STATUS_ACCESS_VIOLATION);
    }
    let is_cur = proc_body == process::PsGetCurrentProcess();
    // SAFETY: `proc_body` is a live `EPROCESS`.
    let space = unsafe { process::address_space(proc_body) }.ok_or(STATUS_INVALID_HANDLE)?;
    let pa = fault_and_pin(space, va, true, is_cur).map_err(|_| STATUS_ACCESS_VIOLATION)?;
    // SAFETY: 4-byte aligned, writable, pinned frame.
    let prev = unsafe { (&*phys_to_virt(pa).cast::<AtomicU32>()).fetch_or(mask, Ordering::AcqRel) };
    super::pfn::unpin_frame(pa / PAGE_SIZE as u64);
    Ok(prev)
}

/// Atomically AND `mask` into a 4-byte aligned `u32` at `va` in `proc_body`'s
/// address space, returning the previous value.
///
/// # Safety
/// `proc_body` must point to a live referenced `PROCESS_TYPE` body.
pub(crate) unsafe fn atomic_and_u32(
    proc_body: *mut process::Process,
    va: u64,
    mask: u32,
) -> Result<u32, NTSTATUS> {
    use core::sync::atomic::{AtomicU32, Ordering};
    if (va & 3) != 0 || va < MIN_USER_VA || va.checked_add(4).is_none_or(|e| e > USER_PROBE_VA) {
        return Err(STATUS_ACCESS_VIOLATION);
    }
    let is_cur = proc_body == process::PsGetCurrentProcess();
    // SAFETY: `proc_body` is a live `EPROCESS`.
    let space = unsafe { process::address_space(proc_body) }.ok_or(STATUS_INVALID_HANDLE)?;
    let pa = fault_and_pin(space, va, true, is_cur).map_err(|_| STATUS_ACCESS_VIOLATION)?;
    // SAFETY: 4-byte aligned, writable, pinned frame.
    let prev =
        unsafe { (&*phys_to_virt(pa).cast::<AtomicU32>()).fetch_and(mask, Ordering::AcqRel) };
    super::pfn::unpin_frame(pa / PAGE_SIZE as u64);
    Ok(prev)
}

/// `NtFlushInstructionCache`: synchronize instruction and data caches for
/// `[base_address, base_address + length)` in `process_handle` (`ARCH-C4`).
pub extern "C" fn NtFlushInstructionCache(
    process_handle: nk_ntabi::ob::Handle,
    base_address: *const c_void,
    length: usize,
) -> NTSTATUS {
    use nk_mm::pt::Arch;
    const PROCESS_VM_WRITE: u32 = 0x0020;
    let mode = capture::mode();
    let target = match TargetProcess::resolve(process_handle, PROCESS_VM_WRITE, mode) {
        Ok(t) => t,
        Err(st) => return st,
    };
    if base_address.is_null() || length == 0 {
        crate::arch::flush_icache_all();
        return STATUS_SUCCESS;
    }
    let start = base_address.addr() as u64;
    let Some(end) = start.checked_add(length as u64) else {
        return STATUS_INVALID_PARAMETER;
    };
    if !crate::mm::user::in_range(start as usize, length) {
        return STATUS_ACCESS_VIOLATION;
    }
    if let Ok(space) = target.space() {
        let arch_pt = crate::arch::pt_arch();
        let page_size = PAGE_SIZE as u64;
        let _guard = space.read();
        let mut va = start & !(page_size - 1);
        while va < end {
            let pte = space.read_pte(va);
            if arch_pt.present(pte) {
                let pa = arch_pt.addr(pte);
                let lo = va.max(start) - va;
                let hi = (va + page_size).min(end) - va;
                let kva = phys_to_virt(pa + lo);
                crate::arch::sync_icache(kva, (hi - lo) as usize);
            }
            va = va.saturating_add(page_size);
        }
    } else {
        crate::arch::flush_icache_all();
    }
    STATUS_SUCCESS
}

/// `NtManagePartition`: memory partition query/management service (`ARCH-C4`, `SEC-10`).
///
/// Validates non-null partition handles against `PARTITION_TYPE` and enforces
/// the Windows `MEMORY_PARTITION_INFORMATION_CLASS` range (`0..=13`).
///
/// # Safety
/// `partition_information` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtManagePartition(
    target_handle: nk_ntabi::ob::Handle,
    source_handle: nk_ntabi::ob::Handle,
    partition_information_class: u32,
    partition_information: *mut c_void,
    partition_information_length: u32,
) -> NTSTATUS {
    const MAX_PARTITION_INFO_CLASS: u32 = 13;
    const MEMORY_PARTITION_QUERY_ACCESS: u32 = 0x0001;
    const MEMORY_PARTITION_MODIFY_ACCESS: u32 = 0x0002;
    // Windows memory-partition pseudo-handles: `-1` (current partition) and
    // `-2` (system partition).
    let is_partition_pseudo = |h: nk_ntabi::ob::Handle| {
        let raw = h.as_usize();
        raw == usize::MAX || raw == usize::MAX - 1
    };
    let mode = capture::mode();
    let hmode = capture::handle_mode(mode);
    if partition_information_class > MAX_PARTITION_INFO_CLASS {
        return STATUS_INVALID_INFO_CLASS;
    }
    let is_query = matches!(partition_information_class, 0 | 5 | 7);
    let required_access = if is_query {
        MEMORY_PARTITION_QUERY_ACCESS
    } else {
        MEMORY_PARTITION_MODIFY_ACCESS
    };
    if !target_handle.is_null() && !is_partition_pseudo(target_handle) {
        let access = if capture::is_user(mode) {
            required_access
        } else {
            0
        };
        if let Err(st) = crate::ob::handle::reference_typed::<crate::ob::object::PartitionBody>(
            target_handle,
            access,
            hmode,
        ) {
            return st;
        }
    }
    if !source_handle.is_null() && !is_partition_pseudo(source_handle) {
        let access = if capture::is_user(mode) {
            MEMORY_PARTITION_QUERY_ACCESS
        } else {
            0
        };
        if let Err(st) = crate::ob::handle::reference_typed::<crate::ob::object::PartitionBody>(
            source_handle,
            access,
            hmode,
        ) {
            return st;
        }
    }
    if partition_information_length > 0 && partition_information.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if partition_information_class == 0
        && !partition_information.is_null()
        && partition_information_length > 0
    {
        let n = (partition_information_length as usize).min(256);
        let zeros = [0u8; 256];
        // SAFETY: per the contract.
        if let Err(st) = unsafe {
            capture::copy_to_caller(partition_information.cast::<u8>(), &zeros[..n], mode)
        } {
            return st;
        }
    }
    STATUS_SUCCESS
}
