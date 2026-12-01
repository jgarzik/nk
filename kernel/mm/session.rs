//! Per-session kernel mappings (`0xFFFF_F900_0000_0000..0xFFFF_F940_0000_0000`)
//! and system-space section views (`MmMapViewInSessionSpace{,Ex}`,
//! `MmUnmapViewInSessionSpace`, `MmCommitSessionMappedView`,
//! `MmMapViewInSystemSpace`, `MmUnmapViewInSystemSpace`).
//!
//! Each session owns a dedicated PDPT frame installed at x86-64 PML4 slot 498
//! of every member process. Leaf PTEs inside session space clear the x86-64
//! Global (`G`) bit so switching CR3 across sessions (including via
//! `KeStackAttachProcess`) automatically invalidates session TLB entries while
//! leaving global kernel mappings cached.

#![allow(non_snake_case)]

use super::{PAGE_SIZE, map, phys_to_virt, view};
use crate::arch;
use crate::ex::pushlock::PushLock;
use crate::ob::object::{self, ObRef};
use alloc::vec;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicU64, Ordering};
use nk_mm::pt::{Arch, MapError, Prot};
use nk_mm::space::Space;
use nk_ntabi::status::*;

/// Base of per-session mapped views (x86-64 PML4 slot 498).
pub const SESSION_VIEW_BASE: u64 = 0xFFFF_F900_0000_0000;
/// End of per-session mapped views (256 GiB).
pub const SESSION_VIEW_END: u64 = 0xFFFF_F940_0000_0000;
/// Base of per-session loaded driver images (`win32k*.sys`, `cdd.dll`),
/// occupying the upper 256 GiB of PML4 slot 498 so every session maps each
/// session driver at the exact same virtual address with private writable
/// `.data`/`.bss` frames.
pub const SESSION_IMAGE_BASE: u64 = 0xFFFF_F940_0000_0000;
/// End of per-session loaded driver images (top of PML4 slot 498).
pub const SESSION_IMAGE_END: u64 = 0xFFFF_F980_0000_0000;

/// Global VA allocator for per-session driver images (every session maps the
/// same driver at the same VA inside its own `Session::pdpt`).
static SESSION_IMAGE_VA: PushLock<Space> =
    PushLock::new(Space::new(SESSION_IMAGE_BASE, SESSION_IMAGE_END));

/// Reserve `pages` contiguous 4 KiB pages of session-image VA space.
pub fn alloc_session_image_va(pages: usize) -> Option<u64> {
    if !arch::session_space_supported() {
        return None;
    }
    SESSION_IMAGE_VA.lock().take(pages, PAGE_SIZE as u64)
}

/// Release a previously reserved session-image VA range.
pub fn free_session_image_va(base: u64, pages: usize) {
    SESSION_IMAGE_VA.lock().give_back(base, pages);
}

/// Map one 4 KiB session-image page (`va -> pa`, non-global) into `pdpt`.
pub fn map_session_image_page(pdpt: u64, va: u64, pa: u64, prot: Prot) -> Result<(), MapError> {
    if !arch::session_space_supported() {
        return Err(MapError::NoMemory);
    }
    map_session_page(pdpt, va, pa, prot)
}

/// Unmap `pages` 4 KiB session-image pages starting at `base` from `pdpt`.
pub fn unmap_session_image_range(pdpt: u64, base: u64, pages: usize) {
    for i in 0..pages {
        let va = base + (i * PAGE_SIZE) as u64;
        unmap_session_page(pdpt, va);
    }
    if pages > 0 {
        arch::flush_tlb_range(base, pages);
    }
}

/// Flush TLB entries across CPUs for a newly mapped session-image range.
pub fn flush_session_image_range(base: u64, pages: usize) {
    if pages > 0 {
        arch::flush_tlb_range(base, pages);
    }
}

/// Tear down any remaining session-space mapped views on session exit.
pub fn tear_down_views(pdpt: u64, views: &mut SessionViews) {
    for entry in views.mappings.drain(..) {
        for i in 0..entry.pages {
            unmap_session_page(pdpt, entry.base + (i * PAGE_SIZE) as u64);
        }
        views.va.give_back(entry.base, entry.pages);
        if entry.pages > 0 {
            arch::flush_tlb_range(entry.base, entry.pages);
        }
        drop(entry.section);
    }
    views.mappings.shrink_to_fit();
}

/// Reclaim a destroyed session's PDPT frame and all child PD/PT page-table
/// frames installed beneath it.
///
/// # Safety
/// No live process PML4 still references `pdpt` and all session views/images
/// have already been unmapped.
pub unsafe fn free_session_pdpt(pdpt: u64) {
    if pdpt == 0 {
        return;
    }
    let arch_pt = arch::pt_arch();
    let read_slot = |table: u64, idx: usize| -> u64 {
        // SAFETY: `table` is a live page-table frame reachable through HHDM.
        unsafe { AtomicU64::from_ptr(phys_to_virt(table).cast::<u64>().add(idx)) }
            .load(Ordering::Relaxed)
    };
    for pdpt_idx in 0..512usize {
        let pd_e = read_slot(pdpt, pdpt_idx);
        if !arch_pt.present(pd_e) {
            continue;
        }
        let pd = arch_pt.addr(pd_e);
        for pd_idx in 0..512usize {
            let pt_e = read_slot(pd, pd_idx);
            if !arch_pt.present(pt_e) {
                continue;
            }
            let pt = arch_pt.addr(pt_e);
            crate::mm::free_frames(pt, 1);
        }
        crate::mm::free_frames(pd, 1);
    }
    crate::mm::free_frames(pdpt, 1);
}

/// One active view mapped in a session's address space.
struct SessionView {
    base: u64,
    pages: usize,
    section: ObRef,
    first_page: u64,
    committed: Vec<bool>,
}

/// Per-session VA allocator and view list, protected by `Session::views`.
pub struct SessionViews {
    va: Space,
    mappings: Vec<SessionView>,
}

impl SessionViews {
    pub const fn new() -> Self {
        Self {
            va: Space::new(SESSION_VIEW_BASE, SESSION_VIEW_END),
            mappings: Vec::new(),
        }
    }

    /// Pool `(blocks, bytes)` kept by the view table itself (not active views).
    #[cfg(feature = "selftest")]
    pub fn storage(&self) -> (usize, usize) {
        let cap = self.mappings.capacity();
        if cap == 0 {
            (0, 0)
        } else {
            (1, cap * size_of::<SessionView>())
        }
    }
}

/// Walk `session_pdpt` (level 2 table at PML4 slot 498) and write a non-global
/// supervisor leaf PTE for 4 KiB page `va -> pa`.
fn map_session_page(pdpt: u64, va: u64, pa: u64, prot: Prot) -> Result<(), MapError> {
    let arch_pt = arch::pt_arch();
    let pdpt_idx = ((va >> 30) & 0x1FF) as usize;
    let pd_idx = ((va >> 21) & 0x1FF) as usize;
    let pt_idx = ((va >> 12) & 0x1FF) as usize;

    let read_slot = |table: u64, idx: usize| -> u64 {
        // SAFETY: `table` is a live page-table frame reachable through HHDM.
        unsafe { AtomicU64::from_ptr(phys_to_virt(table).cast::<u64>().add(idx)) }
            .load(Ordering::Relaxed)
    };
    let write_slot = |table: u64, idx: usize, val: u64| {
        // SAFETY: `table` is a live page-table frame reachable through HHDM.
        unsafe { AtomicU64::from_ptr(phys_to_virt(table).cast::<u64>().add(idx)) }
            .store(val, Ordering::Release);
    };

    let pd = {
        let e = read_slot(pdpt, pdpt_idx);
        if !arch_pt.present(e) {
            let f = crate::mm::alloc_frames(1).ok_or(MapError::NoMemory)?;
            write_slot(pdpt, pdpt_idx, arch_pt.table(f));
            f
        } else {
            arch_pt.addr(e)
        }
    };
    let pt = {
        let e = read_slot(pd, pd_idx);
        if !arch_pt.present(e) {
            let f = crate::mm::alloc_frames(1).ok_or(MapError::NoMemory)?;
            write_slot(pd, pd_idx, arch_pt.table(f));
            f
        } else {
            arch_pt.addr(e)
        }
    };
    // Clear the global bit so CR3 switches across sessions invalidate TLB.
    let leaf = arch_pt.leaf(pa, 0, prot) & !arch_pt.global_bit();
    write_slot(pt, pt_idx, leaf);
    Ok(())
}

/// Clear the leaf PTE for 4 KiB session page `va` in `session_pdpt`.
fn unmap_session_page(pdpt: u64, va: u64) {
    let arch_pt = arch::pt_arch();
    let read_slot = |table: u64, idx: usize| -> u64 {
        // SAFETY: `table` is a live page-table frame reachable through HHDM.
        unsafe { AtomicU64::from_ptr(phys_to_virt(table).cast::<u64>().add(idx)) }
            .load(Ordering::Relaxed)
    };
    let pd_e = read_slot(pdpt, ((va >> 30) & 0x1FF) as usize);
    if !arch_pt.present(pd_e) {
        return;
    }
    let pt_e = read_slot(arch_pt.addr(pd_e), ((va >> 21) & 0x1FF) as usize);
    if !arch_pt.present(pt_e) {
        return;
    }
    let pt = arch_pt.addr(pt_e);
    let pt_idx = ((va >> 12) & 0x1FF) as usize;
    // SAFETY: `pt` is a live leaf page-table frame reachable through HHDM.
    unsafe { AtomicU64::from_ptr(phys_to_virt(pt).cast::<u64>().add(pt_idx)) }
        .store(0, Ordering::Release);
}

/// Whether `va` lies inside the per-session mapped-view range.
#[inline]
pub fn is_session_va(va: u64) -> bool {
    (SESSION_VIEW_BASE..SESSION_VIEW_END).contains(&va)
}

/// Whether `va` lies anywhere inside per-session kernel address space
/// (mapped views or per-session driver images).
#[inline]
pub fn is_session_address(va: u64) -> bool {
    (SESSION_VIEW_BASE..SESSION_IMAGE_END).contains(&va)
}

/// Resolve a kernel-mode page fault inside per-session space when the
/// underlying section page has already been committed (e.g. via a user-mode
/// `NtAllocateVirtualMemory(MEM_COMMIT)` on a shared `SEC_RESERVE` section).
pub fn fault(va: u64, user_mode: bool) -> Option<Result<(), NTSTATUS>> {
    if !arch::session_space_supported() || user_mode || !is_session_va(va) {
        return None;
    }
    let sess = crate::ps::session::current_session();
    if sess.is_null() {
        return None;
    }
    let page_va = va & !(PAGE_SIZE as u64 - 1);
    // SAFETY: `sess` is a permanent `Session` record.
    let pdpt = unsafe { (*sess).pdpt };
    // SAFETY: `sess` is a permanent `Session` record.
    let mut views = unsafe { (*sess).views.lock() };
    let entry = views
        .mappings
        .iter_mut()
        .find(|v| page_va >= v.base && page_va < v.base + (v.pages * PAGE_SIZE) as u64)?;
    let page_idx = ((page_va - entry.base) / PAGE_SIZE as u64) as usize;
    let sec_page = entry.first_page + page_idx as u64;
    // SAFETY: `entry.section` pins the section object.
    let pa = unsafe { view::section_committed_frame(entry.section.body(), sec_page) }?;
    if map_session_page(pdpt, page_va, pa, Prot::RW).is_err() {
        return Some(Err(STATUS_INSUFFICIENT_RESOURCES));
    }
    entry.committed[page_idx] = true;
    arch::flush_tlb_page(page_va);
    Some(Ok(()))
}

/// [`MmMapViewInSessionSpaceEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmmapviewinsessionspaceex):
/// map a section object into the calling process's session address space.
///
/// # Safety
/// `section` must be a live `SECTION_TYPE` object; `mapped_base` and `view_size`
/// are valid writable kernel pointers; `section_offset` is null or readable.
pub unsafe extern "C" fn MmMapViewInSessionSpaceEx(
    section: *mut c_void,
    mapped_base: *mut *mut c_void,
    view_size: *mut usize,
    section_offset: *mut i64,
    _flags: u64,
) -> NTSTATUS {
    if !arch::session_space_supported() {
        return STATUS_NOT_SUPPORTED;
    }
    if section.is_null() || mapped_base.is_null() || view_size.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let sess = crate::ps::session::current_session();
    if sess.is_null() {
        return STATUS_NOT_MAPPED_VIEW;
    }
    // SAFETY: `section` is a live `SECTION_TYPE` object per contract.
    let Some((max_size, initial_commit)) = (unsafe { view::section_info(section.cast()) }) else {
        return STATUS_INVALID_PARAMETER;
    };
    let offset = if section_offset.is_null() {
        0u64
    } else {
        // SAFETY: per the contract.
        let raw = unsafe { section_offset.read() };
        if raw < 0 || (raw as u64) % PAGE_SIZE as u64 != 0 {
            return STATUS_INVALID_PARAMETER;
        }
        raw as u64
    };
    if offset >= max_size {
        return STATUS_INVALID_VIEW_SIZE;
    }
    // SAFETY: per the contract.
    let req_size = unsafe { view_size.read() } as u64;
    let remaining = max_size - offset;
    let map_bytes = if req_size == 0 {
        remaining
    } else {
        let Some(aligned) = req_size.checked_next_multiple_of(PAGE_SIZE as u64) else {
            return STATUS_INVALID_VIEW_SIZE;
        };
        if aligned > remaining {
            return STATUS_INVALID_VIEW_SIZE;
        }
        aligned
    };
    let pages = (map_bytes / PAGE_SIZE as u64) as usize;
    if pages == 0 {
        return STATUS_INVALID_VIEW_SIZE;
    }
    let first_page = offset / PAGE_SIZE as u64;

    // SAFETY: `section` is a live kernel object; take a reference for the view.
    let held_section = unsafe {
        object::reference(section.cast());
        ObRef::adopt(section.cast())
    };
    // SAFETY: `sess` is a permanent `Session` record.
    let pdpt = unsafe { (*sess).pdpt };
    // SAFETY: `sess` is a permanent `Session` record.
    let mut views = unsafe { (*sess).views.lock() };
    let Some(base) = views.va.take(pages, PAGE_SIZE as u64) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };

    let mut committed = vec![false; pages];
    if initial_commit {
        for (i, slot) in committed.iter_mut().enumerate() {
            // SAFETY: `held_section` pins the section object.
            let pa = match unsafe {
                view::section_ensure_frame(held_section.body(), first_page + i as u64)
            } {
                Ok(pa) => pa,
                Err(st) => {
                    for j in 0..i {
                        unmap_session_page(pdpt, base + (j * PAGE_SIZE) as u64);
                    }
                    views.va.give_back(base, pages);
                    return st;
                }
            };
            if map_session_page(pdpt, base + (i * PAGE_SIZE) as u64, pa, Prot::RW).is_err() {
                for j in 0..i {
                    unmap_session_page(pdpt, base + (j * PAGE_SIZE) as u64);
                }
                views.va.give_back(base, pages);
                return STATUS_INSUFFICIENT_RESOURCES;
            }
            *slot = true;
        }
        arch::mapping_sync();
    }

    views.mappings.push(SessionView {
        base,
        pages,
        section: held_section,
        first_page,
        committed,
    });
    // SAFETY: per the contract.
    unsafe {
        mapped_base.write(base as *mut c_void);
        view_size.write(pages * PAGE_SIZE);
    }
    STATUS_SUCCESS
}

/// [`MmMapViewInSessionSpace`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmmapviewinsessionspace).
///
/// # Safety
/// Same as [`MmMapViewInSessionSpaceEx`].
pub unsafe extern "C" fn MmMapViewInSessionSpace(
    section: *mut c_void,
    mapped_base: *mut *mut c_void,
    view_size: *mut usize,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { MmMapViewInSessionSpaceEx(section, mapped_base, view_size, core::ptr::null_mut(), 0) }
}

/// [`MmUnmapViewInSessionSpace`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmunmapviewinsessionspace):
/// unmap a view previously mapped in the current process's session space.
pub extern "C" fn MmUnmapViewInSessionSpace(mapped_base: *mut c_void) -> NTSTATUS {
    if !arch::session_space_supported() {
        return STATUS_NOT_SUPPORTED;
    }
    let sess = crate::ps::session::current_session();
    if sess.is_null() {
        return STATUS_NOT_MAPPED_VIEW;
    }
    let base = mapped_base.addr() as u64;
    // SAFETY: `sess` is a permanent `Session` record.
    let pdpt = unsafe { (*sess).pdpt };
    let removed = {
        // SAFETY: `sess` is a permanent `Session` record.
        let mut views = unsafe { (*sess).views.lock() };
        let Some(pos) = views.mappings.iter().position(|v| v.base == base) else {
            return STATUS_NOT_MAPPED_VIEW;
        };
        let entry = views.mappings.swap_remove(pos);
        let mut any_committed = false;
        for i in 0..entry.pages {
            if entry.committed[i] {
                let va = entry.base + (i * PAGE_SIZE) as u64;
                unmap_session_page(pdpt, va);
                any_committed = true;
            }
        }
        if any_committed {
            arch::flush_tlb_range(entry.base, entry.pages);
        }
        views.va.give_back(entry.base, entry.pages);
        entry
    };
    drop(removed);
    STATUS_SUCCESS
}

/// [`MmCommitSessionMappedView`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-wdm-mmcommitsessionmappedview):
/// commit backing frames for `[address, address + view_size)` inside a session
/// view (commonly used for `SEC_RESERVE` desktop heaps).
pub extern "C" fn MmCommitSessionMappedView(address: *mut c_void, view_size: usize) -> NTSTATUS {
    if !arch::session_space_supported() {
        return STATUS_NOT_SUPPORTED;
    }
    if address.is_null() || view_size == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let sess = crate::ps::session::current_session();
    if sess.is_null() {
        return STATUS_NOT_MAPPED_VIEW;
    }
    let start = (address.addr() as u64) & !(PAGE_SIZE as u64 - 1);
    let Some(end) = (address.addr() as u64)
        .checked_add(view_size as u64)
        .and_then(|e| e.checked_next_multiple_of(PAGE_SIZE as u64))
    else {
        return STATUS_INVALID_PARAMETER;
    };
    // SAFETY: `sess` is a permanent `Session` record.
    let pdpt = unsafe { (*sess).pdpt };
    // SAFETY: `sess` is a permanent `Session` record.
    let mut views = unsafe { (*sess).views.lock() };
    let Some(entry) = views
        .mappings
        .iter_mut()
        .find(|v| start >= v.base && end <= v.base + (v.pages * PAGE_SIZE) as u64)
    else {
        return STATUS_NOT_MAPPED_VIEW;
    };
    let first_idx = ((start - entry.base) / PAGE_SIZE as u64) as usize;
    let last_idx = ((end - entry.base) / PAGE_SIZE as u64) as usize;
    for idx in first_idx..last_idx {
        if entry.committed[idx] {
            continue;
        }
        // SAFETY: `entry.section` pins the section object.
        let pa = match unsafe {
            view::section_ensure_frame(entry.section.body(), entry.first_page + idx as u64)
        } {
            Ok(pa) => pa,
            Err(st) => return st,
        };
        let va = entry.base + (idx * PAGE_SIZE) as u64;
        if map_session_page(pdpt, va, pa, Prot::RW).is_err() {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        entry.committed[idx] = true;
    }
    arch::mapping_sync();
    STATUS_SUCCESS
}

/// Active global system-space views (`MmMapViewInSystemSpace`).
struct SystemView {
    base: u64,
    pages: usize,
    section: ObRef,
}

// SAFETY: `ObRef` holds a counted reference to a thread-safe kernel section
// object; `SYSTEM_VIEWS` serializes all access under its push lock.
unsafe impl Send for SystemView {}

static SYSTEM_VIEWS: PushLock<Vec<SystemView>> =
    PushLock::ranked(crate::ex::pushlock::PassiveRank::SessionViews, Vec::new());
static SYSTEM_VIEW_COUNT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Fast lock-free check whether any global system-space views are mapped.
#[inline]
pub fn has_system_views() -> bool {
    SYSTEM_VIEW_COUNT.load(Ordering::Acquire) != 0
}

/// Resolve a kernel-mode demand fault inside a `SEC_RESERVE` system-space view
/// (`MmMapViewInSystemSpace`) once the backing section page has been committed.
pub fn fault_system_view(va: u64, user_mode: bool) -> Option<Result<(), NTSTATUS>> {
    if user_mode || !has_system_views() {
        return None;
    }
    let page_va = va & !(PAGE_SIZE as u64 - 1);
    let views = SYSTEM_VIEWS.lock();
    let entry = views
        .iter()
        .find(|v| page_va >= v.base && page_va < v.base + (v.pages * PAGE_SIZE) as u64)?;
    let page_idx = (page_va - entry.base) / PAGE_SIZE as u64;
    // SAFETY: `entry.section` pins the section object.
    let pa = unsafe { view::section_committed_frame(entry.section.body(), page_idx) }?;
    if map::map(page_va, pa, 1, Prot::RW).is_err() {
        return Some(Err(STATUS_INSUFFICIENT_RESOURCES));
    }
    arch::flush_tlb_page(page_va);
    Some(Ok(()))
}

#[cfg(feature = "selftest")]
/// Pool `(blocks, bytes)` kept by the system-view table itself.
pub fn system_views_storage() -> (usize, usize) {
    let cap = SYSTEM_VIEWS.lock().capacity();
    if cap == 0 {
        (0, 0)
    } else {
        (1, cap * size_of::<SystemView>())
    }
}

/// [`MmMapViewInSystemSpace`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmmapviewinsystemspace):
/// map a section object into global kernel system space. Honors `SEC_RESERVE`
/// sections by mapping only already-committed pages upfront and resolving later
/// committed pages on demand (`M-16`).
///
/// # Safety
/// `section` is a live `SECTION_TYPE` object; `mapped_base` and `view_size`
/// are valid writable kernel pointers.
pub unsafe extern "C" fn MmMapViewInSystemSpace(
    section: *mut c_void,
    mapped_base: *mut *mut c_void,
    view_size: *mut usize,
) -> NTSTATUS {
    if section.is_null() || mapped_base.is_null() || view_size.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let Some((max_size, initial_commit)) = (unsafe { view::section_info(section.cast()) }) else {
        return STATUS_INVALID_PARAMETER;
    };
    // SAFETY: per the contract.
    let req_size = unsafe { view_size.read() } as u64;
    let map_bytes = if req_size == 0 {
        max_size
    } else {
        let Some(aligned) = req_size.checked_next_multiple_of(PAGE_SIZE as u64) else {
            return STATUS_INVALID_VIEW_SIZE;
        };
        if aligned > max_size {
            return STATUS_INVALID_VIEW_SIZE;
        }
        aligned
    };
    let pages = (map_bytes / PAGE_SIZE as u64) as usize;
    if pages == 0 {
        return STATUS_INVALID_VIEW_SIZE;
    }
    // SAFETY: `section` is a live kernel object.
    let held_section = unsafe {
        object::reference(section.cast());
        ObRef::adopt(section.cast())
    };
    let Some(base) = map::alloc_va(pages) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    for i in 0..pages {
        let pa_opt = if initial_commit {
            // SAFETY: `held_section` pins the section object.
            match unsafe { view::section_ensure_frame(held_section.body(), i as u64) } {
                Ok(pa) => Some(pa),
                Err(st) => {
                    // SAFETY: freshly allocated VA range not yet published.
                    unsafe {
                        map::unmap(base, i);
                        map::free_va(base, pages);
                    }
                    return st;
                }
            }
        } else {
            // `SEC_RESERVE`: map only pages already committed; leave the rest
            // unmapped for demand resolution (`fault_system_view`).
            // SAFETY: `held_section` pins the section object.
            unsafe { view::section_committed_frame(held_section.body(), i as u64) }
        };
        if let Some(pa) = pa_opt
            && map::map(base + (i * PAGE_SIZE) as u64, pa, 1, Prot::RW).is_err()
        {
            // SAFETY: freshly allocated VA range not yet published.
            unsafe {
                map::unmap(base, i);
                map::free_va(base, pages);
            }
            return STATUS_INSUFFICIENT_RESOURCES;
        }
    }
    {
        let mut views = SYSTEM_VIEWS.lock();
        if views.try_reserve(1).is_err() {
            drop(views);
            // SAFETY: freshly allocated VA range not yet published.
            unsafe {
                map::unmap(base, pages);
                map::free_va(base, pages);
            }
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        views.push(SystemView {
            base,
            pages,
            section: held_section,
        });
        SYSTEM_VIEW_COUNT.store(views.len(), Ordering::Release);
    }
    // SAFETY: per the contract.
    unsafe {
        mapped_base.write(base as *mut c_void);
        view_size.write(pages * PAGE_SIZE);
    }
    STATUS_SUCCESS
}

/// `MmMapViewInSystemSpaceEx`: extended `MmMapViewInSystemSpace` accepting an
/// optional section offset and flags.
///
/// # Safety
/// Same as [`MmMapViewInSystemSpace`]; `section_offset` is null or readable.
pub unsafe extern "C" fn MmMapViewInSystemSpaceEx(
    section: *mut c_void,
    mapped_base: *mut *mut c_void,
    view_size: *mut usize,
    section_offset: *mut i64,
    _flags: u64,
) -> NTSTATUS {
    if !section_offset.is_null() {
        // SAFETY: per the contract.
        let off = unsafe { section_offset.read() };
        if off != 0 {
            return STATUS_NOT_SUPPORTED;
        }
    }
    // SAFETY: per the contract.
    unsafe { MmMapViewInSystemSpace(section, mapped_base, view_size) }
}

/// [`MmUnmapViewInSystemSpace`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmunmapviewinsystemspace):
/// unmap a view mapped by [`MmMapViewInSystemSpace`].
pub extern "C" fn MmUnmapViewInSystemSpace(mapped_base: *mut c_void) -> NTSTATUS {
    let base = mapped_base.addr() as u64;
    let removed = {
        let mut views = SYSTEM_VIEWS.lock();
        let Some(pos) = views.iter().position(|v| v.base == base) else {
            return STATUS_NOT_MAPPED_VIEW;
        };
        let entry = views.swap_remove(pos);
        SYSTEM_VIEW_COUNT.store(views.len(), Ordering::Release);
        entry
    };
    // SAFETY: `removed` owned `[base, base + pages * PAGE_SIZE)`.
    unsafe {
        map::unmap(removed.base, removed.pages);
        map::free_va(removed.base, removed.pages);
    }
    drop(removed);
    STATUS_SUCCESS
}
