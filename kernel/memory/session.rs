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

use super::{PAGE_SIZE, Pa, map, phys_to_virt, view};
use crate::arch;
use crate::executive::pushlock::PushLock;
use crate::object::object::ObRef;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicU64, Ordering};
use nk_memory::pt::{Arch, MapError, Prot};
use nk_memory::space::Space;
use nk_ntabi::status::*;

/// Base of per-session mapped views (x86-64 PML4 slot 498).
pub(crate) const SESSION_VIEW_BASE: u64 = 0xFFFF_F900_0000_0000;
/// End of per-session mapped views (256 GiB).
pub(crate) const SESSION_VIEW_END: u64 = 0xFFFF_F940_0000_0000;
/// Base of per-session loaded driver images (`win32k*.sys`, `cdd.dll`),
/// occupying the upper 256 GiB of PML4 slot 498 so every session maps each
/// session driver at the exact same virtual address with private writable
/// `.data`/`.bss` frames.
pub(crate) const SESSION_IMAGE_BASE: u64 = 0xFFFF_F940_0000_0000;
/// End of per-session loaded driver images (top of PML4 slot 498).
pub(crate) const SESSION_IMAGE_END: u64 = 0xFFFF_F980_0000_0000;

/// Global VA allocator for per-session driver images (every session maps the
/// same driver at the same VA inside its own `Session::pdpt`).
static SESSION_IMAGE_VA: PushLock<Space> = PushLock::ranked(
    crate::executive::pushlock::PassiveRank::SessionImageVa,
    Space::new(SESSION_IMAGE_BASE, SESSION_IMAGE_END),
);

/// Reserve `pages` contiguous 4 KiB pages of session-image VA space.
pub(crate) fn alloc_session_image_va(pages: usize) -> Option<u64> {
    if !arch::session_space_supported() {
        return None;
    }
    SESSION_IMAGE_VA.lock().take(pages, PAGE_SIZE as u64)
}

/// Release a previously reserved session-image VA range.
pub(crate) fn free_session_image_va(base: u64, pages: usize) {
    SESSION_IMAGE_VA.lock().give_back(base, pages);
}

/// Map one 4 KiB session-image page (`va -> pa`, non-global) into `pdpt`.
pub(crate) fn map_session_image_page(
    pdpt: Pa,
    va: u64,
    pa: Pa,
    prot: Prot,
) -> Result<(), MapError> {
    if !arch::session_space_supported() {
        return Err(MapError::NoMemory);
    }
    map_session_page(pdpt, va, pa, prot)
}

/// Unmap `pages` 4 KiB session-image pages starting at `base` from `pdpt`.
pub(crate) fn unmap_session_image_range(pdpt: Pa, base: u64, pages: usize) {
    let mut any = false;
    for i in 0..pages {
        let va = base + (i * PAGE_SIZE) as u64;
        if unmap_session_page(pdpt, va).is_some() {
            any = true;
        }
    }
    if any {
        arch::flush_tlb_range(base, pages);
    }
}

/// Flush TLB entries across CPUs for a newly mapped session-image range.
pub(crate) fn flush_session_image_range(base: u64, pages: usize) {
    if pages > 0 {
        arch::flush_tlb_range(base, pages);
    }
}

/// Unmap all mapped pages of a [`SessionView`], shoot down TLBs across CPUs,
/// and release their PFN share counts in fixed-size stack batches.
fn unmap_and_unshare_session_view(pdpt: Pa, entry: &SessionView) {
    let mut batch = [(0u64, Pa::ZERO); 64];
    let mut len = 0usize;
    let mut tlb = super::TlbBatch::new();
    let flush_batch = |batch: &[(u64, Pa)], len: &mut usize, tlb: &mut super::TlbBatch| {
        tlb.flush();
        for &(sec_page, pa) in &batch[..*len] {
            // SAFETY: `entry.section` pins the section object; TLBs were shot down above.
            unsafe { view::section_unshare_frame(entry.section.as_ptr(), sec_page, pa) };
        }
        *len = 0;
    };
    for i in 0..entry.pages {
        let va = entry.base + (i * PAGE_SIZE) as u64;
        if let Some(pa) = unmap_session_page(pdpt, va) {
            tlb.note_page(va);
            batch[len] = (entry.first_page + i as u64, pa);
            len += 1;
            if len == batch.len() {
                flush_batch(&batch, &mut len, &mut tlb);
            }
        }
    }
    flush_batch(&batch, &mut len, &mut tlb);
}

/// Tear down any remaining session-space mapped views on session exit,
/// dropping `SessionViews` lock BEFORE unmapping or dropping section
/// references (section teardown may invoke `IRP_MJ_CLOSE`).
pub(crate) fn tear_down_views(pdpt: Pa, views_lock: &PushLock<SessionViews>) {
    let drained: Vec<SessionView> = {
        let mut views = views_lock.lock();
        let mut out = Vec::new();
        core::mem::swap(&mut out, &mut views.mappings);
        for entry in &out {
            views.va.give_back(entry.base, entry.pages);
        }
        out
    };
    for entry in drained {
        unmap_and_unshare_session_view(pdpt, &entry);
        drop(entry.section);
    }
}

/// Read slot `idx` of a direct-mapped page-table frame.
#[inline]
fn pt_read_slot(table: Pa, idx: usize) -> u64 {
    // SAFETY: `table` is a live page-table frame reachable through HHDM; `idx < 512`.
    unsafe { AtomicU64::from_ptr(phys_to_virt(table).cast::<u64>().wrapping_add(idx)) }
        .load(Ordering::Acquire)
}

/// Write slot `idx` of a direct-mapped page-table frame.
#[inline]
fn pt_write_slot(table: Pa, idx: usize, val: u64) {
    // SAFETY: `table` is a live page-table frame reachable through HHDM; `idx < 512`.
    unsafe { AtomicU64::from_ptr(phys_to_virt(table).cast::<u64>().wrapping_add(idx)) }
        .store(val, Ordering::Release);
}

/// Atomically install `new` into slot `idx` of a direct-mapped page-table frame
/// if it still holds `expected`, returning `Ok(())` or `Err(actual)`.
#[inline]
fn pt_cas_slot(table: Pa, idx: usize, expected: u64, new: u64) -> Result<(), u64> {
    // SAFETY: `table` is a live page-table frame reachable through HHDM; `idx < 512`.
    unsafe { AtomicU64::from_ptr(phys_to_virt(table).cast::<u64>().wrapping_add(idx)) }
        .compare_exchange(expected, new, Ordering::AcqRel, Ordering::Acquire)
        .map(|_| ())
}

/// Reclaim a destroyed session's PDPT frame and all child PD/PT page-table
/// frames installed beneath it.
///
/// # Safety
/// No live process PML4 still references `pdpt` and all session views/images
/// have already been unmapped.
pub(crate) unsafe fn free_session_pdpt(pdpt: Pa) {
    if pdpt.is_zero() {
        return;
    }
    let arch_pt = arch::pt_arch();
    for pdpt_idx in 0..512usize {
        let pd_e = pt_read_slot(pdpt, pdpt_idx);
        if !arch_pt.present(pd_e) {
            continue;
        }
        let pd = arch_pt.addr(pd_e);
        for pd_idx in 0..512usize {
            let pt_e = pt_read_slot(pd, pd_idx);
            if !arch_pt.present(pt_e) {
                continue;
            }
            // SAFETY: physical frames are unmapped and no longer referenced.
            unsafe { crate::memory::free_frames(arch_pt.addr(pt_e), 1) };
        }
        // SAFETY: physical frames are unmapped and no longer referenced.
        unsafe { crate::memory::free_frames(pd, 1) };
    }
    // SAFETY: physical frames are unmapped and no longer referenced.
    unsafe { crate::memory::free_frames(pdpt, 1) };
}

/// One active view mapped in a session's address space.
struct SessionView {
    base: u64,
    pages: usize,
    section: ObRef<super::section::Section>,
    first_page: u64,
}

/// Per-session VA allocator and view list, protected by `Session::views`.
pub(crate) struct SessionViews {
    va: Space,
    mappings: Vec<SessionView>,
}

impl SessionViews {
    pub(crate) const fn new() -> Self {
        Self {
            va: Space::new(SESSION_VIEW_BASE, SESSION_VIEW_END),
            mappings: Vec::new(),
        }
    }

    /// Pool `(blocks, bytes)` kept by the view table itself (not active views).
    #[cfg(feature = "selftest")]
    pub(crate) fn storage(&self) -> (usize, usize) {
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
fn map_session_page(pdpt: Pa, va: u64, pa: Pa, prot: Prot) -> Result<(), MapError> {
    let arch_pt = arch::pt_arch();
    let pdpt_idx = ((va >> 30) & 0x1FF) as usize;
    let pd_idx = ((va >> 21) & 0x1FF) as usize;
    let pt_idx = ((va >> 12) & 0x1FF) as usize;

    let pd = {
        let e = pt_read_slot(pdpt, pdpt_idx);
        if !arch_pt.present(e) {
            let f = crate::memory::OwnedFrame::alloc().ok_or(MapError::NoMemory)?;
            arch::page_table_publish_barrier();
            match pt_cas_slot(pdpt, pdpt_idx, e, arch_pt.table(f.pa())) {
                Ok(()) => f.into_pa(),
                Err(actual) => arch_pt.addr(actual),
            }
        } else {
            arch_pt.addr(e)
        }
    };
    let pt = {
        let e = pt_read_slot(pd, pd_idx);
        if !arch_pt.present(e) {
            let f = crate::memory::OwnedFrame::alloc().ok_or(MapError::NoMemory)?;
            arch::page_table_publish_barrier();
            match pt_cas_slot(pd, pd_idx, e, arch_pt.table(f.pa())) {
                Ok(()) => f.into_pa(),
                Err(actual) => arch_pt.addr(actual),
            }
        } else {
            arch_pt.addr(e)
        }
    };
    // Clear the global bit so CR3 switches across sessions invalidate TLB.
    let leaf = arch_pt.leaf(pa, 0, prot) & !arch_pt.global_bit();
    pt_write_slot(pt, pt_idx, leaf);
    Ok(())
}

/// Clear the leaf PTE for 4 KiB session page `va` in `session_pdpt`, returning
/// its previously mapped physical address if present.
fn unmap_session_page(pdpt: Pa, va: u64) -> Option<Pa> {
    let arch_pt = arch::pt_arch();
    let pd_e = pt_read_slot(pdpt, ((va >> 30) & 0x1FF) as usize);
    if !arch_pt.present(pd_e) {
        return None;
    }
    let pt_e = pt_read_slot(arch_pt.addr(pd_e), ((va >> 21) & 0x1FF) as usize);
    if !arch_pt.present(pt_e) {
        return None;
    }
    let pt = arch_pt.addr(pt_e);
    let pt_idx = ((va >> 12) & 0x1FF) as usize;
    // SAFETY: `pt` is a live leaf page-table frame reachable through HHDM; `pt_idx < 512`.
    let old = unsafe { AtomicU64::from_ptr(phys_to_virt(pt).cast::<u64>().wrapping_add(pt_idx)) }
        .swap(0, Ordering::AcqRel);
    arch_pt.present(old).then(|| arch_pt.addr(old))
}

/// Whether 4 KiB session page `va` is currently mapped present in `pdpt`.
fn is_session_page_mapped(pdpt: Pa, va: u64) -> bool {
    let arch_pt = arch::pt_arch();
    let pd_e = pt_read_slot(pdpt, ((va >> 30) & 0x1FF) as usize);
    if !arch_pt.present(pd_e) {
        return false;
    }
    let pt_e = pt_read_slot(arch_pt.addr(pd_e), ((va >> 21) & 0x1FF) as usize);
    if !arch_pt.present(pt_e) {
        return false;
    }
    let pt = arch_pt.addr(pt_e);
    let leaf = pt_read_slot(pt, ((va >> 12) & 0x1FF) as usize);
    arch_pt.present(leaf)
}

/// Whether `va` lies inside the per-session mapped-view range.
#[inline]
pub(crate) fn is_session_va(va: u64) -> bool {
    (SESSION_VIEW_BASE..SESSION_VIEW_END).contains(&va)
}

/// Whether `va` lies anywhere inside per-session kernel address space
/// (mapped views or per-session driver images).
#[inline]
pub(crate) fn is_session_address(va: u64) -> bool {
    (SESSION_VIEW_BASE..SESSION_IMAGE_END).contains(&va)
}

/// Resolve a kernel-mode page fault inside per-session space when the
/// underlying section page has already been committed (e.g. via a user-mode
/// `NtAllocateVirtualMemory(MEM_COMMIT)` on a shared `SEC_RESERVE` section).
pub(crate) fn fault(va: u64, user_mode: bool) -> Option<Result<(), NTSTATUS>> {
    if !arch::session_space_supported() || user_mode || !is_session_va(va) {
        return None;
    }
    let sess = crate::process::session::current_session_ref()?;
    let page_va = va & !(PAGE_SIZE as u64 - 1);
    let pdpt = sess.pdpt;
    // Snapshot the section reference and release `SessionViews` BEFORE calling
    // `section_share_if_committed` (which may perform disk I/O, `ARCH-C3`).
    let (base, sec_ref, sec_page) = {
        let views = sess.views.lock();
        let entry = views
            .mappings
            .iter()
            .find(|v| page_va >= v.base && page_va < v.base + (v.pages * PAGE_SIZE) as u64)?;
        if is_session_page_mapped(pdpt, page_va) {
            arch::flush_tlb_page(page_va);
            return Some(Ok(()));
        }
        let page_idx = (page_va - entry.base) / PAGE_SIZE as u64;
        let sec = entry.section.clone_ref();
        (entry.base, sec, entry.first_page + page_idx)
    };
    let pa = view::section_share_if_committed(&sec_ref, sec_page)?;
    let map_res = {
        let views = sess.views.lock();
        let still_live = views
            .mappings
            .iter()
            .any(|v| v.base == base && core::ptr::eq(v.section.as_ptr(), sec_ref.as_ptr()));
        if !still_live || is_session_page_mapped(pdpt, page_va) {
            None
        } else {
            Some(map_session_page(pdpt, page_va, pa, Prot::RW))
        }
    };
    match map_res {
        None => {
            // Another CPU mapped this page or unmapped the view while we faulted.
            // SAFETY: `pa` was shared by us and never installed in the page table.
            unsafe { view::section_unshare_frame(sec_ref.as_ptr(), sec_page, pa) };
            arch::flush_tlb_page(page_va);
            Some(Ok(()))
        }
        Some(Err(_)) => {
            // SAFETY: `pa` was shared by us and never installed in the page table.
            unsafe { view::section_unshare_frame(sec_ref.as_ptr(), sec_page, pa) };
            Some(Err(STATUS_INSUFFICIENT_RESOURCES))
        }
        Some(Ok(())) => {
            arch::flush_tlb_page(page_va);
            Some(Ok(()))
        }
    }
}

/// Map `section` into the calling process's session address space.
fn map_view_in_session_space(
    section: &super::section::Section,
    mapped_base: &mut core::mem::MaybeUninit<usize>,
    view_size: &mut usize,
    offset: u64,
) -> NTSTATUS {
    let req_size = *view_size as u64;
    let res = (|| -> Result<(u64, usize), NTSTATUS> {
        if !arch::session_space_supported() {
            return Err(STATUS_NOT_SUPPORTED);
        }
        let Some(sess) = crate::process::session::current_session_ref() else {
            return Err(STATUS_NOT_MAPPED_VIEW);
        };
        let Some((max_size, initial_commit)) = view::section_info(section) else {
            return Err(STATUS_INVALID_PARAMETER);
        };
        if offset >= max_size {
            return Err(STATUS_INVALID_VIEW_SIZE);
        }
        let remaining = max_size - offset;
        let map_bytes = if req_size == 0 {
            remaining
        } else {
            let Some(aligned) = req_size.checked_next_multiple_of(PAGE_SIZE as u64) else {
                return Err(STATUS_INVALID_VIEW_SIZE);
            };
            if aligned > remaining {
                return Err(STATUS_INVALID_VIEW_SIZE);
            }
            aligned
        };
        let pages = crate::rt::usize_from_u64(map_bytes / PAGE_SIZE as u64);
        if pages == 0 {
            return Err(STATUS_INVALID_VIEW_SIZE);
        }
        let first_page = offset / PAGE_SIZE as u64;

        // SAFETY: `section` is a live `SafeBody` `SECTION_TYPE` object; take a reference for the view.
        let held_section = unsafe { ObRef::new_typed(core::ptr::from_ref(section).cast_mut()) };
        let pdpt = sess.pdpt;
        let base = {
            let mut views = sess.views.lock();
            let Some(base) = views.va.take(pages, PAGE_SIZE as u64) else {
                return Err(STATUS_INSUFFICIENT_RESOURCES);
            };
            base
        };

        // Share and map initial committed pages outside `SessionViews` lock (`ARCH-C3`):
        // `base` is privately reserved in `views.va` and not yet published.
        let rollback_mapped = |count: usize| {
            for j in 0..count {
                if let Some(prev_pa) = unmap_session_page(pdpt, base + (j * PAGE_SIZE) as u64) {
                    // SAFETY: freshly mapped unpublished view.
                    unsafe {
                        view::section_unshare_frame(
                            held_section.as_ptr(),
                            first_page + j as u64,
                            prev_pa,
                        );
                    }
                }
            }
            sess.views.lock().va.give_back(base, pages);
        };

        if initial_commit {
            for i in 0..pages {
                // SAFETY: `held_section` pins the section object.
                let pa = match unsafe {
                    view::section_share_frame(held_section.as_ptr(), first_page + i as u64)
                } {
                    Ok(pa) => pa,
                    Err(st) => {
                        rollback_mapped(i);
                        return Err(st);
                    }
                };
                if map_session_page(pdpt, base + (i * PAGE_SIZE) as u64, pa, Prot::RW).is_err() {
                    // SAFETY: `pa` was just shared above and never mapped.
                    unsafe {
                        view::section_unshare_frame(
                            held_section.as_ptr(),
                            first_page + i as u64,
                            pa,
                        );
                    }
                    rollback_mapped(i);
                    return Err(STATUS_INSUFFICIENT_RESOURCES);
                }
            }
            arch::mapping_sync();
        }

        {
            let mut views = sess.views.lock();
            if views.mappings.try_reserve(1).is_err() {
                drop(views);
                if initial_commit {
                    rollback_mapped(pages);
                } else {
                    sess.views.lock().va.give_back(base, pages);
                }
                return Err(STATUS_INSUFFICIENT_RESOURCES);
            }
            views.mappings.push(SessionView {
                base,
                pages,
                section: held_section,
                first_page,
            });
        }
        Ok((base, pages * PAGE_SIZE))
    })();
    match res {
        Ok((base, size)) => {
            mapped_base.write(crate::rt::usize_from_u64(base));
            *view_size = size;
            STATUS_SUCCESS
        }
        Err(st) => st,
    }
}

/// [`MmMapViewInSessionSpaceEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmmapviewinsessionspaceex):
/// map a section object into the calling process's session address space.
///
/// # Safety
/// `section` must be a live `SECTION_TYPE` object; `mapped_base` and `view_size`
/// are valid writable kernel pointers; `section_offset` is null or readable.
pub(crate) unsafe extern "C" fn MmMapViewInSessionSpaceEx(
    section: *mut super::section::Section,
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
    let offset = if section_offset.is_null() {
        0u64
    } else {
        // SAFETY: per the contract.
        let raw = unsafe { section_offset.read() };
        let Ok(off) = u64::try_from(raw) else {
            return STATUS_INVALID_PARAMETER;
        };
        if off % PAGE_SIZE as u64 != 0 {
            return STATUS_INVALID_PARAMETER;
        }
        off
    };
    // SAFETY: `section` is a live `SECTION_TYPE` body per caller contract.
    let sec = unsafe { &*section };
    // SAFETY: `mapped_base` is a valid aligned writable output pointer per caller contract.
    let base_out = unsafe { &mut *mapped_base.cast::<core::mem::MaybeUninit<usize>>() };
    // SAFETY: `view_size` is a valid aligned readable/writable pointer per caller contract.
    let size_inout = unsafe { &mut *view_size };
    map_view_in_session_space(sec, base_out, size_inout, offset)
}

/// [`MmMapViewInSessionSpace`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmmapviewinsessionspace).
///
/// # Safety
/// Same as [`MmMapViewInSessionSpaceEx`].
pub(crate) unsafe extern "C" fn MmMapViewInSessionSpace(
    section: *mut super::section::Section,
    mapped_base: *mut *mut c_void,
    view_size: *mut usize,
) -> NTSTATUS {
    if !arch::session_space_supported() {
        return STATUS_NOT_SUPPORTED;
    }
    if section.is_null() || mapped_base.is_null() || view_size.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `section` is a live `SECTION_TYPE` body per caller contract.
    let sec = unsafe { &*section };
    // SAFETY: `mapped_base` is a valid aligned writable output pointer per caller contract.
    let base_out = unsafe { &mut *mapped_base.cast::<core::mem::MaybeUninit<usize>>() };
    // SAFETY: `view_size` is a valid aligned readable/writable pointer per caller contract.
    let size_inout = unsafe { &mut *view_size };
    map_view_in_session_space(sec, base_out, size_inout, 0)
}

/// [`MmUnmapViewInSessionSpace`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmunmapviewinsessionspace):
/// unmap a view previously mapped in the current process's session space.
pub(crate) extern "C" fn MmUnmapViewInSessionSpace(mapped_base: *mut c_void) -> NTSTATUS {
    if !arch::session_space_supported() {
        return STATUS_NOT_SUPPORTED;
    }
    let Some(sess) = crate::process::session::current_session_ref() else {
        return STATUS_NOT_MAPPED_VIEW;
    };
    let base = mapped_base.addr() as u64;
    let pdpt = sess.pdpt;
    let removed = {
        let mut views = sess.views.lock();
        let Some(pos) = views.mappings.iter().position(|v| v.base == base) else {
            return STATUS_NOT_MAPPED_VIEW;
        };
        let entry = views.mappings.swap_remove(pos);
        unmap_and_unshare_session_view(pdpt, &entry);
        views.va.give_back(entry.base, entry.pages);
        entry
    };
    drop(removed);
    STATUS_SUCCESS
}

/// [`MmCommitSessionMappedView`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-wdm-mmcommitsessionmappedview):
/// commit backing frames for `[address, address + view_size)` inside a session
/// view (commonly used for `SEC_RESERVE` desktop heaps).
pub(crate) extern "C" fn MmCommitSessionMappedView(
    address: *mut c_void,
    view_size: usize,
) -> NTSTATUS {
    if !arch::session_space_supported() {
        return STATUS_NOT_SUPPORTED;
    }
    if address.is_null() || view_size == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(sess) = crate::process::session::current_session_ref() else {
        return STATUS_NOT_MAPPED_VIEW;
    };
    let start = (address.addr() as u64) & !(PAGE_SIZE as u64 - 1);
    let Some(end) = (address.addr() as u64)
        .checked_add(view_size as u64)
        .and_then(|e| e.checked_next_multiple_of(PAGE_SIZE as u64))
    else {
        return STATUS_INVALID_PARAMETER;
    };
    let pdpt = sess.pdpt;
    let (base, first_page, sec_ref, first_idx, last_idx) = {
        let views = sess.views.lock();
        let Some(entry) = views
            .mappings
            .iter()
            .find(|v| start >= v.base && end <= v.base + (v.pages * PAGE_SIZE) as u64)
        else {
            return STATUS_NOT_MAPPED_VIEW;
        };
        let first_idx = crate::rt::usize_from_u64((start - entry.base) / PAGE_SIZE as u64);
        let last_idx = crate::rt::usize_from_u64((end - entry.base) / PAGE_SIZE as u64);
        let sec = entry.section.clone_ref();
        (entry.base, entry.first_page, sec, first_idx, last_idx)
    };
    let mut any_mapped = false;
    for idx in first_idx..last_idx {
        let va = base + (idx * PAGE_SIZE) as u64;
        if is_session_page_mapped(pdpt, va) {
            continue;
        }
        let sec_page = first_page + idx as u64;
        // SAFETY: `sec_ref` pins the section object outside `SessionViews`.
        let pa = match unsafe { view::section_share_frame(sec_ref.as_ptr(), sec_page) } {
            Ok(pa) => pa,
            Err(st) => {
                if any_mapped {
                    arch::mapping_sync();
                }
                return st;
            }
        };
        let map_res = {
            let views = sess.views.lock();
            let still_live = views
                .mappings
                .iter()
                .any(|v| v.base == base && core::ptr::eq(v.section.as_ptr(), sec_ref.as_ptr()));
            if !still_live {
                Err(STATUS_NOT_MAPPED_VIEW)
            } else if is_session_page_mapped(pdpt, va) {
                Ok(false)
            } else if map_session_page(pdpt, va, pa, Prot::RW).is_err() {
                Err(STATUS_INSUFFICIENT_RESOURCES)
            } else {
                Ok(true)
            }
        };
        match map_res {
            Ok(true) => any_mapped = true,
            Ok(false) => {
                // Another thread mapped `va` concurrently; drop our duplicate share.
                // SAFETY: `pa` was shared by us and never mapped.
                unsafe { view::section_unshare_frame(sec_ref.as_ptr(), sec_page, pa) };
            }
            Err(st) => {
                // SAFETY: `pa` was shared by us and never mapped.
                unsafe { view::section_unshare_frame(sec_ref.as_ptr(), sec_page, pa) };
                if any_mapped {
                    arch::mapping_sync();
                }
                return st;
            }
        }
    }
    if any_mapped {
        arch::mapping_sync();
    }
    STATUS_SUCCESS
}

/// Active global system-space views (`MmMapViewInSystemSpace`).
struct SystemView {
    base: u64,
    pages: usize,
    section: ObRef<super::section::Section>,
}

static SYSTEM_VIEWS: PushLock<Vec<SystemView>> = PushLock::ranked(
    crate::executive::pushlock::PassiveRank::SessionViews,
    Vec::new(),
);
// ATOMIC(stat): active system-view diagnostic counter
static SYSTEM_VIEW_COUNT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Fast lock-free check whether any global system-space views are mapped.
#[inline]
pub(crate) fn has_system_views() -> bool {
    SYSTEM_VIEW_COUNT.load(Ordering::Acquire) != 0
}

/// Resolve a kernel-mode demand fault inside a `SEC_RESERVE` system-space view
/// (`MmMapViewInSystemSpace`) once the backing section page has been committed.
pub(crate) fn fault_system_view(va: u64, user_mode: bool) -> Option<Result<(), NTSTATUS>> {
    if user_mode || !has_system_views() {
        return None;
    }
    let page_va = va & !(PAGE_SIZE as u64 - 1);
    // Snapshot the section reference and release `SYSTEM_VIEWS` BEFORE calling
    // `section_share_if_committed` (which may perform disk I/O, `ARCH-C3`).
    let (base, sec_ref, page_idx) = {
        let views = SYSTEM_VIEWS.lock();
        let entry = views
            .iter()
            .find(|v| page_va >= v.base && page_va < v.base + (v.pages * PAGE_SIZE) as u64)?;
        if map::translate(page_va).is_some() {
            arch::flush_tlb_page(page_va);
            return Some(Ok(()));
        }
        let page_idx = (page_va - entry.base) / PAGE_SIZE as u64;
        let sec = entry.section.clone_ref();
        (entry.base, sec, page_idx)
    };
    let pa = view::section_share_if_committed(&sec_ref, page_idx)?;
    let map_res = {
        let views = SYSTEM_VIEWS.lock();
        let still_live = views
            .iter()
            .any(|v| v.base == base && core::ptr::eq(v.section.as_ptr(), sec_ref.as_ptr()));
        if !still_live || map::translate(page_va).is_some() {
            None
        } else {
            Some(map::map(page_va, pa, 1, Prot::RW))
        }
    };
    match map_res {
        None => {
            // SAFETY: `pa` was shared by us and never installed in the page table.
            unsafe { view::section_unshare_frame(sec_ref.as_ptr(), page_idx, pa) };
            arch::flush_tlb_page(page_va);
            Some(Ok(()))
        }
        Some(Err(_)) => {
            // SAFETY: `pa` was shared by us and never installed in the page table.
            unsafe { view::section_unshare_frame(sec_ref.as_ptr(), page_idx, pa) };
            Some(Err(STATUS_INSUFFICIENT_RESOURCES))
        }
        Some(Ok(())) => {
            arch::flush_tlb_page(page_va);
            Some(Ok(()))
        }
    }
}

#[cfg(feature = "selftest")]
/// Pool `(blocks, bytes)` kept by the system-view table itself.
pub(crate) fn system_views_storage() -> (usize, usize) {
    let cap = SYSTEM_VIEWS.lock().capacity();
    if cap == 0 {
        (0, 0)
    } else {
        (1, cap * size_of::<SystemView>())
    }
}

/// [`MmMapViewInSystemSpace`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmmapviewinsystemspace):
/// Map `section` into global kernel system space.
fn map_view_in_system_space(
    section: &super::section::Section,
    mapped_base: &mut core::mem::MaybeUninit<usize>,
    view_size: &mut usize,
) -> NTSTATUS {
    let req_size = *view_size as u64;
    let res = (|| -> Result<(u64, usize), NTSTATUS> {
        let Some((max_size, initial_commit)) = view::section_info(section) else {
            return Err(STATUS_INVALID_PARAMETER);
        };
        let map_bytes = if req_size == 0 {
            max_size
        } else {
            let Some(aligned) = req_size.checked_next_multiple_of(PAGE_SIZE as u64) else {
                return Err(STATUS_INVALID_VIEW_SIZE);
            };
            if aligned > max_size {
                return Err(STATUS_INVALID_VIEW_SIZE);
            }
            aligned
        };
        let pages = crate::rt::usize_from_u64(map_bytes / PAGE_SIZE as u64);
        if pages == 0 {
            return Err(STATUS_INVALID_VIEW_SIZE);
        }
        // SAFETY: `section` is a live `SafeBody` kernel object.
        let held_section = unsafe { ObRef::new_typed(core::ptr::from_ref(section).cast_mut()) };
        let Some(base) = map::alloc_va(pages) else {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        };
        for i in 0..pages {
            let pa_opt = if initial_commit {
                // SAFETY: `held_section` pins the section object.
                match unsafe { view::section_share_frame(held_section.as_ptr(), i as u64) } {
                    Ok(pa) => Some(pa),
                    Err(st) => {
                        // SAFETY: unpublished VA range with first `i` pages potentially mapped.
                        unsafe {
                            unmap_and_unshare_system_range(base, i, pages, held_section.as_ptr());
                        }
                        return Err(st);
                    }
                }
            } else {
                // `SEC_RESERVE`: map only pages already committed; leave the rest
                // unmapped for demand resolution (`fault_system_view`).
                view::section_share_if_committed(&held_section, i as u64)
            };
            if let Some(pa) = pa_opt
                && map::map(base + (i * PAGE_SIZE) as u64, pa, 1, Prot::RW).is_err()
            {
                // SAFETY: `pa` was just shared above and never mapped.
                unsafe { view::section_unshare_frame(held_section.as_ptr(), i as u64, pa) };
                // SAFETY: unpublished VA range with `i` pages mapped so far.
                unsafe { unmap_and_unshare_system_range(base, i, pages, held_section.as_ptr()) };
                return Err(STATUS_INSUFFICIENT_RESOURCES);
            }
        }
        {
            let mut views = SYSTEM_VIEWS.lock();
            if views.try_reserve(1).is_err() {
                drop(views);
                // SAFETY: unpublished VA range with `pages` pages potentially mapped.
                unsafe {
                    unmap_and_unshare_system_range(base, pages, pages, held_section.as_ptr());
                }
                return Err(STATUS_INSUFFICIENT_RESOURCES);
            }
            views.push(SystemView {
                base,
                pages,
                section: held_section,
            });
            SYSTEM_VIEW_COUNT.store(views.len(), Ordering::Release);
        }
        Ok((base, pages * PAGE_SIZE))
    })();
    match res {
        Ok((base, size)) => {
            mapped_base.write(crate::rt::usize_from_u64(base));
            *view_size = size;
            STATUS_SUCCESS
        }
        Err(st) => st,
    }
}

/// [`MmMapViewInSystemSpace`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmmapviewinsystemspace):
/// map a section object into global kernel system space.
///
/// # Safety
/// `section` is a live `SECTION_TYPE` object; `mapped_base` and `view_size`
/// are valid writable kernel pointers.
pub(crate) unsafe extern "C" fn MmMapViewInSystemSpace(
    section: *mut super::section::Section,
    mapped_base: *mut *mut c_void,
    view_size: *mut usize,
) -> NTSTATUS {
    if section.is_null() || mapped_base.is_null() || view_size.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `section` is a live `SECTION_TYPE` body per caller contract.
    let sec = unsafe { &*section };
    // SAFETY: `mapped_base` is a valid aligned writable output pointer per caller contract.
    let base_out = unsafe { &mut *mapped_base.cast::<core::mem::MaybeUninit<usize>>() };
    // SAFETY: `view_size` is a valid aligned readable/writable pointer per caller contract.
    let size_inout = unsafe { &mut *view_size };
    map_view_in_system_space(sec, base_out, size_inout)
}

/// `MmMapViewInSystemSpaceEx`: extended `MmMapViewInSystemSpace` accepting an
/// optional section offset and flags.
///
/// # Safety
/// Same as [`MmMapViewInSystemSpace`]; `section_offset` is null or readable.
pub(crate) unsafe extern "C" fn MmMapViewInSystemSpaceEx(
    section: *mut super::section::Section,
    mapped_base: *mut *mut c_void,
    view_size: *mut usize,
    section_offset: *mut i64,
    _flags: u64,
) -> NTSTATUS {
    if section.is_null() || mapped_base.is_null() || view_size.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if !section_offset.is_null() {
        // SAFETY: per the contract.
        let off = unsafe { section_offset.read() };
        if off != 0 {
            if crate::debug::trace_miss() {
                kprintln!("mm-miss: MmMapViewInSystemSpaceEx nonzero offset={off:#x}");
            }
            return STATUS_NOT_SUPPORTED;
        }
    }
    // SAFETY: `section` is a live `SECTION_TYPE` body per caller contract.
    let sec = unsafe { &*section };
    // SAFETY: `mapped_base` is a valid aligned writable output pointer per caller contract.
    let base_out = unsafe { &mut *mapped_base.cast::<core::mem::MaybeUninit<usize>>() };
    // SAFETY: `view_size` is a valid aligned readable/writable pointer per caller contract.
    let size_inout = unsafe { &mut *view_size };
    let st = map_view_in_system_space(sec, base_out, size_inout);
    if !nk_ntabi::status::nt_success(st) && crate::debug::trace_miss() {
        kprintln!("mm-miss: MmMapViewInSystemSpaceEx -> {st:#x}");
    }
    st
}

/// Unmap `mapped_pages` pages starting at `base` in bounded 64-page chunks,
/// releasing each shared frame's PFN share count only after its chunk's TLB
/// shootdown completes, then release the `total_pages` VA reservation.
///
/// # Safety
/// The caller exclusively owns the `total_pages`-page system-space VA
/// reservation at `base` and pins `section` for the duration of the call.
pub(crate) unsafe fn unmap_and_unshare_system_range(
    base: u64,
    mapped_pages: usize,
    total_pages: usize,
    section: *const super::section::Section,
) {
    let mut i = 0usize;
    while i < mapped_pages {
        let mut batch = [(0u64, Pa::ZERO); 64];
        let mut len = 0usize;
        let chunk_start = i;
        while i < mapped_pages && len < batch.len() {
            let va = base + (i * PAGE_SIZE) as u64;
            if let Some(pa) = map::translate(va) {
                batch[len] = (i as u64, pa);
                len += 1;
            }
            i += 1;
        }
        // SAFETY: per contract, caller exclusively owns `[base, base + total_pages * PAGE_SIZE)`.
        unsafe {
            map::unmap(base + (chunk_start * PAGE_SIZE) as u64, i - chunk_start);
        }
        for &(sec_page, pa) in &batch[..len] {
            // SAFETY: `section` is pinned by caller; `map::unmap` flushed TLBs above.
            unsafe { view::section_unshare_frame(section, sec_page, pa) };
        }
    }
    // SAFETY: all pages in `[base, base + total_pages * PAGE_SIZE)` were unmapped above.
    unsafe {
        map::free_va(base, total_pages);
    }
}

/// [`MmUnmapViewInSystemSpace`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmunmapviewinsystemspace):
/// unmap a view mapped by [`MmMapViewInSystemSpace`].
pub(crate) extern "C" fn MmUnmapViewInSystemSpace(mapped_base: *mut c_void) -> NTSTATUS {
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
    // SAFETY: `removed` exclusively owns `[base, base + pages * PAGE_SIZE)` and pins `section`.
    unsafe {
        unmap_and_unshare_system_range(
            removed.base,
            removed.pages,
            removed.pages,
            removed.section.as_ptr(),
        );
    }
    drop(removed);
    STATUS_SUCCESS
}
