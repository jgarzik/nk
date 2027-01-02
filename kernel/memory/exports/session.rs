//! WDK driver DDI exports extracted from `kernel/memory/session.rs`.

#![allow(non_snake_case)]

use super::super::session::*;
use super::super::{PAGE_SIZE, view};
use crate::arch;
use crate::lib::memory::pt::Prot;
use core::ffi::c_void;
use core::sync::atomic::Ordering;
use nk_ntabi::status::*;

/// [`MmMapViewInSessionSpaceEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmmapviewinsessionspaceex):
/// map a section object into the calling process's session address space
/// (`_flags` is reserved and ignored).
///
/// # Safety
/// `section` must be a live `SECTION_TYPE` object; `mapped_base` and `view_size`
/// are valid writable kernel pointers; `section_offset` is null or readable.
pub(crate) unsafe extern "C" fn MmMapViewInSessionSpaceEx(
    section: *mut super::super::section::Section,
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
    // SAFETY: `view_size` is a non-null readable kernel pointer per caller contract.
    let req_size = unsafe { view_size.read_unaligned() };
    match map_view_in_session_space(sec, req_size, offset) {
        Ok((base, size)) => {
            // SAFETY: `mapped_base` is a non-null writable kernel pointer per caller contract.
            unsafe { mapped_base.write_unaligned(crate::rt::usize_from_u64(base) as *mut c_void) };
            // SAFETY: `view_size` is a non-null writable kernel pointer per caller contract.
            unsafe { view_size.write_unaligned(size) };
            STATUS_SUCCESS
        }
        Err(st) => st,
    }
}

/// [`MmMapViewInSessionSpace`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmmapviewinsessionspace).
///
/// # Safety
/// Same as [`MmMapViewInSessionSpaceEx`].
pub(crate) unsafe extern "C" fn MmMapViewInSessionSpace(
    section: *mut super::super::section::Section,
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
    // SAFETY: `view_size` is a non-null readable kernel pointer per caller contract.
    let req_size = unsafe { view_size.read_unaligned() };
    match map_view_in_session_space(sec, req_size, 0) {
        Ok((base, size)) => {
            // SAFETY: `mapped_base` is a non-null writable kernel pointer per caller contract.
            unsafe { mapped_base.write_unaligned(crate::rt::usize_from_u64(base) as *mut c_void) };
            // SAFETY: `view_size` is a non-null writable kernel pointer per caller contract.
            unsafe { view_size.write_unaligned(size) };
            STATUS_SUCCESS
        }
        Err(st) => st,
    }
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
                return st.as_raw();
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

/// [`MmMapViewInSystemSpace`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmmapviewinsystemspace):
/// map a section object into global kernel system space.
///
/// # Safety
/// `section` is a live `SECTION_TYPE` object; `mapped_base` and `view_size`
/// are valid writable kernel pointers.
pub(crate) unsafe extern "C" fn MmMapViewInSystemSpace(
    section: *mut super::super::section::Section,
    mapped_base: *mut *mut c_void,
    view_size: *mut usize,
) -> NTSTATUS {
    if section.is_null() || mapped_base.is_null() || view_size.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `section` is a live `SECTION_TYPE` body per caller contract.
    let sec = unsafe { &*section };
    // SAFETY: `view_size` is a non-null readable kernel pointer per caller contract.
    let req_size = unsafe { view_size.read_unaligned() };
    match map_view_in_system_space(sec, req_size, 0) {
        Ok((base, size, _)) => {
            // SAFETY: `mapped_base` is a non-null writable kernel pointer per caller contract.
            unsafe { mapped_base.write_unaligned(crate::rt::usize_from_u64(base) as *mut c_void) };
            // SAFETY: `view_size` is a non-null writable kernel pointer per caller contract.
            unsafe { view_size.write_unaligned(size) };
            STATUS_SUCCESS
        }
        Err(st) => st,
    }
}

/// `MmMapViewInSystemSpaceEx`: extended `MmMapViewInSystemSpace` accepting an
/// optional page-aligned `section_offset` (rounded down and written back) and
/// flags (`_flags` is ignored because NK maps system views read/write without
/// separate system-view caching/commit attributes). Currently maps pagefile
/// and physical-memory sections only; file-backed and image sections return
/// `STATUS_NOT_SUPPORTED`.
///
/// # Safety
/// Same as [`MmMapViewInSystemSpace`]; `section_offset` is null or writable.
pub(crate) unsafe extern "C" fn MmMapViewInSystemSpaceEx(
    section: *mut super::super::section::Section,
    mapped_base: *mut *mut c_void,
    view_size: *mut usize,
    section_offset: *mut i64,
    _flags: u64,
) -> NTSTATUS {
    if section.is_null() || mapped_base.is_null() || view_size.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let raw_offset = if section_offset.is_null() {
        0u64
    } else {
        // SAFETY: per the contract.
        let off = unsafe { section_offset.read_unaligned() };
        if off < 0 {
            return STATUS_INVALID_PARAMETER;
        }
        off.cast_unsigned()
    };
    // SAFETY: `section` is a live `SECTION_TYPE` body per caller contract.
    let sec = unsafe { &*section };
    // SAFETY: `view_size` is a non-null readable kernel pointer per caller contract.
    let req_size = unsafe { view_size.read_unaligned() };
    match map_view_in_system_space(sec, req_size, raw_offset) {
        Ok((base, size, aligned_offset)) => {
            // SAFETY: `mapped_base` is a non-null writable kernel pointer per caller contract.
            unsafe { mapped_base.write_unaligned(crate::rt::usize_from_u64(base) as *mut c_void) };
            // SAFETY: `view_size` is a non-null writable kernel pointer per caller contract.
            unsafe { view_size.write_unaligned(size) };
            if !section_offset.is_null() {
                // SAFETY: per the contract, `section_offset` is writable when non-null.
                unsafe { section_offset.write_unaligned(aligned_offset.cast_signed()) };
            }
            STATUS_SUCCESS
        }
        Err(st) => {
            if crate::debug::trace_miss() {
                kprintln!("mm-miss: MmMapViewInSystemSpaceEx -> {st:#x}");
            }
            st
        }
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
            removed.first_page,
            removed.section.as_ptr(),
        );
    }
    drop(removed);
    STATUS_SUCCESS
}
