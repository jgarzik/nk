//! WDK driver DDI exports extracted from `kernel/memory/view.rs`.

#![allow(non_snake_case)]

use super::super::section::{self};
use super::super::view::*;
use crate::lib::memory::vad::ALLOC_GRANULARITY;
use crate::object::object;
use crate::syscall::capture::Requestor;
use core::ffi::c_void;
use nk_ntabi::io::FILE_OBJECT;
use nk_ntabi::mm::{SEC_IMAGE, SEC_IMAGE_NO_EXECUTE, VIEW_SHARE, VIEW_UNMAP};
use nk_ntabi::ob::OBJECT_ATTRIBUTES;
use nk_ntabi::status::*;

/// [`MmCreateSection`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmcreatesection):
/// kernel-mode section object creation returning a referenced `SECTION` pointer.
///
/// # Safety
/// `section_object` is writable; `maximum_size` and `object_attributes` are valid
/// kernel pointers when non-null.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn MmCreateSection(
    section_object: *mut *mut section::Section,
    desired_access: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
    maximum_size: *const i64,
    section_page_protection: u32,
    allocation_attributes: u32,
    file_handle: nk_ntabi::ob::Handle,
    file_object: *mut FILE_OBJECT,
) -> NTSTATUS {
    if section_object.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let obj = if !file_object.is_null() && file_handle.is_null() {
        let max_size_opt = if maximum_size.is_null() {
            None
        } else {
            // SAFETY: kernel-mode call per contract.
            let v = unsafe { maximum_size.read() };
            let Ok(max_size) = u64::try_from(v) else {
                return STATUS_INVALID_PARAMETER_4;
            };
            Some(max_size)
        };
        let is_image = (allocation_attributes & SEC_IMAGE) != 0
            || (allocation_attributes & SEC_IMAGE_NO_EXECUTE) == SEC_IMAGE_NO_EXECUTE;
        // SAFETY: `file_object` is a live kernel `FILE_OBJECT` per caller contract.
        let file_ref = unsafe { object::ObRef::<FILE_OBJECT>::new_typed(file_object) };
        // SAFETY: kernel-mode export; switch `PreviousMode` to `KernelMode` so
        // filesystem/filter acquire callbacks observe `KernelMode`.
        match unsafe {
            crate::kcore::thread::with_kernel_previous_mode(|| {
                create_file_section_from_object(
                    &file_ref,
                    max_size_opt,
                    section_page_protection,
                    allocation_attributes,
                    is_image,
                    None,
                )
            })
        } {
            Ok(r) => r,
            Err(st) => return st.as_raw(),
        }
    } else {
        let max_size_opt = if maximum_size.is_null() {
            None
        } else {
            // SAFETY: `maximum_size` is a valid kernel pointer per caller contract.
            let v = unsafe { maximum_size.read_unaligned() };
            match u64::try_from(v) {
                Ok(n) => Some(n),
                Err(_) => return STATUS_INVALID_PARAMETER_4,
            }
        };
        // SAFETY: kernel-mode export with valid pointers per caller contract.
        let rq = unsafe { Requestor::kernel() };
        // SAFETY: `object_attributes` is null or valid kernel storage per caller contract.
        let oa = match unsafe {
            crate::syscall::capture::ddi::capture_object_attributes(
                object_attributes,
                crate::syscall::capture::PreviousMode::Kernel,
            )
        } {
            Ok(oa) => oa,
            Err(st) => return st.as_raw(),
        };
        // SAFETY: `MmCreateSection` is a kernel-mode export; switch
        // `PreviousMode` to `KernelMode` around `create_section_object` so
        // filesystem/filter acquire callbacks and `SeAssignSecurity` observe
        // `KernelMode`, matching Windows `Zw` semantics.
        match unsafe {
            crate::kcore::thread::with_kernel_previous_mode(|| {
                create_section_object(
                    &rq,
                    oa,
                    max_size_opt,
                    desired_access,
                    section_page_protection,
                    allocation_attributes,
                    file_handle,
                )
            })
        } {
            Ok((final_ob, _granted, _existed)) => {
                let r = final_ob.clone_ref();
                final_ob.commit();
                r
            }
            Err(e) => {
                let st = e.as_raw();
                if crate::debug::trace_miss() {
                    kprintln!(
                        "mm-miss: MmCreateSection(prot={section_page_protection:#x} attr={allocation_attributes:#x}) -> {st:#x}"
                    );
                }
                return st;
            }
        }
    };
    // Transfer the single ObRef ownership to the caller (released via ObDereferenceObject).
    let raw = obj.into_typed_raw();
    // SAFETY: per the contract.
    unsafe { section_object.write(raw) };
    STATUS_SUCCESS
}

/// `MmMapViewOfSection`: map a section object pointer directly into a target
/// `EPROCESS`'s user address space (used by `win32k` to map shared desktop/info
/// heaps into GUI client processes).
///
/// # Safety
/// `section_object` and `process` are live kernel objects; pointer outputs are
/// valid kernel pointers.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn MmMapViewOfSection(
    section_object: *mut section::Section,
    process: *mut crate::process::process::Process,
    base_address: *mut *mut c_void,
    zero_bits: usize,
    commit_size: usize,
    section_offset: *mut i64,
    view_size: *mut usize,
    inherit_disposition: u32,
    allocation_type: u32,
    win32_protect: u32,
) -> NTSTATUS {
    if section_object.is_null()
        || process.is_null()
        || base_address.is_null()
        || view_size.is_null()
    {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `section_object` is a live kernel object per caller contract.
    let sec_ty = unsafe { object::type_of(section_object.cast()) };
    // SAFETY: `process` is a live kernel object per caller contract.
    let proc_ty = unsafe { object::type_of(process.cast()) };
    if !core::ptr::eq(sec_ty, &raw const object::SECTION_TYPE)
        || !core::ptr::eq(proc_ty, &raw const object::PROCESS_TYPE)
    {
        return STATUS_OBJECT_TYPE_MISMATCH;
    }
    // SAFETY: `process` is a live `PROCESS_TYPE` object (`SafeBody`) per caller contract.
    let proc = unsafe { &*process };
    let Some(space) = proc.space() else {
        return STATUS_INVALID_HANDLE;
    };
    let target_pid = proc.pid();
    // SAFETY: `section_object` is a verified live `SECTION_TYPE` object.
    let sec_ref = unsafe { object::ObRef::new_typed(section_object) };
    if inherit_disposition != VIEW_SHARE && inherit_disposition != VIEW_UNMAP {
        return STATUS_INVALID_PARAMETER_8;
    }
    // SAFETY: `base_address` and `view_size` are live writable kernel pointers per caller contract.
    let read_usize = |p: *const usize| unsafe { p.read_unaligned() };
    // SAFETY: `base_address` and `view_size` are live writable kernel pointers per caller contract.
    let write_usize = |p: *mut usize, v: usize| unsafe { p.write_unaligned(v) };
    let req_base = read_usize(base_address.cast()) as u64;
    let req_view_size = read_usize(view_size) as u64;
    let req_offset_opt = if section_offset.is_null() {
        None
    } else {
        // SAFETY: `section_offset` is a live writable kernel pointer per caller contract.
        Some(unsafe { section_offset.read_unaligned() })
    };
    let req_offset = match req_offset_opt {
        None => 0u64,
        Some(v) => match u64::try_from(v) {
            Ok(n) => n,
            Err(_) => return STATUS_INVALID_PARAMETER_6,
        },
    };
    let max_va = match super::super::vm::zero_bits_ceiling(zero_bits) {
        Ok(m) => m,
        Err(e) => return e.as_raw(),
    };
    let st = match map_view_in_space_pending(
        &sec_ref,
        space,
        req_base,
        req_offset,
        req_view_size,
        commit_size as u64,
        allocation_type,
        win32_protect,
        max_va,
    ) {
        Ok((pending, status)) => {
            let out_base = pending.base();
            let out_size = pending.size();
            write_usize(base_address.cast(), crate::rt::usize_from_u64(out_base));
            write_usize(view_size, crate::rt::usize_from_u64(out_size));
            if !section_offset.is_null() {
                let aligned_off = req_offset & !(ALLOC_GRANULARITY - 1);
                // SAFETY: `section_offset` is writable kernel memory per caller contract.
                unsafe { section_offset.write_unaligned(aligned_off as i64) };
            }
            let _ = pending.commit();
            notify_mapped_image(&sec_ref, target_pid, out_base, out_size);
            status
        }
        Err(e) => e.as_raw(),
    };
    if !nt_success(st) && crate::debug::trace_miss() {
        let is_sys = proc.is_system();
        let pid = target_pid;
        kprintln!(
            "mm-miss: MmMapViewOfSection(proc={process:p} pid={pid} is_sys={is_sys} sec={section_object:p} alloc={allocation_type:#x} prot={win32_protect:#x}) -> {st:#x}"
        );
    }
    st
}

/// `MmUnmapViewOfSection`: unmap a user-space view from `process`.
///
/// # Safety
/// `process` is a live `EPROCESS`.
pub(crate) unsafe extern "C" fn MmUnmapViewOfSection(
    process: *mut crate::process::process::Process,
    base_address: *mut c_void,
) -> NTSTATUS {
    if process.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `process` is a live kernel object per contract.
    let proc_ty = unsafe { object::type_of(process.cast()) };
    if !core::ptr::eq(proc_ty, &raw const object::PROCESS_TYPE) {
        return STATUS_OBJECT_TYPE_MISMATCH;
    }
    // SAFETY: `process` is a live `PROCESS_TYPE` object (`SafeBody`) per contract.
    let Some(space) = unsafe { &*process }.space() else {
        return STATUS_INVALID_HANDLE;
    };
    unmap_view_in_space(space, base_address.addr() as u64)
}
