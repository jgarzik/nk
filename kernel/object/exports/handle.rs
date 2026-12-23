//! WDK driver DDI exports extracted from `kernel/object/handle.rs`.

#![allow(non_snake_case)]

use super::super::handle::*;
use super::super::object::{self, ObjectType};
use crate::syscall::capture::Requestor;
use core::ffi::c_void;
use nk_ntabi::ob::{OBJ_INHERIT, OBJ_PROTECT_CLOSE};
use nk_ntabi::ob::{kernel_handle, process_handle};
use nk_ntabi::status::*;
use nk_object::handles::Attributes;

/// [`ObCloseHandle`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obclosehandle):
/// close `handle` honoring `previous_mode` (`KernelMode` or `UserMode`).
#[allow(non_snake_case)]
pub(crate) extern "C" fn ObCloseHandle(
    handle: nk_ntabi::ob::Handle,
    previous_mode: i8,
) -> NTSTATUS {
    // SAFETY: `ObCloseHandle` is a kernel DDI whose `previous_mode` specifies
    // the caller's access mode.
    let rq = unsafe {
        Requestor::from_mode(crate::syscall::capture::PreviousMode::from_raw(
            previous_mode,
        ))
    };
    close_for(handle.as_u64(), &rq)
}

/// [`ObIsKernelHandle`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obiskernelhandle):
/// whether `handle` is a kernel handle (has `KERNEL_HANDLE` bits set and is
/// not one of the negative pseudo-handles such as `NtCurrentProcess`).
pub(crate) extern "C" fn ObIsKernelHandle(handle: nk_ntabi::ob::Handle) -> u8 {
    let h = handle.as_u64();
    let is_pseudo = (h as i64) >= -6 && (h as i64) < 0;
    u8::from(
        !is_pseudo
            && (h & nk_ntabi::ob::KERNEL_HANDLE) == nk_ntabi::ob::KERNEL_HANDLE
            && h != CURRENT_PROCESS
            && h != CURRENT_THREAD,
    )
}

/// [`ObReferenceObjectByHandle`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obreferenceobjectbyhandle).
/// The desired access is checked against the handle's for `UserMode`
/// and ignored for `KernelMode`.
///
/// # Safety
/// `object` points to room for a pointer; `handle_information` is null
/// or points to room for an `OBJECT_HANDLE_INFORMATION`.
pub(crate) unsafe extern "C" fn ObReferenceObjectByHandle(
    handle: nk_ntabi::ob::Handle,
    desired_access: u32,
    object_type: *const ObjectType,
    access_mode: i8,
    object: *mut *mut c_void,
    handle_information: *mut [u32; 2],
) -> NTSTATUS {
    if object.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract, `object_type` is null or a valid `ObjectType`.
    let wanted = (!object_type.is_null()).then(|| unsafe { &*object_type });
    let mode = crate::syscall::capture::PreviousMode::from_raw(access_mode);
    // SAFETY: `access_mode` is the caller-supplied `KPROCESSOR_MODE`.
    let rq = unsafe { Requestor::from_mode(mode) };
    let (ptr, info, status) = match reference_by_handle_inner(handle, desired_access, wanted, &rq) {
        Ok((body, info)) => (body.into_raw().cast(), Some(info), STATUS_SUCCESS),
        Err(status) => (core::ptr::null_mut(), None, status),
    };
    // SAFETY: caller guarantees `object` is writable.
    unsafe { object.write_unaligned(ptr) };
    if let Some(info) = info
        && !handle_information.is_null()
    {
        // SAFETY: caller guarantees non-null `handle_information` is writable.
        unsafe { handle_information.write_unaligned(info) };
    }
    status
}

/// [`ObReferenceObjectByHandleWithTag`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obreferenceobjectbyhandlewithtag):
/// [`ObReferenceObjectByHandle`], whose reference the tag would name
/// for object reference tracing (`object::ObfReferenceObjectWithTag`).
///
/// # Safety
/// As [`ObReferenceObjectByHandle`].
pub(crate) unsafe extern "C" fn ObReferenceObjectByHandleWithTag(
    handle: nk_ntabi::ob::Handle,
    desired_access: u32,
    object_type: *const ObjectType,
    access_mode: i8,
    _tag: u32,
    object: *mut *mut c_void,
    handle_information: *mut [u32; 2],
) -> NTSTATUS {
    if object.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract, `object_type` is null or a valid `ObjectType`.
    let wanted = (!object_type.is_null()).then(|| unsafe { &*object_type });
    let mode = crate::syscall::capture::PreviousMode::from_raw(access_mode);
    // SAFETY: `access_mode` is the caller-supplied `KPROCESSOR_MODE`.
    let rq = unsafe { Requestor::from_mode(mode) };
    let (ptr, info, status) = match reference_by_handle_inner(handle, desired_access, wanted, &rq) {
        Ok((body, info)) => (body.into_raw().cast(), Some(info), STATUS_SUCCESS),
        Err(status) => (core::ptr::null_mut(), None, status),
    };
    // SAFETY: caller guarantees `object` is writable.
    unsafe { object.write_unaligned(ptr) };
    if let Some(info) = info
        && !handle_information.is_null()
    {
        // SAFETY: caller guarantees non-null `handle_information` is writable.
        unsafe { handle_information.write_unaligned(info) };
    }
    status
}

/// [`ObOpenObjectByPointer`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-obopenobjectbypointer):
/// a handle to an object the caller has a pointer to, granted the
/// desired access and given the attributes asked for. Enforces `SeAccessCheck`
/// for `UserMode` callers or when `OBJ_FORCE_ACCESS_CHECK` is set.
///
/// # Safety
/// `object` is an object-manager object the caller holds a reference
/// to; `handle` points to room for a handle.
pub(crate) unsafe extern "C" fn ObOpenObjectByPointer(
    object: *mut c_void,
    handle_attributes: u32,
    access_state: *mut c_void,
    desired_access: u32,
    object_type: *const ObjectType,
    access_mode: i8,
    handle: *mut nk_ntabi::ob::Handle,
) -> NTSTATUS {
    if object.is_null() || handle.is_null() {
        if !handle.is_null() {
            // SAFETY: `handle` is non-null and writable per the contract.
            unsafe { handle.write_unaligned(nk_ntabi::ob::Handle::NULL) };
        }
        return STATUS_INVALID_PARAMETER;
    }
    let attributes = Attributes {
        inherit: handle_attributes & OBJ_INHERIT != 0,
        protect_from_close: handle_attributes & OBJ_PROTECT_CLOSE != 0,
    };
    if !object_type.is_null() {
        // SAFETY: `object` is a live referenced OB object.
        let actual_type = unsafe { object::type_of(object.cast()) };
        if !core::ptr::eq(object_type, actual_type) {
            // SAFETY: `handle` is non-null and writable by caller guarantee.
            unsafe { handle.write_unaligned(nk_ntabi::ob::Handle::NULL) };
            return STATUS_OBJECT_TYPE_MISMATCH;
        }
    }
    let force_access_check = handle_attributes & nk_ntabi::ob::OBJ_FORCE_ACCESS_CHECK != 0;
    let (eff_desired, prev_granted) = if !access_state.is_null() {
        let as_ptr = access_state.cast::<nk_ntabi::se::ACCESS_STATE>();
        // SAFETY: caller guarantees non-null `access_state` points to a valid `ACCESS_STATE`.
        let remaining = unsafe { (*as_ptr).RemainingDesiredAccess };
        // SAFETY: caller guarantees non-null `access_state` points to a valid `ACCESS_STATE`.
        let prev = unsafe { (*as_ptr).PreviouslyGrantedAccess };
        let d = if desired_access != 0 {
            desired_access
        } else {
            remaining
        };
        (d, prev)
    } else {
        (desired_access, 0)
    };
    // SAFETY: `object` is a live referenced OB object.
    let granted = match unsafe {
        super::super::check_access_with_prev(
            object.cast(),
            eff_desired,
            prev_granted,
            crate::syscall::capture::PreviousMode::from_raw(access_mode),
            force_access_check,
        )
    } {
        Ok(g) => {
            if !access_state.is_null() {
                let as_ptr = access_state.cast::<nk_ntabi::se::ACCESS_STATE>();
                // SAFETY: caller guarantees non-null `access_state` is writable.
                unsafe { (*as_ptr).PreviouslyGrantedAccess = g };
                // SAFETY: caller guarantees non-null `access_state` is writable.
                unsafe { (*as_ptr).RemainingDesiredAccess = 0 };
            }
            g
        }
        Err(status) => {
            // SAFETY: `handle` is non-null and writable by caller guarantee.
            unsafe { handle.write_unaligned(nk_ntabi::ob::Handle::NULL) };
            return status.as_raw();
        }
    };
    let kernel =
        is_kernel_handle_open_raw(access_mode == nk_ntabi::io::KERNEL_MODE, handle_attributes);
    // SAFETY: `object` is a live referenced OB object.
    match unsafe {
        open_with_reason(
            object.cast(),
            granted,
            attributes,
            kernel,
            1, /* ObOpenHandle */
        )
    } {
        Ok(opened) => {
            // SAFETY: `handle` is non-null and writable by caller guarantee.
            unsafe { handle.write_unaligned(nk_ntabi::ob::Handle::from_u64(opened)) };
            STATUS_SUCCESS
        }
        Err(status) => {
            // SAFETY: `handle` is non-null and writable by caller guarantee.
            unsafe { handle.write_unaligned(nk_ntabi::ob::Handle::NULL) };
            status.as_raw()
        }
    }
}

/// [`ObFindHandleForObject`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obfindhandleforobject):
/// search `process`'s handle table (or the kernel handle table for the System
/// process) for a handle referring to `object` (and optional `object_type` and
/// `handle_info: *const OBJECT_HANDLE_INFORMATION`).
///
/// # Safety
/// `process` is null or a live `EPROCESS`; `handle_info` is null or points to
/// two readable `u32` words (`HandleAttributes`, `GrantedAccess`); `handle_out`
/// is null or writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn ObFindHandleForObject(
    process: *mut crate::process::process::Process,
    object: *mut c_void,
    object_type: *const object::ObjectType,
    handle_info: *const c_void,
    handle_out: *mut nk_ntabi::ob::Handle,
) -> u8 {
    if object.is_null() {
        return 0;
    }
    let body = object.cast::<u8>();
    if !object_type.is_null() {
        // SAFETY: `body` is a live object and `object_type` is static.
        if !core::ptr::eq(unsafe { object::type_of(body) }, object_type) {
            return 0;
        }
    }
    let wanted_info: Option<[u32; 2]> = if handle_info.is_null() {
        None
    } else {
        // SAFETY: per caller contract, non-null `handle_info` points to
        // `OBJECT_HANDLE_INFORMATION` (`[HandleAttributes: u32, GrantedAccess: u32]`).
        Some(unsafe { handle_info.cast::<[u32; 2]>().read_unaligned() })
    };
    let is_system = process.is_null() || process == crate::process::process::system();
    let table: &HandleTable = if is_system {
        &TABLE
    } else {
        // SAFETY: `process` is a live `EPROCESS`.
        match unsafe { process_table(process) } {
            Some(t) => t,
            None => return 0,
        }
    };
    let guard = table.0.read();
    for (idx, h) in guard.handles.iter() {
        if h.object.0 != body {
            continue;
        }
        if let Some([req_attrs, req_access]) = wanted_info {
            let mut attrs = 0u32;
            if h.attributes.inherit {
                attrs |= OBJ_INHERIT;
            }
            if h.attributes.protect_from_close {
                attrs |= OBJ_PROTECT_CLOSE;
            }
            if attrs != req_attrs || h.granted != req_access {
                continue;
            }
        }
        if !handle_out.is_null() {
            let val = if is_system {
                kernel_handle(idx)
            } else {
                process_handle(idx)
            };
            // SAFETY: per the contract.
            unsafe { handle_out.write_unaligned(nk_ntabi::ob::Handle::from_u64(val)) };
        }
        return 1;
    }
    0
}

/// [`ObQueryObjectAuditingByHandle`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obqueryobjectauditingbyhandle):
/// report whether closing `handle` should generate an audit alarm. Auditing is
/// off in NK, so any valid handle reports `0` (`FALSE`).
///
/// # Safety
/// `generate_on_close` is writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn ObQueryObjectAuditingByHandle(
    handle: nk_ntabi::ob::Handle,
    generate_on_close: *mut u8,
) -> NTSTATUS {
    if generate_on_close.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: kernel DDI runs in kernel context.
    let rq = unsafe { Requestor::kernel() };
    match reference_for(handle.as_u64(), None, 0, &rq) {
        Ok(_obj) => {
            // SAFETY: `generate_on_close` is non-null and writable by caller guarantee.
            unsafe { generate_on_close.write_unaligned(0) };
            STATUS_SUCCESS
        }
        Err(st) => st.as_raw(),
    }
}
