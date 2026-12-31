//! WDK driver DDI exports extracted from `kernel/object/mod.rs`.

#![allow(non_snake_case)]

use super::super::*;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::status::*;

/// [`ObMakeTemporaryObject`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obmaketemporaryobject):
/// clear the permanent flag on `object` and remove its name if no handles are
/// open to it.
///
/// # Safety
/// `object` is null or a live referenced object.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn ObMakeTemporaryObject(object: *mut core::ffi::c_void) {
    if !object.is_null() {
        // SAFETY: per the contract.
        unsafe { make_temporary(object.cast()) };
    }
}

/// [`ObReferenceObjectByName`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obreferenceobjectbyname):
/// look up an object in the kernel namespace by its full path and return a
/// referenced pointer to it.
///
/// # Safety
/// `object_name` points to a readable `UNICODE_STRING`; `object_type` is null
/// or a valid `OBJECT_TYPE`; `object` is writable.
#[allow(non_snake_case, clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn ObReferenceObjectByName(
    object_name: *const UNICODE_STRING,
    attributes: u32,
    access_state: *mut core::ffi::c_void,
    desired_access: u32,
    object_type: *const object::ObjectType,
    access_mode: i8,
    parse_context: *mut core::ffi::c_void,
    object: *mut *mut core::ffi::c_void,
) -> NTSTATUS {
    if object_name.is_null() || object.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    unsafe { object.write_unaligned(core::ptr::null_mut()) };
    // SAFETY: per the contract.
    let name = unsafe { crate::rtl::copy_unicode(object_name) };
    if name.is_empty() {
        return STATUS_OBJECT_NAME_INVALID;
    }
    let expected = if object_type.is_null() {
        None
    } else {
        match object::ObjectType::from_driver_addr(object_type.addr()) {
            Some(ty) => Some(ty),
            None => return STATUS_OBJECT_TYPE_MISMATCH,
        }
    };
    let eff_desired = if desired_access != 0 || access_state.is_null() {
        desired_access
    } else {
        // SAFETY: caller supplied a live `ACCESS_STATE`.
        unsafe { (*access_state.cast::<nk_ntabi::se::ACCESS_STATE>()).RemainingDesiredAccess }
    };
    let ctx = if parse_context.is_null() {
        ParseContext::None
    } else {
        // SAFETY: per the contract, `parse_context` matches the target type's parser.
        ParseContext::Driver(unsafe { DriverParseContext::new(parse_context) })
    };
    let mode = crate::syscall::capture::PreviousMode::from_raw(access_mode);
    // SAFETY: `access_state` is null or valid per the contract; `root` is null.
    let (found, granted, _, _) = match unsafe {
        open_by_name_with_state(
            core::ptr::null_mut(),
            &name,
            attributes,
            Whose::caller(attributes),
            expected,
            eff_desired,
            mode,
            None,
            access_state,
            ctx,
        )
    } {
        Ok(OpenOutcome::Opened(found, granted, parse_st, parsed)) => {
            (found, granted, parse_st, parsed)
        }
        Ok(OpenOutcome::Reparse) => return STATUS_REPARSE,
        Err(st) => return st.as_raw(),
    };
    if !access_state.is_null() {
        let as_ptr = access_state.cast::<nk_ntabi::se::ACCESS_STATE>();
        // SAFETY: caller supplied a live `ACCESS_STATE`.
        unsafe { (*as_ptr).PreviouslyGrantedAccess = granted };
        // SAFETY: caller supplied a live `ACCESS_STATE`.
        unsafe { (*as_ptr).RemainingDesiredAccess = 0 };
    }
    // SAFETY: per the contract; transfer the reference out to `*object`.
    unsafe { object.write_unaligned(found.into_raw().cast()) };
    STATUS_SUCCESS
}

/// `ObOpenObjectByName`: resolve `object_attributes` in the object namespace
/// and open a handle to the resolved object in the current (or kernel) handle
/// table.
///
/// # Safety
/// `object_attributes` points to a readable `OBJECT_ATTRIBUTES`, `object_type`
/// is null or a valid `OBJECT_TYPE`, and `handle_out` is writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn ObOpenObjectByName(
    object_attributes: *const nk_ntabi::ob::OBJECT_ATTRIBUTES,
    object_type: *const object::ObjectType,
    access_mode: i8,
    access_state: *mut core::ffi::c_void,
    desired_access: u32,
    parse_context: *mut core::ffi::c_void,
    handle_out: *mut *mut core::ffi::c_void,
) -> NTSTATUS {
    if object_attributes.is_null() || handle_out.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `access_mode` is the caller-supplied `KPROCESSOR_MODE`.
    let rq = unsafe {
        crate::syscall::capture::Requestor::from_mode(
            crate::syscall::capture::PreviousMode::from_raw(access_mode),
        )
    };
    // SAFETY: `object_attributes` is a caller-supplied pointer validated by `capture_object_attributes`.
    let oa = match unsafe {
        crate::syscall::capture::ddi::capture_object_attributes(object_attributes, rq.mode())
    } {
        Ok(Some(oa)) => oa,
        Ok(None) => return STATUS_INVALID_PARAMETER,
        Err(st) => return st.as_raw(),
    };
    let root = oa.root();
    let oa_attrs = oa.attributes();
    let name = oa.into_name().unwrap_or_default();
    if name.is_empty() {
        return STATUS_OBJECT_NAME_INVALID;
    }
    let expected = if object_type.is_null() {
        None
    } else {
        match object::ObjectType::from_driver_addr(object_type.addr()) {
            Some(ty) => Some(ty),
            None => return STATUS_OBJECT_TYPE_MISMATCH,
        }
    };
    let eff_desired = if desired_access != 0 || access_state.is_null() {
        desired_access
    } else {
        // SAFETY: caller supplied a live `ACCESS_STATE`.
        unsafe { (*access_state.cast::<nk_ntabi::se::ACCESS_STATE>()).RemainingDesiredAccess }
    };
    let ctx = if parse_context.is_null() {
        ParseContext::None
    } else {
        // SAFETY: per the contract, `parse_context` matches the target type's parser.
        ParseContext::Driver(unsafe { DriverParseContext::new(parse_context) })
    };
    // SAFETY: `access_state` is null or valid per the contract.
    let result = match unsafe {
        open_by_name_with_state(
            root,
            &name,
            oa_attrs,
            Whose::caller(oa_attrs),
            expected,
            eff_desired,
            rq.mode(),
            Some(&rq),
            access_state,
            ctx,
        )
    } {
        Ok(OpenOutcome::Opened(found, granted, parse_st, parsed)) => {
            if !access_state.is_null() {
                let as_ptr = access_state.cast::<nk_ntabi::se::ACCESS_STATE>();
                // SAFETY: caller supplied a live `ACCESS_STATE`.
                unsafe { (*as_ptr).PreviouslyGrantedAccess = granted };
                // SAFETY: caller supplied a live `ACCESS_STATE`.
                unsafe { (*as_ptr).RemainingDesiredAccess = 0 };
            }
            let kernel_handle = handle::is_kernel_handle_open_raw(
                access_mode == nk_ntabi::io::KERNEL_MODE,
                oa_attrs,
            );
            // `OB_OPEN_REASON`: `ObCreateHandle (0)` only when a `ParseProcedure`
            // created a brand-new object (zero existing handles and status !=
            // `STATUS_OBJECT_NAME_EXISTS`); opening an existing named namespace
            // object always reports `ObOpenHandle (1)` even if it currently has
            // zero open handles (e.g. a permanent or kernel-referenced object).
            let existing =
                !parsed || found.handle_count() > 0 || parse_st == NtSuccess::OBJECT_NAME_EXISTS;
            let open_reason = u32::from(existing);
            match found.open_handle_with_reason(
                granted,
                crate::lib::object::handles::Attributes::inheritable(
                    (oa_attrs & 0x2/* OBJ_INHERIT */) != 0,
                )
                // SAFETY: caller supplied null or a live `ACCESS_STATE`,
                // which a parse procedure may have written since.
                .with_audit_on_close(unsafe { handle::generates_on_close(access_state) }),
                kernel_handle,
                open_reason,
            ) {
                Ok(h) => Ok((h, parse_st)),
                Err(st) => Err(st),
            }
        }
        Ok(OpenOutcome::Reparse) => return STATUS_REPARSE,
        Err(st) => Err(st),
    };
    let (h, ok_st) = match result {
        Ok(pair) => pair,
        Err(st) => return st.as_raw(),
    };
    // `ObOpenObjectByName` is a kernel DDI whose `Handle` out-parameter is
    // always a kernel-mode pointer, even when `AccessMode == UserMode` (which
    // governs probing `ObjectAttributes` and access checks).
    // SAFETY: per the contract, `handle_out` is a writable kernel pointer.
    unsafe { handle_out.write_unaligned(h as *mut core::ffi::c_void) };
    ok_st.as_raw()
}

/// [`ObQueryNameString`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-obquerynamestring):
/// format the full namespace path of `object` into an `OBJECT_NAME_INFORMATION`
/// buffer (`UNICODE_STRING` followed by NUL-terminated UTF-16 characters).
///
/// # Safety
/// `object` is a live referenced object; `object_name_info` is null or writable
/// for `length` bytes; `return_length` is writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn ObQueryNameString(
    object: *mut core::ffi::c_void,
    object_name_info: *mut core::ffi::c_void,
    length: u32,
    return_length: *mut u32,
) -> NTSTATUS {
    if object.is_null() || return_length.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let body = object.cast::<u8>();
    // SAFETY: per the contract.
    let ty = unsafe { object::type_of(body) };
    let query_proc = ty.query_name_procedure();
    if query_proc.is_some() {
        // SAFETY: per the contract; `has_object_name` indicates whether the
        // object carries a namespace name.
        let has_name = u8::from(unsafe { object::has_name(body) });
        use crate::kcore::seh::{DriverCall, Guard};
        // SAFETY: type's `QueryNameProcedure`.
        return unsafe {
            query_proc
                .call(
                    (
                        object,
                        has_name,
                        object_name_info,
                        length,
                        return_length,
                        nk_ntabi::io::KERNEL_MODE,
                    ),
                    ty.procedure_guard(query_proc, &Guard::Nothing),
                )
                .unwrap_or(STATUS_NOT_SUPPORTED)
        };
    }
    // SAFETY: per the contract.
    let name = unsafe { query_name(body) };
    let hdr_size = size_of::<UNICODE_STRING>();
    match name {
        None => {
            let needed = u32::try_from(hdr_size).unwrap_or(u32::MAX);
            // SAFETY: per the contract.
            unsafe { return_length.write_unaligned(needed) };
            if length < needed || object_name_info.is_null() {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: `object_name_info` has at least `hdr_size` bytes.
            unsafe {
                object_name_info
                    .cast::<UNICODE_STRING>()
                    .write_unaligned(UNICODE_STRING {
                        Length: 0,
                        MaximumLength: 0,
                        Buffer: core::ptr::null_mut(),
                    });
            }
            STATUS_SUCCESS
        }
        Some(units) => {
            let byte_len = units.len().saturating_mul(2);
            let Ok(us_len) = u16::try_from(byte_len) else {
                return STATUS_NAME_TOO_LONG;
            };
            let Ok(us_max) = u16::try_from(byte_len + 2) else {
                return STATUS_NAME_TOO_LONG;
            };
            let needed = u32::try_from(hdr_size + byte_len + 2).unwrap_or(u32::MAX);
            // SAFETY: per the contract.
            unsafe { return_length.write_unaligned(needed) };
            if length < needed || object_name_info.is_null() {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let buf = object_name_info
                .cast::<u8>()
                .wrapping_add(hdr_size)
                .cast::<u16>();
            // SAFETY: `object_name_info` has at least `needed` writable bytes.
            unsafe { buf.copy_from_nonoverlapping(units.as_ptr(), units.len()) };
            // SAFETY: trailing NUL slot lies within `needed` writable bytes.
            unsafe { buf.wrapping_add(units.len()).write(0) };
            // SAFETY: `object_name_info` has at least `hdr_size` writable bytes.
            unsafe {
                object_name_info
                    .cast::<UNICODE_STRING>()
                    .write_unaligned(UNICODE_STRING {
                        Length: us_len,
                        MaximumLength: us_max,
                        Buffer: buf,
                    });
            }
            STATUS_SUCCESS
        }
    }
}
