//! WDK driver DDI exports extracted from `kernel/io/file/info.rs`.

#![allow(non_snake_case)]

use super::super::file::info::*;
use super::super::file::{IoError, request, submit};
use core::ffi::c_void;
use nk_ntabi::io::*;
use nk_ntabi::status::*;

///
/// # Safety
/// `file_object` is a live `FILE_OBJECT`; `file_information` is writable for
/// `length` bytes; `returned_length` is writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoQueryFileInformation(
    file_object: *mut FILE_OBJECT,
    file_information_class: u32,
    length: u32,
    file_information: *mut c_void,
    returned_length: *mut u32,
) -> NTSTATUS {
    if file_object.is_null() || (length != 0 && file_information.is_null()) {
        return STATUS_INVALID_PARAMETER;
    }
    let len = length as usize;
    // SAFETY: caller guarantees `file_object` is a live `FILE_OBJECT`.
    let res = unsafe {
        request(
            file_object,
            IRP_MJ_QUERY_INFORMATION,
            [u64::from(length), u64::from(file_information_class), 0, 0],
        )
    }
    .and_then(|irp| {
        if len != 0 {
            let system = irp.alloc_system_buffer(len);
            if system.is_null() {
                return Err(IoError::NoMemory);
            }
            let view = irp.as_view();
            // SAFETY: `system` is freshly allocated and owned by `irp`.
            unsafe { view.set_system_buffer(system.cast()) };
            view.set_flags(IRP_BUFFERED_IO | IRP_DEALLOCATE_BUFFER | IRP_INPUT_OPERATION);
            // SAFETY: caller guarantees `file_information` is writable for `len` bytes until completion.
            unsafe { view.set_user_buffer(file_information) };
            irp.set_requestor_room(len);
        }
        // SAFETY: `file_object` is live and `irp` is initialized above.
        unsafe { submit(file_object, irp) }
    });
    match res {
        Ok(r) => {
            if !returned_length.is_null() {
                let info_u32 = u32::try_from(r.information).unwrap_or(u32::MAX);
                // SAFETY: per the contract.
                unsafe { returned_length.write(info_u32) };
            }
            r.status
        }
        Err(IoError::NoMemory) => STATUS_INSUFFICIENT_RESOURCES,
        Err(IoError::Handle(s) | IoError::Refused(s)) => s.as_raw(),
        Err(_) => STATUS_UNSUCCESSFUL,
    }
}

/// [`IoSetInformation`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iosetinformation):
/// send a synchronous `IRP_MJ_SET_INFORMATION` directly to `file_object`'s
/// related device on behalf of kernel mode.
///
/// # Safety
/// `file_object` is a live `FILE_OBJECT`; `file_information` is readable for
/// `length` bytes.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoSetInformation(
    file_object: *mut FILE_OBJECT,
    file_information_class: u32,
    length: u32,
    file_information: *mut c_void,
) -> NTSTATUS {
    if file_object.is_null() || (length != 0 && file_information.is_null()) {
        return STATUS_INVALID_PARAMETER;
    }
    let len = length as usize;
    // SAFETY: caller guarantees `file_object` is a live `FILE_OBJECT`.
    let res = unsafe {
        request(
            file_object,
            IRP_MJ_SET_INFORMATION,
            [u64::from(length), u64::from(file_information_class), 0, 0],
        )
    }
    .and_then(|irp| {
        if len != 0 {
            let system = irp.alloc_system_buffer(len);
            if system.is_null() {
                return Err(IoError::NoMemory);
            }
            // SAFETY: caller guarantees `file_information` is readable for `len` bytes and does not overlap `system`.
            unsafe { core::ptr::copy_nonoverlapping(file_information.cast::<u8>(), system, len) };
            let view = irp.as_view();
            // SAFETY: `system` is freshly allocated and owned by `irp`.
            unsafe { view.set_system_buffer(system.cast()) };
            view.set_flags(IRP_BUFFERED_IO | IRP_DEALLOCATE_BUFFER);
        }
        // SAFETY: `file_object` is live and `irp` is initialized above.
        unsafe { submit(file_object, irp) }
    });
    match res {
        Ok(r) => r.status,
        Err(IoError::NoMemory) => STATUS_INSUFFICIENT_RESOURCES,
        Err(IoError::Handle(s) | IoError::Refused(s)) => s.as_raw(),
        Err(_) => STATUS_UNSUCCESSFUL,
    }
}

/// [`IoCheckEaBufferValidity`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iocheckeabuffervalidity):
/// validate a `FILE_FULL_EA_INFORMATION` buffer and report the failing offset.
///
/// # Safety
/// `ea_buffer` is readable for `ea_length` bytes when non-null; `error_offset`
/// is null or writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoCheckEaBufferValidity(
    ea_buffer: *const u8,
    ea_length: u32,
    error_offset: *mut u32,
) -> NTSTATUS {
    if ea_length > i32::MAX as u32 || ea_buffer.is_null() {
        if !error_offset.is_null() {
            // SAFETY: per the contract.
            unsafe { error_offset.write_unaligned(0) };
        }
        return STATUS_EA_LIST_INCONSISTENT;
    }
    // SAFETY: per caller contract.
    let Some(buf) =
        (unsafe { crate::foreign::ForeignSlice::from_raw(ea_buffer, ea_length as usize) })
    else {
        if !error_offset.is_null() {
            // SAFETY: per the contract.
            unsafe { error_offset.write_unaligned(0) };
        }
        return STATUS_EA_LIST_INCONSISTENT;
    };
    match validate_ea_buffer(&buf) {
        Ok(()) => STATUS_SUCCESS,
        Err((status, off)) => {
            if !error_offset.is_null() {
                let off_u32 = u32::try_from(off).unwrap_or(u32::MAX);
                // SAFETY: per the contract.
                unsafe { error_offset.write_unaligned(off_u32) };
            }
            status.as_raw()
        }
    }
}

/// [`IoCheckQuotaBufferValidity`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iocheckquotabuffervalidity):
/// validate a `FILE_QUOTA_INFORMATION` buffer and report the failing offset.
///
/// # Safety
/// `quota_buffer` is readable for `quota_length` bytes when non-null;
/// `error_offset` is null or writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoCheckQuotaBufferValidity(
    quota_buffer: *const u8,
    quota_length: u32,
    error_offset: *mut u32,
) -> NTSTATUS {
    if quota_length > i32::MAX as u32 {
        if !error_offset.is_null() {
            // SAFETY: per the contract.
            unsafe { error_offset.write_unaligned(0) };
        }
        return STATUS_EA_LIST_INCONSISTENT;
    }
    if quota_buffer.is_null() {
        if !error_offset.is_null() {
            // SAFETY: per the contract.
            unsafe { error_offset.write_unaligned(0) };
        }
        return STATUS_QUOTA_LIST_INCONSISTENT;
    }
    let aligned_8 = (quota_buffer.addr() & 7) == 0;
    // SAFETY: per caller contract.
    let Some(buf) =
        (unsafe { crate::foreign::ForeignSlice::from_raw(quota_buffer, quota_length as usize) })
    else {
        if !error_offset.is_null() {
            // SAFETY: per the contract.
            unsafe { error_offset.write_unaligned(0) };
        }
        return STATUS_QUOTA_LIST_INCONSISTENT;
    };
    match validate_quota_buffer(&buf, aligned_8) {
        Ok(()) => STATUS_SUCCESS,
        Err((status, off)) => {
            if !error_offset.is_null() {
                let off_u32 = u32::try_from(off).unwrap_or(u32::MAX);
                // SAFETY: per the contract.
                unsafe { error_offset.write_unaligned(off_u32) };
            }
            status.as_raw()
        }
    }
}
