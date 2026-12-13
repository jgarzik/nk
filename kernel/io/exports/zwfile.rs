//! WDK driver DDI exports extracted from `kernel/io/zwfile.rs`.

#![allow(non_snake_case)]

use super::super::file::{self, Kind};
use super::super::zwfile::*;
use crate::syscall::capture::{PreviousMode, Requestor};
use core::ffi::c_void;
use nk_ntabi::io::*;
use nk_ntabi::ob::{Handle, OBJECT_ATTRIBUTES};
use nk_ntabi::status::*;

/// [`IoCreateFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iocreatefile):
/// kernel-mode file/device open with optional internal flags. Without
/// `IO_NO_PARAMETER_CHECKING`, caller pointers are probed according to the
/// calling thread's `PreviousMode`.
///
/// # Safety
/// Pointer parameters must satisfy `KernelMode` when `IO_NO_PARAMETER_CHECKING`
/// is set or the thread's `PreviousMode` is `KernelMode`.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn IoCreateFile(
    file_handle: *mut Handle,
    desired_access: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
    io_status_block: *mut IO_STATUS_BLOCK,
    allocation_size: *const i64,
    file_attributes: u32,
    share_access: u32,
    disposition: u32,
    create_options: u32,
    ea_buffer: *const u8,
    ea_length: u32,
    create_file_type: u32,
    internal_parameters: *mut c_void,
    options: u32,
) -> NTSTATUS {
    let mode = if options & IO_NO_PARAMETER_CHECKING != 0 {
        PreviousMode::Kernel
    } else {
        PreviousMode::current()
    };
    // SAFETY: pointers satisfy `mode` (`KernelMode` when `IO_NO_PARAMETER_CHECKING`
    // is set, otherwise the thread's real `PreviousMode`).
    let rq = unsafe { Requestor::from_mode(mode) };
    // SAFETY: parameters satisfy the mode determined by `options` and `PreviousMode`.
    unsafe {
        io_create_file_impl(
            &rq,
            file_handle,
            desired_access,
            object_attributes,
            io_status_block,
            allocation_size,
            file_attributes,
            share_access,
            disposition,
            create_options,
            ea_buffer,
            ea_length,
            create_file_type,
            internal_parameters,
            options,
            core::ptr::null_mut(),
        )
    }
}

/// [`IoCreateFileEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iocreatefileex):
/// extended [`IoCreateFile`] accepting `CreateFileType`, `InternalParameters`,
/// `Options`, and an optional `IO_DRIVER_CREATE_CONTEXT`. As on Windows 10,
/// `IoCreateFileEx` implicitly applies `IO_NO_PARAMETER_CHECKING` so kernel
/// callers (such as `fltmgr.sys`) may pass kernel-stack pointers in a user
/// thread context; access checks remain enforced when `IO_FORCE_ACCESS_CHECK`
/// or `OBJ_FORCE_ACCESS_CHECK` is specified.
///
/// # Safety
/// Pointer parameters must be valid for kernel mode.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn IoCreateFileEx(
    file_handle: *mut Handle,
    desired_access: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
    io_status_block: *mut IO_STATUS_BLOCK,
    allocation_size: *const i64,
    file_attributes: u32,
    share_access: u32,
    disposition: u32,
    create_options: u32,
    ea_buffer: *const u8,
    ea_length: u32,
    create_file_type: u32,
    internal_parameters: *mut c_void,
    options: u32,
    driver_context: *mut c_void,
) -> NTSTATUS {
    // SAFETY: `IoCreateFileEx` is a kernel-mode DDI and implicitly treats
    // pointer parameters as `KernelMode` (`IO_NO_PARAMETER_CHECKING`).
    let rq = unsafe { Requestor::kernel() };
    // SAFETY: `IoCreateFileEx` is a kernel-mode DDI and implicitly treats
    // pointer parameters as `KernelMode` (`IO_NO_PARAMETER_CHECKING`).
    unsafe {
        io_create_file_impl(
            &rq,
            file_handle,
            desired_access,
            object_attributes,
            io_status_block,
            allocation_size,
            file_attributes,
            share_access,
            disposition,
            create_options,
            ea_buffer,
            ea_length,
            create_file_type,
            internal_parameters,
            options | IO_NO_PARAMETER_CHECKING,
            driver_context,
        )
    }
}

/// [`IoCreateFileSpecifyDeviceObjectHint`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iocreatefilespecifydeviceobjecthint):
/// create/open a file specifying an explicit `device_object_hint`.
///
/// # Safety
/// Pointer parameters must be valid for kernel mode.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn IoCreateFileSpecifyDeviceObjectHint(
    file_handle: *mut Handle,
    desired_access: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
    io_status_block: *mut IO_STATUS_BLOCK,
    allocation_size: *const i64,
    file_attributes: u32,
    share_access: u32,
    disposition: u32,
    create_options: u32,
    ea_buffer: *const u8,
    ea_length: u32,
    create_file_type: u32,
    internal_parameters: *mut c_void,
    options: u32,
    device_object: *mut nk_ntabi::io::DEVICE_OBJECT,
) -> NTSTATUS {
    const IO_DRIVER_CREATE_CONTEXT_SIZE: i16 = {
        const { assert!(size_of::<IO_DRIVER_CREATE_CONTEXT>() <= i16::MAX as usize) };
        #[expect(
            clippy::cast_possible_truncation,
            reason = "size_of::<IO_DRIVER_CREATE_CONTEXT>() is compile-time asserted to fit in i16"
        )]
        {
            size_of::<IO_DRIVER_CREATE_CONTEXT>() as i16
        }
    };
    let mut ctx = IO_DRIVER_CREATE_CONTEXT {
        Size: IO_DRIVER_CREATE_CONTEXT_SIZE,
        _pad: [0; 6],
        ExtraCreateParameter: core::ptr::null_mut(),
        DeviceObjectHint: device_object.cast(),
        TxnParameters: core::ptr::null_mut(),
        SiloContext: core::ptr::null_mut(),
    };
    let mode = if options & IO_NO_PARAMETER_CHECKING != 0 {
        PreviousMode::Kernel
    } else {
        PreviousMode::current()
    };
    // SAFETY: pointers satisfy `mode` (`KernelMode` when `IO_NO_PARAMETER_CHECKING`
    // is set, otherwise the thread's real `PreviousMode`).
    let rq = unsafe { Requestor::from_mode(mode) };
    // SAFETY: per caller contract.
    unsafe {
        io_create_file_impl(
            &rq,
            file_handle,
            desired_access,
            object_attributes,
            io_status_block,
            allocation_size,
            file_attributes,
            share_access,
            disposition,
            create_options,
            ea_buffer,
            ea_length,
            create_file_type,
            internal_parameters,
            options,
            (&raw mut ctx).cast(),
        )
    }
}

/// [`IoQueryInformationByName`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioqueryinformationbyname):
/// query file information by opening the named object, issuing
/// `ZwQueryInformationFile`, and closing the temporary handle.
///
/// # Safety
/// Pointer parameters must be valid for kernel mode.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn IoQueryInformationByName(
    object_attributes: *const OBJECT_ATTRIBUTES,
    io_status_block: *mut IO_STATUS_BLOCK,
    file_information: *mut u8,
    length: u32,
    file_information_class: u32,
    _driver_context: *mut c_void,
) -> NTSTATUS {
    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    const FILE_SHARE_VALID_FLAGS: u32 = 0x7;
    if file_information.is_null() && length != 0 {
        return STATUS_ACCESS_VIOLATION;
    }
    // Switch `PreviousMode` to `KernelMode` across IRP dispatch so external
    // filesystem/filter drivers calling `ExGetPreviousMode()` observe `KernelMode`.
    let run = || {
        // SAFETY: caller guarantees `file_information` / `io_status_block` are writable kernel memory.
        let copy_out = |dst: *mut u8, src: &[u8]| unsafe {
            crate::syscall::capture::ddi::copy_to_caller(dst, src, PreviousMode::Kernel)
        };
        // SAFETY: executing inside `with_kernel_previous_mode`.
        let rq = unsafe { Requestor::kernel() };
        // SAFETY: caller guarantees `object_attributes` is valid kernel memory.
        let oa = match unsafe {
            crate::syscall::capture::ddi::capture_object_attributes(
                object_attributes,
                PreviousMode::Kernel,
            )
        } {
            Ok(Some(oa)) => oa,
            Ok(None) => return STATUS_INVALID_PARAMETER,
            Err(st) => return st,
        };
        let (pending, open_iosb, _ok) = match create_file_captured(
            &rq,
            FILE_READ_ATTRIBUTES,
            oa,
            0,
            0,
            FILE_SHARE_VALID_FLAGS,
            FILE_OPEN,
            0,
            None,
            Kind::File,
            0,
            super::super::file::DriverCreateContext::EMPTY,
        ) {
            Ok(r) => r,
            Err(e) => {
                if !io_status_block.is_null() {
                    let bytes = crate::syscall::capture::ddi::encode_iosb(IO_STATUS_BLOCK {
                        Status: e.as_raw(),
                        Information: 0,
                    });
                    copy_out(io_status_block.cast(), &bytes).ok();
                }
                return e.as_raw();
            }
        };
        let handle = pending.handle();
        if let Err(st) = pending.publish() {
            return st;
        }
        let _ = open_iosb;
        let len = length as usize;
        let mut kbuf = match crate::rt::try_zeroed_bytes(len) {
            Ok(b) => b,
            Err(st) => {
                let _ = crate::object::handle::close_for(handle.as_u64(), &rq);
                return st;
            }
        };
        let out = file::Buffer::of_mut(&mut kbuf);
        // SAFETY: `out` wraps kernel-owned `kbuf`; `query_information_as` validates handle and bounds.
        let query_res = unsafe {
            file::query_information_as(handle.as_u64(), file_information_class, out, &rq)
        };
        let _ = crate::object::handle::close_for(handle.as_u64(), &rq);
        match query_res {
            Ok(r) => {
                let copy_len = r.information.min(len);
                if copy_len != 0
                    && let Err(st) = copy_out(file_information, &kbuf[..copy_len])
                {
                    return st;
                }
                if !io_status_block.is_null() {
                    let bytes = crate::syscall::capture::ddi::encode_iosb(IO_STATUS_BLOCK {
                        Status: r.status,
                        Information: r.information,
                    });
                    copy_out(io_status_block.cast(), &bytes).ok();
                }
                r.status
            }
            Err(e) => e.status(),
        }
    };
    // SAFETY: kernel-mode export with valid caller pointers; restores `PreviousMode` on return/unwind.
    unsafe { crate::kcore::thread::with_kernel_previous_mode(run) }
}
