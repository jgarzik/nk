//! WDK driver DDI exports extracted from `kernel/io/file/mod.rs`.

#![allow(non_snake_case)]

use super::super::file::*;
use core::ffi::c_void;
use nk_ntabi::io::*;
use nk_ntabi::status::*;

/// [`IoCreateStreamFileObject`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iocreatestreamfileobject):
/// a file object a file system uses to cache a stream it keeps for
/// itself (a volume's metadata), on the device of `file` if one is
/// given, else on `device`, with that device's volume parameter block.
///
/// # Safety
/// `file`, if not null, is an open file object; else `device` is a live
/// device. At `PASSIVE_LEVEL`.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoCreateStreamFileObject(
    file: *mut FILE_OBJECT,
    device: *mut DEVICE_OBJECT,
) -> *mut FILE_OBJECT {
    // SAFETY: per the contract.
    unsafe { create_stream_file_object(file, device, false, core::ptr::null_mut()) }
}

/// [`IoCreateStreamFileObjectEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iocreatestreamfileobjectex):
/// like [`IoCreateStreamFileObject`], optionally returning the open handle in
/// `file_handle` instead of closing it immediately.
///
/// # Safety
/// As [`IoCreateStreamFileObject`]; `file_handle` is null or writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoCreateStreamFileObjectEx(
    file: *mut FILE_OBJECT,
    device: *mut DEVICE_OBJECT,
    file_handle: *mut *mut c_void,
) -> *mut FILE_OBJECT {
    // SAFETY: per the contract.
    unsafe { create_stream_file_object(file, device, false, file_handle) }
}

/// [`IoCreateStreamFileObjectLite`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iocreatestreamfileobjectlite):
/// create a stream file object without creating a handle or sending
/// `IRP_MJ_CLEANUP`.
///
/// # Safety
/// As [`IoCreateStreamFileObject`].
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoCreateStreamFileObjectLite(
    file: *mut FILE_OBJECT,
    device: *mut DEVICE_OBJECT,
) -> *mut FILE_OBJECT {
    // SAFETY: per the contract.
    unsafe { create_stream_file_object(file, device, true, core::ptr::null_mut()) }
}

/// [`IoIsFileObjectIgnoringSharing`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioisfileobjectignoringsharing):
/// return `1` if `file_object` was marked with `IoSetFileObjectIgnoreSharing`,
/// `0` otherwise (`rdbss.sys`).
///
/// # Safety
/// `file_object` is null or a live `FILE_OBJECT`.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoIsFileObjectIgnoringSharing(
    file_object: *const FILE_OBJECT,
) -> u8 {
    if file_object.is_null() {
        return 0;
    }
    // `FO_IGNORE_SHARING_ACCESS_CHECK` (`0x0080_0000` in `wdm.h` / `ntifs.h`).
    const FO_IGNORE_SHARING_ACCESS_CHECK: u32 = 0x0080_0000;
    // SAFETY: per caller contract.
    u8::from(unsafe {
        ((*file_object)
            .Flags
            .load(core::sync::atomic::Ordering::Acquire)
            & FO_IGNORE_SHARING_ACCESS_CHECK)
            != 0
    })
}

/// [`IoSetFileOrigin`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iosetfileorigin):
/// mark or clear `FO_REMOTE_ORIGIN` on `file_object` (`mrxsmb20.sys`).
///
/// # Safety
/// `file_object` is null or a live writable `FILE_OBJECT`.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoSetFileOrigin(
    file_object: *mut FILE_OBJECT,
    remote: u8,
) -> NTSTATUS {
    if file_object.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    const FO_REMOTE_ORIGIN: u32 = 0x0100_0000;
    if remote != 0 {
        // SAFETY: caller guarantees non-null `file_object` is a live writable `FILE_OBJECT`.
        unsafe { set_file_flags(file_object, FO_REMOTE_ORIGIN) };
    } else {
        // SAFETY: caller guarantees non-null `file_object` is a live writable `FILE_OBJECT`.
        unsafe { clear_file_flags(file_object, FO_REMOTE_ORIGIN) };
    }
    STATUS_SUCCESS
}
