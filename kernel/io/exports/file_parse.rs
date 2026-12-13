//! WDK driver DDI exports extracted from `kernel/io/file/parse.rs`.

#![allow(non_snake_case)]

use super::super::file::parse::*;
use super::super::file::set_file_flags;
use super::super::irp;
use crate::kcore;
use crate::memory::pool;
use crate::object::object;
use core::ffi::c_void;
use nk_ntabi::io::*;
use nk_ntabi::status::*;

/// [`IoReplaceFileObjectName`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioreplacefileobjectname):
/// replace `file_object.FileName` with a freshly allocated copy of
/// `new_file_name` (`new_file_name_length` bytes), freeing the previous buffer.
///
/// # Safety
/// `file_object` is a live `FILE_OBJECT`; `new_file_name` is readable for
/// `new_file_name_length` bytes when non-zero.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoReplaceFileObjectName(
    file_object: *mut FILE_OBJECT,
    new_file_name: *const u16,
    new_file_name_length: u16,
) -> NTSTATUS {
    if file_object.is_null() || (new_file_name_length != 0 && new_file_name.is_null()) {
        return STATUS_INVALID_PARAMETER;
    }
    let len = usize::from(new_file_name_length);
    let buf = if len == 0 {
        core::ptr::null_mut()
    } else {
        let Ok(mut block) = pool::PoolBlock::try_alloc(len, u32::from_le_bytes(*b"IoNm")) else {
            return STATUS_INSUFFICIENT_RESOURCES;
        };
        // SAFETY: per the contract.
        unsafe {
            block
                .as_mut_ptr()
                .copy_from_nonoverlapping(new_file_name.cast::<u8>(), len)
        };
        block.into_raw().cast::<u16>()
    };
    // SAFETY: caller guarantees `file_object` is a live `FILE_OBJECT`.
    let old = unsafe { (*file_object).FileName.Buffer };
    let new_us = UNICODE_STRING {
        Length: new_file_name_length,
        MaximumLength: new_file_name_length,
        Buffer: buf,
    };
    // SAFETY: caller guarantees `file_object` is a live writable `FILE_OBJECT`.
    unsafe { (*file_object).FileName = new_us };
    // SAFETY: `old` is null or was the previous pool-allocated `FileName.Buffer` and is no longer referenced.
    drop(unsafe { pool::PoolBlock::adopt(old.cast()) });
    STATUS_SUCCESS
}

/// [`IoCancelFileOpen`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iocancelfileopen):
/// cancel an already-completed create by sending `IRP_MJ_CLEANUP` and
/// `IRP_MJ_CLOSE` directly to `device_object` (not the top of the stack) for
/// `file_object`, and mark `FO_FILE_OPEN_CANCELLED`. Bugchecks with
/// `0xE8 INVALID_CANCEL_OF_FILE_OPEN` if a handle has already been created.
///
/// # Safety
/// `device_object` and `file_object` are live objects. Called at `PASSIVE_LEVEL`.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoCancelFileOpen(
    device_object: *mut DEVICE_OBJECT,
    file_object: *mut FILE_OBJECT,
) {
    if file_object.is_null() || device_object.is_null() {
        return;
    }
    // SAFETY: caller guarantees non-null `file_object` is a live `FILE_OBJECT`.
    let flags = unsafe {
        (*file_object)
            .Flags
            .load(core::sync::atomic::Ordering::Acquire)
    };
    if flags & FO_HANDLE_CREATED != 0 {
        crate::debug::bugcheck(format_args!(
            "0x000000E8 INVALID_CANCEL_OF_FILE_OPEN: handle already created for {file_object:p}"
        ));
    }
    // SAFETY: caller guarantees `device_object` and `file_object` are live at `PASSIVE_LEVEL`.
    unsafe { send_direct_close_irp(device_object, file_object, IRP_MJ_CLEANUP) };
    // SAFETY: caller guarantees `device_object` and `file_object` are live at `PASSIVE_LEVEL`.
    unsafe { send_direct_close_irp(device_object, file_object, IRP_MJ_CLOSE) };
    let event_ptr = file_object
        .wrapping_byte_add(core::mem::offset_of!(FILE_OBJECT, Event))
        .cast();
    // SAFETY: `event_ptr` points to `file_object.Event` inside the live `FILE_OBJECT`.
    unsafe { kcore::wait::reset_event_raw(event_ptr) };
    // SAFETY: caller guarantees `file_object` is a live `FILE_OBJECT`.
    unsafe { set_file_flags(file_object, FO_FILE_OPEN_CANCELLED) };
}

/// # Safety
/// `name` is a counted string and the two last arguments are writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoGetDeviceObjectPointer(
    name: *const UNICODE_STRING,
    desired_access: u32,
    file_object: *mut *mut FILE_OBJECT,
    device_object: *mut *mut DEVICE_OBJECT,
) -> NTSTATUS {
    // SAFETY: per the contract.
    let name = alloc::string::String::from_utf16_lossy(&unsafe { crate::rtl::copy_unicode(name) });
    match get_device_object_pointer(&name, desired_access) {
        Ok((ob, dev)) => {
            let file = ob.into_typed_raw();
            // SAFETY: caller guarantees `file_object` is writable.
            unsafe { file_object.write(file) };
            // SAFETY: caller guarantees `device_object` is writable.
            unsafe { device_object.write(dev) };
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

/// [`IoGetIrpExtraCreateParameter`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iogetirpextracreateparameter):
/// retrieve the `ECP_LIST` attached to an `IRP_MJ_CREATE` IRP (`Irp->UserBuffer`).
///
/// # Safety
/// `irp` is a live IRP; `ecp_list` is writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoGetIrpExtraCreateParameter(
    irp: *mut IRP,
    ecp_list: *mut *mut c_void,
) -> NTSTATUS {
    if irp.is_null() || ecp_list.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per caller contract.
    let view = unsafe { irp::DrvIrp::from_driver(irp) };
    if (view.flags() & IRP_CREATE_OPERATION) == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per caller contract; `ecp_list` is writable.
    unsafe { ecp_list.write_unaligned(view.user_buffer()) };
    STATUS_SUCCESS
}

/// `IoCopyDeviceObjectHint`: copy any device-object hint attached to `source`
/// onto `target`, failing with `STATUS_UNSUCCESSFUL` if `target` already has one.
///
/// # Safety
/// `source` and `target` are live `FILE_OBJECT`s.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoCopyDeviceObjectHint(
    source: *mut FILE_OBJECT,
    target: *mut FILE_OBJECT,
) -> NTSTATUS {
    // SAFETY: `source` and `target` are live `FILE_OBJECT`s per caller contract.
    let (Some(src_ext), Some(dst_ext)) = (unsafe { super::super::file::ext_raw(source) }, unsafe {
        super::super::file::ext_raw(target)
    }) else {
        return STATUS_INVALID_PARAMETER;
    };
    if !dst_ext
        .device_hint
        .load(core::sync::atomic::Ordering::Acquire)
        .is_null()
    {
        return STATUS_UNSUCCESSFUL;
    }
    let hint = src_ext
        .device_hint
        .load(core::sync::atomic::Ordering::Acquire);
    if !hint.is_null() {
        // SAFETY: `source` holds a live reference on `hint`.
        let hint_ref = unsafe { object::ObRef::<DEVICE_OBJECT>::new_typed(hint) };
        if dst_ext
            .device_hint
            .compare_exchange(
                core::ptr::null_mut(),
                hint_ref.as_ptr(),
                core::sync::atomic::Ordering::AcqRel,
                core::sync::atomic::Ordering::Acquire,
            )
            .is_err()
        {
            return STATUS_UNSUCCESSFUL;
        }
        let _ = hint_ref.into_typed_raw();
    }
    STATUS_SUCCESS
}
