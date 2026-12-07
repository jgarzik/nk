//! File, volume, extended-attribute, quota, and directory query/set operations
//! (`IRP_MJ_QUERY_INFORMATION`, `IRP_MJ_SET_INFORMATION`,
//! `IRP_MJ_QUERY_VOLUME_INFORMATION`, `IRP_MJ_SET_VOLUME_INFORMATION`,
//! `IRP_MJ_QUERY_EA`, `IRP_MJ_SET_EA`, `IRP_MJ_QUERY_QUOTA`,
//! `IRP_MJ_SET_QUOTA`, `IRP_MJ_DIRECTORY_CONTROL`).

use super::super::irp;
use super::{
    Buffer, Extra, IoError, IoResult, Kind, Needs, OpenRequest, Pending, discard, file_for,
    open_object_as, probe_read, probe_write, query_file_info_access, query_volume_info_access,
    refused, request, send, send_referenced, set_file_info_access, set_volume_info_access,
    setup_device_buffer, submit, system_buffer_as,
};
use crate::ob::object::{self, ObRef};
use crate::svc::capture::{PreviousMode, Requestor, UserInBuf, UserOutBuf};
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_ntabi::io::*;
use nk_ntabi::status::*;

/// Query information `class` directly on a referenced `FILE_OBJECT` without
/// opening or closing a handle.
///
/// # Safety
/// `file` is a live `FILE_OBJECT`.
pub unsafe fn query_information_object(
    file: *mut FILE_OBJECT,
    class: u32,
    output: &mut [u8],
) -> Result<IoResult, IoError> {
    let out = Buffer::of_mut(output);
    // SAFETY: take a reference consumed by `send_referenced`; `output` lives until wait.
    unsafe {
        object::reference(file.cast());
        send_referenced(
            file,
            0,
            IRP_MJ_QUERY_INFORMATION,
            |_| [u64::from(out.len as u32), u64::from(class), 0, 0],
            &Requestor::kernel(),
            |_, irp, _| {
                system_buffer_as(irp, Buffer::NONE, out.len, PreviousMode::Kernel).map(|()| {
                    if out.len != 0 {
                        let view = irp::DrvIrp::from_driver(irp);
                        view.or_flags(IRP_INPUT_OPERATION);
                        view.set_user_buffer(out.ptr().cast());
                        irp::set_requestor_room(irp, out.len);
                    }
                })
            },
        )
    }?
    .wait()
}

/// Set information `class` directly on a referenced `FILE_OBJECT` without
/// opening or closing a handle.
///
/// # Safety
/// `file` is a live `FILE_OBJECT`.
pub unsafe fn set_information_object(
    file: *mut FILE_OBJECT,
    class: u32,
    input: &[u8],
) -> Result<IoResult, IoError> {
    let buf = Buffer::of(input);
    // SAFETY: take a reference consumed by `send_referenced`; `input` lives until wait.
    unsafe {
        object::reference(file.cast());
        send_referenced(
            file,
            0,
            IRP_MJ_SET_INFORMATION,
            |_| [u64::from(buf.len as u32), u64::from(class), 0, 0],
            &Requestor::kernel(),
            |_, irp, _| system_buffer_as(irp, buf, 0, PreviousMode::Kernel),
        )
    }?
    .wait()
}

/// Set information `class` of a kernel-owned file to `input`
/// (`IRP_MJ_SET_INFORMATION`), through a system buffer holding a copy of it.
pub(super) fn set_information_kernel(
    handle: u64,
    class: u32,
    input: &[u8],
) -> Result<IoResult, IoError> {
    // SAFETY: `input` is a valid kernel slice borrowed until return.
    unsafe { set_information_as(handle, class, Buffer::of(input), &Requestor::kernel()) }
}

/// Mode-aware `IRP_MJ_SET_INFORMATION` on behalf of `rq`.
///
/// # Safety
/// For `KernelMode`, `input` must be valid for its length until return.
pub unsafe fn set_information_as(
    handle: u64,
    class: u32,
    input: Buffer,
    rq: &Requestor<'_>,
) -> Result<IoResult, IoError> {
    const FILE_SHARE_ALL: u32 = 0x0000_0007;
    const SL_OPEN_TARGET_DIRECTORY: u8 = 0x04;
    let mode = rq.mode();
    let needed_access = set_file_info_access(class);

    // Resolve `handle` ONCE up front: both the cross-volume rename/link
    // validation and the final `IRP_MJ_SET_INFORMATION` dispatch operate on the
    // exact same referenced `FILE_OBJECT`, eliminating double-lookup TOCTOU.
    let (src_file, granted) = file_for(handle, rq, Needs::All(needed_access))?;
    // SAFETY: `file_for` returned one live OB reference on `src_file`.
    let src_ob = unsafe { ObRef::adopt(src_file.cast()) };

    // For `FileRenameInformation` (10) / `FileRenameInformationEx` (65) /
    // `FileLinkInformation` (11) / `FileLinkInformationEx` (66), Windows' I/O
    // manager (`IopOpenLinkOrRenameTarget`) opens the target parent directory
    // with `SL_OPEN_TARGET_DIRECTORY` whenever `RootDirectory != NULL` or
    // `FileName` contains a path separator, placing the target `FILE_OBJECT`
    // in `Parameters.SetFile.FileObject` and `ReplaceIfExists` in
    // `Parameters.SetFile.ReplaceIfExists`.
    let mut target_guard: Option<ObRef> = None;
    let mut param2 = 0u64;
    let mut param3 = 0u64;
    let mut captured_rename: Option<Vec<u8>> = None;

    if matches!(class, 10 | 11 | 65 | 66) {
        if input.len < 20 || input.len > 65536 {
            return Err(IoError::Refused(STATUS_INFO_LENGTH_MISMATCH));
        }
        // SAFETY: fault-protected capture of `FILE_RENAME_INFORMATION`.
        let cap = unsafe {
            crate::svc::capture::UserInBuf::new_result(input.ptr(), Ok(input.len), rq).capture_all()
        }
        .map_err(IoError::Refused)?;
        let replace = if matches!(class, 10 | 11) {
            cap[0] != 0
        } else {
            (u32::from_le_bytes([cap[0], cap[1], cap[2], cap[3]]) & 1) != 0
        };
        let root_dir = u64::from_le_bytes([
            cap[8], cap[9], cap[10], cap[11], cap[12], cap[13], cap[14], cap[15],
        ]);
        let fname_bytes = u32::from_le_bytes([cap[16], cap[17], cap[18], cap[19]]) as usize;
        if (fname_bytes & 1) != 0 || 20usize.saturating_add(fname_bytes) > cap.len() {
            return Err(IoError::Refused(STATUS_INVALID_PARAMETER));
        }
        let fname_u16: Vec<u16> = cap[20..20 + fname_bytes]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        param3 = u64::from(replace);
        if root_dir != 0 || fname_u16.contains(&u16::from(b'\\')) {
            // Keep `requestor_mode = mode` so target-directory ACLs and
            // namespace visibility are enforced against the caller's token,
            // and open directly as an `ObRef` without exposing a temporary
            // handle in the user handle table.
            let req = OpenRequest {
                name: "",
                root: (root_dir != 0).then_some(root_dir),
                desired_access: FILE_WRITE_DATA | 0x0010_0000,
                share_access: FILE_SHARE_ALL,
                create_options: 0,
                disposition: 1, // FILE_OPEN
                kind: Kind::File,
            };
            let extra = Extra {
                location_flags: SL_OPEN_TARGET_DIRECTORY,
                ..Extra::default()
            };
            let (ob, _, _) =
                open_object_as(&req, &fname_u16, &extra, rq).map_err(IoError::Refused)?;
            // Reject cross-device/cross-volume rename or hard-link targets
            // before sending `IRP_MJ_SET_INFORMATION` to the source filesystem.
            // SAFETY: `src_ob` and `ob` are live referenced `FILE_OBJECT`s.
            let same_device = unsafe {
                let s = src_ob.cast::<FILE_OBJECT>();
                let t = ob.cast::<FILE_OBJECT>();
                (*s).DeviceObject == (*t).DeviceObject && (*s).Vpb == (*t).Vpb
            };
            if !same_device {
                return Err(IoError::Refused(STATUS_NOT_SAME_DEVICE));
            }
            param2 = ob.addr() as u64;
            target_guard = Some(ob);
        }
        captured_rename = Some(cap);
    }

    let (eff_buf, eff_mode) = match captured_rename.as_deref() {
        Some(slice) => (Buffer::of(slice), PreviousMode::Kernel),
        None => (input, mode),
    };
    // SAFETY: `src_ob.into_raw()` transfers our single reference to `send_referenced`;
    // user-mode buffers are probed and copied safely in `system_buffer_as`;
    // `target_guard` keeps `param2` (`TargetFileObject`) live until `wait()` finishes.
    let res = unsafe {
        send_referenced(
            src_ob.into_raw().cast(),
            granted,
            IRP_MJ_SET_INFORMATION,
            |_| {
                [
                    u64::from(eff_buf.len as u32),
                    u64::from(class),
                    param2,
                    param3,
                ]
            },
            rq,
            |_, irp, _| {
                if eff_mode.is_user() {
                    probe_read(eff_buf)?;
                }
                system_buffer_as(irp, eff_buf, 0, eff_mode)
            },
        )
    }?
    .wait();
    drop(target_guard);
    res
}

#[allow(dead_code)]
/// Query volume information `class` of the file into `output`
/// (`IRP_MJ_QUERY_VOLUME_INFORMATION`, what `NtQueryVolumeInformationFile`
/// sends), using the caller's scoped [`UserOutBuf`].
pub fn query_volume_information_as(
    handle: u64,
    class: u32,
    mut output: UserOutBuf<'_>,
) -> Result<IoResult, IoError> {
    let rq = output.requestor();
    let mode = rq.mode();
    // `FileFsDeviceInformation` (class 4) is answered directly by the I/O
    // Manager from `FileObject->DeviceObject` without sending an IRP (e.g.
    // `conhost.exe` queries `FileFsDeviceInformation` on its inherited
    // `\Device\ConDrv\Server` handle to verify `FILE_DEVICE_CONSOLE = 0x50`).
    const FILE_FS_DEVICE_INFORMATION: u32 = 4;
    if class == FILE_FS_DEVICE_INFORMATION {
        let len = output.len_checked().map_err(IoError::Refused)?;
        if len < 8 {
            return Ok(IoResult {
                status: STATUS_INFO_LENGTH_MISMATCH,
                information: 0,
            });
        }
        let (file, _) = file_for(handle, rq, Needs::All(0))?;
        // SAFETY: `file` is live and referenced by `file_for`; its
        // `DeviceObject` stays live while `file` is open.
        let (dev_type, chars) = unsafe {
            let info = super::super::device::DevPtr::try_from_raw((*file).DeviceObject)
                .map_or((0u32, 0u32), |d| (d.device_type(), d.characteristics()));
            object::dereference(file.cast());
            info
        };
        let payload = [dev_type, chars];
        if let Err(st) = output.write(payload) {
            return Err(IoError::Refused(st));
        }
        return Ok(IoResult {
            status: STATUS_SUCCESS,
            information: 8,
        });
    }
    let out_buf = Buffer::from_user_out(output).map_err(IoError::Refused)?;
    // SAFETY: `output` is a valid scoped `UserOutBuf` bound to `rq`; user-mode
    // buffers are probed before sending and kernel buffers live until waited here.
    let pending = unsafe {
        send(
            handle,
            IRP_MJ_QUERY_VOLUME_INFORMATION,
            |_| [u64::from(out_buf.len as u32), u64::from(class), 0, 0],
            rq,
            Needs::All(query_volume_info_access(class)),
            |_, irp, _| {
                if mode.is_user() {
                    probe_write(out_buf)?;
                }
                system_buffer_as(irp, Buffer::NONE, out_buf.len, mode).map(|()| {
                    if out_buf.len != 0 {
                        let view = irp::DrvIrp::from_driver(irp);
                        view.or_flags(IRP_INPUT_OPERATION);
                        view.set_user_buffer(out_buf.ptr().cast());
                        irp::set_requestor_room(irp, out_buf.len);
                    }
                })
            },
        )
    };
    refused(pending.and_then(Pending::wait))
}

///
/// # Safety
/// `file_object` is a live `FILE_OBJECT`; `file_information` is writable for
/// `length` bytes; `returned_length` is writable.
#[allow(non_snake_case)]
pub unsafe extern "C" fn IoQueryFileInformation(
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
    // SAFETY: per the contract.
    let res = unsafe {
        request(
            file_object,
            IRP_MJ_QUERY_INFORMATION,
            [u64::from(length), u64::from(file_information_class), 0, 0],
        )
        .and_then(|irp| {
            if len != 0 {
                let system = irp::alloc_system_buffer(irp, len);
                if system.is_null() {
                    discard(irp);
                    return Err(IoError::NoMemory);
                }
                let view = irp::DrvIrp::from_driver(irp);
                view.set_system_buffer(system.cast());
                view.set_flags(IRP_BUFFERED_IO | IRP_DEALLOCATE_BUFFER | IRP_INPUT_OPERATION);
                view.set_user_buffer(file_information);
                irp::set_requestor_room(irp, len);
            }
            submit(file_object, irp)
        })
    };
    match res {
        Ok(r) => {
            if !returned_length.is_null() {
                // SAFETY: per the contract.
                unsafe { returned_length.write(r.information as u32) };
            }
            r.status
        }
        Err(IoError::NoMemory) => STATUS_INSUFFICIENT_RESOURCES,
        Err(IoError::Handle(s) | IoError::Refused(s)) => s,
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
pub unsafe extern "C" fn IoSetInformation(
    file_object: *mut FILE_OBJECT,
    file_information_class: u32,
    length: u32,
    file_information: *mut c_void,
) -> NTSTATUS {
    if file_object.is_null() || (length != 0 && file_information.is_null()) {
        return STATUS_INVALID_PARAMETER;
    }
    let len = length as usize;
    // SAFETY: per the contract.
    let res = unsafe {
        request(
            file_object,
            IRP_MJ_SET_INFORMATION,
            [u64::from(length), u64::from(file_information_class), 0, 0],
        )
        .and_then(|irp| {
            if len != 0 {
                let system = irp::alloc_system_buffer(irp, len);
                if system.is_null() {
                    discard(irp);
                    return Err(IoError::NoMemory);
                }
                core::ptr::copy_nonoverlapping(file_information.cast::<u8>(), system, len);
                let view = irp::DrvIrp::from_driver(irp);
                view.set_system_buffer(system.cast());
                view.set_flags(IRP_BUFFERED_IO | IRP_DEALLOCATE_BUFFER);
            }
            submit(file_object, irp)
        })
    };
    match res {
        Ok(r) => r.status,
        Err(IoError::NoMemory) => STATUS_INSUFFICIENT_RESOURCES,
        Err(IoError::Handle(s) | IoError::Refused(s)) => s,
        Err(_) => STATUS_UNSUCCESSFUL,
    }
}

/// Shared `FILE_FULL_EA_INFORMATION` buffer validation used by both
/// `IoCheckEaBufferValidity` and `NtCreateFile` / `NtSetEaFile`.
pub fn validate_ea_buffer(
    buf: &(impl nk_pod::ByteSource + ?Sized),
) -> Result<(), (NTSTATUS, usize)> {
    nk_io::ea::validate_full_ea_list(buf).map_err(|off| (STATUS_EA_LIST_INCONSISTENT, off))
}

/// Shared `FILE_QUOTA_INFORMATION` buffer validation used by both
/// `IoCheckQuotaBufferValidity` and `NtSetQuotaInformationFile`.
pub fn validate_quota_buffer(
    buf: &(impl nk_pod::ByteSource + ?Sized),
    aligned_8: bool,
) -> Result<(), (NTSTATUS, usize)> {
    nk_io::quota::validate_quota_list(buf, aligned_8).map_err(|err| match err {
        nk_io::quota::QuotaError::LengthTooLarge => (STATUS_EA_LIST_INCONSISTENT, 0),
        nk_io::quota::QuotaError::Misaligned => (STATUS_DATATYPE_MISALIGNMENT, 0),
        nk_io::quota::QuotaError::Inconsistent(off) => (STATUS_QUOTA_LIST_INCONSISTENT, off),
    })
}

/// [`IoCheckEaBufferValidity`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iocheckeabuffervalidity):
/// validate a `FILE_FULL_EA_INFORMATION` buffer and report the failing offset.
///
/// # Safety
/// `ea_buffer` is readable for `ea_length` bytes when non-null; `error_offset`
/// is null or writable.
#[allow(non_snake_case)]
pub unsafe extern "C" fn IoCheckEaBufferValidity(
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
                // SAFETY: per the contract.
                unsafe { error_offset.write_unaligned(off as u32) };
            }
            status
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
pub unsafe extern "C" fn IoCheckQuotaBufferValidity(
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
                // SAFETY: per the contract.
                unsafe { error_offset.write_unaligned(off as u32) };
            }
            status
        }
    }
}

/// Set volume information (`IRP_MJ_SET_VOLUME_INFORMATION`).
pub fn set_volume_information_as(
    handle: u64,
    class: u32,
    input: UserInBuf<'_>,
) -> Result<IoResult, IoError> {
    let rq = input.requestor();
    let mode = rq.mode();
    let in_buf = Buffer::from_user_in(input).map_err(IoError::Refused)?;
    // SAFETY: `input` is a valid scoped `UserInBuf` bound to `rq`; user-mode
    // buffers are probed and fault-safely copied via `system_buffer_as`.
    let pending = unsafe {
        send(
            handle,
            IRP_MJ_SET_VOLUME_INFORMATION,
            |_| [u64::from(in_buf.len as u32), u64::from(class), 0, 0],
            rq,
            Needs::All(set_volume_info_access(class)),
            |_, irp, _| {
                if mode.is_user() {
                    probe_read(in_buf)?;
                }
                system_buffer_as(irp, in_buf, in_buf.len, mode)
            },
        )
    };
    refused(pending.and_then(Pending::wait))
}

/// Query extended attributes (`IRP_MJ_QUERY_EA`).
#[allow(clippy::too_many_arguments)]
pub fn query_ea_as(
    handle: u64,
    output: UserOutBuf<'_>,
    return_single_entry: bool,
    ea_list: Option<&[u8]>,
    ea_index: Option<u32>,
    restart_scan: bool,
) -> Result<IoResult, IoError> {
    const FILE_READ_EA: u32 = 0x0008;
    let rq = output.requestor();
    let mode = rq.mode();
    let out_buf = Buffer::from_user_out(output).map_err(IoError::Refused)?;
    let mut sl_flags = 0u8;
    if restart_scan {
        sl_flags |= SL_RESTART_SCAN;
    }
    if return_single_entry {
        sl_flags |= SL_RETURN_SINGLE_ENTRY;
    }
    if ea_index.is_some() {
        sl_flags |= SL_INDEX_SPECIFIED;
    }
    let ea_list_ptr = ea_list.map_or(0usize, |s| s.as_ptr().addr());
    let ea_list_len = ea_list.map_or(0u32, |s| s.len() as u32);
    // SAFETY: `ea_list` and `output` stay alive until `Pending::wait` completes.
    let pending = unsafe {
        send(
            handle,
            IRP_MJ_QUERY_EA,
            |_| {
                [
                    u64::from(out_buf.len as u32),
                    ea_list_ptr as u64,
                    u64::from(ea_list_len),
                    u64::from(ea_index.unwrap_or(0)),
                ]
            },
            rq,
            Needs::All(FILE_READ_EA),
            |_, irp, _| {
                let view = irp::DrvIrp::from_driver(irp);
                let next = view
                    .next_location()
                    .expect("query IRP has a next stack location");
                next.set_flags(sl_flags);
                let dev_flags =
                    super::super::device::DevPtr::from_raw(next.device_object()).flags();
                setup_device_buffer(irp, dev_flags, out_buf, true, mode)
            },
        )
    };
    refused(pending.and_then(Pending::wait))
}

/// Set extended attributes (`IRP_MJ_SET_EA`) using an already-captured and
/// validated EA buffer (avoiding user-mode TOCTOU).
pub fn set_ea_captured(handle: u64, data: &[u8], rq: &Requestor<'_>) -> Result<IoResult, IoError> {
    const FILE_WRITE_EA: u32 = 0x0010;
    let input = Buffer::of(data);
    // SAFETY: `data` is a live kernel slice owned by the caller across `wait`.
    let pending = unsafe {
        send(
            handle,
            IRP_MJ_SET_EA,
            |_| [u64::from(input.len as u32), 0, 0, 0],
            rq,
            Needs::All(FILE_WRITE_EA),
            |_, irp, _| {
                let view = irp::DrvIrp::from_driver(irp);
                let next = view
                    .next_location()
                    .expect("set IRP has a next stack location");
                let dev_flags =
                    super::super::device::DevPtr::from_raw(next.device_object()).flags();
                setup_device_buffer(irp, dev_flags, input, false, PreviousMode::Kernel)
            },
        )
    };
    refused(pending.and_then(Pending::wait))
}

/// Query quota information (`IRP_MJ_QUERY_QUOTA`).
#[allow(clippy::too_many_arguments)]
pub fn query_quota_as(
    handle: u64,
    output: UserOutBuf<'_>,
    return_single_entry: bool,
    sid_list: Option<&[u8]>,
    start_sid: Option<&[u8]>,
    restart_scan: bool,
) -> Result<IoResult, IoError> {
    let rq = output.requestor();
    let mode = rq.mode();
    let out_buf = Buffer::from_user_out(output).map_err(IoError::Refused)?;
    let mut sl_flags = 0u8;
    if restart_scan {
        sl_flags |= SL_RESTART_SCAN;
    }
    if return_single_entry {
        sl_flags |= SL_RETURN_SINGLE_ENTRY;
    }
    let sid_list_ptr = sid_list.map_or(0usize, |s| s.as_ptr().addr());
    let sid_list_len = sid_list.map_or(0u32, |s| s.len() as u32);
    let start_sid_ptr = start_sid.map_or(0usize, |s| s.as_ptr().addr());
    // SAFETY: `sid_list`, `start_sid`, and `output` stay live until `Pending::wait` completes.
    let pending = unsafe {
        send(
            handle,
            IRP_MJ_QUERY_QUOTA,
            |_| {
                [
                    u64::from(out_buf.len as u32),
                    start_sid_ptr as u64,
                    sid_list_ptr as u64,
                    u64::from(sid_list_len),
                ]
            },
            rq,
            Needs::All(FILE_READ_DATA),
            |_, irp, _| {
                let view = irp::DrvIrp::from_driver(irp);
                let next = view
                    .next_location()
                    .expect("query IRP has a next stack location");
                next.set_flags(sl_flags);
                let dev_flags =
                    super::super::device::DevPtr::from_raw(next.device_object()).flags();
                setup_device_buffer(irp, dev_flags, out_buf, true, mode)
            },
        )
    };
    refused(pending.and_then(Pending::wait))
}

/// Set quota information (`IRP_MJ_SET_QUOTA`) using an already-captured and
/// validated quota buffer (avoiding user-mode TOCTOU).
pub fn set_quota_captured(
    handle: u64,
    data: &[u8],
    rq: &Requestor<'_>,
) -> Result<IoResult, IoError> {
    let input = Buffer::of(data);
    // SAFETY: `data` is a live kernel slice owned by the caller across `wait`.
    let pending = unsafe {
        send(
            handle,
            IRP_MJ_SET_QUOTA,
            |_| [u64::from(input.len as u32), 0, 0, 0],
            rq,
            Needs::All(FILE_WRITE_DATA),
            |_, irp, _| {
                let view = irp::DrvIrp::from_driver(irp);
                let next = view
                    .next_location()
                    .expect("set IRP has a next stack location");
                let dev_flags =
                    super::super::device::DevPtr::from_raw(next.device_object()).flags();
                setup_device_buffer(irp, dev_flags, input, false, PreviousMode::Kernel)
            },
        )
    };
    refused(pending.and_then(Pending::wait))
}

/// Mode-aware `IRP_MJ_DIRECTORY_CONTROL` / `IRP_MN_QUERY_DIRECTORY` on behalf of `rq`.
///
/// # Safety
/// For `KernelMode`, `output` must be valid for its length until return.
#[allow(clippy::too_many_arguments)]
pub unsafe fn query_directory_as(
    handle: u64,
    class: u32,
    file_name: Option<&[u16]>,
    flags: u8,
    file_index: u32,
    out_buf: Buffer,
    rq: &Requestor<'_>,
) -> Result<IoResult, IoError> {
    let mode = rq.mode();
    let mut name_buf: Vec<u16> = match file_name {
        Some(s) => {
            let mut v = Vec::new();
            if v.try_reserve_exact(s.len()).is_err() {
                return Err(IoError::NoMemory);
            }
            v.extend_from_slice(s);
            v
        }
        None => Vec::new(),
    };
    let mut name_us = UNICODE_STRING {
        Length: (name_buf.len() * 2) as u16,
        MaximumLength: (name_buf.len() * 2) as u16,
        Buffer: name_buf.as_mut_ptr(),
    };
    let name_ptr = if file_name.is_some() {
        (&raw mut name_us).addr() as u64
    } else {
        0
    };
    let len = out_buf.len;
    // SAFETY: `name_us`, `name_buf`, and kernel `out_buf` remain live until `.wait()` returns.
    unsafe {
        send(
            handle,
            IRP_MJ_DIRECTORY_CONTROL,
            |_| {
                [
                    u64::from(len as u32),
                    name_ptr,
                    u64::from(class),
                    u64::from(file_index),
                ]
            },
            rq,
            Needs::All(FILE_READ_DATA),
            |_, irp, _| {
                let view = irp::DrvIrp::from_driver(irp);
                let next = view
                    .next_location()
                    .expect("query-directory IRP has a next stack location");
                next.set_minor_function(IRP_MN_QUERY_DIRECTORY);
                next.or_flags(flags);
                let dev_flags =
                    super::super::device::DevPtr::from_raw(next.device_object()).flags();
                setup_device_buffer(irp, dev_flags, out_buf, true, mode)
            },
        )
    }?
    .wait()
}

/// Query information `class` of a kernel-owned file into `output`
/// (`IRP_MJ_QUERY_INFORMATION`).
pub(super) fn query_information_kernel(
    handle: u64,
    class: u32,
    output: &mut [u8],
) -> Result<IoResult, IoError> {
    // SAFETY: `output` is a valid kernel slice borrowed until return.
    unsafe { query_information_as(handle, class, Buffer::of_mut(output), &Requestor::kernel()) }
}

/// Mode-aware `IRP_MJ_QUERY_INFORMATION` on behalf of `rq`.
///
/// # Safety
/// For `KernelMode`, `output` must be valid for its length until return.
pub unsafe fn query_information_as(
    handle: u64,
    class: u32,
    output: Buffer,
    rq: &Requestor<'_>,
) -> Result<IoResult, IoError> {
    let mode = rq.mode();
    // SAFETY: user-mode buffers are probed before sending; kernel buffers live until wait.
    unsafe {
        send(
            handle,
            IRP_MJ_QUERY_INFORMATION,
            |_| [u64::from(output.len as u32), u64::from(class), 0, 0],
            rq,
            Needs::All(query_file_info_access(class)),
            |_, irp, _| {
                if mode.is_user() {
                    probe_write(output)?;
                }
                system_buffer_as(irp, Buffer::NONE, output.len, mode).map(|()| {
                    if output.len != 0 {
                        let view = irp::DrvIrp::from_driver(irp);
                        view.or_flags(IRP_INPUT_OPERATION);
                        view.set_user_buffer(output.ptr().cast());
                        irp::set_requestor_room(irp, output.len);
                    }
                })
            },
        )
    }?
    .wait()
}
