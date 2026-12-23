//! I/O manager system-service boundary adapters (`#![deny(unsafe_code)]` +
//! totality lints).
//!
//! All 40 `Nt*` services in the `io` subsystem (31 file/IRP services, 7 I/O
//! completion port services, and 2 driver load/unload services) enter here,
//! capture and validate caller pointers through [`crate::syscall::capture`],
//! and delegate core operations to `super::*`.

#![deny(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
#![allow(non_snake_case)]

use super::completion::{self, FileIoCompletionInformation};
use super::file::{self, DriverCreateContext, Kind};
use super::service;
use super::zwfile::{self, IosbSink, LocalSetFileInfo};
use crate::syscall::capture::{
    DeferredIosb, Requestor, UserIn, UserInBuf, UserOut, UserOutBuf, UserSelfDelimited, UserVa,
};
use core::mem::{align_of, size_of};
use nk_ntabi::io::*;
use nk_ntabi::ob::{Handle, OBJECT_ATTRIBUTES};
use nk_ntabi::status::*;

impl IosbSink for UserOut<'_, IO_STATUS_BLOCK> {
    fn addr(&self) -> usize {
        UserOut::addr(self)
    }

    fn write_iosb(self, iosb: IO_STATUS_BLOCK) -> Result<(), NtError> {
        UserOut::write_iosb(self, iosb)
    }

    fn into_deferred(self, cp: &crate::process::process::CurrentProcess) -> DeferredIosb {
        UserOut::into_deferred_iosb(self, cp)
    }
}

/// Write an `IoResult` into `io_status_block` and return its `NtResult`.
fn finish_iosb(io_status_block: UserOut<'_, IO_STATUS_BLOCK>, r: file::IoResult) -> NtResult {
    let iosb = IO_STATUS_BLOCK {
        Status: r.status,
        Information: r.information,
    };
    io_status_block.write_iosb(iosb)?;
    NtSuccess::from_status(r.status)
}

// ============================================================================
// File & IRP system services (31)
// ============================================================================

/// `NtCreateFile`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn create_file(
    rq: &Requestor<'_>,
    file_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
    allocation_size: UserIn<'_, i64>,
    file_attributes: u32,
    share_access: u32,
    create_disposition: u32,
    create_options: u32,
    ea_buffer: UserInBuf<'_>,
    ea_length: u32,
) -> NtResult {
    let oa = object_attributes
        .capture_oa()?
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
    let allocation_size = allocation_size.read_opt()?.unwrap_or(0);
    const MAX_EA_LENGTH: u32 = 64 * 1024;
    let ea_data = if !ea_buffer.is_null() && ea_length != 0 {
        if ea_length > MAX_EA_LENGTH {
            return Err(nk_ntabi::nt_err!(STATUS_EA_TOO_LARGE));
        }
        Some(ea_buffer.capture_bytes(ea_length as usize)?)
    } else {
        None
    };
    let (pending, iosb, ok) = zwfile::create_file_captured(
        rq,
        desired_access,
        oa,
        allocation_size,
        file_attributes,
        share_access,
        create_disposition,
        create_options,
        ea_data,
        Kind::File,
        0,
        DriverCreateContext::EMPTY,
    )?;
    file_handle
        .write(pending.handle())
        .and_then(|()| io_status_block.write_iosb(iosb))?;
    pending.publish()?;
    Ok(ok)
}

/// `NtOpenFile`.
pub(crate) fn open_file(
    rq: &Requestor<'_>,
    file_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
    share_access: u32,
    open_options: u32,
) -> NtResult {
    create_file(
        rq,
        file_handle,
        desired_access,
        object_attributes,
        io_status_block,
        UserIn::null(rq),
        0,
        share_access,
        FILE_OPEN,
        open_options,
        UserInBuf::null(rq),
        0,
    )
}

/// `NtQueryAttributesFile`.
pub(crate) fn query_attributes_file(
    rq: &Requestor<'_>,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    mut file_information: UserOutBuf<'_>,
) -> NtResult {
    let oa = object_attributes
        .capture_oa()?
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
    let (status, basic) = zwfile::query_attributes_file_core(rq, oa)?;
    if nt_success(status) {
        file_information.copy_from_slice(&basic)?;
        Ok(NtSuccess::SUCCESS)
    } else {
        NtSuccess::from_status(status)
    }
}

fn capture_transfer_offset(
    major: u8,
    byte_offset: UserIn<'_, i64>,
) -> Result<Option<i64>, NtError> {
    const FILE_WRITE_TO_END_OF_FILE: i64 = -1;
    const FILE_USE_FILE_POINTER_POSITION: i64 = -2;
    match byte_offset.read_opt()? {
        None | Some(FILE_USE_FILE_POINTER_POSITION) => Ok(None),
        Some(FILE_WRITE_TO_END_OF_FILE) if major == IRP_MJ_WRITE => {
            Ok(Some(FILE_WRITE_TO_END_OF_FILE))
        }
        Some(v) if v < 0 => Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER)),
        Some(v) => Ok(Some(v)),
    }
}

/// `NtReadFile`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn read_file(
    rq: &Requestor<'_>,
    file_handle: Handle,
    event: Handle,
    apc_routine: UserVa,
    apc_context: UserVa,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
    buffer: UserOutBuf<'_>,
    _length: u32,
    byte_offset: UserIn<'_, i64>,
    key: UserIn<'_, u32>,
) -> NtResult {
    key.ignore("byte-range lock key is not forwarded on read_file");
    let buf = buffer.into_io_buffer()?;
    io_status_block.probe_write(1)?;
    let off = capture_transfer_offset(IRP_MJ_READ, byte_offset)?;
    zwfile::nt_transfer_file_core(
        rq,
        IRP_MJ_READ,
        file_handle,
        event,
        apc_routine,
        apc_context,
        io_status_block,
        buf,
        off,
    )
}

/// `NtWriteFile`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn write_file(
    rq: &Requestor<'_>,
    file_handle: Handle,
    event: Handle,
    apc_routine: UserVa,
    apc_context: UserVa,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
    buffer: UserInBuf<'_>,
    _length: u32,
    byte_offset: UserIn<'_, i64>,
    key: UserIn<'_, u32>,
) -> NtResult {
    key.ignore("byte-range lock key is not forwarded on write_file");
    let buf = buffer.into_io_buffer()?;
    io_status_block.probe_write(1)?;
    let off = capture_transfer_offset(IRP_MJ_WRITE, byte_offset)?;
    zwfile::nt_transfer_file_core(
        rq,
        IRP_MJ_WRITE,
        file_handle,
        event,
        apc_routine,
        apc_context,
        io_status_block,
        buf,
        off,
    )
}

/// `NtQueryVolumeInformationFile`.
pub(crate) fn query_volume_information_file(
    rq: &Requestor<'_>,
    file_handle: Handle,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
    fs_information: UserOutBuf<'_>,
    _length: u32,
    fs_information_class: u32,
) -> NtResult {
    io_status_block.probe_write(1)?;
    let out = fs_information.into_io_buffer()?;
    let r = zwfile::query_volume_information_file_core(rq, file_handle, out, fs_information_class)?;
    finish_iosb(io_status_block, r)
}

/// `NtSetVolumeInformationFile`.
pub(crate) fn set_volume_information_file(
    rq: &Requestor<'_>,
    file_handle: Handle,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
    fs_information: UserInBuf<'_>,
    _length: u32,
    fs_information_class: u32,
) -> NtResult {
    io_status_block.probe_write(1)?;
    let input = fs_information.into_io_buffer()?;
    let r = zwfile::set_volume_information_file_core(rq, file_handle, input, fs_information_class)?;
    finish_iosb(io_status_block, r)
}

/// `NtDeviceIoControlFile`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn device_io_control_file(
    rq: &Requestor<'_>,
    file_handle: Handle,
    event: Handle,
    apc_routine: UserVa,
    apc_context: UserVa,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
    io_control_code: u32,
    input_buffer: UserInBuf<'_>,
    input_buffer_length: u32,
    output_buffer: UserOutBuf<'_>,
    output_buffer_length: u32,
) -> NtResult {
    io_status_block.probe_write(1)?;
    let input = input_buffer.into_io_buffer()?;
    let output = output_buffer.into_io_buffer()?;
    zwfile::nt_control_file_core(
        rq,
        false,
        file_handle,
        event,
        apc_routine,
        apc_context,
        io_status_block,
        io_control_code,
        input,
        input_buffer_length,
        output,
        output_buffer_length,
    )
}

/// `NtFsControlFile`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn fs_control_file(
    rq: &Requestor<'_>,
    file_handle: Handle,
    event: Handle,
    apc_routine: UserVa,
    apc_context: UserVa,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
    fs_control_code: u32,
    input_buffer: UserInBuf<'_>,
    input_buffer_length: u32,
    output_buffer: UserOutBuf<'_>,
    output_buffer_length: u32,
) -> NtResult {
    io_status_block.probe_write(1)?;
    let input = input_buffer.into_io_buffer()?;
    let output = output_buffer.into_io_buffer()?;
    zwfile::nt_control_file_core(
        rq,
        true,
        file_handle,
        event,
        apc_routine,
        apc_context,
        io_status_block,
        fs_control_code,
        input,
        input_buffer_length,
        output,
        output_buffer_length,
    )
}

/// `NtQueryInformationFile`.
pub(crate) fn query_information_file(
    rq: &Requestor<'_>,
    file_handle: Handle,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
    mut file_information: UserOutBuf<'_>,
    length: u32,
    file_information_class: u32,
) -> NtResult {
    if let Some((small, needed)) =
        zwfile::query_information_file_local(rq, file_handle, file_information_class)?
    {
        if (length as usize) < needed {
            return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
        }
        let slice = small
            .get(..needed)
            .ok_or(nk_ntabi::nt_err!(STATUS_UNSUCCESSFUL))?;
        file_information.copy_from_slice(slice)?;
        let iosb = IO_STATUS_BLOCK {
            Status: STATUS_SUCCESS,
            Information: needed,
        };
        io_status_block.write_iosb(iosb)?;
        return Ok(NtSuccess::SUCCESS);
    }
    io_status_block.probe_write(1)?;
    let out = file_information.into_io_buffer()?;
    let r = zwfile::query_information_file_irp(rq, file_handle, file_information_class, out)?;
    finish_iosb(io_status_block, r)
}

/// `NtSetInformationFile`.
pub(crate) fn set_information_file(
    rq: &Requestor<'_>,
    file_handle: Handle,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
    file_information: UserInBuf<'_>,
    length: u32,
    file_information_class: u32,
) -> NtResult {
    const FILE_POSITION_INFORMATION: u32 = 14;
    const FILE_MODE_INFORMATION: u32 = 16;
    const FILE_COMPLETION_INFORMATION_CLASS: u32 = 30;
    const FILE_IO_COMPLETION_NOTIFICATION_CLASS: u32 = 41;

    io_status_block.probe_write(1)?;
    let len = length as usize;
    if matches!(
        file_information_class,
        FILE_POSITION_INFORMATION
            | FILE_MODE_INFORMATION
            | FILE_COMPLETION_INFORMATION_CLASS
            | FILE_IO_COMPLETION_NOTIFICATION_CLASS
    ) {
        zwfile::set_information_file_local(
            rq,
            file_handle,
            move || match file_information_class {
                FILE_COMPLETION_INFORMATION_CLASS => {
                    if len < size_of::<FILE_COMPLETION_INFORMATION>() {
                        return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
                    }
                    Ok(LocalSetFileInfo::Completion(
                        file_information.read::<FILE_COMPLETION_INFORMATION>()?,
                    ))
                }
                FILE_IO_COMPLETION_NOTIFICATION_CLASS => {
                    if len < size_of::<FILE_IO_COMPLETION_NOTIFICATION_INFORMATION>() {
                        return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
                    }
                    Ok(LocalSetFileInfo::CompletionNotification(
                        file_information.read::<FILE_IO_COMPLETION_NOTIFICATION_INFORMATION>()?,
                    ))
                }
                FILE_POSITION_INFORMATION => {
                    if len < 8 {
                        return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
                    }
                    let mut raw = [0u8; 8];
                    file_information.copy_to_slice(&mut raw)?;
                    Ok(LocalSetFileInfo::Position(i64::from_le_bytes(raw)))
                }
                _ => {
                    if len < 4 {
                        return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
                    }
                    let mut raw = [0u8; 4];
                    file_information.copy_to_slice(&mut raw)?;
                    Ok(LocalSetFileInfo::Mode(u32::from_le_bytes(raw)))
                }
            },
        )?;
        let iosb = IO_STATUS_BLOCK {
            Status: STATUS_SUCCESS,
            Information: 0,
        };
        io_status_block.write_iosb(iosb)?;
        return Ok(NtSuccess::SUCCESS);
    }
    let input = file_information.into_io_buffer()?;
    let r = zwfile::set_information_file_irp(rq, file_handle, file_information_class, input)?;
    finish_iosb(io_status_block, r)
}

/// `NtQueryDirectoryFile`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn query_directory_file(
    rq: &Requestor<'_>,
    file_handle: Handle,
    event: Handle,
    apc_routine: UserVa,
    apc_context: UserVa,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
    file_information: UserOutBuf<'_>,
    _length: u32,
    file_information_class: u32,
    return_single_entry: u8,
    file_name: UserIn<'_, UNICODE_STRING>,
    restart_scan: u8,
) -> NtResult {
    apc_routine.ignore("directory enumeration completes synchronously without user APC");
    apc_context.ignore("directory enumeration completes synchronously without user APC");
    let mut flags = 0u8;
    if restart_scan != 0 {
        flags |= SL_RESTART_SCAN;
    }
    if return_single_entry != 0 {
        flags |= SL_RETURN_SINGLE_ENTRY;
    }
    io_status_block.probe_write(1)?;
    let pattern = file_name.capture_unicode_string_opt()?;
    let out = file_information.into_io_buffer()?;
    zwfile::query_directory_core(
        rq,
        file_handle,
        event,
        io_status_block,
        out,
        file_information_class,
        flags,
        pattern.as_deref(),
    )
}

/// `NtQueryDirectoryFileEx`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn query_directory_file_ex(
    rq: &Requestor<'_>,
    file_handle: Handle,
    event: Handle,
    apc_routine: UserVa,
    apc_context: UserVa,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
    file_information: UserOutBuf<'_>,
    _length: u32,
    file_information_class: u32,
    query_flags: u32,
    file_name: UserIn<'_, UNICODE_STRING>,
) -> NtResult {
    apc_routine.ignore("directory enumeration completes synchronously without user APC");
    apc_context.ignore("directory enumeration completes synchronously without user APC");
    let mut flags = 0u8;
    if (query_flags & 0x1) != 0 {
        flags |= SL_RESTART_SCAN;
    }
    if (query_flags & 0x2) != 0 {
        flags |= SL_RETURN_SINGLE_ENTRY;
    }
    if (query_flags & 0x4) != 0 {
        flags |= SL_INDEX_SPECIFIED;
    }
    io_status_block.probe_write(1)?;
    let pattern = file_name.capture_unicode_string_opt()?;
    let out = file_information.into_io_buffer()?;
    zwfile::query_directory_core(
        rq,
        file_handle,
        event,
        io_status_block,
        out,
        file_information_class,
        flags,
        pattern.as_deref(),
    )
}

/// `NtNotifyChangeDirectoryFile`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn notify_change_directory_file(
    rq: &Requestor<'_>,
    file_handle: Handle,
    event: Handle,
    apc_routine: UserVa,
    apc_context: UserVa,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
    buffer: UserOutBuf<'_>,
    _length: u32,
    completion_filter: u32,
    watch_tree: u8,
) -> NtResult {
    io_status_block.probe_write(1)?;
    let out = buffer.into_io_buffer()?;
    zwfile::notify_directory_core(
        rq,
        file_handle,
        event,
        apc_routine,
        apc_context,
        io_status_block,
        out,
        completion_filter,
        watch_tree != 0,
        1,
    )
}

/// `NtNotifyChangeDirectoryFileEx`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn notify_change_directory_file_ex(
    rq: &Requestor<'_>,
    file_handle: Handle,
    event: Handle,
    apc_routine: UserVa,
    apc_context: UserVa,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
    buffer: UserOutBuf<'_>,
    _length: u32,
    completion_filter: u32,
    watch_tree: u8,
    directory_notify_information_class: u32,
) -> NtResult {
    io_status_block.probe_write(1)?;
    let out = buffer.into_io_buffer()?;
    zwfile::notify_directory_core(
        rq,
        file_handle,
        event,
        apc_routine,
        apc_context,
        io_status_block,
        out,
        completion_filter,
        watch_tree != 0,
        directory_notify_information_class,
    )
}

/// `NtFlushBuffersFile`.
pub(crate) fn flush_buffers_file(
    rq: &Requestor<'_>,
    file_handle: Handle,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
) -> NtResult {
    io_status_block.probe_write(1)?;
    let r = zwfile::flush_buffers_file_core(rq, file_handle)?;
    finish_iosb(io_status_block, r)
}

/// `NtFlushBuffersFileEx`.
pub(crate) fn flush_buffers_file_ex(
    rq: &Requestor<'_>,
    file_handle: Handle,
    _flags: u32,
    parameters: UserInBuf<'_>,
    _parameters_size: u32,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
) -> NtResult {
    parameters.ignore("NtFlushBuffersFileEx Parameters is reserved per WDK");
    flush_buffers_file(rq, file_handle, io_status_block)
}

/// `NtQueryFullAttributesFile`.
pub(crate) fn query_full_attributes_file(
    rq: &Requestor<'_>,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    mut file_information: UserOutBuf<'_>,
) -> NtResult {
    let oa = object_attributes
        .capture_oa()?
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
    let (status, net_info) = zwfile::query_full_attributes_file_core(rq, oa)?;
    if nt_success(status) {
        file_information.copy_from_slice(&net_info)?;
        Ok(NtSuccess::SUCCESS)
    } else {
        NtSuccess::from_status(status)
    }
}

/// `NtDeleteFile`.
pub(crate) fn delete_file(
    rq: &Requestor<'_>,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
) -> NtResult {
    let oa = object_attributes
        .capture_oa()?
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
    zwfile::delete_file_core(rq, oa)
}

/// `NtCancelIoFile`.
pub(crate) fn cancel_io_file(
    rq: &Requestor<'_>,
    file_handle: Handle,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
) -> NtResult {
    zwfile::cancel_io_file_core(rq, file_handle)?;
    let iosb = IO_STATUS_BLOCK {
        Status: STATUS_SUCCESS,
        Information: 0,
    };
    io_status_block.write_iosb(iosb)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtCancelIoFileEx`.
pub(crate) fn cancel_io_file_ex(
    rq: &Requestor<'_>,
    file_handle: Handle,
    io_request_to_cancel: UserVa,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
) -> NtResult {
    let status = zwfile::cancel_io_file_ex_core(rq, file_handle, io_request_to_cancel)?;
    let iosb = IO_STATUS_BLOCK {
        Status: status,
        Information: 0,
    };
    io_status_block.write_iosb(iosb)?;
    NtSuccess::from_status(status)
}

/// `NtCancelSynchronousIoFile`.
pub(crate) fn cancel_synchronous_io_file(
    rq: &Requestor<'_>,
    thread_handle: Handle,
    io_request_to_cancel: UserVa,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
) -> NtResult {
    let status = zwfile::cancel_synchronous_io_file_core(rq, thread_handle, io_request_to_cancel)?;
    let iosb = IO_STATUS_BLOCK {
        Status: status,
        Information: 0,
    };
    io_status_block.write_iosb(iosb)?;
    NtSuccess::from_status(status)
}

/// `NtCreateNamedPipeFile`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn create_named_pipe_file(
    rq: &Requestor<'_>,
    file_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
    share_access: u32,
    create_disposition: u32,
    create_options: u32,
    named_pipe_type: u32,
    read_mode: u32,
    completion_mode: u32,
    maximum_instances: u32,
    inbound_quota: u32,
    outbound_quota: u32,
    default_timeout: UserIn<'_, i64>,
) -> NtResult {
    let oa = object_attributes
        .capture_oa()?
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
    let (timeout_specified, timeout_val) = match default_timeout.read_opt()? {
        Some(v) => (1u8, v),
        None => (0u8, 0i64),
    };
    let pipe_params = NAMED_PIPE_CREATE_PARAMETERS {
        NamedPipeType: named_pipe_type,
        ReadMode: read_mode,
        CompletionMode: completion_mode,
        MaximumInstances: maximum_instances,
        InboundQuota: inbound_quota,
        OutboundQuota: outbound_quota,
        DefaultTimeout: timeout_val,
        TimeoutSpecified: timeout_specified,
    };
    let (pending, iosb) = zwfile::create_named_pipe_file_core(
        rq,
        desired_access,
        oa,
        share_access,
        create_disposition,
        create_options,
        pipe_params,
    )?;
    file_handle
        .write(pending.handle())
        .and_then(|()| io_status_block.write_iosb(iosb))?;
    pending.publish()?;
    NtSuccess::from_status(iosb.Status)
}

/// `NtLockFile`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn lock_file(
    rq: &Requestor<'_>,
    file_handle: Handle,
    event: Handle,
    apc_routine: UserVa,
    apc_context: UserVa,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
    byte_offset: UserIn<'_, i64>,
    length: UserIn<'_, i64>,
    key: u32,
    fail_immediately: u8,
    exclusive_lock: u8,
) -> NtResult {
    apc_routine.ignore("lock_file completes synchronously without user APC delivery");
    apc_context.ignore("lock_file completes synchronously without user APC delivery");
    io_status_block.probe_write(1)?;
    let off = byte_offset.read()?;
    let len = length.read()?;
    let mut flags = 0u8;
    if fail_immediately != 0 {
        flags |= SL_FAIL_IMMEDIATELY;
    }
    if exclusive_lock != 0 {
        flags |= SL_EXCLUSIVE_LOCK;
    }
    zwfile::lock_file_core(
        rq,
        file_handle,
        event,
        io_status_block,
        off,
        len,
        key,
        flags,
    )
}

/// `NtUnlockFile`.
pub(crate) fn unlock_file(
    rq: &Requestor<'_>,
    file_handle: Handle,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
    byte_offset: UserIn<'_, i64>,
    length: UserIn<'_, i64>,
    key: u32,
) -> NtResult {
    io_status_block.probe_write(1)?;
    let off = byte_offset.read()?;
    let len = length.read()?;
    let r = zwfile::unlock_file_core(rq, file_handle, off, len, key)?;
    finish_iosb(io_status_block, r)
}

/// `NtQueryEaFile`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn query_ea_file(
    rq: &Requestor<'_>,
    file_handle: Handle,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
    buffer: UserOutBuf<'_>,
    _length: u32,
    return_single_entry: u8,
    ea_list: UserInBuf<'_>,
    ea_list_length: u32,
    ea_index: UserIn<'_, u32>,
    restart_scan: u8,
) -> NtResult {
    io_status_block.probe_write(1)?;
    let captured_list = if !ea_list.is_null() && ea_list_length != 0 {
        if ea_list_length > 64 * 1024 {
            return Err(nk_ntabi::nt_err!(STATUS_EA_TOO_LARGE));
        }
        Some(ea_list.capture_bytes(ea_list_length as usize)?)
    } else {
        None
    };
    let index = ea_index.read_opt()?;
    let out = buffer.into_io_buffer()?;
    let r = zwfile::query_ea_file_core(
        rq,
        file_handle,
        out,
        return_single_entry != 0,
        captured_list.as_deref(),
        index,
        restart_scan != 0,
    )?;
    finish_iosb(io_status_block, r)
}

/// `NtSetEaFile`.
pub(crate) fn set_ea_file(
    rq: &Requestor<'_>,
    file_handle: Handle,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
    buffer: UserInBuf<'_>,
    length: u32,
) -> NtResult {
    io_status_block.probe_write(1)?;
    if buffer.is_null() || length == 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    if length > 64 * 1024 {
        return Err(nk_ntabi::nt_err!(STATUS_EA_TOO_LARGE));
    }
    let captured = buffer.capture_bytes(length as usize)?;
    if let Err((status, err_off)) = file::validate_ea_buffer(captured.as_slice()) {
        let iosb = IO_STATUS_BLOCK {
            Status: status.as_raw(),
            Information: err_off,
        };
        io_status_block.write_iosb(iosb).ok();
        return Err(status);
    }
    let r = zwfile::set_ea_file_core(rq, file_handle, &captured)?;
    finish_iosb(io_status_block, r)
}

/// `NtQueryQuotaInformationFile`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn query_quota_information_file(
    rq: &Requestor<'_>,
    file_handle: Handle,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
    buffer: UserOutBuf<'_>,
    _length: u32,
    return_single_entry: u8,
    sid_list: UserInBuf<'_>,
    sid_list_length: u32,
    start_sid: UserSelfDelimited<'_>,
    restart_scan: u8,
) -> NtResult {
    io_status_block.probe_write(1)?;
    let captured_sids = if !sid_list.is_null() && sid_list_length != 0 {
        if sid_list_length > 64 * 1024 {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
        }
        Some(sid_list.capture_bytes(sid_list_length as usize)?)
    } else {
        None
    };
    let captured_start = if !start_sid.is_null() {
        Some(start_sid.capture_sid()?)
    } else {
        None
    };
    let out = buffer.into_io_buffer()?;
    let r = zwfile::query_quota_file_core(
        rq,
        file_handle,
        out,
        return_single_entry != 0,
        captured_sids.as_deref(),
        captured_start.as_deref(),
        restart_scan != 0,
    )?;
    finish_iosb(io_status_block, r)
}

/// `NtSetQuotaInformationFile`.
pub(crate) fn set_quota_information_file(
    rq: &Requestor<'_>,
    file_handle: Handle,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
    buffer: UserInBuf<'_>,
    length: u32,
) -> NtResult {
    io_status_block.probe_write(1)?;
    if buffer.is_null() || length == 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    if length > 64 * 1024 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let aligned8 = (buffer.addr() & 7) == 0;
    let captured = buffer.capture_bytes(length as usize)?;
    if let Err((status, off)) = file::validate_quota_buffer(captured.as_slice(), aligned8) {
        let iosb = IO_STATUS_BLOCK {
            Status: status.as_raw(),
            Information: off,
        };
        io_status_block.write_iosb(iosb).ok();
        return Err(status);
    }
    let r = zwfile::set_quota_file_core(rq, file_handle, &captured)?;
    finish_iosb(io_status_block, r)
}

#[allow(clippy::too_many_arguments)]
fn scatter_gather_adapter(
    rq: &Requestor<'_>,
    major: u8,
    file_handle: Handle,
    event: Handle,
    apc_routine: UserVa,
    apc_context: UserVa,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
    segment_array: UserInBuf<'_>,
    length: u32,
    byte_offset: UserIn<'_, i64>,
) -> NtResult {
    const PAGE: usize = crate::memory::PAGE_SIZE;
    const PAGE_MASK: usize = PAGE.saturating_sub(1);
    io_status_block.probe_write(1)?;
    if segment_array.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let total_len = length as usize;
    let base_off = match byte_offset.read_opt()? {
        None => None,
        Some(v) if v < 0 => return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER)),
        Some(v) => {
            if v.checked_add(i64::from(length)).is_none() {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            Some(v)
        }
    };
    let n_segs = total_len.div_ceil(PAGE);
    if n_segs > 4096 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let array_bytes = n_segs
        .checked_mul(size_of::<u64>())
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
    if segment_array.addr().checked_add(array_bytes).is_none() {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
    }
    segment_array.probe_read(array_bytes, align_of::<u64>())?;
    let raw = segment_array.capture_bytes(array_bytes)?;
    let Ok(mut segs) = crate::rt::try_vec_with_capacity::<usize>(n_segs) else {
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
    };
    for &chunk in raw.as_chunks::<8>().0 {
        let seg = crate::rt::usize_from_u64(u64::from_le_bytes(chunk));
        if seg == 0 || (seg & PAGE_MASK) != 0 {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
        }
        segs.push(seg);
    }
    zwfile::scatter_gather_io_core(
        rq,
        major,
        file_handle,
        event,
        apc_routine,
        apc_context,
        io_status_block,
        &segs,
        total_len,
        base_off,
    )
}

/// `NtReadFileScatter`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn read_file_scatter(
    rq: &Requestor<'_>,
    file_handle: Handle,
    event: Handle,
    apc_routine: UserVa,
    apc_context: UserVa,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
    segment_array: UserInBuf<'_>,
    length: u32,
    byte_offset: UserIn<'_, i64>,
    key: UserIn<'_, u32>,
) -> NtResult {
    key.ignore("byte-range lock key is not forwarded on read_file_scatter");
    scatter_gather_adapter(
        rq,
        IRP_MJ_READ,
        file_handle,
        event,
        apc_routine,
        apc_context,
        io_status_block,
        segment_array,
        length,
        byte_offset,
    )
}

/// `NtWriteFileGather`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn write_file_gather(
    rq: &Requestor<'_>,
    file_handle: Handle,
    event: Handle,
    apc_routine: UserVa,
    apc_context: UserVa,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
    segment_array: UserInBuf<'_>,
    length: u32,
    byte_offset: UserIn<'_, i64>,
    key: UserIn<'_, u32>,
) -> NtResult {
    key.ignore("byte-range lock key is not forwarded on write_file_gather");
    scatter_gather_adapter(
        rq,
        IRP_MJ_WRITE,
        file_handle,
        event,
        apc_routine,
        apc_context,
        io_status_block,
        segment_array,
        length,
        byte_offset,
    )
}

// ============================================================================
// I/O Completion Ports (7)
// ============================================================================

/// `NtCreateIoCompletion`.
pub(crate) fn create_io_completion(
    rq: &Requestor<'_>,
    io_completion_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    number_of_concurrent_threads: u32,
) -> NtResult {
    let oa = object_attributes.capture_oa()?;
    let (pending, target_ref, existed) = completion::create_io_completion_core(
        rq,
        desired_access,
        oa,
        number_of_concurrent_threads,
    )?;
    pending.publish_to(io_completion_handle)?;
    target_ref.commit();
    Ok(if existed {
        NtSuccess::OBJECT_NAME_EXISTS
    } else {
        NtSuccess::SUCCESS
    })
}

/// `NtOpenIoCompletion`.
pub(crate) fn open_io_completion(
    rq: &Requestor<'_>,
    io_completion_handle: UserOut<'_, Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
) -> NtResult {
    let oa = object_attributes
        .capture_oa()?
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
    let pending = completion::open_io_completion_core(rq, desired_access, oa)?;
    pending.publish_to(io_completion_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtSetIoCompletion`.
pub(crate) fn set_io_completion(
    rq: &Requestor<'_>,
    io_completion_handle: Handle,
    key_context: UserVa,
    apc_context: UserVa,
    io_status: NTSTATUS,
    io_status_information: usize,
) -> NtResult {
    completion::set_io_completion(
        rq,
        io_completion_handle,
        key_context,
        apc_context,
        io_status,
        io_status_information,
    )
}

/// `NtSetIoCompletionEx`.
pub(crate) fn set_io_completion_ex(
    rq: &Requestor<'_>,
    io_completion_handle: Handle,
    _io_completion_packet_handle: Handle,
    key_context: UserVa,
    apc_context: UserVa,
    io_status: NTSTATUS,
    io_status_information: usize,
) -> NtResult {
    completion::set_io_completion(
        rq,
        io_completion_handle,
        key_context,
        apc_context,
        io_status,
        io_status_information,
    )
}

/// `NtQueryIoCompletion`.
pub(crate) fn query_io_completion(
    rq: &Requestor<'_>,
    io_completion_handle: Handle,
    class: u32,
    mut information: UserOutBuf<'_>,
    length: u32,
    return_length: UserOut<'_, u32>,
) -> NtResult {
    if class != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS));
    }
    return_length.write_opt(4u32)?;
    if length < 4 {
        return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
    }
    let d = completion::query_io_completion_core(rq, io_completion_handle)?;
    information.write(d)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtRemoveIoCompletion`.
pub(crate) fn remove_io_completion(
    rq: &Requestor<'_>,
    io_completion_handle: Handle,
    key_context: UserOut<'_, UserVa>,
    apc_context: UserOut<'_, UserVa>,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
    timeout: UserIn<'_, i64>,
) -> NtResult {
    let timeout_val = timeout.read_opt()?;
    let entry = match completion::remove_io_completion_core(rq, io_completion_handle, timeout_val)?
    {
        Ok(entry) => entry,
        Err(ended) => return Ok(ended),
    };
    key_context.write(entry.key_context)?;
    apc_context.write(entry.apc_context)?;
    io_status_block.write_iosb(IO_STATUS_BLOCK {
        Status: entry.status,
        Information: entry.information,
    })?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtRemoveIoCompletionEx`.
pub(crate) fn remove_io_completion_ex(
    rq: &Requestor<'_>,
    io_completion_handle: Handle,
    mut io_completion_information: UserOutBuf<'_>,
    count: u32,
    num_entries_removed: UserOut<'_, u32>,
    timeout: UserIn<'_, i64>,
    alertable: u8,
) -> NtResult {
    if count == 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let capped = (count as usize).min(64);
    let timeout_val = timeout.read_opt()?;
    let (entries, n) = match completion::remove_io_completion_ex_core(
        rq,
        io_completion_handle,
        capped,
        timeout_val,
        alertable != 0,
    )? {
        Ok(res) => res,
        Err(ended) => {
            num_entries_removed.write(1)?;
            return Ok(ended);
        }
    };
    let slice = entries
        .get(..n)
        .ok_or(nk_ntabi::nt_err!(STATUS_UNSUCCESSFUL))?;
    let src = FileIoCompletionInformation::as_bytes_slice(slice);
    io_completion_information.copy_from_slice(src)?;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "n <= entries.len() (64), fits in u32"
    )]
    let removed = n as u32;
    num_entries_removed.write(removed)?;
    Ok(NtSuccess::SUCCESS)
}

// ============================================================================
// Driver services (2)
// ============================================================================

/// `NtLoadDriver`.
pub(crate) fn load_driver(
    rq: &Requestor<'_>,
    driver_service_name: UserIn<'_, UNICODE_STRING>,
) -> NtResult {
    service::require_load_driver_privilege(rq)?;
    if driver_service_name.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let path = driver_service_name.capture_unicode_string()?;
    service::load_driver_core(rq, &path)
}

/// `NtUnloadDriver`.
pub(crate) fn unload_driver(
    rq: &Requestor<'_>,
    driver_service_name: UserIn<'_, UNICODE_STRING>,
) -> NtResult {
    service::require_load_driver_privilege(rq)?;
    if driver_service_name.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let path = driver_service_name.capture_unicode_string()?;
    service::unload_driver_core(rq, &path)
}
