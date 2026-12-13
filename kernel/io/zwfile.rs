//! `ZwCreateFile` and `ZwOpenFile`: a driver opens a name. The open
//! itself is the requestor's ([`file::open_pending_as`]); here the driver's
//! arguments are read and its results written.
//!
//! Windows checks the parameters of a create only for a user-mode
//! caller, or when a kernel-mode caller asks for it
//! (`IO_CHECK_CREATE_PARAMETERS` of `IoCreateFile`): a driver's share
//! access, disposition and options go to the device's driver as they
//! are, and so they do here.

#![allow(non_snake_case)]

use super::file::{self, Extra, Kind, OpenRequest};
use crate::object::handle::OBJ_KERNEL_HANDLE;
use crate::syscall::capture::{
    PreviousMode, Requestor, UserIn, UserInBuf, UserOut, UserOutBuf, UserSelfDelimited, UserVa,
};
use core::ffi::c_void;
use nk_ntabi::io::*;
use nk_ntabi::ob::{
    Handle, OBJ_CASE_INSENSITIVE, OBJ_FORCE_ACCESS_CHECK, OBJ_INHERIT, OBJECT_ATTRIBUTES,
};
use nk_ntabi::status::*;

/// Core file creation operating on already-captured [`CapturedObjectAttributes`],
/// allocation size, and validated EA bytes. Returns `(pending_handle, iosb, success)`
/// so syscall adapters write back through `UserOut` and kernel DDI exports
/// (`IoCreateFileEx`, `IoFastQueryNetworkAttributes`, `RtlCreateSystemVolumeInformationFolder`)
/// never construct `User*` wrappers.
#[allow(clippy::too_many_arguments)]
pub(crate) fn create_file_captured(
    rq: &Requestor<'_>,
    desired_access: u32,
    oa: crate::syscall::capture::CapturedObjectAttributes,
    allocation_size: i64,
    file_attributes: u32,
    share_access: u32,
    create_disposition: u32,
    create_options: u32,
    ea_data: Option<alloc::vec::Vec<u8>>,
    kind: Kind,
    extra_location_flags: u8,
    driver_ctx: super::file::DriverCreateContext,
) -> Result<(file::PendingFileHandle, IO_STATUS_BLOCK, NtSuccess), NtError> {
    if let Some(ref raw) = ea_data
        && let Err((status, _)) = file::validate_ea_buffer(raw.as_slice())
    {
        return Err(status.into());
    }
    let root = oa.root();
    let attributes = oa.attributes();
    let qos = oa.qos();
    let name = oa.into_name().unwrap_or_default();
    let mut location_flags = extra_location_flags;
    if attributes & OBJ_CASE_INSENSITIVE == 0 && !crate::registry::ob_case_insensitive() {
        location_flags |= SL_CASE_SENSITIVE;
    }
    if attributes & OBJ_FORCE_ACCESS_CHECK != 0 {
        location_flags |= SL_FORCE_ACCESS_CHECK;
    }
    let request = OpenRequest {
        name: "",
        root: (!root.is_null()).then_some(root as u64),
        desired_access,
        share_access,
        create_options,
        disposition: create_disposition,
        kind,
    };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "IO_STACK_LOCATION.Parameters.Create.FileAttributes is a 16-bit USHORT taking the low 16 bits"
    )]
    let file_attributes_u16 = file_attributes as u16;
    let extra = Extra {
        file_attributes: file_attributes_u16,
        allocation_size,
        location_flags,
        inherit: attributes & OBJ_INHERIT != 0,
        process_handle: attributes & OBJ_KERNEL_HANDLE == 0,
        force_kernel_handle: false,
        ea_buffer: ea_data,
        qos,
        driver_ctx,
    };
    match file::open_pending_as(&request, &name, &extra, rq) {
        Ok((pending, result)) => {
            let iosb = IO_STATUS_BLOCK {
                Status: result.status,
                Information: result.information,
            };
            let ok = NtSuccess::from_status(result.status)?;
            Ok((pending, iosb, ok))
        }
        Err(status) => {
            if crate::debug::trace_miss() {
                let s = alloc::string::String::from_utf16_lossy(&name);
                kprintln!(
                    "file-miss: pid={} NtCreateFile({s:?}) -> {status:#x}",
                    crate::process::process::current_pid()
                );
            }
            Err(status.into())
        }
    }
}

/// Shared create path used by `create_file` and `open_file`.
#[allow(clippy::too_many_arguments)]
fn create_file_inner(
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
    kind: Kind,
    extra_location_flags: u8,
    driver_ctx: super::file::DriverCreateContext,
) -> NtResult {
    let oa = object_attributes
        .capture_oa()?
        .ok_or(STATUS_INVALID_PARAMETER)?;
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
    let (pending, iosb, ok) = create_file_captured(
        rq,
        desired_access,
        oa,
        allocation_size,
        file_attributes,
        share_access,
        create_disposition,
        create_options,
        ea_data,
        kind,
        extra_location_flags,
        driver_ctx,
    )?;
    file_handle
        .write(pending.handle())
        .and_then(|()| io_status_block.write_iosb(iosb))?;
    pending.publish()?;
    Ok(ok)
}

/// [`NtCreateFile`](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntcreatefile)
/// / [`ZwCreateFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ntcreatefile):
/// open or create what the object attributes name and give a handle to it.
/// The name is looked up in the object namespace, from its root or from the
/// attributes' root directory (a directory object, or an open file whose
/// device parses the name); what the namespace says about a name that leads
/// nowhere is the status. The handle is the kernel handle with
/// `OBJ_KERNEL_HANDLE` and the System process's own without. The handle and
/// the status block are written when the create succeeds, and only then, as
/// on Windows.
///
/// The remaining gaps the ledger's "partial" stands for: security quality of
/// service in `OBJECT_ATTRIBUTES` is currently ignored rather than applied as
/// impersonation QoS on named pipes/remote opens, and namespace lookup compares
/// case-insensitively by default while passing `SL_CASE_SENSITIVE` through to
/// the target device/filesystem when `OBJ_CASE_INSENSITIVE` is clear. Security
/// descriptors on `OBJECT_ATTRIBUTES` are captured and passed through
/// `ACCESS_STATE`, and EA buffers are forwarded to filesystems via
/// `IRP.AssociatedIrp.SystemBuffer` / `IrpSp.Parameters.Create.EaLength`.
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
    create_file_inner(
        rq,
        file_handle,
        desired_access,
        object_attributes,
        io_status_block,
        allocation_size,
        file_attributes,
        share_access,
        create_disposition,
        create_options,
        ea_buffer,
        ea_length,
        Kind::File,
        0,
        super::file::DriverCreateContext::EMPTY,
    )
}

/// [`ZwOpenFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwopenfile):
/// [`ZwCreateFile`] for what exists already (`FILE_OPEN`), with no
/// attributes, allocation size or extended attributes, as Windows'
/// own routine calls the common one.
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

/// Validate and reset an optional caller event handle (`EVENT_MODIFY_STATE`)
/// before dispatching a file I/O request, returning the held `ObRef` so the
/// completion path can signal it safely.
fn prepare_io_event(
    rq: &Requestor<'_>,
    event: Handle,
) -> Result<Option<crate::object::object::ObRef<nk_ntabi::ke::KEVENT>>, NTSTATUS> {
    if event.is_null() {
        return Ok(None);
    }
    // Strip bit 0 (suppress-IOCP flag) when resolving the event handle.
    let ev = crate::object::handle::lookup::<
        nk_ntabi::ke::KEVENT,
        crate::object::object::EventModifyState,
    >(Handle::from_u64(event.as_u64() & !1), rq)?
    .into_inner();
    // SAFETY: `ev` holds a live reference to an `EVENT_TYPE` object (`KEVENT`).
    unsafe { crate::kcore::wait::reset_event_raw(ev.as_ptr()) };
    Ok(Some(ev))
}

/// RAII guard holding `FO_SYNCHRONOUS_IO` per-file serialization lock across a
/// synchronous `NtReadFile` / `NtWriteFile` call, reusing the already-resolved
/// `FILE_OBJECT` without re-looking up the handle.
struct SyncFileLock {
    // Dropped in declaration order: release `FileObjectLock` before dropping
    // the OB reference that keeps `FILE_OBJECT` alive.
    _lock: file::FileObjectLock,
    _file: crate::object::object::ObRef<nk_ntabi::io::FILE_OBJECT>,
}

impl SyncFileLock {
    /// Acquire `file`'s synchronous serialization lock if `FO_SYNCHRONOUS_IO`
    /// is set, taking one OB reference on `file` until drop.
    ///
    /// # Safety
    /// `file` is a live referenced `FILE_OBJECT`.
    unsafe fn acquire_for(
        file: *mut nk_ntabi::io::FILE_OBJECT,
        mode: PreviousMode,
    ) -> Result<Option<Self>, NTSTATUS> {
        // SAFETY: per the contract.
        let sync = unsafe {
            (*file).Flags.load(core::sync::atomic::Ordering::Acquire) & FO_SYNCHRONOUS_IO != 0
        };
        if !sync {
            return Ok(None);
        }
        // SAFETY: `file` is a live `FILE_OBJECT`; take a ref held until drop.
        let file_ref = unsafe { crate::object::object::ObRef::new_typed(file) };
        // SAFETY: `file` is referenced by `file_ref` above.
        let lock = unsafe { file::FileObjectLock::acquire(file, mode) }?;
        Ok(Some(Self {
            _lock: lock,
            _file: file_ref,
        }))
    }
}

/// Shared implementation of [`read_file`] and [`write_file`]:
/// resolves `file_handle` exactly once, validates `byte_offset`, and dispatches
/// through either the async or synchronous unified transfer pipeline.
#[allow(clippy::too_many_arguments)]
fn nt_transfer_file(
    rq: &Requestor<'_>,
    major: u8,
    file_handle: Handle,
    event: Handle,
    apc_routine: UserVa,
    apc_context: UserVa,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
    buf: file::Buffer,
    byte_offset: UserIn<'_, i64>,
) -> NtResult {
    const FILE_WRITE_TO_END_OF_FILE: i64 = -1;
    const FILE_USE_FILE_POINTER_POSITION: i64 = -2;
    let mode = rq.mode();
    io_status_block.probe_write(1)?;
    let off = match byte_offset.read_opt()? {
        None | Some(FILE_USE_FILE_POINTER_POSITION) => None,
        Some(FILE_WRITE_TO_END_OF_FILE) if major == IRP_MJ_WRITE => Some(FILE_WRITE_TO_END_OF_FILE),
        Some(v) if v < 0 => return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER)),
        Some(v) => Some(v),
    };
    let (file_ref, granted) =
        file::reference_file_for_io(file_handle.as_u64(), rq, file::transfer_needs(major))?;
    let fo = file_ref.as_ptr();
    // SAFETY: `file_ref` keeps `fo` alive.
    let is_sync =
        unsafe { (*fo).Flags.load(core::sync::atomic::Ordering::Acquire) & FO_SYNCHRONOUS_IO != 0 };
    if !is_sync {
        let cp = crate::process::process::CurrentProcess::get()
            .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
        let ev_opt = (!event.is_null()).then_some(event.as_u64());
        // SAFETY: `io_status_block` and `buf` satisfy `rq`; consumes `file_ref`.
        return unsafe {
            file::transfer_referenced_async(
                file_ref,
                granted,
                major,
                buf,
                off,
                rq,
                file::AsyncCompletion {
                    event_handle: ev_opt,
                    apc_routine: apc_routine.addr(),
                    apc_context: apc_context.addr(),
                    iosb: io_status_block.into_deferred_iosb(&cp),
                },
            )
        };
    }
    // SAFETY: `file_ref` keeps `fo` alive while acquiring its sync lock.
    let sync_lock = unsafe { SyncFileLock::acquire_for(fo, mode) }?;
    let ev_ref = prepare_io_event(rq, event)?;
    crate::kcore::seh::drop_on_unwind((ev_ref, sync_lock), |(ev_ref, _)| {
        // SAFETY: `buf` satisfies `rq`; consumes `file_ref`.
        let r = unsafe {
            file::transfer_referenced_sync(
                file_ref,
                granted,
                major,
                buf,
                off,
                rq,
                io_status_block.addr(),
            )
        }
        .map_err(|e| e.status())?;
        let iosb = IO_STATUS_BLOCK {
            Status: r.status,
            Information: r.information,
        };
        io_status_block.write_iosb(iosb)?;
        if let Some(ev) = ev_ref.as_ref() {
            // SAFETY: `ev` holds a live reference to `KEVENT`.
            unsafe { crate::kcore::wait::set_event_raw(ev.as_ptr(), 0) };
        }
        NtSuccess::from_status(r.status)
    })
}

/// [`NtReadFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwreadfile):
/// read up to `length` bytes from `file_handle` at `byte_offset` (or the
/// file's current byte offset if null or `FILE_USE_FILE_POINTER_POSITION`).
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
    let buf = file::Buffer::from_user_out(buffer)?;
    nt_transfer_file(
        rq,
        IRP_MJ_READ,
        file_handle,
        event,
        apc_routine,
        apc_context,
        io_status_block,
        buf,
        byte_offset,
    )
}

/// `NtQueryAttributesFile`: query `FILE_BASIC_INFORMATION` (40 bytes) for the
/// file named by `object_attributes`.
pub(crate) fn query_attributes_file(
    rq: &Requestor<'_>,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    mut file_information: UserOutBuf<'_>,
) -> NtResult {
    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x20;
    let oa = object_attributes
        .capture_oa()?
        .ok_or(STATUS_INVALID_PARAMETER)?;
    let root = oa.root();
    let oa_attrs = oa.attributes();
    let name = oa.into_name().unwrap_or_default();
    let req = OpenRequest {
        name: "",
        root: (!root.is_null()).then_some(root as u64),
        desired_access: FILE_READ_ATTRIBUTES,
        share_access: 0x7,
        create_options: FILE_SYNCHRONOUS_IO_NONALERT,
        disposition: FILE_OPEN,
        kind: Kind::File,
    };
    let extra = Extra {
        file_attributes: 0,
        allocation_size: 0,
        location_flags: if oa_attrs & OBJ_CASE_INSENSITIVE == 0
            && !crate::registry::ob_case_insensitive()
        {
            SL_CASE_SENSITIVE
        } else {
            0
        },
        inherit: false,
        process_handle: false,
        ..Extra::default()
    };
    // Open directly as an `ObRef` without inserting a transient handle into the
    // caller's user handle table.
    let (ob, _, _) = file::open_object_as(&req, &name, &extra, rq)?;
    let mut basic = [0u8; 40];
    // SAFETY: `ob` holds a live reference to the opened `FILE_OBJECT`.
    let q = unsafe { file::query_information_object(ob.cast(), 4, &mut basic) };
    drop(ob);
    let r = q.map_err(|e| e.status())?;
    if nt_success(r.status) {
        file_information.copy_from_slice(&basic)?;
        Ok(NtSuccess::SUCCESS)
    } else {
        NtSuccess::from_status(r.status)
    }
}

/// [`NtWriteFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwwritefile):
/// write `length` bytes from `buffer` to `file_handle` at `byte_offset` (or
/// the file's current byte offset if null).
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
    let buf = file::Buffer::from_user_in(buffer)?;
    nt_transfer_file(
        rq,
        IRP_MJ_WRITE,
        file_handle,
        event,
        apc_routine,
        apc_context,
        io_status_block,
        buf,
        byte_offset,
    )
}

/// [`NtQueryVolumeInformationFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntqueryvolumeinformationfile).
pub(crate) fn query_volume_information_file(
    _rq: &Requestor<'_>,
    file_handle: Handle,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
    fs_information: UserOutBuf<'_>,
    _length: u32,
    fs_information_class: u32,
) -> NtResult {
    io_status_block.probe_write(1)?;
    let r = file::query_volume_information_as(
        file_handle.as_u64(),
        fs_information_class,
        fs_information,
    )
    .map_err(io_error_to_status)?;
    let iosb = IO_STATUS_BLOCK {
        Status: r.status,
        Information: r.information,
    };
    io_status_block.write_iosb(iosb)?;
    NtSuccess::from_status(r.status)
}

/// [`NtSetVolumeInformationFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntsetvolumeinformationfile):
/// send `IRP_MJ_SET_VOLUME_INFORMATION` to set volume metadata.
pub(crate) fn set_volume_information_file(
    _rq: &Requestor<'_>,
    file_handle: Handle,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
    fs_information: UserInBuf<'_>,
    _length: u32,
    fs_information_class: u32,
) -> NtResult {
    io_status_block.probe_write(1)?;
    let r =
        file::set_volume_information_as(file_handle.as_u64(), fs_information_class, fs_information)
            .map_err(io_error_to_status)?;
    let iosb = IO_STATUS_BLOCK {
        Status: r.status,
        Information: r.information,
    };
    io_status_block.write_iosb(iosb)?;
    NtSuccess::from_status(r.status)
}

/// Internal `Options` flag: skip parameter probing and treat pointers as
/// `KernelMode`. Honored explicitly by `IoCreateFile`, and implicitly set by
/// `IoCreateFileEx` / `IoCreateFileSpecifyDeviceObjectHint` (matching Windows
/// 10 `ntoskrnl.exe`, where filter drivers such as `fltmgr.sys` call
/// `IoCreateFileEx` with kernel-stack pointers in a `UserMode` thread without
/// passing `0x0100`).
const IO_NO_PARAMETER_CHECKING: u32 = 0x0100;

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
    // SAFETY: parameters satisfy the mode determined by `options` and `PreviousMode`.
    unsafe {
        io_create_file_impl(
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
    unsafe {
        io_create_file_impl(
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

/// Shared implementation of `IoCreateFile` and `IoCreateFileEx`.
///
/// # Safety
/// Pointer parameters must satisfy `KernelMode` when `IO_NO_PARAMETER_CHECKING`
/// is set in `options` or the thread's `PreviousMode` is `KernelMode`;
/// `driver_context` and `internal_parameters`, when non-null, must point to
/// readable kernel structures.
#[allow(clippy::too_many_arguments)]
unsafe fn io_create_file_impl(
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
    const CREATE_FILE_TYPE_NONE: u32 = 0;
    const CREATE_FILE_TYPE_NAMED_PIPE: u32 = 1;
    const CREATE_FILE_TYPE_MAILSLOT: u32 = 2;
    const IO_FORCE_ACCESS_CHECK: u32 = 0x0001;
    const IO_OPEN_PAGING_FILE: u32 = 0x0002;
    const IO_OPEN_TARGET_DIRECTORY: u32 = 0x0004;
    const IO_STOP_ON_SYMLINK: u32 = 0x0008;
    const SL_OPEN_PAGING_FILE: u8 = 0x02;
    const SL_OPEN_TARGET_DIRECTORY: u8 = 0x04;
    const SL_STOP_ON_SYMLINK: u8 = 0x08;

    let kind = match create_file_type {
        CREATE_FILE_TYPE_NONE => Kind::File,
        CREATE_FILE_TYPE_NAMED_PIPE => {
            if internal_parameters.is_null() {
                return STATUS_INVALID_PARAMETER;
            }
            // SAFETY: caller supplies a readable `NAMED_PIPE_CREATE_PARAMETERS` (raw read).
            let params = unsafe {
                internal_parameters
                    .cast::<NAMED_PIPE_CREATE_PARAMETERS>()
                    .read_unaligned()
            };
            Kind::NamedPipe(params)
        }
        CREATE_FILE_TYPE_MAILSLOT => {
            if internal_parameters.is_null() {
                return STATUS_INVALID_PARAMETER;
            }
            // SAFETY: caller supplies a readable `MAILSLOT_CREATE_PARAMETERS` (raw read).
            let params = unsafe {
                internal_parameters
                    .cast::<MAILSLOT_CREATE_PARAMETERS>()
                    .read_unaligned()
            };
            Kind::Mailslot(params)
        }
        _ => return STATUS_NOT_SUPPORTED,
    };
    let mut extra_sl = 0u8;
    if options & IO_FORCE_ACCESS_CHECK != 0 {
        extra_sl |= SL_FORCE_ACCESS_CHECK;
    }
    if options & IO_OPEN_PAGING_FILE != 0 {
        extra_sl |= SL_OPEN_PAGING_FILE;
    }
    if options & IO_OPEN_TARGET_DIRECTORY != 0 {
        extra_sl |= SL_OPEN_TARGET_DIRECTORY;
    }
    if options & IO_STOP_ON_SYMLINK != 0 {
        extra_sl |= SL_STOP_ON_SYMLINK;
    }
    let driver_ctx = if driver_context.is_null() {
        super::file::DriverCreateContext::EMPTY
    } else {
        let ctx_ptr = driver_context.cast::<IO_DRIVER_CREATE_CONTEXT>();
        let size_slot = ctx_ptr
            .wrapping_byte_add(core::mem::offset_of!(IO_DRIVER_CREATE_CONTEXT, Size))
            .cast::<i16>();
        // SAFETY: driver-writable `IO_DRIVER_CREATE_CONTEXT`; unaligned field read avoids creating a reference.
        let ctx_size = unsafe { size_slot.read_unaligned() };
        let Ok(ctx_size) = usize::try_from(ctx_size) else {
            return STATUS_INVALID_PARAMETER;
        };
        if ctx_size < size_of::<IO_DRIVER_CREATE_CONTEXT>() {
            return STATUS_INVALID_PARAMETER;
        }
        let ecp_slot = ctx_ptr
            .wrapping_byte_add(core::mem::offset_of!(
                IO_DRIVER_CREATE_CONTEXT,
                ExtraCreateParameter
            ))
            .cast::<*mut c_void>();
        // SAFETY: `ctx_size` validated above; unaligned field read avoids creating a reference.
        let ecp_list = unsafe { ecp_slot.read_unaligned() };
        let hint_slot = ctx_ptr
            .wrapping_byte_add(core::mem::offset_of!(
                IO_DRIVER_CREATE_CONTEXT,
                DeviceObjectHint
            ))
            .cast::<*mut nk_ntabi::io::DEVICE_OBJECT>();
        // SAFETY: `ctx_size` validated above; unaligned field read avoids creating a reference.
        let device_object_hint = unsafe { hint_slot.read_unaligned() };
        let txn_slot = ctx_ptr
            .wrapping_byte_add(core::mem::offset_of!(
                IO_DRIVER_CREATE_CONTEXT,
                TxnParameters
            ))
            .cast::<*mut c_void>();
        // SAFETY: `ctx_size` validated above; unaligned field read avoids creating a reference.
        let txn_parameters = unsafe { txn_slot.read_unaligned() };
        super::file::DriverCreateContext {
            ecp_list,
            device_object_hint,
            txn_parameters,
        }
    };
    let mode = if options & IO_NO_PARAMETER_CHECKING != 0 {
        PreviousMode::Kernel
    } else {
        PreviousMode::current()
    };
    // SAFETY: pointers are validated against `mode` (`KernelMode` when
    // `IO_NO_PARAMETER_CHECKING` is set, otherwise the thread's real
    // `PreviousMode`).
    let rq = unsafe { Requestor::from_mode(mode) };
    // SAFETY: `object_attributes` satisfies `mode` (`KernelMode` valid pointer or `UserMode` probed).
    let oa = match unsafe {
        crate::syscall::capture::ddi::capture_object_attributes(object_attributes, &rq)
    } {
        Ok(Some(oa)) => oa,
        Ok(None) => return STATUS_INVALID_PARAMETER,
        Err(st) => return st,
    };
    let alloc_sz = if allocation_size.is_null() {
        0
    } else {
        // SAFETY: `allocation_size` satisfies `mode`.
        match unsafe { crate::syscall::capture::ddi::read(allocation_size, mode) } {
            Ok(v) => v,
            Err(st) => return st,
        }
    };
    const MAX_EA_LENGTH: u32 = 64 * 1024;
    let ea_data = if !ea_buffer.is_null() && ea_length != 0 {
        if ea_length > MAX_EA_LENGTH {
            return STATUS_EA_TOO_LARGE;
        }
        // SAFETY: `ea_buffer` / `ea_length` satisfy `mode`.
        match unsafe {
            crate::syscall::capture::ddi::capture_bytes(ea_buffer, ea_length as usize, mode)
        } {
            Ok(raw) => Some(raw),
            Err(st) => return st,
        }
    } else {
        None
    };
    let (pending, iosb, ok) = match create_file_captured(
        &rq,
        desired_access,
        oa,
        alloc_sz,
        file_attributes,
        share_access,
        disposition,
        create_options,
        ea_data,
        kind,
        extra_sl,
        driver_ctx,
    ) {
        Ok(r) => r,
        Err(e) => return e.as_raw(),
    };
    // SAFETY: `file_handle` satisfies `mode`.
    let fh_write =
        unsafe { crate::syscall::capture::ddi::write(file_handle, pending.handle(), mode) };
    if let Err(st) = fh_write {
        return st;
    }
    let iosb_bytes = crate::syscall::capture::ddi::encode_iosb(iosb);
    // SAFETY: `io_status_block` satisfies `mode`.
    let iosb_write = unsafe {
        crate::syscall::capture::ddi::copy_to_caller(
            io_status_block.cast::<u8>(),
            &iosb_bytes,
            mode,
        )
    };
    if let Err(st) = iosb_write {
        return st;
    }
    if let Err(st) = pending.publish() {
        return st;
    }
    ok.as_raw()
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
    // SAFETY: per caller contract.
    unsafe {
        io_create_file_impl(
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
            crate::syscall::capture::ddi::capture_object_attributes(object_attributes, &rq)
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
            super::file::DriverCreateContext::EMPTY,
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

fn io_error_to_status(e: file::IoError) -> NTSTATUS {
    e.status()
}

/// Common implementation of `device_io_control_file` and `fs_control_file`.
#[allow(clippy::too_many_arguments)]
fn nt_control_file(
    rq: &Requestor<'_>,
    is_fsctl: bool,
    file_handle: Handle,
    event: Handle,
    apc_routine: UserVa,
    apc_context: UserVa,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
    control_code: u32,
    input_buffer: UserInBuf<'_>,
    input_buffer_length: u32,
    output_buffer: UserOutBuf<'_>,
    output_buffer_length: u32,
) -> NtResult {
    let mode = rq.mode();
    io_status_block.probe_write(1)?;
    let h = file_handle.as_u64();
    let input = file::Buffer::from_user_in(input_buffer)?;
    let output = file::Buffer::from_user_out(output_buffer)?;
    let major = if is_fsctl {
        IRP_MJ_FILE_SYSTEM_CONTROL
    } else {
        IRP_MJ_DEVICE_CONTROL
    };
    // Resolve `file_handle` ONCE before trying Fast I/O or the IRP path to
    // eliminate double-lookup TOCTOU.
    let (file_ref, granted) =
        file::reference_file_for_io(h, rq, file::control_needs(control_code))?;
    let file_ref = if !is_fsctl {
        let ev_opt = (!event.is_null()).then_some(event.as_u64());
        // SAFETY: `file_ref` holds a live `FILE_OBJECT` (protected by
        // `drop_on_unwind` inside `try_fast_device_control`); buffers satisfy `rq`.
        match unsafe {
            file::try_fast_device_control(
                file_ref,
                control_code,
                input,
                output,
                ev_opt,
                event.as_raw().addr(),
                apc_routine.addr(),
                apc_context.addr(),
                rq,
            )
        }? {
            Ok(r) => {
                let iosb = IO_STATUS_BLOCK {
                    Status: r.status,
                    Information: r.information,
                };
                io_status_block.write_iosb(iosb)?;
                if crate::debug::trace_miss()
                    && !nk_ntabi::status::nt_success(r.status)
                    && r.status != STATUS_PENDING
                {
                    let pid = crate::process::process::current_pid();
                    kprintln!(
                        "ioctl-miss: pid={pid} fast code={control_code:#x} in={input_buffer_length} out={output_buffer_length} -> {:#x}",
                        r.status
                    );
                }
                return NtSuccess::from_status(r.status);
            }
            Err(file_ref) => file_ref,
        }
    } else {
        file_ref
    };
    let fo = file_ref.as_ptr();
    // SAFETY: `file_ref` keeps `fo` alive.
    let is_sync =
        unsafe { (*fo).Flags.load(core::sync::atomic::Ordering::Acquire) } & FO_SYNCHRONOUS_IO != 0;
    // SAFETY: `file_ref` keeps `fo` and its `DeviceObject` alive.
    let dev_ptr = unsafe { (*fo).DeviceObject };
    // Snapshot the driver name while `file_ref` is still held so `log_ioctl_miss`
    // never dereferences `dev_ptr` after `file_ref` is consumed.
    let trace_drv = if crate::debug::trace_miss() && !dev_ptr.is_null() {
        // SAFETY: `file_ref` keeps `dev_ptr` and its `DriverObject` alive.
        let d = unsafe { (*dev_ptr).DriverObject };
        if !d.is_null() {
            let drv_name_slot = d
                .wrapping_byte_add(core::mem::offset_of!(
                    nk_ntabi::io::DRIVER_OBJECT,
                    DriverName
                ))
                .cast::<UNICODE_STRING>();
            // SAFETY: `DriverName` is a valid kernel `UNICODE_STRING` (raw read avoids `&DRIVER_OBJECT` ref).
            let us = unsafe { drv_name_slot.read() };
            if !us.Buffer.is_null() && us.Length > 0 {
                // SAFETY: `Buffer` holds `Length / 2` UTF-16 code units.
                if let Some(units) = unsafe {
                    crate::foreign::ForeignSlice::from_raw(us.Buffer, usize::from(us.Length) / 2)
                } {
                    char::decode_utf16(units.iter())
                        .map(|c| c.unwrap_or('\u{FFFD}'))
                        .collect()
                } else {
                    alloc::string::String::new()
                }
            } else {
                alloc::string::String::new()
            }
        } else {
            alloc::string::String::new()
        }
    } else {
        alloc::string::String::new()
    };
    let log_ioctl_miss = |drv: &str, st: NTSTATUS| {
        if crate::debug::trace_miss() && !nk_ntabi::status::nt_success(st) && st != STATUS_PENDING {
            let pid = crate::process::process::current_pid();
            kprintln!(
                "ioctl-miss: pid={pid} drv=\"{drv}\" code={control_code:#x} in={input_buffer_length} out={output_buffer_length} -> {st:#x}"
            );
        }
        st
    };
    if !is_sync {
        let cp = crate::process::process::CurrentProcess::get()
            .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
        let ev_opt = (!event.is_null()).then_some(event.as_u64());
        return crate::kcore::seh::drop_on_unwind(trace_drv, |trace_drv| {
            // SAFETY: `io_status_block` and buffers satisfy `rq`; consumes `file_ref`.
            match unsafe {
                file::control_referenced_async(
                    file_ref,
                    granted,
                    major,
                    control_code,
                    input,
                    output,
                    rq,
                    file::AsyncCompletion {
                        event_handle: ev_opt,
                        apc_routine: apc_routine.addr(),
                        apc_context: apc_context.addr(),
                        iosb: io_status_block.into_deferred_iosb(&cp),
                    },
                )
            } {
                Ok(st) => NtSuccess::from_status(log_ioctl_miss(trace_drv, st.as_raw())),
                Err(st) => Err(log_ioctl_miss(trace_drv, st.as_raw()).into()),
            }
        });
    }
    // Serialize synchronous control I/O on `FileObject->Lock` BEFORE resetting
    // the caller's event (consistent with `nt_transfer_file` and Windows
    // `IopAcquireFileObjectLock`, `ARCH-C1`).
    // SAFETY: `file_ref` keeps `fo` alive while acquiring the lock.
    let sync_lock = unsafe { SyncFileLock::acquire_for(fo, mode) }?;
    let ev_ref = prepare_io_event(rq, event)?;
    crate::kcore::seh::drop_on_unwind((ev_ref, sync_lock, trace_drv), |(ev_ref, _, trace_drv)| {
        // SAFETY: buffers satisfy `rq`; consumes `file_ref`.
        let res = unsafe {
            file::control_referenced_sync(
                file_ref,
                granted,
                major,
                control_code,
                input,
                output,
                rq,
                io_status_block.addr(),
            )
        };
        match res {
            Ok(r) => {
                let iosb = IO_STATUS_BLOCK {
                    Status: r.status,
                    Information: r.information,
                };
                io_status_block.write_iosb(iosb)?;
                if let Some(ev) = ev_ref.as_ref() {
                    // SAFETY: `ev` holds a live reference to `KEVENT`.
                    unsafe { crate::kcore::wait::set_event_raw(ev.as_ptr(), 0) };
                }
                NtSuccess::from_status(log_ioctl_miss(trace_drv, r.status))
            }
            Err(e) => Err(log_ioctl_miss(trace_drv, e.status()).into()),
        }
    })
}

/// [`NtDeviceIoControlFile`](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntdeviceiocontrolfile).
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
    nt_control_file(
        rq,
        false,
        file_handle,
        event,
        apc_routine,
        apc_context,
        io_status_block,
        io_control_code,
        input_buffer,
        input_buffer_length,
        output_buffer,
        output_buffer_length,
    )
}

/// [`NtFsControlFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntfscontrolfile).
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
    nt_control_file(
        rq,
        true,
        file_handle,
        event,
        apc_routine,
        apc_context,
        io_status_block,
        fs_control_code,
        input_buffer,
        input_buffer_length,
        output_buffer,
        output_buffer_length,
    )
}

/// [`NtQueryInformationFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwqueryinformationfile).
pub(crate) fn query_information_file(
    rq: &Requestor<'_>,
    file_handle: Handle,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
    mut file_information: UserOutBuf<'_>,
    length: u32,
    file_information_class: u32,
) -> NtResult {
    const FILE_ACCESS_INFORMATION: u32 = 8;
    const FILE_POSITION_INFORMATION: u32 = 14;
    const FILE_MODE_INFORMATION: u32 = 16;
    const FILE_ALIGNMENT_INFORMATION: u32 = 17;

    let len = length as usize;

    // Classes answered directly by the I/O manager from `FILE_OBJECT` / handle
    // table (Windows `NtQueryInformationFile` handles these without an IRP).
    if matches!(
        file_information_class,
        FILE_ACCESS_INFORMATION
            | FILE_POSITION_INFORMATION
            | FILE_MODE_INFORMATION
            | FILE_ALIGNMENT_INFORMATION
    ) {
        let held = crate::object::handle::lookup::<
            nk_ntabi::io::FILE_OBJECT,
            crate::object::handle::NoAccess,
        >(file_handle, rq)?;
        let fo = held.as_ptr();
        let mut small = [0u8; 8];
        let needed: usize = match file_information_class {
            FILE_ACCESS_INFORMATION => {
                small[..4].copy_from_slice(&held.granted_access().to_le_bytes());
                4
            }
            FILE_POSITION_INFORMATION => {
                // SAFETY: `held` keeps `FILE_OBJECT` alive.
                let pos = unsafe { (*fo).CurrentByteOffset };
                small[..8].copy_from_slice(&pos.to_le_bytes());
                8
            }
            FILE_MODE_INFORMATION => {
                const FO_WRITE_THROUGH: u32 = 0x0000_0004;
                const FO_NO_INTERMEDIATE_BUFFERING: u32 = 0x0000_0008;
                const FO_SEQUENTIAL_ONLY: u32 = 0x0000_0020;
                // SAFETY: `held` keeps `FILE_OBJECT` alive.
                let flags = unsafe { (*fo).Flags.load(core::sync::atomic::Ordering::Acquire) };
                let mut fmode = 0u32;
                if (flags & FO_WRITE_THROUGH) != 0 {
                    fmode |= 0x02;
                }
                if (flags & FO_SEQUENTIAL_ONLY) != 0 {
                    fmode |= 0x04;
                }
                if (flags & FO_NO_INTERMEDIATE_BUFFERING) != 0 {
                    fmode |= 0x08;
                }
                if (flags & nk_ntabi::io::FO_SYNCHRONOUS_IO) != 0 {
                    fmode |= if (flags & nk_ntabi::io::FO_ALERTABLE_IO) != 0 {
                        0x10
                    } else {
                        0x20
                    };
                }
                small[..4].copy_from_slice(&fmode.to_le_bytes());
                4
            }
            FILE_ALIGNMENT_INFORMATION => {
                // SAFETY: `held` keeps `FILE_OBJECT` alive.
                let dev_raw = unsafe { (*fo).DeviceObject };
                // SAFETY: `held` keeps `DeviceObject` (if non-null) alive.
                let align = unsafe { super::device::DevPtr::try_from_raw(dev_raw) }
                    .map_or(0u32, |d| d.alignment_requirement());
                small[..4].copy_from_slice(&align.to_le_bytes());
                4
            }
            _ => unreachable!(),
        };
        if len < needed {
            return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
        }
        file_information.copy_from_slice(&small[..needed])?;
        let iosb = IO_STATUS_BLOCK {
            Status: STATUS_SUCCESS,
            Information: needed,
        };
        io_status_block.write_iosb(iosb)?;
        return Ok(NtSuccess::SUCCESS);
    }

    io_status_block.probe_write(1)?;
    let out = file::Buffer::from_user_out(file_information)?;
    // SAFETY: `out` satisfies `rq`; `query_information_as` validates handle first,
    // probes user buffer, and enforces bounded system-buffer allocation.
    let r = unsafe {
        file::query_information_as(file_handle.as_u64(), file_information_class, out, rq)
    }
    .map_err(io_error_to_status)?;
    let iosb = IO_STATUS_BLOCK {
        Status: r.status,
        Information: r.information,
    };
    io_status_block.write_iosb(iosb)?;
    NtSuccess::from_status(r.status)
}

/// [`NtSetInformationFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwsetinformationfile).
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
    const FO_WRITE_THROUGH: u32 = 0x0000_0004;
    const FO_NO_INTERMEDIATE_BUFFERING: u32 = 0x0000_0008;
    const FO_SEQUENTIAL_ONLY: u32 = 0x0000_0020;
    const SYNCHRONIZE: u32 = 0x0010_0000;

    io_status_block.probe_write(1)?;
    let len = length as usize;
    if matches!(
        file_information_class,
        FILE_POSITION_INFORMATION
            | FILE_MODE_INFORMATION
            | FILE_COMPLETION_INFORMATION_CLASS
            | FILE_IO_COMPLETION_NOTIFICATION_CLASS
    ) {
        let held = crate::object::handle::lookup::<
            nk_ntabi::io::FILE_OBJECT,
            crate::object::handle::NoAccess,
        >(file_handle, rq)?;
        let fo = held.as_ptr();
        if file_information_class == FILE_COMPLETION_INFORMATION_CLASS {
            if len < size_of::<FILE_COMPLETION_INFORMATION>() {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let comp = file_information.read::<FILE_COMPLETION_INFORMATION>()?;
            // SAFETY: `held` keeps `FILE_OBJECT` alive.
            let st = unsafe { file::set_completion_context(rq, fo, comp.Port as u64, comp.Key) };
            if st != STATUS_SUCCESS {
                return Err(st.into());
            }
        } else if file_information_class == FILE_IO_COMPLETION_NOTIFICATION_CLASS {
            if len < size_of::<FILE_IO_COMPLETION_NOTIFICATION_INFORMATION>() {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let notif = file_information.read::<FILE_IO_COMPLETION_NOTIFICATION_INFORMATION>()?;
            if (notif.Flags & !0x7) != 0 {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            let mut set_flags = 0u32;
            if (notif.Flags & 0x1) != 0 {
                set_flags |= FO_SKIP_COMPLETION_PORT;
            }
            if (notif.Flags & 0x2) != 0 {
                set_flags |= FO_SKIP_SET_EVENT;
            }
            if set_flags != 0 {
                // SAFETY: `held` keeps `FILE_OBJECT` alive; `Flags` is 4-byte
                // aligned. Monotonic `fetch_or` matches Windows semantics
                // (modes cannot be cleared once enabled) and synchronizes with
                // `io::irp::complete_request`'s `Acquire` load.
                unsafe {
                    (*fo)
                        .Flags
                        .fetch_or(set_flags, core::sync::atomic::Ordering::Release);
                }
            }
        } else if file_information_class == FILE_POSITION_INFORMATION {
            if len < 8 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let mut raw = [0u8; 8];
            file_information.copy_to_slice(&mut raw)?;
            let pos = i64::from_le_bytes(raw);
            if pos < 0 {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            // SAFETY: `held` keeps `FILE_OBJECT` alive.
            unsafe { (*fo).CurrentByteOffset = pos };
        } else {
            if len < 4 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let mut raw = [0u8; 4];
            file_information.copy_to_slice(&mut raw)?;
            let fmode = u32::from_le_bytes(raw);
            // Valid `FileModeInformation` bits: write-through (0x2), sequential (0x4),
            // no-intermediate-buffering (0x8), sync-alert (0x10), sync-nonalert (0x20).
            if (fmode & !0x3E) != 0 || (fmode & 0x30) == 0x30 {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            if (fmode & 0x30) != 0 && rq.is_user() && (held.granted_access() & SYNCHRONIZE) == 0 {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            let mode_mask = FO_WRITE_THROUGH
                | FO_SEQUENTIAL_ONLY
                | FO_NO_INTERMEDIATE_BUFFERING
                | nk_ntabi::io::FO_SYNCHRONOUS_IO
                | nk_ntabi::io::FO_ALERTABLE_IO;
            let mut new_bits = 0u32;
            if (fmode & 0x02) != 0 {
                new_bits |= FO_WRITE_THROUGH;
            }
            if (fmode & 0x04) != 0 {
                new_bits |= FO_SEQUENTIAL_ONLY;
            }
            if (fmode & 0x08) != 0 {
                new_bits |= FO_NO_INTERMEDIATE_BUFFERING;
            }
            if (fmode & 0x10) != 0 {
                new_bits |= nk_ntabi::io::FO_SYNCHRONOUS_IO | nk_ntabi::io::FO_ALERTABLE_IO;
            } else if (fmode & 0x20) != 0 {
                new_bits |= nk_ntabi::io::FO_SYNCHRONOUS_IO;
            }
            // SAFETY: `held` keeps `FILE_OBJECT` alive; atomic update avoids
            // racing concurrent flag writers.
            unsafe {
                file::update_file_flags(fo, mode_mask, new_bits);
            }
        }
        let iosb = IO_STATUS_BLOCK {
            Status: STATUS_SUCCESS,
            Information: 0,
        };
        io_status_block.write_iosb(iosb)?;
        return Ok(NtSuccess::SUCCESS);
    }
    let input = file::Buffer::from_user_in(file_information)?;
    // SAFETY: `input` satisfies `rq`; `set_information_as` validates handle + access first,
    // probes user buffer, and enforces bounded system-buffer allocation.
    let r = unsafe {
        file::set_information_as(file_handle.as_u64(), file_information_class, input, rq)
    }
    .map_err(io_error_to_status)?;
    let iosb = IO_STATUS_BLOCK {
        Status: r.status,
        Information: r.information,
    };
    io_status_block.write_iosb(iosb)?;
    NtSuccess::from_status(r.status)
}

/// [`NtQueryDirectoryFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntquerydirectoryfile).
#[allow(clippy::too_many_arguments)]
pub(crate) fn query_directory_file(
    rq: &Requestor<'_>,
    file_handle: Handle,
    event: Handle,
    apc_routine: UserVa,
    apc_context: UserVa,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
    file_information: UserOutBuf<'_>,
    length: u32,
    file_information_class: u32,
    return_single_entry: u8,
    file_name: UserIn<'_, UNICODE_STRING>,
    restart_scan: u8,
) -> NtResult {
    apc_routine.ignore("directory enumeration completes synchronously without user APC");
    apc_context.ignore("directory enumeration completes synchronously without user APC");
    let mut flags = 0u8;
    if restart_scan != 0 {
        flags |= nk_ntabi::io::SL_RESTART_SCAN;
    }
    if return_single_entry != 0 {
        flags |= nk_ntabi::io::SL_RETURN_SINGLE_ENTRY;
    }
    nt_query_directory_common(
        rq,
        file_handle,
        event,
        io_status_block,
        file_information,
        length,
        file_information_class,
        flags,
        file_name,
    )
}

/// [`NtQueryDirectoryFileEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntquerydirectoryfileex).
#[allow(clippy::too_many_arguments)]
pub(crate) fn query_directory_file_ex(
    rq: &Requestor<'_>,
    file_handle: Handle,
    event: Handle,
    apc_routine: UserVa,
    apc_context: UserVa,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
    file_information: UserOutBuf<'_>,
    length: u32,
    file_information_class: u32,
    query_flags: u32,
    file_name: UserIn<'_, UNICODE_STRING>,
) -> NtResult {
    apc_routine.ignore("directory enumeration completes synchronously without user APC");
    apc_context.ignore("directory enumeration completes synchronously without user APC");
    // `NtQueryDirectoryFileEx` `QueryFlags` match the `SL_*` IRP stack flags
    // directly: `SL_RESTART_SCAN (0x01)`, `SL_RETURN_SINGLE_ENTRY (0x02)`,
    // `SL_INDEX_SPECIFIED (0x04)`.
    let mut flags = 0u8;
    if (query_flags & 0x1) != 0 {
        flags |= nk_ntabi::io::SL_RESTART_SCAN;
    }
    if (query_flags & 0x2) != 0 {
        flags |= nk_ntabi::io::SL_RETURN_SINGLE_ENTRY;
    }
    if (query_flags & 0x4) != 0 {
        flags |= nk_ntabi::io::SL_INDEX_SPECIFIED;
    }
    nt_query_directory_common(
        rq,
        file_handle,
        event,
        io_status_block,
        file_information,
        length,
        file_information_class,
        flags,
        file_name,
    )
}

/// Shared implementation of `query_directory_file` / `query_directory_file_ex`.
#[allow(clippy::too_many_arguments)]
fn nt_query_directory_common(
    rq: &Requestor<'_>,
    file_handle: Handle,
    event: Handle,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
    file_information: UserOutBuf<'_>,
    _length: u32,
    file_information_class: u32,
    flags: u8,
    file_name: UserIn<'_, UNICODE_STRING>,
) -> NtResult {
    io_status_block.probe_write(1)?;
    let ev_ref = prepare_io_event(rq, event)?;
    let pattern = file_name.capture_unicode_string_opt()?;
    let out = file::Buffer::from_user_out(file_information)?;
    // SAFETY: `out` satisfies `rq`; `query_directory_as` validates handle + access first,
    // probes user buffer, and runs with `RequestorMode = rq.mode()`.
    let r = unsafe {
        file::query_directory_as(
            file_handle.as_u64(),
            file_information_class,
            pattern.as_deref(),
            flags,
            0,
            out,
            rq,
        )
    }
    .map_err(io_error_to_status)?;
    let iosb = IO_STATUS_BLOCK {
        Status: r.status,
        Information: r.information,
    };
    io_status_block.write_iosb(iosb)?;
    if let Some(ev) = ev_ref {
        // SAFETY: `ev` holds a live reference to `KEVENT`.
        unsafe { crate::kcore::wait::set_event_raw(ev.as_ptr(), 0) };
    }
    NtSuccess::from_status(r.status)
}

/// [`NtNotifyChangeDirectoryFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntnotifychangedirectoryfile).
#[allow(clippy::too_many_arguments)]
pub(crate) fn notify_change_directory_file(
    rq: &Requestor<'_>,
    file_handle: Handle,
    event: Handle,
    apc_routine: UserVa,
    apc_context: UserVa,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
    buffer: UserOutBuf<'_>,
    length: u32,
    completion_filter: u32,
    watch_tree: u8,
) -> NtResult {
    nt_notify_directory_common(
        rq,
        file_handle,
        event,
        apc_routine,
        apc_context,
        io_status_block,
        buffer,
        length,
        completion_filter,
        watch_tree,
        1, // DirectoryNotifyInformation
    )
}

/// [`NtNotifyChangeDirectoryFileEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntnotifychangedirectoryfileex).
#[allow(clippy::too_many_arguments)]
pub(crate) fn notify_change_directory_file_ex(
    rq: &Requestor<'_>,
    file_handle: Handle,
    event: Handle,
    apc_routine: UserVa,
    apc_context: UserVa,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
    buffer: UserOutBuf<'_>,
    length: u32,
    completion_filter: u32,
    watch_tree: u8,
    directory_notify_information_class: u32,
) -> NtResult {
    nt_notify_directory_common(
        rq,
        file_handle,
        event,
        apc_routine,
        apc_context,
        io_status_block,
        buffer,
        length,
        completion_filter,
        watch_tree,
        directory_notify_information_class,
    )
}

/// Shared implementation of `notify_change_directory_file` / `notify_change_directory_file_ex`.
#[allow(clippy::too_many_arguments)]
fn nt_notify_directory_common(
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
    info_class: u32,
) -> NtResult {
    io_status_block.probe_write(1)?;
    let out = file::Buffer::from_user_out(buffer)?;
    let h = file_handle.as_u64();
    let is_async = file::reference_file_for_io(h, rq, file::Needs::All(0)).is_ok_and(|(fo, _)| {
        // SAFETY: `fo` keeps `FILE_OBJECT` alive.
        unsafe {
            ((*fo.as_ptr())
                .Flags
                .load(core::sync::atomic::Ordering::Acquire)
                & FO_SYNCHRONOUS_IO)
                == 0
        }
    });
    if is_async {
        let cp = crate::process::process::CurrentProcess::get()
            .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
        let ev_opt = (!event.is_null()).then_some(event.as_u64());
        // SAFETY: `io_status_block` and `out` satisfy `rq`; async path probes user pointers.
        return unsafe {
            file::notify_directory_async(
                h,
                ev_opt,
                apc_routine.addr(),
                apc_context.addr(),
                io_status_block.into_deferred_iosb(&cp),
                out,
                completion_filter,
                watch_tree != 0,
                info_class,
                rq,
            )
        };
    }
    let ev_ref = prepare_io_event(rq, event)?;
    // SAFETY: `out` satisfies `rq`.
    let r = unsafe {
        file::notify_directory_as(h, completion_filter, watch_tree != 0, info_class, out, rq)
    }
    .map_err(io_error_to_status)?;
    let iosb = IO_STATUS_BLOCK {
        Status: r.status,
        Information: r.information,
    };
    io_status_block.write_iosb(iosb)?;
    if let Some(ev) = ev_ref {
        // SAFETY: `ev` holds a live reference to `KEVENT`.
        unsafe { crate::kcore::wait::set_event_raw(ev.as_ptr(), 0) };
    }
    NtSuccess::from_status(r.status)
}

/// [`NtFlushBuffersFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwflushbuffersfile).
pub(crate) fn flush_buffers_file(
    rq: &Requestor<'_>,
    file_handle: Handle,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
) -> NtResult {
    io_status_block.probe_write(1)?;
    let r = file::flush_as(file_handle.as_u64(), rq).map_err(io_error_to_status)?;
    let iosb = IO_STATUS_BLOCK {
        Status: r.status,
        Information: r.information,
    };
    io_status_block.write_iosb(iosb)?;
    NtSuccess::from_status(r.status)
}

/// [`NtFlushBuffersFileEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntflushbuffersfileex).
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

/// [`NtQueryFullAttributesFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwqueryfullattributesfile):
/// query `FILE_NETWORK_OPEN_INFORMATION` (56 bytes) for `object_attributes`.
pub(crate) fn query_full_attributes_file(
    rq: &Requestor<'_>,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    mut file_information: UserOutBuf<'_>,
) -> NtResult {
    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x20;
    const FILE_NETWORK_OPEN_INFORMATION: u32 = 34;
    let oa = object_attributes
        .capture_oa()?
        .ok_or(STATUS_INVALID_PARAMETER)?;
    let root = oa.root();
    let oa_attrs = oa.attributes();
    let name = oa.into_name().unwrap_or_default();
    let req = OpenRequest {
        name: "",
        root: (!root.is_null()).then_some(root as u64),
        desired_access: FILE_READ_ATTRIBUTES,
        share_access: 0x7,
        create_options: FILE_SYNCHRONOUS_IO_NONALERT,
        disposition: FILE_OPEN,
        kind: Kind::File,
    };
    let extra = Extra {
        file_attributes: 0,
        allocation_size: 0,
        location_flags: if oa_attrs & OBJ_CASE_INSENSITIVE == 0
            && !crate::registry::ob_case_insensitive()
        {
            SL_CASE_SENSITIVE
        } else {
            0
        },
        inherit: false,
        process_handle: false,
        ..Extra::default()
    };
    // Open directly as an `ObRef` without inserting a transient handle into the
    // caller's user handle table.
    let (ob, _, _) = file::open_object_as(&req, &name, &extra, rq)?;
    let mut net_info = [0u8; 56];
    // SAFETY: `ob` holds a live reference to the opened `FILE_OBJECT`.
    let q = unsafe {
        file::query_information_object(ob.cast(), FILE_NETWORK_OPEN_INFORMATION, &mut net_info)
    };
    drop(ob);
    let r = q.map_err(io_error_to_status)?;
    if nt_success(r.status) {
        file_information.copy_from_slice(&net_info)?;
        Ok(NtSuccess::SUCCESS)
    } else {
        NtSuccess::from_status(r.status)
    }
}

/// [`NtDeleteFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntdeletefile).
pub(crate) fn delete_file(
    rq: &Requestor<'_>,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
) -> NtResult {
    const DELETE_ACCESS: u32 = 0x0001_0000;
    const FILE_DELETE_ON_CLOSE: u32 = 0x0000_1000;
    const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x20;
    let oa = object_attributes
        .capture_oa()?
        .ok_or(STATUS_INVALID_PARAMETER)?;
    let root = oa.root();
    let oa_attrs = oa.attributes();
    let name = oa.into_name().unwrap_or_default();
    let req = OpenRequest {
        name: "",
        root: (!root.is_null()).then_some(root as u64),
        desired_access: DELETE_ACCESS,
        share_access: 0x7,
        create_options: FILE_DELETE_ON_CLOSE | FILE_SYNCHRONOUS_IO_NONALERT,
        disposition: FILE_OPEN,
        kind: Kind::File,
    };
    let extra = Extra {
        file_attributes: 0,
        allocation_size: 0,
        location_flags: if oa_attrs & OBJ_CASE_INSENSITIVE == 0
            && !crate::registry::ob_case_insensitive()
        {
            SL_CASE_SENSITIVE
        } else {
            0
        },
        inherit: false,
        process_handle: false,
        ..Extra::default()
    };
    // Open directly as an `ObRef` with `FILE_DELETE_ON_CLOSE` and drop it:
    // because `FO_HANDLE_CREATED` is never set, `file::deleted` sends
    // `IRP_MJ_CLEANUP` + `IRP_MJ_CLOSE` without exposing a user handle.
    let (ob, _, _) = file::open_object_as(&req, &name, &extra, rq)?;
    drop(ob);
    Ok(NtSuccess::SUCCESS)
}

/// [`NtCancelIoFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntcanceliofile):
/// cancel all in-flight asynchronous I/O requests issued by the calling thread
/// on `file_handle`.
pub(crate) fn cancel_io_file(
    rq: &Requestor<'_>,
    file_handle: Handle,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
) -> NtResult {
    let held = crate::object::handle::lookup::<
        nk_ntabi::io::FILE_OBJECT,
        crate::object::handle::NoAccess,
    >(file_handle, rq)?;
    let cur_thread = crate::kcore::pcr::current_thread().addr();
    // SAFETY: `held` keeps `FILE_OBJECT` alive.
    let _ = unsafe { super::irp::cancel_async_irps(held.as_ptr(), Some(cur_thread), None) };
    let iosb = IO_STATUS_BLOCK {
        Status: STATUS_SUCCESS,
        Information: 0,
    };
    io_status_block.write_iosb(iosb)?;
    Ok(NtSuccess::SUCCESS)
}

/// [`NtCancelIoFileEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntcanceliofileex):
/// cancel in-flight asynchronous I/O requests on `file_handle` across all
/// threads (or matching `io_request_to_cancel` when non-null).
pub(crate) fn cancel_io_file_ex(
    rq: &Requestor<'_>,
    file_handle: Handle,
    io_request_to_cancel: UserVa,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
) -> NtResult {
    let held = crate::object::handle::lookup::<
        nk_ntabi::io::FILE_OBJECT,
        crate::object::handle::NoAccess,
    >(file_handle, rq)?;
    let filter = (!io_request_to_cancel.is_null()).then_some(io_request_to_cancel.addr());
    // SAFETY: `held` keeps `FILE_OBJECT` alive.
    let cancelled = unsafe { super::irp::cancel_async_irps(held.as_ptr(), None, filter) };
    let status = if cancelled == 0 {
        STATUS_NOT_FOUND
    } else {
        STATUS_SUCCESS
    };
    let iosb = IO_STATUS_BLOCK {
        Status: status,
        Information: 0,
    };
    io_status_block.write_iosb(iosb)?;
    NtSuccess::from_status(status)
}

/// `NtCancelSynchronousIoFile`: cancel synchronous I/O requests pending on
/// `thread_handle` (optionally filtered by `io_request_to_cancel`), returning
/// `STATUS_SUCCESS` if any request was cancelled or `STATUS_NOT_FOUND`.
pub(crate) fn cancel_synchronous_io_file(
    rq: &Requestor<'_>,
    thread_handle: Handle,
    io_request_to_cancel: UserVa,
    io_status_block: UserOut<'_, IO_STATUS_BLOCK>,
) -> NtResult {
    let thread_ref = crate::object::handle::lookup::<
        crate::kcore::thread::Thread,
        crate::kcore::thread::ThreadTerminate,
    >(thread_handle, rq)?
    .into_inner();
    let iosb_filter = (!io_request_to_cancel.is_null()).then_some(io_request_to_cancel.addr());
    // SAFETY: `thread_ref` keeps the target `Thread` alive across cancellation.
    let cancelled =
        unsafe { super::irp::cancel_synchronous_irps(thread_ref.as_ptr(), iosb_filter) };
    let status = if cancelled > 0 {
        STATUS_SUCCESS
    } else {
        STATUS_NOT_FOUND
    };
    let iosb = IO_STATUS_BLOCK {
        Status: status,
        Information: 0,
    };
    io_status_block.write_iosb(iosb)?;
    NtSuccess::from_status(status)
}

/// [`NtCreateNamedPipeFile`](https://learn.microsoft.com/en-us/windows/win32/devnotes/ntcreatenamedpipefile):
/// create a named pipe instance via `IRP_MJ_CREATE_NAMED_PIPE`.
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
        .ok_or(STATUS_INVALID_PARAMETER)?;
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
    let root = oa.root();
    let oa_attrs = oa.attributes();
    let qos = oa.qos();
    let name = oa.into_name().unwrap_or_default();
    let mut location_flags = 0;
    if oa_attrs & OBJ_CASE_INSENSITIVE == 0 && !crate::registry::ob_case_insensitive() {
        location_flags |= SL_CASE_SENSITIVE;
    }
    if oa_attrs & OBJ_FORCE_ACCESS_CHECK != 0 {
        location_flags |= SL_FORCE_ACCESS_CHECK;
    }
    let req = OpenRequest {
        name: "",
        root: (!root.is_null()).then_some(root as u64),
        desired_access,
        share_access,
        create_options,
        disposition: create_disposition,
        kind: Kind::NamedPipe(pipe_params),
    };
    let extra = Extra {
        file_attributes: 0,
        allocation_size: 0,
        location_flags,
        inherit: oa_attrs & OBJ_INHERIT != 0,
        process_handle: oa_attrs & OBJ_KERNEL_HANDLE == 0,
        force_kernel_handle: false,
        ea_buffer: None,
        qos,
        driver_ctx: super::file::DriverCreateContext::EMPTY,
    };
    let (pending, result) = file::open_pending_as(&req, &name, &extra, rq)?;
    let iosb = IO_STATUS_BLOCK {
        Status: result.status,
        Information: result.information,
    };
    file_handle
        .write(pending.handle())
        .and_then(|()| io_status_block.write_iosb(iosb))?;
    pending.publish()?;
    NtSuccess::from_status(result.status)
}

/// [`NtLockFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntlockfile):
/// byte-range lock via `IRP_MJ_LOCK_CONTROL` / `IRP_MN_LOCK`.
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
    let ev_ref = prepare_io_event(rq, event)?;
    let mut flags = 0u8;
    if fail_immediately != 0 {
        flags |= SL_FAIL_IMMEDIATELY;
    }
    if exclusive_lock != 0 {
        flags |= SL_EXCLUSIVE_LOCK;
    }
    let r = file::lock_control_as(file_handle.as_u64(), IRP_MN_LOCK, flags, off, len, key, rq)
        .map_err(io_error_to_status)?;
    let iosb = IO_STATUS_BLOCK {
        Status: r.status,
        Information: r.information,
    };
    io_status_block.write_iosb(iosb)?;
    if let Some(ev) = ev_ref {
        // SAFETY: `ev` holds a live reference to `KEVENT`.
        unsafe { crate::kcore::wait::set_event_raw(ev.as_ptr(), 0) };
    }
    NtSuccess::from_status(r.status)
}

/// [`NtUnlockFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntunlockfile):
/// release a byte-range lock via `IRP_MJ_LOCK_CONTROL` / `IRP_MN_UNLOCK_SINGLE`.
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
    let r = file::lock_control_as(
        file_handle.as_u64(),
        IRP_MN_UNLOCK_SINGLE,
        0,
        off,
        len,
        key,
        rq,
    )
    .map_err(io_error_to_status)?;
    let iosb = IO_STATUS_BLOCK {
        Status: r.status,
        Information: r.information,
    };
    io_status_block.write_iosb(iosb)?;
    NtSuccess::from_status(r.status)
}

/// [`NtQueryEaFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntqueryeafile):
/// query extended attributes on `file_handle` (`IRP_MJ_QUERY_EA`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn query_ea_file(
    _rq: &Requestor<'_>,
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
    let r = file::query_ea_as(
        file_handle.as_u64(),
        buffer,
        return_single_entry != 0,
        captured_list.as_deref(),
        index,
        restart_scan != 0,
    )
    .map_err(io_error_to_status)?;
    let iosb = IO_STATUS_BLOCK {
        Status: r.status,
        Information: r.information,
    };
    io_status_block.write_iosb(iosb)?;
    NtSuccess::from_status(r.status)
}

/// [`NtSetEaFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntseteafile):
/// validate and set extended attributes on `file_handle` (`IRP_MJ_SET_EA`).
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
            Status: status,
            Information: err_off,
        };
        io_status_block.write_iosb(iosb).ok();
        return Err(status.into());
    }
    let r =
        file::set_ea_captured(file_handle.as_u64(), &captured, rq).map_err(io_error_to_status)?;
    let iosb = IO_STATUS_BLOCK {
        Status: r.status,
        Information: r.information,
    };
    io_status_block.write_iosb(iosb)?;
    NtSuccess::from_status(r.status)
}

/// [`NtQueryQuotaInformationFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntqueryquotainformationfile):
/// query quota entries on `file_handle` (`IRP_MJ_QUERY_QUOTA`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn query_quota_information_file(
    _rq: &Requestor<'_>,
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
    let r = file::query_quota_as(
        file_handle.as_u64(),
        buffer,
        return_single_entry != 0,
        captured_sids.as_deref(),
        captured_start.as_deref(),
        restart_scan != 0,
    )
    .map_err(io_error_to_status)?;
    let iosb = IO_STATUS_BLOCK {
        Status: r.status,
        Information: r.information,
    };
    io_status_block.write_iosb(iosb)?;
    NtSuccess::from_status(r.status)
}

/// [`NtSetQuotaInformationFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntsetquotainformationfile):
/// validate and apply quota entries on `file_handle` (`IRP_MJ_SET_QUOTA`).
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
            Status: status,
            Information: off,
        };
        io_status_block.write_iosb(iosb).ok();
        return Err(status.into());
    }
    let r = file::set_quota_captured(file_handle.as_u64(), &captured, rq)
        .map_err(io_error_to_status)?;
    let iosb = IO_STATUS_BLOCK {
        Status: r.status,
        Information: r.information,
    };
    io_status_block.write_iosb(iosb)?;
    NtSuccess::from_status(r.status)
}

/// Shared scatter-read / gather-write implementation for `read_file_scatter`
/// and `write_file_gather`. Validates offsets across the full transfer range
/// before dispatch and routes the request through a single scatter/gather MDL
/// IRP with full event, APC, and IOCP completion semantics.
#[allow(clippy::too_many_arguments)]
fn scatter_gather_io(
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
        .ok_or(STATUS_INVALID_PARAMETER)?;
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
        if seg == 0 || (seg & (PAGE - 1)) != 0 {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
        }
        segs.push(seg);
    }
    let cp = crate::process::process::CurrentProcess::get()
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
    let h = file_handle.as_u64();
    let ev_opt = (!event.is_null()).then_some(event.as_u64());
    // SAFETY: handle access, full-range offset overflow, and segment probes
    // are validated before dispatch; single IRP handles event/APC/IOCP.
    unsafe {
        file::transfer_scatter_gather_async(
            h,
            major,
            ev_opt,
            apc_routine.addr(),
            apc_context.addr(),
            io_status_block.into_deferred_iosb(&cp),
            &segs,
            total_len,
            base_off,
            rq,
        )
    }
}

/// `NtReadFileScatter`: scatter-read pages from `file_handle` into `segment_array`.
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
    scatter_gather_io(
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

/// `NtWriteFileGather`: gather-write pages from `segment_array` into `file_handle`.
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
    scatter_gather_io(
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
