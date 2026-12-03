//! `ZwCreateFile` and `ZwOpenFile`: a driver opens a name. The open
//! itself is the requestor's ([`file::open_as`]); here the driver's
//! arguments are read and its results written.
//!
//! Windows checks the parameters of a create only for a user-mode
//! caller, or when a kernel-mode caller asks for it
//! (`IO_CHECK_CREATE_PARAMETERS` of `IoCreateFile`): a driver's share
//! access, disposition and options go to the device's driver as they
//! are, and so they do here.

#![allow(non_snake_case)]

use super::file::{self, Extra, Kind, OpenRequest};
use crate::ob::handle::OBJ_KERNEL_HANDLE;
use crate::svc::capture::{self, CallerIn, CallerInBuf, CallerOut, CallerOutBuf};
use core::ffi::c_void;
use nk_ntabi::io::*;
use nk_ntabi::ob::{
    Handle, OBJ_CASE_INSENSITIVE, OBJ_FORCE_ACCESS_CHECK, OBJ_INHERIT, OBJECT_ATTRIBUTES,
};
use nk_ntabi::status::*;

/// Shared create path used by `create_file`, `IoCreateFileEx`, and
/// `IoCreateFileSpecifyDeviceObjectHint`.
#[allow(clippy::too_many_arguments)]
fn create_file_inner(
    file_handle: CallerOut<Handle>,
    desired_access: u32,
    object_attributes: CallerIn<OBJECT_ATTRIBUTES>,
    io_status_block: CallerOut<IO_STATUS_BLOCK>,
    allocation_size: CallerIn<i64>,
    file_attributes: u32,
    share_access: u32,
    create_disposition: u32,
    create_options: u32,
    ea_buffer: CallerInBuf,
    ea_length: u32,
    kind: Kind,
    extra_location_flags: u8,
    ecp_list: usize,
    device_object_hint: usize,
    txn_parameters: usize,
) -> NTSTATUS {
    let mode = file_handle.mode();
    let Some(oa) = (match object_attributes.capture_oa() {
        Ok(oa) => oa,
        Err(status) => return status,
    }) else {
        return STATUS_INVALID_PARAMETER;
    };
    let allocation_size = match allocation_size.read_opt() {
        Ok(v) => v.unwrap_or(0),
        Err(status) => return status,
    };
    const MAX_EA_LENGTH: u32 = 64 * 1024;
    let ea_data = if !ea_buffer.is_null() && ea_length != 0 {
        if ea_length > MAX_EA_LENGTH {
            return STATUS_EA_TOO_LARGE;
        }
        let raw = match ea_buffer.capture_bytes(ea_length as usize) {
            Ok(b) => b,
            Err(status) => return status,
        };
        if let Err((status, _)) = file::validate_ea_buffer(&raw) {
            return status;
        }
        Some(raw)
    } else {
        None
    };
    let root = oa.root;
    let name = oa.name.unwrap_or_default();
    let attributes = oa.attributes;
    let mut location_flags = extra_location_flags;
    if attributes & OBJ_CASE_INSENSITIVE == 0 && !crate::cm::ob_case_insensitive() {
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
        requestor_mode: mode,
    };
    let extra = Extra {
        file_attributes: file_attributes as u16,
        allocation_size,
        location_flags,
        inherit: attributes & OBJ_INHERIT != 0,
        process_handle: attributes & OBJ_KERNEL_HANDLE == 0,
        ea_buffer: ea_data,
        qos: oa.qos,
        ecp_list,
        device_object_hint,
        txn_parameters,
    };
    match file::open_as(&request, &name, &extra) {
        Ok((handle, result)) => {
            let iosb = IO_STATUS_BLOCK {
                Status: result.status,
                Information: result.information,
            };
            let write = file_handle
                .write(Handle::from_u64(handle))
                .and_then(|()| io_status_block.write_iosb(iosb));
            if let Err(status) = write {
                let _ = crate::ob::handle::close(handle);
                return status;
            }
            result.status
        }
        Err(status) => {
            if crate::kd::trace_miss() {
                let s = alloc::string::String::from_utf16_lossy(&name);
                kprintln!("file-miss: NtCreateFile({s:?}) -> {status:#x}");
            }
            status
        }
    }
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
pub fn create_file(
    file_handle: CallerOut<Handle>,
    desired_access: u32,
    object_attributes: CallerIn<OBJECT_ATTRIBUTES>,
    io_status_block: CallerOut<IO_STATUS_BLOCK>,
    allocation_size: CallerIn<i64>,
    file_attributes: u32,
    share_access: u32,
    create_disposition: u32,
    create_options: u32,
    ea_buffer: CallerInBuf,
    ea_length: u32,
) -> NTSTATUS {
    create_file_inner(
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
        0,
        0,
        0,
    )
}

/// [`ZwOpenFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwopenfile):
/// [`ZwCreateFile`] for what exists already (`FILE_OPEN`), with no
/// attributes, allocation size or extended attributes, as Windows'
/// own routine calls the common one.
pub fn open_file(
    file_handle: CallerOut<Handle>,
    desired_access: u32,
    object_attributes: CallerIn<OBJECT_ATTRIBUTES>,
    io_status_block: CallerOut<IO_STATUS_BLOCK>,
    share_access: u32,
    open_options: u32,
) -> NTSTATUS {
    let mode = file_handle.mode();
    create_file(
        file_handle,
        desired_access,
        object_attributes,
        io_status_block,
        CallerIn::null(mode),
        0,
        share_access,
        FILE_OPEN,
        open_options,
        CallerInBuf::null(mode),
        0,
    )
}

/// Validate and reset an optional caller event handle (`EVENT_MODIFY_STATE`)
/// before dispatching a file I/O request, returning the held `ObRef` so the
/// completion path can signal it safely.
fn prepare_io_event(event: Handle, mode: i8) -> Result<Option<crate::ob::object::ObRef>, NTSTATUS> {
    const EVENT_MODIFY_STATE: u32 = 0x0002;
    if event.is_null() {
        return Ok(None);
    }
    // Strip bit 0 (suppress-IOCP flag) when resolving the event handle (IO-2).
    let (ev, _) = crate::ob::handle::reference_for(
        event.as_u64() & !1,
        Some(&raw const crate::ob::object::EVENT_TYPE),
        EVENT_MODIFY_STATE,
        crate::svc::capture::handle_mode(mode),
    )?;
    // SAFETY: `ev` holds a live reference to an `EVENT_TYPE` object (`KEVENT`).
    unsafe { crate::ke::wait::KeResetEvent(ev.body().cast()) };
    Ok(Some(ev))
}

/// RAII guard holding `FO_SYNCHRONOUS_IO` per-file serialization lock across a
/// synchronous `NtReadFile` / `NtWriteFile` call, reusing the already-resolved
/// `FILE_OBJECT` without re-looking up the handle (IO-6).
struct SyncFileLock {
    file: *mut nk_ntabi::io::FILE_OBJECT,
}

impl SyncFileLock {
    /// Acquire `file`'s synchronous serialization lock if `FO_SYNCHRONOUS_IO`
    /// is set, taking one OB reference on `file` until drop.
    ///
    /// # Safety
    /// `file` is a live referenced `FILE_OBJECT`.
    unsafe fn acquire_for(
        file: *mut nk_ntabi::io::FILE_OBJECT,
        mode: i8,
    ) -> Result<Option<Self>, NTSTATUS> {
        // SAFETY: per the contract.
        let sync = unsafe { (*file).Flags & FO_SYNCHRONOUS_IO != 0 };
        if !sync {
            return Ok(None);
        }
        // SAFETY: `file` is a live `FILE_OBJECT`; take a ref held until drop.
        unsafe { crate::ob::object::reference(file.cast()) };
        // SAFETY: `file` is referenced above.
        let st = unsafe { file::acquire_file_lock(file, mode) };
        if st != STATUS_SUCCESS {
            // SAFETY: release reference on acquire failure/alert.
            unsafe { crate::ob::object::dereference(file.cast()) };
            return Err(st);
        }
        Ok(Some(Self { file }))
    }
}

impl Drop for SyncFileLock {
    fn drop(&mut self) {
        // SAFETY: `self.file` is kept alive by the OB ref taken in `acquire_for`.
        unsafe {
            file::release_file_lock(self.file);
            crate::ob::object::dereference(self.file.cast());
        }
    }
}

/// Shared implementation of [`read_file`] and [`write_file`] (ARCH-5, IO-6):
/// resolves `file_handle` exactly once, validates `byte_offset`, and dispatches
/// through either the async or synchronous unified transfer pipeline.
#[allow(clippy::too_many_arguments)]
fn nt_transfer_file(
    major: u8,
    file_handle: Handle,
    event: Handle,
    apc_routine: *const c_void,
    apc_context: *mut c_void,
    io_status_block: CallerOut<IO_STATUS_BLOCK>,
    buffer_addr: usize,
    length: u32,
    byte_offset: CallerIn<i64>,
) -> NTSTATUS {
    const FILE_WRITE_TO_END_OF_FILE: i64 = -1;
    const FILE_USE_FILE_POINTER_POSITION: i64 = -2;
    let mode = io_status_block.mode();
    if let Err(st) = io_status_block.probe_write(1) {
        return st;
    }
    let off = match byte_offset.read_opt() {
        Ok(None) | Ok(Some(FILE_USE_FILE_POINTER_POSITION)) => None,
        Ok(Some(FILE_WRITE_TO_END_OF_FILE)) if major == IRP_MJ_WRITE => {
            Some(FILE_WRITE_TO_END_OF_FILE)
        }
        Ok(Some(v)) if v < 0 => return STATUS_INVALID_PARAMETER,
        Ok(Some(v)) => Some(v),
        Err(st) => return st,
    };
    let (file_ref, granted) = match file::reference_file_for_io(
        file_handle.as_u64(),
        mode,
        file::transfer_needs(major),
    ) {
        Ok(found) => found,
        Err(st) => return st,
    };
    let fo = file_ref.as_ptr();
    // SAFETY: `file_ref` keeps `fo` alive.
    let is_sync = unsafe { (*fo).Flags & FO_SYNCHRONOUS_IO != 0 };
    let buf = file::Buffer {
        address: buffer_addr,
        len: length as usize,
    };
    if !is_sync {
        let ev_opt = (!event.is_null()).then_some(event.as_u64());
        // SAFETY: `io_status_block` and `buf` satisfy `mode`; consumes `file_ref`.
        return match unsafe {
            file::transfer_referenced_async(
                file_ref,
                granted,
                major,
                buf,
                off,
                mode,
                file::AsyncCompletion {
                    event_handle: ev_opt,
                    apc_routine: apc_routine.expose_provenance(),
                    apc_context: apc_context.expose_provenance(),
                    iosb: io_status_block.as_raw(),
                },
            )
        } {
            Ok(st) | Err(st) => st,
        };
    }
    // SAFETY: `file_ref` keeps `fo` alive while acquiring its sync lock.
    let _sync_lock = match unsafe { SyncFileLock::acquire_for(fo, mode) } {
        Ok(g) => g,
        Err(st) => return st,
    };
    let ev_ref = match prepare_io_event(event, mode) {
        Ok(e) => e,
        Err(st) => return st,
    };
    // SAFETY: `buf` satisfies `mode`; consumes `file_ref`.
    let res = unsafe {
        file::transfer_referenced_sync(
            file_ref,
            granted,
            major,
            buf,
            off,
            mode,
            io_status_block.as_raw().addr(),
        )
    };
    match res {
        Ok(r) => {
            let iosb = IO_STATUS_BLOCK {
                Status: r.status,
                Information: r.information,
            };
            if let Err(st) = io_status_block.write_iosb(iosb) {
                return st;
            }
            if let Some(ev) = ev_ref {
                // SAFETY: `ev` holds a live reference to `KEVENT`.
                unsafe { crate::ke::wait::KeSetEvent(ev.body().cast(), 0, 0) };
            }
            r.status
        }
        Err(e) => e.status(),
    }
}

/// [`NtReadFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwreadfile):
/// read up to `length` bytes from `file_handle` at `byte_offset` (or the
/// file's current byte offset if null or `FILE_USE_FILE_POINTER_POSITION`).
#[allow(clippy::too_many_arguments)]
pub fn read_file(
    file_handle: Handle,
    event: Handle,
    apc_routine: *const c_void,
    apc_context: *mut c_void,
    io_status_block: CallerOut<IO_STATUS_BLOCK>,
    buffer: CallerOutBuf,
    length: u32,
    byte_offset: CallerIn<i64>,
    _key: CallerIn<u32>,
) -> NTSTATUS {
    nt_transfer_file(
        IRP_MJ_READ,
        file_handle,
        event,
        apc_routine,
        apc_context,
        io_status_block,
        buffer.addr(),
        length,
        byte_offset,
    )
}

/// `NtQueryAttributesFile`: query `FILE_BASIC_INFORMATION` (40 bytes) for the
/// file named by `object_attributes`.
pub fn query_attributes_file(
    object_attributes: CallerIn<OBJECT_ATTRIBUTES>,
    file_information: CallerOutBuf,
) -> NTSTATUS {
    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x20;
    let mode = object_attributes.mode();
    let Some(oa) = (match object_attributes.capture_oa() {
        Ok(oa) => oa,
        Err(st) => return st,
    }) else {
        return STATUS_INVALID_PARAMETER;
    };
    let name = oa.name.unwrap_or_default();
    let req = OpenRequest {
        name: "",
        root: (!oa.root.is_null()).then_some(oa.root as u64),
        desired_access: FILE_READ_ATTRIBUTES,
        share_access: 0x7,
        create_options: FILE_SYNCHRONOUS_IO_NONALERT,
        disposition: FILE_OPEN,
        kind: Kind::File,
        requestor_mode: mode,
    };
    let extra = Extra {
        file_attributes: 0,
        allocation_size: 0,
        location_flags: if oa.attributes & OBJ_CASE_INSENSITIVE == 0
            && !crate::cm::ob_case_insensitive()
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
    // caller's user handle table (IO-2).
    let (ob, _, _) = match file::open_object_as(&req, &name, &extra) {
        Ok(res) => res,
        Err(st) => return st,
    };
    let mut basic = [0u8; 40];
    // SAFETY: `ob` holds a live reference to the opened `FILE_OBJECT`.
    let q = unsafe { file::query_information_object(ob.cast(), 4, &mut basic) };
    drop(ob);
    match q {
        Ok(r) if nt_success(r.status) => match file_information.copy_from_slice(&basic) {
            Ok(()) => STATUS_SUCCESS,
            Err(st) => st,
        },
        Ok(r) => r.status,
        Err(e) => e.status(),
    }
}

/// [`NtWriteFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwwritefile):
/// write `length` bytes from `buffer` to `file_handle` at `byte_offset` (or
/// the file's current byte offset if null).
#[allow(clippy::too_many_arguments)]
pub fn write_file(
    file_handle: Handle,
    event: Handle,
    apc_routine: *const c_void,
    apc_context: *mut c_void,
    io_status_block: CallerOut<IO_STATUS_BLOCK>,
    buffer: CallerInBuf,
    length: u32,
    byte_offset: CallerIn<i64>,
    _key: CallerIn<u32>,
) -> NTSTATUS {
    nt_transfer_file(
        IRP_MJ_WRITE,
        file_handle,
        event,
        apc_routine,
        apc_context,
        io_status_block,
        buffer.addr(),
        length,
        byte_offset,
    )
}

/// [`NtQueryVolumeInformationFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntqueryvolumeinformationfile).
pub fn query_volume_information_file(
    file_handle: Handle,
    io_status_block: CallerOut<IO_STATUS_BLOCK>,
    fs_information: CallerOutBuf,
    length: u32,
    fs_information_class: u32,
) -> NTSTATUS {
    let mode = io_status_block.mode();
    if let Err(st) = io_status_block.probe_write(1) {
        return st;
    }
    let out = file::Buffer {
        address: fs_information.addr(),
        len: length as usize,
    };
    match file::query_volume_information_as(file_handle.as_u64(), fs_information_class, out, mode) {
        Ok(r) => {
            let iosb = IO_STATUS_BLOCK {
                Status: r.status,
                Information: r.information,
            };
            if let Err(st) = io_status_block.write_iosb(iosb) {
                return st;
            }
            r.status
        }
        Err(e) => io_error_to_status(e),
    }
}

/// [`NtSetVolumeInformationFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntsetvolumeinformationfile):
/// send `IRP_MJ_SET_VOLUME_INFORMATION` to set volume metadata.
pub fn set_volume_information_file(
    file_handle: Handle,
    io_status_block: CallerOut<IO_STATUS_BLOCK>,
    fs_information: CallerInBuf,
    length: u32,
    fs_information_class: u32,
) -> NTSTATUS {
    let mode = io_status_block.mode();
    if let Err(st) = io_status_block.probe_write(1) {
        return st;
    }
    let input = file::Buffer {
        address: fs_information.addr(),
        len: length as usize,
    };
    match file::set_volume_information_as(file_handle.as_u64(), fs_information_class, input, mode) {
        Ok(r) => {
            let iosb = IO_STATUS_BLOCK {
                Status: r.status,
                Information: r.information,
            };
            if let Err(st) = io_status_block.write_iosb(iosb) {
                return st;
            }
            r.status
        }
        Err(e) => io_error_to_status(e),
    }
}

/// [`IoCreateFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iocreatefile):
/// kernel-mode file/device open with optional internal flags.
///
/// # Safety
/// Pointer parameters must be valid for kernel mode.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn IoCreateFile(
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
    // SAFETY: per the contract.
    unsafe {
        IoCreateFileEx(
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
/// `Options`, and an optional `IO_DRIVER_CREATE_CONTEXT` (IO-9).
///
/// # Safety
/// As [`IoCreateFile`].
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn IoCreateFileEx(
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
            // SAFETY: caller supplies a readable `NAMED_PIPE_CREATE_PARAMETERS` (raw read, IO-9).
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
            // SAFETY: caller supplies a readable `MAILSLOT_CREATE_PARAMETERS` (raw read, IO-9).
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
    let (ecp_list, device_object_hint, txn_parameters) = if driver_context.is_null() {
        (0, 0, 0)
    } else {
        let ctx_ptr = driver_context.cast::<IO_DRIVER_CREATE_CONTEXT>();
        // SAFETY: driver-writable memory; read each field individually via raw
        // pointers without creating `&IO_DRIVER_CREATE_CONTEXT` (doc/UNSAFE.md, IO-9).
        let ctx_size = unsafe { (&raw const (*ctx_ptr).Size).read_unaligned() };
        if (ctx_size as usize) < size_of::<IO_DRIVER_CREATE_CONTEXT>() {
            return STATUS_INVALID_PARAMETER;
        }
        // SAFETY: `Size` verified above; read fields via raw pointers.
        let (ecp, hint, txn) = unsafe {
            (
                (&raw const (*ctx_ptr).ExtraCreateParameter).read_unaligned(),
                (&raw const (*ctx_ptr).DeviceObjectHint).read_unaligned(),
                (&raw const (*ctx_ptr).TxnParameters).read_unaligned(),
            )
        };
        (
            ecp.expose_provenance(),
            hint.expose_provenance(),
            txn.expose_provenance(),
        )
    };
    // SAFETY: per the contract; all pointers satisfy `KERNEL_MODE`.
    let (fh, oa, iosb, alloc_sz, ea) = unsafe {
        (
            CallerOut::new(file_handle, KERNEL_MODE),
            CallerIn::new(object_attributes, KERNEL_MODE),
            CallerOut::new(io_status_block, KERNEL_MODE),
            CallerIn::new(allocation_size, KERNEL_MODE),
            CallerInBuf::new(ea_buffer, ea_length as usize, KERNEL_MODE),
        )
    };
    create_file_inner(
        fh,
        desired_access,
        oa,
        iosb,
        alloc_sz,
        file_attributes,
        share_access,
        disposition,
        create_options,
        ea,
        ea_length,
        kind,
        extra_sl,
        ecp_list,
        device_object_hint,
        txn_parameters,
    )
}

/// [`IoCreateFileSpecifyDeviceObjectHint`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iocreatefilespecifydeviceobjecthint):
/// create/open a file specifying an explicit `device_object_hint`.
///
/// # Safety
/// Pointer parameters must be valid for kernel mode.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn IoCreateFileSpecifyDeviceObjectHint(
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
    let mut ctx = IO_DRIVER_CREATE_CONTEXT {
        Size: size_of::<IO_DRIVER_CREATE_CONTEXT>() as i16,
        _pad: [0; 6],
        ExtraCreateParameter: core::ptr::null_mut(),
        DeviceObjectHint: device_object.cast(),
        TxnParameters: core::ptr::null_mut(),
        SiloContext: core::ptr::null_mut(),
    };
    // SAFETY: per caller contract.
    unsafe {
        IoCreateFileEx(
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
pub unsafe extern "C" fn IoQueryInformationByName(
    object_attributes: *const OBJECT_ATTRIBUTES,
    io_status_block: *mut IO_STATUS_BLOCK,
    file_information: *mut u8,
    length: u32,
    file_information_class: u32,
    _driver_context: *mut c_void,
) -> NTSTATUS {
    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    const FILE_SHARE_VALID_FLAGS: u32 = 0x7;
    let mut handle = Handle::NULL;
    let mut iosb = IO_STATUS_BLOCK {
        Status: 0,
        Information: 0,
    };
    // SAFETY: per the contract.
    let open_st = unsafe {
        ZwOpenFile(
            &raw mut handle,
            FILE_READ_ATTRIBUTES,
            object_attributes,
            &raw mut iosb,
            FILE_SHARE_VALID_FLAGS,
            0,
        )
    };
    if !nt_success(open_st) {
        if !io_status_block.is_null() {
            // SAFETY: per the contract.
            unsafe { io_status_block.write_unaligned(iosb) };
        }
        return open_st;
    }
    // SAFETY: `handle` is an open kernel handle; per contract for caller pointers.
    let query_st = unsafe {
        crate::svc::zw::ZwQueryInformationFile(
            handle,
            io_status_block,
            file_information,
            length,
            file_information_class,
        )
    };
    let _ = crate::ob::handle::close(handle.as_u64());
    query_st
}

fn io_error_to_status(e: file::IoError) -> NTSTATUS {
    e.status()
}

/// Common implementation of `device_io_control_file` and `fs_control_file`.
#[allow(clippy::too_many_arguments)]
fn nt_control_file(
    is_fsctl: bool,
    file_handle: Handle,
    event: Handle,
    apc_routine: *const c_void,
    apc_context: *mut c_void,
    io_status_block: CallerOut<IO_STATUS_BLOCK>,
    control_code: u32,
    input_buffer: CallerInBuf,
    input_buffer_length: u32,
    output_buffer: CallerOutBuf,
    output_buffer_length: u32,
) -> NTSTATUS {
    let mode = io_status_block.mode();
    if let Err(st) = io_status_block.probe_write(1) {
        return st;
    }
    let h = file_handle.as_u64();
    let input = file::Buffer {
        address: input_buffer.addr(),
        len: input_buffer_length as usize,
    };
    let output = file::Buffer {
        address: output_buffer.addr(),
        len: output_buffer_length as usize,
    };
    let major = if is_fsctl {
        IRP_MJ_FILE_SYSTEM_CONTROL
    } else {
        IRP_MJ_DEVICE_CONTROL
    };
    // Resolve `file_handle` ONCE before trying Fast I/O or the IRP path to
    // eliminate double-lookup TOCTOU (IO-2).
    let (file_ref, granted) =
        match file::reference_file_for_io(h, mode, file::control_needs(control_code)) {
            Ok(found) => found,
            Err(st) => return st,
        };
    if !is_fsctl {
        let ev_opt = (!event.is_null()).then_some(event.as_u64());
        // SAFETY: `file_ref` holds a live `FILE_OBJECT`; buffers satisfy `mode`.
        match unsafe {
            file::try_fast_device_control(
                &file_ref,
                control_code,
                input,
                output,
                ev_opt,
                event.as_raw().expose_provenance(),
                apc_routine.expose_provenance(),
                apc_context.expose_provenance(),
                mode,
            )
        } {
            Ok(Some(r)) => {
                let iosb = IO_STATUS_BLOCK {
                    Status: r.status,
                    Information: r.information,
                };
                if let Err(st) = io_status_block.write_iosb(iosb) {
                    return st;
                }
                if crate::kd::trace_miss()
                    && !nk_ntabi::status::nt_success(r.status)
                    && r.status != STATUS_PENDING
                {
                    let pid = crate::ps::process::PsGetCurrentProcessId().addr();
                    kprintln!(
                        "ioctl-miss: pid={pid} fast code={control_code:#x} in={input_buffer_length} out={output_buffer_length} -> {:#x}",
                        r.status
                    );
                }
                return r.status;
            }
            Ok(None) => {}
            Err(st) => return st,
        }
    }
    let fo = file_ref.as_ptr();
    // SAFETY: `file_ref` keeps `fo` and its `DeviceObject` alive.
    let (is_sync, dev_ptr) = unsafe { ((*fo).Flags & FO_SYNCHRONOUS_IO != 0, (*fo).DeviceObject) };
    // Snapshot the driver name while `file_ref` is still held so `log_ioctl_miss`
    // never dereferences `dev_ptr` after `file_ref` is consumed.
    let trace_drv = if crate::kd::trace_miss() && !dev_ptr.is_null() {
        // SAFETY: `file_ref` keeps `dev_ptr` and its `DriverObject` alive.
        let d = unsafe { (*dev_ptr).DriverObject };
        if !d.is_null() {
            // SAFETY: `DriverName` is a valid kernel `UNICODE_STRING` (raw read avoids `&DRIVER_OBJECT` ref).
            let us = unsafe { (&raw const (*d).DriverName).read() };
            if !us.Buffer.is_null() && us.Length > 0 {
                // SAFETY: `Buffer` holds `Length / 2` UTF-16 code units.
                let units =
                    unsafe { core::slice::from_raw_parts(us.Buffer, usize::from(us.Length) / 2) };
                alloc::string::String::from_utf16_lossy(units)
            } else {
                alloc::string::String::new()
            }
        } else {
            alloc::string::String::new()
        }
    } else {
        alloc::string::String::new()
    };
    let log_ioctl_miss = |st: NTSTATUS| {
        if crate::kd::trace_miss() && !nk_ntabi::status::nt_success(st) && st != STATUS_PENDING {
            let pid = crate::ps::process::PsGetCurrentProcessId().addr();
            kprintln!(
                "ioctl-miss: pid={pid} drv=\"{trace_drv}\" code={control_code:#x} in={input_buffer_length} out={output_buffer_length} -> {st:#x}"
            );
        }
        st
    };
    if !is_sync {
        let ev_opt = (!event.is_null()).then_some(event.as_u64());
        // SAFETY: `io_status_block` and buffers satisfy `mode`; consumes `file_ref`.
        return log_ioctl_miss(
            match unsafe {
                file::control_referenced_async(
                    file_ref,
                    granted,
                    major,
                    control_code,
                    input,
                    output,
                    mode,
                    file::AsyncCompletion {
                        event_handle: ev_opt,
                        apc_routine: apc_routine.expose_provenance(),
                        apc_context: apc_context.expose_provenance(),
                        iosb: io_status_block.as_raw(),
                    },
                )
            } {
                Ok(st) | Err(st) => st,
            },
        );
    }
    // Serialize synchronous control I/O on `FileObject->Lock` BEFORE resetting
    // the caller's event (consistent with `nt_transfer_file` and Windows
    // `IopAcquireFileObjectLock`, `ARCH-C1`).
    // SAFETY: `file_ref` keeps `fo` alive while acquiring the lock.
    let _sync_lock = match unsafe { SyncFileLock::acquire_for(fo, mode) } {
        Ok(lock) => lock,
        Err(st) => return st,
    };
    let ev_ref = match prepare_io_event(event, mode) {
        Ok(e) => e,
        Err(st) => return st,
    };
    // SAFETY: buffers satisfy `mode`; consumes `file_ref`.
    let res = unsafe {
        file::control_referenced_sync(
            file_ref,
            granted,
            major,
            control_code,
            input,
            output,
            mode,
            io_status_block.as_raw().addr(),
        )
    };
    match res {
        Ok(r) => {
            let iosb = IO_STATUS_BLOCK {
                Status: r.status,
                Information: r.information,
            };
            if let Err(st) = io_status_block.write_iosb(iosb) {
                return st;
            }
            if let Some(ev) = ev_ref {
                // SAFETY: `ev` holds a live reference to `KEVENT`.
                unsafe { crate::ke::wait::KeSetEvent(ev.body().cast(), 0, 0) };
            }
            log_ioctl_miss(r.status)
        }
        Err(e) => log_ioctl_miss(e.status()),
    }
}

/// [`NtDeviceIoControlFile`](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntdeviceiocontrolfile).
#[allow(clippy::too_many_arguments)]
pub fn device_io_control_file(
    file_handle: Handle,
    event: Handle,
    apc_routine: *const c_void,
    apc_context: *mut c_void,
    io_status_block: CallerOut<IO_STATUS_BLOCK>,
    io_control_code: u32,
    input_buffer: CallerInBuf,
    input_buffer_length: u32,
    output_buffer: CallerOutBuf,
    output_buffer_length: u32,
) -> NTSTATUS {
    nt_control_file(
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
pub fn fs_control_file(
    file_handle: Handle,
    event: Handle,
    apc_routine: *const c_void,
    apc_context: *mut c_void,
    io_status_block: CallerOut<IO_STATUS_BLOCK>,
    fs_control_code: u32,
    input_buffer: CallerInBuf,
    input_buffer_length: u32,
    output_buffer: CallerOutBuf,
    output_buffer_length: u32,
) -> NTSTATUS {
    nt_control_file(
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
pub fn query_information_file(
    file_handle: Handle,
    io_status_block: CallerOut<IO_STATUS_BLOCK>,
    file_information: CallerOutBuf,
    length: u32,
    file_information_class: u32,
) -> NTSTATUS {
    const FILE_ACCESS_INFORMATION: u32 = 8;
    const FILE_POSITION_INFORMATION: u32 = 14;
    const FILE_MODE_INFORMATION: u32 = 16;
    const FILE_ALIGNMENT_INFORMATION: u32 = 17;

    let mode = io_status_block.mode();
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
        let (held, info) = match crate::ob::handle::reference_typed::<nk_ntabi::io::FILE_OBJECT>(
            file_handle,
            0,
            capture::handle_mode(mode),
        ) {
            Ok(found) => found,
            Err(st) => return st,
        };
        let fo = held.as_ptr();
        let mut small = [0u8; 8];
        let needed: usize = match file_information_class {
            FILE_ACCESS_INFORMATION => {
                small[..4].copy_from_slice(&info.granted.to_le_bytes());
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
                let flags = unsafe { (*fo).Flags };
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
                // SAFETY: `held` keeps `FILE_OBJECT` and its `DeviceObject` alive.
                let align = unsafe {
                    let dev = (*fo).DeviceObject;
                    if dev.is_null() {
                        0u32
                    } else {
                        (*dev).AlignmentRequirement
                    }
                };
                small[..4].copy_from_slice(&align.to_le_bytes());
                4
            }
            _ => unreachable!(),
        };
        if len < needed {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        if let Err(st) = file_information.copy_from_slice(&small[..needed]) {
            return st;
        }
        let iosb = IO_STATUS_BLOCK {
            Status: STATUS_SUCCESS,
            Information: needed,
        };
        if let Err(st) = io_status_block.write_iosb(iosb) {
            return st;
        }
        return STATUS_SUCCESS;
    }

    if let Err(st) = io_status_block.probe_write(1) {
        return st;
    }
    let out = file::Buffer {
        address: file_information.addr(),
        len,
    };
    // SAFETY: `out` satisfies `mode`; `query_information_as` validates handle first,
    // probes user buffer, and enforces bounded system-buffer allocation.
    match unsafe {
        file::query_information_as(file_handle.as_u64(), file_information_class, out, mode)
    } {
        Ok(r) => {
            let iosb = IO_STATUS_BLOCK {
                Status: r.status,
                Information: r.information,
            };
            if let Err(st) = io_status_block.write_iosb(iosb) {
                return st;
            }
            r.status
        }
        Err(e) => io_error_to_status(e),
    }
}

/// [`NtSetInformationFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwsetinformationfile).
pub fn set_information_file(
    file_handle: Handle,
    io_status_block: CallerOut<IO_STATUS_BLOCK>,
    file_information: CallerInBuf,
    length: u32,
    file_information_class: u32,
) -> NTSTATUS {
    const FILE_POSITION_INFORMATION: u32 = 14;
    const FILE_MODE_INFORMATION: u32 = 16;
    const FILE_COMPLETION_INFORMATION_CLASS: u32 = 30;
    const FILE_IO_COMPLETION_NOTIFICATION_CLASS: u32 = 41;
    const FO_WRITE_THROUGH: u32 = 0x0000_0004;
    const FO_NO_INTERMEDIATE_BUFFERING: u32 = 0x0000_0008;
    const FO_SEQUENTIAL_ONLY: u32 = 0x0000_0020;
    const SYNCHRONIZE: u32 = 0x0010_0000;

    let mode = io_status_block.mode();
    if let Err(st) = io_status_block.probe_write(1) {
        return st;
    }
    let len = length as usize;
    if matches!(
        file_information_class,
        FILE_POSITION_INFORMATION
            | FILE_MODE_INFORMATION
            | FILE_COMPLETION_INFORMATION_CLASS
            | FILE_IO_COMPLETION_NOTIFICATION_CLASS
    ) {
        let (held, info) = match crate::ob::handle::reference_typed::<nk_ntabi::io::FILE_OBJECT>(
            file_handle,
            0,
            capture::handle_mode(mode),
        ) {
            Ok(found) => found,
            Err(st) => return st,
        };
        let fo = held.as_ptr();
        if file_information_class == FILE_COMPLETION_INFORMATION_CLASS {
            if len < size_of::<FILE_COMPLETION_INFORMATION>() {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let comp = match file_information.read::<FILE_COMPLETION_INFORMATION>() {
                Ok(v) => v,
                Err(st) => return st,
            };
            // SAFETY: `held` keeps `FILE_OBJECT` alive.
            let st = unsafe { file::set_completion_context(fo, comp.Port as u64, comp.Key, mode) };
            if st != STATUS_SUCCESS {
                return st;
            }
        } else if file_information_class == FILE_IO_COMPLETION_NOTIFICATION_CLASS {
            if len < size_of::<FILE_IO_COMPLETION_NOTIFICATION_INFORMATION>() {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let notif = match file_information.read::<FILE_IO_COMPLETION_NOTIFICATION_INFORMATION>()
            {
                Ok(v) => v,
                Err(st) => return st,
            };
            if (notif.Flags & !0x7) != 0 {
                return STATUS_INVALID_PARAMETER;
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
                    core::sync::atomic::AtomicU32::from_ptr(&raw mut (*fo).Flags)
                        .fetch_or(set_flags, core::sync::atomic::Ordering::Release);
                }
            }
        } else if file_information_class == FILE_POSITION_INFORMATION {
            if len < 8 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let mut raw = [0u8; 8];
            if let Err(st) = file_information.copy_to_slice(&mut raw) {
                return st;
            }
            let pos = i64::from_le_bytes(raw);
            if pos < 0 {
                return STATUS_INVALID_PARAMETER;
            }
            // SAFETY: `held` keeps `FILE_OBJECT` alive.
            unsafe { (*fo).CurrentByteOffset = pos };
        } else {
            if len < 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let mut raw = [0u8; 4];
            if let Err(st) = file_information.copy_to_slice(&mut raw) {
                return st;
            }
            let fmode = u32::from_le_bytes(raw);
            // Valid `FileModeInformation` bits: write-through (0x2), sequential (0x4),
            // no-intermediate-buffering (0x8), sync-alert (0x10), sync-nonalert (0x20).
            if (fmode & !0x3E) != 0 || (fmode & 0x30) == 0x30 {
                return STATUS_INVALID_PARAMETER;
            }
            if (fmode & 0x30) != 0 && capture::is_user(mode) && (info.granted & SYNCHRONIZE) == 0 {
                return STATUS_INVALID_PARAMETER;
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
            // racing concurrent flag writers (IO-2).
            unsafe {
                file::update_file_flags(fo, mode_mask, new_bits);
            }
        }
        let iosb = IO_STATUS_BLOCK {
            Status: STATUS_SUCCESS,
            Information: 0,
        };
        if let Err(st) = io_status_block.write_iosb(iosb) {
            return st;
        }
        return STATUS_SUCCESS;
    }
    let input = file::Buffer {
        address: file_information.addr(),
        len,
    };
    // SAFETY: `input` satisfies `mode`; `set_information_as` validates handle + access first,
    // probes user buffer, and enforces bounded system-buffer allocation.
    match unsafe {
        file::set_information_as(file_handle.as_u64(), file_information_class, input, mode)
    } {
        Ok(r) => {
            let iosb = IO_STATUS_BLOCK {
                Status: r.status,
                Information: r.information,
            };
            if let Err(st) = io_status_block.write_iosb(iosb) {
                return st;
            }
            r.status
        }
        Err(e) => io_error_to_status(e),
    }
}

/// [`NtQueryDirectoryFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntquerydirectoryfile).
#[allow(clippy::too_many_arguments)]
pub fn query_directory_file(
    file_handle: Handle,
    event: Handle,
    _apc_routine: *const c_void,
    _apc_context: *mut c_void,
    io_status_block: CallerOut<IO_STATUS_BLOCK>,
    file_information: CallerOutBuf,
    length: u32,
    file_information_class: u32,
    return_single_entry: u8,
    file_name: CallerIn<UNICODE_STRING>,
    restart_scan: u8,
) -> NTSTATUS {
    let mut flags = 0u8;
    if restart_scan != 0 {
        flags |= nk_ntabi::io::SL_RESTART_SCAN;
    }
    if return_single_entry != 0 {
        flags |= nk_ntabi::io::SL_RETURN_SINGLE_ENTRY;
    }
    nt_query_directory_common(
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
pub fn query_directory_file_ex(
    file_handle: Handle,
    event: Handle,
    _apc_routine: *const c_void,
    _apc_context: *mut c_void,
    io_status_block: CallerOut<IO_STATUS_BLOCK>,
    file_information: CallerOutBuf,
    length: u32,
    file_information_class: u32,
    query_flags: u32,
    file_name: CallerIn<UNICODE_STRING>,
) -> NTSTATUS {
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
    file_handle: Handle,
    event: Handle,
    io_status_block: CallerOut<IO_STATUS_BLOCK>,
    file_information: CallerOutBuf,
    length: u32,
    file_information_class: u32,
    flags: u8,
    file_name: CallerIn<UNICODE_STRING>,
) -> NTSTATUS {
    let mode = io_status_block.mode();
    if let Err(st) = io_status_block.probe_write(1) {
        return st;
    }
    let ev_ref = match prepare_io_event(event, mode) {
        Ok(e) => e,
        Err(st) => return st,
    };
    let pattern = if file_name.is_null() {
        None
    } else {
        match file_name.capture_unicode_string() {
            Ok(w) => Some(w),
            Err(st) => return st,
        }
    };
    let out = file::Buffer {
        address: file_information.addr(),
        len: length as usize,
    };
    // SAFETY: `out` satisfies `mode`; `query_directory_as` validates handle + access first,
    // probes user buffer, and runs with `RequestorMode = mode`.
    match unsafe {
        file::query_directory_as(
            file_handle.as_u64(),
            file_information_class,
            pattern.as_deref(),
            flags,
            0,
            out,
            mode,
        )
    } {
        Ok(r) => {
            let iosb = IO_STATUS_BLOCK {
                Status: r.status,
                Information: r.information,
            };
            if let Err(st) = io_status_block.write_iosb(iosb) {
                return st;
            }
            if let Some(ev) = ev_ref {
                // SAFETY: `ev` holds a live reference to `KEVENT`.
                unsafe { crate::ke::wait::KeSetEvent(ev.body().cast(), 0, 0) };
            }
            r.status
        }
        Err(e) => io_error_to_status(e),
    }
}

/// [`NtNotifyChangeDirectoryFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntnotifychangedirectoryfile).
#[allow(clippy::too_many_arguments)]
pub fn notify_change_directory_file(
    file_handle: Handle,
    event: Handle,
    apc_routine: *mut c_void,
    apc_context: *mut c_void,
    io_status_block: CallerOut<IO_STATUS_BLOCK>,
    buffer: CallerOutBuf,
    length: u32,
    completion_filter: u32,
    watch_tree: u8,
) -> NTSTATUS {
    nt_notify_directory_common(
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
pub fn notify_change_directory_file_ex(
    file_handle: Handle,
    event: Handle,
    apc_routine: *mut c_void,
    apc_context: *mut c_void,
    io_status_block: CallerOut<IO_STATUS_BLOCK>,
    buffer: CallerOutBuf,
    length: u32,
    completion_filter: u32,
    watch_tree: u8,
    directory_notify_information_class: u32,
) -> NTSTATUS {
    nt_notify_directory_common(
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
    file_handle: Handle,
    event: Handle,
    apc_routine: *mut c_void,
    apc_context: *mut c_void,
    io_status_block: CallerOut<IO_STATUS_BLOCK>,
    buffer: CallerOutBuf,
    length: u32,
    completion_filter: u32,
    watch_tree: u8,
    info_class: u32,
) -> NTSTATUS {
    let mode = io_status_block.mode();
    if let Err(st) = io_status_block.probe_write(1) {
        return st;
    }
    let out = file::Buffer {
        address: buffer.addr(),
        len: length as usize,
    };
    let h = file_handle.as_u64();
    let is_async =
        file::reference_file_for_io(h, mode, file::Needs::All(0)).is_ok_and(|(fo, _)| {
            // SAFETY: `fo` keeps `FILE_OBJECT` alive.
            unsafe { ((*fo.as_ptr()).Flags & FO_SYNCHRONOUS_IO) == 0 }
        });
    if is_async {
        let ev_opt = (!event.is_null()).then_some(event.as_u64());
        // SAFETY: `io_status_block` and `out` satisfy `mode`; async path probes user pointers.
        return match unsafe {
            file::notify_directory_async(
                h,
                ev_opt,
                apc_routine.addr(),
                apc_context.addr(),
                io_status_block.as_raw(),
                out,
                completion_filter,
                watch_tree != 0,
                info_class,
                mode,
            )
        } {
            Ok(st) | Err(st) => st,
        };
    }
    let ev_ref = match prepare_io_event(event, mode) {
        Ok(e) => e,
        Err(st) => return st,
    };
    // SAFETY: `out` satisfies `mode`.
    match unsafe {
        file::notify_directory_as(h, completion_filter, watch_tree != 0, info_class, out, mode)
    } {
        Ok(r) => {
            let iosb = IO_STATUS_BLOCK {
                Status: r.status,
                Information: r.information,
            };
            if let Err(st) = io_status_block.write_iosb(iosb) {
                return st;
            }
            if let Some(ev) = ev_ref {
                // SAFETY: `ev` holds a live reference to `KEVENT`.
                unsafe { crate::ke::wait::KeSetEvent(ev.body().cast(), 0, 0) };
            }
            r.status
        }
        Err(e) => io_error_to_status(e),
    }
}

/// [`NtFlushBuffersFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-zwflushbuffersfile).
pub fn flush_buffers_file(
    file_handle: Handle,
    io_status_block: CallerOut<IO_STATUS_BLOCK>,
) -> NTSTATUS {
    let mode = io_status_block.mode();
    if let Err(st) = io_status_block.probe_write(1) {
        return st;
    }
    match file::flush_as(file_handle.as_u64(), mode) {
        Ok(r) => {
            let iosb = IO_STATUS_BLOCK {
                Status: r.status,
                Information: r.information,
            };
            if let Err(st) = io_status_block.write_iosb(iosb) {
                return st;
            }
            r.status
        }
        Err(e) => io_error_to_status(e),
    }
}

/// [`NtFlushBuffersFileEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntflushbuffersfileex).
pub fn flush_buffers_file_ex(
    file_handle: Handle,
    _flags: u32,
    _parameters: CallerInBuf,
    _parameters_size: u32,
    io_status_block: CallerOut<IO_STATUS_BLOCK>,
) -> NTSTATUS {
    flush_buffers_file(file_handle, io_status_block)
}

/// [`NtQueryFullAttributesFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwqueryfullattributesfile):
/// query `FILE_NETWORK_OPEN_INFORMATION` (56 bytes) for `object_attributes`.
pub fn query_full_attributes_file(
    object_attributes: CallerIn<OBJECT_ATTRIBUTES>,
    file_information: CallerOutBuf,
) -> NTSTATUS {
    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x20;
    const FILE_NETWORK_OPEN_INFORMATION: u32 = 34;
    let mode = object_attributes.mode();
    let Some(oa) = (match object_attributes.capture_oa() {
        Ok(oa) => oa,
        Err(st) => return st,
    }) else {
        return STATUS_INVALID_PARAMETER;
    };
    let name = oa.name.unwrap_or_default();
    let req = OpenRequest {
        name: "",
        root: (!oa.root.is_null()).then_some(oa.root as u64),
        desired_access: FILE_READ_ATTRIBUTES,
        share_access: 0x7,
        create_options: FILE_SYNCHRONOUS_IO_NONALERT,
        disposition: FILE_OPEN,
        kind: Kind::File,
        requestor_mode: mode,
    };
    let extra = Extra {
        file_attributes: 0,
        allocation_size: 0,
        location_flags: if oa.attributes & OBJ_CASE_INSENSITIVE == 0
            && !crate::cm::ob_case_insensitive()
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
    // caller's user handle table (IO-2).
    let (ob, _, _) = match file::open_object_as(&req, &name, &extra) {
        Ok(res) => res,
        Err(st) => return st,
    };
    let mut net_info = [0u8; 56];
    // SAFETY: `ob` holds a live reference to the opened `FILE_OBJECT`.
    let q = unsafe {
        file::query_information_object(ob.cast(), FILE_NETWORK_OPEN_INFORMATION, &mut net_info)
    };
    drop(ob);
    match q {
        Ok(r) if nt_success(r.status) => match file_information.copy_from_slice(&net_info) {
            Ok(()) => STATUS_SUCCESS,
            Err(st) => st,
        },
        Ok(r) => r.status,
        Err(e) => io_error_to_status(e),
    }
}

/// [`NtDeleteFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntdeletefile).
pub fn delete_file(object_attributes: CallerIn<OBJECT_ATTRIBUTES>) -> NTSTATUS {
    const DELETE_ACCESS: u32 = 0x0001_0000;
    const FILE_DELETE_ON_CLOSE: u32 = 0x0000_1000;
    const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x20;
    let mode = object_attributes.mode();
    let Some(oa) = (match object_attributes.capture_oa() {
        Ok(oa) => oa,
        Err(st) => return st,
    }) else {
        return STATUS_INVALID_PARAMETER;
    };
    let name = oa.name.unwrap_or_default();
    let req = OpenRequest {
        name: "",
        root: (!oa.root.is_null()).then_some(oa.root as u64),
        desired_access: DELETE_ACCESS,
        share_access: 0x7,
        create_options: FILE_DELETE_ON_CLOSE | FILE_SYNCHRONOUS_IO_NONALERT,
        disposition: FILE_OPEN,
        kind: Kind::File,
        requestor_mode: mode,
    };
    let extra = Extra {
        file_attributes: 0,
        allocation_size: 0,
        location_flags: if oa.attributes & OBJ_CASE_INSENSITIVE == 0
            && !crate::cm::ob_case_insensitive()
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
    // `IRP_MJ_CLEANUP` + `IRP_MJ_CLOSE` without exposing a user handle (IO-2).
    let (ob, _, _) = match file::open_object_as(&req, &name, &extra) {
        Ok(res) => res,
        Err(st) => return st,
    };
    drop(ob);
    STATUS_SUCCESS
}

/// [`NtCancelIoFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntcanceliofile):
/// cancel all in-flight asynchronous I/O requests issued by the calling thread
/// on `file_handle`.
pub fn cancel_io_file(
    file_handle: Handle,
    io_status_block: CallerOut<IO_STATUS_BLOCK>,
) -> NTSTATUS {
    let mode = io_status_block.mode();
    let (held, _) = match crate::ob::handle::reference_typed::<nk_ntabi::io::FILE_OBJECT>(
        file_handle,
        0,
        capture::handle_mode(mode),
    ) {
        Ok(found) => found,
        Err(st) => return st,
    };
    let cur_thread = crate::ke::pcr::current_thread().addr();
    // SAFETY: `held` keeps `FILE_OBJECT` alive.
    let _ = unsafe { super::irp::cancel_async_irps(held.as_ptr(), Some(cur_thread), None) };
    let iosb = IO_STATUS_BLOCK {
        Status: STATUS_SUCCESS,
        Information: 0,
    };
    if let Err(st) = io_status_block.write_iosb(iosb) {
        return st;
    }
    STATUS_SUCCESS
}

/// [`NtCancelIoFileEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntcanceliofileex):
/// cancel in-flight asynchronous I/O requests on `file_handle` across all
/// threads (or matching `io_request_to_cancel` when non-null).
pub fn cancel_io_file_ex(
    file_handle: Handle,
    io_request_to_cancel: *mut IO_STATUS_BLOCK,
    io_status_block: CallerOut<IO_STATUS_BLOCK>,
) -> NTSTATUS {
    let mode = io_status_block.mode();
    let (held, _) = match crate::ob::handle::reference_typed::<nk_ntabi::io::FILE_OBJECT>(
        file_handle,
        0,
        capture::handle_mode(mode),
    ) {
        Ok(found) => found,
        Err(st) => return st,
    };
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
    if let Err(st) = io_status_block.write_iosb(iosb) {
        return st;
    }
    status
}

/// `NtCancelSynchronousIoFile`: cancel synchronous I/O requests pending on
/// `thread_handle` (optionally filtered by `io_request_to_cancel`), returning
/// `STATUS_SUCCESS` if any request was cancelled or `STATUS_NOT_FOUND` (IO-3).
pub fn cancel_synchronous_io_file(
    thread_handle: Handle,
    io_request_to_cancel: *mut IO_STATUS_BLOCK,
    io_status_block: CallerOut<IO_STATUS_BLOCK>,
) -> NTSTATUS {
    const THREAD_TERMINATE: u32 = 0x0001;
    let mode = io_status_block.mode();
    let (thread_ref, _) = match crate::ob::handle::reference_for(
        thread_handle.as_u64(),
        Some(&raw const crate::ob::object::THREAD_TYPE),
        THREAD_TERMINATE,
        capture::handle_mode(mode),
    ) {
        Ok(found) => found,
        Err(st) => return st,
    };
    let iosb_filter = (!io_request_to_cancel.is_null()).then_some(io_request_to_cancel.addr());
    // SAFETY: `thread_ref` keeps the target `Thread` alive across cancellation.
    let cancelled = unsafe {
        super::irp::cancel_synchronous_irps(
            thread_ref.body().cast::<crate::ke::thread::Thread>(),
            iosb_filter,
        )
    };
    let status = if cancelled > 0 {
        STATUS_SUCCESS
    } else {
        STATUS_NOT_FOUND
    };
    let iosb = IO_STATUS_BLOCK {
        Status: status,
        Information: 0,
    };
    if let Err(st) = io_status_block.write_iosb(iosb) {
        return st;
    }
    status
}

/// [`NtCreateNamedPipeFile`](https://learn.microsoft.com/en-us/windows/win32/devnotes/ntcreatenamedpipefile):
/// create a named pipe instance via `IRP_MJ_CREATE_NAMED_PIPE`.
#[allow(clippy::too_many_arguments)]
pub fn create_named_pipe_file(
    file_handle: CallerOut<Handle>,
    desired_access: u32,
    object_attributes: CallerIn<OBJECT_ATTRIBUTES>,
    io_status_block: CallerOut<IO_STATUS_BLOCK>,
    share_access: u32,
    create_disposition: u32,
    create_options: u32,
    named_pipe_type: u32,
    read_mode: u32,
    completion_mode: u32,
    maximum_instances: u32,
    inbound_quota: u32,
    outbound_quota: u32,
    default_timeout: CallerIn<i64>,
) -> NTSTATUS {
    let mode = file_handle.mode();
    let Some(oa) = (match object_attributes.capture_oa() {
        Ok(oa) => oa,
        Err(st) => return st,
    }) else {
        return STATUS_INVALID_PARAMETER;
    };
    let (timeout_specified, timeout_val) = match default_timeout.read_opt() {
        Ok(Some(v)) => (1u8, v),
        Ok(None) => (0u8, 0i64),
        Err(st) => return st,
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
    let name = oa.name.unwrap_or_default();
    let mut location_flags = 0;
    if oa.attributes & OBJ_CASE_INSENSITIVE == 0 && !crate::cm::ob_case_insensitive() {
        location_flags |= SL_CASE_SENSITIVE;
    }
    if oa.attributes & OBJ_FORCE_ACCESS_CHECK != 0 {
        location_flags |= SL_FORCE_ACCESS_CHECK;
    }
    let req = OpenRequest {
        name: "",
        root: (!oa.root.is_null()).then_some(oa.root as u64),
        desired_access,
        share_access,
        create_options,
        disposition: create_disposition,
        kind: Kind::NamedPipe(pipe_params),
        requestor_mode: mode,
    };
    let extra = Extra {
        file_attributes: 0,
        allocation_size: 0,
        location_flags,
        inherit: oa.attributes & OBJ_INHERIT != 0,
        process_handle: oa.attributes & OBJ_KERNEL_HANDLE == 0,
        ea_buffer: None,
        qos: oa.qos,
        ecp_list: 0,
        device_object_hint: 0,
        txn_parameters: 0,
    };
    match file::open_as(&req, &name, &extra) {
        Ok((handle, result)) => {
            let iosb = IO_STATUS_BLOCK {
                Status: result.status,
                Information: result.information,
            };
            let write = file_handle
                .write(Handle::from_u64(handle))
                .and_then(|()| io_status_block.write_iosb(iosb));
            if let Err(st) = write {
                let _ = crate::ob::handle::close(handle);
                return st;
            }
            result.status
        }
        Err(st) => st,
    }
}

/// [`NtLockFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntlockfile):
/// byte-range lock via `IRP_MJ_LOCK_CONTROL` / `IRP_MN_LOCK`.
#[allow(clippy::too_many_arguments)]
pub fn lock_file(
    file_handle: Handle,
    event: Handle,
    _apc_routine: *const c_void,
    _apc_context: *mut c_void,
    io_status_block: CallerOut<IO_STATUS_BLOCK>,
    byte_offset: CallerIn<i64>,
    length: CallerIn<i64>,
    key: u32,
    fail_immediately: u8,
    exclusive_lock: u8,
) -> NTSTATUS {
    let mode = io_status_block.mode();
    if let Err(st) = io_status_block.probe_write(1) {
        return st;
    }
    let off = match byte_offset.read() {
        Ok(v) => v,
        Err(st) => return st,
    };
    let len = match length.read() {
        Ok(v) => v,
        Err(st) => return st,
    };
    let ev_ref = match prepare_io_event(event, mode) {
        Ok(e) => e,
        Err(st) => return st,
    };
    let mut flags = 0u8;
    if fail_immediately != 0 {
        flags |= SL_FAIL_IMMEDIATELY;
    }
    if exclusive_lock != 0 {
        flags |= SL_EXCLUSIVE_LOCK;
    }
    match file::lock_control_as(
        file_handle.as_u64(),
        IRP_MN_LOCK,
        flags,
        off,
        len,
        key,
        mode,
    ) {
        Ok(r) => {
            let iosb = IO_STATUS_BLOCK {
                Status: r.status,
                Information: r.information,
            };
            if let Err(st) = io_status_block.write_iosb(iosb) {
                return st;
            }
            if let Some(ev) = ev_ref {
                // SAFETY: `ev` holds a live reference to `KEVENT`.
                unsafe { crate::ke::wait::KeSetEvent(ev.body().cast(), 0, 0) };
            }
            r.status
        }
        Err(e) => io_error_to_status(e),
    }
}

/// [`NtUnlockFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntunlockfile):
/// release a byte-range lock via `IRP_MJ_LOCK_CONTROL` / `IRP_MN_UNLOCK_SINGLE`.
pub fn unlock_file(
    file_handle: Handle,
    io_status_block: CallerOut<IO_STATUS_BLOCK>,
    byte_offset: CallerIn<i64>,
    length: CallerIn<i64>,
    key: u32,
) -> NTSTATUS {
    let mode = io_status_block.mode();
    if let Err(st) = io_status_block.probe_write(1) {
        return st;
    }
    let off = match byte_offset.read() {
        Ok(v) => v,
        Err(st) => return st,
    };
    let len = match length.read() {
        Ok(v) => v,
        Err(st) => return st,
    };
    match file::lock_control_as(
        file_handle.as_u64(),
        IRP_MN_UNLOCK_SINGLE,
        0,
        off,
        len,
        key,
        mode,
    ) {
        Ok(r) => {
            let iosb = IO_STATUS_BLOCK {
                Status: r.status,
                Information: r.information,
            };
            if let Err(st) = io_status_block.write_iosb(iosb) {
                return st;
            }
            r.status
        }
        Err(e) => io_error_to_status(e),
    }
}

/// [`NtQueryEaFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntqueryeafile):
/// query extended attributes on `file_handle` (`IRP_MJ_QUERY_EA`).
#[allow(clippy::too_many_arguments)]
pub fn query_ea_file(
    file_handle: Handle,
    io_status_block: CallerOut<IO_STATUS_BLOCK>,
    buffer: CallerOutBuf,
    length: u32,
    return_single_entry: u8,
    ea_list: CallerInBuf,
    ea_list_length: u32,
    ea_index: CallerIn<u32>,
    restart_scan: u8,
) -> NTSTATUS {
    let mode = io_status_block.mode();
    if let Err(st) = io_status_block.probe_write(1) {
        return st;
    }
    let captured_list = if !ea_list.is_null() && ea_list_length != 0 {
        if ea_list_length > 64 * 1024 {
            return STATUS_EA_TOO_LARGE;
        }
        match ea_list.capture_bytes(ea_list_length as usize) {
            Ok(b) => Some(b),
            Err(st) => return st,
        }
    } else {
        None
    };
    let index = match ea_index.read_opt() {
        Ok(v) => v,
        Err(st) => return st,
    };
    let out = file::Buffer {
        address: buffer.addr(),
        len: length as usize,
    };
    match file::query_ea_as(
        file_handle.as_u64(),
        out,
        return_single_entry != 0,
        captured_list.as_deref(),
        index,
        restart_scan != 0,
        mode,
    ) {
        Ok(r) => {
            let iosb = IO_STATUS_BLOCK {
                Status: r.status,
                Information: r.information,
            };
            if let Err(st) = io_status_block.write_iosb(iosb) {
                return st;
            }
            r.status
        }
        Err(e) => io_error_to_status(e),
    }
}

/// [`NtSetEaFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntseteafile):
/// validate and set extended attributes on `file_handle` (`IRP_MJ_SET_EA`).
pub fn set_ea_file(
    file_handle: Handle,
    io_status_block: CallerOut<IO_STATUS_BLOCK>,
    buffer: CallerInBuf,
    length: u32,
) -> NTSTATUS {
    let mode = io_status_block.mode();
    if let Err(st) = io_status_block.probe_write(1) {
        return st;
    }
    if buffer.is_null() || length == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    if length > 64 * 1024 {
        return STATUS_EA_TOO_LARGE;
    }
    let captured = match buffer.capture_bytes(length as usize) {
        Ok(b) => b,
        Err(st) => return st,
    };
    if let Err((status, err_off)) = file::validate_ea_buffer(&captured) {
        let iosb = IO_STATUS_BLOCK {
            Status: status,
            Information: err_off,
        };
        let _ = io_status_block.write_iosb(iosb);
        return status;
    }
    match file::set_ea_captured(file_handle.as_u64(), &captured, mode) {
        Ok(r) => {
            let iosb = IO_STATUS_BLOCK {
                Status: r.status,
                Information: r.information,
            };
            if let Err(st) = io_status_block.write_iosb(iosb) {
                return st;
            }
            r.status
        }
        Err(e) => io_error_to_status(e),
    }
}

/// [`NtQueryQuotaInformationFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntqueryquotainformationfile):
/// query quota entries on `file_handle` (`IRP_MJ_QUERY_QUOTA`).
#[allow(clippy::too_many_arguments)]
pub fn query_quota_information_file(
    file_handle: Handle,
    io_status_block: CallerOut<IO_STATUS_BLOCK>,
    buffer: CallerOutBuf,
    length: u32,
    return_single_entry: u8,
    sid_list: CallerInBuf,
    sid_list_length: u32,
    start_sid: CallerInBuf,
    restart_scan: u8,
) -> NTSTATUS {
    let mode = io_status_block.mode();
    if let Err(st) = io_status_block.probe_write(1) {
        return st;
    }
    let captured_sids = if !sid_list.is_null() && sid_list_length != 0 {
        if sid_list_length > 64 * 1024 {
            return STATUS_INVALID_PARAMETER;
        }
        match sid_list.capture_bytes(sid_list_length as usize) {
            Ok(b) => Some(b),
            Err(st) => return st,
        }
    } else {
        None
    };
    let captured_start = if !start_sid.is_null() {
        match start_sid.capture_sid() {
            Ok(b) => Some(b),
            Err(st) => return st,
        }
    } else {
        None
    };
    let out = file::Buffer {
        address: buffer.addr(),
        len: length as usize,
    };
    match file::query_quota_as(
        file_handle.as_u64(),
        out,
        return_single_entry != 0,
        captured_sids.as_deref(),
        captured_start.as_deref(),
        restart_scan != 0,
        mode,
    ) {
        Ok(r) => {
            let iosb = IO_STATUS_BLOCK {
                Status: r.status,
                Information: r.information,
            };
            if let Err(st) = io_status_block.write_iosb(iosb) {
                return st;
            }
            r.status
        }
        Err(e) => io_error_to_status(e),
    }
}

/// [`NtSetQuotaInformationFile`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntsetquotainformationfile):
/// validate and apply quota entries on `file_handle` (`IRP_MJ_SET_QUOTA`).
pub fn set_quota_information_file(
    file_handle: Handle,
    io_status_block: CallerOut<IO_STATUS_BLOCK>,
    buffer: CallerInBuf,
    length: u32,
) -> NTSTATUS {
    let mode = io_status_block.mode();
    if let Err(st) = io_status_block.probe_write(1) {
        return st;
    }
    if buffer.is_null() || length == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    if length > 64 * 1024 {
        return STATUS_INVALID_PARAMETER;
    }
    let captured = match buffer.capture_bytes(length as usize) {
        Ok(b) => b,
        Err(st) => return st,
    };
    if let Err((status, off)) = file::validate_quota_buffer(&captured, (buffer.addr() & 7) == 0) {
        let iosb = IO_STATUS_BLOCK {
            Status: status,
            Information: off,
        };
        let _ = io_status_block.write_iosb(iosb);
        return status;
    }
    match file::set_quota_captured(file_handle.as_u64(), &captured, mode) {
        Ok(r) => {
            let iosb = IO_STATUS_BLOCK {
                Status: r.status,
                Information: r.information,
            };
            if let Err(st) = io_status_block.write_iosb(iosb) {
                return st;
            }
            r.status
        }
        Err(e) => io_error_to_status(e),
    }
}

/// Shared scatter-read / gather-write implementation for `read_file_scatter`
/// and `write_file_gather`. Validates offsets across the full transfer range
/// before dispatch and routes the request through a single scatter/gather MDL
/// IRP with full event, APC, and IOCP completion semantics.
#[allow(clippy::too_many_arguments)]
fn scatter_gather_io(
    major: u8,
    file_handle: Handle,
    event: Handle,
    apc_routine: *const c_void,
    apc_context: *mut c_void,
    io_status_block: CallerOut<IO_STATUS_BLOCK>,
    segment_array: CallerInBuf,
    length: u32,
    byte_offset: CallerIn<i64>,
) -> NTSTATUS {
    const PAGE: usize = crate::mm::PAGE_SIZE;
    let mode = io_status_block.mode();
    if let Err(st) = io_status_block.probe_write(1) {
        return st;
    }
    if segment_array.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let total_len = length as usize;
    let base_off = match byte_offset.read_opt() {
        Ok(None) => None,
        Ok(Some(v)) if v < 0 => return STATUS_INVALID_PARAMETER,
        Ok(Some(v)) => {
            if v.checked_add(i64::from(length)).is_none() {
                return STATUS_INVALID_PARAMETER;
            }
            Some(v)
        }
        Err(st) => return st,
    };
    let n_segs = total_len.div_ceil(PAGE);
    if n_segs > 4096 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(array_bytes) = n_segs.checked_mul(size_of::<u64>()) else {
        return STATUS_INVALID_PARAMETER;
    };
    if segment_array.addr().checked_add(array_bytes).is_none() {
        return STATUS_ACCESS_VIOLATION;
    }
    if let Err(st) = segment_array.probe_read(array_bytes, align_of::<u64>()) {
        return st;
    }
    let Ok(mut segs) = crate::rt::try_vec_with_capacity::<usize>(n_segs) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    for i in 0..n_segs {
        let seg = match segment_array.read_at::<u64>(i * size_of::<u64>()) {
            Ok(v) => v as usize,
            Err(st) => return st,
        };
        if seg == 0 || (seg & (PAGE - 1)) != 0 {
            return STATUS_INVALID_PARAMETER;
        }
        segs.push(seg);
    }
    let h = file_handle.as_u64();
    let ev_opt = (!event.is_null()).then_some(event.as_u64());
    // SAFETY: handle access, full-range offset overflow, and segment probes
    // are validated before dispatch; single IRP handles event/APC/IOCP.
    match unsafe {
        file::transfer_scatter_gather_async(
            h,
            major,
            ev_opt,
            apc_routine.expose_provenance(),
            apc_context.expose_provenance(),
            io_status_block.as_raw(),
            &segs,
            total_len,
            base_off,
            mode,
        )
    } {
        Ok(st) | Err(st) => st,
    }
}

/// `NtReadFileScatter`: scatter-read pages from `file_handle` into `segment_array`.
#[allow(clippy::too_many_arguments)]
pub fn read_file_scatter(
    file_handle: Handle,
    event: Handle,
    apc_routine: *const c_void,
    apc_context: *mut c_void,
    io_status_block: CallerOut<IO_STATUS_BLOCK>,
    segment_array: CallerInBuf,
    length: u32,
    byte_offset: CallerIn<i64>,
    _key: CallerIn<u32>,
) -> NTSTATUS {
    scatter_gather_io(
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
pub fn write_file_gather(
    file_handle: Handle,
    event: Handle,
    apc_routine: *const c_void,
    apc_context: *mut c_void,
    io_status_block: CallerOut<IO_STATUS_BLOCK>,
    segment_array: CallerInBuf,
    length: u32,
    byte_offset: CallerIn<i64>,
    _key: CallerIn<u32>,
) -> NTSTATUS {
    scatter_gather_io(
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

#[allow(unused_imports)]
pub use crate::svc::nt::{
    NtCancelIoFile, NtCancelIoFileEx, NtCancelSynchronousIoFile, NtCreateFile,
    NtCreateNamedPipeFile, NtDeleteFile, NtDeviceIoControlFile, NtFlushBuffersFile,
    NtFlushBuffersFileEx, NtFsControlFile, NtLockFile, NtNotifyChangeDirectoryFile,
    NtNotifyChangeDirectoryFileEx, NtOpenFile, NtQueryAttributesFile, NtQueryDirectoryFile,
    NtQueryDirectoryFileEx, NtQueryEaFile, NtQueryFullAttributesFile, NtQueryInformationFile,
    NtQueryQuotaInformationFile, NtQueryVolumeInformationFile, NtReadFile, NtReadFileScatter,
    NtSetEaFile, NtSetInformationFile, NtSetQuotaInformationFile, NtSetVolumeInformationFile,
    NtUnlockFile, NtWriteFile, NtWriteFileGather,
};
pub use crate::svc::zw::{ZwCreateFile, ZwOpenFile};
