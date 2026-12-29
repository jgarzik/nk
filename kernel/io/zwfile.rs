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

pub(super) use super::file::{self, Extra, Kind, OpenRequest};
pub(super) use crate::object::handle::OBJ_KERNEL_HANDLE;
pub(super) use crate::syscall::capture::{
    CapturedObjectAttributes, DeferredIosb, IoBuffer, PreviousMode, Requestor, UserVa,
};
pub(super) use nk_ntabi::io::*;
pub(super) use nk_ntabi::ob::{Handle, OBJ_CASE_INSENSITIVE, OBJ_FORCE_ACCESS_CHECK, OBJ_INHERIT};
pub(super) use nk_ntabi::status::*;

/// Boundary sink for an `IO_STATUS_BLOCK` out-parameter, implemented by
/// [`crate::syscall::capture::UserOut`] in [`super::syscalls`] so `zwfile`
/// never names `User*` types while still supporting both synchronous writeback
/// and deferred async completion.
pub(super) trait IosbSink {
    fn addr(&self) -> usize;
    fn write_iosb(self, iosb: IO_STATUS_BLOCK) -> Result<(), NtError>;
    fn into_deferred(self, cp: &crate::process::process::CurrentProcess) -> DeferredIosb;
}

/// Core file creation operating on already-captured [`CapturedObjectAttributes`],
/// allocation size, and validated EA bytes. Returns `(pending_handle, iosb, success)`
/// so syscall adapters write back through `UserOut` and kernel DDI exports
/// (`IoCreateFileEx`, `IoFastQueryNetworkAttributes`, `RtlCreateSystemVolumeInformationFolder`)
/// never construct `User*` wrappers.
#[allow(clippy::too_many_arguments)]
pub(crate) fn create_file_captured(
    rq: &Requestor<'_>,
    desired_access: u32,
    mut oa: crate::syscall::capture::CapturedObjectAttributes,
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
        return Err(status);
    }
    let root = oa.root();
    let attributes = oa.attributes();
    let qos = oa.qos();
    let security_descriptor = oa.take_security_descriptor()?;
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
        dos_devices: crate::object::Whose::caller(attributes),
        qos,
        security_descriptor,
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
                    "file-miss: pid={} NtCreateFile({s:?}) -> {:#x}",
                    crate::process::process::current_pid(),
                    status.as_raw()
                );
            }
            Err(status)
        }
    }
}

/// Validate and reset an optional caller event handle (`EVENT_MODIFY_STATE`)
/// before dispatching a file I/O request, returning the held `ObRef` so the
/// completion path can signal it safely.
fn prepare_io_event(
    rq: &Requestor<'_>,
    event: Handle,
) -> Result<Option<crate::object::object::ObRef<nk_ntabi::ke::KEVENT>>, NtError> {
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
    ) -> Result<file::FileLockOutcome<Option<Self>>, nk_ntabi::status::NtError> {
        // SAFETY: per the contract.
        let sync = unsafe {
            (*file).Flags.load(core::sync::atomic::Ordering::Acquire) & FO_SYNCHRONOUS_IO != 0
        };
        if !sync {
            return Ok(file::FileLockOutcome::Acquired(None));
        }
        // SAFETY: `file` is a live `FILE_OBJECT`; take a ref held until drop.
        let file_ref = unsafe { crate::object::object::ObRef::new_typed(file) };
        // SAFETY: `file` is referenced by `file_ref` above.
        match unsafe { file::FileObjectLock::acquire(file, mode) }? {
            file::FileLockOutcome::Acquired(lock) => {
                Ok(file::FileLockOutcome::Acquired(Some(Self {
                    _lock: lock,
                    _file: file_ref,
                })))
            }
            file::FileLockOutcome::Interrupted(st) => Ok(file::FileLockOutcome::Interrupted(st)),
        }
    }
}

/// Shared core of `NtReadFile` and `NtWriteFile`.
#[allow(clippy::too_many_arguments)]
pub(super) fn nt_transfer_file_core(
    rq: &Requestor<'_>,
    major: u8,
    file_handle: Handle,
    event: Handle,
    apc_routine: UserVa,
    apc_context: UserVa,
    io_status_block: impl IosbSink,
    buf: IoBuffer,
    off: Option<i64>,
) -> NtResult {
    let mode = rq.mode();
    let buf = file::Buffer::from_io_buffer(buf);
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
                    iosb: io_status_block.into_deferred(&cp),
                },
            )
        };
    }
    // SAFETY: `file_ref` keeps `fo` alive while acquiring its sync lock.
    let sync_lock = match unsafe { SyncFileLock::acquire_for(fo, mode) }? {
        file::FileLockOutcome::Acquired(lock) => lock,
        file::FileLockOutcome::Interrupted(st) => return Ok(st),
    };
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

/// Core implementation of `NtQueryAttributesFile`: returns `Ok(Some(basic))`
/// on success or `Ok(None)` / `Err` on non-success status.
pub(super) fn query_attributes_file_core(
    rq: &Requestor<'_>,
    oa: CapturedObjectAttributes,
) -> Result<(NTSTATUS, [u8; 40]), NtError> {
    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x20;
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
        dos_devices: crate::object::Whose::caller(oa_attrs),
        ..Extra::default()
    };
    let (ob, _, _) = file::open_object_as(&req, &name, &extra, rq)?;
    let mut basic = [0u8; 40];
    // SAFETY: `ob` holds a live reference to the opened `FILE_OBJECT`.
    let q = unsafe { file::query_information_object(ob.cast(), 4, &mut basic) };
    drop(ob);
    let r = q.map_err(|e| e.status())?;
    Ok((r.status, basic))
}

/// Core implementation of `NtQueryVolumeInformationFile`.
pub(super) fn query_volume_information_file_core(
    rq: &Requestor<'_>,
    file_handle: Handle,
    fs_information: IoBuffer,
    fs_information_class: u32,
) -> Result<file::IoResult, NtError> {
    file::query_volume_information_as(
        rq,
        file_handle.as_u64(),
        fs_information_class,
        fs_information,
    )
    .map_err(io_error_to_status)
}

/// Core implementation of `NtSetVolumeInformationFile`.
pub(super) fn set_volume_information_file_core(
    rq: &Requestor<'_>,
    file_handle: Handle,
    fs_information: IoBuffer,
    fs_information_class: u32,
) -> Result<file::IoResult, NtError> {
    file::set_volume_information_as(
        rq,
        file_handle.as_u64(),
        fs_information_class,
        fs_information,
    )
    .map_err(io_error_to_status)
}

/// Internal `Options` flag: skip parameter probing and treat pointers as
/// `KernelMode`. Honored explicitly by `IoCreateFile`, and implicitly set by
/// `IoCreateFileEx` / `IoCreateFileSpecifyDeviceObjectHint` (matching Windows
/// 10 `ntoskrnl.exe`, where filter drivers such as `fltmgr.sys` call
/// `IoCreateFileEx` with kernel-stack pointers in a `UserMode` thread without
/// passing `0x0100`).
pub(super) const IO_NO_PARAMETER_CHECKING: u32 = 0x0100;

fn io_error_to_status(e: file::IoError) -> NtError {
    e.status()
}

/// Common core of `NtDeviceIoControlFile` and `NtFsControlFile`.
#[allow(clippy::too_many_arguments)]
pub(super) fn nt_control_file_core(
    rq: &Requestor<'_>,
    is_fsctl: bool,
    file_handle: Handle,
    event: Handle,
    apc_routine: UserVa,
    apc_context: UserVa,
    io_status_block: impl IosbSink,
    control_code: u32,
    input_buffer: IoBuffer,
    input_buffer_length: u32,
    output_buffer: IoBuffer,
    output_buffer_length: u32,
) -> NtResult {
    let mode = rq.mode();
    let h = file_handle.as_u64();
    let input = file::Buffer::from_io_buffer(input_buffer);
    let output = file::Buffer::from_io_buffer(output_buffer);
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
                        iosb: io_status_block.into_deferred(&cp),
                    },
                )
            } {
                Ok(st) => NtSuccess::from_status(log_ioctl_miss(trace_drv, st.as_raw())),
                Err(st) => {
                    log_ioctl_miss(trace_drv, st.as_raw());
                    Err(st)
                }
            }
        });
    }
    // Serialize synchronous control I/O on `FileObject->Lock` BEFORE resetting
    // the caller's event (consistent with `nt_transfer_file_core` and Windows
    // `IopAcquireFileObjectLock`, `ARCH-C1`).
    // SAFETY: `file_ref` keeps `fo` alive while acquiring the lock.
    let sync_lock = match unsafe { SyncFileLock::acquire_for(fo, mode) }? {
        file::FileLockOutcome::Acquired(lock) => lock,
        file::FileLockOutcome::Interrupted(st) => return Ok(st),
    };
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
            Err(e) => {
                let err = e.status();
                log_ioctl_miss(trace_drv, err.as_raw());
                Err(err)
            }
        }
    })
}

/// Core implementation of `NtQueryInformationFile` for the 4 I/O-manager-owned
/// classes (`8, 14, 16, 17`). Returns `Ok(Some((buf, needed)))` if handled
/// locally, or `Ok(None)` if the caller should dispatch an IRP.
pub(super) fn query_information_file_local(
    rq: &Requestor<'_>,
    file_handle: Handle,
    file_information_class: u32,
) -> Result<Option<([u8; 8], usize)>, NtError> {
    const FILE_ACCESS_INFORMATION: u32 = 8;
    const FILE_POSITION_INFORMATION: u32 = 14;
    const FILE_MODE_INFORMATION: u32 = 16;
    const FILE_ALIGNMENT_INFORMATION: u32 = 17;

    if !matches!(
        file_information_class,
        FILE_ACCESS_INFORMATION
            | FILE_POSITION_INFORMATION
            | FILE_MODE_INFORMATION
            | FILE_ALIGNMENT_INFORMATION
    ) {
        return Ok(None);
    }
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
    Ok(Some((small, needed)))
}

/// IRP dispatch path of `NtQueryInformationFile`.
pub(super) fn query_information_file_irp(
    rq: &Requestor<'_>,
    file_handle: Handle,
    file_information_class: u32,
    file_information: IoBuffer,
) -> Result<file::IoResult, NtError> {
    let out = file::Buffer::from_io_buffer(file_information);
    // SAFETY: `out` satisfies `rq`; `query_information_as` validates handle first,
    // probes user buffer, and enforces bounded system-buffer allocation.
    unsafe { file::query_information_as(file_handle.as_u64(), file_information_class, out, rq) }
        .map_err(io_error_to_status)
}

/// Captured command for the 4 I/O-manager-owned `NtSetInformationFile` classes.
pub(super) enum LocalSetFileInfo {
    Completion(FILE_COMPLETION_INFORMATION),
    CompletionNotification(FILE_IO_COMPLETION_NOTIFICATION_INFORMATION),
    Position(i64),
    Mode(u32),
}

/// Core implementation of the 4 local `NtSetInformationFile` classes (`14, 16, 30, 41`).
pub(super) fn set_information_file_local(
    rq: &Requestor<'_>,
    file_handle: Handle,
    read_cmd: impl FnOnce() -> Result<LocalSetFileInfo, NtError>,
) -> Result<(), NtError> {
    const FO_WRITE_THROUGH: u32 = 0x0000_0004;
    const FO_NO_INTERMEDIATE_BUFFERING: u32 = 0x0000_0008;
    const FO_SEQUENTIAL_ONLY: u32 = 0x0000_0020;
    const SYNCHRONIZE: u32 = 0x0010_0000;

    let held = crate::object::handle::lookup::<
        nk_ntabi::io::FILE_OBJECT,
        crate::object::handle::NoAccess,
    >(file_handle, rq)?;
    let fo = held.as_ptr();
    match read_cmd()? {
        LocalSetFileInfo::Completion(comp) => {
            // SAFETY: `held` keeps `FILE_OBJECT` alive.
            let st = unsafe { file::set_completion_context(rq, fo, comp.Port as u64, comp.Key) };
            NtSuccess::from_status(st)?;
        }
        LocalSetFileInfo::CompletionNotification(notif) => {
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
                // SAFETY: `held` keeps `FILE_OBJECT` alive; `Flags` is 4-byte aligned.
                unsafe {
                    (*fo)
                        .Flags
                        .fetch_or(set_flags, core::sync::atomic::Ordering::Release);
                }
            }
        }
        LocalSetFileInfo::Position(pos) => {
            if pos < 0 {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            // SAFETY: `held` keeps `FILE_OBJECT` alive.
            unsafe { (*fo).CurrentByteOffset = pos };
        }
        LocalSetFileInfo::Mode(fmode) => {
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
    }
    Ok(())
}

/// IRP dispatch path of `NtSetInformationFile`.
pub(super) fn set_information_file_irp(
    rq: &Requestor<'_>,
    file_handle: Handle,
    file_information_class: u32,
    file_information: IoBuffer,
) -> Result<file::IoResult, NtError> {
    let input = file::Buffer::from_io_buffer(file_information);
    // SAFETY: `input` satisfies `rq`; `set_information_as` validates handle + access first,
    // probes user buffer, and enforces bounded system-buffer allocation.
    unsafe { file::set_information_as(file_handle.as_u64(), file_information_class, input, rq) }
        .map_err(io_error_to_status)
}

/// Shared core of `NtQueryDirectoryFile` / `NtQueryDirectoryFileEx`.
#[allow(clippy::too_many_arguments)]
pub(super) fn query_directory_core(
    rq: &Requestor<'_>,
    file_handle: Handle,
    event: Handle,
    io_status_block: impl IosbSink,
    file_information: IoBuffer,
    file_information_class: u32,
    flags: u8,
    pattern: Option<&[u16]>,
) -> NtResult {
    let ev_ref = prepare_io_event(rq, event)?;
    let out = file::Buffer::from_io_buffer(file_information);
    // SAFETY: `out` satisfies `rq`; `query_directory_as` validates handle + access first,
    // probes user buffer, and runs with `RequestorMode = rq.mode()`.
    let r = unsafe {
        file::query_directory_as(
            file_handle.as_u64(),
            file_information_class,
            pattern,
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

/// Shared core of `NtNotifyChangeDirectoryFile` / `NtNotifyChangeDirectoryFileEx`.
#[allow(clippy::too_many_arguments)]
pub(super) fn notify_directory_core(
    rq: &Requestor<'_>,
    file_handle: Handle,
    event: Handle,
    apc_routine: UserVa,
    apc_context: UserVa,
    io_status_block: impl IosbSink,
    buffer: IoBuffer,
    completion_filter: u32,
    watch_tree: bool,
    info_class: u32,
) -> NtResult {
    let out = file::Buffer::from_io_buffer(buffer);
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
                io_status_block.into_deferred(&cp),
                out,
                completion_filter,
                watch_tree,
                info_class,
                rq,
            )
        };
    }
    let ev_ref = prepare_io_event(rq, event)?;
    // SAFETY: `out` satisfies `rq`.
    let r =
        unsafe { file::notify_directory_as(h, completion_filter, watch_tree, info_class, out, rq) }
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

/// Core implementation of `NtFlushBuffersFile` / `NtFlushBuffersFileEx`.
pub(super) fn flush_buffers_file_core(
    rq: &Requestor<'_>,
    file_handle: Handle,
) -> Result<file::IoResult, NtError> {
    file::flush_as(file_handle.as_u64(), rq).map_err(io_error_to_status)
}

/// Core implementation of `NtQueryFullAttributesFile`.
pub(super) fn query_full_attributes_file_core(
    rq: &Requestor<'_>,
    oa: CapturedObjectAttributes,
) -> Result<(NTSTATUS, [u8; 56]), NtError> {
    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x20;
    const FILE_NETWORK_OPEN_INFORMATION: u32 = 34;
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
        dos_devices: crate::object::Whose::caller(oa_attrs),
        ..Extra::default()
    };
    let (ob, _, _) = file::open_object_as(&req, &name, &extra, rq)?;
    let mut net_info = [0u8; 56];
    // SAFETY: `ob` holds a live reference to the opened `FILE_OBJECT`.
    let q = unsafe {
        file::query_information_object(ob.cast(), FILE_NETWORK_OPEN_INFORMATION, &mut net_info)
    };
    drop(ob);
    let r = q.map_err(io_error_to_status)?;
    Ok((r.status, net_info))
}

/// Core implementation of `NtDeleteFile`.
pub(super) fn delete_file_core(rq: &Requestor<'_>, oa: CapturedObjectAttributes) -> NtResult {
    const DELETE_ACCESS: u32 = 0x0001_0000;
    const FILE_DELETE_ON_CLOSE: u32 = 0x0000_1000;
    const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x20;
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
        dos_devices: crate::object::Whose::caller(oa_attrs),
        ..Extra::default()
    };
    let (ob, _, _) = file::open_object_as(&req, &name, &extra, rq)?;
    drop(ob);
    Ok(NtSuccess::SUCCESS)
}

/// Core implementation of `NtCancelIoFile`.
pub(super) fn cancel_io_file_core(rq: &Requestor<'_>, file_handle: Handle) -> Result<(), NtError> {
    let held = crate::object::handle::lookup::<
        nk_ntabi::io::FILE_OBJECT,
        crate::object::handle::NoAccess,
    >(file_handle, rq)?;
    let cur_thread = crate::kcore::pcr::current_thread().addr();
    // SAFETY: `held` keeps `FILE_OBJECT` alive.
    let _ = unsafe { super::irp::cancel_async_irps(held.as_ptr(), Some(cur_thread), None) };
    Ok(())
}

/// Core implementation of `NtCancelIoFileEx`.
pub(super) fn cancel_io_file_ex_core(
    rq: &Requestor<'_>,
    file_handle: Handle,
    io_request_to_cancel: UserVa,
) -> Result<NTSTATUS, NtError> {
    let held = crate::object::handle::lookup::<
        nk_ntabi::io::FILE_OBJECT,
        crate::object::handle::NoAccess,
    >(file_handle, rq)?;
    let filter = (!io_request_to_cancel.is_null()).then_some(io_request_to_cancel.addr());
    // SAFETY: `held` keeps `FILE_OBJECT` alive.
    let cancelled = unsafe { super::irp::cancel_async_irps(held.as_ptr(), None, filter) };
    Ok(if cancelled == 0 {
        STATUS_NOT_FOUND
    } else {
        STATUS_SUCCESS
    })
}

/// Core implementation of `NtCancelSynchronousIoFile`.
pub(super) fn cancel_synchronous_io_file_core(
    rq: &Requestor<'_>,
    thread_handle: Handle,
    io_request_to_cancel: UserVa,
) -> Result<NTSTATUS, NtError> {
    let thread_ref = crate::object::handle::lookup::<
        crate::kcore::thread::Thread,
        crate::kcore::thread::ThreadTerminate,
    >(thread_handle, rq)?
    .into_inner();
    let iosb_filter = (!io_request_to_cancel.is_null()).then_some(io_request_to_cancel.addr());
    // SAFETY: `thread_ref` keeps the target `Thread` alive across cancellation.
    let cancelled =
        unsafe { super::irp::cancel_synchronous_irps(thread_ref.as_ptr(), iosb_filter) };
    Ok(if cancelled > 0 {
        STATUS_SUCCESS
    } else {
        STATUS_NOT_FOUND
    })
}

/// Core implementation of `NtCreateNamedPipeFile`.
#[allow(clippy::too_many_arguments)]
pub(super) fn create_named_pipe_file_core(
    rq: &Requestor<'_>,
    desired_access: u32,
    mut oa: CapturedObjectAttributes,
    share_access: u32,
    create_disposition: u32,
    create_options: u32,
    pipe_params: NAMED_PIPE_CREATE_PARAMETERS,
) -> Result<(file::PendingFileHandle, IO_STATUS_BLOCK), NtError> {
    let root = oa.root();
    let oa_attrs = oa.attributes();
    let qos = oa.qos();
    let security_descriptor = oa.take_security_descriptor()?;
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
        security_descriptor,
        driver_ctx: super::file::DriverCreateContext::EMPTY,
        dos_devices: crate::object::Whose::caller(oa_attrs),
    };
    let (pending, result) = file::open_pending_as(&req, &name, &extra, rq)?;
    let iosb = IO_STATUS_BLOCK {
        Status: result.status,
        Information: result.information,
    };
    Ok((pending, iosb))
}

/// Core implementation of `NtLockFile`.
#[allow(clippy::too_many_arguments)]
pub(super) fn lock_file_core(
    rq: &Requestor<'_>,
    file_handle: Handle,
    event: Handle,
    io_status_block: impl IosbSink,
    off: i64,
    len: i64,
    key: u32,
    flags: u8,
) -> NtResult {
    let ev_ref = prepare_io_event(rq, event)?;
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

/// Core implementation of `NtUnlockFile`.
pub(super) fn unlock_file_core(
    rq: &Requestor<'_>,
    file_handle: Handle,
    off: i64,
    len: i64,
    key: u32,
) -> Result<file::IoResult, NtError> {
    file::lock_control_as(
        file_handle.as_u64(),
        IRP_MN_UNLOCK_SINGLE,
        0,
        off,
        len,
        key,
        rq,
    )
    .map_err(io_error_to_status)
}

/// Core implementation of `NtQueryEaFile`.
#[allow(clippy::too_many_arguments)]
pub(super) fn query_ea_file_core(
    rq: &Requestor<'_>,
    file_handle: Handle,
    buffer: IoBuffer,
    return_single_entry: bool,
    ea_list: Option<&[u8]>,
    index: Option<u32>,
    restart_scan: bool,
) -> Result<file::IoResult, NtError> {
    file::query_ea_as(
        rq,
        file_handle.as_u64(),
        buffer,
        return_single_entry,
        ea_list,
        index,
        restart_scan,
    )
    .map_err(io_error_to_status)
}

/// Core implementation of `NtSetEaFile`.
pub(super) fn set_ea_file_core(
    rq: &Requestor<'_>,
    file_handle: Handle,
    captured: &[u8],
) -> Result<file::IoResult, NtError> {
    file::set_ea_captured(file_handle.as_u64(), captured, rq).map_err(io_error_to_status)
}

/// Core implementation of `NtQueryQuotaInformationFile`.
#[allow(clippy::too_many_arguments)]
pub(super) fn query_quota_file_core(
    rq: &Requestor<'_>,
    file_handle: Handle,
    buffer: IoBuffer,
    return_single_entry: bool,
    sid_list: Option<&[u8]>,
    start_sid: Option<&[u8]>,
    restart_scan: bool,
) -> Result<file::IoResult, NtError> {
    file::query_quota_as(
        rq,
        file_handle.as_u64(),
        buffer,
        return_single_entry,
        sid_list,
        start_sid,
        restart_scan,
    )
    .map_err(io_error_to_status)
}

/// Core implementation of `NtSetQuotaInformationFile`.
pub(super) fn set_quota_file_core(
    rq: &Requestor<'_>,
    file_handle: Handle,
    captured: &[u8],
) -> Result<file::IoResult, NtError> {
    file::set_quota_captured(file_handle.as_u64(), captured, rq).map_err(io_error_to_status)
}

/// Core implementation of `NtReadFileScatter` / `NtWriteFileGather` after
/// segment-array capture and validation.
#[allow(clippy::too_many_arguments)]
pub(super) fn scatter_gather_io_core(
    rq: &Requestor<'_>,
    major: u8,
    file_handle: Handle,
    event: Handle,
    apc_routine: UserVa,
    apc_context: UserVa,
    io_status_block: impl IosbSink,
    segs: &[usize],
    total_len: usize,
    base_off: Option<i64>,
) -> NtResult {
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
            io_status_block.into_deferred(&cp),
            segs,
            total_len,
            base_off,
            rq,
        )
    }
}
