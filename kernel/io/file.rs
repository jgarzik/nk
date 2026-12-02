//! The requestor side of I/O: open a name, read, write, flush, send
//! control codes, close. This is what the system services
//! `NtCreateFile`, `NtCreateNamedPipeFile`, `NtCreateMailslotFile`,
//! `NtReadFile`, `NtWriteFile`, `NtFlushBuffersFile`,
//! `NtDeviceIoControlFile`, `NtFsControlFile` and `NtClose` do on
//! Windows, called both by the `Nt*`/`Zw*` system services (`io/zwfile.rs`)
//! and by kernel self-tests.
//!
//! An open resolves its name in the object namespace. The look-up stops
//! at a device; what is left of the path is the device's to parse, so
//! it goes to the driver in a create request as the new file object's
//! name. The create, and every later request on the file, is sent to
//! the top of the stack that device is in, in an IRP with a location
//! for each device of the stack ([`related_device`]). The file object is an object-manager object and the open
//! returns a handle to it. The handle's closing, when it is the last,
//! sends the driver a cleanup request; the last reference's going
//! sends the close request and lets go of the device.
//!
//! Each request is a real IRP sent to the driver's dispatch routine.
//! Buffers are passed the way the device or control code asks for:
//! buffered, direct, or neither. A request the driver pends is waited
//! for; it may also be started, cancelled, and waited for later
//! ([`Pending`]).
//!
//! The requestor owns the IRP: completion hands back the results and
//! signals, and the requestor frees the IRP once it has seen that. So a
//! request can be cancelled at any time before its requestor lets go,
//! completed or not.

use super::{TAG_FILE_NAME, device, irp, mdl};
use crate::ke::seh::Guard;
use crate::mm::{pool, user};
use crate::ob::object::ObRef;
use crate::ob::{handle, object};
use crate::{ke, ob, se};
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_ntabi::io::*;
use nk_ntabi::se::{ACCESS_STATE, AUX_ACCESS_DATA};
use nk_ntabi::status::*;
use nk_ob::handles::Mode;

/// What a request came back with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoResult {
    pub status: NTSTATUS,
    pub information: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoError {
    NoMemory,
    /// The handle does not name an open file, or (for user mode) was
    /// not granted the access the request needs: the status says which.
    Handle(NTSTATUS),
    /// The driver returned something other than `STATUS_PENDING` without
    /// having completed the request, which the driver contract forbids.
    NotCompleted {
        dispatch_status: NTSTATUS,
    },
    /// The dispatch routine returned a different status than it completed
    /// the request with, which the driver contract forbids.
    StatusMismatch {
        dispatch_status: NTSTATUS,
        completed: NTSTATUS,
    },
    /// The I/O manager cannot use a buffer of the request: no driver
    /// saw it, and it fails with this status.
    Refused(NTSTATUS),
}

impl IoError {
    /// Canonical conversion of an I/O manager error to an `NTSTATUS` (ARCH-5).
    /// Never turns a `StatusMismatch` or `NotCompleted` into a success status.
    pub fn status(self) -> NTSTATUS {
        match self {
            Self::NoMemory => STATUS_INSUFFICIENT_RESOURCES,
            Self::Handle(s) | Self::Refused(s) => s,
            Self::NotCompleted { dispatch_status: s }
            | Self::StatusMismatch {
                dispatch_status: s, ..
            } => {
                if nt_error(s) {
                    s
                } else {
                    STATUS_UNSUCCESSFUL
                }
            }
        }
    }
}

/// `FILE_VALID_PIPE_OPTION_FLAGS` and `FILE_VALID_MAILSLOT_OPTION_FLAGS`
/// (`ntifs.h`): write-through and the two synchronous modes.
const FILE_VALID_PIPE_OPTION_FLAGS: u32 = 0x32;

/// What is opened.
#[derive(Clone, Copy)]
pub enum Kind {
    /// A file or device (`NtCreateFile`): `IRP_MJ_CREATE`.
    File,
    /// An instance of a named pipe (`NtCreateNamedPipeFile`):
    /// `IRP_MJ_CREATE_NAMED_PIPE`, with these parameters.
    NamedPipe(NAMED_PIPE_CREATE_PARAMETERS),
    /// A mailslot (`NtCreateMailslotFile`): `IRP_MJ_CREATE_MAILSLOT`,
    /// with these parameters.
    #[cfg_attr(not(feature = "selftest"), allow(dead_code))]
    Mailslot(MAILSLOT_CREATE_PARAMETERS),
}

/// An open, as the system services take it.
pub struct OpenRequest<'a> {
    /// A path in the object namespace; relative to `root` if there is
    /// one.
    pub name: &'a str,
    /// A handle to a directory object or to an open file
    /// (`OBJECT_ATTRIBUTES.RootDirectory`).
    pub root: Option<u64>,
    pub desired_access: u32,
    pub share_access: u32,
    pub create_options: u32,
    pub disposition: u32,
    pub kind: Kind,
    /// `KERNEL_MODE` or `USER_MODE`: on whose behalf the request is
    /// made (`Irp->RequestorMode`).
    pub requestor_mode: i8,
}

impl<'a> OpenRequest<'a> {
    /// Open what `name` leads to, as the oracle's runner does on
    /// Windows for a plain `open` step: for reading and writing,
    /// synchronously, shared with nobody, and only if it exists.
    pub const fn new(name: &'a str) -> Self {
        Self {
            name,
            root: None,
            // GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE
            desired_access: 0xC010_0000,
            share_access: 0,
            create_options: FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE,
            disposition: FILE_OPEN,
            kind: Kind::File,
            requestor_mode: KERNEL_MODE,
        }
    }
}

/// What the requestor keeps while its request is on its way: where the
/// results go, and what is signalled when they are there.
struct Waiting {
    iosb: IO_STATUS_BLOCK,
    done: KEVENT,
}

/// A request that has been sent. It may be complete already.
pub struct Pending {
    irp: *mut IRP,
    waiting: Box<Waiting>,
    dispatch_status: NTSTATUS,
    /// The file object, if the request holds a reference to it: one
    /// made through a handle does, until it has been waited for.
    held: *mut FILE_OBJECT,
}

impl Pending {
    /// Whether the driver returned `STATUS_PENDING` for this request.
    #[cfg(feature = "selftest")]
    pub fn is_pending(&self) -> bool {
        self.dispatch_status == STATUS_PENDING
    }

    /// Ask the driver to give the request up
    /// ([`irp::IoCancelIrp`]). `false` if the driver had no cancel
    /// routine set: the request is past cancelling, or was never
    /// cancellable.
    #[cfg(feature = "selftest")]
    pub fn cancel(&self) -> bool {
        // SAFETY: the requestor owns the IRP until `wait` frees it.
        unsafe { irp::IoCancelIrp(self.irp) != 0 }
    }

    /// Wait for the request to complete, and return what it came back
    /// with: the status its system service returns on Windows, and the
    /// status block's count. The status is the dispatch routine's for
    /// a request completed before the routine returned, and the final
    /// status of one the driver pended. They differ when the results
    /// could not be copied to a user-mode requestor: the fault is the
    /// final status, and no fault of the driver's.
    pub fn wait(mut self) -> Result<IoResult, IoError> {
        let done = &raw mut self.waiting.done;
        let completed;
        // SAFETY: the event lives in `self.waiting` until this returns;
        // the IRP is the requestor's to free once it has completed, and
        // the file object's reference the request's to give up then.
        unsafe {
            if self.dispatch_status != STATUS_PENDING && ke::wait::KeReadStateEvent(done) == 0 {
                // The driver neither completed the request nor said it
                // would later. It may still hold the IRP, which points
                // at this request's results and its file: leave all be.
                let dispatch_status = self.dispatch_status;
                core::mem::forget(self);
                return Err(IoError::NotCompleted { dispatch_status });
            }
            if (*self.irp).RequestorMode != KERNEL_MODE {
                // Allow process/thread termination (and alerts when opened with
                // `FILE_SYNCHRONOUS_IO_ALERT`, IO-8) to wake a user-mode thread
                // blocked in synchronous I/O, cancel the pended IRP cleanly,
                // and then wait uninterruptibly until the driver actually
                // finishes completing it so `self.waiting.done` stays valid.
                let alertable = !self.held.is_null() && (*self.held).Flags & FO_ALERTABLE_IO != 0;
                let wst =
                    ke::wait::wait_as(Some(done.cast()), None, nk_ntabi::io::USER_MODE, alertable);
                if wst != 0 {
                    let _ = irp::IoCancelIrp(self.irp);
                    ke::wait::wait(Some(done.cast()), None);
                }
            } else {
                ke::wait::wait(Some(done.cast()), None);
            }
            // What the driver completed the request with, which final
            // completion leaves in the IRP.
            completed = (*self.irp).IoStatus.Status;
            irp::free(self.irp);
            if !self.held.is_null() {
                object::dereference(self.held.cast());
            }
        }
        if self.dispatch_status == STATUS_PENDING {
            return Ok(IoResult {
                status: self.waiting.iosb.Status,
                information: self.waiting.iosb.Information,
            });
        }
        if self.dispatch_status != completed {
            return Err(IoError::StatusMismatch {
                dispatch_status: self.dispatch_status,
                completed,
            });
        }
        Ok(IoResult {
            status: self.dispatch_status,
            information: self.waiting.iosb.Information,
        })
    }
}

/// What [`start`] owes if the dispatch routine is unwound: the critical
/// region it called the routine in.
///
/// # Safety
/// The thread is in that critical region.
unsafe fn leave_critical_region(_: *mut c_void) {
    ke::mutex::KeLeaveCriticalRegion();
}

/// Fill in the common requestor fields and send the IRP on behalf of
/// `mode`.
///
/// If an exception unwinds the dispatch routine, the request is still
/// its driver's: the IRP, and the block of results and event the IRP
/// points to, are left where they are.
///
/// # Safety
/// `irp` must be a fresh IRP from [`request`] whose next stack location
/// is set up. Whatever buffers it names stay valid until the returned
/// request has been waited for.
unsafe fn start(file: *mut FILE_OBJECT, irp: *mut IRP, mode: i8) -> Pending {
    // SAFETY: per the contract.
    unsafe { start_with_iosb(file, irp, mode, 0) }
}

/// As [`start`], recording `caller_iosb` on the IRP's intrusive thread entry so
/// `NtCancelSynchronousIoFile` (IO-3) can match an explicit `IoRequestToCancel`.
///
/// # Safety
/// As [`start`].
unsafe fn start_with_iosb(
    file: *mut FILE_OBJECT,
    irp: *mut IRP,
    mode: i8,
    caller_iosb: usize,
) -> Pending {
    // SAFETY: an all-zero event is a valid value (integers and null
    // pointers); it is initialised properly just below.
    let done: KEVENT = unsafe { core::mem::zeroed() };
    let mut waiting = Box::new(Waiting {
        iosb: IO_STATUS_BLOCK {
            Status: STATUS_PENDING,
            Information: 0,
        },
        done,
    });
    // SAFETY: per the contract; the boxed results and event stay where
    // they are until `Pending::wait` has seen the request complete.
    unsafe {
        ke::wait::KeInitializeEvent(&raw mut waiting.done, 0, 0);
        (*irp).UserIosb = &raw mut waiting.iosb;
        (*irp).UserEvent = &raw mut waiting.done;
        irp::requestor_keeps(irp);
        (*irp).RequestorMode = mode;
        let cur_thread = ke::pcr::current_thread();
        super::irp::bind_current_thread(irp);
        (*irp).ApcEnvironment = cur_thread.add(nk_ntabi::thread::APC_STATE_INDEX).read() as i8;
        (*irp).OriginalFileObject = file;
        (*irp::next_location(irp)).FileObject = file;
        irp::enroll_sync_irp(irp, caller_iosb);
        // Windows calls the driver for a synchronous request with kernel
        // APCs off, in a critical region; a driver can ask, and
        // nkc-mutex does (oracle/nkc-mutex.txt). The request goes to
        // the device it was sized for (`request`).
        let device_object = (*irp::next_location(irp)).DeviceObject;
        let guard = Guard::Undo {
            undo: leave_critical_region,
            context: core::ptr::null_mut(),
        };
        let dispatch_status =
            ke::mutex::in_critical_region(|| irp::call_driver(device_object, irp, &guard));
        Pending {
            irp,
            waiting,
            dispatch_status,
            held: core::ptr::null_mut(),
        }
    }
}

/// Send the IRP on the kernel's own behalf and wait for it to complete.
///
/// # Safety
/// As [`start`].
unsafe fn submit(file: *mut FILE_OBJECT, irp: *mut IRP) -> Result<IoResult, IoError> {
    // SAFETY: per the contract.
    unsafe { start(file, irp, KERNEL_MODE) }.wait()
}

/// The device a request on `file` is sent to: the top of the stack of
/// the file system's volume device, for a file opened on a mounted
/// volume, else of the stack the file's device is in
/// ([`IoGetRelatedDeviceObject`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetrelateddeviceobject)).
/// The file stays counted on the device that was named.
///
/// # Safety
/// `file` must be an open file object.
pub unsafe fn related_device(file: *mut FILE_OBJECT) -> *mut DEVICE_OBJECT {
    // IO-1: Honor `DeviceObjectHint` recorded in `NkFileExt` so creates and
    // subsequent requests route directly to the hinted device (bypassing
    // filters attached above it).
    if let Some(ext) = ext(file) {
        let hint = ext.device_hint.load(core::sync::atomic::Ordering::Acquire);
        if !hint.is_null() {
            return hint;
        }
    }
    // SAFETY: per the contract: an open file holds its device, and the
    // block of a mounted volume it holds a reference to.
    unsafe {
        let vpb = (*file).Vpb.cast::<VPB>();
        if !vpb.is_null() && !(*vpb).DeviceObject.is_null() {
            return device::top((*vpb).DeviceObject);
        }
        device::top((*file).DeviceObject)
    }
}

/// A new IRP for a request on `file`, with its next location's function
/// set: sized for the whole stack the file's device is in, and with the
/// top of that stack, where [`start`] sends it, in its next location.
/// The top is found once: a device attached between sizing the IRP and
/// sending it does not get an IRP too small for it.
///
/// # Safety
/// `file` must be a live file object.
unsafe fn request(
    file: *mut FILE_OBJECT,
    major: u8,
    parameters: [u64; 4],
) -> Result<*mut IRP, IoError> {
    // SAFETY: per the contract.
    unsafe {
        let top = related_device(file);
        let irp = irp::alloc((*top).StackSize);
        if irp.is_null() {
            return Err(IoError::NoMemory);
        }
        let location = irp::next_location(irp);
        (*location).MajorFunction = major;
        (*location).Parameters = parameters;
        (*location).DeviceObject = top;
        Ok(irp)
    }
}

/// Magic tag verifying an `OpenPacket` passed as `ParseContext` to
/// [`parse_device`] / [`parse_file`] (`IopParseDevice`, ARCH-4).
const OPEN_PACKET_MAGIC: u64 = u64::from_le_bytes(*b"NKOPNPKT");

/// Maximum number of `STATUS_REPARSE` redirections followed during one open
/// (`IO-1`, matching Windows' `MAX_REPARSE` bound).
const MAX_REPARSE: usize = 32;

/// Internal parse context passed through `ob::open_by_name_with_state` into
/// [`parse_device`] / [`parse_file`] (`IopParseDevice` / `IopParseFile`).
#[repr(C)]
struct OpenPacket<'a> {
    magic: u64,
    request: &'a OpenRequest<'a>,
    extra: &'a Extra,
    related: Option<ObRef>,
    io_result: Option<IoResult>,
    granted: u32,
    reparse_name: Option<Vec<u16>>,
}

/// Atomically set `bits` in `(*file).Flags` (IO-2).
///
/// # Safety
/// `file` is a live `FILE_OBJECT`.
#[inline]
pub unsafe fn set_file_flags(file: *mut FILE_OBJECT, bits: u32) {
    // SAFETY: per the contract; `Flags` is a 4-byte aligned `u32` field.
    unsafe {
        core::sync::atomic::AtomicU32::from_ptr(&raw mut (*file).Flags)
            .fetch_or(bits, core::sync::atomic::Ordering::AcqRel);
    }
}

/// Atomically clear `bits` in `(*file).Flags` (IO-2).
///
/// # Safety
/// `file` is a live `FILE_OBJECT`.
#[inline]
pub unsafe fn clear_file_flags(file: *mut FILE_OBJECT, bits: u32) {
    // SAFETY: per the contract; `Flags` is a 4-byte aligned `u32` field.
    unsafe {
        core::sync::atomic::AtomicU32::from_ptr(&raw mut (*file).Flags)
            .fetch_and(!bits, core::sync::atomic::Ordering::AcqRel);
    }
}

/// Atomically replace bits masked by `mask` in `(*file).Flags` with `value` (IO-2).
///
/// # Safety
/// `file` is a live `FILE_OBJECT`.
#[inline]
pub unsafe fn update_file_flags(file: *mut FILE_OBJECT, mask: u32, value: u32) {
    // SAFETY: per the contract; `Flags` is a 4-byte aligned `u32` field.
    let flags = unsafe { core::sync::atomic::AtomicU32::from_ptr(&raw mut (*file).Flags) };
    let _ = flags.try_update(
        core::sync::atomic::Ordering::AcqRel,
        core::sync::atomic::Ordering::Acquire,
        |cur| Some((cur & !mask) | (value & mask)),
    );
}

/// `DEVICE_TYPE`'s `OB_PARSE_METHOD` (`IopParseDevice`, ARCH-4, IO-1):
///
/// - When `object_type == &DEVICE_TYPE`, `remaining_name` is empty, and
///   `context` is not an [`OpenPacket`], returns a referenced pointer to the
///   `DEVICE_OBJECT` itself (enabling `ObReferenceObjectByName(IoDeviceObjectType)`
///   and `ObOpenObjectByName(IoDeviceObjectType)`).
/// - Otherwise (for `FILE_TYPE` or null `object_type`), performs the full
///   device/file open (`IRP_MJ_CREATE` / `NAMED_PIPE` / `MAILSLOT`), handles
///   `STATUS_REPARSE` without sending cleanup/close to the reparsing driver,
///   and returns the referenced `FILE_OBJECT`.
///
/// # Safety
/// Called by `ob::open_by_name_with_state` with a live `DEVICE_OBJECT` in
/// `parse_object`, valid `UNICODE_STRING`s, optional `ACCESS_STATE`, optional
/// [`OpenPacket`] in `context`, and a writable `*mut *mut c_void` in `object`.
pub unsafe extern "C" fn parse_device(
    parse_object: *mut c_void,
    object_type: *mut c_void,
    access_state: *mut c_void,
    access_mode: i8,
    attributes: u32,
    _complete_name: *mut UNICODE_STRING,
    remaining_name: *mut UNICODE_STRING,
    context: *mut c_void,
    _security_qos: *mut c_void,
    object: *mut *mut c_void,
) -> NTSTATUS {
    if parse_object.is_null() || object.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let remainder = unsafe {
        if remaining_name.is_null() || (*remaining_name).Length == 0 {
            &[][..]
        } else {
            core::slice::from_raw_parts(
                (*remaining_name).Buffer,
                usize::from((*remaining_name).Length) / 2,
            )
        }
    };
    // SAFETY: `context` is either null or points to an `OpenPacket` created by
    // `open_object_as` / `parse_file` (external callers pass null per WDK).
    let is_pkt = !context.is_null() && unsafe { context.cast::<u64>().read() == OPEN_PACKET_MAGIC };

    // Direct `DEVICE_OBJECT` lookup via `ObReferenceObjectByName` /
    // `ObOpenObjectByName` with `IoDeviceObjectType` (ARCH-4).
    if !is_pkt
        && core::ptr::eq(
            object_type.cast::<object::ObjectType>(),
            &raw const object::DEVICE_TYPE,
        )
    {
        if !remainder.is_empty() {
            return STATUS_OBJECT_NAME_NOT_FOUND;
        }
        // SAFETY: `parse_object` is a live `DEVICE_OBJECT`; take a ref for caller.
        unsafe {
            let out_ref = ObRef::new(parse_object.cast());
            object.write_unaligned(out_ref.into_raw().cast());
        }
        return STATUS_SUCCESS;
    }

    if !object_type.is_null()
        && !core::ptr::eq(
            object_type.cast::<object::ObjectType>(),
            &raw const object::FILE_TYPE,
        )
    {
        return STATUS_OBJECT_TYPE_MISMATCH;
    }

    // Default open parameters when invoked externally via `ObOpenObjectByName`
    // / `ObReferenceObjectByName` without an `OpenPacket`.
    let default_desired = if !access_state.is_null() {
        // SAFETY: `access_state` is a live `ACCESS_STATE`.
        unsafe {
            let as_ref = &*access_state.cast::<ACCESS_STATE>();
            as_ref.RemainingDesiredAccess | as_ref.PreviouslyGrantedAccess
        }
    } else {
        0x0010_0000 // SYNCHRONIZE
    };
    let default_req = OpenRequest {
        name: "",
        root: None,
        desired_access: default_desired,
        share_access: 0x7, // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
        create_options: 0,
        disposition: FILE_OPEN,
        kind: Kind::File,
        requestor_mode: access_mode,
    };
    let mut default_loc_flags = 0u8;
    if attributes & nk_ntabi::ob::OBJ_CASE_INSENSITIVE == 0 {
        default_loc_flags |= SL_CASE_SENSITIVE;
    }
    if attributes & nk_ntabi::ob::OBJ_FORCE_ACCESS_CHECK != 0 {
        default_loc_flags |= SL_FORCE_ACCESS_CHECK;
    }
    let default_extra = Extra {
        location_flags: default_loc_flags,
        ..Extra::default()
    };

    // Extract `(req, extra, related)` and optional output packet reference.
    let (request, extra, related, pkt_ptr): (
        &OpenRequest<'_>,
        &Extra,
        Option<ObRef>,
        *mut OpenPacket<'_>,
    ) = if is_pkt {
        // SAFETY: `is_pkt` verified `context` points to a live `OpenPacket`.
        let pkt = unsafe { &mut *context.cast::<OpenPacket<'_>>() };
        let rel = pkt.related.take();
        (pkt.request, pkt.extra, rel, core::ptr::from_mut(pkt))
    } else {
        (&default_req, &default_extra, None, core::ptr::null_mut())
    };

    let device = parse_object.cast::<DEVICE_OBJECT>();
    // Finding the device and counting the open are two steps, and the
    // device may be deleted between them: `ob::open_by_name_with_state`
    // holds a pointer reference until the device's own count has been taken.
    // SAFETY: `device` is live during `parse_device`. A device still being
    // initialized is not opened.
    let live = unsafe {
        let counted = device::reference_unless_deleted(device);
        let ready = counted && (*device).Flags & DO_DEVICE_INITIALIZING == 0;
        if counted && !ready {
            device::dereference(device);
        }
        ready
    };
    if !live {
        return STATUS_NO_SUCH_DEVICE;
    }
    let desired = object::FILE_TYPE.resolve_access(request.desired_access);
    let itself = remainder.is_empty() && related.is_none();
    const FILE_DEVICE_SECURE_OPEN: u32 = 0x100;
    // SAFETY: the device is counted.
    let (has_vpb, secure_open) = unsafe {
        (
            !(*device).Vpb.is_null(),
            (*device).Characteristics & FILE_DEVICE_SECURE_OPEN != 0,
        )
    };
    let force_check = extra.location_flags & SL_FORCE_ACCESS_CHECK != 0;
    if itself || secure_open {
        // SAFETY: `device` is a live counted device object.
        if let Err(status) = unsafe {
            ob::check_access(
                device.cast(),
                request.desired_access,
                request.requestor_mode,
                force_check,
            )
        } {
            // SAFETY: the count taken above.
            unsafe { device::dereference(device) };
            return status;
        }
    }
    let vpb = if has_vpb && !super::mount::direct_open(itself, desired) {
        // SAFETY: as above; at `PASSIVE_LEVEL`, as an open is.
        match unsafe { super::mount::mounted(device, itself) } {
            Ok(vpb) => vpb,
            Err(status) => {
                // SAFETY: the count taken above.
                unsafe { device::dereference(device) };
                return status;
            }
        }
    } else {
        core::ptr::null_mut()
    };
    // IO-1: Validate `DeviceObjectHint` (when provided) belongs to the target
    // device stack and take a counted OB reference on it before creating the file.
    let hint_dev = if extra.device_object_hint != 0 {
        let hint_ptr =
            core::ptr::with_exposed_provenance_mut::<DEVICE_OBJECT>(extra.device_object_hint);
        // SAFETY: `device` is counted and `vpb` (when non-null) is referenced.
        let stack_base = unsafe {
            if !vpb.is_null() && !(*vpb).DeviceObject.is_null() {
                (*vpb).DeviceObject
            } else {
                device
            }
        };
        // SAFETY: `stack_base` is live; `reference_in_stack` checks pointer
        // equality under `DATABASE` before taking a reference.
        if !unsafe { device::reference_in_stack(stack_base, hint_ptr) } {
            // SAFETY: release references taken above.
            unsafe {
                if !vpb.is_null() {
                    super::mount::release(vpb);
                }
                device::dereference(device);
            }
            return STATUS_INVALID_DEVICE_OBJECT_PARAMETER;
        }
        hint_ptr
    } else {
        core::ptr::null_mut()
    };
    let Some(body) = alloc_file_object() else {
        // SAFETY: the count and the block's reference taken above.
        unsafe {
            if !hint_dev.is_null() {
                object::dereference(hint_dev.cast());
            }
            if !vpb.is_null() {
                super::mount::release(vpb);
            }
            device::dereference(device);
        }
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let file = body.cast::<FILE_OBJECT>();
    // SAFETY: an all-zero access state, and its auxiliary data, are
    // valid values (integers and null pointers).
    let (mut state, mut aux): (ACCESS_STATE, AUX_ACCESS_DATA) = unsafe { core::mem::zeroed() };
    let (state, aux) = (&raw mut state, &raw mut aux);
    let mut qos_storage = extra.qos;
    let qos_ptr = match &mut qos_storage {
        Some(q) => core::ptr::from_mut(q).cast(),
        None => core::ptr::null_mut(),
    };
    let mut sec_ctx = IO_SECURITY_CONTEXT {
        SecurityQos: qos_ptr,
        AccessState: state,
        DesiredAccess: desired,
        FullCreateOptions: request.create_options,
    };
    let sec_ctx_addr = &raw mut sec_ctx as u64;
    let options = create_options(request.disposition, request.create_options);
    let share = request.share_access as u16;
    let mut kind = request.kind;
    let (major, parameters) = match &mut kind {
        Kind::NamedPipe(pipe) => (
            IRP_MJ_CREATE_NAMED_PIPE,
            create_pipe_parameters(
                sec_ctx_addr,
                options,
                share,
                core::ptr::from_mut(pipe) as u64,
            ),
        ),
        Kind::Mailslot(mailslot) => (
            IRP_MJ_CREATE_MAILSLOT,
            create_pipe_parameters(
                sec_ctx_addr,
                options,
                share,
                core::ptr::from_mut(mailslot) as u64,
            ),
        ),
        Kind::File => {
            let ea_len = extra.ea_buffer.as_ref().map_or(0, |b| b.len() as u32);
            (
                IRP_MJ_CREATE,
                create_parameters(sec_ctx_addr, options, extra.file_attributes, share, ea_len),
            )
        }
    };
    // SAFETY: `device` is counted, so it is live; `file` is a fresh
    // zeroed object of the right size; the locals above outlive the
    // request, which is waited for here.
    let result = unsafe {
        (*file).Type = IO_TYPE_FILE;
        (*file).Size = size_of::<FILE_OBJECT>() as i16;
        (*file).DeviceObject = device;
        (*file).Vpb = vpb.cast();
        (*file).RelatedFileObject = related.as_ref().map_or(core::ptr::null_mut(), ObRef::cast);
        if request.create_options & (FILE_SYNCHRONOUS_IO_ALERT | FILE_SYNCHRONOUS_IO_NONALERT) != 0
        {
            (*file).Flags = FO_SYNCHRONOUS_IO;
            if request.create_options & FILE_SYNCHRONOUS_IO_ALERT != 0 {
                (*file).Flags |= FO_ALERTABLE_IO;
            }
        }
        ke::wait::KeInitializeEvent(&raw mut (*file).Lock, 1, 0);
        ke::wait::KeInitializeEvent(&raw mut (*file).Event, 0, 0);
        (*file).IrpList.Flink = &raw mut (*file).IrpList;
        (*file).IrpList.Blink = &raw mut (*file).IrpList;
        se::token::SeCreateAccessState(state, aux, desired, &FILE_GENERIC_MAPPING);
        let named = set_name(file, remainder);
        if let Some(file_ext) = ext(file) {
            if !hint_dev.is_null() {
                file_ext
                    .device_hint
                    .store(hint_dev, core::sync::atomic::Ordering::Release);
            }
            if extra.txn_parameters != 0 {
                file_ext
                    .txn_parameters
                    .store(extra.txn_parameters, core::sync::atomic::Ordering::Release);
            }
        }
        let result = if named {
            self::request(file, major, parameters).and_then(|irp| {
                (*irp).Flags = IRP_CREATE_OPERATION | IRP_SYNCHRONOUS_API | IRP_DEFER_IO_COMPLETION;
                (*irp).Overlay[0] = extra.allocation_size as u64;
                if extra.ecp_list != 0 {
                    (*irp).UserBuffer = core::ptr::with_exposed_provenance_mut(extra.ecp_list);
                }
                (*irp::next_location(irp)).Flags = extra.location_flags;
                if matches!(request.kind, Kind::File)
                    && let Some(ea) = extra.ea_buffer.as_deref()
                    && !ea.is_empty()
                {
                    let system = irp::alloc_system_buffer(irp, ea.len());
                    if system.is_null() {
                        discard(irp);
                        return Err(IoError::NoMemory);
                    }
                    core::ptr::copy_nonoverlapping(ea.as_ptr(), system, ea.len());
                    (*irp).SystemBuffer = system.cast();
                    (*irp).Flags |= IRP_BUFFERED_IO | IRP_DEALLOCATE_BUFFER;
                }
                match start(file, irp, request.requestor_mode).wait() {
                    Err(IoError::NotCompleted { dispatch_status }) => {
                        create_not_completed(related_device(file), major, dispatch_status)
                    }
                    result => result,
                }
            })
        } else {
            Err(IoError::NoMemory)
        };
        let granted = (&raw const (*state).PreviouslyGrantedAccess).read()
            | (&raw const (*state).RemainingDesiredAccess).read();
        se::token::SeDeleteAccessState(state);
        (*file).RelatedFileObject = core::ptr::null_mut();
        result.map(|r| (r, granted))
    };
    let status = match result {
        Ok((r, _)) if r.status == STATUS_REPARSE => {
            // IO-1: The driver redirected the open to `(*file).FileName`.
            // Capture the new target path and tear down `file` WITHOUT
            // sending `IRP_MJ_CLEANUP`/`IRP_MJ_CLOSE` (the driver never opened it).
            if !pkt_ptr.is_null() {
                // SAFETY: `file` is live; `pkt_ptr` is valid for this call.
                unsafe {
                    let target_path = crate::rtl::copy_unicode(&raw const (*file).FileName);
                    (*pkt_ptr).reparse_name = (!target_path.is_empty()).then_some(target_path);
                    (*pkt_ptr).io_result = Some(r);
                }
            }
            STATUS_REPARSE
        }
        Ok((r, granted)) if nt_success(r.status) => {
            if !pkt_ptr.is_null() {
                // SAFETY: `pkt_ptr` is valid for this call.
                unsafe {
                    (*pkt_ptr).io_result = Some(r);
                    (*pkt_ptr).granted = granted;
                }
            }
            if !access_state.is_null() {
                // SAFETY: `access_state` is a live `ACCESS_STATE`.
                unsafe {
                    let as_ref = &mut *access_state.cast::<ACCESS_STATE>();
                    as_ref.PreviouslyGrantedAccess = granted;
                    as_ref.RemainingDesiredAccess = 0;
                }
            }
            // SAFETY: transfer the creator's reference on `body` to `ob`.
            unsafe { object.write_unaligned(body.cast()) };
            return STATUS_SUCCESS;
        }
        Ok((r, _)) => r.status,
        Err(IoError::StatusMismatch {
            dispatch_status,
            completed,
        }) if nt_success(completed) => {
            // IO-4: The file system completed the create with a success status
            // (opening its FCB/CCB) despite returning a mismatched dispatch
            // status. Leave `DeviceObject` / `Vpb` intact so `file::deleted`
            // sends `IRP_MJ_CLEANUP` + `IRP_MJ_CLOSE` and tears down FS state
            // cleanly instead of leaking it.
            // SAFETY: creator's sole reference; `file::deleted` runs cleanup+close
            // and releases `vpb` and `device`.
            unsafe { object::dereference(body) };
            return if nt_error(dispatch_status) {
                dispatch_status
            } else {
                STATUS_UNSUCCESSFUL
            };
        }
        Err(e) => e.status(),
    };
    // SAFETY: the create failed or reparsed, so the driver has nothing open:
    // clear `DeviceObject` and `Vpb` so `deleted` skips `IRP_MJ_CLEANUP`/
    // `IRP_MJ_CLOSE`.
    unsafe {
        (*file).DeviceObject = core::ptr::null_mut();
        (*file).Vpb = core::ptr::null_mut();
        if !vpb.is_null() {
            super::mount::release(vpb);
        }
        device::dereference(device);
        object::dereference(body);
    }
    status
}

/// `FILE_TYPE`'s `OB_PARSE_METHOD` (`IopParseFile` entry): records the related
/// open `FILE_OBJECT` and delegates parsing to its underlying `DEVICE_OBJECT`.
///
/// # Safety
/// Called by `ob::open_by_name_with_state` with a live `FILE_OBJECT` in
/// `parse_object`, valid `UNICODE_STRING`s, optional `OpenPacket` in `context`,
/// and a writable `*mut *mut c_void` in `object`.
pub unsafe extern "C" fn parse_file(
    parse_object: *mut c_void,
    object_type: *mut c_void,
    access_state: *mut c_void,
    access_mode: i8,
    attributes: u32,
    complete_name: *mut UNICODE_STRING,
    remaining_name: *mut UNICODE_STRING,
    context: *mut c_void,
    security_qos: *mut c_void,
    object: *mut *mut c_void,
) -> NTSTATUS {
    if parse_object.is_null() || object.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if !object_type.is_null()
        && !core::ptr::eq(
            object_type.cast::<object::ObjectType>(),
            &raw const object::FILE_TYPE,
        )
    {
        return STATUS_OBJECT_TYPE_MISMATCH;
    }
    // SAFETY: per the contract; an open file holds a reference on its device.
    unsafe {
        let dev = (*parse_object.cast::<FILE_OBJECT>()).DeviceObject;
        // IO-1: Guard null `DeviceObject` (e.g., failed/torn-down file object).
        if dev.is_null() {
            return STATUS_INVALID_HANDLE;
        }
        // Relative opens against a `FILE_OBJECT` reject a leading `\` with
        // `STATUS_OBJECT_PATH_SYNTAX_BAD`, except for `FILE_DEVICE_CONSOLE`
        // (`0x50`, `condrv.sys`), which expects leading-backslash sub-paths
        // (`\Reference`, `\Connect`, `\Input`, `\Output`, `\CurrentIn`, `\CurrentOut`).
        if !remaining_name.is_null()
            && (*remaining_name).Length >= 2
            && !(*remaining_name).Buffer.is_null()
            && (*remaining_name).Buffer.read() == u16::from(b'\\')
            && (*dev).DeviceType != 0x50
        {
            return STATUS_OBJECT_PATH_SYNTAX_BAD;
        }
        let is_pkt = !context.is_null() && context.cast::<u64>().read() == OPEN_PACKET_MAGIC;
        if is_pkt {
            let pkt = &mut *context.cast::<OpenPacket<'_>>();
            pkt.related = Some(ObRef::new(parse_object.cast()));
            parse_device(
                dev.cast(),
                object_type,
                access_state,
                access_mode,
                attributes,
                complete_name,
                remaining_name,
                context,
                security_qos,
                object,
            )
        } else {
            // External `ObOpenObjectByName` with a `FILE_OBJECT` root: wrap a
            // stack-local `OpenPacket` carrying the related file object.
            let default_desired = if !access_state.is_null() {
                let as_ref = &*access_state.cast::<ACCESS_STATE>();
                as_ref.RemainingDesiredAccess | as_ref.PreviouslyGrantedAccess
            } else {
                0x0010_0000
            };
            let req = OpenRequest {
                name: "",
                root: None,
                desired_access: default_desired,
                share_access: 0x7, // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
                create_options: 0,
                disposition: FILE_OPEN,
                kind: Kind::File,
                requestor_mode: access_mode,
            };
            let mut loc_flags = 0u8;
            if attributes & nk_ntabi::ob::OBJ_CASE_INSENSITIVE == 0 {
                loc_flags |= SL_CASE_SENSITIVE;
            }
            if attributes & nk_ntabi::ob::OBJ_FORCE_ACCESS_CHECK != 0 {
                loc_flags |= SL_FORCE_ACCESS_CHECK;
            }
            let extra = Extra {
                location_flags: loc_flags,
                ..Extra::default()
            };
            let mut pkt = OpenPacket {
                magic: OPEN_PACKET_MAGIC,
                request: &req,
                extra: &extra,
                related: Some(ObRef::new(parse_object.cast())),
                io_result: None,
                granted: 0,
                reparse_name: None,
            };
            parse_device(
                dev.cast(),
                object_type,
                access_state,
                access_mode,
                attributes,
                complete_name,
                remaining_name,
                (&raw mut pkt).cast(),
                security_qos,
                object,
            )
        }
    }
}

/// Give a new file object its name: a counted string in a pool block
/// of the I/O manager's, with room for a terminator. An empty name
/// needs no block. `false` without memory.
///
/// # Safety
/// `file` is a fresh file object nothing else has.
unsafe fn set_name(file: *mut FILE_OBJECT, name: &[u16]) -> bool {
    let Ok(bytes) = u16::try_from(name.len() * 2) else {
        return false;
    };
    if bytes == 0 {
        return true;
    }
    let Some(room) = bytes.checked_add(2) else {
        return false;
    };
    let buffer = pool::alloc_zeroed(usize::from(room), TAG_FILE_NAME).cast::<u16>();
    if buffer.is_null() {
        return false;
    }
    // SAFETY: per the contract; the block has room for the name.
    unsafe {
        buffer.copy_from_nonoverlapping(name.as_ptr(), name.len());
        (*file).FileName = UNICODE_STRING {
            Length: bytes,
            MaximumLength: room,
            Buffer: buffer,
        };
    }
    true
}

/// A create request came back from its dispatch routine neither
/// completed nor pending. The driver may still hold the IRP, which
/// points at the file object and at the opener's stack (the security
/// context, the access state, a pipe's or a mailslot's parameters), so
/// the open can neither go on nor be given up: the system stops, naming
/// the routine. Windows goes on to finish the IRP as if it had been
/// completed.
///
/// # Safety
/// `device` is a live device object.
unsafe fn create_not_completed(device: *mut DEVICE_OBJECT, major: u8, status: NTSTATUS) -> ! {
    // SAFETY: per the contract; a device's driver object outlives it.
    let routine = unsafe { (*(*device).DriverObject).MajorFunction[usize::from(major)] }
        .map_or(0, |routine| routine as usize as u64);
    match crate::ldr::module_containing(routine) {
        Some(module) => crate::kd::bugcheck(format_args!(
            "a driver's dispatch routine at {}+{:#x} returned {status:#x} for a create request \
             it had not completed",
            core::str::from_utf8(module.name()).unwrap_or("?"),
            routine - module.base
        )),
        None => crate::kd::bugcheck(format_args!(
            "a driver's dispatch routine at {routine:#x} returned {status:#x} for a create \
             request it had not completed"
        )),
    }
}

/// Open a name: find the device it leads to, make a file object, and
/// send the device's driver the create request. The open waits for a
/// create the driver pends, as `IoCreateFile` does. Returns a handle to the
/// file object and what the driver reported as the result of the create
/// (`IoStatus.Information`: `FILE_OPENED`, `FILE_CREATED`, ...), or the
/// status the open failed with.
pub fn open(request: &OpenRequest<'_>) -> Result<(u64, usize), NTSTATUS> {
    let name: Vec<u16> = request.name.encode_utf16().collect();
    open_as(request, &name, &Extra::default()).map(|(handle, result)| (handle, result.information))
}

/// Magic tag verifying an `NkFileExt` prefix was initialized by [`alloc_file_object`].
const NK_FILE_EXT_MAGIC: u64 = u64::from_le_bytes(*b"NKFEXT01");

/// NK-private per-`FILE_OBJECT` extension stored in `FILE_TYPE`'s `own_front`
/// prefix (ARCH-1, OB-2, OB-3, IO-1).
///
/// Lives in the same pool block as `FILE_OBJECT`, invisible to drivers, and is
/// torn down in [`deleted`] **after** `IRP_MJ_CLOSE` completes so filters can
/// look up/remove contexts and read `TxnParameters` during close, and address
/// reuse can never inherit stale side-table state.
#[repr(C)]
pub struct NkFileExt {
    magic: u64,
    /// Counted OB reference to `DeviceObjectHint` (`IoCreateFileEx` /
    /// `IoCreateFileSpecifyDeviceObjectHint` / `IoCopyDeviceObjectHint`).
    pub device_hint: core::sync::atomic::AtomicPtr<DEVICE_OBJECT>,
    /// KTM `TXN_PARAMETER_BLOCK` pointer (`IoGetTransactionParameterBlock`).
    pub txn_parameters: core::sync::atomic::AtomicUsize,
    /// Per-file-object filter contexts (`FsRtl{Insert,Lookup,Remove}PerFileObjectContext`).
    pub contexts: ke::SpinLock<Vec<usize>>,
    /// Per-file-object SFIO stream identifiers (`Io{Allocate,Get,Free}SfioStreamIdentifier`),
    /// storing `(signature_addr, pool_block_addr)` pairs freed in [`deleted`].
    pub sfio: ke::SpinLock<Vec<(usize, usize)>>,
    /// Target oplock key extracted from `IRP_MJ_CREATE` ECPs; synchronized by
    /// `fsrtl::oplock::OPLOCK_LOCK` and torn down in [`deleted`].
    pub oplock_key: core::cell::UnsafeCell<Option<[u8; 16]>>,
    /// Guards `FILE_OBJECT.IrpList` (intrusive list of in-flight async IRPs on
    /// this file object) at `Rank::FileIrps` (ARCH-5, IO-2).
    pub irp_lock: ke::SpinLock<()>,
}

// SAFETY: `device_hint` and `txn_parameters` are atomic, `contexts` and `sfio`
// are guarded by their `SpinLock`s, and `oplock_key` is only accessed under
// `fsrtl::oplock`'s `OPLOCK_LOCK` or during final `deleted` teardown.
unsafe impl Sync for NkFileExt {}

/// Pool-aligned prefix size reserved in front of `FILE_OBJECT`'s `OBJECT_HEADER`.
pub const FILE_EXT_FRONT: usize = size_of::<NkFileExt>().next_multiple_of(16);

impl NkFileExt {
    fn new() -> Self {
        Self {
            magic: NK_FILE_EXT_MAGIC,
            device_hint: core::sync::atomic::AtomicPtr::new(core::ptr::null_mut()),
            txn_parameters: core::sync::atomic::AtomicUsize::new(0),
            contexts: ke::SpinLock::new(ke::Rank::TableLeaf, Vec::new()),
            sfio: ke::SpinLock::new(ke::Rank::TableLeaf, Vec::new()),
            oplock_key: core::cell::UnsafeCell::new(None),
            irp_lock: ke::SpinLock::new(ke::Rank::FileIrps, ()),
        }
    }
}

/// Allocate a `FILE_OBJECT` via the object manager and initialize its
/// `own_front` [`NkFileExt`] prefix.
fn alloc_file_object() -> Option<*mut u8> {
    let body = object::create(&object::FILE_TYPE, size_of::<FILE_OBJECT>())?;
    // SAFETY: `FILE_TYPE` registered `own_front = FILE_EXT_FRONT`; `body` is a
    // freshly allocated, exclusively owned `FILE_OBJECT`.
    unsafe {
        let ext_ptr = object::own_record(body).cast::<NkFileExt>();
        ext_ptr.write(NkFileExt::new());
    }
    Some(body)
}

/// Return the [`NkFileExt`] prefix of an NK-allocated `FILE_OBJECT`, or `None`
/// if `file` is null or not an OB-managed `FILE_OBJECT` (e.g. a driver's
/// stack-allocated dummy struct).
pub fn ext(file: *mut FILE_OBJECT) -> Option<&'static NkFileExt> {
    // SAFETY: `own_record_if_type` verifies via `pool::info` before dereferencing.
    let ptr =
        unsafe { object::own_record_if_type(file.cast(), &object::FILE_TYPE)? }.cast::<NkFileExt>();
    // SAFETY: `ptr` points to the live `NkFileExt` prefix of `file`.
    let r = unsafe { &*ptr };
    (r.magic == NK_FILE_EXT_MAGIC).then_some(r)
}

/// Return the KTM `TXN_PARAMETER_BLOCK` pointer associated with `file`, or null.
pub fn txn_parameter_block(file: *mut FILE_OBJECT) -> *mut c_void {
    let Some(ext) = ext(file) else {
        return core::ptr::null_mut();
    };
    let addr = ext
        .txn_parameters
        .load(core::sync::atomic::Ordering::Acquire);
    if addr == 0 {
        core::ptr::null_mut()
    } else {
        core::ptr::with_exposed_provenance_mut(addr)
    }
}

/// What `ZwCreateFile` takes beyond an [`OpenRequest`].
#[derive(Default)]
pub struct Extra {
    /// `Parameters.Create.FileAttributes`.
    pub file_attributes: u16,
    /// `Irp->Overlay.AllocationSize`.
    pub allocation_size: i64,
    /// The create's stack location flags (`SL_CASE_SENSITIVE`,
    /// `SL_FORCE_ACCESS_CHECK`).
    pub location_flags: u8,
    /// The handle is inherited by child processes (`OBJ_INHERIT`).
    pub inherit: bool,
    /// An open for kernel mode gives the System process's own name for
    /// the handle, not the kernel handle (no `OBJ_KERNEL_HANDLE`).
    pub process_handle: bool,
    /// Optional validated `FILE_FULL_EA_INFORMATION` buffer for `IRP_MJ_CREATE`
    /// (`Parameters.Create.EaLength` + `Irp->AssociatedIrp.SystemBuffer`).
    pub ea_buffer: Option<Vec<u8>>,
    /// Optional `SECURITY_QUALITY_OF_SERVICE` from `OBJECT_ATTRIBUTES`.
    pub qos: Option<nk_ntabi::se::SECURITY_QUALITY_OF_SERVICE>,
    /// Optional `ECP_LIST` pointer (`IO_DRIVER_CREATE_CONTEXT.ExtraCreateParameter`),
    /// stored in `Irp->UserBuffer` on `IRP_MJ_CREATE`.
    pub ecp_list: usize,
    /// Optional device-object hint (`IO_DRIVER_CREATE_CONTEXT.DeviceObjectHint`).
    pub device_object_hint: usize,
    /// Optional KTM transaction parameter block (`IO_DRIVER_CREATE_CONTEXT.TxnParameters`).
    pub txn_parameters: usize,
}

/// Open a `FILE_OBJECT` without inserting a handle into any handle table,
/// routing through `ob::open_by_name_with_state` -> [`parse_device`] /
/// [`parse_file`] with a bounded [`MAX_REPARSE`] loop for `STATUS_REPARSE`
/// redirections (ARCH-4, IO-1).
///
/// Returns the referenced `ObRef`, granted access mask, and `IoResult`.
pub fn open_object_as(
    request: &OpenRequest<'_>,
    name: &[u16],
    extra: &Extra,
) -> Result<(ObRef, u32, IoResult), NTSTATUS> {
    // A pipe or a mailslot is created with few options
    // (`FILE_VALID_PIPE_OPTION_FLAGS`, `FILE_VALID_MAILSLOT_OPTION_FLAGS`
    // in `ntifs.h`): any other is refused before the name is looked at.
    if !matches!(request.kind, Kind::File)
        && request.create_options & !FILE_VALID_PIPE_OPTION_FLAGS != 0
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut cur_root = request
        .root
        .map_or(core::ptr::null_mut(), |h| h as *mut c_void);
    let mut owned_name: Option<Vec<u16>> = None;
    let ob_attrs = if extra.location_flags & SL_FORCE_ACCESS_CHECK != 0 {
        nk_ntabi::ob::OBJ_FORCE_ACCESS_CHECK
    } else {
        0
    };
    for _ in 0..=MAX_REPARSE {
        let cur_name = owned_name.as_deref().unwrap_or(name);
        let mut pkt = OpenPacket {
            magic: OPEN_PACKET_MAGIC,
            request,
            extra,
            related: None,
            io_result: None,
            granted: 0,
            reparse_name: None,
        };
        // SAFETY: `pkt` is a valid `OpenPacket` for the duration of this call.
        match unsafe {
            ob::open_by_name_with_state(
                cur_root,
                cur_name,
                ob_attrs,
                Some(&object::FILE_TYPE),
                request.desired_access,
                request.requestor_mode,
                core::ptr::null_mut(),
                (&raw mut pkt).cast(),
            )
        } {
            Ok((ob, granted, _, _)) => {
                let res = pkt.io_result.unwrap_or(IoResult {
                    status: STATUS_SUCCESS,
                    information: 0,
                });
                let eff_granted = if pkt.granted != 0 {
                    pkt.granted
                } else {
                    granted
                };
                return Ok((ob, eff_granted, res));
            }
            Err(STATUS_REPARSE) => {
                let Some(next_name) = pkt.reparse_name.take() else {
                    return Err(STATUS_REPARSE_POINT_NOT_RESOLVED);
                };
                if next_name.is_empty() {
                    return Err(STATUS_REPARSE_POINT_NOT_RESOLVED);
                }
                cur_root = core::ptr::null_mut();
                owned_name = Some(next_name);
            }
            Err(st) => return Err(st),
        }
    }
    Err(STATUS_REPARSE_POINT_NOT_RESOLVED)
}

/// As [`open`], with the name as the counted string it was given in
/// (`request.name` is not looked at) and with `extra`. Returns the
/// handle and what the create completed with: a success status and
/// the driver's `IoStatus.Information`.
pub fn open_as(
    request: &OpenRequest<'_>,
    name: &[u16],
    extra: &Extra,
) -> Result<(u64, IoResult), NTSTATUS> {
    let (ob, granted, r) = open_object_as(request, name, extra)?;
    let body = ob.body();
    let file = body.cast::<FILE_OBJECT>();
    // SAFETY: `file` is the open file; the handle takes its own reference and
    // dropping `ob` releases the creator reference. Without a handle that ends
    // the file: its type sends the driver the cleanup and the close.
    unsafe {
        let kernel = request.requestor_mode == KERNEL_MODE && !extra.process_handle;
        // Marked as having had a handle before it has one: the handle's number
        // can be guessed, and from the moment it is in the table another thread
        // may close it and write the flags (`cleanup`).
        set_file_flags(file, FO_HANDLE_CREATED);
        let attributes = nk_ob::handles::Attributes {
            inherit: extra.inherit,
            protect_from_close: false,
        };
        let handle = handle::open_with(body, granted, attributes, kernel);
        if handle.is_err() {
            clear_file_flags(file, FO_HANDLE_CREATED);
        }
        drop(ob);
        handle.map(|handle| (handle, r))
    }
}

/// Close a handle from [`open`]: what `NtClose` returns. The file
/// object's type sends the driver its cleanup and close requests when
/// the last handle and the last reference go.
pub fn close(handle: u64) -> NTSTATUS {
    handle::close(handle)
}

/// Tell the driver the last handle to `file` has closed.
///
/// # Safety
/// `file` is a live file object with a device.
unsafe fn cleanup(file: *mut FILE_OBJECT) {
    // SAFETY: per the contract. A driver may legitimately not handle
    // cleanup, so its result is nobody's concern.
    unsafe {
        let _ = request(file, IRP_MJ_CLEANUP, [0; 4]).and_then(|irp| {
            (*irp).Flags = IRP_CLOSE_OPERATION | IRP_SYNCHRONOUS_API;
            submit(file, irp)
        });
        set_file_flags(file, FO_CLEANUP_COMPLETE);
    }
}

/// The file type's close procedure: a handle to a file object has been
/// closed. When it was the last one in the system, the driver is sent
/// `IRP_MJ_CLEANUP`: no handle will make another request, though
/// requests under way and references may remain.
///
/// # Safety
/// `object` is a file object the caller holds a reference to.
pub unsafe extern "C" fn handle_closed(
    _process: *mut c_void,
    object: *mut c_void,
    _process_handle_count: usize,
    system_handle_count: usize,
) {
    if system_handle_count != 1 {
        return;
    }
    // SAFETY: per the contract: a handle was open, so the create
    // succeeded and the file has its device.
    unsafe {
        cleanup(object.cast());
    }
}

/// The file type's delete procedure: the last reference to a file
/// object has gone. The driver is sent `IRP_MJ_CLOSE` (after a cleanup
/// request, if the file never had a handle to be closed), the device
/// loses the file's reference, a mounted volume's block the open's, and
/// the name its block. A file object
/// whose create failed has no device, and the driver hears nothing.
///
/// A driver is called at `PASSIVE_LEVEL`: when the last reference to
/// a file goes above it, the object manager leaves this to a worker
/// thread (`ob::object`), as Windows does.
///
/// # Safety
/// `object` is a file object nothing refers to any more.
pub unsafe extern "C" fn deleted(object: *mut c_void) {
    let file = object.cast::<FILE_OBJECT>();
    // SAFETY: per the contract; the name's block is the I/O manager's
    // own, or one a file system put in its place from the pool.
    // OB-3: Keep `NkFileExt` (device hint, txn parameters, per-file contexts,
    // oplock key) intact until AFTER `IRP_MJ_CLEANUP` / `IRP_MJ_CLOSE` complete.
    unsafe {
        let device = (*file).DeviceObject;
        if !device.is_null() {
            ke::irql::expect_passive("closing a file object");
            if (*file).Flags & FO_FILE_OPEN_CANCELLED == 0 {
                if (*file).Flags & FO_HANDLE_CREATED == 0 {
                    cleanup(file);
                }
                let _ = request(file, IRP_MJ_CLOSE, [0; 4]).and_then(|irp| {
                    (*irp).Flags = IRP_CLOSE_OPERATION | IRP_SYNCHRONOUS_API;
                    submit(file, irp)
                });
            }
            let vpb = (*file).Vpb.cast::<VPB>();
            if !vpb.is_null() {
                super::mount::release(vpb);
            }
            device::dereference(device);
        }
        // Tear down `NkFileExt` now that the driver's final `IRP_MJ_CLOSE`
        // callback has returned (ARCH-1, OB-2, OB-3).
        let ext_ptr = object::own_record(object.cast()).cast::<NkFileExt>();
        if (*ext_ptr).magic == NK_FILE_EXT_MAGIC {
            // Free any SFIO stream identifier pool blocks owned by this file
            // without allocating (no other references remain).
            let sfio_entries = core::mem::take(&mut *(*ext_ptr).sfio.lock());
            for (_, data) in sfio_entries {
                let _ = pool::free(core::ptr::with_exposed_provenance_mut(data));
            }
            let hint = (*ext_ptr)
                .device_hint
                .swap(core::ptr::null_mut(), core::sync::atomic::Ordering::AcqRel);
            if !hint.is_null() {
                object::dereference(hint.cast());
            }
            (*ext_ptr).magic = 0;
            core::ptr::drop_in_place(ext_ptr);
        }
        let comp_ctx = core::sync::atomic::AtomicPtr::from_ptr(&raw mut (*file).CompletionContext)
            .swap(core::ptr::null_mut(), core::sync::atomic::Ordering::AcqRel)
            .cast::<IO_COMPLETION_CONTEXT>();
        if !comp_ctx.is_null() {
            let port = (*comp_ctx).Port;
            if !port.is_null() {
                object::dereference(port.cast());
            }
            let _ = pool::free(comp_ctx.cast());
        }
        let name = (*file).FileName.Buffer;
        if !name.is_null() {
            let _ = pool::free(name.cast());
        }
        (*file).Type = 0;
    }
}

/// [`IoReplaceFileObjectName`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioreplacefileobjectname):
/// replace `file_object.FileName` with a freshly allocated copy of
/// `new_file_name` (`new_file_name_length` bytes), freeing the previous buffer.
///
/// # Safety
/// `file_object` is a live `FILE_OBJECT`; `new_file_name` is readable for
/// `new_file_name_length` bytes when non-zero.
#[allow(non_snake_case)]
pub unsafe extern "C" fn IoReplaceFileObjectName(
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
        let raw = pool::alloc(len, u32::from_le_bytes(*b"IoNm"));
        if raw.is_null() {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        // SAFETY: per the contract.
        unsafe { raw.copy_from_nonoverlapping(new_file_name.cast::<u8>(), len) };
        raw.cast::<u16>()
    };
    // SAFETY: per the contract.
    unsafe {
        let old = (*file_object).FileName.Buffer;
        (*file_object).FileName = UNICODE_STRING {
            Length: new_file_name_length,
            MaximumLength: new_file_name_length,
            Buffer: buf,
        };
        if !old.is_null() {
            let _ = pool::free(old.cast());
        }
    }
    STATUS_SUCCESS
}

/// Completion routine for [`IoCancelFileOpen`] direct IRPs: signal the
/// stack-local event and retain the IRP for the caller to free.
///
/// # Safety
/// `context` points to a live initialized `KEVENT`.
unsafe extern "C" fn cancel_open_complete(
    _device: *mut DEVICE_OBJECT,
    _irp: *mut IRP,
    context: *mut c_void,
) -> NTSTATUS {
    if !context.is_null() {
        // SAFETY: per the contract.
        unsafe { ke::wait::KeSetEvent(context.cast(), 0, 0) };
    }
    STATUS_MORE_PROCESSING_REQUIRED
}

/// Build and synchronously deliver `major` directly to `device_object`
/// (bypassing any filters attached above it) for `file_object`.
///
/// # Safety
/// `device_object` and `file_object` are live objects; called at `PASSIVE_LEVEL`.
unsafe fn send_direct_close_irp(
    device_object: *mut DEVICE_OBJECT,
    file_object: *mut FILE_OBJECT,
    major: u8,
) {
    // SAFETY: per the contract.
    unsafe {
        let stack_size = (*device_object).StackSize.max(1);
        let req = irp::alloc(stack_size);
        if req.is_null() {
            return;
        }
        let mut done = core::mem::zeroed::<KEVENT>();
        ke::wait::KeInitializeEvent(&raw mut done, 0, 0);
        (*req).Flags = IRP_CLOSE_OPERATION | IRP_SYNCHRONOUS_API;
        (*req).OriginalFileObject = file_object;
        super::irp::bind_current_thread(req);
        let next = irp::next_location(req);
        (*next).MajorFunction = major;
        (*next).FileObject = file_object;
        (*next).CompletionRoutine = Some(cancel_open_complete);
        (*next).Context = (&raw mut done).cast();
        (*next).Control = 0xE0; // SL_INVOKE_ON_SUCCESS | SL_INVOKE_ON_ERROR | SL_INVOKE_ON_CANCEL
        let st = irp::IofCallDriver(device_object, req);
        if st == STATUS_PENDING {
            ke::wait::KeWaitForSingleObject(
                (&raw mut done).cast(),
                0,
                KERNEL_MODE,
                0,
                core::ptr::null(),
            );
        }
        irp::IoFreeIrp(req);
    }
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
pub unsafe extern "C" fn IoCancelFileOpen(
    device_object: *mut DEVICE_OBJECT,
    file_object: *mut FILE_OBJECT,
) {
    if file_object.is_null() || device_object.is_null() {
        return;
    }
    // SAFETY: per the contract.
    unsafe {
        if (*file_object).Flags & FO_HANDLE_CREATED != 0 {
            crate::kd::bugcheck(format_args!(
                "0x000000E8 INVALID_CANCEL_OF_FILE_OPEN: handle already created for {file_object:p}"
            ));
        }
        send_direct_close_irp(device_object, file_object, IRP_MJ_CLEANUP);
        send_direct_close_irp(device_object, file_object, IRP_MJ_CLOSE);
        ke::wait::KeResetEvent(&raw mut (*file_object).Event);
        set_file_flags(file_object, FO_FILE_OPEN_CANCELLED);
    }
}

/// [`IoGetDeviceObjectPointer`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdeviceobjectpointer):
/// open the named device for kernel mode and hand the caller the file
/// object, with a reference, and the device the file's requests go to:
/// the top of the stack the named device is in.
/// The handle of the open is closed again, so the device's driver is
/// sent a create and a cleanup now, and a close when the caller gives
/// the file object's reference up.
///
/// # Safety
/// `name` is a counted string and the two last arguments are writable.
#[allow(non_snake_case)]
pub unsafe extern "C" fn IoGetDeviceObjectPointer(
    name: *const UNICODE_STRING,
    desired_access: u32,
    file_object: *mut *mut FILE_OBJECT,
    device_object: *mut *mut DEVICE_OBJECT,
) -> NTSTATUS {
    // SAFETY: per the contract.
    let name = alloc::string::String::from_utf16_lossy(&unsafe { crate::rtl::copy_unicode(name) });
    let request = OpenRequest {
        name: &name,
        root: None,
        desired_access,
        share_access: 0,
        create_options: FILE_NON_DIRECTORY_FILE,
        disposition: FILE_OPEN,
        kind: Kind::File,
        requestor_mode: KERNEL_MODE,
    };
    let handle = match open(&request) {
        Ok((handle, _)) => handle,
        Err(status) => {
            if crate::kd::trace_miss() {
                crate::kd::print(format_args!(
                    "dev-miss: IoGetDeviceObjectPointer(\"{name}\") -> {status:#x}\n"
                ));
            }
            return status;
        }
    };
    let Ok(file) = file_of(handle) else {
        crate::kd::bugcheck(format_args!(
            "IoGetDeviceObjectPointer: a handle just opened names no file"
        ))
    };
    close(handle);
    // SAFETY: per the contract; the reference just taken keeps the file
    // object, whose device is set for as long as it is open.
    unsafe {
        file_object.write(file);
        device_object.write(related_device(file));
    }
    STATUS_SUCCESS
}

/// The open file `handle` names, with a reference for a request to
/// hold.
fn file_of(handle: u64) -> Result<*mut FILE_OBJECT, IoError> {
    file_for(handle, KERNEL_MODE, Needs::All(0)).map(|(file, _)| file)
}

/// What a request made for user mode needs its handle to have been
/// granted, as the system service that makes the request on Windows
/// asks. Kernel mode's handle is asked for nothing.
/// Access rights required on a file handle for a request (`ARCH-5`, `IO-6`).
#[derive(Clone, Copy)]
pub enum Needs {
    /// Every right of the mask: `FILE_READ_DATA` to read, and for a
    /// control request what its code says (`ctl_access`).
    All(u32),
    /// To write (`may_write`).
    Write,
}

/// Access requirements for a read/write transfer.
pub fn transfer_needs(major: u8) -> Needs {
    if major == IRP_MJ_READ {
        Needs::All(FILE_READ_DATA)
    } else {
        Needs::Write
    }
}

/// Access requirements for a device or file-system control code.
pub fn control_needs(code: u32) -> Needs {
    Needs::All(ctl_access(code))
}

/// Resolve `handle` once into a referenced `FILE_OBJECT` (`ObRef`) and its
/// granted access mask, checking `needs` for `UserMode` callers (IO-6).
pub fn reference_file_for_io(
    handle: u64,
    mode: i8,
    needs: Needs,
) -> Result<(ObRef, u32), NTSTATUS> {
    let (hmode, all) = match (mode, needs) {
        (KERNEL_MODE, _) => (Mode::Kernel, 0),
        (_, Needs::All(mask)) => (Mode::User, mask),
        (_, Needs::Write) => (Mode::User, 0),
    };
    let (body, information) =
        handle::reference_for(handle, Some(&raw const object::FILE_TYPE), all, hmode)?;
    // SAFETY: an open file, referenced just above.
    let flags = unsafe { (*body.cast::<FILE_OBJECT>()).Flags };
    if hmode == Mode::User
        && matches!(needs, Needs::Write)
        && !may_write(information.granted, flags)
    {
        return Err(STATUS_ACCESS_DENIED);
    }
    Ok((body, information.granted))
}

/// The open file `handle` names, with a reference and its granted access
/// mask, for a request made on behalf of `mode` that needs `needs` of the
/// handle. User mode's handle without it is refused: `STATUS_ACCESS_DENIED`.
fn file_for(handle: u64, mode: i8, needs: Needs) -> Result<(*mut FILE_OBJECT, u32), IoError> {
    let (body, granted) = reference_file_for_io(handle, mode, needs).map_err(IoError::Handle)?;
    Ok((body.into_raw().cast(), granted))
}

/// A requestor's buffer, as a system service is given it: an address
/// and a length. Kernel mode's is trusted. User mode's is whatever the
/// requestor chose to say, and is used only through checks and
/// `mm::user::copy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Buffer {
    pub address: usize,
    pub len: usize,
}

impl Buffer {
    /// No buffer: a null pointer and no length.
    pub const NONE: Self = Self { address: 0, len: 0 };

    /// The kernel's own memory. An empty slice is no buffer.
    fn of(bytes: &[u8]) -> Self {
        if bytes.is_empty() {
            Self::NONE
        } else {
            Self {
                address: bytes.as_ptr().addr(),
                len: bytes.len(),
            }
        }
    }

    fn ptr(self) -> *mut u8 {
        core::ptr::with_exposed_provenance_mut(self.address)
    }

    /// What Windows makes of a user-mode requestor's buffer that the
    /// I/O manager copies: a null pointer is no buffer, whatever length
    /// came with it.
    fn if_present(self) -> Self {
        if self.address == 0 { Self::NONE } else { self }
    }
}

/// Refuse a user-mode request whose buffer the I/O manager cannot use:
/// the status of the exception Windows' own probe raises and catches.
const REFUSED: IoError = IoError::Refused(STATUS_ACCESS_VIOLATION);

/// Probe a user-mode requestor's buffer for reading: it lies in the
/// user range. Nothing is touched (`ProbeForRead`).
fn probe_read(buffer: Buffer) -> Result<(), IoError> {
    if user::in_range(buffer.address, buffer.len) {
        Ok(())
    } else {
        Err(REFUSED)
    }
}

/// Probe a user-mode requestor's buffer for writing: it lies in the
/// user range and every page of it can be written (`ProbeForWrite`).
fn probe_write(buffer: Buffer) -> Result<(), IoError> {
    probe_read(buffer)?;
    user::probe_pages(buffer.address, buffer.len).map_err(|_| REFUSED)
}

/// Copy a requestor's bytes into a system buffer: plainly from kernel
/// memory, through the copy that may fail from user memory.
///
/// # Safety
/// `system` has room for the buffer; a kernel-mode buffer is valid.
unsafe fn copy_in(system: *mut u8, buffer: Buffer, mode: i8) -> Result<(), IoError> {
    // SAFETY: per the contract; a user buffer has been probed.
    unsafe {
        if mode == KERNEL_MODE {
            core::ptr::copy_nonoverlapping(buffer.ptr(), system, buffer.len);
            Ok(())
        } else {
            user::copy(system, buffer.ptr(), buffer.len).map_err(|_| REFUSED)
        }
    }
}

/// Free a request that was not sent: its IRP, its system buffer and
/// its MDLs.
///
/// # Safety
/// `irp` is a fresh IRP no driver has seen.
unsafe fn discard(irp: *mut IRP) {
    // SAFETY: per the contract.
    unsafe {
        let system = (*irp).SystemBuffer;
        if !system.is_null() && ((*irp).Flags & IRP_DEALLOCATE_BUFFER) != 0 {
            irp::release_system_buffer_charge(irp);
            let _ = pool::free(system.cast());
        }
        mdl::release_chain(irp);
        irp::free(irp);
    }
}

/// Build a request for the open file `handle` names and send it on
/// behalf of `mode`, which if it is user mode needs `needs` of the
/// handle. The request holds the file object until it has been waited
/// for. A request `build` gives up on is freed.
///
/// # Safety
/// `build` sets up the fresh IRP it is given for the file's device;
/// whatever buffers it names stay valid until the returned request has
/// been waited for.
unsafe fn send(
    handle: u64,
    major: u8,
    parameters: impl FnOnce(*mut FILE_OBJECT) -> [u64; 4],
    mode: i8,
    needs: Needs,
    build: impl FnOnce(*mut FILE_OBJECT, *mut IRP, u32) -> Result<(), IoError>,
) -> Result<Pending, IoError> {
    let (file, granted) = file_for(handle, mode, needs)?;
    // SAFETY: `file` is referenced by `file_for` and consumed by `send_referenced`.
    unsafe { send_referenced(file, granted, major, parameters, mode, build) }
}

/// Core IRP builder/dispatcher consuming one caller-held reference on `file`.
///
/// # Safety
/// `file` is a live `FILE_OBJECT` with one caller-owned reference consumed here.
unsafe fn send_referenced(
    file: *mut FILE_OBJECT,
    granted: u32,
    major: u8,
    parameters: impl FnOnce(*mut FILE_OBJECT) -> [u64; 4],
    mode: i8,
    build: impl FnOnce(*mut FILE_OBJECT, *mut IRP, u32) -> Result<(), IoError>,
) -> Result<Pending, IoError> {
    // SAFETY: per the contract.
    unsafe { send_referenced_with_iosb(file, granted, major, parameters, mode, 0, build) }
}

/// Core synchronous IRP builder/dispatcher consuming one caller-held reference
/// on `file` and recording `caller_iosb` for `NtCancelSynchronousIoFile` (ARCH-5, IO-3).
///
/// # Safety
/// `file` is a live `FILE_OBJECT` with one caller-owned reference consumed here.
unsafe fn send_referenced_with_iosb(
    file: *mut FILE_OBJECT,
    granted: u32,
    major: u8,
    parameters: impl FnOnce(*mut FILE_OBJECT) -> [u64; 4],
    mode: i8,
    caller_iosb: usize,
    build: impl FnOnce(*mut FILE_OBJECT, *mut IRP, u32) -> Result<(), IoError>,
) -> Result<Pending, IoError> {
    // SAFETY: `file` is an open file, referenced.
    let built = unsafe { request(file, major, parameters(file)) }.and_then(|irp| {
        build(file, irp, granted).map(|()| irp).inspect_err(|_| {
            // SAFETY: the request was not sent.
            unsafe { discard(irp) }
        })
    });
    match built {
        Ok(irp) => {
            // SAFETY: per the contract.
            let mut pending = unsafe { start_with_iosb(file, irp, mode, caller_iosb) };
            pending.held = file;
            Ok(pending)
        }
        Err(error) => {
            // SAFETY: drop the reference consumed by `send_referenced_with_iosb`.
            unsafe { object::dereference(file.cast()) };
            Err(error)
        }
    }
}

/// Asynchronous completion target shared across async read/write and control
/// requests (ARCH-5).
pub struct AsyncCompletion {
    pub event_handle: Option<u64>,
    pub apc_routine: usize,
    pub apc_context: usize,
    pub iosb: *mut IO_STATUS_BLOCK,
}

/// Core asynchronous IRP builder/dispatcher consuming one caller-held reference
/// on `file` (ARCH-5).
///
/// # Safety
/// `file` is a live `FILE_OBJECT` with one caller-owned reference consumed here;
/// `async_comp.iosb` and caller buffers stay valid until the request completes.
unsafe fn send_async_referenced(
    file: *mut FILE_OBJECT,
    granted: u32,
    major: u8,
    parameters: impl FnOnce(*mut FILE_OBJECT) -> [u64; 4],
    mode: i8,
    async_comp: AsyncCompletion,
    build: impl FnOnce(*mut FILE_OBJECT, *mut IRP, u32) -> Result<(), IoError>,
) -> Result<NTSTATUS, NTSTATUS> {
    // SAFETY: per the contract.
    unsafe {
        send_async_referenced_ex(
            file, granted, major, parameters, mode, async_comp, false, build,
        )
    }
}

/// As [`send_async_referenced`], optionally waiting synchronously on the
/// completion event when `sync_wait` is true (used by scatter/gather I/O on
/// synchronous file objects).
///
/// # Safety
/// As [`send_async_referenced`].
#[allow(clippy::too_many_arguments)]
unsafe fn send_async_referenced_ex(
    file: *mut FILE_OBJECT,
    granted: u32,
    major: u8,
    parameters: impl FnOnce(*mut FILE_OBJECT) -> [u64; 4],
    mode: i8,
    async_comp: AsyncCompletion,
    sync_wait: bool,
    build: impl FnOnce(*mut FILE_OBJECT, *mut IRP, u32) -> Result<(), IoError>,
) -> Result<NTSTATUS, NTSTATUS> {
    let handle_mode = if mode == KERNEL_MODE {
        Mode::Kernel
    } else {
        Mode::User
    };
    let event_raw = async_comp.event_handle.unwrap_or(0) as usize;
    let event_ref = match async_comp.event_handle {
        Some(eh) => {
            // Strip bit 0 when referencing the event handle (Windows allows low
            // bit to suppress IOCP posting while still naming the same event).
            match handle::reference_for(
                eh & !1,
                Some(&raw const object::EVENT_TYPE),
                0x2,
                handle_mode,
            ) {
                Ok((ev, _)) => Some(ev),
                Err(st) => {
                    // SAFETY: consumed reference on `file`.
                    unsafe { object::dereference(file.cast()) };
                    return Err(st);
                }
            }
        }
        None => None,
    };
    // SAFETY: `file` is live and referenced.
    let irp = match unsafe { request(file, major, parameters(file)) } {
        Ok(irp) => irp,
        Err(err) => {
            // SAFETY: consumed reference on `file`.
            unsafe { object::dereference(file.cast()) };
            return Err(err.status());
        }
    };
    if let Err(err) = build(file, irp, granted) {
        // SAFETY: `irp` was not sent; drop consumed reference on `file`.
        unsafe {
            discard(irp);
            object::dereference(file.cast());
        }
        return Err(err.status());
    }
    // SAFETY: `file` and optional `event_ref` ownership transfers to `irp`'s
    // `IopCompleteRequest` APC, which signals and dereferences them on completion.
    unsafe {
        let held_event = match event_ref {
            Some(ev) => {
                let ptr = ev.into_raw();
                ke::wait::KeResetEvent(ptr.cast());
                (*irp).UserEvent = ptr.cast();
                if sync_wait {
                    object::reference(ptr);
                }
                ptr
            }
            None => {
                ke::wait::KeResetEvent(&raw mut (*file).Event);
                (*irp).UserEvent = &raw mut (*file).Event;
                core::ptr::null_mut()
            }
        };
        if sync_wait && held_event.is_null() {
            object::reference(file.cast());
        }
        (*irp).UserIosb = async_comp.iosb;
        (*irp).RequestorMode = mode;
        let cur_thread = ke::pcr::current_thread();
        super::irp::bind_current_thread(irp);
        (*irp).ApcEnvironment = cur_thread.add(nk_ntabi::thread::APC_STATE_INDEX).read() as i8;
        (*irp).OriginalFileObject = file;
        (*irp::next_location(irp)).FileObject = file;
        irp::set_async_completion(
            irp,
            file,
            held_event,
            true,
            mode != KERNEL_MODE,
            async_comp.apc_routine,
            async_comp.apc_context,
            event_raw,
        );
        let device_object = (*irp::next_location(irp)).DeviceObject;
        let guard = Guard::Undo {
            undo: leave_critical_region,
            context: core::ptr::null_mut(),
        };
        let status = ke::mutex::in_critical_region(|| irp::call_driver(device_object, irp, &guard));
        if sync_wait {
            if status == STATUS_PENDING {
                let ev_ptr = if !held_event.is_null() {
                    held_event.cast()
                } else {
                    (&raw mut (*file).Event).cast()
                };
                let wst = ke::wait::wait_as(Some(ev_ptr), None, mode, false);
                if wst != 0 {
                    let _ = irp::cancel_async_irps(
                        file,
                        Some(cur_thread.addr()),
                        Some(async_comp.iosb.addr()),
                    );
                    ke::wait::wait(Some(ev_ptr), None);
                }
            }
            if !held_event.is_null() {
                object::dereference(held_event);
            } else {
                object::dereference(file.cast());
            }
            if status == STATUS_PENDING {
                return match crate::svc::capture::read(async_comp.iosb, mode) {
                    Ok(completed) => Ok(completed.Status),
                    Err(st) => Err(st),
                };
            }
        }
        Ok(status)
    }
}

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
    let out = Buffer::of(output);
    // SAFETY: take a reference consumed by `send_referenced`; `output` lives until wait.
    unsafe {
        object::reference(file.cast());
        send_referenced(
            file,
            0,
            IRP_MJ_QUERY_INFORMATION,
            |_| [u64::from(out.len as u32), u64::from(class), 0, 0],
            KERNEL_MODE,
            |_, irp, _| {
                system_buffer_as(irp, Buffer::NONE, out.len, KERNEL_MODE).map(|()| {
                    if out.len != 0 {
                        (*irp).Flags |= IRP_INPUT_OPERATION;
                        (*irp).UserBuffer = out.ptr().cast();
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
            KERNEL_MODE,
            |_, irp, _| system_buffer_as(irp, buf, 0, KERNEL_MODE),
        )
    }?
    .wait()
}

/// What a request the I/O manager refused before any driver saw it
/// comes back as: its status, as a system service returns it. So does
/// one made through a handle that names no file or was not granted the
/// access the request needs.
fn refused(result: Result<IoResult, IoError>) -> Result<IoResult, IoError> {
    match result {
        Err(IoError::Refused(status) | IoError::Handle(status)) => Ok(IoResult {
            status,
            information: 0,
        }),
        other => other,
    }
}

/// Shared buffered / direct / neither transfer buffer setup for both
/// synchronous and asynchronous read/write IRPs (ARCH-5).
///
/// # Safety
/// `irp` is a fresh unsent IRP from [`request`]; `buffer` satisfies `mode`.
unsafe fn setup_transfer_buffers(
    irp: *mut IRP,
    major: u8,
    buffer: Buffer,
    mode: i8,
) -> Result<(), IoError> {
    let len = buffer.len;
    // SAFETY: per the contract; `irp` is fresh.
    unsafe {
        if mode != KERNEL_MODE {
            if major == IRP_MJ_READ {
                probe_write(buffer)?;
            } else {
                probe_read(buffer)?;
            }
        }
        let flags = (*(*irp::next_location(irp)).DeviceObject).Flags;
        if flags & DO_BUFFERED_IO != 0 {
            if len != 0 {
                let system = irp::alloc_system_buffer(irp, len);
                if system.is_null() {
                    return Err(IoError::NoMemory);
                }
                (*irp).SystemBuffer = system.cast();
                (*irp).Flags = IRP_BUFFERED_IO | IRP_DEALLOCATE_BUFFER;
                if major == IRP_MJ_READ {
                    (*irp).Flags |= IRP_INPUT_OPERATION;
                    (*irp).UserBuffer = buffer.ptr().cast();
                    irp::set_requestor_room(irp, len);
                } else {
                    copy_in(system, buffer, mode)?;
                }
            }
        } else if flags & DO_DIRECT_IO != 0 {
            if len != 0 {
                let described = mdl::IoAllocateMdl(buffer.ptr().cast(), len as u32, 0, 0, irp);
                if described.is_null() {
                    return Err(IoError::NoMemory);
                }
                let operation = if major == IRP_MJ_READ {
                    IO_WRITE_ACCESS
                } else {
                    IO_READ_ACCESS
                };
                mdl::probe_and_lock(described, mode, operation).map_err(IoError::Refused)?;
            }
        } else {
            (*irp).UserBuffer = buffer.ptr().cast();
        }
        Ok(())
    }
}

/// Read or write. `buffer` is filled by a read and sent by a write.
/// The transfer is at byte `offset` of the file, or without one where
/// the file object says its position is (`CurrentByteOffset`).
///
/// # Safety
/// A kernel-mode `buffer` must be valid for its length (writable for a
/// read) until the returned request has been waited for.
unsafe fn transfer(
    handle: u64,
    major: u8,
    buffer: Buffer,
    offset: Option<i64>,
    mode: i8,
) -> Result<Pending, IoError> {
    let len = buffer.len;
    // SAFETY: `file` is an open file, referenced.
    let parameters = |file: *mut FILE_OBJECT| unsafe {
        rw_parameters(len as u32, offset.unwrap_or((*file).CurrentByteOffset))
    };
    let build = |_, irp: *mut IRP, _| {
        // SAFETY: per the contract.
        unsafe { setup_transfer_buffers(irp, major, buffer, mode) }
    };
    // SAFETY: per the contract.
    unsafe {
        send(
            handle,
            major,
            parameters,
            mode,
            transfer_needs(major),
            build,
        )
    }
}

/// Synchronous read/write on a pre-referenced `FILE_OBJECT` (single handle
/// lookup per syscall, IO-6), recording `caller_iosb` for
/// `NtCancelSynchronousIoFile` (IO-3). Consumes `file_ref`.
///
/// # Safety
/// For `KERNEL_MODE`, `buffer` must stay valid until return.
pub unsafe fn transfer_referenced_sync(
    file_ref: ObRef,
    granted: u32,
    major: u8,
    buffer: Buffer,
    offset: Option<i64>,
    mode: i8,
    caller_iosb: usize,
) -> Result<IoResult, IoError> {
    let file = file_ref.into_raw().cast::<FILE_OBJECT>();
    let len = buffer.len;
    // SAFETY: `file` is an open file, referenced.
    let parameters = |f: *mut FILE_OBJECT| unsafe {
        rw_parameters(len as u32, offset.unwrap_or((*f).CurrentByteOffset))
    };
    let build = |_, irp: *mut IRP, _| {
        // SAFETY: per the contract.
        unsafe { setup_transfer_buffers(irp, major, buffer, mode) }
    };
    // SAFETY: consumes `file` reference.
    unsafe {
        send_referenced_with_iosb(file, granted, major, parameters, mode, caller_iosb, build)
    }?
    .wait()
}

/// Asynchronous read/write on a pre-referenced `FILE_OBJECT` (single handle
/// lookup per syscall, IO-6). Consumes `file_ref`.
///
/// # Safety
/// `buffer` and `async_comp.iosb` must stay valid until completion.
#[allow(clippy::too_many_arguments)]
pub unsafe fn transfer_referenced_async(
    file_ref: ObRef,
    granted: u32,
    major: u8,
    buffer: Buffer,
    offset: Option<i64>,
    mode: i8,
    async_comp: AsyncCompletion,
) -> Result<NTSTATUS, NTSTATUS> {
    let file = file_ref.into_raw().cast::<FILE_OBJECT>();
    let len = buffer.len;
    // SAFETY: `file` is an open file, referenced.
    let parameters = |f: *mut FILE_OBJECT| unsafe {
        rw_parameters(len as u32, offset.unwrap_or((*f).CurrentByteOffset))
    };
    let build = |_, irp: *mut IRP, _| {
        // SAFETY: per the contract.
        unsafe { setup_transfer_buffers(irp, major, buffer, mode) }
    };
    // SAFETY: consumes `file` reference.
    unsafe { send_async_referenced(file, granted, major, parameters, mode, async_comp, build) }
}

#[cfg(feature = "selftest")]
/// Read up to `buffer.len()` bytes.
pub fn read(handle: u64, buffer: &mut [u8]) -> Result<IoResult, IoError> {
    // SAFETY: the buffer is borrowed until the request has been waited
    // for, here.
    unsafe { read_start(handle, buffer) }?.wait()
}

/// Read up to `buffer.len()` bytes at byte `offset` of the file, as
/// `NtReadFile` does when it is given a `ByteOffset`.
pub fn read_at(handle: u64, offset: i64, buffer: &mut [u8]) -> Result<IoResult, IoError> {
    let buffer = Buffer::of(buffer);
    // SAFETY: a valid writable slice, borrowed until the request has
    // been waited for, here.
    unsafe { transfer(handle, IRP_MJ_READ, buffer, Some(offset), KERNEL_MODE) }?.wait()
}

/// Write `buffer` at byte `offset` of the file, as `NtWriteFile` does
/// when it is given a `ByteOffset`.
pub fn write_at(handle: u64, offset: i64, buffer: &[u8]) -> Result<IoResult, IoError> {
    let buffer = Buffer::of(buffer);
    // SAFETY: a write only reads the buffer, which is borrowed until
    // the request has been waited for, here.
    unsafe { transfer(handle, IRP_MJ_WRITE, buffer, Some(offset), KERNEL_MODE) }?.wait()
}

/// Have the file's device write out what it holds back
/// (`IRP_MJ_FLUSH_BUFFERS`, what `NtFlushBuffersFile` sends): a request
/// with no buffer and no parameters. User mode's handle must have been
/// granted the access to write or append; kernel mode's is asked for
/// nothing.
pub fn flush(handle: u64) -> Result<IoResult, IoError> {
    flush_as(handle, KERNEL_MODE)
}

/// Mode-aware [`flush`] on behalf of `mode`.
pub fn flush_as(handle: u64, mode: i8) -> Result<IoResult, IoError> {
    // SAFETY: the request names no buffer.
    unsafe {
        send(
            handle,
            IRP_MJ_FLUSH_BUFFERS,
            |_| [0; 4],
            mode,
            Needs::Write,
            |_, _, _| Ok(()),
        )
    }?
    .wait()
}

/// Set information `class` of the file to `input`
/// (`IRP_MJ_SET_INFORMATION`, what `NtSetInformationFile` sends for the
/// kernel), through a system buffer holding a copy of it. A rename gets
/// no target file object: the new name is in the same directory, as
/// Windows sends a rename whose name names no other directory.
pub fn set_information(handle: u64, class: u32, input: &[u8]) -> Result<IoResult, IoError> {
    // SAFETY: `input` is a valid kernel slice borrowed until return.
    unsafe { set_information_as(handle, class, Buffer::of(input), KERNEL_MODE) }
}

/// Mode-aware [`set_information`] on behalf of `mode`.
///
/// # Safety
/// For `KERNEL_MODE`, `input` must be valid for its length until return.
pub unsafe fn set_information_as(
    handle: u64,
    class: u32,
    input: Buffer,
    mode: i8,
) -> Result<IoResult, IoError> {
    const DELETE: u32 = 0x0001_0000;
    const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
    const FILE_SHARE_ALL: u32 = 0x0000_0007;
    const SL_OPEN_TARGET_DIRECTORY: u8 = 0x04;
    let needed_access = match class {
        4 | 11 | 66 => FILE_WRITE_ATTRIBUTES, // FileBasic / FileLink / FileLinkEx (IO-2)
        10 | 13 | 64 | 65 => DELETE,          // Rename / Disposition / DispositionEx / RenameEx
        19 | 20 | 39 => FILE_WRITE_DATA,      // Allocation / EndOfFile / ValidDataLength
        _ => 0,
    };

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
        // Validate the source file handle and required access BEFORE opening
        // any target directory so unauthorized callers cannot probe paths.
        let src_hmode = if mode == KERNEL_MODE {
            Mode::Kernel
        } else {
            Mode::User
        };
        let (src_ob, _) = handle::reference_for(
            handle,
            Some(&raw const object::FILE_TYPE),
            needed_access,
            src_hmode,
        )
        .map_err(IoError::Refused)?;
        if input.len < 20 || input.len > 65536 {
            return Err(IoError::Refused(STATUS_INFO_LENGTH_MISMATCH));
        }
        // SAFETY: fault-protected capture of `FILE_RENAME_INFORMATION`.
        let cap = unsafe { crate::svc::capture::capture_bytes(input.ptr(), input.len, mode) }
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
                requestor_mode: mode,
            };
            let extra = Extra {
                location_flags: SL_OPEN_TARGET_DIRECTORY,
                ..Extra::default()
            };
            let (ob, _, _) = open_object_as(&req, &fname_u16, &extra).map_err(IoError::Refused)?;
            // IO-2: Reject cross-device/cross-volume rename or hard-link targets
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
            param2 = ob.body().addr() as u64;
            target_guard = Some(ob);
        }
        captured_rename = Some(cap);
    }

    let (eff_buf, eff_mode) = match captured_rename.as_deref() {
        Some(slice) => (Buffer::of(slice), KERNEL_MODE),
        None => (input, mode),
    };
    // SAFETY: user-mode buffers are probed and copied safely in `system_buffer_as`;
    // `target_guard` keeps `param2` (`TargetFileObject`) live until `wait()` finishes.
    let res = unsafe {
        send(
            handle,
            IRP_MJ_SET_INFORMATION,
            |_| {
                [
                    u64::from(eff_buf.len as u32),
                    u64::from(class),
                    param2,
                    param3,
                ]
            },
            mode,
            Needs::All(needed_access),
            |_, irp, _| {
                if eff_mode != KERNEL_MODE {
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

/// Acquire a synchronous file object's per-file serialization lock
/// (`IopAcquireFileObjectLock`).
///
/// Uses a Dekker-ordered `SeqCst` double-check around `Waiters`, where each
/// waiter exclusively owns its `+1`/`-1` balance (never decremented by
/// [`release_file_lock`]) so `Waiters` can never underflow under contention or
/// alerts, and returns `STATUS_ALERTED` / `STATUS_USER_APC` promptly (IO-8).
///
/// # Safety
/// `file` is a live `FILE_OBJECT` the caller holds a reference to.
pub unsafe fn acquire_file_lock(file: *mut FILE_OBJECT, mode: i8) -> NTSTATUS {
    use core::sync::atomic::{AtomicU32, Ordering};
    // SAFETY: per the contract; `Busy`, `Waiters`, and `Lock` are fields of `FILE_OBJECT`.
    unsafe {
        let busy = AtomicU32::from_ptr(&raw mut (*file).Busy);
        let waiters = AtomicU32::from_ptr(&raw mut (*file).Waiters);
        let alertable = (*file).Flags & FO_ALERTABLE_IO != 0;
        loop {
            if busy
                .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                return STATUS_SUCCESS;
            }
            waiters.fetch_add(1, Ordering::SeqCst);
            if busy
                .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                waiters.fetch_sub(1, Ordering::SeqCst);
                return STATUS_SUCCESS;
            }
            let st = ke::wait::wait_as(Some((&raw mut (*file).Lock).cast()), None, mode, alertable)
                as NTSTATUS;
            waiters.fetch_sub(1, Ordering::SeqCst);
            if st != STATUS_SUCCESS {
                return st;
            }
        }
    }
}

/// Release a synchronous file object's per-file serialization lock
/// (`IopReleaseFileObjectLock`).
///
/// # Safety
/// `file` is a live `FILE_OBJECT` whose lock the caller acquired via
/// [`acquire_file_lock`].
pub unsafe fn release_file_lock(file: *mut FILE_OBJECT) {
    use core::sync::atomic::{AtomicU32, Ordering};
    // SAFETY: per the contract.
    unsafe {
        let busy = AtomicU32::from_ptr(&raw mut (*file).Busy);
        let waiters = AtomicU32::from_ptr(&raw mut (*file).Waiters);
        busy.store(0, Ordering::SeqCst);
        if waiters.load(Ordering::SeqCst) > 0 {
            ke::wait::KeSetEvent(&raw mut (*file).Lock, 0, 0);
        }
    }
}

#[cfg(feature = "selftest")]
/// Query volume information `class` of the file into `output`
/// (`IRP_MJ_QUERY_VOLUME_INFORMATION`, what `NtQueryVolumeInformationFile`
/// sends): the driver writes a system buffer, copied back on completion.
pub fn query_volume_information(
    handle: u64,
    class: u32,
    output: &mut [u8],
) -> Result<IoResult, IoError> {
    query_volume_information_as(handle, class, Buffer::of(output), KERNEL_MODE)
}

/// As [`query_volume_information`], on behalf of `mode`.
pub fn query_volume_information_as(
    handle: u64,
    class: u32,
    output: Buffer,
    mode: i8,
) -> Result<IoResult, IoError> {
    // `FileFsDeviceInformation` (class 4) is answered directly by the I/O
    // Manager from `FileObject->DeviceObject` without sending an IRP (e.g.
    // `conhost.exe` queries `FileFsDeviceInformation` on its inherited
    // `\Device\ConDrv\Server` handle to verify `FILE_DEVICE_CONSOLE = 0x50`).
    const FILE_FS_DEVICE_INFORMATION: u32 = 4;
    if class == FILE_FS_DEVICE_INFORMATION {
        if output.len < 8 {
            return Ok(IoResult {
                status: STATUS_INFO_LENGTH_MISMATCH,
                information: 0,
            });
        }
        let (file, _) = file_for(handle, mode, Needs::All(0))?;
        // SAFETY: `file` is live and referenced by `file_for`; its
        // `DeviceObject` stays live while `file` is open.
        let (dev_type, chars) = unsafe {
            let dev = (*file).DeviceObject;
            let info = if dev.is_null() {
                (0u32, 0u32)
            } else {
                ((*dev).DeviceType, (*dev).Characteristics)
            };
            object::dereference(file.cast());
            info
        };
        let payload = [dev_type, chars];
        // SAFETY: `capture::write` probes and writes `output` per `mode`.
        if let Err(st) = unsafe {
            crate::svc::capture::write(
                core::ptr::with_exposed_provenance_mut::<[u32; 2]>(output.address),
                payload,
                mode,
            )
        } {
            return Err(IoError::Refused(st));
        }
        return Ok(IoResult {
            status: STATUS_SUCCESS,
            information: 8,
        });
    }
    // SAFETY: user-mode buffer is probed before sending; kernel-mode buffer
    // stays live until waited for here.
    let pending = unsafe {
        send(
            handle,
            IRP_MJ_QUERY_VOLUME_INFORMATION,
            |_| [u64::from(output.len as u32), u64::from(class), 0, 0],
            mode,
            Needs::All(0),
            |_, irp, _| {
                if mode != KERNEL_MODE {
                    probe_write(output)?;
                }
                system_buffer(irp, Buffer::NONE, output.len).map(|()| {
                    if output.len != 0 {
                        (*irp).Flags |= IRP_INPUT_OPERATION;
                        (*irp).UserBuffer = output.ptr().cast();
                        irp::set_requestor_room(irp, output.len);
                    }
                })
            },
        )
    };
    refused(pending.and_then(Pending::wait))
}

const TAG_COMPLETION_CTX: u32 = u32::from_le_bytes(*b"IoCc");

/// Associate `port_handle` (an `IO_COMPLETION_TYPE` handle) and `key` with
/// `file` (`FileCompletionInformation`, class 30).
///
/// # Safety
/// `file` is a live `FILE_OBJECT`.
pub unsafe fn set_completion_context(
    file: *mut FILE_OBJECT,
    port_handle: u64,
    key: *mut c_void,
    mode: i8,
) -> NTSTATUS {
    const IO_COMPLETION_MODIFY_STATE: u32 = 0x0002;
    let handle_mode = if mode == KERNEL_MODE {
        Mode::Kernel
    } else {
        Mode::User
    };
    let (port_ref, _) = match handle::reference_for(
        port_handle,
        Some(&raw const object::IO_COMPLETION_TYPE),
        IO_COMPLETION_MODIFY_STATE,
        handle_mode,
    ) {
        Ok(found) => found,
        Err(st) => return st,
    };
    let ctx = pool::alloc_zeroed(size_of::<IO_COMPLETION_CONTEXT>(), TAG_COMPLETION_CTX)
        .cast::<IO_COMPLETION_CONTEXT>();
    if ctx.is_null() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    let port_raw = port_ref.into_raw();
    // SAFETY: `ctx` is fresh pool storage; `file` is a live `FILE_OBJECT`.
    unsafe {
        (*ctx).Port = port_raw.cast();
        (*ctx).Key = key;
        (*ctx).UsageCount = 1;
        let slot = core::sync::atomic::AtomicPtr::from_ptr(&raw mut (*file).CompletionContext);
        if slot
            .compare_exchange(
                core::ptr::null_mut(),
                ctx.cast(),
                core::sync::atomic::Ordering::AcqRel,
                core::sync::atomic::Ordering::Acquire,
            )
            .is_err()
        {
            object::dereference(port_raw);
            let _ = pool::free(ctx.cast());
            return STATUS_INVALID_PARAMETER;
        }
    }
    STATUS_SUCCESS
}

#[cfg(feature = "selftest")]
/// Convenience wrapper around [`transfer_async`] for asynchronous reads with
/// no completion APC.
///
/// # Safety
/// As [`transfer_async`].
#[cfg(feature = "selftest")]
pub unsafe fn read_async(
    handle: u64,
    event_handle: Option<u64>,
    iosb: *mut IO_STATUS_BLOCK,
    buffer: Buffer,
    offset: Option<i64>,
    mode: i8,
) -> Result<NTSTATUS, NTSTATUS> {
    // SAFETY: per the contract.
    unsafe {
        transfer_async(
            handle,
            IRP_MJ_READ,
            event_handle,
            0,
            0,
            iosb,
            buffer,
            offset,
            mode,
        )
    }
}

/// Start an asynchronous read or write on a file opened without
/// `FO_SYNCHRONOUS_IO`: returns `STATUS_PENDING` immediately if the driver
/// pends the request, completing later through the `IopCompleteRequest`
/// special kernel APC (writing `iosb`, posting to `CompletionContext` /
/// queueing user `apc_routine`, and signalling `event` / `FileObject->Event`).
///
/// # Safety
/// `buffer` and `iosb` must remain valid until the request completes.
#[cfg(feature = "selftest")]
#[allow(clippy::too_many_arguments)]
pub unsafe fn transfer_async(
    handle: u64,
    major: u8,
    event_handle: Option<u64>,
    apc_routine: usize,
    apc_context: usize,
    iosb: *mut IO_STATUS_BLOCK,
    buffer: Buffer,
    offset: Option<i64>,
    mode: i8,
) -> Result<NTSTATUS, NTSTATUS> {
    let (file_ref, granted) = reference_file_for_io(handle, mode, transfer_needs(major))?;
    // SAFETY: per the contract.
    unsafe {
        transfer_referenced_async(
            file_ref,
            granted,
            major,
            buffer,
            offset,
            mode,
            AsyncCompletion {
                event_handle,
                apc_routine,
                apc_context,
                iosb,
            },
        )
    }
}

/// Execute `NtReadFileScatter` / `NtWriteFileGather` as a single IRP backed by
/// one scatter/gather MDL and routed through the standard asynchronous
/// completion pipeline (honoring `event`, `apc_routine`/`apc_context`, IOCP,
/// and handle validation even when `total_len == 0`).
///
/// # Safety
/// `iosb` and all `segs` must satisfy `mode` until the request completes.
#[allow(clippy::too_many_arguments)]
pub unsafe fn transfer_scatter_gather_async(
    handle: u64,
    major: u8,
    event_handle: Option<u64>,
    apc_routine: usize,
    apc_context: usize,
    iosb: *mut IO_STATUS_BLOCK,
    segs: &[usize],
    total_len: usize,
    offset: Option<i64>,
    mode: i8,
) -> Result<NTSTATUS, NTSTATUS> {
    let needs = if major == IRP_MJ_READ {
        Needs::All(FILE_READ_DATA)
    } else {
        Needs::Write
    };
    let (file_ref, granted) = reference_file_for_io(handle, mode, needs)?;
    let file = file_ref.cast::<FILE_OBJECT>();
    // Validate the entire transfer byte range up front with checked arithmetic.
    // SAFETY: `file_ref` keeps `file` live.
    let (off, sync) = unsafe {
        (
            offset.unwrap_or((*file).CurrentByteOffset),
            ((*file).Flags & FO_SYNCHRONOUS_IO) != 0,
        )
    };
    let Ok(len_i64) = i64::try_from(total_len) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    if off < 0 || off.checked_add(len_i64).is_none() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let async_comp = AsyncCompletion {
        event_handle,
        apc_routine,
        apc_context,
        iosb,
    };
    // SAFETY: `file_ref.into_raw()` transfers one reference to `send_async_referenced_ex`.
    unsafe {
        send_async_referenced_ex(
            file_ref.into_raw().cast(),
            granted,
            major,
            |_| rw_parameters(total_len as u32, off),
            mode,
            async_comp,
            sync,
            |_, irp, _| {
                if total_len != 0 {
                    let first_va = segs.first().copied().unwrap_or(0);
                    let described = mdl::IoAllocateMdl(
                        core::ptr::with_exposed_provenance_mut(first_va),
                        total_len as u32,
                        0,
                        0,
                        irp,
                    );
                    if described.is_null() {
                        return Err(IoError::NoMemory);
                    }
                    let operation = if major == IRP_MJ_READ {
                        IO_WRITE_ACCESS
                    } else {
                        IO_READ_ACCESS
                    };
                    mdl::probe_and_lock_scatter(described, segs, mode, operation)
                        .map_err(IoError::Refused)?;
                    (*irp).UserBuffer = core::ptr::with_exposed_provenance_mut(first_va);
                    let dev_flags = (*(*irp::next_location(irp)).DeviceObject).Flags;
                    if dev_flags & DO_BUFFERED_IO != 0 {
                        // Map the locked scatter/gather MDL into one contiguous system VA
                        // for buffered-I/O devices without `IRP_DEALLOCATE_BUFFER`, so
                        // `IopCompleteRequest` unmaps and unlocks `MdlAddress` cleanly.
                        let mapped = mdl::MmMapLockedPagesSpecifyCache(
                            described,
                            KERNEL_MODE,
                            1, // MmCached
                            core::ptr::null_mut(),
                            0,
                            16, // NormalPagePriority
                        );
                        if mapped.is_null() {
                            return Err(IoError::NoMemory);
                        }
                        (*irp).SystemBuffer = mapped;
                    }
                }
                Ok(())
            },
        )
    }
}

/// Normalize control buffers per buffering method and user-mode null rules,
/// returning `(input, output, stack_parameters)`.
fn prepare_control_params(
    code: u32,
    input: Buffer,
    output: Buffer,
    mode: i8,
) -> (Buffer, Buffer, [u64; 4]) {
    let method = code & 3;
    let user = mode != KERNEL_MODE;
    let (input, output) = match method {
        METHOD_BUFFERED if user => (input.if_present(), output.if_present()),
        METHOD_IN_DIRECT | METHOD_OUT_DIRECT if user => (input.if_present(), output),
        _ => (input, output),
    };
    let type3 = if method == METHOD_NEITHER {
        input.address as u64
    } else {
        0
    };
    let params = ioctl_parameters(output.len as u32, input.len as u32, code, type3);
    (input, output, params)
}

/// Shared buffered / direct / neither control-request buffer setup for both
/// synchronous and asynchronous IOCTL / FSCTL IRPs (ARCH-5).
///
/// # Safety
/// `irp` is a fresh unsent IRP from [`request`]; `input`/`output` satisfy `mode`.
unsafe fn setup_control_buffers(
    irp: *mut IRP,
    code: u32,
    granted: u32,
    input: Buffer,
    output: Buffer,
    mode: i8,
) -> Result<(), IoError> {
    let method = code & 3;
    let user = mode != KERNEL_MODE;
    // SAFETY: per the contract; `irp` is fresh.
    unsafe {
        let next = irp::next_location(irp);
        if granted & FILE_READ_DATA != 0 {
            (*next).Flags |= SL_READ_ACCESS_GRANTED;
        }
        if granted & FILE_WRITE_DATA != 0 {
            (*next).Flags |= SL_WRITE_ACCESS_GRANTED;
        }
        let buffered = |len: usize| -> Result<(), IoError> {
            if len == 0 {
                return Ok(());
            }
            let system = irp::alloc_system_buffer(irp, len);
            if system.is_null() {
                return Err(IoError::NoMemory);
            }
            (*irp).SystemBuffer = system.cast();
            (*irp).Flags = IRP_BUFFERED_IO | IRP_DEALLOCATE_BUFFER;
            copy_in(system, input, mode)
        };
        match method {
            METHOD_BUFFERED => {
                if user {
                    probe_read(input)?;
                    probe_write(output)?;
                }
                buffered(input.len.max(output.len))?;
                if output.len != 0 {
                    (*irp).Flags |= IRP_INPUT_OPERATION;
                    (*irp).UserBuffer = output.ptr().cast();
                    irp::set_requestor_room(irp, output.len);
                }
            }
            METHOD_IN_DIRECT | METHOD_OUT_DIRECT => {
                let operation = if method == METHOD_IN_DIRECT {
                    IO_READ_ACCESS
                } else {
                    IO_WRITE_ACCESS
                };
                if user {
                    probe_read(input)?;
                    if operation == IO_READ_ACCESS {
                        probe_read(output)?;
                    } else {
                        probe_write(output)?;
                    }
                }
                buffered(input.len)?;
                if output.len != 0 {
                    let described =
                        mdl::IoAllocateMdl(output.ptr().cast(), output.len as u32, 0, 0, irp);
                    if described.is_null() {
                        return Err(IoError::NoMemory);
                    }
                    mdl::probe_and_lock(described, mode, operation).map_err(IoError::Refused)?;
                }
            }
            _ => {
                (*irp).UserBuffer = output.ptr().cast();
            }
        }
        Ok(())
    }
}

/// Synchronous IOCTL/FSCTL on a pre-referenced `FILE_OBJECT` (single handle
/// lookup per syscall, IO-6), recording `caller_iosb` for
/// `NtCancelSynchronousIoFile` (IO-3). Consumes `file_ref`.
///
/// # Safety
/// For `KERNEL_MODE`, `input` and `output` must stay valid until return.
#[allow(clippy::too_many_arguments)]
pub unsafe fn control_referenced_sync(
    file_ref: ObRef,
    granted: u32,
    major: u8,
    code: u32,
    input: Buffer,
    output: Buffer,
    mode: i8,
    caller_iosb: usize,
) -> Result<IoResult, IoError> {
    let file = file_ref.into_raw().cast::<FILE_OBJECT>();
    let (input, output, params) = prepare_control_params(code, input, output, mode);
    let build = |_, irp: *mut IRP, g: u32| {
        // SAFETY: per the contract.
        unsafe { setup_control_buffers(irp, code, g, input, output, mode) }
    };
    // SAFETY: consumes `file` reference.
    unsafe {
        send_referenced_with_iosb(file, granted, major, |_| params, mode, caller_iosb, build)
    }?
    .wait()
}

/// Asynchronous IOCTL/FSCTL on a pre-referenced `FILE_OBJECT` (single handle
/// lookup per syscall, IO-6). Consumes `file_ref`.
///
/// # Safety
/// `input`, `output`, and `async_comp.iosb` must stay valid until completion.
#[allow(clippy::too_many_arguments)]
pub unsafe fn control_referenced_async(
    file_ref: ObRef,
    granted: u32,
    major: u8,
    code: u32,
    input: Buffer,
    output: Buffer,
    mode: i8,
    async_comp: AsyncCompletion,
) -> Result<NTSTATUS, NTSTATUS> {
    let file = file_ref.into_raw().cast::<FILE_OBJECT>();
    let (input, output, params) = prepare_control_params(code, input, output, mode);
    let build = |_, irp: *mut IRP, g: u32| {
        // SAFETY: per the contract.
        unsafe { setup_control_buffers(irp, code, g, input, output, mode) }
    };
    // SAFETY: consumes `file` reference.
    unsafe { send_async_referenced(file, granted, major, |_| params, mode, async_comp, build) }
}

/// Start an asynchronous device or file-system control request on a file
/// opened without `FO_SYNCHRONOUS_IO`.
///
/// # Safety
/// `input`, `output`, and `iosb` must remain valid until the request completes.
#[cfg(feature = "selftest")]
#[allow(clippy::too_many_arguments)]
pub unsafe fn control_async(
    handle: u64,
    major: u8,
    code: u32,
    event_handle: Option<u64>,
    apc_routine: usize,
    apc_context: usize,
    iosb: *mut IO_STATUS_BLOCK,
    input: Buffer,
    output: Buffer,
    mode: i8,
) -> Result<NTSTATUS, NTSTATUS> {
    let (file_ref, granted) = reference_file_for_io(handle, mode, control_needs(code))?;
    // SAFETY: per the contract.
    unsafe {
        control_referenced_async(
            file_ref,
            granted,
            major,
            code,
            input,
            output,
            mode,
            AsyncCompletion {
                event_handle,
                apc_routine,
                apc_context,
                iosb,
            },
        )
    }
}

/// Send `IRP_MJ_DIRECTORY_CONTROL` / `IRP_MN_NOTIFY_CHANGE_DIRECTORY` synchronously.
///
/// # Safety
/// If `mode == KERNEL_MODE`, `out_buf` must be a valid writable kernel buffer of
/// `out_buf.len` bytes; if `mode == USER_MODE`, `out_buf` is probed.
pub unsafe fn notify_directory_as(
    handle: u64,
    completion_filter: u32,
    watch_tree: bool,
    info_class: u32,
    out_buf: Buffer,
    mode: i8,
) -> Result<IoResult, IoError> {
    const IRP_MN_NOTIFY_CHANGE_DIRECTORY: u8 = 0x02;
    const IRP_MN_NOTIFY_CHANGE_DIRECTORY_EX: u8 = 0x03;
    const SL_WATCH_TREE: u8 = 0x01;
    let len = out_buf.len;
    let minor = if info_class > 1 {
        IRP_MN_NOTIFY_CHANGE_DIRECTORY_EX
    } else {
        IRP_MN_NOTIFY_CHANGE_DIRECTORY
    };
    // SAFETY: `out_buf` stays live until synchronous `.wait()` returns.
    unsafe {
        send(
            handle,
            IRP_MJ_DIRECTORY_CONTROL,
            |_| {
                [
                    u64::from(len as u32),
                    u64::from(completion_filter),
                    u64::from(info_class),
                    0,
                ]
            },
            mode,
            Needs::All(FILE_READ_DATA),
            |_, irp, _| {
                if mode != KERNEL_MODE {
                    probe_write(out_buf)?;
                }
                let next = irp::next_location(irp);
                (*next).MinorFunction = minor;
                if watch_tree {
                    (*next).Flags |= SL_WATCH_TREE;
                }
                // Always provide a buffered `SystemBuffer` so cross-process
                // `FsRtlNotifyFilterReportChange` writes safely in any context.
                if len != 0 {
                    system_buffer_as(irp, Buffer::NONE, len, mode)?;
                    (*irp).Flags |= IRP_INPUT_OPERATION;
                    (*irp).UserBuffer = out_buf.ptr().cast();
                    irp::set_requestor_room(irp, len);
                }
                Ok(())
            },
        )?
        .wait()
    }
}

/// Send `IRP_MJ_DIRECTORY_CONTROL` / `IRP_MN_NOTIFY_CHANGE_DIRECTORY` asynchronously.
///
/// # Safety
/// `iosb` and `out_buf` must remain valid until completion (probed when `mode != KERNEL_MODE`).
#[allow(clippy::too_many_arguments)]
pub unsafe fn notify_directory_async(
    handle: u64,
    event_handle: Option<u64>,
    apc_routine: usize,
    apc_context: usize,
    iosb: *mut IO_STATUS_BLOCK,
    out_buf: Buffer,
    completion_filter: u32,
    watch_tree: bool,
    info_class: u32,
    mode: i8,
) -> Result<NTSTATUS, NTSTATUS> {
    const IRP_MN_NOTIFY_CHANGE_DIRECTORY: u8 = 0x02;
    const IRP_MN_NOTIFY_CHANGE_DIRECTORY_EX: u8 = 0x03;
    const SL_WATCH_TREE: u8 = 0x01;
    let (file_ref, granted) = reference_file_for_io(handle, mode, Needs::All(FILE_READ_DATA))?;
    let len = out_buf.len;
    let params = [
        u64::from(len as u32),
        u64::from(completion_filter),
        u64::from(info_class),
        0,
    ];
    let minor = if info_class > 1 {
        IRP_MN_NOTIFY_CHANGE_DIRECTORY_EX
    } else {
        IRP_MN_NOTIFY_CHANGE_DIRECTORY
    };
    let async_comp = AsyncCompletion {
        event_handle,
        apc_routine,
        apc_context,
        iosb,
    };
    // SAFETY: `file_ref.into_raw()` transfers one reference to `send_async_referenced`.
    unsafe {
        send_async_referenced(
            file_ref.into_raw().cast(),
            granted,
            IRP_MJ_DIRECTORY_CONTROL,
            |_| params,
            mode,
            async_comp,
            |_, irp, _| {
                if mode != KERNEL_MODE {
                    probe_write(out_buf)?;
                }
                let next = irp::next_location(irp);
                (*next).MinorFunction = minor;
                if watch_tree {
                    (*next).Flags |= SL_WATCH_TREE;
                }
                if len != 0 {
                    let system = irp::alloc_system_buffer(irp, len);
                    if system.is_null() {
                        return Err(IoError::NoMemory);
                    }
                    (*irp).SystemBuffer = system.cast();
                    (*irp).Flags = IRP_BUFFERED_IO | IRP_DEALLOCATE_BUFFER | IRP_INPUT_OPERATION;
                    (*irp).UserBuffer = out_buf.ptr().cast();
                    irp::set_requestor_room(irp, len);
                }
                Ok(())
            },
        )
    }
}

/// Send `IRP_MJ_LOCK_CONTROL` (`IRP_MN_LOCK` or `IRP_MN_UNLOCK_SINGLE`) on
/// behalf of `mode`.
pub fn lock_control_as(
    handle: u64,
    minor: u8,
    flags: u8,
    byte_offset: i64,
    length: i64,
    key: u32,
    mode: i8,
) -> Result<IoResult, IoError> {
    let mut len_box = Box::new(length);
    let len_ptr = (&raw mut *len_box) as u64;
    // SAFETY: `len_box` stays alive until `wait()` finishes.
    unsafe {
        send(
            handle,
            IRP_MJ_LOCK_CONTROL,
            |_| [len_ptr, u64::from(key), byte_offset as u64, 0],
            mode,
            Needs::All(0),
            |_, irp, _| {
                let next = irp::next_location(irp);
                (*next).MinorFunction = minor;
                (*next).Flags = flags;
                Ok(())
            },
        )
    }?
    .wait()
}

/// [`IoQueryFileInformation`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioqueryfileinformation):
/// send a synchronous `IRP_MJ_QUERY_INFORMATION` directly to `file_object`'s
/// related device on behalf of kernel mode.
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
                (*irp).SystemBuffer = system.cast();
                (*irp).Flags = IRP_BUFFERED_IO | IRP_DEALLOCATE_BUFFER | IRP_INPUT_OPERATION;
                (*irp).UserBuffer = file_information;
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
                (*irp).SystemBuffer = system.cast();
                (*irp).Flags = IRP_BUFFERED_IO | IRP_DEALLOCATE_BUFFER;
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
pub fn validate_ea_buffer(buf: &[u8]) -> Result<(), (NTSTATUS, usize)> {
    nk_io::ea::validate_full_ea_list(buf).map_err(|off| (STATUS_EA_LIST_INCONSISTENT, off))
}

/// Shared `FILE_QUOTA_INFORMATION` buffer validation used by both
/// `IoCheckQuotaBufferValidity` and `NtSetQuotaInformationFile`.
pub fn validate_quota_buffer(buf: &[u8], aligned_8: bool) -> Result<(), (NTSTATUS, usize)> {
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
    let buf = unsafe { core::slice::from_raw_parts(ea_buffer, ea_length as usize) };
    match validate_ea_buffer(buf) {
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
    let buf = unsafe { core::slice::from_raw_parts(quota_buffer, quota_length as usize) };
    match validate_quota_buffer(buf, aligned_8) {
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

/// [`IoGetIrpExtraCreateParameter`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iogetirpextracreateparameter):
/// retrieve the `ECP_LIST` attached to an `IRP_MJ_CREATE` IRP (`Irp->UserBuffer`).
///
/// # Safety
/// `irp` is a live IRP; `ecp_list` is writable.
#[allow(non_snake_case)]
pub unsafe extern "C" fn IoGetIrpExtraCreateParameter(
    irp: *mut IRP,
    ecp_list: *mut *mut c_void,
) -> NTSTATUS {
    if irp.is_null() || ecp_list.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per caller contract.
    unsafe {
        if ((*irp).Flags & IRP_CREATE_OPERATION) == 0 {
            return STATUS_INVALID_PARAMETER;
        }
        ecp_list.write_unaligned((*irp).UserBuffer);
    }
    STATUS_SUCCESS
}

/// `IoCopyDeviceObjectHint`: copy any device-object hint attached to `source`
/// onto `target`, failing with `STATUS_UNSUCCESSFUL` if `target` already has one.
///
/// # Safety
/// `source` and `target` are live `FILE_OBJECT`s.
#[allow(non_snake_case)]
pub unsafe extern "C" fn IoCopyDeviceObjectHint(
    source: *mut FILE_OBJECT,
    target: *mut FILE_OBJECT,
) -> NTSTATUS {
    let (Some(src_ext), Some(dst_ext)) = (ext(source), ext(target)) else {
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
        unsafe { object::reference(hint.cast()) };
        if dst_ext
            .device_hint
            .compare_exchange(
                core::ptr::null_mut(),
                hint,
                core::sync::atomic::Ordering::AcqRel,
                core::sync::atomic::Ordering::Acquire,
            )
            .is_err()
        {
            // SAFETY: lost race to another setter; drop our extra reference.
            unsafe { object::dereference(hint.cast()) };
            return STATUS_UNSUCCESSFUL;
        }
    }
    STATUS_SUCCESS
}

/// Set volume information (`IRP_MJ_SET_VOLUME_INFORMATION`).
pub fn set_volume_information_as(
    handle: u64,
    class: u32,
    input: Buffer,
    mode: i8,
) -> Result<IoResult, IoError> {
    // SAFETY: user-mode buffer is probed and copied into system buffer before send.
    let pending = unsafe {
        send(
            handle,
            IRP_MJ_SET_VOLUME_INFORMATION,
            |_| [u64::from(input.len as u32), u64::from(class), 0, 0],
            mode,
            Needs::All(0),
            |_, irp, _| {
                if mode != KERNEL_MODE {
                    probe_read(input)?;
                }
                system_buffer(irp, input, input.len)
            },
        )
    };
    refused(pending.and_then(Pending::wait))
}

/// Query extended attributes (`IRP_MJ_QUERY_EA`).
#[allow(clippy::too_many_arguments)]
pub fn query_ea_as(
    handle: u64,
    output: Buffer,
    return_single_entry: bool,
    ea_list: Option<&[u8]>,
    ea_index: Option<u32>,
    restart_scan: bool,
    mode: i8,
) -> Result<IoResult, IoError> {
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
    // SAFETY: `ea_list` slice stays alive until `Pending::wait` completes.
    let pending = unsafe {
        send(
            handle,
            IRP_MJ_QUERY_EA,
            |_| {
                [
                    u64::from(output.len as u32),
                    ea_list_ptr as u64,
                    u64::from(ea_list_len),
                    u64::from(ea_index.unwrap_or(0)),
                ]
            },
            mode,
            Needs::All(0),
            |_, irp, _| {
                let next = irp::next_location(irp);
                (*next).Flags = sl_flags;
                if mode != KERNEL_MODE {
                    probe_write(output)?;
                }
                let dev_flags = (*(*next).DeviceObject).Flags;
                if dev_flags & DO_BUFFERED_IO != 0 {
                    system_buffer(irp, Buffer::NONE, output.len).map(|()| {
                        if output.len != 0 {
                            (*irp).Flags |= IRP_INPUT_OPERATION;
                            (*irp).UserBuffer = output.ptr().cast();
                            irp::set_requestor_room(irp, output.len);
                        }
                    })
                } else if dev_flags & DO_DIRECT_IO != 0 {
                    if output.len != 0 {
                        let described =
                            mdl::IoAllocateMdl(output.ptr().cast(), output.len as u32, 0, 0, irp);
                        if described.is_null() {
                            return Err(IoError::NoMemory);
                        }
                        mdl::probe_and_lock(described, mode, IO_WRITE_ACCESS)
                            .map_err(IoError::Refused)?;
                    }
                    Ok(())
                } else {
                    (*irp).UserBuffer = output.ptr().cast();
                    Ok(())
                }
            },
        )
    };
    refused(pending.and_then(Pending::wait))
}

/// Set extended attributes (`IRP_MJ_SET_EA`) using an already-captured and
/// validated EA buffer (avoiding user-mode TOCTOU).
pub fn set_ea_captured(handle: u64, data: &[u8], mode: i8) -> Result<IoResult, IoError> {
    let input = Buffer {
        address: data.as_ptr().addr(),
        len: data.len(),
    };
    // SAFETY: `data` is a live kernel slice owned by the caller across `wait`.
    let pending = unsafe {
        send(
            handle,
            IRP_MJ_SET_EA,
            |_| [u64::from(input.len as u32), 0, 0, 0],
            mode,
            Needs::All(0),
            |_, irp, _| {
                let next = irp::next_location(irp);
                let dev_flags = (*(*next).DeviceObject).Flags;
                if dev_flags & DO_BUFFERED_IO != 0 {
                    system_buffer(irp, input, input.len)
                } else if dev_flags & DO_DIRECT_IO != 0 {
                    if input.len != 0 {
                        let described =
                            mdl::IoAllocateMdl(input.ptr().cast(), input.len as u32, 0, 0, irp);
                        if described.is_null() {
                            return Err(IoError::NoMemory);
                        }
                        mdl::probe_and_lock(described, KERNEL_MODE, IO_READ_ACCESS)
                            .map_err(IoError::Refused)?;
                    }
                    Ok(())
                } else {
                    (*irp).UserBuffer = input.ptr().cast();
                    Ok(())
                }
            },
        )
    };
    refused(pending.and_then(Pending::wait))
}

/// Query quota information (`IRP_MJ_QUERY_QUOTA`).
#[allow(clippy::too_many_arguments)]
pub fn query_quota_as(
    handle: u64,
    output: Buffer,
    return_single_entry: bool,
    sid_list: Option<&[u8]>,
    start_sid: Option<&[u8]>,
    restart_scan: bool,
    mode: i8,
) -> Result<IoResult, IoError> {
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
    // SAFETY: `sid_list` and `start_sid` stay live until `Pending::wait` completes.
    let pending = unsafe {
        send(
            handle,
            IRP_MJ_QUERY_QUOTA,
            |_| {
                [
                    u64::from(output.len as u32),
                    start_sid_ptr as u64,
                    sid_list_ptr as u64,
                    u64::from(sid_list_len),
                ]
            },
            mode,
            Needs::All(0),
            |_, irp, _| {
                let next = irp::next_location(irp);
                (*next).Flags = sl_flags;
                if mode != KERNEL_MODE {
                    probe_write(output)?;
                }
                let dev_flags = (*(*next).DeviceObject).Flags;
                if dev_flags & DO_BUFFERED_IO != 0 {
                    system_buffer(irp, Buffer::NONE, output.len).map(|()| {
                        if output.len != 0 {
                            (*irp).Flags |= IRP_INPUT_OPERATION;
                            (*irp).UserBuffer = output.ptr().cast();
                            irp::set_requestor_room(irp, output.len);
                        }
                    })
                } else if dev_flags & DO_DIRECT_IO != 0 {
                    if output.len != 0 {
                        let described =
                            mdl::IoAllocateMdl(output.ptr().cast(), output.len as u32, 0, 0, irp);
                        if described.is_null() {
                            return Err(IoError::NoMemory);
                        }
                        mdl::probe_and_lock(described, mode, IO_WRITE_ACCESS)
                            .map_err(IoError::Refused)?;
                    }
                    Ok(())
                } else {
                    (*irp).UserBuffer = output.ptr().cast();
                    Ok(())
                }
            },
        )
    };
    refused(pending.and_then(Pending::wait))
}

/// Set quota information (`IRP_MJ_SET_QUOTA`) using an already-captured and
/// validated quota buffer (avoiding user-mode TOCTOU).
pub fn set_quota_captured(handle: u64, data: &[u8], mode: i8) -> Result<IoResult, IoError> {
    let input = Buffer {
        address: data.as_ptr().addr(),
        len: data.len(),
    };
    // SAFETY: `data` is a live kernel slice owned by the caller across `wait`.
    let pending = unsafe {
        send(
            handle,
            IRP_MJ_SET_QUOTA,
            |_| [u64::from(input.len as u32), 0, 0, 0],
            mode,
            Needs::All(0),
            |_, irp, _| {
                let next = irp::next_location(irp);
                let dev_flags = (*(*next).DeviceObject).Flags;
                if dev_flags & DO_BUFFERED_IO != 0 {
                    system_buffer(irp, input, input.len)
                } else if dev_flags & DO_DIRECT_IO != 0 {
                    if input.len != 0 {
                        let described =
                            mdl::IoAllocateMdl(input.ptr().cast(), input.len as u32, 0, 0, irp);
                        if described.is_null() {
                            return Err(IoError::NoMemory);
                        }
                        mdl::probe_and_lock(described, KERNEL_MODE, IO_READ_ACCESS)
                            .map_err(IoError::Refused)?;
                    }
                    Ok(())
                } else {
                    (*irp).UserBuffer = input.ptr().cast();
                    Ok(())
                }
            },
        )
    };
    refused(pending.and_then(Pending::wait))
}

/// Query directory entries (`IRP_MJ_DIRECTORY_CONTROL` / `IRP_MN_QUERY_DIRECTORY`).
/// `file_name` is an optional UTF-16 wildcard pattern (e.g. `*` or `*.LOG`);
/// `flags` is a bitmask of `SL_RESTART_SCAN`, `SL_RETURN_SINGLE_ENTRY`, `SL_INDEX_SPECIFIED`.
#[allow(dead_code)]
pub fn query_directory(
    handle: u64,
    class: u32,
    file_name: Option<&[u16]>,
    flags: u8,
    file_index: u32,
    output: &mut [u8],
) -> Result<IoResult, IoError> {
    // SAFETY: `output` is a valid kernel slice borrowed until return.
    unsafe {
        query_directory_as(
            handle,
            class,
            file_name,
            flags,
            file_index,
            Buffer::of(output),
            KERNEL_MODE,
        )
    }
}

/// Mode-aware [`query_directory`] on behalf of `mode`.
///
/// # Safety
/// For `KERNEL_MODE`, `output` must be valid for its length until return.
#[allow(clippy::too_many_arguments)]
pub unsafe fn query_directory_as(
    handle: u64,
    class: u32,
    file_name: Option<&[u16]>,
    flags: u8,
    file_index: u32,
    out_buf: Buffer,
    mode: i8,
) -> Result<IoResult, IoError> {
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
            mode,
            Needs::All(FILE_READ_DATA),
            |_, irp, _| {
                if mode != KERNEL_MODE {
                    probe_write(out_buf)?;
                }
                let next = irp::next_location(irp);
                (*next).MinorFunction = IRP_MN_QUERY_DIRECTORY;
                (*next).Flags |= flags;
                let dev_flags = (*(*next).DeviceObject).Flags;
                if dev_flags & DO_BUFFERED_IO != 0 {
                    system_buffer_as(irp, Buffer::NONE, len, mode)?;
                    if len != 0 {
                        (*irp).Flags |= IRP_INPUT_OPERATION;
                        (*irp).UserBuffer = out_buf.ptr().cast();
                        irp::set_requestor_room(irp, len);
                    }
                } else if dev_flags & DO_DIRECT_IO != 0 {
                    if len != 0 {
                        let described =
                            mdl::IoAllocateMdl(out_buf.ptr().cast(), len as u32, 0, 0, irp);
                        if described.is_null() {
                            return Err(IoError::NoMemory);
                        }
                        mdl::probe_and_lock(described, mode, IO_WRITE_ACCESS)
                            .map_err(IoError::Refused)?;
                    }
                } else {
                    (*irp).UserBuffer = out_buf.ptr().cast();
                }
                Ok(())
            },
        )
    }?
    .wait()
}

/// Query information `class` of the file into `output`
/// (`IRP_MJ_QUERY_INFORMATION`, what `NtQueryInformationFile` sends for
/// the kernel): the driver writes a system buffer, copied back on
/// completion.
pub fn query_information(handle: u64, class: u32, output: &mut [u8]) -> Result<IoResult, IoError> {
    // SAFETY: `output` is a valid kernel slice borrowed until return.
    unsafe { query_information_as(handle, class, Buffer::of(output), KERNEL_MODE) }
}

/// Mode-aware [`query_information`] on behalf of `mode`.
///
/// # Safety
/// For `KERNEL_MODE`, `output` must be valid for its length until return.
pub unsafe fn query_information_as(
    handle: u64,
    class: u32,
    output: Buffer,
    mode: i8,
) -> Result<IoResult, IoError> {
    // SAFETY: user-mode buffers are probed before sending; kernel buffers live until wait.
    unsafe {
        send(
            handle,
            IRP_MJ_QUERY_INFORMATION,
            |_| [u64::from(output.len as u32), u64::from(class), 0, 0],
            mode,
            Needs::All(0),
            |_, irp, _| {
                if mode != KERNEL_MODE {
                    probe_write(output)?;
                }
                system_buffer_as(irp, Buffer::NONE, output.len, mode).map(|()| {
                    if output.len != 0 {
                        (*irp).Flags |= IRP_INPUT_OPERATION;
                        (*irp).UserBuffer = output.ptr().cast();
                        irp::set_requestor_room(irp, output.len);
                    }
                })
            },
        )
    }?
    .wait()
}

/// Give a fresh request a bounded system buffer of at least `input`'s length
/// and `room` bytes, holding a copy of `input`, freed with the request.
///
/// # Safety
/// `irp` is fresh; for `KERNEL_MODE`, `input` is valid kernel memory.
unsafe fn system_buffer(irp: *mut IRP, input: Buffer, room: usize) -> Result<(), IoError> {
    // SAFETY: per the contract.
    unsafe { system_buffer_as(irp, input, room, KERNEL_MODE) }
}

/// Mode-aware [`system_buffer`] enforcing [`irp::max_system_buffer`] and
/// [`irp::max_aggregate_system_buffers`].
///
/// # Safety
/// `irp` is fresh; for `KERNEL_MODE`, `input` is valid kernel memory.
unsafe fn system_buffer_as(
    irp: *mut IRP,
    input: Buffer,
    room: usize,
    mode: i8,
) -> Result<(), IoError> {
    let len = input.len.max(room);
    if len == 0 {
        return Ok(());
    }
    // SAFETY: `irp` is a fresh unsent IRP from `irp::alloc`.
    let system = unsafe { irp::alloc_system_buffer(irp, len) };
    if system.is_null() {
        return Err(IoError::NoMemory);
    }
    // SAFETY: per the contract.
    unsafe {
        (*irp).SystemBuffer = system.cast();
        (*irp).Flags = IRP_BUFFERED_IO | IRP_DEALLOCATE_BUFFER;
        copy_in(system, input, mode)
    }
}

#[cfg(feature = "selftest")]
/// Send a read without waiting for it.
///
/// # Safety
/// `buffer` must stay valid and unused until the returned request has
/// been waited for.
pub unsafe fn read_start(handle: u64, buffer: &mut [u8]) -> Result<Pending, IoError> {
    // SAFETY: `buffer` is a valid writable slice; the rest per the
    // contract.
    unsafe { transfer(handle, IRP_MJ_READ, Buffer::of(buffer), None, KERNEL_MODE) }
}

#[cfg(feature = "selftest")]
/// Write `buffer`.
pub fn write(handle: u64, buffer: &[u8]) -> Result<IoResult, IoError> {
    // SAFETY: a write only reads the buffer, which is borrowed until
    // the request has been waited for, here.
    unsafe { transfer(handle, IRP_MJ_WRITE, Buffer::of(buffer), None, KERNEL_MODE) }?.wait()
}

#[cfg(feature = "selftest")]
/// Read or write (`major`) on behalf of user mode, as `NtReadFile` and
/// `NtWriteFile` do: `buffer` is wherever the requestor says. One the
/// I/O manager cannot use fails the request with the access violation.
/// The handle must have been granted the access to read, or to write or
/// append.
pub fn user_transfer(handle: u64, major: u8, buffer: Buffer) -> Result<IoResult, IoError> {
    // SAFETY: a user-mode buffer is only used through checks.
    let pending = unsafe { transfer(handle, major, buffer, None, USER_MODE) };
    refused(pending.and_then(Pending::wait))
}

/// Send a device control request (`IRP_MJ_DEVICE_CONTROL`) and wait for
/// it. The control code's low two bits say how the buffers travel.
pub fn device_control(
    handle: u64,
    code: u32,
    input: &[u8],
    output: &mut [u8],
) -> Result<IoResult, IoError> {
    // SAFETY: the slices are borrowed until the request has been waited
    // for, here.
    unsafe { device_control_start(handle, code, input, output) }?.wait()
}

/// Send a device control request without waiting for it.
///
/// # Safety
/// `output` must stay valid and unused until the returned request has
/// been waited for.
pub unsafe fn device_control_start(
    handle: u64,
    code: u32,
    input: &[u8],
    output: &mut [u8],
) -> Result<Pending, IoError> {
    let (input, output) = (Buffer::of(input), Buffer::of(output));
    // SAFETY: per the contract; the slices are valid for their lengths.
    unsafe {
        control(
            handle,
            IRP_MJ_DEVICE_CONTROL,
            code,
            input,
            output,
            KERNEL_MODE,
        )
    }
}

#[cfg(feature = "selftest")]
/// Send a file-system control request (`IRP_MJ_FILE_SYSTEM_CONTROL`,
/// what `NtFsControlFile` sends) and wait for it. Buffers travel as for
/// a device control request.
pub fn fs_control(
    handle: u64,
    code: u32,
    input: &[u8],
    output: &mut [u8],
) -> Result<IoResult, IoError> {
    let (input, output) = (Buffer::of(input), Buffer::of(output));
    // SAFETY: the slices are borrowed until the request has been waited
    // for, here.
    unsafe {
        control(
            handle,
            IRP_MJ_FILE_SYSTEM_CONTROL,
            code,
            input,
            output,
            KERNEL_MODE,
        )
    }?
    .wait()
}

/// Attempt `DRIVER_OBJECT.FastIoDispatch->FastIoDeviceControl` for an
/// `NtDeviceIoControlFile` request before building an IRP (used by
/// `condrv.sys` for `IOCTL_CONDRV_*`). Returns `Ok(Some(IoResult))` if the
/// driver handled the request via Fast I/O, `Ok(None)` to fall back to the
/// IRP path, or `Err(status)` on handle/access failure.
///
/// # Safety
/// For `KERNEL_MODE`, `input` and `output` must be readable/writable as
/// expected by the driver.
#[allow(clippy::too_many_arguments)]
/// Stack-local invocation context for [`fast_ioctl_trampoline`] so
/// `FastIoDeviceControl` runs under `ke::seh::call` (SEC-7).
struct FastIoctlCall {
    fast_fn: FAST_IO_DEVICE_CONTROL_ROUTINE,
    file: *mut FILE_OBJECT,
    input: *mut c_void,
    input_len: u32,
    output: *mut c_void,
    output_len: u32,
    code: u32,
    iosb: *mut IO_STATUS_BLOCK,
    device: *mut DEVICE_OBJECT,
}

/// SEH-guarded trampoline invoking a driver's 9-argument `FastIoDeviceControl`.
///
/// # Safety
/// `ctx` points to a live [`FastIoctlCall`].
unsafe extern "C" fn fast_ioctl_trampoline(ctx: *mut FastIoctlCall) -> usize {
    // SAFETY: per the contract.
    unsafe {
        let c = &*ctx;
        usize::from((c.fast_fn)(
            c.file,
            1,
            c.input,
            c.input_len,
            c.output,
            c.output_len,
            c.code,
            c.iosb,
            c.device,
        ))
    }
}

/// Try `DRIVER_OBJECT.FastIoDispatch->FastIoDeviceControl` on an already-
/// referenced `FILE_OBJECT` (eliminating double handle lookup TOCTOU, IO-2,
/// and wrapping the driver callback in SEH, SEC-7).
///
/// Returns `Ok(Some(IoResult))` if the driver handled the request via Fast I/O,
/// `Ok(None)` to fall back to the IRP path, or `Err(status)` on access/buffer
/// failure.
///
/// # Safety
/// For `KERNEL_MODE`, `input` and `output` must be readable/writable as
/// expected by the driver.
#[allow(clippy::too_many_arguments)]
pub unsafe fn try_fast_device_control(
    file_ref: &ObRef,
    code: u32,
    input: Buffer,
    output: Buffer,
    event: Option<u64>,
    user_event_raw: usize,
    apc_routine: usize,
    apc_context: usize,
    mode: i8,
) -> Result<Option<IoResult>, NTSTATUS> {
    let file = file_ref.cast::<FILE_OBJECT>();
    // SAFETY: `file_ref` keeps `file` live for the duration of this call.
    let device = unsafe { related_device(file) };
    if device.is_null() {
        return Ok(None);
    }
    // SAFETY: `device` is live; its `DriverObject` is valid.
    let driver = unsafe { (*device).DriverObject };
    if driver.is_null() {
        return Ok(None);
    }
    // SAFETY: `driver` is a live `DRIVER_OBJECT`.
    let fast_io = unsafe { (*driver).FastIoDispatch.cast::<FAST_IO_DISPATCH>() };
    if fast_io.is_null() {
        return Ok(None);
    }
    // SAFETY: `fast_io` is non-null; verify `SizeOfFastIoDispatch` covers `FastIoDeviceControl`.
    let size = unsafe { (*fast_io).SizeOfFastIoDispatch };
    if fast_io_routine_offset(size, FAST_IO_DEVICE_CONTROL).is_none() {
        return Ok(None);
    }
    // SAFETY: bounds verified by `fast_io_routine_offset`.
    let raw = unsafe { (*fast_io).Routines[FAST_IO_DEVICE_CONTROL] };
    if raw.is_null() {
        return Ok(None);
    }
    // Per Windows `IopXxxControlFile`: probe user-mode input and output
    // buffers for non-`METHOD_NEITHER` control codes before calling
    // `FastIoDeviceControl` (buffered/direct fast handlers rely on the
    // I/O Manager having already validated the user address range).
    if mode != KERNEL_MODE {
        let method = code & 3;
        let probe_res = match method {
            METHOD_BUFFERED => {
                probe_read(input.if_present()).and_then(|()| probe_write(output.if_present()))
            }
            METHOD_IN_DIRECT => probe_read(input.if_present()).and_then(|()| probe_read(output)),
            METHOD_OUT_DIRECT => probe_read(input.if_present()).and_then(|()| probe_write(output)),
            _ => Ok(()),
        };
        if let Err(IoError::Refused(st)) = probe_res {
            return Err(st);
        }
    }
    // SAFETY: `FastIoDeviceControl` slot has type `FAST_IO_DEVICE_CONTROL_ROUTINE`.
    let fast_fn: FAST_IO_DEVICE_CONTROL_ROUTINE = unsafe { core::mem::transmute(raw) };
    let event_ref = match event {
        Some(eh) => {
            let hmode = if mode == KERNEL_MODE {
                Mode::Kernel
            } else {
                Mode::User
            };
            // Strip bit 0 (suppress-IOCP flag) before resolving the event handle.
            match handle::reference_for(
                eh & !1,
                Some(&raw const object::EVENT_TYPE),
                0x2, // EVENT_MODIFY_STATE
                hmode,
            ) {
                Ok((ev, _)) => {
                    // SAFETY: `ev` is a live `KEVENT`.
                    unsafe { ke::wait::KeResetEvent(ev.body().cast()) };
                    Some(ev)
                }
                Err(st) => return Err(st),
            }
        }
        None => None,
    };
    let mut iosb = IO_STATUS_BLOCK {
        Status: STATUS_SUCCESS,
        Information: 0,
    };
    let mut call_ctx = FastIoctlCall {
        fast_fn,
        file,
        input: core::ptr::with_exposed_provenance_mut(input.address),
        input_len: input.len as u32,
        output: core::ptr::with_exposed_provenance_mut(output.address),
        output_len: output.len as u32,
        code,
        iosb: &raw mut iosb,
        device,
    };
    /// Unwind handler releasing a raw `OB` reference if `FastIoDeviceControl`
    /// is unwound by an enclosing SEH handler.
    ///
    /// # Safety
    /// `ptr` is a live owned OB object reference.
    unsafe fn deref_event_on_unwind(ptr: *mut c_void) {
        if !ptr.is_null() {
            // SAFETY: per the contract.
            unsafe { object::dereference(ptr.cast()) };
        }
    }
    let ev_raw = event_ref.map_or(core::ptr::null_mut(), ObRef::into_raw);
    let guard = if ev_raw.is_null() {
        Guard::Nothing
    } else {
        Guard::Undo {
            undo: deref_event_on_unwind,
            context: ev_raw.cast(),
        }
    };
    // SAFETY: `call_ctx` lives on this stack frame; `ke::seh::call` establishes
    // the SEH guard frame around the driver's `FastIoDeviceControl` callback (SEC-7).
    let handled = unsafe {
        ke::seh::call(
            fast_ioctl_trampoline as *const () as usize,
            [(&raw mut call_ctx).addr(), 0, 0, 0],
            &guard,
        )
    } as u8;
    // SAFETY: `ke::seh::call` returned normally, so reclaim ownership of `ev_raw`.
    let event_ref = (!ev_raw.is_null()).then(|| unsafe { ObRef::adopt(ev_raw) });
    if handled == 0 {
        return Ok(None);
    }
    if let Some(ev) = event_ref {
        // SAFETY: `ev` is a live `KEVENT`.
        unsafe { ke::wait::KeSetEvent(ev.body().cast(), 0, 0) };
    }
    if apc_routine == 0 && apc_context != 0 && (user_event_raw & 1) == 0 {
        // SAFETY: `file` is live; check associated IOCP (`CompletionContext`).
        let comp_ctx = unsafe {
            core::sync::atomic::AtomicPtr::from_ptr(&raw mut (*file).CompletionContext)
                .load(core::sync::atomic::Ordering::Acquire)
                .cast::<IO_COMPLETION_CONTEXT>()
        };
        if !comp_ctx.is_null() {
            // SAFETY: `comp_ctx` is a live `IO_COMPLETION_CONTEXT`.
            let (port, key) = unsafe { ((*comp_ctx).Port, (*comp_ctx).Key) };
            if !port.is_null() {
                // SAFETY: `port` is a live `IO_COMPLETION_TYPE` object.
                unsafe {
                    super::completion::post(
                        port.cast(),
                        key.addr(),
                        apc_context,
                        iosb.Status,
                        iosb.Information,
                    );
                }
            }
        }
    }
    Ok(Some(IoResult {
        status: iosb.Status,
        information: iosb.Information,
    }))
}

#[cfg(feature = "selftest")]
/// Send a control request (`major`: device or file-system control) on
/// behalf of user mode, as `NtDeviceIoControlFile` and
/// `NtFsControlFile` do, and wait for it. The buffers are wherever the
/// requestor says. For the buffered and direct methods the I/O manager
/// probes and copies them, and one it cannot use fails the request with
/// the access violation; for `METHOD_NEITHER` the driver is handed the
/// addresses as they are. The handle must have been granted the access
/// the control code names.
pub fn user_control(
    handle: u64,
    major: u8,
    code: u32,
    input: Buffer,
    output: Buffer,
) -> Result<IoResult, IoError> {
    // SAFETY: user-mode buffers are only used through checks.
    let pending = unsafe { control(handle, major, code, input, output, USER_MODE) };
    refused(pending.and_then(Pending::wait))
}

/// Send a control request of either kind. Their parameters have one
/// layout, and the minor function of a file-system control request
/// from a requestor is zero (`IRP_MN_USER_FS_REQUEST`).
///
/// # Safety
/// Kernel-mode buffers must be valid, and `output` unused, until the
/// returned request has been waited for.
unsafe fn control(
    handle: u64,
    major: u8,
    code: u32,
    input: Buffer,
    output: Buffer,
    mode: i8,
) -> Result<Pending, IoError> {
    let (input, output, params) = prepare_control_params(code, input, output, mode);
    let build = |_, irp: *mut IRP, granted: u32| {
        // SAFETY: per the contract.
        unsafe { setup_control_buffers(irp, code, granted, input, output, mode) }
    };
    // SAFETY: per the contract.
    unsafe { send(handle, major, |_| params, mode, control_needs(code), build) }
}

/// Shared helper for `IoCreateStreamFileObject`, `IoCreateStreamFileObjectEx`,
/// and `IoCreateStreamFileObjectLite`.
///
/// # Safety
/// `file`, if not null, is an open file object; else `device` is a live device.
/// `file_handle`, if not null, is writable. At `PASSIVE_LEVEL`.
unsafe fn create_stream_file_object(
    file: *mut FILE_OBJECT,
    device: *mut DEVICE_OBJECT,
    lite: bool,
    file_handle: *mut *mut c_void,
) -> *mut FILE_OBJECT {
    // SAFETY: per the contract.
    unsafe {
        let device = if file.is_null() {
            device
        } else {
            (*file).DeviceObject
        };
        let Some(body) = alloc_file_object() else {
            crate::arch::seh::nk_entry_ExRaiseStatus(STATUS_INSUFFICIENT_RESOURCES);
            unreachable!("ExRaiseStatus returned");
        };
        let stream = body.cast::<FILE_OBJECT>();
        let vpb = (*device).Vpb.cast::<VPB>();
        device::reference(device);
        if !vpb.is_null() {
            super::mount::reference(vpb);
        }
        (*stream).Type = IO_TYPE_FILE;
        (*stream).Size = size_of::<FILE_OBJECT>() as i16;
        (*stream).DeviceObject = device;
        (*stream).Vpb = vpb.cast();
        (*stream).Flags = FO_STREAM_FILE | FO_HANDLE_CREATED;
        ke::wait::KeInitializeEvent(&raw mut (*stream).Lock, 1, 0);
        ke::wait::KeInitializeEvent(&raw mut (*stream).Event, 0, 0);
        (*stream).IrpList.Flink = &raw mut (*stream).IrpList;
        (*stream).IrpList.Blink = &raw mut (*stream).IrpList;
        if !lite {
            let attributes = nk_ob::handles::Attributes {
                inherit: false,
                protect_from_close: false,
            };
            match handle::open_with(body, 0, attributes, true) {
                Ok(handle) => {
                    if !file_handle.is_null() {
                        file_handle.write_unaligned(core::ptr::with_exposed_provenance_mut(
                            handle as usize,
                        ));
                    } else {
                        close(handle);
                    }
                }
                Err(_) => {
                    clear_file_flags(stream, FO_HANDLE_CREATED);
                    if !file_handle.is_null() {
                        file_handle.write_unaligned(core::ptr::null_mut());
                    }
                }
            }
        }
        super::fs::trace(format_args!(
            "stream file object {stream:p} (lite={lite}) on volume device {:p}",
            if vpb.is_null() {
                core::ptr::null_mut()
            } else {
                (*vpb).DeviceObject
            }
        ));
        stream
    }
}

/// [`IoCreateStreamFileObject`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iocreatestreamfileobject):
/// a file object a file system uses to cache a stream it keeps for
/// itself (a volume's metadata), on the device of `file` if one is
/// given, else on `device`, with that device's volume parameter block.
///
/// # Safety
/// `file`, if not null, is an open file object; else `device` is a live
/// device. At `PASSIVE_LEVEL`.
#[allow(non_snake_case)]
pub unsafe extern "C" fn IoCreateStreamFileObject(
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
pub unsafe extern "C" fn IoCreateStreamFileObjectEx(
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
pub unsafe extern "C" fn IoCreateStreamFileObjectLite(
    file: *mut FILE_OBJECT,
    device: *mut DEVICE_OBJECT,
) -> *mut FILE_OBJECT {
    // SAFETY: per the contract.
    unsafe { create_stream_file_object(file, device, true, core::ptr::null_mut()) }
}

/// Read an entire file from the NT namespace (e.g. `\SystemRoot\System32\ntdll.dll`),
/// bounded to 64 MiB.
pub fn read_file_bytes(path: &str) -> Result<Vec<u8>, NTSTATUS> {
    const GENERIC_READ_SYNC: u32 = 0x8010_0000;
    const SHARE_READ_WRITE: u32 = 0x3;
    let req = OpenRequest {
        desired_access: GENERIC_READ_SYNC,
        share_access: SHARE_READ_WRITE,
        ..OpenRequest::new(path)
    };
    let (handle, _) = open(&req)?;
    let mut std_info = [0u8; 24];
    let q = query_information(handle, 5, &mut std_info);
    if let Err(e) = q {
        close(handle);
        return Err(match e {
            IoError::NoMemory => STATUS_INSUFFICIENT_RESOURCES,
            IoError::Handle(s) | IoError::Refused(s) => s,
            IoError::NotCompleted { dispatch_status: s }
            | IoError::StatusMismatch {
                dispatch_status: s, ..
            } => s,
        });
    }
    let eof = i64::from_le_bytes(std_info[8..16].try_into().unwrap_or([0; 8]));
    if eof <= 0 || eof > 64 * 1024 * 1024 {
        close(handle);
        return Err(STATUS_INVALID_IMAGE_FORMAT);
    }
    let total = eof as usize;
    let mut buf = Vec::new();
    if buf.try_reserve_exact(total).is_err() {
        close(handle);
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    buf.resize(total, 0);
    let mut off = 0usize;
    while off < total {
        let chunk = (total - off).min(64 * 1024);
        match read_at(handle, off as i64, &mut buf[off..off + chunk]) {
            Ok(r) if r.information > 0 => off += r.information,
            Ok(_) => break,
            Err(e) => {
                close(handle);
                return Err(match e {
                    IoError::NoMemory => STATUS_INSUFFICIENT_RESOURCES,
                    IoError::Handle(s) | IoError::Refused(s) => s,
                    IoError::NotCompleted { dispatch_status: s }
                    | IoError::StatusMismatch {
                        dispatch_status: s, ..
                    } => s,
                });
            }
        }
    }
    close(handle);
    buf.truncate(off);
    Ok(buf)
}

/// [`IoIsFileObjectIgnoringSharing`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioisfileobjectignoringsharing):
/// return `1` if `file_object` was marked with `IoSetFileObjectIgnoreSharing`,
/// `0` otherwise (`rdbss.sys`).
///
/// # Safety
/// `file_object` is null or a live `FILE_OBJECT`.
#[allow(non_snake_case)]
pub unsafe extern "C" fn IoIsFileObjectIgnoringSharing(file_object: *const FILE_OBJECT) -> u8 {
    if file_object.is_null() {
        return 0;
    }
    // `FO_IGNORE_SHARING_ACCESS_CHECK` (`0x0080_0000` in `wdm.h` / `ntifs.h`).
    const FO_IGNORE_SHARING_ACCESS_CHECK: u32 = 0x0080_0000;
    // SAFETY: per caller contract.
    u8::from(unsafe { ((*file_object).Flags & FO_IGNORE_SHARING_ACCESS_CHECK) != 0 })
}

/// [`IoSetFileOrigin`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iosetfileorigin):
/// mark or clear `FO_REMOTE_ORIGIN` on `file_object` (`mrxsmb20.sys`).
///
/// # Safety
/// `file_object` is null or a live writable `FILE_OBJECT`.
#[allow(non_snake_case)]
pub unsafe extern "C" fn IoSetFileOrigin(file_object: *mut FILE_OBJECT, remote: u8) -> NTSTATUS {
    if file_object.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    const FO_REMOTE_ORIGIN: u32 = 0x0100_0000;
    // SAFETY: per caller contract.
    unsafe {
        if remote != 0 {
            set_file_flags(file_object, FO_REMOTE_ORIGIN);
        } else {
            clear_file_flags(file_object, FO_REMOTE_ORIGIN);
        }
    }
    STATUS_SUCCESS
}
