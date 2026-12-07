//! Unified synchronous and asynchronous I/O request submission, buffer
//! transport, read/write transfers, device/FS controls, directory change
//! notifications, and byte-range locks (`ARCH-C1`).

use super::super::{completion, irp, mdl};
use super::{
    Buffer, IoError, IoResult, Needs, control_needs, copy_in, file_for, probe_read, probe_write,
    reference_file_for_io, related_device, transfer_needs,
};
use crate::ke;
use crate::ke::seh::Guard;
use crate::mm::pool::{self, PoolBox};
use crate::ob::object::{ObRef, Opaque};
use crate::ob::{handle, object};
use crate::svc::capture::{PreviousMode, Requestor};
use core::ffi::c_void;
use nk_ntabi::io::*;
use nk_ntabi::status::*;

const TAG_IO_WAIT: u32 = u32::from_le_bytes(*b"IoWt");

/// What the requestor keeps while its request is on its way: where the
/// results go, and what is signalled when they are there.
///
/// Held inside `PoolBox<Opaque<Waiting>>` so moving [`Pending`] while an
/// in-flight driver writes `UserIosb`/`UserEvent` never violates `Box`
/// `noalias` uniqueness, and pool exhaustion fails cleanly with `NoMemory`.
#[repr(C)]
struct Waiting {
    iosb: IO_STATUS_BLOCK,
    done: KEVENT,
}

impl Waiting {
    fn try_new() -> Result<PoolBox<Opaque<Self>>, IoError> {
        // SAFETY: an all-zero `KEVENT` is a valid placeholder initialized by
        // `ke::wait::init_event_raw` before any use.
        let done: KEVENT = unsafe { core::mem::zeroed() };
        PoolBox::try_new(
            TAG_IO_WAIT,
            Opaque::new(Self {
                iosb: IO_STATUS_BLOCK {
                    Status: STATUS_PENDING,
                    Information: 0,
                },
                done,
            }),
        )
        .map_err(|_| IoError::NoMemory)
    }
}

/// A request that has been sent. It may be complete already.
pub struct Pending {
    irp: *mut IRP,
    waiting: PoolBox<Opaque<Waiting>>,
    dispatch_status: NTSTATUS,
    /// The file object, if the request holds a reference to it: one
    /// made through a handle does, until it has been waited for.
    held: *mut FILE_OBJECT,
    /// NK's minted requestor mode at send time (immune to driver mutation of
    /// `IRP.RequestorMode`).
    user_mode: bool,
}

#[cfg(feature = "selftest")]
impl Buffer {
    /// Construct from a raw pointer and byte length for selftests exercising
    /// raw/negative user-mode buffer probes.
    ///
    /// # Safety
    /// For `KernelMode`, `ptr` must be null or valid for `len` bytes.
    pub(crate) unsafe fn from_raw(ptr: *mut u8, len: usize) -> Self {
        Self { ptr, len }
    }
}

#[cfg(feature = "selftest")]
impl Pending {
    /// Whether the driver returned `STATUS_PENDING` for this request.
    pub fn is_pending(&self) -> bool {
        self.dispatch_status == STATUS_PENDING
    }

    /// Ask the driver to give the request up
    /// ([`irp::IoCancelIrp`]). `false` if the driver had no cancel
    /// routine set: the request is past cancelling, or was never
    /// cancellable.
    pub fn cancel(&self) -> bool {
        // SAFETY: the requestor owns the IRP until `wait` frees it.
        unsafe { irp::IoCancelIrp(self.irp) != 0 }
    }
}

impl Pending {
    /// Wait for the request to complete, returning `Err(IoError::NotCompleted)`
    /// ONLY to [`super::parse`] so it can immediately bugcheck with the create
    /// routine's name (never returning to a caller with borrowed buffers).
    pub(super) fn wait_for_create(self) -> Result<IoResult, IoError> {
        self.wait_inner(true)
    }

    /// Wait for the request to complete, and return what it came back
    /// with: the status its system service returns on Windows, and the
    /// status block's count. The status is the dispatch routine's for
    /// a request completed before the routine returned, and the final
    /// status of one the driver pended. They differ when the results
    /// could not be copied to a user-mode requestor: the fault is the
    /// final status, and no fault of the driver's.
    ///
    /// If a buggy filter driver returns a non-`STATUS_PENDING` status after a
    /// lower driver pended the IRP (completion event not yet set), we still
    /// wait on the completion event before freeing the IRP and returning the
    /// dispatch status, matching Windows I/O Manager behavior without UAF or
    /// bugchecking the system.
    pub fn wait(self) -> Result<IoResult, IoError> {
        self.wait_inner(false)
    }

    fn wait_inner(self, for_create: bool) -> Result<IoResult, IoError> {
        let waiting_ptr = Opaque::as_ptr(&*self.waiting);
        let completed;
        let returned_before_complete;
        let iosb;
        // SAFETY: the event lives in `self.waiting` until this returns;
        // the IRP is the requestor's to free once it has completed, and
        // the file object's reference the request's to give up then.
        unsafe {
            let done = &raw mut (*waiting_ptr).done;
            returned_before_complete =
                self.dispatch_status != STATUS_PENDING && ke::wait::read_state_event_raw(done) == 0;
            if returned_before_complete && for_create {
                // Only `parse::open` takes this branch and immediately calls
                // `create_not_completed(..) -> !`, so `self` is never dropped
                // while live in the driver.
                let dispatch_status = self.dispatch_status;
                let _ = core::mem::ManuallyDrop::new(self);
                return Err(IoError::NotCompleted { dispatch_status });
            }
            if self.user_mode {
                // Allow process/thread termination (and alerts when opened with
                // `FILE_SYNCHRONOUS_IO_ALERT`) to wake a user-mode thread
                // blocked in synchronous I/O, cancel the pended IRP cleanly,
                // and then wait uninterruptibly until the driver actually
                // finishes completing it so `self.waiting.done` stays valid.
                let alertable = !self.held.is_null()
                    && (*self.held)
                        .Flags
                        .load(core::sync::atomic::Ordering::Acquire)
                        & FO_ALERTABLE_IO
                        != 0;
                let wst = ke::wait::wait_as(
                    Some(done.cast()),
                    None,
                    crate::svc::capture::PreviousMode::User,
                    alertable,
                );
                if wst != 0 {
                    let _ = irp::IoCancelIrp(self.irp);
                    ke::wait::wait(Some(done.cast()), None);
                }
            } else {
                ke::wait::wait(Some(done.cast()), None);
            }
            // What the driver completed the request with, which final
            // completion leaves in the IRP.
            completed = irp::DrvIrp::from_driver(self.irp).status();
            irp::free(self.irp);
            if !self.held.is_null() {
                object::dereference(self.held.cast());
            }
            // The completion event has signalled and the IRP is freed; no
            // driver can write `iosb` after this point.
            iosb = (&raw const (*waiting_ptr).iosb).read();
        }
        if self.dispatch_status == STATUS_PENDING {
            return Ok(IoResult {
                status: iosb.Status,
                information: iosb.Information,
            });
        }
        if !returned_before_complete && self.dispatch_status != completed {
            return Err(IoError::StatusMismatch {
                dispatch_status: self.dispatch_status,
                completed,
            });
        }
        Ok(IoResult {
            status: self.dispatch_status,
            information: iosb.Information,
        })
    }
}

/// Fill in the common requestor fields and send the IRP on behalf of
/// `mode`.
///
/// If an exception unwinds the dispatch routine, the request is still
/// its driver's: the IRP, and the block of results and event the IRP
/// points to, are left where they are. On allocation failure before send,
/// discards `irp` and returns `Err(IoError::NoMemory)`.
///
/// # Safety
/// `irp` must be a fresh IRP from [`request`] whose next stack location
/// is set up. Whatever buffers it names stay valid until the returned
/// request has been waited for.
pub(super) unsafe fn start(
    file: *mut FILE_OBJECT,
    irp: *mut IRP,
    mode: PreviousMode,
) -> Result<Pending, IoError> {
    // SAFETY: per the contract.
    unsafe { start_with_iosb(file, irp, mode, 0) }
}

/// As [`start`], recording `caller_iosb` on the IRP's intrusive thread entry so
/// `NtCancelSynchronousIoFile` can match an explicit `IoRequestToCancel`.
///
/// # Safety
/// As [`start`].
unsafe fn start_with_iosb(
    file: *mut FILE_OBJECT,
    irp: *mut IRP,
    mode: PreviousMode,
    caller_iosb: usize,
) -> Result<Pending, IoError> {
    let waiting = match Waiting::try_new() {
        Ok(w) => w,
        Err(e) => {
            // SAFETY: `irp` has not been handed to any driver yet.
            unsafe { discard(irp) };
            return Err(e);
        }
    };
    let waiting_ptr = Opaque::as_ptr(&*waiting);
    // SAFETY: per the contract; the pool-backed `Opaque<Waiting>` block stays
    // at a fixed address until `Pending::wait` has seen the request complete.
    unsafe {
        let view = irp::DrvIrp::from_driver(irp);
        ke::wait::init_event_raw(
            &raw mut (*waiting_ptr).done,
            crate::ke::EventKind::Notification,
            false,
        );
        view.set_user_iosb(&raw mut (*waiting_ptr).iosb);
        view.set_user_event(&raw mut (*waiting_ptr).done);
        irp::requestor_keeps(irp);
        view.set_requestor_mode(mode);
        view.bind_current_thread();
        view.set_original_file_object(file);
        let next = view
            .next_location()
            .expect("sync request IRP has a next stack location");
        next.set_file_raw(file);
        irp::enroll_sync_irp(irp, caller_iosb, mode.is_user());
        // Windows calls the driver for a synchronous request with kernel
        // APCs off, in a critical region; a driver can ask, and
        // nkc-mutex does (oracle/nkc-mutex.txt). The request goes to
        // the device it was sized for (`request`).
        let device_object = next.device_object();
        let dispatch_status =
            ke::seh::drop_on_unwind(ke::mutex::CriticalRegionGuard::enter(), |_| {
                irp::call_driver(device_object, irp, &Guard::Nothing)
            });
        Ok(Pending {
            irp,
            waiting,
            dispatch_status,
            held: core::ptr::null_mut(),
            user_mode: mode.is_user(),
        })
    }
}

/// Send the IRP on the kernel's own behalf and wait for it to complete.
///
/// # Safety
/// As [`start`].
pub(super) unsafe fn submit(file: *mut FILE_OBJECT, irp: *mut IRP) -> Result<IoResult, IoError> {
    // SAFETY: per the contract.
    unsafe { start(file, irp, PreviousMode::Kernel) }?.wait()
}

/// A new IRP for a request on `file`, with its next location's function
/// set: sized for the whole stack the file's device is in, and with the
/// top of that stack, where [`start`] sends it, in its next location.
/// The top is found once: a device attached between sizing the IRP and
/// sending it does not get an IRP too small for it.
///
/// # Safety
/// `file` must be a live file object.
pub(super) unsafe fn request(
    file: *mut FILE_OBJECT,
    major: u8,
    parameters: [u64; 4],
) -> Result<*mut IRP, IoError> {
    // SAFETY: per the contract.
    unsafe {
        let top = super::super::device::DevPtr::from_raw(related_device(file));
        let Some(view) = irp::DrvIrp::try_from_driver(irp::alloc(top.stack_size())) else {
            return Err(IoError::NoMemory);
        };
        let location = view
            .next_location()
            .expect("fresh file IRP has a next stack location");
        location.set_major_function(major);
        location.set_parameters(parameters);
        location.set_device(&top);
        Ok(view.as_ptr())
    }
}
/// Free a request that was not sent: its IRP, its system buffer and
/// its MDLs.
///
/// # Safety
/// `irp` is a fresh IRP no driver has seen.
pub(super) unsafe fn discard(irp: *mut IRP) {
    // SAFETY: per the contract.
    unsafe {
        let view = irp::DrvIrp::from_driver(irp);
        let system = view.system_buffer();
        if !system.is_null() && (view.flags() & IRP_DEALLOCATE_BUFFER) != 0 {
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
pub(super) unsafe fn send(
    handle: u64,
    major: u8,
    parameters: impl FnOnce(*mut FILE_OBJECT) -> [u64; 4],
    rq: &Requestor<'_>,
    needs: Needs,
    build: impl FnOnce(*mut FILE_OBJECT, *mut IRP, u32) -> Result<(), IoError>,
) -> Result<Pending, IoError> {
    let (file, granted) = file_for(handle, rq, needs)?;
    // SAFETY: `file` is referenced by `file_for` and consumed by `send_referenced`.
    unsafe { send_referenced(file, granted, major, parameters, rq, build) }
}

/// Core IRP builder/dispatcher consuming one caller-held reference on `file`.
///
/// # Safety
/// `file` is a live `FILE_OBJECT` with one caller-owned reference consumed here.
pub(super) unsafe fn send_referenced(
    file: *mut FILE_OBJECT,
    granted: u32,
    major: u8,
    parameters: impl FnOnce(*mut FILE_OBJECT) -> [u64; 4],
    rq: &Requestor<'_>,
    build: impl FnOnce(*mut FILE_OBJECT, *mut IRP, u32) -> Result<(), IoError>,
) -> Result<Pending, IoError> {
    // SAFETY: per the contract.
    unsafe { send_referenced_with_iosb(file, granted, major, parameters, rq, 0, build) }
}

/// Core synchronous IRP builder/dispatcher consuming one caller-held reference
/// on `file` and recording `caller_iosb` for `NtCancelSynchronousIoFile`.
///
/// # Safety
/// `file` is a live `FILE_OBJECT` with one caller-owned reference consumed here.
unsafe fn send_referenced_with_iosb(
    file: *mut FILE_OBJECT,
    granted: u32,
    major: u8,
    parameters: impl FnOnce(*mut FILE_OBJECT) -> [u64; 4],
    rq: &Requestor<'_>,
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
    match built.and_then(|irp| {
        // SAFETY: per the contract.
        unsafe { start_with_iosb(file, irp, rq.mode(), caller_iosb) }
    }) {
        Ok(mut pending) => {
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
/// requests.
pub struct AsyncCompletion {
    pub event_handle: Option<u64>,
    pub apc_routine: usize,
    pub apc_context: usize,
    pub iosb: *mut IO_STATUS_BLOCK,
}

/// Core asynchronous IRP builder/dispatcher consuming one caller-held reference
/// on `file`, optionally waiting synchronously on the completion event when
/// `sync_wait` is true (used by scatter/gather I/O on synchronous file objects).
///
/// # Safety
/// `file` is a live `FILE_OBJECT` with one caller-owned reference consumed here;
/// `async_comp.iosb` and caller buffers stay valid until the request completes.
#[allow(clippy::too_many_arguments)]
unsafe fn send_async_referenced_ex(
    file: *mut FILE_OBJECT,
    granted: u32,
    major: u8,
    parameters: impl FnOnce(*mut FILE_OBJECT) -> [u64; 4],
    rq: &Requestor<'_>,
    async_comp: AsyncCompletion,
    sync_wait: bool,
    build: impl FnOnce(*mut FILE_OBJECT, *mut IRP, u32) -> Result<(), IoError>,
) -> Result<NTSTATUS, NTSTATUS> {
    let mode = rq.mode();
    let event_raw = async_comp.event_handle.unwrap_or(0) as usize;
    let event_ref = match async_comp.event_handle {
        Some(eh) => {
            // Strip bit 0 when referencing the event handle (Windows allows low
            // bit to suppress IOCP posting while still naming the same event).
            match handle::reference_for(eh & !1, Some(&object::EVENT_TYPE), 0x2, rq) {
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
        let view = irp::DrvIrp::from_driver(irp);
        let held_event = match event_ref {
            Some(ev) => {
                let ptr = ev.into_raw();
                ke::wait::reset_event_raw(ptr.cast());
                view.set_user_event(ptr.cast());
                if sync_wait {
                    object::reference(ptr);
                }
                ptr
            }
            None => {
                ke::wait::reset_event_raw(&raw mut (*file).Event);
                view.set_user_event(&raw mut (*file).Event);
                core::ptr::null_mut()
            }
        };
        if sync_wait && held_event.is_null() {
            object::reference(file.cast());
        }
        view.set_user_iosb(async_comp.iosb);
        view.set_requestor_mode(mode);
        let cur_thread = ke::pcr::current_thread();
        view.bind_current_thread();
        view.set_original_file_object(file);
        let next = view
            .next_location()
            .expect("async request IRP has a next stack location");
        next.set_file_raw(file);
        irp::set_async_completion(
            irp,
            file,
            held_event,
            true,
            mode.is_user(),
            async_comp.apc_routine,
            async_comp.apc_context,
            event_raw,
        );
        let device_object = next.device_object();
        let status = ke::seh::drop_on_unwind(ke::mutex::CriticalRegionGuard::enter(), |_| {
            irp::call_driver(device_object, irp, &Guard::Nothing)
        });
        if sync_wait {
            if status == STATUS_PENDING {
                let ev_ptr = if !held_event.is_null() {
                    held_event.cast()
                } else {
                    (&raw mut (*file).Event).cast()
                };
                if ke::wait::wait_as(Some(ev_ptr), None, mode, false) != 0 {
                    let _ = irp::cancel_async_irps(
                        file,
                        Some(cur_thread.addr()),
                        Some(async_comp.iosb.addr()),
                    );
                    ke::wait::wait(Some(ev_ptr), None);
                }
            }
            object::dereference(if !held_event.is_null() {
                held_event
            } else {
                file.cast()
            });
            if status == STATUS_PENDING {
                return crate::svc::capture::UserIn::new(async_comp.iosb, rq)
                    .read()
                    .map(|completed| completed.Status);
            }
        }
        Ok(status)
    }
}

/// What a request the I/O manager refused before any driver saw it
/// comes back as: its status, as a system service returns it. So does
/// one made through a handle that names no file or was not granted the
/// access the request needs.
pub(super) fn refused(result: Result<IoResult, IoError>) -> Result<IoResult, IoError> {
    match result {
        Err(IoError::Refused(status) | IoError::Handle(status)) => Ok(IoResult {
            status,
            information: 0,
        }),
        other => other,
    }
}

/// Shared buffered / direct / neither transfer buffer setup for both
/// synchronous and asynchronous read/write IRPs.
///
/// # Safety
/// `irp` is a fresh unsent IRP from [`request`]; `buffer` satisfies `mode`.
unsafe fn setup_transfer_buffers(
    irp: *mut IRP,
    major: u8,
    buffer: Buffer,
    mode: PreviousMode,
) -> Result<(), IoError> {
    let len = buffer.len;
    // SAFETY: per the contract; `irp` is fresh.
    unsafe {
        if mode.is_user() {
            if major == IRP_MJ_READ {
                probe_write(buffer)?;
            } else {
                probe_read(buffer)?;
            }
        }
        let view = irp::DrvIrp::from_driver(irp);
        let dev = super::super::device::DevPtr::from_raw(
            view.next_location()
                .expect("transfer IRP has a next stack location")
                .device_object(),
        );
        match dev.io_method() {
            super::super::device::IoMethod::Buffered => {
                if len != 0 {
                    let system = irp::alloc_system_buffer(irp, len);
                    if system.is_null() {
                        return Err(IoError::NoMemory);
                    }
                    view.set_system_buffer(system.cast());
                    view.set_flags(IRP_BUFFERED_IO | IRP_DEALLOCATE_BUFFER);
                    if major == IRP_MJ_READ {
                        view.or_flags(IRP_INPUT_OPERATION);
                        view.set_user_buffer(buffer.ptr().cast());
                        irp::set_requestor_room(irp, len);
                    } else {
                        copy_in(system, buffer, mode)?;
                    }
                }
            }
            super::super::device::IoMethod::Direct => {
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
                    mdl::probe_and_lock(described, mode.as_i8(), operation)
                        .map_err(IoError::Refused)?;
                }
            }
            super::super::device::IoMethod::Neither => {
                view.set_user_buffer(buffer.ptr().cast());
                if major == IRP_MJ_READ && len != 0 {
                    irp::set_requestor_room(irp, len);
                }
            }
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
    rq: &Requestor<'_>,
) -> Result<Pending, IoError> {
    let len = buffer.len;
    // SAFETY: `file` is an open file, referenced.
    let parameters = |file: *mut FILE_OBJECT| unsafe {
        rw_parameters(len as u32, offset.unwrap_or((*file).CurrentByteOffset))
    };
    let build = |_, irp: *mut IRP, _| {
        // SAFETY: per the contract.
        unsafe { setup_transfer_buffers(irp, major, buffer, rq.mode()) }
    };
    // SAFETY: per the contract.
    unsafe { send(handle, major, parameters, rq, transfer_needs(major), build) }
}

/// Synchronous read/write on a pre-referenced `FILE_OBJECT` (single handle
/// lookup per syscall), recording `caller_iosb` for
/// `NtCancelSynchronousIoFile`. Consumes `file_ref`.
///
/// # Safety
/// For `KernelMode`, `buffer` must stay valid until return.
pub unsafe fn transfer_referenced_sync(
    file_ref: ObRef<FILE_OBJECT>,
    granted: u32,
    major: u8,
    buffer: Buffer,
    offset: Option<i64>,
    rq: &Requestor<'_>,
    caller_iosb: usize,
) -> Result<IoResult, IoError> {
    let file = file_ref.into_typed_raw();
    let len = buffer.len;
    // SAFETY: `file` is an open file, referenced.
    let parameters = |f: *mut FILE_OBJECT| unsafe {
        rw_parameters(len as u32, offset.unwrap_or((*f).CurrentByteOffset))
    };
    let build = |_, irp: *mut IRP, _| {
        // SAFETY: per the contract.
        unsafe { setup_transfer_buffers(irp, major, buffer, rq.mode()) }
    };
    // SAFETY: consumes `file` reference.
    unsafe { send_referenced_with_iosb(file, granted, major, parameters, rq, caller_iosb, build) }?
        .wait()
}

/// Asynchronous read/write on a pre-referenced `FILE_OBJECT` (single handle
/// lookup per syscall). Consumes `file_ref`.
///
/// # Safety
/// `buffer` and `async_comp.iosb` must stay valid until completion.
#[allow(clippy::too_many_arguments)]
pub unsafe fn transfer_referenced_async(
    file_ref: ObRef<FILE_OBJECT>,
    granted: u32,
    major: u8,
    buffer: Buffer,
    offset: Option<i64>,
    rq: &Requestor<'_>,
    async_comp: AsyncCompletion,
) -> Result<NTSTATUS, NTSTATUS> {
    let file = file_ref.into_typed_raw();
    let len = buffer.len;
    // SAFETY: `file` is an open file, referenced.
    let parameters = |f: *mut FILE_OBJECT| unsafe {
        rw_parameters(len as u32, offset.unwrap_or((*f).CurrentByteOffset))
    };
    let build = |_, irp: *mut IRP, _| {
        // SAFETY: per the contract.
        unsafe { setup_transfer_buffers(irp, major, buffer, rq.mode()) }
    };
    // SAFETY: consumes `file` reference.
    unsafe {
        send_async_referenced_ex(
            file, granted, major, parameters, rq, async_comp, false, build,
        )
    }
}

/// Read up to `buffer.len()` bytes at byte `offset` of a kernel-owned file.
pub(super) fn read_at_kernel(
    handle: u64,
    offset: i64,
    buffer: &mut [u8],
) -> Result<IoResult, IoError> {
    let buffer = Buffer::of_mut(buffer);
    // SAFETY: a valid writable slice, borrowed until the request has
    // been waited for, here.
    unsafe {
        transfer(
            handle,
            IRP_MJ_READ,
            buffer,
            Some(offset),
            &Requestor::kernel(),
        )
    }?
    .wait()
}

/// Write `buffer` at byte `offset` of a kernel-owned file.
pub(super) fn write_at_kernel(
    handle: u64,
    offset: i64,
    buffer: &[u8],
) -> Result<IoResult, IoError> {
    let buffer = Buffer::of(buffer);
    // SAFETY: a write only reads the buffer, which is borrowed until
    // the request has been waited for, here.
    unsafe {
        transfer(
            handle,
            IRP_MJ_WRITE,
            buffer,
            Some(offset),
            &Requestor::kernel(),
        )
    }?
    .wait()
}

/// Flush buffered writes on a kernel-owned file (`IRP_MJ_FLUSH_BUFFERS`).
pub(super) fn flush_kernel(handle: u64) -> Result<IoResult, IoError> {
    // SAFETY: kernel-internal flush on a kernel handle.
    let rq = unsafe { Requestor::kernel() };
    flush_as(handle, &rq)
}

/// Mode-aware `IRP_MJ_FLUSH_BUFFERS` on behalf of `rq`.
pub fn flush_as(handle: u64, rq: &Requestor<'_>) -> Result<IoResult, IoError> {
    // SAFETY: the request names no buffer.
    unsafe {
        send(
            handle,
            IRP_MJ_FLUSH_BUFFERS,
            |_| [0; 4],
            rq,
            Needs::Write,
            |_, _, _| Ok(()),
        )
    }?
    .wait()
}

const TAG_COMPLETION_CTX: u32 = u32::from_le_bytes(*b"IoCc");

/// Associate `port_handle` (an `IO_COMPLETION_TYPE` handle) and `key` with
/// `file` (`FileCompletionInformation`, class 30).
///
/// # Safety
/// `file` is a live `FILE_OBJECT`.
pub unsafe fn set_completion_context(
    rq: &Requestor<'_>,
    file: *mut FILE_OBJECT,
    port_handle: u64,
    key: *mut c_void,
) -> NTSTATUS {
    const IO_COMPLETION_MODIFY_STATE: u32 = 0x0002;
    let (port_ref, _) = match handle::reference_for(
        port_handle,
        Some(&object::IO_COMPLETION_TYPE),
        IO_COMPLETION_MODIFY_STATE,
        rq,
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
        let slot = &(*file).CompletionContext;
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
    rq: &Requestor<'_>,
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
            rq,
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
    rq: &Requestor<'_>,
) -> Result<NTSTATUS, NTSTATUS> {
    let (file_ref, granted) = reference_file_for_io(handle, rq, transfer_needs(major))?;
    // SAFETY: per the contract.
    unsafe {
        transfer_referenced_async(
            file_ref,
            granted,
            major,
            buffer,
            offset,
            rq,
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
/// `iosb` and all `segs` must satisfy `rq` until the request completes.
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
    rq: &Requestor<'_>,
) -> Result<NTSTATUS, NTSTATUS> {
    let mode = rq.mode();
    let needs = if major == IRP_MJ_READ {
        Needs::All(FILE_READ_DATA)
    } else {
        Needs::Write
    };
    let (file_ref, granted) = reference_file_for_io(handle, rq, needs)?;
    let file = file_ref.as_ptr();
    // Validate the entire transfer byte range up front with checked arithmetic.
    // SAFETY: `file_ref` keeps `file` live.
    let (off, sync) = unsafe {
        (
            offset.unwrap_or((*file).CurrentByteOffset),
            ((*file).Flags.load(core::sync::atomic::Ordering::Acquire) & FO_SYNCHRONOUS_IO) != 0,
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
    // SAFETY: `file_ref.into_typed_raw()` transfers one reference to `send_async_referenced_ex`.
    unsafe {
        send_async_referenced_ex(
            file_ref.into_typed_raw(),
            granted,
            major,
            |_| rw_parameters(total_len as u32, off),
            rq,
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
                    mdl::probe_and_lock_scatter(described, segs, mode.as_i8(), operation)
                        .map_err(IoError::Refused)?;
                    let view = irp::DrvIrp::from_driver(irp);
                    view.set_user_buffer(core::ptr::with_exposed_provenance_mut(first_va));
                    let dev = super::super::device::DevPtr::from_raw(
                        view.next_location()
                            .expect("scatter/gather IRP has a next stack location")
                            .device_object(),
                    );
                    if dev.flags() & DO_BUFFERED_IO != 0 {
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
                        view.set_system_buffer(mapped);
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
    mode: PreviousMode,
) -> (Buffer, Buffer, [u64; 4]) {
    let method = code & 3;
    let user = mode.is_user();
    let (input, output) = match method {
        METHOD_BUFFERED if user => (input.if_present(), output.if_present()),
        METHOD_IN_DIRECT | METHOD_OUT_DIRECT if user => (input.if_present(), output),
        _ => (input, output),
    };
    let type3 = if method == METHOD_NEITHER {
        input.addr() as u64
    } else {
        0
    };
    let params = ioctl_parameters(output.len as u32, input.len as u32, code, type3);
    (input, output, params)
}

/// Shared buffered / direct / neither control-request buffer setup for both
/// synchronous and asynchronous IOCTL / FSCTL IRPs.
///
/// # Safety
/// `irp` is a fresh unsent IRP from [`request`]; `input`/`output` satisfy `mode`.
unsafe fn setup_control_buffers(
    irp: *mut IRP,
    code: u32,
    granted: u32,
    input: Buffer,
    output: Buffer,
    mode: PreviousMode,
) -> Result<(), IoError> {
    let method = code & 3;
    let user = mode.is_user();
    // SAFETY: per the contract; `irp` is fresh.
    unsafe {
        let view = irp::DrvIrp::from_driver(irp);
        let next = view
            .next_location()
            .expect("control IRP has a next stack location");
        if granted & FILE_READ_DATA != 0 {
            next.or_flags(SL_READ_ACCESS_GRANTED);
        }
        if granted & FILE_WRITE_DATA != 0 {
            next.or_flags(SL_WRITE_ACCESS_GRANTED);
        }
        let buffered = |len: usize| -> Result<(), IoError> {
            if len == 0 {
                return Ok(());
            }
            let system = irp::alloc_system_buffer(irp, len);
            if system.is_null() {
                return Err(IoError::NoMemory);
            }
            view.set_system_buffer(system.cast());
            view.set_flags(IRP_BUFFERED_IO | IRP_DEALLOCATE_BUFFER);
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
                    view.or_flags(IRP_INPUT_OPERATION);
                    view.set_user_buffer(output.ptr().cast());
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
                    mdl::probe_and_lock(described, mode.as_i8(), operation)
                        .map_err(IoError::Refused)?;
                }
            }
            _ => {
                view.set_user_buffer(output.ptr().cast());
                if output.len != 0 {
                    irp::set_requestor_room(irp, output.len);
                }
            }
        }
        Ok(())
    }
}

/// Synchronous IOCTL/FSCTL on a pre-referenced `FILE_OBJECT` (single handle
/// lookup per syscall), recording `caller_iosb` for
/// `NtCancelSynchronousIoFile`. Consumes `file_ref`.
///
/// # Safety
/// For `KERNEL_MODE`, `input` and `output` must stay valid until return.
#[allow(clippy::too_many_arguments)]
pub unsafe fn control_referenced_sync(
    file_ref: ObRef<FILE_OBJECT>,
    granted: u32,
    major: u8,
    code: u32,
    input: Buffer,
    output: Buffer,
    rq: &Requestor<'_>,
    caller_iosb: usize,
) -> Result<IoResult, IoError> {
    let mode = rq.mode();
    let file = file_ref.into_typed_raw();
    let (input, output, params) = prepare_control_params(code, input, output, mode);
    let build = |_, irp: *mut IRP, g: u32| {
        // SAFETY: per the contract.
        unsafe { setup_control_buffers(irp, code, g, input, output, mode) }
    };
    // SAFETY: consumes `file` reference.
    unsafe { send_referenced_with_iosb(file, granted, major, |_| params, rq, caller_iosb, build) }?
        .wait()
}

/// Asynchronous IOCTL/FSCTL on a pre-referenced `FILE_OBJECT` (single handle
/// lookup per syscall). Consumes `file_ref`.
///
/// # Safety
/// `input`, `output`, and `async_comp.iosb` must stay valid until completion.
#[allow(clippy::too_many_arguments)]
pub unsafe fn control_referenced_async(
    file_ref: ObRef<FILE_OBJECT>,
    granted: u32,
    major: u8,
    code: u32,
    input: Buffer,
    output: Buffer,
    rq: &Requestor<'_>,
    async_comp: AsyncCompletion,
) -> Result<NTSTATUS, NTSTATUS> {
    let mode = rq.mode();
    let file = file_ref.into_typed_raw();
    let (input, output, params) = prepare_control_params(code, input, output, mode);
    let build = |_, irp: *mut IRP, g: u32| {
        // SAFETY: per the contract.
        unsafe { setup_control_buffers(irp, code, g, input, output, mode) }
    };
    // SAFETY: consumes `file` reference.
    unsafe {
        send_async_referenced_ex(
            file,
            granted,
            major,
            |_| params,
            rq,
            async_comp,
            false,
            build,
        )
    }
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
    rq: &Requestor<'_>,
) -> Result<NTSTATUS, NTSTATUS> {
    let (file_ref, granted) = reference_file_for_io(handle, rq, control_needs(code))?;
    // SAFETY: per the contract.
    unsafe {
        control_referenced_async(
            file_ref,
            granted,
            major,
            code,
            input,
            output,
            rq,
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
/// If `rq.is_kernel()`, `out_buf` must be a valid writable kernel buffer of
/// `out_buf.len` bytes; if `rq.is_user()`, `out_buf` is probed.
pub unsafe fn notify_directory_as(
    handle: u64,
    completion_filter: u32,
    watch_tree: bool,
    info_class: u32,
    out_buf: Buffer,
    rq: &Requestor<'_>,
) -> Result<IoResult, IoError> {
    const IRP_MN_NOTIFY_CHANGE_DIRECTORY: u8 = 0x02;
    const IRP_MN_NOTIFY_CHANGE_DIRECTORY_EX: u8 = 0x03;
    const SL_WATCH_TREE: u8 = 0x01;
    let mode = rq.mode();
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
            rq,
            Needs::All(FILE_READ_DATA),
            |_, irp, _| {
                if mode.is_user() {
                    probe_write(out_buf)?;
                }
                let view = irp::DrvIrp::from_driver(irp);
                let next = view
                    .next_location()
                    .expect("notify-directory IRP has a next stack location");
                next.set_minor_function(minor);
                if watch_tree {
                    next.or_flags(SL_WATCH_TREE);
                }
                // Always provide a buffered `SystemBuffer` so cross-process
                // `FsRtlNotifyFilterReportChange` writes safely in any context.
                if len != 0 {
                    system_buffer_as(irp, Buffer::NONE, len, mode)?;
                    view.or_flags(IRP_INPUT_OPERATION);
                    view.set_user_buffer(out_buf.ptr().cast());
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
/// `iosb` and `out_buf` must remain valid until completion (probed when `rq.is_user()`).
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
    rq: &Requestor<'_>,
) -> Result<NTSTATUS, NTSTATUS> {
    const IRP_MN_NOTIFY_CHANGE_DIRECTORY: u8 = 0x02;
    const IRP_MN_NOTIFY_CHANGE_DIRECTORY_EX: u8 = 0x03;
    const SL_WATCH_TREE: u8 = 0x01;
    let mode = rq.mode();
    let (file_ref, granted) = reference_file_for_io(handle, rq, Needs::All(FILE_READ_DATA))?;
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
    // SAFETY: `file_ref.into_typed_raw()` transfers one reference to `send_async_referenced_ex`.
    unsafe {
        send_async_referenced_ex(
            file_ref.into_typed_raw(),
            granted,
            IRP_MJ_DIRECTORY_CONTROL,
            |_| params,
            rq,
            async_comp,
            false,
            |_, irp, _| {
                if mode.is_user() {
                    probe_write(out_buf)?;
                }
                let view = irp::DrvIrp::from_driver(irp);
                let next = view
                    .next_location()
                    .expect("async notify-directory IRP has a next stack location");
                next.set_minor_function(minor);
                if watch_tree {
                    next.or_flags(SL_WATCH_TREE);
                }
                if len != 0 {
                    let system = irp::alloc_system_buffer(irp, len);
                    if system.is_null() {
                        return Err(IoError::NoMemory);
                    }
                    view.set_system_buffer(system.cast());
                    view.set_flags(IRP_BUFFERED_IO | IRP_DEALLOCATE_BUFFER | IRP_INPUT_OPERATION);
                    view.set_user_buffer(out_buf.ptr().cast());
                    irp::set_requestor_room(irp, len);
                }
                Ok(())
            },
        )
    }
}

/// Send `IRP_MJ_LOCK_CONTROL` (`IRP_MN_LOCK` or `IRP_MN_UNLOCK_SINGLE`) on
/// behalf of `rq`.
pub fn lock_control_as(
    handle: u64,
    minor: u8,
    flags: u8,
    byte_offset: i64,
    length: i64,
    key: u32,
    rq: &Requestor<'_>,
) -> Result<IoResult, IoError> {
    let len_box =
        PoolBox::try_new(TAG_IO_WAIT, Opaque::new(length)).map_err(|_| IoError::NoMemory)?;
    let len_ptr = Opaque::as_ptr(&*len_box) as u64;
    // SAFETY: `len_box` stays alive until `wait()` finishes.
    unsafe {
        send(
            handle,
            IRP_MJ_LOCK_CONTROL,
            |_| [len_ptr, u64::from(key), byte_offset as u64, 0],
            rq,
            Needs::Any(FILE_READ_DATA | FILE_WRITE_DATA),
            |_, irp, _| {
                let view = irp::DrvIrp::from_driver(irp);
                let next = view
                    .next_location()
                    .expect("lock-control IRP has a next stack location");
                next.set_minor_function(minor);
                next.set_flags(flags);
                Ok(())
            },
        )
    }?
    .wait()
}

/// Mode-aware system buffer allocator enforcing [`irp::max_system_buffer`] and
/// [`irp::max_aggregate_system_buffers`]. Always requires an explicit `mode`
/// so user-mode buffers can never bypass fault-protected copy (`ARCH-C1`).
///
/// # Safety
/// `irp` is fresh; for `KERNEL_MODE`, `input` is valid kernel memory.
pub(super) unsafe fn system_buffer_as(
    irp: *mut IRP,
    input: Buffer,
    room: usize,
    mode: PreviousMode,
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
        let view = irp::DrvIrp::from_driver(irp);
        view.set_system_buffer(system.cast());
        view.set_flags(IRP_BUFFERED_IO | IRP_DEALLOCATE_BUFFER);
        copy_in(system, input, mode)
    }
}

/// Unified device-flag (`DO_BUFFERED_IO` / `DO_DIRECT_IO` / NEITHER) buffer
/// transport setup shared across query/set EA, quota, directory, and info
/// requests (`ARCH-C1`).
///
/// When `is_output` is true, the device writes into `buf` (probed for write
/// when `mode != KERNEL_MODE`, locked with `IO_WRITE_ACCESS` for direct I/O,
/// and copied back on completion for buffered I/O). When `is_output` is false,
/// the device reads from `buf` (probed for read when `mode != KERNEL_MODE`,
/// copied into `SystemBuffer` for buffered I/O, or locked with `IO_READ_ACCESS`
/// for direct I/O).
///
/// # Safety
/// `irp` is a fresh unsent IRP; for `KERNEL_MODE`, `buf` is valid kernel memory
/// until the request completes.
pub(super) unsafe fn setup_device_buffer(
    irp: *mut IRP,
    dev_flags: u32,
    buf: Buffer,
    is_output: bool,
    mode: PreviousMode,
) -> Result<(), IoError> {
    if mode.is_user() {
        if is_output {
            probe_write(buf)?;
        } else {
            probe_read(buf)?;
        }
    }
    // SAFETY: per the contract.
    unsafe {
        let view = irp::DrvIrp::from_driver(irp);
        if dev_flags & DO_BUFFERED_IO != 0 {
            if is_output {
                system_buffer_as(irp, Buffer::NONE, buf.len, mode)?;
                if buf.len != 0 {
                    view.or_flags(IRP_INPUT_OPERATION);
                    view.set_user_buffer(buf.ptr().cast());
                    irp::set_requestor_room(irp, buf.len);
                }
            } else {
                system_buffer_as(irp, buf, buf.len, mode)?;
            }
        } else if dev_flags & DO_DIRECT_IO != 0 {
            if buf.len != 0 {
                let described = mdl::IoAllocateMdl(buf.ptr().cast(), buf.len as u32, 0, 0, irp);
                if described.is_null() {
                    return Err(IoError::NoMemory);
                }
                let access = if is_output {
                    IO_WRITE_ACCESS
                } else {
                    IO_READ_ACCESS
                };
                mdl::probe_and_lock(described, mode.as_i8(), access).map_err(IoError::Refused)?;
            }
        } else {
            view.set_user_buffer(buf.ptr().cast());
            if is_output && buf.len != 0 {
                irp::set_requestor_room(irp, buf.len);
            }
        }
    }
    Ok(())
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
    unsafe {
        transfer(
            handle,
            IRP_MJ_READ,
            Buffer::of_mut(buffer),
            None,
            &Requestor::kernel(),
        )
    }
}

#[cfg(feature = "selftest")]
/// Write `buffer`.
pub fn write(handle: u64, buffer: &[u8]) -> Result<IoResult, IoError> {
    // SAFETY: a write only reads the buffer, which is borrowed until
    // the request has been waited for, here.
    unsafe {
        transfer(
            handle,
            IRP_MJ_WRITE,
            Buffer::of(buffer),
            None,
            &Requestor::kernel(),
        )
    }?
    .wait()
}

#[cfg(feature = "selftest")]
/// Read or write (`major`) on behalf of user mode, as `NtReadFile` and
/// `NtWriteFile` do: `buffer` is wherever the requestor says. One the
/// I/O manager cannot use fails the request with the access violation.
/// The handle must have been granted the access to read, or to write or
/// append.
pub fn user_transfer(handle: u64, major: u8, buffer: Buffer) -> Result<IoResult, IoError> {
    // SAFETY: a user-mode buffer is only used through checks.
    let pending = unsafe { transfer(handle, major, buffer, None, &Requestor::user()) };
    refused(pending.and_then(Pending::wait))
}

/// Send a synchronous `IRP_MJ_DEVICE_CONTROL` request to a kernel-owned file.
pub(super) fn device_control_kernel(
    handle: u64,
    code: u32,
    input: &[u8],
    output: &mut [u8],
) -> Result<IoResult, IoError> {
    // SAFETY: the slices are borrowed until the request has been waited
    // for, here.
    unsafe { device_control_start_kernel(handle, code, input, output) }?.wait()
}

/// Send a device control request without waiting for it on a kernel-owned file.
///
/// # Safety
/// `output` must stay valid and unused until the returned request has
/// been waited for.
unsafe fn device_control_start_kernel(
    handle: u64,
    code: u32,
    input: &[u8],
    output: &mut [u8],
) -> Result<Pending, IoError> {
    let (input, output) = (Buffer::of(input), Buffer::of_mut(output));
    // SAFETY: per the contract; the slices are valid for their lengths.
    unsafe {
        control(
            handle,
            IRP_MJ_DEVICE_CONTROL,
            code,
            input,
            output,
            &Requestor::kernel(),
        )
    }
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
/// Try `DRIVER_OBJECT.FastIoDispatch->FastIoDeviceControl` on an already-
/// referenced `FILE_OBJECT` (eliminating double handle lookup TOCTOU,
/// and wrapping the driver callback in SEH).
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
    file_ref: &ObRef<FILE_OBJECT>,
    code: u32,
    input: Buffer,
    output: Buffer,
    event: Option<u64>,
    user_event_raw: usize,
    apc_routine: usize,
    apc_context: usize,
    rq: &Requestor<'_>,
) -> Result<Option<IoResult>, NTSTATUS> {
    let file = file_ref.as_ptr();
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
    if rq.is_user() {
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
    let event_ref = match event {
        Some(eh) => {
            // Strip bit 0 (suppress-IOCP flag) before resolving the event handle.
            let ev = handle::lookup::<nk_ntabi::ke::KEVENT, object::EventModifyState>(
                nk_ntabi::ob::Handle::from_u64(eh & !1),
                rq,
            )?
            .into_inner();
            // SAFETY: `ev` is a live `KEVENT`.
            unsafe { ke::wait::reset_event_raw(ev.as_ptr()) };
            Some(ev)
        }
        None => None,
    };
    let mut iosb = IO_STATUS_BLOCK {
        Status: STATUS_SUCCESS,
        Information: 0,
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
    let ev_raw = event_ref.map_or(core::ptr::null_mut(), ObRef::into_typed_raw);
    let guard = if ev_raw.is_null() {
        Guard::Nothing
    } else {
        Guard::Undo {
            undo: deref_event_on_unwind,
            context: ev_raw.cast(),
        }
    };
    // SAFETY: `ke::seh::call_many` establishes the SEH guard frame around the
    // driver's 9-argument `FastIoDeviceControl` callback.
    let handled = unsafe {
        ke::seh::call(
            raw.addr(),
            &[
                file.addr(),
                1,
                input.ptr().addr(),
                input.len as u32 as usize,
                output.ptr().addr(),
                output.len as u32 as usize,
                code as usize,
                (&raw mut iosb).addr(),
                device.addr(),
            ],
            &guard,
        )
    } as u8;
    // SAFETY: `ke::seh::call` returned normally, so reclaim ownership of `ev_raw`.
    let event_ref =
        (!ev_raw.is_null()).then(|| unsafe { ObRef::<nk_ntabi::ke::KEVENT>::adopt_typed(ev_raw) });
    if handled == 0 {
        return Ok(None);
    }
    if let Some(ev) = event_ref {
        // SAFETY: `ev` is a live `KEVENT`.
        unsafe { ke::wait::set_event_raw(ev.as_ptr(), 0) };
    }
    if apc_routine == 0 && apc_context != 0 && (user_event_raw & 1) == 0 {
        // SAFETY: `file` is live; check associated IOCP (`CompletionContext`).
        let comp_ctx = unsafe {
            (*file)
                .CompletionContext
                .load(core::sync::atomic::Ordering::Acquire)
                .cast::<IO_COMPLETION_CONTEXT>()
        };
        if !comp_ctx.is_null() {
            // SAFETY: `comp_ctx` is a live `IO_COMPLETION_CONTEXT`.
            let (port, key) = unsafe { ((*comp_ctx).Port, (*comp_ctx).Key) };
            // SAFETY: `port` is referenced by `CompletionContext`; `borrow_verified`
            // validates `IO_COMPLETION_TYPE`.
            if let Some(iocp) = unsafe {
                crate::ob::object::ObRef::<completion::IoCompletion>::borrow_verified(port.cast())
            } {
                let _ = iocp.post(key.addr(), apc_context, iosb.Status, iosb.Information);
            }
        }
    }
    Ok(Some(IoResult {
        status: iosb.Status,
        information: iosb.Information,
    }))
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
    rq: &Requestor<'_>,
) -> Result<Pending, IoError> {
    let mode = rq.mode();
    let (input, output, params) = prepare_control_params(code, input, output, mode);
    let build = |_, irp: *mut IRP, granted: u32| {
        // SAFETY: per the contract.
        unsafe { setup_control_buffers(irp, code, granted, input, output, mode) }
    };
    // SAFETY: per the contract.
    unsafe { send(handle, major, |_| params, rq, control_needs(code), build) }
}

/// Raw-handle kernel-mode convenience wrappers for selftests only.
/// Excluded from production (`--no-default-features`) builds so production
/// service code cannot forge `KernelMode` opens or pass raw Ring 3 handles
/// to kernel-mode file helpers; production kernel I/O uses [`super::KernelFile`]
/// or explicit `&Requestor<'_>` APIs.
#[cfg(feature = "selftest")]
mod selftest_ops {
    use super::*;
    use crate::svc::capture::UserOutBuf;

    /// Open `request` under `KernelMode` for selftests.
    pub fn open(request: &super::super::OpenRequest<'_>) -> Result<(u64, usize), NTSTATUS> {
        // SAFETY: selftest kernel-mode open helper.
        let rq = unsafe { Requestor::kernel() };
        open_for(request, &rq)
    }

    /// Open `request` under explicit `rq` for selftests.
    pub fn open_for(
        request: &super::super::OpenRequest<'_>,
        rq: &Requestor<'_>,
    ) -> Result<(u64, usize), NTSTATUS> {
        let name: alloc::vec::Vec<u16> = request.name.encode_utf16().collect();
        let (pending, result) =
            super::super::open_pending_as(request, &name, &super::super::Extra::default(), rq)?;
        let (handle, _) = pending.publish()?;
        Ok((handle, result.information))
    }

    /// Close a file handle opened by selftests.
    pub fn close(handle: u64) -> NTSTATUS {
        super::super::close_kernel_handle(handle)
    }

    /// Read up to `buffer.len()` bytes (selftest helper).
    pub fn read(handle: u64, buffer: &mut [u8]) -> Result<IoResult, IoError> {
        // SAFETY: the buffer is borrowed until the request has been waited for, here.
        unsafe { read_start(handle, buffer) }?.wait()
    }

    /// Read up to `buffer.len()` bytes at byte `offset` (selftest helper).
    pub fn read_at(handle: u64, offset: i64, buffer: &mut [u8]) -> Result<IoResult, IoError> {
        read_at_kernel(handle, offset, buffer)
    }

    /// Write `buffer` at byte `offset` (selftest helper).
    pub fn write_at(handle: u64, offset: i64, buffer: &[u8]) -> Result<IoResult, IoError> {
        write_at_kernel(handle, offset, buffer)
    }

    /// Flush buffered writes (selftest helper).
    pub fn flush(handle: u64) -> Result<IoResult, IoError> {
        flush_kernel(handle)
    }

    /// Set file information `class` from `input` (selftest helper).
    pub fn set_information(handle: u64, class: u32, input: &[u8]) -> Result<IoResult, IoError> {
        super::super::set_information_kernel(handle, class, input)
    }

    /// Query file information `class` into `output` (selftest helper).
    pub fn query_information(
        handle: u64,
        class: u32,
        output: &mut [u8],
    ) -> Result<IoResult, IoError> {
        super::super::query_information_kernel(handle, class, output)
    }

    /// Query volume information `class` into `output` (selftest helper).
    pub fn query_volume_information(
        handle: u64,
        class: u32,
        output: &mut [u8],
    ) -> Result<IoResult, IoError> {
        // SAFETY: selftest kernel-mode query into a live mutable kernel slice.
        let rq = unsafe { Requestor::kernel() };
        super::super::query_volume_information_as(
            handle,
            class,
            UserOutBuf::from_mut_slice(output, &rq),
        )
    }

    /// Query directory entries into `output` (selftest helper).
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
            super::super::query_directory_as(
                handle,
                class,
                file_name,
                flags,
                file_index,
                Buffer::of_mut(output),
                &Requestor::kernel(),
            )
        }
    }

    /// Send a device control request and wait for it (selftest helper).
    pub fn device_control(
        handle: u64,
        code: u32,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<IoResult, IoError> {
        device_control_kernel(handle, code, input, output)
    }

    /// Send a device control request without waiting for it (selftest helper).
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
        // SAFETY: per the contract.
        unsafe { device_control_start_kernel(handle, code, input, output) }
    }

    /// Send a file-system control request and wait for it (selftest helper).
    pub fn fs_control(
        handle: u64,
        code: u32,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<IoResult, IoError> {
        let (input, output) = (Buffer::of(input), Buffer::of_mut(output));
        // SAFETY: the slices are borrowed until the request has been waited for, here.
        unsafe {
            control(
                handle,
                IRP_MJ_FILE_SYSTEM_CONTROL,
                code,
                input,
                output,
                &Requestor::kernel(),
            )
        }?
        .wait()
    }

    /// Send a control request on behalf of user mode and wait for it (selftest helper).
    pub fn user_control(
        handle: u64,
        major: u8,
        code: u32,
        input: Buffer,
        output: Buffer,
    ) -> Result<IoResult, IoError> {
        // SAFETY: user-mode buffers are only used through checks.
        let pending = unsafe { control(handle, major, code, input, output, &Requestor::user()) };
        refused(pending.and_then(Pending::wait))
    }
}

#[cfg(feature = "selftest")]
pub use selftest_ops::*;
