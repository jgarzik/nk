//! Unified synchronous and asynchronous I/O request submission, buffer
//! transport, read/write transfers, device/FS controls, directory change
//! notifications, and byte-range locks (`ARCH-C1`).

use super::super::{completion, irp, mdl};
use super::{
    Buffer, IoError, IoResult, Needs, control_needs, copy_in, file_for, probe_read, probe_write,
    reference_file_for_io, related_device, transfer_needs,
};
use crate::kcore;
use crate::kcore::seh::Guard;
use crate::memory::pool::{self, PoolBox};
use crate::object::object::{ObRef, Opaque};
use crate::object::{handle, object};
use crate::syscall::capture::{PreviousMode, Requestor};
use core::ffi::c_void;
use nk_ntabi::io::*;
use nk_ntabi::status::*;

const TAG_IO_WAIT: u32 = u32::from_le_bytes(*b"IoWt");

/// A request that has been sent. It may be complete already.
pub(crate) struct Pending {
    wait: irp::SyncWait,
}

#[cfg(feature = "selftest")]
impl Buffer {
    /// Construct from a raw pointer and byte length for selftests exercising
    /// raw/negative user-mode buffer probes.
    ///
    /// # Safety
    /// For `KernelMode`, `ptr` must be null or valid for `len` bytes.
    pub(crate) unsafe fn from_raw(ptr: *mut u8, len: usize) -> Self {
        // SAFETY: per caller contract; selftest negative-probe helper.
        let inner = unsafe { crate::syscall::capture::IoBuffer::from_raw(ptr, len) };
        Self { inner, len }
    }
}

#[cfg(feature = "selftest")]
impl Pending {
    /// Whether the driver returned `STATUS_PENDING` for this request.
    pub(crate) fn is_pending(&self) -> bool {
        self.wait.dispatch_status() == STATUS_PENDING
    }

    /// Ask the driver to give the request up
    /// ([`irp::IoCancelIrp`]). `false` if the driver had no cancel
    /// routine set: the request is past cancelling, or was never
    /// cancellable.
    pub(crate) fn cancel(&self) -> bool {
        self.wait.cancel()
    }
}

impl Pending {
    /// Wait for the request to complete, returning `Err(IoError::NotCompleted)`
    /// ONLY to [`super::parse`] so it can immediately bugcheck with the create
    /// routine's name (never returning to a caller with borrowed buffers).
    pub(in crate::io) fn wait_for_create(self) -> Result<IoResult, IoError> {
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
    pub(crate) fn wait(self) -> Result<IoResult, IoError> {
        self.wait_inner(false)
    }

    fn wait_inner(self, for_create: bool) -> Result<IoResult, IoError> {
        if for_create && self.wait.returned_before_complete() {
            // Only `parse::open` takes this branch and immediately calls
            // `create_not_completed(..) -> !`, so the IRP stays leaked rather
            // than freed while live in the driver.
            let dispatch_status = self.wait.dispatch_status();
            self.wait.leak_for_bugcheck();
            return Err(IoError::NotCompleted { dispatch_status });
        }
        let outcome = self.wait.wait_outcome();
        let completed = outcome.completed_status;
        if outcome.dispatch_status == STATUS_PENDING {
            return Ok(IoResult {
                status: outcome.iosb_status,
                information: outcome.information,
            });
        }
        if !outcome.returned_before_complete && outcome.dispatch_status != completed {
            return Err(IoError::StatusMismatch {
                dispatch_status: outcome.dispatch_status,
                completed,
            });
        }
        Ok(IoResult {
            status: outcome.dispatch_status,
            information: outcome.information,
        })
    }
}

/// Fill in the common requestor fields and send the IRP on behalf of
/// `mode`.
///
/// If an exception unwinds the dispatch routine, the request is still
/// its driver's: the IRP, and the pool-backed completion state it points to,
/// stay where they are. On allocation failure before send, `irp` drops
/// automatically and returns `Err(IoError::NoMemory)`.
///
/// # Safety
/// `file` must be a live `FILE_OBJECT`; `irp` must be a fresh IRP from
/// [`request`] whose next stack location is set up. Whatever buffers it names
/// stay valid until the returned request has been waited for.
pub(in crate::io) unsafe fn start(
    file: *mut FILE_OBJECT,
    irp: irp::FreshIrp,
    mode: PreviousMode,
) -> Result<Pending, IoError> {
    // SAFETY: per the contract.
    unsafe { start_with_iosb(file, irp, mode, 0, None) }
}

/// As [`start`], recording `caller_iosb` on the IRP's intrusive thread entry so
/// `NtCancelSynchronousIoFile` can match an explicit `IoRequestToCancel`, and
/// optionally transferring an owned `held_file` reference into `SyncSendOpts`
/// so no uncovered `Drop` sits across the driver call.
///
/// # Safety
/// As [`start`].
unsafe fn start_with_iosb(
    file: *mut FILE_OBJECT,
    irp: irp::FreshIrp,
    mode: PreviousMode,
    caller_iosb: usize,
    held_file: Option<ObRef<FILE_OBJECT>>,
) -> Result<Pending, IoError> {
    let view = irp.as_view();
    // SAFETY: `file` is a live `FILE_OBJECT` kept alive until `Pending::wait`.
    unsafe { view.set_original_file_object(file) };
    let next = view
        .next_location()
        .expect("sync request IRP has a next stack location");
    // SAFETY: `file` is a live `FILE_OBJECT` kept alive until `Pending::wait`.
    unsafe { next.set_file_raw(file) };
    let device_object = next.device_object();
    // SAFETY: `device_object` is the top device recorded by `request` for `file`.
    let target = unsafe { super::super::device::DevPtr::from_raw(device_object) };
    // Windows calls the driver for a synchronous request with kernel APCs off,
    // in a critical region; a driver can ask, and nkc-mutex does (oracle/nkc-mutex.txt).
    let opts = irp::SyncSendOpts {
        mode,
        held_device: None,
        held_file,
        enroll_sync_iosb: Some(caller_iosb),
        critical_region: true,
    };
    // SAFETY: buffers referenced by `irp` remain valid until `Pending::wait`.
    let wait = unsafe { irp.send_sync(&target, opts) }.map_err(|_| IoError::NoMemory)?;
    Ok(Pending { wait })
}

/// Send the IRP on the kernel's own behalf and wait for it to complete.
///
/// # Safety
/// As [`start`].
pub(in crate::io) unsafe fn submit(
    file: *mut FILE_OBJECT,
    irp: irp::FreshIrp,
) -> Result<IoResult, IoError> {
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
pub(in crate::io) unsafe fn request(
    file: *mut FILE_OBJECT,
    major: u8,
    parameters: [u64; 4],
) -> Result<irp::FreshIrp, IoError> {
    // SAFETY: caller guarantees `file` is a live `FILE_OBJECT`.
    let raw_top = unsafe { related_device(file) };
    // SAFETY: `raw_top` is the live top device returned by `related_device(file)`.
    let top = unsafe { super::super::device::DevPtr::from_raw(raw_top) };
    let Some(irp) = irp::FreshIrp::try_new(top.stack_size()) else {
        return Err(IoError::NoMemory);
    };
    let location = irp
        .next_location()
        .expect("fresh file IRP has a next stack location");
    location.set_major_function(major);
    location.set_parameters(parameters);
    location.set_device(&top);
    Ok(irp)
}

/// Build a request for the open file `handle` names and send it on
/// behalf of `mode`, which if it is user mode needs `needs` of the
/// handle. The request holds the file object until it has been waited
/// for. A request `build` gives up on is freed automatically when
/// `FreshIrp` drops.
///
/// # Safety
/// `build` sets up the fresh IRP it is given for the file's device;
/// whatever buffers it names stay valid until the returned request has
/// been waited for.
pub(in crate::io) unsafe fn send(
    handle: u64,
    major: u8,
    parameters: impl FnOnce(*mut FILE_OBJECT) -> [u64; 4],
    rq: &Requestor<'_>,
    needs: Needs,
    build: impl FnOnce(*mut FILE_OBJECT, &irp::FreshIrp, u32) -> Result<(), IoError>,
) -> Result<Pending, IoError> {
    let (file, granted) = file_for(handle, rq, needs)?;
    // SAFETY: `file` is referenced by `file_for` and consumed by `send_referenced`.
    unsafe { send_referenced(file, granted, major, parameters, rq, build) }
}

/// Core IRP builder/dispatcher consuming one caller-held reference on `file`.
///
/// # Safety
/// `file` is a live `FILE_OBJECT` with one caller-owned reference consumed here.
pub(in crate::io) unsafe fn send_referenced(
    file: *mut FILE_OBJECT,
    granted: u32,
    major: u8,
    parameters: impl FnOnce(*mut FILE_OBJECT) -> [u64; 4],
    rq: &Requestor<'_>,
    build: impl FnOnce(*mut FILE_OBJECT, &irp::FreshIrp, u32) -> Result<(), IoError>,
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
    build: impl FnOnce(*mut FILE_OBJECT, &irp::FreshIrp, u32) -> Result<(), IoError>,
) -> Result<Pending, IoError> {
    // SAFETY: adopts the caller-owned reference on `file` so every error path
    // drops it automatically.
    let file_ref = unsafe { ObRef::<FILE_OBJECT>::adopt_typed(file) };
    // SAFETY: `file` is an open file, referenced by `file_ref`.
    let built = unsafe { request(file, major, parameters(file)) }.and_then(|irp| {
        build(file, &irp, granted)?;
        Ok(irp)
    });
    let irp = built?;
    // SAFETY: transfers `file_ref` into `SyncSendOpts` so `send_sync` covers
    // it across `call_driver` and releases it on error, unwind, or `Pending::wait`.
    unsafe { start_with_iosb(file, irp, rq.mode(), caller_iosb, Some(file_ref)) }
}

/// Asynchronous completion target shared across async read/write and control
/// requests.
pub(crate) struct AsyncCompletion {
    pub event_handle: Option<u64>,
    pub apc_routine: usize,
    pub apc_context: usize,
    pub iosb: crate::syscall::capture::DeferredIosb,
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
    build: impl FnOnce(*mut FILE_OBJECT, &irp::FreshIrp, u32) -> Result<(), IoError>,
) -> NtResult {
    // SAFETY: adopts the caller-owned reference on `file` so every early error
    // return releases it automatically.
    let file_ref = unsafe { ObRef::<FILE_OBJECT>::adopt_typed(file) };
    let mode = rq.mode();
    let event_raw = crate::rt::usize_from_u64(async_comp.event_handle.unwrap_or(0));
    let event_ref = match async_comp.event_handle {
        Some(eh) => {
            // Strip bit 0 when referencing the event handle (Windows allows low
            // bit to suppress IOCP posting while still naming the same event).
            Some(handle::reference_for(eh & !1, Some(&object::EVENT_TYPE), 0x2, rq)?.0)
        }
        None => None,
    };
    // Allocate optional kernel-side completion status slot before taking raw
    // ownership of `file_ref`, `event_ref`, or `fresh_irp` so OOM leaks nothing.
    let sync_status = if sync_wait {
        Some(crate::memory::pool::PoolArc::try_new(
            u32::from_le_bytes(*b"IoSs"),
            kcore::spinlock::SpinLock::new(kcore::spinlock::Rank::TableLeaf, STATUS_SUCCESS),
        )?)
    } else {
        None
    };
    let sync_status_waiter = sync_status.clone();
    // SAFETY: `file` is live and referenced by `file_ref`.
    let fresh_irp = unsafe { request(file, major, parameters(file)) }.map_err(|e| e.status())?;
    build(file, &fresh_irp, granted).map_err(|e| e.status())?;
    let irp = fresh_irp.into_raw();
    let iosb_raw = async_comp.iosb.raw_abi_ptr();
    let deferred_iosb = async_comp.iosb.into_user();
    // Keep an extra RAII pin for `sync_wait` before transferring `file_ref`
    // and optional `event_ref` into `irp`'s `IopCompleteRequest` APC.
    let sync_pin: Option<crate::object::object::ObRef> = sync_wait.then(|| match event_ref {
        Some(ref ev) => ev.clone_ref(),
        None => file_ref.clone_ref().into_untyped(),
    });
    // SAFETY: `irp` was freshly built above.
    let view = unsafe { irp::DrvIrp::from_driver(irp) };
    let held_event = match event_ref {
        Some(ev) => {
            let ptr = ev.into_raw();
            // SAFETY: `ptr` is a live `KEVENT` owned by `ev` above.
            unsafe { kcore::wait::reset_event_raw(ptr.cast()) };
            // SAFETY: `ptr` stays alive until `IopCompleteRequest` signals and dereferences it.
            unsafe { view.set_user_event(ptr.cast()) };
            ptr
        }
        None => {
            let file_ev = file
                .wrapping_byte_add(core::mem::offset_of!(FILE_OBJECT, Event))
                .cast();
            // SAFETY: `file_ev` points to `file.Event` inside the live `FILE_OBJECT`.
            unsafe { kcore::wait::reset_event_raw(file_ev) };
            // SAFETY: `file_ev` stays live while `file` is held by async completion.
            unsafe { view.set_user_event(file_ev) };
            core::ptr::null_mut()
        }
    };
    let file = file_ref.into_typed_raw();
    // SAFETY: caller guarantees `iosb_raw` stays valid until completion (fault-protected if user).
    unsafe { view.set_user_iosb(iosb_raw) };
    view.set_requestor_mode(mode);
    let cur_thread = kcore::pcr::current_thread();
    view.bind_current_thread();
    // SAFETY: `file` stays alive until `IopCompleteRequest` finishes.
    unsafe { view.set_original_file_object(file) };
    let next = view
        .next_location()
        .expect("async request IRP has a next stack location");
    // SAFETY: `file` stays alive until `IopCompleteRequest` finishes.
    unsafe { next.set_file_raw(file) };
    // SAFETY: transfers ownership of `file` and optional `held_event` into `irp`'s async completion state.
    unsafe {
        irp::set_async_completion(
            irp,
            file,
            held_event,
            true,
            mode.is_user(),
            deferred_iosb,
            async_comp.apc_routine,
            async_comp.apc_context,
            event_raw,
            sync_status,
        );
    }
    let device_object = next.device_object();
    let final_status = kcore::seh::drop_on_unwind(
        (sync_pin, sync_status_waiter),
        |(_sync_pin, sync_status_waiter)| {
            let status =
                kcore::seh::drop_on_unwind(kcore::mutex::CriticalRegionGuard::enter(), |_| {
                    // SAFETY: `device_object` and `irp` are live and fully initialized for async dispatch.
                    unsafe { irp::call_driver(device_object, irp, &Guard::Nothing) }
                });
            if sync_wait && status == STATUS_PENDING {
                let ev_ptr = if !held_event.is_null() {
                    held_event.cast()
                } else {
                    file.wrapping_byte_add(core::mem::offset_of!(FILE_OBJECT, Event))
                        .cast()
                };
                // SAFETY: `ev_ptr` is pinned by `_sync_pin`.
                let wait_st = unsafe { kcore::wait::wait_as(Some(ev_ptr), None, mode, false) };
                if wait_st != 0 {
                    // SAFETY: `file` is pinned by `_sync_pin` or the live handle.
                    let _ = unsafe {
                        irp::cancel_async_irps(file, Some(cur_thread.addr()), Some(iosb_raw.addr()))
                    };
                    // SAFETY: wait non-alertably for cancelled IRP to signal `ev_ptr`.
                    unsafe { kcore::wait::wait(Some(ev_ptr), None) };
                }
                return sync_status_waiter
                    .as_ref()
                    .map_or(STATUS_SUCCESS, |slot| *slot.lock());
            }
            status
        },
    );
    NtSuccess::from_status(final_status)
}

/// What a request the I/O manager refused before any driver saw it
/// comes back as: its status, as a system service returns it. So does
/// one made through a handle that names no file or was not granted the
/// access the request needs.
pub(in crate::io) fn refused(result: Result<IoResult, IoError>) -> Result<IoResult, IoError> {
    match result {
        Err(IoError::Refused(status) | IoError::Handle(status)) => Ok(IoResult {
            status: status.as_raw(),
            information: 0,
        }),
        other => other,
    }
}

/// Map an [`mdl::IoLockedMdl`] probe-and-lock error into [`IoError`].
fn mdl_lock_error(status: NtError) -> IoError {
    if status == nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES) {
        IoError::NoMemory
    } else {
        IoError::Refused(status)
    }
}

/// Shared buffered / direct / neither transfer buffer setup for both
/// synchronous and asynchronous read/write IRPs.
///
/// # Safety
/// `irp` is a fresh unsent IRP from [`request`]; `buffer` satisfies `mode`.
unsafe fn setup_transfer_buffers(
    irp: &irp::FreshIrp,
    major: u8,
    buffer: Buffer,
    mode: PreviousMode,
) -> Result<(), IoError> {
    let len = buffer.len;
    if mode.is_user() {
        if major == IRP_MJ_READ {
            probe_write(buffer)?;
        } else {
            probe_read(buffer)?;
        }
    }
    let view = irp.as_view();
    let dev_raw = view
        .next_location()
        .expect("transfer IRP has a next stack location")
        .device_object();
    // SAFETY: `dev_raw` is the live target device recorded by `request`.
    let dev = unsafe { super::super::device::DevPtr::from_raw(dev_raw) };
    match dev.io_method() {
        super::super::device::IoMethod::Buffered => {
            if len != 0 {
                let system = irp.alloc_system_buffer(len);
                if system.is_null() {
                    return Err(IoError::NoMemory);
                }
                // SAFETY: `system` is freshly allocated and owned by `irp`.
                unsafe { view.set_system_buffer(system.cast()) };
                view.set_flags(IRP_BUFFERED_IO | IRP_DEALLOCATE_BUFFER);
                if major == IRP_MJ_READ {
                    view.or_flags(IRP_INPUT_OPERATION);
                    // SAFETY: `buffer` was probed (if user) or is valid kernel memory until completion.
                    unsafe { view.set_user_buffer(buffer.ptr().cast()) };
                    irp.set_requestor_room(len);
                } else {
                    // SAFETY: `system` has room for `buffer.len` bytes; user buffers are fault-safely copied.
                    unsafe { copy_in(system, buffer, mode) }?;
                }
            }
        }
        super::super::device::IoMethod::Direct => {
            if len != 0 {
                let len_u32 = u32::try_from(len)
                    .map_err(|_| IoError::Refused(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER)))?;
                let operation = if major == IRP_MJ_READ {
                    IO_WRITE_ACCESS
                } else {
                    IO_READ_ACCESS
                };
                // SAFETY: `buffer` satisfies `mode` and stays valid until completion.
                let locked = unsafe {
                    mdl::IoLockedMdl::probe_and_lock(buffer.ptr().cast(), len_u32, mode, operation)
                }
                .map_err(mdl_lock_error)?;
                irp.attach_locked_mdl(locked);
            }
        }
        super::super::device::IoMethod::Neither => {
            // SAFETY: `buffer` satisfies `mode` and stays valid until completion.
            unsafe { view.set_user_buffer(buffer.ptr().cast()) };
            if major == IRP_MJ_READ && len != 0 {
                irp.set_requestor_room(len);
            }
        }
    }
    Ok(())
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
    let len_u32 = u32::try_from(len)
        .map_err(|_| IoError::Refused(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER)))?;
    // SAFETY: `file` is an open file, referenced.
    let parameters = |file: *mut FILE_OBJECT| unsafe {
        rw_parameters(len_u32, offset.unwrap_or((*file).CurrentByteOffset))
    };
    let build = |_, irp: &irp::FreshIrp, _| {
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
pub(crate) unsafe fn transfer_referenced_sync(
    file_ref: ObRef<FILE_OBJECT>,
    granted: u32,
    major: u8,
    buffer: Buffer,
    offset: Option<i64>,
    rq: &Requestor<'_>,
    caller_iosb: usize,
) -> Result<IoResult, IoError> {
    let len = buffer.len;
    let len_u32 = u32::try_from(len)
        .map_err(|_| IoError::Refused(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER)))?;
    let file = file_ref.into_typed_raw();
    // SAFETY: `file` is an open file, referenced.
    let parameters = |f: *mut FILE_OBJECT| unsafe {
        rw_parameters(len_u32, offset.unwrap_or((*f).CurrentByteOffset))
    };
    let build = |_, irp: &irp::FreshIrp, _| {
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
pub(crate) unsafe fn transfer_referenced_async(
    file_ref: ObRef<FILE_OBJECT>,
    granted: u32,
    major: u8,
    buffer: Buffer,
    offset: Option<i64>,
    rq: &Requestor<'_>,
    async_comp: AsyncCompletion,
) -> NtResult {
    let len = buffer.len;
    let len_u32 = u32::try_from(len).map_err(|_| nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
    let file = file_ref.into_typed_raw();
    // SAFETY: `file` is an open file, referenced.
    let parameters = |f: *mut FILE_OBJECT| unsafe {
        rw_parameters(len_u32, offset.unwrap_or((*f).CurrentByteOffset))
    };
    let build = |_, irp: &irp::FreshIrp, _| {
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
pub(in crate::io) fn read_at_kernel(
    handle: u64,
    offset: i64,
    buffer: &mut [u8],
) -> Result<IoResult, IoError> {
    let buffer = Buffer::of_mut(buffer);
    super::with_kernel_rq(|rq| {
        // SAFETY: a valid writable slice, borrowed until the request has
        // been waited for, here.
        unsafe { transfer(handle, IRP_MJ_READ, buffer, Some(offset), rq) }
    })?
    .wait()
}

/// Write `buffer` at byte `offset` of a kernel-owned file.
pub(in crate::io) fn write_at_kernel(
    handle: u64,
    offset: i64,
    buffer: &[u8],
) -> Result<IoResult, IoError> {
    let buffer = Buffer::of(buffer);
    super::with_kernel_rq(|rq| {
        // SAFETY: a write only reads the buffer, which is borrowed until
        // the request has been waited for, here.
        unsafe { transfer(handle, IRP_MJ_WRITE, buffer, Some(offset), rq) }
    })?
    .wait()
}

/// Flush buffered writes on a kernel-owned file (`IRP_MJ_FLUSH_BUFFERS`).
pub(in crate::io) fn flush_kernel(handle: u64) -> Result<IoResult, IoError> {
    super::with_kernel_rq(|rq| flush_as(handle, rq))
}

/// Mode-aware `IRP_MJ_FLUSH_BUFFERS` on behalf of `rq`.
pub(crate) fn flush_as(handle: u64, rq: &Requestor<'_>) -> Result<IoResult, IoError> {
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
pub(crate) unsafe fn set_completion_context(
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
        Err(st) => return st.as_raw(),
    };
    let Ok(mut ctx_block) =
        pool::PoolBlock::try_alloc_zeroed(size_of::<IO_COMPLETION_CONTEXT>(), TAG_COMPLETION_CTX)
    else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let ctx = ctx_block.as_mut_ptr().cast::<IO_COMPLETION_CONTEXT>();
    // SAFETY: `ctx` is fresh pool storage exclusively owned until published below.
    unsafe { (*ctx).Port = port_ref.cast() };
    // SAFETY: `ctx` is fresh pool storage exclusively owned until published below.
    unsafe { (*ctx).Key = key };
    // SAFETY: `ctx` is fresh pool storage exclusively owned until published below.
    unsafe { (*ctx).UsageCount = 1 };
    // SAFETY: caller guarantees `file` is a live `FILE_OBJECT`.
    let published = unsafe {
        (*file).CompletionContext.compare_exchange(
            core::ptr::null_mut(),
            ctx.cast(),
            core::sync::atomic::Ordering::AcqRel,
            core::sync::atomic::Ordering::Acquire,
        )
    }
    .is_ok();
    if !published {
        return STATUS_INVALID_PARAMETER;
    }
    let _ = port_ref.into_raw();
    let _ = ctx_block.into_raw();
    STATUS_SUCCESS
}

#[cfg(feature = "selftest")]
/// Convenience wrapper around [`transfer_async`] for asynchronous reads with
/// no completion APC.
///
/// # Safety
/// As [`transfer_async`].
#[cfg(feature = "selftest")]
pub(crate) unsafe fn read_async(
    handle: u64,
    event_handle: Option<u64>,
    iosb: *mut IO_STATUS_BLOCK,
    buffer: Buffer,
    offset: Option<i64>,
    rq: &Requestor<'_>,
) -> NtResult {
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
pub(crate) unsafe fn transfer_async(
    handle: u64,
    major: u8,
    event_handle: Option<u64>,
    apc_routine: usize,
    apc_context: usize,
    iosb: *mut IO_STATUS_BLOCK,
    buffer: Buffer,
    offset: Option<i64>,
    rq: &Requestor<'_>,
) -> NtResult {
    let (file_ref, granted) = reference_file_for_io(handle, rq, transfer_needs(major))?;
    let deferred_iosb = if rq.is_user() {
        let cp = crate::process::process::CurrentProcess::get()
            .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
        crate::syscall::capture::DeferredIosb::from_user_raw(iosb, &cp)
    } else {
        crate::syscall::capture::DeferredIosb::from_kernel(iosb)
    };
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
                iosb: deferred_iosb,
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
pub(crate) unsafe fn transfer_scatter_gather_async(
    handle: u64,
    major: u8,
    event_handle: Option<u64>,
    apc_routine: usize,
    apc_context: usize,
    iosb: crate::syscall::capture::DeferredIosb,
    segs: &[usize],
    total_len: usize,
    offset: Option<i64>,
    rq: &Requestor<'_>,
) -> NtResult {
    let mode = rq.mode();
    let needs = if major == IRP_MJ_READ {
        Needs::All(FILE_READ_DATA)
    } else {
        Needs::Write
    };
    let (file_ref, granted) = reference_file_for_io(handle, rq, needs)?;
    let file = file_ref.as_ptr();
    // Validate the entire transfer byte range up front with checked arithmetic.
    let off = offset.unwrap_or_else(|| {
        // SAFETY: `file_ref` keeps `file` live.
        unsafe { (*file).CurrentByteOffset }
    });
    // SAFETY: `file_ref` keeps `file` live.
    let sync = (unsafe { (*file).Flags.load(core::sync::atomic::Ordering::Acquire) }
        & FO_SYNCHRONOUS_IO)
        != 0;
    let Ok(len_i64) = i64::try_from(total_len) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    };
    if off < 0 || off.checked_add(len_i64).is_none() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let async_comp = AsyncCompletion {
        event_handle,
        apc_routine,
        apc_context,
        iosb,
    };
    let total_len_u32 =
        u32::try_from(total_len).map_err(|_| nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
    let build = |_, irp: &irp::FreshIrp, _| {
        if total_len != 0 {
            let first_va = segs.first().copied().unwrap_or(0);
            let operation = if major == IRP_MJ_READ {
                IO_WRITE_ACCESS
            } else {
                IO_READ_ACCESS
            };
            // SAFETY: caller guarantees `segs` satisfy `mode` until completion.
            let locked = unsafe {
                mdl::IoLockedMdl::probe_and_lock_scatter(segs, total_len_u32, mode, operation)
            }
            .map_err(mdl_lock_error)?;
            let view = irp.as_view();
            // SAFETY: `first_va` is the first segment address for the scatter/gather transfer.
            unsafe { view.set_user_buffer(first_va as *mut core::ffi::c_void) };
            let dev_raw = view
                .next_location()
                .expect("scatter/gather IRP has a next stack location")
                .device_object();
            // SAFETY: `dev_raw` is the live target device recorded by `request`.
            let dev = unsafe { super::super::device::DevPtr::from_raw(dev_raw) };
            if dev.flags() & DO_BUFFERED_IO != 0 {
                // Map the locked scatter/gather MDL into one contiguous system VA
                // for buffered-I/O devices without `IRP_DEALLOCATE_BUFFER`, so
                // `IopCompleteRequest` unmaps and unlocks `MdlAddress` cleanly.
                let mapped = locked.map_system_cached();
                if mapped.is_null() {
                    return Err(IoError::NoMemory);
                }
                // SAFETY: `mapped` is valid while `locked` remains attached to `irp`.
                unsafe { view.set_system_buffer(mapped) };
            }
            irp.attach_locked_mdl(locked);
        }
        Ok(())
    };
    // SAFETY: `file_ref.into_typed_raw()` transfers one reference to `send_async_referenced_ex`.
    unsafe {
        send_async_referenced_ex(
            file_ref.into_typed_raw(),
            granted,
            major,
            |_| rw_parameters(total_len_u32, off),
            rq,
            async_comp,
            sync,
            build,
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
    let params = ioctl_parameters(
        u32::try_from(output.len).unwrap_or(u32::MAX),
        u32::try_from(input.len).unwrap_or(u32::MAX),
        code,
        type3,
    );
    (input, output, params)
}

/// Shared buffered / direct / neither control-request buffer setup for both
/// synchronous and asynchronous IOCTL / FSCTL IRPs.
///
/// # Safety
/// `irp` is a fresh unsent IRP from [`request`]; `input`/`output` satisfy `mode`.
unsafe fn setup_control_buffers(
    irp: &irp::FreshIrp,
    code: u32,
    granted: u32,
    input: Buffer,
    output: Buffer,
    mode: PreviousMode,
) -> Result<(), IoError> {
    let method = code & 3;
    let user = mode.is_user();
    let view = irp.as_view();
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
        let system = irp.alloc_system_buffer(len);
        if system.is_null() {
            return Err(IoError::NoMemory);
        }
        // SAFETY: `system` is freshly allocated and owned by `irp`.
        unsafe { view.set_system_buffer(system.cast()) };
        view.set_flags(IRP_BUFFERED_IO | IRP_DEALLOCATE_BUFFER);
        // SAFETY: `system` has room for `input.len`; user buffers are fault-safely copied.
        unsafe { copy_in(system, input, mode) }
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
                // SAFETY: `output` was probed (if user) or is valid kernel memory until completion.
                unsafe { view.set_user_buffer(output.ptr().cast()) };
                irp.set_requestor_room(output.len);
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
                let out_len_u32 = u32::try_from(output.len)
                    .map_err(|_| IoError::Refused(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER)))?;
                // SAFETY: `output` satisfies `mode` and stays valid until completion.
                let locked = unsafe {
                    mdl::IoLockedMdl::probe_and_lock(
                        output.ptr().cast(),
                        out_len_u32,
                        mode,
                        operation,
                    )
                }
                .map_err(mdl_lock_error)?;
                irp.attach_locked_mdl(locked);
            }
        }
        _ => {
            // SAFETY: `output` satisfies `mode` and stays valid until completion.
            unsafe { view.set_user_buffer(output.ptr().cast()) };
            if output.len != 0 {
                irp.set_requestor_room(output.len);
            }
        }
    }
    Ok(())
}

/// Synchronous IOCTL/FSCTL on a pre-referenced `FILE_OBJECT` (single handle
/// lookup per syscall), recording `caller_iosb` for
/// `NtCancelSynchronousIoFile`. Consumes `file_ref`.
///
/// # Safety
/// For `KERNEL_MODE`, `input` and `output` must stay valid until return.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn control_referenced_sync(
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
    let build = |_, irp: &irp::FreshIrp, g: u32| {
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
pub(crate) unsafe fn control_referenced_async(
    file_ref: ObRef<FILE_OBJECT>,
    granted: u32,
    major: u8,
    code: u32,
    input: Buffer,
    output: Buffer,
    rq: &Requestor<'_>,
    async_comp: AsyncCompletion,
) -> NtResult {
    let mode = rq.mode();
    let file = file_ref.into_typed_raw();
    let (input, output, params) = prepare_control_params(code, input, output, mode);
    let build = |_, irp: &irp::FreshIrp, g: u32| {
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
pub(crate) unsafe fn control_async(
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
) -> NtResult {
    let (file_ref, granted) = reference_file_for_io(handle, rq, control_needs(code))?;
    let deferred_iosb = if rq.is_user() {
        let cp = crate::process::process::CurrentProcess::get()
            .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
        crate::syscall::capture::DeferredIosb::from_user_raw(iosb, &cp)
    } else {
        crate::syscall::capture::DeferredIosb::from_kernel(iosb)
    };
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
                iosb: deferred_iosb,
            },
        )
    }
}

/// Send `IRP_MJ_DIRECTORY_CONTROL` / `IRP_MN_NOTIFY_CHANGE_DIRECTORY` synchronously.
///
/// # Safety
/// If `rq.is_kernel()`, `out_buf` must be a valid writable kernel buffer of
/// `out_buf.len` bytes; if `rq.is_user()`, `out_buf` is probed.
pub(crate) unsafe fn notify_directory_as(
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
    let build = |_, irp: &irp::FreshIrp, _| {
        if mode.is_user() {
            probe_write(out_buf)?;
        }
        let view = irp.as_view();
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
            // SAFETY: `Buffer::NONE` requires no source copy; allocates `len` system buffer.
            unsafe { system_buffer_as(irp, Buffer::NONE, len, mode) }?;
            view.or_flags(IRP_INPUT_OPERATION);
            // SAFETY: `out_buf` was probed (if user) or stays live until synchronous `.wait()`.
            unsafe { view.set_user_buffer(out_buf.ptr().cast()) };
            irp.set_requestor_room(len);
        }
        Ok(())
    };
    let len_u32 = u32::try_from(len)
        .map_err(|_| IoError::Refused(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER)))?;
    // SAFETY: `out_buf` stays live until synchronous `.wait()` returns.
    unsafe {
        send(
            handle,
            IRP_MJ_DIRECTORY_CONTROL,
            |_| {
                [
                    u64::from(len_u32),
                    u64::from(completion_filter),
                    u64::from(info_class),
                    0,
                ]
            },
            rq,
            Needs::All(FILE_READ_DATA),
            build,
        )
    }?
    .wait()
}

/// Send `IRP_MJ_DIRECTORY_CONTROL` / `IRP_MN_NOTIFY_CHANGE_DIRECTORY` asynchronously.
///
/// # Safety
/// `iosb` and `out_buf` must remain valid until completion (probed when `rq.is_user()`).
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn notify_directory_async(
    handle: u64,
    event_handle: Option<u64>,
    apc_routine: usize,
    apc_context: usize,
    iosb: crate::syscall::capture::DeferredIosb,
    out_buf: Buffer,
    completion_filter: u32,
    watch_tree: bool,
    info_class: u32,
    rq: &Requestor<'_>,
) -> NtResult {
    const IRP_MN_NOTIFY_CHANGE_DIRECTORY: u8 = 0x02;
    const IRP_MN_NOTIFY_CHANGE_DIRECTORY_EX: u8 = 0x03;
    const SL_WATCH_TREE: u8 = 0x01;
    let mode = rq.mode();
    let (file_ref, granted) = reference_file_for_io(handle, rq, Needs::All(FILE_READ_DATA))?;
    let len = out_buf.len;
    let len_u32 = u32::try_from(len).map_err(|_| nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
    let params = [
        u64::from(len_u32),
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
    let build = |_, irp: &irp::FreshIrp, _| {
        if mode.is_user() {
            probe_write(out_buf)?;
        }
        let view = irp.as_view();
        let next = view
            .next_location()
            .expect("async notify-directory IRP has a next stack location");
        next.set_minor_function(minor);
        if watch_tree {
            next.or_flags(SL_WATCH_TREE);
        }
        if len != 0 {
            let system = irp.alloc_system_buffer(len);
            if system.is_null() {
                return Err(IoError::NoMemory);
            }
            // SAFETY: `system` is freshly allocated and owned by `irp`.
            unsafe { view.set_system_buffer(system.cast()) };
            view.set_flags(IRP_BUFFERED_IO | IRP_DEALLOCATE_BUFFER | IRP_INPUT_OPERATION);
            // SAFETY: `out_buf` was probed (if user) or stays valid until async completion.
            unsafe { view.set_user_buffer(out_buf.ptr().cast()) };
            irp.set_requestor_room(len);
        }
        Ok(())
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
            build,
        )
    }
}

/// Send `IRP_MJ_LOCK_CONTROL` (`IRP_MN_LOCK` or `IRP_MN_UNLOCK_SINGLE`) on
/// behalf of `rq`.
pub(crate) fn lock_control_as(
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
            |_| [len_ptr, u64::from(key), byte_offset.cast_unsigned(), 0],
            rq,
            Needs::Any(FILE_READ_DATA | FILE_WRITE_DATA),
            |_, irp, _| {
                let next = irp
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
pub(in crate::io) unsafe fn system_buffer_as(
    irp: &irp::FreshIrp,
    input: Buffer,
    room: usize,
    mode: PreviousMode,
) -> Result<(), IoError> {
    let len = input.len.max(room);
    if len == 0 {
        return Ok(());
    }
    let system = irp.alloc_system_buffer(len);
    if system.is_null() {
        return Err(IoError::NoMemory);
    }
    let view = irp.as_view();
    // SAFETY: `system` is freshly allocated and owned by `irp`.
    unsafe { view.set_system_buffer(system.cast()) };
    view.set_flags(IRP_BUFFERED_IO | IRP_DEALLOCATE_BUFFER);
    // SAFETY: `system` has room for `input.len`; user buffers are fault-safely copied.
    unsafe { copy_in(system, input, mode) }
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
pub(in crate::io) unsafe fn setup_device_buffer(
    irp: &irp::FreshIrp,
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
    let view = irp.as_view();
    if dev_flags & DO_BUFFERED_IO != 0 {
        if is_output {
            // SAFETY: `Buffer::NONE` requires no source copy; allocates `buf.len` system buffer.
            unsafe { system_buffer_as(irp, Buffer::NONE, buf.len, mode) }?;
            if buf.len != 0 {
                view.or_flags(IRP_INPUT_OPERATION);
                // SAFETY: `buf` was probed (if user) or is valid kernel memory until completion.
                unsafe { view.set_user_buffer(buf.ptr().cast()) };
                irp.set_requestor_room(buf.len);
            }
        } else {
            // SAFETY: `buf` was probed (if user) or is valid kernel memory copied into system buffer.
            unsafe { system_buffer_as(irp, buf, buf.len, mode) }?;
        }
    } else if dev_flags & DO_DIRECT_IO != 0 {
        if buf.len != 0 {
            let len_u32 = u32::try_from(buf.len)
                .map_err(|_| IoError::Refused(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER)))?;
            let access = if is_output {
                IO_WRITE_ACCESS
            } else {
                IO_READ_ACCESS
            };
            // SAFETY: `buf` satisfies `mode` and stays valid until completion.
            let locked = unsafe {
                mdl::IoLockedMdl::probe_and_lock(buf.ptr().cast(), len_u32, mode, access)
            }
            .map_err(mdl_lock_error)?;
            irp.attach_locked_mdl(locked);
        }
    } else {
        // SAFETY: `buf` satisfies `mode` and stays valid until completion.
        unsafe { view.set_user_buffer(buf.ptr().cast()) };
        if is_output && buf.len != 0 {
            irp.set_requestor_room(buf.len);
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
pub(crate) unsafe fn read_start(handle: u64, buffer: &mut [u8]) -> Result<Pending, IoError> {
    super::with_kernel_rq(|rq| {
        // SAFETY: `buffer` is a valid writable slice that stays valid until waited.
        unsafe { transfer(handle, IRP_MJ_READ, Buffer::of_mut(buffer), None, rq) }
    })
}

#[cfg(feature = "selftest")]
/// Write `buffer`.
pub(crate) fn write(handle: u64, buffer: &[u8]) -> Result<IoResult, IoError> {
    super::with_kernel_rq(|rq| {
        // SAFETY: a write only reads the buffer, which is borrowed until
        // the request has been waited for, here.
        unsafe { transfer(handle, IRP_MJ_WRITE, Buffer::of(buffer), None, rq) }
    })?
    .wait()
}

#[cfg(feature = "selftest")]
/// Read or write (`major`) on behalf of user mode, as `NtReadFile` and
/// `NtWriteFile` do: `buffer` is wherever the requestor says. One the
/// I/O manager cannot use fails the request with the access violation.
/// The handle must have been granted the access to read, or to write or
/// append.
pub(crate) fn user_transfer(handle: u64, major: u8, buffer: Buffer) -> Result<IoResult, IoError> {
    // SAFETY: a user-mode buffer is only used through checks.
    let pending = unsafe { transfer(handle, major, buffer, None, &Requestor::user()) };
    refused(pending.and_then(Pending::wait))
}

/// Send a synchronous `IRP_MJ_DEVICE_CONTROL` request to a kernel-owned file.
pub(in crate::io) fn device_control_kernel(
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
    super::with_kernel_rq(|rq| {
        // SAFETY: the slices are valid for their lengths until the returned request is waited.
        unsafe { control(handle, IRP_MJ_DEVICE_CONTROL, code, input, output, rq) }
    })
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
pub(crate) unsafe fn try_fast_device_control(
    file_ref: ObRef<FILE_OBJECT>,
    code: u32,
    input: Buffer,
    output: Buffer,
    event: Option<u64>,
    user_event_raw: usize,
    apc_routine: usize,
    apc_context: usize,
    rq: &Requestor<'_>,
) -> Result<Result<IoResult, ObRef<FILE_OBJECT>>, NtError> {
    let file = file_ref.as_ptr();
    // SAFETY: `file_ref` keeps `file` live for the duration of this call.
    let device = unsafe { related_device(file) };
    if device.is_null() {
        return Ok(Err(file_ref));
    }
    // SAFETY: `device` is live; its `DriverObject` is valid.
    let driver = unsafe { (*device).DriverObject };
    if driver.is_null() {
        return Ok(Err(file_ref));
    }
    // SAFETY: `driver` is a live `DRIVER_OBJECT`.
    let fast_io = unsafe { (*driver).FastIoDispatch.cast::<FAST_IO_DISPATCH>() };
    if fast_io.is_null() {
        return Ok(Err(file_ref));
    }
    // SAFETY: `fast_io` is non-null; verify `SizeOfFastIoDispatch` covers `FastIoDeviceControl`.
    let size = unsafe { (*fast_io).SizeOfFastIoDispatch };
    if fast_io_routine_offset(size, FAST_IO_DEVICE_CONTROL).is_none() {
        return Ok(Err(file_ref));
    }
    // SAFETY: bounds verified by `fast_io_routine_offset`.
    let raw = unsafe { (*fast_io).Routines[FAST_IO_DEVICE_CONTROL] };
    if raw.is_null() {
        return Ok(Err(file_ref));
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
            unsafe { kcore::wait::reset_event_raw(ev.as_ptr()) };
            Some(ev)
        }
        None => None,
    };
    let (Ok(in_len_u32), Ok(out_len_u32)) = (u32::try_from(input.len), u32::try_from(output.len))
    else {
        return Ok(Err(file_ref));
    };
    let mut iosb = IO_STATUS_BLOCK {
        Status: STATUS_SUCCESS,
        Information: 0,
    };
    let (handled, remaining_file) = kcore::seh::drop_on_unwind(
        (event_ref, core::cell::Cell::new(Some(file_ref))),
        |(ev_ref, file_slot)| {
            // SAFETY: `ke::seh::call` establishes the SEH guard frame around the
            // driver's 9-argument `FastIoDeviceControl` callback; `drop_on_unwind`
            // releases both `ev_ref` and `file_ref` if the driver unwinds.
            let handled_raw = unsafe {
                kcore::seh::call(
                    raw.addr(),
                    [
                        file.addr(),
                        1,
                        input.ptr().addr(),
                        in_len_u32 as usize,
                        output.ptr().addr(),
                        out_len_u32 as usize,
                        code as usize,
                        (&raw mut iosb).addr(),
                        device.addr(),
                    ],
                    &Guard::Nothing,
                )
            };
            #[expect(
                clippy::cast_possible_truncation,
                reason = "Windows ABI returns BOOLEAN in the low 8 bits of the return register"
            )]
            let handled = handled_raw as u8;
            if handled == 0 {
                return (false, file_slot.take());
            }
            if let Some(ev) = ev_ref.as_ref() {
                // SAFETY: `ev` is a live `KEVENT`.
                unsafe { kcore::wait::set_event_raw(ev.as_ptr(), 0) };
            }
            if apc_routine == 0 && apc_context != 0 && (user_event_raw & 1) == 0 {
                // SAFETY: `file_slot` keeps `file` live here; check associated IOCP.
                let comp_ctx = unsafe {
                    (*file)
                        .CompletionContext
                        .load(core::sync::atomic::Ordering::Acquire)
                        .cast::<IO_COMPLETION_CONTEXT>()
                };
                if !comp_ctx.is_null() {
                    // SAFETY: `comp_ctx` is a live `IO_COMPLETION_CONTEXT`.
                    let port = unsafe { (*comp_ctx).Port };
                    // SAFETY: `comp_ctx` is a live `IO_COMPLETION_CONTEXT`.
                    let key = unsafe { (*comp_ctx).Key };
                    // SAFETY: `port` is referenced by `CompletionContext`; `borrow_verified`
                    // validates `IO_COMPLETION_TYPE`.
                    if let Some(iocp) = unsafe {
                        crate::object::object::ObRef::<completion::IoCompletion>::borrow_verified(
                            port.cast(),
                        )
                    } {
                        let _ = iocp.post(key.addr(), apc_context, iosb.Status, iosb.Information);
                    }
                }
            }
            (true, None)
        },
    );
    if !handled {
        return Ok(Err(
            remaining_file.expect("file_ref returned when fast IO declined")
        ));
    }
    Ok(Ok(IoResult {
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
    let build = |_, irp: &irp::FreshIrp, granted: u32| {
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
    use crate::syscall::capture::IoBuffer;

    /// Open `request` under `KernelMode` for selftests.
    pub(crate) fn open(request: &super::super::OpenRequest<'_>) -> Result<(u64, usize), NtError> {
        super::super::with_kernel_rq(|rq| open_for(request, rq))
    }

    /// Open `request` under explicit `rq` for selftests.
    pub(crate) fn open_for(
        request: &super::super::OpenRequest<'_>,
        rq: &Requestor<'_>,
    ) -> Result<(u64, usize), NtError> {
        let name: alloc::vec::Vec<u16> = request.name.encode_utf16().collect();
        let (pending, result) =
            super::super::open_pending_as(request, &name, &super::super::Extra::default(), rq)?;
        let (handle, _) = pending.publish()?;
        Ok((handle, result.information))
    }

    /// Close a file handle opened by selftests.
    pub(crate) fn close(handle: u64) -> NTSTATUS {
        super::super::close_kernel_handle(handle)
    }

    /// Read up to `buffer.len()` bytes (selftest helper).
    pub(crate) fn read(handle: u64, buffer: &mut [u8]) -> Result<IoResult, IoError> {
        // SAFETY: the buffer is borrowed until the request has been waited for, here.
        unsafe { read_start(handle, buffer) }?.wait()
    }

    /// Read up to `buffer.len()` bytes at byte `offset` (selftest helper).
    pub(crate) fn read_at(
        handle: u64,
        offset: i64,
        buffer: &mut [u8],
    ) -> Result<IoResult, IoError> {
        read_at_kernel(handle, offset, buffer)
    }

    /// Write `buffer` at byte `offset` (selftest helper).
    pub(crate) fn write_at(handle: u64, offset: i64, buffer: &[u8]) -> Result<IoResult, IoError> {
        write_at_kernel(handle, offset, buffer)
    }

    /// Flush buffered writes (selftest helper).
    pub(crate) fn flush(handle: u64) -> Result<IoResult, IoError> {
        flush_kernel(handle)
    }

    /// Set file information `class` from `input` (selftest helper).
    pub(crate) fn set_information(
        handle: u64,
        class: u32,
        input: &[u8],
    ) -> Result<IoResult, IoError> {
        super::super::set_information_kernel(handle, class, input)
    }

    /// Give the file the parts `information` of `descriptor`, which is
    /// self-relative, by asking its file system (selftest helper).
    pub(crate) fn set_security(
        handle: u64,
        information: u32,
        descriptor: &[u8],
    ) -> Result<IoResult, IoError> {
        let parameters = [u64::from(information), descriptor.as_ptr() as u64, 0, 0];
        super::super::with_kernel_rq(|rq| {
            // SAFETY: the descriptor is borrowed until the request has been
            // waited for, here.
            unsafe {
                send(
                    handle,
                    nk_ntabi::io::IRP_MJ_SET_SECURITY,
                    |_| parameters,
                    rq,
                    Needs::All(0),
                    |_, _, _| Ok(()),
                )
            }
        })?
        .wait()
    }

    /// Query file information `class` into `output` (selftest helper).
    pub(crate) fn query_information(
        handle: u64,
        class: u32,
        output: &mut [u8],
    ) -> Result<IoResult, IoError> {
        super::super::query_information_kernel(handle, class, output)
    }

    /// Query volume information `class` into `output` (selftest helper).
    pub(crate) fn query_volume_information(
        handle: u64,
        class: u32,
        output: &mut [u8],
    ) -> Result<IoResult, IoError> {
        super::super::with_kernel_rq(|rq| {
            super::super::query_volume_information_as(rq, handle, class, IoBuffer::of_mut(output))
        })
    }

    /// Query directory entries into `output` (selftest helper).
    pub(crate) fn query_directory(
        handle: u64,
        class: u32,
        file_name: Option<&[u16]>,
        flags: u8,
        file_index: u32,
        output: &mut [u8],
    ) -> Result<IoResult, IoError> {
        super::super::with_kernel_rq(|rq| {
            // SAFETY: `output` is a valid kernel slice borrowed until return.
            unsafe {
                super::super::query_directory_as(
                    handle,
                    class,
                    file_name,
                    flags,
                    file_index,
                    Buffer::of_mut(output),
                    rq,
                )
            }
        })
    }

    /// Send a device control request and wait for it (selftest helper).
    pub(crate) fn device_control(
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
    pub(crate) unsafe fn device_control_start(
        handle: u64,
        code: u32,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<Pending, IoError> {
        // SAFETY: per the contract.
        unsafe { device_control_start_kernel(handle, code, input, output) }
    }

    /// Send a file-system control request and wait for it (selftest helper).
    pub(crate) fn fs_control(
        handle: u64,
        code: u32,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<IoResult, IoError> {
        let (input, output) = (Buffer::of(input), Buffer::of_mut(output));
        super::super::with_kernel_rq(|rq| {
            // SAFETY: the slices are borrowed until the request has been waited for, here.
            unsafe { control(handle, IRP_MJ_FILE_SYSTEM_CONTROL, code, input, output, rq) }
        })?
        .wait()
    }

    /// Send a control request on behalf of user mode and wait for it (selftest helper).
    pub(crate) fn user_control(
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
pub(crate) use selftest_ops::*;
