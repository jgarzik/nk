//! Requests a driver has the I/O manager build for it, to send to
//! another driver and wait for:
//! [`IoBuildSynchronousFsdRequest`], [`IoBuildDeviceIoControlRequest`],
//! and [`IoSynchronousCallDriver`], which sends any request and waits;
//! and [`IoBuildAsynchronousFsdRequest`], which the caller completes
//! itself.
//!
//! A built request is the I/O manager's unless a completion routine of
//! the caller's keeps it: when it has completed all the
//! way up, final completion hands the results to the caller's buffers
//! and status block, frees the IRP with its system buffer and its MDL,
//! and sets the caller's event (`irp::finish`). The caller never frees
//! it. Windows does that part in the thread that built the request, by
//! an APC; NK does it wherever the request was completed.
//!
//! The caller's buffers are kernel memory and are passed the way the
//! device or the control code asks for: copied through a system buffer,
//! described by an MDL with its pages locked, or handed over as they
//! are.

#![allow(non_snake_case)]

use super::device::{DevPtr, IoMethod};
use super::irp::{DrvIrp, FreshIrp};
use super::{TAG_IO_BUFFER, irp, mdl};
use crate::kcore::{self, seh::Guard};
use crate::memory::pool::{self, PoolBox};
use crate::object::object::Opaque;
use core::ffi::c_void;
use core::sync::atomic::{AtomicI32, Ordering};
use nk_ntabi::io::*;
use nk_ntabi::status::*;

const TAG_SYNC_CALL: u32 = u32::from_le_bytes(*b"IoSc");

/// A new IRP for `device`'s stack, in the name of the calling thread,
/// with the priority hint the pinned kernel gives a built request.
fn new_request(device: &DevPtr<'_>) -> Option<FreshIrp> {
    let req = FreshIrp::try_new(device.stack_size())?;
    let view = req.as_view();
    view.bind_current_thread();
    view.set_flags(IRP_PRIORITY_HINT_NORMAL);
    Some(req)
}

/// Give `request` a system buffer of `len` bytes holding the first
/// `copy` bytes of `from`. `false` without memory.
///
/// # Safety
/// `from` is null (when `copy == 0`) or readable for `copy` bytes (`copy <= len`).
unsafe fn buffered(request: &DrvIrp<'_>, len: usize, from: *const u8, copy: usize) -> bool {
    let Ok(mut block) = pool::PoolBlock::try_alloc_zeroed(len, TAG_IO_BUFFER) else {
        return false;
    };
    if copy > 0 && !from.is_null() {
        // SAFETY: caller guarantees `from` is readable for `copy <= len` bytes and does not overlap `block`.
        unsafe { core::ptr::copy_nonoverlapping(from, block.as_mut_ptr(), copy) };
    }
    // SAFETY: `block` is freshly allocated for `len` bytes and owned by `request`.
    unsafe { request.set_system_buffer(block.into_raw().cast()) };
    true
}

/// Describe `len` bytes at `buffer` by an MDL of `request`'s and lock
/// the pages for `operation`. `false` without memory, or if the buffer
/// is not all there: Windows catches the exception the probe raises.
///
/// # Safety
/// `buffer` is valid kernel memory for `len` bytes until completion.
unsafe fn direct(request: &DrvIrp<'_>, buffer: *mut c_void, len: u32, operation: u32) -> bool {
    let described = mdl::allocate_mdl(buffer as usize, len, false, Some(request));
    if described.is_null() {
        return false;
    }
    // SAFETY: per the contract; `described` is a fresh MDL over `buffer..buffer + len`.
    unsafe {
        mdl::probe_and_lock(
            described,
            crate::syscall::capture::PreviousMode::Kernel,
            operation,
        )
        .is_ok()
    }
}

/// A read, write, flush, shutdown, power or Plug and Play request of
/// `major` for `device`'s stack, with its buffer set up: what the two
/// FSD builders share. Null without memory, or if a direct-I/O device's
/// buffer cannot be locked.
///
/// As in the pinned kernel, a flush, a shutdown, a power and a Plug and
/// Play request get no buffer; every other gets `buffer` the way the
/// device asks for (`DO_BUFFERED_IO`, `DO_DIRECT_IO`, neither), `length`
/// as its transfer length and, if `starting_offset` is given, what it
/// points to as its byte offset.
///
/// # Safety
/// `device` is a live device object; `buffer` is kernel memory valid
/// for `length` bytes until the request completes, as is
/// `status_block`; `starting_offset` is null or readable.
unsafe fn fsd_request(
    major: u32,
    device: *mut DEVICE_OBJECT,
    buffer: *mut c_void,
    length: u32,
    starting_offset: *const i64,
    status_block: *mut IO_STATUS_BLOCK,
) -> *mut IRP {
    let Ok(major_fn) = u8::try_from(major) else {
        return core::ptr::null_mut();
    };
    // SAFETY: `device` is a live `DEVICE_OBJECT` supplied by the export caller.
    let dev = unsafe { DevPtr::from_raw(device) };
    let Some(request) = new_request(&dev) else {
        return core::ptr::null_mut();
    };
    let view = request.as_view();
    let location = view
        .next_location()
        .expect("fresh FSD IRP has a stack location");
    location.set_major_function(major_fn);
    if !fsd_request_has_no_buffer(major) {
        let write = major == u32::from(IRP_MJ_WRITE);
        let built = match dev.io_method() {
            IoMethod::Buffered => {
                let copy = if write { length as usize } else { 0 };
                view.or_flags(IRP_BUFFERED_IO | IRP_DEALLOCATE_BUFFER);
                if !write {
                    // Results are copied back to the caller's buffer.
                    view.or_flags(IRP_INPUT_OPERATION);
                    // SAFETY: caller guarantees `buffer` stays live until completion.
                    unsafe { view.set_user_buffer(buffer) };
                    request.set_requestor_room(length as usize);
                }
                // SAFETY: caller guarantees `buffer` is valid for `copy` bytes when `copy > 0`.
                length == 0 || unsafe { buffered(&view, length as usize, buffer.cast(), copy) }
            }
            IoMethod::Direct => {
                // A read writes the pages; anything else reads them.
                let operation = if major == u32::from(IRP_MJ_READ) {
                    IO_WRITE_ACCESS
                } else {
                    IO_READ_ACCESS
                };
                // SAFETY: caller guarantees `buffer` is kernel memory for `length` bytes.
                unsafe { direct(&view, buffer, length, operation) }
            }
            IoMethod::Neither => {
                // SAFETY: caller guarantees `buffer` stays live until completion.
                unsafe { view.set_user_buffer(buffer) };
                true
            }
        };
        if !built {
            return core::ptr::null_mut();
        }
        // `Parameters.Read` and `Parameters.Write` are laid out alike.
        let offset = if starting_offset.is_null() {
            0
        } else {
            // SAFETY: caller guarantees non-null `starting_offset` is readable.
            unsafe { starting_offset.read_unaligned() }
        };
        location.set_parameters(rw_parameters(length, offset));
    }
    // SAFETY: caller guarantees `status_block` stays live until completion.
    unsafe { view.set_user_iosb(status_block) };
    request.into_raw()
}

/// [`IoBuildSynchronousFsdRequest`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iobuildsynchronousfsdrequest):
/// a request of `major` for `device`'s stack ([`fsd_request`]), which
/// the caller sends with `IoCallDriver` and waits for on `event`.
///
/// # Safety
/// As [`fsd_request`]; `event` is valid until the request completes.
pub(crate) unsafe extern "C" fn IoBuildSynchronousFsdRequest(
    major: u32,
    device: *mut DEVICE_OBJECT,
    buffer: *mut c_void,
    length: u32,
    starting_offset: *const i64,
    event: *mut KEVENT,
    status_block: *mut IO_STATUS_BLOCK,
) -> *mut IRP {
    // SAFETY: caller guarantees `device`, `buffer`, `starting_offset`, and `status_block` are valid.
    let request =
        unsafe { fsd_request(major, device, buffer, length, starting_offset, status_block) };
    // SAFETY: `request` is null or the freshly built `IRP` from `fsd_request`.
    if let Some(view) = unsafe { DrvIrp::try_from_driver(request) } {
        // SAFETY: caller guarantees `event` stays valid until the request completes.
        unsafe { view.set_user_event(event) };
    }
    request
}

/// [`IoBuildAsynchronousFsdRequest`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iobuildasynchronousfsdrequest):
/// [`IoBuildSynchronousFsdRequest`] with no event. A caller whose
/// completion routine keeps the request (`STATUS_MORE_PROCESSING_REQUIRED`)
/// frees it, unlocking and freeing its MDL first, as `partmgr.sys` does
/// after each sector it reads; one that lets it complete has final
/// completion free it.
///
/// # Safety
/// As [`fsd_request`].
pub(crate) unsafe extern "C" fn IoBuildAsynchronousFsdRequest(
    major: u32,
    device: *mut DEVICE_OBJECT,
    buffer: *mut c_void,
    length: u32,
    starting_offset: *const i64,
    status_block: *mut IO_STATUS_BLOCK,
) -> *mut IRP {
    // SAFETY: per the contract.
    unsafe { fsd_request(major, device, buffer, length, starting_offset, status_block) }
}

/// [`IoBuildDeviceIoControlRequest`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iobuilddeviceiocontrolrequest):
/// a device control request, or an internal one, for `device`'s stack,
/// with its buffers set up as the control code's method asks, as
/// Microsoft documents them. Null without memory, or if a direct
/// method's buffer cannot be locked.
///
/// Build an IOCTL or internal-IOCTL IRP for `dev`.
///
/// # Safety
/// `input`, `output`, `event`, and `status_block` are valid kernel memory for
/// their lengths until the request completes.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn build_device_ioctl_request(
    code: u32,
    dev: &DevPtr<'_>,
    input: *mut c_void,
    input_len: u32,
    output: *mut c_void,
    output_len: u32,
    internal: bool,
    event: *mut KEVENT,
    status_block: *mut IO_STATUS_BLOCK,
) -> *mut IRP {
    let Some(request) = new_request(dev) else {
        return core::ptr::null_mut();
    };
    let view = request.as_view();
    let location = view
        .next_location()
        .expect("fresh IOCTL IRP has a stack location");
    location.set_major_function(if internal {
        IRP_MJ_INTERNAL_DEVICE_CONTROL
    } else {
        IRP_MJ_DEVICE_CONTROL
    });
    location.set_parameters(ioctl_parameters(output_len, input_len, code, 0));
    let copied = if input.is_null() {
        0
    } else {
        input_len as usize
    };
    let built = match code & 3 {
        METHOD_BUFFERED => {
            if input_len == 0 && output_len == 0 {
                true
            } else {
                // One system buffer serves both directions.
                view.or_flags(IRP_BUFFERED_IO | IRP_DEALLOCATE_BUFFER);
                // SAFETY: caller guarantees `output` stays live until completion.
                unsafe { view.set_user_buffer(output) };
                if !output.is_null() {
                    view.or_flags(IRP_INPUT_OPERATION);
                    request.set_requestor_room(output_len as usize);
                }
                let len = input_len.max(output_len) as usize;
                // SAFETY: caller guarantees `input` is readable for `copied` bytes.
                unsafe { buffered(&view, len, input.cast(), copied) }
            }
        }
        method @ (METHOD_IN_DIRECT | METHOD_OUT_DIRECT) => {
            let operation = if method == METHOD_IN_DIRECT {
                IO_READ_ACCESS
            } else {
                IO_WRITE_ACCESS
            };
            let input_ready = input.is_null() || {
                view.or_flags(IRP_BUFFERED_IO | IRP_DEALLOCATE_BUFFER);
                // SAFETY: caller guarantees `input` is readable for `copied` bytes.
                input_len == 0 || unsafe { buffered(&view, copied, input.cast(), copied) }
            };
            // SAFETY: caller guarantees `output` is valid for `output_len` bytes until completion.
            input_ready
                && (output.is_null() || unsafe { direct(&view, output, output_len, operation) })
        }
        _ => {
            // METHOD_NEITHER: both addresses as they are.
            // SAFETY: caller guarantees `output` stays live until completion.
            unsafe { view.set_user_buffer(output) };
            location.set_param(3, input.addr() as u64);
            true
        }
    };
    if !built {
        return core::ptr::null_mut();
    }
    // SAFETY: caller guarantees `status_block` stays live until completion.
    unsafe { view.set_user_iosb(status_block) };
    // SAFETY: caller guarantees `event` stays live until completion.
    unsafe { view.set_user_event(event) };
    request.into_raw()
}

/// # Safety
/// `device` is a live device object; the buffers are kernel memory
/// valid for their lengths until the request completes, as are `event`
/// and `status_block`.
#[deprecated(
    note = "NT export shim; interior code must call `io::build::build_device_ioctl_request`"
)]
pub(crate) unsafe extern "C" fn IoBuildDeviceIoControlRequest(
    code: u32,
    device: *mut DEVICE_OBJECT,
    input: *mut c_void,
    input_len: u32,
    output: *mut c_void,
    output_len: u32,
    internal: u8,
    event: *mut KEVENT,
    status_block: *mut IO_STATUS_BLOCK,
) -> *mut IRP {
    // SAFETY: per the contract.
    let dev = unsafe { DevPtr::from_raw(device) };
    // SAFETY: per the contract.
    unsafe {
        build_device_ioctl_request(
            code,
            &dev,
            input,
            input_len,
            output,
            output_len,
            internal != 0,
            event,
            status_block,
        )
    }
}

/// The completion routine of [`IoSynchronousCallDriver`]: tell the
/// sender, and keep the request for it.
///
/// # Safety
/// Called as a completion routine whose context is the sender's event.
unsafe extern "C" fn sent(_: *mut DEVICE_OBJECT, _: *mut IRP, event: *mut c_void) -> NTSTATUS {
    // SAFETY: per the contract; the sender waits for the event before
    // it lets go of it.
    unsafe { kcore::wait::set_event_raw(event.cast(), 0) };
    STATUS_MORE_PROCESSING_REQUIRED
}

/// Typed interior entry point for [`IoSynchronousCallDriver`] and
/// [`irp::IoForwardIrpSynchronously`]: sends `req` to `device` using a
/// pool-backed `PoolBox<Opaque<KEVENT>>` completion event so SEH unwind through
/// the lower driver never leaves a dangling stack event in the in-flight IRP.
pub(super) fn synchronous_call(device: &DevPtr<'_>, req: &DrvIrp<'_>) -> NTSTATUS {
    let location = req
        .next_location()
        .expect("IoSynchronousCallDriver IRP has a next stack location");
    let Ok(ev_box) = PoolBox::try_new(TAG_SYNC_CALL, Opaque::<KEVENT>::zeroed()) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let done = Opaque::as_ptr(&*ev_box);
    let ev_raw = ev_box.into_raw();
    // SAFETY: `done` points to uninitialized zeroed `KEVENT` storage inside `ev_raw`.
    unsafe { kcore::wait::init_event_raw(done, crate::kcore::EventKind::Notification, false) };
    // SAFETY: `done` stays pinned at a fixed pool address until completion is observed
    // (or remains leaked if `call_driver` unwinds via SEH).
    unsafe {
        location.set_completion_routine(
            crate::kcore::seh::DriverFn::some(sent),
            done.cast(),
            SL_INVOKE_ON_SUCCESS | SL_INVOKE_ON_ERROR | SL_INVOKE_ON_CANCEL,
        );
    }
    // SAFETY: `device` and `req` are live and the next stack location is initialized above.
    let status = unsafe { irp::call_driver(device.as_ptr(), req.as_ptr(), &Guard::Nothing) };
    // Wait until `sent` has signalled `done` even if a buggy lower driver
    // returned non-pending before completing, so `ev_box` is never freed while
    // `sent` may still fire.
    let needs_wait = status == STATUS_PENDING || {
        // SAFETY: `done` stays live in pool until reclaimed below.
        unsafe { kcore::wait::read_state_event_raw(done) == 0 }
    };
    if needs_wait {
        // SAFETY: `done` stays live in pool until `sent` signals it and this wait finishes.
        unsafe { kcore::wait::wait(Some(done.cast()), None) };
    }
    // SAFETY: `sent` has signalled `done` so no concurrent reference to `ev_raw` remains.
    drop(unsafe { PoolBox::from_raw(ev_raw) });
    if status == STATUS_PENDING {
        req.status()
    } else {
        status
    }
}

/// [`IoSynchronousCallDriver`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iosynchronouscalldriver):
/// send `request` to `device` and wait until the drivers below are done
/// with it. The request comes back to the caller uncompleted, as from a
/// completion routine that answers `STATUS_MORE_PROCESSING_REQUIRED`:
/// it is the caller's to complete or free. Returns the status the
/// request was completed with if it was pended, and what the dispatch
/// routine returned if not, as the pinned kernel does.
///
/// # Safety
/// As `IoCallDriver`; the caller has set no completion routine in the
/// next stack location, and is at an IRQL where it may wait.
pub(crate) unsafe extern "C" fn IoSynchronousCallDriver(
    device: *mut DEVICE_OBJECT,
    request: *mut IRP,
) -> NTSTATUS {
    // SAFETY: caller guarantees `device` is a live `DEVICE_OBJECT`.
    let dev = unsafe { DevPtr::from_raw(device) };
    // SAFETY: caller guarantees `request` is a live `IRP`.
    let req = unsafe { DrvIrp::from_driver(request) };
    synchronous_call(&dev, &req)
}

/// [`IoSetMasterIrpStatus`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iosetmasterirpstatus):
/// fold the status one part of a split request completed with into the
/// master request's (`nk_ntabi::io::master_irp_status`). Parts complete
/// on any processor: the status is replaced in one atomic step.
///
/// # Safety
/// `master` is a live IRP.
pub(crate) unsafe extern "C" fn IoSetMasterIrpStatus(master: *mut IRP, status: NTSTATUS) {
    // SAFETY: caller guarantees `master` is a live `IRP`.
    let master_view = unsafe { DrvIrp::from_driver(master) };
    // SAFETY: `master` is live and its status word is only ever written whole.
    let word = unsafe { AtomicI32::from_ptr(master_view.status_ptr()) };
    let mut current = word.load(Ordering::Acquire);
    while let Some(new) = master_irp_status(current, status) {
        match word.compare_exchange_weak(current, new, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return,
            Err(seen) => current = seen,
        }
    }
}
