//! Requests the kernel itself sends to a device stack and waits for:
//! what the Plug and Play manager asks of a device's drivers.
//!
//! [`send_synchronous`] is NK's own (Windows' counterpart is the
//! unexported `IopSynchronousCall`): no driver calls it.

use super::{build, device, irp};
use crate::ke::seh::Guard;
use crate::ke::{self, irql};
use crate::mm::pool::PoolBox;
use crate::ob::object::{ObRef, Opaque};
use alloc::boxed::Box;
use alloc::vec::Vec;
use nk_ntabi::io::*;
use nk_ntabi::status::*;

const TAG_STACK_WAIT: u32 = u32::from_le_bytes(*b"IoSw");

/// Where a request's results go, and what is set when they are there.
/// Pool-allocated inside `Opaque`: if the dispatch routine is unwound the
/// request is still its driver's, and what the request points to must stay.
#[repr(C)]
struct Waiting {
    status_block: IO_STATUS_BLOCK,
    done: KEVENT,
}

impl Waiting {
    fn try_new_raw() -> Option<*mut Opaque<Self>> {
        // SAFETY: an all-zero `KEVENT` is initialized immediately before use.
        let done: KEVENT = unsafe { core::mem::zeroed() };
        let bx = PoolBox::try_new(
            TAG_STACK_WAIT,
            Opaque::new(Self {
                status_block: IO_STATUS_BLOCK {
                    Status: STATUS_PENDING,
                    Information: 0,
                },
                done,
            }),
        )
        .ok()?;
        let raw = bx.into_raw();
        // SAFETY: `raw` is a fresh `Opaque<Waiting>` block owned exclusively here.
        unsafe {
            ke::wait::init_event_raw(
                &raw mut (*(*raw).as_ptr()).done,
                crate::ke::EventKind::Notification,
                false,
            );
        }
        Some(raw)
    }
}

/// Build a request of `major` and `minor` with `parameters` (and optional
/// starting `(status, information)`), send it to the top of the stack `device`
/// is in, and wait for it. Returns the status the request completed with and
/// its `IoStatus.Information`, which for a query is often a pointer to what the
/// driver allocated.
///
/// A Plug and Play or a power request starts out with the status
/// `STATUS_NOT_SUPPORTED` (unless overridden by `start`), as Windows requires
/// of whoever sends one: a driver that does not handle the request passes it on
/// or completes it unchanged, and that status coming back says nobody handled
/// it. Every other request starts out with zero.
///
/// The request is the kernel's, in the name of the calling thread, for
/// kernel mode, and has no file object. The top of the stack is found
/// and referenced once: the IRP has a location for each device of the
/// stack as it is then. A driver that returns other than
/// `STATUS_PENDING` without completing the request may still hold it:
/// the request, and the reference to the top of the stack, are left
/// to it, the breach is reported (`NK-VERIFY`), and the status the
/// driver returned is the answer.
///
/// # Safety
/// `device` is a live device object, and `parameters` names nothing
/// that goes away before the request has completed. The caller is at
/// `PASSIVE_LEVEL`.
pub unsafe fn send_synchronous(
    device: *mut DEVICE_OBJECT,
    major: u8,
    minor: u8,
    parameters: [u64; 4],
    start: Option<(NTSTATUS, usize)>,
) -> (NTSTATUS, usize) {
    irql::expect_passive("sending a request to a device stack and waiting for it");
    let Some(waiting_raw) = Waiting::try_new_raw() else {
        return (STATUS_INSUFFICIENT_RESOURCES, 0);
    };
    // SAFETY: per the contract.
    let held = unsafe {
        ObRef::<DEVICE_OBJECT>::adopt_typed(device::IoGetAttachedDeviceReference(device))
    };
    let top_dev = device::DevPtr::from_ref(&held);
    let top = top_dev.as_ptr();
    let request = irp::alloc(top_dev.stack_size());
    // SAFETY: `request` is null or a fresh IRP from `irp::alloc`.
    let Some(req) = (unsafe { irp::DrvIrp::try_from_driver(request) }) else {
        // SAFETY: `waiting_raw` was just created and never published.
        drop(unsafe { PoolBox::from_raw(waiting_raw) });
        return (STATUS_INSUFFICIENT_RESOURCES, 0);
    };
    let init_status = if let Some((status, _)) = start {
        Some(status)
    } else if matches!(major, IRP_MJ_PNP | IRP_MJ_POWER) {
        Some(STATUS_NOT_SUPPORTED)
    } else {
        None
    };
    let init_info = start.map(|(_, info)| info);
    req.set_requestor_mode(crate::svc::capture::PreviousMode::Kernel);
    req.bind_current_thread();
    if let Some(st) = init_status {
        req.set_status(st);
    }
    if let Some(info) = init_info {
        req.set_information(info);
    }
    let location = req
        .next_location()
        .expect("fresh synchronous IRP has a stack location");
    location.set_major_function(major);
    location.set_minor_function(minor);
    location.set_parameters(parameters);
    // SAFETY: `request` is a fresh IRP; the pool-backed `Opaque<Waiting>` block
    // stays at a fixed address until the request has been seen to complete.
    let (waiting, returned, completed_early) = unsafe {
        let waiting = (*waiting_raw).as_ptr();
        req.set_user_iosb(&raw mut (*waiting).status_block);
        req.set_user_event(&raw mut (*waiting).done);
        irp::requestor_keeps(request);
        // Nothing is owed if the routine is unwound: the request and
        // what it points to are left as they are.
        let returned = irp::call_driver(top, request, &Guard::Nothing);
        let completed_early = returned != STATUS_PENDING
            && ke::wait::read_state_event_raw(&raw mut (*waiting).done) == 0;
        (waiting, returned, completed_early)
    };
    if completed_early {
        crate::kd::verify(format_args!(
            "a driver returned {:#010x} for a request (major {major:#x}, minor {minor:#x}) \
             it had not completed",
            returned as u32
        ));
        // The driver may still pass the request down or complete
        // it: the stack it names stays referenced, and the block
        // its completion writes stays where it is.
        held.into_typed_raw();
        return (returned, 0);
    }
    // Wait for completion without prematurely failing slow devices (matching
    // Windows PnP semantics). For `IRP_MN_START_DEVICE`, log a diagnostic
    // heartbeat every 30 seconds while continuing to wait so hangs remain
    // visible without leaking the IRP or failing slow hardware/TCG boots.
    if major == IRP_MJ_PNP && minor == nk_ntabi::pnp::IRP_MN_START_DEVICE {
        let mut waited_secs = 0u64;
        // SAFETY: `waiting` stays live until the completion event signals.
        while unsafe { ke::wait::wait(Some((&raw mut (*waiting).done).cast()), Some(-300_000_000)) }
            == STATUS_TIMEOUT as u32
        {
            waited_secs += 30;
            kprintln!(
                "pnp: START_DEVICE still waiting after {waited_secs}s for device {device:p} (top={top:p})"
            );
        }
    } else {
        // SAFETY: `waiting` stays live until the completion event signals.
        let _ = unsafe { ke::wait::wait(Some((&raw mut (*waiting).done).cast()), None) };
    }
    // SAFETY: the IRP has completed and `waiting_raw` is exclusively owned again.
    let result = unsafe {
        irp::free(request);
        let r = (&raw const (*waiting).status_block).read();
        drop(PoolBox::from_raw(waiting_raw));
        r
    };
    (result.Status, result.Information)
}

/// Build a synchronous `METHOD_BUFFERED` `IRP_MJ_DEVICE_CONTROL` request with
/// `code`, `input`, and a heap-owned output buffer of `output_len` bytes, send
/// it to the top of `device`'s stack, and wait for completion.
///
/// The `KEVENT`, `IO_STATUS_BLOCK`, and output buffer all live on the heap via
/// raw pointers until completion is observed: if a driver unwinds or returns a
/// non-pending status without completing the IRP, those allocations stay alive
/// so a late completion can never write into a discarded stack frame.
///
/// # Safety
/// `device` is a live device object. Caller is at `PASSIVE_LEVEL`.
pub unsafe fn ioctl_synchronous(
    device: *mut DEVICE_OBJECT,
    code: u32,
    input: &[u8],
    output_len: usize,
) -> (NTSTATUS, usize, Vec<u8>) {
    irql::expect_passive("sending a synchronous device control request");
    debug_assert_eq!(
        code & 3,
        METHOD_BUFFERED,
        "ioctl_synchronous supports METHOD_BUFFERED control codes only"
    );
    if code & 3 != METHOD_BUFFERED {
        return (STATUS_INVALID_PARAMETER, 0, Vec::new());
    }
    let (Ok(in_len), Ok(out_len)) = (u32::try_from(input.len()), u32::try_from(output_len)) else {
        return (STATUS_INVALID_PARAMETER, 0, Vec::new());
    };
    let mut out_vec = Vec::new();
    if out_vec.try_reserve_exact(output_len).is_err() {
        return (STATUS_INSUFFICIENT_RESOURCES, 0, Vec::new());
    }
    out_vec.resize(output_len, 0);
    let Some(waiting_raw) = Waiting::try_new_raw() else {
        return (STATUS_INSUFFICIENT_RESOURCES, 0, Vec::new());
    };
    let out_raw = Box::into_raw(out_vec.into_boxed_slice());
    let out_ptr = if output_len == 0 {
        core::ptr::null_mut()
    } else {
        out_raw.cast::<u8>().cast()
    };
    let in_ptr = if input.is_empty() {
        core::ptr::null_mut()
    } else {
        input.as_ptr().cast_mut().cast()
    };
    // SAFETY: `device` is a live device object per caller contract; the pool
    // `Opaque<Waiting>` and output slice stay pinned at fixed heap addresses
    // until completion is observed (or remain leaked if the driver unwinds or
    // fails to complete the IRP).
    let (held, waiting, returned, completed_early) = unsafe {
        let held =
            ObRef::<DEVICE_OBJECT>::adopt_typed(device::IoGetAttachedDeviceReference(device));
        let top = held.as_ptr();
        let waiting = (*waiting_raw).as_ptr();
        // `METHOD_BUFFERED` copies `input` into the IRP's system buffer before
        // returning, so no pointer to `input` escapes into the IRP.
        let request = build::IoBuildDeviceIoControlRequest(
            code,
            top,
            in_ptr,
            in_len,
            out_ptr,
            out_len,
            0,
            &raw mut (*waiting).done,
            &raw mut (*waiting).status_block,
        );
        if request.is_null() {
            drop(PoolBox::from_raw(waiting_raw));
            drop(Box::from_raw(out_raw));
            return (STATUS_INSUFFICIENT_RESOURCES, 0, Vec::new());
        }
        let returned = irp::call_driver(top, request, &Guard::Nothing);
        let completed_early = returned != STATUS_PENDING
            && ke::wait::read_state_event_raw(&raw mut (*waiting).done) == 0;
        (held, waiting, returned, completed_early)
    };
    if completed_early {
        crate::kd::verify(format_args!(
            "a driver returned {:#010x} for synchronous IOCTL {code:#010x} \
             it had not completed",
            returned as u32
        ));
        // Leave `waiting_raw`, `out_raw`, and `held` allocated in case the
        // driver completes the IRP later.
        held.into_typed_raw();
        return (returned, 0, Vec::new());
    }
    // SAFETY: `waiting` stays live until completion; after `done` signals,
    // `IoBuildDeviceIoControlRequest` has already freed the IRP.
    let (result, output) = unsafe {
        let _ = ke::wait::wait(Some((&raw mut (*waiting).done).cast()), None);
        let r = (&raw const (*waiting).status_block).read();
        drop(PoolBox::from_raw(waiting_raw));
        (r, Box::from_raw(out_raw).into_vec())
    };
    (result.Status, result.Information, output)
}
