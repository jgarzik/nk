//! Requests the kernel itself sends to a device stack and waits for:
//! what the Plug and Play manager asks of a device's drivers.
//!
//! [`send_synchronous`] is NK's own (Windows' counterpart is the
//! unexported `IopSynchronousCall`): no driver calls it.

use super::device::{self, DevPtr};
use super::irp::{FreshIrp, SyncSendOpts};
use crate::kcore::irql;
use alloc::boxed::Box;
use alloc::vec::Vec;
use nk_ntabi::io::*;
use nk_ntabi::status::*;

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
/// stack as it is then.
///
/// # Safety
/// `device` is a live device object, and `parameters` names nothing
/// that goes away before the request has completed. The caller is at
/// `PASSIVE_LEVEL`.
pub(crate) unsafe fn send_synchronous(
    device: *mut DEVICE_OBJECT,
    major: u8,
    minor: u8,
    parameters: [u64; 4],
    start: Option<(NTSTATUS, usize)>,
) -> (NTSTATUS, usize) {
    irql::expect_passive("sending a request to a device stack and waiting for it");
    // SAFETY: caller guarantees `device` is a live `DEVICE_OBJECT`.
    let dev = unsafe { DevPtr::from_raw(device) };
    let held = device::attached_device_ref(&dev);
    let top_dev = DevPtr::from_ref(&held);
    let Some(req) = FreshIrp::try_new(top_dev.stack_size()) else {
        return (STATUS_INSUFFICIENT_RESOURCES, 0);
    };
    let view = req.as_view();
    let init_status = if let Some((status, _)) = start {
        Some(status)
    } else if matches!(major, IRP_MJ_PNP | IRP_MJ_POWER) {
        Some(STATUS_NOT_SUPPORTED)
    } else {
        None
    };
    if let Some(st) = init_status {
        view.set_status(st);
    }
    if let Some((_, info)) = start {
        view.set_information(info);
    }
    let location = req
        .next_location()
        .expect("fresh synchronous IRP has a stack location");
    location.set_major_function(major);
    location.set_minor_function(minor);
    location.set_parameters(parameters);
    // `top_dev` borrows `held`; keep a copy of the raw pointer for dispatch
    // while transferring `held` ownership into `SyncWait`.
    let top_ptr = top_dev.as_ptr();
    // SAFETY: `top_ptr` is kept alive by `held` while `target` is in scope.
    let target = unsafe { DevPtr::from_raw(top_ptr) };
    // SAFETY: `target` is live (pinned by `held` inside `SyncSendOpts`); `parameters`
    // stay valid until the wait below completes.
    let wait = match unsafe { req.send_sync(&target, SyncSendOpts::kernel(Some(held))) } {
        Ok(w) => w,
        Err(st) => return (st, 0),
    };
    // Wait for completion without prematurely failing slow devices (matching
    // Windows PnP semantics). For `IRP_MN_START_DEVICE`, log a diagnostic
    // heartbeat every 30 seconds while continuing to wait so hangs remain
    // visible without leaking the IRP or failing slow hardware/TCG boots.
    let outcome = if major == IRP_MJ_PNP && minor == nk_ntabi::pnp::IRP_MN_START_DEVICE {
        wait.wait_with_heartbeat(&dev)
    } else {
        wait.wait_outcome()
    };
    (outcome.iosb_status, outcome.information)
}

/// Build a synchronous `METHOD_BUFFERED` `IRP_MJ_DEVICE_CONTROL` request with
/// `code`, `input`, and a heap-owned output buffer of `output_len` bytes, send
/// it either to the top of `device`'s stack (`use_attached = true`) or directly
/// to `device` (`use_attached = false`), and wait for completion.
///
/// The completion state and output buffer live in pool/heap until completion is
/// observed so an SEH unwind through the target driver can never dangle a stack
/// frame.
pub(super) fn ioctl_to_device(
    device: &DevPtr<'_>,
    use_attached: bool,
    code: u32,
    input: &[u8],
    output_len: usize,
) -> (NTSTATUS, usize, Vec<u8>) {
    irql::expect_passive("sending a synchronous device control request");
    debug_assert_eq!(
        code & 3,
        METHOD_BUFFERED,
        "ioctl_to_device supports METHOD_BUFFERED control codes only"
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
    let held = use_attached.then(|| device::attached_device_ref(device));
    let target_ptr = held.as_ref().map_or(device.as_ptr(), |r| r.as_ptr());
    // SAFETY: `target_ptr` is either `device` or the freshly referenced top of stack.
    let target_dev = unsafe { DevPtr::from_raw(target_ptr) };
    let Some(req) = FreshIrp::try_new(target_dev.stack_size()) else {
        return (STATUS_INSUFFICIENT_RESOURCES, 0, Vec::new());
    };
    let view = req.as_view();
    view.set_flags(IRP_PRIORITY_HINT_NORMAL);
    let location = req
        .next_location()
        .expect("fresh synchronous IOCTL IRP has a stack location");
    location.set_major_function(IRP_MJ_DEVICE_CONTROL);
    location.set_parameters(ioctl_parameters(out_len, in_len, code, 0));
    let buf_len = input.len().max(output_len);
    if buf_len != 0 {
        let system = req.alloc_system_buffer(buf_len);
        if system.is_null() {
            return (STATUS_INSUFFICIENT_RESOURCES, 0, Vec::new());
        }
        if !input.is_empty() {
            // SAFETY: `system` is freshly allocated for `buf_len >= input.len()` bytes and does not overlap `input`.
            unsafe { core::ptr::copy_nonoverlapping(input.as_ptr(), system, input.len()) };
        }
        // SAFETY: `system` is freshly allocated and owned by `req`.
        unsafe { view.set_system_buffer(system.cast()) };
        view.or_flags(IRP_BUFFERED_IO | IRP_DEALLOCATE_BUFFER);
    }
    let out_raw = Box::into_raw(out_vec.into_boxed_slice());
    if output_len != 0 {
        view.or_flags(IRP_INPUT_OPERATION);
        // SAFETY: `out_raw` stays pinned on the heap until `wait_outcome` returns
        // (or remains leaked if `call_driver` unwinds via SEH).
        unsafe { view.set_user_buffer(out_raw.cast::<u8>().cast()) };
        req.set_requestor_room(output_len);
    }
    // SAFETY: `target_dev` is live (pinned by `held` if attached), and `out_raw`
    // stays pinned at a fixed heap address until `wait_outcome` returns.
    let wait = match unsafe { req.send_sync(&target_dev, SyncSendOpts::kernel(held)) } {
        Ok(w) => w,
        Err(st) => {
            // SAFETY: `req` was never sent; reclaim `out_raw`.
            drop(unsafe { Box::from_raw(out_raw) });
            return (st, 0, Vec::new());
        }
    };
    let outcome = wait.wait_outcome();
    // SAFETY: completion has finished and the IRP is freed; reclaim `out_raw`.
    let output = unsafe { Box::from_raw(out_raw).into_vec() };
    (outcome.iosb_status, outcome.information, output)
}

/// Build a synchronous `METHOD_BUFFERED` `IRP_MJ_DEVICE_CONTROL` request with
/// `code`, `input`, and a heap-owned output buffer of `output_len` bytes, send
/// it to the top of `device`'s stack, and wait for completion.
///
/// # Safety
/// `device` is a live device object. Caller is at `PASSIVE_LEVEL`.
pub(crate) unsafe fn ioctl_synchronous(
    device: *mut DEVICE_OBJECT,
    code: u32,
    input: &[u8],
    output_len: usize,
) -> (NTSTATUS, usize, Vec<u8>) {
    // SAFETY: caller guarantees `device` is a live `DEVICE_OBJECT`.
    let dev = unsafe { DevPtr::from_raw(device) };
    ioctl_to_device(&dev, true, code, input, output_len)
}
