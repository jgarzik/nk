//! WDK driver DDI exports extracted from `kernel/power/request.rs`.

#![allow(non_snake_case)]

use super::super::request::*;
use super::super::{POWER, dope, has_device_node};
use crate::io::{device, irp};
use crate::kcore::seh::{self, Guard};
use crate::memory::pool::PoolBox;
use core::ffi::c_void;
use nk_ntabi::io::*;
use nk_ntabi::pnp::*;
use nk_ntabi::status::*;
use nk_power::request::{Kind, kind};

/// [`PoRequestPowerIrp`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-porequestpowerirp):
/// make a power request and send it to the top of the stack `device`
/// is in: a wait-wake, or a query or a set of the device's power
/// state. Returns `STATUS_PENDING`: `completion`, if given, is called
/// with `context` when the request has completed, and the power
/// manager then frees the IRP.
///
/// A wait-wake is sent at once. A query or a set waits until the one
/// sent before it to the same stack has completed. A minor function
/// other than these three is refused with
/// `STATUS_INVALID_PARAMETER_2`, and a stack whose bottom device has no
/// device node with `STATUS_INVALID_DEVICE_REQUEST`, as the pinned
/// kernel refuses them.
///
/// Partial: NK runs no watchdog on a request, and no platform
/// extension is told of it.
///
/// # Safety
/// `device` is a live device object; `completion` is null or a
/// `REQUEST_POWER_COMPLETE`; `irp_out` is null or writable.
pub(crate) unsafe extern "C" fn PoRequestPowerIrp(
    device: *mut DEVICE_OBJECT,
    minor: u8,
    state: u32,
    completion: *mut c_void,
    context: *mut c_void,
    irp_out: *mut *mut IRP,
) -> NTSTATUS {
    if !irp_out.is_null() {
        // SAFETY: `irp_out` is a non-null caller-supplied writable pointer.
        unsafe { irp_out.write(core::ptr::null_mut()) };
    }
    let Some(kind) = kind(minor) else {
        return STATUS_INVALID_PARAMETER_2;
    };
    // Given up automatically on early return, or moved into `Request` once allocated.
    // SAFETY: `device` is a live `DEVICE_OBJECT` supplied by the caller.
    let dev = unsafe { device::DevPtr::from_raw(device) };
    let top_ref = device::attached_device_ref(&dev);
    let base_ref = device::attachment_base_ref(&dev);
    let top = top_ref.as_ptr();
    if !has_device_node(&device::DevPtr::from_ref(&base_ref)) {
        return STATUS_INVALID_DEVICE_REQUEST;
    }
    let top_stack_size = device::DevPtr::from_ref(&top_ref).stack_size();
    let Some(fresh_irp) = irp::FreshIrp::try_new(top_stack_size + 1) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let request_ptr = fresh_irp.as_view().as_ptr();
    let Ok(mut record_box) = PoolBox::try_new(
        TAG_REQUEST,
        Request {
            irp: request_ptr,
            info: DispatchInfo {
                device,
                minor,
                state,
                completion: completion.addr(),
                context: context.addr(),
            },
            base: base_ref,
            top: top_ref,
            system_wake: false,
        },
    ) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let record_ptr = record_box.as_mut_ptr();
    let view = fresh_irp.as_view();
    view.set_status(STATUS_NOT_SUPPORTED);
    // The topmost location is the power manager's.
    if let Some(own) = view.step_to_next_location() {
        // SAFETY: `record_ptr` stays alive until `completed` reclaims `PoolBox<Request>`
        // (or until `record_box` and `fresh_irp` drop on failure before dispatch).
        unsafe { own.set_completion_routine(seh::DriverFn::NULL, record_ptr.cast(), 0) };
    }
    if let Some(location) = view.next_location() {
        location.set_major_function(IRP_MJ_POWER);
        location.set_minor_function(minor);
        location.set_parameters(match kind {
            Kind::WaitWake => wait_wake_parameters(state),
            Kind::InTurn => power_parameters(0, POWER_STATE_TYPE_DEVICE, state, POWER_ACTION_NONE),
        });
        // SAFETY: `record_ptr` stays alive until `completed` reclaims `PoolBox<Request>`.
        unsafe {
            location.set_completion_routine(
                seh::DriverFn::some(completed),
                record_ptr.cast(),
                SL_INVOKE_ON_SUCCESS | SL_INVOKE_ON_ERROR | SL_INVOKE_ON_CANCEL,
            );
        }
    }
    // Before the request is sent or queued: it may complete, and be freed, at once.
    if !irp_out.is_null() {
        // SAFETY: `irp_out` is a non-null caller-supplied writable pointer.
        unsafe { irp_out.write(request_ptr) };
    }
    let send = {
        let mut power = POWER.lock();
        if power.requests.try_reserve(1).is_err() {
            None
        } else {
            let send = match kind {
                Kind::WaitWake => Some(true),
                Kind::InTurn => {
                    let block = dope(&mut power, &device::DevPtr::from_ref(&record_box.base));
                    if block.is_null() {
                        None
                    } else {
                        // SAFETY: `block` is owned by `base`'s DOPE under `POWER`.
                        unsafe { (*block).turns.asked(request_ptr.addr()) }
                            .ok()
                            .map(|now| now.is_some())
                    }
                }
            };
            if send.is_some() {
                power.requests.push(record_ptr.addr());
            }
            send
        }
    };
    let Some(send_now) = send else {
        if !irp_out.is_null() {
            // SAFETY: `irp_out` is a non-null caller-supplied writable pointer.
            unsafe { irp_out.write(core::ptr::null_mut()) };
        }
        // `record_box` (including `base`/`top` OB refs) and `fresh_irp` drop automatically.
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    // Hand ownership of both `Request` and the `IRP` over to `completed`.
    let _ = record_box.into_raw();
    let request = fresh_irp.into_raw();
    if send_now {
        // Nothing is owed if the dispatch routine is unwound:
        // the request is its driver's.
        // SAFETY: `top` and `request` are kept live by the disarmed `Request` record.
        unsafe { irp::call_driver(top, request, &Guard::Nothing) };
    }
    STATUS_PENDING
}

/// [`PoSetSystemWake`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-posetsystemwake):
/// mark a wait-wake request as one that woke the system. A request
/// that is not a wait-wake is left alone, as on Windows; so is one the
/// power manager did not make, which has no such mark (Windows reads
/// the mark out of whatever such an IRP's topmost location holds).
pub(crate) extern "C" fn PoSetSystemWake(request: *mut IRP) {
    with_wait_wake(request.addr(), |mark| *mark = true);
}

/// [`PoSetSystemWakeDevice`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-posetsystemwakedevice):
/// record that `device` contributed to waking the system. NK remains in S0
/// continuously, so no wake source tracking is needed.
pub(crate) extern "C" fn PoSetSystemWakeDevice(_device: *mut DEVICE_OBJECT) {}

/// [`PoGetSystemWake`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-pogetsystemwake):
/// whether a wait-wake request has been marked as one that woke the
/// system. `FALSE` for any other request.
pub(crate) extern "C" fn PoGetSystemWake(request: *mut IRP) -> u8 {
    u8::from(with_wait_wake(request.addr(), |mark| *mark).unwrap_or(false))
}

/// [`PoSetPowerState`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-posetpowerstate):
/// record the power state a driver reports for its device, and return
/// the one recorded before. The record is the device object's own
/// (`PowerFlags`, `nk_power::state`); nobody is told, as nobody is by the
/// pinned kernel's.
///
/// # Safety
/// `device` is a live device object.
pub(crate) unsafe extern "C" fn PoSetPowerState(
    device: *mut DEVICE_OBJECT,
    state_type: u32,
    state: u32,
) -> u32 {
    let _power = POWER.lock();
    // SAFETY: `device` is a live `DEVICE_OBJECT` supplied by the caller.
    let ext = unsafe { (*device).DeviceObjectExtension };
    let flags = ext
        .cast::<u8>()
        .wrapping_add(core::mem::offset_of!(DEVOBJ_EXTENSION, PowerFlags))
        .cast::<u32>();
    // SAFETY: `ext` is live and `PowerFlags` is read and written under `POWER`.
    let prev = unsafe { flags.read() };
    let (now, before) = nk_power::state::record(prev, state_type, state);
    // SAFETY: `ext` is live and `PowerFlags` is owned by `POWER`.
    unsafe { flags.write(now) };
    before
}

/// [`PoQueryWatchdogTime`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-poquerywatchdogtime):
/// how long the watchdog of the power request in progress for a device
/// has left. `FALSE`, and nothing written: NK runs no watchdog on a
/// power request, which is the pinned kernel's answer for a device
/// whose request has none.
pub(crate) extern "C" fn PoQueryWatchdogTime(_pdo: *mut DEVICE_OBJECT, _seconds: *mut u32) -> u8 {
    0
}

/// `PoDirectedDripsSetDeviceFlags` (exported, not documented): how a device is to be treated when
/// the platform is put into its low-power idle state. The flags are
/// recorded and never acted on: NK has no such state. Refused with
/// `STATUS_INVALID_PARAMETER`, as by the pinned kernel, for no device,
/// a device with no device node, or a flag beyond the six defined.
///
/// # Safety
/// `device` is null or a live device object.
#[deprecated(
    note = "NT export shim; interior code must call `power::request::drips_set_device_flags`"
)]
pub(crate) unsafe extern "C" fn PoDirectedDripsSetDeviceFlags(
    device: *mut DEVICE_OBJECT,
    flags: u32,
) -> NTSTATUS {
    if device.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `device` is a non-null live `DEVICE_OBJECT` supplied by the caller.
    let dev = unsafe { device::DevPtr::from_raw(device) };
    drips_set_device_flags(&dev, flags)
}
