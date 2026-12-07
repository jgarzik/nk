//! The power requests a driver asks the power manager to make, and the
//! power state a driver records for its device.
//!
//! A request made here is built as the pinned kernel builds one
//! (`PopRequestPowerIrp`, `PopAllocateIrp`): an IRP with one stack
//! location more than the stack is deep. The topmost location is the
//! power manager's own and holds its record of the request; the
//! location below it carries the request and the power manager's
//! completion routine, which calls the driver's completion function,
//! sends the device's next request and frees the IRP.

use super::{POWER, dope, existing_dope, has_device_node};
use crate::io::{device, irp};
use crate::kcore::seh::{self, Guard};
use crate::memory::pool::PoolBox;
use crate::object::object::ObRef;
use core::ffi::c_void;
use nk_ntabi::io::*;
use nk_ntabi::pnp::*;
use nk_ntabi::status::*;
use nk_power::request::{Kind, kind};

/// Pool tag of the record of a request.
const TAG_REQUEST: u32 = u32::from_le_bytes(*b"PoIr");

/// Immutable completion dispatch metadata copied out of [`Request`] without
/// forming a shared borrow over the whole struct while `system_wake` may be
/// mutated under [`POWER`].
#[derive(Clone, Copy)]
struct DispatchInfo {
    /// The device the driver named, which its completion function is told.
    device: *mut DEVICE_OBJECT,
    minor: u8,
    state: u32,
    completion: usize,
    context: usize,
}

/// The power manager's record of a request it made for a driver.
struct Request {
    irp: *mut IRP,
    /// Immutable dispatch and completion fields (written once at allocation).
    info: DispatchInfo,
    /// The bottom and the top of the stack that device is in, each
    /// held by an owned OB reference until the request has completed.
    base: ObRef<DEVICE_OBJECT>,
    top: ObRef<DEVICE_OBJECT>,
    /// Whether a driver has marked the request, a wait-wake, as having
    /// woken the system (`PoSetSystemWake`). Accessed exclusively under [`POWER`].
    system_wake: bool,
}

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
    let top_raw = unsafe { device::IoGetAttachedDeviceReference(device) };
    // SAFETY: `top_raw` carries the +1 OB reference returned above.
    let top_ref = unsafe { ObRef::<DEVICE_OBJECT>::adopt_typed(top_raw) };
    // SAFETY: `device` is a live `DEVICE_OBJECT` supplied by the caller.
    let base_raw = unsafe { device::IoGetDeviceAttachmentBaseRef(device) };
    // SAFETY: `base_raw` carries the +1 OB reference returned above.
    let base_ref = unsafe { ObRef::<DEVICE_OBJECT>::adopt_typed(base_raw) };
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

/// RAII teardown for a completing power request: even if the driver's
/// `REQUEST_POWER_COMPLETE` callback unwinds via SEH, `Drop` unlinks the
/// record from `POWER.requests`, advances the device's `turns` queue, reclaims
/// and frees the IRP and `PoolBox<Request>` (releasing `base`/`top` OB refs
/// outside `POWER`), and dispatches the next queued power IRP.
struct FinishPowerRequest {
    record: *mut Request,
    minor: u8,
    request: *mut IRP,
}

impl Drop for FinishPowerRequest {
    fn drop(&mut self) {
        let record_ptr = self.record;
        let record_addr = record_ptr.addr();
        let next = {
            let mut power = POWER.lock();
            power.requests.retain(|&live| live != record_addr);
            // `record_ptr` is now unlinked from `POWER.requests`; no concurrent
            // `with_wait_wake` can reach it, so borrowing `base` under `POWER` is sound.
            let base_slot = record_ptr
                .cast::<u8>()
                .wrapping_add(core::mem::offset_of!(Request, base))
                .cast::<ObRef<DEVICE_OBJECT>>();
            // SAFETY: `record_ptr` is uniquely owned after unlink above.
            let base_ref = unsafe { &*base_slot };
            let next = match kind(self.minor) {
                Some(Kind::InTurn) => {
                    let block = dope(&mut power, &device::DevPtr::from_ref(base_ref));
                    if block.is_null() {
                        None
                    } else {
                        // SAFETY: `block` is owned by `base`'s DOPE under `POWER`.
                        let next_irp = unsafe { (*block).turns.completed() };
                        next_irp.and_then(|irp_addr| {
                            power
                                .requests
                                .iter()
                                .map(|&live| live as *mut Request)
                                .find_map(|live| {
                                    // SAFETY: every record in `power.requests` is live under `POWER`.
                                    let req = unsafe { &*live };
                                    (req.irp.addr() == irp_addr)
                                        .then(|| (req.top.as_ptr(), req.irp))
                                })
                        })
                    }
                }
                _ => None,
            };
            if power.requests.is_empty() {
                // An empty list holds no memory.
                power.requests = alloc::vec::Vec::new();
            }
            next
        };
        // Reclaim `PoolBox<Request>` only after unlinking from `POWER.requests`,
        // then free the IRP and drop `record` (releasing OB refs outside `POWER`)
        // before calling into the next driver so an unwind cannot leak it.
        // SAFETY: `record_ptr` came from `PoolBox::<Request>::into_raw` and is now unlinked.
        let record = unsafe { PoolBox::<Request>::from_raw(record_ptr) };
        // SAFETY: `self.request` is the completed power IRP owned exclusively here.
        unsafe { irp::free(self.request) };
        drop(record);
        if let Some((next_top, next_irp)) = next {
            // As Windows: from the thread that completed the one before.
            // The next request's own references keep its stack alive.
            // SAFETY: `next_top` and `next_irp` are owned by the next queued `Request`.
            unsafe { irp::call_driver(next_top, next_irp, &Guard::Nothing) };
        }
    }
}

/// The power manager's completion routine: a request it made has come
/// back to the top of its stack. The driver's completion function is
/// called, in whatever thread and at whatever IRQL the request was
/// completed; then the device's next request is sent and this one is
/// freed.
///
/// # Safety
/// Called as the completion routine of a request `PoRequestPowerIrp`
/// made, with its record.
unsafe extern "C" fn completed(
    _device: *mut DEVICE_OBJECT,
    request: *mut IRP,
    context: *mut c_void,
) -> NTSTATUS {
    let record_ptr = context.cast::<Request>();
    let info_ptr = record_ptr
        .cast::<u8>()
        .wrapping_add(core::mem::offset_of!(Request, info))
        .cast::<DispatchInfo>();
    // SAFETY: `info` is written once before publication and never mutated;
    // reading only the `info` field avoids aliasing `system_wake` while the
    // record is still listed in `POWER.requests`.
    let info = unsafe { info_ptr.read() };
    let guard = FinishPowerRequest {
        record: record_ptr,
        minor: info.minor,
        request,
    };
    seh::drop_on_unwind(guard, |_| {
        if info.completion != 0 {
            let iosb_addr = request
                .cast::<u8>()
                .wrapping_add(core::mem::offset_of!(IRP, IoStatus))
                .addr();
            // SAFETY: `info.completion` is the driver's `REQUEST_POWER_COMPLETE`
            // callback. No lock is held; if it unwinds, `drop_on_unwind` runs
            // `FinishPowerRequest::drop` to advance `turns` and free resources.
            unsafe {
                seh::call(
                    info.completion,
                    [
                        info.device.addr(),
                        usize::from(info.minor),
                        info.state as usize,
                        info.context,
                        iosb_addr,
                    ],
                    &Guard::Nothing,
                );
            }
        }
    });
    STATUS_MORE_PROCESSING_REQUIRED
}

/// Run `f` on the power manager's record of `request_addr`, if it names
/// a wait-wake the power manager made that has not completed. The
/// address is only compared against live records under [`POWER`].
fn with_wait_wake<R>(request_addr: usize, f: impl FnOnce(&mut bool) -> R) -> Option<R> {
    let power = POWER.lock();
    for &live in &power.requests {
        let base = live as *mut u8;
        // Read `irp` and `info.minor` via raw field pointers rather than forming
        // `&mut Request`, since `completed()` may concurrently read `info` locklessly.
        let irp_ptr = base
            .wrapping_add(core::mem::offset_of!(Request, irp))
            .cast::<*mut IRP>();
        // SAFETY: `live` is present in `power.requests` under `POWER`.
        if unsafe { irp_ptr.read() }.addr() != request_addr {
            continue;
        }
        let minor_ptr = base
            .wrapping_add(
                core::mem::offset_of!(Request, info) + core::mem::offset_of!(DispatchInfo, minor),
            )
            .cast::<u8>();
        // SAFETY: `live` is present in `power.requests` under `POWER`.
        if unsafe { minor_ptr.read() } == IRP_MN_WAIT_WAKE {
            let wake_ptr = base
                .wrapping_add(core::mem::offset_of!(Request, system_wake))
                .cast::<bool>();
            // SAFETY: `system_wake` is accessed exclusively under `POWER`.
            return Some(f(unsafe { &mut *wake_ptr }));
        }
    }
    None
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

/// The flags of a device the pinned kernel accepts for the platform's
/// low-power idle state.
const DRIPS_DEFINED: u32 = 0x3F;

/// `PoDirectedDripsSetDeviceFlags` (exported, not documented): how a device is to be treated when
/// the platform is put into its low-power idle state. The flags are
/// recorded and never acted on: NK has no such state. Refused with
/// `STATUS_INVALID_PARAMETER`, as by the pinned kernel, for no device,
/// a device with no device node, or a flag beyond the six defined.
///
/// # Safety
/// `device` is null or a live device object.
pub(crate) unsafe extern "C" fn PoDirectedDripsSetDeviceFlags(
    device: *mut DEVICE_OBJECT,
    flags: u32,
) -> NTSTATUS {
    if device.is_null() || flags & !DRIPS_DEFINED != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `device` is a non-null live `DEVICE_OBJECT` supplied by the caller.
    let dev = unsafe { device::DevPtr::from_raw(device) };
    if !has_device_node(&dev) {
        return STATUS_INVALID_PARAMETER;
    }
    let mut power = POWER.lock();
    let block = dope(&mut power, &dev);
    if block.is_null() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    // SAFETY: `block` is owned by `device`'s DOPE under `POWER`.
    unsafe { (*block).drips_flags |= flags };
    STATUS_SUCCESS
}

/// What the pinned kernel's `PoDirectedDripsClearDeviceFlags` does,
/// which drivers reach through `ZwPowerInformation`: take `flags` back
/// from those recorded for `device`. Refused as
/// [`PoDirectedDripsSetDeviceFlags`] refuses.
///
/// # Safety
/// `device` is null or a live device object.
pub(crate) unsafe fn drips_clear_device_flags(device: *mut DEVICE_OBJECT, flags: u32) -> NTSTATUS {
    if device.is_null() || flags & !DRIPS_DEFINED != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `device` is a non-null live `DEVICE_OBJECT` supplied by the caller.
    let dev = unsafe { device::DevPtr::from_raw(device) };
    if !has_device_node(&dev) {
        return STATUS_INVALID_PARAMETER;
    }
    let power = POWER.lock();
    // A device with no block has no flags to take back.
    let block = existing_dope(&power, &dev);
    if !block.is_null() {
        // SAFETY: `block` is owned by `device`'s DOPE under `POWER`.
        unsafe { (*block).drips_flags &= !flags };
    }
    STATUS_SUCCESS
}

#[cfg(feature = "selftest")]
/// For the self-tests: how many requests made for drivers have not
/// completed, and the flags recorded for `device`.
///
/// # Safety
/// `device` is a live device object.
pub(crate) unsafe fn test_state(device: *mut DEVICE_OBJECT) -> (usize, u32) {
    let power = POWER.lock();
    // SAFETY: `device` is a live `DEVICE_OBJECT` supplied by the caller.
    let dev = unsafe { device::DevPtr::from_raw(device) };
    let block = existing_dope(&power, &dev);
    let flags = if block.is_null() {
        0
    } else {
        // SAFETY: `block` is owned by `device`'s DOPE under `POWER`.
        unsafe { (*block).drips_flags }
    };
    (power.requests.len(), flags)
}
