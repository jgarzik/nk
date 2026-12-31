//! The power requests a driver asks the power manager to make, and the
//! power state a driver records for its device.
//!
//! A power IRP (`PoRequestPowerIrp`, WDK `wdm.h`; `PopRequestPowerIrp` /
//! `PopAllocateIrp` in `ntkrnlmp.pdb`) is built with one extra stack
//! location above the target device's stack depth. The topmost location is the
//! power manager's own and holds its record of the request; the
//! location below it carries the request and the power manager's
//! completion routine, which calls the driver's completion function,
//! sends the device's next request and frees the IRP.

use super::{POWER, dope, existing_dope, has_device_node};
pub(super) use crate::io::{device, irp};
pub(super) use crate::kcore::seh::{self, Guard};
pub(super) use crate::lib::power::request::{Kind, kind};
pub(super) use crate::memory::pool::PoolBox;
pub(super) use crate::object::object::ObRef;
pub(super) use core::ffi::c_void;
use nk_ntabi::io::*;
use nk_ntabi::pnp::*;
use nk_ntabi::status::*;

/// Pool tag of the record of a request.
pub(super) const TAG_REQUEST: u32 = u32::from_le_bytes(*b"PoIr");

/// Immutable completion dispatch metadata copied out of [`Request`] without
/// forming a shared borrow over the whole struct while `system_wake` may be
/// mutated under [`POWER`].
#[derive(Clone, Copy)]
pub(super) struct DispatchInfo {
    /// The device the driver named, which its completion function is told.
    pub(super) device: *mut DEVICE_OBJECT,
    pub(super) minor: u8,
    pub(super) state: u32,
    pub(super) completion: usize,
    pub(super) context: usize,
}

/// The power manager's record of a request it made for a driver.
pub(super) struct Request {
    pub(super) irp: *mut IRP,
    /// Immutable dispatch and completion fields (written once at allocation).
    pub(super) info: DispatchInfo,
    /// The bottom and the top of the stack that device is in, each
    /// held by an owned OB reference until the request has completed.
    pub(super) base: ObRef<DEVICE_OBJECT>,
    pub(super) top: ObRef<DEVICE_OBJECT>,
    /// Whether a driver has marked the request, a wait-wake, as having
    /// woken the system (`PoSetSystemWake`). Accessed exclusively under [`POWER`].
    pub(super) system_wake: bool,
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
pub(super) unsafe extern "C" fn completed(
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
pub(super) fn with_wait_wake<R>(request_addr: usize, f: impl FnOnce(&mut bool) -> R) -> Option<R> {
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

/// Six defined directed-DRIPS device flags (`PoDirectedDrips*`, WDK
/// `wdm.h`; unmeasured kernel-only contract, `doc/BUGS.md`).
const DRIPS_DEFINED: u32 = 0x3F;

/// Record Directed DRIPS flags on `dev`.
pub(crate) fn drips_set_device_flags(dev: &device::DevPtr<'_>, flags: u32) -> NTSTATUS {
    if flags & !DRIPS_DEFINED != 0 || !has_device_node(dev) {
        return STATUS_INVALID_PARAMETER;
    }
    let mut power = POWER.lock();
    let block = dope(&mut power, dev);
    if block.is_null() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    // SAFETY: `block` is owned by `dev`'s DOPE under `POWER`.
    unsafe { (*block).drips_flags |= flags };
    STATUS_SUCCESS
}

/// Clear Directed DRIPS device flags (`PoDirectedDripsClearDeviceFlags`,
/// reached via `ZwPowerInformation`; driver-observed contract, see
/// `doc/BUGS.md`). Refused with the same checks as
/// [`PoDirectedDripsSetDeviceFlags`].
pub(crate) fn drips_clear_device_flags(dev: &device::DevPtr<'_>, flags: u32) -> NTSTATUS {
    if flags & !DRIPS_DEFINED != 0 || !has_device_node(dev) {
        return STATUS_INVALID_PARAMETER;
    }
    let power = POWER.lock();
    // A device with no block has no flags to take back.
    let block = existing_dope(&power, dev);
    if !block.is_null() {
        // SAFETY: `block` is owned by `dev`'s DOPE under `POWER`.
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
