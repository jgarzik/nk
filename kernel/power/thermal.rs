//! Thermal cooling requests (`PoCreateThermalRequest`,
//! `PoDeleteThermalRequest`, `PoGetThermalRequestSupport`,
//! `PoSetThermalActiveCooling`, `PoSetThermalPassiveCooling`; `acpi.sys`).
//!
//! Queries the target device stack for `GUID_THERMAL_COOLING_INTERFACE` via
//! `IRP_MN_QUERY_INTERFACE` and dispatches active/passive cooling state changes
//! through the device's own interface routines when present.

#![allow(non_snake_case)]

use crate::kcore::seh::{self, Guard};
use crate::object::object;
use crate::pnp::query;
use alloc::boxed::Box;
use core::ffi::c_void;
use nk_ntabi::io::DEVICE_OBJECT;
use nk_ntabi::pnp::{IRP_MN_QUERY_INTERFACE, query_interface_parameters};
use nk_ntabi::po::{GUID_THERMAL_COOLING_INTERFACE, THERMAL_COOLING_INTERFACE};
use nk_ntabi::status::{
    NTSTATUS, STATUS_INVALID_PARAMETER, STATUS_NOT_SUPPORTED, STATUS_SUCCESS, nt_success,
};

/// `PoThermalRequestTypeActive = 0`, `PoThermalRequestTypePassive = 1`.
const THERMAL_REQUEST_ACTIVE: u32 = 0;
const THERMAL_REQUEST_PASSIVE: u32 = 1;

struct ThermalRequest {
    target: *mut DEVICE_OBJECT,
    iface: Option<THERMAL_COOLING_INTERFACE>,
}

/// [`PoCreateThermalRequest`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-pocreatethermalrequest):
/// create a thermal request object targeting `target_device_object`, querying
/// its `GUID_THERMAL_COOLING_INTERFACE` via `IRP_MN_QUERY_INTERFACE`.
///
/// # Safety
/// `thermal_request` is null or writable; `target_device_object` is null or a
/// live `DEVICE_OBJECT`.
pub(crate) unsafe extern "C" fn PoCreateThermalRequest(
    thermal_request: *mut *mut c_void,
    target_device_object: *mut DEVICE_OBJECT,
    _policy_device_object: *mut DEVICE_OBJECT,
    _context: *mut c_void,
    _flags: u32,
) -> NTSTATUS {
    if thermal_request.is_null() || target_device_object.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller supplied a live `DEVICE_OBJECT`; `target_pdo` owns the
    // OB reference transferred into `ThermalRequest` below.
    let target_pdo = unsafe { crate::pnp::node::Pdo::reference(target_device_object) };

    let mut iface = THERMAL_COOLING_INTERFACE {
        Size: u16::try_from(core::mem::size_of::<THERMAL_COOLING_INTERFACE>()).unwrap_or(u16::MAX),
        Version: 1,
        Context: core::ptr::null_mut(),
        InterfaceReference: core::ptr::null_mut(),
        InterfaceDereference: core::ptr::null_mut(),
        Flags: 0,
        _pad: 0,
        ActiveCooling: core::ptr::null_mut(),
        PassiveCooling: core::ptr::null_mut(),
    };
    let guid = GUID_THERMAL_COOLING_INTERFACE;
    let params = query_interface_parameters(
        (&raw const guid).addr() as u64,
        iface.Size,
        iface.Version,
        (&raw mut iface).addr() as u64,
        0,
    );
    // SAFETY: `target_pdo` owns a live OB reference; `guid` and `iface` are
    // stack-allocated for the synchronous PnP IRP.
    let (status, _) = unsafe { query::pnp(&target_pdo, IRP_MN_QUERY_INTERFACE, params) };
    let acquired = nt_success(status).then_some(iface);

    let req = Box::into_raw(Box::new(ThermalRequest {
        target: target_pdo.into_raw(),
        iface: acquired,
    }));
    // SAFETY: checked non-null.
    unsafe { thermal_request.write_unaligned(req.cast()) };
    STATUS_SUCCESS
}

/// [`PoDeleteThermalRequest`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-podeletethermalrequest):
/// release a thermal request created by [`PoCreateThermalRequest`].
///
/// # Safety
/// `thermal_request` is null or came from `PoCreateThermalRequest` and has not
/// been deleted yet.
pub(crate) unsafe extern "C" fn PoDeleteThermalRequest(thermal_request: *mut c_void) {
    if thermal_request.is_null() {
        return;
    }
    // SAFETY: allocated by `Box::into_raw` in `PoCreateThermalRequest`.
    // Unpack and free the `Box` before the SEH-guarded driver call so an
    // unwinding `InterfaceDereference` cannot leak it, and cover the target
    // device reference with `seh::drop_on_unwind`.
    let ThermalRequest { target, iface } =
        *unsafe { Box::from_raw(thermal_request.cast::<ThermalRequest>()) };
    // SAFETY: balanced against `ObfReferenceObject` in `PoCreateThermalRequest`.
    let target_ref = unsafe { object::ObRef::<DEVICE_OBJECT>::adopt_typed(target) };
    if let Some(iface) = iface
        && !iface.InterfaceDereference.is_null()
    {
        seh::drop_on_unwind(target_ref, |_| {
            // SAFETY: `InterfaceDereference(Context)` per WDM interface contract.
            unsafe {
                seh::call(
                    iface.InterfaceDereference.addr(),
                    [iface.Context.addr(), 0, 0, 0],
                    &Guard::Nothing,
                );
            }
        });
    } else {
        drop(target_ref);
    }
}

/// [`PoGetThermalRequestSupport`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-pogetthermalrequestsupport):
/// whether `thermal_request`'s target exposes active (`0`) or passive (`1`)
/// cooling callbacks.
///
/// # Safety
/// `thermal_request` is null or a live request from `PoCreateThermalRequest`.
pub(crate) unsafe extern "C" fn PoGetThermalRequestSupport(
    thermal_request: *mut c_void,
    request_type: u32,
) -> u8 {
    if thermal_request.is_null() {
        return 0;
    }
    // SAFETY: per the contract.
    let req = unsafe { &*thermal_request.cast::<ThermalRequest>() };
    let Some(iface) = req.iface else {
        return 0;
    };
    let supported = match request_type {
        THERMAL_REQUEST_ACTIVE => !iface.ActiveCooling.is_null(),
        THERMAL_REQUEST_PASSIVE => !iface.PassiveCooling.is_null(),
        _ => false,
    };
    u8::from(supported)
}

/// [`PoSetThermalActiveCooling`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-posetthermalactivecooling):
/// engage or disengage active cooling on `thermal_request`'s device.
///
/// # Safety
/// `thermal_request` is null or a live request from `PoCreateThermalRequest`.
pub(crate) unsafe extern "C" fn PoSetThermalActiveCooling(
    thermal_request: *mut c_void,
    engaged: u8,
) -> NTSTATUS {
    if thermal_request.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let req = unsafe { &*thermal_request.cast::<ThermalRequest>() };
    let Some(iface) = req.iface else {
        return STATUS_NOT_SUPPORTED;
    };
    if iface.ActiveCooling.is_null() {
        return STATUS_NOT_SUPPORTED;
    }
    // SAFETY: `DEVICE_ACTIVE_COOLING(Context, Engaged)` per WDM contract.
    unsafe {
        seh::call(
            iface.ActiveCooling.addr(),
            [iface.Context.addr(), usize::from(engaged != 0), 0, 0],
            &Guard::Nothing,
        );
    }
    STATUS_SUCCESS
}

/// [`PoSetThermalPassiveCooling`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-posetthermalpassivecooling):
/// set passive cooling throttle (`0..=100`) on `thermal_request`'s device.
///
/// # Safety
/// `thermal_request` is null or a live request from `PoCreateThermalRequest`.
pub(crate) unsafe extern "C" fn PoSetThermalPassiveCooling(
    thermal_request: *mut c_void,
    throttle: u8,
) -> NTSTATUS {
    if thermal_request.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let req = unsafe { &*thermal_request.cast::<ThermalRequest>() };
    let Some(iface) = req.iface else {
        return STATUS_NOT_SUPPORTED;
    };
    if iface.PassiveCooling.is_null() {
        return STATUS_NOT_SUPPORTED;
    }
    // SAFETY: `DEVICE_PASSIVE_COOLING(Context, Percentage)` per WDM contract.
    unsafe {
        seh::call(
            iface.PassiveCooling.addr(),
            [iface.Context.addr(), usize::from(throttle), 0, 0],
            &Guard::Nothing,
        );
    }
    STATUS_SUCCESS
}
