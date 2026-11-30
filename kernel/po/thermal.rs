//! Thermal cooling requests (`PoCreateThermalRequest`,
//! `PoDeleteThermalRequest`, `PoGetThermalRequestSupport`,
//! `PoSetThermalActiveCooling`, `PoSetThermalPassiveCooling`; `acpi.sys`).
//!
//! Queries the target device stack for `GUID_THERMAL_COOLING_INTERFACE` via
//! `IRP_MN_QUERY_INTERFACE` and dispatches active/passive cooling state changes
//! through the device's own interface routines when present.

#![allow(non_snake_case)]

use crate::ke::seh::{self, Guard};
use crate::ob::object;
use crate::pnp::query;
use alloc::boxed::Box;
use core::ffi::c_void;
use nk_ntabi::ex::GUID;
use nk_ntabi::io::DEVICE_OBJECT;
use nk_ntabi::pnp::{IRP_MN_QUERY_INTERFACE, query_interface_parameters};
use nk_ntabi::status::{
    NTSTATUS, STATUS_INVALID_PARAMETER, STATUS_NOT_SUPPORTED, STATUS_SUCCESS, nt_success,
};

/// `GUID_THERMAL_COOLING_INTERFACE`: `{ECBE493A-0908-4E21-98E9-2B9E70371A49}` (`wdmguid.h`).
const GUID_THERMAL_COOLING_INTERFACE: GUID = GUID {
    Data1: 0xECBE_493A,
    Data2: 0x0908,
    Data3: 0x4E21,
    Data4: [0x98, 0xE9, 0x2B, 0x9E, 0x70, 0x37, 0x1A, 0x49],
};

/// `THERMAL_COOLING_INTERFACE` (`wdm.h`): standard `INTERFACE` header (32 bytes)
/// followed by `Flags` (4 bytes + pad), `ActiveCooling`, and `PassiveCooling`.
#[repr(C)]
#[derive(Clone, Copy)]
struct ThermalCoolingInterface {
    size: u16,
    version: u16,
    context: *mut c_void,
    interface_reference: *mut c_void,
    interface_dereference: *mut c_void,
    flags: u32,
    _pad: u32,
    active_cooling: *mut c_void,
    passive_cooling: *mut c_void,
}

const _: () = {
    assert!(core::mem::size_of::<ThermalCoolingInterface>() == 0x38);
};

/// `PoThermalRequestTypeActive = 0`, `PoThermalRequestTypePassive = 1`.
const THERMAL_REQUEST_ACTIVE: u32 = 0;
const THERMAL_REQUEST_PASSIVE: u32 = 1;

struct ThermalRequest {
    target: *mut DEVICE_OBJECT,
    iface: Option<ThermalCoolingInterface>,
}

/// [`PoCreateThermalRequest`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-pocreatethermalrequest):
/// create a thermal request object targeting `target_device_object`, querying
/// its `GUID_THERMAL_COOLING_INTERFACE` via `IRP_MN_QUERY_INTERFACE`.
///
/// # Safety
/// `thermal_request` is null or writable; `target_device_object` is null or a
/// live `DEVICE_OBJECT`.
pub unsafe extern "C" fn PoCreateThermalRequest(
    thermal_request: *mut *mut c_void,
    target_device_object: *mut DEVICE_OBJECT,
    _policy_device_object: *mut DEVICE_OBJECT,
    _context: *mut c_void,
    _flags: u32,
) -> NTSTATUS {
    if thermal_request.is_null() || target_device_object.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller supplied a live `DEVICE_OBJECT`.
    unsafe { object::ObfReferenceObject(target_device_object.cast()) };

    let mut iface = ThermalCoolingInterface {
        size: core::mem::size_of::<ThermalCoolingInterface>() as u16,
        version: 1,
        context: core::ptr::null_mut(),
        interface_reference: core::ptr::null_mut(),
        interface_dereference: core::ptr::null_mut(),
        flags: 0,
        _pad: 0,
        active_cooling: core::ptr::null_mut(),
        passive_cooling: core::ptr::null_mut(),
    };
    let guid = GUID_THERMAL_COOLING_INTERFACE;
    let params = query_interface_parameters(
        (&raw const guid).addr() as u64,
        iface.size,
        iface.version,
        (&raw mut iface).addr() as u64,
        0,
    );
    // SAFETY: `target_device_object` is referenced; `guid` and `iface` are
    // stack-allocated for the synchronous PnP IRP.
    let (status, _) = unsafe { query::pnp(target_device_object, IRP_MN_QUERY_INTERFACE, params) };
    let acquired = nt_success(status).then_some(iface);

    let req = Box::into_raw(Box::new(ThermalRequest {
        target: target_device_object,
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
pub unsafe extern "C" fn PoDeleteThermalRequest(thermal_request: *mut c_void) {
    if thermal_request.is_null() {
        return;
    }
    // SAFETY: allocated by `Box::into_raw` in `PoCreateThermalRequest`.
    let req = unsafe { Box::from_raw(thermal_request.cast::<ThermalRequest>()) };
    if let Some(iface) = req.iface
        && !iface.interface_dereference.is_null()
    {
        // SAFETY: `InterfaceDereference(Context)` per WDM interface contract.
        unsafe {
            seh::call(
                iface.interface_dereference.addr(),
                [iface.context.addr(), 0, 0, 0],
                &Guard::Nothing,
            );
        }
    }
    // SAFETY: balanced against `ObfReferenceObject` in `PoCreateThermalRequest`.
    unsafe { object::ObfDereferenceObject(req.target.cast()) };
}

/// [`PoGetThermalRequestSupport`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-pogetthermalrequestsupport):
/// whether `thermal_request`'s target exposes active (`0`) or passive (`1`)
/// cooling callbacks.
///
/// # Safety
/// `thermal_request` is null or a live request from `PoCreateThermalRequest`.
pub unsafe extern "C" fn PoGetThermalRequestSupport(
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
        THERMAL_REQUEST_ACTIVE => !iface.active_cooling.is_null(),
        THERMAL_REQUEST_PASSIVE => !iface.passive_cooling.is_null(),
        _ => false,
    };
    u8::from(supported)
}

/// [`PoSetThermalActiveCooling`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-posetthermalactivecooling):
/// engage or disengage active cooling on `thermal_request`'s device.
///
/// # Safety
/// `thermal_request` is null or a live request from `PoCreateThermalRequest`.
pub unsafe extern "C" fn PoSetThermalActiveCooling(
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
    if iface.active_cooling.is_null() {
        return STATUS_NOT_SUPPORTED;
    }
    // SAFETY: `DEVICE_ACTIVE_COOLING(Context, Engaged)` per WDM contract.
    unsafe {
        seh::call(
            iface.active_cooling.addr(),
            [iface.context.addr(), usize::from(engaged != 0), 0, 0],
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
pub unsafe extern "C" fn PoSetThermalPassiveCooling(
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
    if iface.passive_cooling.is_null() {
        return STATUS_NOT_SUPPORTED;
    }
    // SAFETY: `DEVICE_PASSIVE_COOLING(Context, Percentage)` per WDM contract.
    unsafe {
        seh::call(
            iface.passive_cooling.addr(),
            [iface.context.addr(), usize::from(throttle), 0, 0],
            &Guard::Nothing,
        );
    }
    STATUS_SUCCESS
}
