//! WDK driver DDI exports extracted from `kernel/pnp/root.rs`.

#![allow(non_snake_case)]

use super::super::node::{self, Node, Pdo};
use super::super::registry::{self, REG_MULTI_SZ};
use super::super::root::*;
use crate::io::device;
use crate::lib::pnp::ids;
use alloc::format;
use alloc::vec::Vec;
use nk_ntabi::io::*;
use nk_ntabi::status::*;

/// [`IoReportDetectedDevice`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioreportdetecteddevice):
/// report a device `driver` detected itself: [`report_detected_device`]
/// under the driver's service name, the bus type naming the first
/// compatible identifier (none for `InterfaceTypeUndefined`, -1, as
/// `volmgr.sys` passes). The physical device object is returned in
/// `device`.
///
/// Partial: a report that names resources, or hands back a device the
/// driver reported at an earlier boot, stops the system by name: NK
/// keeps no reported devices from boot to boot, and no binary NK runs
/// reports resources.
///
/// # Safety
/// `driver` is a live driver object; `device` is readable and writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoReportDetectedDevice(
    driver: *mut nk_ntabi::io::DRIVER_OBJECT,
    bus_type: i32,
    _bus_number: u32,
    _slot_number: u32,
    resources: *mut core::ffi::c_void,
    requirements: *mut core::ffi::c_void,
    _resources_assigned: u8,
    device: *mut *mut DEVICE_OBJECT,
) -> NTSTATUS {
    let name_ptr = driver
        .cast::<u8>()
        .wrapping_add(core::mem::offset_of!(
            nk_ntabi::io::DRIVER_OBJECT,
            DriverName
        ))
        .cast();
    // SAFETY: `driver` is a live `DRIVER_OBJECT` whose `DriverName` stays valid.
    let name = unsafe { crate::rtl::copy_unicode(name_ptr) };
    let name = alloc::string::String::from_utf16_lossy(&name);
    let service: alloc::string::String = name.rsplit('\\').next().unwrap_or("").into();
    // SAFETY: `device` is a caller-supplied readable/writable pointer.
    let given = unsafe { device.read() };
    if !given.is_null() || !resources.is_null() || !requirements.is_null() {
        crate::debug::bugcheck(format_args!(
            "IoReportDetectedDevice: {service} reported a device with resources or one of an \
             earlier boot, which NK does not implement"
        ));
    }
    let interface = usize::try_from(bus_type)
        .ok()
        .and_then(|number| BUS_TYPES.get(number).copied());
    match report_detected_device(&service, interface) {
        Ok(pdo) => {
            // SAFETY: per the contract.
            unsafe { device.write(pdo) };
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

/// [`IoReportRootDevice`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioreportrootdevice):
/// create a root-enumerated PDO (`ROOT\<service>\0000`) for `driver` so PnP
/// will invoke the driver's `AddDevice` and `IRP_MN_START_DEVICE` once
/// `DriverEntry` completes and PnP settles.
///
/// Unlike [`IoReportDetectedDevice`], the PDO is NOT marked `reported` — it is
/// a normal root-enumerated device whose driver stack is built by PnP.
///
/// # Safety
/// `driver` is a live `DRIVER_OBJECT`.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoReportRootDevice(
    driver: *mut nk_ntabi::io::DRIVER_OBJECT,
) -> NTSTATUS {
    if driver.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let name_ptr = driver
        .cast::<u8>()
        .wrapping_add(core::mem::offset_of!(
            nk_ntabi::io::DRIVER_OBJECT,
            DriverName
        ))
        .cast();
    // SAFETY: `driver` is a live non-null `DRIVER_OBJECT` whose `DriverName` stays valid.
    let name = unsafe { crate::rtl::copy_unicode(name_ptr) };
    let name = alloc::string::String::from_utf16_lossy(&name);
    let service: alloc::string::String = name.rsplit('\\').next().unwrap_or("").into();
    if service.is_empty() {
        return STATUS_INVALID_PARAMETER;
    }
    let instance = format!("ROOT\\{service}\\0000");
    if node::by_instance(&instance).is_some() {
        return STATUS_SUCCESS;
    }
    let Some(pdo) = new_device() else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let device_id = format!("ROOT\\{service}");
    // SAFETY: fresh PDO created by PnpManager; take the tree's OB reference.
    let mut found = Node::new(unsafe { Pdo::reference(pdo) }, root() as usize, 1);
    found.instance = instance;
    found.reported = false;
    found.device_id = device_id.clone();
    found.hardware_ids = alloc::vec![device_id];
    let key = registry::enum_key(&found.instance);
    let hw_bytes: Vec<u8> = ids::to_multi_sz(&found.hardware_ids)
        .into_iter()
        .flat_map(u16::to_le_bytes)
        .collect();
    let written = crate::registry::write_path(&key, &[("HardwareID", REG_MULTI_SZ, &hw_bytes)]);
    if written.is_err() || adopt(found).is_none() {
        // SAFETY: never adopted.
        let dev = unsafe { device::DevPtr::from_raw(pdo) };
        device::delete_device(&dev);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    STATUS_SUCCESS
}
