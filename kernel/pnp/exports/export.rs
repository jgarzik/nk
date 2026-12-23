//! WDK driver DDI exports extracted from `kernel/pnp/export.rs`.

#![allow(non_snake_case)]

use super::super::export::*;
use super::super::node::{self};
use super::super::{engine, registry};
use alloc::format;
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_ntabi::io::DEVICE_OBJECT;
use nk_ntabi::pnp::{BUS_RELATIONS, CONFIGURATION_INFORMATION, DEVPROPKEY, SINGLE_BUS_RELATIONS};
use registry::DEVPROP_REGISTRY_TYPE;

/// [`IoInvalidateDeviceRelations`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioinvalidatedevicerelations):
/// the relations of `device`, a physical device object, have changed.
/// For `BusRelations` the device is asked for its children again, by a
/// worker thread, some time after this returns; callable at
/// `DISPATCH_LEVEL`. A device that is not started when its turn comes
/// is not asked: it is asked when it starts.
///
/// `SingleBusRelations` is the same for NK, which asks only the device
/// itself in either case (`volmgr.sys` passes it when a volume
/// arrives). The other relation types change nothing NK keeps:
/// ejection, power and removal relations are asked for when a device
/// is ejected, powered or removed, none of which NK does.
///
/// # Safety
/// `device` is a live device object.
pub(crate) unsafe extern "C" fn IoInvalidateDeviceRelations(
    device: *mut DEVICE_OBJECT,
    relation: u32,
) {
    // SAFETY: `device` is a live `DEVICE_OBJECT` supplied by the driver.
    unsafe { crate::io::device::check(device, "IoInvalidateDeviceRelations") };
    if relation == BUS_RELATIONS || relation == SINGLE_BUS_RELATIONS {
        // SAFETY: `device` passed validation above and is live.
        unsafe { engine::enumerate_later(device) };
    }
}

/// [`IoGetDeviceProperty`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdeviceproperty):
/// a property of the device whose physical device object is `device`.
/// `result_length` gets the property's size; a buffer too small for it
/// gets nothing (`STATUS_BUFFER_TOO_SMALL`).
///
/// - `STATUS_INVALID_DEVICE_REQUEST`: `device` is not a physical device
///   object the manager has a node for.
/// - `STATUS_INVALID_PARAMETER_2`: no such property, or the translated
///   boot configuration (`DevicePropertyBootConfigurationTranslated`),
///   which NK does not keep.
/// - `STATUS_OBJECT_NAME_NOT_FOUND`: the device has no value for it.
///
/// # Safety
/// `device` is a live device object; `buffer` is writable for
/// `buffer_length` bytes; `result_length` is writable.
pub(crate) unsafe extern "C" fn IoGetDeviceProperty(
    device: *mut DEVICE_OBJECT,
    which: u32,
    buffer_length: u32,
    buffer: *mut u8,
    result_length: *mut u32,
) -> NTSTATUS {
    // SAFETY: `result_length` is a caller-supplied writable output pointer.
    unsafe { result_length.write_unaligned(0) };
    if device.is_null() {
        return STATUS_INVALID_DEVICE_REQUEST;
    }
    // SAFETY: `device` is a non-null `DEVICE_OBJECT` supplied by the driver.
    unsafe { crate::io::device::check(device, "IoGetDeviceProperty") };
    let found = match node_of(device.addr()) {
        Ok(found) => found,
        Err(status) => return status,
    };
    if which > CONTAINER_ID || which == 4 {
        return STATUS_INVALID_PARAMETER_2;
    }
    let Some(value) = property(&found, which) else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    let value_len = u32::try_from(value.len()).unwrap_or(u32::MAX);
    // SAFETY: `result_length` is a caller-supplied writable output pointer.
    unsafe { result_length.write_unaligned(value_len) };
    if value.len() > buffer_length as usize {
        return STATUS_BUFFER_TOO_SMALL;
    }
    if !value.is_empty() {
        // SAFETY: `buffer` is writable for at least `buffer_length >= value.len()` bytes.
        unsafe { buffer.copy_from_nonoverlapping(value.as_ptr(), value.len()) };
    }
    STATUS_SUCCESS
}

/// [`IoOpenDeviceRegistryKey`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioopendeviceregistrykey):
/// a handle to a key of the device whose physical device object is
/// `device`: its `Device Parameters` key (`PLUGPLAY_REGKEY_DEVICE`),
/// made if it is not there, or its driver key under its class
/// (`PLUGPLAY_REGKEY_DRIVER`), which a device that was never installed
/// does not have (`STATUS_OBJECT_NAME_NOT_FOUND`).
///
/// NK has one hardware profile: with
/// `PLUGPLAY_REGKEY_CURRENT_HWPROFILE` the request stops the system
/// rather than open a key Windows would not.
///
/// # Safety
/// `device` is a live device object; `handle` is writable.
pub(crate) unsafe extern "C" fn IoOpenDeviceRegistryKey(
    device: *mut DEVICE_OBJECT,
    key_type: u32,
    desired_access: u32,
    handle: *mut nk_ntabi::ob::Handle,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { handle.write_unaligned(nk_ntabi::ob::Handle::NULL) };
    if device.is_null() {
        return STATUS_INVALID_DEVICE_REQUEST;
    }
    // SAFETY: per the contract.
    unsafe { crate::io::device::check(device, "IoOpenDeviceRegistryKey") };
    let found = match node_of(device.addr()) {
        Ok(found) => found,
        Err(status) => return status,
    };
    let control_set = "\\Registry\\Machine\\System\\CurrentControlSet";
    let path = match key_type {
        REGKEY_DEVICE => format!("{control_set}\\Enum\\{}\\Device Parameters", found.instance),
        REGKEY_DRIVER => {
            let key = registry::enum_key(&found.instance);
            match registry::string(&key, "Driver") {
                Some(driver) => format!("{control_set}\\Control\\Class\\{driver}"),
                None => return STATUS_OBJECT_NAME_NOT_FOUND,
            }
        }
        _ if key_type & REGKEY_CURRENT_HWPROFILE != 0 => crate::debug::bugcheck(format_args!(
            "IoOpenDeviceRegistryKey: NK has no hardware profiles (key type {key_type:#x} for {})",
            found.instance
        )),
        _ => return STATUS_INVALID_PARAMETER,
    };
    let name: Vec<u16> = path.encode_utf16().collect();
    match crate::registry::open_or_create_kernel_key(
        key_type == REGKEY_DEVICE,
        &name,
        desired_access,
    ) {
        Ok(h) => {
            // SAFETY: `handle` is the caller's writable output pointer.
            unsafe { handle.write(h) };
            STATUS_SUCCESS
        }
        Err(st) => st.as_raw(),
    }
}

/// [`IoInvalidateDeviceState`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioinvalidatedevicestate):
/// the state of the device whose physical device object is `device`
/// has changed. A started device is sent
/// `IRP_MN_QUERY_PNP_DEVICE_STATE` again, by a worker thread, and one
/// its drivers then call failed, disabled or removed is taken down;
/// for a device that is not started nothing is done, as on Windows.
///
/// Of the other state bits, NK acts on none: it does not rebalance
/// resources (`PNP_RESOURCE_REQUIREMENTS_CHANGED`) and has no user
/// interface to hide a device from.
///
/// Windows stops the system for a device that is not a physical
/// device object (`PNP_DETECTED_FATAL_ERROR`); so does NK.
///
/// # Safety
/// `device` is a live device object.
pub(crate) unsafe extern "C" fn IoInvalidateDeviceState(device: *mut DEVICE_OBJECT) {
    // SAFETY: per the contract.
    unsafe { crate::io::device::check(device, "IoInvalidateDeviceState") };
    if node::get(device as usize).is_none() {
        crate::debug::bugcheck(format_args!(
            "0x000000CA PNP_DETECTED_FATAL_ERROR: IoInvalidateDeviceState for {device:p}, \
             which is not a physical device object"
        ));
    }
    if crate::debug::trace_miss() {
        kprintln!("pnp-miss: IoInvalidateDeviceState({device:p})");
        crate::debug::dump_stack_trace("pnp-miss");
    }
    // SAFETY: `device` is a live physical device object validated above.
    unsafe { engine::requery_later(device) };
}

/// [`IoGetDeviceNumaNode`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdevicenumanode):
/// the NUMA node of the device whose physical device object is
/// `device`. NK records no node for a device, and Windows' answer for
/// such a device is node 0 on a machine with one node and
/// `STATUS_NOT_FOUND` on any other.
///
/// # Safety
/// `device` is null or a live device object; `node_number` is writable.
pub(crate) unsafe extern "C" fn IoGetDeviceNumaNode(
    device: *mut DEVICE_OBJECT,
    node_number: *mut u16,
) -> NTSTATUS {
    if device.is_null() || node::get(device as usize).is_none() {
        return STATUS_INVALID_PARAMETER;
    }
    if crate::kcore::smp::highest_node_number() != 0 {
        return STATUS_NOT_FOUND;
    }
    // SAFETY: per the contract.
    unsafe { node_number.write_unaligned(0) };
    STATUS_SUCCESS
}

/// [`IoSetDevicePropertyData`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iosetdevicepropertydata):
/// give the device whose physical device object is `device` the
/// property `key`, of type `kind`, or with `DEVPROP_TYPE_EMPTY` take
/// it away. The property is kept in the device's key; NK's registry is
/// never written out, so `PLUGPLAY_PROPERTY_PERSISTENT` changes
/// nothing.
///
/// The properties Windows computes from what it knows of a device (the
/// `DEVPKEY_Device_*` set) are not special here: one a driver sets is
/// kept like any other.
///
/// INFERRED: `STATUS_INVALID_DEVICE_REQUEST` for a device that is not
/// a physical device object, and `STATUS_INVALID_PARAMETER` for a
/// locale other than neutral, which the pinned kernel sends down an
/// error path NK did not follow to its status.
///
/// # Safety
/// `device` is a live device object; `key` points to a `DEVPROPKEY`;
/// `data` is readable for `size` bytes.
pub(crate) unsafe extern "C" fn IoSetDevicePropertyData(
    device: *mut DEVICE_OBJECT,
    key: *const DEVPROPKEY,
    lcid: u32,
    _flags: u32,
    kind: u32,
    size: u32,
    data: *const u8,
) -> NTSTATUS {
    if device.is_null() {
        return STATUS_INVALID_DEVICE_REQUEST;
    }
    // SAFETY: `device` is a non-null `DEVICE_OBJECT` supplied by the driver.
    unsafe { crate::io::device::check(device, "IoSetDevicePropertyData") };
    let found = match node_of(device.addr()) {
        Ok(found) => found,
        Err(status) => return status,
    };
    if lcid != 0 || key.is_null() || (size != 0 && data.is_null()) {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `key` is a non-null caller-supplied `DEVPROPKEY` (may be unaligned).
    let key = unsafe { key.read_unaligned() };
    let path = property_key(&found, &key);
    if kind == DEVPROP_TYPE_EMPTY {
        return match crate::registry::delete_tree(&path) {
            Ok(()) => STATUS_SUCCESS,
            Err(status) => status.as_raw(),
        };
    }
    let mut value = alloc::vec![0u8; size as usize];
    if !value.is_empty() {
        // SAFETY: `data` is readable for `size` bytes per caller contract.
        unsafe { data.copy_to_nonoverlapping(value.as_mut_ptr(), value.len()) };
    }
    match crate::registry::write_path(
        &path,
        &[("", DEVPROP_REGISTRY_TYPE | (kind & 0xFFFF), &value)],
    ) {
        Ok(()) => STATUS_SUCCESS,
        Err(status) => status.as_raw(),
    }
}

/// # Safety
/// `device` is a live device object; `key` points to a `DEVPROPKEY`;
/// `data` is writable for `size` bytes; `required_size` and `kind`
/// are writable or null.
pub(crate) unsafe extern "C" fn IoGetDevicePropertyData(
    device: *mut DEVICE_OBJECT,
    key: *const DEVPROPKEY,
    lcid: u32,
    _flags: u32,
    size: u32,
    data: *mut u8,
    required_size: *mut u32,
    kind: *mut u32,
) -> NTSTATUS {
    let report = |length: u32, found: u32| {
        if !required_size.is_null() {
            // SAFETY: `required_size` is a non-null caller output pointer.
            unsafe { required_size.write_unaligned(length) };
        }
        if !kind.is_null() {
            // SAFETY: `kind` is a non-null caller output pointer.
            unsafe { kind.write_unaligned(found) };
        }
    };
    if device.is_null() {
        report(0, 0);
        return STATUS_INVALID_DEVICE_REQUEST;
    }
    report(0, DEVPROP_TYPE_EMPTY);
    // SAFETY: `device` is a non-null `DEVICE_OBJECT` supplied by the driver.
    let dev = unsafe { crate::io::device::DevPtr::from_raw(device) };
    // SAFETY: `dev` is live; validate device before parameter errors as before.
    unsafe { crate::io::device::check(device, "IoGetDevicePropertyData") };
    if lcid != 0 || key.is_null() {
        if let Err(status) = node_of(device.addr()) {
            return status;
        }
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `key` is a non-null caller-supplied `DEVPROPKEY` (may be unaligned).
    let key = unsafe { key.read_unaligned() };
    let (prop_type, value) = match read_device_property_data(&dev, &key) {
        Ok(pair) => pair,
        Err(status) => return status,
    };
    report(u32::try_from(value.len()).unwrap_or(u32::MAX), prop_type);
    if value.len() > size as usize {
        return STATUS_BUFFER_TOO_SMALL;
    }
    if !value.is_empty() {
        // SAFETY: `data` is writable for at least `size >= value.len()` bytes.
        unsafe { data.copy_from_nonoverlapping(value.as_ptr(), value.len()) };
    }
    STATUS_SUCCESS
}

/// [`IoGetConfigurationInformation`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iogetconfigurationinformation):
/// the one `CONFIGURATION_INFORMATION` of the system, which class and
/// port drivers count their devices in. All counts start at zero.
pub(crate) extern "C" fn IoGetConfigurationInformation() -> *mut CONFIGURATION_INFORMATION {
    CONFIGURATION.0.get()
}

/// [`IoRequestDeviceEject`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iorequestdeviceeject):
/// asynchronously eject `pdo` (`acpi.sys`, `wdf01000.sys`).
///
/// # Safety
/// `pdo` is null or a live physical `DEVICE_OBJECT`.
pub(crate) unsafe extern "C" fn IoRequestDeviceEject(pdo: *mut DEVICE_OBJECT) {
    if pdo.is_null() {
        return;
    }
    // SAFETY: checked non-null; per the contract.
    let _ = unsafe { queue_eject_work(pdo, true, core::ptr::null_mut(), core::ptr::null_mut()) };
}

/// [`IoRequestDeviceEjectEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iorequestdeviceejectex):
/// asynchronously eject `pdo` with an optional completion callback (`pci.sys`).
///
/// # Safety
/// `pdo` is null or a live physical `DEVICE_OBJECT`; `callback` is null or a
/// valid `PIO_DEVICE_EJECT_CALLBACK`.
pub(crate) unsafe extern "C" fn IoRequestDeviceEjectEx(
    pdo: *mut DEVICE_OBJECT,
    callback: *mut c_void,
    context: *mut c_void,
    _driver_object: *mut nk_ntabi::io::DRIVER_OBJECT,
) -> NTSTATUS {
    if pdo.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: checked non-null; per the contract.
    unsafe { queue_eject_work(pdo, true, callback, context) }
}

/// `IoRequestDeviceRemovalForReset`: asynchronously trigger surprise-removal
/// teardown for device reset (`acpi.sys`, `usbhub3.sys`).
///
/// # Safety
/// `device_object` is null or a live `DEVICE_OBJECT`.
pub(crate) unsafe extern "C" fn IoRequestDeviceRemovalForReset(
    device_object: *mut DEVICE_OBJECT,
    _flags: u32,
) -> NTSTATUS {
    if device_object.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: checked non-null; per the contract.
    unsafe {
        queue_eject_work(
            device_object,
            false,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
    }
}

/// [`IoReportResourceForDetection`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioreportresourcefordetection):
/// legacy non-PnP hardware resource claim (`iaStorV.sys`). NK enumerates all
/// hardware via ACPI/PCI PnP; legacy list arguments are ignored, `*conflict_detected`
/// is cleared to `0`, and `STATUS_SUCCESS` is returned.
///
/// # Safety
/// `conflict_detected` is null or writable.
pub(crate) unsafe extern "C" fn IoReportResourceForDetection(
    _driver_object: *mut nk_ntabi::io::DRIVER_OBJECT,
    _driver_list: *mut c_void,
    _driver_list_size: u32,
    _device_object: *mut DEVICE_OBJECT,
    _device_list: *mut c_void,
    _device_list_size: u32,
    conflict_detected: *mut u8,
) -> NTSTATUS {
    if !conflict_detected.is_null() {
        // SAFETY: per caller contract.
        unsafe { conflict_detected.write_unaligned(0) };
    }
    STATUS_SUCCESS
}
