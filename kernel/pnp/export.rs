//! What drivers call on the Plug and Play manager.

#![allow(non_snake_case)]

use super::node::{self, Node};
use super::{engine, registry};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_ntabi::io::DEVICE_OBJECT;
use nk_ntabi::pnp::{
    BUS_RELATIONS, CONFIGURATION_INFORMATION, DEVICE_CAPABILITY_REMOVABLE, DEVPROPKEY,
    SINGLE_BUS_RELATIONS,
};
use nk_ntabi::status::*;
use nk_pnp::{database, ids};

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

/// The node of `device`, which must be a physical device object the
/// manager knows: Windows refuses any other device
/// (`STATUS_INVALID_DEVICE_REQUEST`).
fn node_of(device_addr: usize) -> Result<Node, NTSTATUS> {
    node::get(device_addr).ok_or(STATUS_INVALID_DEVICE_REQUEST)
}

/// `DEVICE_REGISTRY_PROPERTY`.
const DEVICE_DESCRIPTION: u32 = 0;
const HARDWARE_ID: u32 = 1;
const COMPATIBLE_IDS: u32 = 2;
const BOOT_CONFIGURATION: u32 = 3;
const CLASS_NAME: u32 = 5;
const CLASS_GUID: u32 = 6;
const DRIVER_KEY_NAME: u32 = 7;
const MANUFACTURER: u32 = 8;
const FRIENDLY_NAME: u32 = 9;
const LOCATION_INFORMATION: u32 = 10;
pub(super) const PHYSICAL_DEVICE_OBJECT_NAME: u32 = 11;
pub(super) const BUS_TYPE_GUID: u32 = 12;
pub(super) const LEGACY_BUS_TYPE: u32 = 13;
pub(super) const BUS_NUMBER: u32 = 14;
pub(super) const ENUMERATOR_NAME: u32 = 15;
pub(super) const ADDRESS: u32 = 16;
const UI_NUMBER: u32 = 17;
pub(super) const INSTALL_STATE: u32 = 18;
const REMOVAL_POLICY: u32 = 19;
const RESOURCE_REQUIREMENTS: u32 = 20;
const ALLOCATED_RESOURCES: u32 = 21;
const CONTAINER_ID: u32 = 22;

/// `InstallStateInstalled`, `InstallStateFailedInstall`.
const INSTALL_STATE_INSTALLED: u32 = 0;
const INSTALL_STATE_FAILED: u32 = 2;
/// `RemovalPolicyExpectNoRemoval`, `RemovalPolicyExpectSurpriseRemoval`.
const EXPECT_NO_REMOVAL: u32 = 1;
const EXPECT_SURPRISE_REMOVAL: u32 = 3;

fn wide_bytes(text: &str) -> Vec<u8> {
    ids::sz(text)
}

/// The value of a property of the device `found`, as the bytes
/// `IoGetDeviceProperty` hands out. `None`: the device has no such
/// property.
pub(super) fn property(found: &Node, which: u32) -> Option<Vec<u8>> {
    let key = registry::enum_key(&found.instance);
    // A string of the device's key. Device installation writes a
    // description and a manufacturer as `@inf,%token%;text`.
    // INFERRED: that Windows hands out the text behind the `;`; taken
    // from what its drivers print, not read in its code.
    let string = |name: &str| {
        registry::string(&key, name).map(|text| {
            let plain = match text.split_once(';') {
                Some((indirect, plain)) if indirect.starts_with('@') => plain,
                _ => &text,
            };
            wide_bytes(plain)
        })
    };
    let raw = |name: &str| crate::registry::read(&key, name).ok().map(|(_, data)| data);
    let filled = |bytes: &Vec<u8>| (!bytes.is_empty()).then(|| bytes.clone());
    match which {
        DEVICE_DESCRIPTION => string("DeviceDesc"),
        HARDWARE_ID => raw("HardwareID"),
        COMPATIBLE_IDS => raw("CompatibleIDs"),
        BOOT_CONFIGURATION => filled(&found.boot),
        CLASS_NAME => found
            .class
            .as_deref()
            .and_then(|class| registry::string(&registry::class_key(class), "Class"))
            .map(|name| wide_bytes(&name)),
        CLASS_GUID => string("ClassGUID"),
        DRIVER_KEY_NAME => string("Driver"),
        MANUFACTURER => string("Mfg"),
        FRIENDLY_NAME => string("FriendlyName"),
        LOCATION_INFORMATION => string("LocationInformation"),
        PHYSICAL_DEVICE_OBJECT_NAME => {
            // A device without a name has an empty one, as on Windows.
            let name = device_name_of(found.pdo_ref());
            Some(name.map(|name| wide_bytes(&name)).unwrap_or_default())
        }
        BUS_TYPE_GUID => found.bus.map(|bus| bus.bus_type.to_vec()),
        LEGACY_BUS_TYPE => found
            .bus
            .map(|bus| bus.legacy_bus_type.to_le_bytes().to_vec()),
        BUS_NUMBER => found.bus.map(|bus| bus.bus_number.to_le_bytes().to_vec()),
        ENUMERATOR_NAME => found.instance.split('\\').next().map(wide_bytes),
        ADDRESS => (found.address != u32::MAX).then(|| found.address.to_le_bytes().to_vec()),
        UI_NUMBER => (found.ui_number != u32::MAX).then(|| found.ui_number.to_le_bytes().to_vec()),
        INSTALL_STATE => {
            let installed = found.service.is_some() || found.class.is_some();
            let state = if installed {
                INSTALL_STATE_INSTALLED
            } else {
                INSTALL_STATE_FAILED
            };
            Some(state.to_le_bytes().to_vec())
        }
        REMOVAL_POLICY => {
            let removable = found.capabilities & DEVICE_CAPABILITY_REMOVABLE != 0;
            let policy = if removable {
                EXPECT_SURPRISE_REMOVAL
            } else {
                EXPECT_NO_REMOVAL
            };
            Some(policy.to_le_bytes().to_vec())
        }
        RESOURCE_REQUIREMENTS => filled(&found.requirements),
        ALLOCATED_RESOURCES => filled(&found.raw),
        CONTAINER_ID => string("ContainerID"),
        _ => None,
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

/// `PLUGPLAY_REGKEY_DEVICE`, `PLUGPLAY_REGKEY_DRIVER`,
/// `PLUGPLAY_REGKEY_CURRENT_HWPROFILE`.
const REGKEY_DEVICE: u32 = 1;
const REGKEY_DRIVER: u32 = 2;
const REGKEY_CURRENT_HWPROFILE: u32 = 4;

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
    // SAFETY: `IoOpenDeviceRegistryKey` is a kernel-mode driver export.
    let rq = unsafe { crate::syscall::capture::Requestor::kernel() };
    match crate::registry::open_or_create_key_for(
        key_type == REGKEY_DEVICE,
        &name,
        desired_access,
        &rq,
    ) {
        Ok(h) => {
            // SAFETY: `handle` is the caller's writable output pointer.
            unsafe { handle.write(h) };
            STATUS_SUCCESS
        }
        Err(st) => st,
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

/// `DEVPROP_TYPE_EMPTY`: no value; setting it deletes the property.
const DEVPROP_TYPE_EMPTY: u32 = 0;
use registry::DEVPROP_REGISTRY_TYPE;

/// The key of a device's property.
fn property_key(found: &Node, key: &DEVPROPKEY) -> String {
    registry::property_key(&found.instance, &key.fmtid, key.pid)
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
            Err(status) => status,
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
        Err(status) => status,
    }
}

/// [`IoGetDevicePropertyData`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdevicepropertydata):
/// the property `key` of the device whose physical device object is
/// `device`: its type, its size, and, if `size` bytes are room enough,
/// its value (else `STATUS_BUFFER_TOO_SMALL`). A property the device
/// was not given is not found (`STATUS_OBJECT_NAME_NOT_FOUND`, as the
/// pinned kernel answers).
///
/// A property that was set is found as it was set. Of the properties
/// Windows derives from what it knows of a device, NK computes the ones
/// Microsoft's binaries ask (`computed`): class GUID, service, bus
/// number, address and parent. Any other is not found.
///
/// Read a device property identified by `key` for `dev`, returning
/// `(prop_type, bytes)` or an NT error status.
pub(crate) fn read_device_property_data(
    dev: &crate::io::device::DevPtr<'_>,
    key: &DEVPROPKEY,
) -> Result<(u32, alloc::vec::Vec<u8>), NTSTATUS> {
    let device = dev.as_ptr();
    let found = node_of(device.addr())?;
    let (stored, value) = match crate::registry::read(&property_key(&found, key), "") {
        Ok(set) => set,
        Err(_) => match computed(&found, key) {
            Some(derived) => derived,
            None => return Err(STATUS_OBJECT_NAME_NOT_FOUND),
        },
    };
    Ok((stored & 0xFFFF, value))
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

/// The category of `DEVPKEY_Device_*` (`devpkey.h`).
const DEVICE_CATEGORY: [u8; 16] = [
    0x4E, 0x25, 0x5C, 0xA4, 0x1C, 0xDF, 0xFD, 0x4E, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0,
];
/// The category of `DEVPKEY_Device_Parent` and its kin.
const RELATIONS_CATEGORY: [u8; 16] = [
    0xC5, 0xA6, 0x40, 0x43, 0xFA, 0x93, 0x06, 0x47, 0x97, 0x2C, 0x7B, 0x64, 0x80, 0x08, 0xA5, 0xA7,
];
/// The category of `DEVPKEY_Device_InstanceId` (`{78c34fc8-104a-4aca-9ea4-524d52996e57}`, pid 256).
const INSTANCE_CATEGORY: [u8; 16] = [
    0xC8, 0x4F, 0xC3, 0x78, 0x4A, 0x10, 0xCA, 0x4A, 0x9E, 0xA4, 0x52, 0x4D, 0x52, 0x99, 0x6E, 0x57,
];

/// `DEVPKEY_Device_DmaRemappingPolicy` (`{83da6326-97a6-4088-9453-a1923f573b29}`, pid 18).
const PNP_EXT_CATEGORY: [u8; 16] = [
    0x26, 0x63, 0xDA, 0x83, 0xA6, 0x97, 0x88, 0x40, 0x94, 0x53, 0xA1, 0x92, 0x3F, 0x57, 0x3B, 0x29,
];
/// `DmaRemappingPolicyCompatible` (`2`): device drivers must use DMA APIs /
/// common buffers for hardware IOMMU remapping.
const DMA_REMAPPING_POLICY_COMPATIBLE: u32 = 2;

/// `DEVPROP_TYPE_UINT32`, `DEVPROP_TYPE_GUID` and `DEVPROP_TYPE_STRING`.
const DEVPROP_TYPE_UINT32: u32 = 0x07;
const DEVPROP_TYPE_GUID: u32 = 0x0D;
const DEVPROP_TYPE_STRING: u32 = 0x12;

/// A property of `found` Windows derives rather than stores: its type
/// and value. The ones Microsoft's volume drivers ask:
/// `DEVPKEY_Device_ClassGuid`, `_BusNumber` and `_Address`, from what
/// `IoGetDeviceProperty` answers; `DEVPKEY_Device_Service`, the
/// service's name (`partmgr.sys` asks it of the volume manager's
/// device); and `DEVPKEY_Device_Parent`, the parent's instance path.
pub(super) fn computed(found: &Node, key: &DEVPROPKEY) -> Option<(u32, Vec<u8>)> {
    match (key.fmtid, key.pid) {
        (DEVICE_CATEGORY, 10) => {
            let text = registry::string(&registry::enum_key(&found.instance), "ClassGUID")?;
            Some((DEVPROP_TYPE_GUID, ids::guid_from_text(&text)?.to_vec()))
        }
        (DEVICE_CATEGORY, 6) => {
            let value = registry::string(&registry::enum_key(&found.instance), "Service")?;
            Some((
                DEVPROP_TYPE_STRING,
                wide_bytes(database::service_name(&value)),
            ))
        }
        (DEVICE_CATEGORY, 23) => Some((DEVPROP_TYPE_UINT32, property(found, BUS_NUMBER)?)),
        (DEVICE_CATEGORY, 30) => Some((DEVPROP_TYPE_UINT32, property(found, ADDRESS)?)),
        (RELATIONS_CATEGORY, 8) => {
            let parent = node::get(found.parent)?;
            Some((DEVPROP_TYPE_STRING, wide_bytes(&parent.instance)))
        }
        (INSTANCE_CATEGORY, 256) => Some((DEVPROP_TYPE_STRING, wide_bytes(&found.instance))),
        (PNP_EXT_CATEGORY, 18) => {
            let bdf = node::pci_bdf_for_pdo(found.pdo())?;
            crate::hal::iommu::covers_bdf(bdf).then(|| {
                (
                    DEVPROP_TYPE_UINT32,
                    DMA_REMAPPING_POLICY_COMPATIBLE.to_le_bytes().to_vec(),
                )
            })
        }
        _ => None,
    }
}

/// The name of the device `device` in the object namespace, if it has
/// one.
///
/// # Safety
/// `device` is a live device object.
pub(crate) unsafe fn device_name(device: *mut DEVICE_OBJECT) -> Option<String> {
    // SAFETY: `device` is a live `DEVICE_OBJECT` whose object header precedes its body.
    let info = unsafe { crate::object::object::name_info(device.cast()) };
    if info.is_null() {
        return None;
    }
    let name_ptr = info
        .cast::<u8>()
        .wrapping_add(core::mem::offset_of!(
            nk_ntabi::ob::OBJECT_HEADER_NAME_INFO,
            Name
        ))
        .cast();
    // SAFETY: `info` is the live `OBJECT_HEADER_NAME_INFO` of `device`.
    let name = unsafe { crate::rtl::copy_unicode(name_ptr) };
    (!name.is_empty()).then(|| format!("\\Device\\{}", String::from_utf16_lossy(&name)))
}

/// Safe wrapper over [`device_name`] for a referenced [`node::Pdo`].
pub(super) fn device_name_of(pdo: &node::Pdo) -> Option<String> {
    // SAFETY: `pdo` owns a live OB reference to its `DEVICE_OBJECT`.
    unsafe { device_name(pdo.as_ptr()) }
}

/// The system's `CONFIGURATION_INFORMATION`: drivers' to read and
/// write through the pointer `IoGetConfigurationInformation` hands
/// out, so NK reaches it by pointer only.
struct Configuration(core::cell::UnsafeCell<CONFIGURATION_INFORMATION>);

// SAFETY: the structure is the drivers' memory; NK neither reads nor
// writes it after handing its address out.
unsafe impl Sync for Configuration {}

const CONFIG_INFO_VERSION: u32 = {
    const { assert!(size_of::<CONFIGURATION_INFORMATION>() <= u32::MAX as usize) };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "CONFIGURATION_INFORMATION size compile-time asserted to fit in u32"
    )]
    {
        size_of::<CONFIGURATION_INFORMATION>() as u32
    }
};

static CONFIGURATION: Configuration =
    Configuration(core::cell::UnsafeCell::new(CONFIGURATION_INFORMATION {
        DiskCount: 0,
        FloppyCount: 0,
        CdRomCount: 0,
        TapeCount: 0,
        ScsiPortCount: 0,
        SerialCount: 0,
        ParallelCount: 0,
        AtDiskPrimaryAddressClaimed: 0,
        AtDiskSecondaryAddressClaimed: 0,
        Version: CONFIG_INFO_VERSION,
        MediumChangerCount: 0,
    }));

/// [`IoGetConfigurationInformation`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iogetconfigurationinformation):
/// the one `CONFIGURATION_INFORMATION` of the system, which class and
/// port drivers count their devices in. All counts start at zero.
pub(crate) extern "C" fn IoGetConfigurationInformation() -> *mut CONFIGURATION_INFORMATION {
    CONFIGURATION.0.get()
}

/// Queue an asynchronous eject (`eject = true`) or reset-removal
/// (`eject = false`) on `pdo` via the dedicated PnP engine thread (never on
/// `DELAYED_WORK_QUEUE`, which would deadlock with `ENGINE.mutex`).
///
/// # Safety
/// `pdo` is a live `DEVICE_OBJECT`.
unsafe fn queue_eject_work(
    pdo: *mut DEVICE_OBJECT,
    eject: bool,
    callback: *mut c_void,
    context: *mut c_void,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { super::engine::eject_later(pdo, eject, callback.addr(), context.addr()) }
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
