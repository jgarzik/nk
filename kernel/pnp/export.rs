//! What drivers call on the Plug and Play manager.

#![allow(non_snake_case)]

use super::node::{self, Node};
use super::registry;
use crate::lib::pnp::{database, ids};
pub(super) use alloc::format;
pub(super) use alloc::string::String;
pub(super) use alloc::vec::Vec;
pub(super) use core::ffi::c_void;
pub(super) use nk_ntabi::io::DEVICE_OBJECT;
pub(super) use nk_ntabi::pnp::{
    CONFIGURATION_INFORMATION, DEVICE_CAPABILITY_REMOVABLE, DEVPROPKEY,
};
pub(super) use nk_ntabi::status::*;

/// The node of `device`, which must be a physical device object the
/// manager knows: Windows refuses any other device
/// (`STATUS_INVALID_DEVICE_REQUEST`).
pub(super) fn node_of(device_addr: usize) -> Result<Node, NTSTATUS> {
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
pub(super) const CONTAINER_ID: u32 = 22;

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

/// `PLUGPLAY_REGKEY_DEVICE`, `PLUGPLAY_REGKEY_DRIVER`,
/// `PLUGPLAY_REGKEY_CURRENT_HWPROFILE`.
pub(super) const REGKEY_DEVICE: u32 = 1;
pub(super) const REGKEY_DRIVER: u32 = 2;
pub(super) const REGKEY_CURRENT_HWPROFILE: u32 = 4;

/// `DEVPROP_TYPE_EMPTY`: no value; setting it deletes the property.
pub(super) const DEVPROP_TYPE_EMPTY: u32 = 0;

/// The key of a device's property.
pub(super) fn property_key(found: &Node, key: &DEVPROPKEY) -> String {
    registry::property_key(&found.instance, &key.fmtid, key.pid)
}

/// [`IoGetDevicePropertyData`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdevicepropertydata):
/// the property `key` of the device whose physical device object is
/// `device`: its type, its size, and, if `size` bytes are room enough,
/// its value (else `STATUS_BUFFER_TOO_SMALL`). A property the device
/// was not given is not found (`STATUS_OBJECT_NAME_NOT_FOUND`, per WDK
/// `IoGetDevicePropertyData` documentation).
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
pub(super) struct Configuration(pub(super) core::cell::UnsafeCell<CONFIGURATION_INFORMATION>);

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

pub(super) static CONFIGURATION: Configuration =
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

/// Queue an asynchronous eject (`eject = true`) or reset-removal
/// (`eject = false`) on `pdo` via the dedicated PnP engine thread (never on
/// `DELAYED_WORK_QUEUE`, which would deadlock with `ENGINE.mutex`).
///
/// # Safety
/// `pdo` is a live `DEVICE_OBJECT`.
pub(super) unsafe fn queue_eject_work(
    pdo: *mut DEVICE_OBJECT,
    eject: bool,
    callback: *mut c_void,
    context: *mut c_void,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { super::engine::eject_later(pdo, eject, callback.addr(), context.addr()) }
}
