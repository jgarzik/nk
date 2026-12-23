//! WDK driver DDI exports extracted from `kernel/pnp/interface.rs`.

#![allow(non_snake_case)]

use super::super::interface::*;
use super::super::node::{self};
use crate::memory::pool;
use crate::registry;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use nk_ntabi::io::{DEVICE_OBJECT, UNICODE_STRING};
use nk_ntabi::status::*;
use nk_pnp::{ids, interface as names};

/// [`IoRegisterDeviceInterface`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioregisterdeviceinterface):
/// register the device whose physical device object is `device` as
/// one of the interface class `class`, and hand out the name of the
/// symbolic link that will stand for it, in pool memory the caller
/// frees (`RtlFreeUnicodeString`). The interface is not enabled.
/// Registered already, the same name is handed out with
/// `STATUS_OBJECT_NAME_EXISTS`.
///
/// # Safety
/// `device` is a live device object; `class` points to a GUID;
/// `reference` is null or a counted string; `link_name` is writable.
pub(crate) unsafe extern "C" fn IoRegisterDeviceInterface(
    device: *mut DEVICE_OBJECT,
    class: *const [u8; 16],
    reference: *const UNICODE_STRING,
    link_name: *mut UNICODE_STRING,
) -> NTSTATUS {
    // SAFETY: `device` is a live `DEVICE_OBJECT` supplied by the driver.
    unsafe { crate::io::device::check(device, "IoRegisterDeviceInterface") };
    // SAFETY: `link_name` is a caller-supplied writable `UNICODE_STRING`.
    unsafe {
        link_name.write_unaligned(UNICODE_STRING {
            Length: 0,
            MaximumLength: 0,
            Buffer: core::ptr::null_mut(),
        });
    }
    // SAFETY: `reference` is null or a caller-supplied `UNICODE_STRING`.
    let reference = String::from_utf16_lossy(&unsafe { crate::rtl::copy_unicode(reference) });
    // SAFETY: `class` points to a readable 16-byte GUID.
    let class = unsafe { class.read_unaligned() };
    let Some(found) = node::get(device as usize) else {
        return STATUS_INVALID_DEVICE_REQUEST;
    };
    let Some(link) = names::link_name(&found.instance, &class, &reference) else {
        return STATUS_INVALID_DEVICE_REQUEST;
    };
    let known = {
        let mut interfaces = INTERFACES.lock();
        let known = interfaces.iter().any(|known| known.link == link);
        if !known {
            if interfaces.try_reserve_exact(1).is_err() {
                return STATUS_INSUFFICIENT_RESOURCES;
            }
            let (device_key, instance_key) = keys(&class, &link);
            let written = registry::write_path(
                &device_key,
                &[("DeviceInstance", REG_SZ, &ids::sz(&found.instance))],
            )
            .and_then(|()| {
                registry::write_path(
                    &instance_key,
                    &[("SymbolicLink", REG_SZ, &ids::sz(&names::user_name(&link)))],
                )
            });
            if written.is_err() {
                registry::delete_tree(&device_key).ok();
                return STATUS_INSUFFICIENT_RESOURCES;
            }
            interfaces.push(Interface {
                link: link.clone(),
                class,
                pdo: device as usize,
                enabled: false,
                waiting: false,
            });
        }
        known
    };
    // The name, zero-terminated, in a block of the caller's.
    let units: Vec<u16> = link.encode_utf16().chain([0]).collect();
    let bytes = units.len() * 2;
    let Ok(max_len) = u16::try_from(bytes) else {
        return nk_ntabi::status::STATUS_NAME_TOO_LONG;
    };
    let len = max_len.saturating_sub(2);
    let Ok(block_owner) = pool::PoolBlock::try_alloc(bytes, super::super::TAG) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let block = block_owner.into_raw();
    // SAFETY: `block` is a freshly allocated buffer of `bytes` bytes.
    unsafe { block.copy_from_nonoverlapping(units.as_ptr().cast(), bytes) };
    // SAFETY: `link_name` is a caller-supplied writable `UNICODE_STRING`.
    unsafe {
        link_name.write_unaligned(UNICODE_STRING {
            Length: len,
            MaximumLength: max_len,
            Buffer: block.cast(),
        });
    }
    if known {
        STATUS_OBJECT_NAME_EXISTS
    } else {
        STATUS_SUCCESS
    }
}

/// [`IoSetDeviceInterfaceState`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iosetdeviceinterfacestate):
/// enable or disable the interface whose link is named `link_name`.
/// Enabling makes the link and tells whoever registered for the
/// class's arrivals; if the device is not started yet, that happens
/// when it starts, and the call succeeds now, as on Windows.
///
/// Enabling answers:
/// - `STATUS_OBJECT_NAME_NOT_FOUND`: no such interface is registered.
/// - `STATUS_OBJECT_NAME_EXISTS`: enabled already.
///
/// Disabling answers `STATUS_SUCCESS` whatever came of it, as the
/// pinned kernel's routine turns any failure of a disable into success:
/// `partmgr.sys` disables an interface it never enabled on each disk it
/// starts, and fails the start on an error.
///
/// # Safety
/// `link_name` points to a counted string.
pub(crate) unsafe extern "C" fn IoSetDeviceInterfaceState(
    link_name: *const UNICODE_STRING,
    enable: u8,
) -> NTSTATUS {
    // SAFETY: per the contract.
    let link = String::from_utf16_lossy(&unsafe { crate::rtl::copy_unicode(link_name) });
    let status = set_state(&link, enable != 0);
    if enable == 0 { STATUS_SUCCESS } else { status }
}

/// [`IoSetDeviceInterfacePropertyData`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iosetdeviceinterfacepropertydata):
/// give the registered interface whose link is `link_name` the
/// property `key`, of type `kind`, or with `DEVPROP_TYPE_EMPTY` (0)
/// take it away. The property is kept with the interface's record,
/// under `Properties\{category}\NNNN` of its reference string's key
/// (where exactly Windows keeps an interface's properties NK has not
/// read; nothing reads them back but
/// `IoGetDeviceInterfacePropertyData`, which no driver NK runs
/// imports).
///
/// INFERRED: `STATUS_OBJECT_NAME_NOT_FOUND` for a link that names no
/// registered interface, and `STATUS_INVALID_PARAMETER` for a locale
/// other than neutral.
///
/// # Safety
/// `link_name` points to a counted string; `key` to a `DEVPROPKEY`;
/// `data` is readable for `size` bytes.
pub(crate) unsafe extern "C" fn IoSetDeviceInterfacePropertyData(
    link_name: *const UNICODE_STRING,
    key: *const nk_ntabi::pnp::DEVPROPKEY,
    lcid: u32,
    _flags: u32,
    kind: u32,
    size: u32,
    data: *const u8,
) -> NTSTATUS {
    if lcid != 0 || key.is_null() || (size != 0 && data.is_null()) {
        return STATUS_INVALID_PARAMETER;
    }
    let mut value = alloc::vec![0u8; size as usize];
    if !value.is_empty() {
        // SAFETY: `data` is readable for `size` bytes per caller contract.
        unsafe { data.copy_to_nonoverlapping(value.as_mut_ptr(), value.len()) };
    }
    // SAFETY: `link_name` points to a caller-supplied `UNICODE_STRING`.
    let link = String::from_utf16_lossy(&unsafe { crate::rtl::copy_unicode(link_name) });
    // SAFETY: `key` is a non-null caller-supplied `DEVPROPKEY` (may be unaligned).
    let key = unsafe { key.read_unaligned() };
    let (fmtid, pid) = (key.fmtid, key.pid);
    let known = INTERFACES
        .read()
        .iter()
        .find(|known| known.link.eq_ignore_ascii_case(&link))
        .map(|known| (known.link.clone(), known.class));
    let Some((link, class)) = known else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    let (_, instance_key) = keys(&class, &link);
    let path = format!(
        "{instance_key}\\Properties\\{}\\{pid:04X}",
        ids::guid_text(&fmtid)
    );
    let done = if kind == 0 {
        registry::delete_tree(&path)
    } else {
        let stored = super::super::registry::DEVPROP_REGISTRY_TYPE | (kind & 0xFFFF);
        registry::write_path(&path, &[("", stored, &value)])
    };
    match done {
        Ok(()) => STATUS_SUCCESS,
        Err(status) => status.as_raw(),
    }
}

/// [`IoGetDeviceInterfaces`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdeviceinterfaces):
/// return a pool-allocated `REG_MULTI_SZ` list of symbolic link names for all
/// registered (and, unless `DEVICE_INTERFACE_INCLUDE_NONACTIVE` is set, enabled)
/// device interfaces of `class`, optionally filtered by `physical_device_object`.
///
/// # Safety
/// `class` points to a 16-byte GUID; `physical_device_object` is null or a live
/// PDO; `symlink_list` is writable.
pub(crate) unsafe extern "C" fn IoGetDeviceInterfaces(
    class: *const [u8; 16],
    physical_device_object: *mut DEVICE_OBJECT,
    flags: u32,
    symlink_list: *mut *mut u16,
) -> NTSTATUS {
    const DEVICE_INTERFACE_INCLUDE_NONACTIVE: u32 = 1;
    if class.is_null() || symlink_list.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let class = unsafe { class.read_unaligned() };
    let include_nonactive = (flags & DEVICE_INTERFACE_INCLUDE_NONACTIVE) != 0;
    let filter_pdo = physical_device_object.addr();

    let mut units: Vec<u16> = Vec::new();
    {
        let list = INTERFACES.read();
        for iface in list.iter() {
            if iface.class != class {
                continue;
            }
            if !include_nonactive && !iface.enabled {
                continue;
            }
            if filter_pdo != 0 && iface.pdo != filter_pdo {
                continue;
            }
            units.extend(iface.link.encode_utf16());
            units.push(0);
        }
    }
    units.push(0);
    let bytes = units.len() * size_of::<u16>();
    let Ok(buf_owner) = pool::PoolBlock::try_alloc(bytes, super::super::TAG) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let buf = buf_owner.into_raw().cast::<u16>();
    // SAFETY: `buf` is a freshly allocated block of `units.len()` `u16` elements.
    unsafe { buf.copy_from_nonoverlapping(units.as_ptr(), units.len()) };
    // SAFETY: `symlink_list` is a non-null caller-supplied writable pointer.
    unsafe { symlink_list.write(buf) };
    STATUS_SUCCESS
}

/// [`IoOpenDeviceInterfaceRegistryKey`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioopendeviceinterfaceregistrykey):
/// open (or create) the `Device Parameters` subkey of the registered device
/// interface named by `symbolic_link_name`.
///
/// # Safety
/// `symbolic_link_name` is a readable `UNICODE_STRING`; `device_interface_key` is writable.
pub(crate) unsafe extern "C" fn IoOpenDeviceInterfaceRegistryKey(
    symbolic_link_name: *const UNICODE_STRING,
    desired_access: u32,
    device_interface_key: *mut nk_ntabi::ob::Handle,
) -> NTSTATUS {
    if symbolic_link_name.is_null() || device_interface_key.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per caller contract.
    unsafe { device_interface_key.write_unaligned(nk_ntabi::ob::Handle::NULL) };
    // SAFETY: per caller contract.
    let link_units = unsafe { crate::rtl::copy_unicode(symbolic_link_name) };
    let link = String::from_utf16_lossy(&link_units);
    let found = {
        let list = INTERFACES.read();
        list.iter()
            .find(|iface| iface.link.eq_ignore_ascii_case(&link))
            .map(|iface| (iface.class, iface.link.clone()))
    };
    let Some((class, canonical_link)) = found else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    let (_, instance_key) = keys(&class, &canonical_link);
    let full = format!("\\Registry\\{instance_key}\\Device Parameters");
    let wide: Vec<u16> = full.encode_utf16().collect();
    match registry::open_or_create_kernel_key(true, &wide, desired_access) {
        Ok(h) => {
            // SAFETY: `device_interface_key` is the caller's writable output pointer.
            unsafe { device_interface_key.write(h) };
            STATUS_SUCCESS
        }
        Err(st) => st.as_raw(),
    }
}
