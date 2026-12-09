//! Device interfaces: a device's driver says "this device is one of
//! class G" (`IoRegisterDeviceInterface`) and turns that on
//! (`IoSetDeviceInterfaceState`); who wants devices of class G finds
//! them by a symbolic link whose name says device and class, and can
//! be told when one arrives (`super::notify`).
//!
//! The link's name and the registry record are Windows'
//! (`Control\DeviceClasses\{class}\##?#<device>#{class}`); the names
//! are built in `nk_pnp::interface`.

#![allow(non_snake_case)]

use super::node::{self, Pdo, State};
use super::notify;
use crate::executive::pushlock::{PassiveRank, PushLock};
use crate::memory::pool;
use crate::registry;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use nk_ntabi::io::{DEVICE_OBJECT, UNICODE_STRING};
use nk_ntabi::status::*;
use nk_pnp::{ids, interface as names};

const CLASSES: &str = "Machine\\System\\CurrentControlSet\\Control\\DeviceClasses";

const REG_SZ: u32 = 1;
const REG_DWORD: u32 = 4;

/// One registered interface.
struct Interface {
    /// The link's name, `\??\...`.
    link: String,
    class: [u8; 16],
    pdo: usize,
    /// The link exists.
    enabled: bool,
    /// Asked to be enabled before the device was started: enabled when
    /// it starts, as on Windows.
    waiting: bool,
}

/// Passive lock guarding registered device interfaces and serializing symbolic
/// link + registry updates (`PassiveRank::PnpInterface < CmMounts < CmHive <
/// Namespace`). Driver notifications (`notify::interface_changed`) always run
/// after dropping this lock.
static INTERFACES: PushLock<Vec<Interface>> =
    PushLock::ranked(PassiveRank::PnpInterface, Vec::new());

/// The registry key of the interface `link`, and of its one instance
/// (the reference string's, `#` for none).
fn keys(class: &[u8; 16], link: &str) -> (String, String) {
    let device = format!(
        "{CLASSES}\\{}\\{}",
        ids::guid_text(class),
        names::registry_name(link)
    );
    let instance = format!("{device}\\{}", names::reference_key(link));
    (device, instance)
}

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
    let Ok(block_owner) = pool::PoolBlock::try_alloc(bytes, super::TAG) else {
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

/// Create or remove an interface's symbolic link and registry `Linked` marker.
/// Called while holding `INTERFACES.lock()` (`PnpInterface < CmHive < Namespace`)
/// so concurrent enable/disable/stop calls cannot reorder link creation and
/// removal; driver notifications run after dropping `INTERFACES`.
fn switch_link(link: &str, class: &[u8; 16], pdo: &Pdo, on: bool) -> NTSTATUS {
    let wide: Vec<u16> = link.encode_utf16().collect();
    let (_, instance_key) = keys(class, link);
    let control = format!("{instance_key}\\Control");
    if on {
        let Some(target) = super::export::device_name_of(pdo) else {
            // A device without a name cannot be linked to.
            return STATUS_INVALID_DEVICE_REQUEST;
        };
        let target: Vec<u16> = target.encode_utf16().collect();
        let status = crate::object::insert_link(&wide, &target);
        if !nt_success(status) {
            return status;
        }
        registry::write_path(&control, &[("Linked", REG_DWORD, &1u32.to_le_bytes())]).ok();
    } else {
        let status = crate::object::remove_link(&wide);
        if !nt_success(status) {
            return status;
        }
        registry::write_path(&control, &[("Linked", REG_DWORD, &0u32.to_le_bytes())]).ok();
    }
    STATUS_SUCCESS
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
    let status = unsafe { set_state(link_name, enable != 0) };
    if enable == 0 { STATUS_SUCCESS } else { status }
}

/// What [`IoSetDeviceInterfaceState`] does, with the status of it.
///
/// # Safety
/// `link_name` points to a counted string.
unsafe fn set_state(link_name: *const UNICODE_STRING, on: bool) -> NTSTATUS {
    crate::kcore::irql::expect_passive("IoSetDeviceInterfaceState");
    // SAFETY: per the contract.
    let link = String::from_utf16_lossy(&unsafe { crate::rtl::copy_unicode(link_name) });
    let notify_item = {
        let mut interfaces = INTERFACES.lock();
        let Some(known) = interfaces
            .iter_mut()
            .find(|known| known.link.eq_ignore_ascii_case(&link))
        else {
            return STATUS_OBJECT_NAME_NOT_FOUND;
        };
        if on && (known.enabled || known.waiting) {
            return STATUS_OBJECT_NAME_EXISTS;
        }
        if !on && !known.enabled {
            let waited = core::mem::replace(&mut known.waiting, false);
            return if waited {
                STATUS_SUCCESS
            } else {
                STATUS_OBJECT_NAME_NOT_FOUND
            };
        }
        let node_state = node::with(known.pdo, |node| {
            (node.state() == State::Started, node.pdo_ref().clone())
        });
        let Some((started, pdo_ref)) = node_state else {
            return STATUS_INVALID_DEVICE_REQUEST;
        };
        if on && !started {
            known.waiting = true;
            return STATUS_SUCCESS;
        }
        let status = switch_link(&known.link, &known.class, &pdo_ref, on);
        if !nt_success(status) {
            return status;
        }
        known.enabled = on;
        (known.class, known.link.clone())
    };
    notify::interface_changed(&notify_item.0, &notify_item.1, on);
    STATUS_SUCCESS
}

/// The device `pdo` has started: the interfaces its drivers enabled
/// before that are enabled now.
pub(crate) fn device_started(pdo: &Pdo) {
    let pdo_addr = pdo.addr();
    let arrivals: Vec<([u8; 16], String)> = {
        let mut interfaces = INTERFACES.lock();
        let mut arrivals = Vec::new();
        for known in interfaces.iter_mut() {
            if known.pdo == pdo_addr && known.waiting {
                known.waiting = false;
                if nt_success(switch_link(&known.link, &known.class, pdo, true)) {
                    known.enabled = true;
                    arrivals.push((known.class, known.link.clone()));
                }
            }
        }
        arrivals
    };
    for (class, link) in arrivals {
        notify::interface_changed(&class, &link, true);
    }
}

/// The device `pdo` is not started any more, or is gone (`forgotten`):
/// its interfaces are disabled, and for a device that is gone taken
/// off the list with their records.
pub(crate) fn device_stopped(pdo: &Pdo, forgotten: bool) {
    let pdo_addr = pdo.addr();
    let removals: Vec<([u8; 16], String)> = {
        let mut interfaces = INTERFACES.lock();
        let mut removals = Vec::new();
        let mut i = 0;
        while i < interfaces.len() {
            if interfaces[i].pdo != pdo_addr {
                i += 1;
                continue;
            }
            interfaces[i].waiting = false;
            if interfaces[i].enabled {
                let link = interfaces[i].link.clone();
                let class = interfaces[i].class;
                let _ = switch_link(&link, &class, pdo, false);
                interfaces[i].enabled = false;
                removals.push((class, link));
            }
            if forgotten {
                let gone = interfaces.swap_remove(i);
                let (device_key, _) = keys(&gone.class, &gone.link);
                registry::delete_tree(&device_key).ok();
            } else {
                i += 1;
            }
        }
        if forgotten {
            interfaces.shrink_to_fit();
        }
        removals
    };
    for (class, link) in removals {
        notify::interface_changed(&class, &link, false);
    }
}

/// The links of the enabled interfaces of the class `class`, for a
/// registration that asks to be told of those that exist already.
pub(crate) fn enabled_of(class: &[u8; 16]) -> Vec<String> {
    INTERFACES
        .read()
        .iter()
        .filter(|known| known.enabled && known.class == *class)
        .map(|known| known.link.clone())
        .collect()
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
        let stored = super::registry::DEVPROP_REGISTRY_TYPE | (kind & 0xFFFF);
        registry::write_path(&path, &[("", stored, &value)])
    };
    match done {
        Ok(()) => STATUS_SUCCESS,
        Err(status) => status,
    }
}

/// Return the symbolic link names of all currently enabled device interfaces
/// of class `class`.
pub(crate) fn enabled_links(class: &[u8; 16]) -> Vec<String> {
    let list = INTERFACES.read();
    list.iter()
        .filter(|iface| iface.enabled && iface.class == *class)
        .map(|iface| iface.link.clone())
        .collect()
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
    let Ok(buf_owner) = pool::PoolBlock::try_alloc(bytes, super::TAG) else {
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
    // SAFETY: `IoOpenDeviceInterfaceRegistryKey` is a kernel-mode driver export.
    let rq = unsafe { crate::syscall::capture::Requestor::kernel() };
    match registry::open_or_create_key_for(true, &wide, desired_access, &rq) {
        Ok(h) => {
            // SAFETY: `device_interface_key` is the caller's writable output pointer.
            unsafe { device_interface_key.write(h) };
            STATUS_SUCCESS
        }
        Err(st) => st,
    }
}
