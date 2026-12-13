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

pub(super) use super::node::{self, Pdo, State};
pub(super) use super::notify;
pub(super) use crate::executive::pushlock::{PassiveRank, PushLock};
pub(super) use crate::registry;
pub(super) use alloc::format;
pub(super) use alloc::string::String;
pub(super) use alloc::vec::Vec;
pub(super) use nk_ntabi::io::UNICODE_STRING;
pub(super) use nk_ntabi::status::*;
use nk_pnp::{ids, interface as names};

const CLASSES: &str = "Machine\\System\\CurrentControlSet\\Control\\DeviceClasses";

pub(super) const REG_SZ: u32 = 1;
const REG_DWORD: u32 = 4;

/// One registered interface.
pub(super) struct Interface {
    /// The link's name, `\??\...`.
    pub(super) link: String,
    pub(super) class: [u8; 16],
    pub(super) pdo: usize,
    /// The link exists.
    pub(super) enabled: bool,
    /// Asked to be enabled before the device was started: enabled when
    /// it starts, as on Windows.
    pub(super) waiting: bool,
}

/// Passive lock guarding registered device interfaces and serializing symbolic
/// link + registry updates (`PassiveRank::PnpInterface < CmMounts < CmHive <
/// Namespace`). Driver notifications (`notify::interface_changed`) always run
/// after dropping this lock.
pub(super) static INTERFACES: PushLock<Vec<Interface>> =
    PushLock::ranked(PassiveRank::PnpInterface, Vec::new());

/// The registry key of the interface `link`, and of its one instance
/// (the reference string's, `#` for none).
pub(super) fn keys(class: &[u8; 16], link: &str) -> (String, String) {
    let device = format!(
        "{CLASSES}\\{}\\{}",
        ids::guid_text(class),
        names::registry_name(link)
    );
    let instance = format!("{device}\\{}", names::reference_key(link));
    (device, instance)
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

/// What [`IoSetDeviceInterfaceState`] does, with the status of it.
///
/// # Safety
/// `link_name` points to a counted string.
pub(super) unsafe fn set_state(link_name: *const UNICODE_STRING, on: bool) -> NTSTATUS {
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

/// Return the symbolic link names of all currently enabled device interfaces
/// of class `class`.
pub(crate) fn enabled_links(class: &[u8; 16]) -> Vec<String> {
    let list = INTERFACES.read();
    list.iter()
        .filter(|iface| iface.enabled && iface.class == *class)
        .map(|iface| iface.link.clone())
        .collect()
}
