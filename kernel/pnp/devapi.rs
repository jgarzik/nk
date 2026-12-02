//! Built-in `\Device\DeviceApi` device (`ntoskrnl!PiDaInit`), opened by
//! Windows 10 `cfgmgr32.dll` / `drvstore.dll` (`\Device\DeviceApi\CMApi`) for
//! user-mode Plug and Play queries, driver-database access, property queries,
//! registry key opens, device actions, and notifications.

use super::node::{self, Node, State};
use super::{engine, export, interface, registry};
use crate::ex::pushlock::PushLock;
use crate::io::{device, driver, irp};
use crate::svc::capture;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};
use nk_ntabi::io::{
    DEVICE_OBJECT, DRIVER_DISPATCH, IRP, IRP_MJ_CLEANUP, IRP_MJ_CLOSE, IRP_MJ_CREATE,
    IRP_MJ_DEVICE_CONTROL, UNICODE_STRING, USER_MODE,
};
use nk_ntabi::pnp::DEVPROPKEY;
use nk_ntabi::status::{
    NTSTATUS, STATUS_BUFFER_TOO_SMALL, STATUS_INVALID_PARAMETER, STATUS_NO_MORE_ENTRIES,
    STATUS_NO_SUCH_DEVICE, STATUS_NOT_FOUND, STATUS_NOT_SUPPORTED, STATUS_SUCCESS, nt_success,
};
use nk_pnp::ids;

const FILE_DEVICE_UNKNOWN: u32 = 0x0000_0022;

const IOCTL_CM_REGISTER_NOTIFICATION: u32 = 0x0047_0800;
const IOCTL_CM_GET_DEVICE_ID_LIST: u32 = 0x0047_0803;
const IOCTL_CM_GET_DEVICE_INTERFACE_LIST: u32 = 0x0047_0807;
const IOCTL_CM_ENUMERATE_SUBKEYS: u32 = 0x0047_080B;
const IOCTL_CM_UNREGISTER_CLIENT: u32 = 0x0047_080C;
const IOCTL_CM_GET_OBJECT_PROPERTY_KEYS: u32 = 0x0047_080F;
const IOCTL_CM_GET_OBJECT_PROPERTY: u32 = 0x0047_0813;
const IOCTL_CM_SET_OBJECT_PROPERTY: u32 = 0x0047_0817;
const IOCTL_CM_GET_REGISTRY_PROPERTY: u32 = 0x0047_081B;
const IOCTL_CM_GET_RELATED_DEVICE_INSTANCE: u32 = 0x0047_0823;
const IOCTL_CM_GET_DEVICE_STATUS: u32 = 0x0047_0827;
const IOCTL_CM_GET_DEVICE_DEPTH: u32 = 0x0047_082B;
const IOCTL_CM_QUERY_REMOVE: u32 = 0x0047_0833;
const IOCTL_CM_VALIDATE_DEVICE_INSTANCE: u32 = 0x0047_0843;
const IOCTL_CM_DEVICE_ACTION: u32 = 0x0047_084F;
const IOCTL_CM_OPEN_DEVICE_KEY: u32 = 0x0047_085B;
const IOCTL_CM_DELETE_DEVICE_KEY: u32 = 0x0047_085F;
const IOCTL_CM_OPEN_CLASS_KEY: u32 = 0x0047_0863;
const IOCTL_CM_OPEN_OBJECT_KEY: u32 = 0x0047_086B;
const IOCTL_CM_GET_OBJECT_LIST: u32 = 0x0047_0877;

const CM_GETIDLIST_FILTER_ENUMERATOR: u32 = 0x0000_0001;
const CM_GETIDLIST_FILTER_SERVICE: u32 = 0x0000_0002;
const CM_GETIDLIST_FILTER_CLASS: u32 = 0x0000_0100;

const CM_OBJECT_DEVICE: u32 = 1;
const CM_OBJECT_CLASS: u32 = 2;
const CM_OBJECT_DRIVER_DATABASE: u32 = 0x0001_0001;
const CM_OBJECT_DRIVER_PACKAGE: u32 = 0x0001_0002;
const CM_OBJECT_DRIVER_INF_FILE: u32 = 0x0001_0003;
const CM_OBJECT_DRIVER_DEVICE_ID: u32 = 0x0001_0005;

const DEVPROP_TYPE_UINT16: u32 = 0x0005;
const DEVPROP_TYPE_UINT32: u32 = 0x0007;
const DEVPROP_TYPE_UINT64: u32 = 0x0009;
const DEVPROP_TYPE_GUID: u32 = 0x000D;
const DEVPROP_TYPE_FILETIME: u32 = 0x0010;
const DEVPROP_TYPE_BOOLEAN: u32 = 0x0011;
const DEVPROP_TYPE_STRING: u32 = 0x0012;
const DEVPROP_TYPE_STRING_LIST: u32 = 0x2012;

const DEVICE_CATEGORY: [u8; 16] = [
    0x4E, 0x25, 0x5C, 0xA4, 0x1C, 0xDF, 0xFD, 0x4E, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0,
];
const RELATIONS_CATEGORY: [u8; 16] = [
    0xC5, 0xA6, 0x40, 0x43, 0xFA, 0x93, 0x06, 0x47, 0x97, 0x2C, 0x7B, 0x64, 0x80, 0x08, 0xA5, 0xA7,
];
const PRESENT_CATEGORY: [u8; 16] = [
    0x7E, 0x94, 0x0B, 0x54, 0x40, 0x8B, 0xBC, 0x45, 0xA8, 0xA2, 0x6A, 0x0B, 0x89, 0x4C, 0xBD, 0xA2,
];
/// `DEVPKEY_DeviceClass_*` (`{259abffc-50a7-47ce-af08-68c9a7d73366}`).
const CLASS_CATEGORY: [u8; 16] = [
    0xFC, 0xBF, 0x9A, 0x25, 0xA7, 0x50, 0xCE, 0x47, 0xAF, 0x08, 0x68, 0xC9, 0xA7, 0xD7, 0x33, 0x66,
];
/// `DEVPKEY_DrvPkg_*` (`{8163eb01-142c-4f7a-94e1-a274cc47dbba}`).
const DRVPKG_CATEGORY: [u8; 16] = [
    0x01, 0xEB, 0x63, 0x81, 0x2C, 0x14, 0x7A, 0x4F, 0x94, 0xE1, 0xA2, 0x74, 0xCC, 0x47, 0xDB, 0xBA,
];
/// `DEVPKEY_DriverInfFile_*` (`{8163eb02-142c-4f7a-94e1-a274cc47dbba}`).
const DRVINF_CATEGORY: [u8; 16] = [
    0x02, 0xEB, 0x63, 0x81, 0x2C, 0x14, 0x7A, 0x4F, 0x94, 0xE1, 0xA2, 0x74, 0xCC, 0x47, 0xDB, 0xBA,
];
/// `DEVPKEY_DeviceId_*` (`{8163eb04-142c-4f7a-94e1-a274cc47dbba}`).
const DRVDEVID_CATEGORY: [u8; 16] = [
    0x04, 0xEB, 0x63, 0x81, 0x2C, 0x14, 0x7A, 0x4F, 0x94, 0xE1, 0xA2, 0x74, 0xCC, 0x47, 0xDB, 0xBA,
];

const DN_ROOT_ENUMERATED: u32 = 0x0000_0001;
const DN_DRIVER_LOADED: u32 = 0x0000_0002;
const DN_STARTED: u32 = 0x0000_0008;
const DN_HAS_PROBLEM: u32 = 0x0000_0400;
const DN_DISABLEABLE: u32 = 0x0000_2000;
const DN_NT_ENUMERATOR: u32 = 0x0080_0000;
const DN_NT_DRIVER: u32 = 0x0100_0000;

static DEVICE: AtomicPtr<DEVICE_OBJECT> = AtomicPtr::new(core::ptr::null_mut());
static NEXT_COOKIE: AtomicU64 = AtomicU64::new(1);
/// Maximum concurrent `IOCTL_CM_REGISTER_NOTIFICATION` entries.
const MAX_NOTIFICATIONS: usize = 256;
static NOTIFICATIONS: PushLock<Vec<(usize, u64)>> =
    PushLock::ranked(crate::ex::pushlock::PassiveRank::DevApiNotify, Vec::new());

/// Whether the caller may perform mutating PnP DeviceApi operations
/// (`SET_OBJECT_PROPERTY`, `DELETE_DEVICE_KEY`, `QUERY_REMOVE`, `DEVICE_ACTION`,
/// or software-key creation): kernel mode, `SYSTEM`, `Administrators`, or
/// enabled `SeLoadDriverPrivilege`.
fn caller_can_mutate(mode: i8) -> bool {
    if !capture::is_user(mode) {
        return true;
    }
    let Some(tok) = crate::se::token::snapshot_current_effective() else {
        return false;
    };
    tok.has_sid(&nk_se::token::LOCAL_SYSTEM, false)
        || tok.has_sid(&nk_se::token::ADMINISTRATORS, false)
        || tok.privilege_enabled(nk_se::token::SE_LOAD_DRIVER_PRIVILEGE)
}

fn valid_object_id(id: &str) -> bool {
    !id.is_empty() && !id.starts_with('\\') && !id.ends_with('\\') && !id.contains("\\\\")
}

fn valid_driver_subkey(drv: &str) -> bool {
    let Some((guid, idx)) = drv.split_once('\\') else {
        return false;
    };
    ids::guid_from_text(guid).is_some() && idx.len() == 4 && idx.bytes().all(|b| b.is_ascii_digit())
}

fn open_and_write_handle(
    full_path: &str,
    desired_access: u32,
    create: bool,
    user_out: *mut u8,
    out_len: u32,
) -> (NTSTATUS, usize) {
    if user_out.is_null() || out_len < 16 {
        return (STATUS_BUFFER_TOO_SMALL, 0);
    }
    match crate::cm::open_for_caller(full_path, desired_access, create) {
        Ok(h) => {
            let res = write_handle_result(user_out, out_len, STATUS_SUCCESS, h);
            if !nt_success(res.0) {
                let _ = crate::ob::handle::close_for(h, capture::handle_mode(capture::mode()));
            }
            res
        }
        Err(st) => write_handle_result(user_out, out_len, st, 0),
    }
}

fn u32_at(buf: &[u8], off: usize) -> u32 {
    buf.get(off..off + 4)
        .and_then(|s| s.try_into().ok())
        .map_or(0, u32::from_le_bytes)
}

fn u64_at(buf: &[u8], off: usize) -> u64 {
    buf.get(off..off + 8)
        .and_then(|s| s.try_into().ok())
        .map_or(0, u64::from_le_bytes)
}

fn copy_in_bytes(src: *const u8, len: usize, max: usize) -> Result<Vec<u8>, NTSTATUS> {
    if src.is_null() || len == 0 || len > max {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut out = crate::rt::try_zeroed_bytes(len)?;
    // SAFETY: fault-protected copy from caller address space.
    unsafe { capture::copy_from_caller(&mut out, src, USER_MODE)? };
    Ok(out)
}

fn copy_user_wide(ptr: u64, byte_len: u32) -> Result<Option<String>, NTSTATUS> {
    if ptr == 0 || byte_len == 0 {
        return Ok(None);
    }
    let len = byte_len as usize;
    if !(2..=4096).contains(&len) || (len & 1) != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut raw = crate::rt::try_zeroed_bytes(len)?;
    let src = core::ptr::with_exposed_provenance::<u8>(ptr as usize);
    // SAFETY: fault-protected read of UTF-16LE caller string.
    unsafe { capture::copy_from_caller(&mut raw, src, USER_MODE)? };
    let mut units: Vec<u16> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    while units.last() == Some(&0) {
        units.pop();
    }
    if units.is_empty() {
        return Ok(None);
    }
    Ok(Some(String::from_utf16_lossy(&units)))
}

fn write_basic_result(user_out: *mut u8, out_len: u32, status: NTSTATUS) -> (NTSTATUS, usize) {
    if user_out.is_null() || out_len < 8 {
        return (STATUS_BUFFER_TOO_SMALL, 0);
    }
    let mut hdr = [0u8; 8];
    hdr[0..4].copy_from_slice(&8u32.to_le_bytes());
    hdr[4..8].copy_from_slice(&(status as u32).to_le_bytes());
    // SAFETY: fault-protected write to caller output buffer.
    if unsafe { capture::copy_to_caller(user_out, &hdr, USER_MODE) }.is_err() {
        return (STATUS_INVALID_PARAMETER, 0);
    }
    (STATUS_SUCCESS, 8)
}

fn write_depth_result(
    user_out: *mut u8,
    out_len: u32,
    status: NTSTATUS,
    depth: u32,
) -> (NTSTATUS, usize) {
    if user_out.is_null() || out_len < 12 {
        return (STATUS_BUFFER_TOO_SMALL, 0);
    }
    let mut hdr = [0u8; 12];
    hdr[0..4].copy_from_slice(&12u32.to_le_bytes());
    hdr[4..8].copy_from_slice(&(status as u32).to_le_bytes());
    hdr[8..12].copy_from_slice(&depth.to_le_bytes());
    // SAFETY: fault-protected write to caller output buffer.
    if unsafe { capture::copy_to_caller(user_out, &hdr, USER_MODE) }.is_err() {
        return (STATUS_INVALID_PARAMETER, 0);
    }
    (STATUS_SUCCESS, 12)
}

fn write_handle_result(
    user_out: *mut u8,
    out_len: u32,
    status: NTSTATUS,
    handle: u64,
) -> (NTSTATUS, usize) {
    if user_out.is_null() || out_len < 16 {
        return (STATUS_BUFFER_TOO_SMALL, 0);
    }
    let mut hdr = [0u8; 16];
    hdr[0..4].copy_from_slice(&16u32.to_le_bytes());
    hdr[4..8].copy_from_slice(&(status as u32).to_le_bytes());
    hdr[8..16].copy_from_slice(&handle.to_le_bytes());
    // SAFETY: fault-protected write to caller output buffer.
    if unsafe { capture::copy_to_caller(user_out, &hdr, USER_MODE) }.is_err() {
        return (STATUS_INVALID_PARAMETER, 0);
    }
    (STATUS_SUCCESS, 16)
}

fn write_status_result(
    user_out: *mut u8,
    out_len: u32,
    status: NTSTATUS,
    dev_status: u32,
    problem: u32,
    problem_status: NTSTATUS,
) -> (NTSTATUS, usize) {
    if user_out.is_null() || out_len < 20 {
        return (STATUS_BUFFER_TOO_SMALL, 0);
    }
    let mut hdr = [0u8; 20];
    hdr[0..4].copy_from_slice(&20u32.to_le_bytes());
    hdr[4..8].copy_from_slice(&(status as u32).to_le_bytes());
    hdr[8..12].copy_from_slice(&dev_status.to_le_bytes());
    hdr[12..16].copy_from_slice(&problem.to_le_bytes());
    hdr[16..20].copy_from_slice(&(problem_status as u32).to_le_bytes());
    // SAFETY: fault-protected write to caller output buffer.
    if unsafe { capture::copy_to_caller(user_out, &hdr, USER_MODE) }.is_err() {
        return (STATUS_INVALID_PARAMETER, 0);
    }
    (STATUS_SUCCESS, 20)
}

fn write_buffer_result(
    user_out: *mut u8,
    out_len: u32,
    status: NTSTATUS,
    kind: u32,
    data: &[u8],
) -> (NTSTATUS, usize) {
    if user_out.is_null() || out_len < 20 {
        return (STATUS_BUFFER_TOO_SMALL, 0);
    }
    if !nt_success(status) {
        let mut hdr = [0u8; 20];
        hdr[0..4].copy_from_slice(&20u32.to_le_bytes());
        hdr[4..8].copy_from_slice(&(status as u32).to_le_bytes());
        hdr[8..12].copy_from_slice(&(data.len() as u32).to_le_bytes());
        hdr[12..16].copy_from_slice(&kind.to_le_bytes());
        // SAFETY: fault-protected write to caller output buffer.
        if unsafe { capture::copy_to_caller(user_out, &hdr, USER_MODE) }.is_err() {
            return (STATUS_INVALID_PARAMETER, 0);
        }
        return (STATUS_SUCCESS, 20);
    }
    let avail = (out_len as usize).saturating_sub(20);
    if avail < data.len() {
        let mut hdr = [0u8; 20];
        hdr[0..4].copy_from_slice(&20u32.to_le_bytes());
        hdr[4..8].copy_from_slice(&(STATUS_BUFFER_TOO_SMALL as u32).to_le_bytes());
        hdr[8..12].copy_from_slice(&(data.len() as u32).to_le_bytes());
        hdr[12..16].copy_from_slice(&kind.to_le_bytes());
        // SAFETY: fault-protected write to caller output buffer.
        if unsafe { capture::copy_to_caller(user_out, &hdr, USER_MODE) }.is_err() {
            return (STATUS_INVALID_PARAMETER, 0);
        }
        return (STATUS_SUCCESS, 20);
    }
    let mut hdr = [0u8; 16];
    hdr[0..4].copy_from_slice(&20u32.to_le_bytes());
    hdr[4..8].copy_from_slice(&(STATUS_SUCCESS as u32).to_le_bytes());
    hdr[8..12].copy_from_slice(&(data.len() as u32).to_le_bytes());
    hdr[12..16].copy_from_slice(&kind.to_le_bytes());
    // SAFETY: fault-protected writes within caller's `[user_out, user_out + out_len)`.
    unsafe {
        if capture::copy_to_caller(user_out, &hdr, USER_MODE).is_err() {
            return (STATUS_INVALID_PARAMETER, 0);
        }
        if !data.is_empty() && capture::copy_to_caller(user_out.add(16), data, USER_MODE).is_err() {
            return (STATUS_INVALID_PARAMETER, 0);
        }
    }
    (STATUS_SUCCESS, 20 + data.len())
}

fn encode_multi_sz(items: &[String]) -> Vec<u8> {
    let mut out = Vec::new();
    for item in items {
        for u in item.encode_utf16() {
            out.extend_from_slice(&u.to_le_bytes());
        }
        out.extend_from_slice(&0u16.to_le_bytes());
    }
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn driver_database_hives() -> Vec<String> {
    let mut hives = Vec::new();
    for name in ["SYSTEM", "DRIVERS"] {
        if crate::cm::exists(&format!("Machine\\{name}\\DriverDatabase")) {
            hives.push(String::from(name));
        }
    }
    hives
}

/// Resolve a DriverDatabase sub-object (`DriverPackages`, `DriverInfFiles`,
/// `DeviceIds`) to its relative `Machine\...` registry path. `id` may be
/// `@<hive>:<name>`, `<hive>\<name>`, or bare `<name>` (searching `SYSTEM` then
/// `DRIVERS`).
fn resolve_driver_db_path(section: &str, id: &str) -> Option<String> {
    if let Some(rest) = id.strip_prefix('@')
        && let Some((hive, name)) = rest.split_once(':')
        && (hive.eq_ignore_ascii_case("SYSTEM") || hive.eq_ignore_ascii_case("DRIVERS"))
    {
        let p = format!("Machine\\{hive}\\DriverDatabase\\{section}\\{name}");
        return crate::cm::exists(&p).then_some(p);
    }
    if let Some((hive, rest)) = id.split_once('\\')
        && (hive.eq_ignore_ascii_case("SYSTEM") || hive.eq_ignore_ascii_case("DRIVERS"))
    {
        let p = format!("Machine\\{hive}\\DriverDatabase\\{section}\\{rest}");
        return crate::cm::exists(&p).then_some(p);
    }
    for hive in ["SYSTEM", "DRIVERS"] {
        let p = format!("Machine\\{hive}\\DriverDatabase\\{section}\\{id}");
        if crate::cm::exists(&p) {
            return Some(p);
        }
    }
    None
}

fn find_node(instance: &str) -> Option<(Node, crate::ob::object::ObRef)> {
    let pdo = if instance.eq_ignore_ascii_case("HTREE\\ROOT\\0") {
        super::root::root().addr()
    } else {
        node::by_instance(instance)?
    };
    node::with(pdo, |n| {
        let ptr = core::ptr::with_exposed_provenance_mut::<u8>(pdo);
        // SAFETY: `node::TREE` holds a reference to `pdo` while locked.
        let held = unsafe { crate::ob::object::ObRef::new(ptr) };
        (n.clone(), held)
    })
}

fn node_status_and_problem(found: &Node) -> (u32, u32) {
    let mut flags = DN_NT_ENUMERATOR | DN_NT_DRIVER | DN_DISABLEABLE;
    if found.instance.len() >= 5 && found.instance[..5].eq_ignore_ascii_case("ROOT\\") {
        flags |= DN_ROOT_ENUMERATED;
    }
    if found.state == State::Started {
        flags |= DN_STARTED | DN_DRIVER_LOADED;
        (flags, 0)
    } else if found.problem != 0 {
        flags |= DN_HAS_PROBLEM;
        (flags, found.problem)
    } else {
        (flags, 0)
    }
}

fn handle_get_device_id_list(in_buf: &[u8], user_out: *mut u8, out_len: u32) -> (NTSTATUS, usize) {
    if in_buf.len() < 24 {
        return (STATUS_INVALID_PARAMETER, 0);
    }
    let flags = u32_at(in_buf, 4);
    let filter = match copy_user_wide(u64_at(in_buf, 8), u32_at(in_buf, 16)) {
        Ok(f) => f,
        Err(st) => return (st, 0),
    };
    let mut instances = Vec::new();
    for pdo in node::all() {
        let Some(n) = node::get(pdo) else {
            continue;
        };
        if n.instance.is_empty() || n.instance.eq_ignore_ascii_case("HTREE\\ROOT\\0") {
            continue;
        }
        let matches = if let Some(ref flt) = filter {
            if (flags & CM_GETIDLIST_FILTER_ENUMERATOR) != 0 {
                n.instance
                    .split('\\')
                    .next()
                    .is_some_and(|e| e.eq_ignore_ascii_case(flt))
            } else if (flags & CM_GETIDLIST_FILTER_SERVICE) != 0 {
                let svc = n
                    .service
                    .clone()
                    .or_else(|| registry::string(&registry::enum_key(&n.instance), "Service"));
                svc.is_some_and(|s| s.eq_ignore_ascii_case(flt))
            } else if (flags & CM_GETIDLIST_FILTER_CLASS) != 0 {
                let cls = n
                    .class
                    .clone()
                    .or_else(|| registry::string(&registry::enum_key(&n.instance), "ClassGUID"));
                cls.is_some_and(|c| c.eq_ignore_ascii_case(flt))
            } else {
                true
            }
        } else {
            true
        };
        if matches {
            instances.push(n.instance);
        }
    }
    instances.sort_by_key(|a| a.to_ascii_uppercase());
    let data = encode_multi_sz(&instances);
    write_buffer_result(user_out, out_len, STATUS_SUCCESS, 0, &data)
}

fn handle_get_device_interface_list(
    in_buf: &[u8],
    user_out: *mut u8,
    out_len: u32,
) -> (NTSTATUS, usize) {
    if in_buf.len() < 40 {
        return (STATUS_INVALID_PARAMETER, 0);
    }
    let mut guid = [0u8; 16];
    guid.copy_from_slice(&in_buf[8..24]);
    let dev_filter = match copy_user_wide(u64_at(in_buf, 24), u32_at(in_buf, 32)) {
        Ok(f) => f,
        Err(st) => return (st, 0),
    };
    let dev_needle = dev_filter.map(|s| s.replace('\\', "#").to_ascii_uppercase());
    let mut links = Vec::new();
    for raw in interface::enabled_links(&guid) {
        let user_link = if let Some(rest) = raw.strip_prefix("\\??\\") {
            format!("\\\\?\\{rest}")
        } else {
            raw
        };
        if let Some(ref needle) = dev_needle
            && !user_link.to_ascii_uppercase().contains(needle.as_str())
        {
            continue;
        }
        links.push(user_link);
    }
    let data = encode_multi_sz(&links);
    write_buffer_result(user_out, out_len, STATUS_SUCCESS, 0, &data)
}

fn handle_enumerate_subkeys(in_buf: &[u8], user_out: *mut u8, out_len: u32) -> (NTSTATUS, usize) {
    if in_buf.len() < 20 {
        return (STATUS_INVALID_PARAMETER, 0);
    }
    let obj_type = u32_at(in_buf, 8);
    let index = u32_at(in_buf, 12) as usize;
    let parent = match obj_type {
        CM_OBJECT_DEVICE => "Machine\\System\\CurrentControlSet\\Enum",
        CM_OBJECT_CLASS => "Machine\\System\\CurrentControlSet\\Control\\Class",
        _ => return write_buffer_result(user_out, out_len, STATUS_NO_MORE_ENTRIES, 0, &[]),
    };
    let keys = crate::cm::subkeys(parent);
    match keys.get(index) {
        Some(name) => {
            let data = ids::sz(name);
            write_buffer_result(user_out, out_len, STATUS_SUCCESS, 0, &data)
        }
        None => write_buffer_result(user_out, out_len, STATUS_NO_MORE_ENTRIES, 0, &[]),
    }
}

fn handle_get_object_list(in_buf: &[u8], user_out: *mut u8, out_len: u32) -> (NTSTATUS, usize) {
    if in_buf.len() < 40 {
        return (STATUS_INVALID_PARAMETER, 0);
    }
    let obj_type = u32_at(in_buf, 8);
    let items = match obj_type {
        CM_OBJECT_DRIVER_DATABASE => driver_database_hives(),
        CM_OBJECT_DRIVER_PACKAGE | CM_OBJECT_DRIVER_INF_FILE | CM_OBJECT_DRIVER_DEVICE_ID => {
            let section = match obj_type {
                CM_OBJECT_DRIVER_PACKAGE => "DriverPackages",
                CM_OBJECT_DRIVER_INF_FILE => "DriverInfFiles",
                _ => "DeviceIds",
            };
            let mut all = Vec::new();
            for hive in driver_database_hives() {
                for sub in
                    crate::cm::subkeys(&format!("Machine\\{hive}\\DriverDatabase\\{section}"))
                {
                    if !all.iter().any(|e: &String| e.eq_ignore_ascii_case(&sub)) {
                        all.push(sub);
                    }
                }
            }
            all
        }
        CM_OBJECT_CLASS => crate::cm::subkeys("Machine\\System\\CurrentControlSet\\Control\\Class"),
        _ => Vec::new(),
    };
    let data = encode_multi_sz(&items);
    write_buffer_result(user_out, out_len, STATUS_SUCCESS, 0, &data)
}

fn handle_validate_device(in_buf: &[u8], user_out: *mut u8, out_len: u32) -> (NTSTATUS, usize) {
    if in_buf.len() < 36 {
        return (STATUS_INVALID_PARAMETER, 0);
    }
    let id = match copy_user_wide(u64_at(in_buf, 16), u32_at(in_buf, 24)) {
        Ok(Some(s)) => s,
        Ok(None) => return write_basic_result(user_out, out_len, STATUS_NO_SUCH_DEVICE),
        Err(st) => return (st, 0),
    };
    let exists =
        find_node(&id).is_some() || crate::cm::read(&registry::enum_key(&id), "HardwareID").is_ok();
    let st = if exists {
        STATUS_SUCCESS
    } else {
        STATUS_NO_SUCH_DEVICE
    };
    write_basic_result(user_out, out_len, st)
}

fn handle_get_device_status(in_buf: &[u8], user_out: *mut u8, out_len: u32) -> (NTSTATUS, usize) {
    if in_buf.len() < 36 {
        return (STATUS_INVALID_PARAMETER, 0);
    }
    let id = match copy_user_wide(u64_at(in_buf, 16), u32_at(in_buf, 24)) {
        Ok(Some(s)) => s,
        Ok(None) => return write_status_result(user_out, out_len, STATUS_NO_SUCH_DEVICE, 0, 0, 0),
        Err(st) => return (st, 0),
    };
    let Some((found, _held)) = find_node(&id) else {
        return write_status_result(user_out, out_len, STATUS_NO_SUCH_DEVICE, 0, 0, 0);
    };
    let (dev_status, problem) = node_status_and_problem(&found);
    write_status_result(user_out, out_len, STATUS_SUCCESS, dev_status, problem, 0)
}

fn handle_get_device_depth(in_buf: &[u8], user_out: *mut u8, out_len: u32) -> (NTSTATUS, usize) {
    if in_buf.len() < 36 {
        return (STATUS_INVALID_PARAMETER, 0);
    }
    let id = match copy_user_wide(u64_at(in_buf, 16), u32_at(in_buf, 24)) {
        Ok(Some(s)) => s,
        Ok(None) => return write_depth_result(user_out, out_len, STATUS_NO_SUCH_DEVICE, 0),
        Err(st) => return (st, 0),
    };
    let Some((found, _held)) = find_node(&id) else {
        return write_depth_result(user_out, out_len, STATUS_NO_SUCH_DEVICE, 0);
    };
    write_depth_result(user_out, out_len, STATUS_SUCCESS, found.level)
}

fn write_query_remove_result(
    user_out: *mut u8,
    out_len: u32,
    status: NTSTATUS,
    veto_type: u32,
) -> (NTSTATUS, usize) {
    if user_out.is_null() || out_len < 20 {
        return (STATUS_BUFFER_TOO_SMALL, 0);
    }
    let mut hdr = [0u8; 20];
    hdr[0..4].copy_from_slice(&20u32.to_le_bytes());
    hdr[4..8].copy_from_slice(&(status as u32).to_le_bytes());
    hdr[8..12].copy_from_slice(&veto_type.to_le_bytes());
    // SAFETY: fault-protected write to caller output buffer.
    if unsafe { capture::copy_to_caller(user_out, &hdr, USER_MODE) }.is_err() {
        return (STATUS_INVALID_PARAMETER, 0);
    }
    (STATUS_SUCCESS, 20)
}

fn handle_query_remove(
    in_buf: &[u8],
    user_out: *mut u8,
    out_len: u32,
    mode: i8,
) -> (NTSTATUS, usize) {
    if in_buf.len() < 36 {
        return (STATUS_INVALID_PARAMETER, 0);
    }
    if !caller_can_mutate(mode) {
        return write_query_remove_result(
            user_out,
            out_len,
            nk_ntabi::status::STATUS_ACCESS_DENIED,
            0,
        );
    }
    let id = match copy_user_wide(u64_at(in_buf, 16), u32_at(in_buf, 24)) {
        Ok(Some(s)) => s,
        Ok(None) => return write_query_remove_result(user_out, out_len, STATUS_NO_SUCH_DEVICE, 0),
        Err(st) => return (st, 0),
    };
    let Some((found, _held)) = find_node(&id) else {
        return write_query_remove_result(user_out, out_len, STATUS_NO_SUCH_DEVICE, 0);
    };
    let (st, veto) = match engine::query_remove_device(found.pdo) {
        Ok(()) => (STATUS_SUCCESS, 0),
        Err((s, v)) => (s, v),
    };
    write_query_remove_result(user_out, out_len, st, veto)
}

fn handle_device_action(
    in_buf: &[u8],
    user_out: *mut u8,
    out_len: u32,
    mode: i8,
) -> (NTSTATUS, usize) {
    if in_buf.len() < 36 {
        return (STATUS_INVALID_PARAMETER, 0);
    }
    if !caller_can_mutate(mode) {
        return write_basic_result(user_out, out_len, nk_ntabi::status::STATUS_ACCESS_DENIED);
    }
    let id = match copy_user_wide(u64_at(in_buf, 16), u32_at(in_buf, 24)) {
        Ok(Some(s)) => s,
        Ok(None) => return write_basic_result(user_out, out_len, STATUS_NO_SUCH_DEVICE),
        Err(st) => return (st, 0),
    };
    let Some((found, _held)) = find_node(&id) else {
        return write_basic_result(user_out, out_len, STATUS_NO_SUCH_DEVICE);
    };
    engine::restart_device(found.pdo);
    write_basic_result(user_out, out_len, STATUS_SUCCESS)
}

fn handle_get_related(in_buf: &[u8], user_out: *mut u8, out_len: u32) -> (NTSTATUS, usize) {
    if in_buf.len() < 36 {
        return (STATUS_INVALID_PARAMETER, 0);
    }
    let id = match copy_user_wide(u64_at(in_buf, 16), u32_at(in_buf, 24)) {
        Ok(Some(s)) => s,
        Ok(None) => return write_buffer_result(user_out, out_len, STATUS_NO_SUCH_DEVICE, 0, &[]),
        Err(st) => return (st, 0),
    };
    let relation = u32_at(in_buf, 28);
    let Some((found, _held)) = find_node(&id) else {
        return write_buffer_result(user_out, out_len, STATUS_NO_SUCH_DEVICE, 0, &[]);
    };
    let target_pdo = match relation {
        1 => (found.parent != 0).then_some(found.parent),
        2 => found.children.first().copied(),
        3 => node::get(found.parent).and_then(|parent| {
            let pos = parent.children.iter().position(|&c| c == found.pdo)?;
            parent.children.get(pos + 1).copied()
        }),
        _ => None,
    };
    let Some(rel_node) = target_pdo.and_then(node::get) else {
        return write_buffer_result(user_out, out_len, STATUS_NO_SUCH_DEVICE, 0, &[]);
    };
    let data = ids::sz(&rel_node.instance);
    write_buffer_result(user_out, out_len, STATUS_SUCCESS, 0, &data)
}

fn device_reg_property(found: &Node, prop: u32) -> Option<(u32, Vec<u8>)> {
    let key = registry::enum_key(&found.instance);
    let pdo = core::ptr::with_exposed_provenance_mut::<DEVICE_OBJECT>(found.pdo);
    let read_val = |name: &str| crate::cm::read(&key, name).ok();
    match prop {
        1 => read_val("DeviceDesc"),
        2 => read_val("HardwareID"),
        3 => read_val("CompatibleIDs"),
        5 => read_val("Service"),
        8 => read_val("Class").or_else(|| {
            found
                .class
                .as_deref()
                .and_then(|c| registry::string(&registry::class_key(c), "Class"))
                .map(|s| (registry::REG_SZ, ids::sz(&s)))
        }),
        9 => read_val("ClassGUID"),
        10 => read_val("Driver"),
        11 => read_val("ConfigFlags")
            .or_else(|| Some((registry::REG_DWORD, 0u32.to_le_bytes().to_vec()))),
        12 => read_val("Mfg"),
        13 => read_val("FriendlyName"),
        14 => read_val("LocationInformation"),
        15 => export::property(found, pdo, export::PHYSICAL_DEVICE_OBJECT_NAME)
            .map(|b| (registry::REG_SZ, b)),
        16 => read_val("Capabilities").or_else(|| {
            Some((
                registry::REG_DWORD,
                found.capabilities.to_le_bytes().to_vec(),
            ))
        }),
        17 => read_val("UINumber"),
        18 => read_val("UpperFilters"),
        19 => read_val("LowerFilters"),
        20 => export::property(found, pdo, export::BUS_TYPE_GUID).map(|b| (3, b)),
        21 => {
            export::property(found, pdo, export::LEGACY_BUS_TYPE).map(|b| (registry::REG_DWORD, b))
        }
        22 => export::property(found, pdo, export::BUS_NUMBER).map(|b| (registry::REG_DWORD, b)),
        23 => export::property(found, pdo, export::ENUMERATOR_NAME).map(|b| (registry::REG_SZ, b)),
        29 => read_val("Address").or_else(|| {
            export::property(found, pdo, export::ADDRESS).map(|b| (registry::REG_DWORD, b))
        }),
        35 => export::property(found, pdo, export::INSTALL_STATE).map(|b| (registry::REG_DWORD, b)),
        37 => read_val("ContainerID"),
        _ => None,
    }
}

fn handle_get_registry_property(
    in_buf: &[u8],
    user_out: *mut u8,
    out_len: u32,
) -> (NTSTATUS, usize) {
    if in_buf.len() < 56 {
        return (STATUS_INVALID_PARAMETER, 0);
    }
    let id = match copy_user_wide(u64_at(in_buf, 16), u32_at(in_buf, 24)) {
        Ok(Some(s)) => s,
        Ok(None) => return write_buffer_result(user_out, out_len, STATUS_NO_SUCH_DEVICE, 0, &[]),
        Err(st) => return (st, 0),
    };
    let prop = u32_at(in_buf, 28);
    let Some((found, _held)) = find_node(&id) else {
        return write_buffer_result(user_out, out_len, STATUS_NO_SUCH_DEVICE, 0, &[]);
    };
    match device_reg_property(&found, prop) {
        Some((reg_type, data)) => {
            write_buffer_result(user_out, out_len, STATUS_SUCCESS, reg_type, &data)
        }
        None => write_buffer_result(user_out, out_len, STATUS_NOT_FOUND, 0, &[]),
    }
}

fn handle_get_object_property_keys(
    in_buf: &[u8],
    user_out: *mut u8,
    out_len: u32,
) -> (NTSTATUS, usize) {
    if in_buf.len() < 36 {
        return (STATUS_INVALID_PARAMETER, 0);
    }
    let obj_type = u32_at(in_buf, 8);
    let id = match copy_user_wide(u64_at(in_buf, 16), u32_at(in_buf, 24)) {
        Ok(Some(s)) => s,
        Ok(None) => return write_buffer_result(user_out, out_len, STATUS_NOT_FOUND, 0, &[]),
        Err(st) => return (st, 0),
    };
    let mut keys: Vec<DEVPROPKEY> = Vec::new();
    if obj_type == CM_OBJECT_DEVICE {
        let Some((found, _held)) = find_node(&id) else {
            return write_buffer_result(user_out, out_len, STATUS_NO_SUCH_DEVICE, 0, &[]);
        };
        for pid in [
            2u32, 3, 4, 6, 9, 10, 11, 12, 13, 14, 15, 16, 17, 23, 24, 30, 38,
        ] {
            let k = DEVPROPKEY {
                fmtid: DEVICE_CATEGORY,
                pid,
            };
            if device_object_property(&found, &k).is_some() {
                keys.push(k);
            }
        }
    }
    let Ok(mut raw) = crate::rt::try_vec_with_capacity::<u8>(keys.len() * 20) else {
        return (nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES, 0);
    };
    for k in keys {
        raw.extend_from_slice(&k.fmtid);
        raw.extend_from_slice(&k.pid.to_le_bytes());
    }
    write_buffer_result(user_out, out_len, STATUS_SUCCESS, 0, &raw)
}

fn device_object_property(found: &Node, key: &DEVPROPKEY) -> Option<(u32, Vec<u8>)> {
    let pdo = core::ptr::with_exposed_provenance_mut::<DEVICE_OBJECT>(found.pdo);
    if let Some(val) = export::computed(found, pdo, key) {
        return Some(val);
    }
    let prop_path = registry::property_key(&found.instance, &key.fmtid, key.pid);
    if let Ok((kind, data)) = crate::cm::read(&prop_path, "")
        && kind & 0xFFFF_0000 == registry::DEVPROP_REGISTRY_TYPE
    {
        return Some((kind & 0xFFFF, data));
    }
    match (key.fmtid, key.pid) {
        (DEVICE_CATEGORY, pid) => {
            let (reg_type, data) = device_reg_property(found, pid.checked_sub(1)?)?;
            let dev_type = match pid {
                10 | 21 | 38 => {
                    if reg_type == registry::REG_SZ {
                        let text = ids::from_sz(&data);
                        return Some((DEVPROP_TYPE_GUID, ids::guid_from_text(&text)?.to_vec()));
                    }
                    DEVPROP_TYPE_GUID
                }
                _ => match reg_type {
                    registry::REG_SZ | 2 => DEVPROP_TYPE_STRING,
                    registry::REG_MULTI_SZ => DEVPROP_TYPE_STRING_LIST,
                    registry::REG_DWORD => DEVPROP_TYPE_UINT32,
                    _ => 0x1003,
                },
            };
            Some((dev_type, data))
        }
        (RELATIONS_CATEGORY, 2) => {
            let (status, _) = node_status_and_problem(found);
            Some((DEVPROP_TYPE_UINT32, status.to_le_bytes().to_vec()))
        }
        (RELATIONS_CATEGORY, 3) => {
            let (_, problem) = node_status_and_problem(found);
            Some((DEVPROP_TYPE_UINT32, problem.to_le_bytes().to_vec()))
        }
        (RELATIONS_CATEGORY, 9) => {
            let children: Vec<String> = found
                .children
                .iter()
                .filter_map(|&c| node::get(c).map(|n| n.instance))
                .collect();
            if children.is_empty() {
                None
            } else {
                Some((DEVPROP_TYPE_STRING_LIST, encode_multi_sz(&children)))
            }
        }
        (RELATIONS_CATEGORY, 10) => {
            let parent = node::get(found.parent)?;
            let siblings: Vec<String> = parent
                .children
                .iter()
                .filter(|&&c| c != found.pdo)
                .filter_map(|&c| node::get(c).map(|n| n.instance))
                .collect();
            if siblings.is_empty() {
                None
            } else {
                Some((DEVPROP_TYPE_STRING_LIST, encode_multi_sz(&siblings)))
            }
        }
        (PRESENT_CATEGORY, 5) => Some((DEVPROP_TYPE_BOOLEAN, alloc::vec![0xFFu8])),
        _ => None,
    }
}

fn read_stored_devprop(base_key: &str, key: &DEVPROPKEY) -> Option<(u32, Vec<u8>)> {
    let prop_path = format!(
        "{base_key}\\Properties\\{}\\{:04X}",
        ids::guid_text(&key.fmtid),
        key.pid
    );
    let (kind, data) = crate::cm::read(&prop_path, "").ok()?;
    (kind & 0xFFFF_0000 == registry::DEVPROP_REGISTRY_TYPE).then_some((kind & 0xFFFF, data))
}

fn class_object_property(id: &str, key: &DEVPROPKEY) -> Option<(u32, Vec<u8>)> {
    let cls_key = registry::class_key(id);
    if let Some(val) = read_stored_devprop(&cls_key, key) {
        return Some(val);
    }
    if key.fmtid == CLASS_CATEGORY {
        let read_val = |name: &str| crate::cm::read(&cls_key, name).ok();
        return match key.pid {
            2 => read_val("").map(|(_, d)| (DEVPROP_TYPE_STRING, d)),
            3 => read_val("Class").map(|(_, d)| (DEVPROP_TYPE_STRING, d)),
            10 => read_val("NoUseClass").map(|_| (DEVPROP_TYPE_BOOLEAN, alloc::vec![0xFFu8])),
            19 => read_val("UpperFilters").map(|(_, d)| (DEVPROP_TYPE_STRING_LIST, d)),
            20 => read_val("LowerFilters").map(|(_, d)| (DEVPROP_TYPE_STRING_LIST, d)),
            25 => read_val("Characteristics").map(|(_, d)| (DEVPROP_TYPE_UINT32, d)),
            _ => None,
        };
    }
    None
}

fn driver_package_property(id: &str, key: &DEVPROPKEY) -> Option<(u32, Vec<u8>)> {
    let pkg_key = resolve_driver_db_path("DriverPackages", id)?;
    if let Some(val) = read_stored_devprop(&pkg_key, key) {
        return Some(val);
    }
    if key.fmtid != DRVPKG_CATEGORY {
        return None;
    }
    match key.pid {
        2 => crate::cm::read(&pkg_key, "")
            .ok()
            .map(|(_, d)| (DEVPROP_TYPE_STRING, d)),
        7 => crate::cm::read(&pkg_key, "SignerScore")
            .ok()
            .map(|(_, d)| (DEVPROP_TYPE_UINT32, d)),
        8 => crate::cm::read(&pkg_key, "StatusFlags")
            .ok()
            .map(|(_, d)| (DEVPROP_TYPE_UINT32, d)),
        10 => {
            // `Version` binary blob: u16 processor architecture at offset 2.
            let (_, ver) = crate::cm::read(&pkg_key, "Version").ok()?;
            Some((DEVPROP_TYPE_UINT16, ver.get(2..4)?.to_vec()))
        }
        12 => {
            // `Version` binary blob: 16-byte class GUID at offset 8.
            let (_, ver) = crate::cm::read(&pkg_key, "Version").ok()?;
            Some((DEVPROP_TYPE_GUID, ver.get(8..24)?.to_vec()))
        }
        13 => crate::cm::read(&pkg_key, "Provider")
            .ok()
            .map(|(_, d)| (DEVPROP_TYPE_STRING, d)),
        14 => {
            // `Version` binary blob: FILETIME DriverDate at offset 24.
            let (_, ver) = crate::cm::read(&pkg_key, "Version").ok()?;
            Some((DEVPROP_TYPE_FILETIME, ver.get(24..32)?.to_vec()))
        }
        15 => {
            // `Version` binary blob: u64 DriverVersion at offset 32.
            let (_, ver) = crate::cm::read(&pkg_key, "Version").ok()?;
            Some((DEVPROP_TYPE_UINT64, ver.get(32..40)?.to_vec()))
        }
        _ => None,
    }
}

fn driver_inf_property(id: &str, key: &DEVPROPKEY) -> Option<(u32, Vec<u8>)> {
    let inf_key = resolve_driver_db_path("DriverInfFiles", id)?;
    if let Some(val) = read_stored_devprop(&inf_key, key) {
        return Some(val);
    }
    if key.fmtid != DRVINF_CATEGORY {
        return None;
    }
    match key.pid {
        2 => crate::cm::read(&inf_key, "")
            .ok()
            .map(|(_, d)| (DEVPROP_TYPE_STRING_LIST, d)),
        3 => crate::cm::read(&inf_key, "Active")
            .ok()
            .map(|(_, d)| (DEVPROP_TYPE_STRING, d)),
        _ => None,
    }
}

fn driver_device_id_property(id: &str, key: &DEVPROPKEY) -> Option<(u32, Vec<u8>)> {
    if key.fmtid != DRVDEVID_CATEGORY {
        return None;
    }
    if key.pid == 2 {
        let mut infs = Vec::new();
        for hive in driver_database_hives() {
            let p = format!("Machine\\{hive}\\DriverDatabase\\DeviceIds\\{id}");
            for (name, _, _) in crate::cm::values(&p) {
                if !name.is_empty() && !infs.iter().any(|e: &String| e.eq_ignore_ascii_case(&name))
                {
                    infs.push(name);
                }
            }
        }
        if infs.is_empty() {
            return None;
        }
        return Some((DEVPROP_TYPE_STRING_LIST, encode_multi_sz(&infs)));
    }
    None
}

fn handle_get_object_property(in_buf: &[u8], user_out: *mut u8, out_len: u32) -> (NTSTATUS, usize) {
    if in_buf.len() < 48 {
        return (STATUS_INVALID_PARAMETER, 0);
    }
    let obj_type = u32_at(in_buf, 8);
    let id = match copy_user_wide(u64_at(in_buf, 16), u32_at(in_buf, 24)) {
        Ok(Some(s)) => s,
        Ok(None) => return write_buffer_result(user_out, out_len, STATUS_NOT_FOUND, 0, &[]),
        Err(st) => return (st, 0),
    };
    let mut fmtid = [0u8; 16];
    fmtid.copy_from_slice(&in_buf[28..44]);
    let pid = u32_at(in_buf, 44);
    let key = DEVPROPKEY { fmtid, pid };

    let result = match obj_type {
        CM_OBJECT_DEVICE => {
            let Some((found, _held)) = find_node(&id) else {
                return write_buffer_result(user_out, out_len, STATUS_NO_SUCH_DEVICE, 0, &[]);
            };
            device_object_property(&found, &key)
        }
        CM_OBJECT_CLASS => class_object_property(&id, &key),
        CM_OBJECT_DRIVER_PACKAGE => driver_package_property(&id, &key),
        CM_OBJECT_DRIVER_INF_FILE => driver_inf_property(&id, &key),
        CM_OBJECT_DRIVER_DEVICE_ID => driver_device_id_property(&id, &key),
        _ => None,
    };
    match result {
        Some((dtype, data)) => write_buffer_result(user_out, out_len, STATUS_SUCCESS, dtype, &data),
        None => write_buffer_result(user_out, out_len, STATUS_NOT_FOUND, 0, &[]),
    }
}

/// Map `DEVPKEY_Device_*` (`DEVICE_CATEGORY`) PIDs to their canonical Enum
/// registry value name and Win32 registry type.
fn device_category_enum_value(pid: u32) -> Option<(&'static str, u32)> {
    match pid {
        2 => Some(("DeviceDesc", registry::REG_SZ)),
        3 => Some(("HardwareID", registry::REG_MULTI_SZ)),
        4 => Some(("CompatibleIDs", registry::REG_MULTI_SZ)),
        6 => Some(("Service", registry::REG_SZ)),
        9 => Some(("Class", registry::REG_SZ)),
        10 => Some(("ClassGUID", registry::REG_SZ)),
        11 => Some(("Driver", registry::REG_SZ)),
        12 => Some(("ConfigFlags", registry::REG_DWORD)),
        13 => Some(("Mfg", registry::REG_SZ)),
        14 => Some(("FriendlyName", registry::REG_SZ)),
        15 => Some(("LocationInformation", registry::REG_SZ)),
        17 => Some(("Capabilities", registry::REG_DWORD)),
        18 => Some(("UINumber", registry::REG_DWORD)),
        19 => Some(("UpperFilters", registry::REG_MULTI_SZ)),
        20 => Some(("LowerFilters", registry::REG_MULTI_SZ)),
        38 => Some(("ContainerID", registry::REG_SZ)),
        _ => None,
    }
}

fn handle_set_object_property(
    in_buf: &[u8],
    user_out: *mut u8,
    out_len: u32,
    mode: i8,
) -> (NTSTATUS, usize) {
    if in_buf.len() < 68 {
        return (STATUS_INVALID_PARAMETER, 0);
    }
    if !caller_can_mutate(mode) {
        return write_basic_result(user_out, out_len, nk_ntabi::status::STATUS_ACCESS_DENIED);
    }
    let obj_type = u32_at(in_buf, 8);
    let id = match copy_user_wide(u64_at(in_buf, 16), u32_at(in_buf, 24)) {
        Ok(Some(s)) if valid_object_id(&s) => s,
        Ok(Some(_)) => return write_basic_result(user_out, out_len, STATUS_INVALID_PARAMETER),
        Ok(None) => return write_basic_result(user_out, out_len, STATUS_NOT_FOUND),
        Err(st) => return (st, 0),
    };
    let mut fmtid = [0u8; 16];
    fmtid.copy_from_slice(&in_buf[28..44]);
    let pid = u32_at(in_buf, 44);
    let key = DEVPROPKEY { fmtid, pid };
    let prop_type = u32_at(in_buf, 48);
    let data_ptr = u64_at(in_buf, 56);
    let data_len = u32_at(in_buf, 64);

    let data = if prop_type == 0 || data_len == 0 {
        Vec::new()
    } else {
        match copy_in_bytes(
            core::ptr::with_exposed_provenance(data_ptr as usize),
            data_len as usize,
            64 * 1024,
        ) {
            Ok(b) => b,
            Err(st) => return (st, 0),
        }
    };

    let base_key = match obj_type {
        CM_OBJECT_DEVICE => {
            if let Some((found, _held)) = find_node(&id) {
                registry::enum_key(&found.instance)
            } else {
                let p = registry::enum_key(&id);
                if crate::cm::exists(&p) {
                    p
                } else {
                    return write_basic_result(user_out, out_len, STATUS_NO_SUCH_DEVICE);
                }
            }
        }
        CM_OBJECT_CLASS => {
            if ids::guid_from_text(&id).is_none() {
                return write_basic_result(user_out, out_len, STATUS_INVALID_PARAMETER);
            }
            registry::class_key(&id)
        }
        CM_OBJECT_DRIVER_DATABASE => {
            if !id.eq_ignore_ascii_case("SYSTEM") && !id.eq_ignore_ascii_case("DRIVERS") {
                return write_basic_result(user_out, out_len, STATUS_INVALID_PARAMETER);
            }
            format!("Machine\\{id}\\DriverDatabase")
        }
        CM_OBJECT_DRIVER_PACKAGE => match resolve_driver_db_path("DriverPackages", &id) {
            Some(p) => p,
            None => return write_basic_result(user_out, out_len, STATUS_NOT_FOUND),
        },
        CM_OBJECT_DRIVER_INF_FILE => match resolve_driver_db_path("DriverInfFiles", &id) {
            Some(p) => p,
            None => return write_basic_result(user_out, out_len, STATUS_NOT_FOUND),
        },
        CM_OBJECT_DRIVER_DEVICE_ID => match resolve_driver_db_path("DeviceIds", &id) {
            Some(p) => p,
            None => return write_basic_result(user_out, out_len, STATUS_NOT_FOUND),
        },
        _ => return write_basic_result(user_out, out_len, STATUS_NOT_SUPPORTED),
    };

    let prop_path = format!(
        "{base_key}\\Properties\\{}\\{:04X}",
        ids::guid_text(&key.fmtid),
        key.pid
    );

    if prop_type == 0 {
        // `DEVPROP_TYPE_EMPTY`: delete the property (succeeding even if absent).
        crate::cm::delete_value(&prop_path, "");
        if obj_type == CM_OBJECT_DEVICE
            && key.fmtid == DEVICE_CATEGORY
            && let Some((val_name, _)) = device_category_enum_value(key.pid)
        {
            crate::cm::delete_value(&base_key, val_name);
        }
        return write_basic_result(user_out, out_len, STATUS_SUCCESS);
    }

    if obj_type == CM_OBJECT_DEVICE
        && key.fmtid == DEVICE_CATEGORY
        && let Some((val_name, reg_type)) = device_category_enum_value(key.pid)
    {
        let encoded = if (key.pid == 10 || key.pid == 38)
            && prop_type == DEVPROP_TYPE_GUID
            && data.len() >= 16
        {
            let mut g = [0u8; 16];
            g.copy_from_slice(&data[..16]);
            ids::sz(&ids::guid_text(&g))
        } else {
            data.clone()
        };
        if let Err(st) = crate::cm::write(&base_key, &[(val_name, reg_type, &encoded)]) {
            return write_basic_result(user_out, out_len, st);
        }
        crate::cm::delete_value(&prop_path, "");
        if key.pid == 10 {
            super::devquery::notify_device_changed(&id);
        }
        return write_basic_result(user_out, out_len, STATUS_SUCCESS);
    }

    let stored_type = registry::DEVPROP_REGISTRY_TYPE | (prop_type & 0xFFFF);
    let st = match crate::cm::write_path(&prop_path, &[("", stored_type, &data)]) {
        Ok(()) => STATUS_SUCCESS,
        Err(st) => st,
    };
    write_basic_result(user_out, out_len, st)
}

fn allocate_driver_subkey(enum_path: &str) -> Result<String, NTSTATUS> {
    let class_guid = registry::string(enum_path, "ClassGUID")
        .ok_or(nk_ntabi::status::STATUS_OBJECT_NAME_NOT_FOUND)?;
    if ids::guid_from_text(&class_guid).is_none() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let class_root = registry::class_key(&class_guid);
    for idx in 0u32..10000 {
        let sub = format!("{idx:04}");
        let full = format!("{class_root}\\{sub}");
        if !crate::cm::exists(&full) {
            let drv = format!("{class_guid}\\{sub}");
            crate::cm::write(&full, &[])?;
            crate::cm::write(enum_path, &[("Driver", registry::REG_SZ, &ids::sz(&drv))])?;
            return Ok(drv);
        }
    }
    Err(nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES)
}

fn handle_open_device_key(
    in_buf: &[u8],
    user_out: *mut u8,
    out_len: u32,
    mode: i8,
) -> (NTSTATUS, usize) {
    if in_buf.len() < 44 {
        return (STATUS_INVALID_PARAMETER, 0);
    }
    let flags = u32_at(in_buf, 4);
    let id = match copy_user_wide(u64_at(in_buf, 16), u32_at(in_buf, 24)) {
        Ok(Some(s)) if valid_object_id(&s) => s,
        Ok(Some(_)) => return write_handle_result(user_out, out_len, STATUS_INVALID_PARAMETER, 0),
        Ok(None) => return write_handle_result(user_out, out_len, STATUS_NO_SUCH_DEVICE, 0),
        Err(st) => return (st, 0),
    };
    let desired_access = u32_at(in_buf, 28);
    // `PiCMOpenDeviceKey` layout: `w7` = `samDesired`, `w8` = `ulHardwareProfile`,
    // `w9` = `Disposition` (`0` = `RegDisposition_OpenAlways`, `1` = `OpenExisting`).
    let disposition = u32_at(in_buf, 36);
    let create = disposition == 0;
    let enum_path = registry::enum_key(&id);
    // `CM_REGISTRY_SOFTWARE = 0x1` (and `PLUGPLAY_REGKEY_DRIVER = 0x2`).
    let is_software = (flags & 0x3) != 0;
    let full_path = if is_software {
        let drv = match registry::string(&enum_path, "Driver") {
            Some(d) if valid_driver_subkey(&d) => d,
            Some(_) => {
                return write_handle_result(
                    user_out,
                    out_len,
                    nk_ntabi::status::STATUS_OBJECT_NAME_NOT_FOUND,
                    0,
                );
            }
            None if create => {
                if !caller_can_mutate(mode) {
                    return write_handle_result(
                        user_out,
                        out_len,
                        nk_ntabi::status::STATUS_ACCESS_DENIED,
                        0,
                    );
                }
                match allocate_driver_subkey(&enum_path) {
                    Ok(d) => d,
                    Err(st) => return write_handle_result(user_out, out_len, st, 0),
                }
            }
            None => {
                return write_handle_result(
                    user_out,
                    out_len,
                    nk_ntabi::status::STATUS_OBJECT_NAME_NOT_FOUND,
                    0,
                );
            }
        };
        format!("\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Class\\{drv}")
    } else {
        format!("\\Registry\\{enum_path}\\Device Parameters")
    };
    open_and_write_handle(&full_path, desired_access, create, user_out, out_len)
}

fn handle_delete_device_key(
    in_buf: &[u8],
    user_out: *mut u8,
    out_len: u32,
    mode: i8,
) -> (NTSTATUS, usize) {
    if in_buf.len() < 36 {
        return (STATUS_INVALID_PARAMETER, 0);
    }
    if !caller_can_mutate(mode) {
        return write_basic_result(user_out, out_len, nk_ntabi::status::STATUS_ACCESS_DENIED);
    }
    let flags = u32_at(in_buf, 4);
    let id = match copy_user_wide(u64_at(in_buf, 16), u32_at(in_buf, 24)) {
        Ok(Some(s)) if valid_object_id(&s) => s,
        Ok(Some(_)) => return write_basic_result(user_out, out_len, STATUS_INVALID_PARAMETER),
        Ok(None) => return write_basic_result(user_out, out_len, STATUS_NO_SUCH_DEVICE),
        Err(st) => return (st, 0),
    };
    if (flags & 0x300) != 0 {
        return write_basic_result(
            user_out,
            out_len,
            nk_ntabi::status::STATUS_OBJECT_NAME_NOT_FOUND,
        );
    }
    let enum_path = registry::enum_key(&id);
    if (flags & 0x3) != 0 {
        if let Some(drv) = registry::string(&enum_path, "Driver") {
            if !valid_driver_subkey(&drv) {
                return write_basic_result(
                    user_out,
                    out_len,
                    nk_ntabi::status::STATUS_OBJECT_NAME_NOT_FOUND,
                );
            }
            let class_drv = format!("Machine\\System\\CurrentControlSet\\Control\\Class\\{drv}");
            let _ = crate::cm::delete_tree(&class_drv);
            crate::cm::delete_value(&enum_path, "Driver");
            return write_basic_result(user_out, out_len, STATUS_SUCCESS);
        }
        return write_basic_result(
            user_out,
            out_len,
            nk_ntabi::status::STATUS_OBJECT_NAME_NOT_FOUND,
        );
    }
    let hw_path = format!("{enum_path}\\Device Parameters");
    let st = if crate::cm::exists(&hw_path) {
        let _ = crate::cm::delete_tree(&hw_path);
        STATUS_SUCCESS
    } else {
        nk_ntabi::status::STATUS_OBJECT_NAME_NOT_FOUND
    };
    write_basic_result(user_out, out_len, st)
}

fn handle_open_class_key(in_buf: &[u8], user_out: *mut u8, out_len: u32) -> (NTSTATUS, usize) {
    if in_buf.len() < 44 {
        return (STATUS_INVALID_PARAMETER, 0);
    }
    let id = match copy_user_wide(u64_at(in_buf, 16), u32_at(in_buf, 24)) {
        Ok(Some(s)) if ids::guid_from_text(&s).is_some() => s,
        Ok(Some(_)) => return write_handle_result(user_out, out_len, STATUS_INVALID_PARAMETER, 0),
        Ok(None) => return write_handle_result(user_out, out_len, STATUS_NOT_FOUND, 0),
        Err(st) => return (st, 0),
    };
    let desired_access = u32_at(in_buf, 28);
    let disposition = u32_at(in_buf, 32);
    let create = disposition == 0;
    let full_path = format!("\\Registry\\{}", registry::class_key(&id));
    open_and_write_handle(&full_path, desired_access, create, user_out, out_len)
}

fn handle_open_object_key(in_buf: &[u8], user_out: *mut u8, out_len: u32) -> (NTSTATUS, usize) {
    if in_buf.len() < 44 {
        return (STATUS_INVALID_PARAMETER, 0);
    }
    let obj_type = u32_at(in_buf, 8);
    let id = match copy_user_wide(u64_at(in_buf, 16), u32_at(in_buf, 24)) {
        Ok(Some(s)) if valid_object_id(&s) => s,
        Ok(Some(_)) => return write_handle_result(user_out, out_len, STATUS_INVALID_PARAMETER, 0),
        Ok(None) => return write_handle_result(user_out, out_len, STATUS_NOT_FOUND, 0),
        Err(st) => return (st, 0),
    };
    let desired_access = u32_at(in_buf, 28);
    let disposition = u32_at(in_buf, 32);
    let create = disposition == 0 || disposition == 1;
    let rel_path = match obj_type {
        CM_OBJECT_DEVICE => Some(registry::enum_key(&id)),
        CM_OBJECT_CLASS => ids::guid_from_text(&id).map(|_| registry::class_key(&id)),
        CM_OBJECT_DRIVER_DATABASE => (id.eq_ignore_ascii_case("SYSTEM")
            || id.eq_ignore_ascii_case("DRIVERS"))
        .then(|| format!("Machine\\{id}\\DriverDatabase")),
        CM_OBJECT_DRIVER_PACKAGE => resolve_driver_db_path("DriverPackages", &id),
        CM_OBJECT_DRIVER_INF_FILE => resolve_driver_db_path("DriverInfFiles", &id),
        CM_OBJECT_DRIVER_DEVICE_ID => resolve_driver_db_path("DeviceIds", &id),
        _ => None,
    };
    let Some(rel) = rel_path else {
        return write_handle_result(
            user_out,
            out_len,
            nk_ntabi::status::STATUS_OBJECT_NAME_NOT_FOUND,
            0,
        );
    };
    let full_path = format!("\\Registry\\{rel}");
    open_and_write_handle(&full_path, desired_access, create, user_out, out_len)
}

/// Complete create/cleanup/close IRPs on `\Device\DeviceApi` with success,
/// releasing any `\Dev\Query` session or notification cookie on cleanup/close.
///
/// # Safety
/// Called by the I/O manager with a live `DEVICE_OBJECT` and `IRP`.
unsafe extern "C" fn complete_ok(_dev: *mut DEVICE_OBJECT, req: *mut IRP) -> NTSTATUS {
    // SAFETY: `req` is a live IRP being dispatched to `\Device\DeviceApi`.
    unsafe {
        let loc = (*req).CurrentStackLocation;
        if matches!((*loc).MajorFunction, IRP_MJ_CLEANUP | IRP_MJ_CLOSE) {
            let file_obj = (*loc).FileObject as usize;
            super::devquery::cleanup_file(file_obj);
            let mut g = NOTIFICATIONS.lock();
            g.retain(|&(fo, _)| fo != file_obj);
            if g.is_empty() {
                g.shrink_to_fit();
            }
        }
        (*req).IoStatus.Status = STATUS_SUCCESS;
        (*req).IoStatus.Information = 0;
        irp::IofCompleteRequest(req, 0);
    }
    STATUS_SUCCESS
}

/// Handle IOCTL IRPs on `\Device\DeviceApi`.
///
/// # Safety
/// Called by the I/O manager with a live `DEVICE_OBJECT` and `IRP`.
unsafe extern "C" fn ioctl(_dev: *mut DEVICE_OBJECT, req: *mut IRP) -> NTSTATUS {
    // SAFETY: `req` is a live IRP being dispatched to `\Device\DeviceApi`.
    let (code, in_len, out_len, sys_buf, type3_in, user_out, file_obj, mode) = unsafe {
        let loc = (*req).CurrentStackLocation;
        let params = (*loc).Parameters;
        let out_len = params[0] as u32;
        let in_len = params[1] as u32;
        let code = params[2] as u32;
        let type3_in = core::ptr::with_exposed_provenance::<u8>(params[3] as usize);
        let sys_buf = (*req).SystemBuffer;
        let user_out = (*req).UserBuffer.cast::<u8>();
        let file_obj = (*loc).FileObject as usize;
        let mode = (*req).RequestorMode;
        (
            code, in_len, out_len, sys_buf, type3_in, user_out, file_obj, mode,
        )
    };
    let (st, info) = match code {
        super::devquery::IOCTL_DQ_QUERY_CREATE
        | super::devquery::IOCTL_DQ_QUERY_GET_RESULT
        | super::devquery::IOCTL_DQ_QUERY_WAIT => {
            // SAFETY: `req` is a live IRP dispatched to `\Device\DeviceApi`.
            match unsafe { super::devquery::ioctl(req, code, in_len, out_len, sys_buf, user_out) } {
                Some(res) => res,
                None => return nk_ntabi::status::STATUS_PENDING,
            }
        }
        IOCTL_CM_REGISTER_NOTIFICATION => {
            if out_len < 8 || sys_buf.is_null() {
                (STATUS_BUFFER_TOO_SMALL, 0)
            } else {
                let mut g = NOTIFICATIONS.lock();
                if g.len() >= MAX_NOTIFICATIONS || g.try_reserve(1).is_err() {
                    (nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES, 0)
                } else {
                    let cookie = NEXT_COOKIE.fetch_add(1, Ordering::Relaxed);
                    g.push((file_obj, cookie));
                    drop(g);
                    // SAFETY: `sys_buf` is valid for at least `out_len >= 8` bytes.
                    unsafe {
                        sys_buf.cast::<u64>().write_unaligned(cookie);
                    }
                    (STATUS_SUCCESS, 8)
                }
            }
        }
        IOCTL_CM_UNREGISTER_CLIENT => {
            if in_len >= 8 && !sys_buf.is_null() {
                // SAFETY: `sys_buf` holds at least 8 bytes of input.
                let cookie = unsafe { sys_buf.cast::<u64>().read_unaligned() };
                let mut g = NOTIFICATIONS.lock();
                g.retain(|&(fo, c)| !(fo == file_obj && c == cookie));
                if g.is_empty() {
                    g.shrink_to_fit();
                }
            }
            (STATUS_SUCCESS, 0)
        }
        IOCTL_CM_GET_DEVICE_ID_LIST
        | IOCTL_CM_GET_DEVICE_INTERFACE_LIST
        | IOCTL_CM_ENUMERATE_SUBKEYS
        | IOCTL_CM_GET_OBJECT_PROPERTY_KEYS
        | IOCTL_CM_GET_OBJECT_PROPERTY
        | IOCTL_CM_SET_OBJECT_PROPERTY
        | IOCTL_CM_GET_REGISTRY_PROPERTY
        | IOCTL_CM_GET_RELATED_DEVICE_INSTANCE
        | IOCTL_CM_GET_DEVICE_STATUS
        | IOCTL_CM_GET_DEVICE_DEPTH
        | IOCTL_CM_QUERY_REMOVE
        | IOCTL_CM_VALIDATE_DEVICE_INSTANCE
        | IOCTL_CM_DEVICE_ACTION
        | IOCTL_CM_OPEN_DEVICE_KEY
        | IOCTL_CM_DELETE_DEVICE_KEY
        | IOCTL_CM_OPEN_CLASS_KEY
        | IOCTL_CM_OPEN_OBJECT_KEY
        | IOCTL_CM_GET_OBJECT_LIST => match copy_in_bytes(type3_in, in_len as usize, 256) {
            Err(st) => (st, 0),
            Ok(in_buf) => match code {
                IOCTL_CM_GET_DEVICE_ID_LIST => {
                    handle_get_device_id_list(&in_buf, user_out, out_len)
                }
                IOCTL_CM_GET_DEVICE_INTERFACE_LIST => {
                    handle_get_device_interface_list(&in_buf, user_out, out_len)
                }
                IOCTL_CM_ENUMERATE_SUBKEYS => handle_enumerate_subkeys(&in_buf, user_out, out_len),
                IOCTL_CM_GET_OBJECT_PROPERTY_KEYS => {
                    handle_get_object_property_keys(&in_buf, user_out, out_len)
                }
                IOCTL_CM_GET_OBJECT_PROPERTY => {
                    handle_get_object_property(&in_buf, user_out, out_len)
                }
                IOCTL_CM_SET_OBJECT_PROPERTY => {
                    handle_set_object_property(&in_buf, user_out, out_len, mode)
                }
                IOCTL_CM_GET_REGISTRY_PROPERTY => {
                    handle_get_registry_property(&in_buf, user_out, out_len)
                }
                IOCTL_CM_GET_RELATED_DEVICE_INSTANCE => {
                    handle_get_related(&in_buf, user_out, out_len)
                }
                IOCTL_CM_GET_DEVICE_STATUS => handle_get_device_status(&in_buf, user_out, out_len),
                IOCTL_CM_GET_DEVICE_DEPTH => handle_get_device_depth(&in_buf, user_out, out_len),
                IOCTL_CM_QUERY_REMOVE => handle_query_remove(&in_buf, user_out, out_len, mode),
                IOCTL_CM_VALIDATE_DEVICE_INSTANCE => {
                    handle_validate_device(&in_buf, user_out, out_len)
                }
                IOCTL_CM_DEVICE_ACTION => handle_device_action(&in_buf, user_out, out_len, mode),
                IOCTL_CM_OPEN_DEVICE_KEY => {
                    handle_open_device_key(&in_buf, user_out, out_len, mode)
                }
                IOCTL_CM_DELETE_DEVICE_KEY => {
                    handle_delete_device_key(&in_buf, user_out, out_len, mode)
                }
                IOCTL_CM_OPEN_CLASS_KEY => handle_open_class_key(&in_buf, user_out, out_len),
                IOCTL_CM_OPEN_OBJECT_KEY => handle_open_object_key(&in_buf, user_out, out_len),
                IOCTL_CM_GET_OBJECT_LIST => handle_get_object_list(&in_buf, user_out, out_len),
                _ => (STATUS_NOT_SUPPORTED, 0),
            },
        },
        _ => (STATUS_NOT_SUPPORTED, 0),
    };
    // SAFETY: `req` is a live IRP being dispatched to `\Device\DeviceApi`.
    unsafe {
        (*req).IoStatus.Status = st;
        (*req).IoStatus.Information = info;
        irp::IofCompleteRequest(req, 0);
    }
    st
}

/// Register `\Driver\DeviceApi` and create `\Device\DeviceApi`.
pub fn init() -> Result<(), &'static str> {
    let drv = driver::builtin_in("\\Driver\\", "DeviceApi", |obj| {
        // SAFETY: fresh driver object being initialized.
        unsafe {
            let table = &raw mut (*obj).MajorFunction;
            let set = |major: u8, f: DRIVER_DISPATCH| {
                (*table)[usize::from(major)] = Some(f);
            };
            set(IRP_MJ_CREATE, complete_ok);
            set(IRP_MJ_CLEANUP, complete_ok);
            set(IRP_MJ_CLOSE, complete_ok);
            set(IRP_MJ_DEVICE_CONTROL, ioctl);
        }
    })
    .map_err(|_| "DeviceApi driver object could not be made")?;

    let mut wide: Vec<u16> = "\\Device\\DeviceApi".encode_utf16().collect();
    let name = UNICODE_STRING {
        Length: (wide.len() * 2) as u16,
        MaximumLength: (wide.len() * 2) as u16,
        Buffer: wide.as_mut_ptr(),
    };
    let mut dev = core::ptr::null_mut();
    // SAFETY: `drv` is a live driver object; `name` is valid for the call.
    let st = unsafe {
        device::IoCreateDevice(
            drv,
            0,
            &raw const name,
            FILE_DEVICE_UNKNOWN,
            0,
            0,
            &raw mut dev,
        )
    };
    if !nt_success(st) || dev.is_null() {
        return Err("\\Device\\DeviceApi could not be created");
    }
    // Clear `DO_DEVICE_INITIALIZING` so user-mode opens succeed immediately.
    // SAFETY: `dev` was just created by `IoCreateDevice`.
    unsafe {
        (*dev).Flags &= !0x0000_0080;
    }
    DEVICE.store(dev, Ordering::Release);
    Ok(())
}
