//! The registry, as drivers reach it: `ZwCreateKey`, `ZwOpenKey`,
//! `ZwDeleteKey`, `ZwEnumerateKey`, `ZwEnumerateValueKey`, `ZwQueryKey`,
//! `ZwQueryValueKey`, `ZwSetValueKey`, `ZwDeleteValueKey`, and the
//! query tables of `RtlQueryRegistryValues` (`table.rs`).
//!
//! One tree in memory (`nk_cm`), under one lock. It starts with the
//! keys every system has and, laid over `Machine\System`, the SYSTEM
//! hive the loader read, if it read one, and over that the registry
//! overlay, keys and values as text, if it read one; it holds what
//! drivers put in it until the machine stops. Nothing is written back
//! to a hive file.
//! `CurrentControlSet` is a symbolic link to the control set the hive
//! selects. A key handle is a handle to a small object naming the key.
//!
//! The registry's root is such an object too, called `\Registry` in the
//! object namespace. An absolute name is looked up there like any
//! other; the look-up ends at the root key, and the rest of the path is
//! the registry's to walk.

#![allow(non_snake_case)]

mod helper;
pub mod hive;
pub mod notify;
mod table;

pub use helper::{
    RtlCheckRegistryKey, RtlCreateRegistryKey, RtlDeleteRegistryValue, RtlWriteRegistryValue,
};
pub use table::{RtlQueryRegistryValues, RtlQueryRegistryValuesEx};

use crate::ex::pushlock::PushLock;
use crate::ob::object::ObRef;
use crate::ob::{handle, object};
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_cm::manifest::Op;
use nk_cm::notify::{CHANGE_LAST_SET, CHANGE_NAME};
use nk_cm::regf::{Regf, RegfError};
use nk_cm::services::OrderError;
use nk_cm::{Error, Fit, Hive, ImportError, KeyId};
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::ob::OBJECT_ATTRIBUTES;
use nk_ntabi::status::*;

/// Register `KEY_TYPE`'s delete, parse, and security procedures with the object
/// manager.
pub fn register_object_types() {
    object::KEY_TYPE.register_procedures(object::TypeProcedures {
        delete: Some(closed),
        parse: Some(parse_key),
        security: Some(key_security_procedure),
        ..Default::default()
    });
}

/// `KEY_TYPE`'s `OB_SECURITY_METHOD` (`CmpSecurityMethod`): keeps both the
/// object-manager descriptor store and the registry hive's persisted `sk`
/// security descriptor synchronized without requiring `se` to depend on `cm`.
///
/// # Safety
/// Called by the object manager with a live `KEY_TYPE` body and valid pointers
/// for `operation`.
unsafe extern "C" fn key_security_procedure(
    object: *mut c_void,
    operation: u32,
    security_information: *mut u32,
    security_descriptor: *mut c_void,
    captured_length: *mut u32,
    _objects_security_descriptor: *mut *mut c_void,
    _pool_type: u32,
    generic_mapping: *const nk_ntabi::ob::GENERIC_MAPPING,
    _access_mode: i8,
) -> NTSTATUS {
    use crate::ob::security::{
        ASSIGN_SECURITY_DESCRIPTOR, DELETE_SECURITY_DESCRIPTOR, QUERY_SECURITY_DESCRIPTOR,
        SET_SECURITY_DESCRIPTOR,
    };

    let body = object.cast::<u8>();
    // SAFETY: per the contract.
    unsafe {
        match operation {
            SET_SECURITY_DESCRIPTOR => {
                if security_information.is_null() || security_descriptor.is_null() {
                    return STATUS_INVALID_PARAMETER;
                }
                let info = security_information.read_unaligned();
                let bytes = match crate::se::set_default_object_security(
                    body,
                    info,
                    security_descriptor,
                    generic_mapping,
                ) {
                    Ok(bytes) => bytes,
                    Err(st) => return st,
                };
                set_key_security(body, &bytes)
            }
            QUERY_SECURITY_DESCRIPTOR => crate::se::query_default_object_security(
                body,
                security_information,
                security_descriptor.cast(),
                captured_length,
            ),
            DELETE_SECURITY_DESCRIPTOR => STATUS_SUCCESS,
            ASSIGN_SECURITY_DESCRIPTOR => {
                if security_descriptor.is_null() {
                    return STATUS_SUCCESS;
                }
                let bytes = match crate::se::capture_self_relative_bytes(security_descriptor) {
                    Ok(bytes) => bytes,
                    Err(st) => return st,
                };
                if !crate::ob::security::set(body, &bytes) {
                    return STATUS_INSUFFICIENT_RESOURCES;
                }
                set_key_security(body, &bytes)
            }
            _ => STATUS_INVALID_PARAMETER,
        }
    }
}

static HIVE: PushLock<Hive> =
    PushLock::ranked(crate::ex::pushlock::PassiveRank::CmHive, Hive::new());

/// Persist a self-relative security descriptor directly on the registry key
/// node in [`HIVE`] so subsequent opens observe it, `remove_subtree`/`delete`
/// clean it up automatically, and hive flush/save persists it to REGF `sk`
/// records.
///
/// # Safety
/// `body` must point to a live `KEY_TYPE` object.
pub(crate) unsafe fn set_key_security(body: *mut u8, bytes: &[u8]) -> NTSTATUS {
    // SAFETY: per the contract, `body` stores the key's `KeyId` index.
    let key = KeyId::from_index(unsafe { body.cast::<usize>().read() });
    let res = {
        let mut hive = HIVE.lock();
        let res = hive.set_security(key, bytes);
        if res.is_ok() {
            hive::bump_write_seq();
        }
        res
    };
    match res {
        Ok(()) => {
            hive::mark_dirty(key);
            STATUS_SUCCESS
        }
        Err(err) => status(err),
    }
}

/// `REG_CREATED_NEW_KEY`, `REG_OPENED_EXISTING_KEY`.
const CREATED: u32 = 1;
const OPENED: u32 = 2;
/// `KEY_INFORMATION_CLASS`: the forms a key is described in.
const KEY_BASIC: u32 = 0;
const KEY_NODE: u32 = 1;
const KEY_FULL: u32 = 2;
const KEY_NAME: u32 = 3;
const KEY_CACHED: u32 = 4;
const KEY_FLAGS: u32 = 5;
const KEY_VIRTUALIZATION: u32 = 6;
const KEY_HANDLE_TAGS: u32 = 7;
/// The last form this build of Windows has: `KeyLayerInformation`, the
/// next in the header, is refused like a number that names none.
const KEY_TRUST: u32 = 8;
/// `KEY_VIRTUALIZATION_INFORMATION`: its five flags; 27 bits are
/// reserved.
const VIRTUALIZATION_FLAGS: u32 = 0x1F;
/// `KEY_TRUST_INFORMATION.TrustedKey`: the key is in a hive the system
/// trusts; 31 bits are reserved.
const TRUSTED_KEY: u32 = 1;
/// `KEY_VALUE_INFORMATION_CLASS`: the forms a value is described in.
const VALUE_BASIC: u32 = 0;
const FULL: u32 = 1;
const PARTIAL: u32 = 2;
const VALUE_FULL_ALIGN64: u32 = 3;
const VALUE_PARTIAL_ALIGN64: u32 = 4;

/// `REG_DWORD`.
const REG_DWORD: u32 = 4;

/// The keys every Windows system has before any hive is read, spelled
/// as Windows spells them: a key's full name (`KeyNameInformation`)
/// shows the letter case each was made in.
const SKELETON: &[&str] = &[
    "MACHINE",
    "MACHINE\\HARDWARE",
    "MACHINE\\HARDWARE\\DEVICEMAP",
    "MACHINE\\HARDWARE\\RESOURCEMAP",
    "MACHINE\\SOFTWARE",
    "MACHINE\\SOFTWARE\\Microsoft",
    "MACHINE\\SOFTWARE\\Microsoft\\Command Processor",
    "MACHINE\\SOFTWARE\\Microsoft\\Windows",
    "MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion",
    "MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\SideBySide",
    "MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\SideBySide\\Winners",
    "MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\SMI",
    "MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\SMI\\WinSxs Settings",
    "MACHINE\\SOFTWARE\\Microsoft\\Windows NT",
    "MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
    "MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\IniFileMapping",
    "MACHINE\\SYSTEM",
    "MACHINE\\SYSTEM\\Select",
    "USER",
    "USER\\.DEFAULT",
    "USER\\.DEFAULT\\Control Panel",
    "USER\\.DEFAULT\\Control Panel\\International",
];

/// `Select`'s values on a system that has always booted its first
/// control set (what Windows 10 holds after a clean installation): a
/// hive's own replace them.
const SELECT: &[(&str, u32)] = &[
    ("Current", 1),
    ("Default", 1),
    ("Failed", 0),
    ("LastKnownGood", 1),
];

/// The keys drivers and the kernel build on in the current control
/// set, which no hive need supply.
const CONTROL_SET: &[&str] = &["", "\\Control", "\\Control\\Class", "\\Services"];

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

/// The time a change to the registry is stamped with: now. A key's
/// last write time is when its values or its list of subkeys last
/// changed; a key copied from a hive file keeps the file's.
fn now() -> u64 {
    crate::ke::time::system_time()
}

/// Stamp `key`, just made, and the key it was made under, whose list
/// of subkeys changed with it.
fn stamp_new(hive: &mut Hive, key: KeyId, time: u64) -> Result<(), Error> {
    hive.set_last_write(key, time)?;
    let parent = hive.parent(key)?;
    hive.set_last_write(parent, time)
}

/// Why a hive file was refused, for the boot log.
fn refusal(error: ImportError) -> &'static str {
    match error {
        ImportError::File(RegfError::Dirty) => {
            "the SYSTEM hive was not written out completely: its log would have to be replayed"
        }
        ImportError::File(RegfError::Corrupt) => "the SYSTEM hive's checksum is wrong",
        ImportError::File(RegfError::NotRegf) => "the SYSTEM hive is not a hive file",
        ImportError::File(_) => "the SYSTEM hive is malformed",
        ImportError::Tree(_) => "no memory for the SYSTEM hive",
    }
}

/// Build the registry in `hive`: the keys every system has, the SYSTEM
/// hive `file` laid over `Machine\System` if there is one, the
/// operations `overlay` carried out there, and `CurrentControlSet`, a
/// symbolic link to the control set `Select\Current` names, as on
/// Windows. Returns the root.
fn build(
    hive: &mut Hive,
    file: Option<&[u8]>,
    overlay: &[Op],
    winpe: bool,
    ramdisk: Option<nk_bootinfo::Ramdisk>,
) -> Result<KeyId, &'static str> {
    const NO_MEMORY: &str = "no memory for the registry";
    let now = now();
    // Make a key if it is not there, stamped as made now.
    let make = |hive: &mut Hive, from: KeyId, path: &str| {
        let (key, new) = hive.create(from, &wide(path))?;
        if new {
            stamp_new(hive, key, now)?;
        }
        Ok::<KeyId, Error>(key)
    };
    let root = hive.root().map_err(|_| NO_MEMORY)?;
    for path in SKELETON {
        make(hive, root, path).map_err(|_| NO_MEMORY)?;
    }
    let cur_ver = hive
        .open(
            root,
            &wide("Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion"),
        )
        .map_err(|_| NO_MEMORY)?;
    const REG_SZ: u32 = 1;
    let wide_sz = |s: &str| -> Vec<u8> {
        s.encode_utf16()
            .chain(core::iter::once(0))
            .flat_map(u16::to_le_bytes)
            .collect()
    };
    hive.set_value(cur_ver, &wide("UBR"), REG_DWORD, &2006u32.to_le_bytes())
        .map_err(|_| NO_MEMORY)?;
    hive.set_value(
        cur_ver,
        &wide("CurrentMajorVersionNumber"),
        REG_DWORD,
        &10u32.to_le_bytes(),
    )
    .map_err(|_| NO_MEMORY)?;
    hive.set_value(
        cur_ver,
        &wide("CurrentMinorVersionNumber"),
        REG_DWORD,
        &0u32.to_le_bytes(),
    )
    .map_err(|_| NO_MEMORY)?;
    for (name, val) in [
        ("CurrentBuild", "19045"),
        ("CurrentBuildNumber", "19045"),
        ("CurrentVersion", "6.3"),
        ("InstallationType", "WindowsPE"),
        ("ProductName", "Windows 10"),
        ("SystemRoot", "C:\\Windows"),
    ] {
        hive.set_value(cur_ver, &wide(name), REG_SZ, &wide_sz(val))
            .map_err(|_| NO_MEMORY)?;
    }
    let intl = hive
        .open(root, &wide("User\\.DEFAULT\\Control Panel\\International"))
        .map_err(|_| NO_MEMORY)?;
    hive.set_value(intl, &wide("Locale"), REG_SZ, &wide_sz("00000409"))
        .map_err(|_| NO_MEMORY)?;
    hive.set_value(intl, &wide("LocaleName"), REG_SZ, &wide_sz("en-US"))
        .map_err(|_| NO_MEMORY)?;
    let system = hive
        .open(root, &wide("Machine\\System"))
        .map_err(|_| NO_MEMORY)?;
    let select = hive.open(system, &wide("Select")).map_err(|_| NO_MEMORY)?;
    for (name, number) in SELECT {
        hive.set_value(select, &wide(name), REG_DWORD, &number.to_le_bytes())
            .map_err(|_| NO_MEMORY)?;
    }
    if let Some(file) = file {
        // A hive that is damaged, or needs its log, is not half used.
        let regf = Regf::parse(file).map_err(|e| refusal(e.into()))?;
        nk_cm::import(hive, system, &regf).map_err(refusal)?;
    }
    // Before anything is read, the control set's number included: the
    // overlay stands for content of the hive. Keys starting with
    // `Machine\Software` or `User\` anchor at `\Registry` so overlays can also
    // populate SOFTWARE / HKU\.DEFAULT keys alongside SYSTEM.
    apply_overlay(hive, root, system, overlay, now)
        .map_err(|_| "no memory for the registry overlay")?;
    let current = match hive.value(select, &wide("Current")) {
        Ok((_, REG_DWORD, &[a, b, c, d])) => u32::from_le_bytes([a, b, c, d]),
        _ => return Err("Select\\Current does not name a control set"),
    };
    let set = alloc::format!("ControlSet{current:03}");
    for below in CONTROL_SET {
        make(hive, system, &alloc::format!("{set}{below}")).map_err(|_| NO_MEMORY)?;
    }
    if winpe || ramdisk.is_some() {
        let ctrl = make(hive, system, &alloc::format!("{set}\\Control")).map_err(|_| NO_MEMORY)?;
        if winpe {
            make(hive, ctrl, "MiniNT").map_err(|_| NO_MEMORY)?;
        }
        if let Some(rd) = ramdisk {
            let opts = alloc::format!(
                " MININT  NOVGA RDIMAGEOFFSET={} RDIMAGELENGTH={} RDPATH=MULTI(0)DISK(0)RDISK(0)PARTITION(1)\\SOURCES\\BOOT.WIM",
                rd.part_offset,
                rd.part_size
            );
            hive.set_value(ctrl, &wide("SystemStartOptions"), REG_SZ, &wide_sz(&opts))
                .map_err(|_| NO_MEMORY)?;
            hive.set_value(
                ctrl,
                &wide("SystemBootDevice"),
                REG_SZ,
                &wide_sz("ramdisk(0)"),
            )
            .map_err(|_| NO_MEMORY)?;
        } else if hive.value(ctrl, &wide("SystemStartOptions")).is_err() {
            hive.set_value(
                ctrl,
                &wide("SystemStartOptions"),
                REG_SZ,
                &wide_sz(" NOEXECUTE=OPTIN  MININT  NOVGA"),
            )
            .map_err(|_| NO_MEMORY)?;
        }
    }
    let link = make(hive, system, "CurrentControlSet").map_err(|_| NO_MEMORY)?;
    hive.link_to(
        link,
        &wide(&alloc::format!("\\Registry\\Machine\\System\\{set}")),
    )
    .map_err(|_| NO_MEMORY)?;
    Ok(root)
}

/// Apply a parsed registry overlay, anchoring `Machine\Software...` and
/// `User\...` keys at `\Registry` (`root`) and all other keys under
/// `\Registry\Machine\System` (`system`).
fn apply_overlay(
    hive: &mut Hive,
    root: KeyId,
    system: KeyId,
    ops: &[Op],
    time: u64,
) -> Result<(), Error> {
    fn starts_with_ci(path: &[u16], prefix: &str) -> bool {
        let mut it = prefix.encode_utf16();
        for &u in path {
            let Some(p) = it.next() else {
                return true;
            };
            let ua = if u < 128 {
                (u as u8).to_ascii_lowercase()
            } else {
                return false;
            };
            let pa = (p as u8).to_ascii_lowercase();
            if ua != pa {
                return false;
            }
        }
        it.next().is_none()
    }
    let is_root_anchored = |path: &[u16]| {
        starts_with_ci(path, "Machine\\Software")
            || starts_with_ci(path, "User\\")
            || starts_with_ci(path, "Machine\\Hardware")
    };
    let mut i = 0;
    while i < ops.len() {
        let mut end = i + 1;
        while end < ops.len() && !matches!(ops[end], Op::Key { .. }) {
            end += 1;
        }
        let anchor = match &ops[i] {
            Op::Key { path, .. } if is_root_anchored(path) => root,
            _ => system,
        };
        nk_cm::manifest::apply(hive, anchor, &ops[i..end], time)?;
        i = end;
    }
    Ok(())
}

/// The operations the registry overlay `text` describes. The overlay
/// is NK's own file (`fixtures/registry-overlay.txt`): one that cannot
/// be read is not used in part, and the line at fault is printed.
fn overlay(text: &[u8]) -> Result<Vec<Op>, &'static str> {
    nk_cm::manifest::parse(text).map_err(|error| {
        kprintln!("cm: registry overlay, {error}");
        "the registry overlay is malformed"
    })
}

/// True when booted in WinPE (`MININT`) mode: `Control\MiniNT` exists and
/// `SYSTEM` stays in memory rather than flushing back to disk.
static WINPE_MODE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Windows' `ObCaseInsensitive` policy (`Control\Session Manager\kernel\ObCaseInsensitive`):
/// forces case-insensitive file opens (clearing `SL_CASE_SENSITIVE`) when enabled,
/// matching Windows 10's default (`1`) on real Windows/WinPE hives.
static OB_CASE_INSENSITIVE: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

pub fn is_winpe() -> bool {
    WINPE_MODE.load(core::sync::atomic::Ordering::Acquire)
}

pub fn ob_case_insensitive() -> bool {
    OB_CASE_INSENSITIVE.load(core::sync::atomic::Ordering::Acquire)
}

/// Make the registry, from the SYSTEM hive and the registry overlay
/// the loader read, where it read one (`doc/BOOT.md`), and name its
/// root `\Registry`. A hive or an overlay that cannot be used fails
/// the boot.
pub fn init(info: &nk_bootinfo::BootInfo) -> Result<(), &'static str> {
    const NO_MEMORY: &str = "no memory for the registry";
    let winpe = info.is_winpe();
    WINPE_MODE.store(winpe, core::sync::atomic::Ordering::Release);
    let file = crate::ldr::boot_file(nk_bootinfo::HIVE_MODULE);
    let laid = match crate::ldr::boot_file(nk_bootinfo::OVERLAY_MODULE) {
        Some(text) => overlay(text)?,
        None => Vec::new(),
    };
    let ramdisk = info.is_ramdisk().then_some(info.ramdisk);
    let root = {
        let mut hive = HIVE.lock();
        let root = build(&mut hive, file, &laid, winpe, ramdisk)?;
        // Read `ObCaseInsensitive` if explicitly configured; otherwise default
        // to `true` on flat/ramdisk Windows/WinPE boots (matching Windows 10)
        // and `false` on minimal kernel self-test boots.
        let ob_ci = match hive
            .open(
                root,
                &wide("Machine\\System\\CurrentControlSet\\Control\\Session Manager\\kernel"),
            )
            .and_then(|k| hive.value(k, &wide("ObCaseInsensitive")))
        {
            Ok((_, REG_DWORD, &[a, b, c, d])) => u32::from_le_bytes([a, b, c, d]) != 0,
            _ => info.is_flat(),
        };
        OB_CASE_INSENSITIVE.store(ob_ci, core::sync::atomic::Ordering::Release);
        // The key object made below counts as an open of the root.
        hive.opened(root);
        root
    };
    kprintln!(
        "cm: registry {}",
        match file {
            Some(file) => alloc::format!("from the SYSTEM hive ({} bytes)", file.len()),
            None => "without a hive".into(),
        }
    );
    if !laid.is_empty() {
        kprintln!("cm: registry overlay of {} keys and values", laid.len());
    }
    let path: Vec<u16> = "\\Registry".encode_utf16().collect();
    let body = object::create_named(
        &object::KEY_TYPE,
        size_of::<usize>(),
        crate::ob::leaf(&path),
    )
    .ok_or(NO_MEMORY)?;
    // SAFETY: a fresh named key object of that size, made to be called
    // `Registry`; it keeps its name and its reference for ever.
    let named = unsafe {
        body.cast::<usize>().write(root.index());
        crate::ob::insert(&path, body)
    };
    match named {
        STATUS_SUCCESS => {
            if winpe && info.system_partition.sig_type == 2 {
                // Seed `MountedDevices\DosDevices\X:` with `DMIO:ID:<part_guid>` so
                // `mountmgr.sys` assigns `X:` (matching WinPE `MININT` ground truth).
                let mut dmio = [0u8; 24];
                dmio[..8].copy_from_slice(b"DMIO:ID:");
                dmio[8..24].copy_from_slice(&info.system_partition.sig);
                let _ = write_path(
                    "Machine\\System\\MountedDevices",
                    &[("\\DosDevices\\X:", 3 /* REG_BINARY */, &dmio)],
                );
            }
            Ok(())
        }
        _ => Err("the registry's root could not be named"),
    }
}

#[cfg(feature = "selftest")]
/// The pool memory the registry holds, as `(blocks, bytes)`: it keeps
/// what drivers write to it, which a leak check must not count as lost.
pub fn storage() -> (usize, usize) {
    HIVE.read().storage()
}

fn status(error: Error) -> NTSTATUS {
    match error {
        Error::NotFound => STATUS_OBJECT_NAME_NOT_FOUND,
        Error::NoMemory => STATUS_INSUFFICIENT_RESOURCES,
        Error::Deleted => STATUS_KEY_DELETED,
        Error::HasSubkeys => STATUS_CANNOT_DELETE,
    }
}

/// Body of a `KEY_TYPE` kernel object: the registry key's index written once at creation.
#[repr(transparent)]
pub struct KeyBody(pub usize);

// SAFETY: `KEY_TYPE` bodies are a single `usize` (`KeyBody`) initialized before publication.
unsafe impl object::TypedBody for KeyBody {
    const TYPE: &'static object::ObjectType = &object::KEY_TYPE;
}

/// A key found through its key object, and the reference to that
/// object, held for as long as this lives.
///
/// A key's number names it only while the key is counted as open: the
/// registry gives the place of a deleted key nobody has open to the
/// next key made. A key object counts as one open until it is freed, so
/// whoever holds a reference to it may take the registry's lock and
/// find that key there, or find it deleted, whatever has been done with
/// the handle meanwhile; never another key.
///
/// Dropped with the registry's lock released: the object's last
/// reference going takes that lock ([`closed`]).
struct Held {
    body: ObRef<KeyBody>,
    key: KeyId,
}

impl Held {
    fn key(&self) -> KeyId {
        self.key
    }

    fn body(&self) -> *mut u8 {
        self.body.as_ptr().cast()
    }
}

/// Registry key access rights (`winnt.h`).
const KEY_QUERY_VALUE: u32 = 0x0001;
const KEY_SET_VALUE: u32 = 0x0002;
const KEY_CREATE_SUB_KEY: u32 = 0x0004;
const KEY_ENUMERATE_SUB_KEYS: u32 = 0x0008;
const KEY_NOTIFY: u32 = 0x0010;
const DELETE: u32 = 0x0001_0000;

/// The key a key handle names, checked against `desired_access` for the
/// caller's `PreviousMode`, held open until the call that asked has done with it.
fn key_of(handle: *mut c_void, desired_access: u32) -> Result<Held, NTSTATUS> {
    let mode = crate::svc::capture::handle_mode(crate::svc::capture::mode());
    let (body, _) = handle::reference_typed::<KeyBody>(
        nk_ntabi::ob::Handle::from_raw(handle),
        desired_access,
        mode,
    )?;
    // SAFETY: a key object, referenced by the look-up: its body is the
    // key's number, written once when it was made.
    let key = KeyId::from_index(unsafe { (*body.as_ptr()).0 });
    Ok(Held { body, key })
}

/// Kernel-mode key handle lookup for `RtlQueryRegistryValues` (called by drivers).
fn key_of_kernel(handle: *mut c_void) -> Result<Held, NTSTATUS> {
    let (body, _) = handle::reference_typed::<KeyBody>(
        nk_ntabi::ob::Handle::from_raw(handle),
        0,
        nk_ob::handles::Mode::Kernel,
    )?;
    // SAFETY: a key object, referenced by the look-up.
    let key = KeyId::from_index(unsafe { (*body.as_ptr()).0 });
    Ok(Held { body, key })
}

/// The key the object `body` is, held by the caller's reference. What
/// leads elsewhere in the namespace names no key.
fn key_object(body: ObRef) -> Result<Held, NTSTATUS> {
    let body = body
        .downcast::<KeyBody>()
        .map_err(|_| STATUS_OBJECT_TYPE_MISMATCH)?;
    // SAFETY: a key object, alive while `body` holds its reference; its
    // body is the key's number, written once when it was made.
    let key = KeyId::from_index(unsafe { (*body.as_ptr()).0 });
    Ok(Held { body, key })
}

/// The key the absolute name `path` starts at, and the path from
/// there: the name is looked up in the object namespace, where it must
/// lead to a key, the registry's root, with the rest of the path left
/// over.
fn absolute(path: &[u16]) -> Result<(Held, Vec<u16>), NTSTATUS> {
    let (body, rest) = crate::ob::lookup(None, path)?;
    Ok((key_object(body)?, rest))
}

/// `REG_OPTION_BACKUP_RESTORE` (`winnt.h`): bypass DACL checks for rights
/// covered by enabled `SeBackupPrivilege` / `SeRestorePrivilege`.
const REG_OPTION_BACKUP_RESTORE: u32 = 0x0000_0004;

/// Parse context passed through `ob::open_by_name` to [`parse_key`].
struct KeyParseContext<'a> {
    create: bool,
    options: u32,
    class: &'a [u8],
    explicit_sd: Result<Option<&'a crate::se::Copies>, NTSTATUS>,
    caller_token: Option<&'a nk_se::token::Token>,
    assigned_sd: Option<Vec<u8>>,
    is_new: bool,
    asked: Option<&'a mut Vec<u16>>,
}

/// Rights satisfied by `SeBackupPrivilege` / `SeRestorePrivilege` when a key
/// open/create passes `REG_OPTION_BACKUP_RESTORE`.
fn backup_restore_rights(
    options: u32,
    desired: u32,
    mode: i8,
    token: Option<&nk_se::token::Token>,
) -> u32 {
    if (options & REG_OPTION_BACKUP_RESTORE) == 0 || !crate::svc::capture::is_user(mode) {
        return 0;
    }
    let owned_tok;
    let tok = match token {
        Some(t) => t,
        None => {
            let Some(t) = crate::se::token::snapshot_current_effective() else {
                return 0;
            };
            owned_tok = t;
            &owned_tok
        }
    };
    if tok.token_type == nk_se::token::TokenType::Impersonation
        && tok.impersonation_level < nk_se::token::SECURITY_IMPERSONATION
    {
        return 0;
    }
    let mut allowed = 0u32;
    if tok.privilege_enabled(nk_se::token::SE_BACKUP_PRIVILEGE) {
        // KEY_READ | ACCESS_SYSTEM_SECURITY
        allowed |= 0x0002_0019 | nk_se::access::ACCESS_SYSTEM_SECURITY;
    }
    if tok.privilege_enabled(nk_se::token::SE_RESTORE_PRIVILEGE) {
        // KEY_WRITE | DELETE | WRITE_DAC | WRITE_OWNER | ACCESS_SYSTEM_SECURITY
        allowed |= 0x0002_0006
            | nk_se::access::DELETE
            | nk_se::access::WRITE_DAC
            | nk_se::access::WRITE_OWNER
            | nk_se::access::ACCESS_SYSTEM_SECURITY;
    }
    if allowed == 0 {
        return 0;
    }
    let mapped = object::KEY_TYPE.map_generic(desired);
    if (mapped & nk_se::access::MAXIMUM_ALLOWED) != 0 {
        ((mapped & !nk_se::access::MAXIMUM_ALLOWED) | object::KEY_TYPE.generic_all()) & allowed
    } else {
        mapped & allowed
    }
}

/// `KEY_TYPE`'s `OB_PARSE_METHOD` (`CmpParseKey`): resolves or creates a key
/// relative to `parse_object` (`\Registry` or an open key handle) and returns
/// a newly allocated referenced `KEY_TYPE` object in `*object`.
///
/// # Safety
/// Called by `ob::open_by_name` with a live `KEY_TYPE` object in
/// `parse_object`, a valid `UNICODE_STRING` in `remaining_name`, a
/// `KeyParseContext` in `context`, and a writable `*mut *mut c_void` in
/// `object`.
pub unsafe extern "C" fn parse_key(
    parse_object: *mut c_void,
    object_type: *mut c_void,
    access_state: *mut c_void,
    access_mode: i8,
    _attributes: u32,
    _complete_name: *mut UNICODE_STRING,
    remaining_name: *mut UNICODE_STRING,
    context: *mut c_void,
    _security_qos: *mut c_void,
    object: *mut *mut c_void,
) -> NTSTATUS {
    if !core::ptr::eq(
        object_type.cast::<object::ObjectType>(),
        &raw const object::KEY_TYPE,
    ) || context.is_null()
    {
        return STATUS_OBJECT_TYPE_MISMATCH;
    }
    // SAFETY: per the contract; `parse_object` is a live `KEY_TYPE` object
    // whose body is its `KeyId` index.
    let (start_key, remaining, ctx) = unsafe {
        let start_key = KeyId::from_index(parse_object.cast::<usize>().read());
        let remaining = if remaining_name.is_null() || (*remaining_name).Length == 0 {
            &[][..]
        } else {
            core::slice::from_raw_parts(
                (*remaining_name).Buffer,
                usize::from((*remaining_name).Length) / 2,
            )
        };
        (
            start_key,
            remaining,
            &mut *context.cast::<KeyParseContext<'_>>(),
        )
    };
    if let Some(asked) = ctx.asked.as_mut() {
        asked.clear();
        asked.extend_from_slice(remaining);
    }
    let (key, existing_sd) = if ctx.create {
        match create_below_id(
            start_key,
            remaining,
            ctx.options,
            ctx.class,
            ctx.explicit_sd,
            ctx.caller_token,
            access_mode,
        ) {
            Ok((key, is_new, sd)) => {
                ctx.is_new = is_new;
                if is_new {
                    ctx.assigned_sd = sd;
                    (key, None)
                } else {
                    (key, sd)
                }
            }
            Err(st) => return st,
        }
    } else {
        let mut hive = HIVE.lock();
        let key = match hive.open(start_key, remaining) {
            Ok(key) => key,
            Err(err) => return status(err),
        };
        let existing_sd = hive
            .security(key)
            .ok()
            .filter(|s| !s.is_empty())
            .map(<[u8]>::to_vec);
        hive.opened(key);
        (key, existing_sd)
    };
    let Some(body) = object::create(&object::KEY_TYPE, size_of::<usize>()) else {
        HIVE.lock().closed(key);
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    // SAFETY: fresh `KEY_TYPE` object; ownership of its initial reference is
    // handed to the caller via `object`.
    unsafe {
        body.cast::<usize>().write(key.index());
    }
    if !ctx.is_new {
        if let Some(sd) = existing_sd {
            // SAFETY: `body` is a live `KEY_TYPE` object; attach its persisted
            // security descriptor before `ob::open_by_name` runs `check_access`.
            // Fail closed on allocation failure rather than skipping the DACL.
            if !unsafe { crate::ob::security::set(body, &sd) } {
                // SAFETY: releasing our only reference to `body` triggers `KEY_TYPE`'s
                // delete procedure (`closed`), which calls `HIVE.lock().closed(key)`.
                unsafe { object::dereference(body) };
                return STATUS_INSUFFICIENT_RESOURCES;
            }
        }
        if !access_state.is_null() && (ctx.options & REG_OPTION_BACKUP_RESTORE) != 0 {
            let as_ptr = access_state.cast::<nk_ntabi::se::ACCESS_STATE>();
            // SAFETY: `access_state` is a valid `ACCESS_STATE` from `open_by_name`.
            let remaining = unsafe { (&raw const (*as_ptr).RemainingDesiredAccess).read() };
            let priv_rights =
                backup_restore_rights(ctx.options, remaining, access_mode, ctx.caller_token);
            if priv_rights != 0 {
                // SAFETY: `access_state` is a valid `ACCESS_STATE`; update via raw pointers
                // rather than creating `&mut ACCESS_STATE` over a caller-owned struct (`RUST-1`).
                unsafe {
                    let prev = (&raw const (*as_ptr).PreviouslyGrantedAccess).read();
                    (&raw mut (*as_ptr).PreviouslyGrantedAccess).write(prev | priv_rights);
                    // Keep `MAXIMUM_ALLOWED` in `RemainingDesiredAccess` so the
                    // DACL check can still accumulate additional allowed rights.
                    (&raw mut (*as_ptr).RemainingDesiredAccess).write(remaining & !priv_rights);
                }
            }
        }
    }
    // SAFETY: per the contract, `object` is writable.
    unsafe {
        object.write_unaligned(body.cast());
    }
    STATUS_SUCCESS
}

/// The object manager's call when the last reference to a key object
/// has gone: the key has one handle fewer.
///
/// # Safety
/// `body` is a key object nothing refers to any more.
pub unsafe extern "C" fn closed(body: *mut c_void) {
    // The watches made through this object end with it.
    notify::closed(body);
    // SAFETY: per the contract: the body is the key's number.
    let key = KeyId::from_index(unsafe { body.cast::<usize>().read() });
    HIVE.lock().closed(key);
}

/// Give the key at `path` (from the registry's root; its parent
/// exists) the `values`, each a name, a type and data, creating the key
/// if it is not there. For the kernel's own use.
pub fn write(path: &str, values: &[(&str, u32, &[u8])]) -> Result<(), NTSTATUS> {
    let path: Vec<u16> = path.encode_utf16().collect();
    let now = now();
    let mut hive = HIVE.lock();
    let root = hive.root().map_err(status)?;
    let (key, new) = hive.create(root, &path).map_err(status)?;
    let mut made = None;
    if new {
        stamp_new(&mut hive, key, now).map_err(status)?;
        made = Some(new_key_seen(&hive, key));
    }
    let mut written = Ok(());
    for (name, kind, data) in values {
        let name: Vec<u16> = name.encode_utf16().collect();
        written = hive
            .set_value(key, &name, *kind, data)
            .and_then(|()| hive.set_last_write(key, now))
            .map_err(status);
        if written.is_err() {
            break;
        }
    }
    let set = (!values.is_empty()).then(|| notify::changed(&hive, key, CHANGE_LAST_SET));
    if new || !values.is_empty() {
        hive::bump_write_seq();
    }
    drop(hive);
    if new || !values.is_empty() {
        hive::mark_dirty(key);
    }
    for met in [made, set].into_iter().flatten() {
        met.tell();
    }
    written
}

/// The watches met by `key` having just been made: a change of name at
/// the key it was made under. Called with the registry's lock held.
fn new_key_seen(hive: &Hive, key: KeyId) -> notify::Met {
    match hive.parent(key) {
        Ok(parent) => notify::changed(hive, parent, CHANGE_NAME),
        Err(_) => notify::changed(hive, key, 0),
    }
}

/// The type and data of the value `name` of the key at `path` (from
/// the registry's root). For the kernel's own use.
pub fn read(path: &str, name: &str) -> Result<(u32, Vec<u8>), NTSTATUS> {
    let path: Vec<u16> = path.encode_utf16().collect();
    let name: Vec<u16> = name.encode_utf16().collect();
    let mut hive = HIVE.lock();
    let root = hive.root().map_err(status)?;
    let key = hive.open(root, &path).map_err(status)?;
    let (_, kind, data) = hive.value(key, &name).map_err(status)?;
    let mut copy = Vec::new();
    copy.try_reserve_exact(data.len())
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    copy.extend_from_slice(data);
    Ok((kind, copy))
}

/// Open (or create when `create` is true) a registry key at full NT path
/// `full_path` (e.g. `\Registry\Machine\...`) and return a handle in the
/// caller's handle table using the current thread's `PreviousMode`.
pub fn open_for_caller(
    full_path: &str,
    desired_access: u32,
    create: bool,
) -> Result<u64, NTSTATUS> {
    let desired_access = desired_access & !KEY_WOW64_RES;
    let mode = crate::svc::capture::mode();
    let path: Vec<u16> = full_path.encode_utf16().collect();
    let caller_token = if create {
        crate::se::token::snapshot_current_effective()
    } else {
        None
    };
    let mut ctx = KeyParseContext {
        create,
        options: 0,
        class: &[],
        explicit_sd: Ok(None),
        caller_token: caller_token.as_ref(),
        assigned_sd: None,
        is_new: false,
        asked: None,
    };
    // SAFETY: `ctx` is a valid `KeyParseContext` for the duration of the call.
    let (body, granted) = unsafe {
        crate::ob::open_by_name(
            core::ptr::null_mut(),
            &path,
            0x40, // OBJ_CASE_INSENSITIVE
            Some(&object::KEY_TYPE),
            desired_access,
            mode,
            (&raw mut ctx).cast(),
        )
    }?;
    let kernel_handle = handle::is_kernel_handle_open(mode, 0);
    let attrs = nk_ob::handles::Attributes {
        inherit: false,
        protect_from_close: false,
    };
    // SAFETY: `body` is a live referenced `KEY_TYPE` object.
    unsafe { handle::open_with(body.body(), granted, attrs, kernel_handle) }
}

/// The driver services the current control set starts at boot, in the
/// order they start (`nk_cm::services::boot_start`): each one's name
/// and its `ErrorControl`. For the kernel's own use.
pub fn boot_start() -> Result<Vec<(String, u32)>, &'static str> {
    boot_start_for(&[0, 1])
}

/// As [`boot_start`], restricted to a single `Start` value (`0` = boot-start,
/// `1` = system-start).
pub fn boot_start_phase(start: u32) -> Result<Vec<(String, u32)>, &'static str> {
    boot_start_for(&[start])
}

fn boot_start_for(starts: &[u32]) -> Result<Vec<(String, u32)>, &'static str> {
    const NO_MEMORY: &str = "no memory for the list of boot-start services";
    let mut hive = HIVE.lock();
    let root = hive.root().map_err(|_| NO_MEMORY)?;
    let set = hive
        .open(root, &wide("Machine\\System\\CurrentControlSet"))
        .map_err(|_| "there is no current control set")?;
    let keys =
        nk_cm::services::services_for_start(&hive, set, starts).map_err(|error| match error {
            OrderError::NoMemory => NO_MEMORY,
            OrderError::Cycle(_) => "boot-start services depend on each other in a circle",
        })?;
    let mut services = Vec::new();
    services
        .try_reserve_exact(keys.len())
        .map_err(|_| NO_MEMORY)?;
    for key in keys {
        let name = hive.info(key).map_or(&[][..], |info| info.name);
        // `SERVICE_ERROR_NORMAL` where the key does not say.
        let error_control = match hive.value(key, &wide("ErrorControl")) {
            Ok((_, REG_DWORD, &[a, b, c, d])) => u32::from_le_bytes([a, b, c, d]),
            _ => 1,
        };
        services.push((String::from_utf16_lossy(name), error_control));
    }
    Ok(services)
}

#[cfg(feature = "selftest")]
/// How many handles are open to the key at `path` (from the
/// registry's root), a query table at work counting as one; `None` if
/// there is no such key. For the tests.
pub fn open_count(path: &str) -> Option<u32> {
    let path = wide(path);
    let mut hive = HIVE.lock();
    let root = hive.root().ok()?;
    let key = hive.open(root, &path).ok()?;
    hive.handles(key).ok()
}

/// Whether there is a key at `path` (from the registry's root). For
/// the kernel's own use.
pub fn exists(path: &str) -> bool {
    let path = wide(path);
    let mut hive = HIVE.lock();
    hive.root().is_ok_and(|root| hive.open(root, &path).is_ok())
}

/// As [`write`], making every key of `path` that is not there, not
/// only the last: an instance path is several keys deep, and the first
/// device of a kind brings all of them. For the kernel's own use.
pub fn write_path(path: &str, values: &[(&str, u32, &[u8])]) -> Result<(), NTSTATUS> {
    for (at, _) in path.match_indices('\\') {
        write(&path[..at], &[])?;
    }
    write(path, values)
}

/// The names of the subkeys of the key at `path` (from the registry's
/// root), in the order Windows enumerates them; none if there is no
/// such key. For the kernel's own use.
pub fn subkeys(path: &str) -> Vec<String> {
    let path = wide(path);
    let mut hive = HIVE.lock();
    let Ok(key) = hive.root().and_then(|root| hive.open(root, &path)) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    while let Ok(Some(child)) = hive.subkey(key, names.len()) {
        let name = hive.info(child).map_or(&[][..], |info| info.name);
        names.push(String::from_utf16_lossy(name));
    }
    names
}

/// A value: its name, type and data.
pub type Value = (String, u32, Vec<u8>);

/// The values of the key at `path` (from the registry's root), in the
/// order they were first set; none if there is no such key. For the
/// kernel's own use.
pub fn values(path: &str) -> Vec<Value> {
    let path = wide(path);
    let mut hive = HIVE.lock();
    let Ok(key) = hive.root().and_then(|root| hive.open(root, &path)) else {
        return Vec::new();
    };
    let mut values = Vec::new();
    while let Ok(Some((name, kind, data))) = hive.value_at(key, values.len()) {
        values.push((String::from_utf16_lossy(name), kind, data.to_vec()));
    }
    values
}

/// Copy the key at `from`, with its values and everything below it,
/// over the key at `to` (both from the registry's root), making what
/// is not there: values of the same name are replaced, others stay.
/// For the kernel's own use: what installing a device copies from the
/// driver database into the device's key.
pub fn copy_tree(from: &str, to: &str) -> Result<(), NTSTATUS> {
    let found = values(from);
    let list: Vec<(&str, u32, &[u8])> = found
        .iter()
        .map(|(name, kind, data)| (name.as_str(), *kind, &data[..]))
        .collect();
    write_path(to, &list)?;
    for child in subkeys(from) {
        copy_tree(
            &alloc::format!("{from}\\{child}"),
            &alloc::format!("{to}\\{child}"),
        )?;
    }
    Ok(())
}

/// Delete the key at `path` (from the registry's root) and everything
/// below it. A key that is not there is not an error. Watches on the parent
/// key are notified (`CHANGE_NAME`). For the kernel's own use.
pub fn delete_tree(path: &str) -> Result<(), NTSTATUS> {
    for child in subkeys(path) {
        delete_tree(&alloc::format!("{path}\\{child}"))?;
    }
    let wide = wide(path);
    let now = now();
    let mut hive = HIVE.lock();
    let Ok(key) = hive.root().and_then(|root| hive.open(root, &wide)) else {
        return Ok(());
    };
    let deleted = hive.parent(key).and_then(|parent| {
        hive.delete(key)?;
        hive.set_last_write(parent, now)?;
        Ok(parent)
    });
    let dirty_parent = deleted.ok();
    let met = dirty_parent.map(|parent| notify::changed(&hive, parent, CHANGE_NAME));
    if dirty_parent.is_some() {
        hive::bump_write_seq();
    }
    drop(hive);
    if let Some(parent) = dirty_parent {
        hive::mark_dirty(parent);
    }
    if let Some(met) = met {
        met.tell();
    }
    deleted.map(|_| ()).map_err(status)
}

/// Delete the value `name` of the key at `path` (from the registry's
/// root). Neither a missing key nor a missing value is an error. Watches on
/// the key are notified (`CHANGE_LAST_SET`). For the kernel's own use.
pub fn delete_value(path: &str, name: &str) {
    let path = wide(path);
    let name = wide(name);
    let now = now();
    let mut hive = HIVE.lock();
    let changed_key = hive
        .root()
        .and_then(|root| hive.open(root, &path))
        .ok()
        .and_then(|key| {
            hive.delete_value(key, &name).ok()?;
            let _ = hive.set_last_write(key, now);
            Some((key, notify::changed(&hive, key, CHANGE_LAST_SET)))
        });
    if changed_key.is_some() {
        hive::bump_write_seq();
    }
    drop(hive);
    if let Some((key, met)) = changed_key {
        hive::mark_dirty(key);
        met.tell();
    }
}

/// [`ZwDeleteKey`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwdeletekey):
/// delete an open key that has no subkeys. It is gone by name at once;
/// handles still open to it, this one included, are good only for
/// closing.
pub extern "C" fn NtDeleteKey(key_handle: *mut c_void) -> NTSTATUS {
    // Held to the end of the call: longer than the registry's lock.
    let held = match key_of(key_handle, DELETE) {
        Ok(held) => held,
        Err(status) => return status,
    };
    let key = held.key();
    let now = now();
    let mut hive = HIVE.lock();
    // The key it was a subkey of has changed with it.
    let deleted = hive.parent(key).and_then(|parent| {
        hive.delete(key)?;
        hive.set_last_write(parent, now)?;
        Ok(parent)
    });
    let met = deleted
        .ok()
        .map(|parent| notify::changed(&hive, parent, CHANGE_NAME));
    if deleted.is_ok() {
        hive::bump_write_seq();
    }
    drop(hive);
    if let Ok(parent) = deleted {
        hive::mark_dirty(parent);
    }
    if let Some(met) = met {
        met.tell();
    }
    match deleted {
        Ok(_) => STATUS_SUCCESS,
        Err(error) => status(error),
    }
}

/// `NtOpenKeyEx`: extended `NtOpenKey` accepting `open_options`.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtOpenKeyEx(
    key_handle: *mut *mut c_void,
    desired_access: u32,
    attributes: *const OBJECT_ATTRIBUTES,
    open_options: u32,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { open_key_inner(key_handle, desired_access, attributes, open_options) }
}

/// `NtOpenKeyTransacted`: transacted variant of [`NtOpenKey`] (`lsasrv.dll`).
/// Validates `transaction_handle` against `TX_TYPE` and delegates to [`NtOpenKey`].
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtOpenKeyTransacted(
    key_handle: *mut *mut c_void,
    desired_access: u32,
    attributes: *const OBJECT_ATTRIBUTES,
    transaction_handle: *mut c_void,
) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
    if let Err(st) = handle::reference_for(
        transaction_handle.addr() as u64,
        Some(&raw const object::TX_TYPE),
        0,
        crate::svc::capture::handle_mode(mode),
    ) {
        return st;
    }
    // SAFETY: per the contract.
    unsafe { NtOpenKey(key_handle, desired_access, attributes) }
}

/// `NtOpenKeyTransactedEx`: transacted variant of [`NtOpenKeyEx`] (`bfe.dll`).
/// Validates `transaction_handle` against `TX_TYPE` and delegates to [`NtOpenKeyEx`].
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtOpenKeyTransactedEx(
    key_handle: *mut *mut c_void,
    desired_access: u32,
    attributes: *const OBJECT_ATTRIBUTES,
    open_options: u32,
    transaction_handle: *mut c_void,
) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
    if let Err(st) = handle::reference_for(
        transaction_handle.addr() as u64,
        Some(&raw const object::TX_TYPE),
        0,
        crate::svc::capture::handle_mode(mode),
    ) {
        return st;
    }
    // SAFETY: per the contract.
    unsafe { NtOpenKeyEx(key_handle, desired_access, attributes, open_options) }
}

/// `NtCreateKeyTransacted`: transacted variant of [`NtCreateKey`] (`lsasrv.dll`).
/// Validates `transaction_handle` against `TX_TYPE` and delegates to [`NtCreateKey`].
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtCreateKeyTransacted(
    key_handle: *mut *mut c_void,
    desired_access: u32,
    attributes: *const OBJECT_ATTRIBUTES,
    title_index: u32,
    class: *const UNICODE_STRING,
    create_options: u32,
    transaction_handle: *mut c_void,
    disposition: *mut u32,
) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
    if let Err(st) = handle::reference_for(
        transaction_handle.addr() as u64,
        Some(&raw const object::TX_TYPE),
        0,
        crate::svc::capture::handle_mode(mode),
    ) {
        return st;
    }
    // SAFETY: per the contract.
    unsafe {
        NtCreateKey(
            key_handle,
            desired_access,
            attributes,
            title_index,
            class,
            create_options,
            disposition,
        )
    }
}

/// Registry view selector flags (`KEY_WOW64_64KEY | KEY_WOW64_32KEY`), stripped
/// from `DesiredAccess` before object access checks as Windows' `CmOpenKey` does.
const KEY_WOW64_RES: u32 = 0x0300;

/// [`ZwOpenKey`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwopenkey).
///
/// # Safety
/// `key_handle` is writable; `attributes` points to an
/// `OBJECT_ATTRIBUTES`.
pub unsafe extern "C" fn NtOpenKey(
    key_handle: *mut *mut c_void,
    desired_access: u32,
    attributes: *const OBJECT_ATTRIBUTES,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { open_key_inner(key_handle, desired_access, attributes, 0) }
}

/// Shared implementation of [`NtOpenKey`] and [`NtOpenKeyEx`].
///
/// # Safety
/// `key_handle` is writable; `attributes` points to an `OBJECT_ATTRIBUTES`.
unsafe fn open_key_inner(
    key_handle: *mut *mut c_void,
    desired_access: u32,
    attributes: *const OBJECT_ATTRIBUTES,
    open_options: u32,
) -> NTSTATUS {
    let desired_access = desired_access & !KEY_WOW64_RES;
    let mode = crate::svc::capture::mode();
    let mut asked = Vec::new();
    // SAFETY: per the contract; fault-protected for `UserMode`.
    let oa = match unsafe { crate::svc::capture::capture_object_attributes(attributes, mode) } {
        Ok(Some(oa)) => oa,
        Ok(None) => return STATUS_INVALID_PARAMETER,
        Err(status) => return status,
    };
    let path = oa.name.unwrap_or_default();
    let mut ctx = KeyParseContext {
        create: false,
        options: open_options,
        class: &[],
        explicit_sd: Ok(None),
        caller_token: None,
        assigned_sd: None,
        is_new: false,
        asked: (crate::kd::trace_registry() || crate::kd::trace_miss()).then_some(&mut asked),
    };
    // SAFETY: `ctx` is a valid `KeyParseContext` for the duration of the call.
    let found = unsafe {
        crate::ob::open_by_name(
            oa.root,
            &path,
            oa.attributes,
            Some(&object::KEY_TYPE),
            desired_access,
            mode,
            (&raw mut ctx).cast(),
        )
    };
    let kernel_handle = handle::is_kernel_handle_open(mode, oa.attributes);
    let attrs = nk_ob::handles::Attributes {
        inherit: oa.attributes & 0x2 != 0,
        protect_from_close: false,
    };
    let status = match found.and_then(|(body, granted)| {
        // SAFETY: `body` is a live referenced `KEY_TYPE` object.
        unsafe { handle::open_with(body.body(), granted, attrs, kernel_handle) }
    }) {
        Ok(handle) => {
            // SAFETY: per the contract; fault-protected for `UserMode`.
            match unsafe { crate::svc::capture::write(key_handle, handle as *mut c_void, mode) } {
                Ok(()) => STATUS_SUCCESS,
                Err(status) => {
                    let _ = handle::close_for(handle, crate::svc::capture::handle_mode(mode));
                    status
                }
            }
        }
        Err(status) => status,
    };
    if crate::kd::trace_registry() {
        kprintln!(
            "cm: open key {}: {:#x}",
            alloc::string::String::from_utf16_lossy(&asked),
            status as u32
        );
    } else if crate::kd::trace_miss()
        && (status == STATUS_OBJECT_NAME_NOT_FOUND
            || status == STATUS_OBJECT_PATH_NOT_FOUND
            || status == nk_ntabi::status::STATUS_ACCESS_DENIED)
    {
        let p = if asked.is_empty() { &path } else { &asked };
        if status == nk_ntabi::status::STATUS_ACCESS_DENIED {
            let pid = crate::ps::process::PsGetCurrentProcessId() as usize;
            let (u_sub, n_grp, n_svc) = crate::se::token::snapshot_current_effective().map_or(
                (0u32, 0usize, 0usize),
                |tok| {
                    let u = if tok.user.sid.len() >= 12 {
                        u32::from_le_bytes(tok.user.sid[8..12].try_into().unwrap_or([0; 4]))
                    } else {
                        0
                    };
                    let svc = tok
                        .groups
                        .iter()
                        .filter(|g| {
                            g.sid.len() >= 12
                                && g.sid[7] == 5
                                && u32::from_le_bytes(g.sid[8..12].try_into().unwrap_or([0; 4]))
                                    == 80
                        })
                        .count();
                    (u, tok.groups.len(), svc)
                },
            );
            crate::kd::print(format_args!(
                "cm-miss: open \"{}\" pid={pid} desired={desired_access:#x} opt={open_options:#x} u={u_sub} grps={n_grp} svc={n_svc} ({:#x})\n",
                alloc::string::String::from_utf16_lossy(p),
                status as u32
            ));
        } else {
            let lossy = alloc::string::String::from_utf16_lossy(p);
            crate::kd::print(format_args!(
                "cm-miss: open \"{lossy}\" desired={desired_access:#x} ({:#x})\n",
                status as u32
            ));
        }
    }
    status
}

/// The bytes of the counted string `class`; none if it is null.
/// `None` without memory for them.
///
/// # Safety
/// `class` is null or points to a counted string.
unsafe fn class_of(class: *const UNICODE_STRING, mode: i8) -> Result<Vec<u8>, NTSTATUS> {
    if class.is_null() {
        return Ok(Vec::new());
    }
    // SAFETY: per the contract; fault-protected for `UserMode`.
    let units = unsafe { crate::svc::capture::capture_unicode_string(class, mode) }?;
    let mut bytes = Vec::new();
    if bytes.try_reserve_exact(units.len() * 2).is_err() {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    for u in units {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    Ok(bytes)
}

/// Open the key `path` below `start`, making it, with `class` and a security
/// descriptor inherited from its nearest secured ancestor (via
/// `nk_se::assign::assign_security`), if it is not there: returns the key
/// (counted as open via `Hive::opened`), whether it is new, and its persisted
/// self-relative security descriptor (newly assigned when `new`, or existing
/// when already present). Computing and storing the SD while holding `HIVE`
/// avoids any window where a concurrent open could observe the new key
/// unprotected.
fn create_below_id(
    start: KeyId,
    path: &[u16],
    options: u32,
    class: &[u8],
    explicit_sd: Result<Option<&crate::se::Copies>, NTSTATUS>,
    caller_token: Option<&nk_se::token::Token>,
    mode: i8,
) -> Result<(KeyId, bool, Option<Vec<u8>>), NTSTATUS> {
    let now = now();
    let mut hive = HIVE.lock();
    let (key, new) = hive.create(start, path).map_err(status)?;
    let sd_out = if new {
        let explicit = match explicit_sd {
            Ok(e) => e,
            Err(sd_err) => {
                let _ = hive.delete(key);
                return Err(sd_err);
            }
        };
        let assigned_bytes = if let Some(tok) = caller_token {
            // Walk up ancestors to inherit the nearest persisted key SD, as
            // Windows' `CmpAssignSecurityToKcb` does via `SeAssignSecurity`.
            let mut parent_sd_slice: Option<&[u8]> = None;
            let mut cur = key;
            while let Ok(parent) = hive.parent(cur) {
                if parent == cur {
                    break;
                }
                if let Ok(sec) = hive.security(parent)
                    && !sec.is_empty()
                {
                    parent_sd_slice = Some(sec);
                    break;
                }
                cur = parent;
            }
            let parent_parts = parent_sd_slice.and_then(nk_se::parse_relative);
            // SAFETY: `KEY_TYPE.generic_mapping()` is a static `GENERIC_MAPPING`.
            let mapping = unsafe {
                let gm = object::KEY_TYPE.generic_mapping().read();
                nk_se::access::GenericMapping {
                    read: gm.GenericRead,
                    write: gm.GenericWrite,
                    execute: gm.GenericExecute,
                    all: gm.GenericAll,
                }
            };
            // User-mode subkey creation requires `KEY_CREATE_SUB_KEY` on the
            // parent key's SD (unless bypassed by `REG_OPTION_BACKUP_RESTORE`
            // with `SeRestorePrivilege`).
            if crate::svc::capture::is_user(mode)
                && let Some(ref pparts) = parent_parts
                && (backup_restore_rights(options, KEY_CREATE_SUB_KEY, mode, Some(tok))
                    & KEY_CREATE_SUB_KEY)
                    == 0
            {
                let imp_level = (tok.token_type == nk_se::token::TokenType::Impersonation)
                    .then_some(tok.impersonation_level);
                let out = nk_se::access::access_check(&nk_se::access::Request {
                    token: tok,
                    impersonation_level: imp_level,
                    descriptor: pparts,
                    desired: KEY_CREATE_SUB_KEY,
                    previously_granted: 0,
                    mapping,
                    kernel_mode: false,
                });
                if out.status != nk_se::access::Status::Success {
                    let _ = hive.delete(key);
                    return Err(match out.status {
                        nk_se::access::Status::BadImpersonationLevel => {
                            STATUS_BAD_IMPERSONATION_LEVEL
                        }
                        nk_se::access::Status::PrivilegeNotHeld => STATUS_PRIVILEGE_NOT_HELD,
                        _ => STATUS_ACCESS_DENIED,
                    });
                }
            }
            let explicit_parts = explicit.map(crate::se::Copies::parts);
            match nk_se::assign::assign_security(&nk_se::assign::Creation {
                parent: parent_parts.as_ref(),
                explicit: explicit_parts.as_ref(),
                token: tok,
                is_directory: true,
                mapping,
                kernel_mode: !crate::svc::capture::is_user(mode),
            }) {
                Ok(bytes) => Some(bytes),
                Err(assign_err) => {
                    let _ = hive.delete(key);
                    return Err(match assign_err {
                        nk_se::assign::AssignError::InvalidOwner => STATUS_INVALID_OWNER,
                        nk_se::assign::AssignError::PrivilegeNotHeld => STATUS_PRIVILEGE_NOT_HELD,
                        nk_se::assign::AssignError::InvalidAcl => STATUS_INVALID_ACL,
                    });
                }
            }
        } else {
            None
        };
        let classed = hive.set_class(key, class);
        let secured = classed.and_then(|()| match assigned_bytes.as_deref() {
            Some(bytes) => hive.set_security(key, bytes),
            None => Ok(()),
        });
        if let Err(error) = secured.and_then(|()| stamp_new(&mut hive, key, now)) {
            // Without its class or security descriptor it is not the key that
            // was asked for: nothing has seen it yet, and it has no subkeys.
            let _ = hive.delete(key);
            return Err(status(error));
        }
        assigned_bytes
    } else {
        hive.security(key)
            .ok()
            .filter(|s| !s.is_empty())
            .map(<[u8]>::to_vec)
    };
    hive.opened(key);
    let met = new.then(|| new_key_seen(&hive, key));
    if new {
        hive::bump_write_seq();
    }
    drop(hive);
    if new {
        hive::mark_dirty(key);
    }
    if let Some(met) = met {
        met.tell();
    }
    Ok((key, new, sd_out))
}

/// Set the value `name` of `key`, stamp the key, and tell whoever
/// watches it.
fn set_value(key: KeyId, name: &[u16], kind: u32, data: &[u8]) -> NTSTATUS {
    let now = now();
    let mut hive = HIVE.lock();
    let set = hive.set_value(key, name, kind, data);
    let set = set.and_then(|()| hive.set_last_write(key, now));
    let met = set
        .is_ok()
        .then(|| notify::changed(&hive, key, CHANGE_LAST_SET));
    if set.is_ok() {
        hive::bump_write_seq();
    }
    drop(hive);
    if set.is_ok() {
        hive::mark_dirty(key);
    }
    if let Some(met) = met {
        met.tell();
    }
    match set {
        Ok(()) => STATUS_SUCCESS,
        Err(error) => status(error),
    }
}

/// Take the value `name` away from `key`, stamp the key, and tell
/// whoever watches it.
fn delete_value_of(key: KeyId, name: &[u16]) -> NTSTATUS {
    let now = now();
    let mut hive = HIVE.lock();
    let deleted = hive.delete_value(key, name);
    let deleted = deleted.and_then(|()| hive.set_last_write(key, now));
    let met = deleted
        .is_ok()
        .then(|| notify::changed(&hive, key, CHANGE_LAST_SET));
    if deleted.is_ok() {
        hive::bump_write_seq();
    }
    drop(hive);
    if deleted.is_ok() {
        hive::mark_dirty(key);
    }
    if let Some(met) = met {
        met.tell();
    }
    match deleted {
        Ok(()) => STATUS_SUCCESS,
        Err(error) => status(error),
    }
}

/// [`ZwCreateKey`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwcreatekey):
/// open a key, making it if it is not there. A new key is given the
/// class; one that exists keeps its own. Every key lives in memory, so
/// the options (volatile or not) change nothing.
///
/// # Safety
/// `key_handle` is writable; `attributes` points to an
/// `OBJECT_ATTRIBUTES`; `class` is null or a counted string;
/// `disposition` is null or writable.
pub unsafe extern "C" fn NtCreateKey(
    key_handle: *mut *mut c_void,
    desired_access: u32,
    attributes: *const OBJECT_ATTRIBUTES,
    _title_index: u32,
    class: *const UNICODE_STRING,
    create_options: u32,
    disposition: *mut u32,
) -> NTSTATUS {
    let desired_access = desired_access & !KEY_WOW64_RES;
    let mode = crate::svc::capture::mode();
    // SAFETY: per the contract; captured before taking the registry lock.
    let class = match unsafe { class_of(class, mode) } {
        Ok(c) => c,
        Err(status) => return status,
    };
    // SAFETY: per the contract; fault-protected for `UserMode`.
    let oa = match unsafe { crate::svc::capture::capture_object_attributes(attributes, mode) } {
        Ok(Some(oa)) => oa,
        Ok(None) => return STATUS_INVALID_PARAMETER,
        Err(status) => return status,
    };
    let path = oa.name.unwrap_or_default();
    let caller_token = crate::se::token::snapshot_current_effective();
    // Capture any explicit SecurityDescriptor before taking `HIVE`. Errors are
    // held and only reported if a brand-new key is actually created, matching
    // Windows' rule that `NtCreateKey` ignores creation SDs on existing keys.
    let captured_explicit = if oa.security_descriptor.is_null() {
        Ok(None)
    } else {
        // SAFETY: per the contract; fault-protected for `UserMode`.
        unsafe { crate::se::capture_sd(oa.security_descriptor, mode) }.map(Some)
    };
    let mut ctx = KeyParseContext {
        create: true,
        options: create_options,
        class: &class,
        explicit_sd: captured_explicit
            .as_ref()
            .map(Option::as_ref)
            .map_err(|&e| e),
        caller_token: caller_token.as_ref(),
        assigned_sd: None,
        is_new: false,
        asked: None,
    };
    // SAFETY: `ctx` is a valid `KeyParseContext` for the duration of the call.
    let found = unsafe {
        crate::ob::open_by_name(
            oa.root,
            &path,
            oa.attributes,
            Some(&object::KEY_TYPE),
            desired_access,
            mode,
            (&raw mut ctx).cast(),
        )
    };
    let new = ctx.is_new;
    let sd_for_handle = ctx.assigned_sd;
    let kernel_handle = handle::is_kernel_handle_open(mode, oa.attributes);
    let attrs = nk_ob::handles::Attributes {
        inherit: oa.attributes & 0x2 != 0,
        protect_from_close: false,
    };
    match found.and_then(|(body, granted)| {
        if new && let Some(ref sd) = sd_for_handle {
            // SAFETY: `body` is the newly created handle's `KEY_TYPE` wrapper;
            // `HIVE` already holds `sd` for all concurrent/future opens.
            if !unsafe { crate::ob::security::set(body.body(), sd) } {
                return Err(STATUS_INSUFFICIENT_RESOURCES);
            }
        }
        // SAFETY: `body` is a live referenced `KEY_TYPE` object.
        unsafe { handle::open_with(body.body(), granted, attrs, kernel_handle) }
    }) {
        Ok(handle) => {
            // SAFETY: per the contract; fault-protected for `UserMode`.
            let write = unsafe {
                crate::svc::capture::write(key_handle, handle as *mut c_void, mode).and_then(|()| {
                    if !disposition.is_null() {
                        crate::svc::capture::write(
                            disposition,
                            if new { CREATED } else { OPENED },
                            mode,
                        )
                    } else {
                        Ok(())
                    }
                })
            };
            if let Err(status) = write {
                let _ = handle::close_for(handle, crate::svc::capture::handle_mode(mode));
                return status;
            }
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

/// [`ZwSetValueKey`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwsetvaluekey).
///
/// # Safety
/// `value_name` is null or a counted string; `data` is readable for
/// `data_size` bytes.
pub unsafe extern "C" fn NtSetValueKey(
    key_handle: *mut c_void,
    value_name: *const UNICODE_STRING,
    _title_index: u32,
    kind: u32,
    data: *const u8,
    data_size: u32,
) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
    // Held to the end of the call: longer than the registry's lock.
    let held = match key_of(key_handle, KEY_SET_VALUE) {
        Ok(held) => held,
        Err(status) => return status,
    };
    let key = held.key();
    // SAFETY: per the contract; captured before taking the registry lock.
    let name = match unsafe { crate::svc::capture::capture_unicode_string(value_name, mode) } {
        Ok(n) => n,
        Err(status) => return status,
    };
    // SAFETY: per the contract; captured before taking the registry lock.
    let data = match unsafe { crate::svc::capture::capture_bytes(data, data_size as usize, mode) } {
        Ok(d) => d,
        Err(status) => return status,
    };
    set_value(key, &name, kind, &data)
}

/// [`ZwDeleteValueKey`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwdeletevaluekey):
/// take a value away from a key. The values after it move up one place
/// in the order they are enumerated in; set again, the value is the
/// key's last.
///
/// # Safety
/// `value_name` is null or a counted string.
pub unsafe extern "C" fn NtDeleteValueKey(
    key_handle: *mut c_void,
    value_name: *const UNICODE_STRING,
) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
    // Held to the end of the call: longer than the registry's lock.
    let held = match key_of(key_handle, KEY_SET_VALUE) {
        Ok(held) => held,
        Err(status) => return status,
    };
    let key = held.key();
    // SAFETY: per the contract; captured before taking the registry lock.
    let name = match unsafe { crate::svc::capture::capture_unicode_string(value_name, mode) } {
        Ok(n) => n,
        Err(status) => return status,
    };
    delete_value_of(key, &name)
}

/// Answer a query for an information structure. `format` writes the
/// structure into the buffer it is given, holding the registry's lock
/// while it does, and says how much fitted and how long the whole is;
/// or it fails, and the caller's memory is left as it was.
///
/// The structure is laid over a copy of what the caller's buffer holds
/// and the copy is written back: the bytes a structure leaves alone
/// (between a name and what is aligned after it) keep the caller's
/// values, as on Windows. The caller's memory is read and written with
/// the lock released, so the structure is formatted again if the
/// registry changed its length meanwhile.
///
/// # Safety
/// `information` is readable and writable for `length` bytes and
/// `result_length` writable for four.
unsafe fn inform(
    information: *mut u8,
    length: u32,
    result_length: *mut u32,
    mut format: impl FnMut(&mut [u8]) -> Result<(Fit, usize), NTSTATUS>,
) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
    let mut out = Vec::new();
    let (fit, needed) = loop {
        let (fit, needed) = match format(&mut out) {
            Ok(answer) => answer,
            Err(status) => return status,
        };
        let room = (length as usize).min(needed);
        if out.len() == room {
            break (fit, needed);
        }
        out.clear();
        if out.try_reserve_exact(room).is_err() {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        out.resize(room, 0);
        // SAFETY: per the contract; fault-protected for `UserMode`.
        let copied = unsafe { crate::svc::capture::copy_from_caller(&mut out, information, mode) };
        if let Err(status) = copied {
            return status;
        }
    };
    // SAFETY: per the contract; fault-protected for `UserMode`.
    let wrote_len = unsafe { crate::svc::capture::write(result_length, needed as u32, mode) };
    if let Err(status) = wrote_len {
        return status;
    }
    if fit != Fit::Nothing {
        // SAFETY: per the contract; `out` is no longer than `length`.
        let wrote_buf = unsafe { crate::svc::capture::copy_to_caller(information, &out, mode) };
        if let Err(status) = wrote_buf {
            return status;
        }
    }
    match fit {
        Fit::All => STATUS_SUCCESS,
        Fit::Part => STATUS_BUFFER_OVERFLOW,
        Fit::Nothing => STATUS_BUFFER_TOO_SMALL,
    }
}

/// Write a key in the form `class`, one of [`KEY_BASIC`], [`KEY_NODE`]
/// and [`KEY_FULL`].
fn key_information(class: u32, key: &nk_cm::KeyInfo<'_>, out: &mut [u8]) -> (Fit, usize) {
    match class {
        KEY_BASIC => nk_cm::key_basic_information(key, out),
        KEY_NODE => nk_cm::key_node_information(key, out),
        _ => nk_cm::key_full_information(key, out),
    }
}

/// Write a value in the form `class`, one of the five up to
/// [`VALUE_PARTIAL_ALIGN64`]. The full form's data start at a multiple
/// of eight bytes in either of its classes.
fn value_information(
    class: u32,
    name: &[u16],
    kind: u32,
    data: &[u8],
    out: &mut [u8],
) -> (Fit, usize) {
    match class {
        VALUE_BASIC => nk_cm::value_basic_information(name, kind, out),
        FULL | VALUE_FULL_ALIGN64 => nk_cm::full_information(name, kind, data, out),
        PARTIAL => nk_cm::partial_information(kind, data, out),
        _ => nk_cm::partial_align64_information(kind, data, out),
    }
}

/// [`ZwEnumerateKey`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwenumeratekey):
/// describe subkey `index` of a key, counting in the order of the
/// subkeys' names, letter case disregarded. A subkey is described in
/// the basic, node and full forms only, as on Windows; past the last,
/// `STATUS_NO_MORE_ENTRIES`, whatever the buffer.
///
/// # Safety
/// `information` is readable and writable for `length` bytes and
/// `result_length` writable for four.
pub unsafe extern "C" fn NtEnumerateKey(
    key_handle: *mut c_void,
    index: u32,
    class: u32,
    information: *mut u8,
    length: u32,
    result_length: *mut u32,
) -> NTSTATUS {
    if class > KEY_FULL {
        return STATUS_INVALID_PARAMETER;
    }
    // Held to the end of the call: longer than the registry's lock.
    let held = match key_of(key_handle, KEY_ENUMERATE_SUB_KEYS) {
        Ok(held) => held,
        Err(status) => return status,
    };
    let key = held.key();
    let format = |out: &mut [u8]| {
        let hive = HIVE.read();
        let subkey = hive
            .subkey(key, index as usize)
            .map_err(status)?
            .ok_or(STATUS_NO_MORE_ENTRIES)?;
        let info = hive.info(subkey).map_err(status)?;
        Ok(key_information(class, &info, out))
    };
    // SAFETY: per the contract.
    unsafe { inform(information, length, result_length, format) }
}

/// [`ZwQueryKey`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwquerykey):
/// describe an open key, in every form of `KEY_INFORMATION_CLASS`.
///
/// The name form gives the key's full name from `\REGISTRY`, each part
/// in the letter case it was created in and with any symbolic link
/// followed: the key the handle is open to, not the path it was opened
/// by. The cached form is the counts of the full form and the length
/// of the key's name, without the name: 40 bytes are wanted, the size
/// of the structure, and 36 written.
///
/// The forms that describe what NK has none of answer as Windows does
/// for a key without it: no flags (there are no 32-bit programs to
/// redirect and no keys that must stay), no virtualization, no handle
/// tags. Every key is trusted: the registry holds the system's own hive
/// and nothing a user loaded. Virtualization and trust are words of bit
/// fields, of which Windows writes the flags and leaves the reserved
/// bits as the caller had them. There is no layer form
/// (`KeyLayerInformation`): Windows 10 refuses it,
/// `STATUS_INVALID_PARAMETER`.
///
/// # Safety
/// `information` is readable and writable for `length` bytes and
/// `result_length` writable for four.
pub unsafe extern "C" fn NtQueryKey(
    key_handle: *mut c_void,
    class: u32,
    information: *mut u8,
    length: u32,
    result_length: *mut u32,
) -> NTSTATUS {
    if class > KEY_TRUST {
        return STATUS_INVALID_PARAMETER;
    }
    // On Windows, `KeyNameInformation`, `KeyFlagsInformation`,
    // `KeyVirtualizationInformation`, `KeyHandleTagsInformation`, and
    // `KeyTrustInformation` query handle/key metadata without requiring
    // `KEY_QUERY_VALUE` on the handle (e.g., `KernelBase` queries
    // `KeyHandleTagsInformation` on handles opened with only
    // `KEY_CREATE_SUB_KEY` or `KEY_SET_VALUE`).
    let required_access = match class {
        KEY_NAME | KEY_FLAGS | KEY_VIRTUALIZATION | KEY_HANDLE_TAGS | KEY_TRUST => 0,
        _ => KEY_QUERY_VALUE,
    };
    // Held to the end of the call: longer than the registry's lock.
    let held = match key_of(key_handle, required_access) {
        Ok(held) => held,
        Err(status) => return status,
    };
    let key = held.key();
    let format = |out: &mut [u8]| {
        let hive = HIVE.read();
        let info = hive.info(key).map_err(status)?;
        Ok(match class {
            KEY_BASIC | KEY_NODE | KEY_FULL => key_information(class, &info, out),
            KEY_NAME => nk_cm::key_name_information(&hive.path(key).map_err(status)?, out),
            KEY_CACHED => nk_cm::key_cached_information(&info, out),
            // `KEY_FLAGS_INFORMATION`: three words.
            KEY_FLAGS => nk_cm::fixed_information(&[0, 0, 0], out),
            KEY_VIRTUALIZATION => nk_cm::flag_information(0, VIRTUALIZATION_FLAGS, out),
            KEY_HANDLE_TAGS => nk_cm::fixed_information(&[0], out),
            _ => nk_cm::flag_information(TRUSTED_KEY, TRUSTED_KEY, out),
        })
    };
    // SAFETY: per the contract.
    unsafe { inform(information, length, result_length, format) }
}

/// [`ZwEnumerateValueKey`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwenumeratevaluekey):
/// describe value `index` of a key, counting in the order the values
/// were first set, in the basic, full and partial forms: Windows 10
/// enumerates in no other, the two aligned for 64 bits included
/// (`STATUS_INVALID_PARAMETER`). Past the last,
/// `STATUS_NO_MORE_ENTRIES`, whatever the buffer.
///
/// # Safety
/// `information` is readable and writable for `length` bytes and
/// `result_length` writable for four.
pub unsafe extern "C" fn NtEnumerateValueKey(
    key_handle: *mut c_void,
    index: u32,
    class: u32,
    information: *mut u8,
    length: u32,
    result_length: *mut u32,
) -> NTSTATUS {
    if class > PARTIAL {
        return STATUS_INVALID_PARAMETER;
    }
    // Held to the end of the call: longer than the registry's lock.
    let held = match key_of(key_handle, KEY_QUERY_VALUE) {
        Ok(held) => held,
        Err(status) => return status,
    };
    let key = held.key();
    let format = |out: &mut [u8]| {
        let hive = HIVE.read();
        let (name, kind, data) = hive
            .value_at(key, index as usize)
            .map_err(status)?
            .ok_or(STATUS_NO_MORE_ENTRIES)?;
        Ok(value_information(class, name, kind, data, out))
    };
    // SAFETY: per the contract.
    unsafe { inform(information, length, result_length, format) }
}

/// [`ZwQueryValueKey`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwqueryvaluekey):
/// describe the value of that name, in the forms `ZwEnumerateValueKey`
/// has and the two aligned for 64 bits. There are no layered keys, and
/// a value is not described as part of one (`KeyValueLayerInformation`).
/// The name is matched whatever its letter case and reported as it was
/// set.
///
/// # Safety
/// `value_name` is null or a counted string; `information` is readable
/// and writable for `length` bytes and `result_length` writable for
/// four.
pub unsafe extern "C" fn NtQueryValueKey(
    key_handle: *mut c_void,
    value_name: *const UNICODE_STRING,
    class: u32,
    information: *mut u8,
    length: u32,
    result_length: *mut u32,
) -> NTSTATUS {
    if class > VALUE_PARTIAL_ALIGN64 {
        return STATUS_INVALID_PARAMETER;
    }
    // Held to the end of the call: longer than the registry's lock.
    let held = match key_of(key_handle, KEY_QUERY_VALUE) {
        Ok(held) => held,
        Err(status) => return status,
    };
    let key = held.key();
    let mode = crate::svc::capture::mode();
    // SAFETY: per the contract; fault-protected for `UserMode`.
    let name = match unsafe { crate::svc::capture::capture_unicode_string(value_name, mode) } {
        Ok(n) => n,
        Err(status) => return status,
    };
    let format = |out: &mut [u8]| {
        let hive = HIVE.read();
        let (stored_name, kind, data) = hive.value(key, &name).map_err(status)?;
        Ok(value_information(class, stored_name, kind, data, out))
    };
    // SAFETY: per the contract.
    let status = unsafe { inform(information, length, result_length, format) };
    if crate::kd::trace_registry() {
        kprintln!(
            "cm: query value {}: {:#x}",
            alloc::string::String::from_utf16_lossy(&name),
            status as u32
        );
    }
    status
}

/// [`NtSetInformationKey`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwsetinformationkey):
/// update key metadata/handle-tag classes (`KeyWriteTimeInformation`,
/// `KeyWow64FlagsInformation`, `KeyControlFlagsInformation`,
/// `KeySetHandleTagsInformation`, `KeySetLayerInformation`).
///
/// # Safety
/// `key_set_information` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtSetInformationKey(
    key_handle: *mut c_void,
    key_set_information_class: u32,
    key_set_information: *const c_void,
    key_set_information_length: u32,
) -> NTSTATUS {
    const KEY_SET_VALUE: u32 = 0x0002;
    let mode = crate::svc::capture::mode();
    // `KeySetHandleTagsInformation` (class 5) tags a caller's key handle and
    // works on read-only (`KEY_READ`) handles on Windows (used by `sxs.dll` and
    // `combase.dll`/`ole32.dll`).
    let desired = if key_set_information_class == 5 {
        0
    } else {
        KEY_SET_VALUE
    };
    let _held = match key_of(key_handle, desired) {
        Ok(h) => h,
        Err(st) => return st,
    };
    let min_len = match key_set_information_class {
        0 => 8u32, // KeyWriteTimeInformation
        1 | 2 | 4 | 5 => 4u32,
        _ => return STATUS_INVALID_INFO_CLASS,
    };
    if key_set_information_length < min_len || key_set_information.is_null() {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    // SAFETY: per the contract; verify readability for UserMode callers.
    if let Err(st) = unsafe {
        crate::svc::capture::capture_bytes(
            key_set_information.cast(),
            key_set_information_length as usize,
            mode,
        )
    } {
        return st;
    }
    STATUS_SUCCESS
}

/// `_KEY_VALUE_ENTRY` (24 bytes on 64-bit) used by [`NtQueryMultipleValueKey`].
#[repr(C)]
#[derive(Clone, Copy)]
struct KeyValueEntry {
    value_name: *mut UNICODE_STRING,
    data_length: u32,
    data_offset: u32,
    value_type: u32,
    _pad: u32,
}

/// [`NtQueryMultipleValueKey`](https://learn.microsoft.com/en-us/windows/win32/devnotes/ntquerymultiplevaluekey):
/// query multiple named values of `key_handle` in a single call, packing data
/// 4-byte-aligned into `value_buffer`.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtQueryMultipleValueKey(
    key_handle: *mut c_void,
    value_entries: *mut c_void,
    entry_count: u32,
    value_buffer: *mut u8,
    buffer_length: *mut u32,
    required_buffer_length: *mut u32,
) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
    let held = match key_of(key_handle, KEY_QUERY_VALUE) {
        Ok(h) => h,
        Err(st) => return st,
    };
    if buffer_length.is_null() || (entry_count != 0 && value_entries.is_null()) {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let buf_cap = match unsafe { crate::svc::capture::read(buffer_length, mode) } {
        Ok(v) => v as usize,
        Err(st) => return st,
    };
    let count = (entry_count as usize).min(256);
    let Ok(mut entries) = crate::rt::try_vec_with_capacity(count) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let Ok(mut names) = crate::rt::try_vec_with_capacity(count) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let entries_ptr = value_entries.cast::<KeyValueEntry>();
    for i in 0..count {
        // SAFETY: per the contract.
        let e = match unsafe { crate::svc::capture::read(entries_ptr.add(i), mode) } {
            Ok(v) => v,
            Err(st) => return st,
        };
        // SAFETY: per the contract.
        let n = match unsafe { crate::svc::capture::capture_unicode_string(e.value_name, mode) } {
            Ok(v) => v,
            Err(st) => return st,
        };
        entries.push(e);
        names.push(n);
    }

    let key = held.key();
    let mut packed = Vec::new();
    {
        let hive = HIVE.read();
        for (i, n) in names.iter().enumerate() {
            let (_, kind, data) = match hive.value(key, n) {
                Ok(v) => v,
                Err(e) => return status(e),
            };
            while !packed.len().is_multiple_of(4) {
                packed.push(0);
            }
            entries[i].data_offset = packed.len() as u32;
            entries[i].data_length = data.len() as u32;
            entries[i].value_type = kind;
            packed.extend_from_slice(data);
        }
    }

    let needed = packed.len();
    if !required_buffer_length.is_null() {
        // SAFETY: per the contract.
        let r = unsafe { crate::svc::capture::write(required_buffer_length, needed as u32, mode) };
        if let Err(st) = r {
            return st;
        }
    }
    if needed > buf_cap {
        return STATUS_BUFFER_OVERFLOW;
    }
    // SAFETY: per the contract.
    unsafe {
        if needed != 0
            && !value_buffer.is_null()
            && let Err(st) = crate::svc::capture::copy_to_caller(value_buffer, &packed, mode)
        {
            return st;
        }
        for (i, e) in entries.iter().enumerate() {
            if let Err(st) = crate::svc::capture::write(entries_ptr.add(i), *e, mode) {
                return st;
            }
        }
        if let Err(st) = crate::svc::capture::write(buffer_length, needed as u32, mode) {
            return st;
        }
    }
    STATUS_SUCCESS
}

pub use crate::svc::zw::{
    ZwCreateKey, ZwDeleteKey, ZwDeleteValueKey, ZwEnumerateKey, ZwEnumerateValueKey, ZwOpenKey,
    ZwQueryKey, ZwQueryValueKey, ZwSetValueKey,
};

// ---- tests --------------------------------------------------------------

#[cfg(feature = "selftest")]
mod embedded_tests {
    use super::*;

    /// A hive file that needs its log, or whose base block is damaged, or
    /// that is cut short, is refused whole; `file`, the hive the loader
    /// read, is accepted as it is.
    pub fn refused_test(file: &[u8]) -> Result<(), &'static str> {
        let mut copy = Vec::new();
        copy.try_reserve_exact(file.len())
            .map_err(|_| "no memory")?;
        copy.extend_from_slice(file);
        let verdict =
            |file: &[u8]| build(&mut Hive::new(), Some(file), &[], false, None).map(|_| ());
        if verdict(&copy).is_err() {
            return Err("the hive the kernel booted with was refused the second time");
        }
        // The second sequence number: a write that was begun and not ended.
        // The base block's checksum covers it.
        let sum = |copy: &mut [u8]| {
            let sum = nk_cm::regf::checksum(&copy[..nk_cm::regf::BASE_BLOCK]);
            copy[0x1FC..0x200].copy_from_slice(&sum.to_le_bytes());
        };
        copy[8] ^= 1;
        sum(&mut copy);
        if verdict(&copy) != Err(refusal(ImportError::File(RegfError::Dirty))) {
            return Err("a hive that was not written out completely was not refused as such");
        }
        copy[8] ^= 1;
        sum(&mut copy);
        // A byte of the base block the checksum covers.
        copy[0x30] ^= 0x40;
        if verdict(&copy) != Err(refusal(ImportError::File(RegfError::Corrupt))) {
            return Err("a hive with a damaged base block was not refused as such");
        }
        copy[0x30] ^= 0x40;
        if verdict(&copy[..copy.len() - 4096])
            != Err(refusal(ImportError::File(RegfError::BadLength)))
        {
            return Err("a hive cut short was not refused");
        }
        Ok(())
    }

    /// An overlay with a line that cannot be read is refused whole, and an
    /// overlay is carried out before the control set is chosen: one that
    /// sets `Select\Current` decides what `CurrentControlSet` leads to.
    pub fn overlay_test() -> Result<(), &'static str> {
        if overlay(b"key Select\nvalue Current dword\n").is_ok() {
            return Err("an overlay with a value that has no data was not refused");
        }
        let laid = overlay(b"key Select\nvalue Current dword 2\nkey ControlSet002\\NkOverlay\n")?;
        let mut hive = Hive::new();
        let root = build(&mut hive, None, &laid, false, None)?;
        let path = wide("Machine\\System\\CurrentControlSet\\NkOverlay");
        match hive.open(root, &path) {
            Ok(_) => Ok(()),
            Err(_) => Err("an overlay's control set is not the current one"),
        }
    }
}
#[cfg(feature = "selftest")]
pub use embedded_tests::*;
