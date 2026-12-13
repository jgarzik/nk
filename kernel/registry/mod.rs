//! The registry, as drivers reach it: `ZwCreateKey`, `ZwOpenKey`,
//! `ZwDeleteKey`, `ZwEnumerateKey`, `ZwEnumerateValueKey`, `ZwQueryKey`,
//! `ZwQueryValueKey`, `ZwSetValueKey`, `ZwDeleteValueKey`, and the
//! query tables of `RtlQueryRegistryValues` (`table.rs`).
//!
//! One tree in memory (`nk_registry`), under one lock. It starts with the
//! keys every system has and, laid over `Machine\System`, the SYSTEM
//! hive the loader read, if it read one, and over that the registry
//! overlay, keys and values as text, if it read one; disk-backed hives
//! mounted by `NtInitializeRegistry` or `NtLoadKey*` flush atomically
//! back to disk via `hive.rs` (`HvLE` `.LOG1`/`.LOG2`).
//! `CurrentControlSet` is a symbolic link to the control set the hive
//! selects. A key handle is a handle to a small object naming the key.
//!
//! The registry's root is such an object too, called `\Registry` in the
//! object namespace. An absolute name is looked up there like any
//! other; the look-up ends at the root key, and the rest of the path is
//! the registry's to walk.

#![allow(non_snake_case)]

mod helper;
pub(crate) mod hive;
pub(crate) mod notify;
mod table;

pub(crate) use helper::{
    RtlCheckRegistryKey, RtlCreateRegistryKey, RtlDeleteRegistryValue, RtlWriteRegistryValue,
};
pub(crate) use table::{RtlQueryRegistryValues, RtlQueryRegistryValuesEx};

use crate::executive::pushlock::PushLock;
use crate::object::object::ObRef;
use crate::object::{handle, object};
use crate::syscall::capture::{
    CapturedObjectAttributes, PreviousMode, Requestor, UserIn, UserInBuf, UserInOutBuf, UserOut,
    UserOutBuf,
};
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::ob::{Handle, OBJECT_ATTRIBUTES};
use nk_ntabi::status::*;
use nk_registry::manifest::Op;
use nk_registry::notify::{CHANGE_ATTRIBUTES, CHANGE_LAST_SET, CHANGE_NAME, CHANGE_SECURITY};
use nk_registry::regf::{Regf, RegfError};
use nk_registry::services::OrderError;
use nk_registry::{Error, Fit, Hive, ImportError, KeyId};

/// Register `KEY_TYPE`'s delete, parse, query-name, and security procedures
/// with the object manager.
pub(crate) fn register_object_types() {
    // SAFETY: called once during single-threaded early boot before concurrent key creation.
    unsafe {
        object::Kind::<KeyBody>::new().register(object::TypeProcedures {
            delete: Some(closed),
            parse: Some(parse_key),
            query_name: Some(key_query_name_procedure),
            security: Some(key_security_procedure),
            ..Default::default()
        });
    }
}

/// Canonical `\REGISTRY\...` UTF-16 path of a live [`KeyBody`].
pub(super) fn key_path(body: &KeyBody) -> Result<Vec<u16>, NTSTATUS> {
    let key = KeyId::from_index(body.index());
    HIVE.read().path(key).map_err(status)
}

/// `KEY_TYPE`'s `OB_QUERYNAME_METHOD` (`CmpQueryNameString`): formats the key's
/// full `\REGISTRY\...` path from [`HIVE`] into an `OBJECT_NAME_INFORMATION`
/// buffer so `ObQueryNameString` and `NtQueryObject(ObjectNameInformation)`
/// work for every open key handle.
///
/// # Safety
/// `object` is a live `KEY_TYPE` body; `object_name_info` is null or writable
/// for `length` bytes; `return_length` is writable.
unsafe extern "C" fn key_query_name_procedure(
    object: *mut c_void,
    _has_object_name: u8,
    object_name_info: *mut c_void,
    length: u32,
    return_length: *mut u32,
    _previous_mode: i8,
) -> NTSTATUS {
    if object.is_null() || return_length.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `object` is a live `KeyBody` (`SafeBody`).
    let body = unsafe { &*object.cast::<KeyBody>() };
    let units = match key_path(body) {
        Ok(u) => u,
        Err(st) => return st,
    };
    let hdr_size = size_of::<UNICODE_STRING>();
    let Some(byte_len) = units.len().checked_mul(2) else {
        return STATUS_NAME_TOO_LONG;
    };
    let Ok(us_len) = u16::try_from(byte_len) else {
        return STATUS_NAME_TOO_LONG;
    };
    let Ok(us_max) = u16::try_from(byte_len + 2) else {
        return STATUS_NAME_TOO_LONG;
    };
    let Some(needed_usize) = hdr_size
        .checked_add(byte_len)
        .and_then(|n| n.checked_add(2))
    else {
        return STATUS_NAME_TOO_LONG;
    };
    let Ok(needed) = u32::try_from(needed_usize) else {
        return STATUS_NAME_TOO_LONG;
    };
    // SAFETY: per the contract, `return_length` is writable.
    unsafe { return_length.write_unaligned(needed) };
    if length < needed || object_name_info.is_null() {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    let buf_bytes = object_name_info.cast::<u8>().wrapping_add(hdr_size);
    // SAFETY: `object_name_info` has at least `needed_usize` writable bytes;
    // `ForeignSliceMut<u8>` writes byte-by-byte regardless of caller alignment.
    let Some(mut out_slice) =
        (unsafe { crate::foreign::ForeignSliceMut::from_raw(buf_bytes, byte_len + 2) })
    else {
        return STATUS_INVALID_PARAMETER;
    };
    for (i, &u) in units.iter().enumerate() {
        out_slice.copy_from_at(i * 2, &u.to_le_bytes());
    }
    out_slice.copy_from_at(byte_len, &[0, 0]);
    // SAFETY: `object_name_info` starts with a writable `UNICODE_STRING`.
    unsafe {
        object_name_info
            .cast::<UNICODE_STRING>()
            .write_unaligned(UNICODE_STRING {
                Length: us_len,
                MaximumLength: us_max,
                Buffer: buf_bytes.cast::<u16>(),
            });
    }
    STATUS_SUCCESS
}

/// `KEY_TYPE`'s `OB_SECURITY_METHOD` (`CmpSecurityMethod`): treats [`HIVE`]'s
/// persisted `Key::security` bytes as the single source of truth so concurrent
/// handles to the same key never observe stale SD snapshots or clobber each
/// other's DACL/owner updates.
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
    use crate::object::security::{
        ASSIGN_SECURITY_DESCRIPTOR, DELETE_SECURITY_DESCRIPTOR, QUERY_SECURITY_DESCRIPTOR,
        SET_SECURITY_DESCRIPTOR,
    };

    if object.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `object` is a live `KeyBody` (`SafeBody`).
    let key = KeyId::from_index(unsafe { &*object.cast::<KeyBody>() }.index());
    match operation {
        SET_SECURITY_DESCRIPTOR => {
            if security_information.is_null() || security_descriptor.is_null() {
                return STATUS_INVALID_PARAMETER;
            }
            // SAFETY: per the contract, `security_information` is readable.
            let info = unsafe { security_information.read_unaligned() };
            // SAFETY: per the contract, `security_descriptor` and `generic_mapping` are readable.
            let new = match unsafe {
                crate::security::prepare_security_update(security_descriptor, info, generic_mapping)
            } {
                Ok(c) => c,
                Err(st) => return st,
            };
            match commit_hive(|hive| {
                let old_slice = hive.security(key).map_err(status)?;
                let old = if old_slice.is_empty() {
                    crate::security::Copies::empty()
                } else {
                    crate::security::Copies::from_relative(old_slice)
                        .ok_or(STATUS_INSUFFICIENT_RESOURCES)?
                };
                let merged =
                    nk_security::descriptor::replaced_relative(&old.parts(), &new.parts(), info)
                        .map_err(|e| match e {
                            nk_security::descriptor::SetError::NoMemory => {
                                STATUS_INSUFFICIENT_RESOURCES
                            }
                            _ => STATUS_INVALID_ACL,
                        })?;
                hive.set_security(key, &merged).map_err(status)?;
                Ok(((), key, CHANGE_SECURITY))
            }) {
                Ok(()) => STATUS_SUCCESS,
                Err(st) => st,
            }
        }
        QUERY_SECURITY_DESCRIPTOR => {
            if security_information.is_null() || captured_length.is_null() {
                return STATUS_INVALID_PARAMETER;
            }
            let copy = {
                let hive = HIVE.read();
                let sd_slice = match hive.security(key) {
                    Ok(s) => s,
                    Err(e) => return status(e),
                };
                if sd_slice.is_empty() {
                    None
                } else {
                    match crate::rt::try_clone_slice(sd_slice) {
                        Ok(buf) => Some(buf),
                        Err(st) => return st,
                    }
                }
            };
            let Some(copy) = copy else {
                // SAFETY: `captured_length` is non-null and writable per the contract.
                unsafe { captured_length.write_unaligned(0) };
                return STATUS_SUCCESS;
            };
            let Some(parts) = nk_security::parse_relative(&copy) else {
                return STATUS_INVALID_SECURITY_DESCR;
            };
            // SAFETY: `security_information`, `security_descriptor`, and `captured_length` satisfy the OB security query contract.
            unsafe {
                crate::security::descriptor::query_parts_raw(
                    Some(&parts),
                    security_information,
                    security_descriptor.cast(),
                    captured_length,
                )
            }
        }
        DELETE_SECURITY_DESCRIPTOR => STATUS_SUCCESS,
        ASSIGN_SECURITY_DESCRIPTOR => {
            if security_descriptor.is_null() {
                return STATUS_SUCCESS;
            }
            // SAFETY: per the contract, `security_descriptor` is a valid SD.
            let bytes = match unsafe {
                crate::security::capture_self_relative_bytes(security_descriptor)
            } {
                Ok(bytes) => bytes,
                Err(st) => return st,
            };
            match commit_hive(|hive| {
                hive.set_security(key, &bytes).map_err(status)?;
                Ok(((), key, CHANGE_SECURITY))
            }) {
                Ok(()) => STATUS_SUCCESS,
                Err(st) => st,
            }
        }
        _ => STATUS_INVALID_PARAMETER,
    }
}

/// Registry hive paired with its monotonic mutation sequence number under
/// [`HIVE`], so every increment and snapshot is compile-time verified to hold
/// `PassiveRank::CmHive`.
pub(super) struct HiveState {
    hive: Hive,
    write_seq: u64,
}

impl HiveState {
    const fn new() -> Self {
        Self {
            hive: Hive::new(),
            write_seq: 0,
        }
    }

    #[inline]
    pub(super) fn write_seq(&self) -> u64 {
        self.write_seq
    }

    #[inline]
    pub(super) fn bump_write_seq(&mut self) -> u64 {
        self.write_seq = self.write_seq.wrapping_add(1);
        self.write_seq
    }
}

impl core::ops::Deref for HiveState {
    type Target = Hive;

    #[inline]
    fn deref(&self) -> &Hive {
        &self.hive
    }
}

impl core::ops::DerefMut for HiveState {
    #[inline]
    fn deref_mut(&mut self) -> &mut Hive {
        &mut self.hive
    }
}

static HIVE: PushLock<HiveState> = PushLock::ranked(
    crate::executive::pushlock::PassiveRank::CmHive,
    HiveState::new(),
);

/// RAII pin balancing [`Hive::opened`] / [`Hive::closed`] so a pinned [`KeyId`]
/// cannot leak its open count on early return.
///
/// Must be dropped with [`HIVE`] unlocked (`Drop` acquires `HIVE.lock()`).
#[must_use = "PinnedKey releases its Hive::opened count on drop"]
pub(super) struct PinnedKey(KeyId);

impl PinnedKey {
    /// Pin `key` under an already-held `HIVE` write guard.
    pub(super) fn pin(hive: &mut Hive, key: KeyId) -> Self {
        hive.opened(key);
        Self(key)
    }

    /// [`PinnedKey::open`] for `OBJ_OPENLINK`: a link at the end of `path`
    /// is the key pinned, not followed.
    pub(super) fn open_link(start: KeyId, path: &[u16]) -> Result<Self, NTSTATUS> {
        let mut hive = HIVE.lock();
        let key = hive.open_link(start, path).map_err(status)?;
        Ok(Self::pin(&mut hive, key))
    }

    /// Open `path` below `start` and pin the resulting key under `HIVE.lock()`.
    pub(super) fn open(start: KeyId, path: &[u16]) -> Result<Self, NTSTATUS> {
        let mut hive = HIVE.lock();
        let key = hive.open(start, path).map_err(status)?;
        Ok(Self::pin(&mut hive, key))
    }

    #[inline]
    pub(super) const fn id(&self) -> KeyId {
        self.0
    }

    /// Transfer ownership of the `Hive::opened` count (e.g. into a newly
    /// created `KeyBody` whose OB delete procedure calls `Hive::closed`).
    #[inline]
    pub(super) fn into_key(self) -> KeyId {
        let this = core::mem::ManuallyDrop::new(self);
        this.0
    }
}

impl Drop for PinnedKey {
    fn drop(&mut self) {
        HIVE.lock().closed(self.0);
    }
}

/// Run a mutation `f` under `HIVE.lock()`. On `Ok((result, dirty_key, change))`,
/// bump `write_seq` and collect matching watches under the lock, then release
/// `HIVE` before marking mounted hives dirty and notifying watchers.
pub(super) fn commit_hive<T>(
    f: impl FnOnce(&mut Hive) -> Result<(T, KeyId, u32), NTSTATUS>,
) -> Result<T, NTSTATUS> {
    let (value, dirty_key, met) = {
        let mut hive = HIVE.lock();
        let (value, dirty_key, change) = f(&mut hive)?;
        hive.bump_write_seq();
        let met = if change != 0 {
            notify::changed(&hive, dirty_key, change)
        } else {
            notify::Met::empty()
        };
        (value, dirty_key, met)
    };
    hive::mark_dirty(dirty_key);
    met.tell();
    Ok(value)
}

/// `REG_CREATED_NEW_KEY`, `REG_OPENED_EXISTING_KEY`.
const CREATED: u32 = 1;
const OPENED: u32 = 2;

/// `KEY_INFORMATION_CLASS`: the forms a key is described in.
/// `KeyLayerInformation` (9) and above are refused as on Windows 10.
#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyInfoClass {
    Basic,
    Node,
    Full,
    Name,
    Cached,
    Flags,
    Virtualization,
    HandleTags,
    Trust,
}

impl KeyInfoClass {
    fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::Basic),
            1 => Some(Self::Node),
            2 => Some(Self::Full),
            3 => Some(Self::Name),
            4 => Some(Self::Cached),
            5 => Some(Self::Flags),
            6 => Some(Self::Virtualization),
            7 => Some(Self::HandleTags),
            8 => Some(Self::Trust),
            _ => None,
        }
    }

    fn is_enumerable(self) -> bool {
        matches!(self, Self::Basic | Self::Node | Self::Full)
    }

    fn needs_query_value(self) -> bool {
        !matches!(
            self,
            Self::Name | Self::Flags | Self::Virtualization | Self::HandleTags | Self::Trust
        )
    }
}

/// `KEY_VIRTUALIZATION_INFORMATION`: its five flags; 27 bits are reserved.
const VIRTUALIZATION_FLAGS: u32 = 0x1F;
/// `KEY_TRUST_INFORMATION.TrustedKey`: the key is in a hive the system trusts;
/// 31 bits are reserved.
const TRUSTED_KEY: u32 = 1;

/// `KEY_VALUE_INFORMATION_CLASS`: the forms a value is described in.
#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyValueInfoClass {
    Basic,
    Full,
    Partial,
    FullAlign64,
    PartialAlign64,
}

impl KeyValueInfoClass {
    fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::Basic),
            1 => Some(Self::Full),
            2 => Some(Self::Partial),
            3 => Some(Self::FullAlign64),
            4 => Some(Self::PartialAlign64),
            _ => None,
        }
    }

    fn is_enumerable(self) -> bool {
        matches!(self, Self::Basic | Self::Full | Self::Partial)
    }
}

/// `KEY_SET_INFORMATION_CLASS` for `NtSetInformationKey`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum KeySetInfoClass {
    WriteTime,
    Wow64Flags,
    ControlFlags,
    SetLayer,
    HandleTags,
}

impl KeySetInfoClass {
    fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::WriteTime),
            1 => Some(Self::Wow64Flags),
            2 => Some(Self::ControlFlags),
            4 => Some(Self::SetLayer),
            5 => Some(Self::HandleTags),
            _ => None,
        }
    }
}

/// `REG_DWORD`.
const REG_DWORD: u32 = 4;

/// The keys every Windows system has before any hive is read, spelled
/// as Windows spells them: a key's full name (`KeyNameInformation`)
/// shows the letter case each was made in.
const SKELETON: &[&str] = &[
    "MACHINE",
    "MACHINE\\HARDWARE",
    "MACHINE\\HARDWARE\\DESCRIPTION",
    "MACHINE\\HARDWARE\\DESCRIPTION\\System",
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

/// Fallible UTF-16 encoding of `text`, returning `STATUS_INSUFFICIENT_RESOURCES`
/// on pool exhaustion instead of aborting.
pub(super) fn try_wide(text: &str) -> Result<Vec<u16>, NTSTATUS> {
    let mut out = Vec::new();
    out.try_reserve(text.len())
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    for u in text.encode_utf16() {
        out.try_reserve(1)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        out.push(u);
    }
    Ok(out)
}

/// The time a change to the registry is stamped with: now. A key's
/// last write time is when its values or its list of subkeys last
/// changed; a key copied from a hive file keeps the file's.
fn now() -> u64 {
    crate::kcore::time::system_time()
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

/// Security descriptor Windows 10 19045 puts on `\Registry\Machine\HARDWARE`
/// and its volatile subkeys (`CmpHiveRootSecurityDescriptor`, verified on the
/// reference Windows 10 oracle): `SYSTEM` and `Administrators` get full key
/// access (`KA`), while `Everyone` (`WD`), `RESTRICTED` (`RC`), `ALL
/// APPLICATION PACKAGES` (`AC`), and the `lpacRegistryRead` capability SID
/// inherit `KEY_READ` (`KR`).
const HARDWARE_ROOT_SDDL: &str = "O:SYG:SYD:(A;CI;KA;;;SY)(A;CI;KA;;;BA)(A;CI;KR;;;WD)\
    (A;CI;KR;;;RC)(A;CI;KR;;;AC)\
    (A;CI;KR;;;S-1-15-3-1024-1065365936-1281604716-3511738428-1654721687-432734479-3232135806-4053264122-3456934681)";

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
    let hardware_sd = nk_security::sddl::parse(HARDWARE_ROOT_SDDL)
        .map_err(|_| "invalid HARDWARE registry security descriptor")?;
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
        let key = make(hive, root, path).map_err(|_| NO_MEMORY)?;
        if path.starts_with("MACHINE\\HARDWARE") {
            hive.set_security(key, &hardware_sd)
                .map_err(|_| NO_MEMORY)?;
        }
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
        nk_registry::import(hive, system, &regf).map_err(refusal)?;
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
    // Volatile, as Windows makes it at every boot: never written to the
    // SYSTEM hive's file.
    let (link, _) = hive
        .create_with(system, &wide("CurrentControlSet"), true)
        .map_err(|_| NO_MEMORY)?;
    stamp_new(hive, link, now).map_err(|_| NO_MEMORY)?;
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
        let mut it = prefix.bytes();
        for &u in path {
            let Some(p) = it.next() else {
                return true;
            };
            let Ok(ua) = u8::try_from(u) else {
                return false;
            };
            if ua >= 128 || !ua.eq_ignore_ascii_case(&p) {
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
        nk_registry::manifest::apply(hive, anchor, &ops[i..end], time)?;
        i = end;
    }
    Ok(())
}

/// The operations the registry overlay `text` describes. The overlay
/// is NK's own file (`fixtures/registry-overlay.txt`): one that cannot
/// be read is not used in part, and the line at fault is printed.
fn overlay(text: &[u8]) -> Result<Vec<Op>, &'static str> {
    nk_registry::manifest::parse(text).map_err(|error| {
        kprintln!("cm: registry overlay, {error}");
        "the registry overlay is malformed"
    })
}

/// Boot-time registry mode flags set once in [`init`].
#[derive(Clone, Copy)]
struct BootPolicy {
    /// True when booted in WinPE (`MININT`) mode: `Control\MiniNT` exists and
    /// `SYSTEM` stays in memory rather than flushing back to disk.
    winpe: bool,
    /// Windows' `ObCaseInsensitive` policy (`Control\Session Manager\kernel\ObCaseInsensitive`):
    /// forces case-insensitive file opens (clearing `SL_CASE_SENSITIVE`) when enabled,
    /// matching Windows 10's default (`1`) on real Windows/WinPE hives.
    ob_case_insensitive: bool,
}

static BOOT_POLICY: nk_kcore::BootOnce<BootPolicy> = nk_kcore::BootOnce::new();

pub(crate) fn is_winpe() -> bool {
    BOOT_POLICY.try_get().is_some_and(|p| p.winpe)
}

pub(crate) fn ob_case_insensitive() -> bool {
    BOOT_POLICY.try_get().is_some_and(|p| p.ob_case_insensitive)
}

/// Make the registry, from the SYSTEM hive and the registry overlay
/// the loader read, where it read one (`doc/BOOT.md`), and name its
/// root `\Registry`. A hive or an overlay that cannot be used fails
/// the boot.
pub(crate) fn init(info: &nk_bootinfo::BootInfo) -> Result<(), &'static str> {
    const NO_MEMORY: &str = "no memory for the registry";
    let winpe = info.is_winpe();
    let file = crate::loader::boot_file(nk_bootinfo::HIVE_MODULE);
    let laid = match crate::loader::boot_file(nk_bootinfo::OVERLAY_MODULE) {
        Some(text) => overlay(text)?,
        None => Vec::new(),
    };
    let ramdisk = info.is_ramdisk().then_some(info.ramdisk);
    let root_pin = {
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
        BOOT_POLICY.init(BootPolicy {
            winpe,
            ob_case_insensitive: ob_ci,
        });
        // The key object made below counts as an open of the root; `PinnedKey`
        // releases it cleanly if object creation fails before ownership transfers.
        PinnedKey::pin(&mut hive, root)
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
    let root_obj = object::create_named_in_place(
        crate::object::leaf(&path),
        object::InitValue(KeyBody::new(root_pin.id().index())),
    )
    .ok_or(NO_MEMORY)?;
    // `root_obj` now owns the `Hive::opened` count (its OB delete procedure
    // `closed` calls `HIVE.lock().closed(root)` if `ob::insert` fails).
    let _ = root_pin.into_key();
    // SAFETY: a fresh named key object made to be called `\Registry`; only
    // leak its reference once `ob::insert` succeeds so failure drops `root_obj`
    // cleanly (invoking `closed` -> `HIVE.lock().closed(root)`).
    let named = unsafe { crate::object::insert(&path, root_obj.as_ptr().cast()) };
    match named {
        STATUS_SUCCESS => {
            let _ = root_obj.into_typed_raw();
            if winpe && info.system_partition.sig_type == 2 {
                // Seed `MountedDevices\DosDevices\X:` with `DMIO:ID:<part_guid>` so
                // `mountmgr.sys` assigns `X:` (matching WinPE `MININT` ground truth).
                let mut dmio = [0u8; 24];
                dmio[..8].copy_from_slice(b"DMIO:ID:");
                dmio[8..24].copy_from_slice(&info.system_partition.sig);
                write_path(
                    "Machine\\System\\MountedDevices",
                    &[("\\DosDevices\\X:", 3 /* REG_BINARY */, &dmio)],
                )
                .ok();
            }
            Ok(())
        }
        _ => Err("the registry's root could not be named"),
    }
}

#[cfg(feature = "selftest")]
/// The pool memory the registry holds, as `(blocks, bytes)`: it keeps
/// what drivers write to it, which a leak check must not count as lost.
pub(crate) fn storage() -> (usize, usize) {
    HIVE.read().storage()
}

fn status(error: Error) -> NTSTATUS {
    match error {
        Error::NotFound => STATUS_OBJECT_NAME_NOT_FOUND,
        Error::NoMemory => STATUS_INSUFFICIENT_RESOURCES,
        Error::Deleted => STATUS_KEY_DELETED,
        Error::HasSubkeys => STATUS_CANNOT_DELETE,
        Error::QuotaExceeded => STATUS_REGISTRY_QUOTA_LIMIT,
        Error::ChildMustBeVolatile => STATUS_CHILD_MUST_BE_VOLATILE,
    }
}

/// Body of a `KEY_TYPE` kernel object: the registry key's index written once at
/// creation plus per-object handle tags (`KeySetHandleTagsInformation`).
#[repr(C)]
pub(crate) struct KeyBody {
    index: usize,
    handle_tags: crate::kcore::SpinLock<u32>,
}

impl KeyBody {
    const fn new(index: usize) -> Self {
        Self {
            index,
            handle_tags: crate::kcore::SpinLock::new(crate::kcore::Rank::TableLeaf, 0),
        }
    }

    /// Registry key index owned by this `KEY_TYPE` object.
    pub(crate) fn index(&self) -> usize {
        self.index
    }

    fn handle_tags(&self) -> u32 {
        *self.handle_tags.lock()
    }

    fn set_handle_tags(&self, tags: u32) {
        *self.handle_tags.lock() = tags;
    }
}

// SAFETY: `KEY_TYPE` bodies are `KeyBody` initialized before publication.
unsafe impl object::TypedBody for KeyBody {
    const TYPE: &'static object::ObjectType = &object::KEY_TYPE;
}

// SAFETY: `KeyBody` is NK-private with immutable `index` and spinlock-guarded `handle_tags`.
unsafe impl object::SafeBody for KeyBody {}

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

    fn owner_id(&self) -> usize {
        self.body.addr()
    }

    fn handle_tags(&self) -> u32 {
        self.body.handle_tags()
    }

    fn set_handle_tags(&self, tags: u32) {
        self.body.set_handle_tags(tags);
    }
}

/// Registry key access rights (`winnt.h`).
const KEY_QUERY_VALUE: u32 = 0x0001;
const KEY_SET_VALUE: u32 = 0x0002;
const KEY_CREATE_SUB_KEY: u32 = 0x0004;
const KEY_CREATE_LINK: u32 = 0x0020;
const KEY_ENUMERATE_SUB_KEYS: u32 = 0x0008;
const KEY_NOTIFY: u32 = 0x0010;
const DELETE: u32 = 0x0001_0000;

crate::define_right!(KeyBody =>
    struct KeyQueryValue = KEY_QUERY_VALUE;
    struct KeySetValue = KEY_SET_VALUE;
    struct KeyEnumerateSubKeys = KEY_ENUMERATE_SUB_KEYS;
    pub(super) struct KeyNotify = KEY_NOTIFY;
    struct KeyDelete = DELETE;
    pub(super) struct KeyRead = 0x0002_0019;
);

/// The key a key handle names, checked against right `R` for the
/// caller's `PreviousMode`, held open until the call that asked has done with it.
fn key_of<R: handle::Right<KeyBody>>(rq: &Requestor<'_>, handle: Handle) -> Result<Held, NTSTATUS> {
    let body = handle::lookup::<KeyBody, R>(handle, rq)?.into_inner();
    let key = KeyId::from_index(body.index);
    Ok(Held { body, key })
}

/// The key the object `body` is, held by the caller's reference. What
/// leads elsewhere in the namespace names no key.
fn key_object(body: ObRef) -> Result<Held, NTSTATUS> {
    let body = body
        .downcast::<KeyBody>()
        .map_err(|_| STATUS_OBJECT_TYPE_MISMATCH)?;
    let key = KeyId::from_index(body.index);
    Ok(Held { body, key })
}

/// The key the absolute name `path` starts at, and the path from
/// there: the name is looked up in the object namespace, where it must
/// lead to a key, the registry's root, with the rest of the path left
/// over.
fn absolute(path: &[u16]) -> Result<(Held, Vec<u16>), NTSTATUS> {
    let (body, rest) = crate::object::lookup(None, path)?;
    Ok((key_object(body)?, rest))
}

/// `REG_OPTION_BACKUP_RESTORE` (`winnt.h`): bypass DACL checks for rights
/// covered by enabled `SeBackupPrivilege` / `SeRestorePrivilege`.
const REG_OPTION_BACKUP_RESTORE: u32 = 0x0000_0004;
/// How many links one key create is reparsed through before it is given
/// up as leading nowhere.
const MAX_REPARSE: usize = 16;
/// `REG_OPTION_VOLATILE` (`winnt.h`): a new key lives in memory only.
const REG_OPTION_VOLATILE: u32 = 0x0000_0001;
/// `REG_OPTION_CREATE_LINK` (`winnt.h`): a new key is a symbolic link,
/// whose `SymbolicLinkValue` names its target.
const REG_OPTION_CREATE_LINK: u32 = 0x0000_0002;

/// Parse context passed through [`crate::object::ParseContext::Typed`] into
/// [`parse_key_typed`].
struct KeyParseContext<'a> {
    create: bool,
    /// `OBJ_OPENLINK`: a symbolic link at the end of the path is opened
    /// as itself, not followed.
    open_link: bool,
    options: u32,
    class: &'a [u8],
    explicit_sd: Result<Option<&'a crate::security::Copies>, NTSTATUS>,
    caller_token: Option<&'a nk_security::token::Token>,
    is_new: bool,
    asked: Option<&'a mut Vec<u16>>,
}

/// Rights satisfied by `SeBackupPrivilege` / `SeRestorePrivilege` when a key
/// open/create passes `REG_OPTION_BACKUP_RESTORE`.
fn backup_restore_rights(
    options: u32,
    desired: u32,
    mode: PreviousMode,
    token: Option<&nk_security::token::Token>,
) -> u32 {
    if (options & REG_OPTION_BACKUP_RESTORE) == 0 || mode.is_kernel() {
        return 0;
    }
    let owned_tok;
    let tok = match token {
        Some(t) => t,
        None => {
            let Some(t) = crate::security::token::snapshot_current_effective() else {
                return 0;
            };
            owned_tok = t;
            &owned_tok
        }
    };
    if tok.token_type == nk_security::token::TokenType::Impersonation
        && tok.impersonation_level < nk_security::token::SECURITY_IMPERSONATION
    {
        return 0;
    }
    let mut allowed = 0u32;
    if tok.privilege_enabled(nk_security::token::SE_BACKUP_PRIVILEGE) {
        // KEY_READ | ACCESS_SYSTEM_SECURITY
        allowed |= 0x0002_0019 | nk_security::access::ACCESS_SYSTEM_SECURITY;
    }
    if tok.privilege_enabled(nk_security::token::SE_RESTORE_PRIVILEGE) {
        // KEY_WRITE | DELETE | WRITE_DAC | WRITE_OWNER | ACCESS_SYSTEM_SECURITY
        allowed |= 0x0002_0006
            | nk_security::access::DELETE
            | nk_security::access::WRITE_DAC
            | nk_security::access::WRITE_OWNER
            | nk_security::access::ACCESS_SYSTEM_SECURITY;
    }
    if allowed == 0 {
        return 0;
    }
    let mapped = object::KEY_TYPE.map_generic(desired);
    if (mapped & nk_security::access::MAXIMUM_ALLOWED) != 0 {
        ((mapped & !nk_security::access::MAXIMUM_ALLOWED) | object::KEY_TYPE.generic_all())
            & allowed
    } else {
        mapped & allowed
    }
}

impl crate::object::TypedParser for KeyParseContext<'_> {
    fn target_type(&self) -> &'static object::ObjectType {
        &object::KEY_TYPE
    }

    fn parse(
        &mut self,
        found: ObRef,
        remaining: &[u16],
        desired_access: u32,
        prev_mode: PreviousMode,
    ) -> Result<(ObRef, u32, u32), NTSTATUS> {
        let key_obj = found
            .downcast::<KeyBody>()
            .map_err(|_| STATUS_OBJECT_TYPE_MISMATCH)?;
        let (opened, extra_prev, rem) =
            parse_key_typed(&key_obj, remaining, desired_access, prev_mode, self)?;
        Ok((opened.into_untyped(), extra_prev, rem))
    }
}

/// Safe typed key parse core called by [`crate::object::TypedParser`] when
/// resolving a [`KeyBody`] with [`crate::object::ParseContext::Typed`].
///
/// Returns `(created_key, backup_restore_granted, remaining_desired)`.
fn parse_key_typed(
    parse_object: &ObRef<KeyBody>,
    remaining: &[u16],
    desired_access: u32,
    prev_mode: PreviousMode,
    ctx: &mut KeyParseContext<'_>,
) -> Result<(ObRef<KeyBody>, u32, u32), NTSTATUS> {
    let start_key = KeyId::from_index(parse_object.index());
    if let Some(asked) = ctx.asked.as_mut() {
        asked.clear();
        crate::rt::try_extend_from_slice(asked, remaining).ok();
    }
    let pin = if ctx.create {
        let (pin, is_new) = create_below_id(
            start_key,
            remaining,
            ctx.open_link,
            ctx.options,
            ctx.class,
            ctx.explicit_sd,
            ctx.caller_token,
            prev_mode,
        )?;
        ctx.is_new = is_new;
        pin
    } else if ctx.open_link {
        PinnedKey::open_link(start_key, remaining)?
    } else {
        PinnedKey::open(start_key, remaining)?
    };
    let created = object::create_in_place(object::InitValue(KeyBody::new(pin.id().index())))
        .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
    let _ = pin.into_key();
    let mut extra_prev = 0u32;
    let mut rem = object::KEY_TYPE.map_generic(desired_access);
    if ctx.is_new {
        // Creating a new key grants the creator its requested rights (even if
        // the new key's DACL is restrictive), except `ACCESS_SYSTEM_SECURITY`
        // still requires `SeSecurityPrivilege` in `UserMode`.
        let mapped = object::KEY_TYPE.resolve_access(desired_access);
        if prev_mode.is_user()
            && (desired_access & nk_security::access::ACCESS_SYSTEM_SECURITY) != 0
        {
            extra_prev = mapped & !nk_security::access::ACCESS_SYSTEM_SECURITY;
            rem = nk_security::access::ACCESS_SYSTEM_SECURITY;
        } else {
            extra_prev = mapped;
            rem = 0;
        }
    } else if (ctx.options & REG_OPTION_BACKUP_RESTORE) != 0 {
        let priv_rights = backup_restore_rights(ctx.options, rem, prev_mode, ctx.caller_token);
        if priv_rights != 0 {
            extra_prev = priv_rights;
            rem &= !priv_rights;
        }
    }
    Ok((created, extra_prev, rem))
}

/// `KEY_TYPE`'s C ABI `OB_PARSE_METHOD` (`CmpParseKey`): used only when a
/// driver calls `ObOpenObjectByName` with `CmKeyObjectType` (or null) and a
/// null parse context. NK's own registry opens route through typed
/// [`parse_key_typed`] with zero `*mut c_void` context casts.
///
/// # Safety
/// Called with a live `KEY_TYPE` object in `parse_object`, a valid
/// `UNICODE_STRING` in `remaining_name`, optional `ACCESS_STATE`, and a
/// writable `*mut *mut c_void` in `object`.
unsafe extern "C" fn parse_key(
    parse_object: *mut c_void,
    object_type: *mut c_void,
    access_state: *mut c_void,
    access_mode: i8,
    attributes: u32,
    _complete_name: *mut UNICODE_STRING,
    remaining_name: *mut UNICODE_STRING,
    context: *mut c_void,
    _security_qos: *mut c_void,
    object: *mut *mut c_void,
) -> NTSTATUS {
    if (!object_type.is_null()
        && !core::ptr::eq(
            object_type.cast::<object::ObjectType>(),
            &raw const object::KEY_TYPE,
        ))
        || !context.is_null()
    {
        return STATUS_OBJECT_TYPE_MISMATCH;
    }
    if parse_object.is_null() || object.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract, `parse_object` is a live `KEY_TYPE` object.
    let Ok(parent) = (unsafe { ObRef::new(parse_object.cast()) }).downcast::<KeyBody>() else {
        return STATUS_OBJECT_TYPE_MISMATCH;
    };
    let remaining_owned = if remaining_name.is_null() {
        alloc::vec::Vec::new()
    } else {
        // SAFETY: per the contract, `remaining_name` is a readable `UNICODE_STRING`.
        let us = unsafe { remaining_name.read_unaligned() };
        if us.Length == 0 {
            alloc::vec::Vec::new()
        } else {
            let len = usize::from(us.Length) / 2;
            // SAFETY: per the contract, `us.Buffer` holds `len` readable UTF-16 units.
            let Some(view) = (unsafe { crate::foreign::ForeignSlice::from_raw(us.Buffer, len) })
            else {
                return STATUS_INVALID_PARAMETER;
            };
            let Some(vec) = view.try_to_vec() else {
                return STATUS_INSUFFICIENT_RESOURCES;
            };
            vec
        }
    };
    let mut ctx = KeyParseContext {
        create: false,
        open_link: attributes & nk_ntabi::ob::OBJ_OPENLINK != 0,
        options: 0,
        class: &[],
        explicit_sd: Ok(None),
        caller_token: None,
        is_new: false,
        asked: None,
    };
    let desired = if access_state.is_null() {
        0
    } else {
        let rem_ptr = access_state
            .cast::<u8>()
            .wrapping_add(core::mem::offset_of!(
                nk_ntabi::se::ACCESS_STATE,
                RemainingDesiredAccess
            ))
            .cast::<u32>();
        // SAFETY: per the contract, `access_state` is a valid `ACCESS_STATE`.
        unsafe { rem_ptr.read() }
    };
    let (created, extra_prev, rem) = match parse_key_typed(
        &parent,
        &remaining_owned,
        desired,
        PreviousMode::from_raw(access_mode),
        &mut ctx,
    ) {
        Ok(res) => res,
        Err(st) => return st,
    };
    if !access_state.is_null() && extra_prev != 0 {
        let as_base = access_state.cast::<u8>();
        let prev_ptr = as_base
            .wrapping_add(core::mem::offset_of!(
                nk_ntabi::se::ACCESS_STATE,
                PreviouslyGrantedAccess
            ))
            .cast::<u32>();
        let rem_ptr = as_base
            .wrapping_add(core::mem::offset_of!(
                nk_ntabi::se::ACCESS_STATE,
                RemainingDesiredAccess
            ))
            .cast::<u32>();
        // SAFETY: `access_state` is a valid `ACCESS_STATE`.
        let prev = unsafe { prev_ptr.read() };
        // SAFETY: `access_state` is a valid writable `ACCESS_STATE`.
        unsafe { prev_ptr.write(prev | extra_prev) };
        // SAFETY: `access_state` is a valid writable `ACCESS_STATE`.
        unsafe { rem_ptr.write(rem) };
    }
    // SAFETY: per the contract, `object` is writable; transfer the creation
    // reference to `*object`.
    unsafe {
        object.write_unaligned(created.into_typed_raw().cast());
    }
    STATUS_SUCCESS
}

/// The object manager's call when the last reference to a key object
/// has gone: the key has one handle fewer.
///
/// # Safety
/// `body` is a key object nothing refers to any more.
unsafe extern "C" fn closed(body: *mut c_void) {
    // The watches made through this object end with it.
    notify::closed(body.addr());
    // SAFETY: per the contract; exclusive access at final OB teardown of a `KeyBody`.
    let key = KeyId::from_index(unsafe { (*body.cast::<KeyBody>()).index() });
    HIVE.lock().closed(key);
}

/// Give the key at `path` (from the registry's root; its parent
/// exists) the `values`, each a name, a type and data, creating the key
/// if it is not there. For the kernel's own use.
pub(crate) fn write(path: &str, values: &[(&str, u32, &[u8])]) -> Result<(), NTSTATUS> {
    let path = try_wide(path)?;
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
    let mut wrote_any = false;
    for (name, kind, data) in values {
        let name = match try_wide(name) {
            Ok(w) => w,
            Err(st) => {
                written = Err(st);
                break;
            }
        };
        written = hive
            .set_value(key, &name, *kind, data)
            .and_then(|()| hive.set_last_write(key, now))
            .map_err(status);
        if written.is_err() {
            break;
        }
        wrote_any = true;
    }
    let set = wrote_any.then(|| notify::changed(&hive, key, CHANGE_LAST_SET));
    if new || wrote_any {
        hive.bump_write_seq();
    }
    drop(hive);
    if new || wrote_any {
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
        Err(_) => notify::Met::empty(),
    }
}

/// The type and data of the value `name` of the key at `path` (from
/// the registry's root). For the kernel's own use.
pub(crate) fn read(path: &str, name: &str) -> Result<(u32, Vec<u8>), NTSTATUS> {
    let path = try_wide(path)?;
    let name = try_wide(name)?;
    let hive = HIVE.read();
    let root = hive.root_id().ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
    let key = hive.open(root, &path).map_err(status)?;
    let (_, kind, data) = hive.value(key, &name).map_err(status)?;
    let copy = crate::rt::try_clone_slice(data)?;
    Ok((kind, copy))
}

/// Open (or create when `create` is true) a registry key at full NT path
/// `full_path` (e.g. `\Registry\Machine\...`) and return a handle in the
/// caller's handle table using the current thread's `PreviousMode`.
pub(crate) fn open_for_caller(
    rq: &Requestor<'_>,
    full_path: &str,
    desired_access: u32,
    create: bool,
) -> Result<handle::PendingHandle, NTSTATUS> {
    let oa = CapturedObjectAttributes::for_kernel_name(
        try_wide(full_path)?,
        0x40, // OBJ_CASE_INSENSITIVE
    );
    if create {
        create_key_core(rq, oa, desired_access, &[], 0).map(|(p, _)| p)
    } else {
        open_key_core(rq, oa, desired_access, 0)
    }
}

/// The driver services the current control set starts at boot, in the
/// order they start (`nk_registry::services::boot_start`): each one's name
/// and its `ErrorControl`. For the kernel's own use.
pub(crate) fn boot_start() -> Result<Vec<(String, u32)>, &'static str> {
    boot_start_for(&[0, 1])
}

/// As [`boot_start`], restricted to a single `Start` value (`0` = boot-start,
/// `1` = system-start).
pub(crate) fn boot_start_phase(start: u32) -> Result<Vec<(String, u32)>, &'static str> {
    boot_start_for(&[start])
}

fn boot_start_for(starts: &[u32]) -> Result<Vec<(String, u32)>, &'static str> {
    const NO_MEMORY: &str = "no memory for the list of boot-start services";
    let hive = HIVE.read();
    let root = hive.root_id().ok_or("there is no registry root")?;
    let set = hive
        .open(root, &wide("Machine\\System\\CurrentControlSet"))
        .map_err(|_| "there is no current control set")?;
    let keys =
        nk_registry::services::services_for_start(&hive, set, starts).map_err(
            |error| match error {
                OrderError::NoMemory => NO_MEMORY,
                OrderError::Cycle(_) => "boot-start services depend on each other in a circle",
            },
        )?;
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
pub(crate) fn open_count(path: &str) -> Option<u32> {
    let path = wide(path);
    let hive = HIVE.read();
    let root = hive.root_id()?;
    let key = hive.open(root, &path).ok()?;
    hive.handles(key).ok()
}

/// Whether there is a key at `path` (from the registry's root). For
/// the kernel's own use.
pub(crate) fn exists(path: &str) -> bool {
    let path = wide(path);
    let hive = HIVE.read();
    hive.root_id()
        .is_some_and(|root| hive.open(root, &path).is_ok())
}

/// As [`write`], making every key of `path` that is not there, not
/// only the last: an instance path is several keys deep, and the first
/// device of a kind brings all of them. For the kernel's own use.
pub(crate) fn write_path(path: &str, values: &[(&str, u32, &[u8])]) -> Result<(), NTSTATUS> {
    for (at, _) in path.match_indices('\\') {
        if at > 0 && path.as_bytes()[at - 1] != b'\\' {
            write(&path[..at], &[])?;
        }
    }
    write(path, values)
}

/// The names of the subkeys of the key at `path` (from the registry's
/// root), in the order Windows enumerates them; none if there is no
/// such key. For the kernel's own use.
pub(crate) fn subkeys(path: &str) -> Vec<String> {
    let path = wide(path);
    let hive = HIVE.read();
    let Some(key) = hive.root_id().and_then(|root| hive.open(root, &path).ok()) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    while let Ok(Some(child)) = hive.subkey(key, names.len()) {
        let name = hive.info(child).map_or(&[][..], |info| info.name);
        if names.try_reserve(1).is_err() {
            break;
        }
        names.push(String::from_utf16_lossy(name));
    }
    names
}

/// A value: its name, type and data.
pub(crate) type Value = (String, u32, Vec<u8>);

/// The values of the key at `path` (from the registry's root), in the
/// order they were first set; none if there is no such key. For the
/// kernel's own use.
pub(crate) fn values(path: &str) -> Vec<Value> {
    let path = wide(path);
    let hive = HIVE.read();
    let Some(key) = hive.root_id().and_then(|root| hive.open(root, &path).ok()) else {
        return Vec::new();
    };
    let mut values = Vec::new();
    while let Ok(Some((name, kind, data))) = hive.value_at(key, values.len()) {
        let Ok(copy) = crate::rt::try_clone_slice(data) else {
            break;
        };
        if values.try_reserve(1).is_err() {
            break;
        }
        values.push((String::from_utf16_lossy(name), kind, copy));
    }
    values
}

/// Join `base` and `child` with a `\` separator without panicking on OOM.
fn try_join_path(base: &str, child: &str) -> Result<String, NTSTATUS> {
    let with_sep = hive::try_concat_str(base, "\\")?;
    hive::try_concat_str(&with_sep, child)
}

/// Copy the key at `from`, with its values and everything below it,
/// over the key at `to` (both from the registry's root), making what
/// is not there: values of the same name are replaced, others stay.
/// For the kernel's own use: what installing a device copies from the
/// driver database into the device's key.
pub(crate) fn copy_tree(from: &str, to: &str) -> Result<(), NTSTATUS> {
    let mut stack = Vec::new();
    stack
        .try_reserve(8)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    stack.push((hive::try_string(from)?, hive::try_string(to)?));
    while let Some((src, dst)) = stack.pop() {
        let found = values(&src);
        let mut list = crate::rt::try_vec_with_capacity::<(&str, u32, &[u8])>(found.len())?;
        for (name, kind, data) in &found {
            list.push((name.as_str(), *kind, &data[..]));
        }
        write_path(&dst, &list)?;
        let children = subkeys(&src);
        for child in children.into_iter().rev() {
            let child_src = try_join_path(&src, &child)?;
            let child_dst = try_join_path(&dst, &child)?;
            stack
                .try_reserve(1)
                .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
            stack.push((child_src, child_dst));
        }
    }
    Ok(())
}

/// Delete the key at `path` (from the registry's root) and everything
/// below it. A key that is not there is not an error. Watches on the parent
/// key are notified (`CHANGE_NAME`). For the kernel's own use.
pub(crate) fn delete_tree(path: &str) -> Result<(), NTSTATUS> {
    // Iterative post-order traversal avoids kernel stack overflow on deep trees.
    let mut stack = Vec::new();
    stack
        .try_reserve(8)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    stack.push((hive::try_string(path)?, false));
    while let Some((cur_path, children_pushed)) = stack.pop() {
        if !children_pushed {
            let children = subkeys(&cur_path);
            stack
                .try_reserve(1 + children.len())
                .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
            let parent_copy = hive::try_string(&cur_path)?;
            stack.push((parent_copy, true));
            for child in children {
                let child_path = try_join_path(&cur_path, &child)?;
                stack.push((child_path, false));
            }
            continue;
        }
        let wide_path = try_wide(&cur_path)?;
        let now = now();
        // Open, mount-check, and delete under one `MOUNTS.read() -> HIVE.lock()`
        // scope so an unpinned `KeyId` can never alias across a lock drop.
        let deleted = hive::with_mounts_read(|mounts| {
            let mut hive = HIVE.lock();
            let Some(root) = hive.root_id() else {
                return Ok(None);
            };
            let key = match hive.open(root, &wide_path) {
                Ok(k) => k,
                Err(Error::NotFound) => return Ok(None),
                Err(e) => return Err(status(e)),
            };
            if mounts.iter().any(|m| m.root == key) {
                return Err(STATUS_CANNOT_DELETE);
            }
            let parent = hive
                .parent(key)
                .and_then(|parent| {
                    hive.delete(key)?;
                    hive.set_last_write(parent, now)?;
                    Ok(parent)
                })
                .map_err(status)?;
            let met = notify::changed(&hive, parent, CHANGE_NAME);
            hive.bump_write_seq();
            Ok(Some((parent, met)))
        })?;
        if let Some((parent, met)) = deleted {
            hive::mark_dirty(parent);
            met.tell();
        }
    }
    Ok(())
}

/// Delete the value `name` of the key at `path` (from the registry's
/// root). Neither a missing key nor a missing value is an error. Watches on
/// the key are notified (`CHANGE_LAST_SET`). For the kernel's own use.
pub(crate) fn delete_value(path: &str, name: &str) {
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
            hive.set_last_write(key, now).ok();
            Some((key, notify::changed(&hive, key, CHANGE_LAST_SET)))
        });
    if changed_key.is_some() {
        hive.bump_write_seq();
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
pub(crate) fn delete_key(rq: &Requestor<'_>, key_handle: Handle) -> NtResult {
    // Held to the end of the call: longer than the registry's lock.
    let held = key_of::<KeyDelete>(rq, key_handle)?;
    let key = held.key();
    let now = now();
    let (parent, met) = hive::guard_not_mounted(key, || {
        let mut hive = HIVE.lock();
        // The key it was a subkey of has changed with it.
        let parent = hive
            .parent(key)
            .and_then(|parent| {
                hive.delete(key)?;
                hive.set_last_write(parent, now)?;
                Ok(parent)
            })
            .map_err(status)?;
        let met = notify::changed(&hive, parent, CHANGE_NAME);
        hive.bump_write_seq();
        Ok((parent, met))
    })?;
    hive::mark_dirty(parent);
    met.tell();
    Ok(NtSuccess::SUCCESS)
}

/// `NtOpenKeyEx`: extended `NtOpenKey` accepting `open_options`.
pub(crate) fn open_key_ex(
    rq: &Requestor<'_>,
    key_handle: UserOut<'_, Handle>,
    desired_access: u32,
    attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    open_options: u32,
) -> NtResult {
    open_key_inner(rq, key_handle, desired_access, attributes, open_options)
}

/// `NtOpenKeyTransacted`: transacted variant of [`open_key`] (`lsasrv.dll`).
/// Validates `transaction_handle` against `TX_TYPE` and delegates to [`open_key`].
pub(crate) fn open_key_transacted(
    rq: &Requestor<'_>,
    key_handle: UserOut<'_, Handle>,
    desired_access: u32,
    attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    transaction_handle: Handle,
) -> NtResult {
    handle::lookup::<crate::transaction::Transaction, handle::NoAccess>(transaction_handle, rq)?;
    open_key(rq, key_handle, desired_access, attributes)
}

/// `NtOpenKeyTransactedEx`: transacted variant of [`open_key_ex`] (`bfe.dll`).
/// Validates `transaction_handle` against `TX_TYPE` and delegates to [`open_key_ex`].
pub(crate) fn open_key_transacted_ex(
    rq: &Requestor<'_>,
    key_handle: UserOut<'_, Handle>,
    desired_access: u32,
    attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    open_options: u32,
    transaction_handle: Handle,
) -> NtResult {
    handle::lookup::<crate::transaction::Transaction, handle::NoAccess>(transaction_handle, rq)?;
    open_key_ex(rq, key_handle, desired_access, attributes, open_options)
}

/// `NtCreateKeyTransacted`: transacted variant of [`create_key`] (`lsasrv.dll`).
/// Validates `transaction_handle` against `TX_TYPE` and delegates to [`create_key`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn create_key_transacted(
    rq: &Requestor<'_>,
    key_handle: UserOut<'_, Handle>,
    desired_access: u32,
    attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    title_index: u32,
    class: UserIn<'_, UNICODE_STRING>,
    create_options: u32,
    transaction_handle: Handle,
    disposition: UserOut<'_, u32>,
) -> NtResult {
    handle::lookup::<crate::transaction::Transaction, handle::NoAccess>(transaction_handle, rq)?;
    create_key(
        rq,
        key_handle,
        desired_access,
        attributes,
        title_index,
        class,
        create_options,
        disposition,
    )
}

/// Registry view selector flags (`KEY_WOW64_64KEY | KEY_WOW64_32KEY`), stripped
/// from `DesiredAccess` before object access checks as Windows' `CmOpenKey` does.
const KEY_WOW64_RES: u32 = 0x0300;

/// [`ZwOpenKey`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwopenkey).
pub(crate) fn open_key(
    rq: &Requestor<'_>,
    key_handle: UserOut<'_, Handle>,
    desired_access: u32,
    attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
) -> NtResult {
    open_key_inner(rq, key_handle, desired_access, attributes, 0)
}

/// Shared implementation of [`open_key`] and [`open_key_ex`].
fn open_key_inner(
    rq: &Requestor<'_>,
    key_handle: UserOut<'_, Handle>,
    desired_access: u32,
    attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    open_options: u32,
) -> NtResult {
    let oa = attributes.capture_oa()?.ok_or(STATUS_INVALID_PARAMETER)?;
    open_key_captured(rq, key_handle, desired_access, oa, open_options)
}

/// Open or create a registry key by UTF-16 path on behalf of `rq`, returning a
/// kernel handle (`OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE`).
pub(crate) fn open_or_create_key_for(
    create: bool,
    path: &[u16],
    desired_access: u32,
    rq: &Requestor<'_>,
) -> Result<Handle, NTSTATUS> {
    const ATTRS: u32 = nk_ntabi::ob::OBJ_CASE_INSENSITIVE | nk_ntabi::ob::OBJ_KERNEL_HANDLE;
    let oa = CapturedObjectAttributes::for_kernel_name(crate::rt::try_clone_slice(path)?, ATTRS);
    if create {
        create_key_core(rq, oa, desired_access, &[], 0).and_then(|(p, _)| p.publish())
    } else {
        open_key_core(rq, oa, desired_access, 0).and_then(handle::PendingHandle::publish)
    }
}

/// Open a key using an already-captured [`CapturedObjectAttributes`] snapshot
/// (also used by [`hive::load_key_ex`] to avoid double-fetching `target_key`).
pub(super) fn open_key_captured(
    rq: &Requestor<'_>,
    key_handle: UserOut<'_, Handle>,
    desired_access: u32,
    oa: CapturedObjectAttributes,
    open_options: u32,
) -> NtResult {
    let pending = open_key_core(rq, oa, desired_access, open_options)?;
    pending.publish_to(key_handle)?;
    Ok(NtSuccess::SUCCESS)
}

fn open_key_core(
    rq: &Requestor<'_>,
    oa: CapturedObjectAttributes,
    desired_access: u32,
    open_options: u32,
) -> Result<handle::PendingHandle, NTSTATUS> {
    let desired_access = desired_access & !KEY_WOW64_RES;
    let root = oa.root();
    let oa_attrs = oa.attributes();
    let path = oa.into_name().unwrap_or_default();
    let mut asked = Vec::new();
    let mut ctx = KeyParseContext {
        create: false,
        open_link: oa_attrs & nk_ntabi::ob::OBJ_OPENLINK != 0,
        options: open_options,
        class: &[],
        explicit_sd: Ok(None),
        caller_token: None,
        is_new: false,
        asked: (crate::debug::trace_registry() || crate::debug::trace_miss()).then_some(&mut asked),
    };
    let found = crate::object::open_by_name(
        nk_ntabi::ob::Handle::from_raw(root),
        &path,
        oa_attrs,
        Some(&object::KEY_TYPE),
        desired_access,
        rq,
        crate::object::ParseContext::Typed(&mut ctx),
    );
    let kernel_handle = handle::is_kernel_handle_open(rq, oa_attrs);
    let attrs = nk_object::handles::Attributes {
        inherit: oa_attrs & 0x2 != 0,
        protect_from_close: false,
    };
    let res = found.and_then(|(body, granted)| {
        handle::PendingHandle::reserve_untyped(&body, granted, attrs, kernel_handle)
    });
    let status = match res {
        Ok(_) => STATUS_SUCCESS,
        Err(st) => st,
    };
    if crate::debug::trace_registry() {
        kprintln!(
            "cm: open key {}: {:#x}",
            alloc::string::String::from_utf16_lossy(&asked),
            status.cast_unsigned()
        );
    } else if crate::debug::trace_miss()
        && (status == STATUS_OBJECT_NAME_NOT_FOUND
            || status == STATUS_OBJECT_PATH_NOT_FOUND
            || status == nk_ntabi::status::STATUS_ACCESS_DENIED)
    {
        let p = if asked.is_empty() { &path } else { &asked };
        if status == nk_ntabi::status::STATUS_ACCESS_DENIED {
            let pid = crate::process::process::current_pid();
            let (u_sub, n_grp, n_svc) = crate::security::token::snapshot_current_effective()
                .map_or((0u32, 0usize, 0usize), |tok| {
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
                });
            crate::debug::print(format_args!(
                "cm-miss: open \"{}\" pid={pid} desired={desired_access:#x} opt={open_options:#x} u={u_sub} grps={n_grp} svc={n_svc} ({:#x})\n",
                alloc::string::String::from_utf16_lossy(p),
                status.cast_unsigned()
            ));
        } else {
            let lossy = alloc::string::String::from_utf16_lossy(p);
            crate::debug::print(format_args!(
                "cm-miss: pid={} open \"{lossy}\" desired={desired_access:#x} ({:#x})\n",
                crate::process::process::current_pid(),
                status.cast_unsigned()
            ));
        }
    }
    res
}

/// The bytes of the counted string `class`; none if it is null.
fn class_of(class: UserIn<'_, UNICODE_STRING>) -> Result<Vec<u8>, NTSTATUS> {
    if class.is_null() {
        return Ok(Vec::new());
    }
    let units = class.capture_unicode_string()?;
    let mut bytes = Vec::new();
    if bytes.try_reserve_exact(units.len() * 2).is_err() {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    for u in units {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    Ok(bytes)
}

/// Open `path` below `start`, creating it (with `class` and security via
/// `nk_security::assign::assign_security`) if it is not there, returning a
/// [`PinnedKey`] and whether the key was newly created. Authorizes parent
/// `KEY_CREATE_SUB_KEY` and validates/assigns security **before** mutating
/// [`HIVE`] so denied callers cannot touch parent metadata, and fails closed
/// if a `UserMode` caller has no effective token.
#[allow(clippy::too_many_arguments)]
fn create_below_id(
    start: KeyId,
    path: &[u16],
    open_link: bool,
    options: u32,
    class: &[u8],
    explicit_sd: Result<Option<&crate::security::Copies>, NTSTATUS>,
    caller_token: Option<&nk_security::token::Token>,
    mode: PreviousMode,
) -> Result<(PinnedKey, bool), NTSTATUS> {
    if mode.is_user() && caller_token.is_none() {
        return Err(STATUS_NO_TOKEN);
    }
    let now = now();
    let mut hive = HIVE.lock();
    // Fast path: if the target key already exists, open it without touching
    // creation SDs or parent metadata. As in Windows' `CmpDoParseKey`, a
    // link at the end of the path is opened as itself under `OBJ_OPENLINK`;
    // without it, asking for a link where one is collides with it.
    if let Ok(last) = hive.open_link(start, path) {
        if open_link {
            return Ok((PinnedKey::pin(&mut hive, last), false));
        }
        if options & REG_OPTION_CREATE_LINK != 0 && hive.is_link(last).unwrap_or(false) {
            return Err(STATUS_OBJECT_NAME_COLLISION);
        }
    }
    if let Ok(existing) = hive.open(start, path) {
        return Ok((PinnedKey::pin(&mut hive, existing), false));
    }
    // A path that ends at a link to nothing is reparsed to the name the
    // link holds, and that is made instead: checked, and its descriptor
    // inherited, below its own parent. Each link of a chain is a reparse
    // of its own, as on Windows, to at most `MAX_REPARSE` of them.
    let mut start = start;
    let mut reparsed: Option<Vec<u16>> = None;
    for hop in 0..=MAX_REPARSE {
        let Some(target) = hive
            .reparse(start, reparsed.as_deref().unwrap_or(path))
            .map_err(status)?
        else {
            break;
        };
        if hop == MAX_REPARSE {
            return Err(STATUS_OBJECT_NAME_NOT_FOUND);
        }
        start = hive.root().map_err(status)?;
        reparsed = Some(target);
    }
    let path = reparsed.as_deref().unwrap_or(path);
    let explicit = explicit_sd?;
    // Split `path` into `(parent_path, leaf)` so we can authorize
    // `KEY_CREATE_SUB_KEY` on the parent and compute the assigned SD BEFORE
    // mutating `HIVE` via `hive.create`.
    let trimmed = {
        let mut end = path.len();
        while end > 0 && path[end - 1] == u16::from(b'\\') {
            end -= 1;
        }
        &path[..end]
    };
    let (parent_path, leaf) = match trimmed.iter().rposition(|&c| c == u16::from(b'\\')) {
        Some(sep) => (&trimmed[..sep], &trimmed[sep + 1..]),
        None => (&[][..], trimmed),
    };
    let parent_key = hive.open(start, parent_path).map_err(status)?;
    // As Windows' `CmpCheckCreateAccess`: the rights asked of the parent,
    // and no link made by a sandboxed user-mode caller.
    let link = options & REG_OPTION_CREATE_LINK != 0;
    let create_rights = KEY_CREATE_SUB_KEY | if link { KEY_CREATE_LINK } else { 0 };
    if link && mode.is_user() && caller_token.is_some_and(nk_security::token::Token::is_sandboxed) {
        return Err(STATUS_ACCESS_DENIED);
    }
    let assigned_bytes = if let Some(tok) = caller_token {
        // Walk up ancestors from `parent_key` to inherit the nearest persisted
        // key SD, as Windows' `CmpAssignSecurityToKcb` does via `SeAssignSecurity`.
        let mut parent_sd_slice: Option<&[u8]> = None;
        let mut cur = parent_key;
        loop {
            if let Ok(sec) = hive.security(cur)
                && !sec.is_empty()
            {
                parent_sd_slice = Some(sec);
                break;
            }
            match hive.parent(cur) {
                Ok(parent) if parent != cur => cur = parent,
                _ => break,
            }
        }
        let parent_parts = match parent_sd_slice {
            None => None,
            Some(raw) => match nk_security::parse_relative(raw) {
                Some(parts) => Some(parts),
                None => {
                    // A non-empty ancestor SD that fails parsing must fail
                    // closed for UserMode callers (unless SeRestorePrivilege
                    // backup/restore bypass applies).
                    if mode.is_user()
                        && (backup_restore_rights(options, create_rights, mode, Some(tok))
                            & create_rights)
                            != create_rights
                    {
                        return Err(STATUS_ACCESS_DENIED);
                    }
                    None
                }
            },
        };
        let gm = object::KEY_TYPE.generic_mapping_copy();
        let mapping = nk_security::access::GenericMapping {
            read: gm.GenericRead,
            write: gm.GenericWrite,
            execute: gm.GenericExecute,
            all: gm.GenericAll,
        };
        // User-mode subkey creation requires `KEY_CREATE_SUB_KEY`, and for a
        // link also `KEY_CREATE_LINK`, on the parent key's SD (unless
        // bypassed by `REG_OPTION_BACKUP_RESTORE` with `SeRestorePrivilege`).
        if mode.is_user()
            && let Some(ref pparts) = parent_parts
            && (backup_restore_rights(options, create_rights, mode, Some(tok)) & create_rights)
                != create_rights
        {
            let imp_level = (tok.token_type == nk_security::token::TokenType::Impersonation)
                .then_some(tok.impersonation_level);
            let out = nk_security::access::access_check(&nk_security::access::Request {
                token: tok,
                impersonation_level: imp_level,
                descriptor: pparts,
                desired: create_rights,
                previously_granted: 0,
                mapping,
                kernel_mode: false,
            });
            if out.status != nk_security::access::Status::Success {
                return Err(match out.status {
                    nk_security::access::Status::BadImpersonationLevel => {
                        STATUS_BAD_IMPERSONATION_LEVEL
                    }
                    nk_security::access::Status::PrivilegeNotHeld => STATUS_PRIVILEGE_NOT_HELD,
                    _ => STATUS_ACCESS_DENIED,
                });
            }
        }
        let explicit_parts = explicit.map(crate::security::Copies::parts);
        match nk_security::assign::assign_security(&nk_security::assign::Creation {
            parent: parent_parts.as_ref(),
            explicit: explicit_parts.as_ref(),
            token: tok,
            is_directory: true,
            mapping,
            // As Windows' `RtlpNewSecurityObject`: the owner and SACL are
            // checked by the thread's previous mode, not by `mode`, which
            // a forced access check makes `UserMode` for a kernel caller.
            kernel_mode: crate::kcore::thread::previous_mode().is_kernel(),
        }) {
            Ok(bytes) => Some(bytes),
            Err(assign_err) => {
                return Err(match assign_err {
                    nk_security::assign::AssignError::InvalidOwner => STATUS_INVALID_OWNER,
                    nk_security::assign::AssignError::PrivilegeNotHeld => STATUS_PRIVILEGE_NOT_HELD,
                    nk_security::assign::AssignError::InvalidAcl => STATUS_INVALID_ACL,
                });
            }
        }
    } else {
        None
    };

    let (key, new) = hive
        .create_with(parent_key, leaf, options & REG_OPTION_VOLATILE != 0)
        .map_err(status)?;
    if new {
        let linked = if link {
            hive.set_link(key, true)
        } else {
            Ok(())
        };
        let classed = linked.and_then(|()| hive.set_class(key, class));
        let secured = classed.and_then(|()| match assigned_bytes.as_deref() {
            Some(bytes) => hive.set_security(key, bytes),
            None => Ok(()),
        });
        if let Err(error) = secured.and_then(|()| stamp_new(&mut hive, key, now)) {
            // Without its class or security descriptor it is not the key that
            // was asked for: nothing has seen it yet, and it has no subkeys.
            hive.delete(key).ok();
            return Err(status(error));
        }
    }
    let pin = PinnedKey::pin(&mut hive, key);
    let met = new.then(|| new_key_seen(&hive, key));
    if new {
        hive.bump_write_seq();
    }
    drop(hive);
    if new {
        hive::mark_dirty(key);
    }
    if let Some(met) = met {
        met.tell();
    }
    Ok((pin, new))
}

/// Set the value `name` of `key`, stamp the key, and tell whoever
/// watches it.
fn set_value(key: KeyId, name: &[u16], kind: u32, data: &[u8]) -> NTSTATUS {
    let stamp = now();
    match commit_hive(|hive| {
        hive.set_value(key, name, kind, data).map_err(status)?;
        hive.set_last_write(key, stamp).map_err(status)?;
        Ok(((), key, CHANGE_LAST_SET))
    }) {
        Ok(()) => STATUS_SUCCESS,
        Err(st) => st,
    }
}

/// Take the value `name` away from `key`, stamp the key, and tell
/// whoever watches it.
fn delete_value_of(key: KeyId, name: &[u16]) -> NTSTATUS {
    let now = now();
    match commit_hive(|hive| {
        hive.delete_value(key, name).map_err(status)?;
        hive.set_last_write(key, now).map_err(status)?;
        Ok(((), key, CHANGE_LAST_SET))
    }) {
        Ok(()) => STATUS_SUCCESS,
        Err(st) => st,
    }
}

/// [`ZwCreateKey`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwcreatekey):
/// open a key, making it if it is not there. A new key is given the
/// class; one that exists keeps its own. Supports `REG_OPTION_BACKUP_RESTORE`;
/// disk-backed hives persist changes via `hive.rs`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn create_key(
    rq: &Requestor<'_>,
    key_handle: UserOut<'_, Handle>,
    desired_access: u32,
    attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    _title_index: u32,
    class: UserIn<'_, UNICODE_STRING>,
    create_options: u32,
    disposition: UserOut<'_, u32>,
) -> NtResult {
    let class = class_of(class)?;
    let oa = attributes.capture_oa()?.ok_or(STATUS_INVALID_PARAMETER)?;
    let (pending, disp) = create_key_core(rq, oa, desired_access, &class, create_options)?;
    // Write optional `disposition` before `key_handle` so a faulting
    // `disposition` pointer never leaves an unpublished handle in `*key_handle`.
    disposition.write_opt(disp)?;
    pending.publish_to(key_handle)?;
    Ok(NtSuccess::SUCCESS)
}

fn create_key_core(
    rq: &Requestor<'_>,
    mut oa: CapturedObjectAttributes,
    desired_access: u32,
    class: &[u8],
    create_options: u32,
) -> Result<(handle::PendingHandle, u32), NTSTATUS> {
    let desired_access = desired_access & !KEY_WOW64_RES;
    let root = oa.root();
    let oa_attrs = oa.attributes();
    let path = oa.take_name().unwrap_or_default();
    let caller_token = crate::security::token::snapshot_current_effective();
    // Explicit SecurityDescriptor was captured eagerly in `capture_oa()`; errors
    // are held and only reported if a brand-new key is actually created, matching
    // Windows' rule that `NtCreateKey` ignores creation SDs on existing keys.
    let mut ctx = KeyParseContext {
        create: true,
        open_link: oa_attrs & nk_ntabi::ob::OBJ_OPENLINK != 0,
        options: create_options,
        class,
        explicit_sd: oa.security_descriptor(),
        caller_token: caller_token.as_ref(),
        is_new: false,
        asked: None,
    };
    let (body, granted) = crate::object::open_by_name(
        nk_ntabi::ob::Handle::from_raw(root),
        &path,
        oa_attrs,
        Some(&object::KEY_TYPE),
        desired_access,
        rq,
        crate::object::ParseContext::Typed(&mut ctx),
    )?;
    let new = ctx.is_new;
    let kernel_handle = handle::is_kernel_handle_open(rq, oa_attrs);
    let attrs = nk_object::handles::Attributes {
        inherit: oa_attrs & 0x2 != 0,
        protect_from_close: false,
    };
    let pending = handle::PendingHandle::reserve_untyped(&body, granted, attrs, kernel_handle)?;
    Ok((pending, if new { CREATED } else { OPENED }))
}

/// [`ZwSetValueKey`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwsetvaluekey).
pub(crate) fn set_value_key(
    rq: &Requestor<'_>,
    key_handle: Handle,
    value_name: UserIn<'_, UNICODE_STRING>,
    _title_index: u32,
    kind: u32,
    data: UserInBuf<'_>,
    data_size: u32,
) -> NtResult {
    // Held to the end of the call: longer than the registry's lock.
    let held = key_of::<KeySetValue>(rq, key_handle)?;
    let key = held.key();
    let name = value_name.capture_unicode_string()?;
    let data = data.capture_bytes(data_size as usize)?;
    NtSuccess::from_status(set_value(key, &name, kind, &data))
}

/// [`ZwDeleteValueKey`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwdeletevaluekey):
/// take a value away from a key. The values after it move up one place
/// in the order they are enumerated in; set again, the value is the
/// key's last.
pub(crate) fn delete_value_key(
    rq: &Requestor<'_>,
    key_handle: Handle,
    value_name: UserIn<'_, UNICODE_STRING>,
) -> NtResult {
    // Held to the end of the call: longer than the registry's lock.
    let held = key_of::<KeySetValue>(rq, key_handle)?;
    let key = held.key();
    let name = value_name.capture_unicode_string()?;
    NtSuccess::from_status(delete_value_of(key, &name))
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
fn inform(
    information: UserInOutBuf<'_>,
    length: u32,
    result_length: UserOut<'_, u32>,
    mut format: impl FnMut(&mut [u8]) -> Result<(Fit, usize), NTSTATUS>,
) -> NtResult {
    let mut in_buf = Some(information);
    let mut out_buf: Option<UserOutBuf<'_>> = None;
    let mut out = Vec::new();
    let (fit, needed) = loop {
        let (fit, needed) = format(&mut out)?;
        let room = (length as usize).min(needed);
        if out.len() == room {
            break (fit, needed);
        }
        if let Some(buf) = in_buf.take() {
            let (bytes, writer) = buf.capture_for_write(room)?;
            out = bytes;
            out_buf = Some(writer);
        } else {
            out.clear();
            if out.try_reserve_exact(room).is_err() {
                return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
            }
            out.resize(room, 0);
        }
    };
    result_length.write(u32::try_from(needed).unwrap_or(u32::MAX))?;
    if fit != Fit::Nothing
        && let Some(mut writer) = out_buf.or_else(|| in_buf.map(UserInOutBuf::into_out))
    {
        writer.copy_from_slice(&out)?;
    }
    match fit {
        Fit::All => Ok(NtSuccess::SUCCESS),
        Fit::Part => Err(nk_ntabi::nt_err!(STATUS_BUFFER_OVERFLOW)),
        Fit::Nothing => Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL)),
    }
}

/// Write a key in the basic, node, or full form.
fn key_information(
    class: KeyInfoClass,
    key: &nk_registry::KeyInfo<'_>,
    out: &mut [u8],
) -> (Fit, usize) {
    match class {
        KeyInfoClass::Basic => nk_registry::key_basic_information(key, out),
        KeyInfoClass::Node => nk_registry::key_node_information(key, out),
        KeyInfoClass::Full => nk_registry::key_full_information(key, out),
        // Caller verified `class.is_enumerable()`.
        _ => nk_registry::key_full_information(key, out),
    }
}

/// Write a value in one of the five `KeyValueInfoClass` forms. The full form's
/// data start at a multiple of eight bytes in either of its classes.
fn value_information(
    class: KeyValueInfoClass,
    name: &[u16],
    kind: u32,
    data: &[u8],
    out: &mut [u8],
) -> (Fit, usize) {
    match class {
        KeyValueInfoClass::Basic => nk_registry::value_basic_information(name, kind, out),
        KeyValueInfoClass::Full | KeyValueInfoClass::FullAlign64 => {
            nk_registry::full_information(name, kind, data, out)
        }
        KeyValueInfoClass::Partial => nk_registry::partial_information(kind, data, out),
        KeyValueInfoClass::PartialAlign64 => {
            nk_registry::partial_align64_information(kind, data, out)
        }
    }
}

/// [`ZwEnumerateKey`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwenumeratekey):
/// describe subkey `index` of a key, counting in the order of the
/// subkeys' names, letter case disregarded. A subkey is described in
/// the basic, node and full forms only, as on Windows; past the last,
/// `STATUS_NO_MORE_ENTRIES`, whatever the buffer.
pub(crate) fn enumerate_key(
    rq: &Requestor<'_>,
    key_handle: Handle,
    index: u32,
    class: u32,
    information: UserInOutBuf<'_>,
    length: u32,
    result_length: UserOut<'_, u32>,
) -> NtResult {
    let class = KeyInfoClass::from_raw(class)
        .filter(|c| c.is_enumerable())
        .ok_or(STATUS_INVALID_PARAMETER)?;
    // Held to the end of the call: longer than the registry's lock.
    let held = key_of::<KeyEnumerateSubKeys>(rq, key_handle)?;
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
    inform(information, length, result_length, format)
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
/// redirect and no keys that must stay) and no virtualization; handle
/// tags reflect `NtSetInformationKey(KeySetHandleTagsInformation)`, and
/// trust currently reports `TrustedKey`. Virtualization and trust are words of bit
/// fields, of which Windows writes the flags and leaves the reserved
/// bits as the caller had them. There is no layer form
/// (`KeyLayerInformation`): Windows 10 refuses it,
/// `STATUS_INVALID_PARAMETER`.
pub(crate) fn query_key(
    rq: &Requestor<'_>,
    key_handle: Handle,
    class: u32,
    information: UserInOutBuf<'_>,
    length: u32,
    result_length: UserOut<'_, u32>,
) -> NtResult {
    let class = KeyInfoClass::from_raw(class).ok_or(STATUS_INVALID_PARAMETER)?;
    // On Windows, `KeyNameInformation`, `KeyFlagsInformation`,
    // `KeyVirtualizationInformation`, `KeyHandleTagsInformation`, and
    // `KeyTrustInformation` query handle/key metadata without requiring
    // `KEY_QUERY_VALUE` on the handle (e.g., `KernelBase` queries
    // `KeyHandleTagsInformation` on handles opened with only
    // `KEY_CREATE_SUB_KEY` or `KEY_SET_VALUE`).
    // Held to the end of the call: longer than the registry's lock.
    let held = if class.needs_query_value() {
        key_of::<KeyQueryValue>(rq, key_handle)?
    } else {
        key_of::<handle::NoAccess>(rq, key_handle)?
    };
    let key = held.key();
    let format = |out: &mut [u8]| {
        let hive = HIVE.read();
        let info = hive.info(key).map_err(status)?;
        Ok(match class {
            KeyInfoClass::Basic | KeyInfoClass::Node | KeyInfoClass::Full => {
                key_information(class, &info, out)
            }
            KeyInfoClass::Name => {
                nk_registry::key_name_information(&hive.path(key).map_err(status)?, out)
            }
            KeyInfoClass::Cached => nk_registry::key_cached_information(&info, out),
            // `KEY_FLAGS_INFORMATION`: three words.
            KeyInfoClass::Flags => nk_registry::fixed_information(&[0, 0, 0], out),
            KeyInfoClass::Virtualization => {
                nk_registry::flag_information(0, VIRTUALIZATION_FLAGS, out)
            }
            KeyInfoClass::HandleTags => nk_registry::fixed_information(&[held.handle_tags()], out),
            KeyInfoClass::Trust => nk_registry::flag_information(TRUSTED_KEY, TRUSTED_KEY, out),
        })
    };
    inform(information, length, result_length, format)
}

/// [`ZwEnumerateValueKey`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwenumeratevaluekey):
/// describe value `index` of a key, counting in the order the values
/// were first set, in the basic, full and partial forms: Windows 10
/// enumerates in no other, the two aligned for 64 bits included
/// (`STATUS_INVALID_PARAMETER`). Past the last,
/// `STATUS_NO_MORE_ENTRIES`, whatever the buffer.
pub(crate) fn enumerate_value_key(
    rq: &Requestor<'_>,
    key_handle: Handle,
    index: u32,
    class: u32,
    information: UserInOutBuf<'_>,
    length: u32,
    result_length: UserOut<'_, u32>,
) -> NtResult {
    let class = KeyValueInfoClass::from_raw(class)
        .filter(|c| c.is_enumerable())
        .ok_or(STATUS_INVALID_PARAMETER)?;
    // Held to the end of the call: longer than the registry's lock.
    let held = key_of::<KeyQueryValue>(rq, key_handle)?;
    let key = held.key();
    let format = |out: &mut [u8]| {
        let hive = HIVE.read();
        let (name, kind, data) = hive
            .value_at(key, index as usize)
            .map_err(status)?
            .ok_or(STATUS_NO_MORE_ENTRIES)?;
        Ok(value_information(class, name, kind, data, out))
    };
    inform(information, length, result_length, format)
}

/// [`ZwQueryValueKey`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwqueryvaluekey):
/// describe the value of that name, in the forms `ZwEnumerateValueKey`
/// has and the two aligned for 64 bits. There are no layered keys, and
/// a value is not described as part of one (`KeyValueLayerInformation`).
/// The name is matched whatever its letter case and reported as it was
/// set.
pub(crate) fn query_value_key(
    rq: &Requestor<'_>,
    key_handle: Handle,
    value_name: UserIn<'_, UNICODE_STRING>,
    class: u32,
    information: UserInOutBuf<'_>,
    length: u32,
    result_length: UserOut<'_, u32>,
) -> NtResult {
    let class = KeyValueInfoClass::from_raw(class).ok_or(STATUS_INVALID_PARAMETER)?;
    // Held to the end of the call: longer than the registry's lock.
    let held = key_of::<KeyQueryValue>(rq, key_handle)?;
    let key = held.key();
    let name = value_name.capture_unicode_string()?;
    let format = |out: &mut [u8]| {
        let hive = HIVE.read();
        let (stored_name, kind, data) = hive.value(key, &name).map_err(status)?;
        Ok(value_information(class, stored_name, kind, data, out))
    };
    let res = inform(information, length, result_length, format);
    if crate::debug::trace_registry() {
        let st = match res {
            Ok(st) => st.as_raw(),
            Err(e) => e.as_raw(),
        };
        kprintln!(
            "cm: query value {}: {:#x}",
            alloc::string::String::from_utf16_lossy(&name),
            st.cast_unsigned()
        );
    }
    res
}

/// [`NtSetInformationKey`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwsetinformationkey):
/// update key metadata/handle-tag classes (`KeyWriteTimeInformation`,
/// `KeyWow64FlagsInformation`, `KeyControlFlagsInformation`,
/// `KeySetHandleTagsInformation`, `KeySetLayerInformation`).
pub(crate) fn set_information_key(
    rq: &Requestor<'_>,
    key_handle: Handle,
    key_set_information_class: u32,
    key_set_information: UserInBuf<'_>,
    key_set_information_length: u32,
) -> NtResult {
    let class = KeySetInfoClass::from_raw(key_set_information_class);
    // `KeySetHandleTagsInformation` (class 5) tags a caller's key handle and
    // works on read-only (`KEY_READ`) handles on Windows (used by `sxs.dll` and
    // `combase.dll`/`ole32.dll`).
    let held = if class == Some(KeySetInfoClass::HandleTags) {
        key_of::<handle::NoAccess>(rq, key_handle)?
    } else {
        key_of::<KeySetValue>(rq, key_handle)?
    };
    match class {
        Some(KeySetInfoClass::WriteTime) => {
            if key_set_information_length != 8 || key_set_information.is_null() {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let raw = key_set_information.read::<u64>()?;
            commit_hive(|hive| {
                hive.set_last_write(held.key(), raw).map_err(status)?;
                Ok(((), held.key(), CHANGE_ATTRIBUTES))
            })?;
            Ok(NtSuccess::SUCCESS)
        }
        Some(KeySetInfoClass::HandleTags) => {
            if key_set_information_length != 4 || key_set_information.is_null() {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let tags = key_set_information.read::<u32>()?;
            held.set_handle_tags(tags);
            Ok(NtSuccess::SUCCESS)
        }
        Some(
            KeySetInfoClass::Wow64Flags | KeySetInfoClass::ControlFlags | KeySetInfoClass::SetLayer,
        ) => Err(nk_ntabi::nt_err!(STATUS_NOT_IMPLEMENTED)),
        None => Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS)),
    }
}

/// [`NtQueryMultipleValueKey`](https://learn.microsoft.com/en-us/windows/win32/devnotes/ntquerymultiplevaluekey):
/// query multiple named values of `key_handle` in a single call, packing data
/// 4-byte-aligned into `value_buffer`.
pub(crate) fn query_multiple_value_key<'s>(
    rq: &'s Requestor<'s>,
    key_handle: Handle,
    value_entries: UserInOutBuf<'s>,
    entry_count: u32,
    mut value_buffer: UserOutBuf<'s>,
    buffer_length: UserOut<'s, u32>,
    required_buffer_length: UserOut<'s, u32>,
) -> NtResult {
    let held = key_of::<KeyQueryValue>(rq, key_handle)?;
    if buffer_length.is_null() || (entry_count != 0 && value_entries.is_null()) {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    // Single-fetch initial length already captured by the thunk.
    let buf_cap = value_buffer.len_checked()?;
    const MAX_MULTI_VALUES: usize = 256;
    let count = entry_count as usize;
    if count > MAX_MULTI_VALUES {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let Ok(mut entries) = crate::rt::try_vec_with_capacity(count) else {
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
    };
    let Ok(mut names) = crate::rt::try_vec_with_capacity(count) else {
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
    };
    const STRIDE: usize = size_of::<nk_ntabi::cm::KEY_VALUE_ENTRY>();
    let (raw_entries, mut entries_out) = value_entries.capture_for_write(count * STRIDE)?;
    for chunk in raw_entries.as_chunks::<STRIDE>().0 {
        let Some(e) = <nk_ntabi::cm::KEY_VALUE_ENTRY as nk_pod::FromBytes>::read_from(chunk) else {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
        };
        // SAFETY: `e.ValueName` came from the single captured `KEY_VALUE_ENTRY` snapshot;
        // `UserIn::capture_unicode_string` probes and fault-copies for `UserMode`.
        let n = unsafe { UserIn::<UNICODE_STRING>::new(e.ValueName.as_ptr(), rq) }
            .capture_unicode_string()?;
        entries.push(e);
        names.push(n);
    }

    let key = held.key();
    let (needed, packed) = {
        let hive = HIVE.read();
        let mut needed: usize = 0;
        for n in &names {
            let (_, _, data) = hive.value(key, n).map_err(status)?;
            let aligned = needed
                .checked_next_multiple_of(4)
                .ok_or(STATUS_BUFFER_OVERFLOW)?;
            needed = aligned
                .checked_add(data.len())
                .ok_or(STATUS_BUFFER_OVERFLOW)?;
        }
        if needed > buf_cap {
            (needed, None)
        } else {
            let mut packed = crate::rt::try_vec_with_capacity::<u8>(needed)?;
            for (i, n) in names.iter().enumerate() {
                let (_, kind, data) = hive.value(key, n).map_err(status)?;
                while !packed.len().is_multiple_of(4) {
                    packed.push(0);
                }
                entries[i].DataOffset = u32::try_from(packed.len())
                    .map_err(|_| nk_ntabi::nt_err!(STATUS_BUFFER_OVERFLOW))?;
                entries[i].DataLength = u32::try_from(data.len())
                    .map_err(|_| nk_ntabi::nt_err!(STATUS_BUFFER_OVERFLOW))?;
                entries[i].Type = kind;
                packed.extend_from_slice(data);
            }
            (needed, Some(packed))
        }
    };

    required_buffer_length.write_opt(u32::try_from(needed).unwrap_or(u32::MAX))?;
    let Some(packed) = packed else {
        return Err(nk_ntabi::nt_err!(STATUS_BUFFER_OVERFLOW));
    };
    if needed != 0 {
        value_buffer.copy_from_slice(&packed)?;
    }
    for (i, e) in entries.iter().enumerate() {
        entries_out.write_at(i * STRIDE, *e)?;
    }
    buffer_length.write(u32::try_from(needed).unwrap_or(u32::MAX))?;
    Ok(NtSuccess::SUCCESS)
}

// ---- tests --------------------------------------------------------------

#[cfg(feature = "selftest")]
mod embedded_tests {
    use super::*;

    /// A hive file that needs its log, or whose base block is damaged, or
    /// that is cut short, is refused whole; `file`, the hive the loader
    /// read, is accepted as it is.
    pub(crate) fn refused_test(file: &[u8]) -> Result<(), &'static str> {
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
            let sum = nk_registry::regf::checksum(&copy[..nk_registry::regf::BASE_BLOCK]);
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
    pub(crate) fn overlay_test() -> Result<(), &'static str> {
        if overlay(b"key Select\nvalue Current dword\n").is_ok() {
            return Err("an overlay with a value that has no data was not refused");
        }
        let laid = overlay(b"key Select\nvalue Current dword 2\nkey ControlSet002\\NkOverlay\n")?;
        let mut hive = Hive::new();
        let root = build(&mut hive, None, &laid, false, None)?;
        let path = wide("Machine\\System\\CurrentControlSet\\NkOverlay");
        match hive.open(root, &path) {
            Ok(_) => {}
            Err(_) => return Err("an overlay's control set is not the current one"),
        }
        // Unparsable ancestor SD must fail closed (STATUS_ACCESS_DENIED) for
        // UserMode subkey creation rather than skipping the access check.
        let parent_id = {
            let mut live = HIVE.lock();
            let root_id = live.root().map_err(|_| "live hive has no root")?;
            let (p, _) = live
                .create(root_id, &wide("NkCorruptParentSdTest"))
                .map_err(|_| "failed to create corrupt-SD test parent key")?;
            live.set_security(p, &[1, 0, 4, 0x80, 9, 9])
                .map_err(|_| "failed to set corrupt SD on test parent key")?;
            p
        };
        let anon_tok = nk_security::token::Token::anonymous();
        let create_err = match create_below_id(
            parent_id,
            &wide("Child"),
            false,
            0,
            &[],
            Ok(None),
            Some(&anon_tok),
            PreviousMode::User,
        ) {
            Ok((child_pin, _)) => {
                let child_id = child_pin.id();
                drop(child_pin);
                let mut live = HIVE.lock();
                live.delete(child_id).ok();
                None
            }
            Err(st) => Some(st),
        };
        HIVE.lock().delete(parent_id).ok();
        if create_err != Some(STATUS_ACCESS_DENIED) {
            return Err(
                "UserMode subkey creation under unparsable ancestor SD did not fail closed",
            );
        }
        Ok(())
    }
}
#[cfg(feature = "selftest")]
pub(crate) use embedded_tests::*;
