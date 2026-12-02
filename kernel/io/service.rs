//! Driver services: a driver is started from its key under
//! `...\Services`, as on Windows, and stopped by its service name.
//!
//! The key says which image (`ImagePath`; without one, the file in
//! `System32\drivers` named for the service); the image is a boot file
//! (`ldr::boot_file`), NK's `System32\drivers` until there is a file
//! system. [`create`] writes a key the way the service control manager
//! does for `sc create`; a key may equally come from the hive, and the
//! hive's boot-start and system-start drivers are started at boot
//! ([`start_boot_services`]).

use super::driver::{self, DriverError};
use crate::{cm, ldr};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use nk_ntabi::io::DRIVER_OBJECT;
use nk_ntabi::status::*;

/// Where service keys live, from the registry's root.
const SERVICES: &str = "Machine\\System\\CurrentControlSet\\Services";

/// `IoCreateArcName` (undocumented; `ntddk.h` declares it): give the
/// disk `device` its ARC names (`\ArcName\multi(0)disk(0)rdisk(N)`),
/// as links to its partitions, if the loader named it among the disks
/// it saw. Windows matches the disk against the loader's table of ARC
/// disks and answers `STATUS_NOT_SUPPORTED` when the table holds none
/// that matches; `partmgr.sys` notes a success. NK's loader is UEFI's
/// and its table is empty, so that is the answer for every disk, as on
/// Windows with such a loader, and no name is made.
#[allow(non_snake_case)]
pub extern "C" fn IoCreateArcName(_device: *mut nk_ntabi::io::DEVICE_OBJECT) -> NTSTATUS {
    STATUS_NOT_SUPPORTED
}

/// Whether the boot-start and system-start drivers have all been
/// started: Windows' second phase of initialisation has begun.
static STARTED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Bytes of `BOOTDISK_INFORMATION_LITE` before its entries: the number
/// of entries.
const BOOT_DISK_HEADER: usize = 4;

/// `IoGetBootDiskInformationLite` (undocumented; `ntddk.h` declares it):
/// a pool block the caller frees, listing the disks the loader booted
/// from and found the system on. NK's loader is UEFI's: it names no ARC
/// disk, so the list is empty, as Windows' is for a loader that names
/// none. Once the system has started, `STATUS_TOO_LATE`, as on Windows.
///
/// # Safety
/// `information` is writable.
#[allow(non_snake_case)]
pub unsafe extern "C" fn IoGetBootDiskInformationLite(information: *mut *mut u8) -> NTSTATUS {
    if STARTED.load(core::sync::atomic::Ordering::Acquire) {
        return STATUS_TOO_LATE;
    }
    let block = crate::mm::pool::alloc(BOOT_DISK_HEADER, u32::from_le_bytes(*b"IoBd"));
    if block.is_null() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    // SAFETY: a fresh block of the header's size; per the contract.
    unsafe {
        block.cast::<u32>().write_unaligned(0);
        information.write(block);
    }
    STATUS_SUCCESS
}

#[cfg(feature = "selftest")]
/// Registry value types.
const REG_EXPAND_SZ: u32 = 2;
#[cfg(feature = "selftest")]
const REG_DWORD: u32 = 4;

#[cfg(feature = "selftest")]
/// `SERVICE_KERNEL_DRIVER`, `SERVICE_DEMAND_START`,
/// `SERVICE_ERROR_NORMAL`: what `sc create type= kernel` writes.
const KERNEL_DRIVER: u32 = 1;
#[cfg(feature = "selftest")]
const DEMAND_START: u32 = 3;
#[cfg(feature = "selftest")]
const ERROR_NORMAL: u32 = 1;

#[derive(Debug)]
pub enum ServiceError {
    /// The service has no key, or its `ImagePath` names no file.
    NoKey,
    /// The image the key names is not among the boot files.
    NoImage(String),
    /// The service's driver is already running.
    Running,
    #[cfg_attr(not(feature = "selftest"), allow(dead_code))]
    NoMemory,
    Driver(DriverError),
}

impl ServiceError {
    /// The status Windows' `ZwLoadDriver` gives for it. Observed on the
    /// reference Windows (`doc/design/image.md`, Exports): a driver that is
    /// running already, and what `LoadError::status` names. A service
    /// without a key or without its file is not found.
    pub fn status(&self) -> NTSTATUS {
        match self {
            Self::NoKey | Self::NoImage(_) => STATUS_OBJECT_NAME_NOT_FOUND,
            Self::Running => STATUS_IMAGE_ALREADY_LOADED,
            Self::NoMemory => STATUS_INSUFFICIENT_RESOURCES,
            Self::Driver(error) => error.status(),
        }
    }
}

fn key(name: &str) -> String {
    format!("{SERVICES}\\{name}")
}

#[cfg(feature = "selftest")]
/// Make the key of the demand-start driver service `name`, whose image
/// is the boot file `file`. An existing key is given the same values.
pub fn create(name: &str, file: &str) -> Result<(), ServiceError> {
    let path: Vec<u8> = format!("\\SystemRoot\\System32\\drivers\\{file}")
        .encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect();
    cm::write(
        &key(name),
        &[
            ("Type", REG_DWORD, &KERNEL_DRIVER.to_le_bytes()),
            ("Start", REG_DWORD, &DEMAND_START.to_le_bytes()),
            ("ErrorControl", REG_DWORD, &ERROR_NORMAL.to_le_bytes()),
            ("ImagePath", REG_EXPAND_SZ, &path),
        ],
    )
    .map_err(|_| ServiceError::NoMemory)
}

/// Return `(full_nt_path, basename)` for the service `name`.
///
/// Honors full `ImagePath` locations (including `DriverStore\FileRepository\...`)
/// normalized under `\SystemRoot\`, defaulting to
/// `\SystemRoot\System32\drivers\<name>.sys` when `ImagePath` is absent.
fn image_spec(name: &str) -> Result<(String, String), ServiceError> {
    let Ok((_, raw)) = cm::read(&key(name), "ImagePath") else {
        return if cm::exists(&key(name)) {
            let file = format!("{name}.sys");
            let full = format!("\\SystemRoot\\System32\\drivers\\{file}");
            Ok((full, file))
        } else {
            Err(ServiceError::NoKey)
        };
    };
    let units: Vec<u16> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    let trimmed: &[u16] = match units.iter().position(|&u| u == 0) {
        Some(n) => &units[..n],
        None => &units,
    };
    let file = match String::from_utf16(nk_rtl::image_file(trimmed)) {
        Ok(file) if !file.is_empty() => file,
        _ => return Err(ServiceError::NoKey),
    };
    let full_raw = String::from_utf16_lossy(trimmed);
    let trimmed_str = full_raw.trim();
    let full = if trimmed_str.starts_with('\\') {
        String::from(trimmed_str)
    } else {
        let rel = nk_cm::regf::normalize_windows_relative(trimmed_str);
        format!("\\SystemRoot\\{rel}")
    };
    Ok((full, file))
}

/// The boot file basename that is the image of the service `name`.
pub fn image(name: &str) -> Result<String, ServiceError> {
    image_spec(name).map(|(_, file)| file)
}

#[cfg(feature = "selftest")]
/// Whether the driver of the service `name` is running.
pub fn running(name: &str) -> bool {
    driver::running(name).is_some()
}

/// Start the driver of the service `name`: find its image ([`image_spec`]),
/// load it and run its entry point.
pub fn start(name: &str) -> Result<*mut DRIVER_OBJECT, ServiceError> {
    start_as(name, false)
}

/// As [`start`], for a driver that starts with the boot drivers when
/// `boot`: one whose image a boot driver started before has loaded as a
/// library is started from that image (`ldr::load_boot`).
fn start_as(name: &str, boot: bool) -> Result<*mut DRIVER_OBJECT, ServiceError> {
    let (full, file) = image_spec(name)?;
    if driver::running(name).is_some() {
        return Err(ServiceError::Running);
    }
    let Some(image) = ldr::read_service_image_bytes(Some(&full), &file) else {
        return Err(ServiceError::NoImage(file));
    };
    const FILE_SYSTEM_DRIVER: u32 = 2;
    let is_fs = cm::read(&key(name), "Type")
        .ok()
        .and_then(|(_, raw)| raw.try_into().ok().map(u32::from_le_bytes))
        == Some(FILE_SYSTEM_DRIVER);
    driver::load(name, &file, &image, boot, is_fs).map_err(ServiceError::Driver)
}

/// `SERVICE_ERROR_CRITICAL`: a boot without this driver has failed.
const ERROR_CRITICAL: u32 = 3;

fn start_service_list(services: &[(String, u32)], boot: bool) -> Result<(), &'static str> {
    let kind = if boot { "boot-start" } else { "system-start" };
    for (name, error_control) in services {
        match start_as(name, boot) {
            Ok(_) => {
                kprintln!("io: {kind} service {name} started");
                // The devices this driver serves are started, and what
                // they bring enumerated, before the next driver's turn,
                // as on Windows.
                crate::pnp::settle();
            }
            Err(ServiceError::NoImage(file)) => {
                kprintln!("io: {kind} service {name} skipped: no boot file {file}");
            }
            Err(e) => {
                kprintln!("io: {kind} service {name} failed: {e:?}");
                crate::pnp::driver_failed(name);
                if *error_control == ERROR_CRITICAL {
                    return Err("a boot-start driver whose failure is critical did not start");
                }
            }
        }
    }
    Ok(())
}

/// Start the drivers the registry says start at boot: `Start` 0 (boot)
/// and 1 (system), in the order `cm::boot_start` gives.
///
/// In flat-boot mode (`info.is_flat()`), NK follows Windows' `IoInitSystem`
/// two-stage sequence: start `Start=0` boot drivers and the preloaded boot FS
/// driver (`Fastfat`), mount `\Device\BootDevice` / `\SystemRoot`, then start
/// `Start=1` system drivers directly from `\SystemRoot` (honoring `ImagePath`,
/// including `DriverStore\FileRepository\...`). Legacy `\NK\drivers` images
/// keep the single-pass boot order before any volume is mounted.
pub fn start_boot_services(info: &nk_bootinfo::BootInfo) -> Result<(), &'static str> {
    if info.is_flat() {
        let phase0 = cm::boot_start_phase(0)?;
        start_service_list(&phase0, true)?;
        // In Windows/WinPE hives `Fastfat` is `Start=3` (demand-start); winload
        // preloads the boot volume's FS driver and the kernel starts it before
        // mounting `\SystemRoot`.
        if driver::running("Fastfat").is_none() && cm::exists(&key("Fastfat")) {
            match start_as("Fastfat", true) {
                Ok(_) => {
                    kprintln!("io: boot-fs service Fastfat started");
                    crate::pnp::settle();
                }
                Err(e) => kprintln!("io: boot-fs service Fastfat failed: {e:?}"),
            }
        }
        driver::reinitialize_boot_drivers();
        if let Err(st) = crate::ps::sysdll::ensure_system_root(info) {
            kprintln!("io: ensure_system_root after Start=0 failed: {st:#010x}");
        } else {
            crate::cm::hive::load_drivers_hive();
        }
        let phase1 = cm::boot_start_phase(1)?;
        start_service_list(&phase1, false)?;
        crate::pnp::engine::retry_deferred_after_sysroot();
    } else {
        let all = cm::boot_start()?;
        start_service_list(&all, true)?;
        crate::pnp::boot_drivers_loaded();
        driver::reinitialize_boot_drivers();
    }
    // NK has started: the third of the points where Windows calls the
    // other reinitialisation routines.
    STARTED.store(true, core::sync::atomic::Ordering::Release);
    driver::reinitialize_drivers();
    // Nothing started from here on may have the loader's entropy: Windows
    // wipes it at this point if no driver asked for it.
    crate::ex::entropy::wipe();
    Ok(())
}

/// Stop the service `name`: have its driver unload, and free it.
pub fn stop(name: &str) -> Result<(), &'static str> {
    driver::unload(driver::running(name).ok_or("the service is not running")?)
}

/// Extract `<name>` from `\Registry\Machine\System\CurrentControlSet\Services\<name>`.
///
/// # Safety
/// `driver_service_name` satisfies `mode`.
unsafe fn parse_service_key(
    routine: &str,
    driver_service_name: *const nk_ntabi::io::UNICODE_STRING,
    mode: i8,
) -> Result<String, NTSTATUS> {
    if driver_service_name.is_null() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    // SAFETY: per the contract; fault-protected for `UserMode`.
    let path = unsafe { crate::svc::capture::capture_unicode_string(driver_service_name, mode) }?;
    let (root, rest) = crate::ob::lookup(None, &path)?;
    // SAFETY: the look-up's reference; the type is read before it is
    // given up.
    let is_key = unsafe {
        core::ptr::eq(
            crate::ob::object::type_of(root.body()),
            &raw const crate::ob::object::KEY_TYPE,
        )
    };
    drop(root);
    if !is_key {
        return Err(STATUS_OBJECT_TYPE_MISMATCH);
    }
    // What follows `\Registry`, without its backslash.
    let rest = rest.get(1..).unwrap_or(&[]);
    let services: Vec<u16> = SERVICES.encode_utf16().chain([u16::from(b'\\')]).collect();
    let name = rest
        .split_at_checked(services.len())
        .filter(|(prefix, name)| {
            nk_rtl::names_equal(prefix, &services)
                && !name.is_empty()
                && !name.contains(&u16::from(b'\\'))
        })
        .and_then(|(_, name)| String::from_utf16(name).ok());
    let Some(name) = name else {
        let rest = String::from_utf16_lossy(rest);
        if !cm::exists(&rest) {
            return Err(STATUS_OBJECT_NAME_NOT_FOUND);
        }
        if crate::svc::capture::is_user(mode) {
            return Err(STATUS_NOT_IMPLEMENTED);
        }
        crate::kd::bugcheck(format_args!(
            "{routine}: key \\Registry\\{rest} is not under ...\\Services, which is not implemented"
        ));
    };
    Ok(name)
}

/// Check `SeLoadDriverPrivilege` for user-mode driver load/unload calls.
fn require_load_driver_privilege(mode: i8) -> Result<(), NTSTATUS> {
    if !crate::svc::capture::is_user(mode) {
        return Ok(());
    }
    let ok = crate::se::access::SeSinglePrivilegeCheck(
        nk_ntabi::se::LUID {
            LowPart: nk_se::token::SE_LOAD_DRIVER_PRIVILEGE as u32,
            HighPart: 0,
        },
        mode,
    );
    if ok == 0 {
        return Err(STATUS_PRIVILEGE_NOT_HELD);
    }
    Ok(())
}

/// [`ZwLoadDriver`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwloaddriver):
/// start the driver whose service key `driver_service_name` names, by
/// its full path from the namespace's root
/// (`\Registry\Machine\System\CurrentControlSet\Services\<name>`), and
/// return what its entry point returned, or why it never ran
/// ([`ServiceError::status`]). A name that leads to no key fails with
/// what the namespace or the registry says of it, as Windows' routine
/// fails with the status of opening the key. A kernel-mode caller
/// needs no privilege; a user-mode caller must hold `SeLoadDriverPrivilege`.
///
/// # Safety
/// `driver_service_name` is null or points to a counted string matching `PreviousMode`.
#[allow(non_snake_case)]
pub unsafe extern "C" fn NtLoadDriver(
    driver_service_name: *const nk_ntabi::io::UNICODE_STRING,
) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
    if let Err(status) = require_load_driver_privilege(mode) {
        return status;
    }
    // SAFETY: per the contract.
    let name = match unsafe { parse_service_key("ZwLoadDriver", driver_service_name, mode) } {
        Ok(name) => name,
        Err(status) => return status,
    };
    match start(&name) {
        Ok(_) => {
            driver::reinitialize_drivers();
            STATUS_SUCCESS
        }
        Err(error) => error.status(),
    }
}

/// [`ZwUnloadDriver`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwunloaddriver):
/// unload the driver whose service key `driver_service_name` names.
/// A user-mode caller must hold `SeLoadDriverPrivilege`.
///
/// # Safety
/// `driver_service_name` is null or points to a counted string matching `PreviousMode`.
#[allow(non_snake_case)]
pub unsafe extern "C" fn NtUnloadDriver(
    driver_service_name: *const nk_ntabi::io::UNICODE_STRING,
) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
    if let Err(status) = require_load_driver_privilege(mode) {
        return status;
    }
    // SAFETY: per the contract.
    let name = match unsafe { parse_service_key("ZwUnloadDriver", driver_service_name, mode) } {
        Ok(name) => name,
        Err(status) => return status,
    };
    match stop(&name) {
        Ok(()) => STATUS_SUCCESS,
        Err("the service is not running") => STATUS_OBJECT_NAME_NOT_FOUND,
        Err(_) => STATUS_INVALID_DEVICE_REQUEST,
    }
}

pub use crate::svc::zw::{ZwLoadDriver, ZwUnloadDriver};
