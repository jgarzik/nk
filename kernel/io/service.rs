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
use crate::syscall::capture::{Requestor, UserIn};
use crate::{loader, registry};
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
pub(crate) extern "C" fn IoCreateArcName(_device: *mut nk_ntabi::io::DEVICE_OBJECT) -> NTSTATUS {
    STATUS_NOT_SUPPORTED
}

/// Whether the boot-start and system-start drivers have all been
/// started: Windows' second phase of initialisation has begun.
static STARTED: nk_kcore::BootOnce<()> = nk_kcore::BootOnce::new();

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
pub(crate) unsafe extern "C" fn IoGetBootDiskInformationLite(
    information: *mut *mut u8,
) -> NTSTATUS {
    if STARTED.is_initialized() {
        return STATUS_TOO_LATE;
    }
    let Ok(mut block) =
        crate::memory::pool::PoolBlock::try_alloc(BOOT_DISK_HEADER, u32::from_le_bytes(*b"IoBd"))
    else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    // SAFETY: `block` is freshly allocated for `BOOT_DISK_HEADER` (>= 4) writable bytes.
    unsafe { block.as_mut_ptr().cast::<u32>().write_unaligned(0) };
    // SAFETY: caller guarantees `information` points to writable `*mut u8` storage.
    unsafe { information.write(block.into_raw()) };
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
pub(crate) enum ServiceError {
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
    pub(crate) fn status(&self) -> NTSTATUS {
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
pub(crate) fn create(name: &str, file: &str) -> Result<(), ServiceError> {
    let path: Vec<u8> = format!("\\SystemRoot\\System32\\drivers\\{file}")
        .encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect();
    registry::write(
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
    let Ok((_, raw)) = registry::read(&key(name), "ImagePath") else {
        return if registry::exists(&key(name)) {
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
        let rel = nk_registry::regf::normalize_windows_relative(trimmed_str);
        format!("\\SystemRoot\\{rel}")
    };
    Ok((full, file))
}

/// The boot file basename that is the image of the service `name`.
pub(crate) fn image(name: &str) -> Result<String, ServiceError> {
    image_spec(name).map(|(_, file)| file)
}

#[cfg(feature = "selftest")]
/// Whether the driver of the service `name` is running.
pub(crate) fn running(name: &str) -> bool {
    driver::running(name).is_some()
}

/// Start the driver of the service `name`: find its image ([`image_spec`]),
/// load it and run its entry point.
pub(crate) fn start(name: &str) -> Result<*mut DRIVER_OBJECT, ServiceError> {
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
    let Some(image) = loader::read_service_image_bytes(Some(&full), &file) else {
        return Err(ServiceError::NoImage(file));
    };
    const FILE_SYSTEM_DRIVER: u32 = 2;
    let is_fs = registry::read(&key(name), "Type")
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

/// The SID Windows' `IopCreateUmdfDirectory` grants, with SYSTEM, full
/// access to `\UMDFCommunicationPorts` (a service SID, `S-1-5-80-...`).
const UMDF_PORTS_SDDL: &str = "D:(A;CI;GA;;;SY)\
    (A;CI;GA;;;S-1-5-80-2652678385-582572993-1835434367-1344795993-749280709)";

/// Make `\UMDFCommunicationPorts`, as Windows' `IopCreateUmdfDirectory`
/// does from `IopCreateRootDirectories` before any driver starts: a
/// permanent directory whose DACL is [`UMDF_PORTS_SDDL`], created as a
/// kernel-mode `NtCreateDirectoryObject` so its owner and group are
/// assigned as for any other kernel creation. `services.exe` makes
/// `\UMDFCommunicationPorts\WUDF` in it and exits if it cannot.
fn create_umdf_directory() -> Result<(), &'static str> {
    const FAILED: &str = "the UMDF ports directory could not be made";
    let explicit = nk_security::sddl::parse(UMDF_PORTS_SDDL)
        .ok()
        .and_then(|bytes| crate::security::Copies::from_relative(&bytes))
        .ok_or(FAILED)?;
    let path: Vec<u16> = "\\UMDFCommunicationPorts".encode_utf16().collect();
    crate::object::create_kernel_directory(&path, &explicit).map_err(|st| {
        kprintln!(
            "io: \\UMDFCommunicationPorts not made: {:#010x}",
            st.cast_unsigned()
        );
        FAILED
    })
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
pub(crate) fn start_boot_services(info: &nk_bootinfo::BootInfo) -> Result<(), &'static str> {
    create_umdf_directory()?;
    if info.is_flat() {
        let phase0 = registry::boot_start_phase(0)?;
        start_service_list(&phase0, true)?;
        // In Windows/WinPE hives `Ntfs` and `Fastfat` are `Start=3`
        // (demand-start); winload preloads the boot volume's FS driver(s) and
        // the kernel starts them before mounting `\SystemRoot`.
        for fs_svc in ["Ntfs", "Fastfat"] {
            if driver::running(fs_svc).is_none() && registry::exists(&key(fs_svc)) {
                match start_as(fs_svc, true) {
                    Ok(_) => {
                        kprintln!("io: boot-fs service {fs_svc} started");
                        crate::pnp::settle();
                    }
                    Err(ServiceError::NoImage(_)) => {}
                    Err(e) => kprintln!("io: boot-fs service {fs_svc} failed: {e:?}"),
                }
            }
        }
        driver::reinitialize_boot_drivers();
        if info.is_ramdisk() {
            start_boot_ramdisk(info);
        }
        if let Err(st) = crate::process::sysdll::ensure_system_root(info) {
            kprintln!("io: ensure_system_root after Start=0 failed: {st:#010x}");
        } else {
            crate::registry::hive::load_drivers_hive();
        }
        let phase1 = registry::boot_start_phase(1)?;
        start_service_list(&phase1, false)?;
        crate::pnp::engine::retry_deferred_after_sysroot();
    } else {
        let all = registry::boot_start()?;
        start_service_list(&all, true)?;
        crate::pnp::boot_drivers_loaded();
        driver::reinitialize_boot_drivers();
    }
    // NK has started: the third of the points where Windows calls the
    // other reinitialisation routines.
    STARTED.try_init(()).ok();
    driver::reinitialize_drivers();
    // Nothing started from here on may have the loader's entropy: Windows
    // wipes it at this point if no driver asked for it.
    crate::executive::entropy::wipe();
    Ok(())
}

/// Instantiate the boot RAM-disk PDO inside unmodified `ramdisk.sys` by
/// issuing `FSCTL_CREATE_RAM_DISK` (`DiskType = 3`, `RAMDISK_TYPE_BOOT_DISK`)
/// backed by the physical `$SDI0001` + `boot.wim` buffer in `BootInfo::ramdisk`,
/// matching Windows `IopStartRamdiskBootstrap`.
fn start_boot_ramdisk(info: &nk_bootinfo::BootInfo) {
    use crate::io::file::{KernelFile, OpenRequest};

    const FSCTL_CREATE_RAM_DISK: u32 = 0x0024_0000;
    const RAMDISK_TYPE_BOOT_DISK: u32 = 3;
    /// `RAMDISK_BOOTDISK_GUID`: `{d9b257fc-684e-4dcb-ab79-03cfa2f6b750}`.
    const BOOTDISK_GUID: [u8; 16] = [
        0xFC, 0x57, 0xB2, 0xD9, 0x4E, 0x68, 0xCB, 0x4D, 0xAB, 0x79, 0x03, 0xCF, 0xA2, 0xF6, 0xB7,
        0x50,
    ];

    let rd = info.ramdisk;
    // SAFETY: boot-time kernel open of `\Device\Ramdisk`.
    let rq = unsafe { crate::syscall::capture::Requestor::kernel() };
    let Ok((ram, _)) = KernelFile::open(&OpenRequest::new("\\Device\\Ramdisk"), &rq) else {
        kprintln!("io: start_boot_ramdisk: cannot open \\Device\\Ramdisk");
        return;
    };

    // `RAMDISK_CREATE_INPUT` (0x40 bytes):
    // +0x00 Version = 0x40
    // +0x04 DiskGuid = RAMDISK_BOOTDISK_GUID
    // +0x14 DiskType = RAMDISK_TYPE_BOOT_DISK (3)
    // +0x18 Options = Fixed (0x02)
    // +0x20 DiskLength = PART volume byte length
    // +0x28 DiskOffset = PART offset inside SDI (0x2000)
    // +0x30 BasePage = physical PFN of SDI+WIM buffer
    // +0x38 DriveLetter = 'X'
    let Ok(part_offset) = u32::try_from(rd.part_offset) else {
        kprintln!(
            "io: boot ramdisk part_offset {:#x} overflows 32-bit DiskOffset",
            rd.part_offset
        );
        return;
    };
    let mut input = [0u8; 0x40];
    input[0x00..0x04].copy_from_slice(&0x40u32.to_le_bytes());
    input[0x04..0x14].copy_from_slice(&BOOTDISK_GUID);
    input[0x14..0x18].copy_from_slice(&RAMDISK_TYPE_BOOT_DISK.to_le_bytes());
    input[0x18..0x1C].copy_from_slice(&0x02u32.to_le_bytes());
    input[0x20..0x28].copy_from_slice(&rd.part_size.to_le_bytes());
    input[0x28..0x2C].copy_from_slice(&part_offset.to_le_bytes());
    input[0x30..0x38].copy_from_slice(&(rd.phys >> 12).to_le_bytes());
    input[0x38..0x3A].copy_from_slice(&(u16::from(b'X')).to_le_bytes());

    let mut out = [0u8; 64];
    let res = ram.device_control(FSCTL_CREATE_RAM_DISK, &input, &mut out);
    drop(ram);
    match res {
        Ok(r) if r.status == STATUS_SUCCESS => {
            kprintln!(
                "io: boot ramdisk created (base_page={:#x}, part_off={:#x}, part_len={:#x})",
                rd.phys >> 12,
                rd.part_offset,
                rd.part_size
            );
            crate::pnp::settle();
            let arc_link: Vec<u16> = "\\ArcName\\ramdisk(0)".encode_utf16().collect();
            let target: Vec<u16> = "\\Device\\Ramdisk{d9b257fc-684e-4dcb-ab79-03cfa2f6b750}"
                .encode_utf16()
                .collect();
            let _ = crate::object::insert_link(&arc_link, &target);
        }
        other => {
            kprintln!("io: FSCTL_CREATE_RAM_DISK(BOOT_DISK) failed: {other:?}");
        }
    }
}

/// Stop the service `name`: have its driver unload, and free it.
pub(crate) fn stop(name: &str) -> Result<(), &'static str> {
    driver::unload(driver::claim_unload(name)?)
}

/// Extract `<name>` from `\Registry\Machine\System\CurrentControlSet\Services\<name>`.
fn parse_service_key(
    rq: &Requestor<'_>,
    routine: &str,
    driver_service_name: UserIn<'_, nk_ntabi::io::UNICODE_STRING>,
) -> Result<String, NTSTATUS> {
    if driver_service_name.is_null() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let path = driver_service_name.capture_unicode_string()?;
    let (root, rest) = crate::object::lookup(None, &path)?;
    let is_key = root.is(&crate::object::object::KEY_TYPE);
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
        if !registry::exists(&rest) {
            return Err(STATUS_OBJECT_NAME_NOT_FOUND);
        }
        if rq.is_user() {
            return Err(STATUS_NOT_IMPLEMENTED);
        }
        crate::debug::bugcheck(format_args!(
            "{routine}: key \\Registry\\{rest} is not under ...\\Services, which is not implemented"
        ));
    };
    Ok(name)
}

/// Check `SeLoadDriverPrivilege` for user-mode driver load/unload calls.
fn require_load_driver_privilege(rq: &Requestor<'_>) -> Result<(), NTSTATUS> {
    if !rq.is_user() {
        return Ok(());
    }
    if !crate::security::access::has_privilege_id(nk_security::token::SE_LOAD_DRIVER_PRIVILEGE, rq)
    {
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
pub(crate) fn load_driver(
    rq: &Requestor<'_>,
    driver_service_name: UserIn<'_, nk_ntabi::io::UNICODE_STRING>,
) -> NtResult {
    require_load_driver_privilege(rq)?;
    let name = parse_service_key(rq, "ZwLoadDriver", driver_service_name)?;
    match start(&name) {
        Ok(_) => {
            driver::reinitialize_drivers();
            Ok(NtSuccess::SUCCESS)
        }
        Err(error) => Err(error.status().into()),
    }
}

/// [`ZwUnloadDriver`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwunloaddriver):
/// unload the driver whose service key `driver_service_name` names.
/// A user-mode caller must hold `SeLoadDriverPrivilege`.
pub(crate) fn unload_driver(
    rq: &Requestor<'_>,
    driver_service_name: UserIn<'_, nk_ntabi::io::UNICODE_STRING>,
) -> NtResult {
    require_load_driver_privilege(rq)?;
    let name = parse_service_key(rq, "ZwUnloadDriver", driver_service_name)?;
    match stop(&name) {
        Ok(()) => Ok(NtSuccess::SUCCESS),
        Err("the service is not running") => Err(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_NOT_FOUND)),
        Err(_) => Err(nk_ntabi::nt_err!(STATUS_INVALID_DEVICE_REQUEST)),
    }
}
