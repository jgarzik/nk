//! `\Registry\Machine\Hardware\Description\System`: the
//! firmware's description of the machine, which Windows' loader and
//! kernel put in the registry at every boot and nothing keeps on disk.
//! NK writes the keys Microsoft's drivers read (`nk_hal::description`
//! has the formats):
//!
//! - `MultifunctionAdapter\<n>` with `Identifier` "ACPI BIOS": the root
//!   ACPI table's address and the firmware's memory map. `acpi.sys`
//!   stops the system when it starts a device without it.
//! - `MultifunctionAdapter\<n>` with `Identifier` "PCI": a bus with
//!   nothing more said about it, as on the reference Windows, where the
//!   loader has no PCI BIOS to ask.
//!
//! Drivers find a key by its `Identifier`, not its number. Windows has
//! an "ISA" key before these two; NK describes no ISA bus.

use super::platform;
use crate::registry;
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_hal::description::{self, Range};
use nk_ntabi::status::{NTSTATUS, STATUS_INVALID_PARAMETER, STATUS_OBJECT_NAME_NOT_FOUND};

const SYSTEM: &str = "Machine\\Hardware\\Description\\System";
const LOADER_RESERVED: &str = "Machine\\Hardware\\ResourceMap\\System Resources\\Loader Reserved";
const REG_SZ: u32 = 1;
const REG_BINARY: u32 = 3;
const REG_RESOURCE_LIST: u32 = 8;
const REG_FULL_RESOURCE_DESCRIPTOR: u32 = 9;

fn wide(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

/// The "ACPI BIOS" key's `Configuration Data` for this machine.
fn acpi_bios() -> Option<Vec<u8>> {
    let info = platform::boot_info()?;
    let root = platform::acpi_root()?;
    // SAFETY: the loader left the memory map in reserved memory that
    // the direct map covers and nothing writes.
    let map = unsafe {
        crate::foreign::ForeignSlice::from_raw(
            crate::memory::phys_to_virt(crate::memory::Pa::new(info.mmap_phys)),
            crate::rt::usize_from_u64(info.mmap_len),
        )
    }?;
    let regions =
        || nk_bootinfo::regions_source(&map, crate::rt::usize_from_u64(info.mmap_desc_size));
    let mut ranges = Vec::new();
    ranges.try_reserve_exact(regions().count()).ok()?;
    ranges.extend(regions().map(|region| Range {
        base: region.phys,
        length: region.pages * crate::memory::PAGE_SIZE as u64,
        kind: description::e820_kind(region.kind),
    }));
    let size = description::acpi_bios(root, ranges.iter().copied(), &mut []);
    let mut data = Vec::new();
    data.try_reserve_exact(size).ok()?;
    data.resize(size, 0);
    description::acpi_bios(root, ranges.iter().copied(), &mut data);
    Some(data)
}

/// Write the description into the registry. After the registry is
/// built and before any driver starts.
pub(crate) fn publish() -> Result<(), &'static str> {
    const FAILED: &str = "the machine's description could not be written to the registry";
    let adapter = |number: u32, identifier: &str, configuration: &[u8]| {
        registry::write_path(
            &alloc::format!("{SYSTEM}\\MultifunctionAdapter\\{number}"),
            &[
                (
                    "Component Information",
                    REG_BINARY,
                    &description::COMPONENT_INFORMATION,
                ),
                ("Identifier", REG_SZ, &wide(identifier)),
                (
                    "Configuration Data",
                    REG_FULL_RESOURCE_DESCRIPTOR,
                    configuration,
                ),
            ],
        )
        .map_err(|_| FAILED)
    };
    let acpi = acpi_bios().ok_or(FAILED)?;
    adapter(0, "ACPI BIOS", &acpi)?;
    adapter(
        1,
        "PCI",
        &description::empty_bus(description::INTERFACE_PCI_BUS),
    )?;
    // Publish `\Registry\Machine\Hardware\Description\System\CentralProcessor\<n>`
    // for every online processor (Windows `CmpInitializeMachineDependentConfiguration`;
    // `smss.exe` reads `CentralProcessor\0` `Identifier` and `VendorIdentifier` to
    // construct `PROCESSOR_IDENTIFIER` in the system environment block).
    let (cpu_ident, cpu_vendor, cpu_mhz) = crate::arch::cpu_description();
    let mhz = cpu_mhz.to_le_bytes();
    let count = crate::kcore::smp::online_count().max(1);
    for cpu in 0..count {
        registry::write_path(
            &alloc::format!("{SYSTEM}\\CentralProcessor\\{cpu}"),
            &[
                ("Identifier", REG_SZ, &wide(&cpu_ident)),
                ("VendorIdentifier", REG_SZ, &wide(&cpu_vendor)),
                ("~MHz", 4 /* REG_DWORD */, &mhz),
            ],
        )
        .map_err(|_| FAILED)?;
    }
    if let Some(info) = platform::boot_info()
        && info.is_ramdisk()
    {
        let raw = loader_reserved_resource_list(info.ramdisk.phys, info.ramdisk.size);
        registry::write_path(LOADER_RESERVED, &[(".Raw", REG_RESOURCE_LIST, &raw)])
            .map_err(|_| FAILED)?;
        kprintln!(
            "hal: published Loader Reserved RAM disk ({:#x}, {:#x} bytes)",
            info.ramdisk.phys,
            info.ramdisk.size
        );
    }
    Ok(())
}

/// Encode a single-entry `CM_RESOURCE_LIST` (`REG_RESOURCE_LIST`) describing a
/// physical memory range for `\Registry\Machine\Hardware\ResourceMap\System Resources\Loader Reserved\.Raw`.
fn loader_reserved_resource_list(phys: u64, size: u64) -> [u8; 40] {
    use nk_ntabi::pnp::{
        CM_RESOURCE_SHARE_DEVICE_EXCLUSIVE, CM_RESOURCE_TYPE_MEMORY, CM_RESOURCE_TYPE_MEMORY_LARGE,
    };
    const CM_RESOURCE_MEMORY_LARGE_40: u16 = 0x0200;
    let mut buf = [0u8; 40];
    // CM_RESOURCE_LIST.Count = 1
    buf[0..4].copy_from_slice(&1u32.to_le_bytes());
    // CM_FULL_RESOURCE_DESCRIPTOR: InterfaceType = Internal (0), BusNumber = 0
    // CM_PARTIAL_RESOURCE_LIST: Version = 1, Revision = 1, Count = 1
    buf[12..14].copy_from_slice(&1u16.to_le_bytes());
    buf[14..16].copy_from_slice(&1u16.to_le_bytes());
    buf[16..20].copy_from_slice(&1u32.to_le_bytes());
    // CM_PARTIAL_RESOURCE_DESCRIPTOR at offset 20 (20 bytes):
    let (res_type, flags, len_word) = if let Ok(len32) = u32::try_from(size) {
        (CM_RESOURCE_TYPE_MEMORY, 0u16, len32)
    } else {
        (
            CM_RESOURCE_TYPE_MEMORY_LARGE,
            CM_RESOURCE_MEMORY_LARGE_40,
            u32::try_from(size.div_ceil(256)).unwrap_or(u32::MAX),
        )
    };
    buf[20] = res_type;
    buf[21] = CM_RESOURCE_SHARE_DEVICE_EXCLUSIVE;
    buf[22..24].copy_from_slice(&flags.to_le_bytes());
    buf[24..32].copy_from_slice(&phys.to_le_bytes());
    buf[32..36].copy_from_slice(&len_word.to_le_bytes());
    buf
}

/// [`IoQueryDeviceDescription`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioquerydevicedescription):
/// search `\Registry\Machine\Hardware\Description\System` for legacy
/// firmware-described buses, controllers and peripherals. On ACPI/UEFI
/// machines NK publishes only the `ACPI BIOS` and empty `PCI` adapters and
/// no legacy ISA/ARC controller nodes, so any controller/peripheral query
/// finds no matching entry (`STATUS_OBJECT_NAME_NOT_FOUND`), as on UEFI
/// Windows.
///
/// # Safety
/// Pointers are null or valid per Microsoft's `IoQueryDeviceDescription` contract.
#[allow(non_snake_case, clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn IoQueryDeviceDescription(
    _bus_type: *const u32,
    _bus_number: *const u32,
    _controller_type: *const u32,
    _controller_number: *const u32,
    _peripheral_type: *const u32,
    _peripheral_number: *const u32,
    callout_routine: *const c_void,
    _context: *mut c_void,
) -> NTSTATUS {
    crate::kcore::irql::expect_passive("IoQueryDeviceDescription");
    if callout_routine.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_OBJECT_NAME_NOT_FOUND
}

#[cfg(feature = "selftest")]
/// For the self-tests: the keys are there and say what the machine is.
pub(crate) fn test() -> Result<(), &'static str> {
    let key = |number: u32| alloc::format!("{SYSTEM}\\MultifunctionAdapter\\{number}");
    let (kind, identifier) =
        registry::read(&key(0), "Identifier").map_err(|_| "no ACPI BIOS key")?;
    if kind != REG_SZ || identifier != wide("ACPI BIOS") {
        return Err("the first adapter is not the ACPI BIOS");
    }
    let (kind, data) = registry::read(&key(0), "Configuration Data").map_err(|_| "no data")?;
    let word = |at: usize| {
        data.get(at..at + 8)
            .and_then(|b| b.try_into().ok())
            .map(u64::from_le_bytes)
    };
    let (Some(root), Some(count)) = (word(36), word(44)) else {
        return Err("the ACPI BIOS data is too short for its node");
    };
    let count = crate::rt::usize_from_u64(count);
    if kind != REG_FULL_RESOURCE_DESCRIPTOR
        || Some(root) != platform::acpi_root()
        || count == 0
        || data.len() != 52 + count * 24
    {
        return Err("the ACPI BIOS data does not name the root table and the memory map");
    }
    // Every range is whole pages and of a kind an E820 map has.
    let whole = (0..count).all(|n| {
        let at = 52 + n * 24;
        let (Some(base), Some(length), Some(kind)) = (word(at), word(at + 8), word(at + 16)) else {
            return false;
        };
        #[expect(
            clippy::cast_possible_truncation,
            reason = "E820 range kind occupies the low 32 bits of the 8-byte tail word"
        )]
        let e820_kind = kind as u32;
        base % 4096 == 0 && length % 4096 == 0 && length != 0 && (1..=7).contains(&e820_kind)
    });
    if !whole {
        return Err("a range of the memory map is malformed");
    }
    let (_, identifier) = registry::read(&key(1), "Identifier").map_err(|_| "no PCI key")?;
    let (_, data) = registry::read(&key(1), "Configuration Data").map_err(|_| "no PCI data")?;
    if identifier != wide("PCI") || data != description::empty_bus(5) {
        return Err("the PCI key does not describe an undescribed PCI bus");
    }
    Ok(())
}

/// [`KeFindConfigurationEntry`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-kefindconfigurationentry):
/// depth-first search of an ARC `CONFIGURATION_COMPONENT_DATA` tree starting
/// at `child` for a node matching `(class, kind)` and optional `*key`
/// (`kdcom.dll`).
///
/// # Safety
/// `child` is null or the root of a valid `CONFIGURATION_COMPONENT_DATA` tree;
/// `key` is null or points to a readable `u32`.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn KeFindConfigurationEntry(
    child: *mut nk_ntabi::ke::CONFIGURATION_COMPONENT_DATA,
    class: u32,
    kind: u32,
    key: *const u32,
) -> *mut nk_ntabi::ke::CONFIGURATION_COMPONENT_DATA {
    if child.is_null() {
        return core::ptr::null_mut();
    }
    let want_key = if key.is_null() {
        None
    } else {
        // SAFETY: checked non-null; per the contract.
        let v = unsafe { key.read_unaligned() };
        Some(v)
    };
    let mut stack = alloc::vec![child];
    let mut visited = 0usize;
    while let Some(node) = stack.pop() {
        if node.is_null() || visited >= 4096 {
            continue;
        }
        visited += 1;
        // SAFETY: `node` is a non-null node in a valid `CONFIGURATION_COMPONENT_DATA` tree
        // provided by `KeFindConfigurationEntry`'s caller.
        let entry = unsafe { node.read_unaligned() };
        if entry.ComponentEntry.Class == class
            && entry.ComponentEntry.Type == kind
            && want_key.is_none_or(|k| entry.ComponentEntry.Key == k)
        {
            return node;
        }
        // Push sibling first so child is visited before sibling (pre-order DFS).
        if !entry.Sibling.is_null() {
            stack.push(entry.Sibling);
        }
        if !entry.Child.is_null() {
            stack.push(entry.Child);
        }
    }
    core::ptr::null_mut()
}
