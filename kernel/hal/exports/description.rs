//! WDK driver DDI exports extracted from `kernel/hal/description.rs`.

#![allow(non_snake_case)]

use core::ffi::c_void;
use nk_ntabi::status::{NTSTATUS, STATUS_INVALID_PARAMETER, STATUS_OBJECT_NAME_NOT_FOUND};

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
