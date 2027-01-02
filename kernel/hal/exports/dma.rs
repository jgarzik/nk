//! WDK driver DDI exports extracted from `kernel/hal/dma.rs`.

#![allow(non_snake_case)]

use super::super::dma::*;
use crate::lib::hal::dma::Description;
use core::ffi::c_void;
use nk_ntabi::dma::*;
use nk_ntabi::io::DEVICE_OBJECT;
use nk_ntabi::status::{NTSTATUS, STATUS_INVALID_PARAMETER, STATUS_NOT_SUPPORTED, STATUS_SUCCESS};

/// `IoGetDmaAdapter`: an adapter for a device. When a hardware IOMMU (Intel
/// VT-d or ARM SMMUv3) is active and the PDO resolves to a PCI device, NK
/// creates an isolated per-device IOVA domain and attaches the device to it.
/// Null for a device that is not a bus master, a description version above 3,
/// or no memory.
///
/// # Safety
/// `description` points to a `DEVICE_DESCRIPTION` of the version it
/// states; `number_of_map_registers` is valid for a write.
pub(crate) unsafe extern "C" fn IoGetDmaAdapter(
    physical_device_object: *mut DEVICE_OBJECT,
    description: *const DEVICE_DESCRIPTION,
    number_of_map_registers: *mut u32,
) -> *mut DMA_ADAPTER {
    let read_u32 = |offset: usize| {
        let slot = description.wrapping_byte_add(offset).cast::<u32>();
        // SAFETY: `offset` is a `u32` field within the caller's `DEVICE_DESCRIPTION` version.
        unsafe { slot.read() }
    };
    let read_u8 = |offset: usize| {
        let slot = description.wrapping_byte_add(offset).cast::<u8>();
        // SAFETY: `offset` is a `u8` field within the caller's `DEVICE_DESCRIPTION`.
        unsafe { slot.read() }
    };
    let version = read_u32(core::mem::offset_of!(DEVICE_DESCRIPTION, Version));
    let described = Description {
        version,
        master: read_u8(core::mem::offset_of!(DEVICE_DESCRIPTION, Master)) != 0,
        scatter_gather: read_u8(core::mem::offset_of!(DEVICE_DESCRIPTION, ScatterGather)) != 0,
        dma32: read_u8(core::mem::offset_of!(DEVICE_DESCRIPTION, Dma32BitAddresses)) != 0,
        dma64: read_u8(core::mem::offset_of!(DEVICE_DESCRIPTION, Dma64BitAddresses)) != 0,
        maximum_length: read_u32(core::mem::offset_of!(DEVICE_DESCRIPTION, MaximumLength)),
        address_width: if version == DEVICE_DESCRIPTION_VERSION3 {
            read_u32(core::mem::offset_of!(DEVICE_DESCRIPTION, DmaAddressWidth))
        } else {
            0
        },
    };
    let bdf = if physical_device_object.is_null() {
        None
    } else {
        crate::pnp::node::pci_bdf_for_pdo(physical_device_object.addr())
    };
    let result = match bdf {
        Some(dev_bdf) => get_adapter_for_bdf(&described, Some(dev_bdf)),
        None => get_adapter(&described),
    };
    match result {
        Some((adapter, registers)) => {
            // SAFETY: `number_of_map_registers` is writable per `IoGetDmaAdapter`'s contract.
            unsafe { number_of_map_registers.write(registers) };
            adapter
        }
        None => core::ptr::null_mut(),
    }
}

/// [`HalTranslateBusAddress`](https://learn.microsoft.com/en-us/previous-versions/windows/hardware/drivers/ff546644(v=vs.85)):
/// the system's address for a bus's. Memory addresses are the same on
/// every bus of these machines (`_interface_type` and `_bus_number` are
/// ignored). An I/O port address is the same too
/// where the processor has I/O ports; where it has none (arm64) NK has
/// no translation to give, and says so.
///
/// # Safety
/// `address_space` and `translated_address` are valid for reads and
/// writes.
pub(crate) unsafe extern "C" fn HalTranslateBusAddress(
    _interface_type: u32,
    _bus_number: u32,
    bus_address: i64,
    address_space: *mut u32,
    translated_address: *mut i64,
) -> u8 {
    // SAFETY: `address_space` is readable per `HalTranslateBusAddress`'s contract.
    // Address space 0 is memory, 1 is I/O ports.
    match unsafe { address_space.read() } {
        0 => {}
        1 if crate::arch::PciPorts::SUPPORTED => {}
        _ => return 0,
    }
    // SAFETY: `translated_address` is writable per `HalTranslateBusAddress`'s contract.
    unsafe { translated_address.write(bus_address) };
    1
}

/// [`IoGetIommuInterface`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetiommuinterface):
/// populate a v1 [`DMA_IOMMU_INTERFACE`] when a hardware IOMMU (Intel VT-d or
/// ARM SMMUv3) is active, or honestly report `STATUS_NOT_SUPPORTED` when none
/// is present.
///
/// # Safety
/// When `version == DMA_IOMMU_INTERFACE_VERSION`, `interface_out` must point to
/// writable storage for a [`DMA_IOMMU_INTERFACE`].
pub(crate) unsafe extern "C" fn IoGetIommuInterface(
    version: u32,
    interface_out: *mut c_void,
) -> NTSTATUS {
    if !super::super::iommu::is_active() {
        return STATUS_NOT_SUPPORTED;
    }
    if version != DMA_IOMMU_INTERFACE_VERSION {
        return STATUS_NOT_SUPPORTED;
    }
    if interface_out.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller provides writable `DMA_IOMMU_INTERFACE` storage per `IoGetIommuInterface` contract.
    unsafe {
        interface_out
            .cast::<DMA_IOMMU_INTERFACE>()
            .write(DMA_IOMMU_INTERFACE {
                Version: DMA_IOMMU_INTERFACE_VERSION,
                _pad: 0,
                CreateDomain: iommu_create_domain as *const (),
                DeleteDomain: iommu_delete_domain as *const (),
                AttachDevice: iommu_attach_device as *const (),
                DetachDevice: iommu_detach_device as *const (),
                FlushDomain: iommu_flush_domain as *const (),
                FlushDomainByVaList: iommu_flush_domain_by_va_list as *const (),
                QueryInputMappings: iommu_query_input_mappings as *const (),
                MapLogicalRange: iommu_map_logical_range as *const (),
                UnmapLogicalRange: iommu_unmap_logical_range as *const (),
                MapIdentityRange: iommu_map_identity_range as *const (),
                UnmapIdentityRange: iommu_unmap_identity_range as *const (),
                SetDeviceFaultReporting: iommu_set_device_fault_reporting as *const (),
                ConfigureDomain: iommu_configure_domain as *const (),
            });
    }
    STATUS_SUCCESS
}
