//! `HalDispatchTable.HalQuerySystemInformation`: what drivers ask the
//! HAL about the machine, by information class
//! ([`HAL_QUERY_INFORMATION_CLASS`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/ne-ntddk-_hal_query_information_class)).
//!
//! The classes Microsoft's drivers reach are answered as the pinned
//! kernel's HAL answers them on a machine like NK's; any other class
//! stops the system naming it.

#![allow(non_snake_case)]

use super::dispatch::{HalDispatchTable, public_slot};
use core::ffi::c_void;
use nk_ntabi::status::{
    NTSTATUS, STATUS_INFO_LENGTH_MISMATCH, STATUS_NOT_FOUND, STATUS_SUCCESS, STATUS_UNSUCCESSFUL,
};

/// `HalDisplayBiosInformation`: whether legacy INT 10h video BIOS is present.
/// On UEFI GOP systems without legacy VBIOS, Windows returns
/// `HalDisplayNoBios` (`2`).
const DISPLAY_BIOS_INFORMATION: u32 = 9;
const HAL_DISPLAY_NO_BIOS: u32 = 2;

/// `HalQueryDebuggerInformation`: the devices the kernel debugger uses.
const DEBUGGER_INFORMATION: u32 = 33;

/// `HalQueryAMLIIllegalIOPortAddresses`: the I/O ports the ACPI
/// driver's interpreter must keep firmware's AML code away from.
const AML_ILLEGAL_PORTS: u32 = 16;

/// The class `acpi.sys` asks for the HAL's secondary interrupt
/// services, those of interrupt controllers behind another interrupt
/// (GPIO controllers): a range of interrupt numbers and five routines,
/// 0x38 bytes.
const SECONDARY_INTERRUPT_INFORMATION: u32 = 28;
const SECONDARY_INTERRUPT_SIZE: u32 = 0x38;

/// The class `acpi.sys` asks for how many message-signalled interrupts
/// one device may have: a `USHORT`.
const PER_DEVICE_MESSAGE_LIMIT: u32 = 50;

/// The class `pci.sys` asks, for each device it reports, for the
/// memory an IOMMU reserves for the device: a device object in, a
/// `BOOLEAN` out, 0x10 bytes.
const IOMMU_RESERVED_REGIONS: u32 = 40;

/// The pinned kernel's limit, which NK keeps: 2048, the most MSI-X
/// gives a device, so no limit of the HAL's own.
const MESSAGE_LIMIT: u16 = 0x800;

/// `HAL_AMLI_BAD_IO_ADDRESS_LIST`: one run of ports. The list ends with
/// an entry of zeros.
#[repr(C)]
struct BadIoAddress {
    begin: u32,
    size: u32,
    os_version_trigger: u32,
    /// Padding, written as zero: the list is copied to a driver.
    reserved: u32,
    /// The routine that carries an access out for the AML, or null:
    /// the access is refused.
    handler: usize,
}

const _: () = assert!(size_of::<BadIoAddress>() == 0x18);

/// The handler of the PCI configuration ports in the list: AML's
/// accesses to 0xCF8 to 0xCFF are not made on the ports, which belong
/// to the HAL, but carried out by it under `hal::pci::CONFIG`
/// (`Rank::PciConfig`, `HIGH_LEVEL`). A write of the address port is
/// remembered; an access of the data ports reads or writes the
/// configuration register the remembered address names, through the
/// HAL's own access. Anything else fails, as in Windows' routine.
///
/// # Safety
/// `data` points to four bytes, readable and writable.
pub(crate) unsafe extern "C" fn aml_pci_ports(
    read: u8,
    port: u32,
    size: u32,
    data: *mut u32,
) -> NTSTATUS {
    let is_read = read != 0;
    let mut value = if is_read {
        0
    } else {
        // SAFETY: per the contract, `data` points to four readable/writable bytes.
        unsafe { data.read_unaligned() }
    };
    let status = super::pci::aml_port_access(is_read, port, size, &mut value);
    if is_read && status == STATUS_SUCCESS {
        // SAFETY: per the contract.
        unsafe { data.write_unaligned(value) };
    }
    status
}

/// The routine in the slot.
///
/// # Safety
/// `buffer` points to `size` writable bytes; `returned` is null or
/// points to a writable `ULONG`.
pub(crate) unsafe extern "C" fn HalQuerySystemInformation(
    class: u32,
    size: u32,
    buffer: *mut c_void,
    returned: *mut u32,
) -> NTSTATUS {
    let give = |length: u32| {
        if !returned.is_null() {
            // SAFETY: the caller's.
            unsafe { returned.write_unaligned(length) };
        }
    };
    give(0);
    match class {
        DISPLAY_BIOS_INFORMATION => {
            if size < 4 {
                give(4);
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: the caller's buffer, of at least four bytes.
            unsafe { buffer.cast::<u32>().write_unaligned(HAL_DISPLAY_NO_BIOS) };
            give(4);
            STATUS_SUCCESS
        }
        // Windows' HAL says the answer is four bytes long, and fails
        // when its list of debugging devices is empty. NK's always is:
        // it speaks no Windows debugger protocol.
        DEBUGGER_INFORMATION => {
            give(4);
            STATUS_UNSUCCESSFUL
        }
        // The architecture's list and the terminating entry of zeros.
        // Too small a buffer is told the size, as on Windows.
        AML_ILLEGAL_PORTS => {
            let ports = crate::arch::AML_FORBIDDEN_PORTS;
            let needed =
                u32::try_from((ports.len() + 1) * size_of::<BadIoAddress>()).unwrap_or(u32::MAX);
            if size < needed {
                give(needed);
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let list = buffer.cast::<BadIoAddress>();
            for n in 0..=ports.len() {
                let entry = if let Some(&(begin, count, trigger, carried_out)) = ports.get(n) {
                    BadIoAddress {
                        begin,
                        size: count,
                        os_version_trigger: trigger,
                        reserved: 0,
                        handler: if carried_out {
                            aml_pci_ports as *const () as usize
                        } else {
                            0
                        },
                    }
                } else {
                    BadIoAddress {
                        begin: 0,
                        size: 0,
                        os_version_trigger: 0,
                        reserved: 0,
                        handler: 0,
                    }
                };
                let slot = list.wrapping_add(n);
                // SAFETY: `size >= needed` and `n <= ports.len()`, so `slot` lies within the caller's writable buffer.
                unsafe { slot.write_unaligned(entry) };
            }
            give(needed);
            STATUS_SUCCESS
        }
        // NK has no secondary interrupt services, and answers as
        // Windows' HAL does while it has none: a failure, after the
        // buffer is cleared and its length told.
        SECONDARY_INTERRUPT_INFORMATION => {
            if size < SECONDARY_INTERRUPT_SIZE {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: the caller's buffer, of at least that size.
            unsafe { buffer.write_bytes(0, SECONDARY_INTERRUPT_SIZE as usize) };
            give(SECONDARY_INTERRUPT_SIZE);
            STATUS_UNSUCCESSFUL
        }
        // Query whether the active IOMMU reserves firmware memory (ACPI DMAR
        // RMRR) for the supplied PCI device object (`HAL_IOMMU_RESERVED_REGION`,
        // 0x10 bytes: `PDEVICE_OBJECT` at offset 0, `BOOLEAN` out at offset 8).
        IOMMU_RESERVED_REGIONS => {
            if size < 0x10 {
                give(0x10);
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: caller provides at least 0x10 readable/writable bytes per class 40 contract.
            let Some(mut view) =
                (unsafe { crate::foreign::ForeignSliceMut::from_raw(buffer.cast::<u8>(), 0x10) })
            else {
                return STATUS_NOT_FOUND;
            };
            let mut raw_pdo = [0u8; 8];
            let _ = view.as_readonly().copy_elements_at(0, &mut raw_pdo);
            let pdo_addr = crate::rt::usize_from_u64(u64::from_le_bytes(raw_pdo));
            if super::iommu::is_active()
                && pdo_addr != 0
                && let Some(bdf) = crate::pnp::node::pci_bdf_for_pdo(pdo_addr)
                && super::iommu::has_reserved_regions(bdf)
            {
                let _ = view.copy_from_at(8, &[1u8]);
                give(0x10);
                return STATUS_SUCCESS;
            }
            STATUS_NOT_FOUND
        }
        PER_DEVICE_MESSAGE_LIMIT => {
            if size < 2 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: the caller's buffer, of at least two bytes.
            unsafe { buffer.cast::<u16>().write_unaligned(MESSAGE_LIMIT) };
            give(2);
            STATUS_SUCCESS
        }
        _ => crate::debug::bugcheck(format_args!(
            "HalQuerySystemInformation: NK does not implement information class {class} \
             (buffer of {size:#x} bytes)"
        )),
    }
}

/// Put the routine in its slot.
pub(crate) fn init() {
    HalDispatchTable.provide(
        public_slot("HalQuerySystemInformation"),
        super::dispatch::HalRoutine(HalQuerySystemInformation as *const ()),
    );
}

#[cfg(feature = "selftest")]
/// For the self-tests.
pub(crate) fn test() -> Result<(), &'static str> {
    let mut returned = 77u32;
    // SAFETY: no buffer, of no length; a local for the length.
    let status = unsafe {
        HalQuerySystemInformation(
            DEBUGGER_INFORMATION,
            0,
            core::ptr::null_mut(),
            &raw mut returned,
        )
    };
    if status != STATUS_UNSUCCESSFUL || returned != 4 {
        return Err("debugging devices were not reported as none, four bytes long");
    }
    // The forbidden ports: the size first, then the list, which ends
    // with an entry of zeros.
    let mut needed = 0u32;
    // SAFETY: no buffer, of no length.
    let status = unsafe {
        HalQuerySystemInformation(AML_ILLEGAL_PORTS, 0, core::ptr::null_mut(), &raw mut needed)
    };
    let ports = crate::arch::AML_FORBIDDEN_PORTS;
    if status != STATUS_INFO_LENGTH_MISMATCH || needed as usize != (ports.len() + 1) * 0x18 {
        return Err("the size of the list of forbidden ports was not told");
    }
    let mut list = [0xFFu8; 0x18 * 24];
    let list_len = u32::try_from(list.len()).map_err(|_| "list length overflow")?;
    // SAFETY: a local larger than the list.
    let status = unsafe {
        HalQuerySystemInformation(
            AML_ILLEGAL_PORTS,
            list_len,
            list.as_mut_ptr().cast(),
            &raw mut returned,
        )
    };
    let last = &list[ports.len() * 0x18..][..0x18];
    if status != STATUS_SUCCESS || returned != needed || last.iter().any(|&b| b != 0) {
        return Err("the list of forbidden ports was not given, ended by zeros");
    }
    if let Some(n) = ports.iter().position(|port| port.3) {
        let entry = &list[n * 0x18..][..0x18];
        let handler = usize::from_le_bytes(entry[16..24].try_into().unwrap_or([0; 8]));
        if handler != aml_pci_ports as *const () as usize || entry[..4] != 0xCF8u32.to_le_bytes() {
            return Err("the configuration ports are not carried out by the HAL");
        }
        // Through the handler, the host bridge's vendor is read as the
        // HAL's own access reads it.
        let mut word = 0x8000_0000u32;
        let mut own = [0u8; 2];
        let bridge = super::pci::Function {
            segment: 0,
            bus: 0,
            device: 0,
            function: 0,
        };
        super::pci::read(bridge, 0, &mut own);
        // SAFETY: `word` is a readable/writable local `u32` holding the PCI config address.
        let addr_status = unsafe { aml_pci_ports(0, 0xCF8, 4, &raw mut word) };
        // SAFETY: `word` is a readable/writable local `u32` receiving the PCI vendor register.
        let data_status = unsafe { aml_pci_ports(1, 0xCFC, 2, &raw mut word) };
        if addr_status != STATUS_SUCCESS
            || data_status != STATUS_SUCCESS
            || word.to_le_bytes()[..2] != own
        {
            return Err("an access the HAL carries out did not read the register");
        }
        // SAFETY: a port the handler does not serve.
        if unsafe { aml_pci_ports(1, 0xCF9, 1, &raw mut word) } != STATUS_UNSUCCESSFUL {
            return Err("an access to a port between the two was not refused");
        }
    }
    // The two classes of the ACPI driver's interrupt arbiter.
    let mut services = [0xFFu8; 0x38];
    let mut ask = |class: u32, size: u32, returned: &mut u32| {
        // SAFETY: a local of at least `size` bytes.
        unsafe { HalQuerySystemInformation(class, size, services.as_mut_ptr().cast(), returned) }
    };
    if ask(SECONDARY_INTERRUPT_INFORMATION, 0x30, &mut returned) != STATUS_INFO_LENGTH_MISMATCH
        || returned != 0
        || ask(SECONDARY_INTERRUPT_INFORMATION, 0x38, &mut returned) != STATUS_UNSUCCESSFUL
        || returned != 0x38
    {
        return Err("secondary interrupt services were not reported as absent");
    }
    if ask(PER_DEVICE_MESSAGE_LIMIT, 1, &mut returned) != STATUS_INFO_LENGTH_MISMATCH
        || returned != 0
        || ask(PER_DEVICE_MESSAGE_LIMIT, 2, &mut returned) != STATUS_SUCCESS
        || returned != 2
    {
        return Err("the limit of messages for a device was not given");
    }
    if ask(IOMMU_RESERVED_REGIONS, 8, &mut returned) != STATUS_INFO_LENGTH_MISMATCH
        || ask(IOMMU_RESERVED_REGIONS, 0x10, &mut returned) != STATUS_NOT_FOUND
        || returned != 0
    {
        return Err("memory reserved by an IOMMU was answered on a machine without one");
    }
    if services[..2] != MESSAGE_LIMIT.to_le_bytes() || services[2..].iter().any(|&b| b != 0) {
        return Err("the answers were not written as Windows writes them");
    }
    if HalDispatchTable.routine(public_slot("HalQuerySystemInformation"))
        != HalQuerySystemInformation as *mut ()
    {
        return Err("the routine is not in its slot");
    }
    Ok(())
}
