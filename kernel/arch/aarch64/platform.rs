//! arm64 reading of the ACPI MADT: the GIC.

use crate::hal::platform::MAX_CPUS;
use crate::lib::hal::arm::MPIDR_AFFINITY;
pub(crate) use crate::lib::hal::arm::usable_cpu;

/// Where the interrupt controllers are (`crate::lib::hal::arm`): room for one
/// stretch of redistributors per processor.
pub(crate) type Controllers = crate::lib::hal::arm::Controllers<MAX_CPUS>;

/// MPIDR affinity of the processor running this code.
pub(crate) fn current_cpu_id() -> u64 {
    let mpidr: u64;
    // SAFETY: reading an identification register has no side effects.
    unsafe { core::arch::asm!("mrs {}, mpidr_el1", out(reg) mpidr, options(nomem, nostack)) };
    mpidr & MPIDR_AFFINITY
}

/// Whether the processor says it runs under a hypervisor. arm64 has no
/// CPUID to say so, and NK asks no hypervisor: none.
pub(crate) fn hypervisor_present() -> bool {
    false
}

/// The feature words of a hypervisor that offers Microsoft's
/// interface: none is asked, so zeros.
pub(crate) fn hypervisor_features() -> [u32; 4] {
    [0; 4]
}

/// What else firmware says that arm64 needs.
pub(crate) struct Firmware {
    /// The interrupt of the generic timer's virtual timer, where firmware
    /// names one.
    pub virtual_timer: Option<u32>,
    /// How to ask firmware to start a processor.
    pub psci: Option<crate::lib::acpi::Psci>,
    /// The console UART, where firmware says it is a PL011 in memory
    /// with an interrupt: the physical address of its registers, and
    /// the interrupt.
    pub console: Option<(u64, u32)>,
}

/// Physical `(base, length)` MMIO ranges owned by the GIC and console UART,
/// used to seed PnP resource reservations.
pub(crate) fn controller_mmio_ranges(
    controllers: &Controllers,
    firmware: &Firmware,
) -> alloc::vec::Vec<(u64, u64)> {
    let mut ranges = alloc::vec::Vec::new();
    if controllers.distributor != 0 {
        ranges.push((controllers.distributor, 0x1_0000));
    }
    for r in controllers.redistributors() {
        if r.address != 0 && r.length != 0 {
            ranges.push((r.address, r.length));
        }
    }
    if let Some((uart, _)) = firmware.console
        && uart != 0
    {
        ranges.push((uart, 0x1000));
    }
    ranges
}

/// Read it from the ACPI tables `find` returns.
pub(crate) fn firmware(find: impl Fn(&[u8; 4]) -> Option<alloc::vec::Vec<u8>>) -> Firmware {
    Firmware {
        virtual_timer: find(b"GTDT").and_then(|t| crate::lib::acpi::virtual_timer_interrupt(&t)),
        psci: find(b"FACP").and_then(|t| crate::lib::acpi::psci(&t)),
        console: find(b"SPCR").and_then(|table| {
            /// SPCR interface type: ARM PL011.
            const PL011: u8 = 3;
            let uart = crate::lib::acpi::spcr(&table).filter(|s| s.mmio && s.interface == PL011)?;
            Some((uart.address, crate::lib::acpi::spcr_interrupt(&table)?))
        }),
    }
}
