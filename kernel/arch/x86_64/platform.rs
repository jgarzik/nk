//! x86-64 reading of the ACPI MADT: local APICs and I/O APICs.

#![deny(unsafe_code)]

pub(crate) use crate::lib::hal::x86::{Controllers, usable_cpu};
use core::arch::x86_64::__cpuid_count;

/// Local APIC id of the processor running this code.
pub(crate) fn current_cpu_id() -> u64 {
    // Leaf 0xB reports the full 32-bit x2APIC id; where it is absent (its
    // EBX reads zero) leaf 1 has the 8-bit id.
    let basic = __cpuid_count(0, 0);
    if basic.eax >= 0xB {
        let topo = __cpuid_count(0xB, 0);
        if topo.ebx != 0 {
            return u64::from(topo.edx);
        }
    }
    u64::from(__cpuid_count(1, 0).ebx >> 24)
}

/// Whether the processor says it runs under a hypervisor.
pub(crate) fn hypervisor_present() -> bool {
    crate::lib::hal::x86::hypervisor_present(__cpuid_count(1, 0).ecx, || {
        __cpuid_count(0x4000_0001, 0).eax
    })
}

/// The feature words (CPUID leaf 0x40000003: EAX, EBX, ECX, EDX) of a
/// hypervisor that offers Microsoft's interface; zeros under any other
/// and under none.
pub(crate) fn hypervisor_features() -> [u32; 4] {
    if hypervisor_present()
        && crate::lib::hal::x86::hypervisor_is_microsoft(__cpuid_count(0x4000_0001, 0).eax)
    {
        let features = __cpuid_count(0x4000_0003, 0);
        [features.eax, features.ebx, features.ecx, features.edx]
    } else {
        [0; 4]
    }
}

/// What else firmware says that x86-64 needs.
pub(crate) struct Firmware {
    /// The reference the time counter is calibrated against: the ACPI
    /// power-management timer, where the machine has one.
    pub pm_timer: Option<crate::lib::acpi::PmTimer>,
    /// Physical address of the high precision event timer's registers,
    /// where the machine has one.
    pub hpet: Option<u64>,
}

/// Physical `(base, length)` MMIO ranges owned by platform interrupt
/// controllers and fixed timers, used to seed PnP resource reservations.
pub(crate) fn controller_mmio_ranges(
    controllers: &Controllers,
    firmware: &Firmware,
) -> alloc::vec::Vec<(u64, u64)> {
    let mut ranges = alloc::vec::Vec::new();
    if controllers.local_apic != 0 {
        ranges.push((controllers.local_apic, 0x1000));
    }
    for io in controllers.io_apics() {
        if io.address != 0 {
            ranges.push((io.address, 0x1000));
        }
    }
    if let Some(hpet) = firmware.hpet
        && hpet != 0
    {
        ranges.push((hpet, 0x1000));
    }
    ranges
}

/// Read it from the ACPI tables `find` returns.
pub(crate) fn firmware(find: impl Fn(&[u8; 4]) -> Option<alloc::vec::Vec<u8>>) -> Firmware {
    Firmware {
        pm_timer: find(b"FACP").and_then(|t| crate::lib::acpi::pm_timer(&t)),
        hpet: find(b"HPET").and_then(|t| crate::lib::acpi::hpet(&t)),
    }
}
