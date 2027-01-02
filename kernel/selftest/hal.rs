//! Variables drivers import: the HAL's dispatch tables and the kernel's
//! start-up state.

#![deny(unsafe_code)]

use crate::debug::variables;
use crate::hal::dispatch;
use crate::lib::bootinfo::BootInfo;
use crate::test::{Group, Report};

pub(super) static GROUP: Group = Group {
    names: &[
        "hal.dispatch-tables",
        "hal.acpi-tables",
        "hal.acpi-machine-states",
        "hal.system-information",
        "hal.interrupt-targets",
        "hal.interrupt-controller-lines",
        "hal.interrupt-arbiter",
        "hal.description",
        "hal.pm-registers",
        "hal.queries",
        "hal.firmware-variables",
        "kd.variables",
    ],
    run,
    manual: false,
};

fn run(r: &mut Report, info: &BootInfo) {
    r.check("hal.dispatch-tables", dispatch::layout_test);
    r.check("hal.acpi-tables", crate::hal::acpi::test);
    r.check(
        "hal.acpi-machine-states",
        crate::hal::acpi::machine_state_test,
    );
    r.check("hal.system-information", crate::hal::sysinfo::test);
    r.check("hal.interrupt-targets", crate::hal::target::test);
    r.check(
        "hal.interrupt-controller-lines",
        crate::hal::interrupt::version_test,
    );
    match crate::hal::interrupt::arbiter_test() {
        // Where a vector can be chosen, the line must have moved.
        Ok(moved) if moved == (crate::arch::INTERRUPT_MODEL == 1) => r.ok_with(
            "hal.interrupt-arbiter",
            format_args!("a line moved to the arbiter's vector: {moved}"),
        ),
        Ok(_) => r.fail(
            "hal.interrupt-arbiter",
            format_args!("the line was not placed as this controller places lines"),
        ),
        Err(why) => r.fail("hal.interrupt-arbiter", format_args!("{why}")),
    }
    r.check("hal.description", hal_description_test);
    r.check("hal.pm-registers", crate::hal::pm::test);
    r.check("hal.queries", crate::hal::query::test);
    match crate::hal::variables::test() {
        Ok(n) => r.ok_with("hal.firmware-variables", format_args!("calls: {n}")),
        Err(why) => r.fail("hal.firmware-variables", format_args!("{why}")),
    }
    r.check("kd.variables", || variables::variables_test(info));
}

/// Verify `\Registry\Machine\Hardware\Description\System` BIOS and PCI keys.
fn hal_description_test() -> Result<(), &'static str> {
    const SYSTEM: &str = "Machine\\Hardware\\Description\\System";
    const REG_SZ: u32 = 1;
    const REG_FULL_RESOURCE_DESCRIPTOR: u32 = 9;
    let wide = |text: &str| -> alloc::vec::Vec<u8> {
        text.encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect()
    };
    let key = |number: u32| alloc::format!("{SYSTEM}\\MultifunctionAdapter\\{number}");
    let (kind, identifier) =
        crate::registry::read(&key(0), "Identifier").map_err(|_| "no ACPI BIOS key")?;
    if kind != REG_SZ || identifier != wide("ACPI BIOS") {
        return Err("the first adapter is not the ACPI BIOS");
    }
    let (kind, data) =
        crate::registry::read(&key(0), "Configuration Data").map_err(|_| "no data")?;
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
        || Some(root) != crate::hal::platform::acpi_root()
        || count == 0
        || data.len() != 52 + count * 24
    {
        return Err("the ACPI BIOS data does not name the root table and the memory map");
    }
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
    let (_, identifier) = crate::registry::read(&key(1), "Identifier").map_err(|_| "no PCI key")?;
    let (_, data) =
        crate::registry::read(&key(1), "Configuration Data").map_err(|_| "no PCI data")?;
    if identifier != wide("PCI") || data != crate::lib::hal::description::empty_bus(5) {
        return Err("the PCI key does not describe an undescribed PCI bus");
    }
    Ok(())
}

/// This file's test groups, in the order they run.
pub(super) static GROUPS: &[&Group] = &[&GROUP];
