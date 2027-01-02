//! Tests of the kernel's own foundations: processor state, memory and
//! the description of the machine.

#![deny(unsafe_code)]

use crate::lib::bootinfo::BootInfo;
use crate::test::{Group, Report};
use crate::{arch, hal, kcore, memory};

pub(super) static GROUP: Group = Group {
    names: &[
        "boot",
        "cpu.pcr",
        "cpu.breakpoint",
        "cpu.fp-preserved",
        "ke.irql-and-locks",
        "ke.interrupts",
        "ke.entropy.register-race",
        "mm.frames",
        "mm.map",
        "mm.direct-ro-nx",
        "mm.low-half",
        "mm.user.map",
        "mm.user.refused",
        "mm.user.other-cpu",
        "mm.user.copy",
        "mm.pool",
        "mm.stack",
        "hal.cpus",
    ],
    run,
    manual: false,
};

fn run(r: &mut Report, info: &BootInfo) {
    r.check("boot", || {
        if info.is_valid() {
            Ok(())
        } else {
            Err("BootInfo magic/version mismatch")
        }
    });
    r.check("cpu.pcr", kcore::pcr::self_test);
    r.check("cpu.breakpoint", kcore::trap_self_test);
    r.check("cpu.fp-preserved", arch::fp_trap_test);
    r.check("ke.irql-and-locks", kcore::irql::testing::self_test);
    r.check("ke.interrupts", kcore::interrupt::self_test);
    r.check("ke.entropy.register-race", kcore::entropy::self_test);
    r.check("mm.frames", memory::frames_self_test);
    r.check("mm.map", memory::map::self_test);
    r.check("mm.direct-ro-nx", || direct_ro_nx_test(info));
    match memory::map::low_half_test() {
        Ok(n) => r.ok_with("mm.low-half", format_args!("{n} firmware regions")),
        Err(why) => r.fail("mm.low-half", format_args!("{why}")),
    }
    r.check("mm.user.map", memory::user::map_test);
    r.check("mm.user.refused", memory::user::refuse_test);
    match memory::user::other_cpu_test() {
        Ok(n) => r.ok_with("mm.user.other-cpu", format_args!("read on processor {n}")),
        Err(why) => r.fail("mm.user.other-cpu", format_args!("{why}")),
    }
    r.check("mm.user.copy", memory::user::copy_test);
    r.check("mm.pool", memory::pool::self_test);
    r.check("mm.stack", memory::stack::self_test);
    match hal_cpus_test(info) {
        Ok(n) => r.ok_with("hal.cpus", format_args!("{n} processors")),
        Err(why) => r.fail("hal.cpus", format_args!("{why}")),
    }
}

/// Verify the CPU census agrees with the boot processor and any `cpus=<n>` option.
fn hal_cpus_test(info: &BootInfo) -> Result<usize, &'static str> {
    let cpus = hal::platform::get().cpus();
    if cpus.first().map(|c| c.hw_id) != Some(arch::hardware_processor()) {
        return Err("processor 0 is not the boot processor");
    }
    if (1..cpus.len()).any(|i| cpus[..i].iter().any(|c| c.hw_id == cpus[i].hw_id)) {
        return Err("two processors share a hardware id");
    }
    match info.option("cpus").map(str::parse::<usize>) {
        Some(Ok(expected)) if expected == cpus.len() => Ok(cpus.len()),
        Some(Ok(_)) => Err("processor count differs from cpus= on the command line"),
        Some(Err(_)) => Err("cpus= on the command line is not a number"),
        None => Ok(cpus.len()),
    }
}

/// Verify direct-map RO+NX protection across kernel `.text`/`.rodata`,
/// `BootInfo`, UEFI memory map, boot modules, wiped boot entropy, `ZERO_FRAME`,
/// and runtime RO/RW toggling on a freshly allocated frame.
fn direct_ro_nx_test(info: &BootInfo) -> Result<(), &'static str> {
    use crate::memory::{OwnedFrame, Pa, map, phys_to_virt};
    static RODATA_ANCHOR: [u8; 8] = *b"NK_RONX!";
    let expect_ro_nx = |va: u64, label: &'static str| -> Result<(), &'static str> {
        let (_, prot) = map::lookup_prot(va).ok_or(label)?;
        if prot.write || prot.exec {
            return Err(label);
        }
        Ok(())
    };
    let expect_rw_nx = |va: u64, label: &'static str| -> Result<(), &'static str> {
        let (_, prot) = map::lookup_prot(va).ok_or(label)?;
        if !prot.write || prot.exec {
            return Err(label);
        }
        Ok(())
    };

    // 1. Kernel `.text` direct-map alias is RO+NX.
    let text_pa =
        map::translate((direct_ro_nx_test as fn(&BootInfo) -> _) as *const () as usize as u64)
            .ok_or("kernel text is not mapped")?;
    expect_ro_nx(
        phys_to_virt(text_pa.page_floor()) as u64,
        "kernel text direct-map alias is writable or executable",
    )?;

    // 2. Kernel `.rodata` direct-map alias is RO+NX.
    let rodata_pa = map::translate(core::ptr::from_ref(&RODATA_ANCHOR).addr() as u64)
        .ok_or("rodata not mapped")?;
    expect_ro_nx(
        phys_to_virt(rodata_pa.page_floor()) as u64,
        "kernel rodata direct-map alias is writable or executable",
    )?;

    // 3. `BootInfo`, UEFI memory map, and every boot module are RO+NX.
    expect_ro_nx(
        core::ptr::from_ref(info).addr() as u64,
        "BootInfo direct-map alias is writable or executable",
    )?;
    if info.mmap_phys != 0 {
        expect_ro_nx(
            phys_to_virt(Pa::new(info.mmap_phys).page_floor()) as u64,
            "BootInfo mmap direct-map alias is writable or executable",
        )?;
    }
    for module in info.modules() {
        if module.size == 0 {
            continue;
        }
        let first = Pa::new(module.phys);
        let last = Pa::new(module.phys + module.size - 1).page_floor();
        expect_ro_nx(
            phys_to_virt(first) as u64,
            "boot module first page is writable or executable",
        )?;
        expect_ro_nx(
            phys_to_virt(last) as u64,
            "boot module last page is writable or executable",
        )?;
    }

    // 4. Wiped boot entropy block (if provided by loader) is RO+NX.
    if info.entropy != 0 {
        expect_ro_nx(
            phys_to_virt(Pa::new(info.entropy).page_floor()) as u64,
            "wiped boot entropy page is writable or executable",
        )?;
    }

    // 5. Loader `ZERO_FRAME` is RO+NX.
    let zero_pa = crate::testhooks::zero_frame_pa();
    expect_ro_nx(
        phys_to_virt(zero_pa) as u64,
        "loader ZERO_FRAME direct-map alias is writable or executable",
    )?;

    // 6. Fresh RAM frame starts RW+NX, toggles to RO+NX, and restores to RW+NX.
    let frame = OwnedFrame::alloc().ok_or("no frames for direct-map toggle test")?;
    let pa = frame.pa();
    let va = phys_to_virt(pa) as u64;
    expect_rw_nx(va, "fresh frame direct-map alias is not RW+NX")?;
    map::set_direct_writable_range(pa, 1, false)
        .map_err(|_| "set_direct_writable_range(RO) failed")?;
    expect_ro_nx(va, "frame direct-map alias did not become RO+NX")?;
    map::set_direct_writable_range(pa, 1, true)
        .map_err(|_| "set_direct_writable_range(RW) failed")?;
    expect_rw_nx(va, "frame direct-map alias did not restore to RW+NX")?;
    Ok(())
}

/// This file's test groups, in the order they run.
pub(super) static GROUPS: &[&Group] = &[&GROUP];
