//! arm64: firmware's identity map stays in TTBR0; the loader builds the
//! kernel half and installs it in TTBR1.
//!
//! Firmware runs with the MMU on. Turning it off to start clean would mean
//! flushing caches by hand, and changing `MAIR_EL1` under live firmware
//! mappings would break them. So the loader keeps firmware's attribute
//! register and looks up which indices mean "normal" and "device" memory.

use nk_lib::bootinfo::{BootInfo, Serial};
use nk_lib::memory::Pa;
use nk_lib::memory::pt::{self, MairError};

pub(crate) const NAME: &str = "aarch64";
pub(crate) const MACHINE: u16 = nk_lib::pe::MACHINE_ARM64;

pub(crate) type PtArch = pt::Aarch64;

/// QEMU `virt` PL011, used only if firmware has no SPCR table.
pub(crate) const DEFAULT_SERIAL: Serial = Serial::new(Serial::MMIO_PL011, 0x0900_0000);

/// How far the direct map reaches: all of RAM, and at least the first 4 GiB
/// so low MMIO windows (GIC Distributor/Redistributors, PL011 UART) are
/// covered even on configurations with less than 4 GiB of RAM.
pub(crate) fn map_top(ram_top: u64) -> u64 {
    ram_top.max(4 << 30)
}
pub(crate) const NEEDS_IDENTITY_MAP: bool = false;

pub(crate) fn pt_arch(info: &mut BootInfo) -> Result<PtArch, &'static str> {
    let raw_el: u64;
    // SAFETY: reading `CurrentEL` has no side effects.
    unsafe {
        core::arch::asm!("mrs {}, CurrentEL", out(reg) raw_el);
    }
    let mair: u64 = match raw_el >> 2 {
        1 => {
            let v: u64;
            // SAFETY: at EL1, reading `MAIR_EL1` has no side effects.
            unsafe { core::arch::asm!("mrs {}, mair_el1", out(reg) v) };
            v
        }
        2 => {
            let (hcr, v): (u64, u64);
            // SAFETY: at EL2, reading `HCR_EL2` and `MAIR_EL2` has no side effects.
            unsafe {
                core::arch::asm!("mrs {}, hcr_el2", "mrs {}, mair_el2", out(reg) hcr, out(reg) v);
            }
            if hcr & (1 << 34) != 0 {
                return Err("firmware runs at EL2 with VHE (HCR_EL2.E2H) enabled");
            }
            v
        }
        _ => return Err("firmware is not running at EL1 or EL2"),
    };
    let arch = pt::Aarch64::from_mair(mair).map_err(|e| match e {
        MairError::NoNormal => "MAIR has no write-back normal memory attribute",
        MairError::NoDevice => "MAIR has no device memory attribute",
    })?;
    info.mair_normal = arch.mair_normal;
    info.mair_device = arch.mair_device;
    Ok(arch)
}

/// TCR_EL1 fields for the TTBR1 half: 48-bit addresses (T1SZ=16), 4 KiB
/// granule, write-back cacheable inner-shareable table walks, and clear
/// firmware-left TBI1 (bit 38), HPD1 (bit 42), and E0PD1 (bit 56).
const TCR_T1_MASK: u64 = 0xFFFF_0000 | (1 << 38) | (1 << 42) | (1 << 56);
const TCR_T1: u64 = (16 << 16) | (1 << 24) | (1 << 26) | (3 << 28) | (2 << 30);

/// `SCTLR_EL1` bits cleared on EL1 handoff so firmware cannot leave WXN (19),
/// E0E (24), or EE (25) enabled.
const SCTLR_EL1_CLEAR_MASK: u64 = (1 << 19) | (1 << 24) | (1 << 25);

/// ARMv8 `SCTLR_EL1` RES1 bits (LSMAOE, nTLSMD, SPAN, EIS, TSCXT, EOS).
const SCTLR_EL1_RES1: u64 = 0x30D0_0800;
/// `SCTLR_EL2` enable bits preserved into `SCTLR_EL1` (M | C | I).
const SCTLR_MMU_CACHE_MASK: u64 = (1 << 0) | (1 << 2) | (1 << 12);
/// `SPSR_EL2` value for dropping to EL1h with DAIF masked.
const SPSR_EL1H_MASKED: u64 = 0x3C5;

/// Install the kernel's page tables in TTBR1 and jump to its entry point
/// at EL1 (dropping from EL2 via `eret` when bare-metal firmware boots the
/// loader at EL2, `PORT-5`).
///
/// # Safety
/// Boot services must have been exited. `root` must map `entry` executable
/// and `stack` writable in the high half; `info` is passed to the kernel as
/// its only argument.
pub(crate) unsafe fn enter(root: Pa, entry: u64, stack: u64, info: u64) -> ! {
    let raw_el: u64;
    // SAFETY: reading `CurrentEL` has no side effects.
    unsafe { core::arch::asm!("mrs {}, CurrentEL", out(reg) raw_el) };
    if raw_el >> 2 == 2 {
        // SAFETY: per the contract above. Configure EL1 translation, timer,
        // FP/SIMD, and AArch64 execution state from EL2 (non-VHE) while
        // preserving firmware's live MAIR/TTBR0/MMU+cache settings, then
        // `eret` straight into `entry` at EL1h with `x0 = info` and `sp = stack`.
        unsafe {
            core::arch::asm!(
                "msr daifset, #0xf",
                "mrs x9, mair_el2",
                "msr mair_el1, x9",
                "mrs x9, ttbr0_el2",
                "msr ttbr0_el1, x9",
                "msr ttbr1_el1, x1",
                // Copy T0 fields [15:0] and move PS [18:16] -> IPS [34:32],
                // then install NK's T1 fields [31:16].
                "mrs x9, tcr_el2",
                "and x10, x9, #0xffff",
                "ubfx x11, x9, #16, #3",
                "orr x10, x10, x11, lsl #32",
                "orr x10, x10, x6",
                "msr tcr_el1, x10",
                // Preserve M, C, I from SCTLR_EL2 over SCTLR_EL1 RES1 bits.
                "mrs x9, sctlr_el2",
                "and x9, x9, x7",
                "orr x9, x9, x8",
                "msr sctlr_el1, x9",
                // Enable AArch64 at EL1 (`HCR_EL2.RW = 1`), timer & FP access.
                "mov x9, #(1 << 31)",
                "msr hcr_el2, x9",
                "mov x9, #3",
                "msr cnthctl_el2, x9",
                "msr cntvoff_el2, xzr",
                "msr cptr_el2, xzr",
                "mov x9, #(3 << 20)",
                "msr cpacr_el1, x9",
                // If GICv3 system registers exist (`ID_AA64PFR0_EL1.GIC != 0`),
                // ensure EL1 GICv3 SRE access is enabled before dropping from EL2.
                "mrs x9, id_aa64pfr0_el1",
                "ubfx x9, x9, #24, #4",
                "cbz x9, 2f",
                "mrs x9, S3_4_C12_C9_5",
                "orr x9, x9, #1",
                "orr x9, x9, #8",
                "msr S3_4_C12_C9_5, x9",
                "2:",
                "msr sp_el1, x2",
                "msr elr_el2, x3",
                "msr spsr_el2, x4",
                "isb",
                "tlbi vmalle1",
                "dsb nsh",
                "isb",
                "eret",
                in("x0") info,
                in("x1") root.raw(),
                in("x2") stack,
                in("x3") entry,
                in("x4") SPSR_EL1H_MASKED,
                in("x6") TCR_T1,
                in("x7") SCTLR_MMU_CACHE_MASK,
                in("x8") SCTLR_EL1_RES1,
                options(noreturn),
            )
        }
    }
    // SAFETY: per the contract above. Only the TTBR1 half of TCR changes,
    // so the firmware identity map this code runs from is undisturbed; also
    // ensure FP/SIMD access is enabled for EL0/EL1 (`CPACR_EL1.FPEN = 0b11`)
    // and firmware cannot leave WXN/EE/E0E set in `SCTLR_EL1`.
    unsafe {
        core::arch::asm!(
            "msr daifset, #0xf",
            "msr ttbr1_el1, x1",
            "mrs x9, tcr_el1",
            "bic x9, x9, x5",
            "orr x9, x9, x6",
            "msr tcr_el1, x9",
            "mrs x9, sctlr_el1",
            "bic x9, x9, x7",
            "msr sctlr_el1, x9",
            "mrs x9, cpacr_el1",
            "orr x9, x9, #(3 << 20)",
            "msr cpacr_el1, x9",
            "isb",
            "tlbi vmalle1",
            "dsb nsh",
            "isb",
            "mov sp, x2",
            "br x3",
            in("x0") info,
            in("x1") root.raw(),
            in("x2") stack,
            in("x3") entry,
            in("x5") TCR_T1_MASK,
            in("x6") TCR_T1,
            in("x7") SCTLR_EL1_CLEAR_MASK,
            options(noreturn),
        )
    }
}

/// Write `s` directly to the identity-mapped PL011 UART without UEFI boot
/// services (used by the loader's panic handler after `ExitBootServices`).
pub(crate) fn panic_uart_write(serial: Serial, s: &str) {
    if serial.kind != Serial::MMIO_PL011 || serial.base == 0 || (serial.base & 3) != 0 {
        return;
    }
    let base = serial.base as *mut u32;
    let put = |byte: u8| {
        const FLAGS: usize = 0x18 / 4;
        const TX_FULL: u32 = 1 << 5;
        let flags_reg = base.wrapping_add(FLAGS);
        for _ in 0..100_000u32 {
            // SAFETY: firmware identity-maps the PL011 UART MMIO registers and
            // `FLAGS` is the UARTFR register offset (`0x18`).
            let flags = unsafe { flags_reg.read_volatile() };
            if flags & TX_FULL == 0 {
                // SAFETY: writing one diagnostic byte to PL011 data register.
                unsafe { base.write_volatile(u32::from(byte)) };
                return;
            }
            core::hint::spin_loop();
        }
    };
    for b in s.bytes() {
        if b == b'\n' {
            put(b'\r');
        }
        put(b);
    }
}

/// The virtual counter (`CNTVCT_EL0`), in place of a cycle counter.
pub(crate) fn cycles() -> u64 {
    let count: u64;
    // SAFETY: reading the virtual counter has no side effects.
    unsafe { core::arch::asm!("isb", "mrs {}, cntvct_el0", out(reg) count) };
    count
}

/// The processor's random number generator, as winload draws it on
/// x86-64. NK's arm64 loader draws none (`doc/BOOT.md`, Boot entropy),
/// and the source is reported not present.
pub(crate) fn draw_random<'a>(
    _seed: &'a mut [u8],
    _rdrand: &'a mut [u8],
) -> Result<Option<&'a [u8]>, &'static str> {
    Ok(None)
}
