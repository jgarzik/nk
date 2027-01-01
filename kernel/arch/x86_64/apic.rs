//! The local APIC: this processor's interrupt controller.
//!
//! Windows ties the IRQL to the APIC's task priority: an interrupt's
//! vector, divided by 16, is the IRQL it runs at, and register CR8 (the
//! task priority) holds back every vector whose class is at or below it.
//! NK does the same, so the IRQL is enforced by the hardware, and a
//! driver that writes CR8 itself, as code built with old headers does,
//! gets the masking it expects.
//!
//! Registers are reached through the x2APIC machine-specific registers
//! when the processor has that mode, and through memory otherwise.

use super::{inb, outb};
use crate::hal::platform;
use crate::kcore::interrupt;
use crate::lib::hal::x86::{irql_of_vector, timer_counts, x2apic_msr};
use crate::lib::kcore::BootOnce;
use crate::memory::{self, io::MmioRegion};

/// `(vector, IRQL)` pairs the interrupt self-test uses. The IRQL of a
/// vector is its upper four bits.
pub(crate) const TEST_LOW: (u32, u8) = (0x51, 5);
pub(crate) const TEST_HIGH: (u32, u8) = (0x71, 7);
pub(crate) const TEST_STRAY: (u32, u8) = (0x61, 6);

const SPURIOUS_VECTOR: u32 = 0xFF;
const ERROR_VECTOR: u32 = 0xFE;

// Register offsets in the memory-mapped page; the x2APIC register number
// is the offset divided by 16.
const REG_EOI: usize = 0x0B0;
const REG_SPURIOUS: usize = 0x0F0;
const REG_ERROR_STATUS: usize = 0x280;
const REG_ICR_LOW: usize = 0x300;
const REG_LVT_TIMER: usize = 0x320;
const REG_TIMER_INITIAL: usize = 0x380;
const REG_TIMER_CURRENT: usize = 0x390;
const REG_TIMER_DIVIDE: usize = 0x3E0;
const LVT_PERIODIC: u32 = 1 << 17;
/// Divide the timer's input clock by 16.
const DIVIDE_BY_16: u32 = 0b0011;
const REG_LVT_LINT0: usize = 0x350;
const REG_LVT_LINT1: usize = 0x360;
const REG_LVT_ERROR: usize = 0x370;
const LVT_MASKED: u32 = 1 << 16;
const ICR_SELF: u32 = 1 << 18;
const REG_ICR_HIGH: usize = 0x310;
/// Delivery mode NMI.
const ICR_NMI: u32 = 0x400;
/// Destination shorthand: every processor but the sender.
const ICR_ALL_BUT_SELF: u32 = 3 << 18;
/// Delivery mode INIT, level asserted.
const ICR_INIT: u32 = 0x4500;
/// Delivery mode start-up.
const ICR_STARTUP: u32 = 0x4600;

const MSR_APIC_BASE: u32 = 0x1B;
const APIC_BASE_ENABLE: u64 = 1 << 11;
const APIC_BASE_X2APIC: u64 = 1 << 10;
const MSR_X2APIC_SELF_IPI: u32 = 0x83F;

/// How this machine reaches its local APIC registers: x2APIC MSRs or
/// direct-mapped xAPIC MMIO.
#[derive(Clone, Copy)]
enum Mode {
    X2Apic,
    XApic(MmioRegion<'static, { memory::PAGE_SIZE }>),
}

static MODE: BootOnce<Mode> = BootOnce::new();
/// The APIC timer's counts per second, at the divisor NK uses.
static TIMER_HZ: BootOnce<u64> = BootOnce::new();

pub(super) fn rdmsr(msr: u32) -> u64 {
    let (lo, hi): (u32, u32);
    // SAFETY: only called inside `arch::x86_64` for architectural MSRs this
    // processor implements.
    unsafe {
        core::arch::asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi, options(nomem, nostack));
    }
    u64::from(hi) << 32 | u64::from(lo)
}

pub(super) fn wrmsr(msr: u32, value: u64) {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "wrmsr takes the low 32 bits of the 64-bit MSR value in EAX"
    )]
    let lo = value as u32;
    // SAFETY: as `rdmsr`; values written are valid for the target MSR.
    unsafe {
        core::arch::asm!(
            "wrmsr",
            in("ecx") msr,
            in("eax") lo,
            in("edx") (value >> 32) as u32,
            // Not `nomem`: MSR writes act as a compiler barrier.
            options(nostack),
        );
    }
}

/// Write an x2APIC IPI-triggering MSR (`ICR` / `SELF_IPI`).
///
/// Per Intel SDM Vol. 3A §10.12.3, `WRMSR` to x2APIC MSRs (`0x802..=0x83F`)
/// is non-serializing and is NOT hardware-ordered after prior normal stores.
/// Emit `mfence; lfence` so remote CPUs receiving the IPI observe all stores
/// published before this call (e.g. `ke::ipi` payloads, TLB/PTE updates).
fn wrmsr_ordered(msr: u32, value: u64) {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "wrmsr takes the low 32 bits of the 64-bit MSR value in EAX"
    )]
    let lo = value as u32;
    // SAFETY: `mfence; lfence` orders prior normal stores before the x2APIC
    // `wrmsr`; `msr` and `value` are valid x2APIC ICR/SELF_IPI operands.
    unsafe {
        core::arch::asm!(
            "mfence",
            "lfence",
            "wrmsr",
            in("ecx") msr,
            in("eax") lo,
            in("edx") (value >> 32) as u32,
            options(nostack),
        );
    }
}

#[inline(always)]
fn read<const REG: usize>() -> u32 {
    const { assert!(REG <= u32::MAX as usize) };
    match *MODE.get() {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "x2APIC general registers are 32-bit values in the low half of the 64-bit MSR; REG asserted <= u32::MAX"
        )]
        Mode::X2Apic => rdmsr(x2apic_msr(REG as u32)) as u32,
        Mode::XApic(mmio) => mmio.read_u32::<REG>(),
    }
}

#[inline(always)]
fn write<const REG: usize>(value: u32) {
    const { assert!(REG <= u32::MAX as usize) };
    match *MODE.get() {
        #[expect(clippy::cast_possible_truncation, reason = "REG asserted <= u32::MAX")]
        Mode::X2Apic => wrmsr(x2apic_msr(REG as u32), u64::from(value)),
        Mode::XApic(mmio) => mmio.write_u32::<REG>(value),
    }
}

/// Bring up this processor's local APIC with every source masked except
/// the ones NK asks for, and silence the legacy controllers.
pub(crate) fn init() -> Result<(), &'static str> {
    let platform = platform::get();
    // The two 8259 controllers: mask every line. Their interrupts would
    // arrive on vectors that mean something else.
    outb(0x21, 0xFF);
    outb(0xA1, 0xFF);
    crate::hal::interrupt::init_line_controller();

    let lapic_va = memory::phys_to_virt(memory::Pa::new(platform.controllers.local_apic));
    let leaf1 = core::arch::x86_64::__cpuid_count(1, 0);
    let has_x2apic = leaf1.ecx & (1 << 21) != 0;
    let hypervisor = leaf1.ecx & (1 << 31) != 0;
    let bios_x2apic = rdmsr(MSR_APIC_BASE) & APIC_BASE_X2APIC != 0;
    let needs_x2apic = platform.cpus().iter().any(|c| c.hw_id >= 255);
    // On bare metal without DMAR/interrupt-remapping, stay in xAPIC unless
    // firmware already enabled x2APIC or an APIC ID >= 255 requires it.
    let use_x2apic = has_x2apic && (bios_x2apic || hypervisor || needs_x2apic);
    MODE.init(if use_x2apic {
        Mode::X2Apic
    } else {
        // SAFETY: `local_apic` is the MADT local APIC 4 KiB MMIO page in the
        // permanent direct map.
        let mmio = unsafe { MmioRegion::<{ memory::PAGE_SIZE }>::new(lapic_va) }
            .ok_or("invalid local APIC MMIO address")?;
        Mode::XApic(mmio)
    });
    init_cpu();
    kprintln!(
        "hal: local APIC in {} mode",
        if use_x2apic { "x2APIC" } else { "xAPIC" }
    );
    // Drain a byte from the keyboard controller's output, if any, so a
    // pending legacy interrupt does not sit asserted.
    let _ = inb(0x60);
    Ok(())
}

/// True if the local APIC was initialized in x2APIC mode (used by VT-d to
/// program `IRTA_REG.EIME` and 32-bit IRTE destination IDs).
pub(super) fn is_x2apic() -> bool {
    matches!(*MODE.get(), Mode::X2Apic)
}

/// Bring up the local APIC of the processor running this code.
pub(super) fn init_cpu() {
    let mut base = rdmsr(MSR_APIC_BASE) | APIC_BASE_ENABLE;
    if matches!(*MODE.get(), Mode::X2Apic) {
        base |= APIC_BASE_X2APIC;
    }
    wrmsr(MSR_APIC_BASE, base);
    write::<REG_LVT_TIMER>(LVT_MASKED);
    write::<REG_LVT_LINT0>(LVT_MASKED);
    write::<REG_LVT_LINT1>(LVT_MASKED);
    write::<REG_LVT_ERROR>(ERROR_VECTOR);
    write::<REG_ERROR_STATUS>(0);
    // Software-enable the APIC and name the spurious vector.
    write::<REG_SPURIOUS>(1 << 8 | SPURIOUS_VECTOR);
    // Acknowledge anything firmware left in service.
    write::<REG_EOI>(0);
}

/// Send an interprocessor interrupt command to the processor with local
/// APIC id `target`.
///
/// In xAPIC mode the ICR is written as two 32-bit registers: the
/// destination in `REG_ICR_HIGH`, then the command in `REG_ICR_LOW`
/// which starts delivery. Mask interrupts across both writes and the
/// delivery-status wait so an interrupt handler that sends an IPI (for
/// example `KeInsertQueueDpc`) cannot land between them and overwrite
/// `REG_ICR_HIGH`.
fn command(target: u32, command: u32) {
    if matches!(*MODE.get(), Mode::X2Apic) {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "REG_ICR_LOW (0x300) fits in u32"
        )]
        wrmsr_ordered(
            x2apic_msr(REG_ICR_LOW as u32),
            u64::from(target) << 32 | u64::from(command),
        );
    } else {
        let _irq = crate::arch::InterruptsOff::new();
        // Bit 12: the previous command is still being sent.
        while read::<REG_ICR_LOW>() & 1 << 12 != 0 {
            core::hint::spin_loop();
        }
        write::<REG_ICR_HIGH>(target << 24);
        write::<REG_ICR_LOW>(command);
        while read::<REG_ICR_LOW>() & 1 << 12 != 0 {
            core::hint::spin_loop();
        }
    }
}

/// Reset the processor `target`: the first step of starting it.
pub(super) fn send_init(target: u32) {
    command(target, ICR_INIT);
}

/// Start the processor `target` in real mode at physical page `page`.
pub(super) fn send_startup(target: u32, page: u32) {
    command(target, ICR_STARTUP | page);
}

/// Interrupt the processor `target` on `vector`.
pub(super) fn send_interrupt(target: u32, vector: u32) {
    command(target, vector);
}

/// Broadcast `vector` to every other processor via `ICR_ALL_BUT_SELF`.
pub(super) fn send_interrupt_others(vector: u32) {
    command(0, ICR_ALL_BUT_SELF | vector);
}

/// Send every other processor a non-maskable interrupt.
pub(super) fn send_nmi_to_others() {
    command(0, ICR_ALL_BUT_SELF | ICR_NMI);
}

/// Nothing to do: a vector's IRQL is its upper four bits, and a local
/// vector needs no enabling.
pub(crate) fn interrupt_enable(vector: u32, level: u8) {
    assert!(
        irql_of_vector(vector) == level,
        "vector {vector:#x} is not at IRQL {level}"
    );
}

/// Ask this processor's APIC to interrupt it on `vector`.
pub(crate) fn self_interrupt(vector: u32) {
    if matches!(*MODE.get(), Mode::X2Apic) {
        wrmsr_ordered(MSR_X2APIC_SELF_IPI, u64::from(vector));
    } else {
        let _irq = crate::arch::InterruptsOff::new();
        while read::<REG_ICR_LOW>() & 1 << 12 != 0 {
            core::hint::spin_loop();
        }
        write::<REG_ICR_LOW>(ICR_SELF | vector);
        while read::<REG_ICR_LOW>() & 1 << 12 != 0 {
            core::hint::spin_loop();
        }
    }
}

/// An interrupt arrived on `vector` (32 or above, or the APC vector).
/// Called from the trap handler with interrupts disabled.
pub(super) fn interrupt(vector: u32) {
    if vector == SPURIOUS_VECTOR {
        // The APIC withdrew the interrupt; there is nothing to finish.
        return;
    }
    if vector == ERROR_VECTOR {
        write::<REG_ERROR_STATUS>(0);
        kprintln!(
            "hal: local APIC error, status {:#x}",
            read::<REG_ERROR_STATUS>()
        );
        write::<REG_EOI>(0);
        return;
    }
    interrupt::dispatch(vector, irql_of_vector(vector), || write::<REG_EOI>(0));
}

/// Unmask local processor interrupts (`sti`).
///
/// # Safety
/// The caller must not be inside a critical section or holding any guard
/// (such as `InterruptsOff` or a `PerCpu` exclusive borrow) whose soundness
/// requires local interrupts to remain masked, and the IDT/APIC must be
/// initialized.
pub(crate) unsafe fn enable_interrupts() {
    // SAFETY: per caller contract; not `nomem` so `sti` acts as a compiler barrier.
    unsafe { core::arch::asm!("sti", options(nostack)) };
}

pub(crate) fn disable_interrupts() {
    // SAFETY: masks interrupts. Not `nomem`: acts as compiler barrier so
    // critical-section accesses stay inside the masked region.
    unsafe { core::arch::asm!("cli", options(nostack)) };
}

/// Mask interrupts on this processor and return whether they were on,
/// for `arch::interrupts_off`.
pub(in crate::arch) fn interrupts_off_raw() -> bool {
    let flags: u64;
    // SAFETY: reads RFLAGS through the stack, then masks interrupts.
    unsafe { core::arch::asm!("pushfq", "pop {}", "cli", out(reg) flags) };
    flags & (1 << 9) != 0
}

/// Undo `interrupts_off_raw`: unmask interrupts only if the witnessed
/// `IrqMask` observed them enabled.
pub(in crate::arch) fn interrupts_restore_raw(were_on: bool) {
    if were_on {
        // SAFETY: interrupts were on before the matching `interrupts_off`.
        unsafe { core::arch::asm!("sti", options(nostack)) };
    }
}

/// Run `f` with local hardware interrupts enabled, restoring the prior mask
/// state on exit.
pub(in crate::arch) fn with_interrupts_enabled_raw<R>(f: impl FnOnce() -> R) -> R {
    let saved = interrupts_off_raw();
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            disable_interrupts();
            interrupts_restore_raw(self.0);
        }
    }
    let _restore = Restore(saved);
    // SAFETY: caller (`suspend::answer_waiting`) guarantees no spinlock or
    // interrupt-masked critical section is live above `f`.
    unsafe { enable_interrupts() };
    f()
}

/// Start the timer counting down from its maximum, with its interrupt
/// masked: the first half of measuring its rate.
pub(super) fn timer_count_down() {
    write::<REG_TIMER_DIVIDE>(DIVIDE_BY_16);
    write::<REG_LVT_TIMER>(LVT_MASKED);
    write::<REG_TIMER_INITIAL>(u32::MAX);
}

/// How far the timer has counted since `timer_count_down`.
pub(super) fn timer_elapsed() -> u32 {
    u32::MAX - read::<REG_TIMER_CURRENT>()
}

/// Record the timer's measured rate, in counts per second.
pub(super) fn set_timer_rate(hz: u64) {
    TIMER_HZ.init(hz);
}

/// Interrupt on `vector` every `period` ticks of a counter that runs at
/// `frequency` ticks per second.
pub(super) fn timer_periodic(vector: u32, period: u64, frequency: u64) {
    let counts = timer_counts(period, *TIMER_HZ.get(), frequency);
    write::<REG_TIMER_DIVIDE>(DIVIDE_BY_16);
    write::<REG_LVT_TIMER>(LVT_PERIODIC | vector);
    write::<REG_TIMER_INITIAL>(counts);
}
