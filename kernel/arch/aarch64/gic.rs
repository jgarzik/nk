//! The GIC, version 3: arm64's interrupt controller.
//!
//! The IRQL is enforced by the GIC's priority mask. Every interrupt NK
//! enables gets a priority derived from the IRQL it runs at, and the mask
//! register holds back every interrupt whose priority is not more urgent
//! than the current IRQL's. Lower numbers are more urgent, so IRQL `n`
//! is priority `0xF0 - 0x10 * n` and the mask for IRQL `n` is that same
//! number: interrupts of IRQL `n` and below are then held back.
//!
//! The distributor (shared) and a redistributor per processor are memory
//! mapped; the processor's own interface is system registers.

use crate::hal::platform::{self, MAX_CPUS};
use crate::ke::interrupt;
use crate::ke::irql::HIGH_LEVEL;
use crate::mm;
use core::arch::asm;
use core::sync::atomic::{AtomicU8, AtomicU32, Ordering};
use nk_hal::arm::{
    acknowledged, distributor_lines, level_of, priority, redistributor_affinity, sgi,
};
use nk_ke::BootOnce;

#[cfg(feature = "selftest")]
/// `(interrupt id, IRQL)` pairs the interrupt self-test uses: software
/// generated interrupts this processor sends itself.
pub const TEST_LOW: (u32, u8) = (5, 5);
#[cfg(feature = "selftest")]
pub const TEST_HIGH: (u32, u8) = (7, 7);
#[cfg(feature = "selftest")]
pub const TEST_STRAY: (u32, u8) = (6, 6);

/// Interrupt ids below this are private to each processor (software
/// generated 0-15, private peripheral 16-31).
const PRIVATE: u32 = 32;
/// The software-generated interrupt that stops a processor for good.
const STOP: u32 = 2;

// Distributor.
const GICD_CTLR: usize = 0x0;
const GICD_TYPER: usize = 0x4;
const GICD_ICENABLER: usize = 0x180;
const GICD_CTLR_ARE_NS: u32 = 1 << 4;
const GICD_CTLR_GROUP1NS: u32 = 1 << 1;
const GICD_CTLR_RWP: u32 = 1 << 31;

/// Wait for GIC distributor register writes (`GICD_ICENABLER`, `GICD_CTLR`) to
/// propagate globally per GICv3 Architecture Specification §12.9.4.
pub(super) fn wait_distributor_rwp(distributor: u64) {
    let mut tries = 0u32;
    while read32(distributor, GICD_CTLR) & GICD_CTLR_RWP != 0 {
        tries += 1;
        if tries > 1_000_000 {
            break;
        }
        core::hint::spin_loop();
    }
}
// Redistributor: a control frame, then the frame for private interrupts.
const GICR_TYPER: usize = 0x8;
const GICR_WAKER: usize = 0x14;
const GICR_FRAME: usize = 0x1_0000;
const GICR_STRIDE: u64 = 0x2_0000;
const SGI_IGROUPR0: usize = GICR_FRAME + 0x80;
const SGI_ISENABLER0: usize = GICR_FRAME + 0x100;
const SGI_ICENABLER0: usize = GICR_FRAME + 0x180;
const SGI_IPRIORITYR: usize = GICR_FRAME + 0x400;

/// Each processor's redistributor, in the direct map.
static REDISTRIBUTORS: [BootOnce<u64>; MAX_CPUS] = [const { BootOnce::new() }; MAX_CPUS];
/// The private interrupts NK has enabled; each processor enables them.
// ATOMIC(protocol(Lock-Free Publication and Claims)): private interrupt enable mask published for AP bring-up and interrupt registration
static ENABLED: AtomicU32 = AtomicU32::new(0);
/// IRQL of each interrupt that has been enabled, by interrupt id.
// ATOMIC(protocol(Lock-Free Publication and Claims)): per-INTID IRQL lookup table published before enabling delivery and read lock-free in ISR
static LEVELS: [AtomicU8; INTERRUPTS] = [const { AtomicU8::new(0) }; INTERRUPTS];
/// Interrupt ids from here up are not interrupts.
const INTERRUPTS: usize = 1020;

/// The distributor, in the direct map, and how many interrupts it has.
#[derive(Clone, Copy)]
struct Distributor {
    base: u64,
    lines: u32,
}

static DISTRIBUTOR: BootOnce<Distributor> = BootOnce::new();

/// The distributor's registers.
pub(super) fn distributor() -> u64 {
    DISTRIBUTOR.get().base
}

/// How many interrupt ids the distributor has, private ones included.
pub(super) fn lines() -> u32 {
    DISTRIBUTOR.get().lines
}

pub(super) fn read32(base: u64, offset: usize) -> u32 {
    // SAFETY: `base` is a GIC register frame in the direct map; device
    // registers are read with volatile accesses.
    unsafe { ((base as usize + offset) as *const u32).read_volatile() }
}

pub(super) fn write32(base: u64, offset: usize, value: u32) {
    // SAFETY: as `read32`.
    unsafe { ((base as usize + offset) as *mut u32).write_volatile(value) }
}

/// The affinity fields of this processor's `MPIDR_EL1`, packed as the
/// redistributor's type register packs them.
fn affinity() -> u32 {
    redistributor_affinity(super::platform::current_cpu_id())
}

/// Find this processor's redistributor by its affinity. Never by
/// position: firmware need not list them in processor order.
fn find_redistributor() -> Option<u64> {
    let me = affinity();
    for region in platform::get().controllers.redistributors() {
        let mut frame = region.address;
        while frame + GICR_STRIDE <= region.address + region.length {
            let base = mm::phys_to_virt(frame) as u64;
            if read32(base, GICR_TYPER + 4) == me {
                return Some(base);
            }
            // Bit 4 of the type register marks the last frame of a region.
            if read32(base, GICR_TYPER) & 1 << 4 != 0 {
                break;
            }
            frame += GICR_STRIDE;
        }
    }
    None
}

/// Set the priority mask for IRQL `level`. Not `nomem`, as x86-64's
/// IRQL write is not: memory accesses stay on their side of the change.
pub fn set_mask(level: u8) {
    // SAFETY: writing the priority mask only changes which interrupts
    // this processor accepts; `dsb sy` guarantees Redistributor visibility
    // when lowering IRQL (ARM GICv3 §12.1.6).
    unsafe {
        asm!(
            "msr icc_pmr_el1, {}",
            "dsb sy",
            "isb",
            in(reg) u64::from(priority(level)),
            options(nostack)
        );
    }
}

/// The IRQL the priority mask stands for.
pub fn mask_level() -> u8 {
    let mask: u64;
    // SAFETY: reading the priority mask has no side effects.
    unsafe { asm!("mrs {}, icc_pmr_el1", out(reg) mask, options(nomem, nostack)) };
    level_of(mask as u8)
}

/// Turn on the system-register interface to the GIC. Needed before the
/// priority mask can be written, which the first lock does.
pub fn enable_system_registers() {
    // SAFETY: SRE (bit 0) selects the system-register interface that
    // GICv3 requires; bits 1 and 2 disable the legacy bypasses.
    unsafe { asm!("msr icc_sre_el1, {}", "isb", in(reg) 7u64, options(nomem, nostack)) };
}

/// Bring up the distributor and this processor's redistributor and
/// interface, with nothing enabled but what NK asks for.
pub fn init() -> Result<(), &'static str> {
    let controllers = &platform::get().controllers;
    if controllers.distributor == 0 {
        return Err("the MADT names no GIC distributor");
    }
    let distributor = mm::phys_to_virt(controllers.distributor) as u64;
    // Firmware may have left device interrupts enabled; nothing here
    // handles them yet.
    let lines = distributor_lines(read32(distributor, GICD_TYPER)).min(INTERRUPTS as u32);
    DISTRIBUTOR.init(Distributor {
        base: distributor,
        lines,
    });
    for word in 1..lines.div_ceil(32) {
        write32(distributor, GICD_ICENABLER + 4 * word as usize, u32::MAX);
    }
    write32(
        distributor,
        GICD_CTLR,
        GICD_CTLR_ARE_NS | GICD_CTLR_GROUP1NS,
    );

    // Urgent enough to interrupt anything that has not masked interrupts.
    LEVELS[STOP as usize].store(HIGH_LEVEL, Ordering::Release);
    ENABLED.fetch_or(1 << STOP, Ordering::AcqRel);
    init_cpu(0)?;
    kprintln!("hal: GICv3, redistributor for affinity {:#x}", affinity());
    Ok(())
}

/// Bring up the redistributor and interface of the processor running
/// this code, which is processor `number`.
pub fn init_cpu(number: usize) -> Result<(), &'static str> {
    let redistributor = find_redistributor().ok_or("no GIC redistributor for a processor")?;
    // Wake the redistributor: clear ProcessorSleep, wait for
    // ChildrenAsleep to clear.
    write32(
        redistributor,
        GICR_WAKER,
        read32(redistributor, GICR_WAKER) & !(1 << 1),
    );
    let mut tries = 0;
    while read32(redistributor, GICR_WAKER) & 1 << 2 != 0 {
        tries += 1;
        if tries > 1_000_000 {
            return Err("the GIC redistributor did not wake");
        }
        core::hint::spin_loop();
    }
    // Private interrupts: all disabled (firmware's timer among them), all
    // in group 1, the group this interface takes as ordinary interrupts.
    write32(redistributor, SGI_ICENABLER0, u32::MAX);
    write32(redistributor, SGI_IGROUPR0, u32::MAX);

    // SAFETY: programming this processor's GIC interface: finest
    // priority grouping, group 1 enabled.
    unsafe {
        asm!(
            "msr icc_bpr1_el1, xzr",
            "msr icc_igrpen1_el1, {one}",
            "isb",
            one = in(reg) 1u64,
            options(nomem, nostack),
        );
    }
    // The mask must be able to tell every IRQL apart: write the mask for
    // the lowest level and see that it sticks.
    set_mask(0);
    let mask: u64;
    // SAFETY: reading the priority mask has no side effects.
    unsafe { asm!("mrs {}, icc_pmr_el1", out(reg) mask, options(nomem, nostack)) };
    if mask != u64::from(priority(0)) {
        return Err("the GIC implements too few priority levels for 16 IRQLs");
    }
    set_mask(super::cpu::irql());
    // Publish this CPU's redistributor before reading `ENABLED` (Dekker pair
    // with `interrupt_enable`), so a private interrupt enabled concurrently
    // with AP bring-up is enabled either by `interrupt_enable` or below.
    REDISTRIBUTORS[number].init(redistributor);
    // SeqCst: pairs with `interrupt_enable` (`ENABLED.fetch_or` -> fence -> walk `REDISTRIBUTORS`).
    core::sync::atomic::fence(Ordering::SeqCst);
    // What NK enabled before or concurrently with this processor publishing.
    let enabled = ENABLED.load(Ordering::Acquire);
    for vector in (0..PRIVATE).filter(|v| enabled & 1 << v != 0) {
        enable_on(redistributor, vector);
    }
    Ok(())
}

/// Enable private interrupt `vector` in one processor's redistributor,
/// at the level recorded for it.
fn enable_on(redistributor: u64, vector: u32) {
    let level = LEVELS[vector as usize].load(Ordering::Acquire);
    // One priority byte per interrupt.
    // SAFETY: a byte register of a redistributor.
    unsafe {
        ((redistributor as usize + SGI_IPRIORITYR + vector as usize) as *mut u8)
            .write_volatile(priority(level));
    }
    // Ensure `LEVELS` and handler stores are visible before enabling delivery.
    // SAFETY: memory barrier only.
    unsafe { asm!("dsb ishst", options(nostack)) };
    write32(redistributor, SGI_ISENABLER0, 1 << vector);
}

/// Have interrupt `vector` run at IRQL `level`. A private interrupt is
/// enabled, on every processor running and every one started later; a
/// device's line is enabled by `line_enable`, once routed.
pub fn interrupt_enable(vector: u32, level: u8) {
    LEVELS[vector as usize].store(level, Ordering::Release);
    if vector >= PRIVATE {
        return;
    }
    ENABLED.fetch_or(1 << vector, Ordering::AcqRel);
    // SeqCst: pairs with `init_cpu` (`REDISTRIBUTORS.init` -> fence -> load `ENABLED`).
    core::sync::atomic::fence(Ordering::SeqCst);
    for redistributor in &REDISTRIBUTORS {
        if let Some(&base) = redistributor.try_get() {
            enable_on(base, vector);
        }
    }
}

/// Send software-generated interrupt `vector` to the processor with
/// MPIDR affinity `id`. What this processor wrote before (the request
/// the target is to act on) is made visible to the target first
/// (`dsb ish`): the register write that raises the interrupt is not a
/// memory access, and nothing else orders the two. Not `nomem`, so the
/// compiler keeps those writes before it too.
fn send(id: u64, vector: u32) {
    let value = sgi(id, vector).expect("SGI vector must be 0..=15");
    // SAFETY: a barrier, then generating an interrupt for a processor.
    unsafe { asm!("dsb ish", "msr icc_sgi1r_el1, {}", "isb", in(reg) value, options(nostack)) };
}

/// Send software-generated interrupt `vector` to this processor.
pub fn self_interrupt(vector: u32) {
    // Mask interrupts so the thread cannot migrate between reading `MPIDR_EL1`
    // and writing `ICC_SGI1R_EL1`.
    let saved = super::interrupts_off();
    send(super::platform::current_cpu_id(), vector);
    super::interrupts_restore(saved);
}

/// Send software-generated interrupt `vector` to processor `number`.
pub fn send_interrupt(number: usize, vector: u32) {
    send(platform::get().cpus()[number].hw_id, vector);
}

/// Send every other running processor the interrupt that stops it. One
/// that has interrupts masked altogether does not take it.
pub fn stop_others() {
    let me = super::platform::current_cpu_id();
    for cpu in platform::get().cpus().iter().filter(|c| c.hw_id != me) {
        send(cpu.hw_id, STOP);
    }
}

/// An interrupt exception arrived. Called from the trap handler with
/// interrupts disabled.
pub fn interrupt() {
    let id: u64;
    // SAFETY: acknowledging takes the most urgent pending interrupt.
    // Omit `nomem` and follow with `dsb sy; isb` so subsequent loads of
    // `LEVELS` and interrupt handler tables are ordered after acknowledge.
    unsafe { asm!("mrs {}, icc_iar1_el1", "dsb sy", "isb", out(reg) id, options(nostack)) };
    let Some(vector) = acknowledged(id) else {
        return;
    };
    if vector == STOP && crate::kd::stopping() {
        // Another processor is stopping the system and said so.
        crate::kd::note_stopped();
        super::halt();
    }
    let level = LEVELS
        .get(vector as usize)
        .map_or(0, |l| l.load(Ordering::Acquire));
    interrupt::dispatch(vector, level, || {
        // SAFETY: ends the interrupt acknowledged above. `dsb sy` (and
        // omitting `nomem`) orders any prior Device MMIO writes that
        // deasserted a level-triggered IRQ line before signaling EOI.
        unsafe { asm!("dsb sy", "msr icc_eoir1_el1, {}", "isb", in(reg) id, options(nostack)) };
    });
}

pub fn enable_interrupts() {
    // SAFETY: the vectors and the GIC are set up; interrupts above the
    // current IRQL may now arrive. Not `nomem`: acts as compiler barrier.
    unsafe { asm!("msr daifclr, #2", options(nostack)) };
}

pub fn disable_interrupts() {
    // SAFETY: masks interrupts. Not `nomem`: acts as compiler barrier so
    // critical-section accesses stay inside the masked region.
    unsafe { asm!("msr daifset, #2", options(nostack)) };
}

/// Whether interrupts (IRQ) are enabled on this processor.
pub fn interrupts_enabled() -> bool {
    let daif: u64;
    // SAFETY: reads the mask bits.
    unsafe { asm!("mrs {}, daif", out(reg) daif, options(nomem, nostack)) };
    daif & (1 << 7) == 0
}

/// Mask interrupts (IRQ and FIQ) on this processor and return the mask
/// bits as they were, for [`interrupts_restore`]. Not `nomem`: what is
/// done with them off stays between the two.
pub fn interrupts_off() -> u64 {
    let daif: u64;
    // SAFETY: reads the mask bits, then masks interrupts.
    unsafe { asm!("mrs {}, daif", "msr daifset, #3", out(reg) daif, options(nostack)) };
    daif
}

/// Undo [`interrupts_off`]: put the mask bits back as they were.
pub fn interrupts_restore(daif: u64) {
    // SAFETY: the value `interrupts_off` read on this processor.
    unsafe { asm!("msr daif, {}", in(reg) daif, options(nostack)) };
}
