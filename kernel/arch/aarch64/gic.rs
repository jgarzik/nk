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

use crate::hal::platform;
use crate::kcore::interrupt;
use crate::kcore::irql::HIGH_LEVEL;
use crate::lib::hal::arm::{
    acknowledged, distributor_lines, level_of, priority, redistributor_affinity, sgi,
};
use crate::lib::kcore::BootOnce;
use crate::memory::{self, io::Mmio};
use core::arch::asm;
use core::sync::atomic::{AtomicU8, Ordering};

#[cfg(feature = "selftest")]
/// `(interrupt id, IRQL)` pairs the interrupt self-test uses: software
/// generated interrupts this processor sends itself.
pub(crate) const TEST_LOW: (u32, u8) = (5, 5);
#[cfg(feature = "selftest")]
pub(crate) const TEST_HIGH: (u32, u8) = (7, 7);
#[cfg(feature = "selftest")]
pub(crate) const TEST_STRAY: (u32, u8) = (6, 6);

/// Interrupt ids below this are private to each processor (software
/// generated 0-15, private peripheral 16-31).
const PRIVATE: u32 = 32;
/// The software-generated interrupt that stops a processor for good.
const STOP: u32 = 2;

// Distributor (64 KiB GICv3 distributor register frame).
const GICD_FRAME_SIZE: usize = 0x1_0000;
const GICD_CTLR: usize = 0x0;
const GICD_TYPER: usize = 0x4;
const GICD_ICENABLER: usize = 0x180;
const GICD_CTLR_ARE_NS: u32 = 1 << 4;
const GICD_CTLR_GROUP1NS: u32 = 1 << 1;
const GICD_CTLR_RWP: u32 = 1 << 31;

/// Wait for GIC distributor register writes (`GICD_ICENABLER`, `GICD_CTLR`) to
/// propagate globally per GICv3 Architecture Specification §12.9.4.
pub(super) fn wait_distributor_rwp(distributor: Mmio<'_>) {
    let mut tries = 0u32;
    while distributor.read32(GICD_CTLR) & GICD_CTLR_RWP != 0 {
        tries += 1;
        if tries > 1_000_000 {
            break;
        }
        core::hint::spin_loop();
    }
}
// Redistributor: a control frame, then the frame for private interrupts.
const GICR_CTLR: usize = 0x0;
const GICR_CTLR_RWP: u32 = 1 << 3;
const GICR_TYPER: usize = 0x8;

fn wait_redistributor_rwp(redistributor: Mmio<'_>) {
    let mut tries = 0u32;
    while redistributor.read32(GICR_CTLR) & GICR_CTLR_RWP != 0 {
        tries += 1;
        if tries > 1_000_000 {
            break;
        }
        core::hint::spin_loop();
    }
}
const GICR_WAKER: usize = 0x14;
const GICR_FRAME: usize = 0x1_0000;
const GICR_STRIDE: u64 = 0x2_0000;
const SGI_IGROUPR0: usize = GICR_FRAME + 0x80;
const SGI_ISENABLER0: usize = GICR_FRAME + 0x100;
const SGI_ICENABLER0: usize = GICR_FRAME + 0x180;
const SGI_IPRIORITYR: usize = GICR_FRAME + 0x400;

/// Private-interrupt state shared between AP bring-up (`init_cpu`) and
/// `interrupt_enable`, serialized by [`PRIVATE_STATE`] (`Rank::GicPrivate`)
/// so a private interrupt enabled concurrently with an AP starting is never
/// missed on that AP.
struct PrivateState {
    enabled: u32,
    redistributors: alloc::vec::Vec<Option<Mmio<'static>>>,
}

static PRIVATE_STATE: crate::kcore::SpinLock<PrivateState> = crate::kcore::SpinLock::new(
    crate::kcore::Rank::GicPrivate,
    PrivateState {
        enabled: 1 << STOP,
        redistributors: alloc::vec::Vec::new(),
    },
);
/// IRQL of each interrupt that has been enabled, by interrupt id.
// ATOMIC(protocol(Lock-Free Publication and Claims)): per-INTID IRQL lookup table published before enabling delivery and read lock-free in ISR
static LEVELS: [AtomicU8; INTERRUPTS] = [const { AtomicU8::new(0) }; INTERRUPTS];
/// Interrupt ids from here up are not interrupts.
const INTERRUPTS: usize = 1020;

/// The distributor, in the direct map, and how many interrupts it has.
#[derive(Clone, Copy)]
struct Distributor {
    mmio: Mmio<'static>,
    lines: u32,
}

static DISTRIBUTOR: BootOnce<Distributor> = BootOnce::new();

/// The distributor's registers.
pub(super) fn distributor() -> Mmio<'static> {
    DISTRIBUTOR.get().mmio
}

/// How many interrupt ids the distributor has, private ones included.
pub(super) fn lines() -> u32 {
    DISTRIBUTOR.get().lines
}

/// The affinity fields of this processor's `MPIDR_EL1`, packed as the
/// redistributor's type register packs them.
fn affinity() -> u32 {
    redistributor_affinity(super::platform::current_cpu_id())
}

/// Find this processor's redistributor by its affinity. Never by
/// position: firmware need not list them in processor order.
fn find_redistributor() -> Option<Mmio<'static>> {
    let me = affinity();
    for region in platform::get().controllers.redistributors() {
        let mut frame = region.address;
        while frame + GICR_STRIDE <= region.address + region.length {
            // SAFETY: MADT-described GICv3 redistributor 128 KiB frame in the
            // permanent direct map.
            let mmio = unsafe {
                Mmio::new(
                    memory::phys_to_virt(memory::Pa::new(frame)),
                    crate::rt::usize_from_u64(GICR_STRIDE),
                )
            }?;
            if mmio.read32(GICR_TYPER + 4) == me {
                return Some(mmio);
            }
            // Bit 4 of the type register marks the last frame of a region.
            if mmio.read32(GICR_TYPER) & 1 << 4 != 0 {
                break;
            }
            frame += GICR_STRIDE;
        }
    }
    None
}

/// Tighten the priority mask when raising IRQL to `level`. Per ARM GICv3
/// §12.1.6, tightening `ICC_PMR_EL1` only requires `isb` (no `dsb sy`).
#[inline]
pub(super) fn raise_mask(level: u8) {
    // SAFETY: tightening the priority mask only masks lower-priority interrupts;
    // omitting `nomem` keeps critical-section accesses ordered after the raise.
    unsafe {
        asm!(
            "msr icc_pmr_el1, {}",
            "isb",
            in(reg) u64::from(priority(level)),
            options(nostack)
        );
    }
}

/// Set the priority mask for IRQL `level` (used when lowering or initializing).
/// Not `nomem`, as x86-64's IRQL write is not: memory accesses stay on their
/// side of the change.
#[inline]
pub(super) fn set_mask(level: u8) {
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
pub(super) fn mask_level() -> u8 {
    let mask: u64;
    // SAFETY: reading the priority mask has no side effects.
    unsafe { asm!("mrs {}, icc_pmr_el1", out(reg) mask, options(nomem, nostack)) };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "GICv3 ICC_PMR_EL1 holds an 8-bit interrupt priority mask in bits 7:0"
    )]
    let pmr = mask as u8;
    level_of(pmr)
}

/// Turn on the system-register interface to the GIC. Needed before the
/// priority mask can be written, which the first lock does.
pub(super) fn enable_system_registers() {
    // SAFETY: SRE (bit 0) selects the system-register interface that
    // GICv3 requires; bits 1 and 2 disable the legacy bypasses.
    unsafe { asm!("msr icc_sre_el1, {}", "isb", in(reg) 7u64, options(nomem, nostack)) };
}

/// Bring up the distributor and this processor's redistributor and
/// interface, with nothing enabled but what NK asks for.
pub(crate) fn init() -> Result<(), &'static str> {
    let controllers = &platform::get().controllers;
    if controllers.distributor == 0 {
        return Err("the MADT names no GIC distributor");
    }
    // SAFETY: MADT-described GICv3 distributor 64 KiB frame in the permanent
    // direct map.
    let distributor = unsafe {
        Mmio::new(
            memory::phys_to_virt(memory::Pa::new(controllers.distributor)),
            GICD_FRAME_SIZE,
        )
    }
    .ok_or("invalid GIC distributor MMIO address")?;
    // Firmware may have left device interrupts enabled; nothing here
    // handles them yet.
    let lines = distributor_lines(distributor.read32(GICD_TYPER))
        .min(u32::try_from(INTERRUPTS).unwrap_or(u32::MAX));
    DISTRIBUTOR.init(Distributor {
        mmio: distributor,
        lines,
    });
    for word in 1..lines.div_ceil(32) {
        distributor.write32(GICD_ICENABLER + 4 * word as usize, u32::MAX);
    }
    wait_distributor_rwp(distributor);
    distributor.write32(GICD_CTLR, GICD_CTLR_ARE_NS | GICD_CTLR_GROUP1NS);
    wait_distributor_rwp(distributor);
    crate::hal::interrupt::init_line_controller();

    // Pre-allocate redistributor slots for all boot-discovered CPUs before
    // acquiring `PRIVATE_STATE` (`Rank::InterruptController` > `Rank::Pool`).
    let slots = alloc::vec![None; platform::get().cpus().len()];
    PRIVATE_STATE.lock().redistributors = slots;

    // Urgent enough to interrupt anything that has not masked interrupts.
    // `STOP` is pre-enabled in `PRIVATE_STATE.enabled` so `init_cpu` enables it.
    LEVELS[STOP as usize].store(HIGH_LEVEL, Ordering::Release);
    init_cpu(0)?;
    kprintln!("hal: GICv3, redistributor for affinity {:#x}", affinity());
    Ok(())
}

/// Bring up the redistributor and interface of the processor running
/// this code, which is processor `number`.
pub(super) fn init_cpu(number: usize) -> Result<(), &'static str> {
    let redistributor = find_redistributor().ok_or("no GIC redistributor for a processor")?;
    // Wake the redistributor: clear ProcessorSleep, wait for
    // ChildrenAsleep to clear.
    redistributor.write32(GICR_WAKER, redistributor.read32(GICR_WAKER) & !(1 << 1));
    let mut tries = 0;
    while redistributor.read32(GICR_WAKER) & 1 << 2 != 0 {
        tries += 1;
        if tries > 1_000_000 {
            return Err("the GIC redistributor did not wake");
        }
        core::hint::spin_loop();
    }
    // Private interrupts: all disabled (firmware's timer among them), all
    // in group 1, the group this interface takes as ordinary interrupts.
    redistributor.write32(SGI_ICENABLER0, u32::MAX);
    wait_redistributor_rwp(redistributor);
    redistributor.write32(SGI_IGROUPR0, u32::MAX);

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
    // Record this CPU's redistributor and enable all already-enabled private
    // interrupts atomically under `PRIVATE_STATE` so `interrupt_enable` cannot
    // race AP bring-up.
    let mut state = PRIVATE_STATE.lock();
    if let Some(slot) = state.redistributors.get_mut(number) {
        *slot = Some(redistributor);
    }
    for vector in (0..PRIVATE).filter(|v| state.enabled & 1 << v != 0) {
        enable_on(redistributor, vector);
    }
    Ok(())
}

/// Enable private interrupt `vector` in one processor's redistributor,
/// at the level recorded for it.
fn enable_on(redistributor: Mmio<'_>, vector: u32) {
    let level = LEVELS[vector as usize].load(Ordering::Acquire);
    // One priority byte per interrupt.
    redistributor.write8(SGI_IPRIORITYR + vector as usize, priority(level));
    // Ensure `LEVELS` and handler stores are visible before enabling delivery.
    // SAFETY: memory barrier only.
    unsafe { asm!("dsb ishst", options(nostack)) };
    redistributor.write32(SGI_ISENABLER0, 1 << vector);
}

/// Have interrupt `vector` run at IRQL `level`. A private interrupt is
/// enabled, on every processor running and every one started later; a
/// device's line is enabled by `LineController::line_enable`, once routed.
pub(crate) fn interrupt_enable(vector: u32, level: u8) {
    LEVELS[vector as usize].store(level, Ordering::Release);
    if vector >= PRIVATE {
        return;
    }
    let mut state = PRIVATE_STATE.lock();
    state.enabled |= 1 << vector;
    for redist in state.redistributors.iter().flatten().copied() {
        enable_on(redist, vector);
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
pub(crate) fn self_interrupt(vector: u32) {
    // Mask interrupts so the thread cannot migrate between reading `MPIDR_EL1`
    // and writing `ICC_SGI1R_EL1`.
    let _irq = crate::arch::InterruptsOff::new();
    send(super::platform::current_cpu_id(), vector);
}

/// Send software-generated interrupt `vector` to processor `number`.
pub(super) fn send_interrupt(number: usize, vector: u32) {
    send(platform::get().cpus()[number].hw_id, vector);
}

/// Broadcast software-generated interrupt `vector` to every other processor
/// using a single `ICC_SGI1R_EL1` write with `IRM = 1`.
pub(super) fn send_interrupt_others(vector: u32) {
    let value = crate::lib::hal::arm::sgi_others(vector).expect("SGI vector must be 0..=15");
    // SAFETY: `dsb ish` orders prior memory writes before broadcasting the SGI.
    unsafe { asm!("dsb ish", "msr icc_sgi1r_el1, {}", "isb", in(reg) value, options(nostack)) };
}

/// Send every other running processor the interrupt that stops it. One
/// that has interrupts masked altogether does not take it.
pub(crate) fn stop_others() {
    let me = super::platform::current_cpu_id();
    for cpu in platform::get().cpus().iter().filter(|c| c.hw_id != me) {
        send(cpu.hw_id, STOP);
    }
}

/// An interrupt exception arrived. Called from the trap handler with
/// interrupts disabled.
pub(super) fn interrupt() {
    let id: u64;
    // SAFETY: acknowledging takes the most urgent pending interrupt.
    // Omit `nomem` and follow with `dsb sy; isb` so subsequent loads of
    // `LEVELS` and interrupt handler tables are ordered after acknowledge.
    unsafe { asm!("mrs {}, icc_iar1_el1", "dsb sy", "isb", out(reg) id, options(nostack)) };
    let Some(vector) = acknowledged(id) else {
        return;
    };
    if vector == STOP && crate::debug::stopping() {
        // Another processor is stopping the system and said so.
        crate::debug::note_stopped();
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

/// Unmask local processor IRQs (`msr daifclr, #2`).
///
/// # Safety
/// The caller must not be inside a critical section or holding any guard
/// (such as `InterruptsOff` or a `PerCpu` exclusive borrow) whose soundness
/// requires local interrupts to remain masked, and the exception vectors and
/// GIC must be initialized.
pub(crate) unsafe fn enable_interrupts() {
    // SAFETY: per caller contract; not `nomem` so it acts as a compiler barrier.
    unsafe { asm!("msr daifclr, #2", options(nostack)) };
}

pub(crate) fn disable_interrupts() {
    // SAFETY: masks interrupts. Not `nomem`: acts as compiler barrier so
    // critical-section accesses stay inside the masked region.
    unsafe { asm!("msr daifset, #2", options(nostack)) };
}

/// Mask interrupts (IRQ and FIQ) on this processor and return the mask
/// bits as they were, for `arch::interrupts_off`.
pub(in crate::arch) fn interrupts_off_raw() -> u64 {
    let daif: u64;
    // SAFETY: reads the mask bits, masks interrupts, and synchronizes context.
    unsafe {
        asm!(
            "mrs {}, daif",
            "msr daifset, #3",
            "isb",
            out(reg) daif,
            options(nostack),
        )
    };
    daif
}

/// Undo `interrupts_off_raw`: restore the mask bits witnessed by `IrqMask`.
pub(in crate::arch) fn interrupts_restore_raw(daif: u64) {
    // SAFETY: the value `interrupts_off` read on this processor; `isb`
    // synchronizes register-form `MSR DAIF, Xt` visibility immediately.
    unsafe { asm!("msr daif, {}", "isb", in(reg) daif, options(nostack)) };
}

/// Run `f` with local hardware interrupts enabled, restoring the prior DAIF
/// mask state on exit.
pub(in crate::arch) fn with_interrupts_enabled_raw<R>(f: impl FnOnce() -> R) -> R {
    let saved = interrupts_off_raw();
    struct Restore(u64);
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
