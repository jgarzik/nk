//! Time on arm64: the generic timer. Its counter states its own
//! frequency, and its virtual timer raises the clock interrupt.

use crate::hal::platform;
use core::arch::asm;

/// IRQL of the clock interrupt: Windows' CLOCK_LEVEL.
const CLOCK_LEVEL: u8 = 13;
/// The virtual timer's interrupt where firmware does not say: the one
/// the architecture's base system specification assigns.
const VIRTUAL_TIMER_PPI: u32 = 27;

/// `(interrupt id, IRQL)` of the clock interrupt.
pub(crate) const CLOCK: (u32, u8) = (VIRTUAL_TIMER_PPI, CLOCK_LEVEL);

/// The counter's frequency, as the processor reports it.
pub(crate) fn calibrate() -> Result<u64, &'static str> {
    if platform::get()
        .firmware
        .virtual_timer
        .is_some_and(|id| id != VIRTUAL_TIMER_PPI)
    {
        return Err("firmware puts the virtual timer on an unexpected interrupt");
    }
    let frequency: u64;
    // SAFETY: reading the counter's frequency register has no side effects.
    unsafe { asm!("mrs {}, cntfrq_el0", out(reg) frequency, options(nomem, nostack)) };
    Ok(frequency)
}

fn arm(due: u64) {
    // SAFETY: programming this processor's virtual timer: compare value,
    // then enabled and unmasked. Omitting `nomem` keeps timer programming
    // ordered with respect to surrounding memory accesses.
    unsafe {
        asm!(
            "msr cntv_cval_el0, {due}",
            "msr cntv_ctl_el0, {on}",
            "isb",
            due = in(reg) due,
            on = in(reg) 1u64,
            options(nostack),
        );
    }
}

/// Start the one-shot clock interrupt for `period` counter ticks.
pub(super) fn start(period: u64, _frequency: u64) {
    arm(super::counter().saturating_add(period.max(1)));
}

/// Re-arm the virtual timer outside the clock ISR (idle entry/exit or
/// high-resolution timer pull-in) for `delta` counter ticks.
pub(crate) fn arm_delta(delta: u64) {
    arm(super::counter().saturating_add(delta.max(1)));
}

/// The clock interrupt was taken: set the next one-shot deadline
/// (`crate::lib::hal::arm::next_tick`).
pub(crate) fn next(delta: u64) {
    let now = super::counter();
    let due = crate::lib::hal::arm::next_tick(now, delta.max(1), now);
    // `cntv_ctl_el0` was already enabled and unmasked by `start()`; only
    // updating `cntv_cval_el0` avoids a redundant system-register write.
    // SAFETY: programming this processor's virtual timer compare value.
    unsafe {
        asm!(
            "msr cntv_cval_el0, {due}",
            "isb",
            due = in(reg) due,
            options(nostack),
        );
    }
}
