//! Interrupt dispatch, the part every architecture shares.
//!
//! The architecture layer takes the interrupt from its controller and
//! calls [`dispatch`] with the vector and the IRQL that vector runs at.
//! The handler then runs at that IRQL with interrupts enabled, so a more
//! urgent interrupt can preempt it and nothing at its own level or below
//! can. The controller is told the interrupt is finished (EOI) before the
//! IRQL comes back down: until then it holds back everything of the same
//! or lower priority.
//!
//! A "vector" is what the controller calls the interrupt: the vector
//! number on x86-64, the interrupt id (INTID) on arm64.

use super::irql;
use super::{Rank, SpinLock};
use crate::arch;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU8, AtomicU32, Ordering};

pub(crate) type Handler = fn(vector: u32);

/// More than either architecture has: x86-64 has 256 vectors, a GIC
/// 1020 interrupt ids.
const VECTORS: usize = 1024;
/// Maximum number of distinct handler functions registered across a boot.
const MAX_UNIQUE_HANDLERS: usize = 64;

/// Append-only table of distinct interrupt handler function pointers.
/// Once slot `i` is populated under [`HANDLER_REG`] and its 1-based index
/// (`i + 1`) is published via `HANDLERS[vector].store(..., Release)`, slot `i`
/// is immutable forever so [`dispatch`] reads it lock-free with zero `transmute`.
struct HandlerSlots {
    entries: [UnsafeCell<Option<Handler>>; MAX_UNIQUE_HANDLERS],
}

// SAFETY: writes occur strictly once per slot under `HANDLER_REG` before the
// slot index is published with `Ordering::Release`; readers only index slots
// observed via `Ordering::Acquire`.
unsafe impl Sync for HandlerSlots {}

struct HandlerRegistry {
    handlers: [Option<Handler>; MAX_UNIQUE_HANDLERS],
    len: usize,
}

static HANDLER_SLOTS: HandlerSlots = HandlerSlots {
    entries: [const { UnsafeCell::new(None) }; MAX_UNIQUE_HANDLERS],
};
static HANDLER_REG: SpinLock<HandlerRegistry> = SpinLock::new(
    Rank::InterruptHandlers,
    HandlerRegistry {
        handlers: [None; MAX_UNIQUE_HANDLERS],
        len: 0,
    },
);

// ATOMIC(protocol(Lock-Free Publication and Claims)): per-vector 1-based index into HANDLER_SLOTS (0 = none)
static HANDLERS: [AtomicU8; VECTORS] = [const { AtomicU8::new(0) }; VECTORS];
/// Interrupts that arrived on a vector nothing had registered.
// ATOMIC(stat): stray interrupt diagnostic counter
static STRAY: AtomicU32 = AtomicU32::new(0);

/// Intern `handler` into [`HANDLER_SLOTS`] and return its 1-based slot index.
fn intern_handler(handler: Handler) -> u8 {
    let mut reg = HANDLER_REG.lock();
    for (i, existing) in reg.handlers[..reg.len].iter().enumerate() {
        if existing.is_some_and(|h| core::ptr::fn_addr_eq(h, handler)) {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "i < MAX_UNIQUE_HANDLERS (64), so i + 1 fits in u8"
            )]
            return (i + 1) as u8;
        }
    }
    let idx = reg.len;
    assert!(
        idx < MAX_UNIQUE_HANDLERS,
        "ke::interrupt: exceeded {MAX_UNIQUE_HANDLERS} unique interrupt handlers"
    );
    // SAFETY: `HANDLER_REG` is held and `idx + 1` has never been published yet.
    unsafe { *HANDLER_SLOTS.entries[idx].get() = Some(handler) };
    reg.handlers[idx] = Some(handler);
    reg.len = idx + 1;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "idx < MAX_UNIQUE_HANDLERS (64), so idx + 1 fits in u8"
    )]
    ((idx + 1) as u8)
}

/// Have `handler` run for interrupts on `vector`, at IRQL `level`.
pub(crate) fn register(vector: u32, level: u8, handler: Handler) {
    let slot = intern_handler(handler);
    HANDLERS[vector as usize].store(slot, Ordering::Release);
    arch::interrupt_enable(vector, level);
}

#[cfg(feature = "selftest")]
/// Stop handling `vector`. An interrupt on it afterwards is a stray.
pub(crate) fn unregister(vector: u32) {
    HANDLERS[vector as usize].store(0, Ordering::Release);
}

#[cfg(feature = "selftest")]
/// How many interrupts have arrived on vectors without a handler.
pub(crate) fn strays() -> u32 {
    STRAY.load(Ordering::Relaxed)
}

/// Run the handler for an interrupt the controller has delivered. Called
/// by the architecture layer with interrupts disabled; `eoi` tells the
/// controller the interrupt is finished.
pub(crate) fn dispatch(vector: u32, level: u8, eoi: impl FnOnce()) {
    let old = irql::current();
    // SAFETY: interrupt dispatch enters at the hardware vector's IRQL and
    // restores `old` on return after EOI.
    unsafe { arch::set_irql(level) };
    // SAFETY: unmasking at the vector's IRQL allows higher-IRQL nesting.
    unsafe { arch::enable_interrupts() };
    let slot = HANDLERS
        .get(vector as usize)
        .map_or(0, |h| h.load(Ordering::Acquire));
    if vector == arch::APC.0 {
        // Nothing runs before the end of interrupt: see below.
    } else if slot == 0 {
        // Report the first few; a storm of them must not bury the log.
        if STRAY.fetch_add(1, Ordering::Relaxed) < 4 {
            kprintln!("ke: stray interrupt on vector {vector:#x}");
        }
    } else {
        // SAFETY: `slot` (`1..=MAX_UNIQUE_HANDLERS`) was published with
        // `Ordering::Release` after writing an immutable `Some(handler)` into
        // `HANDLER_SLOTS.entries[slot - 1]`.
        if let Some(handler) = unsafe { *HANDLER_SLOTS.entries[usize::from(slot - 1)].get() } {
            handler(vector);
        }
    }
    arch::disable_interrupts();
    eoi();
    if vector == arch::APC.0 {
        // The thread's kernel APCs run once the controller has been told
        // the interrupt is over, as Windows' `KiApcInterrupt` runs them:
        // a normal routine may wait, and this processor must not hold
        // back the next thread's APC interrupt meanwhile.
        // SAFETY: APC delivery runs at APC_LEVEL after EOI with no masked-IRQ guard held.
        unsafe { arch::enable_interrupts() };
        super::apc::deliver();
        arch::disable_interrupts();
    }
    // Publish any threads deferred on this processor before checking for
    // preemption on return to `< DISPATCH_LEVEL`.
    let has_deferred = old < irql::DISPATCH_LEVEL && {
        let irq = arch::InterruptsOff::new();
        super::thread::has_deferred_ready(&irq)
    };
    if has_deferred {
        // SAFETY: flushing deferred ready threads runs at `DISPATCH_LEVEL` after EOI.
        unsafe { arch::set_irql(irql::DISPATCH_LEVEL) };
        // SAFETY: `flush_deferred_ready` takes `Rank::Ready` spinlocks with interrupts enabled.
        unsafe { arch::enable_interrupts() };
        super::thread::flush_deferred_ready();
        arch::disable_interrupts();
    }
    // Back to the thread's own level: if a switch is wanted, this is the
    // place. The controller has been told the interrupt is over, and the
    // thread resumes here, inside the interrupt's frame on its own
    // stack, when it next runs.
    if old < irql::DISPATCH_LEVEL && super::thread::switch_wanted() {
        // SAFETY: preemption from interrupt return runs at `DISPATCH_LEVEL`.
        unsafe { arch::set_irql(irql::DISPATCH_LEVEL) };
        // SAFETY: preemption runs at `DISPATCH_LEVEL` with interrupts enabled.
        unsafe { arch::enable_interrupts() };
        super::thread::preempt();
        arch::disable_interrupts();
    } else if old >= irql::DISPATCH_LEVEL && vector != arch::DPC.0 && super::thread::switch_wanted()
    {
        // The interrupted code is at DISPATCH_LEVEL or above, so the
        // switch must wait; but nothing would look again when it comes
        // down. Leave the DISPATCH-level interrupt pending: it arrives
        // the moment the IRQL allows, and its end is the place above.
        arch::self_interrupt(arch::DPC.0);
    }
    // SAFETY: restoring interrupted context's IRQL with interrupts masked.
    unsafe { arch::set_irql(old) };
}

// ---- tests --------------------------------------------------------------

#[cfg(feature = "selftest")]
mod embedded_tests {
    use super::*;

    static COUNT: AtomicU32 = AtomicU32::new(0);
    /// IRQL seen by the last handler run.
    static SEEN_IRQL: AtomicU32 = AtomicU32::new(u32::MAX);
    /// Order of events in the nesting tests, four bits each.
    static TRACE: AtomicU32 = AtomicU32::new(0);
    /// What the handler on the low vector should do besides counting.
    static LOW_FIRES_HIGH: AtomicU32 = AtomicU32::new(0);
    static HIGH_FIRES_LOW: AtomicU32 = AtomicU32::new(0);

    fn trace(event: u32) {
        TRACE
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |t| {
                Some(t << 4 | event)
            })
            .ok();
    }

    fn low_handler(_: u32) {
        SEEN_IRQL.store(u32::from(irql::current()), Ordering::Relaxed);
        trace(1);
        if LOW_FIRES_HIGH.swap(0, Ordering::Relaxed) != 0 {
            arch::self_interrupt(arch::TEST_HIGH.0);
            settle();
        }
        trace(2);
        COUNT.fetch_add(1, Ordering::Relaxed);
    }

    fn high_handler(_: u32) {
        trace(3);
        if HIGH_FIRES_LOW.swap(0, Ordering::Relaxed) != 0 {
            arch::self_interrupt(arch::TEST_LOW.0);
            settle();
        }
        trace(4);
    }

    /// Give an interrupt this processor sent itself time to arrive, if it is
    /// going to: delivery may lag the request by a few instructions.
    fn settle() {
        for _ in 0..20_000 {
            core::hint::spin_loop();
        }
    }

    /// Interrupts arrive once, at their IRQL, are held off while the IRQL is
    /// at or above theirs, nest by priority, and a stray one is survived.
    pub(crate) fn self_test() -> Result<(), &'static str> {
        let (low, low_level) = arch::TEST_LOW;
        let (high, high_level) = arch::TEST_HIGH;
        let (stray, stray_level) = arch::TEST_STRAY;
        register(low, low_level, low_handler);
        register(high, high_level, high_handler);
        let check = || {
            // Delivered once, at its level, and the level comes back down.
            COUNT.store(0, Ordering::Relaxed);
            arch::self_interrupt(low);
            settle();
            if COUNT.load(Ordering::Relaxed) != 1 {
                return Err("a self-interrupt did not arrive exactly once");
            }
            if SEEN_IRQL.load(Ordering::Relaxed) != u32::from(low_level) {
                return Err("the handler did not run at its vector's IRQL");
            }
            if irql::current() != irql::PASSIVE_LEVEL {
                return Err("the IRQL did not return to PASSIVE_LEVEL after the interrupt");
            }
            // A second one arrives too: the controller was told the first
            // had finished.
            arch::self_interrupt(low);
            settle();
            if COUNT.load(Ordering::Relaxed) != 2 {
                return Err("a second interrupt on the same vector did not arrive");
            }

            // Held off while the IRQL is at its level, delivered on lowering.
            let old = irql::raise(low_level);
            arch::self_interrupt(low);
            settle();
            let early = COUNT.load(Ordering::Relaxed);
            irql::lower(old);
            settle();
            if early != 2 {
                return Err("an interrupt arrived while the IRQL was at its level");
            }
            if COUNT.load(Ordering::Relaxed) != 3 {
                return Err("an interrupt held off by the IRQL was lost");
            }

            // A more urgent interrupt preempts a handler...
            TRACE.store(0, Ordering::Relaxed);
            LOW_FIRES_HIGH.store(1, Ordering::Relaxed);
            arch::self_interrupt(low);
            settle();
            if TRACE.load(Ordering::Relaxed) != 0x1342 {
                return Err("a higher-priority interrupt did not preempt a handler");
            }
            // ...and a less urgent one waits for it to finish.
            TRACE.store(0, Ordering::Relaxed);
            HIGH_FIRES_LOW.store(1, Ordering::Relaxed);
            arch::self_interrupt(high);
            settle();
            if TRACE.load(Ordering::Relaxed) != 0x3412 {
                return Err("a lower-priority interrupt did not wait for a handler to finish");
            }

            // An interrupt nobody handles is counted and survived.
            let before = strays();
            arch::interrupt_enable(stray, stray_level);
            arch::self_interrupt(stray);
            settle();
            if strays() != before + 1 {
                return Err("a stray interrupt was not counted once");
            }
            Ok(())
        };
        let verdict = check();
        unregister(low);
        unregister(high);
        verdict
    }
}
#[cfg(feature = "selftest")]
pub(crate) use embedded_tests::*;
