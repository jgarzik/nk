//! NK's own per-processor state: what the kernel keeps for each CPU that
//! no driver can see. It lives next to the processor control region and
//! is reached through `arch::percpu()`.

use super::dpc::Queue;
use super::entropy::Timing;
use super::thread::Dispatcher;
use super::timer::Table;
use crate::arch;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU64, Ordering};
use nk_ke::{Held, IrqlStack, OwnerCell, OwnerWitness};

/// Owner witness tag for cells touched exclusively on the currently executing
/// processor with local interrupts masked.
pub struct ThisCpu;

// SAFETY: `arch::InterruptsOff` masks local interrupts on the current CPU and
// is `!Send`, preventing preemption, migration, and re-entrant ISR/DPC access.
unsafe impl OwnerWitness<ThisCpu> for arch::InterruptsOff {}

pub struct PerCpu {
    /// The spin locks this processor holds.
    held: UnsafeCell<Held>,
    /// LIFO stack of `DISPATCH_LEVEL`+ `ke::irql::Raised` guards held on this
    /// processor.
    irql_stack: UnsafeCell<IrqlStack<16>>,
    /// Clock interrupts this processor has taken.
    // ATOMIC(stat): per-CPU clock tick counter read for timing diagnostics
    ticks: AtomicU64,
    /// Deferred procedure calls waiting to run here.
    dpcs: Queue,
    /// Timers set here and not yet due.
    timers: Table,
    /// The threads ready to run here, and the idle thread.
    dispatcher: Dispatcher,
    /// The times of this processor's device interrupts, for entropy.
    entropy: Timing,
    /// Number of live NK Rust RAII spinlock guards (`SpinLock::Guard` / `Ranked`)
    /// currently held on this processor.
    nk_spin_guards: OwnerCell<u32, ThisCpu>,
    /// Baseline of `nk_spin_guards` covered by the innermost enclosing SEH
    /// `Guard::Base` / `Guard::Undo` frame.
    nk_spin_covered: OwnerCell<u32, ThisCpu>,
}

// SAFETY: a processor only touches the non-atomic part of its own
// `PerCpu`, and only at HIGH_LEVEL, where nothing else on that processor
// can interleave (see `held`).
unsafe impl Sync for PerCpu {}

impl PerCpu {
    pub const fn new() -> Self {
        Self {
            held: UnsafeCell::new(Held::new()),
            irql_stack: UnsafeCell::new(IrqlStack::new()),
            ticks: AtomicU64::new(0),
            dpcs: Queue::new(),
            timers: Table::new(),
            dispatcher: Dispatcher::new(),
            entropy: Timing::new(),
            nk_spin_guards: OwnerCell::new(0),
            nk_spin_covered: OwnerCell::new(0),
        }
    }

    /// Clock interrupts this processor has taken. Any processor may ask.
    #[cfg(feature = "selftest")]
    pub fn ticks(&self) -> u64 {
        self.ticks.load(Ordering::Relaxed)
    }

    /// This processor's queue of deferred procedure calls.
    pub fn dpcs(&self) -> &Queue {
        &self.dpcs
    }

    /// This processor's dispatcher state.
    pub fn dispatcher(&self) -> &Dispatcher {
        &self.dispatcher
    }

    /// This processor's interrupt-timing state.
    pub fn entropy(&self) -> &Timing {
        &self.entropy
    }

    /// This processor's table of pending timers.
    pub fn timers(&self) -> &Table {
        &self.timers
    }

    /// Count a clock interrupt on this processor.
    pub fn tick(&self) {
        self.ticks.fetch_add(1, Ordering::Relaxed);
    }

    /// The locks this processor holds.
    ///
    /// # Safety
    /// The caller is running on the processor this belongs to, with
    /// interrupts off (or at HIGH_LEVEL), and drops the reference before
    /// they can arrive again: an interrupt handler may take a lock, and
    /// must not find the record half updated.
    #[allow(clippy::mut_from_ref)]
    pub unsafe fn held(&self) -> &mut Held {
        // SAFETY: per the contract, this is the only live reference.
        unsafe { &mut *self.held.get() }
    }

    /// This processor's LIFO stack of `DISPATCH_LEVEL`+ raised-IRQL guards.
    ///
    /// # Safety
    /// Caller must run on this processor with interrupts masked (or at
    /// `HIGH_LEVEL`) and drop the reference before interrupts can arrive.
    #[allow(clippy::mut_from_ref)]
    pub unsafe fn irql_stack(&self) -> &mut IrqlStack<16> {
        // SAFETY: per the contract, this is the only live reference.
        unsafe { &mut *self.irql_stack.get() }
    }

    /// Record entry into an NK Rust RAII spinlock guard on this processor.
    #[inline]
    pub fn spin_guard_enter(&self) {
        let irq = arch::InterruptsOff::new();
        debug_assert!(core::ptr::eq(self, arch::percpu()));
        self.nk_spin_guards.update(&irq, |n| n + 1);
    }

    /// Record drop of an NK Rust RAII spinlock guard on this processor.
    ///
    /// Must run while IRQL is still `>= DISPATCH_LEVEL` (pinned to this CPU).
    /// Clamps `nk_spin_covered` to the new depth so `nk_spin_covered <=
    /// nk_spin_guards` holds on this CPU even when an SEH unwind drops the
    /// guard and lowers IRQL below `DISPATCH_LEVEL`.
    #[inline]
    pub fn spin_guard_leave(&self) {
        let irq = arch::InterruptsOff::new();
        debug_assert!(core::ptr::eq(self, arch::percpu()));
        let prev = self.nk_spin_guards.get(&irq);
        debug_assert!(prev > 0, "PerCpu::nk_spin_guards underflow");
        let new_depth = prev.saturating_sub(1);
        self.nk_spin_guards.set(&irq, new_depth);
        self.nk_spin_covered.update(&irq, |c| c.min(new_depth));
    }

    /// Current count of live NK Rust RAII spinlock guards on this processor.
    #[inline]
    pub fn spin_guard_depth(&self) -> u32 {
        let irq = arch::InterruptsOff::new();
        debug_assert!(core::ptr::eq(self, arch::percpu()));
        self.nk_spin_guards.get(&irq)
    }

    /// Current SEH-covered spinlock guard baseline on this processor.
    #[inline]
    pub fn spin_guard_covered(&self) -> u32 {
        let irq = arch::InterruptsOff::new();
        debug_assert!(core::ptr::eq(self, arch::percpu()));
        self.nk_spin_covered.get(&irq)
    }

    /// Replace the SEH-covered spinlock guard baseline, returning the previous value.
    #[inline]
    pub fn swap_spin_guard_covered(&self, val: u32) -> u32 {
        let irq = arch::InterruptsOff::new();
        debug_assert!(core::ptr::eq(self, arch::percpu()));
        self.nk_spin_covered.replace(&irq, val)
    }
}
