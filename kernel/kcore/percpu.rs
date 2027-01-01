//! NK's own per-processor state: what the kernel keeps for each CPU that
//! no driver can see. It lives next to the processor control region and
//! is reached through `arch::percpu()`.

use super::dpc::Queue;
use super::entropy::Timing;
use super::thread::Dispatcher;
use super::timer::Table;
use crate::arch;
use crate::lib::kcore::{Held, IrqlStack, OwnerCell, OwnerWitness};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU64, Ordering};

/// Owner witness tag for cells touched exclusively on the currently executing
/// processor with local interrupts masked.
pub(crate) struct ThisCpu;

// SAFETY: `arch::InterruptsOff` masks local interrupts on the current CPU and
// is `!Send`, preventing preemption, migration, and re-entrant ISR/DPC access.
unsafe impl OwnerWitness<ThisCpu> for arch::InterruptsOff {}

#[repr(C)]
pub(crate) struct PerCpu {
    // ---- CPU-local hot fields (never written by remote CPUs) ----
    /// The spin locks this processor holds.
    held: UnsafeCell<Held>,
    /// LIFO stack of `DISPATCH_LEVEL`+ `ke::irql::Raised` guards held on this
    /// processor.
    irql_stack: UnsafeCell<IrqlStack<16>>,
    /// Number of live NK Rust RAII spinlock guards (`SpinLock::Guard` / `Ranked`)
    /// currently held on this processor.
    nk_spin_guards: OwnerCell<u32, ThisCpu>,
    /// Baseline of `nk_spin_guards` covered by the innermost enclosing SEH
    /// `Guard::Base` / `Guard::Undo` frame.
    nk_spin_covered: OwnerCell<u32, ThisCpu>,
    /// Interrupt-time timestamp when the DPC currently executing on this CPU
    /// began (`0` when no DPC is active); read by the local clock watchdog.
    dpc_running_since: OwnerCell<u64, ThisCpu>,
    /// Clock interrupts this processor has taken.
    // ATOMIC(stat): per-CPU clock tick counter read for timing diagnostics
    ticks: AtomicU64,
    /// Cumulative idle CPU counter cycles executed on this processor.
    // ATOMIC(stat): per-CPU idle cycle accumulator for SystemProcessorPerformanceInformation
    idle_cycles: AtomicU64,
    /// Cumulative non-idle kernel-mode CPU counter cycles on this processor.
    // ATOMIC(stat): per-CPU kernel cycle accumulator for SystemProcessorPerformanceInformation
    kernel_cycles: AtomicU64,
    /// Cumulative user-mode CPU counter cycles executed on this processor.
    // ATOMIC(stat): per-CPU user cycle accumulator for SystemProcessorPerformanceInformation
    user_cycles: AtomicU64,
    // ---- Remotely-contended queues & locks (separated onto own cache lines) ----
    /// Deferred procedure calls waiting to run here.
    dpcs: crate::lib::kcore::CachePadded<Queue>,
    /// Timers set here and not yet due.
    timers: crate::lib::kcore::CachePadded<Table>,
    /// The threads ready to run here, and the idle thread.
    dispatcher: crate::lib::kcore::CachePadded<Dispatcher>,
    /// The times of this processor's device interrupts, for entropy.
    entropy: Timing,
}

// SAFETY: every non-atomic field of `PerCpu` is either interior-synchronized by
// its own lock (`dpcs`, `timers`, `dispatcher`, `entropy`) or accessed solely on
// the owning processor with local interrupts masked (`held`, `irql_stack`, and
// the `OwnerCell<_, ThisCpu>` fields).
unsafe impl Sync for PerCpu {}

impl PerCpu {
    pub(crate) const fn new() -> Self {
        Self {
            held: UnsafeCell::new(Held::new()),
            irql_stack: UnsafeCell::new(IrqlStack::new()),
            nk_spin_guards: OwnerCell::new(0),
            nk_spin_covered: OwnerCell::new(0),
            dpc_running_since: OwnerCell::new(0),
            ticks: AtomicU64::new(0),
            idle_cycles: AtomicU64::new(0),
            kernel_cycles: AtomicU64::new(0),
            user_cycles: AtomicU64::new(0),
            dpcs: crate::lib::kcore::CachePadded::new(Queue::new()),
            timers: crate::lib::kcore::CachePadded::new(Table::new()),
            dispatcher: crate::lib::kcore::CachePadded::new(Dispatcher::new()),
            entropy: Timing::new(),
        }
    }

    /// Clock interrupts this processor has taken. Any processor may ask.
    pub(crate) fn ticks(&self) -> u64 {
        self.ticks.load(Ordering::Relaxed)
    }

    /// Cumulative idle CPU counter cycles on this processor.
    pub(crate) fn idle_cycles(&self) -> u64 {
        self.idle_cycles.load(Ordering::Relaxed)
    }

    /// Cumulative non-idle kernel-mode CPU counter cycles on this processor.
    pub(crate) fn kernel_cycles(&self) -> u64 {
        self.kernel_cycles.load(Ordering::Relaxed)
    }

    /// Cumulative user-mode CPU counter cycles on this processor.
    pub(crate) fn user_cycles(&self) -> u64 {
        self.user_cycles.load(Ordering::Relaxed)
    }

    /// Accumulate `delta` CPU counter cycles on this processor (single writer
    /// with interrupts masked).
    #[inline]
    pub(crate) fn charge_cycles(&self, idle: bool, in_user: bool, delta: u64) {
        let slot = if idle {
            &self.idle_cycles
        } else if in_user {
            &self.user_cycles
        } else {
            &self.kernel_cycles
        };
        let prev = slot.load(Ordering::Relaxed);
        slot.store(prev.wrapping_add(delta), Ordering::Relaxed);
    }

    /// This processor's queue of deferred procedure calls.
    pub(crate) fn dpcs(&self) -> &Queue {
        &self.dpcs
    }

    /// This processor's dispatcher state.
    pub(crate) fn dispatcher(&self) -> &Dispatcher {
        &self.dispatcher
    }

    /// This processor's interrupt-timing state.
    pub(crate) fn entropy(&self) -> &Timing {
        &self.entropy
    }

    /// This processor's table of pending timers.
    pub(crate) fn timers(&self) -> &Table {
        &self.timers
    }

    /// Count a clock interrupt on this processor (single writer with IRQs masked).
    #[inline]
    pub(crate) fn tick(&self) {
        let n = self.ticks.load(Ordering::Relaxed);
        self.ticks.store(n.wrapping_add(1), Ordering::Relaxed);
    }

    /// Depth of the held-spinlock stack on the current processor.
    #[inline]
    pub(crate) fn held_depth(_irq: &arch::InterruptsOff) -> usize {
        // SAFETY: interrupts are masked on this processor, and `arch::percpu()`
        // always refers to the current processor with no re-entrant callback.
        unsafe { (*arch::percpu().held.get()).depth() }
    }

    /// Record acquiring spinlock `id` at `rank` on the current processor.
    #[inline]
    pub(crate) fn held_acquire(
        _irq: &arch::InterruptsOff,
        id: usize,
        rank: u8,
    ) -> Result<(), crate::lib::kcore::Violation> {
        // SAFETY: interrupts are masked on the current processor; non-reentrant.
        unsafe { (*arch::percpu().held.get()).acquire(id, rank) }
    }

    /// Record releasing spinlock `id` on the current processor.
    #[inline]
    pub(crate) fn held_release(
        _irq: &arch::InterruptsOff,
        id: usize,
    ) -> Result<(), crate::lib::kcore::Violation> {
        // SAFETY: interrupts are masked on the current processor; non-reentrant.
        unsafe { (*arch::percpu().held.get()).release(id) }
    }

    /// Record acquiring an address-sorted `WaitAll` dispatcher lock `id` at `rank`.
    #[inline]
    pub(crate) fn held_acquire_same_sorted(
        _irq: &arch::InterruptsOff,
        id: usize,
        rank: u8,
    ) -> Result<usize, crate::lib::kcore::Violation> {
        // SAFETY: interrupts are masked on the current processor; non-reentrant.
        unsafe { (*arch::percpu().held.get()).acquire_same_sorted(id, rank) }
    }

    /// Record releasing an address-sorted `WaitAll` dispatcher lock `id`.
    #[inline]
    pub(crate) fn held_release_same_sorted(
        _irq: &arch::InterruptsOff,
        id: usize,
        prev_id: usize,
    ) -> Result<(), crate::lib::kcore::Violation> {
        // SAFETY: interrupts are masked on the current processor; non-reentrant.
        unsafe { (*arch::percpu().held.get()).release_same_sorted(id, prev_id) }
    }

    /// Depth of the `DISPATCH_LEVEL`+ raised-IRQL guard stack on the current processor.
    #[inline]
    pub(crate) fn irql_depth(_irq: &arch::InterruptsOff) -> usize {
        // SAFETY: interrupts are masked on the current processor; non-reentrant.
        unsafe { (*arch::percpu().irql_stack.get()).depth() }
    }

    /// Push `old` onto the current processor's `DISPATCH_LEVEL`+ IRQL guard stack.
    #[inline]
    pub(crate) fn irql_push(
        _irq: &arch::InterruptsOff,
        old: u8,
    ) -> Result<u16, crate::lib::kcore::Violation> {
        // SAFETY: interrupts are masked on the current processor; non-reentrant.
        unsafe { (*arch::percpu().irql_stack.get()).push(old) }
    }

    /// Pop `token` from the current processor's `DISPATCH_LEVEL`+ IRQL guard stack.
    #[inline]
    pub(crate) fn irql_pop(
        _irq: &arch::InterruptsOff,
        token: u16,
    ) -> Result<u8, crate::lib::kcore::Violation> {
        // SAFETY: interrupts are masked on the current processor; non-reentrant.
        unsafe { (*arch::percpu().irql_stack.get()).pop(token) }
    }

    /// Record entry into an NK Rust RAII spinlock guard on the current processor
    /// using an already-held `InterruptsOff` witness.
    #[inline]
    pub(crate) fn spin_guard_enter_masked(irq: &arch::InterruptsOff) {
        arch::percpu().nk_spin_guards.update(irq, |n| n + 1);
    }

    /// Record drop of an NK Rust RAII spinlock guard on the current processor
    /// using an already-held `InterruptsOff` witness.
    ///
    /// Must run while IRQL is still `>= DISPATCH_LEVEL` (pinned to this CPU).
    /// Clamps `nk_spin_covered` to the new depth so `nk_spin_covered <=
    /// nk_spin_guards` holds on this CPU even when an SEH unwind drops the
    /// guard and lowers IRQL below `DISPATCH_LEVEL`.
    #[inline]
    pub(crate) fn spin_guard_leave_masked(irq: &arch::InterruptsOff) {
        let cpu = arch::percpu();
        let prev = cpu.nk_spin_guards.get(irq);
        debug_assert!(prev > 0, "PerCpu::nk_spin_guards underflow");
        let new_depth = prev.saturating_sub(1);
        cpu.nk_spin_guards.set(irq, new_depth);
        cpu.nk_spin_covered.update(irq, |c| c.min(new_depth));
    }

    /// Current count of live NK Rust RAII spinlock guards on the current
    /// processor, using an already-held `InterruptsOff` witness.
    #[inline]
    pub(crate) fn spin_guard_depth_masked(irq: &arch::InterruptsOff) -> u32 {
        arch::percpu().nk_spin_guards.get(irq)
    }

    /// Current count of live NK Rust RAII spinlock guards on the current processor.
    #[inline]
    pub(crate) fn spin_guard_depth() -> u32 {
        let irq = arch::InterruptsOff::new();
        Self::spin_guard_depth_masked(&irq)
    }

    /// Current SEH-covered spinlock guard baseline on the current processor,
    /// using an already-held `InterruptsOff` witness.
    #[inline]
    pub(crate) fn spin_guard_covered_masked(irq: &arch::InterruptsOff) -> u32 {
        arch::percpu().nk_spin_covered.get(irq)
    }

    /// Replace the SEH-covered spinlock guard baseline on the current processor
    /// using an already-held `InterruptsOff` witness, returning the previous value.
    #[inline]
    pub(crate) fn swap_spin_guard_covered_masked(irq: &arch::InterruptsOff, val: u32) -> u32 {
        arch::percpu().nk_spin_covered.replace(irq, val)
    }

    /// Interrupt-time timestamp when the DPC currently executing on this CPU
    /// began, or `0` when no DPC is active (using an already-held `InterruptsOff`).
    #[inline]
    pub(crate) fn dpc_running_since_masked(irq: &arch::InterruptsOff) -> u64 {
        arch::percpu().dpc_running_since.get(irq)
    }

    /// Interrupt-time timestamp when the DPC currently executing on this CPU
    /// began, or `0` when no DPC is active.
    #[inline]
    pub(crate) fn dpc_running_since() -> u64 {
        let irq = arch::InterruptsOff::new();
        Self::dpc_running_since_masked(&irq)
    }

    /// Record the start timestamp (or `0` on completion) of the DPC executing
    /// on this CPU.
    #[inline]
    pub(crate) fn set_dpc_running_since(since: u64) {
        let irq = arch::InterruptsOff::new();
        arch::percpu().dpc_running_since.set(&irq, since);
    }
}
