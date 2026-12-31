//! The interrupt request level of the current processor.
//!
//! Where the level lives is the architecture's business (`arch::irql`):
//! register `CR8` on x86-64 (local APIC TPR), and the GICv3 priority mask
//! (`ICC_PMR_EL1`) on arm64 — NK keeps no shadow IRQL variable in memory.
//! The rules for changing it are the same everywhere and are checked on
//! every change.

use crate::arch;
use crate::lib::kcore::Violation;
pub(crate) use nk_ntabi::pcr::{DISPATCH_LEVEL, HIGH_LEVEL, PASSIVE_LEVEL};

pub(crate) fn current() -> u8 {
    arch::irql()
}

/// Raise the IRQL to `new` and return the level it was at. Raising to a
/// lower level is a bug and stops the system.
///
/// Restricted to `crate::kcore` for scheduler/lock internals that sleep or manage
/// guard stacks; all other kernel code must use [`raise_to`] or [`at`].
#[inline]
pub(in crate::kcore) fn raise(new: u8) -> u8 {
    let old = current();
    if let Err(v) = crate::lib::kcore::check_raise(old, new) {
        violation(v);
    }
    if new != old {
        // SAFETY: `check_raise` verified `new >= old`.
        unsafe { arch::raise_irql(new) };
    }
    old
}

/// Core of [`lower_below_dispatch`] starting from an already-held
/// `InterruptsOff` witness so `SpinLock::drop` and `Raised::drop` avoid a
/// second `cli`/`sti` (or `daif; isb`) cycle on the common empty-deferred path.
#[inline]
fn lower_below_dispatch_masked(mut irq: arch::InterruptsOff, new: u8) {
    loop {
        if super::thread::has_deferred_ready(&irq) {
            if irq.were_enabled() && super::percpu::PerCpu::held_depth(&irq) == 0 {
                if current() > DISPATCH_LEVEL {
                    // SAFETY: lowering from `> DISPATCH_LEVEL` to `DISPATCH_LEVEL` to flush.
                    unsafe { arch::set_irql(DISPATCH_LEVEL) };
                }
                drop(irq);
                super::thread::flush_deferred_ready();
                irq = arch::InterruptsOff::new();
                continue;
            }
            // Interrupts are masked or a spinlock is still held: pend the
            // `DISPATCH_LEVEL` self-interrupt so deferred wakes flush as soon
            // as interrupts are re-enabled and IRQL permits delivery.
            let notify = super::thread::arm_deferred_notify(&irq);
            // SAFETY: caller verified `new <= current()`.
            unsafe { arch::set_irql(new) };
            drop(irq);
            if notify {
                arch::self_interrupt(arch::DPC.0);
            }
            break;
        }
        // SAFETY: caller verified `new <= current()`.
        unsafe { arch::set_irql(new) };
        drop(irq);
        break;
    }
}

/// Lower IRQL from `>= DISPATCH_LEVEL` to `new` (`< DISPATCH_LEVEL`),
/// flushing this processor's deferred-ready list first when local interrupts
/// are enabled and no spinlocks are held.
#[inline]
pub(in crate::kcore) fn lower_below_dispatch(new: u8) {
    lower_below_dispatch_masked(arch::InterruptsOff::new(), new);
}

/// Lower IRQL from `cur` to `new` while already holding `irq`, avoiding an
/// extra `InterruptsOff` cycle for `SpinLock::drop` and `Raised::drop`.
#[inline]
pub(in crate::kcore) fn lower_masked(irq: arch::InterruptsOff, cur: u8, new: u8) {
    if cur >= DISPATCH_LEVEL && new < DISPATCH_LEVEL {
        lower_below_dispatch_masked(irq, new);
    } else {
        if new != cur {
            // SAFETY: caller verified `new <= cur`.
            unsafe { arch::set_irql(new) };
        }
        let notify = new >= DISPATCH_LEVEL && super::thread::should_notify_deferred_masked(&irq);
        drop(irq);
        if notify {
            arch::self_interrupt(arch::DPC.0);
        }
    }
}

/// Lower the IRQL to `new`. Lowering to a higher level is a bug and stops
/// the system.
///
/// Restricted to `crate::kcore`; all other kernel code lowers IRQL by dropping
/// [`Raised`] or returning from [`at`].
#[inline]
pub(in crate::kcore) fn lower(new: u8) {
    let cur = current();
    if let Err(v) = crate::lib::kcore::check_lower(cur, new) {
        violation(v);
    }
    if cur >= DISPATCH_LEVEL && new < DISPATCH_LEVEL {
        lower_below_dispatch(new);
    } else {
        if new != cur {
            // SAFETY: `check_lower` verified `new <= cur`.
            unsafe { arch::set_irql(new) };
        }
        if new >= DISPATCH_LEVEL {
            super::thread::notify_deferred_if_unguarded();
        }
    }
}

/// Current depth of `DISPATCH_LEVEL`+ [`Raised`] guards on this processor.
pub(super) fn cpu_stack_depth() -> u8 {
    let irq = arch::InterruptsOff::new();
    u8::try_from(super::percpu::PerCpu::irql_depth(&irq)).unwrap_or(u8::MAX)
}

/// RAII guard holding the processor at a raised IRQL.
///
/// Enforces strict LIFO drop order against both sibling [`Raised`] guards and
/// ranked [`SpinLock`](super::SpinLock) guards:
/// - `DISPATCH_LEVEL`+ guards push onto the per-CPU `IrqlStack` and count as
///   per-CPU spin guards.
/// - `< DISPATCH_LEVEL` (`APC_LEVEL`) guards push onto the running thread's
///   `apc_irql_stack` (so CPU migration at `APC_LEVEL` remains valid) and
///   count as thread-affine live guards.
#[must_use = "dropping Raised immediately restores the prior IRQL"]
pub(crate) struct Raised {
    token: u16,
    per_cpu: bool,
    held_depth: u8,
    _not_send: core::marker::PhantomData<*mut ()>,
}

/// Raise IRQL to `level` and return a LIFO-checked [`Raised`] guard.
pub(crate) fn raise_to(level: u8) -> Raised {
    if level >= DISPATCH_LEVEL {
        let res = {
            let irq = arch::InterruptsOff::new();
            let old = current();
            if let Err(v) = crate::lib::kcore::check_raise(old, level) {
                Err(v)
            } else {
                let held_depth =
                    u8::try_from(super::percpu::PerCpu::held_depth(&irq)).unwrap_or(u8::MAX);
                match super::percpu::PerCpu::irql_push(&irq, old) {
                    Ok(token) => {
                        if level != old {
                            // SAFETY: `check_raise` verified `level >= old`.
                            unsafe { arch::raise_irql(level) };
                        }
                        super::percpu::PerCpu::spin_guard_enter_masked(&irq);
                        Ok((token, held_depth))
                    }
                    Err(v) => Err(v),
                }
            }
        };
        let (token, held_depth) = match res {
            Ok(v) => v,
            Err(v) => violation(v),
        };
        return Raised {
            token,
            per_cpu: true,
            held_depth,
            _not_send: core::marker::PhantomData,
        };
    }

    let old = current();
    if let Err(v) = crate::lib::kcore::check_raise(old, level) {
        violation(v);
    }
    match super::thread::with_apc_irql_stack(|s| s.push(old)) {
        Some(Ok(token)) => {
            if level != old {
                // SAFETY: `check_raise` verified `level >= old`.
                unsafe { arch::raise_irql(level) };
            }
            super::thread::guard_enter();
            Raised {
                token,
                per_cpu: false,
                held_depth: 0,
                _not_send: core::marker::PhantomData,
            }
        }
        Some(Err(v)) => violation(v),
        // Early boot before threading starts: single-CPU fallback with interrupts masked.
        None => {
            let res = {
                let irq = arch::InterruptsOff::new();
                let held_depth =
                    u8::try_from(super::percpu::PerCpu::held_depth(&irq)).unwrap_or(u8::MAX);
                match super::percpu::PerCpu::irql_push(&irq, old) {
                    Ok(token) => {
                        if level != old {
                            // SAFETY: `check_raise` verified `level >= old`.
                            unsafe { arch::raise_irql(level) };
                        }
                        super::percpu::PerCpu::spin_guard_enter_masked(&irq);
                        Ok((token, held_depth))
                    }
                    Err(v) => Err(v),
                }
            };
            let (token, held_depth) = match res {
                Ok(v) => v,
                Err(v) => violation(v),
            };
            Raised {
                token,
                per_cpu: true,
                held_depth,
                _not_send: core::marker::PhantomData,
            }
        }
    }
}

/// Raise to `level` (bugchecks if `level < current()`), run `f`, and restore
/// the prior IRQL.
#[inline]
pub(crate) fn at<R>(level: u8, f: impl FnOnce() -> R) -> R {
    let _guard = raise_to(level);
    f()
}

impl Drop for Raised {
    #[inline]
    fn drop(&mut self) {
        if self.per_cpu {
            let irq = arch::InterruptsOff::new();
            let held = super::percpu::PerCpu::held_depth(&irq);
            if held != usize::from(self.held_depth) {
                drop(irq);
                violation(Violation::NotInnermost);
            }
            let old = match super::percpu::PerCpu::irql_pop(&irq, self.token) {
                Ok(old) => old,
                Err(v) => {
                    drop(irq);
                    violation(v);
                }
            };
            let cur = current();
            if let Err(v) = crate::lib::kcore::check_lower(cur, old) {
                drop(irq);
                violation(v);
            }
            super::percpu::PerCpu::spin_guard_leave_masked(&irq);
            lower_masked(irq, cur, old);
        } else {
            if super::spinlock::held_depth() != usize::from(self.held_depth)
                || cpu_stack_depth() != 0
            {
                violation(Violation::NotInnermost);
            }
            super::thread::guard_leave();
            let old = match super::thread::with_apc_irql_stack(|s| s.pop(self.token)) {
                Some(Ok(old)) => old,
                Some(Err(v)) => violation(v),
                None => violation(Violation::NotHeld),
            };
            lower(old);
        }
    }
}

/// Stop the system over a broken IRQL or locking rule, with the Windows
/// bugcheck code where Windows has one for it.
pub(crate) fn violation(v: Violation) -> ! {
    match v {
        Violation::RaiseBelow { current, new } => crate::debug::bugcheck(format_args!(
            "0x00000009 IRQL_NOT_GREATER_OR_EQUAL: raise from {current} to {new}"
        )),
        Violation::LowerAbove { current, new } => crate::debug::bugcheck(format_args!(
            "0x0000000A IRQL_NOT_LESS_OR_EQUAL: lower from {current} to {new}"
        )),
        Violation::Recursive => crate::debug::bugcheck(format_args!(
            "0x0000000F SPIN_LOCK_ALREADY_OWNED: a lock taken twice by one processor"
        )),
        Violation::NotHeld => crate::debug::bugcheck(format_args!(
            "0x00000010 SPIN_LOCK_NOT_OWNED: a lock released by a processor that does not hold it"
        )),
        other => crate::debug::bugcheck(format_args!("lock order violation: {other:?}")),
    }
}

/// Driver entry points and most kernel services run at PASSIVE_LEVEL.
/// Calling one with the IRQL raised (a lock still held, say) is a kernel
/// bug that a driver would only show much later, if at all.
pub(crate) fn expect_passive(what: &str) {
    let level = current();
    if level != PASSIVE_LEVEL {
        crate::debug::bugcheck(format_args!(
            "0x0000000A IRQL_NOT_LESS_OR_EQUAL: {what} at IRQL {level}, not PASSIVE_LEVEL"
        ));
    }
}

#[cfg(feature = "selftest")]
pub(crate) mod testing {
    use super::*;

    /// Negative-test hook exercising `irql::lower` directly (kept private to
    /// `crate::kcore` outside `selftest`).
    pub(crate) fn lower_for_neg_test(level: u8) {
        lower(level);
    }

    /// Raising and lowering move the level and report where it was; taking
    /// locks moves it too, nests in rank order, and leaves nothing held.
    pub(crate) fn self_test() -> Result<(), &'static str> {
        use crate::kcore::{Rank, SpinLock};
        static OUTER: SpinLock<u32> = SpinLock::new(Rank::Pool, 1);
        static INNER: SpinLock<u32> = SpinLock::new(Rank::Pfn, 2);
        static CONSOLE_RANKED: SpinLock<u32> = SpinLock::new(Rank::Console, 3);

        if current() != PASSIVE_LEVEL {
            return Err("the tests do not run at PASSIVE_LEVEL");
        }
        let old = raise(DISPATCH_LEVEL);
        if (old, current()) != (PASSIVE_LEVEL, DISPATCH_LEVEL) {
            return Err("raise did not report the old level and set the new one");
        }
        let old = raise(HIGH_LEVEL);
        if (old, current()) != (DISPATCH_LEVEL, HIGH_LEVEL) {
            return Err("raise from DISPATCH_LEVEL to HIGH_LEVEL went wrong");
        }
        lower(DISPATCH_LEVEL);
        lower(PASSIVE_LEVEL);
        if current() != PASSIVE_LEVEL {
            return Err("lower did not return to PASSIVE_LEVEL");
        }
        {
            let outer = OUTER.lock();
            if current() != DISPATCH_LEVEL {
                return Err("holding a lock did not raise the IRQL to DISPATCH_LEVEL");
            }
            let inner = INNER.lock();
            {
                let console = CONSOLE_RANKED.lock();
                if current() != HIGH_LEVEL {
                    return Err("a console-rank lock did not raise the IRQL to HIGH_LEVEL");
                }
                if *outer + *inner + *console != 6 {
                    return Err("locked values are wrong");
                }
            }
            if current() != DISPATCH_LEVEL {
                return Err("releasing the innermost lock did not restore DISPATCH_LEVEL");
            }
        }
        let depth = {
            let irq = arch::InterruptsOff::new();
            crate::kcore::percpu::PerCpu::held_depth(&irq)
        };
        if depth != 0 || current() != PASSIVE_LEVEL {
            return Err("locks or a raised IRQL were left behind");
        }
        // Verify LIFO `Raised` guards across `APC_LEVEL`, `DISPATCH_LEVEL`, and `HIGH_LEVEL`.
        {
            let _apc = raise_to(nk_ntabi::pcr::APC_LEVEL);
            if current() != nk_ntabi::pcr::APC_LEVEL {
                return Err("raise_to(APC_LEVEL) did not raise IRQL");
            }
            at(DISPATCH_LEVEL, || {
                let _hi = raise_to(HIGH_LEVEL);
                debug_assert_eq!(current(), HIGH_LEVEL);
            });
            if current() != nk_ntabi::pcr::APC_LEVEL {
                return Err(
                    "nested at(DISPATCH_LEVEL)/raise_to(HIGH_LEVEL) did not restore APC_LEVEL",
                );
            }
        }
        if current() != PASSIVE_LEVEL || cpu_stack_depth() != 0 {
            return Err("Raised guards did not restore PASSIVE_LEVEL and empty IRQL stack");
        }
        Ok(())
    }
}
