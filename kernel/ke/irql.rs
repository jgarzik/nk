//! The interrupt request level of the current processor.
//!
//! Where the level lives is the architecture's business (`arch::irql`):
//! register `CR8` on x86-64 (local APIC TPR), and the GICv3 priority mask
//! (`ICC_PMR_EL1`) on arm64 — NK keeps no shadow IRQL variable in memory.
//! The rules for changing it are the same everywhere and are checked on
//! every change.

use crate::arch;
use nk_ke::Violation;
pub use nk_ntabi::pcr::{DISPATCH_LEVEL, HIGH_LEVEL, PASSIVE_LEVEL};

pub fn current() -> u8 {
    arch::irql()
}

/// Raise the IRQL to `new` and return the level it was at. Raising to a
/// lower level is a bug and stops the system.
pub fn raise(new: u8) -> u8 {
    let old = current();
    if let Err(v) = nk_ke::check_raise(old, new) {
        violation(v);
    }
    // SAFETY: `check_raise` verified `new >= old`.
    unsafe { arch::set_irql(new) };
    old
}

/// Lower the IRQL to `new`. Lowering to a higher level is a bug and stops
/// the system.
pub fn lower(new: u8) {
    if let Err(v) = nk_ke::check_lower(current(), new) {
        violation(v);
    }
    // SAFETY: `check_lower` verified `new <= current`.
    unsafe { arch::set_irql(new) };
}

/// Update this processor's `DISPATCH_LEVEL`+ IRQL guard stack with interrupts off.
fn cpu_stack<R>(f: impl FnOnce(&mut nk_ke::IrqlStack<16>) -> R) -> R {
    let _irq = arch::InterruptsOff::new();
    // SAFETY: interrupts are masked on this processor for the duration of `f`.
    f(unsafe { arch::percpu().irql_stack() })
}

/// Current depth of `DISPATCH_LEVEL`+ [`Raised`] guards on this processor.
pub(super) fn cpu_stack_depth() -> u8 {
    cpu_stack(|s| s.depth() as u8)
}

/// RAII guard holding the processor at a raised IRQL (`KE-9`, `ARCH-15`).
///
/// Enforces strict LIFO drop order against both sibling [`Raised`] guards and
/// ranked [`SpinLock`](super::SpinLock) guards:
/// - `DISPATCH_LEVEL`+ guards push onto the per-CPU `IrqlStack` and count as
///   per-CPU spin guards (`ARCH-16`).
/// - `< DISPATCH_LEVEL` (`APC_LEVEL`) guards push onto the running thread's
///   `apc_irql_stack` (so CPU migration at `APC_LEVEL` remains valid) and
///   count as thread-affine live guards (`ARCH-16`).
#[must_use = "dropping Raised immediately restores the prior IRQL"]
pub struct Raised {
    token: u16,
    per_cpu: bool,
    held_depth: u8,
    _not_send: core::marker::PhantomData<*mut ()>,
}

/// Raise IRQL to `level` and return a LIFO-checked [`Raised`] guard.
pub fn raise_to(level: u8) -> Raised {
    if level >= DISPATCH_LEVEL {
        let res = {
            let _irq = arch::InterruptsOff::new();
            let old = current();
            if let Err(v) = nk_ke::check_raise(old, level) {
                Err(v)
            } else {
                // SAFETY: interrupts are masked on this processor across reading
                // `old`, recording `held_depth`, pushing onto the per-CPU
                // `IrqlStack`, raising IRQL to `>= DISPATCH_LEVEL`, and
                // incrementing `spin_guard_enter`, so preemption cannot migrate
                // this thread off-CPU between `push` and `set_irql`.
                let held_depth = unsafe { arch::percpu().held() }.depth() as u8;
                // SAFETY: interrupts are masked on this processor.
                match unsafe { arch::percpu().irql_stack() }.push(old) {
                    Ok(token) => {
                        // SAFETY: `check_raise` verified `level >= old`.
                        unsafe { arch::set_irql(level) };
                        arch::percpu().spin_guard_enter();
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
    if let Err(v) = nk_ke::check_raise(old, level) {
        violation(v);
    }
    match super::thread::with_apc_irql_stack(|s| s.push(old)) {
        Some(Ok(token)) => {
            // SAFETY: `check_raise` verified `level >= old`.
            unsafe { arch::set_irql(level) };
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
                let _irq = arch::InterruptsOff::new();
                // SAFETY: interrupts are masked on this processor.
                let held_depth = unsafe { arch::percpu().held() }.depth() as u8;
                // SAFETY: interrupts are masked on this processor.
                match unsafe { arch::percpu().irql_stack() }.push(old) {
                    Ok(token) => {
                        // SAFETY: `check_raise` verified `level >= old`.
                        unsafe { arch::set_irql(level) };
                        arch::percpu().spin_guard_enter();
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

/// Run `f` at `level` (or higher, if already above `level`? No — raises to
/// `level`, bugchecking if `level < current()`), restoring the prior IRQL on return.
#[inline]
pub fn at<R>(level: u8, f: impl FnOnce() -> R) -> R {
    let _guard = raise_to(level);
    f()
}

impl Drop for Raised {
    fn drop(&mut self) {
        if self.per_cpu {
            let err = {
                let _irq = arch::InterruptsOff::new();
                // SAFETY: interrupts are masked on this processor across the
                // LIFO check, `IrqlStack::pop`, `spin_guard_leave`, and IRQL
                // restore so no interrupt or migration can split the teardown.
                let held = unsafe { arch::percpu().held() }.depth() as u8;
                if held != self.held_depth {
                    Some(Violation::NotInnermost)
                } else {
                    // SAFETY: interrupts are masked on this processor.
                    match unsafe { arch::percpu().irql_stack() }.pop(self.token) {
                        Ok(old) => {
                            if let Err(v) = nk_ke::check_lower(current(), old) {
                                Some(v)
                            } else {
                                arch::percpu().spin_guard_leave();
                                // SAFETY: `check_lower` verified `old <= current()`.
                                unsafe { arch::set_irql(old) };
                                None
                            }
                        }
                        Err(v) => Some(v),
                    }
                }
            };
            if let Some(v) = err {
                violation(v);
            }
        } else {
            if super::spinlock::held_depth() as u8 != self.held_depth || cpu_stack_depth() != 0 {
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
pub fn violation(v: Violation) -> ! {
    match v {
        Violation::RaiseBelow { current, new } => crate::kd::bugcheck(format_args!(
            "0x00000009 IRQL_NOT_GREATER_OR_EQUAL: raise from {current} to {new}"
        )),
        Violation::LowerAbove { current, new } => crate::kd::bugcheck(format_args!(
            "0x0000000A IRQL_NOT_LESS_OR_EQUAL: lower from {current} to {new}"
        )),
        Violation::Recursive => crate::kd::bugcheck(format_args!(
            "0x0000000F SPIN_LOCK_ALREADY_OWNED: a lock taken twice by one processor"
        )),
        Violation::NotHeld => crate::kd::bugcheck(format_args!(
            "0x00000010 SPIN_LOCK_NOT_OWNED: a lock released by a processor that does not hold it"
        )),
        other => crate::kd::bugcheck(format_args!("lock order violation: {other:?}")),
    }
}

/// Driver entry points and most kernel services run at PASSIVE_LEVEL.
/// Calling one with the IRQL raised (a lock still held, say) is a kernel
/// bug that a driver would only show much later, if at all.
pub fn expect_passive(what: &str) {
    let level = current();
    if level != PASSIVE_LEVEL {
        crate::kd::bugcheck(format_args!(
            "0x0000000A IRQL_NOT_LESS_OR_EQUAL: {what} at IRQL {level}, not PASSIVE_LEVEL"
        ));
    }
}

#[cfg(feature = "selftest")]
/// Raising and lowering move the level and report where it was; taking
/// locks moves it too, nests in rank order, and leaves nothing held.
pub fn self_test() -> Result<(), &'static str> {
    use super::{Rank, SpinLock};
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
    let old = raise(HIGH_LEVEL);
    // SAFETY: raised for the read, which ends with the statement.
    let depth = unsafe { arch::percpu().held() }.depth();
    lower(old);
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
            return Err("nested at(DISPATCH_LEVEL)/raise_to(HIGH_LEVEL) did not restore APC_LEVEL");
        }
    }
    if current() != PASSIVE_LEVEL || cpu_stack_depth() != 0 {
        return Err("Raised guards did not restore PASSIVE_LEVEL and empty IRQL stack");
    }
    Ok(())
}
