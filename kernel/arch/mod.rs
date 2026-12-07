//! Architecture layer. Generic code calls the names re-exported here; no
//! `cfg(target_arch)` appears outside this directory.

#[cfg(target_arch = "x86_64")]
#[path = "x86_64/mod.rs"]
mod imp;

#[cfg(target_arch = "aarch64")]
#[path = "aarch64/mod.rs"]
mod imp;

pub use imp::*;

#[cfg(target_arch = "x86_64")]
type IrqState = bool;

#[cfg(target_arch = "aarch64")]
type IrqState = u64;

/// Non-`Copy` witness token proving local processor interrupts were masked by
/// [`interrupts_off`] on this processor.
///
/// Consumed by [`interrupts_restore`] or [`wait_for_interrupt`] so safe code
/// can never forge an unmasking flag or re-enable interrupts inside a region
/// that entered with interrupts already disabled.
#[must_use = "discarding IrqMask leaves local interrupts masked"]
pub struct IrqMask {
    saved: IrqState,
    _not_send: core::marker::PhantomData<*mut ()>,
}

/// Mask local processor interrupts and return a one-shot [`IrqMask`] witness
/// holding the prior enable state for [`interrupts_restore`] or
/// [`wait_for_interrupt`].
#[inline]
pub fn interrupts_off() -> IrqMask {
    IrqMask {
        saved: imp::interrupts_off_raw(),
        _not_send: core::marker::PhantomData,
    }
}

/// Restore the local interrupt mask state witnessed by `mask`.
#[inline]
pub fn interrupts_restore(mask: IrqMask) {
    imp::interrupts_restore_raw(mask.saved);
}

/// Atomically wait for an interrupt and restore the prior interrupt state
/// witnessed by `mask` without a race window. If interrupts were already
/// masked before [`interrupts_off`], leaves them masked and returns without
/// unmasking.
#[inline]
pub fn wait_for_interrupt(mask: IrqMask) {
    imp::wait_for_interrupt_raw(mask.saved);
}

/// RAII guard masking local processor interrupts (`cli` / `daifset #2`) until
/// dropped. `!Send` so interrupts are always restored on the same
/// processor in LIFO order.
#[must_use = "dropping InterruptsOff immediately restores the prior interrupt state"]
pub struct InterruptsOff {
    saved: IrqState,
    _not_send: core::marker::PhantomData<*mut ()>,
}

impl InterruptsOff {
    /// Mask local processor interrupts and save the previous enable state.
    #[inline]
    pub fn new() -> Self {
        Self {
            saved: imp::interrupts_off_raw(),
            _not_send: core::marker::PhantomData,
        }
    }
}

impl Drop for InterruptsOff {
    #[inline]
    fn drop(&mut self) {
        imp::interrupts_restore_raw(self.saved);
    }
}

/// Saved SMAP (x86-64 `RFLAGS.AC`) or PAN (arm64 `PSTATE.PAN`) and entry IRQL
/// state across an armed driver-to-NK export boundary.
///
/// Deliberately non-`Drop` so generated export thunks own zero Rust destructors
/// across potential SEH unwinds (`doc/UNSAFE.md` Rule 7): if a driver unwinds
/// out of an export, `nk_restore_context` restores the driver frame's `AC`/`PAN`
/// bit directly from its captured `CONTEXT`.
#[derive(Clone, Copy)]
#[repr(transparent)]
pub struct SmapSaved(u8);

impl SmapSaved {
    const WAS_OPEN: u8 = 1 << 0;
    const ENTERED_AT_DISPATCH: u8 = 1 << 1;

    #[inline(always)]
    pub(super) const fn new(was_open: bool, entered_at_dispatch: bool) -> Self {
        let open = if was_open { Self::WAS_OPEN } else { 0 };
        let dispatch = if entered_at_dispatch {
            Self::ENTERED_AT_DISPATCH
        } else {
            0
        };
        Self(open | dispatch)
    }

    #[inline(always)]
    pub(super) const fn was_open(self) -> bool {
        (self.0 & Self::WAS_OPEN) != 0
    }

    #[inline(always)]
    pub(super) const fn entered_at_dispatch(self) -> bool {
        (self.0 & Self::ENTERED_AT_DISPATCH) != 0
    }
}
