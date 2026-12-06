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
            saved: interrupts_off(),
            _not_send: core::marker::PhantomData,
        }
    }
}

impl Drop for InterruptsOff {
    #[inline]
    fn drop(&mut self) {
        interrupts_restore(self.saved);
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
