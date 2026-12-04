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
/// dropped (`ARCH-15`). `!Send` so interrupts are always restored on the same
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
