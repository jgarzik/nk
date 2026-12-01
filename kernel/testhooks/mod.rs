//! Centralized test-only kernel hooks (`ARCH-7`).
//!
//! New hooks required exclusively by `kernel/selftest/` live here rather than
//! sprinkling `#[cfg(feature = "selftest")]` items across production kernel
//! subsystems. Existing subsystem-local hooks are tracked by a shrinking
//! allowlist in `tools/test_arch.py`.

pub use crate::rt::{unwatch, watch};

/// Build a minimal `UserProcessState` for selftest processes created via
/// `ps::process::create_minimal`.
pub fn minimal_user_process_state() -> alloc::boxed::Box<crate::ps::user::UserProcessState> {
    crate::ps::user::UserProcessState::minimal_for_test()
}
