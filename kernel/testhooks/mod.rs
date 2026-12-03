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

/// Count pixels within the top `scanlines` rows of the WC-mapped GOP
/// framebuffer that match `pixel_value` (`selftest::fbcon`).
pub fn fbcon_count_matching_pixels(scanlines: usize, pixel_value: u32) -> Option<usize> {
    let fb = crate::ex::bootgfx::framebuffer()?;
    let (base, total) = crate::kd::fbcon::mapped_vram()?;
    let rows = scanlines.min(fb.height as usize);
    let width = fb.width as usize;
    let stride = fb.stride as usize;
    let mut matches = 0usize;
    for y in 0..rows {
        let row_off = y * stride;
        for x in 0..width {
            let idx = row_off + x;
            if idx < total {
                // SAFETY: `base` is the permanent WC-mapped GOP framebuffer and
                // `idx < total` is bounds-checked above.
                let px = unsafe { base.add(idx).read_volatile() };
                if px == pixel_value {
                    matches += 1;
                }
            }
        }
    }
    Some(matches)
}
