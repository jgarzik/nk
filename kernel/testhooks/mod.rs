//! Centralized test-only kernel hooks.
//!
//! New hooks required exclusively by `kernel/selftest/` live here rather than
//! sprinkling `#[cfg(feature = "selftest")]` items across production kernel
//! subsystems. Existing subsystem-local hooks are tracked by a shrinking
//! allowlist in `tools/test_arch.py`.

pub use crate::rt::{unwatch, watch};

/// Run `f` with `KTHREAD.PreviousMode` lowered to `USER_MODE`, unconditionally
/// restoring the prior mode on return or SEH unwind via `ke::seh::drop_on_unwind`.
///
/// Safe because this helper can only *lower* privilege to `USER_MODE` (if the
/// caller was already in `USER_MODE`, restoring `old` leaves it in `USER_MODE`)
/// and the internal guard cannot be leaked via `core::mem::forget`.
pub fn with_user_previous_mode<R>(f: impl FnOnce() -> R) -> R {
    struct Restore(i8);
    impl Drop for Restore {
        fn drop(&mut self) {
            // SAFETY: restoring prior `PreviousMode` saved in `with_user_previous_mode`.
            unsafe { crate::ke::thread::set_previous_mode(self.0) };
        }
    }
    // SAFETY: lowering `PreviousMode` to `USER_MODE` for the duration of `f`;
    // `drop_on_unwind` restores `old` on both normal return and SEH unwind.
    let guard = Restore(unsafe { crate::ke::thread::set_previous_mode(nk_ntabi::io::USER_MODE) });
    crate::ke::seh::drop_on_unwind(guard, |_| f())
}

/// Build a minimal `UserProcessState` for selftest processes created via
/// `ps::process::create_minimal`.
pub fn minimal_user_process_state() -> alloc::boxed::Box<crate::ps::user::UserProcessState> {
    crate::ps::user::UserProcessState::minimal_for_test()
}

/// Single-pass count of pixels within the top `scanlines` rows of the
/// WC-mapped GOP framebuffer matching `pixel_a` and `pixel_b` (`selftest::fbcon`).
pub fn fbcon_count_two_pixels(
    scanlines: usize,
    pixel_a: u32,
    pixel_b: u32,
) -> Option<(usize, usize)> {
    let fb = crate::ex::bootgfx::framebuffer()?;
    let (base, total) = crate::kd::fbcon::mapped_vram()?;
    let rows = scanlines.min(fb.height as usize);
    let width = fb.width as usize;
    let stride = fb.stride as usize;
    let mut a = 0usize;
    let mut b = 0usize;
    for y in 0..rows {
        let row_off = y * stride;
        for x in 0..width {
            let idx = row_off + x;
            if idx < total {
                // SAFETY: `base` is the 4-byte-aligned permanent WC GOP mapping
                // and `idx < total` is bounds-checked above.
                let px = unsafe { base.add(idx).read_volatile() };
                if px == pixel_a {
                    a += 1;
                } else if px == pixel_b {
                    b += 1;
                }
            }
        }
    }
    Some((a, b))
}

/// Write a sentinel pixel into the bottom-right corner of the mapped GOP
/// framebuffer (simulating a display driver drawing while it owns the screen).
pub fn fbcon_write_corner_sentinel(pixel: u32) -> bool {
    let Some(fb) = crate::ex::bootgfx::framebuffer() else {
        return false;
    };
    let Some((base, total)) = crate::kd::fbcon::mapped_vram() else {
        return false;
    };
    let idx = (fb.height as usize - 1) * (fb.stride as usize) + (fb.width as usize - 1);
    if idx >= total {
        return false;
    }
    // SAFETY: `base` is the 4-byte-aligned permanent WC GOP mapping and
    // `idx < total` is bounds-checked above.
    unsafe { base.add(idx).write_volatile(pixel) };
    true
}

/// Read the bottom-right corner pixel of the mapped GOP framebuffer.
pub fn fbcon_read_corner_pixel() -> Option<u32> {
    let fb = crate::ex::bootgfx::framebuffer()?;
    let (base, total) = crate::kd::fbcon::mapped_vram()?;
    let idx = (fb.height as usize - 1) * (fb.stride as usize) + (fb.width as usize - 1);
    if idx >= total {
        return None;
    }
    // SAFETY: as above.
    Some(unsafe { base.add(idx).read_volatile() })
}

/// FNV-1a checksum of the first character row (`0..GLYPH_HEIGHT`) of VRAM so
/// `selftest::fbcon` can verify scrolling actually updated VRAM pixels.
pub fn fbcon_top_row_checksum() -> Option<u64> {
    let fb = crate::ex::bootgfx::framebuffer()?;
    let (base, total) = crate::kd::fbcon::mapped_vram()?;
    let rows = nk_bootinfo::font8x16::GLYPH_HEIGHT.min(fb.height as usize);
    let width = fb.width as usize;
    let stride = fb.stride as usize;
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for y in 0..rows {
        let row_off = y * stride;
        for x in 0..width {
            let idx = row_off + x;
            if idx < total {
                // SAFETY: as above.
                let px = unsafe { base.add(idx).read_volatile() };
                hash ^= u64::from(px);
                hash = hash.wrapping_mul(0x0100_0000_01b3);
            }
        }
    }
    Some(hash)
}
