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

/// Permanent GOP framebuffer console VRAM mapping metadata recorded once when
/// `FbSink` attaches (`(base_addr, total_pixels)`).
static FBCON_MAPPED_VRAM: nk_ke::BootOnce<(usize, usize)> = nk_ke::BootOnce::new();

/// Record that the GOP framebuffer console sink attached to `kd::CONSOLE`.
pub fn record_fbcon_attached(base_addr: usize, total_pixels: usize) {
    let _ = FBCON_MAPPED_VRAM.try_init((base_addr, total_pixels));
}

/// Whether the GOP framebuffer console sink is currently attached.
pub fn fbcon_is_attached() -> bool {
    FBCON_MAPPED_VRAM.is_initialized()
}

fn fbcon_mapped_vram() -> Option<(*mut u32, usize)> {
    let &(base, total) = FBCON_MAPPED_VRAM.try_get()?;
    if base == 0 || total == 0 {
        return None;
    }
    Some((base as *mut u32, total))
}

/// Single-pass count of pixels within the top `scanlines` rows of the
/// WC-mapped GOP framebuffer matching `pixel_a` and `pixel_b` (`selftest::fbcon`).
pub fn fbcon_count_two_pixels(
    scanlines: usize,
    pixel_a: u32,
    pixel_b: u32,
) -> Option<(usize, usize)> {
    let fb = crate::ex::bootgfx::framebuffer()?;
    let (base, total) = fbcon_mapped_vram()?;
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
    let Some((base, total)) = fbcon_mapped_vram() else {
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
    let (base, total) = fbcon_mapped_vram()?;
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
    let (base, total) = fbcon_mapped_vram()?;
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

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

/// Monotonic count of successful non-RAW volume mounts completed via
/// `io::mount::mounted_by`, used by tests to confirm a fresh remount.
static MOUNT_COUNT: AtomicU64 = AtomicU64::new(0);

/// Record a successful non-RAW filesystem mount.
pub fn note_mount() {
    MOUNT_COUNT.fetch_add(1, Ordering::Release);
}

/// Number of successful non-RAW filesystem mounts since boot.
pub fn mount_count() -> u64 {
    MOUNT_COUNT.load(Ordering::Acquire)
}

/// Fault-injection flag for `io::paging::send`: forces the next paging IRP
/// allocation to fail as if pool were exhausted.
static PAGING_FAIL_NEXT: AtomicBool = AtomicBool::new(false);

/// Have the next paging request fail for want of an IRP.
pub fn fail_next_allocation() {
    PAGING_FAIL_NEXT.store(true, Ordering::Release);
}

/// Consume the paging fault-injection flag.
pub fn take_paging_fail() -> bool {
    PAGING_FAIL_NEXT.swap(false, Ordering::AcqRel)
}

/// Last ACPI driver dispatch table address passed to `HalInitPowerManagement`
/// (observed by `hal::acpi::test`).
static ACPI_DRIVER_TABLE: AtomicUsize = AtomicUsize::new(0);

/// Record the driver table address passed to `HalInitPowerManagement`.
pub fn record_acpi_driver_table(addr: usize) {
    ACPI_DRIVER_TABLE.store(addr, Ordering::Release);
}

/// Read the last recorded ACPI driver table address.
pub fn acpi_driver_table() -> usize {
    ACPI_DRIVER_TABLE.load(Ordering::Acquire)
}

/// Swap the recorded ACPI driver table address, returning the previous value.
pub fn swap_acpi_driver_table(addr: usize) -> usize {
    ACPI_DRIVER_TABLE.swap(addr, Ordering::AcqRel)
}

/// Optional synthetic `KiUserCallbackDispatcher` address used ONLY by
/// `process::create_minimal` kernel self-tests that have no mapped `ntdll.dll`.
static TEST_CALLBACK_DISPATCHER: AtomicU64 = AtomicU64::new(0);

/// Set or clear the fallback callback dispatcher VA for minimal self-test processes.
pub fn set_test_callback_dispatcher(va: u64) {
    TEST_CALLBACK_DISPATCHER.store(va, Ordering::Release);
}

/// Read the synthetic callback dispatcher VA (or `0` when none is installed).
pub fn test_callback_dispatcher() -> u64 {
    TEST_CALLBACK_DISPATCHER.load(Ordering::Acquire)
}

/// Exception observer for Ring 3 / EL0 isolation self-tests (`selftest::user`).
static OBSERVER_ARMED: AtomicBool = AtomicBool::new(false);
static OBSERVER_CODE: AtomicU32 = AtomicU32::new(0);
static OBSERVER_PC: AtomicU64 = AtomicU64::new(0);
static OBSERVER_INFO0: AtomicU64 = AtomicU64::new(0);
static OBSERVER_INFO1: AtomicU64 = AtomicU64::new(0);

/// Arm or disarm the user-mode exception observer used by `user.stub`.
pub fn set_exception_observer(armed: bool) {
    if armed {
        OBSERVER_CODE.store(0, Ordering::Relaxed);
        OBSERVER_PC.store(0, Ordering::Relaxed);
        OBSERVER_INFO0.store(0, Ordering::Relaxed);
        OBSERVER_INFO1.store(0, Ordering::Relaxed);
    }
    OBSERVER_ARMED.store(armed, Ordering::Release);
}

/// Last user-mode exception recorded while the observer was armed:
/// `(code, pc, info0, info1)`.
pub fn observed_exception() -> (u32, u64, u64, u64) {
    (
        OBSERVER_CODE.load(Ordering::Acquire),
        OBSERVER_PC.load(Ordering::Acquire),
        OBSERVER_INFO0.load(Ordering::Acquire),
        OBSERVER_INFO1.load(Ordering::Acquire),
    )
}

/// If the selftest exception observer is armed, record `(code, pc, info0, info1)`,
/// disarm the observer, and return `true` so the caller terminates the thread.
pub fn capture_user_observer(code: u32, pc: u64, info0: u64, info1: u64) -> bool {
    if OBSERVER_ARMED.load(Ordering::Acquire) {
        OBSERVER_CODE.store(code, Ordering::Relaxed);
        OBSERVER_PC.store(pc, Ordering::Relaxed);
        OBSERVER_INFO0.store(info0, Ordering::Relaxed);
        OBSERVER_INFO1.store(info1, Ordering::Relaxed);
        OBSERVER_ARMED.store(false, Ordering::Release);
        true
    } else {
        false
    }
}
