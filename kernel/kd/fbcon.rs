//! Early UEFI GOP linear framebuffer sink for `kd::console`.
//!
//! Maps only the visible GOP framebuffer (`stride * height * 4` bytes)
//! Write-Combined (`PAGE_WRITECOMBINE`) once `mm::map` is ready, keeps a RAM
//! character shadow grid so scrolling never reads from VRAM, synchronizes
//! display ownership transitions (`InbvNotifyDisplayOwnershipChange`) under
//! `kd::CONSOLE`, and reclaims the display with a re-entrancy-safe high-contrast
//! stop screen on fatal bugchecks.

use super::console::ConsoleSink;
use crate::ex::bootgfx;
use crate::mm;
use alloc::boxed::Box;
use alloc::vec;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use nk_bootinfo::Framebuffer;
use nk_bootinfo::fbcon::{
    BUGCHECK_BG, FbConsole, PixelSink, fill_screen, pack_pixel, write_bugcheck_text,
};
use nk_mm::protect::{PAGE_READWRITE, PAGE_WRITECOMBINE, protection};

/// Command-line policy for the GOP framebuffer console (`fbcon=on|off`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Enable normal boot output automatically when no UART is present; also
    /// render bugchecks when `bugcheck=halt` is requested.
    Auto = 0,
    /// Force normal boot + bugcheck output on GOP even alongside a UART.
    On = 1,
    /// Disable GOP console output completely (normal and bugcheck).
    Off = 2,
}

impl Mode {
    pub fn parse(opt: Option<&str>) -> Self {
        match opt {
            Some("on") => Self::On,
            Some("off") => Self::Off,
            _ => Self::Auto,
        }
    }

    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::On,
            2 => Self::Off,
            _ => Self::Auto,
        }
    }
}

/// Tri-state forced bugcheck state for [`FbSink`].
///
/// Leaving `PANIC_BUSY_OR_FAULTED` set across MMIO writes ensures that if
/// touching VRAM itself triggers a secondary fault during `kd::stop()`,
/// re-entering `on_bugcheck_forced` / `write_str_forced` skips the GOP sink
/// instead of infinitely recursing into a triple fault.
const PANIC_NORMAL: u8 = 0;
const PANIC_BUSY_OR_FAULTED: u8 = 1;
const PANIC_RECLAIMED: u8 = 2;

/// Permanent mapping metadata published only after `FbSink` attaches cleanly.
static ATTACHED: AtomicBool = AtomicBool::new(false);
static MAPPED_BASE: AtomicU64 = AtomicU64::new(0);
static MAPPED_PIXELS: AtomicU64 = AtomicU64::new(0);

/// Write-only volatile MMIO pixel destination over the WC-mapped framebuffer.
struct VramSink {
    base: *mut u32,
    total_pixels: usize,
}

impl PixelSink for VramSink {
    #[inline]
    fn write_pixel(&mut self, pixel_offset: usize, pixel: u32) {
        if pixel_offset < self.total_pixels {
            // SAFETY: `base` is a 4-byte-aligned permanent WC MMIO mapping
            // covering `total_pixels` 32-bit pixels (validated in
            // `FbSink::create`), `pixel_offset < total_pixels` is checked
            // above, and all accesses use raw volatile ops with no Rust
            // references to VRAM.
            unsafe { self.base.add(pixel_offset).write_volatile(pixel) };
        }
    }
}

/// GOP framebuffer [`ConsoleSink`] owned by `kd::CONSOLE`.
pub struct FbSink {
    base: *mut u32,
    mapped_bytes: usize,
    total_pixels: usize,
    fb: Framebuffer,
    con: FbConsole,
    cells: Box<[u8]>,
    normal_enabled: bool,
    bugcheck_enabled: bool,
    normal_writes: u64,
    skipped_owned: u64,
    /// Tri-state bugcheck guard (`PANIC_*`) + cursor used exclusively on the
    /// forced `kd::stop` path (single stopping CPU, zero aliasing with
    /// `con`/`cells`).
    panic_state: AtomicU8,
    panic_col: AtomicUsize,
    panic_row: AtomicUsize,
}

// SAFETY: `FbSink` exclusively owns its permanent WC framebuffer mapping and
// shadow grid. Normal `&mut self` access is serialized by `kd::CONSOLE`;
// `&self` forced bugcheck methods touch only immutable fields, volatile MMIO
// stores, and atomics on the single stopping CPU after other CPUs are halted.
unsafe impl Send for FbSink {}

impl FbSink {
    /// Map the visible GOP framebuffer (`stride * height * 4` bytes)
    /// Write-Combined and allocate the RAM shadow grid.
    /// Must be called outside `kd::CONSOLE` after `mm::map::init()`.
    pub fn create(fb: Framebuffer, normal_enabled: bool, bugcheck_enabled: bool) -> Option<Self> {
        if !normal_enabled && !bugcheck_enabled {
            return None;
        }
        if (fb.phys & 3) != 0 {
            return None;
        }
        let con = FbConsole::new(fb)?;
        // Map only the visible scanline region (`stride * height * 4`), never
        // the full PCI VRAM aperture (which can be 64-512 MiB on bare-metal GPUs).
        let visible_u64 = u64::from(fb.stride)
            .checked_mul(u64::from(fb.height))?
            .checked_mul(size_of::<u32>() as u64)?;
        if visible_u64 == 0 || visible_u64 > fb.size {
            return None;
        }
        let mapped_bytes = usize::try_from(visible_u64).ok()?;
        let total_pixels = mapped_bytes / size_of::<u32>();
        let prot = protection(PAGE_READWRITE | PAGE_WRITECOMBINE)?;
        let va = mm::io::map_physical(fb.phys, mapped_bytes, prot)?;
        if va.align_offset(align_of::<u32>()) != 0 {
            // SAFETY: `va` was just returned by `map_physical` for `mapped_bytes`.
            unsafe { mm::io::unmap_physical(va, mapped_bytes) };
            return None;
        }
        let cells = vec![b' '; con.cell_count()].into_boxed_slice();
        Some(Self {
            base: va.cast::<u32>(),
            mapped_bytes,
            total_pixels,
            fb,
            con,
            cells,
            normal_enabled,
            bugcheck_enabled,
            normal_writes: 0,
            skipped_owned: 0,
            panic_state: AtomicU8::new(PANIC_NORMAL),
            panic_col: AtomicUsize::new(0),
            panic_row: AtomicUsize::new(0),
        })
    }

    pub const fn cols(&self) -> usize {
        self.con.cols()
    }

    pub const fn rows(&self) -> usize {
        self.con.rows()
    }

    pub fn mapped_ptr(&self) -> (*const u32, usize) {
        (self.base.cast_const(), self.total_pixels)
    }

    fn vram(&self) -> VramSink {
        VramSink {
            base: self.base,
            total_pixels: self.total_pixels,
        }
    }
}

impl Drop for FbSink {
    fn drop(&mut self) {
        // SAFETY: `self.base` came from `mm::io::map_physical` for
        // `self.mapped_bytes` in `FbSink::create`, and `Drop` runs only if
        // `FbSink` is dropped outside `kd::CONSOLE` (e.g. if attachment fails).
        unsafe { mm::io::unmap_physical(self.base.cast(), self.mapped_bytes) };
    }
}

impl ConsoleSink for FbSink {
    fn write_str(&mut self, s: &str) {
        if !self.normal_enabled {
            return;
        }
        if bootgfx::is_owned_by_driver() {
            self.skipped_owned = self.skipped_owned.saturating_add(1);
            return;
        }
        let mut vram = self.vram();
        self.con.write_str(&mut vram, &mut self.cells, s);
        self.normal_writes = self.normal_writes.saturating_add(1);
    }

    fn on_display_ownership_change(&mut self, owned: bool) {
        if !owned {
            // Driver released the framebuffer: invalidate our shadow grid so
            // the next write cleanly clears any stale driver graphics.
            self.con.invalidate();
        }
    }

    fn fb_stats(&self) -> Option<(u64, u64)> {
        Some((self.normal_writes, self.skipped_owned))
    }

    fn on_bugcheck_forced(&self) {
        if !self.bugcheck_enabled {
            return;
        }
        // Only enter once; if a secondary error strikes mid-fill, state stays
        // `PANIC_BUSY_OR_FAULTED` so re-entry skips VRAM cleanly.
        if self
            .panic_state
            .compare_exchange(
                PANIC_NORMAL,
                PANIC_BUSY_OR_FAULTED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return;
        }
        let bg = pack_pixel(self.fb.format, BUGCHECK_BG.0, BUGCHECK_BG.1, BUGCHECK_BG.2);
        let mut vram = self.vram();
        fill_screen(&mut vram, self.fb, bg);
        let mut col = 0;
        let mut row = 0;
        write_bugcheck_text(
            &mut vram,
            self.fb,
            &mut col,
            &mut row,
            "*** NK KERNEL STOP ***\n",
        );
        self.panic_col.store(col, Ordering::Relaxed);
        self.panic_row.store(row, Ordering::Relaxed);
        self.panic_state.store(PANIC_RECLAIMED, Ordering::Release);
    }

    fn write_str_forced(&self, s: &str) {
        if self
            .panic_state
            .compare_exchange(
                PANIC_RECLAIMED,
                PANIC_BUSY_OR_FAULTED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return;
        }
        let mut vram = self.vram();
        let mut col = self.panic_col.load(Ordering::Relaxed);
        let mut row = self.panic_row.load(Ordering::Relaxed);
        write_bugcheck_text(&mut vram, self.fb, &mut col, &mut row, s);
        self.panic_col.store(col, Ordering::Relaxed);
        self.panic_row.store(row, Ordering::Relaxed);
        self.panic_state.store(PANIC_RECLAIMED, Ordering::Release);
    }
}

/// Record that the GOP framebuffer console sink was attached to `kd::CONSOLE`.
pub fn mark_attached(base: *const u32, total_pixels: usize) {
    MAPPED_BASE.store(base.addr() as u64, Ordering::Relaxed);
    MAPPED_PIXELS.store(total_pixels as u64, Ordering::Relaxed);
    ATTACHED.store(true, Ordering::Release);
}

#[allow(dead_code)]
pub(crate) fn is_attached() -> bool {
    ATTACHED.load(Ordering::Acquire)
}

#[allow(dead_code)]
pub(crate) fn mapped_vram() -> Option<(*mut u32, usize)> {
    if !is_attached() {
        return None;
    }
    let base = MAPPED_BASE.load(Ordering::Relaxed) as *mut u32;
    let total = MAPPED_PIXELS.load(Ordering::Relaxed) as usize;
    if base.is_null() || total == 0 {
        return None;
    }
    Some((base, total))
}
