//! Early UEFI GOP linear framebuffer sink for `kd::console`.
//!
//! Maps the validated GOP framebuffer Write-Combined (`PAGE_WRITECOMBINE`) once
//! `mm::map` is ready, keeps a RAM character shadow grid so scrolling never
//! reads from VRAM, pauses normal output automatically once `dxgkrnl.sys`
//! claims display ownership (`InbvNotifyDisplayOwnershipChange`), and reclaims
//! the display with a high-contrast stop screen on fatal bugchecks.

use super::console::ConsoleSink;
use crate::ex::bootgfx;
use crate::mm;
use alloc::boxed::Box;
use alloc::vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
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

/// Diagnostic counters readable without locking `kd::CONSOLE`.
static ATTACHED: AtomicBool = AtomicBool::new(false);
static NORMAL_WRITES: AtomicU64 = AtomicU64::new(0);
static SKIPPED_OWNED: AtomicU64 = AtomicU64::new(0);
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
            // SAFETY: `base` points to `total_pixels` 32-bit pixels inside the
            // permanent WC-mapped linear GOP framebuffer, accessed exclusively
            // while holding `kd::CONSOLE`.
            unsafe { self.base.add(pixel_offset).write_volatile(pixel) };
        }
    }
}

/// GOP framebuffer [`ConsoleSink`] owned by `kd::CONSOLE`.
pub struct FbSink {
    base: *mut u32,
    total_pixels: usize,
    fb: Framebuffer,
    con: FbConsole,
    cells: Box<[u8]>,
    normal_enabled: bool,
    bugcheck_enabled: bool,
    /// Bugcheck cursor state used exclusively on the forced `kd::stop` path
    /// (single stopping CPU, zero aliasing with `con`/`cells`).
    reclaimed: AtomicBool,
    panic_col: AtomicUsize,
    panic_row: AtomicUsize,
}

// SAFETY: `FbSink` exclusively owns its permanent WC framebuffer mapping and
// shadow grid. Normal `&mut self` access is serialized by `kd::CONSOLE`;
// `&self` forced bugcheck methods only touch immutable fields, volatile VRAM
// stores, and atomics on the single stopping CPU after other CPUs are halted.
unsafe impl Send for FbSink {}

impl FbSink {
    /// Map the GOP framebuffer Write-Combined and allocate the RAM shadow grid.
    /// Must be called outside `kd::CONSOLE` after `mm::map::init()`.
    pub fn create(fb: Framebuffer, normal_enabled: bool, bugcheck_enabled: bool) -> Option<Self> {
        if !normal_enabled && !bugcheck_enabled {
            return None;
        }
        let con = FbConsole::new(fb)?;
        let size_bytes = usize::try_from(fb.size).ok()?;
        let total_pixels = size_bytes / size_of::<u32>();
        let prot = protection(PAGE_READWRITE | PAGE_WRITECOMBINE)?;
        let va = mm::io::map_physical(fb.phys, size_bytes, prot)?;
        let cells = vec![b' '; con.cell_count()].into_boxed_slice();
        Some(Self {
            base: va.cast::<u32>(),
            total_pixels,
            fb,
            con,
            cells,
            normal_enabled,
            bugcheck_enabled,
            reclaimed: AtomicBool::new(false),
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
        if let Ok(bytes) = usize::try_from(self.fb.size) {
            // SAFETY: `self.base` came from `mm::io::map_physical` for `bytes`
            // in `FbSink::create`, and `Drop` runs only if `FbSink` is dropped
            // outside `kd::CONSOLE` (e.g. when attachment fails).
            unsafe { mm::io::unmap_physical(self.base.cast(), bytes) };
        }
    }
}

impl ConsoleSink for FbSink {
    fn name(&self) -> &'static str {
        "gop-fb"
    }

    fn write_str(&mut self, s: &str) {
        if self.reclaimed.load(Ordering::Relaxed) {
            self.write_str_forced(s);
            return;
        }
        if !self.normal_enabled {
            return;
        }
        if bootgfx::is_owned_by_driver() {
            SKIPPED_OWNED.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let mut vram = self.vram();
        self.con.write_str(&mut vram, &mut self.cells, s);
        NORMAL_WRITES.fetch_add(1, Ordering::Relaxed);
    }

    fn on_bugcheck_forced(&self) {
        if !self.bugcheck_enabled {
            return;
        }
        self.reclaimed.store(true, Ordering::Relaxed);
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
    }

    fn write_str_forced(&self, s: &str) {
        if !self.reclaimed.load(Ordering::Relaxed) {
            return;
        }
        let mut vram = self.vram();
        let mut col = self.panic_col.load(Ordering::Relaxed);
        let mut row = self.panic_row.load(Ordering::Relaxed);
        write_bugcheck_text(&mut vram, self.fb, &mut col, &mut row, s);
        self.panic_col.store(col, Ordering::Relaxed);
        self.panic_row.store(row, Ordering::Relaxed);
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
pub(crate) fn stats() -> (u64, u64) {
    (
        NORMAL_WRITES.load(Ordering::Relaxed),
        SKIPPED_OWNED.load(Ordering::Relaxed),
    )
}

#[allow(dead_code)]
pub(crate) fn mapped_vram() -> Option<(*const u32, usize)> {
    if !is_attached() {
        return None;
    }
    let base = MAPPED_BASE.load(Ordering::Relaxed) as *const u32;
    let total = MAPPED_PIXELS.load(Ordering::Relaxed) as usize;
    if base.is_null() || total == 0 {
        return None;
    }
    Some((base, total))
}
