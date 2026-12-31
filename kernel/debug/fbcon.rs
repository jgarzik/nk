//! Early UEFI GOP linear framebuffer sink for `kd::console`.
//!
//! Maps only the visible GOP framebuffer (`stride * height * 4` bytes)
//! Write-Combined (`PAGE_WRITECOMBINE`) once `mm::map` is ready, keeps a RAM
//! character shadow grid so scrolling never reads from VRAM, synchronizes
//! display ownership transitions (`InbvNotifyDisplayOwnershipChange`) under
//! `kd::CONSOLE`, and reclaims the display with a re-entrancy-safe high-contrast
//! stop screen on fatal bugchecks.

#![forbid(unsafe_code)]

use super::console::ConsoleSink;
use crate::executive::bootgfx;
use crate::lib::bootinfo::Framebuffer;
use crate::lib::bootinfo::fbcon::{
    BUGCHECK_BG, FbConsole, PixelSink, fill_screen, pack_pixel, write_bugcheck_text,
};
use crate::memory::io::{IoMapping, Mmio};
use alloc::boxed::Box;
use alloc::vec;
use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

/// Command-line policy for the GOP framebuffer console (`fbcon=on|off`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Enable normal boot output automatically when no UART is present; also
    /// render bugchecks when `bugcheck=halt` is requested.
    Auto = 0,
    /// Force normal boot + bugcheck output on GOP even alongside a UART.
    On = 1,
    /// Disable GOP console output completely (normal and bugcheck).
    Off = 2,
}

impl Mode {
    pub(crate) fn parse(opt: Option<&str>) -> Self {
        match opt {
            Some("on") => Self::On,
            Some("off") => Self::Off,
            _ => Self::Auto,
        }
    }

    pub(crate) fn from_u8(v: u8) -> Self {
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

/// Write-only volatile MMIO pixel destination over the WC-mapped framebuffer.
struct VramSink<'a> {
    mmio: Mmio<'a>,
    total_pixels: usize,
}

impl PixelSink for VramSink<'_> {
    #[inline]
    fn write_pixel(&mut self, pixel_offset: usize, pixel: u32) {
        if pixel_offset < self.total_pixels {
            self.mmio.write32(pixel_offset * size_of::<u32>(), pixel);
        }
    }
}

/// GOP framebuffer [`ConsoleSink`] owned by `kd::CONSOLE`.
pub(crate) struct FbSink {
    mapping: IoMapping,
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
    // ATOMIC(protocol(IPI and Cross-CPU Barriers)): tri-state transition to lock-free bugcheck console after kd::stop
    panic_state: AtomicU8,
    // ATOMIC(protocol(IPI and Cross-CPU Barriers)): bugcheck console column owned exclusively by stopping CPU
    panic_col: AtomicUsize,
    // ATOMIC(protocol(IPI and Cross-CPU Barriers)): bugcheck console row owned exclusively by stopping CPU
    panic_row: AtomicUsize,
}

impl FbSink {
    /// Compute the visible scanline region size (`stride * height * 4` bytes)
    /// for a validated GOP framebuffer, or `None` if geometry is invalid.
    pub(crate) fn visible_bytes(fb: Framebuffer) -> Option<usize> {
        if (fb.phys & 3) != 0 {
            return None;
        }
        let visible_u64 = u64::from(fb.stride)
            .checked_mul(u64::from(fb.height))?
            .checked_mul(size_of::<u32>() as u64)?;
        if visible_u64 == 0 || visible_u64 > fb.size {
            return None;
        }
        usize::try_from(visible_u64).ok()
    }

    /// Build a GOP framebuffer console over an already-mapped WC [`IoMapping`]
    /// covering [`Self::visible_bytes`] and allocate its RAM shadow grid.
    pub(crate) fn create(
        fb: Framebuffer,
        mapping: IoMapping,
        normal_enabled: bool,
        bugcheck_enabled: bool,
    ) -> Option<Self> {
        if !normal_enabled && !bugcheck_enabled {
            return None;
        }
        let mapped_bytes = Self::visible_bytes(fb)?;
        if mapping.mmio().len() < mapped_bytes
            || !mapping.mmio().base_addr().is_multiple_of(align_of::<u32>())
        {
            return None;
        }
        let con = FbConsole::new(fb)?;
        let total_pixels = mapped_bytes / size_of::<u32>();
        let cells = vec![b' '; con.cell_count()].into_boxed_slice();
        Some(Self {
            mapping,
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

    pub(crate) const fn cols(&self) -> usize {
        self.con.cols()
    }

    pub(crate) const fn rows(&self) -> usize {
        self.con.rows()
    }

    pub(crate) const fn mapped_info(&self) -> (usize, usize) {
        (self.mapping.mmio().base_addr(), self.total_pixels)
    }

    fn vram(&self) -> VramSink<'_> {
        VramSink {
            mmio: self.mapping.mmio(),
            total_pixels: self.total_pixels,
        }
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
        let mut vram = VramSink {
            mmio: self.mapping.mmio(),
            total_pixels: self.total_pixels,
        };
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
