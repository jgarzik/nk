//! Pure `no_std`, write-only linear GOP framebuffer text console.
//!
//! Renders ASCII text through [`PixelSink`] using
//! [`crate::lib::bootinfo::font8x16`] and a caller-provided RAM cell shadow
//! buffer so scrolling never reads from VRAM (critical on
//! uncached/Write-Combined bare-metal framebuffers) and skips unchanged cells
//! when scrolling.

use crate::lib::bootinfo::Framebuffer;
use crate::lib::bootinfo::font8x16::{self, GLYPH_HEIGHT, GLYPH_WIDTH};

/// Normal boot console palette: light grey text on dark charcoal background.
pub const NORMAL_FG: (u8, u8, u8) = (0xE0, 0xE0, 0xE0);
pub const NORMAL_BG: (u8, u8, u8) = (0x08, 0x0C, 0x12);

/// Fatal bugcheck palette: bright white text on deep blue background.
pub const BUGCHECK_FG: (u8, u8, u8) = (0xFF, 0xFF, 0xFF);
pub const BUGCHECK_BG: (u8, u8, u8) = (0x10, 0x30, 0x70);

/// Maximum character grid dimensions supported (covers up to 2560×1920 at 8×16).
pub const MAX_COLS: usize = 320;
pub const MAX_ROWS: usize = 120;

/// Tab stop width in columns.
const TAB_WIDTH: usize = 8;

/// Write-only pixel destination backed by a 32-bpp linear framebuffer (or a
/// host slice in unit tests).
pub trait PixelSink {
    /// Write one packed 32-bit pixel at pixel index `pixel_offset` from the
    /// framebuffer origin (`y * stride + x`).
    fn write_pixel(&mut self, pixel_offset: usize, pixel: u32);
}

/// Pack `(r, g, b)` according to [`Framebuffer::format`] (`RGBX` or `BGRX`).
#[inline]
pub const fn pack_pixel(format: u32, r: u8, g: u8, b: u8) -> u32 {
    match format {
        Framebuffer::PIXEL_FORMAT_RGBX => (r as u32) | ((g as u32) << 8) | ((b as u32) << 16),
        // Default / BGRX (`PIXEL_FORMAT_BGRX == 4`).
        _ => (b as u32) | ((g as u32) << 8) | ((r as u32) << 16),
    }
}

/// Stateful text-grid console targeting a validated linear [`Framebuffer`].
///
/// The caller owns the RAM shadow buffer (`cells`, length `>= cols * rows`) so
/// this module stays allocation-free.
#[derive(Debug, Clone)]
pub struct FbConsole {
    width: usize,
    height: usize,
    stride: usize,
    cols: usize,
    rows: usize,
    col: usize,
    row: usize,
    fg: u32,
    bg: u32,
    cleared: bool,
}

const fn fb_geometry_valid(fb: Framebuffer) -> bool {
    if !fb.is_present() || fb.stride < fb.width {
        return false;
    }
    let Some(pixels) = (fb.stride as u64).checked_mul(fb.height as u64) else {
        return false;
    };
    let Some(bytes) = pixels.checked_mul(4) else {
        return false;
    };
    fb.size >= bytes
}

impl FbConsole {
    /// Construct a console for `fb`, returning `None` if `fb` is absent,
    /// undersized for its stride/height, or too small to hold even one 8×16
    /// character cell.
    pub const fn new(fb: Framebuffer) -> Option<Self> {
        if !fb_geometry_valid(fb) {
            return None;
        }
        let width = fb.width as usize;
        let height = fb.height as usize;
        let stride = fb.stride as usize;
        let raw_cols = width / GLYPH_WIDTH;
        let raw_rows = height / GLYPH_HEIGHT;
        if raw_cols == 0 || raw_rows == 0 {
            return None;
        }
        let cols = if raw_cols > MAX_COLS {
            MAX_COLS
        } else {
            raw_cols
        };
        let rows = if raw_rows > MAX_ROWS {
            MAX_ROWS
        } else {
            raw_rows
        };
        let fg = pack_pixel(fb.format, NORMAL_FG.0, NORMAL_FG.1, NORMAL_FG.2);
        let bg = pack_pixel(fb.format, NORMAL_BG.0, NORMAL_BG.1, NORMAL_BG.2);
        Some(Self {
            width,
            height,
            stride,
            cols,
            rows,
            col: 0,
            row: 0,
            fg,
            bg,
            cleared: false,
        })
    }

    pub const fn cols(&self) -> usize {
        self.cols
    }

    pub const fn rows(&self) -> usize {
        self.rows
    }

    /// Number of bytes required in the RAM cell shadow buffer (`cols * rows`).
    pub const fn cell_count(&self) -> usize {
        self.cols * self.rows
    }

    #[cfg(test)]
    pub const fn cursor(&self) -> (usize, usize) {
        (self.col, self.row)
    }

    #[cfg(test)]
    pub const fn fg_pixel(&self) -> u32 {
        self.fg
    }

    #[cfg(test)]
    pub const fn bg_pixel(&self) -> u32 {
        self.bg
    }

    /// Clear the entire framebuffer aperture to `self.bg`, reset the shadow
    /// grid to spaces, and home the cursor to `(0, 0)`.
    pub fn clear<S: PixelSink>(&mut self, sink: &mut S, cells: &mut [u8]) {
        let count = self.cell_count().min(cells.len());
        cells[..count].fill(b' ');
        let bg = self.bg;
        for y in 0..self.height {
            let row_off = y * self.stride;
            for x in 0..self.width {
                sink.write_pixel(row_off + x, bg);
            }
        }
        self.col = 0;
        self.row = 0;
        self.cleared = true;
    }

    /// Mark the framebuffer contents stale (for example after a display driver
    /// releases ownership) so the next write cleanly clears and resets the grid.
    pub fn invalidate(&mut self) {
        self.cleared = false;
    }

    /// Write UTF-8 text to the console, lazily clearing the screen on the
    /// first write so attaching the console never blanks the display until
    /// output is actually emitted.
    pub fn write_str<S: PixelSink>(&mut self, sink: &mut S, cells: &mut [u8], text: &str) {
        if !self.cleared {
            self.clear(sink, cells);
        }
        for ch in text.chars() {
            match ch {
                '\n' => self.newline(sink, cells),
                '\r' => self.col = 0,
                '\t' => {
                    if self.col >= self.cols {
                        self.newline(sink, cells);
                    }
                    let spaces = TAB_WIDTH - (self.col % TAB_WIDTH);
                    for _ in 0..spaces {
                        self.put_ascii(sink, cells, b' ');
                    }
                }
                '\x08' => {
                    if self.col > 0 {
                        self.col -= 1;
                    }
                }
                c if c.is_ascii() && (c as u8) >= 0x20 && (c as u8) <= 0x7E => {
                    self.put_ascii(sink, cells, c as u8);
                }
                c if !c.is_ascii() => {
                    // Render non-ASCII codepoints as the visible fallback glyph.
                    self.put_ascii(sink, cells, 0xFF);
                }
                _ => {
                    // Ignore other ASCII control bytes.
                }
            }
        }
    }

    fn put_ascii<S: PixelSink>(&mut self, sink: &mut S, cells: &mut [u8], ch: u8) {
        if self.col >= self.cols {
            self.newline(sink, cells);
        }
        let idx = self.row * self.cols + self.col;
        if let Some(slot) = cells.get_mut(idx) {
            if *slot != ch {
                *slot = ch;
                self.draw_cell(sink, self.col, self.row, ch);
            }
        } else {
            self.draw_cell(sink, self.col, self.row, ch);
        }
        self.col += 1;
    }

    fn newline<S: PixelSink>(&mut self, sink: &mut S, cells: &mut [u8]) {
        self.col = 0;
        if self.row + 1 < self.rows {
            self.row += 1;
            return;
        }
        self.scroll_up(sink, cells);
    }

    /// Scroll the character grid up by one row using only RAM reads and
    /// dirty-cell VRAM writes (zero VRAM reads).
    fn scroll_up<S: PixelSink>(&mut self, sink: &mut S, cells: &mut [u8]) {
        let cols = self.cols;
        let rows = self.rows;
        let needed = cols * rows;
        if cells.len() < needed {
            // Degenerate caller buffer: fall back to clearing screen.
            self.clear(sink, cells);
            return;
        }
        for r in 0..(rows - 1) {
            let dst_base = r * cols;
            let src_base = (r + 1) * cols;
            for c in 0..cols {
                let next = cells[src_base + c];
                if cells[dst_base + c] != next {
                    cells[dst_base + c] = next;
                    self.draw_cell(sink, c, r, next);
                }
            }
        }
        let last_base = (rows - 1) * cols;
        for c in 0..cols {
            if cells[last_base + c] != b' ' {
                cells[last_base + c] = b' ';
                self.draw_cell(sink, c, rows - 1, b' ');
            }
        }
        self.row = rows - 1;
    }

    fn draw_cell<S: PixelSink>(&self, sink: &mut S, col: usize, row: usize, ch: u8) {
        draw_glyph(sink, self.stride, col, row, ch, self.fg, self.bg);
    }
}

/// Draw one 8×16 glyph cell at `(col, row)` using pure pixel writes.
pub fn draw_glyph<S: PixelSink>(
    sink: &mut S,
    stride: usize,
    col: usize,
    row: usize,
    ch: u8,
    fg: u32,
    bg: u32,
) {
    let bits = font8x16::glyph(ch);
    let px_x = col * GLYPH_WIDTH;
    let px_y = row * GLYPH_HEIGHT;
    for (dy, &row_bits) in bits.iter().enumerate() {
        let line_off = (px_y + dy) * stride + px_x;
        for dx in 0..GLYPH_WIDTH {
            let on = (row_bits & (0x80 >> dx)) != 0;
            sink.write_pixel(line_off + dx, if on { fg } else { bg });
        }
    }
}

/// Fill the visible framebuffer `(width x height)` with solid pixel `bg`.
pub fn fill_screen<S: PixelSink>(sink: &mut S, fb: Framebuffer, bg: u32) {
    if !fb_geometry_valid(fb) {
        return;
    }
    let width = fb.width as usize;
    let height = fb.height as usize;
    let stride = fb.stride as usize;
    for y in 0..height {
        let row_off = y * stride;
        for x in 0..width {
            sink.write_pixel(row_off + x, bg);
        }
    }
}

/// Stateless write-only text renderer for forced bugcheck output (`&self`
/// without mutating the normal `FbConsole` or shadow buffer).
///
/// Once the screen fills (`*row >= rows`), further text is dropped rather than
/// overwriting earlier lines so the initial `BUGCHECK:` and `STACK:` lines stay
/// readable.
pub fn write_bugcheck_text<S: PixelSink>(
    sink: &mut S,
    fb: Framebuffer,
    col: &mut usize,
    row: &mut usize,
    text: &str,
) {
    if !fb_geometry_valid(fb) {
        return;
    }
    let cols = (fb.width as usize / GLYPH_WIDTH).min(MAX_COLS);
    let rows = (fb.height as usize / GLYPH_HEIGHT).min(MAX_ROWS);
    if cols == 0 || rows == 0 {
        return;
    }
    let stride = fb.stride as usize;
    let fg = pack_pixel(fb.format, BUGCHECK_FG.0, BUGCHECK_FG.1, BUGCHECK_FG.2);
    let bg = pack_pixel(fb.format, BUGCHECK_BG.0, BUGCHECK_BG.1, BUGCHECK_BG.2);
    for ch in text.chars() {
        if *row >= rows {
            return;
        }
        match ch {
            '\n' => {
                *col = 0;
                *row = row.saturating_add(1);
            }
            '\r' => *col = 0,
            '\x08' => {
                if *col > 0 {
                    *col -= 1;
                }
            }
            '\t' => {
                if *col >= cols {
                    *col = 0;
                    *row = row.saturating_add(1);
                    if *row >= rows {
                        return;
                    }
                }
                let spaces = TAB_WIDTH - (*col % TAB_WIDTH);
                for _ in 0..spaces {
                    if *col >= cols {
                        *col = 0;
                        *row = row.saturating_add(1);
                        if *row >= rows {
                            return;
                        }
                    }
                    draw_glyph(sink, stride, *col, *row, b' ', fg, bg);
                    *col += 1;
                }
            }
            c if c.is_ascii() && (c as u8) >= 0x20 && (c as u8) <= 0x7E => {
                if *col >= cols {
                    *col = 0;
                    *row = row.saturating_add(1);
                    if *row >= rows {
                        return;
                    }
                }
                draw_glyph(sink, stride, *col, *row, c as u8, fg, bg);
                *col += 1;
            }
            c if !c.is_ascii() => {
                if *col >= cols {
                    *col = 0;
                    *row = row.saturating_add(1);
                    if *row >= rows {
                        return;
                    }
                }
                draw_glyph(sink, stride, *col, *row, 0xFF, fg, bg);
                *col += 1;
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MemFb {
        pixels: Vec<u32>,
        writes: usize,
    }

    impl MemFb {
        fn new(stride: usize, height: usize) -> Self {
            Self {
                pixels: vec![0xDEAD_BEEF; stride * height],
                writes: 0,
            }
        }
    }

    impl PixelSink for MemFb {
        fn write_pixel(&mut self, pixel_offset: usize, pixel: u32) {
            self.pixels[pixel_offset] = pixel;
            self.writes += 1;
        }
    }

    fn make_fb(width: u32, height: u32, stride: u32, format: u32) -> Framebuffer {
        Framebuffer::validate(
            0x8000_0000,
            u64::from(stride) * u64::from(height) * 4,
            width,
            height,
            stride,
            format,
        )
        .expect("valid framebuffer")
    }

    #[test]
    fn pack_pixel_rgbx_vs_bgrx() {
        assert_eq!(
            pack_pixel(Framebuffer::PIXEL_FORMAT_RGBX, 0x11, 0x22, 0x33),
            0x0033_2211
        );
        assert_eq!(
            pack_pixel(Framebuffer::PIXEL_FORMAT_BGRX, 0x11, 0x22, 0x33),
            0x0011_2233
        );
    }

    #[test]
    fn rejects_headless_and_tiny_framebuffers() {
        assert!(FbConsole::new(Framebuffer::NONE).is_none());
        assert!(FbConsole::new(make_fb(7, 16, 7, Framebuffer::PIXEL_FORMAT_BGRX)).is_none());
        assert!(FbConsole::new(make_fb(8, 15, 8, Framebuffer::PIXEL_FORMAT_BGRX)).is_none());
        let ok = FbConsole::new(make_fb(8, 16, 8, Framebuffer::PIXEL_FORMAT_BGRX)).unwrap();
        assert_eq!((ok.cols(), ok.rows()), (1, 1));
    }

    #[test]
    fn renders_glyph_with_stride_padding_and_lazy_clear() {
        // 2x2 character grid (16x32) with padded stride=20.
        let fb = make_fb(16, 32, 20, Framebuffer::PIXEL_FORMAT_BGRX);
        let mut con = FbConsole::new(fb).unwrap();
        let mut cells = vec![0u8; con.cell_count()];
        let mut mem = MemFb::new(20, 32);

        // No writes before first text output.
        assert_eq!(mem.writes, 0);

        con.write_str(&mut mem, &mut cells, "A");
        assert_eq!(con.cursor(), (1, 0));
        assert_eq!(cells[0], b'A');
        assert_eq!(cells[1], b' ');

        // Verify glyph 'A' pixels in cell (0,0) match font8x16 exactly.
        let g = font8x16::glyph(b'A');
        for dy in 0..GLYPH_HEIGHT {
            for dx in 0..GLYPH_WIDTH {
                let want = if (g[dy] & (0x80 >> dx)) != 0 {
                    con.fg_pixel()
                } else {
                    con.bg_pixel()
                };
                assert_eq!(mem.pixels[dy * 20 + dx], want, "mismatch at ({dx},{dy})");
            }
            // Padding columns beyond width=16 must stay untouched.
            assert_eq!(mem.pixels[dy * 20 + 16], 0xDEAD_BEEF);
        }
    }

    #[test]
    fn wrap_tabs_cr_and_shadow_scroll_skips_unchanged_cells() {
        // 10 cols x 3 rows = 80x48.
        let fb = make_fb(80, 48, 80, Framebuffer::PIXEL_FORMAT_RGBX);
        let mut con = FbConsole::new(fb).unwrap();
        let mut cells = vec![0u8; con.cell_count()];
        let mut mem = MemFb::new(80, 48);

        con.write_str(&mut mem, &mut cells, "a\tb\rX\n");
        // 'a' at 0, tab moves to col 8 ('b' at 8), '\r' -> 0, 'X' overwrites 'a'.
        assert_eq!(&cells[0..10], b"X       b ");
        assert_eq!(con.cursor(), (0, 1));

        con.write_str(&mut mem, &mut cells, "line2\nline3");
        assert_eq!(&cells[10..20], b"line2     ");
        assert_eq!(&cells[20..30], b"line3     ");
        assert_eq!(con.cursor(), (5, 2));

        // Now scroll by one line: columns 5..10 on rows 1 & 2 are both spaces,
        // and columns 5..8 on row 0 were spaces, so dirty-cell diff skips them!
        let before_writes = mem.writes;
        con.write_str(&mut mem, &mut cells, "\n");
        let scroll_writes = mem.writes - before_writes;
        assert_eq!(&cells[0..10], b"line2     ");
        assert_eq!(&cells[10..20], b"line3     ");
        assert_eq!(&cells[20..30], b"          ");
        assert_eq!(con.cursor(), (0, 2));

        // Full 30-cell redraw would be 30 * 128 = 3840 pixel writes; dirty diff
        // must write strictly fewer pixels.
        assert!(scroll_writes > 0);
        assert!(
            scroll_writes < 30 * GLYPH_WIDTH * GLYPH_HEIGHT,
            "expected dirty-cell scroll to skip unchanged cells, got {scroll_writes} writes"
        );
    }

    #[test]
    fn invalidate_forces_clean_full_clear_on_resume() {
        let fb = make_fb(32, 32, 32, Framebuffer::PIXEL_FORMAT_BGRX);
        let mut con = FbConsole::new(fb).unwrap();
        let mut cells = vec![0u8; con.cell_count()];
        let mut mem = MemFb::new(32, 32);

        con.write_str(&mut mem, &mut cells, "AB");
        // Simulate a display driver overwriting the entire framebuffer.
        mem.pixels.fill(0x0012_3456);
        con.invalidate();
        con.write_str(&mut mem, &mut cells, "X");
        // Bottom-right pixel must be freshly cleared to bg (not stale driver pixel).
        assert_eq!(mem.pixels[31 * 32 + 31], con.bg_pixel());
        assert_eq!(&cells[0..4], b"X   ");
    }

    #[test]
    fn tab_at_pending_wrap_on_non_multiple_of_8_width() {
        // 10 cols (not a multiple of 8) x 2 rows.
        let fb = make_fb(80, 32, 80, Framebuffer::PIXEL_FORMAT_BGRX);
        let mut con = FbConsole::new(fb).unwrap();
        let mut cells = vec![0u8; con.cell_count()];
        let mut mem = MemFb::new(80, 32);

        // Fill all 10 columns of row 0 so cursor sits at pending wrap (col == 10).
        con.write_str(&mut mem, &mut cells, "0123456789\tZ");
        // Tab wraps to col 0 of row 1, then advances 8 spaces to col 8 for 'Z'.
        assert_eq!(&cells[10..20], b"        Z ");
        assert_eq!(con.cursor(), (9, 1));
    }

    #[test]
    fn non_ascii_renders_unknown_glyph_and_control_chars_ignored() {
        let fb = make_fb(32, 16, 32, Framebuffer::PIXEL_FORMAT_BGRX);
        let mut con = FbConsole::new(fb).unwrap();
        let mut cells = vec![0u8; con.cell_count()];
        let mut mem = MemFb::new(32, 16);

        con.write_str(&mut mem, &mut cells, "\x07\u{2603}Z");
        assert_eq!(con.cursor(), (2, 0));
        assert_eq!(cells[0], 0xFF);
        assert_eq!(cells[1], b'Z');
        // Row 2 of UNKNOWN_GLYPH is 0x7E -> pixel (1,2) is foreground.
        assert_eq!(mem.pixels[2 * 32 + 1], con.fg_pixel());
    }

    #[test]
    fn stateless_bugcheck_renderer_stops_when_full_and_handles_oob_row() {
        let fb = make_fb(40, 32, 48, Framebuffer::PIXEL_FORMAT_BGRX);
        let mut mem = MemFb::new(48, 32);
        let bg = pack_pixel(fb.format, BUGCHECK_BG.0, BUGCHECK_BG.1, BUGCHECK_BG.2);
        let fg = pack_pixel(fb.format, BUGCHECK_FG.0, BUGCHECK_FG.1, BUGCHECK_FG.2);
        fill_screen(&mut mem, fb, bg);
        assert_eq!(mem.pixels[0], bg);
        assert_eq!(mem.pixels[40], 0xDEAD_BEEF); // stride padding untouched

        let mut col = 0;
        let mut row = 0;
        write_bugcheck_text(&mut mem, fb, &mut col, &mut row, "STOP!\nline2");
        assert_eq!((col, row), (5, 1));
        let snapshot = mem.pixels.clone();

        // Overflow past the bottom row must not garble row 1 or panic.
        write_bugcheck_text(&mut mem, fb, &mut col, &mut row, "\nshould_not_overwrite");
        assert_eq!(row, 2);
        assert_eq!(mem.pixels, snapshot);
        assert!(mem.pixels[0..48 * 16].contains(&fg));
        assert!(mem.pixels[48 * 16..48 * 32].contains(&fg));

        // Initial usize::MAX row must not overflow or write.
        let mut oob_col = 0;
        let mut oob_row = usize::MAX;
        write_bugcheck_text(&mut mem, fb, &mut oob_col, &mut oob_row, "ignored\n");
        assert_eq!(mem.pixels, snapshot);
    }

    #[test]
    fn handles_clamping_backspace_short_shadow_and_bugcheck_formatting() {
        // Huge framebuffer clamps to MAX_COLS x MAX_ROWS; stride < width rejected.
        let huge = Framebuffer {
            phys: 0x8000_0000,
            size: u64::from(4096u32) * u64::from(4096u32) * 4,
            width: 4096,
            height: 4096,
            stride: 4096,
            format: Framebuffer::PIXEL_FORMAT_BGRX,
        };
        let clamped = FbConsole::new(huge).unwrap();
        assert_eq!((clamped.cols(), clamped.rows()), (MAX_COLS, MAX_ROWS));
        let bad_stride = Framebuffer {
            stride: 100,
            ..huge
        };
        assert!(FbConsole::new(bad_stride).is_none());

        // Backspace, auto-wrap, and short shadow-buffer fallback on scroll.
        let fb = make_fb(24, 32, 24, Framebuffer::PIXEL_FORMAT_BGRX); // 3 cols x 2 rows
        let mut con = FbConsole::new(fb).unwrap();
        let mut mem = MemFb::new(24, 32);
        let mut cells = vec![b' '; con.cell_count()];
        con.write_str(&mut mem, &mut cells, "AB\x08CDE"); // 'A', 'B', BS->col 1, 'C', 'D' wraps, 'E'
        assert_eq!(&cells[0..3], b"ACD");
        assert_eq!(&cells[3..6], b"E  ");
        // Short shadow buffer falls back to clear on scroll without panicking.
        let mut short_cells = vec![b' '; 2];
        con.write_str(&mut mem, &mut short_cells, "123456\n\n");

        // fill_screen / write_bugcheck_text ignore absent or tiny framebuffers.
        let mut c = 0;
        let mut r = 0;
        fill_screen(&mut mem, Framebuffer::NONE, 0);
        write_bugcheck_text(&mut mem, Framebuffer::NONE, &mut c, &mut r, "nope");
        let tiny = make_fb(4, 16, 4, Framebuffer::PIXEL_FORMAT_BGRX);
        write_bugcheck_text(&mut mem, tiny, &mut c, &mut r, "nope");

        // write_bugcheck_text handles \r, \x08, \t (with wrap & bottom stop),
        // printable auto-wrap, non-ASCII (with wrap & bottom stop), and ignored control bytes.
        let fb2 = make_fb(32, 32, 32, Framebuffer::PIXEL_FORMAT_BGRX); // 4 cols x 2 rows
        let mut mem2 = MemFb::new(32, 32);
        let (mut col, mut row) = (0, 0);
        write_bugcheck_text(
            &mut mem2,
            fb2,
            &mut col,
            &mut row,
            "a\x08\r\x07XY\u{2603}Z\t",
        );
        assert_eq!(row, 2);

        // Tab at pending wrap and non-ASCII wrapping onto last row / past bottom.
        let (mut col2, mut row2) = (4, 0);
        write_bugcheck_text(&mut mem2, fb2, &mut col2, &mut row2, "\t");
        assert_eq!(row2, 2);

        let (mut col3, mut row3) = (4, 0);
        write_bugcheck_text(&mut mem2, fb2, &mut col3, &mut row3, "\u{2603}ABC\u{2603}");
        assert_eq!(row3, 2);

        let (mut col4, mut row4) = (4, 1);
        write_bugcheck_text(&mut mem2, fb2, &mut col4, &mut row4, "\t");
        assert_eq!(row4, 2);
        let (mut col5, mut row5) = (4, 1);
        write_bugcheck_text(&mut mem2, fb2, &mut col5, &mut row5, "A");
        assert_eq!(row5, 2);
    }
}
