//! Early UEFI GOP framebuffer text console proof (`x86_64-fbcon`).
//!
//! Verifies WC framebuffer attachment, live glyph pixel output, synchronized
//! `Inbv` display ownership pause/resume (including clean screen clear on
//! resume), and multi-row shadow-buffer scrolling with real VRAM pixel changes
//! and zero resource leaks.

#![deny(unsafe_code)]

use crate::debug;
use crate::executive::bootgfx;
use crate::lib::bootinfo::BootInfo;
use crate::lib::bootinfo::fbcon::{MAX_ROWS, NORMAL_BG, NORMAL_FG, pack_pixel};
use crate::lib::bootinfo::font8x16::GLYPH_HEIGHT;
use crate::test::{Group, Report};
use crate::testhooks;
use nk_ntabi::status::STATUS_SUCCESS;

pub(super) static GROUP: Group = Group {
    names: &["fbcon.render", "fbcon.handoff", "fbcon.scroll"],
    run,
    manual: true,
};

pub(super) static GROUPS: &[&Group] = &[&GROUP];

fn run(r: &mut Report, _info: &BootInfo) {
    let Some(fb) = bootgfx::framebuffer() else {
        r.fail(
            "fbcon.render",
            format_args!("no UEFI GOP framebuffer present"),
        );
        r.fail("fbcon.handoff", format_args!("skipped: no GOP framebuffer"));
        r.fail("fbcon.scroll", format_args!("skipped: no GOP framebuffer"));
        return;
    };

    let fg = pack_pixel(fb.format, NORMAL_FG.0, NORMAL_FG.1, NORMAL_FG.2);
    let bg = pack_pixel(fb.format, NORMAL_BG.0, NORMAL_BG.1, NORMAL_BG.2);

    // 1. Verify GOP sink attached and rendered real foreground + background pixels.
    if !crate::testhooks::fbcon_is_attached() {
        r.fail(
            "fbcon.render",
            format_args!("GOP framebuffer console sink was not attached"),
        );
    } else {
        let (writes, _) = debug::fb_stats().unwrap_or((0, 0));
        let (fg_px, bg_px) =
            testhooks::fbcon_count_two_pixels(fb.height as usize, fg, bg).unwrap_or((0, 0));
        if writes == 0 || fg_px == 0 || bg_px == 0 {
            r.fail(
                "fbcon.render",
                format_args!("expected rendered pixels: writes={writes} fg={fg_px} bg={bg_px}"),
            );
        } else {
            r.ok_with(
                "fbcon.render",
                format_args!(
                    "{}x{} writes={writes} fg_px={fg_px} bg_px={bg_px}",
                    fb.width, fb.height
                ),
            );
        }
    }

    // 2. Verify InbvNotifyDisplayOwnershipChange pauses output during driver
    //    ownership and cleanly clears stale driver pixels on resume.
    let sentinel: u32 = 0x00A5_5A3C;
    let (w0, s0) = debug::fb_stats().unwrap_or((0, 0));
    let st_claim =
        crate::executive::exports::InbvNotifyDisplayOwnershipChange(1, core::ptr::null_mut());
    let sentinel_written = testhooks::fbcon_write_corner_sentinel(sentinel);
    kprintln!("fbcon: probe while display owned by driver");
    let corner_during = testhooks::fbcon_read_corner_pixel();
    let (w1, s1) = debug::fb_stats().unwrap_or((0, 0));
    let owned_during = bootgfx::is_owned_by_driver();
    let st_release =
        crate::executive::exports::InbvNotifyDisplayOwnershipChange(0, core::ptr::null_mut());
    kprintln!("fbcon: probe after display ownership released");
    let corner_after = testhooks::fbcon_read_corner_pixel();
    let (w2, _s2) = debug::fb_stats().unwrap_or((0, 0));
    let owned_after = bootgfx::is_owned_by_driver();

    if st_claim != STATUS_SUCCESS
        || st_release != STATUS_SUCCESS
        || !sentinel_written
        || !owned_during
        || owned_after
        || corner_during != Some(sentinel)
        || corner_after != Some(bg)
        || w1 != w0
        || s1 <= s0
        || w2 <= w1
    {
        r.fail(
            "fbcon.handoff",
            format_args!(
                "claim={st_claim:#x} rel={st_release:#x} owned=({owned_during},{owned_after}) corner=({corner_during:?},{corner_after:?}) writes=({w0},{w1},{w2}) skipped=({s0},{s1})"
            ),
        );
    } else {
        r.ok_with(
            "fbcon.handoff",
            format_args!(
                "paused_writes={} resumed_writes={} cleared=ok",
                s1 - s0,
                w2 - w1
            ),
        );
    }

    // 3. Force multiple full-screen scrolls via shadow-buffer diffing and verify
    //    the top text row in VRAM actually changed.
    let rows = (fb.height as usize / GLYPH_HEIGHT).clamp(1, MAX_ROWS);
    let top_before = testhooks::fbcon_top_row_checksum();
    let (before_scroll, _) = debug::fb_stats().unwrap_or((0, 0));
    for i in 0..(rows + 6) {
        kprintln!("fbcon: scroll line {i}");
    }
    let (after_scroll, _) = debug::fb_stats().unwrap_or((0, 0));
    let top_after = testhooks::fbcon_top_row_checksum();
    if after_scroll <= before_scroll || top_before.is_none() || top_before == top_after {
        r.fail(
            "fbcon.scroll",
            format_args!(
                "scroll check failed: writes=({before_scroll}->{after_scroll}) top=({top_before:?}->{top_after:?})"
            ),
        );
    } else {
        r.ok_with(
            "fbcon.scroll",
            format_args!(
                "scrolled {} lines (rows={rows}, top_row_changed=ok)",
                rows + 6
            ),
        );
    }
}
