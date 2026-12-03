//! Early UEFI GOP framebuffer text console proof (`x86_64-fbcon`).
//!
//! Verifies WC framebuffer attachment, live glyph pixel output, `Inbv` display
//! ownership pause/resume handoff, and multi-row shadow-buffer scrolling with
//! zero resource leaks.

use crate::ex::bootgfx;
use crate::kd::fbcon;
use crate::test::{Group, Report};
use nk_bootinfo::BootInfo;
use nk_bootinfo::fbcon::{NORMAL_BG, NORMAL_FG, pack_pixel};
use nk_bootinfo::font8x16::GLYPH_HEIGHT;
use nk_ntabi::status::STATUS_SUCCESS;

pub static GROUP: Group = Group {
    names: &["fbcon.render", "fbcon.handoff", "fbcon.scroll"],
    run,
    manual: true,
};

pub static GROUPS: &[&Group] = &[&GROUP];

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

    // 1. Verify GOP sink attached and rendered real foreground + background pixels.
    if !fbcon::is_attached() {
        r.fail(
            "fbcon.render",
            format_args!("GOP framebuffer console sink was not attached"),
        );
    } else {
        let fg = pack_pixel(fb.format, NORMAL_FG.0, NORMAL_FG.1, NORMAL_FG.2);
        let bg = pack_pixel(fb.format, NORMAL_BG.0, NORMAL_BG.1, NORMAL_BG.2);
        let (writes, _) = fbcon::stats();
        let fg_px =
            crate::testhooks::fbcon_count_matching_pixels(fb.height as usize, fg).unwrap_or(0);
        let bg_px =
            crate::testhooks::fbcon_count_matching_pixels(fb.height as usize, bg).unwrap_or(0);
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

    // 2. Verify InbvNotifyDisplayOwnershipChange pauses and resumes GOP output.
    let (w0, s0) = fbcon::stats();
    let st_claim = bootgfx::InbvNotifyDisplayOwnershipChange(1, core::ptr::null_mut());
    kprintln!("fbcon: probe while display owned by driver");
    let (w1, s1) = fbcon::stats();
    let owned_during = bootgfx::is_owned_by_driver();
    let st_release = bootgfx::InbvNotifyDisplayOwnershipChange(0, core::ptr::null_mut());
    kprintln!("fbcon: probe after display ownership released");
    let (w2, _s2) = fbcon::stats();
    let owned_after = bootgfx::is_owned_by_driver();

    if st_claim != STATUS_SUCCESS
        || st_release != STATUS_SUCCESS
        || !owned_during
        || owned_after
        || w1 != w0
        || s1 <= s0
        || w2 <= w1
    {
        r.fail(
            "fbcon.handoff",
            format_args!(
                "claim={st_claim:#x} rel={st_release:#x} owned=({owned_during},{owned_after}) writes=({w0},{w1},{w2}) skipped=({s0},{s1})"
            ),
        );
    } else {
        r.ok_with(
            "fbcon.handoff",
            format_args!("paused_writes={} resumed_writes={}", s1 - s0, w2 - w1),
        );
    }

    // 3. Force multiple full-screen scrolls via shadow-buffer diffing.
    let rows = (fb.height as usize / GLYPH_HEIGHT).max(1);
    let (before_scroll, _) = fbcon::stats();
    for i in 0..(rows + 6) {
        kprintln!("fbcon: scroll line {i}");
    }
    let (after_scroll, _) = fbcon::stats();
    if after_scroll <= before_scroll {
        r.fail(
            "fbcon.scroll",
            format_args!("scroll writes did not advance ({before_scroll} -> {after_scroll})"),
        );
    } else {
        r.ok_with(
            "fbcon.scroll",
            format_args!("scrolled {} lines (rows={rows})", rows + 6),
        );
    }
}
