//! Boot graphics handoff (`SystemBootGraphicsInformation` class 126, `Inbv*`,
//! and `Bgk*` exports).
//!
//! Stores the linear UEFI GOP framebuffer handed off by `nkload` in
//! [`BootInfo::framebuffer`]. `dxgkrnl.sys` and `BasicDisplay.sys` query class
//! 126 (`SYSTEM_BOOT_GRAPHICS_INFORMATION`) and notify display ownership
//! transitions via `InbvNotifyDisplayOwnershipChange` / `InbvSetVirtualFrameBuffer`.

#![deny(unsafe_code)]
#![allow(non_snake_case)]

use crate::lib::bootinfo::{BootInfo, Framebuffer};
use crate::lib::kcore::BootOnce;
use core::sync::atomic::{AtomicBool, Ordering};

static BOOT_FB: BootOnce<Framebuffer> = BootOnce::new();

/// Whether the display driver (`dxgkrnl` / `BasicDisplay`) has claimed
/// ownership of the boot framebuffer.
// ATOMIC(stat): monotonic latch set when display driver claims GOP framebuffer
pub(super) static DISPLAY_OWNED_BY_DRIVER: AtomicBool = AtomicBool::new(false);

/// Record the UEFI GOP framebuffer descriptor handed over by `nkload`.
pub(crate) fn init(info: &BootInfo) {
    let fb = info.framebuffer;
    if let Some(valid) =
        Framebuffer::validate(fb.phys, fb.size, fb.width, fb.height, fb.stride, fb.format)
    {
        BOOT_FB.try_init(valid).ok();
        kprintln!(
            "bootgfx: GOP {}x{} stride={} fmt={} phys={:#x} size={:#x}",
            valid.width,
            valid.height,
            valid.stride,
            valid.format,
            valid.phys,
            valid.size
        );
    }
}

/// Active linear boot framebuffer, or `None` on headless boots.
pub(crate) fn framebuffer() -> Option<Framebuffer> {
    BOOT_FB.try_get().copied().filter(Framebuffer::is_present)
}

/// True once a display driver (`dxgkrnl.sys`) has claimed ownership of the
/// boot framebuffer via `InbvNotifyDisplayOwnershipChange`.
pub(crate) fn is_owned_by_driver() -> bool {
    DISPLAY_OWNED_BY_DRIVER.load(Ordering::Acquire)
}

/// True if physical range `[addr, addr + len)` overlaps the boot framebuffer.
pub(crate) fn overlaps_framebuffer(addr: u64, len: u64) -> bool {
    framebuffer().is_some_and(|fb| fb.overlaps(addr, len))
}
