//! Boot graphics handoff (`SystemBootGraphicsInformation` class 126, `Inbv*`,
//! and `Bgk*` exports).
//!
//! Stores the linear UEFI GOP framebuffer handed off by `nkload` in
//! [`BootInfo::framebuffer`]. `dxgkrnl.sys` and `BasicDisplay.sys` query class
//! 126 (`SYSTEM_BOOT_GRAPHICS_INFORMATION`) and notify display ownership
//! transitions via `InbvNotifyDisplayOwnershipChange` / `InbvSetVirtualFrameBuffer`.

#![allow(non_snake_case)]

use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, Ordering};
use nk_bootinfo::{BootInfo, Framebuffer};
use nk_kcore::BootOnce;
use nk_ntabi::status::*;

static BOOT_FB: BootOnce<Framebuffer> = BootOnce::new();

/// Whether the display driver (`dxgkrnl` / `BasicDisplay`) has claimed
/// ownership of the boot framebuffer.
// ATOMIC(stat): monotonic latch set when display driver claims GOP framebuffer
static DISPLAY_OWNED_BY_DRIVER: AtomicBool = AtomicBool::new(false);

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

/// `InbvNotifyDisplayOwnershipChange`: called by `dxgkrnl.sys` when claiming or
/// releasing the boot display framebuffer. Returns `STATUS_NOT_IMPLEMENTED`
/// when no boot framebuffer exists (matching `ntoskrnl.exe`), otherwise
/// synchronizes with `kd::CONSOLE` so no in-flight boot-console VRAM writes
/// survive a claim and resuming after release clears stale driver graphics.
pub(crate) extern "C" fn InbvNotifyDisplayOwnershipChange(
    flags: u32,
    _callback: *mut c_void,
) -> NTSTATUS {
    if framebuffer().is_none() {
        return STATUS_NOT_IMPLEMENTED;
    }
    let owned = flags != 0;
    if owned {
        // Publish claim first, then take `kd::CONSOLE` to drain any CPU
        // currently mid-`write_str` before returning to `dxgkrnl.sys`.
        DISPLAY_OWNED_BY_DRIVER.store(true, Ordering::Release);
        crate::debug::on_display_ownership_change(true);
    } else {
        // Invalidate the GOP console shadow grid under `kd::CONSOLE` before
        // clearing `DISPLAY_OWNED_BY_DRIVER` so the first resumed write
        // cleanly clears the framebuffer.
        crate::debug::on_display_ownership_change(false);
        DISPLAY_OWNED_BY_DRIVER.store(false, Ordering::Release);
    }
    STATUS_SUCCESS
}

/// `InbvSetVirtualFrameBuffer`: called by `dxgkrnl.sys` to publish the kernel
/// virtual mapping of the linear framebuffer.
pub(crate) extern "C" fn InbvSetVirtualFrameBuffer(_virtual_fb: *mut c_void) -> NTSTATUS {
    if framebuffer().is_none() {
        return STATUS_NOT_IMPLEMENTED;
    }
    STATUS_SUCCESS
}

/// `BgkDisplayCharacter`: boot graphics console character draw (no-op once
/// display is owned by `dxgkrnl`, `STATUS_NOT_IMPLEMENTED` headless).
pub(crate) extern "C" fn BgkDisplayCharacter(
    _ch: u16,
    _x: u32,
    _y: u32,
    _fg: u32,
    _bg: u32,
) -> NTSTATUS {
    if framebuffer().is_none() {
        return STATUS_NOT_IMPLEMENTED;
    }
    STATUS_SUCCESS
}

/// `BgkGetConsoleState`: query boot graphics console state (0 = inactive).
///
/// # Safety
/// `state` must be null or writable for 4 bytes.
pub(crate) unsafe extern "C" fn BgkGetConsoleState(state: *mut u32) -> NTSTATUS {
    if framebuffer().is_none() {
        return STATUS_NOT_IMPLEMENTED;
    }
    if !state.is_null() {
        // SAFETY: per the contract.
        unsafe { state.write(0) };
    }
    STATUS_SUCCESS
}

/// `BgkSetCursor`: set boot graphics console cursor position.
pub(crate) extern "C" fn BgkSetCursor(_x: u32, _y: u32, _visible: u8) -> NTSTATUS {
    if framebuffer().is_none() {
        return STATUS_NOT_IMPLEMENTED;
    }
    STATUS_SUCCESS
}
