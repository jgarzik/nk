//! Boot graphics handoff (`SystemBootGraphicsInformation` class 126, `Inbv*`,
//! and `Bgk*` exports).
//!
//! Stores the linear UEFI GOP framebuffer handed off by `nkload` in
//! [`BootInfo::framebuffer`]. `dxgkrnl.sys` and `BasicDisplay.sys` query class
//! 126 (`SYSTEM_BOOT_GRAPHICS_INFORMATION`) and notify display ownership
//! transitions via `InbvNotifyDisplayOwnershipChange` / `InbvSetVirtualFrameBuffer`.

#![allow(non_snake_case)]

use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use nk_bootinfo::{BootInfo, Framebuffer};
use nk_ntabi::status::*;

static FB_PHYS: AtomicU64 = AtomicU64::new(0);
static FB_SIZE: AtomicU64 = AtomicU64::new(0);
static FB_WIDTH: AtomicU32 = AtomicU32::new(0);
static FB_HEIGHT: AtomicU32 = AtomicU32::new(0);
static FB_STRIDE: AtomicU32 = AtomicU32::new(0);
static FB_FORMAT: AtomicU32 = AtomicU32::new(0);

/// Whether the display driver (`dxgkrnl` / `BasicDisplay`) has claimed
/// ownership of the boot framebuffer.
static DISPLAY_OWNED_BY_DRIVER: AtomicBool = AtomicBool::new(false);
/// Virtual address registered by `InbvSetVirtualFrameBuffer`.
static VIRTUAL_FB: AtomicU64 = AtomicU64::new(0);

/// Record the UEFI GOP framebuffer descriptor handed over by `nkload`.
pub fn init(info: &BootInfo) {
    let fb = info.framebuffer;
    if let Some(valid) =
        Framebuffer::validate(fb.phys, fb.size, fb.width, fb.height, fb.stride, fb.format)
    {
        FB_PHYS.store(valid.phys, Ordering::Relaxed);
        FB_SIZE.store(valid.size, Ordering::Relaxed);
        FB_WIDTH.store(valid.width, Ordering::Relaxed);
        FB_HEIGHT.store(valid.height, Ordering::Relaxed);
        FB_STRIDE.store(valid.stride, Ordering::Relaxed);
        FB_FORMAT.store(valid.format, Ordering::Release);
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
pub fn framebuffer() -> Option<Framebuffer> {
    let format = FB_FORMAT.load(Ordering::Acquire);
    if format == Framebuffer::PIXEL_FORMAT_UNKNOWN {
        return None;
    }
    let fb = Framebuffer {
        phys: FB_PHYS.load(Ordering::Relaxed),
        size: FB_SIZE.load(Ordering::Relaxed),
        width: FB_WIDTH.load(Ordering::Relaxed),
        height: FB_HEIGHT.load(Ordering::Relaxed),
        stride: FB_STRIDE.load(Ordering::Relaxed),
        format,
    };
    fb.is_present().then_some(fb)
}

/// True once a display driver (`dxgkrnl.sys`) has claimed ownership of the
/// boot framebuffer via `InbvNotifyDisplayOwnershipChange`.
pub fn is_owned_by_driver() -> bool {
    DISPLAY_OWNED_BY_DRIVER.load(Ordering::Acquire)
}

/// True if physical range `[addr, addr + len)` overlaps the boot framebuffer.
pub fn overlaps_framebuffer(addr: u64, len: u64) -> bool {
    framebuffer().is_some_and(|fb| fb.overlaps(addr, len))
}

/// `InbvNotifyDisplayOwnershipChange`: called by `dxgkrnl.sys` when claiming or
/// releasing the boot display framebuffer. Returns `STATUS_NOT_IMPLEMENTED`
/// when no boot framebuffer exists (matching `ntoskrnl.exe`), otherwise
/// synchronizes with `kd::CONSOLE` so no in-flight boot-console VRAM writes
/// survive a claim and resuming after release clears stale driver graphics.
pub extern "C" fn InbvNotifyDisplayOwnershipChange(flags: u32, _callback: *mut c_void) -> NTSTATUS {
    if framebuffer().is_none() {
        return STATUS_NOT_IMPLEMENTED;
    }
    let owned = flags != 0;
    if owned {
        // Publish claim first, then take `kd::CONSOLE` to drain any CPU
        // currently mid-`write_str` before returning to `dxgkrnl.sys`.
        DISPLAY_OWNED_BY_DRIVER.store(true, Ordering::Release);
        crate::kd::on_display_ownership_change(true);
    } else {
        // Invalidate the GOP console shadow grid under `kd::CONSOLE` before
        // clearing `DISPLAY_OWNED_BY_DRIVER` so the first resumed write
        // cleanly clears the framebuffer.
        crate::kd::on_display_ownership_change(false);
        DISPLAY_OWNED_BY_DRIVER.store(false, Ordering::Release);
    }
    STATUS_SUCCESS
}

/// `InbvSetVirtualFrameBuffer`: called by `dxgkrnl.sys` to publish the kernel
/// virtual mapping of the linear framebuffer.
pub extern "C" fn InbvSetVirtualFrameBuffer(virtual_fb: *mut c_void) -> NTSTATUS {
    if framebuffer().is_none() {
        return STATUS_NOT_IMPLEMENTED;
    }
    VIRTUAL_FB.store(virtual_fb.addr() as u64, Ordering::Release);
    STATUS_SUCCESS
}

/// `BgkDisplayCharacter`: boot graphics console character draw (no-op once
/// display is owned by `dxgkrnl`, `STATUS_NOT_IMPLEMENTED` headless).
pub extern "C" fn BgkDisplayCharacter(_ch: u16, _x: u32, _y: u32, _fg: u32, _bg: u32) -> NTSTATUS {
    if framebuffer().is_none() {
        return STATUS_NOT_IMPLEMENTED;
    }
    STATUS_SUCCESS
}

/// `BgkGetConsoleState`: query boot graphics console state (0 = inactive).
///
/// # Safety
/// `state` must be null or writable for 4 bytes.
pub unsafe extern "C" fn BgkGetConsoleState(state: *mut u32) -> NTSTATUS {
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
pub extern "C" fn BgkSetCursor(_x: u32, _y: u32, _visible: u8) -> NTSTATUS {
    if framebuffer().is_none() {
        return STATUS_NOT_IMPLEMENTED;
    }
    STATUS_SUCCESS
}
