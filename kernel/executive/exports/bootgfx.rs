//! WDK driver DDI exports extracted from `kernel/executive/bootgfx.rs`.

#![allow(non_snake_case)]

use super::super::bootgfx::*;
use core::ffi::c_void;
use core::sync::atomic::Ordering;
use nk_ntabi::status::*;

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
