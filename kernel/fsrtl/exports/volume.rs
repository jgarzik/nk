//! WDK driver DDI exports extracted from `kernel/fsrtl/volume.rs`.

#![allow(non_snake_case)]

use super::super::volume::*;
use nk_ntabi::io::{DEVICE_OBJECT, FILE_OBJECT};
use nk_ntabi::pnp::TARGET_DEVICE_CUSTOM_NOTIFICATION;
use nk_ntabi::status::NTSTATUS;

/// [`FsRtlNotifyVolumeEventEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlnotifyvolumeeventex):
/// report a volume event with a caller-provided custom notification payload.
///
/// # Safety
/// `file` is an open file object on the volume; `event_notification` is null or
/// points to a valid `TARGET_DEVICE_CUSTOM_NOTIFICATION`. Called at `PASSIVE_LEVEL`.
pub(crate) unsafe extern "C" fn FsRtlNotifyVolumeEventEx(
    file: *mut FILE_OBJECT,
    event: u32,
    event_notification: *mut TARGET_DEVICE_CUSTOM_NOTIFICATION,
) -> NTSTATUS {
    // SAFETY: `file` is an open volume `FILE_OBJECT` and `event_notification` is
    // null or a writable notification header at `PASSIVE_LEVEL`.
    unsafe { notify_volume_event(file, event, event_notification) }
}

/// [`FsRtlNotifyVolumeEvent`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlnotifyvolumeevent).
///
/// # Safety
/// `file` is an open file object on the volume; called at `PASSIVE_LEVEL`.
pub(crate) unsafe extern "C" fn FsRtlNotifyVolumeEvent(
    file: *mut FILE_OBJECT,
    event: u32,
) -> NTSTATUS {
    // SAFETY: `file` is an open volume `FILE_OBJECT` at `PASSIVE_LEVEL`.
    unsafe { notify_volume_event(file, event, core::ptr::null_mut()) }
}

/// [`FsRtlDismountComplete`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtldismountcomplete):
/// notify filter manager that a volume dismount completed (no `FltMgr` on NK).
pub(crate) extern "C" fn FsRtlDismountComplete(
    _device_object: *mut DEVICE_OBJECT,
    _status: NTSTATUS,
) -> NTSTATUS {
    nk_ntabi::status::STATUS_SUCCESS
}
