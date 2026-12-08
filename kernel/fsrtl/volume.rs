//! A file system's report of an event on its volume
//! ([`FsRtlNotifyVolumeEvent`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlnotifyvolumeevent)),
//! as the pinned kernel makes it: a target-device change of the volume's
//! physical device object, reported with the event's GUID to whoever
//! registered for the volume (the mount manager, among others). A mount
//! is reported from a worker; a dismount, a lock and an unlock before
//! the routine returns. The status is that of finding the device: the
//! report's own is not passed on, as on Windows.

#![allow(non_snake_case)]

use crate::object::object;
use crate::pnp::notify;
use nk_ntabi::io::{DEVICE_OBJECT, FILE_OBJECT};
use nk_ntabi::pnp::{TARGET_DEVICE_CUSTOM_HEADER, TARGET_DEVICE_CUSTOM_NOTIFICATION};
use nk_ntabi::status::{NTSTATUS, STATUS_INVALID_PARAMETER, STATUS_SUCCESS};

/// `FSRTL_VOLUME_*`, the events a file system reports.
const DISMOUNT: u32 = 1;
const DISMOUNT_FAILED: u32 = 2;
const LOCK: u32 = 3;
const LOCK_FAILED: u32 = 4;
const UNLOCK: u32 = 5;
const MOUNT: u32 = 6;
const NEEDS_CHKDSK: u32 = 7;
const WORM_NEAR_FULL: u32 = 8;
const WEARING_OUT: u32 = 9;

/// The events' GUIDs, as `GUID_IO_VOLUME_*` in the pinned kernel.
const GUID_IO_VOLUME_DISMOUNT: [u8; 16] = guid(
    0xd16a55e8,
    0x1059,
    0x11d2,
    [0x8f, 0xfd, 0x00, 0xa0, 0xc9, 0xa0, 0x6d, 0x32],
);
const GUID_IO_VOLUME_DISMOUNT_FAILED: [u8; 16] = guid(
    0xe3c5b178,
    0x105d,
    0x11d2,
    [0x8f, 0xfd, 0x00, 0xa0, 0xc9, 0xa0, 0x6d, 0x32],
);
const GUID_IO_VOLUME_LOCK: [u8; 16] = guid(
    0x50708874,
    0xc9af,
    0x11d1,
    [0x8f, 0xef, 0x00, 0xa0, 0xc9, 0xa0, 0x6d, 0x32],
);
const GUID_IO_VOLUME_LOCK_FAILED: [u8; 16] = guid(
    0xae2eed10,
    0x0ba8,
    0x11d2,
    [0x8f, 0xfb, 0x00, 0xa0, 0xc9, 0xa0, 0x6d, 0x32],
);
const GUID_IO_VOLUME_UNLOCK: [u8; 16] = guid(
    0x9a8c3d68,
    0xd0cb,
    0x11d1,
    [0x8f, 0xef, 0x00, 0xa0, 0xc9, 0xa0, 0x6d, 0x32],
);
const GUID_IO_VOLUME_MOUNT: [u8; 16] = guid(
    0xb5804878,
    0x1a96,
    0x11d2,
    [0x8f, 0xfd, 0x00, 0xa0, 0xc9, 0xa0, 0x6d, 0x32],
);
const GUID_IO_VOLUME_NEED_CHKDSK: [u8; 16] = guid(
    0x799a0960,
    0x0a0b,
    0x4e03,
    [0xad, 0x88, 0x2f, 0xd7, 0x37, 0x81, 0xaf, 0x4a],
);
const GUID_IO_VOLUME_WORM_NEAR_FULL: [u8; 16] = guid(
    0xf3bfff82,
    0xf3de,
    0x484c,
    [0xb9, 0x95, 0x2a, 0x05, 0x5c, 0x11, 0x1e, 0x4b],
);
const GUID_IO_VOLUME_WEARING_OUT: [u8; 16] = guid(
    0x873113ca,
    0x1486,
    0x4508,
    [0x82, 0xac, 0xc3, 0xb2, 0xe5, 0x29, 0x7a, 0xaa],
);

/// A GUID's bytes as they lie in memory.
const fn guid(a: u32, b: u16, c: u16, d: [u8; 8]) -> [u8; 16] {
    let (a, b, c) = (a.to_le_bytes(), b.to_le_bytes(), c.to_le_bytes());
    [
        a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d[0], d[1], d[2], d[3], d[4], d[5], d[6],
        d[7],
    ]
}

fn event_guid_and_sync(event: u32) -> Option<([u8; 16], bool)> {
    match event {
        DISMOUNT => Some((GUID_IO_VOLUME_DISMOUNT, true)),
        DISMOUNT_FAILED => Some((GUID_IO_VOLUME_DISMOUNT_FAILED, true)),
        LOCK => Some((GUID_IO_VOLUME_LOCK, true)),
        LOCK_FAILED => Some((GUID_IO_VOLUME_LOCK_FAILED, true)),
        UNLOCK => Some((GUID_IO_VOLUME_UNLOCK, true)),
        MOUNT => Some((GUID_IO_VOLUME_MOUNT, false)),
        NEEDS_CHKDSK => Some((GUID_IO_VOLUME_NEED_CHKDSK, false)),
        WORM_NEAR_FULL => Some((GUID_IO_VOLUME_WORM_NEAR_FULL, false)),
        WEARING_OUT => Some((GUID_IO_VOLUME_WEARING_OUT, false)),
        _ => None,
    }
}

/// Report a volume event for `file`, optionally using a caller-provided
/// custom notification buffer.
///
/// # Safety
/// `file` is a live open `FILE_OBJECT` on the volume; `event_notification` is
/// null or points to a writable `TARGET_DEVICE_CUSTOM_NOTIFICATION` header
/// (at least `TARGET_DEVICE_CUSTOM_HEADER` bytes). Called at `PASSIVE_LEVEL`.
unsafe fn notify_volume_event(
    file: *mut FILE_OBJECT,
    event: u32,
    event_notification: *mut TARGET_DEVICE_CUSTOM_NOTIFICATION,
) -> NTSTATUS {
    let Some((guid, now)) = event_guid_and_sync(event) else {
        return STATUS_INVALID_PARAMETER;
    };
    // SAFETY: `file` is a live open `FILE_OBJECT` at `PASSIVE_LEVEL`.
    let device = match unsafe { notify::related_target(file) } {
        Ok(device) => device as *mut DEVICE_OBJECT,
        Err(status) => return status,
    };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "TARGET_DEVICE_CUSTOM_HEADER is a fixed ABI header size well under u16::MAX"
    )]
    const DEFAULT_NOTIF_SIZE: u16 = TARGET_DEVICE_CUSTOM_HEADER as u16;
    let default_notif = TARGET_DEVICE_CUSTOM_NOTIFICATION {
        Version: 1,
        Size: DEFAULT_NOTIF_SIZE,
        Event: guid,
        FileObject: core::ptr::null_mut(),
        NameBufferOffset: -1,
        CustomDataBuffer: [0],
    };
    let notif_ptr = if event_notification.is_null() {
        &raw const default_notif
    } else {
        let event_slot = event_notification
            .wrapping_byte_add(core::mem::offset_of!(
                TARGET_DEVICE_CUSTOM_NOTIFICATION,
                Event
            ))
            .cast::<[u8; 16]>();
        // SAFETY: `event_notification` is a non-null writable custom notification header.
        unsafe { event_slot.write_unaligned(guid) };
        event_notification.cast_const()
    };
    // SAFETY: `device` is a referenced target device object and `notif_ptr` is valid for this call.
    unsafe { notify::report_target_change(device, notif_ptr, now, 0, 0) };
    // SAFETY: `device` holds the reference obtained from `notify::related_target`.
    unsafe { object::dereference(device.cast()) };
    STATUS_SUCCESS
}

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
