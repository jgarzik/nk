//! A volume's GUID name, as the mount point manager knows it:
//! `IoVolumeDeviceToGuidPath` and `IoVolumeDeviceToGuid`, done as the
//! pinned kernel does them. The volume device is asked its name
//! (`IOCTL_MOUNTDEV_QUERY_DEVICE_NAME`), the mount point manager the
//! mount points of that name (`IOCTL_MOUNTMGR_QUERY_POINTS`), and the
//! first link of the form `\??\Volume...` is the answer. Without the
//! mount point manager the open of `\Device\MountPointManager` fails,
//! and so do they, with the output untouched, as on Windows.

#![allow(non_snake_case)]

use super::device::DevPtr;
use super::{build, irp};
use crate::mm::pool;
use crate::ob::object;
use crate::{ke, rtl};
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_ntabi::io::*;
use nk_ntabi::status::*;

const IOCTL_MOUNTDEV_QUERY_DEVICE_NAME: u32 = 0x004D_0008;
const IOCTL_MOUNTMGR_QUERY_POINTS: u32 = 0x006D_0008;
const STATUS_NOT_FOUND: NTSTATUS = 0xC000_0225_u32 as NTSTATUS;
const STATUS_BUFFER_OVERFLOW: NTSTATUS = 0x8000_0005_u32 as NTSTATUS;
const TAG: u32 = u32::from_le_bytes(*b"IoVg");
/// `MOUNTMGR_MOUNT_POINT`: three offset-and-length pairs.
const MOUNT_POINT: usize = 0x18;

/// Send `code` to `device` and wait: the status and the bytes returned.
///
/// # Safety
/// `device` is live; the buffers are writable for their lengths.
unsafe fn control(
    device: *mut DEVICE_OBJECT,
    code: u32,
    input: &mut [u8],
    output: &mut [u8],
) -> (NTSTATUS, usize) {
    let mut slot = core::pin::pin!(ke::EventSlot::new());
    let event = slot.as_mut().init(ke::EventKind::Notification, false);
    // SAFETY: per the contract; event and status block outlive the wait.
    unsafe {
        let mut iosb = IO_STATUS_BLOCK {
            Status: 0,
            Information: 0,
        };
        let request = build::IoBuildDeviceIoControlRequest(
            code,
            device,
            input.as_mut_ptr().cast(),
            input.len() as u32,
            output.as_mut_ptr().cast(),
            output.len() as u32,
            0,
            event.as_kevent_ptr(),
            &raw mut iosb,
        );
        if request.is_null() {
            return (STATUS_INSUFFICIENT_RESOURCES, 0);
        }
        let mut status = irp::IofCallDriver(device, request);
        if status == STATUS_PENDING {
            event.wait(None);
            status = iosb.Status;
        }
        (status, iosb.Information)
    }
}

/// Query `MountPointManager` for all symbolic links of device `name`, returning
/// the first link matching `predicate`.
fn mount_point_of(
    name: &[u16],
    mut predicate: impl FnMut(&[u16]) -> Option<Vec<u16>>,
) -> Result<Vec<u16>, NTSTATUS> {
    let mut manager: Vec<u16> = "\\Device\\MountPointManager".encode_utf16().collect();
    let manager = UNICODE_STRING {
        Length: (manager.len() * 2) as u16,
        MaximumLength: (manager.len() * 2) as u16,
        Buffer: manager.as_mut_ptr(),
    };
    let (mut file, mut device) = (core::ptr::null_mut(), core::ptr::null_mut());
    // SAFETY: the name and the two outputs are locals.
    let status = unsafe {
        super::file::IoGetDeviceObjectPointer(
            &raw const manager,
            0x80,
            &raw mut file,
            &raw mut device,
        )
    };
    if !nt_success(status) {
        return Err(status);
    }
    let mut input = alloc::vec![0u8; MOUNT_POINT + name.len() * 2];
    input[16..20].copy_from_slice(&(MOUNT_POINT as u32).to_le_bytes());
    input[20..22].copy_from_slice(&((name.len() * 2) as u16).to_le_bytes());
    for (i, c) in name.iter().enumerate() {
        input[MOUNT_POINT + 2 * i..MOUNT_POINT + 2 * i + 2].copy_from_slice(&c.to_le_bytes());
    }
    let mut output = alloc::vec![0u8; 8 + MOUNT_POINT];
    // SAFETY: the manager's device, held by the file object.
    let mut answer =
        unsafe { control(device, IOCTL_MOUNTMGR_QUERY_POINTS, &mut input, &mut output) };
    if answer.0 == STATUS_BUFFER_OVERFLOW {
        let size = u32::from_le_bytes(output[..4].try_into().unwrap_or_default()) as usize;
        output = alloc::vec![0u8; size.max(8)];
        // SAFETY: as above.
        answer = unsafe { control(device, IOCTL_MOUNTMGR_QUERY_POINTS, &mut input, &mut output) };
    }
    // SAFETY: the reference IoGetDeviceObjectPointer gave.
    unsafe { object::dereference(file.cast()) };
    if !nt_success(answer.0) {
        return Err(answer.0);
    }
    let word = |at: usize| {
        u32::from_le_bytes(
            output
                .get(at..at + 4)
                .and_then(|b| b.try_into().ok())
                .unwrap_or_default(),
        ) as usize
    };
    for point in 0..word(4) {
        let base = 8 + point * MOUNT_POINT;
        let (offset, length) = (word(base), word(base + 4) & 0xFFFF);
        let Some(bytes) = output.get(offset..offset + length) else {
            continue;
        };
        let link: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&b| u16::from_le_bytes(b))
            .collect();
        if let Some(found) = predicate(&link) {
            return Ok(found);
        }
    }
    Err(STATUS_NOT_FOUND)
}

fn upper_ascii(c: u16) -> u16 {
    if (u16::from(b'a')..=u16::from(b'z')).contains(&c) {
        c - 32
    } else {
        c
    }
}

fn starts_with_ci(link: &[u16], prefix: &[u16]) -> bool {
    link.len() >= prefix.len()
        && link
            .iter()
            .zip(prefix)
            .all(|(&a, &b)| upper_ascii(a) == upper_ascii(b))
}

/// The `\??\Volume...` link the mount point manager has for the device
/// named `name`.
fn guid_path_of(name: &[u16]) -> Result<Vec<u16>, NTSTATUS> {
    let prefix: Vec<u16> = "\\??\\Volume".encode_utf16().collect();
    mount_point_of(name, |link| {
        starts_with_ci(link, &prefix).then(|| link.to_vec())
    })
}

/// Extract a DOS drive letter (`X:`) from mount manager points for `name`.
fn dos_name_of(name: &[u16]) -> Result<Vec<u16>, NTSTATUS> {
    let dos_prefix: Vec<u16> = "\\DosDevices\\".encode_utf16().collect();
    let qq_prefix: Vec<u16> = "\\??\\".encode_utf16().collect();
    mount_point_of(name, |link| {
        let tail = if starts_with_ci(link, &dos_prefix) {
            &link[dos_prefix.len()..]
        } else if starts_with_ci(link, &qq_prefix) {
            &link[qq_prefix.len()..]
        } else {
            return None;
        };
        if tail.len() == 2
            && upper_ascii(tail[0]) >= u16::from(b'A')
            && upper_ascii(tail[0]) <= u16::from(b'Z')
            && tail[1] == u16::from(b':')
        {
            return Some(tail.to_vec());
        }
        None
    })
}

/// [`IoVolumeDeviceToGuidPath`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iovolumedevicetoguidpath):
/// the volume's `\??\Volume{...}` name, in pool the caller frees.
///
/// # Safety
/// `volume` is a live device; `path` is writable. At `PASSIVE_LEVEL`.
pub unsafe extern "C" fn IoVolumeDeviceToGuidPath(
    volume: *mut DEVICE_OBJECT,
    path: *mut UNICODE_STRING,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe {
        let vol = DevPtr::from_raw(volume);
        if !matches!(vol.device_type(), 0x02 | 0x07 | 0x1F | 0x24) {
            return STATUS_INVALID_PARAMETER;
        }
        let mut output = [0u8; 0x200];
        let (status, _) = control(
            volume,
            IOCTL_MOUNTDEV_QUERY_DEVICE_NAME,
            &mut [],
            &mut output,
        );
        if !nt_success(status) {
            return status;
        }
        let length = usize::from(u16::from_le_bytes([output[0], output[1]]).min(0x1FE));
        let name: Vec<u16> = output[2..2 + length]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&b| u16::from_le_bytes(b))
            .collect();
        let link = match guid_path_of(&name) {
            Ok(link) => link,
            Err(status) => return status,
        };
        let buffer = pool::alloc(link.len() * 2, TAG).cast::<u16>();
        if buffer.is_null() {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        core::ptr::copy_nonoverlapping(link.as_ptr(), buffer, link.len());
        path.write(UNICODE_STRING {
            Length: (link.len() * 2) as u16,
            MaximumLength: (link.len() * 2) as u16,
            Buffer: buffer,
        });
        STATUS_SUCCESS
    }
}

/// [`IoVolumeDeviceToGuid`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iovolumedevicetoguid):
/// the GUID in the volume's GUID name.
///
/// # Safety
/// `volume` is a live device; `guid` is writable. At `PASSIVE_LEVEL`.
pub unsafe extern "C" fn IoVolumeDeviceToGuid(
    volume: *mut DEVICE_OBJECT,
    guid: *mut c_void,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe {
        let mut path = core::mem::zeroed::<UNICODE_STRING>();
        let status = IoVolumeDeviceToGuidPath(volume, &raw mut path);
        if !nt_success(status) {
            return status;
        }
        // The braces and what is between them, after `\??\Volume`.
        let skip = 10usize.min(usize::from(path.Length) / 2);
        let braced = UNICODE_STRING {
            Length: path.Length - (skip * 2) as u16,
            MaximumLength: path.Length - (skip * 2) as u16,
            Buffer: path.Buffer.add(skip),
        };
        let status = rtl::counted::RtlGUIDFromString(&raw const braced, guid.cast());
        let _ = pool::free(path.Buffer.cast());
        status
    }
}

/// [`IoVolumeDeviceToDosName`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iovolumedevicetodosname):
/// resolve a volume device object to its MS-DOS drive letter (e.g. `"C:"`) or
/// volume GUID path in pool memory freed by the caller.
///
/// # Safety
/// `volume` is a live `DEVICE_OBJECT`; `dos_name` is writable. At `PASSIVE_LEVEL`.
pub unsafe extern "C" fn IoVolumeDeviceToDosName(
    volume: *mut DEVICE_OBJECT,
    dos_name: *mut UNICODE_STRING,
) -> NTSTATUS {
    if volume.is_null() || dos_name.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    unsafe {
        let vol = DevPtr::from_raw(volume);
        if !matches!(vol.device_type(), 0x02 | 0x07 | 0x1F | 0x24) {
            return STATUS_INVALID_PARAMETER;
        }
        let mut output = [0u8; 0x200];
        let (status, _) = control(
            volume,
            IOCTL_MOUNTDEV_QUERY_DEVICE_NAME,
            &mut [],
            &mut output,
        );
        if !nt_success(status) {
            return status;
        }
        let length = usize::from(u16::from_le_bytes([output[0], output[1]]).min(0x1FE));
        let name: Vec<u16> = output[2..2 + length]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&b| u16::from_le_bytes(b))
            .collect();
        let chosen = match dos_name_of(&name) {
            Ok(dos) => dos,
            Err(_) => match guid_path_of(&name) {
                Ok(mut guid) => {
                    // Convert `\??\Volume{...}` to `\\?\Volume{...}` per Windows.
                    if guid.len() >= 4 && guid[0] == u16::from(b'\\') && guid[1] == u16::from(b'?')
                    {
                        guid[1] = u16::from(b'\\');
                        guid[2] = u16::from(b'?');
                    }
                    guid
                }
                Err(st) => return st,
            },
        };
        let bytes = (chosen.len() + 1) * 2;
        let buffer = pool::alloc(bytes, TAG).cast::<u16>();
        if buffer.is_null() {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        core::ptr::copy_nonoverlapping(chosen.as_ptr(), buffer, chosen.len());
        buffer.add(chosen.len()).write(0);
        dos_name.write(UNICODE_STRING {
            Length: (chosen.len() * 2) as u16,
            MaximumLength: bytes as u16,
            Buffer: buffer,
        });
        STATUS_SUCCESS
    }
}
