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
use super::stack;
use crate::memory::pool;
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
const MOUNT_POINT_U32: u32 = 0x18;

/// Send `METHOD_BUFFERED` control `code` to `dev` and wait: returns status and
/// bytes written into `output`.
fn control(dev: &DevPtr<'_>, code: u32, input: &[u8], output: &mut [u8]) -> (NTSTATUS, usize) {
    let (status, info, returned) = stack::ioctl_to_device(dev, false, code, input, output.len());
    let copy_len = returned.len().min(output.len());
    output[..copy_len].copy_from_slice(&returned[..copy_len]);
    (status, info)
}

/// Query `MountPointManager` for all symbolic links of device `name`, returning
/// the first link matching `predicate`.
fn mount_point_of(
    name: &[u16],
    mut predicate: impl FnMut(&[u16]) -> Option<Vec<u16>>,
) -> Result<Vec<u16>, NTSTATUS> {
    let (file_ref, device) =
        super::file::get_device_object_pointer("\\Device\\MountPointManager", 0x80)?;
    let _hold_file = file_ref;
    let Ok(name_bytes) = u16::try_from(name.len().saturating_mul(2)) else {
        return Err(STATUS_NAME_TOO_LONG);
    };
    let mut input = alloc::vec![0u8; MOUNT_POINT + name.len() * 2];
    input[16..20].copy_from_slice(&MOUNT_POINT_U32.to_le_bytes());
    input[20..22].copy_from_slice(&name_bytes.to_le_bytes());
    for (i, c) in name.iter().enumerate() {
        input[MOUNT_POINT + 2 * i..MOUNT_POINT + 2 * i + 2].copy_from_slice(&c.to_le_bytes());
    }
    let mut output = alloc::vec![0u8; 8 + MOUNT_POINT];
    // SAFETY: the manager's device, held by the file object.
    let dev = unsafe { DevPtr::from_raw(device) };
    let mut answer = control(&dev, IOCTL_MOUNTMGR_QUERY_POINTS, &input, &mut output);
    if answer.0 == STATUS_BUFFER_OVERFLOW {
        let size = u32::from_le_bytes(output[..4].try_into().unwrap_or_default()) as usize;
        output = alloc::vec![0u8; size.max(8)];
        answer = control(&dev, IOCTL_MOUNTMGR_QUERY_POINTS, &input, &mut output);
    }
    drop(_hold_file);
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
/// Resolve `vol` to its `\??\Volume{...}` UTF-16 GUID path.
pub(crate) fn volume_device_guid_path(vol: &DevPtr<'_>) -> Result<Vec<u16>, NTSTATUS> {
    if !matches!(vol.device_type(), 0x02 | 0x07 | 0x1F | 0x24) {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut output = [0u8; 0x200];
    let (status, _) = control(vol, IOCTL_MOUNTDEV_QUERY_DEVICE_NAME, &[], &mut output);
    if !nt_success(status) {
        return Err(status);
    }
    let length = usize::from(u16::from_le_bytes([output[0], output[1]]).min(0x1FE));
    let name: Vec<u16> = output[2..2 + length]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&b| u16::from_le_bytes(b))
        .collect();
    guid_path_of(&name)
}

/// Resolve `vol` to its volume `GUID`.
pub(crate) fn volume_device_to_guid(vol: &DevPtr<'_>) -> Result<nk_ntabi::ex::GUID, NTSTATUS> {
    let link = volume_device_guid_path(vol)?;
    // The braces and what is between them, after `\??\Volume`.
    let skip = 10usize.min(link.len());
    let Some((data1, data2, data3, data4)) =
        nk_rtl::convert::guid_from_text(link[skip..].iter().copied())
    else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    Ok(nk_ntabi::ex::GUID {
        Data1: data1,
        Data2: data2,
        Data3: data3,
        Data4: data4,
    })
}

/// [`IoVolumeDeviceToGuidPath`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iovolumedevicetoguidpath):
/// the volume's `\??\Volume{...}` name, in pool the caller frees.
///
/// # Safety
/// `volume` is a live device; `path` is writable. At `PASSIVE_LEVEL`.
pub(crate) unsafe extern "C" fn IoVolumeDeviceToGuidPath(
    volume: *mut DEVICE_OBJECT,
    path: *mut UNICODE_STRING,
) -> NTSTATUS {
    // SAFETY: per the contract.
    let vol = unsafe { DevPtr::from_raw(volume) };
    let link = match volume_device_guid_path(&vol) {
        Ok(link) => link,
        Err(status) => return status,
    };
    let Ok(byte_len) = u16::try_from(link.len().saturating_mul(2)) else {
        return STATUS_NAME_TOO_LONG;
    };
    let Ok(mut block) = pool::PoolBlock::try_alloc(link.len() * 2, TAG) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let buffer = block.as_mut_ptr().cast::<u16>();
    // SAFETY: `buffer` is freshly allocated for `link.len()` UTF-16 units and does not overlap `link`.
    unsafe { core::ptr::copy_nonoverlapping(link.as_ptr(), buffer, link.len()) };
    let out = UNICODE_STRING {
        Length: byte_len,
        MaximumLength: byte_len,
        Buffer: block.into_raw().cast::<u16>(),
    };
    // SAFETY: caller guarantees `path` points to writable `UNICODE_STRING` storage.
    unsafe { path.write(out) };
    STATUS_SUCCESS
}

/// [`IoVolumeDeviceToGuid`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iovolumedevicetoguid):
/// the GUID in the volume's GUID name.
///
/// # Safety
/// `volume` is a live device; `guid` is writable. At `PASSIVE_LEVEL`.
#[deprecated(note = "NT export shim; interior code must call `io::guid::volume_device_to_guid`")]
pub(crate) unsafe extern "C" fn IoVolumeDeviceToGuid(
    volume: *mut DEVICE_OBJECT,
    guid: *mut c_void,
) -> NTSTATUS {
    // SAFETY: per the contract.
    let vol = unsafe { DevPtr::from_raw(volume) };
    match volume_device_to_guid(&vol) {
        Ok(g) => {
            // SAFETY: per the contract.
            unsafe { guid.cast::<nk_ntabi::ex::GUID>().write_unaligned(g) };
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

/// [`IoVolumeDeviceToDosName`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iovolumedevicetodosname):
/// resolve a volume device object to its MS-DOS drive letter (e.g. `"C:"`) or
/// volume GUID path in pool memory freed by the caller. Also exported as
/// [`RtlVolumeDeviceToDosName`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlvolumedevicetodosname),
/// its obsolete name, which Microsoft documents as doing the same
/// (`filecrypt.sys`).
///
/// # Safety
/// `volume` is a live `DEVICE_OBJECT`; `dos_name` is writable. At `PASSIVE_LEVEL`.
pub(crate) unsafe extern "C" fn IoVolumeDeviceToDosName(
    volume: *mut DEVICE_OBJECT,
    dos_name: *mut UNICODE_STRING,
) -> NTSTATUS {
    if volume.is_null() || dos_name.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees `volume` points to a live `DEVICE_OBJECT`.
    let vol = unsafe { DevPtr::from_raw(volume) };
    if !matches!(vol.device_type(), 0x02 | 0x07 | 0x1F | 0x24) {
        return STATUS_INVALID_PARAMETER;
    }
    let mut output = [0u8; 0x200];
    let (status, _) = control(&vol, IOCTL_MOUNTDEV_QUERY_DEVICE_NAME, &[], &mut output);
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
                if guid.len() >= 4 && guid[0] == u16::from(b'\\') && guid[1] == u16::from(b'?') {
                    guid[1] = u16::from(b'\\');
                    guid[2] = u16::from(b'?');
                }
                guid
            }
            Err(st) => return st,
        },
    };
    let bytes = (chosen.len() + 1) * 2;
    let Ok(len_u16) = u16::try_from(chosen.len().saturating_mul(2)) else {
        return STATUS_NAME_TOO_LONG;
    };
    let Ok(max_u16) = u16::try_from(bytes) else {
        return STATUS_NAME_TOO_LONG;
    };
    let Ok(mut block) = pool::PoolBlock::try_alloc(bytes, TAG) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let buffer = block.as_mut_ptr().cast::<u16>();
    // SAFETY: `buffer` is freshly allocated for `chosen.len() + 1` UTF-16 units and does not overlap `chosen`.
    unsafe { core::ptr::copy_nonoverlapping(chosen.as_ptr(), buffer, chosen.len()) };
    let term = buffer.wrapping_add(chosen.len());
    // SAFETY: `term` points to the trailing NUL slot within the freshly allocated `buffer`.
    unsafe { term.write(0) };
    let out = UNICODE_STRING {
        Length: len_u16,
        MaximumLength: max_u16,
        Buffer: block.into_raw().cast::<u16>(),
    };
    // SAFETY: caller guarantees non-null `dos_name` points to writable `UNICODE_STRING` storage.
    unsafe { dos_name.write(out) };
    STATUS_SUCCESS
}
