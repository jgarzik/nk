//! WDK driver DDI exports extracted from `kernel/io/guid.rs`.

#![allow(non_snake_case)]

use super::super::device::DevPtr;
use super::super::guid::*;
use crate::memory::pool;
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_ntabi::io::*;
use nk_ntabi::status::*;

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
