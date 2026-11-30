//! `IoReadPartitionTableEx`: read MBR or GPT partition layout from a disk
//! device object into a pool-allocated `DRIVE_LAYOUT_INFORMATION_EX` buffer
//! (`classpnp.sys`).

#![allow(non_snake_case)]

use super::build::{IoBuildDeviceIoControlRequest, IoBuildSynchronousFsdRequest};
use super::irp::IofCallDriver;
use crate::ke::wait::{KeInitializeEvent, KeWaitForSingleObject};
use crate::mm::pool::ExAllocatePoolWithTag;
use alloc::vec;
use core::ffi::c_void;
use nk_disk::partition::{
    build_gpt_layout_ex, build_mbr_layout_ex_with_reader, is_protective_mbr, parse_gpt_header,
};
use nk_ntabi::io::{DEVICE_OBJECT, IO_STATUS_BLOCK, IRP_MJ_READ};
use nk_ntabi::ke::KEVENT;
use nk_ntabi::status::{
    NTSTATUS, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER, STATUS_PENDING,
    STATUS_SUCCESS, STATUS_UNSUCCESSFUL, nt_success,
};

const IOCTL_DISK_GET_DRIVE_GEOMETRY: u32 = 0x0007_0000;
const TAG_PARTITION: u32 = u32::from_le_bytes(*b"IoPt");

/// Read `buf.len()` bytes at `byte_offset` from `device` via a synchronous
/// `IRP_MJ_READ` request.
///
/// # Safety
/// `device` must be a live `DEVICE_OBJECT`.
unsafe fn read_sectors(
    device: *mut DEVICE_OBJECT,
    byte_offset: u64,
    buf: &mut [u8],
) -> Result<(), NTSTATUS> {
    // SAFETY: local event and IOSB live until the IRP finishes.
    unsafe {
        let mut event = core::mem::zeroed::<KEVENT>();
        KeInitializeEvent(&raw mut event, 0, 0);
        let mut iosb = IO_STATUS_BLOCK {
            Status: 0,
            Information: 0,
        };
        let mut offset = byte_offset as i64;
        let irp = IoBuildSynchronousFsdRequest(
            u32::from(IRP_MJ_READ),
            device,
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
            &raw mut offset,
            &raw mut event,
            &raw mut iosb,
        );
        if irp.is_null() {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        let mut status = IofCallDriver(device, irp);
        if status == STATUS_PENDING {
            KeWaitForSingleObject((&raw mut event).cast(), 0, 0, 0, core::ptr::null());
            status = iosb.Status;
        }
        if nt_success(status) {
            Ok(())
        } else {
            Err(status)
        }
    }
}

/// Query the disk's sector size via `IOCTL_DISK_GET_DRIVE_GEOMETRY`, falling
/// back to 512 bytes if the device does not answer.
///
/// # Safety
/// `device` must be a live `DEVICE_OBJECT`.
unsafe fn query_sector_size(device: *mut DEVICE_OBJECT) -> u64 {
    // SAFETY: local event, IOSB, and 24-byte `DISK_GEOMETRY` output buffer.
    unsafe {
        let mut event = core::mem::zeroed::<KEVENT>();
        KeInitializeEvent(&raw mut event, 0, 0);
        let mut iosb = IO_STATUS_BLOCK {
            Status: 0,
            Information: 0,
        };
        let mut geom = [0u8; 24];
        let irp = IoBuildDeviceIoControlRequest(
            IOCTL_DISK_GET_DRIVE_GEOMETRY,
            device,
            core::ptr::null_mut(),
            0,
            geom.as_mut_ptr().cast(),
            geom.len() as u32,
            0,
            &raw mut event,
            &raw mut iosb,
        );
        if irp.is_null() {
            return 512;
        }
        let mut status = IofCallDriver(device, irp);
        if status == STATUS_PENDING {
            KeWaitForSingleObject((&raw mut event).cast(), 0, 0, 0, core::ptr::null());
            status = iosb.Status;
        }
        if nt_success(status) && iosb.Information >= 24 {
            let bps = u32::from_le_bytes([geom[20], geom[21], geom[22], geom[23]]);
            if bps >= 512 && bps.is_power_of_two() && bps <= 4096 {
                return u64::from(bps);
            }
        }
        512
    }
}

/// [`IoReadPartitionTableEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioreadpartitiontableex):
/// read the MBR or GPT partition table of `device_object` and allocate a
/// `DRIVE_LAYOUT_INFORMATION_EX` structure in pool (`ExFreePool`-freed by the
/// caller).
///
/// # Safety
/// `device_object` is null or a live `DEVICE_OBJECT`; `partition_buffer` is
/// null or writable.
pub unsafe extern "C" fn IoReadPartitionTableEx(
    device_object: *mut DEVICE_OBJECT,
    partition_buffer: *mut *mut c_void,
) -> NTSTATUS {
    if device_object.is_null() || partition_buffer.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: checked non-null.
    unsafe { partition_buffer.write_unaligned(core::ptr::null_mut()) };

    // SAFETY: `device_object` is a live `DEVICE_OBJECT` per contract.
    let bps = unsafe { query_sector_size(device_object) };
    let mut mbr = vec![0u8; bps as usize];
    // SAFETY: `device_object` is live.
    if let Err(st) = unsafe { read_sectors(device_object, 0, &mut mbr) } {
        return st;
    }

    let read_mbr = || {
        build_mbr_layout_ex_with_reader(&mbr, bps, |lba| {
            let off = lba.checked_mul(bps)?;
            let mut sec = vec![0u8; bps as usize];
            // SAFETY: `device_object` is live per contract.
            unsafe { read_sectors(device_object, off, &mut sec) }.ok()?;
            Some(sec)
        })
    };

    let layout = if is_protective_mbr(&mbr) {
        let mut gpt_hdr = vec![0u8; bps as usize];
        // SAFETY: `device_object` is live.
        if let Err(st) = unsafe { read_sectors(device_object, bps, &mut gpt_hdr) } {
            return st;
        }
        if let Some((entry_lba, num_entries, entry_size)) = parse_gpt_header(&gpt_hdr) {
            let Some(table_off) = entry_lba.checked_mul(bps) else {
                return STATUS_UNSUCCESSFUL;
            };
            let raw_len = (num_entries as usize)
                .saturating_mul(entry_size as usize)
                .min(256 * 1024);
            let read_len = raw_len.next_multiple_of(bps as usize);
            let mut table = vec![0u8; read_len];
            // SAFETY: `device_object` is live.
            let res = unsafe { read_sectors(device_object, table_off, &mut table) };
            if let Err(st) = res {
                return st;
            }
            match build_gpt_layout_ex(&gpt_hdr, &table, bps) {
                Some(v) => v,
                None => return STATUS_UNSUCCESSFUL,
            }
        } else {
            read_mbr()
        }
    } else {
        read_mbr()
    };

    // Pool allocation freed by the caller with `ExFreePool`.
    let out = ExAllocatePoolWithTag(0 /* NonPagedPool */, layout.len(), TAG_PARTITION);
    if out.is_null() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    // SAFETY: `out` has `layout.len()` writable bytes; `partition_buffer` is writable.
    unsafe {
        core::ptr::copy_nonoverlapping(layout.as_ptr(), out.cast::<u8>(), layout.len());
        partition_buffer.write_unaligned(out);
    }
    STATUS_SUCCESS
}
