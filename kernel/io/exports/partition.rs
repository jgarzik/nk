//! WDK driver DDI exports extracted from `kernel/io/partition.rs`.

#![allow(non_snake_case)]

use super::super::device::DevPtr;
use super::super::partition::*;
use crate::lib::disk::partition::{
    build_gpt_layout_ex, build_mbr_layout_ex_with_reader, is_protective_mbr, parse_gpt_header,
};
use crate::memory::pool;
use alloc::vec;
use core::ffi::c_void;
use nk_ntabi::io::DEVICE_OBJECT;
use nk_ntabi::status::{
    NTSTATUS, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER, STATUS_SUCCESS,
    STATUS_UNSUCCESSFUL,
};

/// [`IoReadPartitionTableEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioreadpartitiontableex):
/// read the MBR or GPT partition table of `device_object` and allocate a
/// `DRIVE_LAYOUT_INFORMATION_EX` structure in pool (`ExFreePool`-freed by the
/// caller).
///
/// # Safety
/// `device_object` is null or a live `DEVICE_OBJECT`; `partition_buffer` is
/// null or writable.
pub(crate) unsafe extern "C" fn IoReadPartitionTableEx(
    device_object: *mut DEVICE_OBJECT,
    partition_buffer: *mut *mut c_void,
) -> NTSTATUS {
    if device_object.is_null() || partition_buffer.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: checked non-null.
    unsafe { partition_buffer.write_unaligned(core::ptr::null_mut()) };
    // SAFETY: `device_object` is a live `DEVICE_OBJECT` per contract.
    let dev = unsafe { DevPtr::from_raw(device_object) };

    let bps = query_sector_size(&dev);
    let bps_usize = crate::rt::usize_from_u64(bps);
    let mut mbr = vec![0u8; bps_usize];
    if let Err(st) = read_sectors(&dev, 0, &mut mbr) {
        return st;
    }

    let read_mbr = || {
        build_mbr_layout_ex_with_reader(&mbr, bps, |lba| {
            let off = lba.checked_mul(bps)?;
            let mut sec = vec![0u8; bps_usize];
            read_sectors(&dev, off, &mut sec).ok()?;
            Some(sec)
        })
    };

    let layout = if is_protective_mbr(&mbr) {
        let mut gpt_hdr = vec![0u8; bps_usize];
        if let Err(st) = read_sectors(&dev, bps, &mut gpt_hdr) {
            return st;
        }
        if let Some((entry_lba, num_entries, entry_size)) = parse_gpt_header(&gpt_hdr) {
            let Some(table_off) = entry_lba.checked_mul(bps) else {
                return STATUS_UNSUCCESSFUL;
            };
            let raw_len = (num_entries as usize)
                .saturating_mul(entry_size as usize)
                .min(256 * 1024);
            let read_len = raw_len.next_multiple_of(bps_usize);
            let mut table = vec![0u8; read_len];
            let res = read_sectors(&dev, table_off, &mut table);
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
    let Ok(mut block) =
        pool::PoolBlock::try_alloc_with_tag(0 /* NonPagedPool */, layout.len(), TAG_PARTITION)
    else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    // SAFETY: `block` is freshly allocated for `layout.len()` bytes and does not overlap `layout`.
    unsafe { core::ptr::copy_nonoverlapping(layout.as_ptr(), block.as_mut_ptr(), layout.len()) };
    // SAFETY: `partition_buffer` is validated non-null and writable per the caller's contract.
    unsafe { partition_buffer.write_unaligned(block.into_raw().cast()) };
    STATUS_SUCCESS
}
