//! `IoReadPartitionTableEx`: read MBR or GPT partition layout from a disk
//! device object into a pool-allocated `DRIVE_LAYOUT_INFORMATION_EX` buffer
//! (`classpnp.sys`).

#![allow(non_snake_case)]

use super::device::{DevPtr, IoMethod};
use super::irp::{FreshIrp, SyncSendOpts};
use super::mdl::IoLockedMdl;
use crate::memory::pool;
use crate::syscall::capture::PreviousMode;
use alloc::boxed::Box;
use alloc::vec;
use core::ffi::c_void;
use nk_disk::partition::{
    build_gpt_layout_ex, build_mbr_layout_ex_with_reader, is_protective_mbr, parse_gpt_header,
};
use nk_ntabi::io::{
    DEVICE_OBJECT, IO_WRITE_ACCESS, IRP_BUFFERED_IO, IRP_DEALLOCATE_BUFFER, IRP_INPUT_OPERATION,
    IRP_MJ_READ, IRP_PRIORITY_HINT_NORMAL, rw_parameters,
};
use nk_ntabi::status::{
    NTSTATUS, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER, STATUS_PENDING,
    STATUS_SUCCESS, STATUS_UNSUCCESSFUL, nt_success,
};

const IOCTL_DISK_GET_DRIVE_GEOMETRY: u32 = 0x0007_0000;
const TAG_PARTITION: u32 = u32::from_le_bytes(*b"IoPt");

/// Read `buf.len()` bytes at `byte_offset` from `dev` via a synchronous
/// `IRP_MJ_READ` request backed by pool/heap buffers (zero stack-pinned wait
/// state or I/O buffers across `call_driver`).
fn read_sectors(dev: &DevPtr<'_>, byte_offset: u64, buf: &mut [u8]) -> Result<(), NTSTATUS> {
    let Ok(len32) = u32::try_from(buf.len()) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    let mut heap_buf = alloc::vec::Vec::new();
    if heap_buf.try_reserve_exact(buf.len()).is_err() {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    heap_buf.resize(buf.len(), 0);
    let Some(req) = FreshIrp::try_new(dev.stack_size()) else {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    };
    let view = req.as_view();
    view.set_flags(IRP_PRIORITY_HINT_NORMAL);
    let loc = req
        .next_location()
        .expect("fresh partition read IRP has a stack location");
    loc.set_major_function(IRP_MJ_READ);
    loc.set_parameters(rw_parameters(len32, byte_offset as i64));
    let raw_slice = Box::into_raw(heap_buf.into_boxed_slice());
    let data_ptr = raw_slice.cast::<u8>().cast::<c_void>();
    let setup = match dev.io_method() {
        IoMethod::Buffered => {
            view.or_flags(IRP_BUFFERED_IO | IRP_DEALLOCATE_BUFFER | IRP_INPUT_OPERATION);
            if !buf.is_empty() {
                let sys = req.alloc_system_buffer(buf.len());
                if sys.is_null() {
                    Err(STATUS_INSUFFICIENT_RESOURCES)
                } else {
                    // SAFETY: `sys` is freshly allocated and owned by `req`.
                    unsafe { view.set_system_buffer(sys.cast()) };
                    // SAFETY: `data_ptr` stays pinned on the heap until `wait_outcome` finishes (or leaks on unwind).
                    unsafe { view.set_user_buffer(data_ptr) };
                    req.set_requestor_room(buf.len());
                    Ok(())
                }
            } else {
                Ok(())
            }
        }
        IoMethod::Direct => {
            if !buf.is_empty() {
                // SAFETY: `data_ptr` stays pinned on the heap until `wait_outcome`
                // finishes (or remains leaked on unwind).
                match unsafe {
                    IoLockedMdl::probe_and_lock(
                        data_ptr,
                        len32,
                        PreviousMode::Kernel,
                        IO_WRITE_ACCESS,
                    )
                } {
                    Ok(locked) => {
                        req.attach_locked_mdl(locked);
                        Ok(())
                    }
                    Err(st) => Err(st),
                }
            } else {
                Ok(())
            }
        }
        IoMethod::Neither => {
            // SAFETY: `data_ptr` stays pinned on the heap until `wait_outcome` finishes.
            unsafe { view.set_user_buffer(data_ptr) };
            Ok(())
        }
    };
    if let Err(st) = setup {
        // Drop `req` first (unlocking any attached `IoLockedMdl`) before freeing `raw_slice`.
        drop(req);
        // SAFETY: `req` was never sent and is already dropped.
        drop(unsafe { Box::from_raw(raw_slice) });
        return Err(st);
    }
    // SAFETY: `raw_slice` stays pinned on the heap until `wait_outcome` finishes.
    let wait = match unsafe { req.send_sync(dev, SyncSendOpts::kernel(None)) } {
        Ok(w) => w,
        Err(st) => {
            // SAFETY: `req` was dropped without sending on `SyncState` OOM.
            drop(unsafe { Box::from_raw(raw_slice) });
            return Err(st);
        }
    };
    let outcome = wait.wait_outcome();
    // SAFETY: completion has finished and the IRP is freed; reclaim `raw_slice`.
    let out = unsafe { Box::from_raw(raw_slice) };
    let status = if outcome.dispatch_status == STATUS_PENDING {
        outcome.iosb_status
    } else {
        outcome.dispatch_status
    };
    if nt_success(status) {
        buf.copy_from_slice(&out);
        Ok(())
    } else {
        Err(status)
    }
}

/// Query the disk's sector size via `IOCTL_DISK_GET_DRIVE_GEOMETRY`, falling
/// back to 512 bytes if the device does not answer.
fn query_sector_size(dev: &DevPtr<'_>) -> u64 {
    let (status, info, geom) =
        super::stack::ioctl_to_device(dev, false, IOCTL_DISK_GET_DRIVE_GEOMETRY, &[], 24);
    if nt_success(status) && info >= 24 && geom.len() >= 24 {
        let bps = u32::from_le_bytes([geom[20], geom[21], geom[22], geom[23]]);
        if bps >= 512 && bps.is_power_of_two() && bps <= 4096 {
            return u64::from(bps);
        }
    }
    512
}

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
