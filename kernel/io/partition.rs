//! `IoReadPartitionTableEx`: read MBR or GPT partition layout from a disk
//! device object into a pool-allocated `DRIVE_LAYOUT_INFORMATION_EX` buffer
//! (`classpnp.sys`).

#![allow(non_snake_case)]

use super::device::{DevPtr, IoMethod};
use super::irp::{FreshIrp, SyncSendOpts};
use super::mdl::IoLockedMdl;
pub(super) use crate::syscall::capture::PreviousMode;
use alloc::boxed::Box;
pub(super) use core::ffi::c_void;
use nk_ntabi::io::{
    IO_WRITE_ACCESS, IRP_BUFFERED_IO, IRP_DEALLOCATE_BUFFER, IRP_INPUT_OPERATION, IRP_MJ_READ,
    IRP_PRIORITY_HINT_NORMAL, rw_parameters,
};
use nk_ntabi::status::{
    NTSTATUS, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER, STATUS_PENDING, nt_success,
};

const IOCTL_DISK_GET_DRIVE_GEOMETRY: u32 = 0x0007_0000;
pub(super) const TAG_PARTITION: u32 = u32::from_le_bytes(*b"IoPt");

/// Read `buf.len()` bytes at `byte_offset` from `dev` via a synchronous
/// `IRP_MJ_READ` request backed by pool/heap buffers (zero stack-pinned wait
/// state or I/O buffers across `call_driver`).
pub(super) fn read_sectors(
    dev: &DevPtr<'_>,
    byte_offset: u64,
    buf: &mut [u8],
) -> Result<(), NTSTATUS> {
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
                    Err(st) => Err(st.as_raw()),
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
pub(super) fn query_sector_size(dev: &DevPtr<'_>) -> u64 {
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
