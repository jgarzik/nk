//! WDK driver DDI exports extracted from `kernel/io/mount.rs`.

#![allow(non_snake_case)]

use super::super::mount::*;
use nk_ntabi::io::*;
use nk_ntabi::status::*;

/// [`IoAcquireVpbSpinLock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioacquirevpbspinlock):
/// take the lock every block's mount state is under.
///
/// # Safety
/// `irql` is writable.
pub(crate) unsafe extern "C" fn IoAcquireVpbSpinLock(irql: *mut u8) {
    let old = VPB_LOCK.acquire_split();
    // SAFETY: per the contract.
    unsafe { irql.write(old) };
}

/// [`IoReleaseVpbSpinLock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioreleasevpbspinlock).
///
/// # Safety
/// The caller holds the lock from `IoAcquireVpbSpinLock`, which gave
/// `irql`.
pub(crate) unsafe extern "C" fn IoReleaseVpbSpinLock(irql: u8) {
    // SAFETY: per the contract.
    unsafe { VPB_LOCK.release_split(irql) };
}

/// [`IoVerifyVolume`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioverifyvolume):
/// verify a volume marked `DO_VERIFY_VOLUME` by sending
/// `IRP_MJ_FILE_SYSTEM_CONTROL` / `IRP_MN_VERIFY_VOLUME` to the currently
/// mounted filesystem volume device, remounting if the filesystem reports
/// `STATUS_WRONG_VOLUME`.
///
/// # Safety
/// `device` is a live storage device object with a `VPB`. Called at `PASSIVE_LEVEL`.
pub(crate) unsafe extern "C" fn IoVerifyVolume(
    device: *mut DEVICE_OBJECT,
    allow_raw_mount: u8,
) -> NTSTATUS {
    use super::super::{device as iodev, irp};
    use crate::kcore;
    use crate::object::object;

    if device.is_null() {
        return STATUS_INVALID_PARAMETER;
    }

    /// Holds the critical region, `device->DeviceLock`, and optional `vpb`
    /// reference across `IRP_MN_VERIFY_VOLUME`, releasing them in exact
    /// reverse acquisition order (`vpb` -> `DeviceLock` ->
    /// `CriticalRegionGuard`) on both normal return and SEH unwind.
    struct VerifyGuard {
        vpb: core::cell::Cell<Option<*mut VPB>>,
        device: *mut DEVICE_OBJECT,
        _crit: kcore::mutex::CriticalRegionGuard,
    }

    impl Drop for VerifyGuard {
        fn drop(&mut self) {
            if let Some(vpb) = self.vpb.take() {
                // SAFETY: `vpb` holds a `ReferenceCount` increment taken under `VPB_LOCK`.
                unsafe { release(vpb) };
            }
            // SAFETY: `self.device` is live while `VerifyGuard` is held.
            let lock =
                unsafe { super::super::device::DevPtr::from_raw(self.device) }.device_lock_ptr();
            // SAFETY: `DeviceLock` was acquired before constructing `Self`.
            unsafe { kcore::wait::set_event_raw(lock, 0) };
        }
    }

    let crit = kcore::mutex::CriticalRegionGuard::enter();
    // SAFETY: per caller contract; `DeviceLock` lives in `device`.
    let dev = unsafe { iodev::DevPtr::from_raw(device) };
    // SAFETY: `DeviceLock` stays live in `device` for the duration of the wait.
    unsafe { kcore::wait::wait(Some(dev.device_lock_ptr().cast()), None) };
    let guard = VerifyGuard {
        vpb: core::cell::Cell::new(None),
        device,
        _crit: crit,
    };
    let (status, needs_remount) = kcore::seh::drop_on_unwind(guard, |g| {
        if (dev.flags() & DO_VERIFY_VOLUME) == 0 {
            return (STATUS_SUCCESS, false);
        }
        let (vpb, fs_dev) = {
            let _lock = VPB_LOCK.lock();
            let vpb = dev.vpb();
            if vpb.is_null() {
                (core::ptr::null_mut(), None)
            } else {
                // SAFETY: `vpb` belongs to live `dev` and `VPB_LOCK` is held.
                let vpb_flags = unsafe { (*vpb).Flags };
                // SAFETY: `vpb` belongs to live `dev` and `VPB_LOCK` is held.
                let fs = unsafe { (*vpb).DeviceObject };
                if (vpb_flags & VPB_MOUNTED) == 0 || fs.is_null() {
                    (vpb, None)
                } else {
                    // Pin BOTH `fs_dev` (OB ref) AND `vpb` (`ReferenceCount`)
                    // across `VPB_LOCK` release so a concurrent `dismount_raw`
                    // cannot free `vpb` while the FS handles `IRP_MN_VERIFY_VOLUME`.
                    // SAFETY: `VPB_LOCK` serializes `ReferenceCount` on live `vpb`.
                    unsafe { (*vpb).ReferenceCount += 1 };
                    // SAFETY: `fs` is the live mounted volume `DEVICE_OBJECT` under `VPB_LOCK`.
                    (
                        vpb,
                        Some(unsafe { object::ObRef::<DEVICE_OBJECT>::new_typed(fs) }),
                    )
                }
            }
        };
        if vpb.is_null() {
            dev.clear_flags(DO_VERIFY_VOLUME);
            return (STATUS_SUCCESS, false);
        }
        let Some(fs_ref) = fs_dev else {
            return (STATUS_SUCCESS, true);
        };
        g.vpb.set(Some(vpb));
        // SAFETY: `fs_ref` pins the mounted volume `DEVICE_OBJECT`.
        let fs_dev_view = unsafe { iodev::DevPtr::from_raw(fs_ref.as_ptr()) };
        let target_ref = iodev::attached_device_ref(&fs_dev_view);
        drop(fs_ref);
        let target_ptr = target_ref.as_ptr();
        // SAFETY: `target_ref` keeps `target_ptr` live until consumed by `send_sync`.
        let target_dev = unsafe { iodev::DevPtr::from_raw(target_ptr) };
        let Some(req) = irp::FreshIrp::try_new(target_dev.stack_size()) else {
            return (STATUS_INSUFFICIENT_RESOURCES, false);
        };
        req.as_view()
            .set_flags(IRP_MOUNT_COMPLETION | IRP_PAGING_IO | IRP_SYNCHRONOUS_PAGING_IO);
        let next = req
            .next_location()
            .expect("fresh verify-volume IRP has a stack location");
        next.set_major_function(IRP_MJ_FILE_SYSTEM_CONTROL);
        next.set_minor_function(IRP_MN_VERIFY_VOLUME);
        next.set_flags(if allow_raw_mount != 0 {
            SL_ALLOW_RAW_MOUNT
        } else {
            0
        });
        // `Parameters.VerifyVolume.{Vpb, DeviceObject}`.
        next.set_parameters([vpb.addr() as u64, device.addr() as u64, 0, 0]);
        // SAFETY: `vpb` is pinned by `g.vpb`, `device` is live, and `target_ref` is held in `SyncWait`.
        let wait = match unsafe {
            req.send_sync(&target_dev, irp::SyncSendOpts::kernel(Some(target_ref)))
        } {
            Ok(w) => w,
            Err(st) => return (st, false),
        };
        let outcome = wait.wait_outcome();
        let st = if outcome.dispatch_status == STATUS_PENDING {
            outcome.iosb_status
        } else {
            outcome.dispatch_status
        };
        if nt_success(st) {
            if let Some(v) = g.vpb.take() {
                // SAFETY: releases the `ReferenceCount` increment taken under `VPB_LOCK`.
                unsafe { release(v) };
            }
            dev.clear_flags(DO_VERIFY_VOLUME);
            (st, false)
        } else if st == STATUS_WRONG_VOLUME {
            // Swap in a fresh unmounted VPB under `VPB_LOCK` so existing
            // handles keep their old VPB while remount gets a clean VPB.
            let mut fresh_block = crate::memory::pool::PoolBlock::try_alloc_zeroed(
                size_of::<VPB>(),
                u32::from_le_bytes(*b"Vpb "),
            )
            .ok();
            let mut swapped = false;
            let (dismount_vol, free_old) = {
                let _lock = VPB_LOCK.lock();
                let vpb = g.vpb.take().unwrap_or(vpb);
                // SAFETY: `vpb` is pinned until this decrement under `VPB_LOCK`.
                let prev_refs = unsafe { (*vpb).ReferenceCount };
                // SAFETY: `vpb` is live under `VPB_LOCK`.
                unsafe { (*vpb).ReferenceCount = prev_refs.saturating_sub(1) };
                let current_vpb = dev.vpb();
                let target = if !current_vpb.is_null() {
                    // SAFETY: `current_vpb` belongs to `dev` under `VPB_LOCK`.
                    unsafe { (*current_vpb).Flags &= !VPB_MOUNTED };
                    if let Some(ref mut fb) = fresh_block
                        && current_vpb == vpb
                    {
                        let fresh = fb.as_mut_ptr().cast::<VPB>();
                        // SAFETY: `current_vpb` is live under `VPB_LOCK`.
                        unsafe { (*current_vpb).Flags |= VPB_REMOVE_PENDING };
                        const VPB_SIZE: i16 = {
                            const { assert!(size_of::<VPB>() <= i16::MAX as usize) };
                            #[expect(
                                clippy::cast_possible_truncation,
                                reason = "size_of::<VPB>() is compile-time asserted to fit in i16"
                            )]
                            {
                                size_of::<VPB>() as i16
                            }
                        };
                        // SAFETY: `fresh` is a fresh zeroed `VPB` pool allocation.
                        unsafe { (*fresh).Type = IO_TYPE_VPB };
                        // SAFETY: `fresh` is a fresh zeroed `VPB` pool allocation.
                        unsafe { (*fresh).Size = VPB_SIZE };
                        // SAFETY: `fresh` is a fresh zeroed `VPB` pool allocation.
                        unsafe { (*fresh).RealDevice = device };
                        // SAFETY: `fresh` is an initialized `VPB` and `VPB_LOCK` serializes `Vpb` swap.
                        unsafe { dev.set_vpb(fresh) };
                        swapped = true;
                        current_vpb
                    } else {
                        vpb
                    }
                } else {
                    vpb
                };
                // SAFETY: `target` is live and `VPB_LOCK` is held.
                let (vol, free_vpb) = unsafe { take_if_free(target) };
                (
                    vol,
                    if free_vpb {
                        target
                    } else {
                        core::ptr::null_mut()
                    },
                )
            };
            if swapped && let Some(fb) = fresh_block.take() {
                let _ = fb.into_raw();
            }
            drop(fresh_block);
            // SAFETY: `dismount_vol` is null or detached by `take_if_free`.
            unsafe { dismount(dismount_vol) };
            // SAFETY: `free_old` is null or was detached by `take_if_free` with zero remaining references.
            drop(unsafe { crate::memory::pool::PoolBlock::adopt(free_old.cast()) });
            (st, true)
        } else {
            if let Some(v) = g.vpb.take() {
                // SAFETY: releases the `ReferenceCount` increment taken under `VPB_LOCK`.
                unsafe { release(v) };
            }
            (st, false)
        }
    });
    if needs_remount {
        // SAFETY: `device` is live and `DeviceLock` has been released.
        return unsafe { super::super::fs::mount_volume(device, allow_raw_mount != 0) };
    }
    status
}
