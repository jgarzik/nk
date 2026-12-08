//! Mounting: what the I/O manager does when a device a file system can
//! be mounted on (one with a volume parameter block, `VPB`) is opened.
//!
//! Unless the open is a direct device open ([`direct_open`]), the
//! block must be mounted first ([`mounted`]), as Windows'
//! `IopCheckVpbMounted` does: a locked volume refuses the open
//! (`STATUS_ACCESS_DENIED`); an unmounted one is offered to the
//! registered file systems (`io::fs`), the open's requests then going to
//! the volume device the one that took it put in the block
//! (`file::related_device`). The block is then initialised as
//! `IopMountInitializeVpb` does it ([`mounted_by`]). A RAW volume stays
//! mounted until its device is deleted and nothing is open on it
//! ([`device_deleted`]); another file system's volume is that file
//! system's to dismount.

#![allow(non_snake_case)]

use super::raw;
use crate::kcore::{Rank, SpinLock};
use nk_ntabi::io::*;
use nk_ntabi::status::*;

#[cfg(feature = "selftest")]
pub(crate) use crate::testhooks::mount_count;

/// The lock Windows keeps for every block (`IopVpbSpinLock`): each
/// block's `Flags`, `DeviceObject` and `ReferenceCount` change under it.
static VPB_LOCK: SpinLock<()> = SpinLock::new(Rank::Vpb, ());

/// Acquire `VPB_LOCK` (`IopVpbSpinLock`) for synchronized `VPB` inspection.
pub(super) fn lock_vpb() -> crate::kcore::spinlock::Guard<'static, ()> {
    VPB_LOCK.lock()
}

/// The access that needs no file system: `SYNCHRONIZE`,
/// `FILE_READ_ATTRIBUTES`, `READ_CONTROL`, `ACCESS_SYSTEM_SECURITY`,
/// `WRITE_OWNER` and `WRITE_DAC`.
const DIRECT_ACCESS: u32 =
    0x0010_0000 | 0x80 | 0x0002_0000 | 0x0100_0000 | 0x0008_0000 | 0x0004_0000;

/// Whether an open is a direct device open, which mounts nothing: the
/// device itself (no name after it, no related file) for nothing but
/// [`DIRECT_ACCESS`].
pub(crate) fn direct_open(itself: bool, access: u32) -> bool {
    itself && access & !DIRECT_ACCESS == 0
}

/// The block of `device`, mounted, with a reference for an open that
/// is not a direct device open. `itself`: the open names the device
/// itself, which allows a raw mount.
///
/// # Safety
/// `device` is a live device with a volume parameter block, counted.
/// Called at `PASSIVE_LEVEL`.
pub(crate) unsafe fn mounted(
    device: *mut DEVICE_OBJECT,
    itself: bool,
) -> Result<*mut VPB, NTSTATUS> {
    // SAFETY: per the contract; the block is the device's for its life,
    // and its fields change under the lock.
    unsafe {
        loop {
            {
                let _lock = VPB_LOCK.lock();
                let vpb = super::device::DevPtr::from_raw(device).vpb();
                let flags = (*vpb).Flags;
                if flags & VPB_MOUNTED != 0 {
                    if flags & VPB_LOCKED != 0 {
                        return Err(STATUS_ACCESS_DENIED);
                    }
                    (*vpb).ReferenceCount += 1;
                    return Ok(vpb);
                }
            }
            let status = super::fs::mount_volume(device, itself);
            if !nt_success(status) {
                return Err(status);
            }
        }
    }
}

/// `VPB.Flags` of `vpb`, read under the lock.
///
/// # Safety
/// `vpb` is a live block.
pub(crate) unsafe fn flags(vpb: *mut VPB) -> u16 {
    let _lock = VPB_LOCK.lock();
    // SAFETY: per the contract.
    unsafe { (*vpb).Flags }
}

/// A file system took the volume on `real`, whose stack's top is
/// `target`, and filled in the block: mark it mounted (raw-mountable
/// still if it was, and open to direct writes if `last`, RAW, took it),
/// size the volume device's stack for the device beneath it, point its
/// extension at the block and count the mount, as Windows'
/// `IopMountInitializeVpb` does.
///
/// # Safety
/// `real` and `target` are live; the file system has put its volume
/// device in the block.
pub(crate) unsafe fn mounted_by(
    real: *mut DEVICE_OBJECT,
    target: *mut DEVICE_OBJECT,
    raw: bool,
    last: bool,
) {
    // SAFETY: per the contract.
    let volume = unsafe {
        let vpb = super::device::DevPtr::from_raw(real).vpb();
        let _lock = VPB_LOCK.lock();
        let mut flags = VPB_MOUNTED;
        if raw {
            flags |= VPB_RAW_MOUNT;
        }
        if last {
            flags |= VPB_DIRECT_WRITES_ALLOWED;
        }
        (*vpb).Flags = flags;
        let volume = (*vpb).DeviceObject;
        let vol_dev = super::device::DevPtr::from_raw(volume);
        let target_dev = super::device::DevPtr::from_raw(target);
        vol_dev.set_stack_size(target_dev.stack_size() + 1);
        vol_dev
            .extension()
            .expect("mounted volume has a DEVOBJ_EXTENSION")
            .set_vpb(vpb);
        (*vpb).ReferenceCount += 1;
        volume
    };
    if !last {
        crate::testhooks::note_mount();
    }
    super::fs::trace(format_args!("{real:p} mounted, volume device {volume:p}"));
}

/// Access the global VPB spin lock (`LockQueueIoVpbLock`).
pub(crate) fn vpb_lock() -> &'static SpinLock<()> {
    &VPB_LOCK
}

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

/// Give up an open's reference to `vpb`; the last one of a device being
/// deleted or a dismounted RAW block deletes its RAW volume device (and frees
/// the block when detached by [`dismount_raw`]).
///
/// # Safety
/// The caller holds a reference from [`mounted`]. Called at
/// `PASSIVE_LEVEL`.
pub(crate) unsafe fn release(vpb: *mut VPB) {
    // SAFETY: per the contract.
    let (volume, free_vpb) = unsafe {
        let _lock = VPB_LOCK.lock();
        (*vpb).ReferenceCount -= 1;
        take_if_free(vpb)
    };
    // SAFETY: `volume` is null or a RAW volume device detached by `take_if_free`.
    unsafe { dismount(volume) };
    if free_vpb {
        // SAFETY: pool block is uniquely owned and no longer referenced.
        unsafe { crate::memory::pool::free(vpb.cast()) }.ok();
    }
}

/// `device`, which has a block, is being deleted (`IoDeleteDevice`,
/// before it marks the device): its volume is dismounted now if nothing
/// is open on it, else when the last open goes.
/// Atomically read `(*device).Vpb` and increment its `ReferenceCount` under
/// `VPB_LOCK`, returning null if `device` has no VPB.
///
/// # Safety
/// `device` is a live `DEVICE_OBJECT`.
pub(crate) unsafe fn reference_of_device(device: *mut DEVICE_OBJECT) -> *mut VPB {
    let _lock = VPB_LOCK.lock();
    // SAFETY: per the contract; `VPB_LOCK` prevents concurrent `dismount_raw`
    // from swapping and freeing `(*device).Vpb` before `ReferenceCount` is bumped.
    unsafe {
        let vpb = super::device::DevPtr::from_raw(device).vpb();
        if !vpb.is_null() {
            (*vpb).ReferenceCount += 1;
        }
        vpb
    }
}

/// Mark `device`'s VPB pending removal and dismount RAW if idle.
///
/// # Safety
/// `device` is a live device with a volume parameter block. Called at
/// `PASSIVE_LEVEL`, with no lock held.
pub(crate) unsafe fn device_deleted(device: *mut DEVICE_OBJECT) {
    // SAFETY: per the contract; read `(*device).Vpb` INSIDE `VPB_LOCK` so a
    // concurrent `dismount_raw` cannot free it before `VPB_LOCK` is acquired.
    let (volume, free_vpb) = unsafe {
        let _lock = VPB_LOCK.lock();
        let vpb = super::device::DevPtr::from_raw(device).vpb();
        if vpb.is_null() {
            return;
        }
        (*vpb).Flags |= VPB_REMOVE_PENDING;
        take_if_free(vpb)
    };
    // SAFETY: `volume` is null or a RAW volume device detached by `take_if_free`.
    unsafe { dismount(volume) };
    debug_assert!(!free_vpb);
}

/// The volume device of `vpb`, taken out of it, if its device is being
/// deleted (or `vpb` was detached by [`dismount_raw`]) and RAW's volume has
/// nothing open on it: its one reference left is the mount's own
/// ([`mounted_by`]). Also returns whether `vpb` was detached from `RealDevice`
/// and must be freed by the caller after `VPB_LOCK` is dropped. Another file
/// system's volume is that file system's to dismount. The caller holds the
/// lock.
///
/// # Safety
/// `vpb` is a live block.
unsafe fn take_if_free(vpb: *mut VPB) -> (*mut DEVICE_OBJECT, bool) {
    // SAFETY: per the contract; the lock is held.
    unsafe {
        let flags = (*vpb).Flags;
        let volume = (*vpb).DeviceObject;
        if flags & VPB_REMOVE_PENDING == 0 {
            return (core::ptr::null_mut(), false);
        }
        let real = (*vpb).RealDevice;
        let detached =
            flags & VPB_MOUNTED == 0 && (real.is_null() || (*real).Vpb.cast::<VPB>() != vpb);
        let owned_by_raw = !volume.is_null() && raw::owns(&super::device::DevPtr::from_raw(volume));
        if detached && (*vpb).ReferenceCount == 0 && !owned_by_raw {
            (*vpb).DeviceObject = core::ptr::null_mut();
            return (core::ptr::null_mut(), true);
        }
        if (*vpb).ReferenceCount != 1 || !owned_by_raw {
            return (core::ptr::null_mut(), false);
        }
        (*vpb).DeviceObject = core::ptr::null_mut();
        (*vpb).Flags &= !VPB_MOUNTED;
        (*vpb).ReferenceCount = 0;
        (volume, detached)
    }
}

/// Update `VPB_LOCKED` on `vpb` under `VPB_LOCK`.
///
/// # Safety
/// `vpb` is null or a live `VPB`.
pub(crate) unsafe fn set_vpb_locked(vpb: *mut VPB, locked: bool) {
    if vpb.is_null() {
        return;
    }
    let _lock = VPB_LOCK.lock();
    // SAFETY: per the contract; serialized by `VPB_LOCK`.
    unsafe {
        if locked {
            (*vpb).Flags |= VPB_LOCKED;
        } else {
            (*vpb).Flags &= !VPB_LOCKED;
        }
    }
}

/// Dismount a RAW volume by replacing its storage device's `VPB` with a fresh
/// unmounted block so subsequent opens re-run the filesystem mount walk while
/// existing handles on the dismounted `vpb` remain valid until closed. When
/// the last handle referencing `vpb` closes, [`release`] deletes the detached
/// RAW volume device and frees `vpb`.
///
/// # Safety
/// `vpb` is a live `VPB` belonging to a RAW volume.
pub(crate) unsafe fn dismount_raw(vpb: *mut VPB) -> NTSTATUS {
    let fresh = crate::memory::pool::alloc_zeroed(size_of::<VPB>(), u32::from_le_bytes(*b"Vpb "))
        .cast::<VPB>();
    if fresh.is_null() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    // SAFETY: per the contract; `VPB_LOCK` serializes all `VPB` swaps.
    let (swapped, volume, free_vpb) = unsafe {
        let _lock = VPB_LOCK.lock();
        let real = (*vpb).RealDevice;
        if let Some(real_dev) = super::device::DevPtr::try_from_raw(real)
            && real_dev.vpb() == vpb
        {
            (*fresh).Type = IO_TYPE_VPB;
            (*fresh).Size = size_of::<VPB>() as i16;
            (*fresh).RealDevice = real;
            real_dev.set_vpb(fresh);
            (*vpb).Flags = ((*vpb).Flags & !(VPB_MOUNTED | VPB_LOCKED)) | VPB_REMOVE_PENDING;
            let (volume, free_vpb) = take_if_free(vpb);
            (true, volume, free_vpb)
        } else {
            (false, core::ptr::null_mut(), false)
        }
    };
    if !swapped {
        // SAFETY: pool block is uniquely owned and no longer referenced.
        unsafe { crate::memory::pool::free(fresh.cast()) }.ok();
    }
    // SAFETY: `volume` is null or a RAW volume device detached by `take_if_free`.
    unsafe { dismount(volume) };
    if free_vpb {
        // SAFETY: pool block is uniquely owned and no longer referenced.
        unsafe { crate::memory::pool::free(vpb.cast()) }.ok();
    }
    STATUS_SUCCESS
}

/// Delete a RAW volume device taken out of its block, if there is one.
///
/// # Safety
/// `volume` is null or a RAW volume device detached from its VPB by
/// `take_if_free` with nothing else referencing it.
unsafe fn dismount(volume: *mut DEVICE_OBJECT) {
    if !volume.is_null() {
        // SAFETY: per the contract.
        unsafe { raw::discard(volume) };
    }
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
    use super::{device as iodev, irp};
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
            // SAFETY: `self.device` is live and `DeviceLock` was acquired before constructing `Self`.
            unsafe {
                let lock = super::device::DevPtr::from_raw(self.device).device_lock_ptr();
                kcore::wait::set_event_raw(lock, 0);
            }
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
        // SAFETY: per caller contract; `g` holds `DeviceLock` and the critical region.
        unsafe {
            if (dev.flags() & DO_VERIFY_VOLUME) == 0 {
                return (STATUS_SUCCESS, false);
            }
            let (vpb, fs_dev) = {
                let _lock = VPB_LOCK.lock();
                let vpb = dev.vpb();
                if vpb.is_null() {
                    (core::ptr::null_mut(), core::ptr::null_mut())
                } else if ((*vpb).Flags & VPB_MOUNTED) == 0 || (*vpb).DeviceObject.is_null() {
                    (vpb, core::ptr::null_mut())
                } else {
                    let fs = (*vpb).DeviceObject;
                    // Pin BOTH `fs_dev` (OB ref) AND `vpb` (`ReferenceCount`)
                    // across `VPB_LOCK` release so a concurrent `dismount_raw`
                    // cannot free `vpb` while the FS handles `IRP_MN_VERIFY_VOLUME`.
                    (*vpb).ReferenceCount += 1;
                    object::reference(fs.cast());
                    (vpb, fs)
                }
            };
            if vpb.is_null() {
                dev.clear_flags(DO_VERIFY_VOLUME);
                return (STATUS_SUCCESS, false);
            }
            if fs_dev.is_null() {
                return (STATUS_SUCCESS, true);
            }
            g.vpb.set(Some(vpb));
            let fs_dev_view = iodev::DevPtr::from_raw(fs_dev);
            let target_ref = iodev::attached_device_ref(&fs_dev_view);
            object::dereference(fs_dev.cast());
            let target_ptr = target_ref.as_ptr();
            let target_dev = iodev::DevPtr::from_raw(target_ptr);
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
            let wait = match req.send_sync(&target_dev, irp::SyncSendOpts::kernel(Some(target_ref)))
            {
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
                    release(v);
                }
                dev.clear_flags(DO_VERIFY_VOLUME);
                (st, false)
            } else if st == STATUS_WRONG_VOLUME {
                // Swap in a fresh unmounted VPB under `VPB_LOCK` so existing
                // handles keep their old VPB while remount gets a clean VPB.
                let fresh = crate::memory::pool::alloc_zeroed(
                    size_of::<VPB>(),
                    u32::from_le_bytes(*b"Vpb "),
                )
                .cast::<VPB>();
                let mut swapped = false;
                let (dismount_vol, free_old) = {
                    let _lock = VPB_LOCK.lock();
                    let vpb = g.vpb.take().unwrap_or(vpb);
                    (*vpb).ReferenceCount = (*vpb).ReferenceCount.saturating_sub(1);
                    let current_vpb = dev.vpb();
                    let target = if !current_vpb.is_null() {
                        (*current_vpb).Flags &= !VPB_MOUNTED;
                        if !fresh.is_null() && current_vpb == vpb {
                            (*current_vpb).Flags |= VPB_REMOVE_PENDING;
                            (*fresh).Type = IO_TYPE_VPB;
                            (*fresh).Size = size_of::<VPB>() as i16;
                            (*fresh).RealDevice = device;
                            dev.set_vpb(fresh);
                            swapped = true;
                            current_vpb
                        } else {
                            vpb
                        }
                    } else {
                        vpb
                    };
                    let (vol, free_vpb) = take_if_free(target);
                    (
                        vol,
                        if free_vpb {
                            target
                        } else {
                            core::ptr::null_mut()
                        },
                    )
                };
                dismount(dismount_vol);
                if !free_old.is_null() {
                    crate::memory::pool::free(free_old.cast()).ok();
                }
                if !fresh.is_null() && !swapped {
                    crate::memory::pool::free(fresh.cast()).ok();
                }
                (st, true)
            } else {
                if let Some(v) = g.vpb.take() {
                    release(v);
                }
                (st, false)
            }
        }
    });
    if needs_remount {
        // SAFETY: `device` is live and `DeviceLock` has been released.
        return unsafe { super::fs::mount_volume(device, allow_raw_mount != 0) };
    }
    status
}
