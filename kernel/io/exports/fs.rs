//! WDK driver DDI exports extracted from `kernel/io/fs.rs`.

#![allow(non_snake_case)]

use super::super::fs::*;
use super::super::{device, irp};
use crate::kcore::{self};
use crate::memory::pool::PoolArc;
use crate::object::object::ObRef;
use alloc::vec::Vec;
use nk_ntabi::io::*;
use nk_ntabi::status::*;
use nk_ntabi::thread::{DEVICE_TO_VERIFY, MISC_FLAG_SYSTEM_THREAD, MISC_FLAGS, TOP_LEVEL_IRP};

/// # Safety
/// `device` is a live control device of a file system driver.
#[deprecated(note = "NT export shim; interior code must call `io::fs::register_file_system`")]
pub(crate) unsafe extern "C" fn IoRegisterFileSystem(device: *mut DEVICE_OBJECT) {
    // SAFETY: per the contract.
    let dev = unsafe { device::DevPtr::from_raw(device) };
    register_file_system(&dev);
}

/// [`IoRegisterFsRegistrationChangeMountAware`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioregisterfsregistrationchangemountaware):
/// register a file-system registration-change callback and invoke it for every
/// currently registered file system control device.
///
/// # Safety
/// `driver` is a live `DRIVER_OBJECT`; `routine` is a valid
/// `PDRIVER_FS_NOTIFICATION`.
pub(crate) unsafe extern "C" fn IoRegisterFsRegistrationChangeMountAware(
    driver: *mut DRIVER_OBJECT,
    routine: Option<unsafe extern "C" fn(*mut DEVICE_OBJECT, u8)>,
    _synchronize_with_mounts: u8,
) -> NTSTATUS {
    let Some(routine) = routine else {
        return STATUS_INVALID_PARAMETER;
    };
    if driver.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // Hold a reference on `driver` while the registration is active so
    // concurrent `IoEnumerateRegisteredFiltersList` and `notify_fs_change`
    // always observe a live `DRIVER_OBJECT` under `DATABASE`.
    // SAFETY: `driver` is a live `DRIVER_OBJECT` per caller contract.
    let driver_ref = unsafe { ObRef::<DRIVER_OBJECT>::new_typed(driver) };
    let Ok(entry) = PoolArc::try_new(
        TAG_FS_NOTIFY,
        FsNotification {
            callback: routine as *const () as usize,
            rundown: crate::executive::rundown::Rundown::new(),
        },
    ) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let slot = FsNotificationSlot {
        driver: driver_ref,
        entry,
    };
    let mut existing: Vec<*mut DEVICE_OBJECT> = {
        let mut database = DATABASE.lock();
        let total_devs: usize = database.queues.iter().map(Vec::len).sum();
        let mut devs = Vec::new();
        if database.notifications.try_reserve(1).is_err()
            || devs.try_reserve_exact(total_devs).is_err()
        {
            drop(database);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        database.notifications.push(slot);
        for q in &database.queues {
            for dev_ref in q {
                let dev = dev_ref.as_ptr();
                // SAFETY: registered control device is alive under `DATABASE`.
                unsafe { device::reference(dev) };
                devs.push(dev);
            }
        }
        devs.reverse();
        devs
    };
    struct DevRefs(Vec<*mut DEVICE_OBJECT>);
    impl Drop for DevRefs {
        fn drop(&mut self) {
            for dev in self.0.drain(..) {
                // SAFETY: each remaining pointer holds a device reference from above.
                unsafe { device::dereference(dev) };
            }
        }
    }
    let routine = crate::kcore::seh::DriverFn::some(routine);
    crate::kcore::seh::drop_on_unwind(
        core::cell::RefCell::new(DevRefs(core::mem::take(&mut existing))),
        |refs| {
            use crate::kcore::seh::{DriverCall, Guard};
            loop {
                let Some(dev) = refs.borrow().0.last().copied() else {
                    break;
                };
                // SAFETY: caller guarantees `routine` is a valid FS notification callback;
                // `dev` remains in `refs.0` across the call so `DevRefs::drop` releases it on unwind.
                let _ = unsafe { routine.call((dev, 1), &Guard::Nothing) };
                let _ = refs.borrow_mut().0.pop();
                // SAFETY: releases the device reference acquired under `DATABASE` above.
                unsafe { device::dereference(dev) };
            }
        },
    );
    STATUS_SUCCESS
}

/// [`IoUnregisterFsRegistrationChange`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iounregisterfsregistrationchange):
/// remove a previously registered file-system registration-change callback,
/// waiting for any in-flight `notify_fs_change` callback to finish before
/// releasing the registration's driver reference.
///
/// # Safety
/// `driver` is a live `DRIVER_OBJECT`; `routine` was passed to
/// `IoRegisterFsRegistrationChange*`.
pub(crate) unsafe extern "C" fn IoUnregisterFsRegistrationChange(
    driver: *mut DRIVER_OBJECT,
    routine: Option<unsafe extern "C" fn(*mut DEVICE_OBJECT, u8)>,
) {
    let Some(routine) = routine else {
        return;
    };
    if driver.is_null() {
        return;
    }
    let removed = {
        let mut database = DATABASE.lock();
        if let Some(pos) = database.notifications.iter().position(|slot| {
            slot.driver.as_ptr() == driver && slot.entry.callback == routine as *const () as usize
        }) {
            let slot = database.notifications.remove(pos);
            if database.notifications.is_empty() {
                database.notifications.shrink_to_fit();
            }
            Some(slot)
        } else {
            None
        }
    };
    if let Some(slot) = removed {
        let _was_first = slot.entry.rundown.wait_for_release();
        // Dropping `slot` releases `slot.driver` synchronously now that all
        // rundown-protected `notify_fs_change` callbacks have completed.
        drop(slot);
    }
}

/// [`IoEnumerateRegisteredFiltersList`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ioenumerateregisteredfilterslist):
/// enumerate drivers that registered for FS registration notifications.
///
/// # Safety
/// `driver_list` is null or writable for `list_size` bytes; `actual_count`
/// is writable.
pub(crate) unsafe extern "C" fn IoEnumerateRegisteredFiltersList(
    driver_list: *mut *mut DRIVER_OBJECT,
    list_size: u32,
    actual_count: *mut u32,
) -> NTSTATUS {
    if actual_count.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // Acquire OB references while `DATABASE` is held so concurrent
    // unregistration cannot drop a driver between snapshot and reference.
    let drivers: Vec<ObRef> = {
        let database = DATABASE.lock();
        let mut out = Vec::new();
        if out.try_reserve_exact(database.notifications.len()).is_err() {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        for slot in &database.notifications {
            out.push(slot.driver.clone_ref().into_untyped());
        }
        out
    };
    let count = u32::try_from(drivers.len()).unwrap_or(u32::MAX);
    // SAFETY: per the contract.
    unsafe { actual_count.write_unaligned(count) };
    let capacity = (list_size as usize) / size_of::<*mut DRIVER_OBJECT>();
    if driver_list.is_null() || capacity < drivers.len() {
        return if drivers.is_empty() {
            STATUS_SUCCESS
        } else {
            STATUS_BUFFER_TOO_SMALL
        };
    }
    for (i, drv) in drivers.into_iter().enumerate() {
        let slot = driver_list.wrapping_add(i);
        let raw_drv = drv.into_raw().cast::<DRIVER_OBJECT>();
        // SAFETY: `i < drivers.len() <= capacity`; transfer the caller reference acquired under `DATABASE`.
        unsafe { slot.write_unaligned(raw_drv) };
    }
    STATUS_SUCCESS
}

/// [`IoUnregisterFileSystem`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iounregisterfilesystem):
/// take a control device off its queue, notify registered filter callbacks
/// with `FsActive == 0`, and give up its count.
///
/// # Safety
/// `device` was registered with `IoRegisterFileSystem`.
#[deprecated(note = "NT export shim; interior code must call `io::fs::unregister_file_system`")]
pub(crate) unsafe extern "C" fn IoUnregisterFileSystem(device: *mut DEVICE_OBJECT) {
    // SAFETY: per the contract.
    let dev = unsafe { device::DevPtr::from_raw(device) };
    unregister_file_system(&dev);
}

/// [`IoGetTopLevelIrp`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iogettoplevelirp):
/// the running thread's `ETHREAD.TopLevelIrp`.
#[deprecated(note = "NT export shim; interior code must call `io::fs::top_level_irp`")]
pub(crate) extern "C" fn IoGetTopLevelIrp() -> *mut IRP {
    top_level_irp()
}

/// [`IoSetTopLevelIrp`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iosettoplevelirp).
///
/// # Safety
/// Any value: the slot is the file system's to interpret.
#[deprecated(note = "NT export shim; interior code must call `io::fs::set_top_level_irp`")]
pub(crate) unsafe extern "C" fn IoSetTopLevelIrp(value: *mut IRP) {
    let _ = kcore::thread::with_running_thread(|t| {
        let slot = kcore::thread::object_field!(
            core::ptr::from_ref(t).cast_mut(),
            TOP_LEVEL_IRP,
            *mut IRP
        );
        // SAFETY: a field of the running thread's block.
        unsafe { slot.write(value) };
    });
}

/// [`IoGetDeviceToVerify`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iogetdevicetoverify):
/// the device `IoSetDeviceToVerify` or `IoSetHardErrorOrVerifyDevice`
/// left on `thread`.
///
/// # Safety
/// `thread` is a live thread.
pub(crate) unsafe extern "C" fn IoGetDeviceToVerify(
    thread: *mut kcore::thread::Thread,
) -> *mut DEVICE_OBJECT {
    let slot = kcore::thread::object_field!(thread, DEVICE_TO_VERIFY, *mut DEVICE_OBJECT);
    // SAFETY: per the contract.
    unsafe { slot.read() }
}

/// [`IoSetDeviceToVerify`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iosetdevicetoverify).
///
/// # Safety
/// `thread` is a live thread.
pub(crate) unsafe extern "C" fn IoSetDeviceToVerify(
    thread: *mut kcore::thread::Thread,
    device: *mut DEVICE_OBJECT,
) {
    let slot = kcore::thread::object_field!(thread, DEVICE_TO_VERIFY, *mut DEVICE_OBJECT);
    // SAFETY: per the contract.
    unsafe { slot.write(device) };
}

/// [`IoIsSystemThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iosystemthread):
/// `KTHREAD.SystemThread`.
///
/// # Safety
/// `thread` is a live thread.
pub(crate) unsafe extern "C" fn IoIsSystemThread(thread: *mut kcore::thread::Thread) -> u8 {
    let flags = kcore::thread::object_field!(thread, MISC_FLAGS, u32);
    // SAFETY: per the contract.
    u8::from(unsafe { flags.read() } & MISC_FLAG_SYSTEM_THREAD != 0)
}

/// [`IoIsOperationSynchronous`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iooperationsynchronous):
/// per WDK documentation, true for a file opened for synchronous I/O or a
/// synchronous call unless the request is asynchronous paging I/O, or for
/// synchronous paging I/O.
///
/// # Safety
/// `request` is a live IRP whose current location has a file object.
pub(crate) unsafe extern "C" fn IoIsOperationSynchronous(request: *mut IRP) -> u8 {
    // SAFETY: per the contract.
    let req = unsafe { irp::DrvIrp::from_driver(request) };
    let flags = req.flags();
    let file = req
        .current_location()
        .expect("IoIsOperationSynchronous IRP has a current stack location")
        .file_object();
    // SAFETY: per the contract; `file` is a live `FILE_OBJECT`.
    let synchronous = unsafe {
        (*file).Flags.load(core::sync::atomic::Ordering::Acquire) & FO_SYNCHRONOUS_IO != 0
    } || flags & IRP_SYNCHRONOUS_API != 0;
    let paging = flags & (IRP_PAGING_IO | IRP_SYNCHRONOUS_PAGING_IO);
    u8::from(
        (synchronous || paging == IRP_PAGING_IO | IRP_SYNCHRONOUS_PAGING_IO)
            && paging != IRP_PAGING_IO,
    )
}

/// [`IoGetRelatedDeviceObject`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetrelateddeviceobject).
///
/// # Safety
/// `file` is a live file object.
pub(crate) unsafe extern "C" fn IoGetRelatedDeviceObject(
    file: *mut FILE_OBJECT,
) -> *mut DEVICE_OBJECT {
    // SAFETY: per the contract.
    unsafe { super::super::file::related_device(file) }
}
