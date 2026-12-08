//! The device queue a driver with a `StartIo` routine keeps its
//! requests in: [`IoStartPacket`], [`IoStartNextPacket`],
//! [`IoSetStartIoAttributes`]
//! ([queued I/O](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/startio-routines-in-lower-level-drivers)).
//!
//! The queue is the device object's `DeviceQueue`, a `KDEVICE_QUEUE`
//! with Windows' meaning: while the device is busy with one request
//! (`CurrentIrp`), others wait in the queue, linked through the
//! `KDEVICE_QUEUE_ENTRY` in each IRP (`Tail.Overlay.DeviceQueueEntry`),
//! in order of arrival or of the key they were queued with. The queue's
//! own spin lock guards it, and it is the driver's kind of lock: a
//! driver's cancel routine takes a waiting request out under it.
//!
//! What the driver chose with `IoSetStartIoAttributes` is kept where
//! Windows keeps it, in the device object extension's `StartIoFlags`.
//! With deferred start, a call of `IoStartNextPacket` made while one is
//! already running for the device (from `StartIo` itself, say) is
//! noted there and carried out by the outer call when it gets back,
//! as the pinned kernel does it: `StartIo` does not recurse.

#![allow(non_snake_case)]

use super::device::DevPtr;
use super::irp::{self, DrvIrp};
use crate::debug;
use crate::kcore::seh::{self, Guard};
use crate::kcore::{irql, kspin};
use core::sync::atomic::{AtomicU32, Ordering};
use nk_ntabi::io::*;

/// The device queue entry of `request`.
fn entry_of(request: &DrvIrp<'_>) -> *mut KDEVICE_QUEUE_ENTRY {
    // SAFETY: `request` is a live `IRP`; the entry overlays `DriverContext`.
    unsafe { request.as_ptr().byte_add(IRP_DEVICE_QUEUE_ENTRY).cast() }
}

/// Put `entry` in the queue if the device is busy; otherwise mark the
/// device busy and say `false`: the request is the caller's to start.
/// A queued entry goes behind every entry whose key is no greater than
/// `key`, or at the end if there is no key (`KeInsertDeviceQueue`,
/// `KeInsertByKeyDeviceQueue`).
///
/// # Safety
/// `queue` is a device's queue and `entry` an entry that is in none.
unsafe fn insert(
    queue: *mut KDEVICE_QUEUE,
    entry: *mut KDEVICE_QUEUE_ENTRY,
    key: Option<u32>,
) -> bool {
    // SAFETY: per the contract; the list belongs to the queue's lock.
    unsafe {
        let _lock = kspin::KSpinLockGuard::acquire(&raw mut (*queue).Lock);
        let busy = (&raw mut (*queue).Busy).cast::<u8>();
        let queued = busy.read() != 0;
        if queued {
            let head = &raw mut (*queue).DeviceListHead;
            // The entry it goes in front of: the head, for the end.
            let mut next = head;
            if let Some(key) = key {
                (*entry).SortKey = key;
                next = (*head).Flink;
                while next != head && (*next.cast::<KDEVICE_QUEUE_ENTRY>()).SortKey <= key {
                    next = (*next).Flink;
                }
            }
            let link = &raw mut (*entry).DeviceListEntry;
            let previous = (*next).Blink;
            (*link).Flink = next;
            (*link).Blink = previous;
            (*previous).Flink = link;
            (*next).Blink = link;
        } else {
            busy.write(1);
        }
        (*entry).Inserted = u8::from(queued);
        queued
    }
}

/// Take the first entry out of the queue, or, if none waits, mark the
/// device not busy and return null (`KeRemoveDeviceQueue`).
///
/// # Safety
/// `queue` is a device's queue.
unsafe fn remove(queue: *mut KDEVICE_QUEUE) -> *mut KDEVICE_QUEUE_ENTRY {
    // SAFETY: per the contract; the list belongs to the queue's lock,
    // and a queued entry is part of a live IRP.
    unsafe {
        let _lock = kspin::KSpinLockGuard::acquire(&raw mut (*queue).Lock);
        let head = &raw mut (*queue).DeviceListHead;
        let first = (*head).Flink;
        if first == head {
            (&raw mut (*queue).Busy).cast::<u8>().write(0);
            core::ptr::null_mut()
        } else {
            let next = (*first).Flink;
            (*head).Flink = next;
            (*next).Blink = head;
            let entry = first.cast::<KDEVICE_QUEUE_ENTRY>();
            (*entry).Inserted = 0;
            entry
        }
    }
}

/// The device's `StartIoFlags`, for reading and writing in one step.
fn start_io_flags<'a>(dev: &DevPtr<'a>) -> &'a AtomicU32 {
    dev.extension()
        .expect("StartIo device has a DEVOBJ_EXTENSION")
        .start_io_flags()
}

/// Call the driver's `StartIo` for `request`, now the device's current
/// one.
///
/// # Safety
/// `device` is a live device object at `DISPATCH_LEVEL`, and `request`
/// a request of its driver's that it queued.
#[cfg_attr(feature = "unwind_audit", inline(never))]
unsafe fn start(dev: &DevPtr<'_>, request: *mut IRP, guard: &Guard) {
    // SAFETY: per the contract.
    unsafe {
        let routine = (*dev.driver_object()).DriverStartIo;
        if routine.is_null() {
            debug::bugcheck(format_args!(
                "IoStartPacket: the driver of device {:p} has no StartIo routine",
                dev.as_ptr()
            ));
        }
        seh::call(
            routine.addr(),
            [dev.as_ptr().addr(), request.addr(), 0, 0],
            guard,
        );
    }
}

/// [`IoStartPacket`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iostartpacket):
/// start `request` on the device if it is idle, by calling the driver's
/// `StartIo` at `DISPATCH_LEVEL`; otherwise queue it, by `key` if there
/// is one. `cancel` becomes the request's cancel routine under the
/// cancel spin lock. A request already cancelled when it is queued has
/// the routine called at once; one that is started keeps the routine,
/// for `StartIo` to take out, unless the driver said its requests are
/// not cancellable once started.
///
/// # Safety
/// `device` is a live device object whose driver has a `StartIo`
/// routine; `request` is a request the driver holds; `key` is null or
/// readable.
pub(crate) unsafe extern "C" fn IoStartPacket(
    device: *mut DEVICE_OBJECT,
    request: *mut IRP,
    key: *const u32,
    cancel: Option<DRIVER_CANCEL>,
) {
    let raised = irql::raise_to(irql::DISPATCH_LEVEL);
    seh::drop_on_unwind(raised, |_| {
        // SAFETY: per the contract.
        let (dev, req) = unsafe { (DevPtr::from_raw(device), DrvIrp::from_driver(request)) };
        enum Action {
            None,
            Start,
            Cancel(DRIVER_CANCEL),
        }
        let action = {
            let cancel_lock = if let Some(cancel) = cancel {
                let lock = irp::CancelLock::acquire();
                req.set_cancel_routine_relaxed(cancel);
                Some(lock)
            } else {
                None
            };
            // SAFETY: `key` is null or readable; `DeviceQueue` and `entry_of(&req)` are live.
            let queued = unsafe {
                let key = (!key.is_null()).then(|| key.read_unaligned());
                insert(dev.device_queue_ptr(), entry_of(&req), key)
            };
            if !queued {
                if let Some(lock) = cancel_lock {
                    // SAFETY: `device` and `request` are live under `CancelLock`.
                    unsafe { lock.set_current_irp(device, request) };
                    if start_io_flags(&dev).load(Ordering::Acquire) & DOE_SIO_NO_CANCEL != 0 {
                        req.clear_cancel_routine_relaxed();
                    }
                    drop(lock);
                } else {
                    // SAFETY: non-cancelable StartIo owns `CurrentIrp`.
                    unsafe { dev.set_current_irp(request) };
                }
                Action::Start
            } else if let (Some(cancel), Some(lock)) = (cancel, cancel_lock) {
                if req.is_cancelled() {
                    // Cancelled before it was queued: the routine is
                    // entered as `IoCancelIrp` enters it, the cancel lock
                    // its to release.
                    req.clear_cancel_routine_relaxed();
                    req.set_cancel_irql(lock.into_raw_irql());
                    Action::Cancel(cancel)
                } else {
                    drop(lock);
                    Action::None
                }
            } else {
                Action::None
            }
        };
        match action {
            Action::None => {}
            // SAFETY: `dev` and `request` are live at `DISPATCH_LEVEL`.
            Action::Start => unsafe { start(&dev, request, &Guard::Nothing) },
            Action::Cancel(cancel) => {
                // SAFETY: `cancel` is entered holding the cancel spin lock as `IoCancelIrp` does.
                unsafe {
                    seh::call(
                        cancel as *const () as usize,
                        [device.addr(), request.addr(), 0, 0],
                        &Guard::Nothing,
                    );
                }
            }
        }
    });
}

/// Start the next request waiting for the device, if there is one
/// (the pinned kernel's `IopStartNextPacket`).
///
/// # Safety
/// `device` is a live device object at `DISPATCH_LEVEL`.
unsafe fn start_next(device: *mut DEVICE_OBJECT, cancelable: bool) {
    // SAFETY: per the contract; a queued entry is part of a live IRP.
    let dev = unsafe { DevPtr::from_raw(device) };
    let cancel_lock = cancelable.then(irp::CancelLock::acquire);
    if let Some(ref lock) = cancel_lock {
        // SAFETY: `device` is live under `CancelLock`.
        unsafe { lock.set_current_irp(device, core::ptr::null_mut()) };
    } else {
        dev.clear_current_irp();
    }
    // SAFETY: `DeviceQueue` is live.
    let entry = unsafe { remove(dev.device_queue_ptr()) };
    if entry.is_null() {
        drop(cancel_lock);
        return;
    }
    // SAFETY: `entry` is embedded at `IRP_DEVICE_QUEUE_ENTRY` inside a live IRP.
    let request = unsafe { entry.byte_sub(IRP_DEVICE_QUEUE_ENTRY).cast::<IRP>() };
    if let Some(lock) = cancel_lock {
        // SAFETY: `device` and `request` are live under `CancelLock`.
        unsafe { lock.set_current_irp(device, request) };
        if start_io_flags(&dev).load(Ordering::Acquire) & DOE_SIO_NO_CANCEL != 0 {
            // SAFETY: `request` is live.
            unsafe { DrvIrp::from_driver(request) }.clear_cancel_routine_relaxed();
        }
        drop(lock);
    } else {
        // SAFETY: non-cancelable StartIo owns `CurrentIrp`.
        unsafe { dev.set_current_irp(request) };
    }
    // The caller's IRQL is its own: nothing is owed for an unwind.
    // SAFETY: `dev` and `request` are live at `DISPATCH_LEVEL`.
    unsafe { start(&dev, request, &Guard::Nothing) };
}

/// [`IoStartNextPacket`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iostartnextpacket):
/// the device is done with its current request: start the next one
/// waiting, or leave the device idle. `cancelable` says the driver's
/// requests have cancel routines, so the queue is worked under the
/// cancel spin lock.
///
/// With deferred start (`IoSetStartIoAttributes`) a call made while
/// another is at work for the device only leaves word, in
/// `StartIoFlags`, and that other call starts the next request when it
/// is back from `StartIo`.
///
/// # Safety
/// `device` is a live device object whose driver has a `StartIo`
/// routine, and the caller is at `DISPATCH_LEVEL`.
pub(crate) unsafe extern "C" fn IoStartNextPacket(device: *mut DEVICE_OBJECT, cancelable: u8) {
    const ASKED: u32 = DOE_SIO_NO_KEY | DOE_SIO_CANCELABLE;
    // SAFETY: per the contract.
    let dev = unsafe { DevPtr::from_raw(device) };
    let ext = dev
        .extension()
        .expect("StartIo device has a DEVOBJ_EXTENSION");
    let flags = ext.start_io_flags();
    if flags.load(Ordering::Acquire) & DOE_SIO_DEFERRED == 0 {
        // SAFETY: per the contract.
        unsafe { start_next(device, cancelable != 0) };
        return;
    }
    let count = ext.start_io_count();
    let mut asked = DOE_SIO_NO_KEY
        | if cancelable != 0 {
            DOE_SIO_CANCELABLE
        } else {
            0
        };
    loop {
        if count.fetch_add(1, Ordering::AcqRel) != 0 {
            // Another call is at work: it will see this.
            flags.fetch_or(asked, Ordering::AcqRel);
        } else {
            // SAFETY: per the contract.
            unsafe { start_next(device, asked & DOE_SIO_CANCELABLE != 0) };
        }
        if count.fetch_sub(1, Ordering::AcqRel) != 1 {
            return;
        }
        // Atomically consume any deferred start requests recorded while
        // `start_next` ran so a concurrent caller's `fetch_or` is never lost.
        asked = flags.fetch_and(!ASKED, Ordering::AcqRel) & ASKED;
        if asked & DOE_SIO_NO_KEY == 0 {
            return;
        }
    }
}

/// [`IoSetStartIoAttributes`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iosetstartioattributes):
/// the driver chooses deferred start, so that `StartIo` is not entered
/// again from within itself, and whether its requests stop being
/// cancellable once started. Either choice stays, as on Windows.
///
/// # Safety
/// `device` is a live device object.
pub(crate) unsafe extern "C" fn IoSetStartIoAttributes(
    device: *mut DEVICE_OBJECT,
    deferred_start: u8,
    non_cancelable: u8,
) {
    let mut chosen = 0;
    if deferred_start != 0 {
        chosen |= DOE_SIO_DEFERRED;
    }
    if non_cancelable != 0 {
        chosen |= DOE_SIO_NO_CANCEL;
    }
    // SAFETY: per the contract.
    let dev = unsafe { DevPtr::from_raw(device) };
    start_io_flags(&dev).fetch_or(chosen, Ordering::AcqRel);
}
