//! WDK driver DDI exports extracted from `kernel/io/startio.rs`.

#![allow(non_snake_case)]

use super::super::device::DevPtr;
use super::super::irp::{self, DrvIrp};
use super::super::startio::*;
use crate::kcore::irql;
use crate::kcore::seh::{self, Guard};
use core::sync::atomic::Ordering;
use nk_ntabi::io::*;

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
        // SAFETY: caller guarantees `device` is a live `DEVICE_OBJECT`.
        let dev = unsafe { DevPtr::from_raw(device) };
        // SAFETY: caller guarantees `request` is a live `IRP` held by the driver.
        let req = unsafe { DrvIrp::from_driver(request) };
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
            let key_val = (!key.is_null()).then(|| {
                // SAFETY: caller guarantees non-null `key` points to a readable `u32`.
                unsafe { key.read_unaligned() }
            });
            // SAFETY: `DeviceQueue` and `entry_of(&req)` are live.
            let queued = unsafe { insert(dev.device_queue_ptr(), entry_of(&req), key_val) };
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
