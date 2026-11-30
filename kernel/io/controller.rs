//! Controller objects (`IoCreateController`, `IoDeleteController`,
//! `IoAllocateController`, `IoFreeController`; `i8042prt.sys`).
//!
//! Arbitrates exclusive access to a shared hardware controller across device
//! objects using `CONTROLLER_OBJECT.DeviceWaitQueue` (`KDEVICE_QUEUE`) at
//! `DISPATCH_LEVEL`.

#![allow(non_snake_case)]

use crate::ke::seh::{self, Guard};
use crate::ke::{irql, kspin};
use crate::mm::pool;
use alloc::boxed::Box;
use core::ffi::c_void;
use core::mem::size_of;
use nk_ntabi::dma::{DEALLOCATE_OBJECT, DRIVER_CONTROL};
use nk_ntabi::io::{
    CONTROLLER_OBJECT, DEVICE_OBJECT, IO_TYPE_CONTROLLER, KDEVICE_QUEUE, KDEVICE_QUEUE_ENTRY,
};
use nk_ntabi::ke::LIST_ENTRY;

const TAG_CONTROLLER: u32 = u32::from_le_bytes(*b"IoCt");
const DEVICE_QUEUE_OBJECT: i16 = 0x14;

/// Queued waiter linked through `CONTROLLER_OBJECT.DeviceWaitQueue.DeviceListHead`.
/// `entry` is at offset 0 so the `LIST_ENTRY` pointer casts directly back.
#[repr(C)]
struct ControllerWaiter {
    entry: KDEVICE_QUEUE_ENTRY,
    device: *mut DEVICE_OBJECT,
    routine: usize,
    context: *mut c_void,
}

/// [`IoCreateController`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iocreatecontroller):
/// allocate and initialize a [`CONTROLLER_OBJECT`] with an optional trailing
/// extension of `size` bytes.
pub extern "C" fn IoCreateController(size: u32) -> *mut CONTROLLER_OBJECT {
    let ext = size as usize;
    let Some(total) = size_of::<CONTROLLER_OBJECT>().checked_add(ext) else {
        return core::ptr::null_mut();
    };
    let raw = pool::alloc_zeroed(total, TAG_CONTROLLER);
    if raw.is_null() {
        return core::ptr::null_mut();
    }
    let ctrl = raw.cast::<CONTROLLER_OBJECT>();
    // SAFETY: `raw` is a fresh zeroed pool allocation of `total` bytes.
    unsafe {
        (*ctrl).Type = IO_TYPE_CONTROLLER;
        (*ctrl).Size = size_of::<CONTROLLER_OBJECT>() as i16;
        (*ctrl).ControllerExtension = if ext > 0 {
            raw.add(size_of::<CONTROLLER_OBJECT>()).cast()
        } else {
            core::ptr::null_mut()
        };
        let q = &raw mut (*ctrl).DeviceWaitQueue;
        (*q).Type = DEVICE_QUEUE_OBJECT;
        (*q).Size = size_of::<KDEVICE_QUEUE>() as i16;
        let head = &raw mut (*q).DeviceListHead;
        (*head).Flink = head;
        (*head).Blink = head;
        (*q).Lock = 0;
        (*q).Busy = 0;
    }
    ctrl
}

/// [`IoDeleteController`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iodeletecontroller):
/// free a [`CONTROLLER_OBJECT`] created by [`IoCreateController`].
///
/// # Safety
/// `controller` is null or came from `IoCreateController` with no active
/// holders or waiters.
pub unsafe extern "C" fn IoDeleteController(controller: *mut CONTROLLER_OBJECT) {
    if controller.is_null() {
        return;
    }
    let _ = pool::free(controller.cast());
}

/// Invoke `routine(device, device->CurrentIrp, null, context)` at
/// `DISPATCH_LEVEL` and return its `IO_ALLOCATION_ACTION`.
///
/// # Safety
/// `device` is null or a live `DEVICE_OBJECT`; `routine` is a valid
/// `DRIVER_CONTROL` pointer.
unsafe fn run_control(device: *mut DEVICE_OBJECT, routine: usize, context: *mut c_void) -> u32 {
    let current_irp = if device.is_null() {
        core::ptr::null_mut()
    } else {
        // SAFETY: per the contract.
        unsafe { (&raw const (*device).CurrentIrp).read_unaligned() }
    };
    let old = irql::raise(irql::DISPATCH_LEVEL);
    // SAFETY: `DRIVER_CONTROL` executes at `DISPATCH_LEVEL` with no kernel
    // spinlock held.
    let action = unsafe {
        seh::call(
            routine,
            [device.addr(), current_irp.addr(), 0, context.addr()],
            &Guard::Nothing,
        ) as u32
    };
    irql::lower(old);
    action
}

/// [`IoAllocateController`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioallocatecontroller):
/// grant `controller` exclusively to `device_object` and call
/// `execution_routine` at `DISPATCH_LEVEL`, or queue the request on
/// `DeviceWaitQueue` if the controller is busy.
///
/// # Safety
/// `controller` came from `IoCreateController`; `device_object` is a live
/// `DEVICE_OBJECT`; `execution_routine` is a valid `DRIVER_CONTROL`.
pub unsafe extern "C" fn IoAllocateController(
    controller: *mut CONTROLLER_OBJECT,
    device_object: *mut DEVICE_OBJECT,
    execution_routine: Option<DRIVER_CONTROL>,
    context: *mut c_void,
) {
    if controller.is_null() {
        return;
    }
    let Some(routine) = execution_routine else {
        return;
    };
    let routine_addr = routine as usize;

    // SAFETY: `controller` is live per contract; queue lock guards `Busy` and
    // `DeviceListHead`.
    let acquired = unsafe {
        let q = &raw mut (*controller).DeviceWaitQueue;
        let lock = &raw mut (*q).Lock;
        let old = kspin::KeAcquireSpinLockRaiseToDpc(lock);
        let busy = (&raw mut (*q).Busy).cast::<u8>();
        if busy.read() == 0 {
            busy.write(1);
            kspin::KeReleaseSpinLock(lock, old);
            true
        } else {
            let waiter = Box::into_raw(Box::new(ControllerWaiter {
                entry: KDEVICE_QUEUE_ENTRY {
                    DeviceListEntry: LIST_ENTRY {
                        Flink: core::ptr::null_mut(),
                        Blink: core::ptr::null_mut(),
                    },
                    SortKey: 0,
                    Inserted: 1,
                },
                device: device_object,
                routine: routine_addr,
                context,
            }));
            let head = &raw mut (*q).DeviceListHead;
            let link = &raw mut (*waiter).entry.DeviceListEntry;
            let prev = (*head).Blink;
            (*link).Flink = head;
            (*link).Blink = prev;
            (*prev).Flink = link;
            (*head).Blink = link;
            kspin::KeReleaseSpinLock(lock, old);
            false
        }
    };

    if acquired {
        // SAFETY: controller is exclusively owned; no spinlock is held.
        let action = unsafe { run_control(device_object, routine_addr, context) };
        if action == DEALLOCATE_OBJECT {
            // SAFETY: balances the exclusive acquisition above.
            unsafe { IoFreeController(controller) };
        }
    }
}

/// [`IoFreeController`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iofreecontroller):
/// release `controller`, immediately dispatching the next queued waiter if any.
///
/// # Safety
/// `controller` came from `IoCreateController` and is currently owned by the
/// caller.
pub unsafe extern "C" fn IoFreeController(controller: *mut CONTROLLER_OBJECT) {
    if controller.is_null() {
        return;
    }
    loop {
        // SAFETY: `controller` is live; queue lock guards `DeviceListHead`/`Busy`.
        let next = unsafe {
            let q = &raw mut (*controller).DeviceWaitQueue;
            let lock = &raw mut (*q).Lock;
            let old = kspin::KeAcquireSpinLockRaiseToDpc(lock);
            let head = &raw mut (*q).DeviceListHead;
            let first = (*head).Flink;
            let popped = if first == head {
                (&raw mut (*q).Busy).cast::<u8>().write(0);
                core::ptr::null_mut()
            } else {
                let after = (*first).Flink;
                (*head).Flink = after;
                (*after).Blink = head;
                let w = first.cast::<ControllerWaiter>();
                (*w).entry.Inserted = 0;
                w
            };
            kspin::KeReleaseSpinLock(lock, old);
            popped
        };
        if next.is_null() {
            return;
        }
        // SAFETY: `next` was allocated by `Box::into_raw` in `IoAllocateController`.
        let waiter = unsafe { Box::from_raw(next) };
        // SAFETY: controller ownership transferred to `waiter`; no spinlock held.
        let action = unsafe { run_control(waiter.device, waiter.routine, waiter.context) };
        if action != DEALLOCATE_OBJECT {
            return;
        }
    }
}
