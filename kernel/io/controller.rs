//! Controller objects (`IoCreateController`, `IoDeleteController`,
//! `IoAllocateController`, `IoFreeController`; `i8042prt.sys`).
//!
//! Arbitrates exclusive access to a shared hardware controller across device
//! objects using `CONTROLLER_OBJECT.DeviceWaitQueue` (`KDEVICE_QUEUE`) and each
//! waiting device object's embedded `DEVICE_OBJECT.Queue` (`WAIT_CONTEXT_BLOCK`)
//! at `DISPATCH_LEVEL`, with zero heap allocation (matching `ntoskrnl.exe`).

#![allow(non_snake_case)]

use crate::ke::seh::{self, Guard};
use crate::ke::{irql, kspin};
use crate::mm::pool;
use core::ffi::c_void;
use core::mem::{offset_of, size_of};
use nk_ntabi::dma::{DEALLOCATE_OBJECT, DRIVER_CONTROL};
use nk_ntabi::io::{
    CONTROLLER_OBJECT, DEVICE_OBJECT, IO_TYPE_CONTROLLER, KDEVICE_QUEUE, KDEVICE_QUEUE_ENTRY,
    WAIT_CONTEXT_BLOCK,
};

const TAG_CONTROLLER: u32 = u32::from_le_bytes(*b"IoCt");
const DEVICE_QUEUE_OBJECT: i16 = 0x14;

// Verify exact Windows `DEVICE_OBJECT.Queue` (`WAIT_CONTEXT_BLOCK`) layout used
// by `ntoskrnl!IoAllocateController` and `ntoskrnl!IoFreeController`.
const _: () = {
    assert!(size_of::<KDEVICE_QUEUE_ENTRY>() <= size_of::<[u64; 3]>());
    assert!(offset_of!(WAIT_CONTEXT_BLOCK, WaitQueueEntry) == 0);
    assert!(offset_of!(DEVICE_OBJECT, Queue) == 0x50);
    assert!(
        offset_of!(DEVICE_OBJECT, Queue) + offset_of!(WAIT_CONTEXT_BLOCK, DeviceRoutine) == 0x68
    );
    assert!(
        offset_of!(DEVICE_OBJECT, Queue) + offset_of!(WAIT_CONTEXT_BLOCK, DeviceContext) == 0x70
    );
};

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
    // SAFETY: pool block is uniquely owned and no longer referenced.
    let _ = unsafe { pool::free(controller.cast()) };
}

/// Lower IRQL back to `old` if a controller callback unwinds via SEH.
///
/// # Safety
/// `ctx` holds the saved prior IRQL as a pointer-sized integer.
unsafe fn lower_irql_unwind(ctx: *mut c_void) {
    irql::lower(ctx.addr() as u8);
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
    let guard = Guard::Undo {
        undo: lower_irql_unwind,
        context: core::ptr::without_provenance_mut(usize::from(old)),
    };
    // SAFETY: `DRIVER_CONTROL` executes at `DISPATCH_LEVEL` with no kernel
    // spinlock held; `Guard::Undo` lowers IRQL if the callback raises SEH.
    let action = unsafe {
        seh::call(
            routine,
            [device.addr(), current_irp.addr(), 0, context.addr()],
            &guard,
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
    if controller.is_null() || device_object.is_null() {
        return;
    }
    let Some(routine) = execution_routine else {
        return;
    };
    let routine_addr = routine as usize;

    // Store callback and context in `device_object->Queue` (`WAIT_CONTEXT_BLOCK`)
    // before queueing, matching Windows `ntoskrnl!IoAllocateController` (zero
    // heap allocation at `DISPATCH_LEVEL`).
    // SAFETY: `controller` and `device_object` are live per contract; queue
    // spinlock guards `Busy` and `DeviceListHead`.
    let acquired = unsafe {
        (&raw mut (*device_object).Queue.DeviceRoutine)
            .write(core::ptr::with_exposed_provenance_mut(routine_addr));
        (&raw mut (*device_object).Queue.DeviceContext).write(context);

        let q = &raw mut (*controller).DeviceWaitQueue;
        let lock = &raw mut (*q).Lock;
        let old = kspin::KeAcquireSpinLockRaiseToDpc(lock);
        let busy = (&raw mut (*q).Busy).cast::<u8>();
        if busy.read() == 0 {
            busy.write(1);
            kspin::KeReleaseSpinLock(lock, old);
            true
        } else {
            let entry =
                (&raw mut (*device_object).Queue.WaitQueueEntry).cast::<KDEVICE_QUEUE_ENTRY>();
            (*entry).SortKey = 0;
            (*entry).Inserted = 1;
            let head = &raw mut (*q).DeviceListHead;
            let link = &raw mut (*entry).DeviceListEntry;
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
                None
            } else {
                let after = (*first).Flink;
                (*head).Flink = after;
                (*after).Blink = head;
                let entry = first.cast::<KDEVICE_QUEUE_ENTRY>();
                (*entry).Inserted = 0;
                // Recover `DEVICE_OBJECT` via `CONTAINING_RECORD(entry, DEVICE_OBJECT, Queue)`.
                let dev = first
                    .cast::<u8>()
                    .sub(offset_of!(DEVICE_OBJECT, Queue))
                    .cast::<DEVICE_OBJECT>();
                let routine = (&raw const (*dev).Queue.DeviceRoutine).read().addr();
                let context = (&raw const (*dev).Queue.DeviceContext).read();
                Some((dev, routine, context))
            };
            kspin::KeReleaseSpinLock(lock, old);
            popped
        };
        let Some((device, routine, context)) = next else {
            return;
        };
        // SAFETY: controller ownership transferred to `device`; no spinlock held.
        let action = unsafe { run_control(device, routine, context) };
        if action != DEALLOCATE_OBJECT {
            return;
        }
    }
}
