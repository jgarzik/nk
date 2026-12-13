//! Controller objects (`IoCreateController`, `IoDeleteController`,
//! `IoAllocateController`, `IoFreeController`; `i8042prt.sys`).
//!
//! Arbitrates exclusive access to a shared hardware controller across device
//! objects using `CONTROLLER_OBJECT.DeviceWaitQueue` (`KDEVICE_QUEUE`) and each
//! waiting device object's embedded `DEVICE_OBJECT.Queue` (`WAIT_CONTEXT_BLOCK`)
//! at `DISPATCH_LEVEL`, with zero heap allocation (matching `ntoskrnl.exe`).

#![allow(non_snake_case)]

use super::device::DevPtr;
pub(super) use crate::kcore::seh::{self, Guard};
pub(super) use crate::kcore::{irql, kspin};
pub(super) use core::ffi::c_void;
pub(super) use core::mem::{offset_of, size_of};
pub(super) use nk_ntabi::dma::DEALLOCATE_OBJECT;
pub(super) use nk_ntabi::io::{
    CONTROLLER_OBJECT, DEVICE_OBJECT, KDEVICE_QUEUE, KDEVICE_QUEUE_ENTRY, WAIT_CONTEXT_BLOCK,
};

pub(super) const TAG_CONTROLLER: u32 = u32::from_le_bytes(*b"IoCt");
pub(super) const DEVICE_QUEUE_OBJECT: i16 = 0x14;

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

/// Invoke `routine(device, device->CurrentIrp, null, context)` at
/// `DISPATCH_LEVEL` and return its `IO_ALLOCATION_ACTION`.
///
/// # Safety
/// `device` is null or a live `DEVICE_OBJECT`; `routine` is a valid
/// `DRIVER_CONTROL` pointer.
pub(super) unsafe fn run_control(
    device: *mut DEVICE_OBJECT,
    routine: usize,
    context: *mut c_void,
) -> u32 {
    // SAFETY: caller guarantees `device` is null or a live `DEVICE_OBJECT`.
    let current_irp =
        unsafe { DevPtr::try_from_raw(device) }.map_or(core::ptr::null_mut(), |d| d.current_irp());
    let raised = irql::raise_to(irql::DISPATCH_LEVEL);
    seh::drop_on_unwind(raised, |_| {
        // SAFETY: `DRIVER_CONTROL` executes at `DISPATCH_LEVEL` with no kernel
        // spinlock held; `drop_on_unwind` lowers IRQL if the callback raises SEH.
        let raw = unsafe {
            seh::call(
                routine,
                [device.addr(), current_irp.addr(), 0, context.addr()],
                &Guard::Nothing,
            )
        };
        #[expect(
            clippy::cast_possible_truncation,
            reason = "Windows ABI returns 32-bit IO_ALLOCATION_ACTION in the low 32 bits of the return register"
        )]
        {
            raw as u32
        }
    })
}

/// Release `controller`, immediately dispatching the next queued waiter if any.
///
/// # Safety
/// `controller` came from `IoCreateController` and is currently owned by the caller.
pub(super) unsafe fn free_controller(controller: *mut CONTROLLER_OBJECT) {
    if controller.is_null() {
        return;
    }
    loop {
        let next = {
            let q = controller
                .wrapping_byte_add(offset_of!(CONTROLLER_OBJECT, DeviceWaitQueue))
                .cast::<KDEVICE_QUEUE>();
            let lock_ptr = q.wrapping_byte_add(offset_of!(KDEVICE_QUEUE, Lock)).cast();
            // SAFETY: `controller` is live; acquire the queue spinlock.
            let _lock = unsafe { kspin::KSpinLockGuard::acquire(lock_ptr) };
            let head = q
                .wrapping_byte_add(offset_of!(KDEVICE_QUEUE, DeviceListHead))
                .cast::<nk_ntabi::io::LIST_ENTRY>();
            // SAFETY: `head` is an initialized circular `LIST_ENTRY` guarded by `_lock`.
            let first = unsafe { (*head).Flink };
            if first == head {
                let busy = q
                    .wrapping_byte_add(offset_of!(KDEVICE_QUEUE, Busy))
                    .cast::<u8>();
                // SAFETY: queue spinlock guards `Busy`.
                unsafe { busy.write(0) };
                None
            } else {
                // SAFETY: `first` is a live `LIST_ENTRY` on `DeviceListHead` guarded by `_lock`.
                let after = unsafe { (*first).Flink };
                // SAFETY: `head` is a live `LIST_ENTRY` guarded by `_lock`.
                unsafe { (*head).Flink = after };
                // SAFETY: `after` is a live `LIST_ENTRY` on `DeviceListHead` guarded by `_lock`.
                unsafe { (*after).Blink = head };
                let entry = first.cast::<KDEVICE_QUEUE_ENTRY>();
                // SAFETY: `entry` is the dequeued `KDEVICE_QUEUE_ENTRY` guarded by `_lock`.
                unsafe { (*entry).Inserted = 0 };
                // Recover `DEVICE_OBJECT` via `CONTAINING_RECORD(entry, DEVICE_OBJECT, Queue)`.
                let dev_ptr = first
                    .cast::<u8>()
                    .wrapping_sub(offset_of!(DEVICE_OBJECT, Queue))
                    .cast::<DEVICE_OBJECT>();
                // SAFETY: `dev_ptr` points to the live waiting `DEVICE_OBJECT` containing `entry`.
                let dev = unsafe { DevPtr::from_raw(dev_ptr) };
                let (routine, context) = dev.queue_callback();
                Some((dev.as_ptr(), routine, context))
            }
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
