//! WDK driver DDI exports extracted from `kernel/io/controller.rs`.

#![allow(non_snake_case)]

use super::super::controller::*;
use super::super::device::DevPtr;
use crate::kcore::kspin;
use crate::memory::pool;
use core::ffi::c_void;
use core::mem::{offset_of, size_of};
use nk_ntabi::dma::{DEALLOCATE_OBJECT, DRIVER_CONTROL};
use nk_ntabi::io::{
    CONTROLLER_OBJECT, DEVICE_OBJECT, IO_TYPE_CONTROLLER, KDEVICE_QUEUE, KDEVICE_QUEUE_ENTRY,
};

/// [`IoCreateController`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iocreatecontroller):
/// allocate and initialize a [`CONTROLLER_OBJECT`] with an optional trailing
/// extension of `size` bytes.
pub(crate) extern "C" fn IoCreateController(size: u32) -> *mut CONTROLLER_OBJECT {
    let ext = size as usize;
    let Some(total) = size_of::<CONTROLLER_OBJECT>().checked_add(ext) else {
        return core::ptr::null_mut();
    };
    let Ok(mut block) = pool::PoolBlock::try_alloc_zeroed(total, TAG_CONTROLLER) else {
        return core::ptr::null_mut();
    };
    let raw = block.as_mut_ptr();
    let ctrl = raw.cast::<CONTROLLER_OBJECT>();
    let ext_ptr = if ext > 0 {
        raw.wrapping_add(size_of::<CONTROLLER_OBJECT>()).cast()
    } else {
        core::ptr::null_mut()
    };
    let q = ctrl
        .wrapping_byte_add(offset_of!(CONTROLLER_OBJECT, DeviceWaitQueue))
        .cast::<KDEVICE_QUEUE>();
    let head = q
        .wrapping_byte_add(offset_of!(KDEVICE_QUEUE, DeviceListHead))
        .cast::<nk_ntabi::io::LIST_ENTRY>();
    const CONTROLLER_OBJECT_SIZE: i16 = {
        const { assert!(size_of::<CONTROLLER_OBJECT>() <= i16::MAX as usize) };
        #[expect(
            clippy::cast_possible_truncation,
            reason = "size_of::<CONTROLLER_OBJECT>() is compile-time asserted to fit in i16"
        )]
        {
            size_of::<CONTROLLER_OBJECT>() as i16
        }
    };
    const KDEVICE_QUEUE_SIZE: i16 = {
        const { assert!(size_of::<KDEVICE_QUEUE>() <= i16::MAX as usize) };
        #[expect(
            clippy::cast_possible_truncation,
            reason = "size_of::<KDEVICE_QUEUE>() is compile-time asserted to fit in i16"
        )]
        {
            size_of::<KDEVICE_QUEUE>() as i16
        }
    };
    // SAFETY: `ctrl` is a fresh zeroed pool allocation of `total` bytes.
    unsafe { (*ctrl).Type = IO_TYPE_CONTROLLER };
    // SAFETY: `ctrl` is a fresh zeroed pool allocation of `total` bytes.
    unsafe { (*ctrl).Size = CONTROLLER_OBJECT_SIZE };
    // SAFETY: `ctrl` is a fresh zeroed pool allocation of `total` bytes.
    unsafe { (*ctrl).ControllerExtension = ext_ptr };
    // SAFETY: `q` points to `DeviceWaitQueue` inside the freshly allocated `CONTROLLER_OBJECT`.
    unsafe { (*q).Type = DEVICE_QUEUE_OBJECT };
    // SAFETY: `q` points to `DeviceWaitQueue` inside the freshly allocated `CONTROLLER_OBJECT`.
    unsafe { (*q).Size = KDEVICE_QUEUE_SIZE };
    // SAFETY: `head` points to `DeviceListHead` inside the freshly allocated `CONTROLLER_OBJECT`.
    unsafe { (*head).Flink = head };
    // SAFETY: `head` points to `DeviceListHead` inside the freshly allocated `CONTROLLER_OBJECT`.
    unsafe { (*head).Blink = head };
    // SAFETY: `q` points to `DeviceWaitQueue` inside the freshly allocated `CONTROLLER_OBJECT`.
    unsafe { (*q).Lock.store(0, core::sync::atomic::Ordering::Relaxed) };
    // SAFETY: `q` points to `DeviceWaitQueue` inside the freshly allocated `CONTROLLER_OBJECT`.
    unsafe { (*q).Busy = 0 };
    block.into_raw().cast::<CONTROLLER_OBJECT>()
}

/// [`IoDeleteController`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iodeletecontroller):
/// free a [`CONTROLLER_OBJECT`] created by [`IoCreateController`].
///
/// # Safety
/// `controller` is null or came from `IoCreateController` with no active
/// holders or waiters.
pub(crate) unsafe extern "C" fn IoDeleteController(controller: *mut CONTROLLER_OBJECT) {
    // SAFETY: pool block is null or uniquely owned and no longer referenced.
    drop(unsafe { pool::PoolBlock::adopt(controller.cast()) });
}

/// [`IoAllocateController`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioallocatecontroller):
/// grant `controller` exclusively to `device_object` and call
/// `execution_routine` at `DISPATCH_LEVEL`, or queue the request on
/// `DeviceWaitQueue` if the controller is busy.
///
/// # Safety
/// `controller` came from `IoCreateController`; `device_object` is a live
/// `DEVICE_OBJECT`; `execution_routine` is a valid `DRIVER_CONTROL`.
pub(crate) unsafe extern "C" fn IoAllocateController(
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

    // Store callback and context in `device_object->Queue` (`WAIT_CONTEXT_BLOCK`)
    // before queueing, matching Windows `ntoskrnl!IoAllocateController` (zero
    // heap allocation at `DISPATCH_LEVEL`).
    // SAFETY: caller guarantees `device_object` is a live `DEVICE_OBJECT`.
    let dev = unsafe { DevPtr::from_raw(device_object) };
    // SAFETY: `routine` and `context` are valid driver callback arguments per contract.
    unsafe { dev.set_queue_callback((routine as *const ()).cast_mut().cast(), context) };
    let acquired = {
        let q = controller
            .wrapping_byte_add(offset_of!(CONTROLLER_OBJECT, DeviceWaitQueue))
            .cast::<KDEVICE_QUEUE>();
        let lock_ptr = q.wrapping_byte_add(offset_of!(KDEVICE_QUEUE, Lock)).cast();
        // SAFETY: `controller` is live per contract; acquire the queue spinlock.
        let _lock = unsafe { kspin::KSpinLockGuard::acquire(lock_ptr) };
        let busy = q
            .wrapping_byte_add(offset_of!(KDEVICE_QUEUE, Busy))
            .cast::<u8>();
        // SAFETY: queue spinlock guards `Busy`.
        let is_busy = unsafe { busy.read() };
        if is_busy == 0 {
            // SAFETY: queue spinlock guards `Busy`.
            unsafe { busy.write(1) };
            true
        } else {
            let entry = dev.queue_wait_entry_ptr();
            // SAFETY: `entry` is the live device's embedded wait queue entry under the queue lock.
            unsafe { (*entry).SortKey = 0 };
            // SAFETY: `entry` is the live device's embedded wait queue entry under the queue lock.
            unsafe { (*entry).Inserted = 1 };
            let head = q
                .wrapping_byte_add(offset_of!(KDEVICE_QUEUE, DeviceListHead))
                .cast::<nk_ntabi::io::LIST_ENTRY>();
            let link = entry
                .wrapping_byte_add(offset_of!(KDEVICE_QUEUE_ENTRY, DeviceListEntry))
                .cast::<nk_ntabi::io::LIST_ENTRY>();
            // SAFETY: `head` is an initialized circular `LIST_ENTRY` guarded by `_lock`.
            let prev = unsafe { (*head).Blink };
            // SAFETY: `link` is a writable `LIST_ENTRY` guarded by `_lock`.
            unsafe { (*link).Flink = head };
            // SAFETY: `link` is a writable `LIST_ENTRY` guarded by `_lock`.
            unsafe { (*link).Blink = prev };
            // SAFETY: `prev` is a live `LIST_ENTRY` on the queue guarded by `_lock`.
            unsafe { (*prev).Flink = link };
            // SAFETY: `head` is a live `LIST_ENTRY` guarded by `_lock`.
            unsafe { (*head).Blink = link };
            false
        }
    };

    if acquired {
        // SAFETY: controller is exclusively owned; no spinlock is held.
        let action = unsafe { run_control(device_object, routine as *const () as usize, context) };
        if action == DEALLOCATE_OBJECT {
            // SAFETY: balances the exclusive acquisition above.
            unsafe { free_controller(controller) };
        }
    }
}

/// [`IoFreeController`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iofreecontroller):
/// release `controller`, immediately dispatching the next queued waiter if any.
///
/// # Safety
/// `controller` came from `IoCreateController` and is currently owned by the
/// caller.
pub(crate) unsafe extern "C" fn IoFreeController(controller: *mut CONTROLLER_OBJECT) {
    // SAFETY: per the contract.
    unsafe { free_controller(controller) };
}
