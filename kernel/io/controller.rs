//! Controller objects (`IoCreateController`, `IoDeleteController`,
//! `IoAllocateController`, `IoFreeController`; `i8042prt.sys`).
//!
//! Arbitrates exclusive access to a shared hardware controller across device
//! objects using `CONTROLLER_OBJECT.DeviceWaitQueue` (`KDEVICE_QUEUE`) and each
//! waiting device object's embedded `DEVICE_OBJECT.Queue` (`WAIT_CONTEXT_BLOCK`)
//! at `DISPATCH_LEVEL`, with zero heap allocation (matching `ntoskrnl.exe`).

#![allow(non_snake_case)]

use super::device::DevPtr;
use crate::kcore::seh::{self, Guard};
use crate::kcore::{irql, kspin};
use crate::memory::pool;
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

/// Invoke `routine(device, device->CurrentIrp, null, context)` at
/// `DISPATCH_LEVEL` and return its `IO_ALLOCATION_ACTION`.
///
/// # Safety
/// `device` is null or a live `DEVICE_OBJECT`; `routine` is a valid
/// `DRIVER_CONTROL` pointer.
unsafe fn run_control(device: *mut DEVICE_OBJECT, routine: usize, context: *mut c_void) -> u32 {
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
    let routine_addr = routine as *const () as usize;

    // Store callback and context in `device_object->Queue` (`WAIT_CONTEXT_BLOCK`)
    // before queueing, matching Windows `ntoskrnl!IoAllocateController` (zero
    // heap allocation at `DISPATCH_LEVEL`).
    // SAFETY: caller guarantees `device_object` is a live `DEVICE_OBJECT`.
    let dev = unsafe { DevPtr::from_raw(device_object) };
    // SAFETY: `routine_addr` and `context` are valid driver callback arguments per contract.
    unsafe { dev.set_queue_callback(routine_addr, context) };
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
        let action = unsafe { run_control(device_object, routine_addr, context) };
        if action == DEALLOCATE_OBJECT {
            // SAFETY: balances the exclusive acquisition above.
            unsafe { free_controller(controller) };
        }
    }
}

/// Release `controller`, immediately dispatching the next queued waiter if any.
///
/// # Safety
/// `controller` came from `IoCreateController` and is currently owned by the caller.
unsafe fn free_controller(controller: *mut CONTROLLER_OBJECT) {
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
