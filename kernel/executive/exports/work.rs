//! WDK driver DDI exports extracted from `kernel/executive/work.rs`.

#![allow(non_snake_case)]

use super::super::work::*;
use crate::kcore::seh::DriverFn;
use crate::memory::pool;
use core::ffi::c_void;
use nk_ntabi::ex::{IO_WORKITEM, WORK_QUEUE_ITEM};
use nk_ntabi::io::DEVICE_OBJECT;
use nk_ntabi::ke::LIST_ENTRY;

/// [`ExQueueWorkItem`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exqueueworkitem):
/// hand `item` to a worker thread on `queue_type`.
///
/// # Safety
/// `item` is a work item initialised by `ExInitializeWorkItem` that
/// stays valid until its routine is called.
#[deprecated(note = "NT export shim; interior code must call `executive::work::queue_raw`")]
pub(crate) unsafe extern "C" fn ExQueueWorkItem(item: *mut WORK_QUEUE_ITEM, queue_type: u32) {
    // SAFETY: per the contract.
    unsafe { queue_raw(item, queue_type) };
}

/// `ExTryQueueWorkItem` (exported, not documented): `ExQueueWorkItem`
/// that says whether the item was queued. `TRUE` always: an item NK is
/// handed is on its queue when this returns.
///
/// An item already queued, or a queue that does not exist, stops the
/// system as in `ExQueueWorkItem`. That, and that Windows returns `FALSE`
/// only when it cannot hand the item to a worker at that moment, is not
/// measured (`doc/BUGS.md`).
///
/// # Safety
/// As [`ExQueueWorkItem`].
pub(crate) unsafe extern "C" fn ExTryQueueWorkItem(
    item: *mut WORK_QUEUE_ITEM,
    queue_type: u32,
) -> u8 {
    // SAFETY: per the contract.
    unsafe { queue_raw(item, queue_type) };
    1
}

/// [`IoSizeofWorkItem`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iosizeofworkitem):
/// how much memory a driver sets aside for a work item it initialises
/// itself: Windows' `IO_WORKITEM`, which NK's is.
pub(crate) extern "C" fn IoSizeofWorkItem() -> u32 {
    #[expect(clippy::cast_possible_truncation, reason = "IO_WORKITEM fits in u32")]
    const SIZE: u32 = size_of::<IO_WORKITEM>() as u32;
    SIZE
}

/// Initialize `item` as an I/O work item bound to `io_object` (device or driver).
///
/// # Safety
/// `io_object` is a live device or driver object; `item` is writable and unqueued.
/// [`IoInitializeWorkItem`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioinitializeworkitem):
/// make `IoSizeofWorkItem()` bytes of the driver's a work item for
/// `io_object`, a device or a driver object. The fields the pinned
/// kernel writes are written; the rest is the driver's to have
/// cleared or not.
///
/// # Safety
/// `io_object` is a live device or driver object; `item` is writable
/// for `IoSizeofWorkItem()` bytes and is not queued.
pub(crate) unsafe extern "C" fn IoInitializeWorkItem(
    io_object: *mut c_void,
    item: *mut IO_WORKITEM,
) {
    // SAFETY: caller guarantees `io_object` is a live device or driver object, both starting with `i16` type.
    let kind = unsafe { io_object.cast::<i16>().read() };
    if kind != nk_ntabi::io::IO_TYPE_DEVICE && kind != nk_ntabi::io::IO_TYPE_DRIVER {
        crate::debug::bugcheck(format_args!(
            "IoInitializeWorkItem: {io_object:p} is neither a device nor a driver object"
        ));
    }
    let thread_slot = item
        .wrapping_byte_add(core::mem::offset_of!(IO_WORKITEM, WorkOnBehalfThread))
        .cast::<*mut c_void>();
    // SAFETY: caller guarantees `item` is writable `IO_WORKITEM` storage.
    unsafe { thread_slot.write(core::ptr::null_mut()) };
    let type_slot = item
        .wrapping_byte_add(core::mem::offset_of!(IO_WORKITEM, Type))
        .cast::<u32>();
    // SAFETY: caller guarantees `item` is writable `IO_WORKITEM` storage.
    unsafe { type_slot.write(ITEM_ROUTINE_EX) };
    let obj_slot = item
        .wrapping_byte_add(core::mem::offset_of!(IO_WORKITEM, IoObject))
        .cast::<*mut c_void>();
    // SAFETY: caller guarantees `item` is writable `IO_WORKITEM` storage.
    unsafe { obj_slot.write(io_object) };
    let work_slot = item
        .wrapping_byte_add(core::mem::offset_of!(IO_WORKITEM, WorkItem))
        .cast::<WORK_QUEUE_ITEM>();
    // SAFETY: caller guarantees `item` is writable `IO_WORKITEM` storage and not queued.
    unsafe {
        work_slot.write(WORK_QUEUE_ITEM {
            List: LIST_ENTRY {
                Flink: core::ptr::null_mut(),
                Blink: core::ptr::null_mut(),
            },
            WorkerRoutine: DriverFn::some(run_io_item),
            Parameter: item.cast(),
        });
    }
}

/// [`IoUninitializeWorkItem`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iouninitializeworkitem):
/// the driver is about to free the memory of a work item it
/// initialised. An item still queued stops the system, as on Windows:
/// a worker would run freed memory.
///
/// # Safety
/// `item` was initialised by `IoInitializeWorkItem`.
pub(crate) unsafe extern "C" fn IoUninitializeWorkItem(item: *mut IO_WORKITEM) {
    // SAFETY: caller guarantees `item` was initialized by `IoInitializeWorkItem`.
    if !unsafe { (*item).WorkItem.List.Flink }.is_null() {
        crate::debug::bugcheck(format_args!(
            "IoUninitializeWorkItem: work item {item:p} is still queued"
        ));
    }
}

/// [`IoAllocateWorkItem`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioallocateworkitem).
/// Null if memory ran out.
///
/// # Safety
/// `device` is a live device object, or a driver object.
pub(crate) unsafe extern "C" fn IoAllocateWorkItem(device: *mut DEVICE_OBJECT) -> *mut IO_WORKITEM {
    // SAFETY: per the contract; device/driver objects begin with their `i16` type tag.
    let kind = unsafe { device.cast::<i16>().read() };
    if kind != nk_ntabi::io::IO_TYPE_DEVICE && kind != nk_ntabi::io::IO_TYPE_DRIVER {
        crate::debug::bugcheck(format_args!(
            "IoInitializeWorkItem: {device:p} is neither a device nor a driver object"
        ));
    }
    // SAFETY: all-zero `IO_WORKITEM` is a valid representation.
    let mut initial = unsafe { core::mem::MaybeUninit::<IO_WORKITEM>::zeroed().assume_init() };
    initial.Type = ITEM_ROUTINE_EX;
    initial.IoObject = device.cast();
    initial.WorkItem.WorkerRoutine = DriverFn::some(run_io_item);
    let Ok(mut boxed) = pool::PoolBox::try_new(TAG, initial) else {
        return core::ptr::null_mut();
    };
    let raw = core::ptr::from_mut(&mut *boxed);
    boxed.WorkItem.Parameter = raw.cast();
    boxed.into_raw()
}

/// [`IoFreeWorkItem`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iofreeworkitem).
///
/// # Safety
/// `item` came from `IoAllocateWorkItem` and is not queued.
pub(crate) unsafe extern "C" fn IoFreeWorkItem(item: *mut IO_WORKITEM) {
    // SAFETY: pool block is uniquely owned and no longer referenced.
    pool::PoolBlock::free_or_bugcheck(unsafe { pool::PoolBlock::adopt(item.cast()) });
}

/// [`IoQueueWorkItem`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioqueueworkitem).
///
/// # Safety
/// `item` came from `IoAllocateWorkItem` or `IoInitializeWorkItem`, is
/// not queued, and its device is live; `routine` may be called with
/// `context` at any later time.
pub(crate) unsafe extern "C" fn IoQueueWorkItem(
    item: *mut IO_WORKITEM,
    routine: Option<IoWorkRoutine>,
    queue_type: u32,
    context: *mut c_void,
) {
    // SAFETY: caller guarantees `item` is an initialized, unqueued `IO_WORKITEM`.
    unsafe { (*item).Type = ITEM_ROUTINE };
    // SAFETY: `Option<IoWorkRoutine>` has the same nullable pointer ABI as `*mut c_void`.
    let routine = unsafe { core::mem::transmute::<Option<IoWorkRoutine>, *mut c_void>(routine) };
    // SAFETY: `item` is initialized, unqueued, and its device is live.
    unsafe { queue_io_item(item, routine, queue_type, context) };
}

/// [`IoQueueWorkItemEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioqueueworkitemex):
/// as [`IoQueueWorkItem`], for a routine that is handed the work item.
/// Per WDK `IO_WORKITEM` usage, which kind of routine an item has is
/// decided by `IoQueueWorkItem` alone: an item once queued by it stays
/// one whose routine is not handed the item.
///
/// # Safety
/// As [`IoQueueWorkItem`].
pub(crate) unsafe extern "C" fn IoQueueWorkItemEx(
    item: *mut IO_WORKITEM,
    routine: Option<IoWorkRoutineEx>,
    queue_type: u32,
    context: *mut c_void,
) {
    // SAFETY: `Option<IoWorkRoutineEx>` has the same nullable pointer ABI as `*mut c_void`.
    let routine = unsafe { core::mem::transmute::<Option<IoWorkRoutineEx>, *mut c_void>(routine) };
    // SAFETY: caller guarantees `item` is initialized, unqueued, and its object is live.
    unsafe { queue_io_item(item, routine, queue_type, context) };
}

/// [`IoTryQueueWorkItem`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iotryqueueworkitem):
/// attempt to queue `item` with `routine` (`fvevol.sys`). Returns `1` (`TRUE`)
/// when queued, `0` if `item` or `routine` is null.
///
/// # Safety
/// Same as [`IoQueueWorkItemEx`].
pub(crate) unsafe extern "C" fn IoTryQueueWorkItem(
    item: *mut IO_WORKITEM,
    routine: Option<IoWorkRoutineEx>,
    queue_type: u32,
    context: *mut c_void,
) -> u8 {
    if item.is_null() || routine.is_none() {
        return 0;
    }
    // SAFETY: `Option<IoWorkRoutineEx>` has the same nullable pointer ABI as `*mut c_void`.
    let routine = unsafe { core::mem::transmute::<Option<IoWorkRoutineEx>, *mut c_void>(routine) };
    // SAFETY: caller guarantees `item` is initialized, unqueued, and its object is live.
    unsafe { queue_io_item(item, routine, queue_type, context) };
    1
}
