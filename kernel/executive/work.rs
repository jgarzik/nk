//! Work items: routines a driver hands to a system thread to run at
//! `PASSIVE_LEVEL`, where it may block.
//!
//! There are three queues (critical, delayed, hypercritical), each
//! served by a few worker threads at that queue's priority. Windows 10
//! names four more kinds of queue; NK serves each from the nearest of
//! its three ([`queue_of`]). A work item is the driver's memory; it is linked into a
//! queue through its list entry, whose forward link is null exactly
//! while the item is on no queue, as Windows keeps it. A worker takes an
//! item off before running it, so a routine may queue its own item
//! again, or free it.
//!
//! An I/O work item is one the kernel allocates, tied to a device: the
//! device is referenced from queueing until the routine has returned, so
//! the driver cannot be unloaded under its own routine.

#![allow(non_snake_case)]

use crate::io::device;
use crate::kcore::seh::{self, DriverCall, DriverFn, Guard, Unhandled};
use crate::kcore::{Rank, SpinLock, irql, mutex, thread, wait};
use crate::memory::pool;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::mem::MaybeUninit;
use nk_executive::work::Pool;
use nk_ntabi::ex::{IO_WORKITEM, WORK_QUEUE_ITEM, WORK_QUEUES, work_queue};
use nk_ntabi::io::DEVICE_OBJECT;
use nk_ntabi::ke::{KSEMAPHORE, LIST_ENTRY};

/// The queues NK keeps.
const QUEUES: usize = WORK_QUEUES;

/// The queue that serves a `WORK_QUEUE_TYPE` (`nk_ntabi::ex::work_queue`).
/// `None` for a value Windows does not define.
fn queue_of(queue_type: u32) -> Option<&'static Queue> {
    work_queue(queue_type).map(|index| &QUEUE[index])
}
/// Each queue's worker threads: `(min, max, priority)`. Indexed by
/// `WORK_QUEUE_TYPE`: critical, delayed, hypercritical.
const WORKERS: [(u32, u32, u8); QUEUES] = [(2, 16, 13), (2, 16, 12), (1, 4, 15)];

/// How long an extra dynamic worker waits idle before retiring (5 s,
/// relative 100 ns units).
const IDLE_TIMEOUT: i64 = -50_000_000;
/// Grace period before the spawner creates another worker, so brief
/// non-blocking bursts drain without spawning threads (15 ms, relative
/// 100 ns units).
const SPAWN_GRACE: i64 = -150_000;

/// Pool tag of I/O work items.
const TAG: u32 = u32::from_le_bytes(*b"IoWI");

struct QueueState {
    /// The items waiting, oldest first: a circular list through the
    /// items' list entries, with this head.
    head: LIST_ENTRY,
    /// Dynamic worker counts (`nk_executive::work::Pool`).
    pool: Pool,
}

// SAFETY: the list and pool counts are only touched under the queue's lock.
unsafe impl Send for QueueState {}

struct Queue {
    /// Items waiting and worker pool state.
    state: SpinLock<QueueState>,
    /// Counts the items waiting; the workers wait on it.
    waiting: UnsafeCell<MaybeUninit<KSEMAPHORE>>,
}

// SAFETY: the state is only touched under its lock; the semaphore only
// through the kernel routines, which lock for themselves.
unsafe impl Sync for Queue {}

const fn new_queue(min: u32, max: u32) -> Queue {
    Queue {
        state: SpinLock::new(
            Rank::WorkQueue,
            QueueState {
                head: LIST_ENTRY {
                    Flink: core::ptr::null_mut(),
                    Blink: core::ptr::null_mut(),
                },
                pool: Pool::new(min, max),
            },
        ),
        waiting: UnsafeCell::new(MaybeUninit::uninit()),
    }
}

static QUEUE: [Queue; QUEUES] = [
    new_queue(WORKERS[0].0, WORKERS[0].1),
    new_queue(WORKERS[1].0, WORKERS[1].1),
    new_queue(WORKERS[2].0, WORKERS[2].1),
];

/// Wakes the spawner thread when a queue has work waiting with no idle
/// worker to take it.
static SPAWN_EVENT: crate::kcore::StaticEvent = crate::kcore::StaticEvent::new();

impl Queue {
    fn semaphore(&self) -> *mut KSEMAPHORE {
        self.waiting.get().cast()
    }
}

/// Start the base worker threads and the dynamic-worker spawner. Once,
/// after every processor is running.
pub(crate) fn init() -> Result<(), &'static str> {
    let _ = SPAWN_EVENT.init(crate::kcore::EventKind::Synchronization, false);
    for (index, queue) in QUEUE.iter().enumerate() {
        {
            let mut state = queue.state.lock();
            let head = &raw mut state.head;
            // SAFETY: the head is this queue's own, under its lock.
            unsafe { super::list::init_head(head) };
        }
        // SAFETY: static storage for a semaphore nothing waits on yet.
        wait::init_semaphore(unsafe { &mut *queue.waiting.get() }, 0, i32::MAX);
        let (min, _, priority) = WORKERS[index];
        for _ in 0..min {
            thread::create_uncounted(worker, index, priority, thread::ANYWHERE)?;
        }
    }
    thread::create(spawner, 0, 15, thread::ANYWHERE)?;
    Ok(())
}

/// Dynamic worker spawner: grows any queue whose items stay waiting
/// with no idle worker beyond [`SPAWN_GRACE`], up to its cap. Runs at
/// `PASSIVE_LEVEL` so `ExQueueWorkItem` never allocates stacks or
/// touches memory-manager locks at `DISPATCH_LEVEL`.
fn spawner(_: usize) {
    loop {
        SPAWN_EVENT.get().wait(None);
        loop {
            wait::delay(SPAWN_GRACE);
            let mut spawned = false;
            for (index, queue) in QUEUE.iter().enumerate() {
                if !queue.state.lock().pool.begin_spawn() {
                    continue;
                }
                let (_, _, priority) = WORKERS[index];
                match thread::create_uncounted_unstarted(worker, index, priority, thread::ANYWHERE)
                {
                    Ok(thread) => {
                        // Record the new worker before making it ready so
                        // `pool.workers()` already includes it when it
                        // begins executing.
                        queue.state.lock().pool.spawn_succeeded();
                        thread::Thread::begin(&thread);
                        spawned = true;
                    }
                    Err(_) => {
                        queue.state.lock().pool.spawn_failed();
                    }
                }
            }
            if !spawned || !QUEUE.iter().any(|q| q.state.lock().pool.wants_worker()) {
                break;
            }
        }
    }
}

/// A worker thread: run items of queue `index`, retiring on an idle
/// timeout when extra dynamic workers are no longer needed.
fn worker(index: usize) {
    let queue = &QUEUE[index];
    loop {
        // SAFETY: the queue's semaphore, initialised before any worker
        // was created.
        let status = unsafe { wait::wait(Some(queue.semaphore().cast()), Some(IDLE_TIMEOUT)) };
        if status == wait::STATUS_TIMEOUT {
            if queue.state.lock().pool.on_idle_timeout() {
                return;
            }
            continue;
        }
        let (routine, parameter, need_spawn) = {
            let mut state = queue.state.lock();
            let head = &raw mut state.head;
            let (routine, parameter) = {
                // SAFETY: `head` is this queue's circular `LIST_ENTRY` guarded by `queue.state`.
                let Some(entry) = (unsafe { super::list::remove_head(head) }) else {
                    crate::debug::bugcheck(format_args!(
                        "0x000000E4 WORKER_INVALID: worker semaphore signalled with empty queue"
                    ));
                };
                let item = entry.cast::<WORK_QUEUE_ITEM>();
                // SAFETY: `item` is a live queued `WORK_QUEUE_ITEM` owned by this worker now.
                let routine = unsafe { (*item).WorkerRoutine };
                // SAFETY: `item` is a live queued `WORK_QUEUE_ITEM` owned by this worker now.
                let parameter = unsafe { (*item).Parameter };
                // On no queue again: its owner may queue it, or free it,
                // from the routine on.
                // SAFETY: `entry` was unlinked above and is exclusively owned until `Flink` clears.
                unsafe { (*entry).Flink = core::ptr::null_mut() };
                (routine, parameter)
            };
            let need_spawn = state.pool.on_dequeue();
            (routine, parameter, need_spawn)
        };
        if need_spawn {
            SPAWN_EVENT.get().set();
        }
        if routine.is_none() {
            crate::debug::bugcheck(format_args!(
                "0x000000E4 WORKER_INVALID: a work item with no routine"
            ));
        }
        // SAFETY: the routine the driver registered, at PASSIVE_LEVEL in
        // a system thread, with the parameter it gave. Nothing lies
        // beneath a worker: an exception the routine lets out is
        // unhandled in a system thread.
        let _ = unsafe { routine.call((parameter,), &Guard::Base(Unhandled::SystemThread)) };
        let level = irql::current();
        if level != irql::PASSIVE_LEVEL || mutex::apcs_disabled() {
            crate::debug::bugcheck(format_args!(
                "0x000000E1 WORKER_THREAD_RETURNED_AT_BAD_IRQL: a work routine returned at \
                 IRQL {level}{}",
                if level == irql::PASSIVE_LEVEL {
                    " with APCs disabled"
                } else {
                    ""
                }
            ));
        }
        queue.state.lock().pool.on_done();
    }
}

/// [`ExQueueWorkItem`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exqueueworkitem):
/// have a worker thread of queue `queue_type` run the item's routine.
/// Callable at `DISPATCH_LEVEL` and below.
///
/// # Safety
/// `item` was set up by `ExInitializeWorkItem`, is on no queue, and
/// stays valid until its routine is called.
/// Queue `item` onto `queue_type` for a system worker thread.
///
/// # Safety
/// `item` points to an initialized, unqueued `WORK_QUEUE_ITEM` that stays
/// valid until its worker routine runs.
pub(crate) unsafe fn queue_raw(item: *mut WORK_QUEUE_ITEM, queue_type: u32) {
    let Some(queue) = queue_of(queue_type) else {
        crate::debug::bugcheck(format_args!(
            "0x000000E4 WORKER_INVALID: a work item for queue {queue_type}"
        ));
    };
    let need_spawn = {
        let mut state = queue.state.lock();
        let head = &raw mut state.head;
        let entry = item.cast::<LIST_ENTRY>();
        // SAFETY: caller guarantees `item` points to an initialized `WORK_QUEUE_ITEM`.
        let flink = unsafe { (*entry).Flink };
        if !flink.is_null() {
            crate::debug::bugcheck(format_args!(
                "0x000000E4 WORKER_INVALID: a work item queued while already queued"
            ));
        }
        // SAFETY: `head` is guarded by `queue.state` and `entry` is unqueued and stays live.
        unsafe { super::list::insert_tail(head, entry) };
        state.pool.on_queue()
    };
    // SAFETY: the queue's semaphore; one more item waits.
    if unsafe { wait::try_release_semaphore(queue.semaphore(), 1) }.is_err() {
        crate::debug::bugcheck(format_args!(
            "0x0000001E KMODE_EXCEPTION_NOT_HANDLED: STATUS_SEMAPHORE_LIMIT_EXCEEDED \
             (worker queue semaphore overflow)"
        ));
    }
    if need_spawn {
        SPAWN_EVENT.get().set();
    }
}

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
/// INFERRED: that Windows returns `FALSE` only when it cannot hand the
/// item to a worker at that moment. Read from the kernel NK follows, an
/// item already queued or a queue that does not exist stops the system
/// here as in `ExQueueWorkItem`.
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

/// What an I/O work item's routine looks like to a driver.
pub(crate) type IoWorkRoutine = unsafe extern "C" fn(*mut DEVICE_OBJECT, *mut c_void);

/// Whether an I/O work item's object is a device. It may be a driver
/// object instead, which has no reference count to hold it by: the
/// driver must not unload with such an item outstanding, as on Windows
/// it could not.
///
/// # Safety
/// `object` is a live device or driver object.
unsafe fn is_device(object: *mut c_void) -> bool {
    // SAFETY: per the contract; both begin with their type.
    unsafe { object.cast::<i16>().read() == nk_ntabi::io::IO_TYPE_DEVICE }
}

/// `IO_WORKITEM.Type`, as the pinned kernel sets it: an item is made
/// (`IoInitializeWorkItem`) as one whose routine is handed the item
/// itself, and `IoQueueWorkItem` turns it into one whose routine is
/// not. `IoQueueWorkItemEx` leaves the type as it finds it.
const ITEM_ROUTINE_EX: u32 = 1;
const ITEM_ROUTINE: u32 = 0;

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

/// What a queued I/O work item owes its device if its routine is
/// unwound: the reference taken when it was queued.
///
/// # Safety
/// `device` is a device object referenced by `IoQueueWorkItem`.
unsafe fn release_device(device: *mut c_void) {
    // SAFETY: per the contract.
    unsafe { device::dereference(device.cast()) };
}

/// Run a queued I/O work item: its routine is handed the item's object
/// and context, and the item itself if it was queued by
/// `IoQueueWorkItemEx`.
///
/// # Safety
/// `parameter` is an I/O work item queued by [`queue_io_item`].
unsafe extern "C" fn run_io_item(parameter: *mut c_void) {
    let item = parameter.cast::<IO_WORKITEM>();
    // Everything is read first: the routine may free the item.
    // SAFETY: `item` is a live `IO_WORKITEM` queued by `queue_io_item`.
    let routine = unsafe { (*item).Routine };
    // SAFETY: `item` is a live `IO_WORKITEM` queued by `queue_io_item`.
    let object = unsafe { (*item).IoObject };
    // SAFETY: `item` is a live `IO_WORKITEM` queued by `queue_io_item`.
    let context = unsafe { (*item).Context };
    // SAFETY: `item` is a live `IO_WORKITEM` queued by `queue_io_item`.
    let item_type = unsafe { (*item).Type };
    let handed = if item_type == ITEM_ROUTINE {
        0
    } else {
        item.addr()
    };
    // SAFETY: `object` is the live device or driver object pinned for this work item.
    let referenced = unsafe { is_device(object) };
    // The device's reference is given back whether the routine
    // returns or is unwound.
    let guard = if referenced {
        Guard::Undo {
            undo: release_device,
            context: object,
        }
    } else {
        Guard::Nothing
    };
    if !routine.is_null() {
        // SAFETY: `routine` is the driver's I/O work routine queued with `(object, context, handed)`.
        unsafe {
            seh::call(
                routine.addr(),
                [object.addr(), context.addr(), handed, 0],
                &guard,
            );
        }
    }
    if referenced {
        // SAFETY: releases the device reference acquired in `queue_io_item`.
        unsafe { device::dereference(object.cast()) };
    }
}

/// Queue an I/O work item to call `routine`.
///
/// # Safety
/// `item` is an initialised I/O work item that is not queued, and its
/// object is live; `routine` may be called at any later time.
unsafe fn queue_io_item(
    item: *mut IO_WORKITEM,
    routine: *mut c_void,
    queue_type: u32,
    context: *mut c_void,
) {
    // SAFETY: caller guarantees `item` is an initialized, unqueued `IO_WORKITEM`.
    unsafe { (*item).Routine = routine };
    // SAFETY: caller guarantees `item` is an initialized, unqueued `IO_WORKITEM`.
    unsafe { (*item).Context = context };
    // SAFETY: caller guarantees `item` is an initialized, unqueued `IO_WORKITEM`.
    unsafe { (*item).WorkItem.WorkerRoutine = DriverFn::some(run_io_item) };
    // SAFETY: caller guarantees `item` is an initialized, unqueued `IO_WORKITEM`.
    unsafe { (*item).WorkItem.Parameter = item.cast() };
    // A device stays until the routine has returned.
    // SAFETY: caller guarantees `item` is an initialized `IO_WORKITEM`.
    let object = unsafe { (*item).IoObject };
    // SAFETY: caller guarantees `item.IoObject` is a live device or driver object.
    if unsafe { is_device(object) } {
        // SAFETY: `object` is a live `DEVICE_OBJECT` kept alive until `run_io_item` drops the ref.
        unsafe { device::reference(object.cast()) };
    }
    let work_item = item
        .wrapping_byte_add(core::mem::offset_of!(IO_WORKITEM, WorkItem))
        .cast::<WORK_QUEUE_ITEM>();
    // SAFETY: `work_item` is initialized, unqueued, and stays live until `run_io_item` runs.
    unsafe { queue_raw(work_item, queue_type) };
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

/// What a routine queued by `IoQueueWorkItemEx` looks like to a driver:
/// it is handed the work item too, which it may free or queue again.
pub(crate) type IoWorkRoutineEx = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut IO_WORKITEM);

/// [`IoQueueWorkItemEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioqueueworkitemex):
/// as [`IoQueueWorkItem`], for a routine that is handed the work item.
/// As in the pinned kernel, which kind of routine an item has is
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

// ---- tests --------------------------------------------------------------

#[cfg(feature = "selftest")]
#[allow(deprecated)]
mod embedded_tests {
    use super::*;

    use crate::kcore::{dpc, time};
    use crate::test::Slot;
    use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
    use nk_ntabi::ke::KDPC;

    const ITEMS: usize = 256;
    static WORK: [Slot<WORK_QUEUE_ITEM>; ITEMS] = [const { Slot::new() }; ITEMS];
    /// How often each item's routine ran.
    static RAN: [AtomicU32; ITEMS] = [const { AtomicU32::new(0) }; ITEMS];
    static DONE: AtomicU64 = AtomicU64::new(0);
    static WRONG: AtomicU32 = AtomicU32::new(0);
    /// The thread that queued, to tell it from the worker.
    static QUEUER: AtomicUsize = AtomicUsize::new(0);
    static FINISHED: Slot<nk_ntabi::ke::KEVENT> = Slot::new();

    /// # Safety
    /// Called as a work routine with an item's index as its parameter.
    unsafe extern "C" fn count(parameter: *mut c_void) {
        if irql::current() != irql::PASSIVE_LEVEL
            || thread::current_id() == QUEUER.load(Ordering::Acquire)
        {
            WRONG.fetch_add(1, Ordering::Relaxed);
        }
        RAN[parameter.addr()].fetch_add(1, Ordering::AcqRel);
        DONE.fetch_add(1, Ordering::AcqRel);
    }

    fn prepare(index: usize) {
        // What `ExInitializeWorkItem` compiles to in a driver.
        let item = WORK[index].ptr();
        // SAFETY: `WORK[index]` is static test storage not on any queue.
        unsafe {
            item.write(WORK_QUEUE_ITEM {
                List: LIST_ENTRY {
                    Flink: core::ptr::null_mut(),
                    Blink: core::ptr::null_mut(),
                },
                WorkerRoutine: DriverFn::some(count),
                Parameter: index as *mut c_void,
            });
        }
    }

    fn queue(index: usize, queue_type: u32) {
        // SAFETY: a prepared static item that is on no queue.
        unsafe { queue_raw(WORK[index].ptr(), queue_type) };
    }

    /// Sleep until `wanted` routines have run; `false` after five seconds.
    fn finished(wanted: u64) -> bool {
        let deadline = time::interrupt_time() + 50_000_000;
        while DONE.load(Ordering::Acquire) < wanted {
            if time::interrupt_time() > deadline {
                return false;
            }
            // SAFETY: no object is involved.
            unsafe { wait::wait(None, Some(-10_000)) };
        }
        true
    }

    fn reset() {
        for ran in &RAN {
            ran.store(0, Ordering::Relaxed);
        }
        DONE.store(0, Ordering::Relaxed);
        WRONG.store(0, Ordering::Relaxed);
        QUEUER.store(thread::current_id(), Ordering::Release);
    }

    /// A work item's routine runs once, at PASSIVE_LEVEL, in another thread,
    /// on each of the three queues, and the item can be queued again
    /// afterwards. Returns the routines run.
    pub(crate) fn runs_test() -> Result<u64, &'static str> {
        reset();
        #[expect(clippy::cast_possible_truncation, reason = "QUEUES is 3")]
        for queue_type in 0..QUEUES as u32 {
            prepare(queue_type as usize);
            queue(queue_type as usize, queue_type);
        }
        if !finished(3) {
            return Err("a queued work item's routine did not run");
        }
        // Used once, an item is free to be queued again.
        // SAFETY: a prepared static item that is on no queue.
        if unsafe { ExTryQueueWorkItem(WORK[1].ptr(), 1) } != 1 {
            return Err("ExTryQueueWorkItem did not say it queued the item");
        }
        if !finished(4) {
            return Err("a work item could not be queued a second time");
        }
        let ran: [u32; 3] = core::array::from_fn(|i| RAN[i].load(Ordering::Acquire));
        if ran != [1, 2, 1] || WRONG.load(Ordering::Relaxed) != 0 {
            return Err(
                "a work routine ran the wrong number of times, or not as a worker at PASSIVE_LEVEL",
            );
        }
        Ok(4)
    }

    /// Many items queued at once, from threads on every processor and from
    /// DPC routines, each run exactly once. Returns the items.
    pub(crate) fn many_test() -> Result<u64, &'static str> {
        /// Queue the items `first..first + 32` from a thread.
        fn from_thread(first: usize) {
            for index in first..first + 32 {
                #[expect(clippy::cast_possible_truncation, reason = "index % QUEUES < 3")]
                let queue_type = (index % QUEUES) as u32;
                queue(index, queue_type);
            }
        }
        /// # Safety
        /// Called as a DPC routine; its context is an item index.
        unsafe extern "C" fn from_dpc(
            _: *mut KDPC,
            first: *mut c_void,
            _: *mut c_void,
            _: *mut c_void,
        ) {
            for index in first.addr()..first.addr() + 16 {
                queue(index, 1);
            }
        }
        static DPCS: [Slot<KDPC>; 4] = [const { Slot::new() }; 4];
        reset();
        for index in 0..ITEMS {
            prepare(index);
        }
        // 192 items from six threads, 64 from four DPCs.
        let threads = thread::count();
        for n in 0..6 {
            thread::create(
                from_thread,
                n * 32,
                thread::NORMAL_PRIORITY,
                thread::ANYWHERE,
            )?;
        }
        for (n, slot) in DPCS.iter().enumerate() {
            // SAFETY: `DPCS[n]` is static test storage for an unqueued DPC.
            unsafe {
                dpc::KeInitializeDpc(slot.ptr(), Some(from_dpc), (192 + n * 16) as *mut c_void);
            }
            // SAFETY: `DPCS[n]` was initialized immediately above and is not queued.
            unsafe {
                dpc::KeInsertQueueDpc(slot.ptr(), core::ptr::null_mut(), core::ptr::null_mut());
            }
        }
        if !finished(ITEMS as u64) {
            return Err("not every queued work item ran");
        }
        // The items have run; the threads that queued them end in their
        // own time, and are waited for, so that none is left to end under
        // the next test.
        super::super::stress::ended(threads);
        // SAFETY: no object is involved. Time for a second run to show.
        unsafe { wait::wait(None, Some(-200_000)) };
        if RAN.iter().any(|ran| ran.load(Ordering::Acquire) != 1) {
            return Err("a work item ran more than once, or not at all");
        }
        if WRONG.load(Ordering::Relaxed) != 0 {
            return Err("a work routine did not run as a worker at PASSIVE_LEVEL");
        }
        Ok(ITEMS as u64)
    }

    /// What the I/O work routine saw.
    static IO_DEVICE: AtomicUsize = AtomicUsize::new(0);
    static IO_ITEM: AtomicUsize = AtomicUsize::new(0);

    /// # Safety
    /// Called as an I/O work routine.
    unsafe extern "C" fn io_routine(device: *mut DEVICE_OBJECT, context: *mut c_void) {
        if irql::current() != irql::PASSIVE_LEVEL
            || thread::current_id() == QUEUER.load(Ordering::Acquire)
        {
            WRONG.fetch_add(1, Ordering::Relaxed);
        }
        IO_DEVICE.store(device.addr(), Ordering::Release);
        if context.addr() == 2 {
            // The last use: a routine may free its own item.
            // SAFETY: the item came from `IoAllocateWorkItem`, and a worker
            // took it off the queue before calling this.
            unsafe { IoFreeWorkItem(IO_ITEM.load(Ordering::Acquire) as *mut IO_WORKITEM) };
        }
        DONE.fetch_add(1, Ordering::AcqRel);
        // SAFETY: a static, initialised event.
        unsafe { wait::set_event_raw(FINISHED.ptr(), 0) };
    }

    /// An I/O work item's routine is given its device and context, the item
    /// can be queued again and freed by its own routine, and the device is
    /// referenced exactly while an item is on its way. Returns the routines
    /// run.
    pub(crate) fn io_test(device_object: *mut DEVICE_OBJECT) -> Result<u64, &'static str> {
        let references = || {
            let ref_slot = device_object
                .wrapping_byte_add(core::mem::offset_of!(DEVICE_OBJECT, ReferenceCount))
                .cast::<u32>();
            // SAFETY: caller's `device_object` is a live `DEVICE_OBJECT`.
            unsafe { ref_slot.read_volatile() }
        };
        reset();
        // SAFETY: static storage for an event nothing waits on.
        unsafe {
            wait::init_event_raw(
                FINISHED.ptr(),
                crate::kcore::EventKind::Synchronization,
                false,
            )
        };
        let before = references();
        // SAFETY: `device_object` is a live `DEVICE_OBJECT` owned by the caller.
        let item = unsafe { IoAllocateWorkItem(device_object) };
        if item.is_null() {
            return Err("no memory for an I/O work item");
        }
        IO_ITEM.store(item.addr(), Ordering::Release);
        for context in 1..=2usize {
            IO_DEVICE.store(0, Ordering::Release);
            // SAFETY: `item` is initialized and unqueued; `io_routine` frees it on `context == 2`.
            unsafe { IoQueueWorkItem(item, Some(io_routine), 1, context as *mut c_void) };
            // SAFETY: `FINISHED` is an initialized static synchronization `KEVENT`.
            let wait_st = unsafe { wait::wait(Some(FINISHED.ptr().cast()), Some(-50_000_000)) };
            if wait_st != wait::STATUS_SUCCESS {
                return Err("an I/O work item's routine did not run");
            }
            if IO_DEVICE.load(Ordering::Acquire) != device_object.addr() {
                return Err("an I/O work routine was not given its device");
            }
        }
        // The reference goes when the routine has returned, a moment after
        // it signalled.
        let deadline = time::interrupt_time() + 20_000_000;
        while references() != before && time::interrupt_time() < deadline {
            thread::yield_now();
        }
        if references() != before {
            return Err("the device was left referenced after its work items ran");
        }
        if DONE.load(Ordering::Acquire) != 2 || WRONG.load(Ordering::Relaxed) != 0 {
            return Err("an I/O work routine did not run once per queueing, as a worker");
        }
        Ok(2)
    }

    /// A device is deleted while a work item of its is still on the way,
    /// over and over, so that the deletion and the item's last reference
    /// meet in every order. The device must be freed exactly once, by
    /// whichever comes second. `make_device` creates one. Returns the
    /// devices deleted.
    pub(crate) fn delete_race_test(
        make_device: fn() -> Option<*mut DEVICE_OBJECT>,
    ) -> Result<u64, &'static str> {
        /// # Safety
        /// Called as an I/O work routine; the context is its own item.
        unsafe extern "C" fn routine(_: *mut DEVICE_OBJECT, item: *mut c_void) {
            // SAFETY: the item came from `IoAllocateWorkItem` and is off
            // the queue.
            unsafe { IoFreeWorkItem(item.cast()) };
            DONE.fetch_add(1, Ordering::AcqRel);
        }
        const ROUNDS: u64 = 400;
        reset();
        let live_blocks = || pool::usage().blocks - thread::uncounted_storage().0;
        let pool_before = live_blocks();
        for round in 0..ROUNDS {
            let device_object = make_device().ok_or("could not create a device object")?;
            // SAFETY: `device_object` is a freshly created live `DEVICE_OBJECT`.
            let item = unsafe { IoAllocateWorkItem(device_object) };
            if item.is_null() {
                return Err("no memory for an I/O work item");
            }
            // SAFETY: `item` is freshly allocated and `routine` frees it on execution.
            unsafe { IoQueueWorkItem(item, Some(routine), (round % 3) as u32, item.cast()) };
            // Now and then let the routine get there first.
            if round % 3 == 0 {
                thread::yield_now();
            }
            // SAFETY: `device_object` was created for this round and is deleted once.
            unsafe { device::IoDeleteDevice(device_object) };
        }
        if !finished(ROUNDS) {
            return Err("not every work item ran");
        }
        // The last reference goes a moment after the routine returns.
        let deadline = time::interrupt_time() + 20_000_000;
        while live_blocks() != pool_before && time::interrupt_time() < deadline {
            thread::yield_now();
        }
        if live_blocks() != pool_before {
            return Err("a device deleted with a work item on the way was never freed");
        }
        Ok(ROUNDS)
    }

    /// Blocking every existing worker on a queue and queueing another item
    /// grows the pool dynamically so the extra item still runs, without
    /// perturbing `thread::count()`. Returns the items run.
    pub(crate) fn dynamic_test() -> Result<u64, &'static str> {
        static BLOCK_RELEASE: Slot<nk_ntabi::ke::KEVENT> = Slot::new();
        static EXTRA_RAN: Slot<nk_ntabi::ke::KEVENT> = Slot::new();
        static ENTERED: AtomicU32 = AtomicU32::new(0);
        static BLOCK_DONE: AtomicU32 = AtomicU32::new(0);
        static PEAK_WORKERS: AtomicU32 = AtomicU32::new(0);
        static DYN_ITEMS: [Slot<WORK_QUEUE_ITEM>; 16] = [const { Slot::new() }; 16];

        /// # Safety
        /// Called as a work routine while `BLOCK_RELEASE` is live.
        unsafe extern "C" fn blocker(_: *mut c_void) {
            ENTERED.fetch_add(1, Ordering::AcqRel);
            // SAFETY: static notification event, initialised before queueing.
            unsafe { wait::wait(Some(BLOCK_RELEASE.ptr().cast()), None) };
            BLOCK_DONE.fetch_add(1, Ordering::AcqRel);
        }

        /// # Safety
        /// Called as a work routine while `EXTRA_RAN` is live.
        unsafe extern "C" fn extra(_: *mut c_void) {
            PEAK_WORKERS.store(QUEUE[1].state.lock().pool.workers(), Ordering::Release);
            // SAFETY: static notification event, initialised before queueing.
            unsafe { wait::set_event_raw(EXTRA_RAN.ptr(), 0) };
        }

        let before_threads = thread::count();
        let current_workers = QUEUE[1].state.lock().pool.workers() as usize;
        let blockers = current_workers.min(12);
        ENTERED.store(0, Ordering::Relaxed);
        BLOCK_DONE.store(0, Ordering::Relaxed);
        PEAK_WORKERS.store(0, Ordering::Relaxed);
        // SAFETY: `BLOCK_RELEASE` is static test storage not waited on yet.
        unsafe {
            wait::init_event_raw(
                BLOCK_RELEASE.ptr(),
                crate::kcore::EventKind::Notification,
                false,
            );
        }
        // SAFETY: `EXTRA_RAN` is static test storage not waited on yet.
        unsafe {
            wait::init_event_raw(
                EXTRA_RAN.ptr(),
                crate::kcore::EventKind::Notification,
                false,
            );
        }
        for slot in &DYN_ITEMS[..blockers] {
            let item = slot.ptr();
            // SAFETY: static work item off any queue.
            unsafe {
                item.write(WORK_QUEUE_ITEM {
                    List: LIST_ENTRY {
                        Flink: core::ptr::null_mut(),
                        Blink: core::ptr::null_mut(),
                    },
                    WorkerRoutine: DriverFn::some(blocker),
                    Parameter: core::ptr::null_mut(),
                });
            }
            // SAFETY: `item` was initialized above and stays live for the test.
            unsafe { queue_raw(item, 1) };
        }
        let deadline = time::interrupt_time() + 50_000_000;
        while (ENTERED.load(Ordering::Acquire) as usize) < blockers {
            if time::interrupt_time() > deadline {
                // SAFETY: release any workers already blocked before returning.
                unsafe { wait::set_event_raw(BLOCK_RELEASE.ptr(), 0) };
                return Err("base workers did not all start the blocking items");
            }
            // SAFETY: no object is involved.
            unsafe { wait::wait(None, Some(-10_000)) };
        }
        // Every worker on queue 1 is blocked; this item needs a dynamic worker.
        let item = DYN_ITEMS[blockers].ptr();
        // SAFETY: `DYN_ITEMS[blockers]` is static test storage off any queue.
        unsafe {
            item.write(WORK_QUEUE_ITEM {
                List: LIST_ENTRY {
                    Flink: core::ptr::null_mut(),
                    Blink: core::ptr::null_mut(),
                },
                WorkerRoutine: DriverFn::some(extra),
                Parameter: core::ptr::null_mut(),
            });
        }
        // SAFETY: `item` was initialized above and stays live for the test.
        unsafe { queue_raw(item, 1) };
        // SAFETY: static event.
        let status = unsafe { wait::wait(Some(EXTRA_RAN.ptr().cast()), Some(-50_000_000)) };
        let peak_workers = PEAK_WORKERS.load(Ordering::Acquire) as usize;
        // Release the blockers and wait for them to finish before returning.
        // SAFETY: static event.
        unsafe { wait::set_event_raw(BLOCK_RELEASE.ptr(), 0) };
        let deadline = time::interrupt_time() + 50_000_000;
        while (BLOCK_DONE.load(Ordering::Acquire) as usize) < blockers {
            if time::interrupt_time() > deadline {
                return Err("blocked workers did not finish after release");
            }
            // SAFETY: no object is involved.
            unsafe { wait::wait(None, Some(-10_000)) };
        }
        if status != wait::STATUS_SUCCESS {
            return Err("a dynamic worker was not spawned when all workers were blocked");
        }
        if peak_workers <= blockers {
            return Err("the queue's worker count did not grow");
        }
        if thread::count() != before_threads {
            return Err("a dynamic executive worker changed thread::count()");
        }
        Ok(blockers as u64 + 1)
    }

    /// A work routine that returns with the IRQL raised. The system must
    /// stop.
    pub(crate) fn bad_return_test() {
        /// # Safety
        /// Called as a work routine.
        unsafe extern "C" fn raise(_: *mut c_void) {
            let _ = crate::kcore::kspin::KfRaiseIrql(irql::DISPATCH_LEVEL);
        }
        let item = WORK[0].ptr();
        // SAFETY: `WORK[0]` is static test storage off any queue.
        unsafe {
            item.write(WORK_QUEUE_ITEM {
                List: LIST_ENTRY {
                    Flink: core::ptr::null_mut(),
                    Blink: core::ptr::null_mut(),
                },
                WorkerRoutine: DriverFn::some(raise),
                Parameter: core::ptr::null_mut(),
            });
        }
        // SAFETY: `item` was initialized above and stays live.
        unsafe { queue_raw(item, 1) };
        // SAFETY: timeout-only wait with no dispatcher object.
        unsafe { wait::wait(None, Some(-20_000_000)) };
    }
}
#[cfg(feature = "selftest")]
pub(crate) use embedded_tests::*;
