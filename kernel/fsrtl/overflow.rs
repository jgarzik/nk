//! Dedicated stack-overflow worker threads for file systems:
//! `FsRtlPostStackOverflow` and `FsRtlPostPagingFileStackOverflow`.
//!
//! File systems (`fastfat`, `ntfs`) call these when remaining kernel stack
//! drops below their recursion threshold during read/write/create/paging I/O.
//! Normal and paging-file overflow items run on two separate dedicated system
//! threads so paging-file I/O can never deadlock behind a normal file-system
//! overflow item waiting for memory.

#![allow(non_snake_case)]

use crate::ke::seh::{self, Guard};
use crate::ke::{Rank, SpinLock, thread, wait};
use alloc::collections::VecDeque;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicBool, Ordering};
use nk_ntabi::ke::KEVENT;

/// `PFSRTL_STACK_OVERFLOW_ROUTINE`.
pub type StackOverflowRoutine = unsafe extern "C" fn(context: *mut c_void, event: *mut KEVENT);

struct OverflowItem {
    context: *mut c_void,
    event: *mut KEVENT,
    routine: StackOverflowRoutine,
}

// SAFETY: `context` and `event` are caller-managed cross-thread work parameters
// per the `FsRtlPostStackOverflow` DDI contract.
unsafe impl Send for OverflowItem {}

struct SyncEvent(UnsafeCell<MaybeUninit<KEVENT>>);
// SAFETY: `KEVENT` is initialized once in `init()` and accessed exclusively through wait/signal.
unsafe impl Sync for SyncEvent {}

struct OverflowQueue {
    items: SpinLock<VecDeque<OverflowItem>>,
    event: SyncEvent,
}

impl OverflowQueue {
    const fn new() -> Self {
        Self {
            items: SpinLock::new(Rank::TableLeaf, VecDeque::new()),
            event: SyncEvent(UnsafeCell::new(MaybeUninit::uninit())),
        }
    }

    fn init_event(&self) {
        // SAFETY: called once during boot before any waiter or poster touches `self.event`.
        unsafe { wait::KeInitializeEvent(self.event.0.get().cast(), 1, 0) }; // SynchronizationEvent
    }

    fn post(&self, item: OverflowItem) {
        self.items.lock().push_back(item);
        // SAFETY: `self.event` initialized in `init()`.
        unsafe { wait::KeSetEvent(self.event.0.get().cast(), 1, 0) };
    }

    fn pop(&self) -> Option<OverflowItem> {
        self.items.lock().pop_front()
    }
}

static NORMAL_QUEUE: OverflowQueue = OverflowQueue::new();
static PAGING_QUEUE: OverflowQueue = OverflowQueue::new();
// ATOMIC(debt(BootOnce)): one-shot flag for overflow worker pool startup
static STARTED: AtomicBool = AtomicBool::new(false);

fn worker_loop(queue_idx: usize) {
    let queue = if queue_idx == 0 {
        &NORMAL_QUEUE
    } else {
        &PAGING_QUEUE
    };
    loop {
        while let Some(item) = queue.pop() {
            // SAFETY: caller supplied a valid `PFSRTL_STACK_OVERFLOW_ROUTINE`,
            // `context`, and `event` per DDI contract.
            unsafe {
                seh::call(
                    item.routine as *const () as usize,
                    [item.context.addr(), item.event.addr(), 0, 0],
                    &Guard::Base(seh::Unhandled::SystemThread),
                );
            }
        }
        // SAFETY: `queue.event` was initialized in `init()`.
        unsafe {
            wait::KeWaitForSingleObject(queue.event.0.get().cast(), 0, 0, 0, core::ptr::null());
        }
    }
}

/// Start the two dedicated stack-overflow worker threads during kernel boot.
pub fn init() -> Result<(), &'static str> {
    if STARTED.swap(true, Ordering::AcqRel) {
        return Ok(());
    }
    NORMAL_QUEUE.init_event();
    PAGING_QUEUE.init_event();
    thread::create(worker_loop, 0, 12, thread::ANYWHERE)
        .map_err(|_| "cannot spawn FsRtl stack-overflow thread")?;
    thread::create(worker_loop, 1, 16, thread::ANYWHERE)
        .map_err(|_| "cannot spawn FsRtl paging-file stack-overflow thread")?;
    Ok(())
}

/// [`FsRtlPostStackOverflow`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlpoststackoverflow):
/// queue a normal file-system stack-overflow routine onto the dedicated overflow thread.
///
/// # Safety
/// `routine` may be invoked on the worker thread with `(context, event)`.
pub unsafe extern "C" fn FsRtlPostStackOverflow(
    context: *mut c_void,
    event: *mut KEVENT,
    stack_overflow_routine: StackOverflowRoutine,
) {
    NORMAL_QUEUE.post(OverflowItem {
        context,
        event,
        routine: stack_overflow_routine,
    });
}

/// [`FsRtlPostPagingFileStackOverflow`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlpostpagingfilestackoverflow):
/// queue a paging-file stack-overflow routine onto the dedicated paging-file overflow thread.
///
/// # Safety
/// `routine` may be invoked on the worker thread with `(context, event)`.
pub unsafe extern "C" fn FsRtlPostPagingFileStackOverflow(
    context: *mut c_void,
    event: *mut KEVENT,
    stack_overflow_routine: StackOverflowRoutine,
) {
    PAGING_QUEUE.post(OverflowItem {
        context,
        event,
        routine: stack_overflow_routine,
    });
}
