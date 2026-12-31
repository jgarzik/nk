//! Dedicated stack-overflow worker threads for file systems:
//! `FsRtlPostStackOverflow` and `FsRtlPostPagingFileStackOverflow`.
//!
//! File systems (`fastfat`, `ntfs`) call these when remaining kernel stack
//! drops below their recursion threshold during read/write/create/paging I/O.
//! Normal and paging-file overflow items run on two separate dedicated system
//! threads so paging-file I/O can never deadlock behind a normal file-system
//! overflow item waiting for memory.

#![allow(non_snake_case)]

pub(super) use crate::kcore::seh::{self, Guard};
pub(super) use crate::kcore::{Rank, SpinLock, thread};
use alloc::collections::VecDeque;
use core::ffi::c_void;
use nk_ntabi::ke::KEVENT;

/// `PFSRTL_STACK_OVERFLOW_ROUTINE`.
pub(crate) type StackOverflowRoutine =
    unsafe extern "C" fn(context: *mut c_void, event: *mut KEVENT);

pub(super) struct OverflowItem {
    pub(super) context: *mut c_void,
    pub(super) event: *mut KEVENT,
    pub(super) routine: StackOverflowRoutine,
}

// SAFETY: `context` and `event` are caller-managed cross-thread work parameters
// per the `FsRtlPostStackOverflow` DDI contract.
unsafe impl Send for OverflowItem {}

pub(super) struct OverflowQueue {
    items: SpinLock<VecDeque<OverflowItem>>,
    event: crate::kcore::StaticEvent,
}

impl OverflowQueue {
    const fn new() -> Self {
        Self {
            items: SpinLock::new(Rank::TableLeaf, VecDeque::new()),
            event: crate::kcore::StaticEvent::new(),
        }
    }

    fn init_event(&'static self) {
        let _ = self
            .event
            .init(crate::kcore::EventKind::Synchronization, false);
    }

    pub(super) fn post(&'static self, item: OverflowItem) {
        self.items.lock().push_back(item);
        self.event.get().set_with_boost(1);
    }

    fn pop(&self) -> Option<OverflowItem> {
        self.items.lock().pop_front()
    }
}

pub(super) static NORMAL_QUEUE: OverflowQueue = OverflowQueue::new();
pub(super) static PAGING_QUEUE: OverflowQueue = OverflowQueue::new();
static STARTED: crate::lib::kcore::BootOnce<()> = crate::lib::kcore::BootOnce::new();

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
        queue.event.get().wait(None);
    }
}

/// Start the two dedicated stack-overflow worker threads during kernel boot.
pub(crate) fn init() -> Result<(), &'static str> {
    if STARTED.try_init(()).is_err() {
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
