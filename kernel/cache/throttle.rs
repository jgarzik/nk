//! Throttling writers: `CcCanIWrite` and `CcDeferWrite`.
//!
//! A write may proceed while the cache's dirty pages and its own stay
//! within the dirty-page threshold. Otherwise a writer that may wait is
//! queued (on its own stack, with an event) and one that may not gets
//! FALSE; `CcDeferWrite` queues the file system's post routine instead.
//! The queue is served in order, as dirty pages are written: after every
//! write-behind and scan (`CcPostDeferredWrites`). An entry that cannot
//! be allocated has its post routine called at once, as on Windows.
//!
//! Windows' soft throttle (a delay) and the memory manager's check of
//! memory for the write are not built: a writer over the threshold waits
//! for the lazy writer.

use super::DIRTY;
use super::lazy::{schedule_scan, threshold};
use crate::kcore::seh::{self, Guard};
use crate::kcore::wait;
use crate::memory::PAGE_SIZE;
use core::ffi::c_void;
use core::mem::MaybeUninit;
use nk_ntabi::io::FILE_OBJECT;
use nk_ntabi::ke::KEVENT;

const TAG_DEFERRED: u32 = u32::from_le_bytes(*b"CcDw");

/// What a deferred write is waiting to do.
#[derive(Clone, Copy)]
enum Then {
    Signal(*mut KEVENT),
    Post {
        routine: usize,
        context1: usize,
        context2: usize,
    },
}

/// A deferred write (`_DEFERRED_WRITE`).
pub(crate) struct Deferred {
    next: *mut Deferred,
    pages: u64,
    then: Then,
    /// From the pool (else on a waiter's stack).
    pooled: bool,
}

/// The queue of deferred writes, under [`DIRTY`].
pub(crate) struct Queue {
    head: *mut Deferred,
}

impl Queue {
    pub(crate) const fn new() -> Self {
        Self {
            head: core::ptr::null_mut(),
        }
    }

    /// Link `d` onto the deferred-write queue.
    ///
    /// # Safety
    /// `d` points to a live `Deferred` (either stack-pinned until unlinked/signalled
    /// or uniquely owned pool memory) that stays valid until popped by
    /// [`post_deferred`] or removed by [`Self::remove`].
    unsafe fn insert(&mut self, d: *mut Deferred, first: bool) {
        if first || self.head.is_null() {
            // SAFETY: `d` is a live caller-owned `Deferred` being linked at head under `DIRTY`.
            unsafe { (*d).next = self.head };
            self.head = d;
            return;
        }
        let mut at = self.head;
        loop {
            // SAFETY: `at` is a live queued `Deferred` protected by `DIRTY`.
            let next = unsafe { (*at).next };
            if next.is_null() {
                break;
            }
            at = next;
        }
        // SAFETY: `d` is a live caller-owned `Deferred` being linked at tail under `DIRTY`.
        unsafe { (*d).next = core::ptr::null_mut() };
        // SAFETY: `at` is the live tail `Deferred` on the queue under `DIRTY`.
        unsafe { (*at).next = d };
    }

    fn remove(&mut self, target_addr: usize) -> bool {
        let mut prev: *mut Deferred = core::ptr::null_mut();
        let mut cur = self.head;
        while !cur.is_null() {
            // SAFETY: entries are the queue's while on it.
            let next = unsafe { (*cur).next };
            if cur.addr() == target_addr {
                if prev.is_null() {
                    self.head = next;
                } else {
                    // SAFETY: as above.
                    unsafe { (*prev).next = next };
                }
                return true;
            }
            prev = cur;
            cur = next;
        }
        false
    }
}

// SAFETY: entries are reached only under the lock.
unsafe impl Send for Queue {}

/// The pages of a write of `bytes`.
fn pages(bytes: u32) -> u64 {
    u64::from(bytes).div_ceil(PAGE_SIZE as u64)
}

/// Whether `pages` more dirty pages stay within the threshold.
fn fits(dirty: u64, pages: u64) -> bool {
    dirty + pages <= threshold()
}

/// The pages the queued writers wait to dirty.
pub(crate) fn pending_pages() -> u64 {
    let d = DIRTY.lock();
    let mut at = d.deferred.head;
    let mut total = 0;
    // SAFETY: entries are the queue's under the lock.
    while let Some(e) = unsafe { at.as_ref() } {
        total += e.pages;
        at = e.next;
    }
    total
}

/// `CcPostDeferredWrites`: let the queued writers go, in order, while
/// their pages fit.
pub(crate) fn post_deferred() {
    loop {
        let e = {
            let mut d = DIRTY.lock();
            let head = d.deferred.head;
            // SAFETY: as above.
            match unsafe { head.as_ref() } {
                Some(e) if fits(d.pages, e.pages) => {
                    d.deferred.head = e.next;
                    head
                }
                _ => return,
            }
        };
        // SAFETY: `e` was detached exclusively from the deferred queue.
        let then = unsafe { (*e).then };
        match then {
            Then::Signal(event) => {
                // SAFETY: `event` is the live waiter event from the detached `Deferred`.
                unsafe { wait::set_event_raw(event, 0) };
            }
            Then::Post {
                routine,
                context1,
                context2,
            } => {
                // SAFETY: `e` was detached exclusively from the deferred queue.
                let pooled = unsafe { (*e).pooled };
                if pooled {
                    // SAFETY: `e` was allocated from kernel pool (`pooled == true`).
                    unsafe { super::free_in_pool(e) };
                }
                // SAFETY: `routine` and contexts come from the caller's `CcDeferWrite` registration.
                unsafe { seh::call(routine, [context1, context2, 0, 0], &Guard::Nothing) };
            }
        }
    }
}

/// [`CcCanIWrite`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccaniwrite):
/// whether a write of `bytes` may go ahead now; with `wait`, it waits
/// until dirty pages and available physical memory permit it, queued first
/// when `retrying`.
///
/// Check whether a cached write of `bytes` can proceed without exceeding dirty
/// page / physical memory thresholds, optionally waiting until space opens.
pub(crate) fn can_i_write(bytes: u32, wait_for_it: bool, retrying: bool) -> bool {
    const MIN_AVAIL_FRAMES: u64 = 256;
    let want = pages(bytes);
    let avail = crate::memory::pfn::free_plus_standby();
    if avail < MIN_AVAIL_FRAMES {
        if !wait_for_it {
            schedule_scan();
            return false;
        }
        let safe_to_trim = crate::kcore::irql::current() == crate::kcore::irql::PASSIVE_LEVEL
            && !crate::kcore::mutex::apcs_disabled()
            && crate::kcore::thread::passive_ranks_depth() == 0;
        if safe_to_trim {
            crate::memory::trim::ensure_free_frames(MIN_AVAIL_FRAMES);
        } else {
            schedule_scan();
            crate::memory::writer::kick();
        }
    }
    {
        let d = DIRTY.lock();
        if d.deferred.head.is_null() && fits(d.pages, want) {
            return true;
        }
    }
    if !wait_for_it {
        return false;
    }
    let mut event = MaybeUninit::<KEVENT>::uninit();
    // SAFETY: an event on this stack, signalled before it ends.
    unsafe {
        wait::init_event_raw(
            event.as_mut_ptr(),
            crate::kcore::EventKind::Notification,
            false,
        )
    };
    let mut entry = Deferred {
        next: core::ptr::null_mut(),
        pages: want,
        then: Then::Signal(event.as_mut_ptr()),
        pooled: false,
    };
    struct DeferredEntryGuard {
        entry: *mut Deferred,
        event: *mut KEVENT,
        armed: core::cell::Cell<bool>,
    }
    impl Drop for DeferredEntryGuard {
        fn drop(&mut self) {
            if !self.armed.replace(false) {
                return;
            }
            if !DIRTY.lock().deferred.remove(self.entry.addr()) {
                // Another thread already popped `entry` and will signal `event`.
                // SAFETY: stack event initialized above.
                unsafe { wait::wait(Some(self.event.cast()), None) };
            }
        }
    }
    // SAFETY: `entry` stays live on this stack frame until popped or removed by `DeferredEntryGuard`.
    unsafe { DIRTY.lock().deferred.insert(&raw mut entry, retrying) };
    seh::drop_on_unwind(
        DeferredEntryGuard {
            entry: &raw mut entry,
            event: event.as_mut_ptr(),
            armed: core::cell::Cell::new(true),
        },
        |guard| {
            schedule_scan();
            post_deferred();
            // SAFETY: as above; the entry leaves the queue before the event is
            // signalled.
            unsafe { wait::wait(Some(event.as_mut_ptr().cast()), None) };
            guard.armed.set(false);
        },
    );
    true
}

/// # Safety
/// `file` is a live file object. With `wait`, at `PASSIVE_LEVEL`.
#[deprecated(note = "NT export shim; interior code must call `cache::throttle::can_i_write`")]
pub(crate) unsafe extern "C" fn CcCanIWrite(
    _file: *mut FILE_OBJECT,
    bytes: u32,
    wait_for_it: u8,
    retrying: u8,
) -> u8 {
    u8::from(can_i_write(bytes, wait_for_it != 0, retrying != 0))
}

/// [`CcDeferWrite`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccdeferwrite):
/// have `post(context1, context2)` called once a write of `bytes` may go
/// ahead: at once if it may now, or if the queue's entry cannot be had.
///
/// # Safety
/// `post` is the file system's routine, callable at `PASSIVE_LEVEL` with
/// the contexts.
pub(crate) unsafe extern "C" fn CcDeferWrite(
    _file: *mut FILE_OBJECT,
    post: usize,
    context1: *mut c_void,
    context2: *mut c_void,
    bytes: u32,
    retrying: u8,
) {
    let then = Then::Post {
        routine: post,
        context1: context1.addr(),
        context2: context2.addr(),
    };
    let e = super::alloc_in_pool(
        Deferred {
            next: core::ptr::null_mut(),
            pages: pages(bytes),
            then,
            pooled: true,
        },
        TAG_DEFERRED,
    );
    if e.is_null() {
        // SAFETY: per the contract.
        unsafe {
            seh::call(
                post,
                [context1.addr(), context2.addr(), 0, 0],
                &Guard::Nothing,
            )
        };
        return;
    }
    // SAFETY: `e` is a uniquely owned pool-allocated `Deferred` handed to the queue.
    unsafe { DIRTY.lock().deferred.insert(e, retrying != 0) };
    post_deferred();
    schedule_scan();
}
