//! The lazy writer and the cache manager's background work.
//!
//! The first dirt arms the scan timer for 3 s (`CcFirstDelay`); while
//! dirt remains it is armed again every second (`CcIdleDelay`). Its DPC
//! wakes a worker to run a scan (`CcLazyWriteScan`): how many pages to
//! write (`nk_cc::pages`), and a write-behind queued for each map with
//! dirty data that is not already queued, and for each that no file
//! object has open any more. A write-behind (`CcWriteBehind`) takes the
//! file through the file system's `AcquireForLazyWrite`, flushes its
//! share of the pages, gives the file back, and then deletes a map
//! nobody has open and nothing dirties (lazy close), with the file
//! taken exclusive through FsRtl; dropping the map's file object may
//! send its file system the close. Deferred writes are posted after
//! every write-behind.
//!
//! Scans, write-behinds and read-aheads run on the executive's
//! `CriticalWorkQueue` (`ex::work`), as on Windows, bounded by a small
//! pool of reusable work items (`2 + cpus / 4`, at most `MAX_WORKERS`)
//! draining the cache manager's queue under [`DIRTY`].
//! `CcWaitForCurrentLazyWriterActivity` attaches a barrier behind a
//! scan run at once; every waiting barrier is signalled when no scan or
//! item remains queued or running, so concurrent waiters never wait for
//! each other.

use super::flush::flush_scm;
use super::{DIRTY, MASTER, Scm, flag, map, trace};
use crate::ke::seh::{DriverCall, DriverFn, Guard, Unhandled};
use crate::ke::wait;
use crate::mm::pool;
use core::cell::{Cell, UnsafeCell};
use core::ffi::c_void;
use core::mem::MaybeUninit;
use core::sync::atomic::Ordering;
use nk_cc::drain::{Attempt, DrainSummary, Outcome};
use nk_cc::pages::{self, Scan};
use nk_ke::BootOnce;
use nk_ntabi::ex::{CRITICAL_WORK_QUEUE, WORK_QUEUE_ITEM};
use nk_ntabi::io::FILE_OBJECT;
use nk_ntabi::ke::{KDPC, KEVENT, KTIMER, LIST_ENTRY};
use nk_ntabi::status::*;

/// `CcFirstDelay` and `CcIdleDelay`, in 100 ns units, relative.
const FIRST_DELAY: i64 = -30_000_000;
const IDLE_DELAY: i64 = -10_000_000;
/// The most maps one scan queues.
const SCAN_ROOM: usize = 64;
/// Upper bound on concurrent executive work items draining the cache
/// manager's queue.
const MAX_WORKERS: usize = 8;
const TAG_WORK: u32 = u32::from_le_bytes(*b"CcWk");

/// The dirty-page threshold and target (`nk_cc::pages::thresholds`).
#[derive(Clone, Copy)]
struct DirtyLimits {
    threshold: u64,
    target: u64,
}

static LIMITS: BootOnce<DirtyLimits> = BootOnce::new();

pub fn threshold() -> u64 {
    LIMITS.try_get().map_or(0, |l| l.threshold)
}

/// What a worker does with an item.
pub enum Work {
    WriteBehind(*const Scm),
    ReadAhead {
        scm: *const Scm,
        file: *mut FILE_OBJECT,
        offset: u64,
        length: u32,
    },
}

/// An item of the queue, from the pool.
pub struct Entry {
    next: *mut Entry,
    work: Work,
}

/// A waiter in [`CcWaitForCurrentLazyWriterActivity`], living on the
/// caller's stack until its event is signalled.
struct Barrier {
    next: *mut Barrier,
    event: *mut KEVENT,
}

/// A waiter in [`drain_dirty_for_shutdown`], living on the caller's
/// stack until all shutdown drain batches finish.
struct DrainWaiter {
    next: *mut DrainWaiter,
    event: *mut KEVENT,
    summary: Cell<DrainSummary>,
}

/// The queue and the scan's state, under [`DIRTY`].
pub struct Queue {
    head: *mut Entry,
    tail: *mut Entry,
    /// Waiters waiting for the next scan to finish before joining
    /// `barriers`.
    post_tick: *mut Barrier,
    /// Waiters waiting for all queued and running work to finish.
    barriers: *mut Barrier,
    /// Waiters waiting for the active multi-batch shutdown drain to
    /// finish.
    drain_waiters: *mut DrainWaiter,
    /// Monotonic generation identifying the active shutdown drain.
    drain_gen: u32,
    /// A multi-batch shutdown drain is in progress.
    drain_active: bool,
    /// A worker is inspecting `MASTER` to decide whether another
    /// shutdown batch is needed.
    drain_checking: bool,
    /// Accumulated statistics for the active shutdown drain.
    drain_summary: DrainSummary,
    /// The timer is armed or a scan is under way.
    scan_active: bool,
    /// Desired scan-timer state (`Some(delay)` = armed, `None` = cancelled),
    /// applied to `STATICS.timer` outside [`DIRTY`] by [`sync_timer`].
    timer_desired: Option<i64>,
    /// Monotonic generation bumped on every `arm`/`disarm` transition so
    /// [`sync_timer`] never loses a concurrent arm/disarm update.
    timer_gen: u64,
    /// True while one thread is driving `KeSetTimer`/`KeCancelTimer` outside
    /// [`DIRTY`].
    timer_sync_busy: bool,
    /// A scan is to run.
    scan_pending: bool,
    /// The next scan writes every dirty page.
    everything: bool,
    /// Scans and work items currently executing.
    running: u32,
    /// Bitmask of `STATICS.items` currently queued or running on
    /// `ex::work`.
    active_mask: u8,
    /// How many `STATICS.items` slots may be active at once.
    limit: usize,
}

impl Queue {
    pub const fn new() -> Self {
        Self {
            head: core::ptr::null_mut(),
            tail: core::ptr::null_mut(),
            post_tick: core::ptr::null_mut(),
            barriers: core::ptr::null_mut(),
            drain_waiters: core::ptr::null_mut(),
            drain_gen: 0,
            drain_active: false,
            drain_checking: false,
            drain_summary: DrainSummary {
                batches: 0,
                maps_flushed: 0,
                pages_written: 0,
                failed_maps: 0,
                remaining_dirty_pages: 0,
            },
            scan_active: false,
            timer_desired: None,
            timer_gen: 0,
            timer_sync_busy: false,
            scan_pending: false,
            everything: false,
            running: 0,
            active_mask: 0,
            limit: 2,
        }
    }

    fn push(&mut self, e: *mut Entry) {
        // SAFETY: an entry being queued is the queue's.
        unsafe { (*e).next = core::ptr::null_mut() };
        // SAFETY: as above.
        match unsafe { self.tail.as_mut() } {
            Some(t) => t.next = e,
            None => self.head = e,
        }
        self.tail = e;
    }

    fn pop(&mut self) -> *mut Entry {
        let e = self.head;
        // SAFETY: a queued entry.
        if let Some(entry) = unsafe { e.as_ref() } {
            self.head = entry.next;
            if self.head.is_null() {
                self.tail = core::ptr::null_mut();
            }
        }
        e
    }

    fn claim_slot(&mut self) -> Option<usize> {
        for slot in 0..self.limit {
            let bit = 1u8 << slot;
            if self.active_mask & bit == 0 {
                self.active_mask |= bit;
                return Some(slot);
            }
        }
        None
    }
}

// SAFETY: the entries and barriers are reached only under the lock.
unsafe impl Send for Queue {}

/// The scan's timer, its DPC and the reusable executive work items.
struct Statics {
    timer: UnsafeCell<MaybeUninit<KTIMER>>,
    dpc: UnsafeCell<MaybeUninit<KDPC>>,
    items: [UnsafeCell<WORK_QUEUE_ITEM>; MAX_WORKERS],
}

// SAFETY: the timer and DPC are dispatcher objects used through kernel
// routines; each work item is owned exclusively by the slot bit in
// `Queue::active_mask`.
unsafe impl Sync for Statics {}

const EMPTY_WORK_ITEM: WORK_QUEUE_ITEM = WORK_QUEUE_ITEM {
    List: LIST_ENTRY {
        Flink: core::ptr::null_mut(),
        Blink: core::ptr::null_mut(),
    },
    WorkerRoutine: DriverFn::NULL,
    Parameter: core::ptr::null_mut(),
};

static STATICS: Statics = Statics {
    timer: UnsafeCell::new(MaybeUninit::uninit()),
    dpc: UnsafeCell::new(MaybeUninit::uninit()),
    items: [const { UnsafeCell::new(EMPTY_WORK_ITEM) }; MAX_WORKERS],
};

/// Start the lazy writer: thresholds, timer and executive work-item
/// slots. Runs on `ex::work`'s critical work queue, so no threads of
/// its own are created.
pub fn init() -> Result<(), &'static str> {
    let (threshold, target) = pages::thresholds(crate::mm::physical_memory().0);
    LIMITS.init(DirtyLimits { threshold, target });
    let limit = (2 + crate::ke::smp::online_count() / 4).min(MAX_WORKERS);
    DIRTY.lock().queue.limit = limit;
    // SAFETY: static storage nothing uses yet.
    unsafe {
        crate::ke::timer::KeInitializeTimer(STATICS.timer.get().cast());
        crate::ke::dpc::KeInitializeDpc(
            STATICS.dpc.get().cast(),
            Some(scan_dpc),
            core::ptr::null_mut(),
        );
        for (slot, cell) in STATICS.items.iter().enumerate() {
            let item = cell.get();
            (&raw mut (*item).List.Flink).write(core::ptr::null_mut());
            (&raw mut (*item).WorkerRoutine).write(DriverFn::some(worker_item));
            (&raw mut (*item).Parameter).write(slot as *mut c_void);
        }
    }
    Ok(())
}

/// Queue an executive critical work item if work is waiting and a slot
/// is free.
fn wake() {
    let slot = {
        let mut d = DIRTY.lock();
        let q = &mut d.queue;
        if !q.scan_pending && q.head.is_null() {
            return;
        }
        q.claim_slot()
    };
    if let Some(slot) = slot {
        // SAFETY: `slot` is exclusively owned by this claim until
        // `worker_item` clears its bit in `active_mask`.
        unsafe { crate::ex::work::ExQueueWorkItem(STATICS.items[slot].get(), CRITICAL_WORK_QUEUE) };
    }
}

/// Signal every barrier on `list`.
fn signal_barriers(mut node: *mut Barrier) {
    while !node.is_null() {
        // SAFETY: each node stays live on its waiter's stack until its
        // event is signalled; read `next` before signalling.
        unsafe {
            let next = (*node).next;
            let event = (*node).event;
            wait::KeSetEvent(event, 0, 0);
            node = next;
        }
    }
}

/// Signal every shutdown-drain waiter on `node` with `summary`.
fn signal_drain_waiters(mut node: *mut DrainWaiter, summary: DrainSummary) {
    while !node.is_null() {
        // SAFETY: each node stays live on its waiter's stack until its
        // event is signalled; write summary and read `next` first.
        unsafe {
            let next = (*node).next;
            (*node).summary.set(summary);
            let event = (*node).event;
            wait::KeSetEvent(event, 0, 0);
            node = next;
        }
    }
}

/// Request arming the scan timer under [`DIRTY`]. Returns `true` if the caller
/// must invoke [`sync_timer`] after dropping `DIRTY`.
fn arm(q: &mut Queue, delay: i64) -> bool {
    q.scan_active = true;
    q.timer_desired = Some(delay);
    q.timer_gen = q.timer_gen.wrapping_add(1);
    if !q.timer_sync_busy {
        q.timer_sync_busy = true;
        true
    } else {
        false
    }
}

/// Request cancelling the scan timer under [`DIRTY`] so no stale
/// `IDLE_DELAY`/`FIRST_DELAY` timer fires after the cache is clean. Returns
/// `true` if the caller must invoke [`sync_timer`] after dropping `DIRTY`.
fn disarm(q: &mut Queue) -> bool {
    q.scan_active = false;
    q.timer_desired = None;
    q.timer_gen = q.timer_gen.wrapping_add(1);
    if !q.timer_sync_busy {
        q.timer_sync_busy = true;
        true
    } else {
        false
    }
}

/// Drive `STATICS.timer` to match `Queue::timer_desired` **outside** [`DIRTY`],
/// preserving the global lock invariant that `ObjectLock` is strictly outer to
/// `Rank::CcDirty`. Loops until no concurrent `arm`/`disarm` bumped `timer_gen`.
fn sync_timer() {
    loop {
        let (target_gen, desired) = {
            let d = DIRTY.lock();
            (d.queue.timer_gen, d.queue.timer_desired)
        };
        match desired {
            Some(delay) => {
                // SAFETY: the static timer and DPC, initialised at start.
                unsafe {
                    crate::ke::timer::KeSetTimer(
                        STATICS.timer.get().cast(),
                        delay,
                        STATICS.dpc.get().cast(),
                    )
                };
            }
            None => {
                // SAFETY: the static timer, initialised at start.
                unsafe { crate::ke::timer::KeCancelTimer(STATICS.timer.get().cast()) };
            }
        }
        let mut d = DIRTY.lock();
        if d.queue.timer_gen == target_gen {
            d.queue.timer_sync_busy = false;
            return;
        }
    }
}

/// `CcScheduleLazyWriteScan`: a scan in 3 s, unless one is active.
pub fn schedule_scan() {
    let need_sync = {
        let mut d = DIRTY.lock();
        if !d.queue.scan_active {
            arm(&mut d.queue, FIRST_DELAY)
        } else {
            false
        }
    };
    if need_sync {
        sync_timer();
    }
}

/// The scan timer's DPC: have a worker scan.
///
/// # Safety
/// Called as a DPC routine.
unsafe extern "C" fn scan_dpc(_: *mut KDPC, _: *mut c_void, _: *mut c_void, _: *mut c_void) {
    {
        let mut d = DIRTY.lock();
        d.queue.scan_pending = true;
    }
    wake();
}

/// Queue `work`; `Err` if the pool has no room for it.
pub fn post(work: Work) -> Result<(), ()> {
    let e = super::alloc_in_pool(
        Entry {
            next: core::ptr::null_mut(),
            work,
        },
        TAG_WORK,
    );
    if e.is_null() {
        return Err(());
    }
    DIRTY.lock().queue.push(e);
    wake();
    Ok(())
}

/// Executive critical worker callback: drain scans and items from the
/// cache manager's queue, then release its slot back to `ex::work`.
///
/// # Safety
/// Called as a work-queue routine with the slot index as `parameter`.
unsafe extern "C" fn worker_item(parameter: *mut c_void) {
    let slot = parameter.addr();
    loop {
        let (scan, entry, done, check_drain) = {
            let mut d = DIRTY.lock();
            let q = &mut d.queue;
            if core::mem::replace(&mut q.scan_pending, false) {
                q.running += 1;
                (true, core::ptr::null_mut(), core::ptr::null_mut(), None)
            } else {
                let e = q.pop();
                if !e.is_null() {
                    q.running += 1;
                    (false, e, core::ptr::null_mut(), None)
                } else {
                    let idle = q.running == 0;
                    let done = if idle {
                        core::mem::replace(&mut q.barriers, core::ptr::null_mut())
                    } else {
                        core::ptr::null_mut()
                    };
                    let check_drain = (idle && q.drain_active && !q.drain_checking).then(|| {
                        q.drain_checking = true;
                        q.drain_gen
                    });
                    q.active_mask &= !(1u8 << slot);
                    (false, core::ptr::null_mut(), done, check_drain)
                }
            }
        };
        if !scan && entry.is_null() {
            signal_barriers(done);
            if let Some(drain_gen) = check_drain {
                advance_shutdown_drain(drain_gen);
            }
            return;
        }
        if scan {
            lazy_write_scan();
        } else {
            // SAFETY: an entry taken off the queue, now this worker's.
            let work = unsafe { core::ptr::read(&raw const (*entry).work) };
            // The entry's work was moved out: only its block is left.
            // SAFETY: pool block is uniquely owned and no longer referenced.
            if let Err(e) = unsafe { pool::free(entry.cast()) } {
                crate::kd::bugcheck(format_args!("cc: freeing a work item: {e:?}"));
            }
            run(work);
        }
        let (done, check_drain) = {
            let mut d = DIRTY.lock();
            let q = &mut d.queue;
            q.running -= 1;
            let idle = q.running == 0 && !q.scan_pending && q.head.is_null();
            let done = if idle {
                core::mem::replace(&mut q.barriers, core::ptr::null_mut())
            } else {
                core::ptr::null_mut()
            };
            let check_drain = (idle && q.drain_active && !q.drain_checking).then(|| {
                q.drain_checking = true;
                q.drain_gen
            });
            (done, check_drain)
        };
        signal_barriers(done);
        if let Some(drain_gen) = check_drain {
            advance_shutdown_drain(drain_gen);
        }
    }
}

fn run(work: Work) {
    match work {
        Work::WriteBehind(scm) => {
            // SAFETY: queued with a reference on the map.
            unsafe { write_behind(scm) };
        }
        Work::ReadAhead {
            scm,
            file,
            offset,
            length,
        } => {
            // SAFETY: queued with references on the map and the file.
            let scm = unsafe { &*scm };
            read_ahead(scm, offset, length);
            super::dereference(scm);
            // SAFETY: the reference the queuing took.
            unsafe { crate::ob::object::dereference(file.cast()) };
        }
    }
}

/// Whether a map is for the lazy writer: dirty (and writing behind, or
/// during a shutdown drain), or open by nobody and to be deleted.
fn wanted(m: &super::MasterGuard, scm: &Scm, dirty: u64, drain_gen: u32) -> bool {
    let f = scm.flags.get(m);
    if f & (flag::WRITE_QUEUED | flag::BEING_CREATED | flag::BEING_DELETED) != 0 {
        return false;
    }
    if drain_gen != 0 && scm.drain.read(m).is_terminal(drain_gen) {
        return false;
    }
    let closing = scm.open_count.read(m) == 0;
    if drain_gen != 0 {
        return dirty != 0 || (closing && scm.refs.read(m) == 0);
    }
    (dirty != 0 && (f & flag::DISABLE_WRITE_BEHIND == 0 || closing)) || closing
}

/// `CcLazyWriteScan`.
fn lazy_write_scan() {
    let (total, everything, drain_gen) = {
        let mut d = DIRTY.lock();
        let drain_gen = if d.queue.drain_active {
            d.queue.drain_gen
        } else {
            0
        };
        let everything = core::mem::replace(&mut d.queue.everything, false) || drain_gen != 0;
        (d.pages, everything, drain_gen)
    };
    let available = crate::mm::flush::available_pages() as u64;
    let mut budget = pages::pages_to_write(&Scan {
        dirty: total,
        pending: super::throttle::pending_pages(),
        threshold: threshold(),
        target: LIMITS.try_get().map_or(0, |l| l.target),
        low_memory: available < pages::LOW_AVAILABLE_PAGES,
        everything,
    });
    #[expect(
        clippy::disallowed_methods,
        reason = "fixed-size SCAN_ROOM scratch buffer on lazy-writer worker thread"
    )]
    let mut chosen: alloc::vec::Vec<(*const Scm, u64, u64)> =
        alloc::vec::Vec::with_capacity(SCAN_ROOM);
    let mut more = false;
    {
        let mut m = MASTER.lock();
        map::scan_fair(&mut m, |m, scm| {
            let dirty = {
                let d = DIRTY.lock();
                scm.dirty_pages.get(&d)
            };
            if !wanted(m, scm, dirty, drain_gen) {
                if drain_gen == 0 || !scm.drain.read(m).is_terminal(drain_gen) {
                    more |= dirty != 0;
                }
                return false;
            }
            if chosen.len() == SCAN_ROOM {
                more = true;
                return false;
            }
            let share = if drain_gen != 0 {
                dirty
            } else {
                dirty.min(budget)
            };
            budget = budget.saturating_sub(share);
            let f = scm.flags.get(m) | flag::WRITE_QUEUED;
            scm.set_flags(m, f);
            scm.refs.update(m, |r| r + 1);
            chosen.push((scm, share, dirty));
            more |= dirty > share;
            true
        });
    }
    let mut posted = 0usize;
    for &(scm, share, dirty) in &chosen {
        // SAFETY: referenced above.
        let s = unsafe { &*scm };
        set_share(s, share);
        if post(Work::WriteBehind(scm)).is_err() {
            if drain_gen != 0 && dirty != 0 {
                record_drain_attempt(
                    s,
                    drain_gen,
                    Attempt::Write {
                        dirty_before: dirty,
                        dirty_after: dirty,
                        status: STATUS_INSUFFICIENT_RESOURCES,
                        fatal: false,
                    },
                    0,
                );
            }
            unqueue(s);
            more = true;
        } else {
            posted += 1;
        }
    }
    trace(format_args!(
        "scan: {total} dirty, {} maps queued",
        chosen.len()
    ));
    super::throttle::post_deferred();
    let mut d = DIRTY.lock();
    let q = &mut d.queue;
    if drain_gen != 0 && q.drain_active && q.drain_gen == drain_gen && posted != 0 {
        q.drain_summary.batches += 1;
    }
    let mut b = core::mem::replace(&mut q.post_tick, core::ptr::null_mut());
    while !b.is_null() {
        // SAFETY: barriers of the post-tick list live on their waiters'
        // stacks until signalled.
        let next = unsafe { (*b).next };
        // SAFETY: as above.
        unsafe { (*b).next = q.barriers };
        q.barriers = b;
        b = next;
    }
    let need_sync = if q.drain_active {
        // Successive shutdown drain batches are triggered immediately by
        // `advance_shutdown_drain`, never delayed by `IDLE_DELAY`.
        q.scan_active = true;
        false
    } else if more || !chosen.is_empty() {
        arm(q, IDLE_DELAY)
    } else {
        disarm(q)
    };
    drop(d);
    if need_sync {
        sync_timer();
    }
}

/// The pages a queued write-behind may write, kept in its map until it
/// runs (Windows' `PagesToWrite`).
fn set_share(scm: &Scm, share: u64) {
    let mut m = MASTER.lock();
    scm.pages_to_write.set_release(&mut m, share);
}

/// Take back a write-behind that could not be queued.
fn unqueue(scm: &Scm) {
    let mut m = MASTER.lock();
    let f = scm.flags.get(&m) & !flag::WRITE_QUEUED;
    scm.set_flags(&mut m, f);
    scm.refs.update(&mut m, |r| r - 1);
}

/// Call an acquire callback of the file system's.
fn acquire(scm: &Scm, routine: DriverFn<nk_ntabi::cc::ACQUIRE_FOR_CC>) -> bool {
    // SAFETY: the file system's routine, called on a worker as
    // Windows calls it, waiting.
    unsafe {
        routine.call(
            (scm.lazy_write_context, 1),
            &Guard::Base(Unhandled::SystemThread),
        )
    }
    .is_none_or(|ok| ok != 0)
}

/// Call a release callback of the file system's.
fn release(scm: &Scm, routine: DriverFn<nk_ntabi::cc::RELEASE_FROM_CC>) {
    // SAFETY: as in `acquire`.
    let _ = unsafe {
        routine.call(
            (scm.lazy_write_context,),
            &Guard::Base(Unhandled::SystemThread),
        )
    };
}

/// Update `scm`'s shutdown-drain state and global summary for one
/// write-behind attempt, logging a lost-delayed-write diagnostic on
/// terminal failure without altering dirty bits.
fn record_drain_attempt(scm: &Scm, drain_gen: u32, attempt: Attempt, pages_written: u64) {
    let (outcome, file) = {
        let mut m = MASTER.lock();
        let mut state = scm.drain.read(&m);
        let outcome = state.record(drain_gen, attempt);
        scm.drain.set(&mut m, state);
        (outcome, scm.file_object.get(&m))
    };
    {
        let mut d = DIRTY.lock();
        let q = &mut d.queue;
        if q.drain_active && q.drain_gen == drain_gen {
            q.drain_summary.pages_written += pages_written;
            match outcome {
                Outcome::Clean => q.drain_summary.maps_flushed += 1,
                Outcome::Terminal { .. } => q.drain_summary.failed_maps += 1,
                Outcome::Inactive | Outcome::Progress | Outcome::Retry { .. } => {}
            }
        }
    }
    if let Outcome::Terminal {
        status,
        attempts,
        remaining_dirty,
    } = outcome
    {
        log_lost_delayed_write(scm, file, status, remaining_dirty, attempts);
    }
}

/// Log a lost-delayed-write diagnostic with file/volume identity,
/// status, remaining dirty pages and attempt count.
fn log_lost_delayed_write(
    scm: &Scm,
    file: *mut FILE_OBJECT,
    status: NTSTATUS,
    remaining_dirty: u64,
    attempts: u8,
) {
    let (device, vpb, name_len, name_buf) = if !file.is_null() {
        // SAFETY: `file` is referenced by `scm` until deletion and the
        // caller holds a reference on `scm`.
        unsafe {
            (
                (*file).DeviceObject,
                (*file).Vpb,
                usize::from((*file).FileName.Length / 2),
                (*file).FileName.Buffer,
            )
        }
    } else {
        (
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
        )
    };
    let mut name = [0u8; 96];
    let mut used = 0usize;
    if !name_buf.is_null() && name_len != 0 {
        // SAFETY: `FileName.Buffer` holds `name_len` UTF-16 code units.
        if let Some(units) = unsafe { crate::foreign::ForeignSlice::from_raw(name_buf, name_len) } {
            for ch in char::decode_utf16(units.iter()) {
                let c = ch.unwrap_or('?');
                let mut enc = [0u8; 4];
                let s = c.encode_utf8(&mut enc).as_bytes();
                if used + s.len() > name.len() {
                    break;
                }
                name[used..used + s.len()].copy_from_slice(s);
                used += s.len();
            }
        }
    }
    let name = core::str::from_utf8(&name[..used]).unwrap_or("");
    kprintln!(
        "cc: lost delayed write: scm={:p} file={file:p} name=\"{name}\" device={device:p} vpb={vpb:p} status={:#010x} remaining_dirty_pages={remaining_dirty} attempts={attempts}",
        core::ptr::from_ref(scm),
        status as u32
    );
}

/// Inspect `MASTER` once a shutdown-drain batch goes idle: schedule the
/// next batch immediately if eligible non-terminal maps remain, else
/// finish the drain and wake every waiter with the final summary.
fn advance_shutdown_drain(drain_gen: u32) {
    let (more_work, remaining_dirty) = {
        let m = MASTER.lock();
        let mut more_work = false;
        let mut remaining_dirty = 0u64;
        map::each(&m, |m, scm| {
            let f = scm.flags.get(m);
            if f & (flag::BEING_CREATED | flag::BEING_DELETED) != 0 {
                return;
            }
            let dirty = {
                let d = DIRTY.lock();
                scm.dirty_pages.get(&d)
            };
            if scm.drain.read(m).is_terminal(drain_gen) {
                remaining_dirty += dirty;
                return;
            }
            if f & flag::WRITE_QUEUED != 0
                || dirty != 0
                || (scm.open_count.read(m) == 0 && scm.refs.read(m) == 0)
            {
                more_work = true;
            }
        });
        (more_work, remaining_dirty)
    };
    let (wake_next, need_sync, finished) = {
        let mut d = DIRTY.lock();
        let q = &mut d.queue;
        q.drain_checking = false;
        if !q.drain_active || q.drain_gen != drain_gen {
            (false, false, None)
        } else if more_work {
            q.everything = true;
            q.scan_active = true;
            q.scan_pending = true;
            (true, false, None)
        } else if q.running == 0 && !q.scan_pending && q.head.is_null() {
            q.drain_active = false;
            let need_sync = disarm(q);
            q.drain_summary.remaining_dirty_pages = remaining_dirty;
            let summary = q.drain_summary;
            let waiters = core::mem::replace(&mut q.drain_waiters, core::ptr::null_mut());
            (false, need_sync, Some((waiters, summary)))
        } else {
            (false, false, None)
        }
    };
    if need_sync {
        sync_timer();
    }
    if wake_next {
        wake();
    }
    if let Some((waiters, summary)) = finished {
        signal_drain_waiters(waiters, summary);
    }
}

/// `CcWriteBehind`.
///
/// # Safety
/// `scm_ptr` is a live `Scm` holding the write-behind queued reference; no
/// `&Scm` reference may remain live across [`lazy_close`].
unsafe fn write_behind(scm_ptr: *const Scm) {
    let keep_going = {
        // SAFETY: `scm_ptr` is pinned by the write-behind reference until `lazy_close`.
        let scm = unsafe { &*scm_ptr };
        let drain_gen = {
            let d = DIRTY.lock();
            if d.queue.drain_active {
                d.queue.drain_gen
            } else {
                0
            }
        };
        let (acq_lazy, rel_lazy) = if scm.callbacks.is_null() {
            (DriverFn::NULL, DriverFn::NULL)
        } else {
            // SAFETY: the file system's callbacks, kept while the map lives;
            // raw field reads avoid `&CACHE_MANAGER_CALLBACKS`.
            unsafe {
                (
                    (&raw const (*scm.callbacks).AcquireForLazyWrite).read(),
                    (&raw const (*scm.callbacks).ReleaseFromLazyWrite).read(),
                )
            }
        };
        let dirty_before = {
            let d = DIRTY.lock();
            scm.dirty_pages.get(&d)
        };
        if dirty_before != 0 {
            if !acquire(scm, acq_lazy) {
                if drain_gen != 0 {
                    record_drain_attempt(
                        scm,
                        drain_gen,
                        Attempt::AcquireFailed {
                            dirty: dirty_before,
                            status: STATUS_FILE_LOCK_CONFLICT,
                        },
                        0,
                    );
                }
                // Not now: the next scan tries again (unless terminal for this drain).
                unqueue(scm);
                false
            } else {
                let share = scm.pages_to_write.peek_acquire();
                let result = flush_scm(scm, None, Some(share.max(1)));
                release(scm, rel_lazy);
                trace(format_args!(
                    "write-behind {scm_ptr:p}: {:#x}, {:#x} bytes",
                    result.Status, result.Information
                ));
                if drain_gen != 0 {
                    let dirty_after = {
                        let d = DIRTY.lock();
                        scm.dirty_pages.get(&d)
                    };
                    let fatal = nt_error(result.Status)
                        && nk_mm::section::is_write_error_fatal(true, false, result.Status);
                    let pages_written =
                        (result.Information as u64).div_ceil(crate::mm::PAGE_SIZE as u64);
                    record_drain_attempt(
                        scm,
                        drain_gen,
                        Attempt::Write {
                            dirty_before,
                            dirty_after,
                            status: result.Status,
                            fatal,
                        },
                        pages_written,
                    );
                }
                true
            }
        } else {
            true
        }
    };
    if !keep_going {
        return;
    }
    super::throttle::post_deferred();
    // SAFETY: all `&Scm` borrows ended above; we still own the queued reference.
    unsafe { lazy_close(scm_ptr) };
}

/// After a write-behind, which holds the queued reference on `scm` and
/// gives it up here: delete the map if nobody has it open, nothing
/// dirties it and no other work holds it, with its file taken
/// exclusive.
///
/// # Safety
/// `scm_ptr` is a live `Scm` holding the write-behind queued reference; no
/// `&Scm` reference may remain live across `map::delete`.
unsafe fn lazy_close(scm_ptr: *const Scm) {
    // With the write-behind's own reference the only one.
    let closing = |m: &super::MasterGuard, scm: &Scm| {
        let d = DIRTY.lock();
        scm.open_count.read(m) == 0
            && scm.refs.read(m) == 1
            && scm.dirty_pages.get(&d) == 0
            && scm.flags.get(m) & flag::BEING_DELETED == 0
    };
    let file = {
        // SAFETY: `scm_ptr` is pinned by our queued reference.
        let scm = unsafe { &*scm_ptr };
        let mut m = MASTER.lock();
        let f = scm.flags.get(&m) & !flag::WRITE_QUEUED;
        scm.set_flags(&mut m, f);
        if !closing(&m, scm) {
            scm.refs.update(&mut m, |r| r - 1);
            return;
        }
        scm.file_object.get(&m)
    };
    // The map holds its file; one more reference keeps it past the
    // deletion until the file is given back.
    // SAFETY: the map's file object, live while the map is.
    unsafe { crate::ob::object::reference(file.cast()) };
    // SAFETY: `file` is pinned by our reference at PASSIVE_LEVEL.
    let acq = unsafe { crate::fsrtl::acquire::acquire_file_exclusive(file) };
    if nt_error(acq) {
        {
            // SAFETY: `scm_ptr` is still pinned by our queued reference.
            let scm = unsafe { &*scm_ptr };
            let mut m = MASTER.lock();
            scm.refs.update(&mut m, |r| r - 1);
        }
        // SAFETY: the reference taken above.
        unsafe { crate::ob::object::dereference(file.cast()) };
        return;
    }
    let delete = {
        // SAFETY: `scm_ptr` is still pinned by our queued reference until `refs` drops.
        let scm = unsafe { &*scm_ptr };
        let mut m = MASTER.lock();
        let now = closing(&m, scm);
        scm.refs.update(&mut m, |r| r - 1);
        if now {
            map::begin_delete(&mut m, scm);
        }
        now
    };
    if delete {
        trace(format_args!("lazy close {scm_ptr:p}"));
        // SAFETY: `begin_delete` detached `scm_ptr` and no `&Scm` reference is alive.
        unsafe { map::delete(scm_ptr.cast_mut()) };
    }
    // SAFETY: matches `acquire_file_exclusive` above.
    unsafe { crate::fsrtl::acquire::release_file(file) };
    // SAFETY: the reference taken above.
    unsafe { crate::ob::object::dereference(file.cast()) };
}

/// Read ahead `length` bytes of `scm` at `offset`, between the file
/// system's callbacks. Failures are dropped.
fn read_ahead(scm: &Scm, offset: u64, length: u32) {
    let (acq_ra, rel_ra) = if scm.callbacks.is_null() {
        (DriverFn::NULL, DriverFn::NULL)
    } else {
        // SAFETY: as in `write_behind`; raw field reads avoid `&CACHE_MANAGER_CALLBACKS`.
        unsafe {
            (
                (&raw const (*scm.callbacks).AcquireForReadAhead).read(),
                (&raw const (*scm.callbacks).ReleaseFromReadAhead).read(),
            )
        }
    };
    if !acquire(scm, acq_ra) {
        return;
    }
    let end = (offset + u64::from(length)).min(scm.file_size.peek_acquire() as u64);
    if offset < end
        && let Ok(p) =
            crate::mm::cache::prefetch_for_cc(scm.section(), offset, (end - offset) as u32, 0)
    {
        let status = crate::mm::cache::wait_prefetch(p);
        trace(format_args!(
            "read-ahead {:p} {offset:#x}+{:#x}: {status:#x}",
            core::ptr::from_ref(scm),
            end - offset
        ));
    }
    release(scm, rel_ra);
}

/// Queue a read-ahead after a read of `length` bytes at `offset` through
/// `file`, if the read's pattern calls for one (`CcScheduleReadAhead`).
///
/// # Safety
/// `file` is a live `FILE_OBJECT`.
pub unsafe fn schedule_read_ahead(
    file: *mut FILE_OBJECT,
    scm: &Scm,
    before: nk_cc::readahead::History,
    offset: u64,
    length: u32,
    mask: u32,
) {
    use nk_cc::readahead::{pattern, plan};
    if scm.flags() & flag::DISABLE_READ_AHEAD != 0 {
        return;
    }
    // SAFETY: a live file object of the caller's.
    let fo_flags = unsafe { (*file).Flags.load(Ordering::Acquire) };
    let p = pattern(&before, offset, fo_flags);
    let Some((at, len)) = plan(&before, p, offset, u64::from(length), u64::from(mask)) else {
        return;
    };
    if at >= scm.file_size.peek_acquire() as u64 {
        return;
    }
    super::reference(scm);
    // SAFETY: as above.
    unsafe { crate::ob::object::reference(file.cast()) };
    let queued = post(Work::ReadAhead {
        scm,
        file,
        offset: at,
        length: len.min(u64::from(u32::MAX)) as u32,
    });
    if queued.is_err() {
        super::dereference(scm);
        // SAFETY: the reference just taken.
        unsafe { crate::ob::object::dereference(file.cast()) };
    }
}

/// [`CcWaitForCurrentLazyWriterActivity`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccwaitforcurrentlazywriteractivity):
/// run a scan now and wait until its work and everything queued before
/// is done. NK's scan here writes every dirty page.
pub extern "C" fn CcWaitForCurrentLazyWriterActivity() -> NTSTATUS {
    crate::ke::irql::expect_passive("CcWaitForCurrentLazyWriterActivity");
    let mut event = MaybeUninit::<KEVENT>::uninit();
    // SAFETY: an event on this stack, signalled before it ends.
    unsafe { wait::KeInitializeEvent(event.as_mut_ptr(), 0, 0) };
    let mut barrier = Barrier {
        next: core::ptr::null_mut(),
        event: event.as_mut_ptr(),
    };
    let b = &raw mut barrier;
    {
        let mut d = DIRTY.lock();
        let q = &mut d.queue;
        // SAFETY: the fresh barrier, the list's until signalled.
        unsafe { (*b).next = q.post_tick };
        q.post_tick = b;
        q.everything = true;
        q.scan_active = true;
        q.scan_pending = true;
    }
    wake();
    // SAFETY: as above.
    unsafe { wait::wait(Some(event.as_mut_ptr().cast()), None) };
    STATUS_SUCCESS
}

/// Drain every eligible dirty or closing cache map across as many
/// `SCAN_ROOM`-bounded batches as required, immediately scheduling
/// successive batches without waiting on `IDLE_DELAY`, bounding
/// no-progress retries per map, preserving dirty bits on unsuccessful
/// writeback, and emitting lost-delayed-write and summary diagnostics.
pub fn drain_dirty_for_shutdown() -> DrainSummary {
    crate::ke::irql::expect_passive("shutdown_flush");
    let mut event = MaybeUninit::<KEVENT>::uninit();
    // SAFETY: an event on this stack, signalled before it ends.
    unsafe { wait::KeInitializeEvent(event.as_mut_ptr(), 0, 0) };
    let mut waiter = DrainWaiter {
        next: core::ptr::null_mut(),
        event: event.as_mut_ptr(),
        summary: Cell::new(DrainSummary::default()),
    };
    let w = &raw mut waiter;
    let (should_wake, need_sync) = {
        let mut d = DIRTY.lock();
        let q = &mut d.queue;
        let starting = !q.drain_active;
        let need_sync = if starting {
            q.drain_gen = q.drain_gen.wrapping_add(1).max(1);
            q.drain_active = true;
            q.drain_summary = DrainSummary::default();
            q.everything = true;
            q.scan_active = true;
            q.scan_pending = true;
            // Cancel any pending periodic timer outside `DIRTY`; shutdown
            // batches run immediately until completion.
            q.timer_desired = None;
            q.timer_gen = q.timer_gen.wrapping_add(1);
            !core::mem::replace(&mut q.timer_sync_busy, true)
        } else {
            false
        };
        // SAFETY: the fresh waiter, the list's until signalled.
        unsafe { (*w).next = q.drain_waiters };
        q.drain_waiters = w;
        (starting, need_sync)
    };
    if need_sync {
        sync_timer();
    }
    if should_wake {
        wake();
    }
    // SAFETY: as above.
    unsafe { wait::wait(Some(event.as_mut_ptr().cast()), None) };
    let summary = waiter.summary.get();
    kprintln!(
        "cc: shutdown drain: batches={} maps_flushed={} pages_written={} failed_maps={} remaining_dirty_pages={}",
        summary.batches,
        summary.maps_flushed,
        summary.pages_written,
        summary.failed_maps,
        summary.remaining_dirty_pages
    );
    summary
}

/// What the I/O manager's shutdown calls once every file system has had
/// its shutdown request: drain all dirty cache maps across as many
/// bounded batches as needed without waiting on the lazy-writer timer.
pub fn shutdown_flush() {
    crate::mm::writer::flush_all();
    let _ = drain_dirty_for_shutdown();
}
