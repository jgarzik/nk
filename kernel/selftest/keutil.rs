//! The kernel core's smaller routines, through the exports: queued spin
//! locks, guarded mutexes, the processor queries and the precise times.

use crate::kcore::{dpc, irql, kspin, smp, time, wait};
use crate::lib::bootinfo::BootInfo;
use crate::test::{Group, Report};
use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, Ordering};
use nk_ntabi::ke::{FAST_MUTEX, KDPC, KEVENT, KTIMER};

static GROUP: Group = Group {
    names: &[
        "ke.queued-lock",
        "ke.processors",
        "ke.small-routines",
        "mm.answers",
    ],
    run,
    manual: false,
};

static RAN: AtomicU32 = AtomicU32::new(0);

/// A DPC routine: add its context to the count.
///
/// # Safety
/// Called as a DPC routine; it dereferences none of its arguments.
unsafe extern "C" fn count(_: *mut KDPC, context: *mut c_void, _: *mut c_void, _: *mut c_void) {
    RAN.fetch_add(context.addr() as u32, Ordering::AcqRel);
}

fn small_routines() -> Result<(), &'static str> {
    let level = irql::current();
    // A bugcheck callback sweeps the caches at HIGH_LEVEL (`fvevol.sys`
    // after wiping key material): the sweep is this processor's alone.
    irql::at(irql::HIGH_LEVEL, || {
        crate::kcore::exports::KeSweepLocalCaches()
    });
    if irql::current() != level {
        return Err("KeSweepLocalCaches changed the IRQL");
    }
    // SAFETY: every object is a local, zeroed and then initialised by
    // its own routine, and done with before the frame goes.
    unsafe {
        let mut mutex = core::mem::zeroed::<FAST_MUTEX>();
        let guarded = &raw mut mutex;
        crate::kcore::exports::KeInitializeGuardedMutex(guarded);
        crate::kcore::exports::ExAcquireFastMutex(guarded);
        let held = (
            irql::current(),
            (*guarded).Count.load(core::sync::atomic::Ordering::Relaxed),
            (*guarded).Owner.is_null(),
        );
        let again = crate::kcore::exports::ExTryToAcquireFastMutex(guarded);
        crate::kcore::exports::ExReleaseFastMutex(guarded);
        if held.0 != 1
            || held.2
            || again != 0
            || irql::current() != level
            || (*guarded).Count.load(core::sync::atomic::Ordering::Relaxed) != 1
        {
            return Err("a guarded mutex is not a fast mutex held at APC_LEVEL");
        }

        let mut event = core::mem::zeroed::<KEVENT>();
        wait::init_event_raw(&raw mut event, crate::kcore::EventKind::Notification, true);
        wait::clear_event_raw(&raw mut event);
        if wait::read_state_event_raw(&raw mut event) != 0 {
            return Err("KeClearEvent left the event signalled");
        }

        // A threaded DPC runs as a DPC; a flush waits for it; a timer
        // that tolerates delay is not delayed.
        RAN.store(0, Ordering::Release);
        let mut threaded = core::mem::zeroed::<KDPC>();
        let dpc = &raw mut threaded;
        crate::kcore::exports::KeInitializeThreadedDpc(
            dpc,
            Some(count),
            core::ptr::without_provenance_mut(1),
        );
        crate::kcore::exports::KeSetImportanceDpc(dpc, 2);
        let (queued, before) = irql::at(irql::DISPATCH_LEVEL, || {
            let queued = crate::kcore::exports::KeInsertQueueDpc(
                dpc,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            );
            let before = RAN.load(Ordering::Acquire);
            (queued, before)
        });
        dpc::flush();
        if queued != 1 || before != 0 || RAN.load(Ordering::Acquire) != 1 || (*dpc).Importance != 2
        {
            return Err(
                "a threaded DPC did not run once the IRQL allowed, or the flush returned early",
            );
        }
        let mut timer = core::mem::zeroed::<KTIMER>();
        let mut timer_dpc = core::mem::zeroed::<KDPC>();
        crate::kcore::exports::KeInitializeTimer(&raw mut timer);
        crate::kcore::exports::KeInitializeDpc(
            &raw mut timer_dpc,
            Some(count),
            core::ptr::without_provenance_mut(16),
        );
        let was = crate::kcore::exports::KeSetCoalescableTimer(
            &raw mut timer,
            -10_000,
            0,
            500,
            &raw mut timer_dpc,
        );
        let deadline = time::interrupt_time() + 100_000_000;
        while RAN.load(Ordering::Acquire) < 17 && time::interrupt_time() < deadline {
            wait::wait(None, Some(-10_000));
        }
        crate::kcore::exports::KeCancelTimer(&raw mut timer);
        dpc::flush();
        if was != 0 || RAN.load(Ordering::Acquire) != 17 {
            return Err("a coalescable timer did not expire and queue its DPC");
        }

        // The precise times are the counter's, and go forward.
        let (mut first, mut second) = (0u64, 0u64);
        let unbiased = crate::kcore::exports::KeQueryUnbiasedInterruptTime();
        let precise = crate::kcore::exports::KeQueryInterruptTimePrecise(&raw mut first);
        let later = crate::kcore::exports::KeQueryInterruptTimePrecise(&raw mut second);
        if precise < unbiased || later < precise || second < first || first == 0 {
            return Err("the precise interrupt times do not go forward with the counter");
        }
    }
    // `KeBugCheck` is `KeBugCheckEx` without parameters: it is exported,
    // and calling it would end the test.
    if crate::export::resolve(b"ntoskrnl.exe", b"KeBugCheck").is_none() {
        return Err("KeBugCheck is not exported");
    }

    // `KQUEUE` concurrency limit (`MaximumCount = 1`) and `KeRundownQueue`
    // waking blocked `KeRemoveQueue` waiters with `STATUS_ABANDONED`.
    {
        use crate::kcore::thread;
        use core::sync::atomic::AtomicUsize;
        use nk_ntabi::ke::{KQUEUE, LIST_ENTRY};
        use nk_ntabi::status::STATUS_ABANDONED_WAIT_0;

        struct QueueCtx {
            q: KQUEUE,
            w1_got: KEVENT,
            w1_release: KEVENT,
            w2_got: AtomicU32,
            w3_ready: KEVENT,
            w3_result: AtomicUsize,
        }
        // SAFETY: zero-init POD fields before explicit `KeInitialize*`.
        let mut ctx = alloc::boxed::Box::new(unsafe { core::mem::zeroed::<QueueCtx>() });
        // SAFETY: freshly allocated `KQUEUE` and `KEVENT`s.
        unsafe {
            crate::kcore::exports::KeInitializeQueue(&raw mut ctx.q, 1); // concurrency limit = 1
            wait::init_event_raw(
                &raw mut ctx.w1_got,
                crate::kcore::EventKind::Notification,
                false,
            );
            wait::init_event_raw(
                &raw mut ctx.w1_release,
                crate::kcore::EventKind::Notification,
                false,
            );
            wait::init_event_raw(
                &raw mut ctx.w3_ready,
                crate::kcore::EventKind::Notification,
                false,
            );
        }
        let mut e1 = LIST_ENTRY {
            Flink: core::ptr::null_mut(),
            Blink: core::ptr::null_mut(),
        };
        let mut e2 = LIST_ENTRY {
            Flink: core::ptr::null_mut(),
            Blink: core::ptr::null_mut(),
        };
        // SAFETY: initialized queue and unlinked entries.
        unsafe {
            crate::kcore::exports::KeInsertQueue(&raw mut ctx.q, &raw mut e1);
            crate::kcore::exports::KeInsertQueue(&raw mut ctx.q, &raw mut e2);
        }

        fn worker1(arg: usize) {
            let c = core::ptr::with_exposed_provenance_mut::<QueueCtx>(arg);
            // SAFETY: `c` lives until `thread::settle` in parent.
            unsafe {
                let _ = crate::kcore::exports::KeRemoveQueue(&raw mut (*c).q, 0, core::ptr::null());
                wait::set_event_raw(&raw mut (*c).w1_got, 0);
                let _ = wait::wait(Some((&raw mut (*c).w1_release).cast()), None);
            }
        }
        fn worker2(arg: usize) {
            let c = core::ptr::with_exposed_provenance_mut::<QueueCtx>(arg);
            // SAFETY: `c` lives until `thread::settle` in parent.
            unsafe {
                let got =
                    crate::kcore::exports::KeRemoveQueue(&raw mut (*c).q, 0, core::ptr::null());
                if got.addr() != STATUS_ABANDONED_WAIT_0 as usize {
                    (*c).w2_got.store(1, Ordering::Release);
                }
            }
        }
        fn worker3(arg: usize) {
            let c = core::ptr::with_exposed_provenance_mut::<QueueCtx>(arg);
            // SAFETY: `c` lives until `thread::settle` in parent.
            unsafe {
                wait::set_event_raw(&raw mut (*c).w3_ready, 0);
                let res =
                    crate::kcore::exports::KeRemoveQueue(&raw mut (*c).q, 0, core::ptr::null());
                (*c).w3_result.store(res.addr(), Ordering::Release);
            }
        }

        let ctx_ptr = (&raw mut *ctx).expose_provenance();
        let before = thread::count();
        let _ = thread::create(worker1, ctx_ptr, thread::NORMAL_PRIORITY, thread::ANYWHERE)
            .map_err(|_| "failed to spawn kqueue worker1")?;
        // SAFETY: wait until worker1 has dequeued e1 (`CurrentCount == 1`).
        unsafe { wait::wait(Some((&raw mut ctx.w1_got).cast()), None) };

        // Spawn worker2 while worker1 holds the single concurrency slot: worker2
        // MUST NOT dequeue e2 until worker1 exits!
        let _ = thread::create(worker2, ctx_ptr, thread::NORMAL_PRIORITY, thread::ANYWHERE)
            .map_err(|_| "failed to spawn kqueue worker2")?;
        // SAFETY: 25 ms sleep to verify worker2 stays blocked by MaximumCount=1.
        unsafe { wait::wait(None, Some(-250_000)) };
        let w2_premature = ctx.w2_got.load(Ordering::Acquire);

        // Release worker1 -> its exit decrements CurrentCount and wakes worker2.
        // SAFETY: `w1_release` is live.
        unsafe { wait::set_event_raw(&raw mut ctx.w1_release, 0) };
        thread::settle(before);
        if w2_premature != 0 || ctx.w2_got.load(Ordering::Acquire) != 1 {
            return Err("KQUEUE did not enforce MaximumCount=1 concurrency limit");
        }

        // Now block worker3 on empty queue and call `KeRundownQueue`: worker3
        // must wake with `STATUS_ABANDONED` rather than hanging indefinitely.
        let _ = thread::create(worker3, ctx_ptr, thread::NORMAL_PRIORITY, thread::ANYWHERE)
            .map_err(|_| "failed to spawn kqueue worker3")?;
        // SAFETY: wait for worker3 to start, give it time to block in KeRemoveQueue.
        unsafe {
            wait::wait(Some((&raw mut ctx.w3_ready).cast()), None);
            wait::wait(None, Some(-150_000));
            let _ = crate::kcore::exports::KeRundownQueue(&raw mut ctx.q);
        }
        thread::settle(before);
        if ctx.w3_result.load(Ordering::Acquire) != STATUS_ABANDONED_WAIT_0 as usize {
            return Err("KeRundownQueue did not wake blocked KeRemoveQueue with STATUS_ABANDONED");
        }
    }
    Ok(())
}

fn run(r: &mut Report, _: &BootInfo) {
    match kspin::queued_test() {
        Ok(handles) => r.ok_with("ke.queued-lock", format_args!("{handles} handles")),
        Err(why) => r.fail("ke.queued-lock", format_args!("{why}")),
    }
    match smp::queries_test() {
        Ok(processors) => r.ok_with("ke.processors", format_args!("{processors} processors")),
        Err(why) => r.fail("ke.processors", format_args!("{why}")),
    }
    r.check("ke.small-routines", small_routines);
    r.check("mm.answers", crate::executive::sysinfo::answers_test);
}

/// This file's test groups, in the order they run.
pub(super) static GROUPS: &[&Group] = &[&GROUP];
