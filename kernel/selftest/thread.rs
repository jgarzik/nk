//! Tests of threads and the dispatcher.

use crate::lib::bootinfo::BootInfo;
use crate::test::{Group, Report};

pub(super) static GROUP: Group = Group {
    names: &[
        "thread.lifecycle",
        "thread.buried",
        "thread.turns",
        "thread.priority",
        "thread.set-priority",
        "thread.set-priority-other",
        "thread.raise-ready",
        "thread.raise-preempted",
        "thread.other-cpu",
        "thread.registers",
        "thread.preempt",
        "thread.quantum",
        "thread.preempt-registers",
        "thread.migrate",
        "thread.affinity",
        "thread.system-affinity",
        "thread.steal-behind",
        "thread.identity",
        "thread.starvation",
    ],
    run,
    manual: false,
};

fn counted<N: core::fmt::Display>(
    r: &mut Report,
    name: &str,
    what: &str,
    result: Result<N, &'static str>,
) {
    match result {
        Ok(n) => r.ok_with(name, format_args!("{what} {n}")),
        Err(why) => r.fail(name, format_args!("{why}")),
    }
}

fn run(r: &mut Report, _: &BootInfo) {
    counted(
        r,
        "thread.lifecycle",
        "threads run and reaped:",
        lifecycle_test(),
    );
    counted(r, "thread.buried", "threads seen off:", buried_test());
    r.check("thread.turns", turns_test);
    r.check("thread.priority", priority_test);
    r.check("thread.set-priority", set_priority_test);
    counted(
        r,
        "thread.set-priority-other",
        "changes of other threads' priorities:",
        set_other_priority_test(),
    );
    counted(
        r,
        "thread.raise-ready",
        "ready threads raised:",
        raise_ready_test(),
    );
    counted(
        r,
        "thread.raise-preempted",
        "threads raised while put aside:",
        raise_preempted_test(),
    );
    counted(r, "thread.other-cpu", "on processor", other_cpu_test());
    counted(r, "thread.registers", "switches checked:", registers_test());
    r.check("thread.preempt", preempt_test);
    counted(r, "thread.quantum", "switches in 2 s:", quantum_test());
    counted(
        r,
        "thread.preempt-registers",
        "register checks under preemption:",
        preempt_registers_test(),
    );
    counted(
        r,
        "thread.migrate",
        "moves between processors:",
        migrate_test(),
    );
    counted(r, "thread.affinity", "checks:", affinity_test());
    counted(
        r,
        "thread.system-affinity",
        "processors moved to:",
        system_affinity_test(),
    );
    counted(
        r,
        "thread.steal-behind",
        "taken by processor",
        steal_behind_test(),
    );
    counted(r, "thread.identity", "checks:", identity_test());
    r.check("thread.starvation", starvation_test);
}

/// Anti-starvation aging & ERESOURCE priority-inheritance boost test:
/// 1. Pin a low-priority (2) thread, a medium-priority (7) spinner, and a
///    high-priority (11) ERESOURCE waiter on the same CPU. The low-priority
///    owner must be boosted by contention and release the resource promptly.
/// 2. Pin a priority-2 thread behind a priority-6 busy spinner on the same CPU
///    and verify the aging boost lets the priority-2 thread run within 2 s.
fn starvation_test() -> Result<(), &'static str> {
    use crate::executive::exports::{
        ExAcquireResourceExclusiveLite, ExDeleteResourceLite, ExInitializeResourceLite,
        ExReleaseResourceLite,
    };
    use nk_ntabi::ex::ERESOURCE;

    let before = count();
    let cpu = pcr::current_processor() as usize;
    let mask = 1u64 << cpu;

    // Part 1: ERESOURCE priority-inversion recovery.
    static RES_LOCKED: AtomicBool = AtomicBool::new(false);
    static RES_DONE: AtomicBool = AtomicBool::new(false);
    static STOP_SPIN: AtomicBool = AtomicBool::new(false);
    RES_LOCKED.store(false, Ordering::Relaxed);
    RES_DONE.store(false, Ordering::Relaxed);
    STOP_SPIN.store(false, Ordering::Relaxed);

    let mut res = core::mem::MaybeUninit::<ERESOURCE>::uninit();
    let res_ptr = res.as_mut_ptr();
    // SAFETY: `res_ptr` lives until `settle(before)` completes below.
    unsafe { ExInitializeResourceLite(res_ptr) };

    fn holder(arg: usize) {
        let r = arg as *mut ERESOURCE;
        // SAFETY: `r` lives until test end.
        unsafe {
            let _ = ExAcquireResourceExclusiveLite(r, 1);
            RES_LOCKED.store(true, Ordering::Release);
            // Yield so the medium spinner takes the CPU while we hold `r`.
            yield_now();
            ExReleaseResourceLite(r);
        }
    }
    fn spinner(_: usize) {
        while !STOP_SPIN.load(Ordering::Acquire) {
            core::hint::spin_loop();
        }
    }
    fn waiter(arg: usize) {
        let r = arg as *mut ERESOURCE;
        // SAFETY: `r` lives until test end.
        unsafe {
            let _ = ExAcquireResourceExclusiveLite(r, 1);
            ExReleaseResourceLite(r);
        }
        RES_DONE.store(true, Ordering::Release);
    }

    create(holder, res_ptr as usize, 2, mask)?;
    while !RES_LOCKED.load(Ordering::Acquire) {
        yield_now();
    }
    create(spinner, 0, 7, mask)?;
    create(waiter, res_ptr as usize, 11, mask)?;

    let deadline = crate::kcore::time::interrupt_time() + 20_000_000; // 2 s
    while !RES_DONE.load(Ordering::Acquire) {
        if crate::kcore::time::interrupt_time() > deadline {
            STOP_SPIN.store(true, Ordering::Release);
            settle(before);
            // SAFETY: all threads have exited.
            unsafe { ExDeleteResourceLite(res_ptr) };
            return Err("ERESOURCE priority inversion: boosted owner did not release within 2 s");
        }
        // SAFETY: `wait(None, Some(...))` sleeps the current thread for 5 ms.
        unsafe { crate::kcore::wait::wait(None, Some(-50_000)) };
    }
    STOP_SPIN.store(true, Ordering::Release);
    settle(before);
    // SAFETY: all threads have exited.
    unsafe { ExDeleteResourceLite(res_ptr) };

    // Part 2: Ready-queue anti-starvation aging boost.
    static STARVED_RAN: AtomicBool = AtomicBool::new(false);
    STARVED_RAN.store(false, Ordering::Relaxed);
    STOP_SPIN.store(false, Ordering::Relaxed);

    fn starved(_: usize) {
        STARVED_RAN.store(true, Ordering::Release);
    }

    create(spinner, 0, 6, mask)?;
    create(starved, 0, 2, mask)?;

    let deadline2 = crate::kcore::time::interrupt_time() + 20_000_000; // 2 s
    while !STARVED_RAN.load(Ordering::Acquire) {
        if crate::kcore::time::interrupt_time() > deadline2 {
            STOP_SPIN.store(true, Ordering::Release);
            settle(before);
            return Err("anti-starvation aging did not run priority-2 thread within 2 s");
        }
        // SAFETY: `wait(None, Some(...))` sleeps the current thread for 5 ms.
        unsafe { crate::kcore::wait::wait(None, Some(-50_000)) };
    }
    STOP_SPIN.store(true, Ordering::Release);
    settle(before);
    Ok(())
}

/// This file's test groups, in the order they run.
pub(super) static GROUPS: &[&Group] = &[&GROUP];

use crate::arch;
use crate::kcore::exports::{
    KeRevertToUserGroupAffinityThread, KeSetPriorityThread, KeSetSystemGroupAffinityThread,
};
use crate::kcore::thread::{
    ANYWHERE, CurrentThread, NORMAL_PRIORITY, Thread, active_stack_bounds, count, create,
    create_referenced, create_unstarted, current_quantum, queued_on_processor,
    raise_ready_selftest, reconsider_selftest, settle, settle_within, switches_here, yield_now,
};
use crate::kcore::{irql, pcr};
use crate::memory;
use crate::object;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use nk_ntabi::interrupt::GROUP_AFFINITY;
use nk_ntabi::thread as layout;

static RAN: AtomicU32 = AtomicU32::new(0);
/// What the test threads saw, four bits each.
static TRACE: AtomicU64 = AtomicU64::new(0);
static WRONG: AtomicU32 = AtomicU32::new(0);

fn note(tag: u64) {
    TRACE
        .try_update(Ordering::AcqRel, Ordering::Acquire, |t| Some(t << 4 | tag))
        .ok();
}

/// Threads are created, run on their own stacks at PASSIVE_LEVEL as the
/// current thread, exit, and leave nothing behind. Returns how many ran.
pub(super) fn lifecycle_test() -> Result<u32, &'static str> {
    fn body(argument: usize) {
        let sp = &raw const argument as u64;
        let (base, top) = active_stack_bounds();
        if irql::current() != irql::PASSIVE_LEVEL
            || !(base..top).contains(&sp)
            || argument != 0x1234
        {
            WRONG.fetch_add(1, Ordering::Relaxed);
        }
        RAN.fetch_add(1, Ordering::Release);
    }
    const ROUNDS: u32 = 200;
    let before = count();
    let frames = memory::free_frame_count();
    RAN.store(0, Ordering::Relaxed);
    WRONG.store(0, Ordering::Relaxed);
    let me = pcr::current_processor() as usize;
    for _ in 0..ROUNDS {
        create(body, 0x1234, NORMAL_PRIORITY, 1 << me)?;
        yield_now();
    }
    settle(before);
    if RAN.load(Ordering::Acquire) != ROUNDS {
        return Err("not every thread ran once");
    }
    if WRONG.load(Ordering::Relaxed) != 0 {
        return Err("a thread ran at the wrong IRQL, off its stack, or without its argument");
    }
    if memory::free_frame_count() < frames {
        return Err("threads leaked memory");
    }
    Ok(ROUNDS)
}

/// A thread whose end has been seen is gone: whoever waited for it, or
/// asked and was told it had ended, finds it no longer counted, its
/// stack returned and its own reference dropped, so that its memory
/// goes with the caller's reference. Returns the threads seen off.
pub(super) fn buried_test() -> Result<u32, &'static str> {
    fn body(_: usize) {}
    const ROUNDS: u32 = 600;
    let me = pcr::current_processor() as usize;
    let processors = crate::kcore::smp::active_processor_count(0) as usize;
    for round in 0..ROUNDS {
        // On another processor when there is one, so that its end and
        // this thread's look at it can happen at the same moment.
        let step = 1 + round as usize % processors.saturating_sub(1).max(1);
        let there = (me + step) % processors;
        let (threads, blocks, frames) = (
            count(),
            memory::pool::usage().blocks,
            memory::free_frame_count(),
        );
        let thread = create_referenced(body, 0, NORMAL_PRIORITY, 1 << there)?;
        let counted = match round % 3 {
            // Asleep until it ends.
            0 => {
                // SAFETY: a thread this test holds a reference to.
                unsafe { crate::kcore::wait::wait(Some(thread.cast()), None) };
                count()
            }
            // Asking again and again, to catch it just ended.
            1 => {
                // SAFETY: a thread this test holds a reference to.
                while unsafe { crate::kcore::wait::wait(Some(thread.cast()), Some(0)) } != 0 {
                    if there == me {
                        yield_now();
                    }
                    core::hint::spin_loop();
                }
                count()
            }
            // Looking under its lock, where its end first shows:
            // the closest anyone can come to the moment itself.
            _ => loop {
                let seen = {
                    // SAFETY: a thread this test holds a reference to.
                    let ended = unsafe {
                        let lock = crate::kcore::object::ObjectLock::take(thread.cast());
                        lock.signal_state()
                    };
                    (ended > 0).then(count)
                };
                if let Some(counted) = seen {
                    break counted;
                }
                if there == me {
                    yield_now();
                }
                core::hint::spin_loop();
            },
        };
        let stack_back = memory::free_frame_count() >= frames;
        // SAFETY: this test gives up its reference to `thread`.
        unsafe { object::object::dereference(thread.cast()) };
        let freed = stack_back && memory::pool::usage().blocks == blocks;
        if counted != threads {
            return Err("a thread whose end was seen was still counted");
        }
        if !freed {
            return Err("a thread whose end was seen still held its stack or a reference");
        }
    }
    Ok(ROUNDS)
}

/// Threads of one priority take turns in the order they became ready;
/// a yield goes to the back.
pub(super) fn turns_test() -> Result<(), &'static str> {
    fn body(tag: usize) {
        note(tag as u64);
        yield_now();
        note(tag as u64 + 8);
    }
    let before = count();
    TRACE.store(0, Ordering::Relaxed);
    let me = pcr::current_processor() as usize;
    for tag in 1..=3 {
        create(body, tag, NORMAL_PRIORITY, 1 << me)?;
    }
    settle(before);
    // 1, 2, 3 each run to their yield, then each finishes, in order.
    if TRACE.load(Ordering::Acquire) != 0x123_9AB {
        return Err("threads of one priority did not take turns in order");
    }
    Ok(())
}

/// A yield gives way to a higher priority and to an equal one, never to
/// a lower one.
pub(super) fn priority_test() -> Result<(), &'static str> {
    fn body(tag: usize) {
        note(tag as u64);
    }
    let before = count();
    TRACE.store(0, Ordering::Relaxed);
    let me = pcr::current_processor() as usize;
    create(body, 1, NORMAL_PRIORITY - 1, 1 << me)?;
    create(body, 2, NORMAL_PRIORITY, 1 << me)?;
    create(body, 3, NORMAL_PRIORITY + 4, 1 << me)?;
    yield_now();
    // The higher and the equal one have run, in that order; the lower
    // one has not, for all that it was ready first.
    let after_yield = TRACE.load(Ordering::Acquire);
    // Without waits, a lower thread runs only when this one is out of
    // the way: move it up for the purpose.
    // SAFETY: only the tag-1 thread is left; it is on this processor's
    // queue, which is not running while this thread is.
    let moved = unsafe { raise_ready(NORMAL_PRIORITY - 1, NORMAL_PRIORITY) };
    settle(before);
    if after_yield != 0x32 {
        return Err("a yield did not run the higher then the equal thread, and only those");
    }
    if !moved || TRACE.load(Ordering::Acquire) != 0x321 {
        return Err("the lower-priority thread did not run last");
    }
    Ok(())
}

/// A thread that changes its own priority gets the old one back, and
/// gives way at once when it steps below a ready thread.
pub(super) fn set_priority_test() -> Result<(), &'static str> {
    fn body(tag: usize) {
        note(tag as u64);
    }
    let before = count();
    TRACE.store(0, Ordering::Relaxed);
    let me = pcr::current_processor() as usize;
    let this = CurrentThread::current().ptr();
    // SAFETY: the calling thread, here and below.
    let was = unsafe { KeSetPriorityThread(this, 16) };
    // Created below this thread, neither runs yet.
    create(body, 1, 12, 1 << me)?;
    create(body, 2, NORMAL_PRIORITY + 1, 1 << me)?;
    let waiting = TRACE.load(Ordering::Acquire);
    // Below the first but not the second: the first runs, now.
    // SAFETY: `this` is the calling thread.
    let from_16 = unsafe { KeSetPriorityThread(this, 10) };
    let after_first = TRACE.load(Ordering::Acquire);
    // Back where it started, below the second too.
    // SAFETY: `this` is the calling thread.
    let from_10 = unsafe { KeSetPriorityThread(this, i32::from(NORMAL_PRIORITY)) };
    let after_second = TRACE.load(Ordering::Acquire);
    settle(before);
    if (was, from_16, from_10) != (i32::from(NORMAL_PRIORITY), 16, 10) {
        return Err("setting a priority did not return the one before");
    }
    if waiting != 0 {
        return Err("a thread ran while a higher-priority thread was running");
    }
    if (after_first, after_second) != (0x1, 0x12) {
        return Err(
            "a thread that lowered its priority did not give way at once, or gave way to a lower thread",
        );
    }
    Ok(())
}

/// Move the first ready thread of this processor at priority `from` to
/// priority `to`. For the tests.
///
/// # Safety
/// The caller is a thread on this processor.
unsafe fn raise_ready(from: u8, to: u8) -> bool {
    // SAFETY: per caller contract.
    unsafe { raise_ready_selftest(from, to) }
}

static OTHER: crate::test::Slot<nk_ntabi::ke::KEVENT> = crate::test::Slot::new();

/// Another thread's priority is changed wherever that thread is: while
/// it waits, while it is ready, while it runs on another processor, and
/// while it moves between all three. Returns the changes made.
pub(super) fn set_other_priority_test() -> Result<u32, &'static str> {
    use crate::kcore::wait;
    fn waits(tag: usize) {
        // SAFETY: a static, initialised event.
        unsafe { wait::wait(Some(OTHER.ptr().cast()), None) };
        note(tag as u64);
    }
    fn notes(tag: usize) {
        note(tag as u64);
    }
    fn spins(_: usize) {
        while !STOP.load(Ordering::Acquire) {
            core::hint::spin_loop();
        }
    }
    fn churns(_: usize) {
        // Ready, running and waiting by turns, on every processor.
        while !STOP.load(Ordering::Acquire) {
            yield_now();
            // SAFETY: no object is involved.
            unsafe { wait::wait(None, Some(-1_000)) };
            RAN.fetch_add(1, Ordering::Relaxed);
        }
    }
    let set = |thread: *mut Thread, new: u8| {
        // SAFETY: a thread this test holds a reference to.
        unsafe { KeSetPriorityThread(thread.cast(), i32::from(new)) }
    };
    let before = count();
    let me = pcr::current_processor() as usize;
    let mut changes = 0;
    TRACE.store(0, Ordering::Relaxed);
    // SAFETY: static storage nothing waits on.
    unsafe { wait::init_event_raw(OTHER.ptr(), crate::kcore::EventKind::Notification, false) };

    // Waiting: the new priority is the one it wakes with, here above
    // this thread's, so it runs before the setting of the event
    // returns.
    let waiting = create_referenced(waits, 1, NORMAL_PRIORITY, 1 << me)?;
    // SAFETY: no object is involved.
    unsafe { wait::wait(None, Some(-100_000)) };
    let was = set(waiting, NORMAL_PRIORITY + 4);
    let not_yet = TRACE.load(Ordering::Acquire);
    // SAFETY: a static, initialised event.
    unsafe { wait::set_event_raw(OTHER.ptr(), 0) };
    let woke = TRACE.load(Ordering::Acquire);
    changes += 1;

    // Ready, below this thread: raised above it, it runs at once.
    let ready = create_referenced(notes, 2, NORMAL_PRIORITY - 1, 1 << me)?;
    let idle = TRACE.load(Ordering::Acquire);
    let was_ready = set(ready, NORMAL_PRIORITY + 1);
    let ran = TRACE.load(Ordering::Acquire);
    changes += 1;

    // Ready, raised and lowered again without ever outranking this
    // thread: it stays queued, at the priority it was left with.
    let parked = create_referenced(notes, 3, NORMAL_PRIORITY - 2, 1 << me)?;
    let steps = [
        set(parked, NORMAL_PRIORITY - 1),
        set(parked, NORMAL_PRIORITY - 3),
        set(parked, 0),
        set(parked, NORMAL_PRIORITY - 1),
    ];
    let parked_ran = TRACE.load(Ordering::Acquire);
    changes += 4;

    // Ready with a partially spent quantum: changing its priority from another
    // thread must refill its quantum when it resumes.
    static QUANTUM_AFTER: AtomicU32 = AtomicU32::new(0);
    fn spend_then_signal(_: usize) {
        for _ in 0..8 {
            let t0 = loop {
                let ticks = arch::percpu().ticks();
                if current_quantum() == 1 {
                    break ticks;
                }
                core::hint::spin_loop();
            };
            // SAFETY: `OTHER` is an initialised static synchronisation event.
            unsafe { wait::set_event_raw(OTHER.ptr(), 0) };
            let after = current_quantum();
            if arch::percpu().ticks() == t0 {
                QUANTUM_AFTER.store(u32::from(after), Ordering::Release);
                return;
            }
            // A clock tick landed inside the preemption window; drop below the
            // driver so it loops and retries cleanly.
            // SAFETY: the calling thread is live.
            unsafe {
                KeSetPriorityThread(
                    CurrentThread::current().ptr(),
                    i32::from(NORMAL_PRIORITY + 1),
                )
            };
        }
    }
    QUANTUM_AFTER.store(0, Ordering::Release);
    // SAFETY: static storage nothing waits on (SynchronizationEvent = 1).
    unsafe { wait::init_event_raw(OTHER.ptr(), crate::kcore::EventKind::Synchronization, false) };
    let saved_prio = set(CurrentThread::current().ptr(), NORMAL_PRIORITY + 2);
    let refilled = create_referenced(spend_then_signal, 0, NORMAL_PRIORITY + 1, 1 << me)?;
    for _ in 0..8 {
        // SAFETY: `OTHER` is an initialised static event.
        unsafe { wait::wait(Some(OTHER.ptr().cast()), None) };
        set(refilled, NORMAL_PRIORITY + 3);
        changes += 1;
        if QUANTUM_AFTER.load(Ordering::Acquire) != 0 {
            break;
        }
    }
    set(CurrentThread::current().ptr(), saved_prio as u8);

    // Running on another processor with a lesser thread ready behind
    // it: lowered below that one, it gives way there.
    let processors = crate::kcore::smp::online_count();
    let mut gave_way = true;
    STOP.store(false, Ordering::Release);
    if processors > 1 {
        let there = (me + 1) % processors;
        let spinner = create_referenced(spins, 0, NORMAL_PRIORITY + 2, 1 << there)?;
        // SAFETY: no object is involved.
        unsafe { wait::wait(None, Some(-100_000)) };
        let behind = create_referenced(notes, 4, NORMAL_PRIORITY + 1, 1 << there)?;
        // SAFETY: no object is involved.
        unsafe { wait::wait(None, Some(-200_000)) };
        let starved = TRACE.load(Ordering::Acquire) & 0xF != 4;
        let was_running = set(spinner, NORMAL_PRIORITY);
        // SAFETY: a thread this test holds a reference to.
        let ended = unsafe { wait::wait(Some(behind.cast()), Some(-20_000_000)) };
        gave_way = starved && was_running == i32::from(NORMAL_PRIORITY + 2) && ended == 0;
        STOP.store(true, Ordering::Release);
        // SAFETY: threads this test holds references to, which it gives
        // up here.
        unsafe {
            wait::wait(Some(spinner.cast()), None);
            object::object::dereference(spinner.cast());
            object::object::dereference(behind.cast());
        }
        changes += 1;
    }

    // Moving: threads that are ready, running and waiting by turns on
    // every processor, each set to one priority after another all the
    // while. They must all still be there to be stopped, at the
    // priority last set. Run in the real-time band (16..=20) so the
    // balance-set anti-starvation boost (dynamic band 1..=15) cannot
    // race with the final `last == expected` check under host load.
    const CHURN_BASE: u8 = 18;
    STOP.store(false, Ordering::Release);
    RAN.store(0, Ordering::Relaxed);
    let saved_churn_prio = set(CurrentThread::current().ptr(), CHURN_BASE);
    let mut movers = [core::ptr::null_mut::<Thread>(); 4];
    for mover in &mut movers {
        *mover = create_referenced(churns, 0, CHURN_BASE, ANYWHERE)?;
    }
    let until = crate::kcore::time::interrupt_time() + 5_000_000;
    let mut round = 0u32;
    while round == 0 || crate::kcore::time::interrupt_time() < until {
        for (n, &mover) in movers.iter().enumerate() {
            set(mover, CHURN_BASE - 2 + ((round + n as u32) % 5) as u8);
            changes += 1;
        }
        round += 1;
        if round % 64 == 0 {
            yield_now();
        }
    }
    let last: [i32; 4] = core::array::from_fn(|n| set(movers[n], CHURN_BASE));
    let expected: [i32; 4] =
        core::array::from_fn(|n| i32::from(CHURN_BASE - 2 + ((round - 1 + n as u32) % 5) as u8));
    set(CurrentThread::current().ptr(), saved_churn_prio as u8);
    let turns = RAN.load(Ordering::Relaxed);
    STOP.store(true, Ordering::Release);
    // SAFETY: threads this test holds references to, which it gives up
    // here; each wait is for that thread's end.
    unsafe {
        for thread in movers.into_iter().chain([waiting, ready, parked, refilled]) {
            wait::wait(Some(thread.cast()), None);
            object::object::dereference(thread.cast());
        }
    }
    settle(before);
    if was != i32::from(NORMAL_PRIORITY) || not_yet != 0 || woke != 0x1 {
        return Err("a waiting thread did not wake with the priority it was given");
    }
    if idle != 0x1 || was_ready != i32::from(NORMAL_PRIORITY - 1) || ran != 0x12 {
        return Err("a ready thread raised above the running one did not run at once");
    }
    let (n, low) = (i32::from(NORMAL_PRIORITY), i32::from(NORMAL_PRIORITY - 3));
    // Asked for 0, a thread with a base priority gets 1.
    if steps != [n - 2, n - 1, low, 1] || parked_ran != 0x12 {
        return Err("a ready thread moved below the running one ran, or lost its priority");
    }
    if QUANTUM_AFTER.load(Ordering::Acquire) != u32::from(crate::lib::kcore::QUANTUM_TICKS) {
        return Err("changing another thread's priority did not refill its quantum");
    }
    if !gave_way {
        return Err("a thread lowered while running elsewhere did not give way there");
    }
    if last != expected || turns == 0 {
        return Err("threads on the move lost a priority that was set, or stopped moving");
    }
    Ok(changes)
}

/// A ready thread raised above the running one runs at once, whatever
/// the other processors are doing: here they are kept looking through
/// this processor's queue for a thread to take, where the one about to
/// be raised is the best there is and not theirs to have. Returns the
/// threads raised.
pub(super) fn raise_ready_test() -> Result<u32, &'static str> {
    fn body(_: usize) {
        RAN.fetch_add(1, Ordering::Release);
    }
    const ROUNDS: u32 = 3000;
    let before = count();
    let me = pcr::current_processor() as usize;
    let processors = crate::kcore::smp::active_processor_count(0) as usize;
    RAN.store(0, Ordering::Release);
    let mut late = 0;
    for round in 0..ROUNDS {
        let thread = create_referenced(body, 0, NORMAL_PRIORITY - 1, 1 << me)?;
        // An idle processor that is interrupted looks for work: a
        // run of interrupts, of a length that differs from round to
        // round, keeps them looking while the priority changes.
        irql::at(irql::DISPATCH_LEVEL, || {
            for _ in 0..1 + round % 24 {
                for other in (0..processors).filter(|&other| other != me) {
                    reconsider_selftest(other);
                }
            }
        });
        // A halted processor takes longer to start looking.
        for _ in 0..round % 509 {
            core::hint::spin_loop();
        }
        let waiting = RAN.load(Ordering::Acquire);
        // SAFETY: a thread this test holds a reference to, which it
        // gives up here; the wait is for that thread's end.
        unsafe {
            KeSetPriorityThread(thread.cast(), i32::from(NORMAL_PRIORITY + 1));
            let ran = RAN.load(Ordering::Acquire);
            if (waiting, ran) != (round, round + 1) {
                late += 1;
            }
            crate::kcore::wait::wait(Some(thread.cast()), None);
            object::object::dereference(thread.cast());
        }
    }
    if count() != before {
        return Err("the threads did not finish");
    }
    if late != 0 {
        return Err("a ready thread raised above the running one did not run at once");
    }
    Ok(ROUNDS)
}

/// The round `raise_preempted_test` is in.
static ROUND: AtomicU32 = AtomicU32::new(0);
/// The round its pusher is waiting to be woken for, plus one.
static PARKED: AtomicU32 = AtomicU32::new(0);
/// The round its pusher has been woken for, plus one.
static AWAKE: AtomicU32 = AtomicU32::new(0);
/// Its runner has been raised above its pusher, and the raise is over.
static RAISED: AtomicBool = AtomicBool::new(false);

/// A thread raised while a higher thread is taking its processor from
/// it keeps the processor, or has it back at once: the processor that
/// puts it back on its queue finds the new priority there and looks
/// again. On another processor a runner spins and a pusher of higher
/// priority is woken to push it aside, round after round, while this
/// thread raises the runner above the pusher at that moment; the pusher
/// counts how long it runs while outranked. Returns the rounds.
pub(super) fn raise_preempted_test() -> Result<u32, &'static str> {
    use crate::kcore::wait;
    const ROUNDS: u32 = 3000;
    const PUSHER: u8 = NORMAL_PRIORITY + 2;
    const TOP: u8 = NORMAL_PRIORITY + 4;
    /// Looks the pusher may take while outranked: an interrupt from
    /// another processor is on its way, and arrives well within them.
    const PATIENCE: u32 = 1000;
    fn runner(_: usize) {
        while !STOP.load(Ordering::Acquire) {
            core::hint::spin_loop();
        }
    }
    fn pusher(runner: usize) {
        let runner = runner as *mut Thread;
        for round in 0.. {
            PARKED.store(round + 1, Ordering::Release);
            // SAFETY: a static, initialised event.
            unsafe { wait::wait(Some(OTHER.ptr().cast()), None) };
            if STOP.load(Ordering::Acquire) {
                return;
            }
            AWAKE.store(round + 1, Ordering::Release);
            let mut outranked = 0;
            while ROUND.load(Ordering::Acquire) == round && !STOP.load(Ordering::Acquire) {
                // SAFETY: the test holds the runner until this thread
                // has ended.
                let above = unsafe { &*runner }.priority() > PUSHER;
                if RAISED.load(Ordering::Acquire) && above {
                    outranked += 1;
                    if outranked == PATIENCE {
                        WRONG.fetch_add(1, Ordering::Relaxed);
                    }
                } else {
                    outranked = 0;
                }
                core::hint::spin_loop();
            }
        }
    }
    let processors = crate::kcore::smp::online_count();
    if processors < 2 {
        // Nothing can raise a thread while its processor is busy
        // putting it aside.
        return Ok(0);
    }
    let before = count();
    let there = (pcr::current_processor() as usize + 1) % processors;
    STOP.store(false, Ordering::Release);
    RAISED.store(false, Ordering::Release);
    WRONG.store(0, Ordering::Relaxed);
    ROUND.store(0, Ordering::Release);
    PARKED.store(0, Ordering::Release);
    AWAKE.store(0, Ordering::Release);
    // SAFETY: static storage nothing waits on; a synchronization event.
    unsafe { wait::init_event_raw(OTHER.ptr(), crate::kcore::EventKind::Synchronization, false) };
    let running = create_referenced(runner, 0, NORMAL_PRIORITY, 1 << there)?;
    let pushing = create_referenced(pusher, running as usize, PUSHER, 1 << there)?;
    let set = |new: u8| {
        // SAFETY: a thread this test holds a reference to.
        unsafe { KeSetPriorityThread(running.cast(), i32::from(new)) };
    };
    // Wait for the pusher to say it has got as far as `round`.
    let reached = |stage: &AtomicU32, round: u32| {
        while stage.load(Ordering::Acquire) != round + 1 {
            core::hint::spin_loop();
        }
    };
    for round in 0..ROUNDS {
        reached(&PARKED, round);
        // The pusher wakes there and the runner is put aside for it: a
        // little later each round, and over a wider span every so
        // often, the raise meets that moment.
        // SAFETY: a static, initialised event.
        unsafe { wait::set_event_raw(OTHER.ptr(), 0) };
        for _ in 0..(round % 128) << (round / 128 % 7) {
            core::hint::spin_loop();
        }
        set(TOP);
        RAISED.store(true, Ordering::Release);
        // Time for the pusher to be seen running, if it is: four
        // times what it needs, in looks like its own.
        for _ in 0..4 * PATIENCE {
            // SAFETY: a thread this test holds a reference to.
            let above = unsafe { &*running }.priority() > PUSHER;
            core::hint::black_box(
                above
                    && RAISED.load(Ordering::Acquire)
                    && ROUND.load(Ordering::Acquire) == round
                    && !STOP.load(Ordering::Acquire),
            );
            core::hint::spin_loop();
        }
        RAISED.store(false, Ordering::Release);
        // Below the pusher again, the runner gives way to it; the
        // pusher has then run this round, and may go back to wait.
        set(NORMAL_PRIORITY);
        reached(&AWAKE, round);
        ROUND.store(round + 1, Ordering::Release);
    }
    STOP.store(true, Ordering::Release);
    // SAFETY: a static, initialised event; threads this test holds
    // references to, which it gives up here.
    unsafe {
        wait::set_event_raw(OTHER.ptr(), 0);
        for thread in [pushing, running] {
            wait::wait(Some(thread.cast()), None);
            object::object::dereference(thread.cast());
        }
    }
    settle(before);
    if WRONG.load(Ordering::Relaxed) != 0 {
        return Err(
            "a thread raised while it was put aside did not get its processor back at once",
        );
    }
    Ok(ROUNDS)
}

/// A thread created for another processor runs there. Returns that
/// processor's number.
pub(super) fn other_cpu_test() -> Result<u32, &'static str> {
    fn body(_: usize) {
        note(u64::from(pcr::current_processor()) + 1);
    }
    let before = count();
    let target = crate::kcore::smp::online_count() - 1;
    TRACE.store(0, Ordering::Relaxed);
    crate::kcore::thread::create_on_cpu(body, 0, NORMAL_PRIORITY, target)?;
    settle(before);
    if TRACE.load(Ordering::Acquire) != target as u64 + 1 {
        return Err("the thread did not run on the processor it was created for");
    }
    Ok(target as u32)
}

/// Registers a call preserves, vector ones included, survive switches:
/// two threads fill them with different values and yield to each other.
pub(super) fn registers_test() -> Result<u32, &'static str> {
    extern "C" fn switch_away() {
        yield_now();
    }
    fn body(seed: usize) {
        for round in 0..50 {
            if !arch::callee_saved_survive(seed as u64 * 1000 + round, switch_away) {
                WRONG.fetch_add(1, Ordering::Relaxed);
            }
        }
        RAN.fetch_add(1, Ordering::Release);
    }
    let before = count();
    RAN.store(0, Ordering::Relaxed);
    WRONG.store(0, Ordering::Relaxed);
    let me = pcr::current_processor() as usize;
    for seed in 1..=3 {
        create(body, seed, NORMAL_PRIORITY, 1 << me)?;
    }
    settle(before);
    if RAN.load(Ordering::Acquire) != 3 {
        return Err("not all three threads ran to their end");
    }
    if WRONG.load(Ordering::Relaxed) != 0 {
        return Err("a register a call preserves changed across a thread switch");
    }
    Ok(150)
}

/// A thread of higher priority runs the moment it is made ready, before
/// its creator's next step; one of lower priority does not.
pub(super) fn preempt_test() -> Result<(), &'static str> {
    fn body(tag: usize) {
        note(tag as u64);
    }
    let before = count();
    TRACE.store(0, Ordering::Relaxed);
    let me = pcr::current_processor() as usize;
    create(body, 1, NORMAL_PRIORITY - 1, 1 << me)?;
    let after_lower = TRACE.load(Ordering::Acquire);
    create(body, 2, NORMAL_PRIORITY + 1, 1 << me)?;
    let after_higher = TRACE.load(Ordering::Acquire);
    // SAFETY: the lower thread is still on this processor's queue.
    let moved = unsafe { raise_ready(NORMAL_PRIORITY - 1, NORMAL_PRIORITY) };
    let verdict = if !moved {
        Err("the ready thread of lower priority was not on this processor's queue")
    } else if after_lower != 0 {
        Err("a thread of lower priority ran ahead of its creator")
    } else if after_higher != 0x2 {
        Err("a thread of higher priority did not run as soon as it was ready")
    } else {
        Ok(())
    };
    // A scheduler that failed the checks may never run the threads:
    // the failure is reported whether or not they end.
    if verdict.is_ok() {
        settle(before);
    } else {
        settle_within(before, 10_000_000);
    }
    verdict
}

static STOP: AtomicBool = AtomicBool::new(false);
static SPINS: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];

/// Threads of one priority that never give up the processor still share
/// it: the clock takes it from each in turn. Returns the switches made.
pub(super) fn quantum_test() -> Result<u64, &'static str> {
    fn body(which: usize) {
        while !STOP.load(Ordering::Acquire) {
            SPINS[which].fetch_add(1, Ordering::Relaxed);
            core::hint::spin_loop();
        }
    }
    let before = count();
    STOP.store(false, Ordering::Release);
    for spins in &SPINS {
        spins.store(0, Ordering::Relaxed);
    }
    let me = pcr::current_processor() as usize;
    for which in 0..3 {
        create(body, which, NORMAL_PRIORITY, 1 << me)?;
    }
    let switches = switches_here();
    // This thread spins too, as the fourth: about half a second each.
    crate::kcore::time::stall(2_000_000);
    STOP.store(true, Ordering::Release);
    let switches = switches_here() - switches;
    settle(before);
    let spins = SPINS.each_ref().map(|s| s.load(Ordering::Relaxed));
    let (least, most) = (
        spins.iter().min().unwrap_or(&0),
        spins.iter().max().unwrap_or(&0),
    );
    if *least == 0 {
        return Err("a thread that never yields starved its equals");
    }
    if *most > 10 * *least {
        return Err("equal threads' shares of the processor differ more than tenfold");
    }
    // Two seconds of two-tick turns is about 64 switches.
    if switches < 16 {
        return Err("the processor hardly changed hands");
    }
    Ok(switches)
}

/// Every register, vector ones included, survives being interrupted and
/// switched away from: threads that never call anything hold values in
/// all of them while the clock moves the processor between them.
/// Returns the checks made.
pub(super) fn preempt_registers_test() -> Result<u64, &'static str> {
    fn body(seed: usize) {
        let until = crate::kcore::time::interrupt_time() + 2_500_000;
        while crate::kcore::time::interrupt_time() < until {
            if !arch::all_registers_survive(seed as u64 * 0x1_0000, 2000) {
                WRONG.fetch_add(1, Ordering::Relaxed);
            }
            SPINS[seed - 1].fetch_add(2000, Ordering::Relaxed);
        }
    }
    let before = count();
    WRONG.store(0, Ordering::Relaxed);
    for spins in &SPINS {
        spins.store(0, Ordering::Relaxed);
    }
    let me = pcr::current_processor() as usize;
    for seed in 1..=3 {
        create(body, seed, NORMAL_PRIORITY, 1 << me)?;
    }
    settle(before);
    if WRONG.load(Ordering::Relaxed) != 0 {
        return Err("a register changed under a thread that was preempted");
    }
    let checks: u64 = SPINS.iter().map(|s| s.load(Ordering::Relaxed)).sum();
    if SPINS.iter().any(|s| s.load(Ordering::Relaxed) == 0) {
        return Err("a thread made no checks");
    }
    Ok(checks)
}

/// Where the runner of `migrate_test` is.
static RUNNER_ON: AtomicU32 = AtomicU32::new(u32::MAX);

/// A thread that may run anywhere moves when it has to wait and another
/// processor is idle, and what a call preserves survives the move. A
/// runner is chased from processor to processor by threads pinned to
/// whichever one it is on. Returns the moves it made.
pub(super) fn migrate_test() -> Result<u64, &'static str> {
    extern "C" fn switch_away() {
        yield_now();
    }
    fn runner(seed: usize) {
        let mut last = pcr::current_processor();
        while !STOP.load(Ordering::Acquire) {
            if !arch::callee_saved_survive(seed as u64, switch_away) {
                WRONG.fetch_add(1, Ordering::Relaxed);
            }
            let now = pcr::current_processor();
            if now != last {
                SPINS[0].fetch_add(1, Ordering::Relaxed);
                last = now;
            }
            RUNNER_ON.store(now, Ordering::Release);
        }
    }
    fn blocker(_: usize) {
        // Long enough for the runner to be taken elsewhere.
        crate::kcore::time::stall(30_000);
    }
    const CHASES: u64 = 8;
    let before = count();
    let processors = crate::kcore::smp::active_processor_count(0) as usize;
    WRONG.store(0, Ordering::Relaxed);
    SPINS[0].store(0, Ordering::Relaxed);
    STOP.store(false, Ordering::Release);
    RUNNER_ON.store(u32::MAX, Ordering::Release);
    create(runner, 0x5EED, NORMAL_PRIORITY, ANYWHERE)?;
    // Keep at it until the runner has moved often enough. A chase can
    // miss: where the runner says it is may be a moment out of date.
    let deadline = crate::kcore::time::interrupt_time() + 30_000_000;
    while processors >= 3
        && SPINS[0].load(Ordering::Relaxed) < CHASES
        && crate::kcore::time::interrupt_time() < deadline
    {
        let on = RUNNER_ON.load(Ordering::Acquire);
        if on == u32::MAX {
            yield_now();
            continue;
        }
        // Something else to run where the runner is: when the runner
        // next yields it waits there, and an idle processor takes it.
        let moves = SPINS[0].load(Ordering::Relaxed);
        create(blocker, 0, NORMAL_PRIORITY, 1 << on)?;
        let patience = crate::kcore::time::interrupt_time() + 1_000_000;
        while SPINS[0].load(Ordering::Relaxed) == moves
            && crate::kcore::time::interrupt_time() < patience
        {
            yield_now();
        }
    }
    STOP.store(true, Ordering::Release);
    settle(before);
    if WRONG.load(Ordering::Relaxed) != 0 {
        return Err("a register a call preserves changed when a thread moved");
    }
    let moves = SPINS[0].load(Ordering::Relaxed);
    // With this thread busy on its own processor, the runner needs a
    // third to escape to.
    if processors >= 3 && moves < CHASES {
        return Err("a waiting thread was not taken by an idle processor");
    }
    Ok(moves)
}

/// A thread runs only where its affinity allows, however often it gives
/// up the processor and whoever is idle. Returns the checks made.
pub(super) fn affinity_test() -> Result<u64, &'static str> {
    fn body(allowed: usize) {
        for _ in 0..2000 {
            if allowed & 1 << pcr::current_processor() == 0 {
                WRONG.fetch_add(1, Ordering::Relaxed);
            }
            SPINS[0].fetch_add(1, Ordering::Relaxed);
            yield_now();
        }
    }
    let before = count();
    let g0_mask = crate::kcore::smp::online_group(0);
    let g0_count = g0_mask.count_ones() as usize;
    WRONG.store(0, Ordering::Relaxed);
    SPINS[0].store(0, Ordering::Relaxed);
    // Two threads per group-0 processor, each allowed only there, and two
    // allowed on the last pair only.
    let pair = 0b11u64 << g0_count.saturating_sub(2) & g0_mask;
    for n in 0..g0_count {
        create(body, 1 << n, NORMAL_PRIORITY, 1 << n)?;
        create(body, 1 << n, NORMAL_PRIORITY, 1 << n)?;
    }
    create(body, pair as usize, NORMAL_PRIORITY, pair)?;
    create(body, pair as usize, NORMAL_PRIORITY, pair)?;
    if g0_count < 64 && create(body, 0, NORMAL_PRIORITY, 1 << 63).is_ok() {
        return Err("a thread was created for a processor that does not exist");
    }
    settle(before);
    if WRONG.load(Ordering::Relaxed) != 0 {
        return Err("a thread ran on a processor outside its affinity");
    }
    Ok(SPINS[0].load(Ordering::Relaxed))
}

/// A thread that sets its system affinity is on a processor of it when
/// the call returns, for every processor across all active groups, and stays
/// there; the call says what system affinity it had; at `DISPATCH_LEVEL` the
/// move waits for the IRQL to come down; reverting goes back by the same steps
/// to the thread's own affinity; an affinity of no processor changes none.
/// Returns the processors the thread was moved to.
pub(super) fn system_affinity_test() -> Result<u32, &'static str> {
    fn ga(group: u16, mask: u64) -> GROUP_AFFINITY {
        GROUP_AFFINITY {
            Mask: mask as usize,
            Group: group,
            Reserved: [0; 3],
        }
    }
    /// Set the calling thread's system affinity to `(group, mask)`: what the
    /// call left in the caller's mask, and the previous affinity.
    fn set(group: u16, mask: u64) -> (u64, GROUP_AFFINITY) {
        let mut affinity = ga(group, mask);
        let mut previous = GROUP_AFFINITY {
            Mask: 0x5A5A,
            Group: 9,
            Reserved: [9; 3],
        };
        // SAFETY: both are locals.
        unsafe { KeSetSystemGroupAffinityThread(&raw mut affinity, &raw mut previous) };
        (affinity.Mask as u64, previous)
    }
    fn revert(mut previous: GROUP_AFFINITY) {
        // SAFETY: a local.
        unsafe { KeRevertToUserGroupAffinityThread(&raw mut previous) };
    }
    let cur = CurrentThread::current();
    let active =
        || cur.misc_flags().load(Ordering::Acquire) & layout::MISC_FLAG_SYSTEM_AFFINITY_ACTIVE != 0;
    let topo = crate::kcore::smp::topology();
    let processors = crate::kcore::smp::online_count_u32();
    let own = cur.affinity();
    if active() {
        return Err("the thread is in system affinity before it set one");
    }

    let mut prev_expected = ga(0, 0);
    for target in 0..processors {
        let (group, num) = topo
            .number_from_index(target)
            .ok_or("target processor missing from topology")?;
        let group_online = crate::kcore::smp::online_group(group);
        // With a processor that does not run, which is cut from the
        // caller's mask.
        let absent = !group_online & (1u64 << 63);
        let bit = 1u64 << num;
        let (left, previous) = set(group, bit | absent);
        let info = pcr::current_group_info();
        if pcr::current_processor() != target
            || u16::from(info.group) != group
            || info.group_index != num
            || info.group_set_member != bit
        {
            return Err(
                "a thread was not on a processor of its new affinity when the call returned",
            );
        }
        if left != bit || cur.affinity().to_abi() != ga(group, bit) || !active() {
            return Err("the affinity set is not the running processors asked for");
        }
        if previous != prev_expected {
            return Err("the previous affinity is not the system affinity the thread had");
        }
        yield_now();
        if pcr::current_processor() != target {
            return Err("a thread left the processor of its system affinity");
        }
        prev_expected = ga(group, bit);
    }
    let last = processors - 1;
    let (last_group, last_num) = topo
        .number_from_index(last)
        .ok_or("last processor missing from topology")?;
    let last_ga = ga(last_group, 1u64 << last_num);

    // No such processors: nothing changes.
    let mut refused = ga(topo.group_count(), 1);
    let mut previous = ga(0, 0);
    // SAFETY: both are locals.
    unsafe { KeSetSystemGroupAffinityThread(&raw mut refused, &raw mut previous) };
    let last_group_online = crate::kcore::smp::online_group(last_group);
    let (_, none) = if last_group_online == u64::MAX {
        (0, last_ga)
    } else {
        set(last_group, !last_group_online)
    };
    if previous != last_ga
        || none != last_ga
        || cur.affinity().to_abi() != last_ga
        || pcr::current_processor() != last
    {
        return Err("an affinity of no running processor changed the thread's");
    }

    if processors > 1 {
        // At DISPATCH_LEVEL the thread stays where it is until the IRQL
        // comes down.
        let other = last - 1;
        let (other_group, other_num) = topo
            .number_from_index(other)
            .ok_or("other processor missing from topology")?;
        let during = irql::at(irql::DISPATCH_LEVEL, || {
            let _ = set(other_group, 1u64 << other_num);
            pcr::current_processor()
        });
        // The move is made by an interrupt this lowering lets in.
        while pcr::current_processor() == last {
            core::hint::spin_loop();
        }
        if during != last || pcr::current_processor() != other {
            return Err("a move asked for at DISPATCH_LEVEL was not made when the IRQL came down");
        }
        // Back to the system affinity before that one.
        revert(last_ga);
        if pcr::current_processor() != last || cur.affinity().to_abi() != last_ga || !active() {
            return Err("reverting to a system affinity did not move the thread to it");
        }
    }

    // A reserved field: nothing. Then the thread's own affinity.
    let mut bad = ga(0, 0);
    bad.Reserved[2] = 1;
    revert(bad);
    if cur.affinity().to_abi() != last_ga || !active() {
        return Err("a revert with a reserved field set changed the affinity");
    }
    revert(ga(0, 0));
    let after_info = pcr::current_group_info();
    if cur.affinity() != own
        || active()
        || u16::from(after_info.group) != own.group
        || (own.mask & after_info.group_set_member) == 0
    {
        return Err("reverting did not put the thread back on its own affinity");
    }
    // Not in system affinity: a revert changes nothing.
    revert(ga(0, crate::kcore::smp::online_group(0)));
    if cur.affinity() != own || active() {
        return Err("a revert changed the affinity of a thread not in system affinity");
    }
    Ok(processors)
}

/// A processor with nothing to run takes a thread it may run from
/// another's queue even when that queue's best thread is one it may
/// not. On another processor a thread spins above everything; behind it
/// wait a thread pinned there and then one this processor may run too.
/// This thread sleeps, its processor has nothing left, and the second
/// must run here, at once: nothing else would ever give it a processor.
/// Returns the processor it ran on.
pub(super) fn steal_behind_test() -> Result<u32, &'static str> {
    use crate::kcore::wait;
    // Run in the real-time band (`>= 16`) so anti-starvation priority aging
    // (`age_starved_ready`, which skips `level >= 15`) cannot boost `pinned`
    // out of the queue head and mask a broken non-head steal scan.
    const WAIT_PRIO: u8 = 16;
    static PINNED_RAN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    struct RestorePriority(u8);
    impl Drop for RestorePriority {
        fn drop(&mut self) {
            let _ = CurrentThread::current().set_priority(self.0);
        }
    }
    fn spinner(_: usize) {
        RUNNER_ON.store(pcr::current_processor(), Ordering::Release);
        while !STOP.load(Ordering::Acquire) {
            core::hint::spin_loop();
        }
    }
    fn pinned(_: usize) {
        PINNED_RAN.store(true, Ordering::Release);
    }
    fn free(_: usize) {
        RAN.store(pcr::current_processor() + 1, Ordering::Release);
    }
    let processors = crate::kcore::smp::active_processor_count(0) as usize;
    if processors < 2 {
        // No other processor in group 0 to take from.
        return Ok(0);
    }
    let before = count();
    let _restore = RestorePriority(CurrentThread::current().set_priority(WAIT_PRIO));
    let me = pcr::current_processor() as usize;
    let there = (me + 1) % processors;
    STOP.store(false, Ordering::Release);
    PINNED_RAN.store(false, Ordering::Release);
    RAN.store(0, Ordering::Release);
    RUNNER_ON.store(u32::MAX, Ordering::Release);
    create(spinner, 0, WAIT_PRIO + 1, 1 << there)?;
    while RUNNER_ON.load(Ordering::Acquire) == u32::MAX {
        core::hint::spin_loop();
    }
    // Both wait behind the spinner, the pinned one first. The second
    // may run here as well, but this processor is busy with this
    // thread, so it is queued there, where it would rather be.
    let made = create(pinned, 0, WAIT_PRIO, 1 << there)
        .and_then(|_| create_unstarted(free, 0, WAIT_PRIO, 1 << there | 1 << me));
    let waited = match &made {
        Ok(thread) => {
            let _ = thread.set_ideal_processor(there as u32);
            crate::kcore::thread::Thread::begin(thread);
            let queued_there = queued_on_processor(thread) == Some(there);
            // SAFETY: `thread` owns a live thread reference.
            let status = unsafe { wait::wait(Some(thread.as_ptr().cast()), Some(-20_000_000)) };
            Ok((queued_there, status))
        }
        Err(e) => Err(*e),
    };
    let ran = RAN.load(Ordering::Acquire);
    let pinned_ran_early = PINNED_RAN.load(Ordering::Acquire);
    STOP.store(true, Ordering::Release);
    if let Ok(thread) = made {
        // SAFETY: `thread` owns a live thread reference; it has run by now or
        // runs once the spinner has gone.
        unsafe {
            wait::wait(Some(thread.as_ptr().cast()), None);
        }
        drop(thread);
    }
    settle(before);
    let (queued_there, status) = waited?;
    if !queued_there {
        return Err("the thread was not queued behind the pinned one on the busy processor");
    }
    if pinned_ran_early {
        return Err("the pinned thread ran before the spinner stopped");
    }
    if status != wait::STATUS_SUCCESS || ran != me as u32 + 1 {
        return Err("an idle processor left a thread it may run waiting behind one it may not run");
    }
    Ok(ran - 1)
}

/// A thread is itself, on the processor it is on, wherever it runs and
/// however it got there. Some threads never give up the processor, so
/// that they are moved only by being interrupted, pushed aside and taken
/// by another processor; others sleep and wake to keep processors
/// coming free. Each keeps asking who it is, what the IRQL is, and
/// whether the processor it reaches through the per-processor register
/// is the one it is running on. Returns the checks made.
pub(super) fn identity_test() -> Result<u64, &'static str> {
    fn check(me: *mut Thread) {
        if CurrentThread::current().ptr() != me || irql::current() != irql::PASSIVE_LEVEL {
            WRONG.fetch_add(1, Ordering::Relaxed);
        }
        // At DISPATCH_LEVEL the thread cannot move: what the
        // per-processor register leads to must be this processor's.
        let old = irql::current();
        irql::at(irql::DISPATCH_LEVEL, || {
            let here = arch::hardware_processor();
            if old != irql::PASSIVE_LEVEL
                || platform_number(here) != Some(pcr::current_processor())
                || arch::percpu_of(pcr::current_processor() as usize)
                    .is_none_or(|p| !core::ptr::eq(p, arch::percpu()))
            {
                WRONG.fetch_add(1, Ordering::Relaxed);
            }
        });
    }
    /// The processor number firmware's list gives hardware id `id`.
    fn platform_number(id: u64) -> Option<u32> {
        crate::hal::platform::get()
            .cpus()
            .iter()
            .position(|cpu| cpu.hw_id == id)
            .map(|n| n as u32)
    }
    fn spinner(_: usize) {
        let me = CurrentThread::current().ptr();
        let mut checks = 0u64;
        let until = crate::kcore::time::interrupt_time() + 6_000_000;
        while crate::kcore::time::interrupt_time() < until {
            for _ in 0..500 {
                check(me);
                checks += 1;
            }
        }
        SPINS[0].fetch_add(checks, Ordering::Relaxed);
    }
    fn sleeper(_: usize) {
        let me = CurrentThread::current().ptr();
        let until = crate::kcore::time::interrupt_time() + 6_000_000;
        while crate::kcore::time::interrupt_time() < until {
            // SAFETY: no object is involved.
            unsafe { crate::kcore::wait::wait(None, Some(-10_000)) };
            for _ in 0..2000 {
                check(me);
            }
        }
    }
    let before = count();
    let processors = crate::kcore::smp::active_processor_count(0) as usize;
    WRONG.store(0, Ordering::Relaxed);
    SPINS[0].store(0, Ordering::Relaxed);
    for _ in 0..processors + 1 {
        create(spinner, 0, NORMAL_PRIORITY, ANYWHERE)?;
        create(sleeper, 0, NORMAL_PRIORITY, ANYWHERE)?;
    }
    // Asleep between looks: the threads are as many as two to a
    // processor, and this one would take a turn from them.
    while count() != before {
        // SAFETY: no object is involved.
        unsafe { crate::kcore::wait::wait(None, Some(-100_000)) };
    }
    if WRONG.load(Ordering::Relaxed) != 0 {
        return Err("a thread saw another's identity, a wrong IRQL, or another processor's state");
    }
    Ok(SPINS[0].load(Ordering::Relaxed))
}
