//! Interprocessor interrupts: have other processors run a routine.
//!
//! One call is in progress at a time. The caller names the routine and
//! the processors, interrupts them, runs the routine itself if it is
//! among them, and waits until every one has finished. The routine runs
//! at the interprocessor-interrupt IRQL on each.
//!
//! A processor waiting for its turn to make a call still answers the
//! call in progress: the lock that serialises calls is held at
//! `DISPATCH_LEVEL`, below the interrupt. A processor that does not
//! answer within the timeout is stuck with interrupts off, and the
//! system stops.

use super::{Rank, SpinLock, irql, pcr, seh, smp, time};
use crate::arch;
use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use nk_kcore::topology::CpuSet;
use nk_ntabi::ke::{KIPI_BROADCAST_WORKER, MAXIMUM_GROUPS};

/// What a call runs on each processor.
pub(crate) type Routine = fn(argument: usize);

/// Witness token held while broadcasting an interprocessor call; serializes
/// writes to [`ROUTINE`], [`ARGUMENT`], and [`PENDING`].
struct IpiCaller;

/// Serialises calls.
static CALL: SpinLock<IpiCaller> = SpinLock::new(Rank::Ipi, IpiCaller);
// ATOMIC(protocol(IPI and Cross-CPU Barriers)): IPI target routine published before setting PENDING bits
static ROUTINE: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());
// ATOMIC(protocol(IPI and Cross-CPU Barriers)): IPI target argument published before setting PENDING bits
static ARGUMENT: AtomicUsize = AtomicUsize::new(0);
/// Bit `n % 64` in word `n / 64`: flat processor `n` has yet to run the routine.
// ATOMIC(protocol(IPI and Cross-CPU Barriers)): per-CPU pending IPI bitmask synchronized Release/Acquire
static PENDING: [AtomicU64; MAXIMUM_GROUPS] = [const { AtomicU64::new(0) }; MAXIMUM_GROUPS];

/// How long a processor gets to answer, in 100 ns units.
const TIMEOUT: u64 = 5 * 10_000_000;

fn interrupt(_: u32) {
    let me = pcr::current_processor() as usize;
    let word = me / 64;
    let bit = 1u64 << (me % 64);
    let Some(slot) = PENDING.get(word) else {
        return;
    };
    if slot.load(Ordering::Acquire) & bit == 0 {
        return;
    }
    let routine = ROUTINE.load(Ordering::Acquire);
    // SAFETY: the only values stored are `unsafe fn(usize)` routines, and one
    // is stored with `ARGUMENT` before any bit of `PENDING` is set.
    let routine: unsafe fn(usize) = unsafe { core::mem::transmute(routine) };
    // SAFETY: `CALL` keeps `ARGUMENT` valid until this CPU clears its `PENDING` bit.
    unsafe { routine(ARGUMENT.load(Ordering::Acquire)) };
    slot.fetch_and(!bit, Ordering::Release);
}

/// Take the interprocessor interrupt. Before any other processor starts.
pub(crate) fn init() {
    let (vector, level) = arch::IPI;
    super::interrupt::register(vector, level, interrupt);
}

impl IpiCaller {
    /// # Safety
    /// `routine(argument)` must be safe to execute concurrently on every target
    /// processor at `IPI_LEVEL` until this method returns.
    unsafe fn run(&mut self, processors: CpuSet, routine: unsafe fn(usize), argument: usize) {
        let me = pcr::current_processor() as usize;
        let others = processors.intersection(smp::online_set()).without(me);
        ROUTINE.store(routine as *mut (), Ordering::Release);
        ARGUMENT.store(argument, Ordering::Release);
        for (dst, &w) in PENDING.iter().zip(others.words()) {
            dst.store(w, Ordering::Release);
        }
        for number in others.iter() {
            arch::ipi_send(number);
        }
        if processors.contains(me) {
            // SAFETY: caller guarantees `routine(argument)` is sound at `IPI_LEVEL`.
            irql::at(arch::IPI.1, || unsafe { routine(argument) });
        }
        if others.is_empty() {
            return;
        }
        let deadline = time::interrupt_time() + TIMEOUT;
        loop {
            let mut first_pending = None;
            for (word_idx, slot) in PENDING.iter().enumerate() {
                let pending = slot.load(Ordering::Acquire);
                if pending != 0 {
                    first_pending = Some(word_idx * 64 + pending.trailing_zeros() as usize);
                    break;
                }
            }
            let Some(stuck_cpu) = first_pending else {
                return;
            };
            if time::interrupt_time() > deadline {
                crate::debug::bugcheck(format_args!(
                    "processor {stuck_cpu} did not answer an interprocessor interrupt",
                ));
            }
            core::hint::spin_loop();
        }
    }
}

/// Run `routine(argument)` on each running processor in `processors`,
/// this one included if it is named, and return when all have finished.
pub(crate) fn call(processors: CpuSet, routine: Routine, argument: usize) {
    // SAFETY: `routine` is a safe `fn(usize)`.
    unsafe { CALL.lock().run(processors, routine, argument) };
}

/// Run `routine(data)` on each running processor in `processors`, borrowing
/// `data: &T` cleanly across the synchronous IPI barrier until all targets finish.
pub(crate) fn call_ref<T: Sync>(processors: CpuSet, data: &T, routine: fn(&T)) {
    struct RefCall<'a, T> {
        data: &'a T,
        routine: fn(&T),
    }
    /// # Safety
    /// `ctx` points to a live `RefCall<'_, T>` on the caller's stack for the
    /// duration of `IpiCaller::run`.
    unsafe fn invoke<T: Sync>(ctx: usize) {
        // SAFETY: `IpiCaller::run` does not return until every target CPU has
        // finished executing `invoke`.
        let call = unsafe { &*(ctx as *const RefCall<'_, T>) };
        (call.routine)(call.data);
    }
    let packet = RefCall { data, routine };
    // SAFETY: `packet` stays live on this stack frame until `IpiCaller::run` returns.
    unsafe {
        CALL.lock()
            .run(processors, invoke::<T>, core::ptr::from_ref(&packet).addr())
    };
}

/// Run `routine(argument)` on every running processor.
// Called from arch/x86_64 TLB/cache broadcast and selftests; unused on aarch64 OS builds.
#[allow(dead_code)]
pub(crate) fn call_all(routine: Routine, argument: usize) {
    call(smp::online_set(), routine, argument);
}

#[cfg(feature = "selftest")]
/// Run `routine(argument)` on processor `number`.
pub(crate) fn call_on(number: usize, routine: Routine, argument: usize) {
    call(CpuSet::single(number), routine, argument);
}

/// One `KeIpiGenericCall`: the driver's function and where the
/// processors stand.
struct Broadcast {
    function: KIPI_BROADCAST_WORKER,
    context: usize,
    /// The processor that made the call.
    caller: u32,
    /// The processors that have yet to arrive, the caller among them;
    /// the caller, the last one left, sets it to zero, which lets all
    /// of them go.
    // ATOMIC(protocol(IPI and Cross-CPU Barriers)): synchronous IPI barrier countdown across target CPUs
    waiting: AtomicU32,
    /// What the function returned on the caller's processor.
    // ATOMIC(protocol(IPI and Cross-CPU Barriers)): KeIpiGenericCall return value from caller CPU
    result: AtomicUsize,
}

/// A processor's part in a `KeIpiGenericCall`: wait until every
/// processor is here, then run the driver's function.
fn broadcast(packet: &Broadcast) {
    let caller = pcr::current_processor() == packet.caller;
    if caller {
        let deadline = time::interrupt_time() + TIMEOUT;
        while packet.waiting.load(Ordering::Acquire) != 1 {
            if time::interrupt_time() > deadline {
                crate::debug::bugcheck(format_args!(
                    "KeIpiGenericCall timed out waiting for {} remote processor(s) at IPI_LEVEL",
                    packet.waiting.load(Ordering::Acquire).saturating_sub(1)
                ));
            }
            core::hint::spin_loop();
        }
        packet.waiting.store(0, Ordering::Release);
    } else {
        packet.waiting.fetch_sub(1, Ordering::AcqRel);
        while packet.waiting.load(Ordering::Acquire) != 0 {
            core::hint::spin_loop();
        }
    }
    // An exception the function lets out cannot be survived, here as
    // on Windows, which would be left holding its interprocessor lock.
    let guard = seh::Guard::Base(seh::Unhandled::KernelMode);
    // SAFETY: the driver's function, called as `KeIpiGenericCall`
    // promises: at the interprocessor IRQL, with its context.
    let result = unsafe {
        seh::call(
            packet.function as *const () as usize,
            [packet.context, 0, 0, 0],
            &guard,
        )
    };
    if caller {
        packet.result.store(result, Ordering::Release);
    }
}

/// [`KeIpiGenericCall`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keipigenericcall):
/// run `function(context)` on every processor at once, at the
/// interprocessor IRQL, and return what it returned on this one. As on
/// Windows no processor begins the function before every processor has
/// been interrupted and waits to begin it: while the function runs
/// anywhere, nothing else runs anywhere.
///
/// For callers at or below `DISPATCH_LEVEL`.
///
/// # Safety
/// `function` may be called with `context` on every processor.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn KeIpiGenericCall(
    function: KIPI_BROADCAST_WORKER,
    context: usize,
) -> usize {
    let old = irql::current();
    if old > irql::DISPATCH_LEVEL {
        crate::debug::bugcheck(format_args!(
            "0x0000000A IRQL_NOT_LESS_OR_EQUAL: KeIpiGenericCall at IRQL {old}"
        ));
    }
    // On one processor from here to the end of the call. Snapshot the online
    // set once so `waiting` and `call_ref`'s target set agree.
    irql::at(irql::DISPATCH_LEVEL, || {
        let online = smp::online_set();
        let packet = Broadcast {
            function,
            context,
            caller: pcr::current_processor(),
            waiting: AtomicU32::new(online.count()),
            result: AtomicUsize::new(0),
        };
        call_ref(online, &packet, broadcast);
        packet.result.load(Ordering::Acquire)
    })
}

// ---- tests --------------------------------------------------------------

#[cfg(feature = "selftest")]
mod embedded_tests {
    use super::*;

    const CPUS: usize = crate::hal::platform::MAX_CPUS;
    /// What each processor recorded, by its own number.
    static SLOT: [AtomicU64; CPUS] = [const { AtomicU64::new(0) }; CPUS];
    /// How often each processor ran a test routine.
    static RUNS: [AtomicU64; CPUS] = [const { AtomicU64::new(0) }; CPUS];
    /// Count of invocations that ran at the wrong IRQL.
    static WRONG_IRQL: AtomicU64 = AtomicU64::new(0);

    fn me() -> usize {
        pcr::current_processor() as usize
    }

    fn reset() {
        for (slot, runs) in SLOT.iter().zip(&RUNS) {
            slot.store(0, Ordering::Relaxed);
            runs.store(0, Ordering::Relaxed);
        }
        WRONG_IRQL.store(0, Ordering::Relaxed);
    }

    fn count(_: usize) {
        RUNS[me()].fetch_add(1, Ordering::Relaxed);
        if irql::current() != arch::IPI.1 {
            WRONG_IRQL.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn record_pcr(_: usize) {
        count(0);
        SLOT[me()].store(arch::pcr() as u64, Ordering::Relaxed);
    }

    fn record_counter(_: usize) {
        SLOT[me()].store(arch::counter(), Ordering::Relaxed);
    }

    fn read_page(va: usize) {
        // SAFETY: the test keeps a readable page mapped at `va` for the
        // length of the call.
        SLOT[me()].store(
            unsafe { (va as *const u64).read_volatile() },
            Ordering::Relaxed,
        );
    }

    /// A call to all reaches every processor once, at the interprocessor
    /// IRQL, and each finds its own PCR with its own number in it. Returns
    /// the number of processors.
    pub(crate) fn each_test() -> Result<usize, &'static str> {
        let cpus = smp::online_count();
        reset();
        call_all(record_pcr, 0);
        for n in 0..cpus {
            if RUNS[n].load(Ordering::Relaxed) != 1 {
                return Err("a call to all did not run exactly once on each processor");
            }
            let pcr = SLOT[n].load(Ordering::Relaxed);
            if pcr == 0 || (0..n).any(|m| SLOT[m].load(Ordering::Relaxed) == pcr) {
                return Err("two processors share a PCR");
            }
        }
        if RUNS[cpus..].iter().any(|r| r.load(Ordering::Relaxed) != 0) {
            return Err("a processor reported a number firmware did not list");
        }
        if WRONG_IRQL.load(Ordering::Relaxed) != 0 {
            return Err("the routine did not run at the interprocessor IRQL");
        }
        Ok(cpus)
    }

    /// Many calls, each to one processor: every one arrives, none twice,
    /// none elsewhere. Returns the calls made.
    pub(crate) fn count_test() -> Result<u64, &'static str> {
        const ROUNDS: u64 = 500;
        let cpus = smp::online_count();
        reset();
        for round in 0..ROUNDS * cpus as u64 {
            call_on(crate::rt::usize_from_u64(round) % cpus, count, 0);
        }
        if RUNS[..cpus]
            .iter()
            .any(|r| r.load(Ordering::Relaxed) != ROUNDS)
        {
            return Err("calls to single processors were lost, repeated or misdirected");
        }
        if WRONG_IRQL.load(Ordering::Relaxed) != 0 {
            return Err("the routine did not run at the interprocessor IRQL");
        }
        Ok(ROUNDS * cpus as u64)
    }

    /// The time counter, read on each processor in turn, never runs
    /// backwards from one to the next. Returns the readings taken.
    pub(crate) fn counter_test() -> Result<u64, &'static str> {
        let cpus = smp::online_count();
        let mut last = arch::counter();
        for round in 0..200 * cpus {
            let n = round % cpus;
            call_on(n, record_counter, 0);
            let now = SLOT[n].load(Ordering::Relaxed);
            if now < last {
                return Err("the time counter of one processor is behind another's");
            }
            last = now;
        }
        Ok(200 * cpus as u64)
    }

    /// After a page is unmapped and another mapped in its place, no
    /// processor still sees the old one. Returns the processors checked.
    pub(crate) fn tlb_test() -> Result<usize, &'static str> {
        use crate::memory::{self, map};
        use nk_memory::pt::Prot;
        const OLD: u64 = 0x1111_1111_1111_1111;
        const NEW: u64 = 0x2222_2222_2222_2222;
        let cpus = smp::online_count();
        let frames = memory::OwnedFrames::alloc(2).ok_or("no frames")?;
        let first_frame = memory::phys_to_virt(frames.pa()).cast::<u64>();
        // SAFETY: first fresh frame in the direct map, uniquely owned by this test.
        unsafe { first_frame.write(OLD) };
        let second_frame = memory::phys_to_virt(frames.pa().saturating_add(4096)).cast::<u64>();
        // SAFETY: second fresh frame in the direct map, uniquely owned by this test.
        unsafe { second_frame.write(NEW) };
        let mut mapping = map::KernelMapping::reserve(1).ok_or("no address space")?;
        let va = mapping.va();
        let verdict = (|| {
            mapping
                .map_page(0, frames.pa(), Prot::RO)
                .map_err(|_| "map failed")?;
            // Every processor now holds the translation.
            reset();
            call_all(read_page, crate::rt::usize_from_u64(va));
            if SLOT[..cpus]
                .iter()
                .any(|s| s.load(Ordering::Relaxed) != OLD)
            {
                return Err("a processor did not read the page first mapped");
            }
            // SAFETY: the test's own page; the other processors only read it
            // when asked, and are not asked meanwhile.
            drop(unsafe { map::KernelMapping::from_raw(va, 1, false) });
            mapping
                .map_page(0, frames.pa().saturating_add(4096), Prot::RO)
                .map_err(|_| "remap failed")?;
            call_all(read_page, crate::rt::usize_from_u64(va));
            if SLOT[..cpus]
                .iter()
                .any(|s| s.load(Ordering::Relaxed) != NEW)
            {
                return Err("a processor still sees a page that was unmapped");
            }
            Ok(())
        })();
        drop(mapping);
        drop(frames);
        verdict.map(|()| cpus)
    }

    /// Set by the thread that keeps a processor from answering: it is at
    /// the interprocessor IRQL; then, it has come down again.
    static HOLDING: AtomicU32 = AtomicU32::new(0);
    static HELD_LONG_ENOUGH: AtomicU32 = AtomicU32::new(0);
    /// Processors that began the broadcast function while the held
    /// processor had not been interrupted.
    static EARLY: AtomicU32 = AtomicU32::new(0);

    /// The function `generic_call_test` broadcasts.
    ///
    /// # Safety
    /// Called by `KeIpiGenericCall`; the context is a number.
    unsafe extern "C" fn together(context: usize) -> usize {
        if HOLDING.load(Ordering::Acquire) != 0 && HELD_LONG_ENOUGH.load(Ordering::Acquire) == 0 {
            EARLY.fetch_add(1, Ordering::Relaxed);
        }
        count(0);
        SLOT[me()].store(context as u64, Ordering::Relaxed);
        me() + 100
    }

    /// `KeIpiGenericCall` runs the function once on every processor, at
    /// the interprocessor IRQL, with its context; returns what it returned
    /// on the caller's; and begins it nowhere before every processor has
    /// been interrupted: one that holds the interrupt off holds all of
    /// them. Returns the processors.
    pub(crate) fn generic_call_test() -> Result<usize, &'static str> {
        use super::super::thread;
        fn hold(_: usize) {
            let old = irql::raise(arch::IPI.1);
            HOLDING.store(1, Ordering::Release);
            // Long after a call that did not wait for this processor would
            // have begun on the others, bounded in real time so 68-vCPU TCG
            // never outlives `TIMEOUT`.
            time::stall(20_000);
            HELD_LONG_ENOUGH.store(1, Ordering::Release);
            irql::lower(old);
        }
        let cpus = smp::online_count();
        reset();
        EARLY.store(0, Ordering::Relaxed);
        HOLDING.store(0, Ordering::Relaxed);
        HELD_LONG_ENOUGH.store(0, Ordering::Relaxed);
        let old = irql::raise(irql::DISPATCH_LEVEL);
        let here = me();
        // SAFETY: the function takes any context.
        let returned = unsafe { KeIpiGenericCall(together, 0x5151) };
        irql::lower(old);
        if returned != here + 100 {
            return Err("KeIpiGenericCall did not return what the function returned here");
        }
        for n in 0..cpus {
            if RUNS[n].load(Ordering::Relaxed) != 1 || SLOT[n].load(Ordering::Relaxed) != 0x5151 {
                return Err("the function did not run once on each processor with its context");
            }
        }
        if WRONG_IRQL.load(Ordering::Relaxed) != 0 {
            return Err("the function did not run at the interprocessor IRQL");
        }
        if cpus > 1 {
            let threads = thread::count();
            let other = (0..cpus).find(|&n| n != here).unwrap_or(0);
            thread::create_on_cpu(hold, 0, thread::NORMAL_PRIORITY, other)?;
            while HOLDING.load(Ordering::Acquire) == 0 {
                thread::yield_now();
            }
            // SAFETY: as above.
            unsafe { KeIpiGenericCall(together, 0) };
            thread::settle(threads);
            if EARLY.load(Ordering::Relaxed) != 0 {
                return Err("the function began before every processor had been interrupted");
            }
        }
        if irql::current() != irql::PASSIVE_LEVEL {
            return Err("the IRQL did not come back down");
        }
        Ok(cpus)
    }

    /// Interrupts whose handler sends an interprocessor interrupt to another
    /// processor arrive while this processor sends interprocessor interrupts
    /// to its target. On controllers whose interrupt command register is
    /// written in two halves (xAPIC), an interrupt between the writes would
    /// clobber the destination and deliver the interrupt to the wrong
    /// processor. Returns how many interrupts were sent under fire.
    pub(crate) fn interrupted_test() -> Result<u64, &'static str> {
        use super::super::{interrupt, thread};
        use core::sync::atomic::AtomicBool;

        static READY: AtomicBool = AtomicBool::new(false);
        static FLOODING: AtomicBool = AtomicBool::new(false);
        static DISTRACTOR: AtomicUsize = AtomicUsize::new(0);
        static TARGET: AtomicUsize = AtomicUsize::new(1);
        static HANDLED: AtomicU64 = AtomicU64::new(0);
        static SENT: AtomicU64 = AtomicU64::new(0);
        static MISDIRECTED: AtomicU64 = AtomicU64::new(0);

        fn distract(_: u32) {
            arch::interrupt_processor(DISTRACTOR.load(Ordering::Relaxed), arch::TEST_STRAY.0);
            HANDLED.fetch_add(1, Ordering::Release);
        }

        fn check_target(_: u32) {
            if me() != TARGET.load(Ordering::Relaxed) {
                MISDIRECTED.fetch_add(1, Ordering::Relaxed);
            }
        }

        fn check_distractor(_: u32) {
            if me() != DISTRACTOR.load(Ordering::Relaxed) {
                MISDIRECTED.fetch_add(1, Ordering::Relaxed);
            }
        }

        fn flood(sender: usize) {
            READY.store(true, Ordering::Release);
            let mut sent = 0u64;
            while FLOODING.load(Ordering::Acquire) {
                arch::interrupt_processor(sender, arch::TEST_LOW.0);
                sent += 1;
                let mut patience = 10_000;
                while HANDLED.load(Ordering::Acquire) < sent
                    && FLOODING.load(Ordering::Acquire)
                    && patience > 0
                {
                    core::hint::spin_loop();
                    patience -= 1;
                }
            }
        }

        fn send(_: usize) {
            while !READY.load(Ordering::Acquire) {
                thread::yield_now();
            }
            let target = TARGET.load(Ordering::Relaxed);
            let deadline = time::interrupt_time() + 3_000_000;
            let mut sent = 0u64;
            while sent < 200_000 && MISDIRECTED.load(Ordering::Relaxed) == 0 {
                arch::interrupt_processor(target, arch::TEST_HIGH.0);
                sent += 1;
                if sent & 0x3F == 0
                    && time::interrupt_time() > deadline
                    && HANDLED.load(Ordering::Acquire) > 0
                {
                    break;
                }
            }
            SENT.store(sent, Ordering::Release);
            FLOODING.store(false, Ordering::Release);
        }

        let cpus = smp::online_count();
        let (low, low_level) = arch::TEST_LOW;
        let (high, high_level) = arch::TEST_HIGH;
        let (stray, stray_level) = arch::TEST_STRAY;
        HANDLED.store(0, Ordering::Relaxed);
        SENT.store(0, Ordering::Relaxed);
        MISDIRECTED.store(0, Ordering::Relaxed);
        if cpus < 2 {
            interrupt::register(low, low_level, |_| {
                arch::self_interrupt(arch::TEST_HIGH.0);
                HANDLED.fetch_add(1, Ordering::Release);
            });
            interrupt::register(high, high_level, |_| {});
            for _ in 0..64 {
                arch::self_interrupt(low);
                call_on(0, count, 0);
            }
            time::stall(1_000);
            interrupt::unregister(low);
            interrupt::unregister(high);
            if HANDLED.load(Ordering::Acquire) == 0 {
                return Err("no interrupt arrived during the call loop");
            }
            return Ok(64);
        }

        let sender = 0usize;
        let target = 1usize;
        let flooder = cpus - 1;
        let distractor = if cpus >= 3 { flooder } else { sender };
        TARGET.store(target, Ordering::Relaxed);
        DISTRACTOR.store(distractor, Ordering::Relaxed);
        READY.store(false, Ordering::Relaxed);
        FLOODING.store(true, Ordering::Release);

        interrupt::register(low, low_level, distract);
        interrupt::register(high, high_level, check_target);
        interrupt::register(stray, stray_level, check_distractor);

        let threads = thread::count();
        let started = thread::create_on_cpu(flood, sender, thread::NORMAL_PRIORITY, flooder)
            .and_then(|_| thread::create_on_cpu(send, 0, thread::NORMAL_PRIORITY, sender));
        if started.is_err() {
            FLOODING.store(false, Ordering::Release);
            READY.store(true, Ordering::Release);
        }
        thread::settle(threads);
        // Let any last interrupt the flooder or sender fired drain before unregistering.
        time::stall(5_000);
        interrupt::unregister(low);
        interrupt::unregister(high);
        interrupt::unregister(stray);

        started?;
        if MISDIRECTED.load(Ordering::Acquire) != 0 {
            return Err("an interprocessor interrupt arrived on the wrong processor");
        }
        let sent = SENT.load(Ordering::Acquire);
        let handled = HANDLED.load(Ordering::Acquire);
        if sent == 0 || handled == 0 {
            return Err("no interprocessor interrupt ran under interrupts");
        }
        if irql::current() != irql::PASSIVE_LEVEL {
            return Err("the IRQL did not come back down");
        }
        Ok(sent)
    }

    /// Processor 1 takes an interprocessor call and never returns from it,
    /// interrupts off. The caller must give up and stop the system.
    pub(crate) fn stuck_test() {
        fn stick(_: usize) {
            arch::disable_interrupts();
            loop {
                core::hint::spin_loop();
            }
        }
        call_on(1, stick, 0);
    }
}
#[cfg(feature = "selftest")]
pub(crate) use embedded_tests::*;
