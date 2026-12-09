//! Deferred procedure calls.
//!
//! A DPC is work a driver wants done soon, at `DISPATCH_LEVEL`, usually
//! on behalf of an interrupt handler that must not do it itself. Each
//! processor has a queue. Queueing a DPC puts it on the queue of its
//! target processor (`KeSetTargetProcessorDpcEx`), or of the processor
//! that queued it if it has none, and has that processor interrupted at
//! `DISPATCH_LEVEL`; the interrupt arrives there as soon as the IRQL is
//! below that, however the IRQL came down (code built with the WDK
//! lowers it in line on x86-64, without a call), and its handler runs
//! the queue.
//!
//! The driver owns the `KDPC`. NK reads and writes its fields through the
//! driver's pointer, under the queue's lock, and keeps no reference to
//! it. `DpcData` holds the address of the queue the DPC is on, and is
//! null when it is on none: that is the test for "already queued".
//!
//! DPC routines run on a stack of their processor's, as on Windows, not
//! on the stack of whatever the interrupt found running. Only the routines
//! do: the interrupt arrives and ends on the interrupted thread's stack,
//! which is where a thread switch at its end must be made.
//!
//! A DPC that runs longer than Windows allows stops the system, as it
//! does there; the clock tick checks.

#![allow(non_snake_case)]

use super::seh::{self, DriverCall, DriverFn, Guard, Unhandled};
use super::{Rank, SpinLock, interrupt, irql, time};
use crate::arch;
use crate::memory::stack::{self, StackBounds};
use alloc::boxed::Box;
use core::ffi::c_void;
use core::mem::{MaybeUninit, offset_of};
use core::sync::atomic::{AtomicPtr, AtomicU16, AtomicU32, AtomicU64, Ordering};
use nk_bootinfo::BootInfo;
use nk_kcore::{DPC_TIME_LIMIT_TICKS, Fifo, Link, TIME_INCREMENT, topology};
use nk_ntabi::ke::{
    DPC_OBJECT, HIGH_IMPORTANCE, KDEFERRED_ROUTINE, KDPC, MEDIUM_IMPORTANCE, PROCESSOR_NUMBER,
};
use nk_ntabi::status::{NTSTATUS, STATUS_INVALID_PARAMETER, STATUS_SUCCESS};

/// One processor's queue of DPCs. Queued from any IRQL, so its lock is
/// held at `HIGH_LEVEL`.
pub(crate) struct Queue {
    list: SpinLock<Fifo>,
    /// Lowest address of the stack the routines run on. Set once, before
    /// the processor can take the DPC interrupt, and kept for good.
    stack: nk_kcore::BootOnce<u64>,
}

impl Queue {
    pub(crate) const fn new() -> Self {
        Self {
            list: SpinLock::new(Rank::DpcQueue, Fifo::new()),
            stack: nk_kcore::BootOnce::new(),
        }
    }

    /// The stack this processor's DPC routines run on.
    pub(crate) fn stack(&self) -> StackBounds {
        let base = self.stack.try_get().copied().unwrap_or(0);
        StackBounds {
            base,
            top: base + nk_bootinfo::KERNEL_STACK_SIZE,
        }
    }
}

/// Give processor `number` the stack its DPC routines run on. Once for
/// each processor, before it can take the DPC interrupt.
pub(crate) fn prepare_cpu(number: usize) -> Result<(), &'static str> {
    let queue = arch::percpu_of(number)
        .ok_or("a processor without state cannot have a DPC stack")?
        .dpcs();
    let stack = stack::alloc()
        .ok_or("no memory for a processor's DPC stack")?
        .leak();
    queue.stack.init(stack.base);
    Ok(())
}

/// How long one DPC may run, in 100 ns units.
// ATOMIC(stat): configurable DPC watchdog time limit
static TIME_LIMIT: AtomicU64 = AtomicU64::new(DPC_TIME_LIMIT_TICKS * TIME_INCREMENT);

/// The link inside a driver's DPC.
macro_rules! link_of {
    ($dpc:expr) => {{
        let dpc: *mut KDPC = $dpc;
        dpc.wrapping_byte_add(offset_of!(KDPC, DpcListEntry))
            .cast::<Link>()
    }};
}

/// The word that says which queue a DPC is on.
///
/// # Safety
/// `dpc` points to a live `KDPC`.
unsafe fn queue_word<'a>(dpc: *mut KDPC) -> &'a AtomicPtr<c_void> {
    let slot = dpc
        .wrapping_byte_add(offset_of!(KDPC, DpcData))
        .cast::<AtomicPtr<c_void>>();
    // SAFETY: `dpc` points to a live `KDPC`; `DpcData` is an aligned `AtomicPtr<c_void>`.
    unsafe { &*slot }
}

/// Take the DPC interrupt, on the boot processor's DPC stack; read the
/// time limit from the command line (`dpc-limit=<ticks>`, for the test
/// that exceeds it).
pub(crate) fn init(info: &BootInfo) -> Result<(), &'static str> {
    if let Some(ticks) = info.option("dpc-limit").and_then(|v| v.parse::<u64>().ok()) {
        TIME_LIMIT.store(ticks * TIME_INCREMENT, Ordering::Relaxed);
    }
    prepare_cpu(super::pcr::current_processor() as usize)?;
    let (vector, level) = arch::DPC;
    interrupt::register(vector, level, run_queue);
    Ok(())
}

/// The DPC interrupt: run this processor's queue on its DPC stack.
///
/// The interrupt is not taken again while the queue runs: its IRQL is
/// `DISPATCH_LEVEL`, and so is the queue run's. The exception is a
/// routine that lowers the IRQL, a driver's bug that is reported when it
/// returns: the interrupt can then arrive inside it, with the stack in
/// use. Nothing is run then: the run in progress goes on until the queue
/// is empty.
fn run_queue(_: u32) {
    let queue = arch::percpu().dpcs();
    if super::percpu::PerCpu::dpc_running_since() != 0 {
        return;
    }
    // SAFETY: the stack is this processor's own and mapped for good; per
    // the above nothing else on this processor is on it, and a thread
    // switch while a routine runs stops the system (`thread::switch_to`).
    unsafe { arch::call_on_stack(queue.stack().top, drain, 0) };
}

/// Run the DPCs of this processor's queue until it is empty.
extern "C" fn drain(_: usize) {
    let queue = arch::percpu().dpcs();
    loop {
        let (dpc, routine, context, argument1, argument2);
        {
            let mut list = queue.list.lock();
            // SAFETY: a queued DPC stays valid until it has run or been
            // removed: that is the driver's side of the contract.
            let link = unsafe { list.pop() };
            if link.is_null() {
                return;
            }
            dpc = link
                .wrapping_byte_sub(offset_of!(KDPC, DpcListEntry))
                .cast::<KDPC>();
            let routine_slot = dpc
                .wrapping_byte_add(offset_of!(KDPC, DeferredRoutine))
                .cast::<DriverFn<KDEFERRED_ROUTINE>>();
            let context_slot = dpc
                .wrapping_byte_add(offset_of!(KDPC, DeferredContext))
                .cast::<*mut c_void>();
            let arg1_slot = dpc
                .wrapping_byte_add(offset_of!(KDPC, SystemArgument1))
                .cast::<*mut c_void>();
            let arg2_slot = dpc
                .wrapping_byte_add(offset_of!(KDPC, SystemArgument2))
                .cast::<*mut c_void>();
            // Read under the lock, before the DPC is marked free: from then on
            // the driver may queue it again with other arguments, or free it.
            // SAFETY: a queued DPC stays valid until it has run or been removed.
            routine = unsafe { routine_slot.read() };
            // SAFETY: a queued DPC stays valid until it has run or been removed.
            context = unsafe { context_slot.read() };
            // SAFETY: a queued DPC stays valid until it has run or been removed.
            argument1 = unsafe { arg1_slot.read() };
            // SAFETY: a queued DPC stays valid until it has run or been removed.
            argument2 = unsafe { arg2_slot.read() };
            // SAFETY: a queued DPC stays valid until marked free here under the queue lock.
            let word = unsafe { queue_word(dpc) };
            word.store(core::ptr::null_mut(), Ordering::Release);
        }
        if routine.is_none() {
            crate::debug::verify(format_args!("a DPC with no routine was queued"));
            continue;
        }
        super::percpu::PerCpu::set_dpc_running_since(time::interrupt_time().max(1));
        // SAFETY: calling the routine the driver registered, at
        // DISPATCH_LEVEL, with the arguments it queued. An exception
        // it lets out is unhandled: the search for a handler ends
        // here, and does not go on into whatever this processor was
        // doing when the queue was run.
        let _ = unsafe {
            routine.call(
                (dpc, context, argument1, argument2),
                &Guard::Base(Unhandled::KernelMode),
            )
        };
        super::percpu::PerCpu::set_dpc_running_since(0);
        let level = irql::current();
        if level != irql::DISPATCH_LEVEL {
            crate::debug::verify(format_args!("a DPC routine returned at IRQL {level}"));
            // SAFETY: DPC runner ensures `DISPATCH_LEVEL` before next DPC.
            unsafe { arch::set_irql(irql::DISPATCH_LEVEL) };
        }
    }
}

/// Whether a DPC routine is running on this processor.
pub(crate) fn running() -> bool {
    super::percpu::PerCpu::dpc_running_since() != 0
}

/// [`KeIsExecutingDpc`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keisexecutingdpc):
/// `TRUE` if the current processor is executing a DPC routine.
pub(crate) extern "C" fn KeIsExecutingDpc() -> u32 {
    u32::from(running())
}

/// [`KeShouldYieldProcessor`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keshouldyieldprocessor):
/// hint to a DPC whether it has consumed half its watchdog budget and
/// should yield control back to the dispatcher.
pub(crate) extern "C" fn KeShouldYieldProcessor() -> u32 {
    let since = super::percpu::PerCpu::dpc_running_since();
    let limit = TIME_LIMIT.load(Ordering::Relaxed);
    u32::from(since != 0 && time::interrupt_time().saturating_sub(since) >= limit / 2)
}

/// Called from the clock tick: stop the system if the DPC running on
/// this processor has run too long.
pub(crate) fn watchdog() {
    let since = super::percpu::PerCpu::dpc_running_since();
    let limit = TIME_LIMIT.load(Ordering::Relaxed);
    if since != 0 && time::interrupt_time().saturating_sub(since) > limit {
        crate::debug::bugcheck(format_args!(
            "0x00000133 DPC_WATCHDOG_VIOLATION: one DPC ran for more than {} ticks",
            limit / TIME_INCREMENT
        ));
    }
}

/// Initialize `dpc` as an ordinary `KDPC` with `deferred_routine` and
/// `deferred_context`.
///
/// # Safety
/// `dpc` points to writable storage for a `KDPC`.
pub(crate) unsafe fn initialize(
    dpc: *mut KDPC,
    deferred_routine: Option<KDEFERRED_ROUTINE>,
    deferred_context: *mut c_void,
) {
    // SAFETY: caller guarantees `dpc` points to writable `KDPC` storage.
    unsafe {
        dpc.write(KDPC {
            Type: DPC_OBJECT,
            Importance: MEDIUM_IMPORTANCE,
            Number: AtomicU16::new(0),
            DpcListEntry: nk_ntabi::ke::SINGLE_LIST_ENTRY {
                Next: core::ptr::null_mut(),
            },
            ProcessorHistory: 0,
            DeferredRoutine: DriverFn::new(deferred_routine),
            DeferredContext: deferred_context,
            SystemArgument1: core::ptr::null_mut(),
            SystemArgument2: core::ptr::null_mut(),
            DpcData: AtomicPtr::new(core::ptr::null_mut()),
        });
    }
}

/// [`KeInitializeDpc`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keinitializedpc).
///
/// # Safety
/// `dpc` points to writable storage for a `KDPC`.
#[deprecated(note = "NT export shim; interior code must call `kcore::dpc::initialize`")]
pub(crate) unsafe extern "C" fn KeInitializeDpc(
    dpc: *mut KDPC,
    deferred_routine: Option<KDEFERRED_ROUTINE>,
    deferred_context: *mut c_void,
) {
    // SAFETY: per the contract.
    unsafe { initialize(dpc, deferred_routine, deferred_context) };
}

/// [`KeInitializeThreadedDpc`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keinitializethreadeddpc):
/// a DPC that Windows may run in a thread at `PASSIVE_LEVEL` and, with
/// threaded DPCs turned off, runs as an ordinary one. NK always runs it
/// as an ordinary DPC, at `DISPATCH_LEVEL`, which a threaded DPC's
/// routine must be written for.
///
/// # Safety
/// `dpc` points to writable storage for a `KDPC`.
pub(crate) unsafe extern "C" fn KeInitializeThreadedDpc(
    dpc: *mut KDPC,
    deferred_routine: Option<KDEFERRED_ROUTINE>,
    deferred_context: *mut c_void,
) {
    // SAFETY: caller guarantees `dpc` points to writable `KDPC` storage.
    unsafe { initialize(dpc, deferred_routine, deferred_context) };
    let type_slot = dpc.wrapping_byte_add(offset_of!(KDPC, Type)).cast::<u8>();
    // SAFETY: `dpc` points to the caller's writable `KDPC` storage just initialized above.
    unsafe { type_slot.write(nk_ntabi::ke::THREADED_DPC_OBJECT) };
}

/// Record `importance` in `dpc`.
pub(crate) fn set_importance(dpc: &mut KDPC, importance: u8) {
    dpc.Importance = importance;
}

/// [`KeSetImportanceDpc`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kesetimportancedpc):
/// record how soon the DPC is to run once queued, in the `KDPC`, where
/// Windows keeps it. A DPC of high importance is queued in front of
/// the others (`KeInsertQueueDpc`). The rest of what importance decides
/// on Windows is when the processor is interrupted to run its queue;
/// NK interrupts it at once for every DPC, which is as soon as Windows
/// runs any.
///
/// # Safety
/// `dpc` points to a `KDPC` set up by `KeInitializeDpc`.
#[deprecated(note = "NT export shim; interior code must call `kcore::dpc::set_importance`")]
pub(crate) unsafe extern "C" fn KeSetImportanceDpc(dpc: *mut KDPC, importance: u32) {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "KDPC_IMPORTANCE is a 0..=2 C enum stored in u8 KDPC.Importance"
    )]
    let importance = importance as u8;
    // SAFETY: per the contract.
    set_importance(unsafe { &mut *dpc }, importance);
}

/// Serializes concurrent `PASSIVE_LEVEL`/`APC_LEVEL` `KeGenericCallDpc`
/// broadcasts so two CPUs cannot both raise to `DISPATCH_LEVEL` and deadlock
/// waiting for each other's high-importance DPCs to run.
static GENERIC_CALL_LOCK: crate::executive::pushlock::PushLock<()> =
    crate::executive::pushlock::PushLock::ranked(
        crate::executive::pushlock::PassiveRank::GenericCallDpc,
        (),
    );

/// Serializes any `DISPATCH_LEVEL` `KeGenericCallDpc` caller against other
/// `KeGenericCallDpc` broadcasts without running callbacks at `IPI_LEVEL`
/// under `Rank::Ipi`. While waiting for this flag at `DISPATCH_LEVEL`,
/// the CPU drains its own DPC queue so another CPU's broadcast completes.
// ATOMIC(protocol(IPI and Cross-CPU Barriers)): active flag serializing KeGenericCallDpc across CPUs
static GENERIC_CALL_ACTIVE: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

fn drain_local_at_dispatch() {
    let queue = arch::percpu().dpcs();
    let prev = super::percpu::PerCpu::dpc_running_since();
    if prev == 0 {
        run_queue(0);
    } else {
        drain(core::ptr::from_ref(queue) as usize);
        super::percpu::PerCpu::set_dpc_running_since(prev);
    }
}

/// Shared synchronization barrier passed as `SystemArgument2` to
/// [`KeGenericCallDpc`] routines.
struct CallDpcSync {
    total: usize,
    // ATOMIC(protocol(IPI and Cross-CPU Barriers)): KeGenericCallDpc barrier arrival counter
    arrived: core::sync::atomic::AtomicUsize,
    // ATOMIC(protocol(IPI and Cross-CPU Barriers)): KeGenericCallDpc barrier generation counter
    generation: core::sync::atomic::AtomicUsize,
    // ATOMIC(protocol(IPI and Cross-CPU Barriers)): KeGenericCallDpc abort flag
    aborted: core::sync::atomic::AtomicBool,
}

/// Shared state for a single [`KeGenericCallDpc`] broadcast across all active
/// processors. Lives on the initiator's stack until every CPU has signaled
/// done AND returned from the driver routine.
struct GenericCallState {
    routine: DriverFn<KDEFERRED_ROUTINE>,
    context: *mut c_void,
    // ATOMIC(protocol(IPI and Cross-CPU Barriers)): KeGenericCallDpc completion countdown
    done: core::sync::atomic::AtomicUsize,
    // ATOMIC(protocol(IPI and Cross-CPU Barriers)): KeGenericCallDpc exit countdown
    exited: core::sync::atomic::AtomicUsize,
    sync: CallDpcSync,
}

/// RAII owner for a [`KeGenericCallDpc`] broadcast: keeps `state` and `dpcs`
/// pinned in `drop_on_unwind`'s slot until every remote CPU has exited, then
/// releases `GENERIC_CALL_ACTIVE`, lowers IRQL, and finally drops `_serial`.
struct GenericCallFrame<'a> {
    state: GenericCallState,
    dpcs: Box<[core::cell::UnsafeCell<MaybeUninit<KDPC>>]>,
    old_irql: core::cell::Cell<Option<u8>>,
    /// Declared after `state`/`dpcs`/`old_irql` so `Drop` releases
    /// `GENERIC_CALL_LOCK` only after IRQL has been lowered below DISPATCH.
    _serial: Option<crate::executive::pushlock::WriteGuard<'a, ()>>,
}

impl Drop for GenericCallFrame<'_> {
    fn drop(&mut self) {
        if let Some(old_irql) = self.old_irql.take() {
            // Unwind path (normal return already cleared `old_irql` after
            // waiting for `done == 0 && exited == 0`).
            self.state.sync.aborted.store(true, Ordering::Release);
            self.state.exited.fetch_sub(1, Ordering::AcqRel);
            while self.state.exited.load(Ordering::Acquire) != 0 {
                core::hint::spin_loop();
            }
            GENERIC_CALL_ACTIVE.store(false, Ordering::Release);
            irql::lower(old_irql);
        }
    }
}

/// Wrapper DPC routine run on remote CPUs for [`KeGenericCallDpc`].
///
/// # Safety
/// `context` points to a live [`GenericCallState`] pinned on the initiator's
/// stack until `exited` reaches 0.
unsafe extern "C" fn generic_call_trampoline(
    dpc: *mut KDPC,
    context: *mut c_void,
    _arg1: *mut c_void,
    _arg2: *mut c_void,
) {
    // SAFETY: per the contract.
    let state = unsafe { &*context.cast::<GenericCallState>() };
    // SAFETY: calling the driver's DPC routine at DISPATCH_LEVEL through SEH.
    unsafe {
        let _ = state.routine.call(
            (
                dpc,
                state.context,
                (&raw const state.done).cast_mut().cast(),
                (&raw const state.sync).cast_mut().cast(),
            ),
            &Guard::Nothing,
        );
    }
    state.exited.fetch_sub(1, Ordering::AcqRel);
}

/// [`KeGenericCallDpc`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kegenericcalldpc):
/// run `routine` concurrently at `DISPATCH_LEVEL` on every active processor
/// and wait until all processors call [`KeSignalCallDpcDone`].
///
/// # Safety
/// `routine` is a valid DPC routine that calls `KeSignalCallDpcDone` on its
/// `SystemArgument1`.
pub(crate) unsafe extern "C" fn KeGenericCallDpc(
    routine: Option<KDEFERRED_ROUTINE>,
    context: *mut c_void,
) {
    let Some(routine) = routine else {
        return;
    };
    let caller_irql = irql::current();
    if caller_irql > irql::DISPATCH_LEVEL {
        crate::debug::bugcheck(format_args!(
            "0x0000000A IRQL_NOT_LESS_OR_EQUAL: KeGenericCallDpc called at IRQL {caller_irql}"
        ));
    }
    let serial = (caller_irql < irql::DISPATCH_LEVEL).then(|| GENERIC_CALL_LOCK.lock());
    let online = super::smp::online_set();
    let active = online.count() as usize;
    let total = (super::smp::topology().total_cpus() as usize).max(active);
    let dpcs: Box<[core::cell::UnsafeCell<MaybeUninit<KDPC>>]> = (0..total)
        .map(|_| core::cell::UnsafeCell::new(MaybeUninit::<KDPC>::uninit()))
        .collect();
    let frame = GenericCallFrame {
        state: GenericCallState {
            routine: DriverFn::some(routine),
            context,
            done: core::sync::atomic::AtomicUsize::new(active),
            exited: core::sync::atomic::AtomicUsize::new(active),
            sync: CallDpcSync {
                total: active,
                arrived: core::sync::atomic::AtomicUsize::new(0),
                generation: core::sync::atomic::AtomicUsize::new(0),
                aborted: core::sync::atomic::AtomicBool::new(false),
            },
        },
        dpcs,
        old_irql: core::cell::Cell::new(None),
        _serial: serial,
    };
    seh::drop_on_unwind(frame, |frame| {
        let old_irql = irql::raise(irql::DISPATCH_LEVEL);
        while GENERIC_CALL_ACTIVE.swap(true, Ordering::Acquire) {
            drain_local_at_dispatch();
            core::hint::spin_loop();
        }
        frame.old_irql.set(Some(old_irql));
        let me = super::pcr::current_processor() as usize;
        for cpu in online.iter() {
            let dpc = frame.dpcs[cpu].get().cast::<KDPC>();
            if cpu == me {
                // SAFETY: `cpu < total`; uninit `KDPC` pinned in `frame.dpcs`.
                unsafe { initialize(dpc, Some(routine), context) };
            } else {
                // SAFETY: `cpu < total`; uninit `KDPC` pinned until `frame.state.exited == 0`.
                unsafe {
                    initialize(
                        dpc,
                        Some(generic_call_trampoline),
                        (&raw const frame.state).cast_mut().cast(),
                    );
                }
                // SAFETY: `dpc` was just initialized and is exclusively owned before queueing.
                set_importance(unsafe { &mut *dpc }, HIGH_IMPORTANCE);
                let cpu_index = u32::try_from(cpu).unwrap_or(u32::MAX);
                // SAFETY: `dpc` was just initialized and is not yet queued.
                let _ = unsafe { set_target_processor_index(dpc, cpu_index) };
                // SAFETY: `dpc` stays live until `frame.state.exited == 0`.
                let _ = unsafe { insert_queue(dpc, core::ptr::null_mut(), core::ptr::null_mut()) };
            }
        }
        let my_dpc = frame.dpcs[me].get().cast::<KDPC>();
        // SAFETY: local `KDPC` and `frame.state` stay pinned by `drop_on_unwind`
        // until `GenericCallFrame::drop` drains all remote CPUs.
        unsafe {
            seh::call(
                routine as *const () as usize,
                [
                    my_dpc.addr(),
                    context.addr(),
                    (&raw const frame.state.done).addr(),
                    (&raw const frame.state.sync).addr(),
                ],
                &Guard::Nothing,
            );
        }
        frame.state.exited.fetch_sub(1, Ordering::AcqRel);
        while frame.state.done.load(Ordering::Acquire) != 0
            || frame.state.exited.load(Ordering::Acquire) != 0
        {
            core::hint::spin_loop();
        }
        GENERIC_CALL_ACTIVE.store(false, Ordering::Release);
        frame.old_irql.set(None);
        irql::lower(old_irql);
    });
}

/// [`KeSignalCallDpcDone`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kesignalcalldpcdone):
/// signal that this processor's [`KeGenericCallDpc`] routine has finished.
///
/// # Safety
/// `system_argument1` is the `SystemArgument1` passed to a `KeGenericCallDpc`
/// routine.
pub(crate) unsafe extern "C" fn KeSignalCallDpcDone(system_argument1: *mut c_void) {
    if system_argument1.is_null() {
        return;
    }
    // SAFETY: per the contract, points to `GenericCallState::done`.
    unsafe { &*system_argument1.cast::<core::sync::atomic::AtomicUsize>() }
        .fetch_sub(1, Ordering::AcqRel);
}

/// [`KeSignalCallDpcSynchronize`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kesignalcalldpcsynchronize):
/// synchronize all processors participating in [`KeGenericCallDpc`]; returns
/// nonzero on exactly one processor (the last to arrive).
///
/// # Safety
/// `system_argument2` is the `SystemArgument2` passed to a `KeGenericCallDpc`
/// routine.
pub(crate) unsafe extern "C" fn KeSignalCallDpcSynchronize(system_argument2: *mut c_void) -> u32 {
    if system_argument2.is_null() {
        return 1;
    }
    // SAFETY: per the contract, points to `GenericCallState::sync`.
    let sync = unsafe { &*system_argument2.cast::<CallDpcSync>() };
    let epoch = sync.generation.load(Ordering::Acquire);
    let arrived = sync.arrived.fetch_add(1, Ordering::AcqRel) + 1;
    if arrived == sync.total {
        sync.arrived.store(0, Ordering::Release);
        sync.generation
            .store(epoch.wrapping_add(1), Ordering::Release);
        1
    } else {
        while sync.generation.load(Ordering::Acquire) == epoch
            && !sync.aborted.load(Ordering::Acquire)
        {
            core::hint::spin_loop();
        }
        0
    }
}

/// [`KeQueryDpcWatchdogInformation`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kequerydpcwatchdoginformation):
/// report this processor's DPC watchdog limits and remaining ticks.
///
/// # Safety
/// `info` is writable for a `KDPC_WATCHDOG_INFORMATION` structure.
pub(crate) unsafe extern "C" fn KeQueryDpcWatchdogInformation(
    info: *mut nk_ntabi::ke::KDPC_WATCHDOG_INFORMATION,
) -> NTSTATUS {
    if info.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let limit =
        u32::try_from(TIME_LIMIT.load(Ordering::Relaxed) / TIME_INCREMENT).unwrap_or(u32::MAX);
    let running = super::percpu::PerCpu::dpc_running_since();
    let elapsed = if running != 0 {
        u32::try_from(time::interrupt_time().saturating_sub(running) / TIME_INCREMENT)
            .unwrap_or(limit)
            .min(limit)
    } else {
        0
    };
    let remaining = limit.saturating_sub(elapsed);
    // SAFETY: checked non-null; per the contract.
    unsafe {
        info.write_unaligned(nk_ntabi::ke::KDPC_WATCHDOG_INFORMATION {
            DpcTimeLimit: limit,
            DpcTimeCount: remaining,
            DpcWatchdogLimit: limit,
            DpcWatchdogCount: remaining,
            Reserved: 0,
        });
    }
    STATUS_SUCCESS
}

/// Target `dpc` at processor `index` if valid and `dpc` is not currently queued.
///
/// # Safety
/// `dpc` points to a live initialized `KDPC`.
unsafe fn set_target_processor_index(dpc: *mut KDPC, index: u32) -> bool {
    let Some(target) = topology::dpc_number(index) else {
        return false;
    };
    // SAFETY: `dpc` points to a live initialized `KDPC`.
    if unsafe { queue_word(dpc) }.load(Ordering::Acquire).is_null() {
        let number_slot = dpc
            .wrapping_byte_add(offset_of!(KDPC, Number))
            .cast::<AtomicU16>();
        // SAFETY: `dpc` points to a live initialized `KDPC`; `Number` is an aligned `AtomicU16`.
        unsafe { &*number_slot }.store(target, Ordering::Release);
    }
    true
}

/// [`KeSetTargetProcessorDpc`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kesettargetprocessordpc):
/// have the DPC run on processor `number` in group 0.
///
/// # Safety
/// `dpc` points to a `KDPC` set up by `KeInitializeDpc`.
#[deprecated(
    note = "NT export shim; interior code must call `kcore::dpc::set_target_processor_index`"
)]
pub(crate) unsafe extern "C" fn KeSetTargetProcessorDpc(dpc: *mut KDPC, number: i8) {
    if number < 0 {
        return;
    }
    let index = super::smp::processor_index_from_number(PROCESSOR_NUMBER {
        Group: 0,
        Number: number.cast_unsigned(),
        Reserved: 0,
    });
    // SAFETY: `dpc` points to a live initialized `KDPC` per caller contract.
    let _ = unsafe { set_target_processor_index(dpc, index) };
}

/// [`KeSetTargetProcessorDpcEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kesettargetprocessordpcex):
/// have the DPC run on the processor `number` names, whichever
/// processor queues it. `STATUS_INVALID_PARAMETER` if it names none.
/// As on Windows, a DPC that is queued keeps the target it has, and the
/// call still succeeds.
///
/// # Safety
/// `dpc` points to a `KDPC` set up by `KeInitializeDpc`; `number` is
/// readable.
#[deprecated(
    note = "NT export shim; interior code must call `kcore::dpc::set_target_processor_index`"
)]
pub(crate) unsafe extern "C" fn KeSetTargetProcessorDpcEx(
    dpc: *mut KDPC,
    number: *const PROCESSOR_NUMBER,
) -> NTSTATUS {
    // SAFETY: per the contract.
    let proc_number = unsafe { number.read_unaligned() };
    let index = super::smp::processor_index_from_number(proc_number);
    // SAFETY: `dpc` points to a live initialized `KDPC` per caller contract.
    if unsafe { set_target_processor_index(dpc, index) } {
        STATUS_SUCCESS
    } else {
        STATUS_INVALID_PARAMETER
    }
}

/// Queue `dpc` on its target processor (or the current processor if untargeted)
/// and interrupt that processor to run it. Returns `false` if already queued.
///
/// # Safety
/// `dpc` points to an initialized `KDPC` that stays valid until it has run or
/// been removed.
pub(crate) unsafe fn insert_queue(
    dpc: *mut KDPC,
    system_argument1: *mut c_void,
    system_argument2: *mut c_void,
) -> bool {
    // Stay on one processor from choosing its queue to asking for its
    // interrupt (may already be above `DISPATCH_LEVEL` when called from an ISR).
    let _irql =
        (irql::current() < irql::DISPATCH_LEVEL).then(|| irql::raise_to(irql::DISPATCH_LEVEL));
    let here = super::pcr::current_processor();
    // SAFETY: caller guarantees `dpc` is an initialized `KDPC`.
    let number = unsafe { (*dpc).Number.load(Ordering::Acquire) };
    let target = topology::dpc_target(number).unwrap_or(here);
    let Some(queue) = arch::percpu_of(target as usize).map(|p| p.dpcs()) else {
        crate::debug::bugcheck(format_args!(
            "a DPC was queued for processor {target}, which is not running"
        ));
    };
    let queued = {
        let mut list = queue.list.lock();
        // SAFETY: caller guarantees `dpc` is an initialized `KDPC`.
        let free = unsafe { queue_word(dpc) }
            .compare_exchange(
                core::ptr::null_mut(),
                core::ptr::from_ref(queue).cast_mut().cast(),
                Ordering::AcqRel,
                Ordering::Relaxed,
            )
            .is_ok();
        if free {
            // The DPC was on no queue, and this processor now owns it under the queue's lock.
            let arg1_slot = dpc
                .wrapping_byte_add(offset_of!(KDPC, SystemArgument1))
                .cast::<*mut c_void>();
            let arg2_slot = dpc
                .wrapping_byte_add(offset_of!(KDPC, SystemArgument2))
                .cast::<*mut c_void>();
            let history_slot = dpc
                .wrapping_byte_add(offset_of!(KDPC, ProcessorHistory))
                .cast::<usize>();
            let importance_slot = dpc
                .wrapping_byte_add(offset_of!(KDPC, Importance))
                .cast::<u8>();
            // SAFETY: this processor owns the unqueued `dpc` under the queue lock.
            unsafe { arg1_slot.write(system_argument1) };
            // SAFETY: this processor owns the unqueued `dpc` under the queue lock.
            unsafe { arg2_slot.write(system_argument2) };
            if topology::dpc_target(number).is_none() {
                // Where Windows notes the processor that queued it.
                let here_u16 = u16::try_from(here).unwrap_or(u16::MAX);
                // SAFETY: `dpc` is live and owned under the queue lock; `Number` is atomic.
                unsafe { (*dpc).Number.store(here_u16, Ordering::Release) };
            }
            let group_idx = super::smp::topology()
                .number_from_index(target)
                .map_or(0, |(_, idx)| idx);
            // SAFETY: `dpc` is owned under the queue lock.
            let prev_history = unsafe { history_slot.read() };
            // SAFETY: `dpc` is owned under the queue lock.
            unsafe { history_slot.write(prev_history | (1usize << group_idx)) };
            // SAFETY: `dpc` is owned under the queue lock.
            let importance = unsafe { importance_slot.read() };
            if importance == HIGH_IMPORTANCE {
                // SAFETY: `dpc` is exclusively owned under `queue.list` lock and unlinked.
                unsafe { list.push_front(link_of!(dpc)) };
            } else {
                // SAFETY: `dpc` is exclusively owned under `queue.list` lock and unlinked.
                unsafe { list.push(link_of!(dpc)) };
            }
        }
        free
    };
    if queued {
        if target == here {
            arch::self_interrupt(arch::DPC.0);
        } else {
            // It takes the interrupt when its IRQL allows; halted with
            // nothing to do, it wakes for it.
            arch::interrupt_processor(target as usize, arch::DPC.0);
        }
    }
    // Dropping `_irql` restores the prior IRQL (if it drops below `DISPATCH_LEVEL`,
    // the self-interrupt DPC runs here).
    drop(_irql);
    queued
}

/// [`KeInsertQueueDpc`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keinsertqueuedpc):
/// queue a DPC on its target processor, or on this one if it has none,
/// and interrupt that processor to run it. `FALSE` if it is already
/// queued. A DPC of high importance goes to the front of the queue.
///
/// # Safety
/// `dpc` points to a `KDPC` set up by `KeInitializeDpc` that stays valid
/// until it has run or been removed.
#[deprecated(note = "NT export shim; interior code must call `kcore::dpc::insert_queue`")]
pub(crate) unsafe extern "C" fn KeInsertQueueDpc(
    dpc: *mut KDPC,
    system_argument1: *mut c_void,
    system_argument2: *mut c_void,
) -> u8 {
    // SAFETY: per the contract.
    u8::from(unsafe { insert_queue(dpc, system_argument1, system_argument2) })
}

/// [`KeRemoveQueueDpc`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keremovequeuedpc):
/// take a DPC off whatever queue it is on. `FALSE` if it is on none.
///
/// # Safety
/// `dpc` points to a live `KDPC` set up by `KeInitializeDpc`.
pub(crate) unsafe extern "C" fn KeRemoveQueueDpc(dpc: *mut KDPC) -> u8 {
    loop {
        // SAFETY: per the contract.
        let word = unsafe { queue_word(dpc) };
        let on = word.load(Ordering::Acquire);
        if on.is_null() {
            return 0;
        }
        // SAFETY: the only non-null values stored are addresses of
        // processors' queues, which live for ever.
        let queue = unsafe { &*on.cast::<Queue>() };
        let mut list = queue.list.lock();
        // It may have run, or run and been queued elsewhere, meanwhile.
        if word.load(Ordering::Acquire) != on {
            continue;
        }
        // SAFETY: the DPC is on this queue, whose lock is held.
        let removed = unsafe { list.remove(link_of!(dpc)) };
        debug_assert!(removed);
        word.store(core::ptr::null_mut(), Ordering::Release);
        return 1;
    }
}

/// What one [`flush`] waits for: a DPC for each processor and the count
/// of those that have yet to run.
struct Barrier {
    dpcs: Box<[crate::object::object::Opaque<KDPC>]>,
    // ATOMIC(protocol(IPI and Cross-CPU Barriers)): KeFlushQueuedDpcs per-CPU flush barrier countdown
    left: AtomicU32,
}

/// Queue this processor's DPC of `barrier`.
fn plant(barrier: &Barrier) {
    let dpc = barrier.dpcs[super::pcr::current_processor() as usize].as_ptr();
    // SAFETY: `barrier` outlives every processor's IPI and DPC; each processor
    // initializes its own `dpcs[cpu]` slot exclusively.
    unsafe {
        initialize(
            dpc,
            Some(passed),
            (&raw const barrier.left).cast_mut().cast(),
        );
    }
    // SAFETY: `dpc` was just initialized and `barrier` outlives its execution.
    let _ = unsafe { insert_queue(dpc, core::ptr::null_mut(), core::ptr::null_mut()) };
}

/// A barrier's DPC: everything queued here before it has run.
///
/// # Safety
/// Called as a DPC routine, with the address of its barrier's count.
unsafe extern "C" fn passed(_: *mut KDPC, left: *mut c_void, _: *mut c_void, _: *mut c_void) {
    // SAFETY: per the contract; the count outlives the DPCs it counts.
    unsafe { &*left.cast::<AtomicU32>() }.fetch_sub(1, Ordering::AcqRel);
}

/// Return once every DPC that was queued or running on any processor
/// when this was called has finished: what Windows' `KeFlushQueuedDpcs`
/// promises. A queue runs in order, so a DPC queued now on each
/// processor runs after all of those.
///
/// For a caller below `DISPATCH_LEVEL`, where its own processor's queue
/// can run.
pub(crate) fn flush() {
    let level = irql::current();
    if level >= irql::DISPATCH_LEVEL {
        crate::debug::bugcheck(format_args!(
            "0x0000000A IRQL_NOT_LESS_OR_EQUAL: waiting for queued DPCs to run at IRQL {level}"
        ));
    }
    let online = super::smp::online_set();
    let total = (super::smp::topology().total_cpus() as usize).max(online.count() as usize);
    let dpcs: Box<[crate::object::object::Opaque<KDPC>]> = (0..total)
        .map(|_| crate::object::object::Opaque::zeroed())
        .collect();
    let barrier = Barrier {
        dpcs,
        left: AtomicU32::new(online.count()),
    };
    super::ipi::call_ref(online, &barrier, plant);
    while barrier.left.load(Ordering::Acquire) != 0 {
        core::hint::spin_loop();
    }
}

// ---- tests --------------------------------------------------------------

#[cfg(feature = "selftest")]
#[allow(deprecated)]
mod embedded_tests {
    use super::*;
    use crate::hal::platform::MAX_CPUS;
    use core::cell::UnsafeCell;

    /// One slow DPC per processor, for the test of `flush`.
    struct Slow([UnsafeCell<MaybeUninit<KDPC>>; MAX_CPUS]);

    // SAFETY: each processor touches its own DPC only, through the DPC
    // routines.
    unsafe impl Sync for Slow {}

    static SLOW: Slow = Slow([const { UnsafeCell::new(MaybeUninit::uninit()) }; MAX_CPUS]);
    static SLOW_DONE: AtomicU32 = AtomicU32::new(0);

    /// # Safety
    /// Called as a DPC routine; it dereferences none of its arguments.
    unsafe extern "C" fn dawdle(_: *mut KDPC, _: *mut c_void, _: *mut c_void, _: *mut c_void) {
        // Slow everywhere but on the processor of the thread that will
        // flush: its own DPC must not be what keeps it.
        if super::super::pcr::current_processor() != SLOW_ORIGIN.load(Ordering::Acquire) {
            time::stall(5_000);
        }
        SLOW_DONE.fetch_add(1, Ordering::AcqRel);
    }

    /// The processor the test's thread queued the slow DPCs from.
    static SLOW_ORIGIN: AtomicU32 = AtomicU32::new(0);

    fn plant_slow(_: usize) {
        let dpc = SLOW.0[super::super::pcr::current_processor() as usize]
            .get()
            .cast::<KDPC>();
        // SAFETY: static storage, this processor's own; the DPC is not
        // queued, the last test's having run before its flush returned.
        unsafe { KeInitializeDpc(dpc, Some(dawdle), core::ptr::null_mut()) };
        // SAFETY: static `dpc` just initialized above.
        unsafe { KeInsertQueueDpc(dpc, core::ptr::null_mut(), core::ptr::null_mut()) };
    }

    /// A flush returns only when the DPCs queued before it, on every
    /// processor, have run to their end. Returns how many it waited for.
    pub(crate) fn flush_test() -> Result<u32, &'static str> {
        SLOW_DONE.store(0, Ordering::Release);
        // Raised while the DPCs are queued: the thread stays on its
        // processor, whose DPC runs, at once, only when the level comes
        // down again. The others are then still dawdling.
        let old = irql::raise(irql::DISPATCH_LEVEL);
        SLOW_ORIGIN.store(super::super::pcr::current_processor(), Ordering::Release);
        super::super::ipi::call_all(plant_slow, 0);
        irql::lower(old);
        flush();
        let done = SLOW_DONE.load(Ordering::Acquire);
        if done as usize != super::super::smp::online_count() {
            return Err("a flush returned before a DPC queued ahead of it had finished");
        }
        Ok(done)
    }

    /// A DPC of the kernel's own, for the tests.
    struct TestDpc(UnsafeCell<core::mem::MaybeUninit<KDPC>>);

    // SAFETY: accessed only through the DPC routines, by pointer, as a
    // driver's would be.
    unsafe impl Sync for TestDpc {}

    impl TestDpc {
        const fn new() -> Self {
            Self(UnsafeCell::new(core::mem::MaybeUninit::uninit()))
        }
        fn ptr(&self) -> *mut KDPC {
            self.0.get().cast()
        }
    }

    static DPCS: [TestDpc; 3] = [const { TestDpc::new() }; 3];
    static RUNS: AtomicU32 = AtomicU32::new(0);
    /// What the routines saw, four bits a run: the context they were given.
    static TRACE: AtomicU32 = AtomicU32::new(0);
    /// IRQL, processor, and whether the arguments arrived, of the last run.
    static SEEN_IRQL: AtomicU32 = AtomicU32::new(0);
    static SEEN_CPU: AtomicU32 = AtomicU32::new(0);
    static SEEN_ARGUMENTS: AtomicU32 = AtomicU32::new(0);

    /// The test DPCs' routine: note what it sees.
    ///
    /// # Safety
    /// Called as a DPC routine; it dereferences none of its arguments.
    unsafe extern "C" fn record(
        _: *mut KDPC,
        context: *mut c_void,
        a1: *mut c_void,
        a2: *mut c_void,
    ) {
        SEEN_IRQL.store(u32::from(irql::current()), Ordering::Relaxed);
        SEEN_CPU.store(super::super::pcr::current_processor(), Ordering::Relaxed);
        SEEN_ARGUMENTS.store(
            u32::from(a1.addr() == 0x1111 && a2.addr() == 0x2222),
            Ordering::Relaxed,
        );
        TRACE
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |t| {
                Some(t << 4 | u32::try_from(context.addr()).unwrap_or(u32::MAX))
            })
            .ok();
        RUNS.fetch_add(1, Ordering::Release);
    }

    /// Wait up to a second for `wanted` runs; returns the count seen.
    fn runs(wanted: u32) -> u32 {
        for _ in 0..1000 {
            if RUNS.load(Ordering::Acquire) >= wanted {
                break;
            }
            time::stall(1000);
        }
        RUNS.load(Ordering::Acquire)
    }

    fn insert(n: usize) -> bool {
        // SAFETY: the test DPCs are static and initialised by `prepare`.
        unsafe {
            KeInsertQueueDpc(DPCS[n].ptr(), 0x1111 as *mut c_void, 0x2222 as *mut c_void) != 0
        }
    }

    fn prepare() {
        for (n, dpc) in DPCS.iter().enumerate() {
            // SAFETY: static storage for a `KDPC`, not queued.
            unsafe { KeInitializeDpc(dpc.ptr(), Some(record), (n + 1) as *mut c_void) };
        }
        RUNS.store(0, Ordering::Relaxed);
        TRACE.store(0, Ordering::Relaxed);
    }

    /// Queued below DISPATCH_LEVEL, a DPC runs at once: once, at
    /// DISPATCH_LEVEL, on the same processor, with what it was queued with.
    pub(crate) fn run_test() -> Result<(), &'static str> {
        prepare();
        if !insert(0) {
            return Err("a fresh DPC was refused");
        }
        if RUNS.load(Ordering::Acquire) != 1 {
            return Err("a DPC queued at PASSIVE_LEVEL had not run when the insert returned");
        }
        if SEEN_IRQL.load(Ordering::Relaxed) != u32::from(irql::DISPATCH_LEVEL) {
            return Err("the routine did not run at DISPATCH_LEVEL");
        }
        if SEEN_ARGUMENTS.load(Ordering::Relaxed) != 1 || TRACE.load(Ordering::Relaxed) != 1 {
            return Err("the routine did not get its context and arguments");
        }
        if SEEN_CPU.load(Ordering::Relaxed) != super::super::pcr::current_processor() {
            return Err("the routine ran on another processor");
        }
        if irql::current() != irql::PASSIVE_LEVEL {
            return Err("the IRQL did not come back down");
        }
        Ok(())
    }

    /// At DISPATCH_LEVEL DPCs wait, a queued one is refused a second time,
    /// and when the IRQL drops they run in the order queued. Returns the
    /// number run.
    pub(crate) fn order_test() -> Result<u32, &'static str> {
        prepare();
        let old = irql::raise(irql::DISPATCH_LEVEL);
        let accepted = insert(1) && insert(0) && insert(2);
        let again = insert(0);
        time::stall(2000);
        let early = RUNS.load(Ordering::Acquire);
        irql::lower(old);
        if !accepted {
            return Err("a fresh DPC was refused");
        }
        if again {
            return Err("a DPC already queued was accepted again");
        }
        if early != 0 {
            return Err("a DPC ran while the IRQL was at DISPATCH_LEVEL");
        }
        if runs(3) != 3 {
            return Err("three queued DPCs did not each run once");
        }
        // Contexts are 1, 2, 3; queued as 2, 1, 3.
        if TRACE.load(Ordering::Relaxed) != 0x213 {
            return Err("DPCs did not run in the order they were queued");
        }
        Ok(3)
    }

    /// A waiting DPC can be removed, once, from any place in the queue, and
    /// then does not run; the others still do. Returns the number removed.
    pub(crate) fn remove_test() -> Result<u32, &'static str> {
        let mut removed = 0;
        for victim in 0..3 {
            prepare();
            let old = irql::raise(irql::DISPATCH_LEVEL);
            let accepted = insert(0) && insert(1) && insert(2);
            // SAFETY: the test DPCs are static and initialised.
            let first = unsafe { KeRemoveQueueDpc(DPCS[victim].ptr()) };
            // SAFETY: the test DPCs are static and initialised.
            let second = unsafe { KeRemoveQueueDpc(DPCS[victim].ptr()) };
            irql::lower(old);
            if !accepted || first != 1 {
                return Err("a queued DPC could not be removed");
            }
            if second != 0 {
                return Err("a DPC was removed twice");
            }
            time::stall(2000);
            if runs(2) != 2 {
                return Err("after a removal the other DPCs did not each run once");
            }
            let expected = [0x23, 0x13, 0x12][victim];
            if TRACE.load(Ordering::Relaxed) != expected {
                return Err("the removed DPC ran, or the others ran out of order");
            }
            // Removed, it can be queued again.
            if !insert(victim) || runs(3) != 3 {
                return Err("a removed DPC could not be queued again");
            }
            removed += 1;
        }
        Ok(removed)
    }

    /// A DPC queued from another processor's interrupt handler runs on that
    /// processor. Returns the processor used.
    pub(crate) fn other_cpu_test() -> Result<u32, &'static str> {
        fn queue(_: usize) {
            insert(0);
        }
        let target = u32::try_from(super::super::smp::online_count()).unwrap_or(u32::MAX) - 1;
        prepare();
        super::super::ipi::call_on(target as usize, queue, 0);
        if runs(1) != 1 {
            return Err("a DPC queued at the interprocessor IRQL did not run once");
        }
        if SEEN_CPU.load(Ordering::Relaxed) != target {
            return Err("the DPC did not run on the processor that queued it");
        }
        if SEEN_IRQL.load(Ordering::Relaxed) != u32::from(irql::DISPATCH_LEVEL) {
            return Err("the routine did not run at DISPATCH_LEVEL");
        }
        Ok(target)
    }

    /// Give test DPC `n` the processor at `index` as its target.
    fn aim(n: usize, index: u32) -> NTSTATUS {
        let (group, num) = super::super::smp::topology()
            .number_from_index(index)
            .unwrap_or((0, u8::try_from(index).unwrap_or(u8::MAX)));
        let number = PROCESSOR_NUMBER {
            Group: group,
            Number: num,
            Reserved: 0,
        };
        // SAFETY: the test DPCs are static and initialised; the number is a
        // local.
        unsafe { KeSetTargetProcessorDpcEx(DPCS[n].ptr(), &raw const number) }
    }

    fn number_of(n: usize) -> u16 {
        // SAFETY: the test DPCs are static and initialised.
        unsafe { (*DPCS[n].ptr()).Number.load(Ordering::Acquire) }
    }

    /// Set while the DPC that holds a processor is to go on holding it.
    static HOLD: AtomicU32 = AtomicU32::new(0);
    /// Set once that DPC runs.
    static HELD: AtomicU32 = AtomicU32::new(0);

    /// Keep this processor in its DPC queue run until told to let go.
    ///
    /// # Safety
    /// Called as a DPC routine; it dereferences none of its arguments.
    unsafe extern "C" fn hold(_: *mut KDPC, _: *mut c_void, _: *mut c_void, _: *mut c_void) {
        HELD.store(1, Ordering::Release);
        while HOLD.load(Ordering::Acquire) != 0 {
            core::hint::spin_loop();
        }
    }

    /// A DPC with a target processor runs there, whoever queues it, for
    /// every processor; a target that is no processor is refused; a queued
    /// DPC keeps its target; a DPC without one notes where it was queued;
    /// a DPC waiting on another processor's queue can be removed from here.
    /// Returns the processors targeted.
    pub(crate) fn target_test() -> Result<u32, &'static str> {
        let processors = u32::try_from(super::super::smp::online_count()).unwrap_or(u32::MAX);
        for target in 0..processors {
            prepare();
            if aim(0, target) != STATUS_SUCCESS || u32::from(number_of(0)) != 0x500 + target {
                return Err("KeSetTargetProcessorDpcEx did not record a processor as the target");
            }
            if !insert(0) {
                return Err("a fresh DPC with a target was refused");
            }
            // Whatever was queued anywhere has run once this returns.
            flush();
            if RUNS.load(Ordering::Acquire) != 1 {
                return Err("a DPC with a target did not run once");
            }
            if SEEN_CPU.load(Ordering::Relaxed) != target {
                return Err("a DPC did not run on its target processor");
            }
            if SEEN_IRQL.load(Ordering::Relaxed) != u32::from(irql::DISPATCH_LEVEL)
                || SEEN_ARGUMENTS.load(Ordering::Relaxed) != 1
            {
                return Err("a DPC with a target did not run at DISPATCH_LEVEL with its arguments");
            }
            let history_slot = DPCS[0]
                .ptr()
                .wrapping_byte_add(offset_of!(KDPC, ProcessorHistory))
                .cast::<usize>();
            // SAFETY: the test DPCs are static and initialised, and `flush()` completed above.
            let history = unsafe { history_slot.read() };
            let group_idx = super::super::smp::topology()
                .number_from_index(target)
                .map_or(0, |(_, idx)| idx);
            if u32::from(number_of(0)) != 0x500 + target || history != 1usize << group_idx {
                return Err("a DPC that ran on its target does not say so");
            }
        }

        prepare();
        let bad_group = PROCESSOR_NUMBER {
            Group: super::super::smp::KeQueryMaximumGroupCount(),
            Number: 0,
            Reserved: 0,
        };
        // SAFETY: the test DPCs are static and initialised; the number is a
        // local.
        let refused = unsafe { KeSetTargetProcessorDpcEx(DPCS[0].ptr(), &raw const bad_group) };
        if aim(0, processors) != STATUS_INVALID_PARAMETER
            || refused != STATUS_INVALID_PARAMETER
            || number_of(0) != 0
        {
            return Err("a processor there is not was taken as a DPC's target");
        }

        // Queued, on this processor: its target stays, and so does where an
        // untargeted one was queued.
        let old = irql::raise(irql::DISPATCH_LEVEL);
        let here = super::super::pcr::current_processor();
        let other = (here + 1) % processors;
        let aimed = aim(0, here);
        let queued = insert(0) && insert(1);
        let again = aim(0, other);
        let numbers = (number_of(0), number_of(1));
        irql::lower(old);
        flush();
        if aimed != STATUS_SUCCESS || !queued || again != STATUS_SUCCESS {
            return Err("a DPC was not queued for its own processor, or its target was refused");
        }
        if (u32::from(numbers.0), u32::from(numbers.1)) != (0x500 + here, here) {
            return Err("a queued DPC's number is not its target or the processor that queued it");
        }
        if RUNS.load(Ordering::Acquire) != 2 || TRACE.load(Ordering::Relaxed) != 0x12 {
            return Err("DPCs queued for this processor did not run in order");
        }

        if processors > 1 {
            // The other processor is kept in a DPC; one more waits behind
            // it on its queue, and is taken off from here.
            prepare();
            HELD.store(0, Ordering::Release);
            HOLD.store(1, Ordering::Release);
            let old = irql::raise(irql::DISPATCH_LEVEL);
            let other = (super::super::pcr::current_processor() + 1) % processors;
            // SAFETY: static storage for a `KDPC`, not queued.
            unsafe { KeInitializeDpc(DPCS[2].ptr(), Some(hold), core::ptr::null_mut()) };
            let aimed = aim(2, other) == STATUS_SUCCESS && aim(0, other) == STATUS_SUCCESS;
            let holding = insert(2);
            irql::lower(old);
            while holding && HELD.load(Ordering::Acquire) == 0 {
                core::hint::spin_loop();
            }
            let queued = insert(0);
            // SAFETY: the test DPCs are static and initialised.
            let rem1 = unsafe { KeRemoveQueueDpc(DPCS[0].ptr()) };
            // SAFETY: the test DPCs are static and initialised.
            let rem2 = unsafe { KeRemoveQueueDpc(DPCS[0].ptr()) };
            let removed = (rem1, rem2);
            HOLD.store(0, Ordering::Release);
            flush();
            if !aimed || !holding || !queued {
                return Err("DPCs could not be queued for another processor");
            }
            if removed != (1, 0) || RUNS.load(Ordering::Acquire) != 0 {
                return Err("a DPC waiting on another processor's queue was not removed once");
            }
        }
        Ok(processors)
    }

    /// A DPC of high importance is queued in front of the others. Returns
    /// the number run.
    pub(crate) fn importance_test() -> Result<u32, &'static str> {
        prepare();
        // SAFETY: the test DPCs are static and initialised.
        unsafe { KeSetImportanceDpc(DPCS[2].ptr(), u32::from(HIGH_IMPORTANCE)) };
        let old = irql::raise(irql::DISPATCH_LEVEL);
        let accepted = insert(0) && insert(1) && insert(2);
        irql::lower(old);
        flush();
        if !accepted || RUNS.load(Ordering::Acquire) != 3 {
            return Err("three queued DPCs did not each run once");
        }
        // Contexts are 1, 2, 3; the third is the important one.
        if TRACE.load(Ordering::Relaxed) != 0x312 {
            return Err("a DPC of high importance did not run before those queued earlier");
        }
        Ok(3)
    }

    /// An address in the frame of the stack tests' routine, when it last ran.
    static SEEN_SP: AtomicU64 = AtomicU64::new(0);
    /// Set by the thread the stack test's routine wakes.
    static WOKEN: AtomicU32 = AtomicU32::new(0);
    static WAKE: crate::test::Slot<nk_ntabi::ke::KEVENT> = crate::test::Slot::new();

    /// The stack tests' routine: note where its frame is and on which
    /// processor, and set the event it was given, if any.
    ///
    /// # Safety
    /// Called as a DPC routine; `context` is null or an initialised event.
    unsafe extern "C" fn locate(
        _: *mut KDPC,
        context: *mut c_void,
        _: *mut c_void,
        _: *mut c_void,
    ) {
        let here = 0u8;
        SEEN_SP.store(
            core::hint::black_box(&raw const here) as u64,
            Ordering::Relaxed,
        );
        SEEN_CPU.store(super::super::pcr::current_processor(), Ordering::Relaxed);
        if !context.is_null() {
            // SAFETY: per the contract.
            unsafe { super::super::wait::set_event_raw(context.cast(), 0) };
        }
        RUNS.fetch_add(1, Ordering::Release);
    }

    /// A DPC routine runs on its processor's DPC stack, here and on another
    /// processor, and not on the stack of the thread it interrupts; that
    /// thread is on its own stack afterwards; and a thread the routine wakes
    /// runs before the interrupted one goes on. Returns the other processor
    /// used.
    pub(crate) fn stack_test() -> Result<u32, &'static str> {
        fn holds(stack: StackBounds, address: u64) -> bool {
            (stack.base..stack.top).contains(&address)
        }
        fn dpc_stack_holds(processor: u32, address: u64) -> bool {
            arch::percpu_of(processor as usize).is_some_and(|p| holds(p.dpcs().stack(), address))
        }
        fn queue(_: usize) {
            insert(0);
        }
        fn waiter(_: usize) {
            // SAFETY: a static event, initialised before this thread is made.
            unsafe { super::super::wait::wait(Some(WAKE.ptr().cast()), None) as i32 };
            WOKEN.store(1, Ordering::Release);
        }
        let own = super::super::thread::current_stack();
        let me = super::super::pcr::current_processor();

        // SAFETY: static storage for a `KDPC`, not queued.
        unsafe { KeInitializeDpc(DPCS[0].ptr(), Some(locate), core::ptr::null_mut()) };
        RUNS.store(0, Ordering::Relaxed);
        if !insert(0) || RUNS.load(Ordering::Acquire) != 1 {
            return Err("a DPC queued at PASSIVE_LEVEL had not run when the insert returned");
        }
        let seen = SEEN_SP.load(Ordering::Relaxed);
        if holds(own, seen) {
            return Err("a DPC routine ran on the stack of the thread it interrupted");
        }
        if !dpc_stack_holds(SEEN_CPU.load(Ordering::Relaxed), seen) {
            return Err("a DPC routine did not run on its processor's DPC stack");
        }
        let here = 0u8;
        if !holds(own, core::hint::black_box(&raw const here) as u64) {
            return Err("after a DPC the thread was not on its own stack");
        }

        let target = u32::try_from(super::super::smp::online_count()).unwrap_or(u32::MAX) - 1;
        RUNS.store(0, Ordering::Relaxed);
        super::super::ipi::call_on(target as usize, queue, 0);
        if runs(1) != 1 {
            return Err("a DPC queued at the interprocessor IRQL did not run once");
        }
        if SEEN_CPU.load(Ordering::Relaxed) != target
            || !dpc_stack_holds(target, SEEN_SP.load(Ordering::Relaxed))
        {
            return Err(
                "a DPC routine did not run on the DPC stack of the processor it was queued on",
            );
        }

        // A thread of higher priority, waiting. The routine wakes it; the
        // switch to it is made at the end of the DPC interrupt, on this
        // thread's stack, before the insert returns.
        let threads = super::super::thread::count();
        WOKEN.store(0, Ordering::Relaxed);
        // SAFETY: static storage for an event nothing waits on.
        unsafe {
            super::super::wait::init_event_raw(
                WAKE.ptr(),
                crate::kcore::EventKind::Notification,
                false,
            );
        }
        // SAFETY: static storage for a `KDPC`, not queued.
        unsafe { KeInitializeDpc(DPCS[0].ptr(), Some(locate), WAKE.ptr().cast()) };
        super::super::thread::create_on_cpu(
            waiter,
            0,
            super::super::thread::NORMAL_PRIORITY + 1,
            me as usize,
        )?;
        let queued = insert(0);
        let woken = WOKEN.load(Ordering::Acquire);
        super::super::thread::settle(threads);
        if !queued || woken != 1 {
            return Err(
                "a thread woken by a DPC routine did not run before the interrupted thread",
            );
        }
        Ok(target)
    }

    /// A DPC that never returns. The clock tick must notice.
    pub(crate) fn stuck_test() {
        /// # Safety
        /// Called as a DPC routine; it dereferences none of its arguments.
        unsafe extern "C" fn spin(_: *mut KDPC, _: *mut c_void, _: *mut c_void, _: *mut c_void) {
            loop {
                core::hint::spin_loop();
            }
        }
        // SAFETY: static storage for a `KDPC`, not queued.
        unsafe { KeInitializeDpc(DPCS[0].ptr(), Some(spin), core::ptr::null_mut()) };
        insert(0);
    }
}
#[cfg(feature = "selftest")]
pub(crate) use embedded_tests::*;
