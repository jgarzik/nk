//! WDK driver DDI exports extracted from `kernel/kcore/dpc.rs`.

#![allow(non_snake_case)]

use super::super::dpc::*;
use super::super::seh::{self, DriverFn, Guard};
use super::super::{irql, time};
use crate::lib::kcore::{Link, TIME_INCREMENT};
use alloc::boxed::Box;
use core::ffi::c_void;
use core::mem::{MaybeUninit, offset_of};
use core::sync::atomic::Ordering;
use nk_ntabi::ke::{HIGH_IMPORTANCE, KDEFERRED_ROUTINE, KDPC, PROCESSOR_NUMBER};
use nk_ntabi::status::{NTSTATUS, STATUS_INVALID_PARAMETER, STATUS_SUCCESS};

/// [`KeIsExecutingDpc`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keisexecutingdpc):
/// `TRUE` if the current processor is executing a DPC routine.
pub(crate) extern "C" fn KeIsExecutingDpc() -> u32 {
    u32::from(running())
}

/// [`KeShouldYieldProcessor`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keshouldyieldprocessor):
/// hint to a DPC whether it has consumed half its watchdog budget and
/// should yield control back to the dispatcher.
pub(crate) extern "C" fn KeShouldYieldProcessor() -> u32 {
    let since = super::super::percpu::PerCpu::dpc_running_since();
    let limit = TIME_LIMIT.load(Ordering::Relaxed);
    u32::from(since != 0 && time::interrupt_time().saturating_sub(since) >= limit / 2)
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
    let online = super::super::smp::online_set();
    let active = online.count() as usize;
    let total = (super::super::smp::topology().total_cpus() as usize).max(active);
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
        loop {
            if !GENERIC_CALL_ACTIVE.swap(true, Ordering::Acquire) {
                break;
            }
            while GENERIC_CALL_ACTIVE.load(Ordering::Relaxed) {
                drain_local_at_dispatch();
                core::hint::spin_loop();
            }
        }
        frame.old_irql.set(Some(old_irql));
        let me = super::super::pcr::current_processor() as usize;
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
    let running = super::super::percpu::PerCpu::dpc_running_since();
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
    let index = super::super::smp::processor_index_from_number(PROCESSOR_NUMBER {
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
    let index = super::super::smp::processor_index_from_number(proc_number);
    // SAFETY: `dpc` points to a live initialized `KDPC` per caller contract.
    if unsafe { set_target_processor_index(dpc, index) } {
        STATUS_SUCCESS
    } else {
        STATUS_INVALID_PARAMETER
    }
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
