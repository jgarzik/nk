//! WDK driver DDI exports extracted from `kernel/kcore/apc.rs`.

#![allow(non_snake_case)]

use super::super::apc::*;
use super::super::{irql, thread};
use crate::arch;
use crate::syscall::capture::PreviousMode;
use core::ffi::c_void;
use core::sync::atomic::Ordering;
use nk_kcore::apc::{self as rules};
use nk_ntabi::ke::{
    KAPC, KAPC_STATE, LIST_ENTRY, PKKERNEL_ROUTINE, PKNORMAL_ROUTINE, PKRUNDOWN_ROUTINE,
};
use nk_ntabi::thread::{APC_STATE, SAVED_APC_STATE};

/// `KeInitializeApc`, which no header declares and ntoskrnl exports:
/// fill in `apc` for `thread`. An APC without a normal routine is a
/// special kernel APC, whatever `mode` says.
///
/// # Safety
/// `apc` points to writable storage for a `KAPC`; `thread` is a live
/// thread.
#[allow(clippy::too_many_arguments)]
#[deprecated(note = "NT export shim; interior code must call `kcore::apc::initialize_apc`")]
pub(crate) unsafe extern "C" fn KeInitializeApc(
    apc: *mut KAPC,
    target: *mut thread::Thread,
    environment: u32,
    kernel: Option<PKKERNEL_ROUTINE>,
    rundown: Option<PKRUNDOWN_ROUTINE>,
    normal: Option<PKNORMAL_ROUTINE>,
    mode: i8,
    context: *mut c_void,
) {
    // SAFETY: per the contract.
    unsafe {
        initialize_apc(
            apc,
            target,
            environment,
            kernel,
            rundown,
            normal,
            PreviousMode::from_raw(mode),
            context,
        )
    };
}

/// [`KeInsertQueueApc`](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/types-of-apcs):
/// queue an initialised APC with its two system arguments, and have its
/// thread run it as soon as the rules allow. `FALSE` if it is queued
/// already or the thread takes no more APCs (it is ending). Applies
/// `increment` as a dynamic priority boost to the target thread.
///
/// # Safety
/// `apc` was initialised by `KeInitializeApc` for a live thread and
/// stays valid until it has run or been removed. At or below
/// `DISPATCH_LEVEL`.
#[deprecated(note = "NT export shim; interior code must call `kcore::apc::insert_queue_apc`")]
pub(crate) unsafe extern "C" fn KeInsertQueueApc(
    apc: *mut KAPC,
    argument1: *mut c_void,
    argument2: *mut c_void,
    increment: i32,
) -> u8 {
    // SAFETY: per the contract.
    u8::from(unsafe { insert_queue_apc(apc, argument1, argument2, increment) })
}

/// `KeRemoveQueueApc`: take a queued APC off its thread's queue before
/// it runs. `FALSE` if it was not queued.
///
/// # Safety
/// `apc` was initialised by `KeInitializeApc` for a live thread. At or
/// below `DISPATCH_LEVEL`.
pub(crate) unsafe extern "C" fn KeRemoveQueueApc(apc: *mut KAPC) -> u8 {
    let thread_slot = apc
        .wrapping_byte_add(core::mem::offset_of!(KAPC, Thread))
        .cast::<*mut c_void>();
    let inserted_slot = apc
        .wrapping_byte_add(core::mem::offset_of!(KAPC, Inserted))
        .cast::<u8>();
    let mode_slot = apc
        .wrapping_byte_add(core::mem::offset_of!(KAPC, ApcMode))
        .cast::<i8>();
    // SAFETY: caller guarantees `apc` was initialized by `KeInitializeApc` for a live thread.
    let target: *mut thread::Thread = unsafe { thread_slot.read() }.cast();
    // SAFETY: `target` is a live `Thread`.
    let target_ref = unsafe { &*target };
    let _lock = target_ref.apc_lock().lock();
    // SAFETY: `apc` is initialized and `target`'s APC lock is held.
    if unsafe { inserted_slot.read() } == 0 {
        return 0;
    }
    // SAFETY: `apc` is queued under `target`'s APC lock.
    unsafe { inserted_slot.write(0) };
    let entry = apc
        .wrapping_byte_add(core::mem::offset_of!(KAPC, ApcListEntry))
        .cast::<LIST_ENTRY>();
    // SAFETY: `entry` is linked on `target`'s queue under `apc_lock`.
    unsafe { unlink(entry) };
    // The last kernel APC gone: none are pending.
    // SAFETY: `apc` is live under `target`'s APC lock.
    let mode = PreviousMode::from_raw(unsafe { mode_slot.read() });
    let head = apc_queue!(apc_state!(target, 0), mode);
    // SAFETY: `head` is `target`'s live queue head under `apc_lock`.
    if mode.is_kernel() && unsafe { empty(head) } {
        pending(target_ref).store(0, Ordering::Relaxed);
    }
    1
}

/// [`KeAreAllApcsDisabled`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keareallapcsdisabled):
/// a guarded region, interrupts off, or an IRQL of `APC_LEVEL` or above.
pub(crate) extern "C" fn KeAreAllApcsDisabled() -> u8 {
    // SAFETY: the running thread.
    let special = special_disable(unsafe { &*thread::current() }).load(Ordering::Relaxed);
    u8::from(rules::all_disabled(
        special,
        arch::interrupts_enabled(),
        irql::current(),
    ))
}
