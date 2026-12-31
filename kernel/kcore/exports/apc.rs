//! WDK driver DDI exports extracted from `kernel/kcore/apc.rs`.

#![allow(non_snake_case)]

use super::super::apc::*;
use super::super::{irql, thread};
use crate::lib::kcore::apc::{self as rules};
use crate::syscall::capture::PreviousMode;
use core::ffi::c_void;
use core::sync::atomic::Ordering;
use nk_ntabi::ke::{KAPC, PKKERNEL_ROUTINE, PKNORMAL_ROUTINE, PKRUNDOWN_ROUTINE};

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

/// [`KeAreAllApcsDisabled`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keareallapcsdisabled):
/// a guarded region, or an IRQL of `APC_LEVEL` or above.
pub(crate) extern "C" fn KeAreAllApcsDisabled() -> u8 {
    // SAFETY: the running thread.
    let special = special_disable(unsafe { &*thread::current() }).load(Ordering::Relaxed);
    u8::from(rules::all_disabled(special, irql::current()))
}
