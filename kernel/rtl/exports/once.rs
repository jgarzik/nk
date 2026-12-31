//! WDK driver DDI exports extracted from `kernel/rtl/once.rs`.

#![allow(non_snake_case)]

use super::super::once::*;
use crate::kcore::seh::{self, Guard};
use crate::kcore::wait;
use crate::lib::rtl::once::{self, Begin, BeginStep, CompleteResult};
use core::ffi::c_void;
use core::sync::atomic::Ordering;
use nk_ntabi::rtl::RTL_RUN_ONCE;
use nk_ntabi::status::*;

/// [`RtlRunOnceInitialize`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlrunonceinitialize):
/// initialise an `RTL_RUN_ONCE` structure to the uninitialised state.
///
/// # Safety
/// `run_once` is writable.
pub(crate) unsafe extern "C" fn RtlRunOnceInitialize(run_once: *mut RTL_RUN_ONCE) {
    // SAFETY: per the contract.
    unsafe { run_once.write_unaligned(RTL_RUN_ONCE::new(once::NEW)) };
}

/// [`RtlRunOnceExecuteOnce`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlrunonceexecuteonce):
/// run `init_fn(run_once, parameter, context)` unless it has already
/// run and succeeded, and wait for it if another thread is running it.
/// `STATUS_SUCCESS` with the context it left; `STATUS_UNSUCCESSFUL` if
/// it failed, after which the next caller runs it again. A context
/// whose low two bits are not clear cannot be recorded:
/// `STATUS_INVALID_PARAMETER_2`, and the word is as if nothing had run.
///
/// # Safety
/// `run_once` points to an initialised `RTL_RUN_ONCE`; `init_fn` is an
/// `RTL_RUN_ONCE_INIT_FN`; `context` is null or writable.
pub(crate) unsafe extern "C" fn RtlRunOnceExecuteOnce(
    run_once: *mut RTL_RUN_ONCE,
    init_fn: *const c_void,
    parameter: *mut c_void,
    context: *mut *mut c_void,
) -> NTSTATUS {
    // SAFETY: caller guarantees `run_once` points to a live, aligned `RTL_RUN_ONCE`.
    let word = unsafe { word(run_once) };
    loop {
        match once::begin(word.load(Ordering::Acquire)) {
            Begin::Done(left) => {
                if !context.is_null() {
                    // SAFETY: caller guarantees non-null `context` is writable.
                    unsafe {
                        context.write_unaligned(core::ptr::with_exposed_provenance_mut(left));
                    }
                }
                return STATUS_SUCCESS;
            }
            Begin::Wait | Begin::Async => {
                wait::delay(-10_000);
            }
            Begin::Run => {
                if word
                    .compare_exchange(
                        once::NEW,
                        once::RUNNING,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_err()
                {
                    continue;
                }
                // The driver's routine, with nothing held but the
                // word, which is given back if it does not return.
                // SAFETY: caller guarantees `init_fn` is a valid `RTL_RUN_ONCE_INIT_FN`.
                let raw_ret = unsafe {
                    seh::call(
                        init_fn.addr(),
                        [run_once.addr(), parameter.addr(), context.addr(), 0],
                        &Guard::Undo {
                            undo: abandoned,
                            context: run_once.cast(),
                        },
                    )
                };
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "C-ABI LOGICAL return value is in the low 32 bits of the return register"
                )]
                let succeeded = (raw_ret as u32) != 0;
                let left = if succeeded && !context.is_null() {
                    // SAFETY: caller guarantees non-null `context` is readable after `init_fn` succeeds.
                    unsafe { context.read_unaligned() }.expose_provenance()
                } else {
                    0
                };
                let (after, status) = match once::done(left) {
                    _ if !succeeded => (once::NEW, STATUS_UNSUCCESSFUL),
                    Some(done) => (done, STATUS_SUCCESS),
                    None => (once::NEW, STATUS_INVALID_PARAMETER_2),
                };
                word.store(after, Ordering::Release);
                return status;
            }
        }
    }
}

/// [`RtlRunOnceBeginInitialize`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlrunoncebegininitialize):
/// begin one-time initialization. Returns `STATUS_PENDING` if the caller must
/// initialize and call [`RtlRunOnceComplete`], `STATUS_SUCCESS` if already
/// initialized, or `STATUS_UNSUCCESSFUL` for `RTL_RUN_ONCE_CHECK_ONLY` when
/// uninitialized.
///
/// # Safety
/// `run_once` points to an initialized `RTL_RUN_ONCE`; `context` is null or writable.
pub(crate) unsafe extern "C" fn RtlRunOnceBeginInitialize(
    run_once: *mut RTL_RUN_ONCE,
    flags: u32,
    context: *mut *mut c_void,
) -> NTSTATUS {
    if run_once.is_null() || (flags & !(RTL_RUN_ONCE_CHECK_ONLY | RTL_RUN_ONCE_ASYNC)) != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let word = unsafe { word(run_once) };
    let check_only = (flags & RTL_RUN_ONCE_CHECK_ONLY) != 0;
    let async_init = (flags & RTL_RUN_ONCE_ASYNC) != 0;
    loop {
        match once::step_begin(word, check_only, async_init) {
            BeginStep::Done(left) => {
                if !context.is_null() {
                    // SAFETY: per the contract.
                    unsafe {
                        context.write_unaligned(core::ptr::with_exposed_provenance_mut(left))
                    };
                }
                return STATUS_SUCCESS;
            }
            BeginStep::Pending => return STATUS_PENDING,
            BeginStep::NotReady => return STATUS_UNSUCCESSFUL,
            BeginStep::Invalid => return STATUS_INVALID_PARAMETER,
            BeginStep::Wait => {
                // SAFETY: called at passive/APC level during `RtlRunOnceBeginInitialize`.
                unsafe { wait::wait(None, Some(-10_000)) };
            }
        }
    }
}

/// [`RtlRunOnceComplete`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlrunoncecomplete):
/// finish one-time initialization started by [`RtlRunOnceBeginInitialize`].
///
/// # Safety
/// `run_once` points to an `RTL_RUN_ONCE` currently in the pending state.
pub(crate) unsafe extern "C" fn RtlRunOnceComplete(
    run_once: *mut RTL_RUN_ONCE,
    flags: u32,
    context: *mut c_void,
) -> NTSTATUS {
    if run_once.is_null() || (flags & !(RTL_RUN_ONCE_ASYNC | RTL_RUN_ONCE_INIT_FAILED)) != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let word = unsafe { word(run_once) };
    let async_init = (flags & RTL_RUN_ONCE_ASYNC) != 0;
    let failed = (flags & RTL_RUN_ONCE_INIT_FAILED) != 0;
    match once::complete(word, async_init, failed, context.expose_provenance()) {
        CompleteResult::Ok => STATUS_SUCCESS,
        CompleteResult::AlreadyDone => STATUS_UNSUCCESSFUL,
        CompleteResult::BadContext => STATUS_INVALID_PARAMETER_2,
        CompleteResult::Invalid => STATUS_INVALID_PARAMETER,
    }
}
