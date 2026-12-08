//! One-time initialisation: `RtlRunOnceExecuteOnce`. The word is the
//! driver's and its values are `nk_rtl::once`'s; here the driver's
//! initialisation routine is called, once, and the threads that arrive
//! meanwhile wait.
//!
//! A thread that finds the initialisation under way sleeps a
//! millisecond and looks again, where Windows queues it on the word.
//! The routine is for below `DISPATCH_LEVEL`.

#![allow(non_snake_case)]

use crate::kcore::seh::{self, Guard};
use crate::kcore::wait;
use core::ffi::c_void;
use core::sync::atomic::{AtomicUsize, Ordering};
use nk_ntabi::rtl::RTL_RUN_ONCE;
use nk_ntabi::status::*;
use nk_rtl::once::{self, Begin, BeginStep, CompleteResult};

/// The word of a driver's `RTL_RUN_ONCE`.
///
/// # Safety
/// `run_once` points to a live, aligned `RTL_RUN_ONCE`.
unsafe fn word<'a>(run_once: *mut RTL_RUN_ONCE) -> &'a AtomicUsize {
    // SAFETY: per the contract; `RTL_RUN_ONCE` is `AtomicUsize`.
    unsafe { &*run_once }
}

/// What is owed if the initialisation routine does not return: the
/// word is new again, so that the threads waiting are not left waiting
/// and one of them tries.
///
/// # Safety
/// `run_once` is the `RTL_RUN_ONCE` the unwound call was running.
unsafe fn abandoned(run_once: *mut c_void) {
    // SAFETY: per the contract.
    unsafe { word(run_once.cast()) }.store(once::NEW, Ordering::Release);
}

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

const RTL_RUN_ONCE_CHECK_ONLY: u32 = 0x0000_0001;
const RTL_RUN_ONCE_ASYNC: u32 = 0x0000_0002;
const RTL_RUN_ONCE_INIT_FAILED: u32 = 0x0000_0004;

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

#[cfg(feature = "selftest")]
/// How often the test's routine has run.
static RUNS: AtomicUsize = AtomicUsize::new(0);

#[cfg(feature = "selftest")]
/// An `RTL_RUN_ONCE_INIT_FN` for the test: fails if its parameter is
/// zero, and otherwise leaves the parameter as the context.
///
/// # Safety
/// `context` is writable, as `RtlRunOnceExecuteOnce` passes it.
unsafe extern "C" fn initialise(
    _: *mut RTL_RUN_ONCE,
    parameter: *mut c_void,
    context: *mut *mut c_void,
) -> u32 {
    RUNS.fetch_add(1, Ordering::AcqRel);
    if parameter.is_null() {
        return 0;
    }
    if !context.is_null() {
        // SAFETY: the test passes a pointer to a local.
        unsafe { context.write(parameter) };
    }
    1
}

#[cfg(feature = "selftest")]
/// The routine runs until it succeeds and never again, and every caller
/// gets the context it left. Returns the times it ran.
pub(crate) fn self_test() -> Result<u32, &'static str> {
    RUNS.store(0, Ordering::Release);
    let storage = RTL_RUN_ONCE::new(0);
    let once = (&raw const storage).cast_mut();
    let mut context = core::ptr::null_mut::<c_void>();
    let routine = initialise as *const c_void;
    let number = |n: usize| core::ptr::without_provenance_mut::<c_void>(n);
    let run = |parameter: *mut c_void, context: *mut *mut c_void| {
        // SAFETY: `once` and `context` point to live locals; `routine` is a valid init fn.
        unsafe { RtlRunOnceExecuteOnce(once, routine, parameter, context) }
    };
    if run(number(0), &raw mut context) != STATUS_UNSUCCESSFUL
        || storage.load(Ordering::Relaxed) != 0
    {
        return Err("a failed initialisation did not leave the word new");
    }
    // A context with a low bit set cannot be kept.
    if run(number(0x1001), &raw mut context) != STATUS_INVALID_PARAMETER_2
        || storage.load(Ordering::Relaxed) != 0
    {
        return Err("a context with a low bit set was recorded");
    }
    if run(number(0x1000), &raw mut context) != STATUS_SUCCESS
        || context != number(0x1000)
        || storage.load(Ordering::Relaxed) != 0x1002
    {
        return Err("a successful initialisation did not leave its context in the word");
    }
    context = core::ptr::null_mut();
    if run(number(0x2000), &raw mut context) != STATUS_SUCCESS
        || context != number(0x1000)
        || run(number(0), core::ptr::null_mut()) != STATUS_SUCCESS
    {
        return Err("an initialisation already done was not answered with its context");
    }
    match RUNS.load(Ordering::Acquire) {
        3 => Ok(3),
        _ => Err("the initialisation routine ran again after it had succeeded"),
    }
}
