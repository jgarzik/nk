//! One-time initialisation: `RtlRunOnceExecuteOnce`. The word is the
//! driver's and its values are `nk_rtl::once`'s; here the driver's
//! initialisation routine is called, once, and the threads that arrive
//! meanwhile wait.
//!
//! A thread that finds the initialisation under way sleeps a
//! millisecond and looks again, where Windows queues it on the word.
//! The routine is for below `DISPATCH_LEVEL`.

#![allow(non_snake_case)]

pub(super) use core::ffi::c_void;
pub(super) use core::sync::atomic::{AtomicUsize, Ordering};
use nk_ntabi::rtl::RTL_RUN_ONCE;
#[cfg(feature = "selftest")]
use nk_ntabi::status::*;
use nk_rtl::once::{self};

/// The word of a driver's `RTL_RUN_ONCE`.
///
/// # Safety
/// `run_once` points to a live, aligned `RTL_RUN_ONCE`.
pub(super) unsafe fn word<'a>(run_once: *mut RTL_RUN_ONCE) -> &'a AtomicUsize {
    // SAFETY: per the contract; `RTL_RUN_ONCE` is `AtomicUsize`.
    unsafe { &*run_once }
}

/// What is owed if the initialisation routine does not return: the
/// word is new again, so that the threads waiting are not left waiting
/// and one of them tries.
///
/// # Safety
/// `run_once` is the `RTL_RUN_ONCE` the unwound call was running.
pub(super) unsafe fn abandoned(run_once: *mut c_void) {
    // SAFETY: per the contract.
    unsafe { word(run_once.cast()) }.store(once::NEW, Ordering::Release);
}

pub(super) const RTL_RUN_ONCE_CHECK_ONLY: u32 = 0x0000_0001;
pub(super) const RTL_RUN_ONCE_ASYNC: u32 = 0x0000_0002;
pub(super) const RTL_RUN_ONCE_INIT_FAILED: u32 = 0x0000_0004;

#[cfg(feature = "selftest")]
/// How often the test's routine has run.
static RUNS: AtomicUsize = AtomicUsize::new(0);

#[cfg(feature = "selftest")]
/// An `RTL_RUN_ONCE_INIT_FN` for the test: fails if its parameter is
/// zero, and otherwise leaves the parameter as the context.
///
/// # Safety
/// `context` is writable, as `RtlRunOnceExecuteOnce` passes it.
pub(super) unsafe extern "C" fn initialise(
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
        unsafe { super::exports::RtlRunOnceExecuteOnce(once, routine, parameter, context) }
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
