//! WDK driver DDI exports extracted from `kernel/kcore/seh.rs`.

#![allow(non_snake_case)]

use super::super::seh::{self, unwind};
use crate::arch::seh::{Context, DispatcherContext};
use nk_ntabi::seh::EXCEPTION_RECORD;

/// `_local_unwind`: what compiled code calls to leave a `__try` early,
/// by `goto` or `return`. Unwinds to `target` in the frame `frame`,
/// the caller's own, which runs the `__finally` blocks of the scopes
/// being left.
///
/// # Safety
/// As [`unwind`], with no exception.
pub(crate) unsafe extern "C" fn _local_unwind(frame: u64, target: u64) -> ! {
    // SAFETY: per the contract.
    unsafe { unwind(frame, target, core::ptr::null_mut(), 0) }
}

/// `__C_specific_handler`: the language handler of C functions with
/// `__try`. Searching, it asks the filters of the `__except` scopes
/// around the frame's program counter, innermost first, and unwinds to
/// the block of the first that accepts. Unwinding, it runs the
/// `__finally` blocks of the scopes being left. The scope table and its
/// search are `crate::lib::unwind::scope`.
///
/// # Safety
/// Called by the dispatcher, or by a driver's own handler passing on
/// what the dispatcher gave it.
pub(crate) unsafe extern "C" fn __C_specific_handler(
    record: *mut EXCEPTION_RECORD,
    frame: u64,
    context: *mut Context,
    dispatcher: *mut DispatcherContext,
) -> u32 {
    // SAFETY: forwarded directly from the WDK ABI boundary to `seh::__C_specific_handler`.
    unsafe { seh::__C_specific_handler(record, frame, context, dispatcher) }
}
