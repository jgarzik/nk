//! Architecture-neutral system call adapters for context restoration and
//! user-mode exception raising (`NtContinue`, `NtContinueEx`, `NtRaiseException`).

#![deny(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::seh::Context;
use crate::syscall::capture::{Requestor, UserContinueArg, UserIn};
use nk_ntabi::seh::EXCEPTION_RECORD;
use nk_ntabi::status::{NtResult, STATUS_INVALID_PARAMETER};

/// [`NtContinue`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwcontinue):
/// restore the calling thread's user-mode `CONTEXT` and optionally test for alerts/user APCs.
pub(crate) fn continue_thread(
    rq: &Requestor<'_>,
    context_record: UserIn<'_, Context>,
    test_alert: u8,
) -> NtResult {
    if context_record.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let ctx = context_record.read()?;
    super::continue_with_context(rq, &ctx, test_alert != 0)
}

/// `NtContinueEx`: Windows 10 extended `NtContinue` accepting either a boolean
/// (`0`/`1`) or a pointer to `KCONTINUE_ARGUMENT` as `continue_argument`.
pub(crate) fn continue_ex(
    rq: &Requestor<'_>,
    context_record: UserIn<'_, Context>,
    continue_argument: UserContinueArg<'_>,
) -> NtResult {
    if context_record.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let ctx = context_record.read()?;
    let test_alert = continue_argument.test_alert()?;
    super::continue_with_context(rq, &ctx, test_alert)
}

/// `NtRaiseException`: raise a user-mode exception (`first_chance != 0` dispatches
/// to `KiUserExceptionDispatcher`; `first_chance == 0` terminates the process).
pub(crate) fn raise_exception(
    _rq: &Requestor<'_>,
    exception_record: UserIn<'_, EXCEPTION_RECORD>,
    context_record: UserIn<'_, Context>,
    first_chance: u8,
) -> NtResult {
    if exception_record.is_null() || context_record.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let exc = exception_record.read()?;
    let ctx = context_record.read()?;
    super::raise_exception_captured(&exc, &ctx, first_chance)
}
