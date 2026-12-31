//! WDK driver DDI exports of `kernel/executive/harderror.rs`.

#![allow(non_snake_case)]

use super::super::harderror;
use crate::kcore::thread::CurrentThread;
use crate::lib::executive::harderror::HardError;
use crate::syscall::capture::{HardErrorStrings, PreviousMode, Requestor, ddi};
use nk_ntabi::harderror::MAXIMUM_HARDERROR_PARAMETERS;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::status::{NTSTATUS, STATUS_INVALID_PARAMETER_2, STATUS_SUCCESS, into_status};

/// `ExRaiseHardError`: `NtRaiseHardError` for a driver, whose parameters and
/// strings are in kernel memory. As on Windows, `valid_response_options` is
/// not checked, a null `parameters` stands for zeros, `response` is written
/// even when the call fails, and nobody is told while the thread's hard
/// errors are disabled (`IoSetThreadHardErrorMode`).
///
/// # Safety
/// `parameters` is null or points to `number_of_parameters` values, those of
/// `unicode_string_parameter_mask` being valid `UNICODE_STRING`s' addresses,
/// and `response` is writable. Called at `PASSIVE_LEVEL`.
pub(crate) unsafe extern "C" fn ExRaiseHardError(
    error_status: NTSTATUS,
    number_of_parameters: u32,
    unicode_string_parameter_mask: u32,
    parameters: *const usize,
    valid_response_options: u32,
    response: *mut u32,
) -> NTSTATUS {
    // SAFETY: per the contract.
    let answer = |status, answer| unsafe {
        response.write_unaligned(answer);
        status
    };
    let count = number_of_parameters as usize;
    if count > MAXIMUM_HARDERROR_PARAMETERS {
        return answer(STATUS_INVALID_PARAMETER_2, 0);
    }
    if crate::process::thread_hard_errors_disabled(&CurrentThread::current()) {
        return answer(STATUS_SUCCESS, 0);
    }
    let mut error = HardError {
        status: error_status.cast_unsigned(),
        count: number_of_parameters,
        string_mask: unicode_string_parameter_mask,
        parameters: [0; MAXIMUM_HARDERROR_PARAMETERS],
        options: valid_response_options,
    };
    let mut strings = HardErrorStrings::default();
    if !parameters.is_null() {
        for index in 0..count {
            // SAFETY: per the contract, `count` values are there.
            let value = unsafe { parameters.wrapping_add(index).read_unaligned() };
            error.parameters[index] = value;
            if error.is_string(index) {
                let string = core::ptr::with_exposed_provenance::<UNICODE_STRING>(value);
                // SAFETY: per the contract, a valid string's address.
                match unsafe { ddi::capture_unicode_string(string, PreviousMode::Kernel) } {
                    Ok(text) => strings[index] = Some(text),
                    Err(failed) => return answer(failed.as_raw(), 0),
                }
            }
        }
    }
    // SAFETY: a driver raises the error, from kernel memory.
    let rq = unsafe { Requestor::kernel() };
    let (outcome, chosen) = harderror::raise(&rq, &error, &strings);
    answer(into_status(outcome), chosen)
}
