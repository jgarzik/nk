//! Hard errors: `NtRaiseHardError` and the kernel-mode calls that raise one.
//!
//! An error goes to the exception port of the process that raises it, or
//! else to the default hard-error port, which is `csrss.exe`'s, and the
//! raising thread waits for the answer; `alpc::harderror` is that leg, and
//! [`nk_executive::harderror`] holds the rules. An error raised to shut the
//! system down stops it here, whatever the process's error mode is and
//! before any port is asked.

#![deny(unsafe_code)]

use crate::alpc::harderror as ports;
use crate::process::process;
use crate::syscall::capture::{HardErrorStrings, Requestor, current_thread_error_mode};
use alloc::string::String;
use nk_executive::harderror::{HardError, Refused, check, response};
use nk_ntabi::harderror::{
    MAXIMUM_HARDERROR_PARAMETERS, OPTION_SHUTDOWN_SYSTEM, RESPONSE_RETURN_TO_CALLER,
};
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::status::*;

/// The arguments of a hard error whose parameters are still to be captured,
/// or the status that refuses them.
pub(super) fn judge(
    status: NTSTATUS,
    count: u32,
    string_mask: u32,
    has_parameters: bool,
    options: u32,
) -> Result<HardError, NtError> {
    check(count, has_parameters, options).map_err(|refused| match refused {
        Refused::Parameters => nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_2),
        Refused::Options => nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER_4),
    })?;
    Ok(HardError {
        status: status.cast_unsigned(),
        count,
        string_mask,
        parameters: [0; MAXIMUM_HARDERROR_PARAMETERS],
        options,
    })
}

/// Raise `error`: what the call returns, and the answer it hands back,
/// which is there to write even when the call fails.
pub(super) fn raise(
    rq: &Requestor<'_>,
    error: &HardError,
    strings: &HardErrorStrings,
) -> (NtResult, u32) {
    let unanswered = |outcome| (outcome, RESPONSE_RETURN_TO_CALLER);
    if error.options == OPTION_SHUTDOWN_SYSTEM
        && let Err(refused) = rq.require_privilege(nk_security::token::SE_SHUTDOWN_PRIVILEGE)
    {
        return unanswered(Err(refused));
    }
    if error.stops_the_system() {
        stop(error, strings);
    }
    let mode =
        process::with_active_address_space(process::Process::default_hard_error_mode).unwrap_or(0);
    let reported = error.is_reported(mode, current_thread_error_mode());
    log(error, strings, reported);
    if !reported {
        return unanswered(Ok(NtSuccess::SUCCESS));
    }
    let Some(port) = process::current_exception_port().or_else(ports::default_port) else {
        return unanswered(Ok(NtSuccess::SUCCESS));
    };
    let body = error.body(crate::kcore::time::system_time().cast_signed());
    match ports::ask(&port, rq.mode(), &body) {
        Ok(reply) => (Ok(NtSuccess::SUCCESS), response(&reply)),
        Err(failed) => unanswered(Err(failed)),
    }
}

/// Stop the system with the error's status as the bugcheck code and its
/// first four parameters as the bugcheck's; one that is a string becomes
/// the address of a copy the kernel holds.
fn stop(error: &HardError, strings: &HardErrorStrings) -> ! {
    let copies: [Option<UNICODE_STRING>; MAXIMUM_HARDERROR_PARAMETERS] =
        core::array::from_fn(|index| {
            let text = strings[index].as_ref()?;
            let length = u16::try_from(text.len() * 2).ok()?;
            Some(UNICODE_STRING {
                Length: length,
                MaximumLength: length,
                Buffer: text.as_ptr().cast_mut(),
            })
        });
    let mut data = [0usize; 5];
    data[0] = error.status as usize;
    for (index, slot) in data[1..].iter_mut().enumerate() {
        *slot = match &copies[index] {
            Some(copy) => core::ptr::from_ref(copy).addr(),
            None => error.parameters[index],
        };
    }
    crate::debug::bugcheck_with(
        data,
        format_args!(
            "0x{:08X} a hard error shut the system down ({:#x}, {:#x}, {:#x}, {:#x}) {}",
            error.status,
            data[1],
            data[2],
            data[3],
            data[4],
            texts(strings)
        ),
    )
}

/// Say on the console that `error` was raised. NK's own: Windows leaves the
/// telling to the port's owner.
fn log(error: &HardError, strings: &HardErrorStrings, reported: bool) {
    kprintln!(
        "ex: hard error {:#010x} in pid {}, {} parameters {:x?} {}{}",
        error.status,
        process::current_pid(),
        error.count,
        &error.parameters[..error.count as usize],
        texts(strings),
        if reported { "" } else { "(not reported)" },
    );
}

/// The strings among the parameters, for people.
fn texts(strings: &HardErrorStrings) -> String {
    let mut all = String::new();
    for text in strings.iter().flatten() {
        let head = &text[..text.len().min(256)];
        if let Ok(head) = crate::rt::try_utf16_lossy(head)
            && all.try_reserve(head.len() + 3).is_ok()
        {
            all.push('"');
            all.push_str(&head);
            all.push_str("\" ");
        }
    }
    all
}
