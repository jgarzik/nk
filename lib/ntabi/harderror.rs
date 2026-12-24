//! Hard errors: what `NtRaiseHardError` takes and what the owner of a
//! hard-error port (`csrss.exe`) receives.
//!
//! `HARDERROR_MSG` and the enumerations are as the public symbols of
//! `combase.dll` give them.

use crate::alpc::PORT_MESSAGE;
use crate::status::NTSTATUS;
use core::mem::{offset_of, size_of};

/// The most parameters a hard error carries.
pub const MAXIMUM_HARDERROR_PARAMETERS: usize = 5;

/// In an error's status: tell the user even if the process's error mode
/// says not to. The port's owner receives the status without it.
pub const HARDERROR_OVERRIDE_ERRORMODE: u32 = 0x1000_0000;

/// `ProcessDefaultHardErrorMode`: raise the process's hard errors. Clear,
/// they go unreported unless they carry [`HARDERROR_OVERRIDE_ERRORMODE`].
pub const PROCESS_REPORTS_HARD_ERRORS: u32 = 1;

/// `TEB.HardErrorMode` (`RTL_ERRORMODE_FAILCRITICALERRORS`): the thread wants
/// none of its hard errors reported, not even one that insists.
pub const THREAD_FAILS_CRITICAL_ERRORS: u32 = 0x10;

// `HARDERROR_RESPONSE_OPTION`: which answers the user is offered.
pub const OPTION_ABORT_RETRY_IGNORE: u32 = 0;
pub const OPTION_OK: u32 = 1;
pub const OPTION_OK_CANCEL: u32 = 2;
pub const OPTION_RETRY_CANCEL: u32 = 3;
pub const OPTION_YES_NO: u32 = 4;
pub const OPTION_YES_NO_CANCEL: u32 = 5;
pub const OPTION_SHUTDOWN_SYSTEM: u32 = 6;
pub const OPTION_OK_NO_WAIT: u32 = 7;
pub const OPTION_CANCEL_TRY_CONTINUE: u32 = 8;

// `HARDERROR_RESPONSE`: the answer.
pub const RESPONSE_RETURN_TO_CALLER: u32 = 0;
pub const RESPONSE_NOT_HANDLED: u32 = 1;
pub const RESPONSE_ABORT: u32 = 2;
pub const RESPONSE_CANCEL: u32 = 3;
pub const RESPONSE_IGNORE: u32 = 4;
pub const RESPONSE_NO: u32 = 5;
pub const RESPONSE_OK: u32 = 6;
pub const RESPONSE_RETRY: u32 = 7;
pub const RESPONSE_YES: u32 = 8;
pub const RESPONSE_TRY_AGAIN: u32 = 9;
pub const RESPONSE_CONTINUE: u32 = 10;

/// `HARDERROR_MSG` (112 bytes): an `LPC_ERROR_EVENT` message. The reply is
/// the same structure with `Response` filled in.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HARDERROR_MSG {
    pub h: PORT_MESSAGE,
    pub Status: NTSTATUS,
    pub _pad: u32,
    pub ErrorTime: i64,
    pub ValidResponseOptions: u32,
    pub Response: u32,
    pub NumberOfParameters: u32,
    pub UnicodeStringParameterMask: u32,
    pub Parameters: [usize; MAXIMUM_HARDERROR_PARAMETERS],
}

const _: () = {
    assert!(size_of::<HARDERROR_MSG>() == 112);
    assert!(offset_of!(HARDERROR_MSG, Status) == 40);
    assert!(offset_of!(HARDERROR_MSG, ErrorTime) == 48);
    assert!(offset_of!(HARDERROR_MSG, ValidResponseOptions) == 56);
    assert!(offset_of!(HARDERROR_MSG, Response) == 60);
    assert!(offset_of!(HARDERROR_MSG, NumberOfParameters) == 64);
    assert!(offset_of!(HARDERROR_MSG, UnicodeStringParameterMask) == 68);
    assert!(offset_of!(HARDERROR_MSG, Parameters) == 72);
};
