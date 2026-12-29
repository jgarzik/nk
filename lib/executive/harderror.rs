//! What `NtRaiseHardError` decides before and after the port that hard
//! errors go to is asked: which arguments are refused, whether the error
//! is reported at all, the message, and the answer in the reply.

extern crate alloc;

use alloc::collections::TryReserveError;
use alloc::string::String;
use core::fmt::Write as _;
use nk_ntabi::alpc::PORT_MESSAGE;
use nk_ntabi::harderror::*;
use nk_ntabi::status::NTSTATUS;

/// The bytes of a `HARDERROR_MSG` that follow its `PORT_MESSAGE`.
pub const BODY: usize = size_of::<HARDERROR_MSG>() - size_of::<PORT_MESSAGE>();

/// Where the answer is in the message's body.
const RESPONSE_AT: usize =
    core::mem::offset_of!(HARDERROR_MSG, Response) - size_of::<PORT_MESSAGE>();

/// An argument that `NtRaiseHardError` refuses without looking further.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// Too many parameters, or a count and an array that disagree
    /// (`STATUS_INVALID_PARAMETER_2`).
    Parameters,
    /// No such set of answers (`STATUS_INVALID_PARAMETER_4`).
    Options,
}

/// Judge the arguments that need no memory read, in the order Windows
/// does: the count first, then the answers offered.
pub const fn check(count: u32, has_parameters: bool, options: u32) -> Result<(), Refused> {
    if count as usize > MAXIMUM_HARDERROR_PARAMETERS || (count != 0) != has_parameters {
        return Err(Refused::Parameters);
    }
    if options > OPTION_CANCEL_TRY_CONTINUE {
        return Err(Refused::Options);
    }
    Ok(())
}

/// A hard error whose arguments are in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HardError {
    /// As the caller gave it, [`HARDERROR_OVERRIDE_ERRORMODE`] included.
    pub status: u32,
    pub count: u32,
    /// Which parameters are addresses of a `UNICODE_STRING`.
    pub string_mask: u32,
    pub parameters: [usize; MAXIMUM_HARDERROR_PARAMETERS],
    pub options: u32,
}

impl HardError {
    /// Whether parameter `index` is the address of a string. Bits of the
    /// mask past the count say nothing.
    pub const fn is_string(&self, index: usize) -> bool {
        index < self.count as usize && self.string_mask >> index & 1 != 0
    }

    /// Whether the error stops the system: the caller asked for a shutdown,
    /// and the status is an error and not a warning.
    pub const fn stops_the_system(&self) -> bool {
        self.options == OPTION_SHUTDOWN_SYSTEM && self.status >> 30 == 3
    }

    /// Whether the error is reported when the error mode of the process is
    /// `process` (`ProcessDefaultHardErrorMode`) and that of the thread is
    /// `thread` (`TEB.HardErrorMode`). The thread's word is the last one.
    pub const fn is_reported(&self, process: u32, thread: u32) -> bool {
        thread & THREAD_FAILS_CRITICAL_ERRORS == 0
            && (process & PROCESS_REPORTS_HARD_ERRORS != 0
                || self.status & HARDERROR_OVERRIDE_ERRORMODE != 0)
    }

    /// The status the port's owner is told.
    pub const fn reported_status(&self) -> NTSTATUS {
        (self.status & !HARDERROR_OVERRIDE_ERRORMODE).cast_signed()
    }

    /// The message's body, for an error raised at `time`.
    pub fn body(&self, time: i64) -> [u8; BODY] {
        let mut body = [0u8; BODY];
        let mut at = 0;
        let mut put = |bytes: &[u8]| {
            body[at..at + bytes.len()].copy_from_slice(bytes);
            at += bytes.len();
        };
        put(&self.reported_status().to_le_bytes());
        put(&0u32.to_le_bytes());
        put(&time.to_le_bytes());
        put(&self.options.to_le_bytes());
        put(&RESPONSE_RETURN_TO_CALLER.to_le_bytes());
        put(&self.count.to_le_bytes());
        put(&self.string_mask.to_le_bytes());
        for (index, parameter) in self.parameters.iter().enumerate() {
            let sent = if index < self.count as usize {
                *parameter as u64
            } else {
                0
            };
            put(&sent.to_le_bytes());
        }
        body
    }
}

/// Append a UTF-16 hard-error parameter string to `out`, quoted and with all
/// control characters, quotes, and backslashes escaped so a user program
/// cannot inject raw newlines, ANSI escapes, or fake kernel lines into the
/// console log.
pub fn append_escaped_log(units: &[u16], out: &mut String) -> Result<(), TryReserveError> {
    out.try_reserve(units.len().saturating_add(3))?;
    out.push('"');
    for decoded in core::char::decode_utf16(units.iter().copied()) {
        let ch = decoded.unwrap_or(core::char::REPLACEMENT_CHARACTER);
        match ch {
            '\\' => {
                out.try_reserve(2)?;
                out.push_str("\\\\");
            }
            '"' => {
                out.try_reserve(2)?;
                out.push_str("\\\"");
            }
            '\n' => {
                out.try_reserve(2)?;
                out.push_str("\\n");
            }
            '\r' => {
                out.try_reserve(2)?;
                out.push_str("\\r");
            }
            '\t' => {
                out.try_reserve(2)?;
                out.push_str("\\t");
            }
            c if c.is_control() => {
                out.try_reserve(10)?;
                if write!(out, "\\u{{{:x}}}", u32::from(c)).is_err() {
                    out.push('?');
                }
            }
            c => {
                out.try_reserve(c.len_utf8())?;
                out.push(c);
            }
        }
    }
    out.try_reserve(2)?;
    out.push_str("\" ");
    Ok(())
}

/// The answer in a reply whose body is `reply`. One too short to hold an
/// answer, or whose answer is none that exists, returns to the caller.
pub fn response(reply: &[u8]) -> u32 {
    match reply.get(RESPONSE_AT..).and_then(<[u8]>::first_chunk) {
        Some(bytes) => match u32::from_le_bytes(*bytes) {
            answer @ ..=RESPONSE_CONTINUE => answer,
            _ => RESPONSE_RETURN_TO_CALLER,
        },
        None => RESPONSE_RETURN_TO_CALLER,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ERROR: HardError = HardError {
        status: 0xC000_0005,
        count: 2,
        string_mask: 0xFFFF_FFFD,
        parameters: [0x1234, 0x5678, 9, 9, 9],
        options: OPTION_OK,
    };

    #[test]
    fn escaped_log_strips_raw_control_characters() {
        let evil: alloc::vec::Vec<u16> = "ok\r\nBUGCHECK: fake\t\x1b[31m\x00\"\\end\u{0085}"
            .encode_utf16()
            .collect();
        let mut out = String::new();
        append_escaped_log(&evil, &mut out).unwrap();
        assert!(
            !out.chars().any(char::is_control),
            "raw control char: {out:?}"
        );
        assert_eq!(
            out,
            "\"ok\\r\\nBUGCHECK: fake\\t\\u{1b}[31m\\u{0}\\\"\\\\end\\u{85}\" "
        );
    }

    #[test]
    fn arguments_are_refused_as_windows_refuses_them() {
        assert_eq!(check(0, false, OPTION_OK), Ok(()));
        assert_eq!(check(5, true, OPTION_CANCEL_TRY_CONTINUE), Ok(()));
        assert_eq!(check(6, true, OPTION_OK), Err(Refused::Parameters));
        assert_eq!(
            check(0x8000_0000, true, OPTION_OK),
            Err(Refused::Parameters)
        );
        assert_eq!(check(1, false, OPTION_OK), Err(Refused::Parameters));
        assert_eq!(check(0, true, OPTION_OK), Err(Refused::Parameters));
        assert_eq!(check(1, true, 9), Err(Refused::Options));
        // The count is judged first.
        assert_eq!(check(6, true, 99), Err(Refused::Parameters));
    }

    #[test]
    fn the_modes_and_the_status_decide_who_is_told() {
        assert!(ERROR.is_reported(1, 0));
        assert!(ERROR.is_reported(0x8001, 0x60));
        assert!(!ERROR.is_reported(1, 0x10));
        for mode in [0, 2, 4, 0x8000] {
            assert!(!ERROR.is_reported(mode, 0));
            let insists = HardError {
                status: 0xD000_0005,
                ..ERROR
            };
            assert!(insists.is_reported(mode, 0));
            assert!(!insists.is_reported(mode, 0x10));
            assert_eq!(insists.reported_status(), ERROR.reported_status());
        }
        // Only that one bit insists.
        let other = HardError {
            status: 0xE000_0001,
            ..ERROR
        };
        assert!(!other.is_reported(0, 0));
    }

    #[test]
    fn only_an_error_stops_the_system() {
        let shutdown = HardError {
            options: OPTION_SHUTDOWN_SYSTEM,
            ..ERROR
        };
        assert!(shutdown.stops_the_system());
        assert!(!ERROR.stops_the_system());
        for status in [5, 0x4000_0005, 0x8000_0005] {
            assert!(!HardError { status, ..shutdown }.stops_the_system());
        }
    }

    #[test]
    fn mask_bits_past_the_count_name_no_string() {
        assert!(ERROR.is_string(0));
        assert!(!ERROR.is_string(1));
        assert!(!ERROR.is_string(2));
        assert!(!ERROR.is_string(31));
    }

    #[test]
    fn the_body_is_laid_out_as_harderror_msg() {
        let body = ERROR.body(0x0102_0304_0506_0708);
        let word = |at: usize| u32::from_le_bytes(*body[at - 40..].first_chunk().unwrap());
        let long = |at: usize| u64::from_le_bytes(*body[at - 40..].first_chunk().unwrap());
        assert_eq!(word(40), 0xC000_0005);
        assert_eq!(long(48), 0x0102_0304_0506_0708);
        assert_eq!(word(56), OPTION_OK);
        assert_eq!(word(60), 0);
        assert_eq!(word(64), 2);
        assert_eq!(word(68), 0xFFFF_FFFD);
        assert_eq!([long(72), long(80), long(88)], [0x1234, 0x5678, 0]);
        assert_eq!([long(96), long(104)], [0, 0]);
    }

    #[test]
    fn the_answer_comes_from_the_reply() {
        let mut reply = ERROR.body(0);
        for (sent, answer) in [(0, 0), (6, 6), (10, 10), (11, 0), (u32::MAX, 0)] {
            reply[20..24].copy_from_slice(&u32::to_le_bytes(sent));
            assert_eq!(response(&reply), answer);
        }
        reply[20..24].copy_from_slice(&8u32.to_le_bytes());
        assert_eq!(response(&reply[..24]), 8);
        assert_eq!(response(&reply[..23]), 0);
        assert_eq!(response(&[]), 0);
    }
}
