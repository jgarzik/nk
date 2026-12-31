//! Debug and native console system call adapters (`NtDisplayString`,
//! `NtDrawText`, `NtQueryDebugFilterState`, `NtSetDebugFilterState`,
//! `NtSystemDebugControl`).

#![deny(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use crate::syscall::capture::{Requestor, Unsupported, UserIn};
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::status::{NtResult, NtSuccess, STATUS_ACCESS_DENIED, STATUS_DEBUGGER_INACTIVE};

/// `NtDisplayString`: print a native user-mode UTF-16 message to the diagnostic console.
pub(crate) fn display_string(_rq: &Requestor<'_>, string: UserIn<'_, UNICODE_STRING>) -> NtResult {
    let wide = string.capture_unicode_string()?;
    let text: alloc::string::String = char::decode_utf16(wide.iter().copied())
        .map(|r| r.unwrap_or('?'))
        .filter(|&c| c != '\r')
        .collect();
    if !text.is_empty() {
        super::print(format_args!("{text}"));
    }
    Ok(NtSuccess::SUCCESS)
}

/// `NtDrawText`: draw native boot-time text (routed to the diagnostic console via `display_string`).
pub(crate) fn draw_text(rq: &Requestor<'_>, text: UserIn<'_, UNICODE_STRING>) -> NtResult {
    display_string(rq, text)
}

/// `NtQueryDebugFilterState`: report whether debug output is enabled for
/// `(component_id, level)` via the kernel's `DbgPrintEx` filter masks.
pub(crate) fn query_debug_filter_state(
    rq: &Requestor<'_>,
    component_id: u32,
    level: u32,
) -> NtResult {
    if super::dbgprint_user() && rq.is_user() {
        return Ok(nk_ntabi::nt_ok!(1));
    }
    NtSuccess::from_status(i32::from(crate::rtl::print::debug_filter_passes(
        component_id,
        level,
    )))
}

/// `NtSetDebugFilterState`: update the kernel's `DbgPrintEx` filter mask for
/// `(component_id, level)`. User-mode callers require `SeDebugPrivilege`.
pub(crate) fn set_debug_filter_state(
    rq: &Requestor<'_>,
    component_id: u32,
    level: u32,
    state: u8,
) -> NtResult {
    if rq.is_user()
        && !crate::security::access::has_privilege_id(
            crate::lib::security::token::SE_DEBUG_PRIVILEGE,
            rq,
        )
    {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
    }
    NtSuccess::from_status(crate::rtl::print::set_debug_filter_state(
        component_id,
        level,
        state != 0,
    ))
}

/// `NtSystemDebugControl` (slot 445, 6 args / 2 stack): no kernel debugger is
/// attached; returns `STATUS_DEBUGGER_INACTIVE`.
pub(crate) fn system_debug_control(
    _rq: &Requestor<'_>,
    _command: u32,
    input_buffer: Unsupported,
    _input_buffer_length: u32,
    output_buffer: Unsupported,
    _output_buffer_length: u32,
    return_length: Unsupported,
) -> NtResult {
    input_buffer.ignore("kernel debugger inactive; always returns STATUS_DEBUGGER_INACTIVE");
    output_buffer.ignore("kernel debugger inactive; always returns STATUS_DEBUGGER_INACTIVE");
    return_length.ignore("kernel debugger inactive; always returns STATUS_DEBUGGER_INACTIVE");
    Err(nk_ntabi::nt_err!(STATUS_DEBUGGER_INACTIVE))
}
