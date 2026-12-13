//! User-mode ETW tracing system call adapters (`NtTraceControl`, `NtTraceEvent`).

#![deny(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::trace::{
    self, ETW_FLUSH_LOGGER, ETW_GET_MAX_LOGGERS, ETW_NT_FLAGS_TRACE_EVENT, ETW_QUERY_LOGGER,
    ETW_REALTIME_CONNECT, ETW_REALTIME_DISCONNECT_BY_HANDLE, ETW_RECEIVE_NOTIFICATION,
    ETW_REGISTER_PROC_EVENT, ETW_REGISTER_UM_GUID, ETW_SEND_NOTIFICATION, ETW_START_LOGGER,
    ETW_STOP_LOGGER, ETW_UPDATE_LOGGER, MAX_EVENT_PAYLOAD, MAX_EVENT_USER_DATA_COUNT,
    MAX_LOGGER_STRING_BYTES, MAX_SESSIONS, NOTIFICATION_HEADER_SIZE, REALTIME_CONNECT_SIZE,
    REGISTER_GUID_INPUT_SIZE, REGISTER_GUID_SIZE, WMI_LOGGER_INFO_SIZE,
};
use crate::syscall::capture::{Requestor, UserInBuf, UserOut, UserOutBuf};
use nk_ntabi::etw::{ETW_REALTIME_CONNECT_CONTEXT, ETW_TRACE_EVENT_INPUT, WMI_LOGGER_INFORMATION};
use nk_ntabi::ob::Handle;
use nk_ntabi::status::{
    NtResult, NtSuccess, STATUS_ACCESS_DENIED, STATUS_BUFFER_TOO_SMALL, STATUS_INVALID_PARAMETER,
};
use nk_pod::FromBytes;

/// `NtTraceControl`: user-mode ETW session management, real-time consumer
/// connection, and provider registration/notification control.
pub(crate) fn trace_control<'s>(
    rq: &'s Requestor<'s>,
    operation: u32,
    in_buf: UserInBuf<'s>,
    in_len: u32,
    mut out_buf: UserOutBuf<'s>,
    out_len: u32,
    return_length: UserOut<'s, u32>,
) -> NtResult {
    match operation {
        ETW_START_LOGGER | ETW_STOP_LOGGER | ETW_QUERY_LOGGER | ETW_UPDATE_LOGGER
        | ETW_FLUSH_LOGGER => {
            if in_buf.is_null() || (in_len as usize) < WMI_LOGGER_INFO_SIZE {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            let cap_in = (in_len as usize).min(16 * 1024);
            let in_cap = in_buf.capture_buf_bytes(cap_in)?;
            let in_info = WMI_LOGGER_INFORMATION::read_from_prefix(in_cap.as_slice())
                .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
            let name_u16 =
                in_cap.capture_logger_unicode(in_info.LoggerName, MAX_LOGGER_STRING_BYTES)?;
            let log_file_u16 =
                in_cap.capture_logger_unicode(in_info.LogFileName, MAX_LOGGER_STRING_BYTES)?;
            let out_spec = (!out_buf.is_null()).then_some((out_buf.addr(), out_len));
            let (st, ret_len) = trace::handle_logger_control_captured(
                rq,
                operation,
                in_cap.as_slice(),
                in_info,
                name_u16,
                log_file_u16,
                out_spec,
                |bytes| out_buf.copy_from_slice(bytes),
            )?;
            return_length.write_opt(ret_len).ok();
            NtSuccess::from_status(st)
        }
        ETW_REALTIME_CONNECT => {
            if in_buf.is_null() || (in_len as usize) < REALTIME_CONNECT_SIZE {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            if out_buf.is_null() || (out_len as usize) < REALTIME_CONNECT_SIZE {
                return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
            }
            let ctx: ETW_REALTIME_CONNECT_CONTEXT = in_buf.read()?;
            let ret_len = trace::handle_realtime_connect_captured(rq, ctx, |bytes| {
                out_buf.copy_from_slice(bytes)
            })?;
            return_length.write_opt(ret_len).ok();
            Ok(NtSuccess::SUCCESS)
        }
        ETW_REALTIME_DISCONNECT_BY_HANDLE => {
            if in_buf.is_null() || in_len < 8 {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            let ch = in_buf.read::<u64>()?;
            trace::handle_realtime_disconnect_captured(rq, ch)?;
            return_length.write_opt(0u32).ok();
            Ok(NtSuccess::SUCCESS)
        }
        ETW_REGISTER_UM_GUID => {
            if in_buf.is_null()
                || out_buf.is_null()
                || (in_len as usize) < REGISTER_GUID_INPUT_SIZE
                || (out_len as usize) < REGISTER_GUID_SIZE
            {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            let copy_in = (in_len as usize).min(REGISTER_GUID_SIZE);
            let in_bytes = in_buf.capture_bytes(copy_in)?;
            let ret_len = trace::handle_register_um_guid_captured(rq, &in_bytes, |bytes| {
                out_buf.copy_from_slice(bytes)
            })?;
            return_length.write_opt(ret_len).ok();
            Ok(NtSuccess::SUCCESS)
        }
        ETW_RECEIVE_NOTIFICATION => {
            let out_cap = if out_buf.is_null() {
                0
            } else {
                out_len as usize
            };
            match trace::handle_receive_notification_captured(out_cap, |bytes| {
                out_buf.copy_from_slice(bytes)
            }) {
                Ok((more, written)) => {
                    return_length.write_opt(written).ok();
                    Ok(if more {
                        NtSuccess::MORE_ENTRIES
                    } else {
                        NtSuccess::SUCCESS
                    })
                }
                Err((st, need)) => {
                    if let Some(n) = need {
                        return_length.write_opt(n).ok();
                    }
                    Err(st.into())
                }
            }
        }
        ETW_SEND_NOTIFICATION => {
            if !trace::caller_can_control_etw(rq) {
                return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
            }
            if in_buf.is_null() || (in_len as usize) < NOTIFICATION_HEADER_SIZE {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            let cap_in = (in_len as usize).min(16 * 1024);
            let in_bytes = in_buf.capture_bytes(cap_in)?;
            let out_cap = if out_buf.is_null() {
                0
            } else {
                out_len as usize
            };
            let copy_out = trace::handle_send_notification_captured(&in_bytes, out_cap, |bytes| {
                out_buf.copy_from_slice(bytes)
            })?;
            return_length.write_opt(copy_out).ok();
            Ok(NtSuccess::SUCCESS)
        }
        ETW_REGISTER_PROC_EVENT => {
            if in_buf.is_null() || in_len < 4 {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            let ev_h = if in_len >= 8 {
                in_buf.read::<u64>()?
            } else {
                u64::from(in_buf.read::<u32>()?)
            };
            trace::handle_register_proc_event_captured(rq, ev_h)?;
            return_length.write_opt(0u32).ok();
            Ok(NtSuccess::SUCCESS)
        }
        ETW_GET_MAX_LOGGERS => {
            if out_buf.is_null() || out_len < 4 {
                return_length.write_opt(4u32).ok();
                return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
            }
            out_buf.write::<u32>(u32::try_from(MAX_SESSIONS).unwrap_or(u32::MAX))?;
            return_length.write_opt(4u32).ok();
            Ok(NtSuccess::SUCCESS)
        }
        _ => {
            return_length.write_opt(0u32).ok();
            Ok(NtSuccess::SUCCESS)
        }
    }
}

/// `NtTraceEvent`: emit a user-mode ETW event and deliver it to any real-time
/// consumer attached to a session that has enabled the provider.
pub(crate) fn trace_event<'s>(
    rq: &'s Requestor<'s>,
    trace_handle: Handle,
    flags: u32,
    field_size: u32,
    fields: UserInBuf<'s>,
) -> NtResult {
    if fields.is_null() || field_size == 0 || field_size > 65536 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let raw_cap = fields.capture_buf()?;
    let payload = if (flags & ETW_NT_FLAGS_TRACE_EVENT) == ETW_NT_FLAGS_TRACE_EVENT
        && let Some(ev_in) = ETW_TRACE_EVENT_INPUT::read_from_prefix(raw_cap.as_slice())
    {
        Some((
            ev_in,
            raw_cap.capture_etw_event_payload(
                &ev_in,
                MAX_EVENT_USER_DATA_COUNT,
                MAX_EVENT_PAYLOAD,
            )?,
        ))
    } else {
        None
    };
    trace::deliver_trace_event_captured(rq, trace_handle, payload)
}
