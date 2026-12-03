//! Legacy LPC system services and kernel `Lpc*` exports, unified onto the
//! shared ALPC cores (`connect_core`, `send_wait_receive_core`,
//! `create_port_with_params`, `finish_accept_server_port`).

use super::msg::{
    NtAlpcSendWaitReceivePort, capture_port_message, send_wait_receive_core,
    wait_for_inbox_message, write_port_message,
};
use super::port::{
    ConnectRequest, connect_core, create_port_with_params, finish_accept_server_port,
};
use super::{
    AlpcPort, KernelReplyOutcome, MAX_INLINE_MSG, PAGE_READWRITE, PORT_ALL_ACCESS, ReadyWake,
    SECTION_MAP_READ, SECTION_MAP_WRITE, STATE, alpc_err, current_ids,
    lookup_delivered_connect_port, open_port_handle, record_delivered_sender, ref_port,
    release_handle_transfer, release_handle_transfers, remove_delivered_sender,
};
use crate::mm::view;
use crate::ob::object::ObRef;
use crate::ob::{handle, object};
use crate::ps;
use crate::svc::capture;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::size_of;
use nk_alpc::MessageId;
use nk_ntabi::alpc::*;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::ob::OBJECT_ATTRIBUTES;
use nk_ntabi::se::SECURITY_QUALITY_OF_SERVICE;
use nk_ntabi::status::*;

/// `NtConnectPort` (8 args, 4 stack): legacy LPC connection (used by `smss.exe`
/// and `ntdll!RtlConnectToSm`), delegated onto [`connect_core`].
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtConnectPort(
    port_handle: *mut *mut c_void,
    port_name: *const UNICODE_STRING,
    security_qos: *const SECURITY_QUALITY_OF_SERVICE,
    client_view: *mut PORT_VIEW,
    _server_view: *mut REMOTE_PORT_VIEW,
    max_message_length: *mut u32,
    connection_information: *mut u8,
    connection_information_length: *mut u32,
) -> NTSTATUS {
    let mode = capture::mode();
    let qos_imp = if security_qos.is_null() {
        nk_alpc::SECURITY_IMPERSONATION
    } else {
        // SAFETY: per the contract.
        match unsafe { capture::read(security_qos, mode) } {
            Ok(q) if q.Length >= 8 => q.ImpersonationLevel,
            Ok(_) => nk_alpc::SECURITY_IMPERSONATION,
            Err(st) => return st,
        }
    };
    // SAFETY: per the contract.
    let name = match unsafe { capture::capture_unicode_string(port_name, mode) } {
        Ok(n) => n,
        Err(st) => return st,
    };
    let conn_len = if connection_information.is_null() || connection_information_length.is_null() {
        0usize
    } else {
        // SAFETY: per the contract.
        match unsafe { capture::read(connection_information_length, mode) } {
            Ok(n) => (n as usize).min(MAX_INLINE_MSG),
            Err(st) => return st,
        }
    };
    let conn_payload = if conn_len > 0 {
        // SAFETY: per the contract.
        match unsafe { capture::capture_bytes(connection_information, conn_len, mode) } {
            Ok(b) => b,
            Err(st) => return st,
        }
    } else {
        Vec::new()
    };

    // Optional LPC `ClientView` (`PORT_VIEW`): map the client's section into the
    // caller's address space and hand the referenced section to `connect_core`
    // so it is owned directly by the new client communication port.
    let mut mapped_view: Option<(PORT_VIEW, u64)> = None;
    let mut client_section: Option<(ObRef, u64, usize)> = None;
    if !client_view.is_null() {
        // SAFETY: per the contract.
        let mut pv = match unsafe { capture::read(client_view, mode) } {
            Ok(v) => v,
            Err(st) => return st,
        };
        if !pv.SectionHandle.is_null() && pv.ViewSize > 0 {
            let (sec_ref, _) = match handle::reference_typed::<crate::mm::section::Section>(
                nk_ntabi::ob::Handle::from_raw(pv.SectionHandle),
                SECTION_MAP_READ | SECTION_MAP_WRITE,
                capture::handle_mode(mode),
            ) {
                Ok(found) => found,
                Err(st) => return st,
            };
            let cur_proc = ps::process::PsGetCurrentProcess();
            // SAFETY: current process is live.
            let Some(space) = (unsafe { ps::process::address_space(cur_proc) }) else {
                return STATUS_INVALID_HANDLE;
            };
            let sec_offset = u64::from(pv.SectionOffset);
            // SAFETY: `sec_ref` is a live `SECTION_TYPE` object.
            let (cbase, csize, _) = match unsafe {
                view::map_view_in_space(
                    sec_ref.as_ptr(),
                    space,
                    0,
                    sec_offset,
                    pv.ViewSize as u64,
                    0,
                    PAGE_READWRITE,
                    nk_mm::vad::USER_PROBE_VA,
                )
            } {
                Ok(m) => m,
                Err(st) => return st,
            };
            pv.ViewBase = core::ptr::with_exposed_provenance_mut(cbase as usize);
            pv.ViewSize = csize as usize;
            mapped_view = Some((pv, cbase));
            client_section = Some((sec_ref.into_untyped(), sec_offset, csize as usize));
        }
    }

    let unmap_client_view = |mapped: Option<(PORT_VIEW, u64)>| {
        if let Some((_, cbase)) = mapped {
            let _ = crate::mm::view::NtUnmapViewOfSection(
                nk_ntabi::ob::Handle::CURRENT_PROCESS,
                core::ptr::with_exposed_provenance_mut(cbase as usize),
            );
        }
    };

    let connected = match connect_core(ConnectRequest {
        root: core::ptr::null_mut(),
        name: &name,
        oa_attrs: 0,
        port_flags: 0,
        max_len: 0,
        qos_imp,
        is_async: false,
        alertable: false,
        timeout: None,
        payload: conn_payload,
        msg_ctx: 0,
        conn_cb_id: 0,
        view_tx: None,
        client_section,
        mode,
    }) {
        Ok(c) => c,
        Err(st) => {
            unmap_client_view(mapped_view);
            return st;
        }
    };

    match connected.outcome {
        Some(KernelReplyOutcome::Accepted { payload, .. }) => {
            if let (Some((mut pv, _)), Some(sec_id)) = (mapped_view, connected.client_sec_id) {
                let remote_base = STATE
                    .read()
                    .engine
                    .port_meta(connected.client_id)
                    .and_then(|meta| meta.sections.iter().find(|s| s.id == sec_id))
                    .map_or(0u64, |s| s.remote_view_base);
                pv.ViewRemoteBase = core::ptr::with_exposed_provenance_mut(remote_base as usize);
                // SAFETY: per the contract.
                let _ = unsafe { capture::write(client_view, pv, mode) };
            }
            if !connection_information.is_null() && !connection_information_length.is_null() {
                let copy = payload.len().min(conn_len);
                if copy > 0 {
                    // SAFETY: per the contract.
                    let _ = unsafe {
                        capture::copy_to_caller(connection_information, &payload[..copy], mode)
                    };
                }
                // SAFETY: per the contract.
                let _ = unsafe {
                    capture::write(connection_information_length, payload.len() as u32, mode)
                };
            }
            if !max_message_length.is_null() {
                let max_l = STATE
                    .read()
                    .engine
                    .basic_info(connected.client_id)
                    .map(|i| i.3.min(u32::MAX as usize) as u32)
                    .unwrap_or(4096);
                // SAFETY: per the contract.
                let _ = unsafe { capture::write(max_message_length, max_l, mode) };
            }
            let h = match open_port_handle(connected.client_obj.as_ptr(), PORT_ALL_ACCESS, 0, mode)
            {
                Ok(h) => h,
                Err(st) => {
                    unmap_client_view(mapped_view);
                    return st;
                }
            };
            // SAFETY: per the contract.
            if let Err(st) = unsafe { capture::write(port_handle, h as *mut c_void, mode) } {
                let _ = handle::close_for(h, capture::handle_mode(mode));
                unmap_client_view(mapped_view);
                return st;
            }
            STATUS_SUCCESS
        }
        Some(KernelReplyOutcome::Refused { .. }) => {
            unmap_client_view(mapped_view);
            STATUS_PORT_CONNECTION_REFUSED
        }
        Some(KernelReplyOutcome::Canceled) => {
            unmap_client_view(mapped_view);
            STATUS_CANCELLED
        }
        _ => {
            unmap_client_view(mapped_view);
            STATUS_PORT_DISCONNECTED
        }
    }
}

/// `NtCreatePort` (5 args, 1 stack): legacy LPC connection port creation,
/// backed directly by [`create_port_with_params`].
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtCreatePort(
    port_handle: *mut *mut c_void,
    object_attributes: *const OBJECT_ATTRIBUTES,
    max_connection_info_length: u32,
    max_message_length: u32,
    _max_pool_usage: u32,
) -> NTSTATUS {
    let mode = capture::mode();
    let max_len = (usize::try_from(max_message_length).unwrap_or(256))
        .max(usize::try_from(max_connection_info_length).unwrap_or(0) + size_of::<PORT_MESSAGE>())
        .clamp(size_of::<PORT_MESSAGE>(), MAX_INLINE_MSG);
    // SAFETY: per the contract.
    let oa = match unsafe { capture::capture_object_attributes(object_attributes, mode) } {
        Ok(o) => o,
        Err(st) => return st,
    };
    // SAFETY: per the contract.
    unsafe { create_port_with_params(port_handle, oa, 0, max_len, mode) }
}

/// `NtRequestWaitReplyPort` (3 args): legacy synchronous LPC request/reply.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtRequestWaitReplyPort(
    port_handle: *mut c_void,
    request_message: *const PORT_MESSAGE,
    reply_message: *mut PORT_MESSAGE,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe {
        NtAlpcSendWaitReceivePort(
            port_handle,
            ALPC_MSGFLG_SYNC_REQUEST | ALPC_MSGFLG_LPC_MODE,
            request_message,
            core::ptr::null_mut(),
            reply_message,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null(),
        )
    }
}

/// `NtReplyWaitReceivePort` (4 args): legacy LPC server loop.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtReplyWaitReceivePort(
    port_handle: *mut c_void,
    port_context: *mut *mut c_void,
    reply_message: *const PORT_MESSAGE,
    receive_message: *mut PORT_MESSAGE,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe {
        NtReplyWaitReceivePortEx(
            port_handle,
            port_context,
            reply_message,
            receive_message,
            core::ptr::null(),
        )
    }
}

/// `NtReplyWaitReceivePortEx` (5 args, 1 stack): legacy LPC server loop with
/// optional timeout, delegated onto [`send_wait_receive_core`].
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtReplyWaitReceivePortEx(
    port_handle: *mut c_void,
    port_context: *mut *mut c_void,
    reply_message: *const PORT_MESSAGE,
    receive_message: *mut PORT_MESSAGE,
    timeout: *const i64,
) -> NTSTATUS {
    let mode = capture::mode();
    let (port_obj, port_id) = match ref_port(port_handle, mode) {
        Ok(r) => r,
        Err(st) => return st,
    };
    let flags = if reply_message.is_null() {
        ALPC_MSGFLG_LPC_MODE
    } else {
        ALPC_MSGFLG_LPC_MODE | ALPC_MSGFLG_REPLY_MESSAGE
    };
    // SAFETY: per the contract.
    unsafe {
        send_wait_receive_core(
            &port_obj,
            port_id,
            flags,
            reply_message,
            core::ptr::null_mut(),
            receive_message,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            timeout,
            port_context,
            mode,
        )
    }
}

/// `NtListenPort` (2 args): legacy LPC listen — blocks on connection port
/// `port_handle` until an `LPC_CONNECTION_REQUEST` arrives and copies it into
/// `connection_request` (used by `lsass.exe` on `\SeLsaCommandPort`).
///
/// # Safety
/// `connection_request` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtListenPort(
    port_handle: *mut c_void,
    connection_request: *mut PORT_MESSAGE,
) -> NTSTATUS {
    let mode = capture::mode();
    if connection_request.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let (port_obj, port_id) = match ref_port(port_handle, mode) {
        Ok(r) => r,
        Err(st) => return st,
    };
    loop {
        let mut msg = match wait_for_inbox_message(&port_obj, port_id, None, false, mode) {
            Ok(m) => m,
            Err(st) => return st,
        };
        if let Some(ht) = msg.handle {
            release_handle_transfer(ht);
        }
        release_handle_transfers(core::mem::take(&mut msg.extra_handles));
        if msg.msg_type == nk_ntabi::alpc::LPC_CONNECTION_REQUEST {
            // SAFETY: per the contract.
            return match unsafe {
                write_port_message(connection_request, core::ptr::null_mut(), &msg, mode)
            } {
                Ok(()) => {
                    record_delivered_sender(
                        port_id,
                        msg.id.0,
                        msg.client_pid,
                        msg.client_tid,
                        msg.impersonation_level,
                        msg.expects_reply,
                        msg.sender.take(),
                    );
                    STATUS_SUCCESS
                }
                Err(st) => st,
            };
        }
    }
}

/// `NtAcceptConnectPort` (6 args, 2 stack): legacy LPC connection accept,
/// bound to the `Connection` port that delivered `connection_request.MessageId`
/// to the calling process (`ALPC-1`).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAcceptConnectPort(
    port_handle: *mut *mut c_void,
    port_context: *mut c_void,
    connection_request: *const PORT_MESSAGE,
    accept_connection: u8,
    _server_view: *mut PORT_VIEW,
    _client_view: *mut REMOTE_PORT_VIEW,
) -> NTSTATUS {
    let mode = capture::mode();
    if connection_request.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let (hdr, reply_payload) = match unsafe { capture_port_message(connection_request, mode) } {
        Ok(r) => r,
        Err(st) => return st,
    };
    let (caller_pid, _) = current_ids();
    let Some(conn_port) = lookup_delivered_connect_port(hdr.MessageId, caller_pid) else {
        return STATUS_REPLY_MESSAGE_MISMATCH;
    };
    let accept_res = {
        let mut st = STATE.lock();
        match st.engine.accept_connect(
            conn_port,
            MessageId(hdr.MessageId),
            accept_connection != 0,
            port_context.addr(),
            reply_payload,
            None,
            0,
            0,
        ) {
            Ok((srv, wake)) => Ok((srv, ReadyWake::prepare(&st, wake))),
            Err(e) => Err(e),
        }
    };
    let (srv_opt, ready_wake) = match accept_res {
        Ok(pair) => {
            remove_delivered_sender(hdr.MessageId);
            pair
        }
        Err(e) => return alpc_err(e),
    };
    // SAFETY: per the contract.
    unsafe { finish_accept_server_port(srv_opt, port_handle, 0, ready_wake, mode) }
}

/// `NtCompleteConnectPort` (1 arg): legacy LPC completion (no-op once
/// `NtAcceptConnectPort` has woken the client).
pub extern "C" fn NtCompleteConnectPort(port_handle: *mut c_void) -> NTSTATUS {
    let mode = capture::mode();
    match ref_port(port_handle, mode) {
        Ok(_) => STATUS_SUCCESS,
        Err(st) => st,
    }
}

/// `NtSecureConnectPort` (9 args): legacy LPC connect with optional server SID
/// check. Delegates to [`NtConnectPort`].
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtSecureConnectPort(
    port_handle: *mut *mut c_void,
    port_name: *const UNICODE_STRING,
    security_qos: *const SECURITY_QUALITY_OF_SERVICE,
    client_view: *mut PORT_VIEW,
    _required_server_sid: *mut c_void,
    server_view: *mut REMOTE_PORT_VIEW,
    max_message_length: *mut u32,
    connection_information: *mut c_void,
    connection_information_length: *mut u32,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe {
        NtConnectPort(
            port_handle,
            port_name,
            security_qos,
            client_view,
            server_view,
            max_message_length,
            connection_information.cast(),
            connection_information_length,
        )
    }
}

/// `LpcRequestPort`: send an asynchronous LPC datagram directly on a live port
/// object pointer (no temporary kernel handle round-trip).
///
/// # Safety
/// `port_object` is a live `AlpcPort` object body; `request_message` is a valid
/// kernel-mode `PORT_MESSAGE`.
pub unsafe extern "C" fn LpcRequestPort(
    port_object: *mut AlpcPort,
    request_message: *const PORT_MESSAGE,
) -> NTSTATUS {
    if port_object.is_null() || request_message.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `port_object` is a live OB-managed object per contract.
    let ty = unsafe { object::type_of(port_object.cast()) };
    if !core::ptr::eq(ty, &raw const object::ALPC_PORT_TYPE) {
        return STATUS_OBJECT_TYPE_MISMATCH;
    }
    // SAFETY: verified live `ALPC_PORT_TYPE` object; take a reference across the call.
    let port_obj = unsafe { ObRef::<AlpcPort>::new_typed(port_object) };
    // SAFETY: `port_obj` keeps `AlpcPort` alive.
    let port_id = unsafe { (*port_obj.as_ptr()).id };
    // SAFETY: kernel-mode pointers per contract.
    unsafe {
        send_wait_receive_core(
            &port_obj,
            port_id,
            ALPC_MSGFLG_LPC_MODE,
            request_message,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null(),
            core::ptr::null_mut(),
            nk_ntabi::io::KERNEL_MODE,
        )
    }
}

/// `LpcSendWaitReceivePort`: kernel-mode LPC/ALPC send/receive directly on a
/// live port object pointer (no temporary kernel handle round-trip).
///
/// # Safety
/// `port_object` is a live `AlpcPort` object body; message/length/timeout
/// pointers are valid kernel-mode pointers when non-null.
pub unsafe extern "C" fn LpcSendWaitReceivePort(
    port_object: *mut AlpcPort,
    flags: u32,
    send_message: *const PORT_MESSAGE,
    receive_message: *mut PORT_MESSAGE,
    buffer_length: *mut usize,
    timeout: *const i64,
) -> NTSTATUS {
    if port_object.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `port_object` is a live OB-managed object per contract.
    let ty = unsafe { object::type_of(port_object.cast()) };
    if !core::ptr::eq(ty, &raw const object::ALPC_PORT_TYPE) {
        return STATUS_OBJECT_TYPE_MISMATCH;
    }
    // SAFETY: verified live `ALPC_PORT_TYPE` object; take a reference across the call.
    let port_obj = unsafe { ObRef::<AlpcPort>::new_typed(port_object) };
    // SAFETY: `port_obj` keeps `AlpcPort` alive.
    let port_id = unsafe { (*port_obj.as_ptr()).id };
    // SAFETY: kernel-mode pointers per contract.
    unsafe {
        send_wait_receive_core(
            &port_obj,
            port_id,
            flags | ALPC_MSGFLG_LPC_MODE,
            send_message,
            core::ptr::null_mut(),
            receive_message,
            buffer_length,
            core::ptr::null_mut(),
            timeout,
            core::ptr::null_mut(),
            nk_ntabi::io::KERNEL_MODE,
        )
    }
}

/// `NtCreateWaitablePort`: create a waitable LPC/ALPC connection port
/// (imported by `dwmredir.dll`; delegates to [`NtCreatePort`]).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtCreateWaitablePort(
    port_handle: *mut *mut c_void,
    object_attributes: *const OBJECT_ATTRIBUTES,
    max_connection_info_length: u32,
    max_message_length: u32,
    max_pool_usage: u32,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe {
        NtCreatePort(
            port_handle,
            object_attributes,
            max_connection_info_length,
            max_message_length,
            max_pool_usage,
        )
    }
}

/// `NtReplyPort`: send an LPC reply on `port_handle` (imported by
/// `dwmredir.dll`).
///
/// # Safety
/// `reply_message` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtReplyPort(
    port_handle: *mut c_void,
    reply_message: *const PORT_MESSAGE,
) -> NTSTATUS {
    // SAFETY: per the contract; `NtAlpcSendWaitReceivePort` with send-only.
    unsafe {
        NtAlpcSendWaitReceivePort(
            port_handle,
            ALPC_MSGFLG_LPC_MODE,
            reply_message,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null(),
        )
    }
}
