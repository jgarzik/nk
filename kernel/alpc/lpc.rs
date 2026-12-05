//! Legacy LPC system services and kernel `Lpc*` exports, unified onto the
//! shared ALPC cores (`connect_core`, `send_wait_receive_core`,
//! `create_port_with_params`, `finish_accept_server_port`).

use super::msg::{
    RecvTarget, SendMsg, capture_port_message, send_wait_receive_core, wait_for_inbox_message,
    write_port_message,
};
use super::port::{
    ConnectRequest, connect_core, create_port_with_params, finish_accept_server_port,
};
use super::{
    AlpcPort, KernelReplyOutcome, MAX_INLINE_MSG, PAGE_READWRITE, PORT_ALL_ACCESS, ReadyWake,
    SECTION_MAP_READ, SECTION_MAP_WRITE, STATE, alpc_err, current_ids,
    lookup_delivered_connect_port, open_port_handle, port_max_message_total,
    record_delivered_sender, ref_port, release_handle_transfer, release_handle_transfers,
    remove_delivered_sender,
};
use crate::mm::view;
use crate::ob::object::ObRef;
use crate::ob::{handle, object};
use crate::ps;
use crate::svc::capture::{
    Requestor, UserIn, UserInOut, UserInOutBuf, UserMsgOut, UserOut, UserSelfDelimited, UserVa,
};
use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::size_of;
use nk_alpc::MessageId;
use nk_ntabi::alpc::*;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::ob::{Handle, OBJECT_ATTRIBUTES};
use nk_ntabi::se::SECURITY_QUALITY_OF_SERVICE;
use nk_ntabi::status::*;

/// `NtConnectPort` (8 args, 4 stack): legacy LPC connection (used by `smss.exe`
/// and `ntdll!RtlConnectToSm`), delegated onto [`connect_core`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn connect_port(
    rq: &Requestor<'_>,
    port_handle: UserOut<'_, Handle>,
    port_name: UserIn<'_, UNICODE_STRING>,
    security_qos: UserIn<'_, SECURITY_QUALITY_OF_SERVICE>,
    client_view: UserInOut<'_, PORT_VIEW>,
    server_view: UserOut<'_, REMOTE_PORT_VIEW>,
    max_message_length: UserOut<'_, u32>,
    connection_information: UserInOutBuf<'_>,
    connection_information_length: UserOut<'_, u32>,
) -> Result<NTSTATUS, NTSTATUS> {
    connect_port_inner(
        rq,
        port_handle,
        port_name,
        security_qos,
        client_view,
        None,
        server_view,
        max_message_length,
        connection_information,
        connection_information_length,
    )
}

#[allow(clippy::too_many_arguments)]
fn connect_port_inner(
    rq: &Requestor<'_>,
    port_handle: UserOut<'_, Handle>,
    port_name: UserIn<'_, UNICODE_STRING>,
    security_qos: UserIn<'_, SECURITY_QUALITY_OF_SERVICE>,
    client_view: UserInOut<'_, PORT_VIEW>,
    required_server_sid: Option<Vec<u8>>,
    _server_view: UserOut<'_, REMOTE_PORT_VIEW>,
    max_message_length: UserOut<'_, u32>,
    connection_information: UserInOutBuf<'_>,
    connection_information_length: UserOut<'_, u32>,
) -> Result<NTSTATUS, NTSTATUS> {
    let qos_imp = match security_qos.read_opt()? {
        Some(q) if q.Length >= 8 => q.ImpersonationLevel,
        _ => nk_alpc::SECURITY_IMPERSONATION,
    };
    let name = port_name.capture_unicode_string()?;
    let (conn_len, conn_payload, mut conn_info_out) =
        if connection_information.is_null() || connection_information_length.is_null() {
            (0usize, Vec::new(), None)
        } else {
            let len = connection_information.len_checked()?.min(MAX_INLINE_MSG);
            let (payload, out) = connection_information.capture_for_write(len)?;
            (len, payload, Some(out))
        };

    // Optional LPC `ClientView` (`PORT_VIEW`): map the client's section into the
    // caller's address space and hand the referenced section to `connect_core`
    // so it is owned directly by the new client communication port.
    let (pv_opt, client_view_out) = client_view.read_opt_for_write()?;
    let mut mapped_view: Option<(PORT_VIEW, usize)> = None;
    let mut client_section: Option<(ObRef, u64, usize)> = None;
    if let Some(mut pv) = pv_opt
        && !pv.SectionHandle.is_null()
        && pv.ViewSize > 0
    {
        let (sec_ref, _) = handle::reference_typed::<crate::mm::section::Section>(
            nk_ntabi::ob::Handle::from_raw(pv.SectionHandle),
            SECTION_MAP_READ | SECTION_MAP_WRITE,
            rq.handle_mode(),
        )?;
        let cur_proc = ps::process::PsGetCurrentProcess();
        // SAFETY: current process is live.
        let Some(space) = (unsafe { ps::process::address_space(cur_proc) }) else {
            return Err(STATUS_INVALID_HANDLE);
        };
        let sec_offset = u64::from(pv.SectionOffset);
        // SAFETY: `sec_ref` is a live `SECTION_TYPE` object.
        let (cbase, csize, _) = unsafe {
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
        }?;
        let cbase_usize = usize::try_from(cbase).map_err(|_| STATUS_INVALID_PARAMETER)?;
        let csize_usize = usize::try_from(csize).map_err(|_| STATUS_INVALID_PARAMETER)?;
        pv.ViewBase = core::ptr::with_exposed_provenance_mut(cbase_usize);
        pv.ViewSize = csize_usize;
        mapped_view = Some((pv, cbase_usize));
        client_section = Some((sec_ref.into_untyped(), sec_offset, csize_usize));
    }

    let unmap_client_view = |mapped: Option<(PORT_VIEW, usize)>| {
        if let Some((_, cbase)) = mapped {
            let _ = crate::mm::view::unmap_view_of_section(
                rq,
                nk_ntabi::ob::Handle::CURRENT_PROCESS,
                UserVa::from_usize(cbase),
            );
        }
    };

    let connected = match connect_core(
        rq,
        ConnectRequest {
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
            server_check: match required_server_sid {
                Some(sid) => super::port::ServerIdentityCheck::Sid(sid),
                None => super::port::ServerIdentityCheck::None,
            },
        },
    ) {
        Ok(c) => c,
        Err(st) => {
            unmap_client_view(mapped_view);
            return Err(st);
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
                let remote_usize = usize::try_from(remote_base).unwrap_or(0);
                pv.ViewRemoteBase = core::ptr::with_exposed_provenance_mut(remote_usize);
                let _ = client_view_out.write(pv);
            }
            if let Some(ref mut out) = conn_info_out {
                let copy = payload.len().min(conn_len);
                if copy > 0 {
                    let _ = out.copy_from_slice(&payload[..copy]);
                }
                let _ = connection_information_length
                    .write(u32::try_from(payload.len()).unwrap_or(u32::MAX));
            }
            if !max_message_length.is_null() {
                let max_l = STATE
                    .read()
                    .engine
                    .basic_info(connected.client_id)
                    .map(|i| u32::try_from(i.3).unwrap_or(u32::MAX))
                    .unwrap_or(4096);
                let _ = max_message_length.write(max_l);
            }
            let h = match open_port_handle(rq, &connected.client_obj, PORT_ALL_ACCESS, 0) {
                Ok(h) => h,
                Err(st) => {
                    unmap_client_view(mapped_view);
                    return Err(st);
                }
            };
            if let Err(st) = port_handle.write(h) {
                let _ = handle::close_for(h.as_u64(), rq.handle_mode());
                unmap_client_view(mapped_view);
                return Err(st);
            }
            Ok(STATUS_SUCCESS)
        }
        Some(KernelReplyOutcome::Refused { .. }) => {
            unmap_client_view(mapped_view);
            Err(STATUS_PORT_CONNECTION_REFUSED)
        }
        Some(KernelReplyOutcome::Canceled) => {
            unmap_client_view(mapped_view);
            Err(STATUS_CANCELLED)
        }
        _ => {
            unmap_client_view(mapped_view);
            Err(STATUS_PORT_DISCONNECTED)
        }
    }
}

/// `NtCreatePort` (5 args, 1 stack): legacy LPC connection port creation,
/// backed directly by [`create_port_with_params`].
pub(crate) fn create_port(
    rq: &Requestor<'_>,
    port_handle: UserOut<'_, Handle>,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    max_connection_info_length: u32,
    max_message_length: u32,
    _max_pool_usage: u32,
) -> Result<NTSTATUS, NTSTATUS> {
    let max_len = (usize::try_from(max_message_length).unwrap_or(256))
        .max(usize::try_from(max_connection_info_length).unwrap_or(0) + size_of::<PORT_MESSAGE>())
        .clamp(size_of::<PORT_MESSAGE>(), MAX_INLINE_MSG);
    let oa = object_attributes.capture_oa()?;
    create_port_with_params(rq, port_handle, oa, 0, max_len)
}

/// `NtRequestWaitReplyPort` (3 args): legacy synchronous LPC request/reply.
pub(crate) fn request_wait_reply_port<'s>(
    rq: &'s Requestor<'s>,
    port_handle: Handle,
    request_message: UserIn<'s, PORT_MESSAGE>,
    reply_message: UserMsgOut<'s>,
) -> Result<NTSTATUS, NTSTATUS> {
    let (port_obj, port_id) = ref_port(rq, port_handle)?;
    send_wait_receive_core(
        rq,
        &port_obj,
        port_id,
        ALPC_MSGFLG_SYNC_REQUEST | ALPC_MSGFLG_LPC_MODE,
        SendMsg::In(request_message),
        UserInOut::null(rq),
        RecvTarget::User(reply_message, UserInOut::null(rq)),
        UserInOut::null(rq),
        UserIn::null(rq),
        UserOut::null(rq),
    )
}

/// `NtReplyWaitReceivePort` (4 args): legacy LPC server loop.
pub(crate) fn reply_wait_receive_port<'s>(
    rq: &'s Requestor<'s>,
    port_handle: Handle,
    port_context: UserOut<'s, *mut c_void>,
    reply_message: UserIn<'s, PORT_MESSAGE>,
    receive_message: UserMsgOut<'s>,
) -> Result<NTSTATUS, NTSTATUS> {
    reply_wait_receive_port_ex(
        rq,
        port_handle,
        port_context,
        reply_message,
        receive_message,
        UserIn::null(rq),
    )
}

/// `NtReplyWaitReceivePortEx` (5 args, 1 stack): legacy LPC server loop with
/// optional timeout, delegated onto [`send_wait_receive_core`].
pub(crate) fn reply_wait_receive_port_ex<'s>(
    rq: &'s Requestor<'s>,
    port_handle: Handle,
    port_context: UserOut<'s, *mut c_void>,
    reply_message: UserIn<'s, PORT_MESSAGE>,
    receive_message: UserMsgOut<'s>,
    timeout: UserIn<'s, i64>,
) -> Result<NTSTATUS, NTSTATUS> {
    let (port_obj, port_id) = ref_port(rq, port_handle)?;
    let flags = if reply_message.is_null() {
        ALPC_MSGFLG_LPC_MODE
    } else {
        ALPC_MSGFLG_LPC_MODE | ALPC_MSGFLG_REPLY_MESSAGE
    };
    send_wait_receive_core(
        rq,
        &port_obj,
        port_id,
        flags,
        SendMsg::In(reply_message),
        UserInOut::null(rq),
        RecvTarget::User(receive_message, UserInOut::null(rq)),
        UserInOut::null(rq),
        timeout,
        port_context,
    )
}

/// `NtListenPort` (2 args): legacy LPC listen — blocks on connection port
/// `port_handle` until an `LPC_CONNECTION_REQUEST` arrives and copies it into
/// `connection_request` (used by `lsass.exe` on `\SeLsaCommandPort`).
pub(crate) fn listen_port<'s>(
    rq: &'s Requestor<'s>,
    port_handle: Handle,
    connection_request: UserMsgOut<'s>,
) -> Result<NTSTATUS, NTSTATUS> {
    if connection_request.is_null() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let (port_obj, port_id) = ref_port(rq, port_handle)?;
    loop {
        let mut msg = wait_for_inbox_message(rq, &port_obj, port_id, None, false)?;
        if let Some(ht) = msg.handle {
            release_handle_transfer(ht);
        }
        release_handle_transfers(core::mem::take(&mut msg.extra_handles));
        if msg.msg_type == nk_ntabi::alpc::LPC_CONNECTION_REQUEST {
            let port_max_total = port_max_message_total(port_id);
            write_port_message(
                connection_request,
                UserInOut::null(rq),
                port_max_total,
                &msg,
            )?;
            record_delivered_sender(
                port_id,
                msg.id.0,
                msg.client_pid,
                msg.client_tid,
                msg.impersonation_level,
                msg.expects_reply,
                msg.sender.take(),
            );
            return Ok(STATUS_SUCCESS);
        }
    }
}

/// `NtAcceptConnectPort` (6 args, 2 stack): legacy LPC connection accept,
/// bound to the `Connection` port that delivered `connection_request.MessageId`
/// to the calling process.
pub(crate) fn accept_connect_port(
    rq: &Requestor<'_>,
    port_handle: UserOut<'_, Handle>,
    port_context: UserVa,
    connection_request: UserIn<'_, PORT_MESSAGE>,
    accept_connection: u8,
    _server_view: UserInOut<'_, PORT_VIEW>,
    _client_view: UserOut<'_, REMOTE_PORT_VIEW>,
) -> Result<NTSTATUS, NTSTATUS> {
    if connection_request.is_null() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let (hdr, reply_payload) = capture_port_message(connection_request)?;
    let (caller_pid, _) = current_ids();
    let Some(conn_port) = lookup_delivered_connect_port(hdr.MessageId, caller_pid) else {
        return Err(STATUS_REPLY_MESSAGE_MISMATCH);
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
        Err(e) => return Err(alpc_err(e)),
    };
    finish_accept_server_port(rq, srv_opt, port_handle, 0, ready_wake)
}

/// `NtCompleteConnectPort` (1 arg): legacy LPC completion (no-op once
/// `NtAcceptConnectPort` has woken the client).
pub(crate) fn complete_connect_port(
    rq: &Requestor<'_>,
    port_handle: Handle,
) -> Result<NTSTATUS, NTSTATUS> {
    ref_port(rq, port_handle)?;
    Ok(STATUS_SUCCESS)
}

/// `NtSecureConnectPort` (9 args): legacy LPC connect with optional server SID
/// check. Delegates to [`connect_port`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn secure_connect_port(
    rq: &Requestor<'_>,
    port_handle: UserOut<'_, Handle>,
    port_name: UserIn<'_, UNICODE_STRING>,
    security_qos: UserIn<'_, SECURITY_QUALITY_OF_SERVICE>,
    client_view: UserInOut<'_, PORT_VIEW>,
    required_server_sid: UserSelfDelimited<'_>,
    server_view: UserOut<'_, REMOTE_PORT_VIEW>,
    max_message_length: UserOut<'_, u32>,
    connection_information: UserInOutBuf<'_>,
    connection_information_length: UserOut<'_, u32>,
) -> Result<NTSTATUS, NTSTATUS> {
    let req_sid = if required_server_sid.is_null() {
        None
    } else {
        Some(required_server_sid.capture_sid()?)
    };
    connect_port_inner(
        rq,
        port_handle,
        port_name,
        security_qos,
        client_view,
        req_sid,
        server_view,
        max_message_length,
        connection_information,
        connection_information_length,
    )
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
    let port_id = port_obj.id;
    // SAFETY: kernel-mode export with trusted kernel-mode pointers per contract.
    let rq = unsafe { Requestor::kernel() };
    // SAFETY: kernel-mode pointer per contract.
    let req = unsafe { UserIn::new(request_message, &rq) };
    match send_wait_receive_core(
        &rq,
        &port_obj,
        port_id,
        ALPC_MSGFLG_LPC_MODE,
        SendMsg::In(req),
        UserInOut::null(&rq),
        RecvTarget::User(UserMsgOut::null(&rq), UserInOut::null(&rq)),
        UserInOut::null(&rq),
        UserIn::null(&rq),
        UserOut::null(&rq),
    ) {
        Ok(st) | Err(st) => st,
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
    let port_id = port_obj.id;
    // SAFETY: kernel-mode export with trusted kernel-mode pointers per contract.
    let rq = unsafe { Requestor::kernel() };
    // SAFETY: kernel-mode pointers per contract.
    let (send, recv, blen, to) = unsafe {
        (
            UserIn::new(send_message, &rq),
            UserMsgOut::new(receive_message, &rq),
            UserInOut::new(buffer_length, &rq),
            UserIn::new(timeout, &rq),
        )
    };
    match send_wait_receive_core(
        &rq,
        &port_obj,
        port_id,
        flags | ALPC_MSGFLG_LPC_MODE,
        SendMsg::In(send),
        UserInOut::null(&rq),
        RecvTarget::User(recv, blen),
        UserInOut::null(&rq),
        to,
        UserOut::null(&rq),
    ) {
        Ok(st) | Err(st) => st,
    }
}

/// `NtCreateWaitablePort`: create a waitable LPC/ALPC connection port
/// (imported by `dwmredir.dll`; delegates to [`create_port`]).
pub(crate) fn create_waitable_port(
    rq: &Requestor<'_>,
    port_handle: UserOut<'_, Handle>,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    max_connection_info_length: u32,
    max_message_length: u32,
    max_pool_usage: u32,
) -> Result<NTSTATUS, NTSTATUS> {
    create_port(
        rq,
        port_handle,
        object_attributes,
        max_connection_info_length,
        max_message_length,
        max_pool_usage,
    )
}

/// `NtReplyPort`: send an LPC reply on `port_handle` (imported by
/// `dwmredir.dll`).
pub(crate) fn reply_port<'s>(
    rq: &'s Requestor<'s>,
    port_handle: Handle,
    reply_message: UserIn<'s, PORT_MESSAGE>,
) -> Result<NTSTATUS, NTSTATUS> {
    let (port_obj, port_id) = ref_port(rq, port_handle)?;
    send_wait_receive_core(
        rq,
        &port_obj,
        port_id,
        ALPC_MSGFLG_LPC_MODE,
        SendMsg::In(reply_message),
        UserInOut::null(rq),
        RecvTarget::User(UserMsgOut::null(rq), UserInOut::null(rq)),
        UserInOut::null(rq),
        UserIn::null(rq),
        UserOut::null(rq),
    )
}
