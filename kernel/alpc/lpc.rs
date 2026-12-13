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
    STATE, alpc_err, current_ids, lookup_delivered_connect_port, port_max_message_total,
    record_delivered_sender, ref_port, remove_delivered_sender, reserve_port_handle,
};
use crate::memory::view;
use crate::object::handle;
use crate::object::object::ObRef;
use crate::syscall::capture::{
    Requestor, UserIn, UserInOut, UserInOutBuf, UserMsgOut, UserOut, UserSelfDelimited, UserVa,
};
use alloc::vec::Vec;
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
) -> NtResult {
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
    server_view: UserOut<'_, REMOTE_PORT_VIEW>,
    max_message_length: UserOut<'_, u32>,
    connection_information: UserInOutBuf<'_>,
    connection_information_length: UserOut<'_, u32>,
) -> NtResult {
    server_view.ignore("LPC server-to-client remote view output is not yet populated");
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
    let mut mapped_view: Option<(PORT_VIEW, view::PendingProcessView)> = None;
    let mut client_section: Option<(ObRef<crate::memory::section::Section>, u64, usize)> = None;
    if let Some(mut pv) = pv_opt
        && !pv.SectionHandle.is_null()
        && pv.ViewSize > 0
    {
        let sec_ref = handle::lookup::<
            crate::memory::section::Section,
            crate::memory::section::SectionMapReadWrite,
        >(pv.SectionHandle, rq)?
        .into_inner();
        let sec_offset = u64::from(pv.SectionOffset);
        let pending_view = view::map_view_in_current_pending(
            &sec_ref,
            sec_offset,
            pv.ViewSize as u64,
            PAGE_READWRITE,
        )?;
        pv.ViewBase = super::attr::pending_view_va(&pending_view);
        pv.ViewSize = pending_view.size();
        let csize_usize = pending_view.size();
        mapped_view = Some((pv, pending_view));
        client_section = Some((sec_ref, sec_offset, csize_usize));
    }

    let connected = connect_core(
        rq,
        ConnectRequest {
            root: Handle::NULL,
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
            from_driver: !rq.is_user(),
        },
    )?;

    match connected.outcome {
        Some(KernelReplyOutcome::Accepted { payload, .. }) => {
            if let (Some((pv, _)), Some(sec_id)) = (mapped_view.as_mut(), connected.client_sec_id) {
                let remote_base = STATE
                    .read()
                    .engine
                    .port_meta(connected.client_id)
                    .and_then(|meta| meta.sections.iter().find(|s| s.id == sec_id))
                    .map_or(0u64, |s| s.remote_view_base);
                let remote_usize = usize::try_from(remote_base).unwrap_or(0);
                pv.ViewRemoteBase = UserVa::from_usize(remote_usize);
                client_view_out.write(*pv).ok();
            }
            if let Some(ref mut out) = conn_info_out {
                let copy = payload.len().min(conn_len);
                if copy > 0 {
                    out.copy_from_slice(&payload[..copy]).ok();
                }
                connection_information_length
                    .write(u32::try_from(payload.len()).unwrap_or(u32::MAX))
                    .ok();
            }
            if !max_message_length.is_null() {
                let max_l = STATE
                    .read()
                    .engine
                    .basic_info(connected.client_id)
                    .map(|i| u32::try_from(i.3).unwrap_or(u32::MAX))
                    .unwrap_or(4096);
                max_message_length.write(max_l).ok();
            }
            let pending = reserve_port_handle(rq, &connected.client_obj, PORT_ALL_ACCESS, 0)?;
            pending.publish_to(port_handle)?;
            if let Some((_, pending_view)) = mapped_view {
                let _ = pending_view.commit();
            }
            Ok(NtSuccess::SUCCESS)
        }
        Some(KernelReplyOutcome::Refused { .. }) => {
            Err(nk_ntabi::nt_err!(STATUS_PORT_CONNECTION_REFUSED))
        }
        Some(KernelReplyOutcome::Canceled) => Err(nk_ntabi::nt_err!(STATUS_CANCELLED)),
        _ => Err(nk_ntabi::nt_err!(STATUS_PORT_DISCONNECTED)),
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
) -> NtResult {
    create_lpc_port(
        rq,
        port_handle,
        object_attributes,
        max_connection_info_length,
        max_message_length,
        0,
    )
}

/// A port made the older way, with the port flags `flags`.
fn create_lpc_port(
    rq: &Requestor<'_>,
    port_handle: UserOut<'_, Handle>,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    max_connection_info_length: u32,
    max_message_length: u32,
    flags: u32,
) -> NtResult {
    let max_len = (usize::try_from(max_message_length).unwrap_or(256))
        .max(usize::try_from(max_connection_info_length).unwrap_or(0) + size_of::<PORT_MESSAGE>())
        .clamp(size_of::<PORT_MESSAGE>(), MAX_INLINE_MSG);
    let oa = object_attributes.capture_oa()?;
    create_port_with_params(rq, port_handle, oa, flags, max_len)
}

/// `NtRequestWaitReplyPort` (3 args): legacy synchronous LPC request/reply.
pub(crate) fn request_wait_reply_port<'s>(
    rq: &'s Requestor<'s>,
    port_handle: Handle,
    request_message: UserIn<'s, PORT_MESSAGE>,
    reply_message: UserMsgOut<'s>,
) -> NtResult {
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
        None,
        UserOut::null(rq),
    )
}

/// `NtReplyWaitReceivePort` (4 args): legacy LPC server loop.
pub(crate) fn reply_wait_receive_port<'s>(
    rq: &'s Requestor<'s>,
    port_handle: Handle,
    port_context: UserOut<'s, UserVa>,
    reply_message: UserIn<'s, PORT_MESSAGE>,
    receive_message: UserMsgOut<'s>,
) -> NtResult {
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
    port_context: UserOut<'s, UserVa>,
    reply_message: UserIn<'s, PORT_MESSAGE>,
    receive_message: UserMsgOut<'s>,
    timeout: UserIn<'s, i64>,
) -> NtResult {
    let timeout_val = timeout.read_opt()?;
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
        timeout_val,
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
) -> NtResult {
    if connection_request.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let (port_obj, port_id) = ref_port(rq, port_handle)?;
    loop {
        let mut msg = match wait_for_inbox_message(rq, &port_obj, port_id, None, false)? {
            Ok(message) => message,
            Err(ended) => return Ok(ended),
        };
        drop(msg.handle.take());
        drop(core::mem::take(&mut msg.extra_handles));
        // The low byte is the kind; a driver's request carries
        // `LPC_KERNELMODE_MESSAGE` above it.
        if msg.msg_type & 0xFF == nk_ntabi::alpc::LPC_CONNECTION_REQUEST {
            let port_max_total = port_max_message_total(port_id);
            write_port_message(
                connection_request,
                UserInOut::null(rq),
                port_max_total,
                &msg,
            )?;
            record_delivered_sender(
                port_id,
                msg.source_port,
                msg.id.0,
                msg.client_pid,
                msg.client_tid,
                msg.impersonation_level,
                msg.expects_reply,
                msg.sender.take(),
            );
            return Ok(NtSuccess::SUCCESS);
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
    server_view: UserInOut<'_, PORT_VIEW>,
    client_view: UserOut<'_, REMOTE_PORT_VIEW>,
) -> NtResult {
    server_view.ignore("LPC server view mapping on accept is not yet implemented");
    client_view.ignore("LPC client remote view output on accept is not yet implemented");
    if connection_request.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let (hdr, reply_payload) = capture_port_message(connection_request)?;
    let (caller_pid, _) = current_ids();
    let Some(conn_port) = lookup_delivered_connect_port(hdr.MessageId, caller_pid) else {
        return Err(nk_ntabi::nt_err!(STATUS_REPLY_MESSAGE_MISMATCH));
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
        Err(e) => return Err(alpc_err(e).into()),
    };
    finish_accept_server_port(rq, srv_opt, port_handle, 0, ready_wake)
}

/// `NtCompleteConnectPort` (1 arg): legacy LPC completion (no-op once
/// `NtAcceptConnectPort` has woken the client).
pub(crate) fn complete_connect_port(rq: &Requestor<'_>, port_handle: Handle) -> NtResult {
    ref_port(rq, port_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// Kernel-internal counterpart of [`complete_connect_port`].
pub(crate) fn complete_kernel_connect_port(port_handle: Handle) -> NtResult {
    super::with_kernel_rq(|rq| complete_connect_port(rq, port_handle))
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
) -> NtResult {
    let req_sid = if required_server_sid.is_null() {
        None
    } else {
        Some(required_server_sid.capture_sid()?.into_bytes())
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

/// Safe kernel-owned LPC send/receive helper shared by [`LpcRequestPort`] and
/// [`LpcSendWaitReceivePort`].
fn lpc_send_wait_receive_owned(
    port_obj: &ObRef<AlpcPort>,
    flags: u32,
    send_owned: Option<(PORT_MESSAGE, alloc::vec::Vec<u8>)>,
    recv_max_total: Option<usize>,
    timeout_val: Option<i64>,
) -> Result<Option<(PORT_MESSAGE, alloc::vec::Vec<u8>)>, NTSTATUS> {
    let port_id = port_obj.id;
    super::with_kernel_rq(|rq| {
        let mut recv_out = (
            PORT_MESSAGE {
                DataLength: 0,
                TotalLength: 0,
                Type: 0,
                DataInfoOffset: 0,
                ClientId: nk_ntabi::user::CLIENT_ID {
                    UniqueProcess: Handle::NULL,
                    UniqueThread: Handle::NULL,
                },
                MessageId: 0,
                _pad: 0,
                ClientViewSizeOrCallbackId: 0,
            },
            alloc::vec::Vec::new(),
        );
        let target = match recv_max_total {
            Some(max_total) => RecvTarget::Kernel {
                out: &mut recv_out,
                max_total,
            },
            None => RecvTarget::User(UserMsgOut::null(rq), UserInOut::null(rq)),
        };
        let st = send_wait_receive_core(
            rq,
            port_obj,
            port_id,
            flags | ALPC_MSGFLG_LPC_MODE,
            SendMsg::Owned(send_owned),
            UserInOut::null(rq),
            target,
            UserInOut::null(rq),
            timeout_val,
            UserOut::null(rq),
        )
        .map_err(|e| e.as_raw())?;
        if recv_max_total.is_some() && st.as_raw() == STATUS_SUCCESS {
            Ok(Some(recv_out))
        } else if st.as_raw() == STATUS_SUCCESS {
            Ok(None)
        } else {
            Err(st.as_raw())
        }
    })
}

/// `LpcRequestPort`: send an asynchronous LPC datagram directly on a live port
/// object pointer (no temporary kernel handle round-trip).
///
/// # Safety
/// `port_object` is a live `AlpcPort` object body; `request_message` is a valid
/// kernel-mode `PORT_MESSAGE`.
pub(crate) unsafe extern "C" fn LpcRequestPort(
    port_object: *mut AlpcPort,
    request_message: *const PORT_MESSAGE,
) -> NTSTATUS {
    if port_object.is_null() || request_message.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `port_object` is a live OB-managed object per contract; verify type via downcast.
    let Ok(port_obj) = (unsafe { ObRef::new(port_object.cast()) }).downcast::<AlpcPort>() else {
        return STATUS_OBJECT_TYPE_MISMATCH;
    };
    // SAFETY: kernel-mode `request_message` pointer per contract.
    let msg = match unsafe {
        crate::syscall::capture::ddi::capture_port_message(
            request_message,
            super::MAX_INLINE_MSG,
            crate::syscall::capture::PreviousMode::Kernel,
        )
    } {
        Ok(m) => m,
        Err(st) => return st,
    };
    match lpc_send_wait_receive_owned(&port_obj, 0, Some(msg), None, None) {
        Ok(_) => STATUS_SUCCESS,
        Err(st) => st,
    }
}

/// `LpcSendWaitReceivePort`: kernel-mode LPC/ALPC send/receive directly on a
/// live port object pointer (no temporary kernel handle round-trip).
///
/// # Safety
/// `port_object` is a live `AlpcPort` object body; message/length/timeout
/// pointers are valid kernel-mode pointers when non-null.
pub(crate) unsafe extern "C" fn LpcSendWaitReceivePort(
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
    // SAFETY: `port_object` is a live OB-managed object per contract; verify type via downcast.
    let Ok(port_obj) = (unsafe { ObRef::new(port_object.cast()) }).downcast::<AlpcPort>() else {
        return STATUS_OBJECT_TYPE_MISMATCH;
    };
    let send_owned = if send_message.is_null() {
        None
    } else {
        // SAFETY: kernel-mode `send_message` pointer per contract.
        match unsafe {
            crate::syscall::capture::ddi::capture_port_message(
                send_message,
                super::MAX_INLINE_MSG,
                crate::syscall::capture::PreviousMode::Kernel,
            )
        } {
            Ok(m) => Some(m),
            Err(st) => return st,
        }
    };
    let timeout_val = if timeout.is_null() {
        None
    } else {
        // SAFETY: kernel-mode `timeout` pointer per contract.
        Some(unsafe { timeout.read_unaligned() })
    };
    let recv_max = if receive_message.is_null() {
        None
    } else if !buffer_length.is_null() {
        // SAFETY: kernel-mode `buffer_length` pointer per contract.
        Some(unsafe { buffer_length.read_unaligned() })
    } else {
        Some(super::port_max_message_total(port_obj.id))
    };
    let recv_out =
        match lpc_send_wait_receive_owned(&port_obj, flags, send_owned, recv_max, timeout_val) {
            Ok(r) => r,
            Err(st) => return st,
        };
    if let Some((hdr, payload)) = recv_out {
        let total = size_of::<PORT_MESSAGE>() + payload.len();
        let mut wire = match crate::rt::try_vec_with_capacity::<u8>(total) {
            Ok(v) => v,
            Err(st) => return st,
        };
        wire.extend_from_slice(crate::syscall::pod::IntoBytes::as_bytes(&hdr));
        wire.extend_from_slice(&payload);
        // SAFETY: kernel-mode `receive_message` has room for `total <= recv_max` bytes.
        let cp = unsafe {
            crate::syscall::capture::ddi::copy_to_caller(
                receive_message.cast(),
                &wire,
                crate::syscall::capture::PreviousMode::Kernel,
            )
        };
        if let Err(st) = cp {
            return st;
        }
        if !buffer_length.is_null() {
            // SAFETY: kernel-mode `buffer_length` is writable per contract.
            unsafe { buffer_length.write_unaligned(total) };
        }
    }
    STATUS_SUCCESS
}

/// `NtCreateWaitablePort`: a port made the older way whose handle can be
/// waited on, the semaphore of a port made with
/// `ALPC_PORFLG_WAITABLE_PORT` (imported by `dwmredir.dll`).
pub(crate) fn create_waitable_port(
    rq: &Requestor<'_>,
    port_handle: UserOut<'_, Handle>,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    max_connection_info_length: u32,
    max_message_length: u32,
    _max_pool_usage: u32,
) -> NtResult {
    create_lpc_port(
        rq,
        port_handle,
        object_attributes,
        max_connection_info_length,
        max_message_length,
        nk_ntabi::alpc::ALPC_PORFLG_WAITABLE_PORT,
    )
}

/// `NtReplyPort`: send an LPC reply on `port_handle` (imported by
/// `dwmredir.dll`).
pub(crate) fn reply_port<'s>(
    rq: &'s Requestor<'s>,
    port_handle: Handle,
    reply_message: UserIn<'s, PORT_MESSAGE>,
) -> NtResult {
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
        None,
        UserOut::null(rq),
    )
}
