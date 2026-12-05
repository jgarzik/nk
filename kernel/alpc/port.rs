//! ALPC port lifecycle: creation, connection (shared by `NtAlpcConnectPort*`
//! and legacy `NtConnectPort`), acceptance, disconnect, query/set information,
//! thread-terminate ports, and hard-error port registration.

use super::attr::{CapturedSendAttrs, capture_send_attrs, write_recv_attrs};
use super::msg::{capture_port_message, capture_port_message_for_write, write_port_message};
use super::{
    AlpcPort, AlpcSection, KernelMessage, KernelReplyOutcome, MAX_PORT_SECTIONS, PORT_ALL_ACCESS,
    PORT_CONNECT, ReadyWake, STATE, WaiterEvent, alloc_port_object, alpc_err,
    capture_current_sender, current_ids, open_port_handle, port_max_message_total, ref_port,
    release_handle_transfer, release_handle_transfers, remove_delivered_sender,
    remove_delivered_sender_if_owned, rollback_port,
};
use crate::io::completion;
use crate::ob::object::ObRef;
use crate::ob::{self, handle, object};
use crate::svc::capture::{
    CapturedObjectAttributes, Requestor, UserIn, UserInBuf, UserInOut, UserOut, UserOutBuf,
    UserSelfDelimited, UserVa,
};
use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::size_of;
use nk_alpc::{MessageId, PortId, ViewTransfer};
use nk_ntabi::alpc::*;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::ob::{Handle, OBJ_OPENIF, OBJ_PERMANENT, OBJECT_ATTRIBUTES};
use nk_ntabi::status::*;

/// Bind `obj`'s body pointer to `port_id` under `STATE` and signal its `ready`
/// event outside `STATE` if messages or a disconnect already arrived while the
/// body pointer was still unset.
fn bind_port_body(port_id: PortId, obj: &ObRef<AlpcPort>) {
    let should_signal = {
        let mut st = STATE.lock();
        st.set_port_body(port_id, obj.as_ptr());
        st.engine.has_messages(port_id) || st.engine.is_disconnected(port_id)
    };
    if should_signal {
        obj.signal_ready();
    }
}

/// Common port creation path for `NtAlpcCreatePort` and legacy `NtCreatePort`.
pub(super) fn create_port_with_params(
    rq: &Requestor<'_>,
    port_handle: UserOut<'_, Handle>,
    oa: Option<CapturedObjectAttributes>,
    flags: u32,
    max_len: usize,
) -> Result<NTSTATUS, NTSTATUS> {
    let (h, existed) = create_port_core(rq, oa, flags, max_len)?;
    if let Err(st) = port_handle.write(h) {
        let _ = handle::close_for(h.as_u64(), rq.handle_mode());
        return Err(st);
    }
    Ok(if existed {
        STATUS_OBJECT_NAME_EXISTS
    } else {
        STATUS_SUCCESS
    })
}

/// Kernel-internal named port creation (used by `\PowerPort` and `\SeRmCommandPort`).
pub(crate) fn create_kernel_port(
    rq: &Requestor<'_>,
    name: &[u16],
    oa_attrs: u32,
    flags: u32,
    max_len: usize,
) -> Result<Handle, NTSTATUS> {
    let oa = CapturedObjectAttributes::for_kernel_name(name.to_vec(), oa_attrs);
    let (h, _) = create_port_core(rq, Some(oa), flags, max_len)?;
    Ok(h)
}

/// Kernel-internal synchronous connection to a named ALPC/LPC port.
pub(crate) fn connect_kernel_port(
    rq: &Requestor<'_>,
    name: &[u16],
    qos_imp: u32,
) -> Result<Handle, NTSTATUS> {
    let connected = connect_core(
        rq,
        ConnectRequest {
            root: core::ptr::null_mut(),
            name,
            oa_attrs: 0,
            port_flags: 0,
            max_len: super::MAX_INLINE_MSG,
            qos_imp,
            is_async: false,
            alertable: false,
            timeout: None,
            payload: Vec::new(),
            msg_ctx: 0,
            conn_cb_id: 0,
            view_tx: None,
            client_section: None,
            server_check: ServerIdentityCheck::None,
        },
    )?;
    if let Some(outcome) = connected.outcome
        && let KernelReplyOutcome::Disconnected | KernelReplyOutcome::Canceled = outcome
    {
        return Err(STATUS_PORT_CONNECTION_REFUSED);
    }
    open_port_handle(rq, &connected.client_obj, PORT_ALL_ACCESS, 0)
}

/// Kernel-internal server connection acceptance for `\PowerPort` (explicit
/// `connection_port`) and `\SeRmCommandPort` (legacy `connection_port == None`).
pub(crate) fn accept_kernel_connect(
    rq: &Requestor<'_>,
    connection_port: Option<Handle>,
    hdr: &PORT_MESSAGE,
    reply_payload: Vec<u8>,
    accept: bool,
) -> Result<Option<Handle>, NTSTATUS> {
    let conn_id = match connection_port {
        Some(h) => ref_port(rq, h)?.1,
        None => {
            let (caller_pid, _) = current_ids();
            super::lookup_delivered_connect_port(hdr.MessageId, caller_pid)
                .ok_or(STATUS_REPLY_MESSAGE_MISMATCH)?
        }
    };
    let accept_res = {
        let mut st = STATE.lock();
        match st.engine.accept_connect(
            conn_id,
            MessageId(hdr.MessageId),
            accept,
            0,
            reply_payload,
            None,
            0,
            0,
        ) {
            Ok((sid, wake)) => Ok((sid, ReadyWake::prepare(&st, wake))),
            Err(e) => Err(e),
        }
    };
    let (srv_id_opt, ready_wake) = match accept_res {
        Ok(r) => {
            remove_delivered_sender(hdr.MessageId);
            r
        }
        Err(e) => {
            remove_delivered_sender_if_owned(conn_id, hdr.MessageId);
            return Err(alpc_err(e));
        }
    };
    finish_accept_server_port_handle(rq, srv_id_opt, 0, ready_wake)
}

fn create_port_core(
    rq: &Requestor<'_>,
    oa: Option<CapturedObjectAttributes>,
    flags: u32,
    max_len: usize,
) -> Result<(Handle, bool), NTSTATUS> {
    let mode = rq.raw_mode();
    let (root, name, attrs, explicit_sd, sd_mode) = match oa {
        Some(mut o) => {
            let sd = o.security_descriptor()?.map(|_| ());
            let _ = sd;
            (
                o.root(),
                o.take_name().unwrap_or_default(),
                o.attributes(),
                Some(o),
                rq.mode(),
            )
        }
        None => (core::ptr::null_mut(), Vec::new(), 0, None, rq.mode()),
    };
    let start = ob::resolve_namespace_root(root, name.is_empty(), mode)?;
    // SAFETY: `start` (when `Some`) holds a live directory reference.
    let parent_dir = unsafe { ob::resolve_parent_dir(start.as_ref().map(ObRef::body), &name) };
    let explicit_copies = match explicit_sd.as_ref() {
        Some(o) => o.security_descriptor()?,
        None => None,
    };
    let sd = crate::se::assign_created_sd_from_copies(
        parent_dir.as_ref(),
        explicit_copies,
        false,
        &object::ALPC_PORT_TYPE.generic_mapping_copy(),
        explicit_sd.as_ref().map_or(sd_mode, |o| o.mode()),
    )?;

    let port_id = {
        let mut st = STATE.lock();
        st.engine
            .create_connection_port(flags, max_len)
            .map_err(alpc_err)?
    };

    let leaf = (!name.is_empty()).then(|| ob::leaf(&name));
    let obj = match alloc_port_object(port_id, leaf) {
        Ok(o) => o,
        Err(st) => {
            rollback_port(port_id, None);
            return Err(st);
        }
    };
    if let Some(ref sd_bytes) = sd
        && !ob::security::set_typed(&obj, sd_bytes)
    {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    bind_port_body(port_id, &obj);

    let inserted = if !name.is_empty() {
        match ob::insert_named_typed(
            start.as_ref(),
            &name,
            obj,
            (attrs & OBJ_PERMANENT) != 0,
            (attrs & OBJ_OPENIF) != 0,
            mode,
        ) {
            Ok(res) => res,
            Err(st) => {
                if crate::kd::trace_miss() {
                    kprintln!(
                        "alpc-miss: create(\"{}\") -> {:#x}",
                        alloc::string::String::from_utf16_lossy(&name),
                        st as u32
                    );
                }
                return Err(st);
            }
        }
    } else {
        ob::Inserted::Created(obj)
    };

    let (target_ref, granted, existed) = inserted.authorize_or_resolve(
        PORT_ALL_ACCESS,
        rq,
        (attrs & nk_ntabi::ob::OBJ_FORCE_ACCESS_CHECK) != 0,
    )?;
    let h = open_port_handle(rq, &target_ref, granted, attrs)?;
    Ok((h, existed))
}

/// `NtAlpcCreatePort`: create a listening ALPC connection port (named or unnamed).
pub(crate) fn alpc_create_port(
    rq: &Requestor<'_>,
    port_handle: UserOut<'_, Handle>,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    port_attributes: UserIn<'_, ALPC_PORT_ATTRIBUTES>,
) -> Result<NTSTATUS, NTSTATUS> {
    let oa = object_attributes.capture_oa()?;
    let (flags, max_len) = match port_attributes.read_opt()? {
        Some(pa) => (pa.Flags, pa.MaxMessageLength),
        None => (0u32, 65536usize),
    };
    create_port_with_params(rq, port_handle, oa, flags, max_len)
}

/// Server identity verification requested by a connecting ALPC/LPC client.
pub(super) enum ServerIdentityCheck {
    None,
    /// Exact user SID match (`RequiredServerSid` in `NtAlpcConnectPort` /
    /// `NtSecureConnectPort`).
    Sid(Vec<u8>),
    /// Access check of the server's creator token against the client's
    /// `ServerSecurityRequirements` SD (`NtAlpcConnectPortEx`).
    SecurityDescriptor(crate::se::Copies),
}

/// Parameters for [`connect_core`], shared between `NtAlpcConnectPort(Ex)` and
/// legacy `NtConnectPort`.
pub(super) struct ConnectRequest<'a> {
    pub(super) root: *mut c_void,
    pub(super) name: &'a [u16],
    pub(super) oa_attrs: u32,
    pub(super) port_flags: u32,
    pub(super) max_len: usize,
    pub(super) qos_imp: u32,
    pub(super) is_async: bool,
    pub(super) alertable: bool,
    pub(super) timeout: Option<i64>,
    pub(super) payload: Vec<u8>,
    pub(super) msg_ctx: usize,
    pub(super) conn_cb_id: usize,
    pub(super) view_tx: Option<ViewTransfer>,
    /// Optional legacy `PORT_VIEW` backing section to register directly on the
    /// newly created client port (so it is owned and reclaimed with the client
    /// port and never leaked on `conn_id`).
    pub(super) client_section: Option<(ObRef, u64, usize)>,
    /// Optional server identity check (`RequiredServerSid` or `ServerSecurityRequirements`).
    pub(super) server_check: ServerIdentityCheck,
}

/// Result of [`connect_core`] once the client port is created (and waited on
/// for synchronous connections).
pub(super) struct ConnectedPort {
    pub(super) conn_id: PortId,
    pub(super) client_id: PortId,
    pub(super) client_obj: ObRef<AlpcPort>,
    pub(super) msg_id: MessageId,
    pub(super) client_sec_id: Option<u64>,
    /// `None` for asynchronous connections (already fired after handle install
    /// via `async_wake`), `Some(outcome)` for synchronous connections.
    pub(super) outcome: Option<KernelReplyOutcome>,
    /// Deferred server wakeup for async connections so the client handle is
    /// written before the server can reply.
    pub(super) async_wake: Option<ReadyWake>,
}

/// Shared connection state machine used by `NtAlpcConnectPort`,
/// `NtAlpcConnectPortEx`, and legacy `NtConnectPort`.
pub(super) fn connect_core(
    rq: &Requestor<'_>,
    req: ConnectRequest<'_>,
) -> Result<ConnectedPort, NTSTATUS> {
    let mode = rq.raw_mode();
    let ConnectRequest {
        root,
        name,
        oa_attrs,
        port_flags,
        max_len,
        qos_imp,
        is_async,
        alertable,
        timeout,
        payload,
        msg_ctx,
        conn_cb_id,
        mut view_tx,
        client_section,
        server_check,
    } = req;
    if name.is_empty() {
        return Err(STATUS_OBJECT_NAME_INVALID);
    }
    // Connecting requires `PORT_CONNECT`.
    let (conn_obj, _) =
        match ob::open_by_name_typed::<AlpcPort>(root, name, oa_attrs, PORT_CONNECT, mode) {
            Ok(found) => found,
            Err(st) => {
                if crate::kd::trace_miss() {
                    kprintln!(
                        "alpc-miss: connect(\"{}\") -> {:#x}",
                        alloc::string::String::from_utf16_lossy(name),
                        st as u32
                    );
                }
                return Err(st);
            }
        };
    match &server_check {
        ServerIdentityCheck::None => {}
        ServerIdentityCheck::Sid(req_sid) => {
            if conn_obj.owner_sid() != req_sid.as_slice() {
                return Err(nk_ntabi::status::STATUS_SERVER_SID_MISMATCH);
            }
        }
        ServerIdentityCheck::SecurityDescriptor(sd) => {
            if !conn_obj.satisfies_security_requirements(sd) {
                return Err(nk_ntabi::status::STATUS_SERVER_SID_MISMATCH);
            }
        }
    }
    let conn_id = conn_obj.id;

    let (pid, tid) = current_ids();
    let waiter = (!is_async).then(WaiterEvent::new);
    let mut waiter_slot = waiter.clone();
    let sender_snap = capture_current_sender();
    // Clamp requested QoS impersonation level to caller's effective level.
    let eff_imp = qos_imp.min(3).min(sender_snap.effective_level);
    let mut sender_slot = Some(sender_snap);
    let mut pending_client_sec = client_section;

    let begin_res: Result<(PortId, MessageId, Option<u64>, ReadyWake), NTSTATUS> = {
        let mut st = STATE.lock();
        let pre_sec_id = if let Some((_, _, sz)) = pending_client_sec {
            let id = st.next_section_id;
            st.next_section_id = id.wrapping_add(1).max(1);
            view_tx = Some(ViewTransfer {
                section_id: id,
                view_size: sz,
            });
            Some(id)
        } else {
            None
        };
        match st.engine.begin_connect(
            conn_id,
            pid,
            tid,
            payload,
            view_tx,
            &mut waiter_slot,
            port_flags,
            max_len,
            eff_imp,
            &mut sender_slot,
        ) {
            Ok((cid, mid, wake)) => {
                if let Some(sec_id) = pre_sec_id
                    && pending_client_sec.is_some()
                    && let Some(meta) = st.engine.port_meta_mut(cid)
                    && meta.sections.len() < MAX_PORT_SECTIONS
                    && meta.sections.try_reserve(1).is_ok()
                    && let Some((sec_ref, sec_off, sec_sz)) = pending_client_sec.take()
                {
                    meta.sections.push(AlpcSection {
                        id: sec_id,
                        section: sec_ref,
                        offset: sec_off,
                        size: sec_sz,
                        writable: true,
                        remote_view_base: 0,
                    });
                }
                if is_async {
                    if msg_ctx != 0 {
                        st.engine.set_pending_message_context(mid, msg_ctx);
                    }
                    if conn_cb_id != 0 {
                        st.engine.set_pending_callback_id(mid, conn_cb_id);
                    }
                }
                let rw = ReadyWake::prepare(&st, wake);
                Ok((cid, mid, pre_sec_id, rw))
            }
            Err(e) => Err(alpc_err(e)),
        }
    };
    drop(sender_slot);
    drop(waiter_slot);
    drop(pending_client_sec);
    let (client_id, msg_id, client_sec_id, ready_wake) = begin_res?;

    // Create the client-side `AlpcPort` object now so it is registered before
    // the server accepts and sends messages back.
    let client_obj = match alloc_port_object(client_id, None) {
        Ok(o) => o,
        Err(st) => {
            rollback_port(client_id, Some(msg_id));
            return Err(st);
        }
    };
    bind_port_body(client_id, &client_obj);

    if is_async {
        return Ok(ConnectedPort {
            conn_id,
            client_id,
            client_obj,
            msg_id,
            client_sec_id,
            outcome: None,
            async_wake: Some(ready_wake),
        });
    }

    // Wake listening server / IOCP / kernel callback!
    ready_wake.fire();

    // Wait for `NtAlpcAcceptConnectPort` (or disconnect/timeout).
    let wst = waiter
        .as_ref()
        .expect("sync connect has waiter")
        .wait_until(timeout, alertable, mode);
    let (outcome, abandoned, abandoned_waiter) = {
        let mut st = STATE.lock();
        if wst == STATUS_SUCCESS {
            (st.engine.take_reply(msg_id), false, None)
        } else {
            let (ao, aw) = st.engine.abandon_pending(msg_id);
            (ao, true, aw)
        }
    };
    drop(abandoned_waiter);
    if abandoned {
        remove_delivered_sender(msg_id.0);
    }

    let Some(outcome) = outcome else {
        return Err(if wst != STATUS_SUCCESS {
            wst
        } else {
            STATUS_PORT_DISCONNECTED
        });
    };

    Ok(ConnectedPort {
        conn_id,
        client_id,
        client_obj,
        msg_id,
        client_sec_id,
        outcome: Some(outcome),
        async_wake: None,
    })
}

/// Common implementation for `NtAlpcConnectPort` and `NtAlpcConnectPortEx`.
#[allow(clippy::too_many_arguments)]
fn connect_port_common<'s>(
    rq: &'s Requestor<'s>,
    port_handle: UserOut<'s, Handle>,
    root: *mut c_void,
    name: &[u16],
    oa_attrs: u32,
    port_attributes: UserIn<'s, ALPC_PORT_ATTRIBUTES>,
    flags: u32,
    server_check: ServerIdentityCheck,
    connection_message: UserInOut<'s, PORT_MESSAGE>,
    buffer_length: UserInOut<'s, usize>,
    out_message_attributes: UserInOut<'s, ALPC_MESSAGE_ATTRIBUTES>,
    in_message_attributes: UserInOut<'s, ALPC_MESSAGE_ATTRIBUTES>,
    timeout: UserIn<'s, i64>,
) -> Result<NTSTATUS, NTSTATUS> {
    if name.is_empty() {
        return Err(STATUS_OBJECT_NAME_INVALID);
    }
    let (p_flags, max_len, qos_imp) = match port_attributes.read_opt()? {
        Some(pa) => {
            let imp = if pa.SecurityQos.Length >= 8 {
                pa.SecurityQos.ImpersonationLevel
            } else {
                nk_alpc::SECURITY_IMPERSONATION
            };
            (pa.Flags, pa.MaxMessageLength, imp)
        }
        None => (0u32, 0usize, nk_alpc::SECURITY_IMPERSONATION),
    };
    let timeout_val = timeout.read_opt()?;
    let (conn_cb_id, conn_payload, conn_out_buf, conn_total_len) = if connection_message.is_null() {
        (0usize, Vec::new(), None, 0usize)
    } else {
        let (h, p, out_buf) = capture_port_message_for_write(connection_message)?;
        (
            h.ClientViewSizeOrCallbackId,
            p,
            Some(out_buf),
            usize::from(h.TotalLength),
        )
    };

    // Resolve `conn_id` only if `out_message_attributes` is present so view
    // authorization can validate against the target connection port.
    let (view_tx, msg_ctx) = if out_message_attributes.is_null() {
        (None, 0usize)
    } else {
        let (conn_obj, _) =
            ob::open_by_name_typed::<AlpcPort>(root, name, oa_attrs, PORT_CONNECT, rq.raw_mode())?;
        let conn_id = conn_obj.id;
        let CapturedSendAttrs {
            view,
            handle,
            extra_handles,
            msg_ctx,
            ..
        } = capture_send_attrs(rq, conn_id, out_message_attributes)?;
        if let Some(ht) = handle {
            release_handle_transfer(ht);
        }
        release_handle_transfers(extra_handles);
        (view, msg_ctx)
    };

    let is_async = (flags & ALPC_MSGFLG_SYNC_REQUEST) == 0;
    let alertable = (flags & ALPC_MSGFLG_WAIT_ALERTABLE) != 0;
    let connected = connect_core(
        rq,
        ConnectRequest {
            root,
            name,
            oa_attrs,
            port_flags: p_flags,
            max_len,
            qos_imp,
            is_async,
            alertable,
            timeout: timeout_val,
            payload: conn_payload,
            msg_ctx,
            conn_cb_id,
            view_tx,
            client_section: None,
            server_check,
        },
    )?;

    if is_async {
        let h = match open_port_handle(rq, &connected.client_obj, PORT_ALL_ACCESS, oa_attrs) {
            Ok(h) => h,
            Err(st) => {
                rollback_port(connected.client_id, Some(connected.msg_id));
                return Err(st);
            }
        };
        if let Err(st) = port_handle.write(h) {
            let _ = handle::close_for(h.as_u64(), rq.handle_mode());
            return Err(st);
        }
        if let Some(mut out_buf) = conn_out_buf {
            let _ = out_buf.write_message_id(connected.msg_id.0);
        }
        if let Some(rw) = connected.async_wake {
            rw.fire();
        }
        return Ok(STATUS_SUCCESS);
    }

    let (pid, tid) = current_ids();
    match connected.outcome {
        Some(KernelReplyOutcome::Accepted { payload, view, .. }) => {
            let reply_msg = KernelMessage {
                id: connected.msg_id,
                msg_type: LPC_CONNECTION_REPLY,
                data_info_offset: 0,
                client_pid: pid,
                client_tid: tid,
                callback_id: 0,
                port_context: 0,
                message_context: 0,
                sequence: 0,
                impersonation_level: nk_alpc::SECURITY_IMPERSONATION,
                source_port: connected.conn_id,
                expects_reply: false,
                payload,
                view,
                handle: None,
                extra_handles: Vec::new(),
                sender: None,
            };
            if let Some(conn_out) = conn_out_buf {
                let fallback_cap = port_max_message_total(connected.client_id).min(conn_total_len);
                write_port_message(conn_out, buffer_length, fallback_cap, &reply_msg)?;
            }
            write_recv_attrs(rq, connected.client_id, in_message_attributes, &reply_msg)?;
            let h = open_port_handle(rq, &connected.client_obj, PORT_ALL_ACCESS, oa_attrs)?;
            if let Err(st) = port_handle.write(h) {
                let _ = handle::close_for(h.as_u64(), rq.handle_mode());
                return Err(st);
            }
            Ok(STATUS_SUCCESS)
        }
        Some(KernelReplyOutcome::Refused { payload }) => {
            if let Some(conn_out) = conn_out_buf
                && !payload.is_empty()
            {
                let msg = KernelMessage {
                    id: connected.msg_id,
                    msg_type: LPC_CONNECTION_REPLY,
                    data_info_offset: 0,
                    client_pid: pid,
                    client_tid: tid,
                    callback_id: 0,
                    port_context: 0,
                    message_context: 0,
                    sequence: 0,
                    impersonation_level: nk_alpc::SECURITY_IMPERSONATION,
                    source_port: connected.conn_id,
                    expects_reply: false,
                    payload,
                    view: None,
                    handle: None,
                    extra_handles: Vec::new(),
                    sender: None,
                };
                let fallback_cap = port_max_message_total(connected.client_id).min(conn_total_len);
                let _ = write_port_message(conn_out, buffer_length, fallback_cap, &msg);
            }
            Err(STATUS_PORT_CONNECTION_REFUSED)
        }
        Some(KernelReplyOutcome::Canceled) => Err(STATUS_CANCELLED),
        _ => Err(STATUS_PORT_DISCONNECTED),
    }
}

/// `NtAlpcConnectPort` (11 args, 7 stack).
#[allow(clippy::too_many_arguments)]
pub(crate) fn alpc_connect_port<'s>(
    rq: &'s Requestor<'s>,
    port_handle: UserOut<'s, Handle>,
    port_name: UserIn<'s, UNICODE_STRING>,
    object_attributes: UserIn<'s, OBJECT_ATTRIBUTES>,
    port_attributes: UserIn<'s, ALPC_PORT_ATTRIBUTES>,
    flags: u32,
    required_server_sid: UserSelfDelimited<'s>,
    connection_message: UserInOut<'s, PORT_MESSAGE>,
    buffer_length: UserInOut<'s, usize>,
    out_message_attributes: UserInOut<'s, ALPC_MESSAGE_ATTRIBUTES>,
    in_message_attributes: UserInOut<'s, ALPC_MESSAGE_ATTRIBUTES>,
    timeout: UserIn<'s, i64>,
) -> Result<NTSTATUS, NTSTATUS> {
    let name = port_name.capture_unicode_string()?;
    let (root, oa_attrs) = match object_attributes.capture_oa()? {
        Some(o) => (o.root(), o.attributes()),
        None => (core::ptr::null_mut(), 0),
    };
    let server_check = if required_server_sid.is_null() {
        ServerIdentityCheck::None
    } else {
        ServerIdentityCheck::Sid(required_server_sid.capture_sid()?)
    };
    connect_port_common(
        rq,
        port_handle,
        root,
        &name,
        oa_attrs,
        port_attributes,
        flags,
        server_check,
        connection_message,
        buffer_length,
        out_message_attributes,
        in_message_attributes,
        timeout,
    )
}

/// `NtAlpcConnectPortEx` (11 args, 7 stack).
#[allow(clippy::too_many_arguments)]
pub(crate) fn alpc_connect_port_ex<'s>(
    rq: &'s Requestor<'s>,
    port_handle: UserOut<'s, Handle>,
    connection_port_oa: UserIn<'s, OBJECT_ATTRIBUTES>,
    client_port_oa: UserIn<'s, OBJECT_ATTRIBUTES>,
    port_attributes: UserIn<'s, ALPC_PORT_ATTRIBUTES>,
    flags: u32,
    server_security_requirements: UserSelfDelimited<'s>,
    connection_message: UserInOut<'s, PORT_MESSAGE>,
    buffer_length: UserInOut<'s, usize>,
    out_message_attributes: UserInOut<'s, ALPC_MESSAGE_ATTRIBUTES>,
    in_message_attributes: UserInOut<'s, ALPC_MESSAGE_ATTRIBUTES>,
    timeout: UserIn<'s, i64>,
) -> Result<NTSTATUS, NTSTATUS> {
    let Some(conn_oa) = connection_port_oa.capture_oa()? else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    let client_attrs = match client_port_oa.capture_oa()? {
        Some(o) => o.attributes(),
        None => conn_oa.attributes(),
    };
    let server_check = if server_security_requirements.is_null() {
        ServerIdentityCheck::None
    } else {
        ServerIdentityCheck::SecurityDescriptor(server_security_requirements.capture_sd()?)
    };
    let root = conn_oa.root();
    let name = conn_oa.into_name().unwrap_or_default();
    connect_port_common(
        rq,
        port_handle,
        root,
        &name,
        client_attrs,
        port_attributes,
        flags,
        server_check,
        connection_message,
        buffer_length,
        out_message_attributes,
        in_message_attributes,
        timeout,
    )
}

/// Finish server-side port object creation and handle installation after
/// `accept_connect` / `accept_connect_any`, firing `ready_wake` on every exit.
pub(super) fn finish_accept_server_port(
    rq: &Requestor<'_>,
    srv_id_opt: Option<PortId>,
    port_handle: UserOut<'_, Handle>,
    oa_attrs: u32,
    ready_wake: ReadyWake,
) -> Result<NTSTATUS, NTSTATUS> {
    if let Some(h) = finish_accept_server_port_handle(rq, srv_id_opt, oa_attrs, ready_wake)?
        && let Err(st) = port_handle.write(h)
    {
        let _ = handle::close_for(h.as_u64(), rq.handle_mode());
        return Err(st);
    }
    Ok(STATUS_SUCCESS)
}

fn finish_accept_server_port_handle(
    rq: &Requestor<'_>,
    srv_id_opt: Option<PortId>,
    oa_attrs: u32,
    ready_wake: ReadyWake,
) -> Result<Option<Handle>, NTSTATUS> {
    let mut out = None;
    if let Some(srv_id) = srv_id_opt {
        let srv_obj = match alloc_port_object(srv_id, None) {
            Ok(o) => o,
            Err(st) => {
                ready_wake.fire();
                rollback_port(srv_id, None);
                return Err(st);
            }
        };
        bind_port_body(srv_id, &srv_obj);
        let h = match open_port_handle(rq, &srv_obj, PORT_ALL_ACCESS, oa_attrs) {
            Ok(h) => h,
            Err(st) => {
                ready_wake.fire();
                return Err(st);
            }
        };
        out = Some(h);
    }
    ready_wake.fire();
    Ok(out)
}

/// `NtAlpcAcceptConnectPort` (9 args, 5 stack).
#[allow(clippy::too_many_arguments)]
pub(crate) fn alpc_accept_connect_port<'s>(
    rq: &'s Requestor<'s>,
    port_handle: UserOut<'s, Handle>,
    connection_port_handle: Handle,
    _flags: u32,
    object_attributes: UserIn<'s, OBJECT_ATTRIBUTES>,
    port_attributes: UserIn<'s, ALPC_PORT_ATTRIBUTES>,
    port_context: UserVa,
    connection_request: UserIn<'s, PORT_MESSAGE>,
    connection_message_attributes: UserInOut<'s, ALPC_MESSAGE_ATTRIBUTES>,
    accept_connection: u8,
) -> Result<NTSTATUS, NTSTATUS> {
    let (_conn_obj, conn_id) = ref_port(rq, connection_port_handle)?;
    if connection_request.is_null() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let (hdr, reply_payload) = capture_port_message(connection_request)?;
    let (p_flags, max_len) = match port_attributes.read_opt()? {
        Some(pa) => (pa.Flags, pa.MaxMessageLength),
        None => (0u32, 0usize),
    };
    let oa_attrs = match object_attributes.capture_oa()? {
        Some(o) => o.attributes(),
        None => 0,
    };
    let CapturedSendAttrs {
        view: reply_view,
        handle: reply_handle,
        extra_handles: reply_extra_handles,
        ..
    } = capture_send_attrs(rq, conn_id, connection_message_attributes)?;
    if let Some(ht) = reply_handle {
        release_handle_transfer(ht);
    }
    release_handle_transfers(reply_extra_handles);

    let accept_res = {
        let mut st = STATE.lock();
        match st.engine.accept_connect(
            conn_id,
            MessageId(hdr.MessageId),
            accept_connection != 0,
            port_context.addr(),
            reply_payload,
            reply_view,
            p_flags,
            max_len,
        ) {
            Ok((sid, wake)) => Ok((sid, ReadyWake::prepare(&st, wake))),
            Err(e) => Err(e),
        }
    };
    let (srv_id_opt, ready_wake) = match accept_res {
        Ok(r) => {
            remove_delivered_sender(hdr.MessageId);
            r
        }
        Err(e) => {
            remove_delivered_sender_if_owned(conn_id, hdr.MessageId);
            return Err(alpc_err(e));
        }
    };

    finish_accept_server_port(rq, srv_id_opt, port_handle, oa_attrs, ready_wake)
}

/// `NtAlpcDisconnectPort`: disconnect an ALPC port and notify peers/waiters.
pub(crate) fn alpc_disconnect_port(
    rq: &Requestor<'_>,
    port_handle: Handle,
    _flags: u32,
) -> Result<NTSTATUS, NTSTATUS> {
    let (_obj, port_id) = ref_port(rq, port_handle)?;
    let wakes = {
        let mut st = STATE.lock();
        let ws = st.engine.disconnect(port_id);
        ws.into_iter()
            .map(|w| ReadyWake::prepare(&st, w))
            .collect::<Vec<_>>()
    };
    for rw in wakes {
        rw.fire();
    }
    Ok(STATUS_SUCCESS)
}

/// `NtAlpcSetInformation`: configure an ALPC port (notably
/// `AlpcAssociateCompletionPortInformation` for `ntdll!TpAllocAlpcCompletion`).
pub(crate) fn alpc_set_information(
    rq: &Requestor<'_>,
    port_handle: Handle,
    port_information_class: u32,
    port_information: UserInBuf<'_>,
    length: u32,
) -> Result<NTSTATUS, NTSTATUS> {
    let (_port_obj, port_id) = ref_port(rq, port_handle)?;
    match port_information_class {
        ALPC_ASSOCIATE_COMPLETION_PORT_INFORMATION => {
            if (length as usize) < size_of::<ALPC_PORT_ASSOCIATE_COMPLETION_PORT>()
                || port_information.is_null()
            {
                return Err(STATUS_INFO_LENGTH_MISMATCH);
            }
            let info = port_information.read::<ALPC_PORT_ASSOCIATE_COMPLETION_PORT>()?;
            let (new_iocp_pair, mut new_iocp_ref) = if info.CompletionPort.is_null() {
                (None, None)
            } else {
                // Associating an IOCP posts completions into it.
                let (iocp_ref, _) = handle::reference_typed::<completion::IoCompletion>(
                    nk_ntabi::ob::Handle::from_raw(info.CompletionPort),
                    completion::IO_COMPLETION_MODIFY_STATE,
                    rq.handle_mode(),
                )?;
                let sr = iocp_ref.into_untyped();
                let addr = sr.body().expose_provenance();
                (Some((addr, info.CompletionKey.addr())), Some(sr))
            };

            let (assoc_res, old_ref, post_iocp) = {
                let mut st = STATE.lock();
                if let Err(e) = st.engine.associate_iocp(port_id, new_iocp_pair) {
                    (Err(alpc_err(e)), None, None)
                } else {
                    let old = st.engine.port_meta_mut(port_id).and_then(|meta| {
                        core::mem::replace(&mut meta.iocp_ref, new_iocp_ref.take())
                    });
                    // Take an independent `ObRef` while `STATE` holds the association so
                    // a concurrent rebind cannot free the IOCP before `completion::post`.
                    let pending_msgs = st.engine.inbox_len(port_id);
                    let post = if let Some((iocp_ptr, key)) = new_iocp_pair
                        && pending_msgs > 0
                    {
                        let ptr = core::ptr::with_exposed_provenance_mut::<completion::IoCompletion>(
                            iocp_ptr,
                        );
                        // SAFETY: `PortMeta::iocp_ref` holds a live reference while under `STATE`.
                        Some((unsafe { ObRef::new_typed(ptr) }, key, pending_msgs))
                    } else {
                        None
                    };
                    (Ok(()), old, post)
                }
            };
            drop(new_iocp_ref);
            drop(old_ref);
            assoc_res?;
            if let Some((iocp_held, key, count)) = post_iocp {
                for _ in 0..count {
                    let _ = iocp_held.post(key, 0, STATUS_SUCCESS, 0);
                }
            }
            Ok(STATUS_SUCCESS)
        }
        ALPC_REGISTER_CALLBACK_INFORMATION => {
            if rq.is_user() {
                return Err(STATUS_ACCESS_DENIED);
            }
            if (length as usize) < size_of::<ALPC_REGISTER_CALLBACK>() || port_information.is_null()
            {
                return Err(STATUS_INFO_LENGTH_MISMATCH);
            }
            let info = port_information.read::<ALPC_REGISTER_CALLBACK>()?;
            let (new_cb_pair, mut new_cb_ref) = if info.CallbackObject.is_null() {
                (None, None)
            } else {
                let cb_body = info.CallbackObject.cast::<u8>();
                // SAFETY: kernel caller passes a `PCALLBACK_OBJECT` from `ExCreateCallback`.
                let is_cb = unsafe {
                    core::ptr::eq(object::type_of(cb_body), &raw const object::CALLBACK_TYPE)
                };
                if !is_cb {
                    return Err(STATUS_OBJECT_TYPE_MISMATCH);
                }
                // SAFETY: verified live `CALLBACK_TYPE` object; take a reference.
                let sr = unsafe { ObRef::new(cb_body) };
                let addr = sr.body().expose_provenance();
                (Some((addr, info.CallbackContext.addr())), Some(sr))
            };

            let (assoc_res, old_ref, post_cb) = {
                let mut st = STATE.lock();
                if let Err(e) = st.engine.associate_callback(port_id, new_cb_pair) {
                    (Err(alpc_err(e)), None, None)
                } else {
                    let old = st.engine.port_meta_mut(port_id).and_then(|meta| {
                        core::mem::replace(&mut meta.callback_ref, new_cb_ref.take())
                    });
                    let post = if let Some((cb_ptr, ctx)) = new_cb_pair
                        && st.engine.has_messages(port_id)
                    {
                        let ptr = core::ptr::with_exposed_provenance_mut::<
                            crate::ex::callback::Callback,
                        >(cb_ptr);
                        // SAFETY: `PortMeta::callback_ref` holds a live reference under `STATE`.
                        Some((unsafe { ObRef::new_typed(ptr) }, ctx))
                    } else {
                        None
                    };
                    (Ok(()), old, post)
                }
            };
            drop(new_cb_ref);
            drop(old_ref);
            assoc_res?;
            if let Some((cb_held, ctx)) = post_cb {
                // SAFETY: `cb_held` keeps the `CALLBACK_TYPE` object alive; `STATE` is dropped.
                unsafe {
                    crate::ex::callback::ExNotifyCallback(
                        cb_held.as_ptr(),
                        core::ptr::with_exposed_provenance_mut(ctx),
                        core::ptr::null_mut(),
                    );
                }
            }
            Ok(STATUS_SUCCESS)
        }
        ALPC_BASIC_INFORMATION_CLASS
        | ALPC_PORT_INFORMATION_CLASS_ATTR
        | ALPC_REGISTER_COMPLETION_LIST_INFORMATION
        | ALPC_UNREGISTER_COMPLETION_LIST_INFORMATION
        | ALPC_ADJUST_COMPLETION_LIST_CONCURRENCY_COUNT
        | ALPC_COMPLETION_LIST_RUNDOWN_INFORMATION
        | ALPC_WAIT_FOR_PORT_REFERENCES => Ok(STATUS_SUCCESS),
        _ => Err(STATUS_INVALID_INFO_CLASS),
    }
}

/// `NtAlpcQueryInformation` (5 args, 1 stack).
pub(crate) fn alpc_query_information(
    rq: &Requestor<'_>,
    port_handle: Handle,
    port_information_class: u32,
    mut port_information: UserOutBuf<'_>,
    length: u32,
    return_length: UserOut<'_, u32>,
) -> Result<NTSTATUS, NTSTATUS> {
    let (port_obj, port_id) = ref_port(rq, port_handle)?;
    let (flags, seq, ctx, max_len) = STATE.read().engine.basic_info(port_id).map_err(alpc_err)?;
    match port_information_class {
        ALPC_BASIC_INFORMATION_CLASS => {
            let needed = u32::try_from(size_of::<ALPC_BASIC_INFORMATION>()).unwrap_or(u32::MAX);
            let _ = return_length.write_opt(needed);
            if length < needed || port_information.is_null() {
                return Err(STATUS_INFO_LENGTH_MISMATCH);
            }
            let info = ALPC_BASIC_INFORMATION {
                Flags: flags,
                SequenceNo: seq,
                PortContext: core::ptr::with_exposed_provenance_mut(ctx),
            };
            port_information.write(info)?;
            Ok(STATUS_SUCCESS)
        }
        ALPC_MAX_ALLOWED_MESSAGE_LENGTH_INFORMATION => {
            let needed = u32::try_from(size_of::<usize>()).unwrap_or(u32::MAX);
            let _ = return_length.write_opt(needed);
            if length < needed || port_information.is_null() {
                return Err(STATUS_INFO_LENGTH_MISMATCH);
            }
            port_information.write(max_len)?;
            Ok(STATUS_SUCCESS)
        }
        ALPC_SERVER_INFORMATION_CLASS => {
            if length < 16 || port_information.is_null() {
                return Err(STATUS_INFO_LENGTH_MISMATCH);
            }
            let owner_pid = port_obj.owner_pid;
            let mut buf = [0u8; 24];
            buf[8..16].copy_from_slice(&(owner_pid as u64).to_le_bytes());
            let copy_len = (length as usize).min(buf.len());
            let _ = return_length.write_opt(u32::try_from(copy_len).unwrap_or(u32::MAX));
            port_information.copy_from_slice(&buf[..copy_len])?;
            Ok(STATUS_SUCCESS)
        }
        _ => Err(STATUS_INVALID_INFO_CLASS),
    }
}

/// `NtRegisterThreadTerminatePort`: register `port_handle` to receive an
/// `LPC_CLIENT_DIED` notification when the current thread terminates.
pub(crate) fn register_thread_terminate_port(
    rq: &Requestor<'_>,
    port_handle: Handle,
) -> Result<NTSTATUS, NTSTATUS> {
    let (_port_obj, port_id) = ref_port(rq, port_handle)?;
    let tid = crate::ke::pcr::current_thread().addr();
    let mut st = STATE.lock();
    crate::rt::try_push(&mut st.terminate_ports, (tid, port_id))?;
    Ok(STATUS_SUCCESS)
}

/// Clean up any terminate ports registered by `thread_addr` on thread exit.
pub fn notify_thread_terminated(thread_addr: usize) {
    let mut st = STATE.lock();
    st.terminate_ports.retain(|&(t, _)| t != thread_addr);
    if st.terminate_ports.is_empty() {
        st.terminate_ports.shrink_to_fit();
    }
}

/// `NtSetDefaultHardErrorPort`: register the system default hard-error port
/// (called by `csrss.exe` during initialization).
pub(crate) fn set_default_hard_error_port(
    rq: &Requestor<'_>,
    default_hard_error_port: Handle,
) -> Result<NTSTATUS, NTSTATUS> {
    let (_port_obj, port_id) = ref_port(rq, default_hard_error_port)?;
    let mut st = STATE.lock();
    st.hard_error_port = Some(port_id);
    Ok(STATUS_SUCCESS)
}
