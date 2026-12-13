//! ALPC port lifecycle: creation, connection (shared by `NtAlpcConnectPort*`
//! and legacy `NtConnectPort`), acceptance, disconnect, query/set information,
//! thread-terminate ports, and hard-error port registration.

use super::attr::{CapturedSendAttrs, capture_send_attrs, write_recv_attrs};
use super::msg::{capture_port_message, capture_port_message_for_write, write_port_message};
use super::{
    AlpcPort, AlpcSection, KernelMessage, KernelReplyOutcome, MAX_PORT_SECTIONS, PORT_ALL_ACCESS,
    PORT_CONNECT, ReadyWake, STATE, WaiterEvent, alloc_port_object, alpc_err,
    capture_current_sender, current_ids, port_max_message_total, ref_port, remove_delivered_sender,
    remove_delivered_sender_if_owned, reserve_port_handle, rollback_port,
};
use crate::io::completion;
use crate::object::object::ObRef;
use crate::object::{handle, object};
use crate::syscall::capture::{
    CapturedObjectAttributes, Requestor, UserIn, UserInBuf, UserInOut, UserOut, UserOutBuf,
    UserSelfDelimited, UserVa,
};
use alloc::vec::Vec;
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
        let (state, witness) = st.split_mut();
        let weak = crate::object::object::Weak::new(obj, witness);
        state.set_port_body(port_id, weak, obj.addr());
        state.engine.has_messages(port_id) || state.engine.is_disconnected(port_id)
    };
    if should_signal {
        obj.arrived();
    }
}

/// Under `trace=miss`, name the port whose server did not pass a client's
/// check of it, the server, and what the client required: the SID, or
/// each entry of the descriptor's DACL as type, mask and SID.
fn trace_server_mismatch(name: &[u16], server: &AlpcPort, required: &ServerIdentityCheck) {
    if !crate::debug::trace_miss() {
        return;
    }
    let sid = |sid: &[u8]| nk_security::sddl::sid_string(sid).unwrap_or_default();
    kprintln!(
        "alpc-miss: pid={} connect(\"{}\") -> server pid {} user {} is not the server required:",
        crate::process::process::current_pid(),
        alloc::string::String::from_utf16_lossy(name),
        server.owner_pid,
        sid(server.owner_sid()),
    );
    match required {
        ServerIdentityCheck::None => {}
        ServerIdentityCheck::Sid(wanted) => kprintln!("alpc-miss:   sid {}", sid(wanted)),
        ServerIdentityCheck::SecurityDescriptor(sd) => match sd.parts().present().dacl() {
            None => kprintln!("alpc-miss:   no dacl"),
            Some(dacl) => {
                for ace in nk_security::acl::aces(dacl) {
                    let (mask, who) = ace.basic().unwrap_or((0, &[]));
                    kprintln!(
                        "alpc-miss:   ace type {} mask {mask:#x} {}",
                        ace.kind,
                        sid(who)
                    );
                }
            }
        },
    }
}

/// Common port creation path for `NtAlpcCreatePort` and legacy `NtCreatePort`.
pub(super) fn create_port_with_params(
    rq: &Requestor<'_>,
    port_handle: UserOut<'_, Handle>,
    oa: Option<CapturedObjectAttributes>,
    flags: u32,
    max_len: usize,
) -> NtResult {
    let (pending, pending_name, existed) = create_port_core(rq, oa, flags, max_len)?;
    pending.publish_to(port_handle)?;
    pending_name.commit();
    Ok(if existed {
        NtSuccess::OBJECT_NAME_EXISTS
    } else {
        NtSuccess::SUCCESS
    })
}

/// Kernel-internal named port creation (used by `\PowerPort` and `\SeRmCommandPort`).
pub(crate) fn create_kernel_port(
    name: &[u16],
    oa_attrs: u32,
    flags: u32,
    max_len: usize,
) -> Result<Handle, NTSTATUS> {
    let oa = CapturedObjectAttributes::for_kernel_name(name.to_vec(), oa_attrs);
    let (pending, pending_name, _) =
        super::with_kernel_rq(|rq| create_port_core(rq, Some(oa), flags, max_len))?;
    let h = pending.publish()?;
    pending_name.commit();
    Ok(h)
}

/// Kernel-internal synchronous connection to a named ALPC/LPC port.
pub(crate) fn connect_kernel_port(name: &[u16], qos_imp: u32) -> Result<Handle, NTSTATUS> {
    super::with_kernel_rq(|rq| {
        let connected = connect_core(
            rq,
            ConnectRequest {
                root: Handle::NULL,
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
                from_driver: false,
            },
        )?;
        if let Some(outcome) = connected.outcome
            && let KernelReplyOutcome::Disconnected | KernelReplyOutcome::Canceled = outcome
        {
            return Err(STATUS_PORT_CONNECTION_REFUSED);
        }
        reserve_port_handle(rq, &connected.client_obj, PORT_ALL_ACCESS, 0)?.publish()
    })
}

/// Kernel-internal server connection acceptance for `\PowerPort` (explicit
/// `connection_port`) and `\SeRmCommandPort` (legacy `connection_port == None`).
pub(crate) fn accept_kernel_connect(
    connection_port: Option<Handle>,
    hdr: &PORT_MESSAGE,
    reply_payload: Vec<u8>,
    accept: bool,
) -> Result<Option<Handle>, NTSTATUS> {
    let conn_id = match connection_port {
        Some(h) => super::with_kernel_rq(|rq| ref_port(rq, h))?.1,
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
    super::with_kernel_rq(|rq| finish_accept_server_port_handle(rq, srv_id_opt, 0, ready_wake))?
        .map(handle::PendingHandle::publish)
        .transpose()
}

fn create_port_core(
    rq: &Requestor<'_>,
    oa: Option<CapturedObjectAttributes>,
    flags: u32,
    max_len: usize,
) -> Result<
    (
        handle::PendingHandle,
        crate::object::PendingName<AlpcPort>,
        bool,
    ),
    NTSTATUS,
> {
    let (root, name, attrs, explicit_sd) = match oa {
        Some(mut o) => {
            let sd = o.security_descriptor()?.map(|_| ());
            let _ = sd;
            (
                o.root(),
                o.take_name().unwrap_or_default(),
                o.attributes(),
                Some(o),
            )
        }
        None => (core::ptr::null_mut(), Vec::new(), 0, None),
    };
    let start = crate::object::resolve_namespace_root(
        nk_ntabi::ob::Handle::from_raw(root),
        name.is_empty(),
        rq,
    )?;
    let parent_dir = crate::object::resolve_parent_dir_ref(start.as_ref(), &name);
    let explicit_copies = match explicit_sd.as_ref() {
        Some(o) => o.security_descriptor()?,
        None => None,
    };
    let sd = crate::security::assign_created_sd_from_copies(
        parent_dir.as_ref(),
        explicit_copies,
        false,
        &object::ALPC_PORT_TYPE.generic_mapping_copy(),
        rq,
    )?;

    let port_id = {
        let mut st = STATE.lock();
        st.engine
            .create_connection_port(flags, max_len)
            .map_err(alpc_err)?
    };

    let leaf = (!name.is_empty()).then(|| crate::object::leaf(&name));
    let waitable = flags & ALPC_PORFLG_WAITABLE_PORT != 0;
    let obj = match alloc_port_object(port_id, leaf, waitable) {
        Ok(o) => o,
        Err(st) => {
            rollback_port(port_id, None);
            return Err(st);
        }
    };
    if let Some(ref sd_bytes) = sd
        && !crate::object::security::set_typed(&obj, sd_bytes)
    {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    bind_port_body(port_id, &obj);

    let inserted = if !name.is_empty() {
        match crate::object::insert_named_typed(
            start.as_ref(),
            &name,
            obj,
            (attrs & OBJ_PERMANENT) != 0,
            (attrs & OBJ_OPENIF) != 0,
            rq,
        ) {
            Ok(res) => res,
            Err(st) => {
                if crate::debug::trace_miss() {
                    kprintln!(
                        "alpc-miss: pid={} create(\"{}\") -> {:#x}",
                        crate::process::process::current_pid(),
                        alloc::string::String::from_utf16_lossy(&name),
                        st.cast_unsigned()
                    );
                }
                return Err(st);
            }
        }
    } else {
        crate::object::Inserted::unnamed(obj)
    };

    let (target_ref, granted, existed) = inserted.authorize_or_resolve(
        PORT_ALL_ACCESS,
        rq,
        (attrs & nk_ntabi::ob::OBJ_FORCE_ACCESS_CHECK) != 0,
    )?;
    let pending = reserve_port_handle(rq, &target_ref, granted, attrs)?;
    Ok((pending, target_ref, existed))
}

/// `NtAlpcCreatePort`: create a listening ALPC connection port (named or unnamed).
pub(crate) fn alpc_create_port(
    rq: &Requestor<'_>,
    port_handle: UserOut<'_, Handle>,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    port_attributes: UserIn<'_, ALPC_PORT_ATTRIBUTES>,
) -> NtResult {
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
    SecurityDescriptor(crate::security::Copies),
}

/// Parameters for [`connect_core`], shared between `NtAlpcConnectPort(Ex)` and
/// legacy `NtConnectPort`.
pub(super) struct ConnectRequest<'a> {
    pub(super) root: Handle,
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
    pub(super) client_section: Option<(ObRef<crate::memory::section::Section>, u64, usize)>,
    /// Optional server identity check (`RequiredServerSid` or `ServerSecurityRequirements`).
    pub(super) server_check: ServerIdentityCheck,
    /// A driver asks through an ALPC service: the server sees
    /// `LPC_KERNELMODE_MESSAGE` in the request's type.
    pub(super) from_driver: bool,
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
        from_driver,
    } = req;
    if name.is_empty() {
        return Err(STATUS_OBJECT_NAME_INVALID);
    }
    // Connecting requires `PORT_CONNECT`.
    let (conn_obj, _) =
        match crate::object::open_by_name_typed::<AlpcPort>(root, name, oa_attrs, PORT_CONNECT, rq)
        {
            Ok(found) => found,
            Err(st) => {
                if crate::debug::trace_miss() {
                    kprintln!(
                        "alpc-miss: pid={} connect(\"{}\") -> {:#x}",
                        crate::process::process::current_pid(),
                        alloc::string::String::from_utf16_lossy(name),
                        st.cast_unsigned()
                    );
                }
                return Err(st);
            }
        };
    match &server_check {
        ServerIdentityCheck::None => {}
        ServerIdentityCheck::Sid(req_sid) => {
            if conn_obj.owner_sid() != req_sid.as_slice() {
                trace_server_mismatch(name, &conn_obj, &server_check);
                return Err(nk_ntabi::status::STATUS_SERVER_SID_MISMATCH);
            }
        }
        ServerIdentityCheck::SecurityDescriptor(sd) => {
            if !conn_obj.satisfies_security_requirements(sd) {
                trace_server_mismatch(name, &conn_obj, &server_check);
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
                if from_driver {
                    st.engine.mark_kernel_mode(conn_id, mid);
                }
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
    let waitable = port_flags & ALPC_PORFLG_WAITABLE_PORT != 0;
    let client_obj = match alloc_port_object(client_id, None, waitable) {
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
        .wait_until(timeout, alertable, rq.mode());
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
    root: Handle,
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
) -> NtResult {
    if name.is_empty() {
        return Err(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_INVALID));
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
            crate::object::open_by_name_typed::<AlpcPort>(root, name, oa_attrs, PORT_CONNECT, rq)?;
        let conn_id = conn_obj.id;
        let CapturedSendAttrs { view, msg_ctx, .. } =
            capture_send_attrs(rq, conn_id, out_message_attributes)?;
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
            from_driver: !rq.is_user(),
        },
    )?;

    if is_async {
        let pending =
            match reserve_port_handle(rq, &connected.client_obj, PORT_ALL_ACCESS, oa_attrs) {
                Ok(p) => p,
                Err(st) => {
                    rollback_port(connected.client_id, Some(connected.msg_id));
                    return Err(st.into());
                }
            };
        if let Err(st) = pending.publish_to(port_handle) {
            rollback_port(connected.client_id, Some(connected.msg_id));
            return Err(st.into());
        }
        if let Some(mut out_buf) = conn_out_buf {
            out_buf.write_message_id(connected.msg_id.0).ok();
        }
        if let Some(rw) = connected.async_wake {
            rw.fire();
        }
        return Ok(NtSuccess::SUCCESS);
    }

    let (pid, tid) = current_ids();
    match connected.outcome {
        Some(KernelReplyOutcome::Accepted { payload, view, .. }) => {
            let mut reply_msg = KernelMessage {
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
            write_recv_attrs(
                rq,
                connected.client_id,
                in_message_attributes,
                &mut reply_msg,
            )?;
            let pending =
                reserve_port_handle(rq, &connected.client_obj, PORT_ALL_ACCESS, oa_attrs)?;
            pending.publish_to(port_handle)?;
            Ok(NtSuccess::SUCCESS)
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
                write_port_message(conn_out, buffer_length, fallback_cap, &msg).ok();
            }
            Err(nk_ntabi::nt_err!(STATUS_PORT_CONNECTION_REFUSED))
        }
        Some(KernelReplyOutcome::Canceled) => Err(nk_ntabi::nt_err!(STATUS_CANCELLED)),
        // The server closed the port with the request unanswered.
        _ => Err(nk_ntabi::nt_err!(STATUS_MESSAGE_LOST)),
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
) -> NtResult {
    let name = port_name.capture_unicode_string()?;
    let (root, oa_attrs) = match object_attributes.capture_oa()? {
        Some(o) => (o.root_handle(), o.attributes()),
        None => (Handle::NULL, 0),
    };
    let server_check = if required_server_sid.is_null() {
        ServerIdentityCheck::None
    } else {
        ServerIdentityCheck::Sid(required_server_sid.capture_sid()?.into_bytes())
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
) -> NtResult {
    let Some(conn_oa) = connection_port_oa.capture_oa()? else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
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
    let root = conn_oa.root_handle();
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
) -> NtResult {
    if let Some(pending) = finish_accept_server_port_handle(rq, srv_id_opt, oa_attrs, ready_wake)? {
        pending.publish_to(port_handle)?;
    }
    Ok(NtSuccess::SUCCESS)
}

fn finish_accept_server_port_handle(
    rq: &Requestor<'_>,
    srv_id_opt: Option<PortId>,
    oa_attrs: u32,
    ready_wake: ReadyWake,
) -> Result<Option<handle::PendingHandle>, NTSTATUS> {
    let mut out = None;
    if let Some(srv_id) = srv_id_opt {
        let srv_obj = match alloc_port_object(srv_id, None, false) {
            Ok(o) => o,
            Err(st) => {
                ready_wake.fire();
                rollback_port(srv_id, None);
                return Err(st);
            }
        };
        bind_port_body(srv_id, &srv_obj);
        let pending = reserve_port_handle(rq, &srv_obj, PORT_ALL_ACCESS, oa_attrs)?;
        out = Some(pending);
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
) -> NtResult {
    let (_conn_obj, conn_id) = ref_port(rq, connection_port_handle)?;
    if connection_request.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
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
        view: reply_view, ..
    } = capture_send_attrs(rq, conn_id, connection_message_attributes)?;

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
            return Err(alpc_err(e).into());
        }
    };

    finish_accept_server_port(rq, srv_id_opt, port_handle, oa_attrs, ready_wake)
}

/// `NtAlpcDisconnectPort`: disconnect an ALPC port and notify peers/waiters.
pub(crate) fn alpc_disconnect_port(
    rq: &Requestor<'_>,
    port_handle: Handle,
    _flags: u32,
) -> NtResult {
    let (_obj, port_id) = ref_port(rq, port_handle)?;
    super::disconnect_port(port_id);
    Ok(NtSuccess::SUCCESS)
}

/// `NtAlpcSetInformation`: configure an ALPC port (notably
/// `AlpcAssociateCompletionPortInformation` for `ntdll!TpAllocAlpcCompletion`).
pub(crate) fn alpc_set_information(
    rq: &Requestor<'_>,
    port_handle: Handle,
    port_information_class: u32,
    port_information: UserInBuf<'_>,
    length: u32,
) -> NtResult {
    let (_port_obj, port_id) = ref_port(rq, port_handle)?;
    match port_information_class {
        ALPC_ASSOCIATE_COMPLETION_PORT_INFORMATION => {
            // The statuses are Windows 10's as measured: no buffer, or a
            // buffer that names no completion port, is a bad parameter;
            // any length but the association's is a mismatch; and a port
            // that has a completion port keeps it.
            if port_information.is_null() {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            if length as usize != size_of::<ALPC_PORT_ASSOCIATE_COMPLETION_PORT>() {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let info = port_information.read::<ALPC_PORT_ASSOCIATE_COMPLETION_PORT>()?;
            if info.CompletionPort.is_null() {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            // Associating an IOCP posts completions into it.
            let iocp_ref = handle::lookup::<
                completion::IoCompletion,
                completion::IoCompletionModifyState,
            >(nk_ntabi::ob::Handle::from_raw(info.CompletionPort), rq)?
            .into_inner();
            let mut new_iocp = Some((iocp_ref, info.CompletionKey.addr()));

            let (assoc_res, post_iocp) = {
                let mut st = STATE.lock();
                match st.engine.associate_iocp(port_id, &mut new_iocp) {
                    Err(e) => (Err(alpc_err(e)), None),
                    Ok(()) => {
                        let pending_msgs = st.engine.inbox_len(port_id);
                        let post = if pending_msgs > 0 {
                            st.engine
                                .port_iocp(port_id)
                                .map(|(r, key)| (r.clone_ref(), *key, pending_msgs))
                        } else {
                            None
                        };
                        (Ok(()), post)
                    }
                }
            };
            // A completion port the port refused goes outside the lock.
            drop(new_iocp);
            assoc_res?;
            if let Some((iocp_held, key, count)) = post_iocp {
                for _ in 0..count {
                    let _ = iocp_held.post(key, 0, STATUS_SUCCESS, 0);
                }
            }
            Ok(NtSuccess::SUCCESS)
        }
        ALPC_REGISTER_CALLBACK_INFORMATION => {
            if rq.is_user() {
                return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
            }
            if (length as usize) < size_of::<ALPC_REGISTER_CALLBACK>() || port_information.is_null()
            {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let info = port_information.read::<ALPC_REGISTER_CALLBACK>()?;
            let mut new_cb = if info.CallbackObject.is_null() {
                None
            } else {
                let cb_body = info.CallbackObject.cast::<u8>();
                // SAFETY: kernel caller passes a live OB object pointer from `ExCreateCallback`.
                let Ok(cb_ref) = (unsafe { ObRef::new(cb_body) })
                    .downcast::<crate::executive::callback::Callback>()
                else {
                    return Err(nk_ntabi::nt_err!(STATUS_OBJECT_TYPE_MISMATCH));
                };
                Some((cb_ref, info.CallbackContext.addr()))
            };

            let (assoc_res, old_cb, post_cb) = {
                let mut st = STATE.lock();
                match st.engine.associate_callback(port_id, &mut new_cb) {
                    Err(e) => (Err(alpc_err(e)), None, None),
                    Ok(old) => {
                        let post = if st.engine.has_messages(port_id) {
                            st.engine
                                .port_callback(port_id)
                                .map(|(r, ctx)| (r.clone_ref(), *ctx))
                        } else {
                            None
                        };
                        (Ok(()), old, post)
                    }
                }
            };
            drop(new_cb);
            drop(old_cb);
            assoc_res?;
            if let Some((cb_held, ctx)) = post_cb {
                crate::executive::callback::notify(&cb_held, ctx, 0);
            }
            Ok(NtSuccess::SUCCESS)
        }
        ALPC_BASIC_INFORMATION_CLASS
        | ALPC_PORT_INFORMATION_CLASS_ATTR
        | ALPC_REGISTER_COMPLETION_LIST_INFORMATION
        | ALPC_UNREGISTER_COMPLETION_LIST_INFORMATION
        | ALPC_ADJUST_COMPLETION_LIST_CONCURRENCY_COUNT
        | ALPC_COMPLETION_LIST_RUNDOWN_INFORMATION
        | ALPC_WAIT_FOR_PORT_REFERENCES => Ok(NtSuccess::SUCCESS),
        _ => Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS)),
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
) -> NtResult {
    let (port_obj, port_id) = ref_port(rq, port_handle)?;
    let (flags, seq, ctx, max_len) = STATE.read().engine.basic_info(port_id).map_err(alpc_err)?;
    match port_information_class {
        ALPC_BASIC_INFORMATION_CLASS => {
            let needed = u32::try_from(size_of::<ALPC_BASIC_INFORMATION>()).unwrap_or(u32::MAX);
            return_length.write_opt(needed).ok();
            if length < needed || port_information.is_null() {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let info = ALPC_BASIC_INFORMATION {
                Flags: flags,
                SequenceNo: seq,
                PortContext: UserVa::from_usize(ctx),
            };
            port_information.write(info)?;
            Ok(NtSuccess::SUCCESS)
        }
        ALPC_MAX_ALLOWED_MESSAGE_LENGTH_INFORMATION => {
            let needed = u32::try_from(size_of::<usize>()).unwrap_or(u32::MAX);
            return_length.write_opt(needed).ok();
            if length < needed || port_information.is_null() {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            port_information.write(max_len)?;
            Ok(NtSuccess::SUCCESS)
        }
        ALPC_SERVER_INFORMATION_CLASS => {
            if length < 16 || port_information.is_null() {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let owner_pid = port_obj.owner_pid;
            let mut buf = [0u8; 24];
            buf[8..16].copy_from_slice(&(owner_pid as u64).to_le_bytes());
            let copy_len = (length as usize).min(buf.len());
            return_length
                .write_opt(u32::try_from(copy_len).unwrap_or(u32::MAX))
                .ok();
            port_information.copy_from_slice(&buf[..copy_len])?;
            Ok(NtSuccess::SUCCESS)
        }
        _ => Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS)),
    }
}

/// `NtRegisterThreadTerminatePort`: register `port_handle` to receive an
/// `LPC_CLIENT_DIED` notification when the current thread terminates.
pub(crate) fn register_thread_terminate_port(rq: &Requestor<'_>, port_handle: Handle) -> NtResult {
    let (_port_obj, port_id) = ref_port(rq, port_handle)?;
    let tid = crate::kcore::pcr::current_thread().addr();
    let mut st = STATE.lock();
    crate::rt::try_push(&mut st.terminate_ports, (tid, port_id))?;
    Ok(NtSuccess::SUCCESS)
}

/// Clean up any terminate ports registered by `thread_addr` on thread exit.
pub(crate) fn notify_thread_terminated(thread_addr: usize) {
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
) -> NtResult {
    let (_port_obj, port_id) = ref_port(rq, default_hard_error_port)?;
    let mut st = STATE.lock();
    st.hard_error_port = Some(port_id);
    Ok(NtSuccess::SUCCESS)
}
