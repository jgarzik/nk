//! ALPC port lifecycle: creation, connection (shared by `NtAlpcConnectPort*`
//! and legacy `NtConnectPort`), acceptance, disconnect, query/set information,
//! and thread-terminate ports.

#![deny(unsafe_code)]

use super::{
    AlpcPort, AlpcSection, KernelReplyOutcome, MAX_PORT_SECTIONS, PORT_ALL_ACCESS, PORT_CONNECT,
    ReadyWake, STATE, WaiterEvent, alloc_port_object, alpc_err, capture_current_sender,
    current_ids, ref_port, remove_delivered_sender, remove_delivered_sender_if_owned,
    reserve_port_handle, rollback_port,
};
use crate::io::completion;
use crate::lib::alpc::{MessageId, PortId, ViewTransfer};
use crate::object::object::ObRef;
use crate::object::{handle, object};
use crate::syscall::capture::{CapturedObjectAttributes, Requestor, UserVa};
use alloc::vec::Vec;
use nk_ntabi::alpc::*;
use nk_ntabi::ob::{Handle, OBJ_OPENIF, OBJ_PERMANENT};
use nk_ntabi::status::*;

/// Bind `obj`'s body pointer to `port_id` under `STATE` and signal its `ready`
/// event outside `STATE` if messages or a disconnect already arrived while the
/// body pointer was still unset.
pub(super) fn bind_port_body_pub(port_id: PortId, obj: &ObRef<AlpcPort>) {
    bind_port_body(port_id, obj);
}

fn bind_port_body(port_id: PortId, obj: &ObRef<AlpcPort>) {
    let should_signal = {
        let mut st = STATE.lock();
        let (state, witness) = st.split_mut();
        let weak = crate::object::object::Weak::new(obj, witness);
        state.set_port_body(port_id, weak, obj.addr());
        state.engine.should_stay_ready(port_id)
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
    let sid = |sid: &[u8]| crate::lib::security::sddl::sid_string(sid).unwrap_or_default();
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
                for ace in crate::lib::security::acl::aces(dacl) {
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

/// Kernel-internal named port creation (used by `\PowerPort` and `\SeRmCommandPort`).
pub(crate) fn create_kernel_port(
    name: &[u16],
    oa_attrs: u32,
    flags: u32,
    max_len: usize,
) -> Result<super::KernelPort, NtError> {
    let parent_dir = crate::object::resolve_parent_dir_ref(
        None,
        name,
        nk_ntabi::ob::OBJ_CASE_INSENSITIVE,
        &object::ALPC_PORT_TYPE,
    )?;
    let sd = crate::security::assign_created_sd_kernel(
        parent_dir.as_ref(),
        false,
        &object::ALPC_PORT_TYPE.generic_mapping_copy(),
    )?;
    let port_id = {
        let mut st = STATE.lock();
        let pid = st
            .engine
            .create_connection_port(flags, max_len)
            .map_err(alpc_err)?;
        st.engine.set_server_session(
            pid,
            crate::process::process::current_session_id(),
            u32::try_from(crate::process::process::current_pid()).unwrap_or(0),
        );
        pid
    };
    let leaf = (!name.is_empty()).then(|| crate::object::leaf(name));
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
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
    }
    bind_port_body(port_id, &obj);
    let inserted = if !name.is_empty() {
        crate::object::insert_kernel_named_typed(
            None,
            name,
            obj,
            (oa_attrs & OBJ_PERMANENT) != 0,
            (oa_attrs & OBJ_OPENIF) != 0,
        )?
    } else {
        crate::object::Inserted::unnamed(obj)
    };
    match inserted {
        crate::object::Inserted::Created(pending_name) => {
            let obj = ObRef::clone(&pending_name);
            pending_name.commit();
            Ok(super::KernelPort::new(obj))
        }
        crate::object::Inserted::Existing(_) => {
            Err(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_COLLISION))
        }
    }
}

/// Kernel-internal synchronous connection to a named ALPC/LPC port.
pub(crate) fn connect_kernel_port(
    name: &[u16],
    qos_imp: u32,
) -> Result<super::KernelPort, NTSTATUS> {
    let connected = match connect_core_inner(
        None,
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
            view_tx: None,
            client_section: None,
            server_check: ServerIdentityCheck::None,
            from_driver: false,
        },
    )? {
        ConnectResult::Connected(c) => c,
        ConnectResult::WaitEnded(ended) => return Err(ended.as_raw()),
    };
    if let Some(outcome) = connected.outcome
        && let KernelReplyOutcome::Disconnected | KernelReplyOutcome::Canceled = outcome
    {
        return Err(STATUS_PORT_CONNECTION_REFUSED);
    }
    Ok(super::KernelPort::new(connected.client_obj))
}

/// Kernel-internal server connection acceptance for `\PowerPort` (explicit
/// `connection_port`) and `\SeRmCommandPort` (legacy `connection_port == None`).
pub(crate) fn accept_kernel_connect(
    connection_port: Option<&super::KernelPort>,
    hdr: &PORT_MESSAGE,
    reply_payload: Vec<u8>,
    accept: bool,
) -> Result<Option<super::KernelPort>, NtError> {
    let conn_id = match connection_port {
        Some(port) => port.id(),
        None => {
            let (caller_pid, _) = current_ids();
            super::lookup_delivered_connect_port(hdr.MessageId, caller_pid)
                .ok_or(nk_ntabi::nt_err!(STATUS_REPLY_MESSAGE_MISMATCH))?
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
            Ok((sid, wake)) => Ok((sid, ReadyWake::prepare(&mut st, wake))),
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
        out = Some(super::KernelPort::new(srv_obj));
    }
    ready_wake.fire();
    Ok(out)
}

pub(super) fn create_port_core(
    rq: &Requestor<'_>,
    oa: Option<CapturedObjectAttributes>,
    flags: u32,
    max_len: usize,
    kind: crate::lib::alpc::PortKind,
) -> Result<
    (
        handle::PendingHandle,
        crate::object::PendingName<AlpcPort>,
        bool,
    ),
    NtError,
> {
    let (root, name, attrs, explicit_sd) = match oa {
        Some(mut o) => {
            o.validate_for(&object::ALPC_PORT_TYPE)?;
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
    let parent_dir = match crate::object::resolve_parent_dir_ref(
        start.as_ref(),
        &name,
        attrs,
        &object::ALPC_PORT_TYPE,
    ) {
        Ok(dir) => dir,
        Err(st) => {
            if crate::debug::trace_miss() {
                kprintln!(
                    "alpc-miss: pid={} create(\"{}\") -> {:#x}",
                    crate::process::process::current_pid(),
                    alloc::string::String::from_utf16_lossy(&name),
                    st.as_raw().cast_unsigned()
                );
            }
            return Err(st);
        }
    };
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
        let pid = st
            .engine
            .create_connection_port_with_kind(flags, max_len, kind)
            .map_err(alpc_err)?;
        st.engine.set_server_session(
            pid,
            crate::process::process::current_session_id(),
            u32::try_from(crate::process::process::current_pid()).unwrap_or(0),
        );
        pid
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
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
    }
    bind_port_body(port_id, &obj);

    let inserted = if !name.is_empty() {
        match crate::object::insert_named_typed(start.as_ref(), &name, obj, attrs, rq) {
            Ok(res) => res,
            Err(st) => {
                if crate::debug::trace_miss() {
                    kprintln!(
                        "alpc-miss: pid={} create(\"{}\") -> {:#x}",
                        crate::process::process::current_pid(),
                        alloc::string::String::from_utf16_lossy(&name),
                        st.as_raw().cast_unsigned()
                    );
                }
                return Err(st);
            }
        }
    } else {
        crate::object::Inserted::unnamed(obj)
    };

    let (target_ref, granted, existed) =
        inserted.authorize_or_resolve(PORT_ALL_ACCESS, attrs, rq)?;
    let pending = reserve_port_handle(rq, &target_ref, granted, attrs)?;
    Ok((pending, target_ref, existed))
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
    pub(super) callback_id: u32,
    pub(super) sequence: u32,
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
/// Outcome of [`connect_core`], keeping non-error wait statuses
/// (`STATUS_TIMEOUT`, `STATUS_ALERTED`, `STATUS_USER_APC`) distinct from
/// negative [`NtError`] failures.
#[expect(
    clippy::large_enum_variant,
    reason = "short-lived connect return value, immediately destructured by syscall callers"
)]
pub(super) enum ConnectResult {
    Connected(ConnectedPort),
    WaitEnded(NtSuccess),
}

pub(super) fn connect_core(
    rq: &Requestor<'_>,
    req: ConnectRequest<'_>,
) -> Result<ConnectResult, NtError> {
    connect_core_inner(Some(rq), req)
}

fn connect_core_inner(
    rq: Option<&Requestor<'_>>,
    req: ConnectRequest<'_>,
) -> Result<ConnectResult, NtError> {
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
        mut view_tx,
        client_section,
        server_check,
        from_driver,
    } = req;
    if name.is_empty() {
        return Err(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_INVALID));
    }
    let wait_mode = rq.map_or(
        crate::syscall::capture::PreviousMode::Kernel,
        Requestor::mode,
    );
    // Connecting requires `PORT_CONNECT`. Windows' `AlpcpConnectPort` always
    // resolves the server `PortName` case-insensitively (`NtConnectPort` has
    // no `OBJECT_ATTRIBUTES`, and `NtAlpcConnectPort`'s `ObjectAttributes`
    // describes the client handle rather than `PortName`).
    let lookup_attrs = oa_attrs | nk_ntabi::ob::OBJ_CASE_INSENSITIVE;
    let conn_obj = match match rq {
        Some(rq) => crate::object::open_by_name_typed::<AlpcPort>(
            root,
            name,
            lookup_attrs,
            PORT_CONNECT,
            rq,
        )
        .map(|(o, _)| o),
        None => crate::object::open_kernel_by_name_typed::<AlpcPort>(name, lookup_attrs),
    } {
        Ok(found) => found,
        Err(st) => {
            if crate::debug::trace_miss() {
                kprintln!(
                    "alpc-miss: pid={} connect(\"{}\") -> {:#x}",
                    crate::process::process::current_pid(),
                    alloc::string::String::from_utf16_lossy(name),
                    st.as_raw().cast_unsigned()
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
                return Err(nk_ntabi::nt_err!(
                    nk_ntabi::status::STATUS_SERVER_SID_MISMATCH
                ));
            }
        }
        ServerIdentityCheck::SecurityDescriptor(sd) => {
            if !conn_obj.satisfies_security_requirements(sd) {
                trace_server_mismatch(name, &conn_obj, &server_check);
                return Err(nk_ntabi::nt_err!(
                    nk_ntabi::status::STATUS_SERVER_SID_MISMATCH
                ));
            }
        }
    }
    let conn_id = conn_obj.id;

    let (pid, tid) = current_ids();
    let owner_create_time = crate::process::process::CurrentProcess::get()
        .map_or(0, |p| p.with(crate::process::process::Process::create_time));
    let waiter = (!is_async).then(WaiterEvent::try_new).transpose()?;
    let mut waiter_slot = waiter.clone();
    let sender_snap = capture_current_sender();
    // Clamp requested QoS impersonation level to caller's effective level.
    let eff_imp = qos_imp.min(3).min(sender_snap.effective_level);
    let mut sender_slot = Some(sender_snap);
    let mut pending_client_sec = client_section;

    let begin_res = {
        let mut st = STATE.lock();
        let conn_max = st
            .engine
            .basic_info(conn_id)
            .map_or(65536, |(_, _, _, m)| m);
        let eff_max = if max_len == 0 {
            conn_max
        } else {
            max_len.min(conn_max)
        };
        let total_connect_len =
            core::mem::size_of::<nk_ntabi::alpc::PORT_MESSAGE>().saturating_add(payload.len());
        if total_connect_len > eff_max {
            return Err(nk_ntabi::nt_err!(STATUS_PORT_MESSAGE_TOO_LONG));
        }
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
                st.engine.set_owner_create_time(cid, owner_create_time);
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
                if is_async && msg_ctx != 0 {
                    st.engine.set_pending_message_context(mid, msg_ctx);
                }
                let cb_id = st.engine.pending_callback_id(mid);
                let seq = st.engine.arrivals(conn_id);
                let rw = ReadyWake::prepare(&mut st, wake);
                Ok((cid, mid, cb_id, seq, pre_sec_id, rw))
            }
            Err(e) => Err(alpc_err(e)),
        }
    };
    drop(sender_slot);
    drop(waiter_slot);
    drop(pending_client_sec);
    let (client_id, msg_id, callback_id, sequence, client_sec_id, ready_wake) = begin_res?;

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
        return Ok(ConnectResult::Connected(ConnectedPort {
            conn_id,
            client_id,
            client_obj,
            msg_id,
            callback_id,
            sequence,
            client_sec_id,
            outcome: None,
            async_wake: Some(ready_wake),
        }));
    }

    // Wake listening server / IOCP / kernel callback!
    ready_wake.fire();

    // Wait for `NtAlpcAcceptConnectPort` (or disconnect/timeout).
    let wst = waiter
        .as_ref()
        .expect("sync connect has waiter")
        .wait_until(timeout, alertable, wait_mode);
    let (outcome, abandoned, abandoned_res) = {
        let mut st = STATE.lock();
        if wst == STATUS_SUCCESS {
            (st.engine.take_reply(msg_id), false, None)
        } else {
            let mut ab = st.engine.abandon_pending(msg_id);
            let out = ab.outcome.take();
            (out, true, Some(ab))
        }
    };
    drop(abandoned_res);
    if abandoned {
        remove_delivered_sender(msg_id.0);
    }

    let Some(outcome) = outcome else {
        return if wst != STATUS_SUCCESS {
            match NtSuccess::from_status(wst) {
                Ok(ended) => Ok(ConnectResult::WaitEnded(ended)),
                Err(err) => Err(err),
            }
        } else {
            Err(nk_ntabi::nt_err!(STATUS_PORT_DISCONNECTED))
        };
    };

    Ok(ConnectResult::Connected(ConnectedPort {
        conn_id,
        client_id,
        client_obj,
        msg_id,
        callback_id,
        sequence,
        client_sec_id,
        outcome: Some(outcome),
        async_wake: None,
    }))
}

/// Resolve a target connection port's [`PortId`] for validating send-side
/// message attributes during `NtAlpcConnectPort*`.
pub(super) fn open_connection_port_id(
    rq: &Requestor<'_>,
    root: Handle,
    name: &[u16],
    oa_attrs: u32,
) -> Result<PortId, NtError> {
    let (conn_obj, _) = crate::object::open_by_name_typed::<AlpcPort>(
        root,
        name,
        oa_attrs | nk_ntabi::ob::OBJ_CASE_INSENSITIVE,
        PORT_CONNECT,
        rq,
    )?;
    Ok(conn_obj.id)
}

/// Look up the remote view base registered on `client_id` for `sec_id`.
pub(super) fn lookup_remote_view_base(client_id: PortId, sec_id: u64) -> u64 {
    STATE
        .read()
        .engine
        .port_meta(client_id)
        .and_then(|meta| meta.sections.iter().find(|s| s.id == sec_id))
        .map_or(0u64, |s| s.remote_view_base)
}

/// Look up the max message length reported by `basic_info` for `client_id`.
pub(super) fn basic_info_max_len(client_id: PortId) -> u32 {
    STATE
        .read()
        .engine
        .basic_info(client_id)
        .map(|i| u32::try_from(i.3).unwrap_or(u32::MAX))
        .unwrap_or(4096)
}

/// Finish server-side port object creation and handle reservation after
/// `accept_connect`, firing `ready_wake` on every exit.
pub(super) fn finish_accept_server_port_handle(
    rq: &Requestor<'_>,
    srv_id_opt: Option<PortId>,
    oa_attrs: u32,
    ready_wake: ReadyWake,
) -> Result<Option<handle::PendingHandle>, NtError> {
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

/// Core of `NtAlpcAcceptConnectPort` on already-captured inputs.
#[allow(clippy::too_many_arguments)]
pub(super) fn accept_connect_core(
    rq: &Requestor<'_>,
    conn_id: PortId,
    message_id: u32,
    accept_connection: bool,
    port_context: UserVa,
    reply_payload: Vec<u8>,
    reply_view: Option<ViewTransfer>,
    p_flags: u32,
    max_len: usize,
    oa_attrs: u32,
) -> Result<Option<handle::PendingHandle>, NtError> {
    let owner_ct = crate::process::process::CurrentProcess::get()
        .map_or(0, |p| p.with(crate::process::process::Process::create_time));
    let accept_res = {
        let mut st = STATE.lock();
        match st.engine.accept_connect(
            conn_id,
            MessageId(message_id),
            accept_connection,
            port_context.addr(),
            reply_payload,
            reply_view,
            p_flags,
            max_len,
        ) {
            Ok((sid, wake)) => {
                if let Some(srv_id) = sid {
                    st.engine.set_owner_create_time(srv_id, owner_ct);
                }
                Ok((sid, ReadyWake::prepare(&mut st, wake)))
            }
            Err(e) => Err(e),
        }
    };
    let (srv_id_opt, ready_wake) = match accept_res {
        Ok(r) => {
            remove_delivered_sender(message_id);
            r
        }
        Err(e) => {
            remove_delivered_sender_if_owned(conn_id, message_id);
            return Err(alpc_err(e));
        }
    };

    finish_accept_server_port_handle(rq, srv_id_opt, oa_attrs, ready_wake)
}

/// `NtAlpcDisconnectPort`: disconnect an ALPC port and notify peers/waiters.
/// Disconnect an ALPC port (`NtAlpcDisconnectPort`).
///
/// Marks the port disconnected without failing pending requests or queuing
/// `LPC_PORT_CLOSED`; a second call returns `STATUS_PORT_DISCONNECTED`.
pub(super) fn alpc_disconnect_port(
    rq: &Requestor<'_>,
    port_handle: Handle,
    flags: u32,
) -> NtResult {
    if (flags & !nk_ntabi::alpc::ALPC_DISCONNECT_PORT_VALID_FLAGS) != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let (_obj, port_id) = ref_port(rq, port_handle)?;
    STATE
        .lock()
        .engine
        .disconnect_port(port_id)
        .map_err(alpc_err)?;
    Ok(NtSuccess::SUCCESS)
}

/// Associate an I/O completion port with `port_id`
/// (`AlpcAssociateCompletionPortInformation`).
pub(super) fn associate_completion_port(
    rq: &Requestor<'_>,
    port_id: PortId,
    info: ALPC_PORT_ASSOCIATE_COMPLETION_PORT,
) -> NtResult {
    if info.CompletionPort.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    // Associating an IOCP posts completions into it.
    let iocp_ref = handle::lookup::<completion::IoCompletion, completion::IoCompletionModifyState>(
        nk_ntabi::ob::Handle::from_raw(info.CompletionPort),
        rq,
    )?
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

/// Associate a kernel callback object with `port_id`
/// (`AlpcRegisterCallbackInformation`).
pub(super) fn register_callback(port_id: PortId, info: ALPC_REGISTER_CALLBACK) -> NtResult {
    let mut new_cb = if info.CallbackObject.is_null() {
        None
    } else {
        let Some(cb_ref) = crate::executive::callback::lookup_by_addr(info.CallbackObject.addr())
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

/// Query basic port fields and owner PID for `NtAlpcQueryInformation`.
/// Query basic port information, owner PID, and port ID for
/// `NtAlpcQueryInformation` (single handle lookup).
pub(super) fn query_basic_and_owner(
    rq: &Requestor<'_>,
    port_handle: Handle,
) -> Result<(PortId, u32, u32, usize, usize, usize), NtError> {
    let (port_obj, port_id) = ref_port(rq, port_handle)?;
    let (flags, seq, ctx, max_len) = STATE.read().engine.basic_info(port_id).map_err(alpc_err)?;
    Ok((port_id, flags, seq, ctx, max_len, port_obj.owner_pid))
}

/// Query server `(session_id, process_id)` for
/// `NtAlpcQueryInformation(AlpcServerSessionInformation)` (class 12).
pub(super) fn query_server_session(port_id: PortId) -> Result<(u32, u32), NtError> {
    STATE
        .read()
        .engine
        .server_session_info(port_id)
        .map_err(alpc_err)
}

/// Apply `NtAlpcSetInformation(AlpcPortInformation)` (class 1) attributes.
pub(super) fn set_port_attributes(port_id: PortId, max_len: usize, imp_level: u32) -> NtResult {
    STATE
        .lock()
        .engine
        .set_port_attributes(port_id, max_len, imp_level)
        .map_err(alpc_err)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtRegisterThreadTerminatePort`: register `port_handle` to receive an
/// `LPC_CLIENT_DIED` notification when the current thread terminates.
pub(super) fn register_thread_terminate_port(rq: &Requestor<'_>, port_handle: Handle) -> NtResult {
    let (_port_obj, port_id) = ref_port(rq, port_handle)?;
    let tid = crate::kcore::pcr::current_thread().addr();
    let mut st = STATE.lock();
    crate::rt::try_push(&mut st.terminate_ports, (tid, port_id))?;
    Ok(NtSuccess::SUCCESS)
}

/// Deliver `LPC_CLIENT_DIED` (carrying the exiting thread's 8-byte creation
/// time) to every port registered by `thread_addr` via
/// `NtRegisterThreadTerminatePort` and to the process's exception port, and
/// wake those servers outside `STATE`.
pub(crate) fn notify_thread_terminated(
    thread_addr: usize,
    pid: usize,
    tid: usize,
    create_time: i64,
    exception_port: Option<&ObRef<AlpcPort>>,
) {
    let wakes = {
        let mut st = STATE.lock();
        let mut matched = Vec::new();
        st.terminate_ports.retain(|&(thread, port_id)| {
            let ours = thread == thread_addr;
            if ours && matched.try_reserve(1).is_ok() {
                matched.push(port_id);
            }
            !ours
        });
        if st.terminate_ports.is_empty() {
            st.terminate_ports.shrink_to_fit();
        }
        let mut ready = Vec::new();
        for port_id in matched
            .into_iter()
            .chain(exception_port.map(|port| port.id))
        {
            if let Some(wake) = st.engine.notify(
                port_id,
                LPC_CLIENT_DIED,
                pid,
                tid,
                create_time.cast_unsigned(),
            ) && ready.try_reserve(1).is_ok()
            {
                ready.push(ReadyWake::prepare(&mut st, wake));
            }
        }
        ready
    };
    for rw in wakes {
        rw.fire();
    }
}
