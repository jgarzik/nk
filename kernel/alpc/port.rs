//! ALPC port lifecycle: creation, connection (shared by `NtAlpcConnectPort*`
//! and legacy `NtConnectPort`), acceptance, disconnect, query/set information,
//! thread-terminate ports, and hard-error port registration.

use super::attr::{CapturedSendAttrs, capture_send_attrs, write_recv_attrs};
use super::msg::{capture_port_message, write_port_message};
use super::{
    AlpcPort, AlpcSection, KernelMessage, KernelReplyOutcome, MAX_PORT_SECTIONS, PORT_ALL_ACCESS,
    PORT_CONNECT, ReadyWake, STATE, SendRef, WaiterEvent, alloc_port_object, alpc_err,
    capture_current_sender, current_ids, open_port_handle, ref_port, release_handle_transfer,
    release_handle_transfers, remove_delivered_sender, remove_delivered_sender_if_owned,
    rollback_port,
};
use crate::io::completion;
use crate::ob::object::ObRef;
use crate::ob::{self, handle, object};
use crate::svc::capture;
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
        let p = obj.as_ptr();
        // SAFETY: `obj` keeps `AlpcPort` alive.
        unsafe { crate::ke::wait::KeSetEvent(&raw mut (*p).ready, 0, 0) };
    }
}

/// Common port creation path for `NtAlpcCreatePort` and legacy `NtCreatePort`.
///
/// # Safety
/// `port_handle` must satisfy `mode`.
pub(super) unsafe fn create_port_with_params(
    port_handle: *mut Handle,
    oa: Option<capture::CapturedObjectAttributes>,
    flags: u32,
    max_len: usize,
    mode: i8,
) -> NTSTATUS {
    let (root, name, attrs, sd_ptr) = match oa {
        Some(o) => (
            o.root,
            o.name.unwrap_or_default(),
            o.attributes,
            o.security_descriptor,
        ),
        None => (core::ptr::null_mut(), Vec::new(), 0, core::ptr::null_mut()),
    };
    let start = match ob::resolve_namespace_root(root, name.is_empty(), mode) {
        Ok(s) => s,
        Err(st) => return st,
    };
    // SAFETY: `start` (when `Some`) holds a live directory reference.
    let parent_dir = unsafe { ob::resolve_parent_dir(start.as_ref().map(ObRef::body), &name) };
    // SAFETY: `parent_dir` (when `Some`) holds a live directory reference;
    // `sd_ptr` satisfies `mode`; `ALPC_PORT_TYPE.generic_mapping()` is static.
    let sd = match unsafe {
        crate::se::assign_created_sd_with_parent(
            parent_dir.as_ref().map(ObRef::body),
            sd_ptr,
            false,
            object::ALPC_PORT_TYPE.generic_mapping(),
            mode,
        )
    } {
        Ok(sd) => sd,
        Err(st) => return st,
    };

    let port_id = {
        let mut st = STATE.lock();
        match st.engine.create_connection_port(flags, max_len) {
            Ok(id) => id,
            Err(e) => return alpc_err(e),
        }
    };

    let leaf = (!name.is_empty()).then(|| ob::leaf(&name));
    let obj = match alloc_port_object(port_id, leaf) {
        Ok(o) => o,
        Err(st) => {
            rollback_port(port_id, None);
            return st;
        }
    };
    if let Some(ref sd_bytes) = sd
        // SAFETY: `obj` is a newly created live `ALPC_PORT_TYPE` object.
        && !unsafe { ob::security::set(obj.as_ptr().cast(), sd_bytes) }
    {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    bind_port_body(port_id, &obj);

    let (target_ref, existed) = if !name.is_empty() {
        // SAFETY: `obj` is a fresh named `ALPC_PORT_TYPE` object.
        match unsafe {
            ob::insert_named_as(
                start.as_ref().map(ObRef::body),
                &name,
                obj.as_ptr().cast(),
                &object::ALPC_PORT_TYPE,
                (attrs & OBJ_PERMANENT) != 0,
                (attrs & OBJ_OPENIF) != 0,
                mode,
            )
        } {
            Ok((found, true)) => {
                // SAFETY: `insert_named_as` returned a new reference to the existing `ALPC_PORT_TYPE` object.
                (
                    unsafe { ObRef::<AlpcPort>::adopt_typed(found.cast()) },
                    true,
                )
            }
            Ok((_, false)) => (obj, false),
            Err(st) => {
                if crate::kd::trace_miss() {
                    kprintln!(
                        "alpc-miss: create(\"{}\") -> {:#x}",
                        alloc::string::String::from_utf16_lossy(&name),
                        st as u32
                    );
                }
                return st;
            }
        }
    } else {
        (obj, false)
    };

    let granted = if existed {
        let force = (attrs & nk_ntabi::ob::OBJ_FORCE_ACCESS_CHECK) != 0;
        // SAFETY: `target_ref` keeps the existing port object alive.
        match unsafe { ob::check_access(target_ref.as_ptr().cast(), PORT_ALL_ACCESS, mode, force) }
        {
            Ok(g) => g,
            Err(st) => return st,
        }
    } else {
        PORT_ALL_ACCESS
    };
    let h = match open_port_handle(target_ref.as_ptr(), granted, attrs, mode) {
        Ok(h) => h,
        Err(st) => return st,
    };
    // SAFETY: per the contract.
    let wr = unsafe { capture::write(port_handle, Handle::from_u64(h), mode) };
    if let Err(st) = wr {
        let _ = handle::close_for(h, capture::handle_mode(mode));
        return st;
    }
    if existed {
        STATUS_OBJECT_NAME_EXISTS
    } else {
        STATUS_SUCCESS
    }
}

/// `NtAlpcCreatePort`: create a listening ALPC connection port (named or unnamed).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAlpcCreatePort(
    port_handle: *mut Handle,
    object_attributes: *const OBJECT_ATTRIBUTES,
    port_attributes: *const ALPC_PORT_ATTRIBUTES,
) -> NTSTATUS {
    let mode = capture::mode();
    // SAFETY: per the contract.
    let oa = match unsafe { capture::capture_object_attributes(object_attributes, mode) } {
        Ok(oa) => oa,
        Err(st) => return st,
    };
    let (flags, max_len) = if port_attributes.is_null() {
        (0u32, 65536usize)
    } else {
        // SAFETY: per the contract.
        match unsafe { capture::read(port_attributes, mode) } {
            Ok(pa) => (pa.Flags, pa.MaxMessageLength),
            Err(st) => return st,
        }
    };
    // SAFETY: per the contract.
    unsafe { create_port_with_params(port_handle, oa, flags, max_len, mode) }
}

/// Parameters for [`connect_core`], shared between `NtAlpcConnectPort(Ex)` and
/// legacy `NtConnectPort` (`ARCH-5`).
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
    pub(super) mode: i8,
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
pub(super) fn connect_core(req: ConnectRequest<'_>) -> Result<ConnectedPort, NTSTATUS> {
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
        mode,
    } = req;
    if name.is_empty() {
        return Err(STATUS_OBJECT_NAME_INVALID);
    }
    // SAFETY: `parse_context` is null; connecting requires `PORT_CONNECT` (`SEC-2`).
    let (conn_obj, _) = match unsafe {
        ob::open_by_name(
            root,
            name,
            oa_attrs,
            Some(&object::ALPC_PORT_TYPE),
            PORT_CONNECT,
            mode,
            core::ptr::null_mut(),
        )
    } {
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
    // SAFETY: `conn_obj` is a live `AlpcPort`.
    let conn_id = unsafe { (*conn_obj.body().cast::<AlpcPort>()).id };

    let (pid, tid) = current_ids();
    let waiter = (!is_async).then(WaiterEvent::new);
    let mut waiter_slot = waiter.clone();
    let sender_snap = capture_current_sender();
    // Clamp requested QoS impersonation level to caller's effective level (`SEC-1`).
    let eff_imp = qos_imp.min(3).min(sender_snap.effective_level);
    let mut sender_slot = Some(sender_snap);
    let mut pending_client_sec =
        client_section.map(|(r, off, sz)| (SendRef::from_obref(r), off, sz));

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
///
/// # Safety
/// Pointer parameters must satisfy `mode`.
#[allow(clippy::too_many_arguments)]
unsafe fn connect_port_common(
    port_handle: *mut Handle,
    root: *mut c_void,
    name: &[u16],
    oa_attrs: u32,
    port_attributes: *const ALPC_PORT_ATTRIBUTES,
    flags: u32,
    connection_message: *mut PORT_MESSAGE,
    buffer_length: *mut usize,
    out_message_attributes: *mut ALPC_MESSAGE_ATTRIBUTES,
    in_message_attributes: *mut ALPC_MESSAGE_ATTRIBUTES,
    timeout: *const i64,
    mode: i8,
) -> NTSTATUS {
    if name.is_empty() {
        return STATUS_OBJECT_NAME_INVALID;
    }
    let (p_flags, max_len, qos_imp) = if port_attributes.is_null() {
        (0u32, 0usize, nk_alpc::SECURITY_IMPERSONATION)
    } else {
        // SAFETY: per the contract.
        match unsafe { capture::read(port_attributes, mode) } {
            Ok(pa) => {
                let imp = if pa.SecurityQos.Length >= 8 {
                    pa.SecurityQos.ImpersonationLevel
                } else {
                    nk_alpc::SECURITY_IMPERSONATION
                };
                (pa.Flags, pa.MaxMessageLength, imp)
            }
            Err(st) => return st,
        }
    };
    let timeout_val = if timeout.is_null() {
        None
    } else {
        // SAFETY: per the contract.
        match unsafe { capture::read(timeout, mode) } {
            Ok(v) => Some(v),
            Err(st) => return st,
        }
    };
    let (conn_cb_id, conn_payload) = if connection_message.is_null() {
        (0usize, Vec::new())
    } else {
        // SAFETY: per the contract.
        match unsafe { capture_port_message(connection_message, mode) } {
            Ok((h, p)) => (h.ClientViewSizeOrCallbackId, p),
            Err(st) => return st,
        }
    };

    // Resolve `conn_id` only if `out_message_attributes` is present so view
    // authorization can validate against the target connection port.
    let (view_tx, msg_ctx) = if out_message_attributes.is_null() {
        (None, 0usize)
    } else {
        // SAFETY: `parse_context` is null; connecting requires `PORT_CONNECT`.
        let (conn_obj, _) = match unsafe {
            ob::open_by_name(
                root,
                name,
                oa_attrs,
                Some(&object::ALPC_PORT_TYPE),
                PORT_CONNECT,
                mode,
                core::ptr::null_mut(),
            )
        } {
            Ok(found) => found,
            Err(st) => return st,
        };
        // SAFETY: `conn_obj` is a live `AlpcPort`.
        let conn_id = unsafe { (*conn_obj.body().cast::<AlpcPort>()).id };
        // SAFETY: per the contract.
        let CapturedSendAttrs {
            view,
            handle,
            extra_handles,
            msg_ctx,
            ..
        } = match unsafe { capture_send_attrs(conn_id, out_message_attributes, mode) } {
            Ok(a) => a,
            Err(st) => return st,
        };
        if let Some(ht) = handle {
            release_handle_transfer(ht);
        }
        release_handle_transfers(extra_handles);
        (view, msg_ctx)
    };

    let is_async = (flags & ALPC_MSGFLG_SYNC_REQUEST) == 0;
    let alertable = (flags & ALPC_MSGFLG_WAIT_ALERTABLE) != 0;
    let connected = match connect_core(ConnectRequest {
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
        mode,
    }) {
        Ok(c) => c,
        Err(st) => return st,
    };

    if is_async {
        let h = match open_port_handle(
            connected.client_obj.as_ptr(),
            PORT_ALL_ACCESS,
            oa_attrs,
            mode,
        ) {
            Ok(h) => h,
            Err(st) => {
                rollback_port(connected.client_id, Some(connected.msg_id));
                return st;
            }
        };
        // SAFETY: per the contract.
        let wr = unsafe { capture::write(port_handle, Handle::from_u64(h), mode) };
        if let Err(st) = wr {
            let _ = handle::close_for(h, capture::handle_mode(mode));
            return st;
        }
        if !connection_message.is_null() {
            let msg_id_ptr = connection_message
                .cast::<u8>()
                .wrapping_add(core::mem::offset_of!(PORT_MESSAGE, MessageId))
                .cast::<u32>();
            // SAFETY: fault-protected write of kernel-assigned `MessageId`.
            let _ = unsafe { capture::write(msg_id_ptr, connected.msg_id.0, mode) };
        }
        if let Some(rw) = connected.async_wake {
            rw.fire();
        }
        return STATUS_SUCCESS;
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
            if !connection_message.is_null() {
                // SAFETY: per the contract.
                if let Err(st) = unsafe {
                    write_port_message(connection_message, buffer_length, &reply_msg, mode)
                } {
                    return st;
                }
            }
            // SAFETY: per the contract.
            let attrs_res = unsafe {
                write_recv_attrs(connected.client_id, in_message_attributes, &reply_msg, mode)
            };
            if let Err(st) = attrs_res {
                return st;
            }
            let h = match open_port_handle(
                connected.client_obj.as_ptr(),
                PORT_ALL_ACCESS,
                oa_attrs,
                mode,
            ) {
                Ok(h) => h,
                Err(st) => return st,
            };
            // SAFETY: per the contract.
            let wr = unsafe { capture::write(port_handle, Handle::from_u64(h), mode) };
            if let Err(st) = wr {
                let _ = handle::close_for(h, capture::handle_mode(mode));
                return st;
            }
            STATUS_SUCCESS
        }
        Some(KernelReplyOutcome::Refused { payload }) => {
            if !connection_message.is_null() && !payload.is_empty() {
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
                // SAFETY: best-effort copy of refusal payload.
                let _ =
                    unsafe { write_port_message(connection_message, buffer_length, &msg, mode) };
            }
            STATUS_PORT_CONNECTION_REFUSED
        }
        Some(KernelReplyOutcome::Canceled) => STATUS_CANCELLED,
        _ => STATUS_PORT_DISCONNECTED,
    }
}

/// `NtAlpcConnectPort` (11 args, 7 stack).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtAlpcConnectPort(
    port_handle: *mut Handle,
    port_name: *const UNICODE_STRING,
    object_attributes: *const OBJECT_ATTRIBUTES,
    port_attributes: *const ALPC_PORT_ATTRIBUTES,
    flags: u32,
    _required_server_sid: *const c_void,
    connection_message: *mut PORT_MESSAGE,
    buffer_length: *mut usize,
    out_message_attributes: *mut ALPC_MESSAGE_ATTRIBUTES,
    in_message_attributes: *mut ALPC_MESSAGE_ATTRIBUTES,
    timeout: *const i64,
) -> NTSTATUS {
    let mode = capture::mode();
    // SAFETY: per the contract.
    let name = match unsafe { capture::capture_unicode_string(port_name, mode) } {
        Ok(n) => n,
        Err(st) => return st,
    };
    let (root, oa_attrs) = if object_attributes.is_null() {
        (core::ptr::null_mut(), 0)
    } else {
        // SAFETY: per the contract.
        match unsafe { capture::capture_object_attributes(object_attributes, mode) } {
            Ok(Some(o)) => (o.root, o.attributes),
            Ok(None) => (core::ptr::null_mut(), 0),
            Err(st) => return st,
        }
    };
    // SAFETY: per the contract.
    unsafe {
        connect_port_common(
            port_handle,
            root,
            &name,
            oa_attrs,
            port_attributes,
            flags,
            connection_message,
            buffer_length,
            out_message_attributes,
            in_message_attributes,
            timeout,
            mode,
        )
    }
}

/// `NtAlpcConnectPortEx` (11 args, 7 stack).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtAlpcConnectPortEx(
    port_handle: *mut Handle,
    connection_port_oa: *const OBJECT_ATTRIBUTES,
    client_port_oa: *const OBJECT_ATTRIBUTES,
    port_attributes: *const ALPC_PORT_ATTRIBUTES,
    flags: u32,
    _server_security_requirements: *const c_void,
    connection_message: *mut PORT_MESSAGE,
    buffer_length: *mut usize,
    out_message_attributes: *mut ALPC_MESSAGE_ATTRIBUTES,
    in_message_attributes: *mut ALPC_MESSAGE_ATTRIBUTES,
    timeout: *const i64,
) -> NTSTATUS {
    let mode = capture::mode();
    // SAFETY: per the contract.
    let Some(conn_oa) =
        (match unsafe { capture::capture_object_attributes(connection_port_oa, mode) } {
            Ok(o) => o,
            Err(st) => return st,
        })
    else {
        return STATUS_INVALID_PARAMETER;
    };
    let client_attrs = if client_port_oa.is_null() {
        conn_oa.attributes
    } else {
        // SAFETY: per the contract.
        match unsafe { capture::capture_object_attributes(client_port_oa, mode) } {
            Ok(Some(o)) => o.attributes,
            Ok(None) => conn_oa.attributes,
            Err(st) => return st,
        }
    };
    let name = conn_oa.name.unwrap_or_default();
    // SAFETY: per the contract.
    unsafe {
        connect_port_common(
            port_handle,
            conn_oa.root,
            &name,
            client_attrs,
            port_attributes,
            flags,
            connection_message,
            buffer_length,
            out_message_attributes,
            in_message_attributes,
            timeout,
            mode,
        )
    }
}

/// Finish server-side port object creation and handle installation after
/// `accept_connect` / `accept_connect_any`, firing `ready_wake` on every exit.
///
/// # Safety
/// `port_handle` satisfies `mode`.
pub(super) unsafe fn finish_accept_server_port(
    srv_id_opt: Option<PortId>,
    port_handle: *mut Handle,
    oa_attrs: u32,
    ready_wake: ReadyWake,
    mode: i8,
) -> NTSTATUS {
    if let Some(srv_id) = srv_id_opt {
        let srv_obj = match alloc_port_object(srv_id, None) {
            Ok(o) => o,
            Err(st) => {
                ready_wake.fire();
                rollback_port(srv_id, None);
                return st;
            }
        };
        bind_port_body(srv_id, &srv_obj);
        let h = match open_port_handle(srv_obj.as_ptr(), PORT_ALL_ACCESS, oa_attrs, mode) {
            Ok(h) => h,
            Err(st) => {
                ready_wake.fire();
                return st;
            }
        };
        // SAFETY: per the contract.
        let wr = unsafe { capture::write(port_handle, Handle::from_u64(h), mode) };
        if let Err(st) = wr {
            let _ = handle::close_for(h, capture::handle_mode(mode));
            ready_wake.fire();
            return st;
        }
    }
    ready_wake.fire();
    STATUS_SUCCESS
}

/// `NtAlpcAcceptConnectPort` (9 args, 5 stack).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtAlpcAcceptConnectPort(
    port_handle: *mut Handle,
    connection_port_handle: Handle,
    _flags: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
    port_attributes: *const ALPC_PORT_ATTRIBUTES,
    port_context: *mut c_void,
    connection_request: *const PORT_MESSAGE,
    connection_message_attributes: *mut ALPC_MESSAGE_ATTRIBUTES,
    accept_connection: u8,
) -> NTSTATUS {
    let mode = capture::mode();
    let (_conn_obj, conn_id) = match ref_port(connection_port_handle, mode) {
        Ok(r) => r,
        Err(st) => return st,
    };
    if connection_request.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let (hdr, reply_payload) = match unsafe { capture_port_message(connection_request, mode) } {
        Ok(r) => r,
        Err(st) => return st,
    };
    let (p_flags, max_len) = if port_attributes.is_null() {
        (0u32, 0usize)
    } else {
        // SAFETY: per the contract.
        match unsafe { capture::read(port_attributes, mode) } {
            Ok(pa) => (pa.Flags, pa.MaxMessageLength),
            Err(st) => return st,
        }
    };
    let oa_attrs = if object_attributes.is_null() {
        0
    } else {
        // SAFETY: per the contract.
        match unsafe { capture::capture_object_attributes(object_attributes, mode) } {
            Ok(Some(o)) => o.attributes,
            Ok(None) => 0,
            Err(st) => return st,
        }
    };
    // SAFETY: per the contract.
    let CapturedSendAttrs {
        view: reply_view,
        handle: reply_handle,
        extra_handles: reply_extra_handles,
        ..
    } = match unsafe { capture_send_attrs(conn_id, connection_message_attributes, mode) } {
        Ok(a) => a,
        Err(st) => return st,
    };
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
            return alpc_err(e);
        }
    };

    // SAFETY: per the contract.
    unsafe { finish_accept_server_port(srv_id_opt, port_handle, oa_attrs, ready_wake, mode) }
}

/// `NtAlpcDisconnectPort`: disconnect an ALPC port and notify peers/waiters.
pub extern "C" fn NtAlpcDisconnectPort(port_handle: Handle, _flags: u32) -> NTSTATUS {
    let mode = capture::mode();
    let (_obj, port_id) = match ref_port(port_handle, mode) {
        Ok(r) => r,
        Err(st) => return st,
    };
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
    STATUS_SUCCESS
}

/// `NtAlpcSetInformation`: configure an ALPC port (notably
/// `AlpcAssociateCompletionPortInformation` for `ntdll!TpAllocAlpcCompletion`).
///
/// # Safety
/// `port_information` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAlpcSetInformation(
    port_handle: Handle,
    port_information_class: u32,
    port_information: *const c_void,
    length: u32,
) -> NTSTATUS {
    let mode = capture::mode();
    let (_port_obj, port_id) = match ref_port(port_handle, mode) {
        Ok(r) => r,
        Err(st) => return st,
    };
    match port_information_class {
        ALPC_ASSOCIATE_COMPLETION_PORT_INFORMATION => {
            if (length as usize) < size_of::<ALPC_PORT_ASSOCIATE_COMPLETION_PORT>()
                || port_information.is_null()
            {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: per the contract.
            let info = match unsafe {
                capture::read(
                    port_information.cast::<ALPC_PORT_ASSOCIATE_COMPLETION_PORT>(),
                    mode,
                )
            } {
                Ok(i) => i,
                Err(st) => return st,
            };
            let (new_iocp_pair, mut new_iocp_ref) = if info.CompletionPort.is_null() {
                (None, None)
            } else {
                // Associating an IOCP posts completions into it (`SEC-5`).
                let (iocp_ref, _) = match handle::reference_typed::<completion::IoCompletion>(
                    nk_ntabi::ob::Handle::from_raw(info.CompletionPort),
                    completion::IO_COMPLETION_MODIFY_STATE,
                    capture::handle_mode(mode),
                ) {
                    Ok(r) => r,
                    Err(st) => return st,
                };
                let sr = SendRef::from_obref(iocp_ref.into_untyped());
                let addr = sr.raw_addr();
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
            if let Err(st) = assoc_res {
                return st;
            }
            if let Some((iocp_held, key, count)) = post_iocp {
                for _ in 0..count {
                    // SAFETY: `iocp_held` keeps the `IO_COMPLETION_TYPE` object alive.
                    let _ =
                        unsafe { completion::post(iocp_held.as_ptr(), key, 0, STATUS_SUCCESS, 0) };
                }
            }
            STATUS_SUCCESS
        }
        ALPC_REGISTER_CALLBACK_INFORMATION => {
            if capture::is_user(mode) {
                return STATUS_ACCESS_DENIED;
            }
            if (length as usize) < size_of::<ALPC_REGISTER_CALLBACK>() || port_information.is_null()
            {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: kernel-mode caller per check above.
            let info = unsafe {
                port_information
                    .cast::<ALPC_REGISTER_CALLBACK>()
                    .read_unaligned()
            };
            let (new_cb_pair, mut new_cb_ref) = if info.CallbackObject.is_null() {
                (None, None)
            } else {
                let cb_body = info.CallbackObject.cast::<u8>();
                // SAFETY: kernel caller passes a `PCALLBACK_OBJECT` from `ExCreateCallback`.
                let is_cb = unsafe {
                    core::ptr::eq(object::type_of(cb_body), &raw const object::CALLBACK_TYPE)
                };
                if !is_cb {
                    return STATUS_OBJECT_TYPE_MISMATCH;
                }
                // SAFETY: verified live `CALLBACK_TYPE` object; take a reference.
                let sr = SendRef::from_obref(unsafe { ObRef::new(cb_body) });
                let addr = sr.raw_addr();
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
            if let Err(st) = assoc_res {
                return st;
            }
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
            STATUS_SUCCESS
        }
        ALPC_BASIC_INFORMATION_CLASS
        | ALPC_PORT_INFORMATION_CLASS_ATTR
        | ALPC_REGISTER_COMPLETION_LIST_INFORMATION
        | ALPC_UNREGISTER_COMPLETION_LIST_INFORMATION
        | ALPC_ADJUST_COMPLETION_LIST_CONCURRENCY_COUNT
        | ALPC_COMPLETION_LIST_RUNDOWN_INFORMATION
        | ALPC_WAIT_FOR_PORT_REFERENCES => STATUS_SUCCESS,
        _ => STATUS_INVALID_INFO_CLASS,
    }
}

/// `NtAlpcQueryInformation` (5 args, 1 stack).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAlpcQueryInformation(
    port_handle: Handle,
    port_information_class: u32,
    port_information: *mut c_void,
    length: u32,
    return_length: *mut u32,
) -> NTSTATUS {
    let mode = capture::mode();
    let (port_obj, port_id) = match ref_port(port_handle, mode) {
        Ok(r) => r,
        Err(st) => return st,
    };
    let (flags, seq, ctx, max_len) = match STATE.read().engine.basic_info(port_id) {
        Ok(i) => i,
        Err(e) => return alpc_err(e),
    };
    match port_information_class {
        ALPC_BASIC_INFORMATION_CLASS => {
            let needed = size_of::<ALPC_BASIC_INFORMATION>() as u32;
            if !return_length.is_null() {
                // SAFETY: per the contract.
                let _ = unsafe { capture::write(return_length, needed, mode) };
            }
            if length < needed || port_information.is_null() {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let info = ALPC_BASIC_INFORMATION {
                Flags: flags,
                SequenceNo: seq,
                PortContext: core::ptr::with_exposed_provenance_mut(ctx),
            };
            // SAFETY: per the contract.
            match unsafe {
                capture::write(
                    port_information.cast::<ALPC_BASIC_INFORMATION>(),
                    info,
                    mode,
                )
            } {
                Ok(()) => STATUS_SUCCESS,
                Err(st) => st,
            }
        }
        ALPC_MAX_ALLOWED_MESSAGE_LENGTH_INFORMATION => {
            let needed = size_of::<usize>() as u32;
            if !return_length.is_null() {
                // SAFETY: per the contract.
                let _ = unsafe { capture::write(return_length, needed, mode) };
            }
            if length < needed || port_information.is_null() {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: per the contract.
            match unsafe { capture::write(port_information.cast::<usize>(), max_len, mode) } {
                Ok(()) => STATUS_SUCCESS,
                Err(st) => st,
            }
        }
        ALPC_SERVER_INFORMATION_CLASS => {
            if length < 16 || port_information.is_null() {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: `port_obj` is a live `AlpcPort`.
            let owner_pid = unsafe { (*port_obj.as_ptr()).owner_pid };
            let mut buf = [0u8; 24];
            buf[8..16].copy_from_slice(&(owner_pid as u64).to_le_bytes());
            let copy_len = (length as usize).min(buf.len());
            if !return_length.is_null() {
                // SAFETY: per the contract.
                let _ = unsafe { capture::write(return_length, copy_len as u32, mode) };
            }
            // SAFETY: per the contract.
            match unsafe {
                capture::copy_to_caller(port_information.cast(), &buf[..copy_len], mode)
            } {
                Ok(()) => STATUS_SUCCESS,
                Err(st) => st,
            }
        }
        _ => STATUS_INVALID_INFO_CLASS,
    }
}

/// `NtRegisterThreadTerminatePort`: register `port_handle` to receive an
/// `LPC_CLIENT_DIED` notification when the current thread terminates.
pub extern "C" fn NtRegisterThreadTerminatePort(port_handle: Handle) -> NTSTATUS {
    let mode = capture::mode();
    let (_port_obj, port_id) = match ref_port(port_handle, mode) {
        Ok(r) => r,
        Err(st) => return st,
    };
    let tid = crate::ke::pcr::current_thread().addr();
    let mut st = STATE.lock();
    if let Err(st) = crate::rt::try_push(&mut st.terminate_ports, (tid, port_id)) {
        return st;
    }
    STATUS_SUCCESS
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
pub extern "C" fn NtSetDefaultHardErrorPort(default_hard_error_port: Handle) -> NTSTATUS {
    let mode = capture::mode();
    let (_port_obj, port_id) = match ref_port(default_hard_error_port, mode) {
        Ok(r) => r,
        Err(st) => return st,
    };
    let mut st = STATE.lock();
    st.hard_error_port = Some(port_id);
    STATUS_SUCCESS
}
