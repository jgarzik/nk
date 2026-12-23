//! Syscall adapters for the ALPC and legacy LPC (`alpc`) subsystem.
//!
//! All 36 `alpc` / legacy LPC system services enter here: every caller pointer
//! is captured/written through the sealed `User*` wrappers before/after
//! calling into the `alpc` core.

#![deny(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::attr::{self, CapturedSendAttrs};
use super::clist;
use super::lpc;
use super::msg::{self, SendInput};
use super::port::{self, ConnectRequest, ServerIdentityCheck};
use super::{
    DeliveredHandle, KernelMessage, KernelReplyOutcome, MAX_INLINE_MSG, OwnedTransfer,
    PORT_ALL_ACCESS, attach_delivered_handles, current_ids, lookup_delivered_sender,
    port_max_message_total, record_delivered_sender, ref_port, reserve_port_handle, rollback_port,
};
use crate::memory::view;
use crate::object::handle;
use crate::syscall::capture::{
    CapturedObjectAttributes, Requestor, UserIn, UserInBuf, UserInOut, UserInOutBuf, UserMsgOut,
    UserOut, UserOutBuf, UserSelfDelimited, UserVa, fields,
};
use crate::syscall::pod::FromBytes;
use alloc::vec::Vec;
use core::mem::size_of;
use nk_alpc::{PortId, ViewTransfer};
use nk_ntabi::alpc::*;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::ob::{Handle, OBJECT_ATTRIBUTES};
use nk_ntabi::se::SECURITY_QUALITY_OF_SERVICE;
use nk_ntabi::status::*;
use nk_object::handles::Attributes;

// ---- Shared wire capture/writeback helpers ------------------------------

/// Read a POD structure `T` from a single-fetched byte snapshot at `off`.
fn read_pod_at<T: FromBytes>(bytes: &[u8], off: usize) -> Result<T, NtError> {
    let end = off
        .checked_add(size_of::<T>())
        .ok_or(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))?;
    let slice = bytes
        .get(off..end)
        .ok_or(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))?;
    T::read_from(slice).ok_or(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION))
}

/// Capture an incoming read-only `PORT_MESSAGE` + payload bytes from caller memory.
fn capture_port_message(
    msg: UserIn<'_, PORT_MESSAGE>,
    kind: nk_alpc::PortKind,
) -> Result<(PORT_MESSAGE, Vec<u8>), NtError> {
    let (hdr, payload) = msg.capture_port_message(MAX_INLINE_MSG)?;
    msg::validate_port_message_header(&hdr, kind)?;
    Ok((hdr, payload))
}

/// Capture an incoming read-write `PORT_MESSAGE` + payload bytes from caller
/// memory, returning a write-only [`UserMsgOut`] for writing a capacity-bounded
/// reply.
fn capture_port_message_for_write<'s>(
    msg: UserInOut<'s, PORT_MESSAGE>,
    kind: nk_alpc::PortKind,
) -> Result<(PORT_MESSAGE, Vec<u8>, UserMsgOut<'s>), NtError> {
    let (hdr, payload, out) = msg.capture_port_message_for_write(MAX_INLINE_MSG)?;
    msg::validate_port_message_header(&hdr, kind)?;
    Ok((hdr, payload, out))
}

/// Write a `PORT_MESSAGE` + payload into caller memory, bounded by optional
/// `buf_len` when supplied or `port_max_total` when omitted.
fn write_port_message(
    dst: UserMsgOut<'_>,
    buf_len: UserInOut<'_, usize>,
    port_max_total: usize,
    msg: &KernelMessage,
) -> Result<(), NtError> {
    let needed = size_of::<PORT_MESSAGE>()
        .checked_add(msg.payload.len())
        .ok_or(nk_ntabi::nt_err!(STATUS_PORT_MESSAGE_TOO_LONG))?;
    let (avail_opt, buf_len_out) = buf_len.read_opt_for_write()?;
    let capacity = avail_opt.unwrap_or(port_max_total);
    if capacity < needed {
        if avail_opt.is_some() {
            buf_len_out.write(needed).ok();
        }
        return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
    }
    let hdr = msg::build_port_message_header(msg, needed)?;
    dst.write_message(capacity, hdr, &msg.payload)?;
    if avail_opt.is_some() {
        buf_len_out.write(needed)?;
    }
    Ok(())
}

/// Writeback target for `ALPC_CONTEXT_ATTR` on asynchronous sends when the
/// caller marked `ALPC_MESSAGE_CONTEXT_ATTRIBUTE` valid in `SendMessageAttributes`.
struct SendContextOut<'s> {
    out: UserOutBuf<'s>,
    offset: usize,
    msg_ctx: usize,
}

impl SendContextOut<'_> {
    fn write_info(mut self, info: nk_alpc::SendInfo) {
        let ca = ALPC_CONTEXT_ATTR {
            PortContext: UserVa::from_usize(info.port_context),
            MessageContext: UserVa::from_usize(self.msg_ctx),
            Sequence: info.sequence,
            MessageId: info.msg_id.0,
            CallbackId: info.callback_id,
            _pad: 0,
        };
        self.out.write_at(self.offset, ca).ok();
    }
}

/// Capture optional send-side `ALPC_MESSAGE_ATTRIBUTES` (view, handle, context,
/// security) via a single fetch of the attribute buffer.
fn capture_send_attrs<'s>(
    rq: &'s Requestor<'s>,
    port_id: PortId,
    attr: UserInOut<'s, ALPC_MESSAGE_ATTRIBUTES>,
) -> Result<(CapturedSendAttrs, Option<SendContextOut<'s>>), NtError> {
    if attr.is_null() {
        return Ok((CapturedSendAttrs::empty(), None));
    }
    let (hdr, base) = attr.open_attr_buf()?;
    let avail = base.len_checked()?;
    let (cap_buf, out) = base.capture_buf_for_write(avail)?;
    let bytes = cap_buf.as_slice();
    let valid = hdr.ValidAttributes & hdr.AllocatedAttributes;

    let mut sec_override = None;
    if (valid & ALPC_MESSAGE_SECURITY_ATTRIBUTE) != 0
        && let Some(off) =
            alpc_attr_offset(hdr.AllocatedAttributes, ALPC_MESSAGE_SECURITY_ATTRIBUTE)
    {
        let s = read_pod_at::<ALPC_SECURITY_ATTR>(bytes, off)?;
        let found_ctx = if s.ContextHandle != 0 {
            attr::lookup_security_context(port_id, s.ContextHandle)
        } else {
            None
        };
        if let Some(found) = found_ctx {
            sec_override = Some(found);
        } else if let Ok(Some(qos)) = cap_buf.read_alpc_security_qos(&s) {
            sec_override = Some((None, qos.ImpersonationLevel.min(3), false));
        }
    }

    let mut view_tx = None;
    if (valid & ALPC_MESSAGE_VIEW_ATTRIBUTE) != 0
        && let Some(off) = alpc_attr_offset(hdr.AllocatedAttributes, ALPC_MESSAGE_VIEW_ATTRIBUTE)
    {
        let v = read_pod_at::<ALPC_DATA_VIEW_ATTR>(bytes, off)?;
        let sec_id = v.SectionHandle.as_u64();
        if !attr::is_section_authorized(port_id, sec_id) {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_HANDLE));
        }
        view_tx = Some(ViewTransfer {
            section_id: sec_id,
            view_size: v.ViewSize,
        });
    }

    let mut handle_tx = None;
    let mut extra_handles_tx = Vec::new();
    if (valid & ALPC_MESSAGE_HANDLE_ATTRIBUTE) != 0
        && let Some(off) = alpc_attr_offset(hdr.AllocatedAttributes, ALPC_MESSAGE_HANDLE_ATTRIBUTE)
    {
        let h = read_pod_at::<ALPC_HANDLE_ATTR>(bytes, off)?;
        if (h.Flags & ALPC_HANDLEFLG_DUPLICATE_INDIRECT) != 0 {
            let entries = cap_buf.capture_alpc_indirect_handles(&h, 16)?;
            for entry in entries {
                if entry.Handle == 0 {
                    continue;
                }
                let ht = attr::capture_one_handle(
                    rq,
                    u64::from(entry.Handle),
                    entry.Flags | (h.Flags & !ALPC_HANDLEFLG_DUPLICATE_INDIRECT),
                    entry.DesiredAccess,
                )?;
                if handle_tx.is_none() {
                    handle_tx = Some(ht);
                } else {
                    extra_handles_tx
                        .try_reserve(1)
                        .map_err(|_| nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
                    extra_handles_tx.push(ht);
                }
            }
        } else if !h.Handle.is_null() {
            handle_tx = Some(attr::capture_one_handle(
                rq,
                h.Handle.as_u64(),
                h.Flags,
                h.DesiredAccess,
            )?);
        }
    }

    let mut msg_ctx = 0usize;
    let mut ctx_out = None;
    if (valid & ALPC_MESSAGE_CONTEXT_ATTRIBUTE) != 0
        && let Some(off) = alpc_attr_offset(hdr.AllocatedAttributes, ALPC_MESSAGE_CONTEXT_ATTRIBUTE)
    {
        let c = read_pod_at::<ALPC_CONTEXT_ATTR>(bytes, off)?;
        msg_ctx = c.MessageContext.addr();
        ctx_out = Some(SendContextOut {
            out,
            offset: off,
            msg_ctx,
        });
    }

    Ok((
        CapturedSendAttrs {
            view: view_tx,
            handle: handle_tx,
            extra_handles: extra_handles_tx,
            msg_ctx,
            sec_override,
        },
        ctx_out,
    ))
}

/// Validate caller-supplied `ALPC_PORT_ATTRIBUTES` (measured on Windows 10
/// 19045.2006): `MaxMessageLength` must be in `0x28..=0xFFFF`, and UserMode
/// callers cannot set `ALPC_PORFLG_SYSTEM_PROCESS` (bit 20).
fn validate_port_attributes(rq: &Requestor<'_>, pa: &ALPC_PORT_ATTRIBUTES) -> Result<(), NtError> {
    if pa.MaxMessageLength < size_of::<PORT_MESSAGE>()
        || pa.MaxMessageLength > ALPC_MAX_MESSAGE_LENGTH
    {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    if rq.is_user() && (pa.Flags & !ALPC_PORFLG_USER_VALID_MASK) != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    Ok(())
}

/// Populate `ReceiveMessageAttributes` in caller memory for a delivered message.
fn write_recv_attrs(
    rq: &Requestor<'_>,
    receiving_port: PortId,
    attr: UserInOut<'_, ALPC_MESSAGE_ATTRIBUTES>,
    msg: &mut KernelMessage,
    sender_token_ids: Option<(u64, u64, u64)>,
) -> Result<(), NtError> {
    let mut pending_handles: Vec<OwnedTransfer> = Vec::new();
    if let Some(ht) = msg.handle.take() {
        pending_handles.push(ht);
    }
    pending_handles.extend(core::mem::take(&mut msg.extra_handles));
    let mut mapped_view = None;
    let mut pending_delivered: Vec<(handle::PendingHandle, u32, u32)> = Vec::new();
    let res = (|| -> Result<(), NtError> {
        if attr.is_null() {
            return Ok(());
        }
        let (mut hdr, attr_buf) = attr.open_attr_buf()?;
        let mut out = attr_buf.into_out();
        let alloc = hdr.AllocatedAttributes;
        let mut valid = 0u32;

        if let Some(off) = alpc_attr_offset(alloc, ALPC_MESSAGE_CONTEXT_ATTRIBUTE) {
            let ctx = ALPC_CONTEXT_ATTR {
                PortContext: UserVa::from_usize(msg.port_context),
                MessageContext: UserVa::from_usize(msg.message_context),
                Sequence: msg.sequence,
                MessageId: msg.id.0,
                CallbackId: u32::try_from(msg.callback_id).unwrap_or(u32::MAX),
                _pad: 0,
            };
            out.write_at(off, ctx)?;
            valid |= ALPC_MESSAGE_CONTEXT_ATTRIBUTE;
        }

        if let Some((tok_id, auth_id, mod_id)) = sender_token_ids
            && let Some(off) = alpc_attr_offset(alloc, ALPC_MESSAGE_TOKEN_ATTRIBUTE)
        {
            let ta = ALPC_TOKEN_ATTR {
                TokenId: tok_id.cast_signed(),
                AuthenticationId: auth_id.cast_signed(),
                ModifiedId: mod_id.cast_signed(),
            };
            out.write_at(off, ta)?;
            valid |= ALPC_MESSAGE_TOKEN_ATTRIBUTE;
        }

        if let Some(v) = msg.view
            && let Some(off) = alpc_attr_offset(alloc, ALPC_MESSAGE_VIEW_ATTRIBUTE)
            && let Ok(pending_view) =
                attr::map_alpc_section_into_current(receiving_port, v.section_id, v.view_size, true)
        {
            let dv = ALPC_DATA_VIEW_ATTR {
                Flags: 0,
                _pad: 0,
                SectionHandle: Handle::from_u64(v.section_id),
                ViewBase: pending_view.view_va(),
                ViewSize: pending_view.size(),
            };
            mapped_view = Some(pending_view);
            out.write_at(off, dv)?;
            valid |= ALPC_MESSAGE_VIEW_ATTRIBUTE;
        }

        if !pending_handles.is_empty() {
            let to_open = core::mem::take(&mut pending_handles);
            if let Some(off) = alpc_attr_offset(alloc, ALPC_MESSAGE_HANDLE_ATTRIBUTE) {
                let kernel_handle = !rq.is_user();
                for ht in to_open {
                    let access = ht.granted_access;
                    if let Ok(pending) = handle::PendingHandle::reserve_untyped(
                        &ht.object,
                        access,
                        Attributes {
                            inherit: false,
                            protect_from_close: false,
                        },
                        kernel_handle,
                    ) {
                        pending_delivered.push((pending, ht.object_type, access));
                    }
                }
                if !pending_delivered.is_empty() {
                    let ha = ALPC_HANDLE_ATTR {
                        Flags: ALPC_HANDLEFLG_DUPLICATE_INDIRECT,
                        _pad: 0,
                        Handle: Handle::NULL,
                        ObjectType: u32::try_from(pending_delivered.len()).unwrap_or(u32::MAX),
                        DesiredAccess: 0,
                    };
                    out.write_at(off, ha)?;
                    valid |= ALPC_MESSAGE_HANDLE_ATTRIBUTE;
                }
            }
        }

        hdr.ValidAttributes = valid;
        out.write(hdr)?;
        Ok(())
    })();
    drop(pending_handles);
    if res.is_err() {
        drop(pending_delivered);
        drop(mapped_view);
    } else {
        if let Some(v) = mapped_view {
            let _ = v.commit();
        }
        if !pending_delivered.is_empty() {
            let mut opened_handles = Vec::new();
            opened_handles.try_reserve(pending_delivered.len()).ok();
            for (pending, object_type, granted_access) in pending_delivered {
                if let Ok(h) = pending.publish() {
                    opened_handles.push(DeliveredHandle {
                        handle: h.as_u64(),
                        object_type,
                        granted_access,
                    });
                }
            }
            if !opened_handles.is_empty() {
                attach_delivered_handles(msg.id.0, opened_handles);
            }
        }
    }
    res
}

fn create_port_with_params(
    rq: &Requestor<'_>,
    port_handle: UserOut<'_, Handle>,
    oa: Option<CapturedObjectAttributes>,
    flags: u32,
    max_len: usize,
    kind: nk_alpc::PortKind,
) -> NtResult {
    let (pending, pending_name, existed) = port::create_port_core(rq, oa, flags, max_len, kind)?;
    pending.publish_to(port_handle)?;
    pending_name.commit();
    Ok(if existed {
        NtSuccess::OBJECT_NAME_EXISTS
    } else {
        NtSuccess::SUCCESS
    })
}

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
            validate_port_attributes(rq, &pa)?;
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
    let (conn_payload, conn_out_buf, conn_total_len) = if connection_message.is_null() {
        (Vec::new(), None, 0usize)
    } else {
        let (h, p, out_buf) =
            capture_port_message_for_write(connection_message, nk_alpc::PortKind::Alpc)?;
        (p, Some(out_buf), usize::from(h.TotalLength))
    };

    let (view_tx, msg_ctx, send_ctx_out) = if out_message_attributes.is_null() {
        (None, 0usize, None)
    } else {
        let conn_id = port::open_connection_port_id(rq, root, name, oa_attrs)?;
        let (CapturedSendAttrs { view, msg_ctx, .. }, ctx_out) =
            capture_send_attrs(rq, conn_id, out_message_attributes)?;
        (view, msg_ctx, ctx_out)
    };

    let is_async = (flags & ALPC_MSGFLG_SYNC_REQUEST) == 0;
    let alertable = (flags & ALPC_MSGFLG_WAIT_ALERTABLE) != 0;
    let connected = match port::connect_core(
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
            view_tx,
            client_section: None,
            server_check,
            from_driver: !rq.is_user(),
        },
    )? {
        port::ConnectResult::Connected(c) => c,
        port::ConnectResult::WaitEnded(ended) => return Ok(ended),
    };

    if is_async {
        let pending =
            match reserve_port_handle(rq, &connected.client_obj, PORT_ALL_ACCESS, oa_attrs) {
                Ok(p) => p,
                Err(st) => {
                    rollback_port(connected.client_id, Some(connected.msg_id));
                    return Err(st);
                }
            };
        if let Err(st) = pending.publish_to(port_handle) {
            rollback_port(connected.client_id, Some(connected.msg_id));
            return Err(st);
        }
        if let Some(ctx_out) = send_ctx_out {
            ctx_out.write_info(nk_alpc::SendInfo {
                msg_id: connected.msg_id,
                callback_id: connected.callback_id,
                sequence: connected.sequence,
                port_context: 0,
            });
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
                None,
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
        _ => Err(nk_ntabi::nt_err!(STATUS_MESSAGE_LOST)),
    }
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

    let (pv_opt, client_view_out) = client_view.read_opt_for_write()?;
    let mut mapped_view: Option<(PORT_VIEW, view::PendingProcessView)> = None;
    let mut client_section = None;
    if let Some(mut pv) = pv_opt
        && let Some((pending_view, sec_ref, sec_offset, csize_usize)) =
            lpc::map_lpc_client_view(rq, &mut pv)?
    {
        mapped_view = Some((pv, pending_view));
        client_section = Some((sec_ref, sec_offset, csize_usize));
    }

    let connected = match port::connect_core(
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
            view_tx: None,
            client_section,
            server_check: match required_server_sid {
                Some(sid) => ServerIdentityCheck::Sid(sid),
                None => ServerIdentityCheck::None,
            },
            from_driver: !rq.is_user(),
        },
    )? {
        port::ConnectResult::Connected(c) => c,
        port::ConnectResult::WaitEnded(ended) => return Ok(ended),
    };

    match connected.outcome {
        Some(KernelReplyOutcome::Accepted { payload, view, .. }) => {
            let mut mapped_server_view = None;
            if let Some(v) = view
                && !server_view.is_null()
            {
                let pending_sv = attr::map_alpc_section_into_current(
                    connected.client_id,
                    v.section_id,
                    v.view_size,
                    true,
                )?;
                let rv = REMOTE_PORT_VIEW {
                    Length: u32::try_from(size_of::<REMOTE_PORT_VIEW>()).unwrap_or(u32::MAX),
                    _pad: 0,
                    ViewSize: pending_sv.size(),
                    ViewBase: pending_sv.view_va(),
                };
                server_view.write(rv)?;
                mapped_server_view = Some(pending_sv);
            } else if !server_view.is_null() {
                let rv = REMOTE_PORT_VIEW {
                    Length: u32::try_from(size_of::<REMOTE_PORT_VIEW>()).unwrap_or(u32::MAX),
                    _pad: 0,
                    ViewSize: 0,
                    ViewBase: UserVa::NULL,
                };
                server_view.write(rv).ok();
            }
            if let (Some((pv, _)), Some(sec_id)) = (mapped_view.as_mut(), connected.client_sec_id) {
                let remote_base = port::lookup_remote_view_base(connected.client_id, sec_id);
                let remote_usize = usize::try_from(remote_base).unwrap_or(0);
                pv.ViewRemoteBase = UserVa::from_usize(remote_usize);
                client_view_out.write(*pv).ok();
            }
            if let Some(ref mut out) = conn_info_out {
                let copy = payload.len().min(conn_len);
                if let Some(slice) = payload.get(..copy)
                    && !slice.is_empty()
                {
                    out.copy_from_slice(slice).ok();
                }
                connection_information_length
                    .write(u32::try_from(payload.len()).unwrap_or(u32::MAX))
                    .ok();
            }
            if !max_message_length.is_null() {
                let max_l = port::basic_info_max_len(connected.client_id);
                max_message_length.write(max_l).ok();
            }
            let pending = reserve_port_handle(rq, &connected.client_obj, PORT_ALL_ACCESS, 0)?;
            pending.publish_to(port_handle)?;
            if let Some((_, pending_view)) = mapped_view {
                let _ = pending_view.commit();
            }
            if let Some(pending_sv) = mapped_server_view {
                let _ = pending_sv.commit();
            }
            Ok(NtSuccess::SUCCESS)
        }
        Some(KernelReplyOutcome::Refused { .. }) | Some(KernelReplyOutcome::Disconnected) => {
            Err(nk_ntabi::nt_err!(STATUS_PORT_CONNECTION_REFUSED))
        }
        Some(KernelReplyOutcome::Canceled) => Err(nk_ntabi::nt_err!(STATUS_CANCELLED)),
        _ => Err(nk_ntabi::nt_err!(STATUS_PORT_CONNECTION_REFUSED)),
    }
}

fn create_lpc_port(
    rq: &Requestor<'_>,
    port_handle: UserOut<'_, Handle>,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    max_connection_info_length: u32,
    max_message_length: u32,
    flags: u32,
) -> NtResult {
    let conn_total = usize::try_from(max_connection_info_length)
        .unwrap_or(0)
        .saturating_add(size_of::<PORT_MESSAGE>());
    let max_len = usize::try_from(max_message_length)
        .unwrap_or(256)
        .max(conn_total)
        .clamp(size_of::<PORT_MESSAGE>(), MAX_INLINE_MSG);
    let oa = object_attributes.capture_oa()?;
    create_port_with_params(rq, port_handle, oa, flags, max_len, nk_alpc::PortKind::Lpc)
}

// ---- ALPC port lifecycle services ---------------------------------------

/// `NtAlpcCreatePort`.
pub(crate) fn alpc_create_port(
    rq: &Requestor<'_>,
    port_handle: UserOut<'_, Handle>,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
    port_attributes: UserIn<'_, ALPC_PORT_ATTRIBUTES>,
) -> NtResult {
    let oa = object_attributes.capture_oa()?;
    let (flags, max_len) = match port_attributes.read_opt()? {
        Some(pa) => {
            validate_port_attributes(rq, &pa)?;
            (pa.Flags, pa.MaxMessageLength)
        }
        None => (0u32, 65536usize),
    };
    create_port_with_params(rq, port_handle, oa, flags, max_len, nk_alpc::PortKind::Alpc)
}

/// `NtAlpcConnectPort`.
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

/// `NtAlpcConnectPortEx`.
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

/// `NtAlpcAcceptConnectPort`.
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
    let kind = super::STATE.read().engine.port_kind(conn_id);
    let (hdr, reply_payload) = capture_port_message(connection_request, kind)?;
    let (p_flags, max_len) = match port_attributes.read_opt()? {
        Some(pa) => {
            validate_port_attributes(rq, &pa)?;
            (pa.Flags, pa.MaxMessageLength)
        }
        None => (0u32, 0usize),
    };
    let oa_attrs = match object_attributes.capture_oa()? {
        Some(o) => o.attributes(),
        None => 0,
    };
    let (
        CapturedSendAttrs {
            view: reply_view, ..
        },
        _,
    ) = capture_send_attrs(rq, conn_id, connection_message_attributes)?;
    if let Some(pending) = port::accept_connect_core(
        rq,
        conn_id,
        hdr.MessageId,
        accept_connection != 0,
        port_context,
        reply_payload,
        reply_view,
        p_flags,
        max_len,
        oa_attrs,
    )? {
        pending.publish_to(port_handle)?;
    }
    Ok(NtSuccess::SUCCESS)
}

/// `NtAlpcDisconnectPort`.
pub(crate) fn alpc_disconnect_port(
    rq: &Requestor<'_>,
    port_handle: Handle,
    flags: u32,
) -> NtResult {
    port::alpc_disconnect_port(rq, port_handle, flags)
}

/// `NtAlpcSetInformation`.
pub(crate) fn alpc_set_information(
    rq: &Requestor<'_>,
    port_handle: Handle,
    port_information_class: u32,
    port_information: UserInBuf<'_>,
    length: u32,
) -> NtResult {
    let (_port_obj, port_id) = ref_port(rq, port_handle)?;
    match port_information_class {
        ALPC_BASIC_INFORMATION_CLASS | ALPC_WAIT_FOR_PORT_REFERENCES => {
            Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))
        }
        ALPC_PORT_INFORMATION_CLASS_ATTR => {
            if port_information.is_null() {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            if length as usize != size_of::<ALPC_PORT_ATTRIBUTES>() {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let pa = port_information.read::<ALPC_PORT_ATTRIBUTES>()?;
            validate_port_attributes(rq, &pa)?;
            let imp = if pa.SecurityQos.Length >= 8 {
                pa.SecurityQos.ImpersonationLevel
            } else {
                nk_alpc::SECURITY_IMPERSONATION
            };
            port::set_port_attributes(port_id, pa.MaxMessageLength, imp)
        }
        ALPC_ASSOCIATE_COMPLETION_PORT_INFORMATION => {
            if port_information.is_null() {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            if length as usize != size_of::<ALPC_PORT_ASSOCIATE_COMPLETION_PORT>() {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let info = port_information.read::<ALPC_PORT_ASSOCIATE_COMPLETION_PORT>()?;
            port::associate_completion_port(rq, port_id, info)
        }
        ALPC_MESSAGE_ZONE_INFORMATION => {
            if port_information.is_null() {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            if length != 16 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let _ = port_information.capture_bytes(16)?;
            Ok(NtSuccess::SUCCESS)
        }
        ALPC_REGISTER_COMPLETION_LIST_INFORMATION => {
            if port_information.is_null() {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            if length as usize != size_of::<ALPC_PORT_COMPLETION_LIST_INFORMATION>() {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let info = port_information.read::<ALPC_PORT_COMPLETION_LIST_INFORMATION>()?;
            clist::register_completion_list(port_id, info)
        }
        ALPC_UNREGISTER_COMPLETION_LIST_INFORMATION => {
            if length != 0 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            clist::unregister_completion_list(port_id)
        }
        ALPC_ADJUST_COMPLETION_LIST_CONCURRENCY_COUNT => {
            if port_information.is_null() {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            if length as usize != size_of::<u32>() {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let count = port_information.read::<u32>()?;
            clist::adjust_concurrency_count(port_id, count)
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
            port::register_callback(port_id, info)
        }
        ALPC_COMPLETION_LIST_RUNDOWN_INFORMATION => {
            if length != 0 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            clist::rundown_completion_list(port_id)
        }
        _ => Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS)),
    }
}

/// `NtAlpcQueryInformation`.
pub(crate) fn alpc_query_information(
    rq: &Requestor<'_>,
    port_handle: Handle,
    port_information_class: u32,
    mut port_information: UserOutBuf<'_>,
    length: u32,
    return_length: UserOut<'_, u32>,
) -> NtResult {
    let (flags, seq, ctx, _max_len, owner_pid) = port::query_basic_and_owner(rq, port_handle)?;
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
        ALPC_SERVER_INFORMATION_CLASS => {
            if length < 16 || port_information.is_null() {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let mut buf = [0u8; 24];
            if let Some(pid_slot) = buf.get_mut(8..16) {
                pid_slot.copy_from_slice(&(owner_pid as u64).to_le_bytes());
            }
            let copy_len = (length as usize).min(buf.len());
            return_length
                .write_opt(u32::try_from(copy_len).unwrap_or(u32::MAX))
                .ok();
            let slice = buf
                .get(..copy_len)
                .ok_or(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH))?;
            port_information.copy_from_slice(slice)?;
            Ok(NtSuccess::SUCCESS)
        }
        ALPC_WAIT_FOR_PORT_REFERENCES => Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER)),
        ALPC_SERVER_SESSION_INFORMATION => {
            let needed = u32::try_from(size_of::<ALPC_SERVER_SESSION_INFO>()).unwrap_or(u32::MAX);
            return_length.write_opt(needed).ok();
            if length < needed || port_information.is_null() {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let (session_id, process_id) = port::query_server_session(rq, port_handle)?;
            let info = ALPC_SERVER_SESSION_INFO {
                SessionId: session_id,
                ProcessId: process_id,
            };
            port_information.write(info)?;
            Ok(NtSuccess::SUCCESS)
        }
        _ => Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS)),
    }
}

/// `NtRegisterThreadTerminatePort`.
pub(crate) fn register_thread_terminate_port(rq: &Requestor<'_>, port_handle: Handle) -> NtResult {
    port::register_thread_terminate_port(rq, port_handle)
}

/// `NtSetDefaultHardErrorPort`.
pub(crate) fn set_default_hard_error_port(
    rq: &Requestor<'_>,
    default_hard_error_port: Handle,
) -> NtResult {
    port::set_default_hard_error_port(rq, default_hard_error_port)
}

// ---- ALPC message transfer, cancel, query, impersonation ----------------

/// `NtAlpcSendWaitReceivePort`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn alpc_send_wait_receive_port<'s>(
    rq: &'s Requestor<'s>,
    port_handle: Handle,
    flags: u32,
    send_message: UserInOut<'s, PORT_MESSAGE>,
    send_message_attributes: UserInOut<'s, ALPC_MESSAGE_ATTRIBUTES>,
    receive_message: UserMsgOut<'s>,
    buffer_length: UserInOut<'s, usize>,
    receive_message_attributes: UserInOut<'s, ALPC_MESSAGE_ATTRIBUTES>,
    timeout: UserIn<'s, i64>,
) -> NtResult {
    let timeout_val = timeout.read_opt()?;
    let (port_obj, port_id) = ref_port(rq, port_handle)?;
    let port_kind = super::STATE.read().engine.port_kind(port_id);
    let (send_in, send_ctx_out) = if send_message.is_null() {
        (None, None)
    } else {
        let (hdr, payload, _out) = capture_port_message_for_write(send_message, port_kind)?;
        let (attrs, ctx_out) = capture_send_attrs(rq, port_id, send_message_attributes)?;
        (
            Some(SendInput {
                hdr,
                payload,
                attrs,
            }),
            ctx_out,
        )
    };
    let want_receive = !receive_message.is_null();
    msg::send_wait_receive_core(
        rq.mode(),
        &port_obj,
        port_id,
        flags,
        send_in,
        |info| {
            if let Some(ctx_out) = send_ctx_out {
                ctx_out.write_info(info);
            }
        },
        want_receive,
        |port_max_total, delivered| {
            write_port_message(receive_message, buffer_length, port_max_total, delivered)
        },
        |delivered, sender_token_ids| {
            write_recv_attrs(
                rq,
                port_id,
                receive_message_attributes,
                delivered,
                sender_token_ids,
            )
        },
        timeout_val,
    )
}

/// `NtAlpcCancelMessage`.
pub(crate) fn alpc_cancel_message(
    rq: &Requestor<'_>,
    port_handle: Handle,
    flags: u32,
    message_context: UserInOut<'_, ALPC_CONTEXT_ATTR>,
) -> NtResult {
    if (flags & !ALPC_CANCELFLG_VALID_MASK) != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let Ok((_port_obj, port_id)) = ref_port(rq, port_handle) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PORT_HANDLE));
    };
    if message_context.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let ctx = message_context.read()?;
    msg::cancel_message_core(port_id, ctx.MessageId)
}

/// `NtAlpcQueryInformationMessage`.
pub(crate) fn alpc_query_information_message(
    rq: &Requestor<'_>,
    port_handle: Handle,
    port_message: UserIn<'_, PORT_MESSAGE>,
    message_information_class: u32,
    message_information: UserInOutBuf<'_>,
    length: u32,
    return_length: UserOut<'_, u32>,
) -> NtResult {
    let Ok((_obj, port_id)) = ref_port(rq, port_handle) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PORT_HANDLE));
    };
    if port_message.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let hdr = port_message.read()?;
    let sender = lookup_delivered_sender(port_id, hdr.MessageId)?;
    match message_information_class {
        ALPC_MESSAGE_TOKEN_MODIFIED_ID_INFORMATION => {
            let Some(tok_ref) = sender.sender_token else {
                return Err(nk_ntabi::nt_err!(STATUS_NO_TOKEN));
            };
            let needed = 8u32;
            return_length.write_opt(needed).ok();
            if length < needed || message_information.is_null() {
                return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
            }
            let modified_id = tok_ref.snapshot().modified_id;
            message_information.into_out().write(modified_id)?;
            Ok(NtSuccess::SUCCESS)
        }
        ALPC_MESSAGE_SID_INFORMATION => {
            let Some(tok_ref) = sender.sender_token else {
                return Err(nk_ntabi::nt_err!(STATUS_NO_TOKEN));
            };
            let sid = tok_ref.token().user.sid.clone();
            let sid_len = u32::try_from(sid.len()).unwrap_or(u32::MAX);
            return_length.write_opt(sid_len).ok();
            if (length as usize) < sid.len() || message_information.is_null() {
                return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
            }
            message_information.into_out().copy_from_slice(&sid)?;
            Ok(NtSuccess::SUCCESS)
        }
        ALPC_MESSAGE_HANDLE_INFORMATION => {
            let needed = u32::try_from(size_of::<ALPC_MESSAGE_HANDLE_INFO>()).unwrap_or(u32::MAX);
            return_length.write_opt(needed).ok();
            if length < needed || message_information.is_null() {
                return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
            }
            let (mut req, mut out) =
                message_information.read_for_write::<ALPC_MESSAGE_HANDLE_INFO>()?;
            let Some(&dh) = sender.handles.get(req.Index as usize) else {
                return Err(nk_ntabi::nt_err!(STATUS_NO_MORE_ENTRIES));
            };
            req.Flags = 0;
            req.Handle =
                u32::try_from(dh.handle).map_err(|_| nk_ntabi::nt_err!(STATUS_INVALID_HANDLE))?;
            req.ObjectType = dh.object_type;
            req.GrantedAccess = dh.granted_access;
            out.write(req)?;
            Ok(NtSuccess::SUCCESS)
        }
        _ => Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS)),
    }
}

/// `NtAlpcImpersonateClientOfPort`.
pub(crate) fn alpc_impersonate_client_of_port(
    rq: &Requestor<'_>,
    port_handle: Handle,
    message: UserIn<'_, PORT_MESSAGE>,
    _flags: u32,
) -> NtResult {
    let Ok((_obj, port_id)) = ref_port(rq, port_handle) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PORT_HANDLE));
    };
    if message.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let hdr = message.read()?;
    msg::impersonate_client_core(rq, port_id, hdr.MessageId)
}

/// `NtAlpcImpersonateClientContainerOfPort`.
pub(crate) fn alpc_impersonate_client_container_of_port(
    rq: &Requestor<'_>,
    port_handle: Handle,
    message: UserIn<'_, PORT_MESSAGE>,
    flags: u32,
) -> NtResult {
    alpc_impersonate_client_of_port(rq, port_handle, message, flags)
}

/// `NtAlpcOpenSenderProcess`.
pub(crate) fn alpc_open_sender_process(
    rq: &Requestor<'_>,
    process_handle: UserOut<'_, Handle>,
    port_handle: Handle,
    port_message: UserIn<'_, PORT_MESSAGE>,
    flags: u32,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
) -> NtResult {
    if flags != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let oa = object_attributes.capture_oa()?;
    let Ok((_obj, port_id)) = ref_port(rq, port_handle) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PORT_HANDLE));
    };
    if port_message.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let hdr = port_message.read()?;
    let pending = msg::open_sender_process_core(rq, port_id, hdr.MessageId, desired_access, oa)?;
    pending.publish_to(process_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtAlpcOpenSenderThread`.
pub(crate) fn alpc_open_sender_thread(
    rq: &Requestor<'_>,
    thread_handle: UserOut<'_, Handle>,
    port_handle: Handle,
    port_message: UserIn<'_, PORT_MESSAGE>,
    flags: u32,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
) -> NtResult {
    if flags != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let oa = object_attributes.capture_oa()?;
    let Ok((_obj, port_id)) = ref_port(rq, port_handle) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PORT_HANDLE));
    };
    if port_message.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let hdr = port_message.read()?;
    let pending = msg::open_sender_thread_core(rq, port_id, hdr.MessageId, desired_access, oa)?;
    pending.publish_to(thread_handle)?;
    Ok(NtSuccess::SUCCESS)
}

// ---- ALPC port sections, views, reserves, security contexts -------------

/// `NtAlpcCreatePortSection`.
pub(crate) fn alpc_create_port_section(
    rq: &Requestor<'_>,
    port_handle: Handle,
    flags: u32,
    section_handle: Handle,
    section_size: usize,
    alpc_section_handle: UserOut<'_, UserVa>,
    actual_section_size: UserOut<'_, usize>,
) -> NtResult {
    let (port_id, sec_id, size) =
        attr::create_port_section_core(rq, port_handle, flags, section_handle, section_size)?;
    if let Err(st) = alpc_section_handle.write(UserVa::from_u64(sec_id)) {
        let _ = attr::remove_port_section(port_id, sec_id);
        return Err(st);
    }
    if let Err(st) = actual_section_size.write_opt(size) {
        let _ = attr::remove_port_section(port_id, sec_id);
        return Err(st);
    }
    Ok(NtSuccess::SUCCESS)
}

/// `NtAlpcDeletePortSection`.
pub(crate) fn alpc_delete_port_section(
    rq: &Requestor<'_>,
    port_handle: Handle,
    flags: u32,
    section_handle: UserVa,
) -> NtResult {
    attr::delete_port_section_core(rq, port_handle, flags, section_handle)
}

/// `NtAlpcCreateSectionView`.
pub(crate) fn alpc_create_section_view(
    rq: &Requestor<'_>,
    port_handle: Handle,
    flags: u32,
    view_attributes: UserInOut<'_, ALPC_DATA_VIEW_ATTR>,
) -> NtResult {
    if flags != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let Ok((_obj, port_id)) = ref_port(rq, port_handle) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PORT_HANDLE));
    };
    if view_attributes.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let (mut attr, attr_out) = view_attributes.read_for_write()?;
    let pending_view = attr::map_alpc_section_into_current(
        port_id,
        attr.SectionHandle.as_u64(),
        attr.ViewSize,
        false,
    )?;
    attr.ViewBase = pending_view.view_va();
    attr.ViewSize = pending_view.size();
    attr_out.write(attr)?;
    let _ = pending_view.commit();
    Ok(NtSuccess::SUCCESS)
}

/// `NtAlpcDeleteSectionView`.
pub(crate) fn alpc_delete_section_view(
    rq: &Requestor<'_>,
    port_handle: Handle,
    flags: u32,
    view_base: UserVa,
) -> NtResult {
    attr::delete_section_view_core(rq, port_handle, flags, view_base)
}

/// `NtAlpcCreateResourceReserve`.
pub(crate) fn alpc_create_resource_reserve(
    rq: &Requestor<'_>,
    port_handle: Handle,
    flags: u32,
    message_size: usize,
    resource_id: UserOut<'_, UserVa>,
) -> NtResult {
    let (port_id, id) = attr::create_resource_reserve_core(rq, port_handle, flags, message_size)?;
    if let Err(st) = resource_id.write_opt(UserVa::from_usize(id)) {
        attr::remove_resource_reserve(port_id, id);
        return Err(st);
    }
    Ok(NtSuccess::SUCCESS)
}

/// `NtAlpcDeleteResourceReserve`.
pub(crate) fn alpc_delete_resource_reserve(
    rq: &Requestor<'_>,
    port_handle: Handle,
    flags: u32,
    resource_id: UserVa,
) -> NtResult {
    attr::delete_resource_reserve_core(rq, port_handle, flags, resource_id)
}

/// `NtAlpcCreateSecurityContext`.
pub(crate) fn alpc_create_security_context<'s>(
    rq: &'s Requestor<'s>,
    port_handle: Handle,
    flags: u32,
    security_attribute: UserInOut<'s, ALPC_SECURITY_ATTR>,
) -> NtResult {
    if flags != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let (_obj, port_id) = ref_port(rq, port_handle)?;
    if security_attribute.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let (attr_cap, attr_out) = security_attribute.capture_for_write()?;
    let req_imp = if attr_cap.QoS.is_null() {
        nk_alpc::SECURITY_IMPERSONATION
    } else {
        attr_cap
            .nested_user_in(fields::ALPC_SECURITY_ATTR_QOS)
            .read()?
            .ImpersonationLevel
            .min(3)
    };
    let mut attr = attr_cap.into_inner();
    let ctx_id = attr::create_security_context_core(port_id, req_imp)?;
    attr.ContextHandle = ctx_id;
    if let Err(st) = attr_out.write(attr) {
        let _ = attr::remove_security_context(port_id, ctx_id);
        return Err(st);
    }
    Ok(NtSuccess::SUCCESS)
}

/// `NtAlpcDeleteSecurityContext`.
pub(crate) fn alpc_delete_security_context(
    rq: &Requestor<'_>,
    port_handle: Handle,
    flags: u32,
    context_handle: UserVa,
) -> NtResult {
    attr::delete_security_context_core(rq, port_handle, flags, context_handle)
}

/// `NtAlpcRevokeSecurityContext`.
pub(crate) fn alpc_revoke_security_context(
    rq: &Requestor<'_>,
    port_handle: Handle,
    flags: u32,
    context_handle: UserVa,
) -> NtResult {
    attr::delete_security_context_core(rq, port_handle, flags, context_handle)
}

// ---- Legacy LPC system services -----------------------------------------

/// `NtConnectPort`.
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

/// `NtSecureConnectPort`.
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

/// `NtCreatePort`.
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

/// `NtCreateWaitablePort`.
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
        ALPC_PORFLG_WAITABLE_PORT,
    )
}

/// `NtRequestWaitReplyPort`.
pub(crate) fn request_wait_reply_port<'s>(
    rq: &'s Requestor<'s>,
    port_handle: Handle,
    request_message: UserIn<'s, PORT_MESSAGE>,
    reply_message: UserMsgOut<'s>,
) -> NtResult {
    let (port_obj, port_id) = ref_port(rq, port_handle)?;
    let port_kind = super::STATE.read().engine.port_kind(port_id);
    let send_in = if request_message.is_null() {
        None
    } else {
        let (mut hdr, payload) = capture_port_message(request_message, port_kind)?;
        // `NtRequestWaitReplyPort` always sends a new request and ignores any
        // uninitialized or reused `MessageId` in the caller's stack buffer.
        hdr.MessageId = 0;
        Some(SendInput {
            hdr,
            payload,
            attrs: CapturedSendAttrs::empty(),
        })
    };
    let want_receive = !reply_message.is_null();
    msg::send_wait_receive_core(
        rq.mode(),
        &port_obj,
        port_id,
        ALPC_MSGFLG_SYNC_REQUEST | ALPC_MSGFLG_LPC_MODE,
        send_in,
        |_| {},
        want_receive,
        |port_max_total, delivered| {
            write_port_message(
                reply_message,
                UserInOut::null(rq),
                port_max_total,
                delivered,
            )
        },
        |_, _| Ok(()),
        None,
    )
}

/// `NtReplyWaitReceivePort`.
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

/// `NtReplyWaitReceivePortEx`.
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
    let port_kind = super::STATE.read().engine.port_kind(port_id);
    let (flags, send_in) = if reply_message.is_null() {
        (ALPC_MSGFLG_LPC_MODE, None)
    } else {
        let (hdr, payload) = capture_port_message(reply_message, port_kind)?;
        (
            ALPC_MSGFLG_LPC_MODE | ALPC_MSGFLG_REPLY_MESSAGE,
            Some(SendInput {
                hdr,
                payload,
                attrs: CapturedSendAttrs::empty(),
            }),
        )
    };
    let want_receive = !receive_message.is_null();
    msg::send_wait_receive_core(
        rq.mode(),
        &port_obj,
        port_id,
        flags,
        send_in,
        |_| {},
        want_receive,
        |port_max_total, delivered| {
            write_port_message(
                receive_message,
                UserInOut::null(rq),
                port_max_total,
                delivered,
            )
        },
        |delivered, _| {
            port_context
                .write_opt(UserVa::from_usize(delivered.port_context))
                .ok();
            Ok(())
        },
        timeout_val,
    )
}

/// `NtListenPort`.
pub(crate) fn listen_port<'s>(
    rq: &'s Requestor<'s>,
    port_handle: Handle,
    connection_request: UserMsgOut<'s>,
) -> NtResult {
    if connection_request.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let (port_obj, port_id) = ref_port(rq, port_handle)?;
    let mut msg = match lpc::wait_for_connection_request(rq, &port_obj, port_id)? {
        Ok(message) => message,
        Err(ended) => return Ok(ended),
    };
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
    Ok(NtSuccess::SUCCESS)
}

/// `NtAcceptConnectPort`.
pub(crate) fn accept_connect_port(
    rq: &Requestor<'_>,
    port_handle: UserOut<'_, Handle>,
    port_context: UserVa,
    connection_request: UserIn<'_, PORT_MESSAGE>,
    accept_connection: u8,
    server_view: UserInOut<'_, PORT_VIEW>,
    client_view: UserOut<'_, REMOTE_PORT_VIEW>,
) -> NtResult {
    if connection_request.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let (hdr, reply_payload) = capture_port_message(connection_request, nk_alpc::PortKind::Lpc)?;
    let accept = accept_connection != 0;
    let (sv_opt, server_view_out) = server_view.read_opt_for_write()?;
    let mut mapped_srv_view: Option<(PORT_VIEW, view::PendingProcessView)> = None;
    let mut server_section = None;
    if accept
        && let Some(mut sv) = sv_opt
        && let Some((pending_view, sec_ref, sec_offset, sz)) =
            lpc::map_lpc_client_view(rq, &mut sv)?
    {
        sv.ViewRemoteBase = UserVa::NULL;
        mapped_srv_view = Some((sv, pending_view));
        server_section = Some(lpc::LpcServerViewSection {
            section: sec_ref,
            offset: sec_offset,
            size: sz,
        });
    }
    let want_client_view = accept && !client_view.is_null();
    let lpc::AcceptedLpcConnect {
        pending_handle,
        mapped_client_view: mapped_cli_view,
        ready_wake,
    } = lpc::accept_lpc_connect_core(
        rq,
        port_context,
        hdr.MessageId,
        reply_payload,
        accept,
        server_section,
        want_client_view,
    )?;

    if let Some(ref pv_cli) = mapped_cli_view {
        let rv = REMOTE_PORT_VIEW {
            Length: u32::try_from(size_of::<REMOTE_PORT_VIEW>()).unwrap_or(u32::MAX),
            _pad: 0,
            ViewSize: pv_cli.size(),
            ViewBase: pv_cli.view_va(),
        };
        client_view.write(rv)?;
    } else if want_client_view {
        let rv = REMOTE_PORT_VIEW {
            Length: u32::try_from(size_of::<REMOTE_PORT_VIEW>()).unwrap_or(u32::MAX),
            _pad: 0,
            ViewSize: 0,
            ViewBase: UserVa::NULL,
        };
        client_view.write(rv).ok();
    }
    if let Some((sv, _)) = mapped_srv_view.as_ref() {
        server_view_out.write(*sv)?;
    }
    if let Some(pending) = pending_handle {
        pending.publish_to(port_handle)?;
    }
    if let Some((_, pending_sv)) = mapped_srv_view {
        let _ = pending_sv.commit();
    }
    if let Some(pending_cv) = mapped_cli_view {
        let _ = pending_cv.commit();
    }
    if let Some(rw) = ready_wake {
        rw.fire();
    }
    Ok(NtSuccess::SUCCESS)
}

/// `NtCompleteConnectPort`.
pub(crate) fn complete_connect_port(rq: &Requestor<'_>, port_handle: Handle) -> NtResult {
    lpc::complete_connect_port(rq, port_handle)
}

/// `NtRequestPort`: send an asynchronous legacy LPC datagram (`LPC_DATAGRAM`).
pub(crate) fn request_port<'s>(
    rq: &'s Requestor<'s>,
    port_handle: Handle,
    request_message: UserIn<'s, PORT_MESSAGE>,
) -> NtResult {
    if request_message.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let (port_obj, port_id) = ref_port(rq, port_handle)?;
    let port_kind = super::STATE.read().engine.port_kind(port_id);
    let (mut hdr, payload) = capture_port_message(request_message, port_kind)?;
    // `NtRequestPort` always sends a new datagram and ignores any stale `MessageId`.
    hdr.MessageId = 0;
    msg::send_wait_receive_core(
        rq.mode(),
        &port_obj,
        port_id,
        ALPC_MSGFLG_LPC_MODE | ALPC_MSGFLG_RELEASE_MESSAGE,
        Some(SendInput {
            hdr,
            payload,
            attrs: CapturedSendAttrs::empty(),
        }),
        |_| {},
        false,
        |_, _| Ok(()),
        |_, _| Ok(()),
        None,
    )
}

/// `NtImpersonateClientOfPort`: legacy LPC client impersonation.
pub(crate) fn impersonate_client_of_port(
    rq: &Requestor<'_>,
    port_handle: Handle,
    message: UserIn<'_, PORT_MESSAGE>,
) -> NtResult {
    let Ok((_obj, port_id)) = ref_port(rq, port_handle) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PORT_HANDLE));
    };
    if message.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let hdr = message.read()?;
    msg::impersonate_client_core(rq, port_id, hdr.MessageId)
}

/// `NtReplyWaitReplyPort`: send a legacy LPC reply and wait for a reply back
/// into the same `PORT_MESSAGE` buffer.
pub(crate) fn reply_wait_reply_port<'s>(
    rq: &'s Requestor<'s>,
    port_handle: Handle,
    reply_message: UserInOut<'s, PORT_MESSAGE>,
) -> NtResult {
    if reply_message.is_null() {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let (port_obj, port_id) = ref_port(rq, port_handle)?;
    let port_kind = super::STATE.read().engine.port_kind(port_id);
    let (hdr, payload, out_msg) = capture_port_message_for_write(reply_message, port_kind)?;
    if hdr.MessageId == 0 {
        return Err(nk_ntabi::nt_err!(STATUS_REPLY_MESSAGE_MISMATCH));
    }
    msg::send_wait_receive_core(
        rq.mode(),
        &port_obj,
        port_id,
        ALPC_MSGFLG_LPC_MODE | ALPC_MSGFLG_REPLY_MESSAGE,
        Some(SendInput {
            hdr,
            payload,
            attrs: CapturedSendAttrs::empty(),
        }),
        |_| {},
        true,
        |port_max_total, delivered| {
            write_port_message(out_msg, UserInOut::null(rq), port_max_total, delivered)
        },
        |_, _| Ok(()),
        None,
    )
    .map_err(|e| {
        if e == nk_ntabi::nt_err!(STATUS_INVALID_MESSAGE) {
            nk_ntabi::nt_err!(STATUS_REPLY_MESSAGE_MISMATCH)
        } else {
            e
        }
    })
}

/// `NtQueryInformationPort`: legacy LPC port information query (returns 0
/// bytes and `STATUS_SUCCESS` on valid port handles as measured on Windows 10).
pub(crate) fn query_information_port(
    rq: &Requestor<'_>,
    port_handle: Handle,
    _port_information_class: u32,
    port_information: UserOutBuf<'_>,
    length: u32,
    return_length: UserOut<'_, u32>,
) -> NtResult {
    let (_obj, _port_id) = ref_port(rq, port_handle)?;
    if !port_information.is_null() && length > 0 {
        let _ = port_information.len_checked()?;
    }
    return_length.write_opt(0)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtQueryPortInformationProcess`: returns `1` when the current process has
/// an exception port attached, `0` otherwise.
pub(crate) fn query_port_information_process(_rq: &Requestor<'_>) -> NtResult {
    if crate::process::process::current_has_exception_port() {
        Ok(nk_ntabi::nt_ok!(1))
    } else {
        Ok(NtSuccess::SUCCESS)
    }
}

/// `NtReplyPort`.
pub(crate) fn reply_port<'s>(
    rq: &'s Requestor<'s>,
    port_handle: Handle,
    reply_message: UserIn<'s, PORT_MESSAGE>,
) -> NtResult {
    let (port_obj, port_id) = ref_port(rq, port_handle)?;
    let port_kind = super::STATE.read().engine.port_kind(port_id);
    let send_in = if reply_message.is_null() {
        None
    } else {
        let (hdr, payload) = capture_port_message(reply_message, port_kind)?;
        Some(SendInput {
            hdr,
            payload,
            attrs: CapturedSendAttrs::empty(),
        })
    };
    msg::send_wait_receive_core(
        rq.mode(),
        &port_obj,
        port_id,
        ALPC_MSGFLG_LPC_MODE | ALPC_MSGFLG_REPLY_MESSAGE,
        send_in,
        |_| {},
        false,
        |_, _| Ok(()),
        |_, _| Ok(()),
        None,
    )
}
