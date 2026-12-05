//! ALPC message transfer, cancellation, message queries, and client
//! impersonation / sender-handle opening.

use super::attr::{CapturedSendAttrs, capture_send_attrs, write_recv_attrs};
use super::{
    AlpcPort, KernelMessage, KernelReplyOutcome, MAX_INLINE_MSG, ReadyWake, STATE, WaiterEvent,
    alpc_err, capture_current_sender, current_ids, lookup_delivered_sender, port_max_message_total,
    record_delivered_sender, ref_port, release_delivered_reply, release_handle_transfer,
    release_handle_transfers, remove_delivered_sender, remove_delivered_sender_if_owned,
};
use crate::ob::handle;
use crate::ob::object::ObRef;
use crate::ps;
use crate::svc::capture::{Requestor, UserIn, UserInOut, UserInOutBuf, UserMsgOut, UserOut};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::size_of;
use nk_alpc::{MessageId, PortId};
use nk_ntabi::alpc::*;
use nk_ntabi::ob::{Handle, OBJECT_ATTRIBUTES};
use nk_ntabi::status::*;
use nk_ntabi::user::CLIENT_ID;
use nk_ob::handles::Attributes;

/// Validate `PORT_MESSAGE` header lengths after single-fetch capture.
fn validate_port_message_header(hdr: &PORT_MESSAGE) -> Result<(), NTSTATUS> {
    let data_len = usize::from(hdr.DataLength);
    let total_len = usize::from(hdr.TotalLength);
    if total_len < size_of::<PORT_MESSAGE>() || data_len > MAX_INLINE_MSG {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if data_len > 0 {
        let end = size_of::<PORT_MESSAGE>()
            .checked_add(data_len)
            .ok_or(STATUS_INVALID_PARAMETER)?;
        if end > total_len {
            return Err(STATUS_INVALID_PARAMETER);
        }
    }
    Ok(())
}

/// Capture an incoming read-only `PORT_MESSAGE` + payload bytes from caller memory.
pub(super) fn capture_port_message(
    msg: UserIn<'_, PORT_MESSAGE>,
) -> Result<(PORT_MESSAGE, Vec<u8>), NTSTATUS> {
    let (hdr, payload) = msg.capture_port_message(MAX_INLINE_MSG)?;
    validate_port_message_header(&hdr)?;
    Ok((hdr, payload))
}

/// Capture an incoming read-write `PORT_MESSAGE` + payload bytes from caller
/// memory, returning a write-only [`UserMsgOut`] for echoing back `MessageId`
/// or writing a capacity-bounded reply.
pub(super) fn capture_port_message_for_write<'s>(
    msg: UserInOut<'s, PORT_MESSAGE>,
) -> Result<(PORT_MESSAGE, Vec<u8>, UserMsgOut<'s>), NTSTATUS> {
    let (hdr, payload, out) = msg.capture_port_message_for_write(MAX_INLINE_MSG)?;
    validate_port_message_header(&hdr)?;
    Ok((hdr, payload, out))
}

/// Caller send-message input for [`send_wait_receive_core`]: either read-only
/// (legacy LPC services) or read-write (`NtAlpcSendWaitReceivePort`, which
/// echoes back `MessageId`).
pub(super) enum SendMsg<'s> {
    In(UserIn<'s, PORT_MESSAGE>),
    InOut(UserInOut<'s, PORT_MESSAGE>),
    Owned(Option<(PORT_MESSAGE, Vec<u8>)>),
}

impl<'s> SendMsg<'s> {
    #[inline]
    fn is_null(&self) -> bool {
        match self {
            Self::In(m) => m.is_null(),
            Self::InOut(m) => m.is_null(),
            Self::Owned(m) => m.is_none(),
        }
    }

    #[inline]
    fn capture(self) -> Result<(PORT_MESSAGE, Vec<u8>, Option<UserMsgOut<'s>>), NTSTATUS> {
        match self {
            Self::In(m) => {
                let (hdr, payload) = capture_port_message(m)?;
                Ok((hdr, payload, None))
            }
            Self::InOut(m) => {
                let (hdr, payload, out) = capture_port_message_for_write(m)?;
                Ok((hdr, payload, Some(out)))
            }
            Self::Owned(Some((hdr, payload))) => {
                validate_port_message_header(&hdr)?;
                Ok((hdr, payload, None))
            }
            Self::Owned(None) => Err(STATUS_INVALID_PARAMETER),
        }
    }
}

/// Receive target for [`send_wait_receive_core`]: either caller memory or a
/// kernel-internal `(PORT_MESSAGE, Vec<u8>)` buffer.
pub(super) enum RecvTarget<'s> {
    User(UserMsgOut<'s>, UserInOut<'s, usize>),
    Kernel {
        out: &'s mut (PORT_MESSAGE, Vec<u8>),
        max_total: usize,
    },
}

impl RecvTarget<'_> {
    #[inline]
    fn is_null(&self) -> bool {
        match self {
            Self::User(dst, _) => dst.is_null(),
            Self::Kernel { .. } => false,
        }
    }

    fn write(self, port_max_total: usize, msg: &KernelMessage) -> Result<(), NTSTATUS> {
        match self {
            Self::User(dst, buf_len) => write_port_message(dst, buf_len, port_max_total, msg),
            Self::Kernel { out, max_total } => {
                let needed = size_of::<PORT_MESSAGE>()
                    .checked_add(msg.payload.len())
                    .ok_or(STATUS_PORT_MESSAGE_TOO_LONG)?;
                let capacity = max_total.min(port_max_total);
                if capacity < needed {
                    return Err(STATUS_BUFFER_TOO_SMALL);
                }
                let hdr = build_port_message_header(msg, needed)?;
                *out = (hdr, msg.payload.clone());
                Ok(())
            }
        }
    }
}

fn build_port_message_header(msg: &KernelMessage, needed: usize) -> Result<PORT_MESSAGE, NTSTATUS> {
    Ok(PORT_MESSAGE {
        DataLength: u16::try_from(msg.payload.len()).map_err(|_| STATUS_PORT_MESSAGE_TOO_LONG)?,
        TotalLength: u16::try_from(needed).map_err(|_| STATUS_PORT_MESSAGE_TOO_LONG)?,
        Type: msg.msg_type,
        DataInfoOffset: msg.data_info_offset,
        ClientId: CLIENT_ID {
            UniqueProcess: core::ptr::with_exposed_provenance_mut(msg.client_pid),
            UniqueThread: core::ptr::with_exposed_provenance_mut(msg.client_tid),
        },
        MessageId: msg.id.0,
        _pad: 0,
        ClientViewSizeOrCallbackId: msg.callback_id,
    })
}

/// Write a `PORT_MESSAGE` + payload into caller memory, bounded by optional
/// `buf_len` when supplied or `port_max_total` when omitted.
pub(super) fn write_port_message(
    dst: UserMsgOut<'_>,
    buf_len: UserInOut<'_, usize>,
    port_max_total: usize,
    msg: &KernelMessage,
) -> Result<(), NTSTATUS> {
    let needed = size_of::<PORT_MESSAGE>()
        .checked_add(msg.payload.len())
        .ok_or(STATUS_PORT_MESSAGE_TOO_LONG)?;
    let (avail_opt, buf_len_out) = buf_len.read_opt_for_write()?;
    let capacity = avail_opt.unwrap_or(port_max_total);
    if capacity < needed {
        if avail_opt.is_some() {
            let _ = buf_len_out.write(needed);
        }
        return Err(STATUS_BUFFER_TOO_SMALL);
    }
    let hdr = build_port_message_header(msg, needed)?;
    dst.write_message(capacity, hdr, &msg.payload)?;
    if avail_opt.is_some() {
        buf_len_out.write(needed)?;
    }
    Ok(())
}

/// Wait until a message arrives in `port_obj`'s inbox (or `timeout` expires).
pub(super) fn wait_for_inbox_message(
    rq: &Requestor<'_>,
    port_obj: &ObRef<AlpcPort>,
    port_id: PortId,
    timeout: Option<i64>,
    alertable: bool,
) -> Result<KernelMessage, NTSTATUS> {
    let deadline = timeout.map(|due| {
        if due == 0 {
            0
        } else {
            nk_ke::wait::deadline(due, crate::ke::time::system_time())
        }
    });
    loop {
        {
            let mut st = STATE.lock();
            match st.engine.try_receive(port_id) {
                Ok(Some(msg)) => {
                    let keep_signaled =
                        st.engine.has_messages(port_id) || st.engine.is_disconnected(port_id);
                    drop(st);
                    if !keep_signaled {
                        port_obj.clear_ready();
                        // Recheck to prevent lost wakeup between drop and clear.
                        let rd = STATE.read();
                        if rd.engine.has_messages(port_id) || rd.engine.is_disconnected(port_id) {
                            drop(rd);
                            port_obj.signal_ready();
                        }
                    }
                    return Ok(msg);
                }
                Ok(None) => {
                    drop(st);
                    if timeout == Some(0) {
                        return Err(STATUS_TIMEOUT);
                    }
                    // Clear `ready` before blocking so a stale signal (left by a
                    // concurrent receiver draining the inbox or a peer disconnect
                    // transition) cannot cause `wait_as` to return immediately in
                    // a 100% CPU busy-spin loop.
                    port_obj.clear_ready();
                    let rd = STATE.read();
                    if rd.engine.has_messages(port_id) || rd.engine.is_disconnected(port_id) {
                        drop(rd);
                        port_obj.signal_ready();
                        continue;
                    }
                }
                Err(e) => return Err(alpc_err(e)),
            }
        }
        let wst = port_obj.wait_ready(deadline, alertable, rq.raw_mode());
        if wst != STATUS_SUCCESS {
            return Err(wst);
        }
    }
}

/// Shared send/wait/receive core operating directly on a live referenced port
/// (`port_obj`, `port_id`). Used by `NtAlpcSendWaitReceivePort`, legacy
/// `NtReplyWaitReceivePortEx`, `LpcRequestPort`, and `LpcSendWaitReceivePort`
/// (without temporary kernel handle round-trips).
/// Kernel-internal send/reply + receive on a kernel-owned ALPC/LPC server port
/// (used by `\PowerPort` and `\SeRmCommandPort`).
pub(crate) fn send_wait_receive_kernel(
    rq: &Requestor<'_>,
    port_handle: Handle,
    flags: u32,
    send: Option<(PORT_MESSAGE, Vec<u8>)>,
    max_recv_total: usize,
) -> Result<(PORT_MESSAGE, Vec<u8>), NTSTATUS> {
    let (port_obj, port_id) = ref_port(rq, port_handle)?;
    let mut recv_out = (
        PORT_MESSAGE {
            DataLength: 0,
            TotalLength: 0,
            Type: 0,
            DataInfoOffset: 0,
            ClientId: CLIENT_ID {
                UniqueProcess: core::ptr::null_mut(),
                UniqueThread: core::ptr::null_mut(),
            },
            MessageId: 0,
            _pad: 0,
            ClientViewSizeOrCallbackId: 0,
        },
        Vec::new(),
    );
    let _ = send_wait_receive_core(
        rq,
        &port_obj,
        port_id,
        flags,
        SendMsg::Owned(send),
        UserInOut::null(rq),
        RecvTarget::Kernel {
            out: &mut recv_out,
            max_total: max_recv_total,
        },
        UserInOut::null(rq),
        UserIn::null(rq),
        UserOut::null(rq),
    )?;
    Ok(recv_out)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn send_wait_receive_core<'s>(
    rq: &'s Requestor<'s>,
    port_obj: &ObRef<AlpcPort>,
    port_id: PortId,
    flags: u32,
    send_message: SendMsg<'s>,
    send_message_attributes: UserInOut<'s, ALPC_MESSAGE_ATTRIBUTES>,
    receive_message: RecvTarget<'s>,
    receive_message_attributes: UserInOut<'s, ALPC_MESSAGE_ATTRIBUTES>,
    timeout: UserIn<'s, i64>,
    port_context_out: UserOut<'s, *mut c_void>,
) -> Result<NTSTATUS, NTSTATUS> {
    let timeout_val = timeout.read_opt()?;
    let alertable = (flags & ALPC_MSGFLG_WAIT_ALERTABLE) != 0;
    let (pid, tid) = current_ids();

    // Track whether we sent a synchronous request whose reply we should wait on.
    let mut sync_wait: Option<(MessageId, Arc<WaiterEvent>)> = None;

    if !send_message.is_null() {
        let (hdr, payload, mut send_out) = send_message.capture()?;
        let send_total = size_of::<PORT_MESSAGE>()
            .checked_add(payload.len())
            .ok_or(STATUS_PORT_MESSAGE_TOO_LONG)?;
        if send_total > port_max_message_total(port_id) {
            return Err(STATUS_PORT_MESSAGE_TOO_LONG);
        }
        let CapturedSendAttrs {
            view: view_tx,
            handle: handle_tx,
            extra_handles: extra_handles_tx,
            msg_ctx,
            sec_override,
        } = capture_send_attrs(rq, port_id, send_message_attributes)?;

        let low_type = hdr.Type & 0xFF;
        let is_release_delivered = hdr.MessageId != 0
            && (flags & ALPC_MSGFLG_REPLY_MESSAGE) == 0
            && (low_type == LPC_REPLY || (flags & ALPC_MSGFLG_RELEASE_MESSAGE) != 0)
            && view_tx.is_none()
            && handle_tx.is_none()
            && extra_handles_tx.is_empty()
            && release_delivered_reply(port_id, hdr.MessageId);
        let explicit_reply = low_type == LPC_REPLY || (flags & ALPC_MSGFLG_REPLY_MESSAGE) != 0;
        let is_reply = !is_release_delivered
            && (explicit_reply
                || (hdr.MessageId != 0
                    && STATE
                        .read()
                        .engine
                        .is_pending_reply(port_id, MessageId(hdr.MessageId))));

        if is_release_delivered {
            // Receiver is disposing of a delivered non-reply-expecting message.
        } else if is_reply {
            let reply_sender = capture_current_sender();
            let eff_imp = reply_sender.effective_level;
            let mut sender_slot = Some(reply_sender);
            let reply_res = {
                let mut st = STATE.lock();
                match st.engine.send_reply(
                    port_id,
                    MessageId(hdr.MessageId),
                    pid,
                    tid,
                    payload,
                    view_tx,
                    handle_tx,
                    eff_imp,
                    &mut sender_slot,
                ) {
                    Ok(wake) => {
                        st.engine.set_message_extra_handles(
                            wake.port,
                            MessageId(hdr.MessageId),
                            extra_handles_tx,
                        );
                        Ok(ReadyWake::prepare(&st, wake))
                    }
                    Err(e) => Err((e, extra_handles_tx)),
                }
            };
            drop(sender_slot);
            let ready_wake = match reply_res {
                Ok(rw) => rw,
                Err((e, unused_extra)) => {
                    remove_delivered_sender_if_owned(port_id, hdr.MessageId);
                    if let Some(ht) = handle_tx {
                        release_handle_transfer(ht);
                    }
                    release_handle_transfers(unused_extra);
                    return Err(alpc_err(e));
                }
            };
            remove_delivered_sender(hdr.MessageId);
            ready_wake.fire();
        } else {
            let is_sync = !receive_message.is_null()
                && ((flags & ALPC_MSGFLG_SYNC_REQUEST) != 0
                    || low_type == 0
                    || low_type == LPC_REQUEST);
            let port_has_iocp =
                receive_message.is_null() && STATE.read().engine.port_has_iocp(port_id);
            let is_async_req = receive_message.is_null()
                && (low_type == LPC_REQUEST
                    || (low_type == 0
                        && (msg_ctx != 0
                            || hdr.ClientViewSizeOrCallbackId != 0
                            || (hdr.Type & 0x2000) != 0
                            || port_has_iocp)));
            let expects_reply = is_sync || is_async_req;
            let waiter = is_sync.then(WaiterEvent::new);
            let mut waiter_slot = waiter.clone();
            let mut sender_snap = capture_current_sender();
            let caller_eff_level = sender_snap.effective_level;
            // Enforce impersonation ceiling:
            // - A `SecCtx` already clamped its level at creation time against
            //   its creator's effective level;
            // - An inline QoS override is clamped against `caller_eff_level`;
            // - Otherwise `caller_eff_level` caps the port's configured level.
            let (max_imp, imp_override) = if let Some((sec_tok, imp, from_ctx)) = sec_override {
                if let Some(t) = sec_tok {
                    sender_snap.token = Some(t);
                }
                let clamped = if from_ctx {
                    imp.min(3)
                } else {
                    imp.min(3).min(caller_eff_level)
                };
                (clamped, Some(clamped))
            } else {
                (caller_eff_level, None)
            };
            let mut sender_slot = Some(sender_snap);

            let send_res = {
                let mut st = STATE.lock();
                let res = if !rq.is_user() {
                    st.engine.send_message_kernel(
                        port_id,
                        hdr.Type,
                        hdr.DataInfoOffset,
                        pid,
                        tid,
                        msg_ctx,
                        payload,
                        view_tx,
                        handle_tx,
                        expects_reply,
                        &mut waiter_slot,
                        max_imp,
                        &mut sender_slot,
                    )
                } else {
                    st.engine.send_message(
                        port_id,
                        hdr.Type,
                        hdr.DataInfoOffset,
                        pid,
                        tid,
                        msg_ctx,
                        payload,
                        view_tx,
                        handle_tx,
                        expects_reply,
                        &mut waiter_slot,
                        max_imp,
                        &mut sender_slot,
                    )
                };
                match res {
                    Ok((mid, wake)) => {
                        st.engine
                            .set_message_extra_handles(wake.port, mid, extra_handles_tx);
                        if let (Some(dp), Some(imp)) = (wake.port, imp_override) {
                            st.engine.set_message_impersonation(dp, mid, imp);
                        }
                        if is_async_req && hdr.ClientViewSizeOrCallbackId != 0 {
                            st.engine
                                .set_pending_callback_id(mid, hdr.ClientViewSizeOrCallbackId);
                        }
                        let rw = ReadyWake::prepare(&st, wake);
                        Ok((mid, rw))
                    }
                    Err(e) => Err((e, extra_handles_tx)),
                }
            };
            drop(sender_slot);
            drop(waiter_slot);
            let (msg_id, ready_wake) = match send_res {
                Ok(pair) => pair,
                Err((e, unused_extra)) => {
                    if let Some(ht) = handle_tx {
                        release_handle_transfer(ht);
                    }
                    release_handle_transfers(unused_extra);
                    return Err(alpc_err(e));
                }
            };
            // Echo the kernel-assigned `MessageId` back into `send_message`
            // (matching Windows `AlpcpSendMessage`, needed for async RPC tracking).
            if expects_reply && let Some(ref mut out_buf) = send_out {
                let _ = out_buf.write_message_id(msg_id.0);
            }
            ready_wake.fire();
            if let Some(w) = waiter {
                sync_wait = Some((msg_id, w));
            }
        }
    }

    if receive_message.is_null() {
        return Ok(STATUS_SUCCESS);
    }

    // Receive path: either wait for our synchronous reply, or dequeue the next
    // message from `port_id`'s inbox.
    let (mut delivered, from_inbox) = if let Some((msg_id, waiter)) = sync_wait {
        let wst = waiter.wait_until(timeout_val, alertable, rq.raw_mode());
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
            if let Some(KernelReplyOutcome::Replied(m)) = outcome {
                if let Some(ht) = m.handle {
                    release_handle_transfer(ht);
                }
                release_handle_transfers(m.extra_handles);
                drop(m.sender);
            }
            remove_delivered_sender(msg_id.0);
            return Err(if wst != STATUS_SUCCESS {
                wst
            } else {
                STATUS_PORT_DISCONNECTED
            });
        }
        match outcome {
            Some(KernelReplyOutcome::Replied(msg)) => (msg, false),
            Some(KernelReplyOutcome::Canceled) => return Err(STATUS_CANCELLED),
            Some(KernelReplyOutcome::Disconnected) | Some(_) => {
                return Err(STATUS_PORT_DISCONNECTED);
            }
            None => {
                return Err(if wst != STATUS_SUCCESS {
                    wst
                } else {
                    STATUS_PORT_DISCONNECTED
                });
            }
        }
    } else {
        (
            wait_for_inbox_message(rq, port_obj, port_id, timeout_val, alertable)?,
            true,
        )
    };

    let port_max_total = port_max_message_total(port_id);
    if let Err(st) = receive_message.write(port_max_total, &delivered) {
        if st == STATUS_BUFFER_TOO_SMALL && from_inbox {
            // Preserve the inbox message intact so the caller can retry with
            // the required `*buffer_length`.
            let requeued = STATE.lock().engine.requeue_front(port_id, delivered);
            match requeued {
                None => {
                    port_obj.signal_ready();
                    return Err(st);
                }
                Some(returned) => {
                    delivered = returned;
                }
            }
        }
        if let Some(ht) = delivered.handle {
            release_handle_transfer(ht);
        }
        release_handle_transfers(delivered.extra_handles);
        drop(delivered.sender);
        return Err(st);
    }
    let cap = delivered.sender.take();
    record_delivered_sender(
        port_id,
        delivered.id.0,
        delivered.client_pid,
        delivered.client_tid,
        delivered.impersonation_level,
        if from_inbox {
            delivered.expects_reply
        } else {
            false
        },
        cap,
    );
    write_recv_attrs(rq, port_id, receive_message_attributes, &delivered)?;
    let _ = port_context_out.write_opt(core::ptr::with_exposed_provenance_mut(
        delivered.port_context,
    ));
    Ok(STATUS_SUCCESS)
}

/// `NtAlpcSendWaitReceivePort` (8 args, 4 stack): send an optional message
/// (new request, datagram, or reply to a pending request) and/or receive the
/// reply or next incoming message on `port_handle`.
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
) -> Result<NTSTATUS, NTSTATUS> {
    let (port_obj, port_id) = ref_port(rq, port_handle)?;
    send_wait_receive_core(
        rq,
        &port_obj,
        port_id,
        flags,
        SendMsg::InOut(send_message),
        send_message_attributes,
        RecvTarget::User(receive_message, buffer_length),
        receive_message_attributes,
        timeout,
        UserOut::null(rq),
    )
}

/// `NtAlpcCancelMessage`: cancel a pending message named in `message_context`.
pub(crate) fn alpc_cancel_message(
    rq: &Requestor<'_>,
    port_handle: Handle,
    _flags: u32,
    message_context: UserInOut<'_, ALPC_CONTEXT_ATTR>,
) -> Result<NTSTATUS, NTSTATUS> {
    let Ok((_port_obj, port_id)) = ref_port(rq, port_handle) else {
        return Err(STATUS_INVALID_PORT_HANDLE);
    };
    if message_context.is_null() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let ctx = message_context.read()?;
    let (rw, dropped_handles, dropped_senders) = {
        let mut st = STATE.lock();
        match st.engine.cancel_message(port_id, MessageId(ctx.MessageId)) {
            Ok((w, handles, senders)) => (ReadyWake::prepare(&st, w), handles, senders),
            Err(e) => return Err(alpc_err(e)),
        }
    };
    drop(dropped_senders);
    remove_delivered_sender(ctx.MessageId);
    release_handle_transfers(dropped_handles);
    rw.fire();
    Ok(STATUS_SUCCESS)
}

/// `NtAlpcQueryInformationMessage` (6 args, 2 stack).
pub(crate) fn alpc_query_information_message(
    rq: &Requestor<'_>,
    port_handle: Handle,
    port_message: UserIn<'_, PORT_MESSAGE>,
    message_information_class: u32,
    message_information: UserInOutBuf<'_>,
    length: u32,
    return_length: UserOut<'_, u32>,
) -> Result<NTSTATUS, NTSTATUS> {
    let Ok((_obj, port_id)) = ref_port(rq, port_handle) else {
        return Err(STATUS_INVALID_PORT_HANDLE);
    };
    if port_message.is_null() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let hdr = port_message.read()?;
    let Some(sender) = lookup_delivered_sender(port_id, hdr.MessageId) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    match message_information_class {
        ALPC_MESSAGE_TOKEN_MODIFIED_ID_INFORMATION => {
            let needed = 8u32;
            let _ = return_length.write_opt(needed);
            if length < needed || message_information.is_null() {
                return Err(STATUS_BUFFER_TOO_SMALL);
            }
            message_information.into_out().write(1u64)?;
            Ok(STATUS_SUCCESS)
        }
        ALPC_MESSAGE_SID_INFORMATION => {
            // Return the authenticated sender's actual user SID.
            let Some(tok_ref) = sender.sender_token else {
                return Err(STATUS_NO_TOKEN);
            };
            // SAFETY: `tok_ref` holds a live reference to the sender's `TOKEN_TYPE`.
            let sid = unsafe { &*tok_ref.body().cast::<crate::se::token::TokenBody>() }
                .token()
                .user
                .sid
                .clone();
            let sid_len = u32::try_from(sid.len()).unwrap_or(u32::MAX);
            let _ = return_length.write_opt(sid_len);
            if (length as usize) < sid.len() || message_information.is_null() {
                return Err(STATUS_BUFFER_TOO_SMALL);
            }
            message_information.into_out().copy_from_slice(&sid)?;
            Ok(STATUS_SUCCESS)
        }
        ALPC_MESSAGE_HANDLE_INFORMATION => {
            let needed = u32::try_from(size_of::<ALPC_MESSAGE_HANDLE_INFO>()).unwrap_or(u32::MAX);
            let _ = return_length.write_opt(needed);
            if length < needed || message_information.is_null() {
                return Err(STATUS_BUFFER_TOO_SMALL);
            }
            let (mut req, mut out) =
                message_information.read_for_write::<ALPC_MESSAGE_HANDLE_INFO>()?;
            let Some(&dh) = sender.handles.get(req.Index as usize) else {
                return Err(STATUS_NO_MORE_ENTRIES);
            };
            req.Flags = 0;
            req.Handle = u32::try_from(dh.handle).map_err(|_| STATUS_INVALID_HANDLE)?;
            req.ObjectType = dh.object_type;
            req.GrantedAccess = dh.granted_access;
            out.write(req)?;
            Ok(STATUS_SUCCESS)
        }
        _ => Err(STATUS_INVALID_INFO_CLASS),
    }
}

/// `NtAlpcImpersonateClientOfPort`: impersonate the sender of `message`,
/// respecting both the sender's clamped impersonation level and the server's
/// `SeImpersonatePrivilege` / `SeTokenCanImpersonate` cap.
pub(crate) fn alpc_impersonate_client_of_port(
    rq: &Requestor<'_>,
    port_handle: Handle,
    message: UserIn<'_, PORT_MESSAGE>,
    _flags: u32,
) -> Result<NTSTATUS, NTSTATUS> {
    let Ok((_obj, port_id)) = ref_port(rq, port_handle) else {
        return Err(STATUS_INVALID_PORT_HANDLE);
    };
    if message.is_null() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let hdr = message.read()?;
    let Some(sender) = lookup_delivered_sender(port_id, hdr.MessageId) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    if sender.impersonation_level == 0 {
        // `SecurityAnonymous`: impersonate the anonymous token while honoring
        // caller `PreviousMode` (refusing restricted user-mode processes).
        return crate::se::impersonate::impersonate_anonymous_token(
            rq,
            nk_ntabi::ob::Handle::CURRENT_THREAD,
        );
    }
    let Some(tok_ref) = sender.sender_token else {
        return Err(STATUS_NO_TOKEN);
    };
    let requested = sender
        .impersonation_level
        .min(nk_alpc::SECURITY_IMPERSONATION);
    let cur_thread = crate::ke::thread::current();
    // SAFETY: `cur_thread` and `tok_ref` are live; enforces `SeImpersonatePrivilege`
    // / `SeTokenCanImpersonate` downgrade to `SecurityIdentification` for
    // unprivileged servers.
    let level = unsafe {
        crate::se::impersonate::cap_impersonation_level(
            cur_thread,
            tok_ref.body().cast(),
            requested,
            rq.raw_mode(),
        )
    };
    // SAFETY: current thread and send-time snapshotted `tok_ref` are live;
    // `PsImpersonateClient` takes its own reference. Pass
    // `copy_on_open = 1` so `NtOpenThreadToken` duplicates a captured primary
    // token into a `TokenType::Impersonation` token (required by `NtAccessCheck`).
    let st = unsafe {
        crate::se::impersonate::PsImpersonateClient(
            cur_thread.cast(),
            tok_ref.body().cast(),
            1,
            0,
            level,
        )
    };
    if st == STATUS_SUCCESS {
        Ok(st)
    } else {
        Err(st)
    }
}

/// `NtAlpcImpersonateClientContainerOfPort`: impersonate the client container
/// (delegates to client impersonation in NK's single host silo).
pub(crate) fn alpc_impersonate_client_container_of_port(
    rq: &Requestor<'_>,
    port_handle: Handle,
    message: UserIn<'_, PORT_MESSAGE>,
    flags: u32,
) -> Result<NTSTATUS, NTSTATUS> {
    alpc_impersonate_client_of_port(rq, port_handle, message, flags)
}

/// `NtAlpcOpenSenderProcess` (6 args, 2 stack): open a handle to the process
/// that sent `port_message`.
pub(crate) fn alpc_open_sender_process(
    rq: &Requestor<'_>,
    process_handle: UserOut<'_, Handle>,
    port_handle: Handle,
    port_message: UserIn<'_, PORT_MESSAGE>,
    _flags: u32,
    desired_access: u32,
    _object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
) -> Result<NTSTATUS, NTSTATUS> {
    let Ok((_obj, port_id)) = ref_port(rq, port_handle) else {
        return Err(STATUS_INVALID_PORT_HANDLE);
    };
    if port_message.is_null() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let hdr = port_message.read()?;
    let Some(sender) = lookup_delivered_sender(port_id, hdr.MessageId) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    let Some(held) = sender.sender_process else {
        return Err(STATUS_INVALID_CID);
    };
    // SAFETY: `held` keeps the send-time snapshotted `EPROCESS` alive.
    let granted =
        unsafe { ps::check_process_or_thread_access(held.body(), desired_access, rq.raw_mode()) }?;
    let kernel_handle = !rq.is_user();
    // SAFETY: `held` keeps `EPROCESS` alive.
    let h = unsafe {
        handle::open_with(
            held.body(),
            granted,
            Attributes {
                inherit: false,
                protect_from_close: false,
            },
            kernel_handle,
        )
    }?;
    if let Err(st) = process_handle.write(Handle::from_u64(h)) {
        let _ = handle::close_for(h, rq.handle_mode());
        return Err(st);
    }
    Ok(STATUS_SUCCESS)
}

/// `NtAlpcOpenSenderThread` (6 args, 2 stack): open a handle to the thread
/// that sent `port_message`.
pub(crate) fn alpc_open_sender_thread(
    rq: &Requestor<'_>,
    thread_handle: UserOut<'_, Handle>,
    port_handle: Handle,
    port_message: UserIn<'_, PORT_MESSAGE>,
    _flags: u32,
    desired_access: u32,
    _object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
) -> Result<NTSTATUS, NTSTATUS> {
    let Ok((_obj, port_id)) = ref_port(rq, port_handle) else {
        return Err(STATUS_INVALID_PORT_HANDLE);
    };
    if port_message.is_null() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let hdr = port_message.read()?;
    let Some(sender) = lookup_delivered_sender(port_id, hdr.MessageId) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    let Some(held) = sender.sender_thread else {
        return Err(STATUS_INVALID_CID);
    };
    // SAFETY: `held` keeps the send-time snapshotted `ETHREAD` alive; includes
    // `SeDebugPrivilege` bypass matching `NtAlpcOpenSenderProcess`.
    let granted =
        unsafe { ps::check_process_or_thread_access(held.body(), desired_access, rq.raw_mode()) }?;
    let kernel_handle = !rq.is_user();
    // SAFETY: `held` keeps `ETHREAD` alive.
    let h = unsafe {
        handle::open_with(
            held.body(),
            granted,
            Attributes {
                inherit: false,
                protect_from_close: false,
            },
            kernel_handle,
        )
    }?;
    if let Err(st) = thread_handle.write(Handle::from_u64(h)) {
        let _ = handle::close_for(h, rq.handle_mode());
        return Err(st);
    }
    Ok(STATUS_SUCCESS)
}
