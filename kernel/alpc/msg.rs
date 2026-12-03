//! ALPC message transfer, cancellation, message queries, and client
//! impersonation / sender-handle opening.

use super::attr::{CapturedSendAttrs, capture_send_attrs, write_recv_attrs};
use super::{
    AlpcPort, KernelMessage, KernelReplyOutcome, MAX_INLINE_MSG, ReadyWake, STATE, SendRef,
    WaiterEvent, alpc_err, capture_current_sender, current_ids, lookup_delivered_sender,
    record_delivered_sender, ref_port, release_delivered_reply, release_handle_transfer,
    release_handle_transfers, remove_delivered_sender, remove_delivered_sender_if_owned,
};
use crate::ke::wait;
use crate::ob::handle;
use crate::ob::object::ObRef;
use crate::ps;
use crate::svc::capture;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::size_of;
use nk_alpc::{MessageId, PortId};
use nk_ntabi::alpc::*;
use nk_ntabi::ke::DISPATCHER_HEADER;
use nk_ntabi::ob::{Handle, OBJECT_ATTRIBUTES};
use nk_ntabi::status::*;
use nk_ntabi::user::CLIENT_ID;
use nk_ob::handles::Attributes;

/// Capture an incoming `PORT_MESSAGE` + payload bytes from caller memory.
///
/// # Safety
/// `msg_ptr` satisfies `mode` (`PreviousMode`).
pub(super) unsafe fn capture_port_message(
    msg_ptr: *const PORT_MESSAGE,
    mode: i8,
) -> Result<(PORT_MESSAGE, Vec<u8>), NTSTATUS> {
    // SAFETY: per the contract.
    let hdr = unsafe { capture::read(msg_ptr, mode) }?;
    let data_len = usize::from(hdr.DataLength);
    let total_len = usize::from(hdr.TotalLength);
    if total_len < size_of::<PORT_MESSAGE>() || data_len > MAX_INLINE_MSG {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let payload = if data_len > 0 {
        // SAFETY: payload immediately follows `PORT_MESSAGE`.
        let payload_ptr = unsafe { msg_ptr.cast::<u8>().add(size_of::<PORT_MESSAGE>()) };
        // SAFETY: per the contract.
        unsafe { capture::capture_bytes(payload_ptr, data_len, mode) }?
    } else {
        Vec::new()
    };
    Ok((hdr, payload))
}

/// Write a `PORT_MESSAGE` + payload into caller memory (checking optional
/// `buffer_length` in/out parameter).
///
/// # Safety
/// `dst` and `buf_len_ptr` satisfy `mode`.
pub(super) unsafe fn write_port_message(
    dst: *mut PORT_MESSAGE,
    buf_len_ptr: *mut usize,
    msg: &KernelMessage,
    mode: i8,
) -> Result<(), NTSTATUS> {
    let needed = size_of::<PORT_MESSAGE>() + msg.payload.len();
    if !buf_len_ptr.is_null() {
        // SAFETY: per the contract.
        let avail = unsafe { capture::read(buf_len_ptr, mode) }?;
        if avail < needed {
            // SAFETY: report required size to caller.
            let _ = unsafe { capture::write(buf_len_ptr, needed, mode) };
            return Err(STATUS_BUFFER_TOO_SMALL);
        }
    }
    let hdr = PORT_MESSAGE {
        DataLength: msg.payload.len() as u16,
        TotalLength: needed as u16,
        Type: msg.msg_type,
        DataInfoOffset: msg.data_info_offset,
        ClientId: CLIENT_ID {
            UniqueProcess: core::ptr::with_exposed_provenance_mut(msg.client_pid),
            UniqueThread: core::ptr::with_exposed_provenance_mut(msg.client_tid),
        },
        MessageId: msg.id.0,
        _pad: 0,
        ClientViewSizeOrCallbackId: msg.callback_id,
    };
    // SAFETY: per the contract.
    unsafe { capture::write(dst, hdr, mode) }?;
    if !msg.payload.is_empty() {
        // SAFETY: payload follows `PORT_MESSAGE`.
        let payload_dst = unsafe { dst.cast::<u8>().add(size_of::<PORT_MESSAGE>()) };
        // SAFETY: per the contract.
        unsafe { capture::copy_to_caller(payload_dst, &msg.payload, mode) }?;
    }
    if !buf_len_ptr.is_null() {
        // SAFETY: per the contract.
        unsafe { capture::write(buf_len_ptr, needed, mode) }?;
    }
    Ok(())
}

/// Wait until a message arrives in `port_obj`'s inbox (or `timeout` expires).
pub(super) fn wait_for_inbox_message(
    port_obj: &ObRef<AlpcPort>,
    port_id: PortId,
    timeout: Option<i64>,
    alertable: bool,
    mode: i8,
) -> Result<KernelMessage, NTSTATUS> {
    let p = port_obj.as_ptr();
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
                        // SAFETY: `port_obj` keeps `AlpcPort` alive.
                        unsafe { wait::KeClearEvent(&raw mut (*p).ready) };
                        // Recheck to prevent lost wakeup between drop and clear.
                        let rd = STATE.read();
                        if rd.engine.has_messages(port_id) || rd.engine.is_disconnected(port_id) {
                            drop(rd);
                            // SAFETY: `port_obj` keeps `AlpcPort` alive.
                            unsafe { wait::KeSetEvent(&raw mut (*p).ready, 0, 0) };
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
                    // SAFETY: `port_obj` keeps `AlpcPort` alive.
                    unsafe { wait::KeClearEvent(&raw mut (*p).ready) };
                    let rd = STATE.read();
                    if rd.engine.has_messages(port_id) || rd.engine.is_disconnected(port_id) {
                        drop(rd);
                        // SAFETY: `port_obj` keeps `AlpcPort` alive.
                        unsafe { wait::KeSetEvent(&raw mut (*p).ready, 0, 0) };
                        continue;
                    }
                }
                Err(e) => return Err(alpc_err(e)),
            }
        }
        // SAFETY: `port_obj` keeps `AlpcPort.ready` alive across wait.
        let wst = unsafe {
            wait::wait_as(
                Some((&raw mut (*p).ready).cast::<DISPATCHER_HEADER>()),
                deadline,
                mode,
                alertable,
            ) as NTSTATUS
        };
        if wst != STATUS_SUCCESS {
            return Err(wst);
        }
    }
}

/// Shared send/wait/receive core operating directly on a live referenced port
/// (`port_obj`, `port_id`). Used by `NtAlpcSendWaitReceivePort`, legacy
/// `NtReplyWaitReceivePortEx`, `LpcRequestPort`, and `LpcSendWaitReceivePort`
/// (without temporary kernel handle round-trips).
///
/// # Safety
/// Pointer parameters must satisfy `mode`.
#[allow(clippy::too_many_arguments)]
pub(super) unsafe fn send_wait_receive_core(
    port_obj: &ObRef<AlpcPort>,
    port_id: PortId,
    flags: u32,
    send_message: *const PORT_MESSAGE,
    send_message_attributes: *mut ALPC_MESSAGE_ATTRIBUTES,
    receive_message: *mut PORT_MESSAGE,
    buffer_length: *mut usize,
    receive_message_attributes: *mut ALPC_MESSAGE_ATTRIBUTES,
    timeout: *const i64,
    port_context_out: *mut *mut c_void,
    mode: i8,
) -> NTSTATUS {
    let timeout_val = if timeout.is_null() {
        None
    } else {
        // SAFETY: per the contract.
        match unsafe { capture::read(timeout, mode) } {
            Ok(v) => Some(v),
            Err(st) => return st,
        }
    };
    let alertable = (flags & ALPC_MSGFLG_WAIT_ALERTABLE) != 0;
    let (pid, tid) = current_ids();

    // Track whether we sent a synchronous request whose reply we should wait on.
    let mut sync_wait: Option<(MessageId, Arc<WaiterEvent>)> = None;

    if !send_message.is_null() {
        // SAFETY: per the contract.
        let (hdr, payload) = match unsafe { capture_port_message(send_message, mode) } {
            Ok(r) => r,
            Err(st) => return st,
        };
        // SAFETY: per the contract.
        let CapturedSendAttrs {
            view: view_tx,
            handle: handle_tx,
            extra_handles: extra_handles_tx,
            msg_ctx,
            sec_override,
        } = match unsafe { capture_send_attrs(port_id, send_message_attributes, mode) } {
            Ok(a) => a,
            Err(st) => return st,
        };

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
                    return alpc_err(e);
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
            // Enforce impersonation ceiling (`SEC-1`):
            // - A `SecCtx` already clamped its level at creation time against
            //   its creator's effective level;
            // - An inline QoS override is clamped against `caller_eff_level`;
            // - Otherwise `caller_eff_level` caps the port's configured level.
            let (max_imp, imp_override) = if let Some((sec_tok, imp, from_ctx)) = sec_override {
                if let Some(t) = sec_tok {
                    sender_snap.token = Some(SendRef::from_obref(t));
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
                let res = if mode == nk_ntabi::io::KERNEL_MODE {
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
                    return alpc_err(e);
                }
            };
            // Echo the kernel-assigned `MessageId` back into `send_message`
            // (matching Windows `AlpcpSendMessage`, needed for async RPC tracking).
            if expects_reply {
                let msg_id_ptr = send_message
                    .cast::<u8>()
                    .wrapping_add(core::mem::offset_of!(PORT_MESSAGE, MessageId))
                    .cast::<u32>()
                    .cast_mut();
                // SAFETY: fault-protected write; ignore if caller passed read-only buffer.
                let _ = unsafe { capture::write(msg_id_ptr, msg_id.0, mode) };
            }
            ready_wake.fire();
            if let Some(w) = waiter {
                sync_wait = Some((msg_id, w));
            }
        }
    }

    if receive_message.is_null() {
        return STATUS_SUCCESS;
    }

    // Receive path: either wait for our synchronous reply, or dequeue the next
    // message from `port_id`'s inbox.
    let (mut delivered, from_inbox) = if let Some((msg_id, waiter)) = sync_wait {
        let wst = waiter.wait_until(timeout_val, alertable, mode);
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
            return if wst != STATUS_SUCCESS {
                wst
            } else {
                STATUS_PORT_DISCONNECTED
            };
        }
        match outcome {
            Some(KernelReplyOutcome::Replied(msg)) => (msg, false),
            Some(KernelReplyOutcome::Canceled) => return STATUS_CANCELLED,
            Some(KernelReplyOutcome::Disconnected) | Some(_) => return STATUS_PORT_DISCONNECTED,
            None => {
                return if wst != STATUS_SUCCESS {
                    wst
                } else {
                    STATUS_PORT_DISCONNECTED
                };
            }
        }
    } else {
        match wait_for_inbox_message(port_obj, port_id, timeout_val, alertable, mode) {
            Ok(msg) => (msg, true),
            Err(st) => return st,
        }
    };

    // SAFETY: per the contract.
    if let Err(st) = unsafe { write_port_message(receive_message, buffer_length, &delivered, mode) }
    {
        if st == STATUS_BUFFER_TOO_SMALL && from_inbox {
            // Preserve the inbox message intact so the caller can retry with
            // the required `*buffer_length` (`ALPC-3`).
            let requeued = STATE.lock().engine.requeue_front(port_id, delivered);
            match requeued {
                None => {
                    let p = port_obj.as_ptr();
                    // SAFETY: `port_obj` keeps `AlpcPort.ready` alive.
                    unsafe { wait::KeSetEvent(&raw mut (*p).ready, 0, 0) };
                    return st;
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
        return st;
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
    // SAFETY: per the contract.
    let attrs_res =
        unsafe { write_recv_attrs(port_id, receive_message_attributes, &delivered, mode) };
    if let Err(st) = attrs_res {
        return st;
    }
    if !port_context_out.is_null() {
        // SAFETY: per the contract.
        let _ = unsafe {
            capture::write(
                port_context_out,
                core::ptr::with_exposed_provenance_mut(delivered.port_context),
                mode,
            )
        };
    }
    STATUS_SUCCESS
}

/// `NtAlpcSendWaitReceivePort` (8 args, 4 stack): send an optional message
/// (new request, datagram, or reply to a pending request) and/or receive the
/// reply or next incoming message on `port_handle`.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtAlpcSendWaitReceivePort(
    port_handle: Handle,
    flags: u32,
    send_message: *const PORT_MESSAGE,
    send_message_attributes: *mut ALPC_MESSAGE_ATTRIBUTES,
    receive_message: *mut PORT_MESSAGE,
    buffer_length: *mut usize,
    receive_message_attributes: *mut ALPC_MESSAGE_ATTRIBUTES,
    timeout: *const i64,
) -> NTSTATUS {
    let mode = capture::mode();
    let (port_obj, port_id) = match ref_port(port_handle, mode) {
        Ok(r) => r,
        Err(st) => return st,
    };
    // SAFETY: per the contract.
    unsafe {
        send_wait_receive_core(
            &port_obj,
            port_id,
            flags,
            send_message,
            send_message_attributes,
            receive_message,
            buffer_length,
            receive_message_attributes,
            timeout,
            core::ptr::null_mut(),
            mode,
        )
    }
}

/// `NtAlpcCancelMessage`: cancel a pending message named in `message_context`.
///
/// # Safety
/// `message_context` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAlpcCancelMessage(
    port_handle: Handle,
    _flags: u32,
    message_context: *mut ALPC_CONTEXT_ATTR,
) -> NTSTATUS {
    let mode = capture::mode();
    let Ok((_port_obj, port_id)) = ref_port(port_handle, mode) else {
        return STATUS_INVALID_PORT_HANDLE;
    };
    if message_context.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let ctx = match unsafe { capture::read(message_context, mode) } {
        Ok(c) => c,
        Err(st) => return st,
    };
    let (rw, dropped_handles, dropped_senders) = {
        let mut st = STATE.lock();
        match st.engine.cancel_message(port_id, MessageId(ctx.MessageId)) {
            Ok((w, handles, senders)) => (ReadyWake::prepare(&st, w), handles, senders),
            Err(e) => return alpc_err(e),
        }
    };
    drop(dropped_senders);
    remove_delivered_sender(ctx.MessageId);
    release_handle_transfers(dropped_handles);
    rw.fire();
    STATUS_SUCCESS
}

/// `NtAlpcQueryInformationMessage` (6 args, 2 stack).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAlpcQueryInformationMessage(
    port_handle: Handle,
    port_message: *const PORT_MESSAGE,
    message_information_class: u32,
    message_information: *mut c_void,
    length: u32,
    return_length: *mut u32,
) -> NTSTATUS {
    let mode = capture::mode();
    let Ok((_obj, port_id)) = ref_port(port_handle, mode) else {
        return STATUS_INVALID_PORT_HANDLE;
    };
    if port_message.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let hdr = match unsafe { capture::read(port_message, mode) } {
        Ok(h) => h,
        Err(st) => return st,
    };
    let Some(sender) = lookup_delivered_sender(port_id, hdr.MessageId) else {
        return STATUS_INVALID_PARAMETER;
    };
    match message_information_class {
        ALPC_MESSAGE_TOKEN_MODIFIED_ID_INFORMATION => {
            let needed = 8u32;
            if !return_length.is_null() {
                // SAFETY: per the contract.
                let _ = unsafe { capture::write(return_length, needed, mode) };
            }
            if length < needed || message_information.is_null() {
                return STATUS_BUFFER_TOO_SMALL;
            }
            // SAFETY: per the contract.
            match unsafe { capture::write(message_information.cast::<u64>(), 1u64, mode) } {
                Ok(()) => STATUS_SUCCESS,
                Err(st) => st,
            }
        }
        ALPC_MESSAGE_SID_INFORMATION => {
            // Return the authenticated sender's actual user SID (`ALPC-2`).
            let Some(tok_ref) = sender.sender_token else {
                return STATUS_NO_TOKEN;
            };
            // SAFETY: `tok_ref` holds a live reference to the sender's `TOKEN_TYPE`.
            let sid = unsafe { &*tok_ref.body().cast::<crate::se::token::TokenBody>() }
                .token()
                .user
                .sid
                .clone();
            if !return_length.is_null() {
                // SAFETY: per the contract.
                let _ = unsafe { capture::write(return_length, sid.len() as u32, mode) };
            }
            if (length as usize) < sid.len() || message_information.is_null() {
                return STATUS_BUFFER_TOO_SMALL;
            }
            // SAFETY: per the contract.
            match unsafe { capture::copy_to_caller(message_information.cast(), &sid, mode) } {
                Ok(()) => STATUS_SUCCESS,
                Err(st) => st,
            }
        }
        ALPC_MESSAGE_HANDLE_INFORMATION => {
            let needed = size_of::<ALPC_MESSAGE_HANDLE_INFO>() as u32;
            if !return_length.is_null() {
                // SAFETY: per the contract.
                let _ = unsafe { capture::write(return_length, needed, mode) };
            }
            if length < needed || message_information.is_null() {
                return STATUS_BUFFER_TOO_SMALL;
            }
            // SAFETY: per the contract.
            let mut req = match unsafe {
                capture::read(message_information.cast::<ALPC_MESSAGE_HANDLE_INFO>(), mode)
            } {
                Ok(r) => r,
                Err(st) => return st,
            };
            let Some(&dh) = sender.handles.get(req.Index as usize) else {
                return STATUS_NO_MORE_ENTRIES;
            };
            req.Flags = 0;
            req.Handle = dh.handle as u32;
            req.ObjectType = dh.object_type;
            req.GrantedAccess = dh.granted_access;
            // SAFETY: per the contract.
            match unsafe {
                capture::write(
                    message_information.cast::<ALPC_MESSAGE_HANDLE_INFO>(),
                    req,
                    mode,
                )
            } {
                Ok(()) => STATUS_SUCCESS,
                Err(st) => st,
            }
        }
        _ => STATUS_INVALID_INFO_CLASS,
    }
}

/// `NtAlpcImpersonateClientOfPort`: impersonate the sender of `message`,
/// respecting both the sender's clamped impersonation level and the server's
/// `SeImpersonatePrivilege` / `SeTokenCanImpersonate` cap (`SEC-1`).
///
/// # Safety
/// `message` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAlpcImpersonateClientOfPort(
    port_handle: Handle,
    message: *const PORT_MESSAGE,
    _flags: u32,
) -> NTSTATUS {
    let mode = capture::mode();
    let Ok((_obj, port_id)) = ref_port(port_handle, mode) else {
        return STATUS_INVALID_PORT_HANDLE;
    };
    if message.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let hdr = match unsafe { capture::read(message, mode) } {
        Ok(h) => h,
        Err(st) => return st,
    };
    let Some(sender) = lookup_delivered_sender(port_id, hdr.MessageId) else {
        return STATUS_INVALID_PARAMETER;
    };
    if sender.impersonation_level == 0 {
        // `SecurityAnonymous`: impersonate the anonymous token while honoring
        // caller `PreviousMode` (refusing restricted user-mode processes, `SEC-9`).
        return crate::se::impersonate::NtImpersonateAnonymousToken(
            nk_ntabi::ob::Handle::CURRENT_THREAD,
        );
    }
    let Some(tok_ref) = sender.sender_token else {
        return STATUS_NO_TOKEN;
    };
    let requested = sender
        .impersonation_level
        .min(nk_alpc::SECURITY_IMPERSONATION);
    let cur_thread = crate::ke::thread::current();
    // SAFETY: `cur_thread` and `tok_ref` are live; enforces `SeImpersonatePrivilege`
    // / `SeTokenCanImpersonate` downgrade to `SecurityIdentification` for
    // unprivileged servers (`SEC-1`).
    let level = unsafe {
        crate::se::impersonate::cap_impersonation_level(
            cur_thread,
            tok_ref.body().cast(),
            requested,
            mode,
        )
    };
    // SAFETY: current thread and send-time snapshotted `tok_ref` are live;
    // `PsImpersonateClient` takes its own reference (`SEC-8`). Pass
    // `copy_on_open = 1` so `NtOpenThreadToken` duplicates a captured primary
    // token into a `TokenType::Impersonation` token (required by `NtAccessCheck`).
    unsafe {
        crate::se::impersonate::PsImpersonateClient(
            cur_thread.cast(),
            tok_ref.body().cast(),
            1,
            0,
            level,
        )
    }
}

/// `NtAlpcImpersonateClientContainerOfPort`: impersonate the client container
/// (delegates to client impersonation in NK's single host silo).
///
/// # Safety
/// `message` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAlpcImpersonateClientContainerOfPort(
    port_handle: Handle,
    message: *const PORT_MESSAGE,
    flags: u32,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { NtAlpcImpersonateClientOfPort(port_handle, message, flags) }
}

/// `NtAlpcOpenSenderProcess` (6 args, 2 stack): open a handle to the process
/// that sent `port_message`.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAlpcOpenSenderProcess(
    process_handle: *mut Handle,
    port_handle: Handle,
    port_message: *const PORT_MESSAGE,
    _flags: u32,
    desired_access: u32,
    _object_attributes: *const OBJECT_ATTRIBUTES,
) -> NTSTATUS {
    let mode = capture::mode();
    let Ok((_obj, port_id)) = ref_port(port_handle, mode) else {
        return STATUS_INVALID_PORT_HANDLE;
    };
    if port_message.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let hdr = match unsafe { capture::read(port_message, mode) } {
        Ok(h) => h,
        Err(st) => return st,
    };
    let Some(sender) = lookup_delivered_sender(port_id, hdr.MessageId) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Some(held) = sender.sender_process else {
        return STATUS_INVALID_CID;
    };
    // SAFETY: `held` keeps the send-time snapshotted `EPROCESS` alive (`SEC-8`).
    let granted =
        match unsafe { ps::check_process_or_thread_access(held.body(), desired_access, mode) } {
            Ok(g) => g,
            Err(st) => return st,
        };
    let kernel_handle = !capture::is_user(mode);
    // SAFETY: `held` keeps `EPROCESS` alive.
    let h = match unsafe {
        handle::open_with(
            held.body(),
            granted,
            Attributes {
                inherit: false,
                protect_from_close: false,
            },
            kernel_handle,
        )
    } {
        Ok(h) => h,
        Err(st) => return st,
    };
    // SAFETY: per the contract.
    let wr = unsafe { capture::write(process_handle, Handle::from_u64(h), mode) };
    if let Err(st) = wr {
        let _ = handle::close_for(h, capture::handle_mode(mode));
        return st;
    }
    STATUS_SUCCESS
}

/// `NtAlpcOpenSenderThread` (6 args, 2 stack): open a handle to the thread
/// that sent `port_message`.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAlpcOpenSenderThread(
    thread_handle: *mut Handle,
    port_handle: Handle,
    port_message: *const PORT_MESSAGE,
    _flags: u32,
    desired_access: u32,
    _object_attributes: *const OBJECT_ATTRIBUTES,
) -> NTSTATUS {
    let mode = capture::mode();
    let Ok((_obj, port_id)) = ref_port(port_handle, mode) else {
        return STATUS_INVALID_PORT_HANDLE;
    };
    if port_message.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let hdr = match unsafe { capture::read(port_message, mode) } {
        Ok(h) => h,
        Err(st) => return st,
    };
    let Some(sender) = lookup_delivered_sender(port_id, hdr.MessageId) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Some(held) = sender.sender_thread else {
        return STATUS_INVALID_CID;
    };
    // SAFETY: `held` keeps the send-time snapshotted `ETHREAD` alive; includes
    // `SeDebugPrivilege` bypass matching `NtAlpcOpenSenderProcess` (`SEC-8`).
    let granted =
        match unsafe { ps::check_process_or_thread_access(held.body(), desired_access, mode) } {
            Ok(g) => g,
            Err(st) => return st,
        };
    let kernel_handle = !capture::is_user(mode);
    // SAFETY: `held` keeps `ETHREAD` alive.
    let h = match unsafe {
        handle::open_with(
            held.body(),
            granted,
            Attributes {
                inherit: false,
                protect_from_close: false,
            },
            kernel_handle,
        )
    } {
        Ok(h) => h,
        Err(st) => return st,
    };
    // SAFETY: per the contract.
    let wr = unsafe { capture::write(thread_handle, Handle::from_u64(h), mode) };
    if let Err(st) = wr {
        let _ = handle::close_for(h, capture::handle_mode(mode));
        return st;
    }
    STATUS_SUCCESS
}
