//! ALPC message transfer, cancellation, message queries, and client
//! impersonation / sender-handle opening.

#![forbid(unsafe_code)]

use super::attr::CapturedSendAttrs;
use super::{
    AlpcPort, KernelMessage, KernelReplyOutcome, MAX_INLINE_MSG, ReadyWake, STATE, WaiterEvent,
    alpc_err, capture_current_sender, current_ids, lookup_delivered_sender, port_max_message_total,
    record_delivered_sender, ref_port, release_delivered_reply, remove_delivered_sender,
    remove_delivered_sender_if_owned,
};
use crate::object::handle;
use crate::object::object::ObRef;
use crate::process;
use crate::syscall::capture::Requestor;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::mem::size_of;
use nk_alpc::{AlpcError, MessageId, PortId};
use nk_ntabi::alpc::*;
use nk_ntabi::ob::Handle;
use nk_ntabi::status::*;
use nk_ntabi::user::CLIENT_ID;
use nk_object::handles::Attributes;

/// Validate `PORT_MESSAGE` header lengths after single-fetch capture.
pub(super) fn validate_port_message_header(hdr: &PORT_MESSAGE) -> Result<(), NTSTATUS> {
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

/// Captured send-side payload and attributes handed to [`send_wait_receive_core`].
pub(super) struct SendInput {
    pub(super) hdr: PORT_MESSAGE,
    pub(super) payload: Vec<u8>,
    pub(super) attrs: CapturedSendAttrs,
}

/// Build the wire `PORT_MESSAGE` header for a delivered kernel message.
pub(super) fn build_port_message_header(
    msg: &KernelMessage,
    needed: usize,
) -> Result<PORT_MESSAGE, NTSTATUS> {
    Ok(PORT_MESSAGE {
        DataLength: u16::try_from(msg.payload.len()).map_err(|_| STATUS_PORT_MESSAGE_TOO_LONG)?,
        TotalLength: u16::try_from(needed).map_err(|_| STATUS_PORT_MESSAGE_TOO_LONG)?,
        Type: msg.msg_type,
        DataInfoOffset: msg.data_info_offset,
        ClientId: CLIENT_ID {
            UniqueProcess: Handle::from_usize(msg.client_pid),
            UniqueThread: Handle::from_usize(msg.client_tid),
        },
        MessageId: msg.id.0,
        _pad: 0,
        ClientViewSizeOrCallbackId: msg.callback_id,
    })
}

/// Copy a delivered [`KernelMessage`] into a kernel-owned `(PORT_MESSAGE, Vec<u8>)` buffer.
pub(super) fn copy_message_to_kernel(
    out: &mut (PORT_MESSAGE, Vec<u8>),
    max_total: usize,
    port_max_total: usize,
    msg: &KernelMessage,
) -> Result<(), NTSTATUS> {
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

/// Wait until a message arrives in `port_obj`'s inbox (or `timeout` expires).
/// A waitable port, or one with a completion port, is not waited on: with
/// nothing queued the receive fails with `STATUS_UNSUCCESSFUL`.
///
/// The inner `Err` is a wait that ended without a message: the time ran
/// out, or an alert or a user APC ended it. The service returns that
/// status, which is not an error.
pub(super) fn wait_for_inbox_message(
    rq: &Requestor<'_>,
    port_obj: &ObRef<AlpcPort>,
    port_id: PortId,
    timeout: Option<i64>,
    alertable: bool,
) -> Result<Result<KernelMessage, NtSuccess>, NtError> {
    let deadline = timeout.map(|due| {
        if due == 0 {
            0
        } else {
            nk_kcore::wait::deadline(due, crate::kcore::time::system_time())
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
                    return Ok(Ok(msg));
                }
                Ok(None) => {
                    // A port whose messages are announced, by a completion
                    // packet or by its own handle, is received from when
                    // the announcement comes: Windows 10 was measured to
                    // fail a receive that finds such a port empty, whatever
                    // its time limit, where any other port waits. A kernel
                    // port with a registered callback object
                    // (`AlpcRegisterCallbackInformation`, used by
                    // `CoreMessagingK::ServerPorts::DrainPort`) returns
                    // `STATUS_TIMEOUT` immediately when empty instead of
                    // waiting.
                    let announced = port_obj.waitable || st.engine.port_iocp(port_id).is_some();
                    let has_callback = st.engine.port_callback(port_id).is_some();
                    drop(st);
                    if announced {
                        return Err(nk_ntabi::nt_err!(STATUS_UNSUCCESSFUL));
                    }
                    if has_callback {
                        return Ok(Err(NtSuccess::TIMEOUT));
                    }
                    if timeout == Some(0) {
                        return Ok(Err(NtSuccess::TIMEOUT));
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
                Err(e) => return Err(alpc_err(e).into()),
            }
        }
        match NtSuccess::from_status(port_obj.wait_ready(deadline, alertable, rq.mode()))? {
            NtSuccess::SUCCESS => {}
            ended => return Ok(Err(ended)),
        }
    }
}

/// Kernel-internal send/reply + receive on a kernel-owned ALPC/LPC server port
/// (used by `\PowerPort` and `\SeRmCommandPort`).
pub(crate) fn send_wait_receive_kernel(
    port_handle: Handle,
    flags: u32,
    send: Option<(PORT_MESSAGE, Vec<u8>)>,
    max_recv_total: usize,
) -> Result<(PORT_MESSAGE, Vec<u8>), NTSTATUS> {
    super::with_kernel_rq(|rq| {
        let (port_obj, port_id) = ref_port(rq, port_handle)?;
        let send_in = match send {
            Some((hdr, payload)) => {
                validate_port_message_header(&hdr)?;
                Some(SendInput {
                    hdr,
                    payload,
                    attrs: CapturedSendAttrs::empty(),
                })
            }
            None => None,
        };
        let mut recv_out = (
            PORT_MESSAGE {
                DataLength: 0,
                TotalLength: 0,
                Type: 0,
                DataInfoOffset: 0,
                ClientId: CLIENT_ID {
                    UniqueProcess: Handle::NULL,
                    UniqueThread: Handle::NULL,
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
            send_in,
            |_| {},
            true,
            |port_max_total, msg| {
                copy_message_to_kernel(&mut recv_out, max_recv_total, port_max_total, msg)
            },
            |_| Ok(()),
            None,
        )?;
        Ok(recv_out)
    })
}

/// Shared send/wait/receive core operating directly on a live referenced port
/// (`port_obj`, `port_id`) using already-captured owned inputs and caller
/// copy-out callbacks.
#[allow(clippy::too_many_arguments)]
pub(super) fn send_wait_receive_core(
    rq: &Requestor<'_>,
    port_obj: &ObRef<AlpcPort>,
    port_id: PortId,
    flags: u32,
    send: Option<SendInput>,
    echo_msg_id: impl FnOnce(u32),
    want_receive: bool,
    write_receive: impl FnOnce(usize, &KernelMessage) -> Result<(), NTSTATUS>,
    deliver_attrs: impl FnOnce(&mut KernelMessage) -> Result<(), NTSTATUS>,
    timeout_val: Option<i64>,
) -> NtResult {
    let alertable = (flags & ALPC_MSGFLG_WAIT_ALERTABLE) != 0;
    let (pid, tid) = current_ids();

    // Track whether we sent a synchronous request whose reply we should wait on.
    let mut sync_wait: Option<(MessageId, Arc<WaiterEvent>)> = None;

    if let Some(SendInput {
        hdr,
        payload,
        attrs,
    }) = send
    {
        let send_total = size_of::<PORT_MESSAGE>()
            .checked_add(payload.len())
            .ok_or(STATUS_PORT_MESSAGE_TOO_LONG)?;
        if send_total > port_max_message_total(port_id) {
            return Err(nk_ntabi::nt_err!(STATUS_PORT_MESSAGE_TOO_LONG));
        }
        let CapturedSendAttrs {
            view: view_tx,
            handle: mut handle_tx,
            extra_handles: mut extra_handles_tx,
            msg_ctx,
            sec_override,
        } = attrs;

        let low_type = hdr.Type & 0xFF;
        let is_release_delivered = hdr.MessageId != 0
            && (flags & ALPC_MSGFLG_REPLY_MESSAGE) == 0
            && (low_type == LPC_REPLY || (flags & ALPC_MSGFLG_RELEASE_MESSAGE) != 0)
            && view_tx.is_none()
            && handle_tx.is_none()
            && extra_handles_tx.is_empty()
            && release_delivered_reply(port_id, hdr.MessageId);
        // As Windows types a message: outside LPC mode, a release of a
        // message the caller was sent is its reply.
        let explicit_reply = low_type == LPC_REPLY
            || (flags & ALPC_MSGFLG_REPLY_MESSAGE) != 0
            || (hdr.MessageId != 0
                && flags & (ALPC_MSGFLG_RELEASE_MESSAGE | ALPC_MSGFLG_LPC_MODE)
                    == ALPC_MSGFLG_RELEASE_MESSAGE);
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
                    &mut handle_tx,
                    eff_imp,
                    &mut sender_slot,
                ) {
                    Ok(wake) => {
                        st.engine.set_message_extra_handles(
                            wake.port,
                            MessageId(hdr.MessageId),
                            &mut extra_handles_tx,
                        );
                        Ok(ReadyWake::prepare(&st, wake))
                    }
                    Err(e) => Err(e),
                }
            };
            drop(sender_slot);
            drop(handle_tx);
            drop(extra_handles_tx);
            let ready_wake = match reply_res {
                Ok(rw) => rw,
                Err(e) => {
                    let request_from = remove_delivered_sender_if_owned(port_id, hdr.MessageId);
                    // The requester stopped waiting (it timed out, or its
                    // port closed). As in Windows, the reply fails only if
                    // the requester's port is disconnected; NK drops it.
                    if let (AlpcError::ReplyMismatch, Some(from)) = (e, request_from) {
                        if STATE.read().engine.is_disconnected(from) {
                            return Err(nk_ntabi::nt_err!(STATUS_PORT_DISCONNECTED));
                        }
                        return Ok(NtSuccess::SUCCESS);
                    }
                    return Err(alpc_err(e).into());
                }
            };
            remove_delivered_sender(hdr.MessageId);
            ready_wake.fire();
        } else {
            let is_sync = want_receive
                && ((flags & ALPC_MSGFLG_SYNC_REQUEST) != 0
                    || low_type == 0
                    || low_type == LPC_REQUEST);
            let port_has_iocp = !want_receive && STATE.read().engine.port_has_iocp(port_id);
            let is_async_req = !want_receive
                && (low_type == LPC_REQUEST
                    || (low_type == 0
                        && (msg_ctx != 0
                            || hdr.ClientViewSizeOrCallbackId != 0
                            || (hdr.Type & 0x2000) != 0
                            || port_has_iocp)));
            let expects_reply = is_sync || is_async_req;
            // What a user-mode caller wrote in `Type` chose the kind of
            // send above and goes no further: the receiver is handed the
            // kernel's word for what it was sent.
            let hdr = if rq.is_user() {
                PORT_MESSAGE {
                    Type: nk_alpc::user_message_type(hdr.Type, expects_reply),
                    ..hdr
                }
            } else {
                PORT_MESSAGE {
                    Type: hdr.Type | LPC_KERNELMODE_MESSAGE,
                    ..hdr
                }
            };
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
                let res = st.engine.send_message(
                    port_id,
                    hdr.Type,
                    hdr.DataInfoOffset,
                    pid,
                    tid,
                    msg_ctx,
                    payload,
                    view_tx,
                    &mut handle_tx,
                    expects_reply,
                    &mut waiter_slot,
                    max_imp,
                    &mut sender_slot,
                );
                match res {
                    Ok((mid, wake)) => {
                        st.engine
                            .set_message_extra_handles(wake.port, mid, &mut extra_handles_tx);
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
                    Err(e) => Err(e),
                }
            };
            drop(sender_slot);
            drop(waiter_slot);
            drop(handle_tx);
            drop(extra_handles_tx);
            let (msg_id, ready_wake) = match send_res {
                Ok(pair) => pair,
                Err(e) => return Err(alpc_err(e).into()),
            };
            // Echo the kernel-assigned `MessageId` back into `send_message`
            // (matching Windows `AlpcpSendMessage`, needed for async RPC tracking).
            if expects_reply {
                echo_msg_id(msg_id.0);
            }
            ready_wake.fire();
            if let Some(w) = waiter {
                sync_wait = Some((msg_id, w));
            }
        }
    }

    if !want_receive {
        return Ok(NtSuccess::SUCCESS);
    }

    // Receive path: either wait for our synchronous reply, or dequeue the next
    // message from `port_id`'s inbox.
    let (mut delivered, from_inbox) = if let Some((msg_id, waiter)) = sync_wait {
        let wst = waiter.wait_until(timeout_val, alertable, rq.mode());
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
            drop(outcome);
            remove_delivered_sender(msg_id.0);
            return NtSuccess::from_status(if wst != STATUS_SUCCESS {
                wst
            } else {
                STATUS_PORT_DISCONNECTED
            });
        }
        match outcome {
            Some(KernelReplyOutcome::Replied(msg)) => (msg, false),
            Some(KernelReplyOutcome::Canceled) => return Err(nk_ntabi::nt_err!(STATUS_CANCELLED)),
            // The server closed its end with the request unanswered.
            Some(KernelReplyOutcome::Disconnected) | Some(_) => {
                return Err(nk_ntabi::nt_err!(STATUS_MESSAGE_LOST));
            }
            None => {
                return NtSuccess::from_status(if wst != STATUS_SUCCESS {
                    wst
                } else {
                    STATUS_PORT_DISCONNECTED
                });
            }
        }
    } else {
        match wait_for_inbox_message(rq, port_obj, port_id, timeout_val, alertable)? {
            Ok(message) => (message, true),
            Err(ended) => return Ok(ended),
        }
    };

    let port_max_total = port_max_message_total(port_id);
    if let Err(st) = write_receive(port_max_total, &delivered) {
        if st == STATUS_BUFFER_TOO_SMALL && from_inbox {
            // Preserve the inbox message intact so the caller can retry with
            // the required `*buffer_length`.
            let requeued = STATE.lock().engine.requeue_front(port_id, delivered);
            match requeued {
                None => {
                    port_obj.signal_ready();
                    return Err(st.into());
                }
                Some(returned) => {
                    delivered = returned;
                }
            }
        }
        drop(delivered);
        return Err(st.into());
    }
    let cap = delivered.sender.take();
    record_delivered_sender(
        port_id,
        delivered.source_port,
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
    deliver_attrs(&mut delivered)?;
    Ok(NtSuccess::SUCCESS)
}

/// Core of `NtAlpcCancelMessage`.
pub(super) fn cancel_message_core(port_id: PortId, message_id: u32) -> NtResult {
    let (rw, dropped_handles, dropped_senders) = {
        let mut st = STATE.lock();
        match st.engine.cancel_message(port_id, MessageId(message_id)) {
            Ok((w, handles, senders)) => (ReadyWake::prepare(&st, w), handles, senders),
            Err(e) => return Err(alpc_err(e).into()),
        }
    };
    drop(dropped_senders);
    drop(dropped_handles);
    remove_delivered_sender(message_id);
    rw.fire();
    Ok(NtSuccess::SUCCESS)
}

/// Core of `NtAlpcImpersonateClientOfPort` / `NtAlpcImpersonateClientContainerOfPort`.
pub(super) fn impersonate_client_core(
    rq: &Requestor<'_>,
    port_id: PortId,
    message_id: u32,
) -> NtResult {
    let Some(sender) = lookup_delivered_sender(port_id, message_id) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    };
    if sender.impersonation_level == 0 {
        // `SecurityAnonymous`: impersonate the anonymous token while honoring
        // caller `PreviousMode` (refusing restricted user-mode processes).
        return crate::security::impersonate::impersonate_anonymous_token(
            rq,
            nk_ntabi::ob::Handle::CURRENT_THREAD,
        );
    }
    let Some(tok_ref) = sender.sender_token else {
        return Err(nk_ntabi::nt_err!(STATUS_NO_TOKEN));
    };
    let requested = sender
        .impersonation_level
        .min(nk_alpc::SECURITY_IMPERSONATION);
    let cur_thread = crate::kcore::thread::CurrentThread::get().ok_or(STATUS_NO_TOKEN)?;
    let level = crate::security::impersonate::cap_impersonation_level(
        cur_thread.thread(),
        &tok_ref,
        requested,
        rq,
    );
    // Pass `copy_on_open = true` so `NtOpenThreadToken` duplicates a captured
    // primary token into a `TokenType::Impersonation` token (required by `NtAccessCheck`).
    crate::security::impersonate::set(
        &cur_thread,
        Some(crate::security::impersonate::Worn {
            token: tok_ref,
            level,
            effective_only: false,
            copy_on_open: true,
        }),
    );
    Ok(NtSuccess::SUCCESS)
}

/// Core of `NtAlpcOpenSenderProcess`.
pub(super) fn open_sender_process_core(
    rq: &Requestor<'_>,
    port_id: PortId,
    message_id: u32,
    desired_access: u32,
) -> Result<handle::PendingHandle, NtError> {
    let Some(sender) = lookup_delivered_sender(port_id, message_id) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    };
    let Some(held) = sender.sender_process else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_CID));
    };
    let granted = process::check_process_or_thread_access(&held, desired_access, rq)?;
    let kernel_handle = !rq.is_user();
    let pending = handle::PendingHandle::reserve_typed(
        &held,
        granted,
        Attributes {
            inherit: false,
            protect_from_close: false,
        },
        kernel_handle,
    )?;
    Ok(pending)
}

/// Core of `NtAlpcOpenSenderThread`.
pub(super) fn open_sender_thread_core(
    rq: &Requestor<'_>,
    port_id: PortId,
    message_id: u32,
    desired_access: u32,
) -> Result<handle::PendingHandle, NtError> {
    let Some(sender) = lookup_delivered_sender(port_id, message_id) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    };
    let Some(held) = sender.sender_thread else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_CID));
    };
    let granted = process::check_process_or_thread_access(&held, desired_access, rq)?;
    let kernel_handle = !rq.is_user();
    let pending = handle::PendingHandle::reserve_typed(
        &held,
        granted,
        Attributes {
            inherit: false,
            protect_from_close: false,
        },
        kernel_handle,
    )?;
    Ok(pending)
}
