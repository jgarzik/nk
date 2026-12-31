//! ALPC message transfer, cancellation, message queries, and client
//! impersonation / sender-handle opening.

#![forbid(unsafe_code)]

use super::attr::CapturedSendAttrs;
use super::{
    AlpcPort, KernelMessage, KernelReplyOutcome, MAX_INLINE_MSG, ReadyWake, STATE, WaiterEvent,
    alpc_err, capture_current_sender, current_ids, lookup_delivered_sender, port_max_message_total,
    record_delivered_sender, remove_delivered_sender, remove_delivered_sender_if_owned,
};
use crate::lib::alpc::{AlpcError, CancelOutcome, MessageId, PortId, PortKind, SendInfo};
use crate::lib::object::handles::Attributes;
use crate::object::handle;
use crate::object::object::ObRef;
use crate::process;
use crate::rt::TryArc;
use crate::syscall::capture::{CapturedObjectAttributes, Requestor};
use alloc::vec::Vec;
use core::mem::size_of;
use nk_ntabi::alpc::*;
use nk_ntabi::ob::{Handle, OBJ_INHERIT};
use nk_ntabi::status::*;
use nk_ntabi::user::CLIENT_ID;

/// Validate `PORT_MESSAGE` header lengths after single-fetch capture.
///
/// Matches Windows 10 19045.2006 oracle measurements:
/// - On `PortKind::Alpc` ports (`NtAlpcCreatePort`), `TotalLength` must equal
///   `size_of::<PORT_MESSAGE>() + DataLength` when `DataInfoOffset == 0`.
/// - On `PortKind::Lpc` ports (`NtCreatePort`), `TotalLength` may exceed
///   `size_of::<PORT_MESSAGE>() + DataLength` (e.g. `smss.exe`'s `SBAPIMSG`
///   with `DataLength = 152, TotalLength = 288`).
pub(super) fn validate_port_message_header(
    hdr: &PORT_MESSAGE,
    kind: PortKind,
) -> Result<(), NtError> {
    let data_len = usize::from(hdr.DataLength);
    let total_len = usize::from(hdr.TotalLength);
    if total_len < size_of::<PORT_MESSAGE>() || data_len > MAX_INLINE_MSG {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let expected = size_of::<PORT_MESSAGE>()
        .checked_add(data_len)
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
    if total_len < expected {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    if kind == PortKind::Alpc && hdr.DataInfoOffset == 0 && total_len != expected {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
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
) -> Result<PORT_MESSAGE, NtError> {
    Ok(PORT_MESSAGE {
        DataLength: u16::try_from(msg.payload.len())
            .map_err(|_| nk_ntabi::nt_err!(STATUS_PORT_MESSAGE_TOO_LONG))?,
        TotalLength: u16::try_from(needed)
            .map_err(|_| nk_ntabi::nt_err!(STATUS_PORT_MESSAGE_TOO_LONG))?,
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
) -> Result<(), NtError> {
    let needed = size_of::<PORT_MESSAGE>()
        .checked_add(msg.payload.len())
        .ok_or(nk_ntabi::nt_err!(STATUS_PORT_MESSAGE_TOO_LONG))?;
    let capacity = max_total.min(port_max_total);
    if capacity < needed {
        return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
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
    mode: crate::syscall::capture::PreviousMode,
    port_obj: &ObRef<AlpcPort>,
    port_id: PortId,
    timeout: Option<i64>,
    alertable: bool,
) -> Result<Result<KernelMessage, NtSuccess>, NtError> {
    let deadline = timeout.map(|due| {
        if due == 0 {
            0
        } else {
            crate::lib::kcore::wait::deadline(due, crate::kcore::time::system_time())
        }
    });
    loop {
        {
            let mut st = STATE.lock();
            match st.engine.try_receive(port_id) {
                Ok(Some(msg)) => {
                    let keep_signaled = st.engine.should_stay_ready(port_id);
                    drop(st);
                    if !keep_signaled {
                        port_obj.clear_ready();
                        // Recheck to prevent lost wakeup between drop and clear.
                        let rd = STATE.read();
                        if rd.engine.should_stay_ready(port_id) {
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
                    if rd.engine.should_stay_ready(port_id) {
                        drop(rd);
                        port_obj.signal_ready();
                        continue;
                    }
                }
                Err(e) => return Err(alpc_err(e)),
            }
        }
        match NtSuccess::from_status(port_obj.wait_ready(deadline, alertable, mode))? {
            NtSuccess::SUCCESS => {}
            ended => return Ok(Err(ended)),
        }
    }
}

/// Kernel-internal send/reply + receive on a kernel-owned ALPC/LPC server port
/// (used by `\PowerPort` and `\SeRmCommandPort`).
pub(crate) fn send_wait_receive_kernel(
    port: &super::KernelPort,
    flags: u32,
    send: Option<(PORT_MESSAGE, Vec<u8>)>,
    max_recv_total: usize,
) -> Result<(PORT_MESSAGE, Vec<u8>), NTSTATUS> {
    let send_in = match send {
        Some((hdr, payload)) => {
            let kind = STATE.read().engine.port_kind(port.id());
            validate_port_message_header(&hdr, kind)?;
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
        crate::syscall::capture::PreviousMode::Kernel,
        port.object(),
        port.id(),
        flags,
        send_in,
        |_| {},
        true,
        |port_max_total, msg| {
            copy_message_to_kernel(&mut recv_out, max_recv_total, port_max_total, msg)
        },
        |_, _| Ok(()),
        None,
    )?;
    Ok(recv_out)
}

/// Shared send/wait/receive core operating directly on a live referenced port
/// (`port_obj`, `port_id`) using already-captured owned inputs and caller
/// copy-out callbacks.
#[allow(clippy::too_many_arguments)]
pub(super) fn send_wait_receive_core(
    mode: crate::syscall::capture::PreviousMode,
    port_obj: &ObRef<AlpcPort>,
    port_id: PortId,
    flags: u32,
    send: Option<SendInput>,
    on_async_send: impl FnOnce(SendInfo),
    want_receive: bool,
    write_receive: impl FnOnce(usize, &KernelMessage) -> Result<(), NtError>,
    deliver_attrs: impl FnOnce(&mut KernelMessage, Option<(u64, u64, u64)>) -> Result<(), NtError>,
    timeout_val: Option<i64>,
) -> NtResult {
    let alertable = (flags & ALPC_MSGFLG_WAIT_ALERTABLE) != 0;
    let (pid, tid) = current_ids();

    // Track whether we sent a synchronous request/continuation whose reply we should wait on.
    let mut sync_wait: Option<(MessageId, TryArc<WaiterEvent>)> = None;

    if let Some(SendInput {
        hdr,
        payload,
        attrs,
    }) = send
    {
        let send_total = size_of::<PORT_MESSAGE>()
            .checked_add(payload.len())
            .ok_or(nk_ntabi::nt_err!(STATUS_PORT_MESSAGE_TOO_LONG))?;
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

        let is_release = (flags & (ALPC_MSGFLG_RELEASE_MESSAGE | ALPC_MSGFLG_REPLY_MESSAGE)) != 0;
        // `ALPC_MSGFLG_SYNC_REQUEST` (without release/reply) always initiates a
        // new synchronous request and ignores any uninitialized/reused
        // `MessageId` in the caller's stack buffer (e.g. `ntdll!CsrClientCallServer`).
        let is_sync_new = (flags & ALPC_MSGFLG_SYNC_REQUEST) != 0 && !is_release;

        if hdr.MessageId != 0 && !is_sync_new && is_release {
            // Final reply (`LPC_REPLY`, 0x0002) consuming ownership of `hdr.MessageId`.
            let reply_sender = capture_current_sender();
            let eff_imp = reply_sender.effective_level;
            let mut sender_slot = Some(reply_sender);
            let reply_res = {
                let mut st = STATE.lock();
                match st.engine.send_reply(
                    port_id,
                    MessageId(hdr.MessageId),
                    hdr.Type,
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
                        Ok(ReadyWake::prepare(&mut st, wake))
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
                    if e == AlpcError::RequestCanceled {
                        remove_delivered_sender_if_owned(port_id, hdr.MessageId);
                    }
                    return Err(alpc_err(e));
                }
            };
            remove_delivered_sender(hdr.MessageId);
            ready_wake.fire();
        } else if hdr.MessageId != 0 && !is_sync_new {
            // Continuation (`MessageId != 0` without `ALPC_MSGFLG_RELEASE_MESSAGE`):
            // transfers ownership of `hdr.MessageId` to the other side as 0x2001/0x0001.
            let port_kind = STATE.read().engine.port_kind(port_id);
            let cont_type = if mode.is_user() {
                crate::lib::alpc::user_message_type(hdr.Type, true, port_kind)
            } else {
                crate::lib::alpc::user_message_type(hdr.Type, true, port_kind)
                    | LPC_KERNELMODE_MESSAGE
            };
            let mut waiter_slot = None;
            let mut sender_snap = capture_current_sender();
            let caller_eff_level = sender_snap.effective_level;
            let (max_imp, imp_override) = if let Some((sec_tok, imp, from_ctx)) = sec_override {
                sender_snap.has_security_attr = true;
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

            let cont_res = {
                let mut st = STATE.lock();
                match st.engine.continue_message(
                    port_id,
                    MessageId(hdr.MessageId),
                    cont_type,
                    hdr.DataInfoOffset,
                    pid,
                    tid,
                    payload,
                    view_tx,
                    &mut handle_tx,
                    &mut waiter_slot,
                    max_imp,
                    &mut sender_slot,
                ) {
                    Ok(wake) => {
                        st.engine.set_message_extra_handles(
                            wake.port,
                            MessageId(hdr.MessageId),
                            &mut extra_handles_tx,
                        );
                        if let (Some(dp), Some(imp)) = (wake.port, imp_override) {
                            st.engine
                                .set_message_impersonation(dp, MessageId(hdr.MessageId), imp);
                        }
                        Ok(ReadyWake::prepare(&mut st, wake))
                    }
                    Err(e) => Err(e),
                }
            };
            drop(sender_slot);
            drop(waiter_slot);
            drop(handle_tx);
            drop(extra_handles_tx);
            let ready_wake = match cont_res {
                Ok(rw) => rw,
                Err(e) => return Err(alpc_err(e)),
            };
            remove_delivered_sender(hdr.MessageId);
            ready_wake.fire();
        } else {
            // New send (`MessageId == 0`): datagram with `ALPC_MSGFLG_RELEASE_MESSAGE`,
            // request otherwise. Synchronous wait only when `ALPC_MSGFLG_SYNC_REQUEST`
            // and a receive buffer are supplied.
            let expects_reply = (flags & ALPC_MSGFLG_RELEASE_MESSAGE) == 0;
            let is_sync = expects_reply && want_receive && (flags & ALPC_MSGFLG_SYNC_REQUEST) != 0;
            let port_kind = STATE.read().engine.port_kind(port_id);
            let msg_type = if mode.is_user() {
                crate::lib::alpc::user_message_type(hdr.Type, expects_reply, port_kind)
            } else if (hdr.Type & 0xFF) == 0 {
                crate::lib::alpc::user_message_type(hdr.Type, expects_reply, port_kind)
                    | LPC_KERNELMODE_MESSAGE
            } else {
                let extra_cont = if expects_reply
                    && port_kind == PortKind::Alpc
                    && (hdr.Type & 0xFF) == LPC_REQUEST
                {
                    LPC_CONTINUATION_REQUIRED
                } else {
                    0
                };
                hdr.Type | extra_cont | LPC_KERNELMODE_MESSAGE
            };
            let waiter = is_sync.then(WaiterEvent::try_new).transpose()?;
            let mut waiter_slot = waiter.clone();
            let mut sender_snap = capture_current_sender();
            let caller_eff_level = sender_snap.effective_level;
            // Enforce impersonation ceiling:
            // - A `SecCtx` already clamped its level at creation time against
            //   its creator's effective level;
            // - An inline QoS override is clamped against `caller_eff_level`;
            // - Otherwise `caller_eff_level` caps the port's configured level.
            let (max_imp, imp_override) = if let Some((sec_tok, imp, from_ctx)) = sec_override {
                sender_snap.has_security_attr = true;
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
                    msg_type,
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
                    Ok((info, wake)) => {
                        st.engine.set_message_extra_handles(
                            wake.port,
                            info.msg_id,
                            &mut extra_handles_tx,
                        );
                        if let (Some(dp), Some(imp)) = (wake.port, imp_override) {
                            st.engine.set_message_impersonation(dp, info.msg_id, imp);
                        }
                        let rw = ReadyWake::prepare(&mut st, wake);
                        Ok((info, rw))
                    }
                    Err(e) => Err(e),
                }
            };
            drop(sender_slot);
            drop(waiter_slot);
            drop(handle_tx);
            drop(extra_handles_tx);
            let (send_info, ready_wake) = match send_res {
                Ok(pair) => pair,
                Err(e) => return Err(alpc_err(e)),
            };
            // On asynchronous sends, Windows leaves the `PORT_MESSAGE` header
            // untouched and populates `ALPC_CONTEXT_ATTR` only when requested.
            if !is_sync {
                on_async_send(send_info);
            }
            ready_wake.fire();
            if let Some(w) = waiter {
                sync_wait = Some((send_info.msg_id, w));
            }
        }
    }

    if !want_receive {
        return Ok(NtSuccess::SUCCESS);
    }

    // Receive path: either wait for our synchronous reply, or dequeue the next
    // message from `port_id`'s inbox.
    let (mut delivered, from_inbox) = if let Some((msg_id, waiter)) = sync_wait {
        let wst = waiter.wait_until(timeout_val, alertable, mode);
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
        match wait_for_inbox_message(mode, port_obj, port_id, timeout_val, alertable)? {
            Ok(message) => (message, true),
            Err(ended) => return Ok(ended),
        }
    };

    let port_max_total = port_max_message_total(port_id);
    if let Err(st) = write_receive(port_max_total, &delivered) {
        if st == nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL) && from_inbox {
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
        drop(delivered);
        return Err(st);
    }
    // Snapshot sender token IDs (`TokenId`, `AuthenticationId`, `ModifiedId`)
    // before moving `delivered.sender` into `DELIVERED_SENDERS` so
    // `write_recv_attrs` can populate `ALPC_TOKEN_ATTR` when the sender
    // attached `ALPC_MESSAGE_SECURITY_ATTRIBUTE` (matching Windows 10).
    let sender_token_ids = delivered
        .sender
        .as_ref()
        .filter(|s| s.has_security_attr)
        .and_then(|s| s.token.as_ref())
        .map(|tok| {
            let snap = tok.snapshot();
            (snap.token_id, snap.authentication_id, snap.modified_id)
        });
    let cap = delivered.sender.take();
    if !matches!(
        delivered.msg_type & 0xFF,
        LPC_CANCELED | LPC_PORT_CLOSED | LPC_CLIENT_DIED | LPC_LOST_REPLY | LPC_UNREGISTER_PROCESS
    ) {
        record_delivered_sender(
            port_id,
            delivered.id.0,
            delivered.client_pid,
            delivered.client_tid,
            delivered.impersonation_level,
            delivered.expects_reply,
            cap,
        );
    } else {
        drop(cap);
    }
    deliver_attrs(&mut delivered, sender_token_ids)?;
    Ok(NtSuccess::SUCCESS)
}

/// Core of `NtAlpcCancelMessage`.
pub(super) fn cancel_message_core(port_id: PortId, message_id: u32) -> NtResult {
    let (outcome, rw, dropped_handles, dropped_senders) = {
        let mut st = STATE.lock();
        match st.engine.cancel_message(port_id, MessageId(message_id)) {
            Ok((outcome, w, handles, senders)) => {
                (outcome, ReadyWake::prepare(&mut st, w), handles, senders)
            }
            Err(e) => return Err(alpc_err(e)),
        }
    };
    drop(dropped_senders);
    drop(dropped_handles);
    if outcome != CancelOutcome::Retrieved {
        remove_delivered_sender(message_id);
    }
    rw.fire();
    match outcome {
        CancelOutcome::Canceled => Ok(NtSuccess::SUCCESS),
        CancelOutcome::Pending => Ok(NtSuccess::PENDING),
        CancelOutcome::Retrieved => Ok(nk_ntabi::nt_ok!(STATUS_MESSAGE_RETRIEVED)),
    }
}

/// Core of `NtAlpcImpersonateClientOfPort` / `NtAlpcImpersonateClientContainerOfPort` /
/// `NtImpersonateClientOfPort`.
///
/// Legacy `NtImpersonateClientOfPort` sets `require_reply = true` because
/// Windows 10 rejects datagram messages (`expects_reply == false`) with
/// `STATUS_REPLY_MESSAGE_MISMATCH`.
pub(super) fn impersonate_client_core(
    rq: &Requestor<'_>,
    port_id: PortId,
    message_id: u32,
    require_reply: bool,
) -> NtResult {
    let sender = lookup_delivered_sender(port_id, message_id)?;
    if require_reply && !sender.expects_reply {
        return Err(nk_ntabi::nt_err!(STATUS_REPLY_MESSAGE_MISMATCH));
    }
    if !sender.has_security_attr && !STATE.read().engine.allows_impersonation(port_id) {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
    }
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
        .min(crate::lib::alpc::SECURITY_IMPERSONATION);
    let cur_thread =
        crate::kcore::thread::CurrentThread::get().ok_or(nk_ntabi::nt_err!(STATUS_NO_TOKEN))?;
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

/// Validate optional `OBJECT_ATTRIBUTES` passed to `NtAlpcOpenSenderProcess` /
/// `NtAlpcOpenSenderThread` and return its effective attribute bits.
fn validate_sender_open_oa(
    oa: Option<CapturedObjectAttributes>,
    target_type: &'static crate::object::object::ObjectType,
) -> Result<u32, NtError> {
    let Some(o) = oa else {
        return Ok(0);
    };
    o.validate_for(target_type)?;
    if !o.root().is_null() || o.name().is_some_and(|n| !n.is_empty()) {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    Ok(o.attributes())
}

/// Core of `NtAlpcOpenSenderProcess`.
pub(super) fn open_sender_process_core(
    rq: &Requestor<'_>,
    port_id: PortId,
    message_id: u32,
    desired_access: u32,
    oa: Option<CapturedObjectAttributes>,
) -> Result<handle::PendingHandle, NtError> {
    let oa_attrs = validate_sender_open_oa(oa, &crate::object::object::PROCESS_TYPE)?;
    let sender = lookup_delivered_sender(port_id, message_id)?;
    let Some(held) = sender.sender_process else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_CID));
    };
    let granted = process::check_process_or_thread_access(&held, desired_access, rq)?;
    let kernel_handle = handle::is_kernel_handle_open(rq, oa_attrs);
    let pending = handle::PendingHandle::reserve_typed(
        &held,
        granted,
        Attributes::inheritable((oa_attrs & OBJ_INHERIT) != 0),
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
    oa: Option<CapturedObjectAttributes>,
) -> Result<handle::PendingHandle, NtError> {
    let oa_attrs = validate_sender_open_oa(oa, &crate::object::object::THREAD_TYPE)?;
    let sender = lookup_delivered_sender(port_id, message_id)?;
    let Some(held) = sender.sender_thread else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_CID));
    };
    let granted = process::check_process_or_thread_access(&held, desired_access, rq)?;
    let kernel_handle = handle::is_kernel_handle_open(rq, oa_attrs);
    let pending = handle::PendingHandle::reserve_typed(
        &held,
        granted,
        Attributes::inheritable((oa_attrs & OBJ_INHERIT) != 0),
        kernel_handle,
    )?;
    Ok(pending)
}
