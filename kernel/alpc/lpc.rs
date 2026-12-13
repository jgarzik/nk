//! Legacy LPC system services and kernel `Lpc*` exports, unified onto the
//! shared ALPC cores (`connect_core`, `send_wait_receive_core`,
//! `create_port_with_params`, `finish_accept_server_port`).

use super::attr::CapturedSendAttrs;
use super::msg::{
    SendInput, copy_message_to_kernel, send_wait_receive_core, validate_port_message_header,
    wait_for_inbox_message,
};
use super::port::finish_accept_server_port_handle;
use super::{
    AlpcPort, KernelMessage, PAGE_READWRITE, ReadyWake, STATE, alpc_err, current_ids,
    lookup_delivered_connect_port, ref_port, remove_delivered_sender,
};
use crate::memory::view;
use crate::object::handle;
use crate::object::object::ObRef;
use crate::syscall::capture::{Requestor, UserVa};
use alloc::vec::Vec;
use core::mem::size_of;
use nk_alpc::{MessageId, PortId};
use nk_ntabi::alpc::*;
use nk_ntabi::ob::Handle;
use nk_ntabi::status::*;

/// Map an optional legacy LPC `PORT_VIEW` section into the current process.
#[allow(clippy::type_complexity)]
pub(super) fn map_lpc_client_view(
    rq: &Requestor<'_>,
    pv: &mut PORT_VIEW,
) -> Result<
    Option<(
        view::PendingProcessView,
        ObRef<crate::memory::section::Section>,
        u64,
        usize,
    )>,
    NtError,
> {
    if pv.SectionHandle.is_null() || pv.ViewSize == 0 {
        return Ok(None);
    }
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
    Ok(Some((pending_view, sec_ref, sec_offset, csize_usize)))
}

/// Block on a connection port until an `LPC_CONNECTION_REQUEST` arrives.
pub(super) fn wait_for_connection_request(
    rq: &Requestor<'_>,
    port_obj: &ObRef<AlpcPort>,
    port_id: PortId,
) -> Result<Result<KernelMessage, NtSuccess>, NtError> {
    loop {
        let mut msg = match wait_for_inbox_message(rq, port_obj, port_id, None, false)? {
            Ok(message) => message,
            Err(ended) => return Ok(Err(ended)),
        };
        drop(msg.handle.take());
        drop(core::mem::take(&mut msg.extra_handles));
        // The low byte is the kind; a driver's request carries
        // `LPC_KERNELMODE_MESSAGE` above it.
        if msg.msg_type & 0xFF == nk_ntabi::alpc::LPC_CONNECTION_REQUEST {
            return Ok(Ok(msg));
        }
    }
}

/// Core of `NtAcceptConnectPort`: accept/reject a legacy LPC connection request
/// and reserve the server communication port handle if accepted.
pub(super) fn accept_lpc_connect_core(
    rq: &Requestor<'_>,
    port_context: UserVa,
    message_id: u32,
    reply_payload: Vec<u8>,
    accept_connection: bool,
) -> Result<Option<handle::PendingHandle>, NtError> {
    let (caller_pid, _) = current_ids();
    let Some(conn_port) = lookup_delivered_connect_port(message_id, caller_pid) else {
        return Err(nk_ntabi::nt_err!(STATUS_REPLY_MESSAGE_MISMATCH));
    };
    let accept_res = {
        let mut st = STATE.lock();
        match st.engine.accept_connect(
            conn_port,
            MessageId(message_id),
            accept_connection,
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
            remove_delivered_sender(message_id);
            pair
        }
        Err(e) => return Err(alpc_err(e).into()),
    };
    Ok(finish_accept_server_port_handle(
        rq, srv_opt, 0, ready_wake,
    )?)
}

/// `NtCompleteConnectPort` (1 arg): legacy LPC completion (no-op once
/// `NtAcceptConnectPort` has woken the client).
pub(super) fn complete_connect_port(rq: &Requestor<'_>, port_handle: Handle) -> NtResult {
    ref_port(rq, port_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// Kernel-internal counterpart of [`complete_connect_port`].
pub(crate) fn complete_kernel_connect_port(port_handle: Handle) -> NtResult {
    super::with_kernel_rq(|rq| complete_connect_port(rq, port_handle))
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
    let send_in = match send_owned {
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
        let st = send_wait_receive_core(
            rq,
            port_obj,
            port_id,
            flags | ALPC_MSGFLG_LPC_MODE,
            send_in,
            |_| {},
            recv_max_total.is_some(),
            |port_max_total, msg| match recv_max_total {
                Some(max_total) => {
                    copy_message_to_kernel(&mut recv_out, max_total, port_max_total, msg)
                }
                None => Ok(()),
            },
            |_| Ok(()),
            timeout_val,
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
