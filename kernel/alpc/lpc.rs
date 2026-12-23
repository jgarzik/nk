//! Legacy LPC system services, unified onto the shared ALPC cores
//! (`connect_core`, `send_wait_receive_core`, `create_port_with_params`,
//! `finish_accept_server_port`).

#![deny(unsafe_code)]

use super::attr::CapturedSendAttrs;
use super::msg::{
    SendInput, copy_message_to_kernel, send_wait_receive_core, validate_port_message_header,
    wait_for_inbox_message,
};
use super::{
    AlpcPort, KernelMessage, PAGE_READWRITE, ReadyWake, STATE, alpc_err, current_ids,
    lookup_delivered_connect_port, ref_port, remove_delivered_sender,
};
use crate::memory::view;
use crate::object::handle;
use crate::object::object::ObRef;
use crate::syscall::capture::{Requestor, UserVa};
use alloc::vec::Vec;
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
        let mut msg = match wait_for_inbox_message(rq.mode(), port_obj, port_id, None, false)? {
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

/// Server-side `PORT_VIEW` section prepared for legacy `NtAcceptConnectPort`.
pub(super) struct LpcServerViewSection {
    pub(super) section: ObRef<crate::memory::section::Section>,
    pub(super) offset: u64,
    pub(super) size: usize,
}

/// Result of [`accept_lpc_connect_core`] before publishing handles and waking
/// the connecting client.
pub(super) struct AcceptedLpcConnect {
    pub(super) pending_handle: Option<handle::PendingHandle>,
    pub(super) mapped_client_view: Option<super::attr::AlpcPendingView>,
    pub(super) ready_wake: Option<super::ReadyWake>,
}

/// Core of `NtAcceptConnectPort`: accept/reject a legacy LPC connection request,
/// optionally map the connecting client's `PORT_VIEW` into the server process
/// (populating `REMOTE_PORT_VIEW` and updating `remote_view_base` before waking
/// the client), optionally attach the server's `PORT_VIEW` section so the
/// waking client maps it into `ServerView`, and reserve the `ServerComm` handle.
#[allow(clippy::too_many_arguments)]
pub(super) fn accept_lpc_connect_core(
    rq: &Requestor<'_>,
    port_context: UserVa,
    message_id: u32,
    reply_payload: Vec<u8>,
    accept_connection: bool,
    server_section: Option<LpcServerViewSection>,
    want_client_view: bool,
) -> Result<AcceptedLpcConnect, NtError> {
    let (caller_pid, _) = current_ids();
    let Some(conn_port) = lookup_delivered_connect_port(message_id, caller_pid) else {
        drop(server_section);
        return Err(nk_ntabi::nt_err!(STATUS_REPLY_MESSAGE_MISMATCH));
    };

    // If accepting and the server asked for `ClientView` (`REMOTE_PORT_VIEW`),
    // locate the connecting client's registered `PORT_VIEW` section and map it
    // into the current (server) process before waking the client.
    let mut mapped_client_view = None;
    if accept_connection && want_client_view {
        let cli_sec = {
            let st = STATE.read();
            st.engine
                .pending_connect_client(conn_port, MessageId(message_id))
                .and_then(|cli_port| {
                    st.engine
                        .port_meta(cli_port)?
                        .sections
                        .first()
                        .map(|s| (s.id, s.size))
                })
        };
        if let Some((sec_id, sec_sz)) = cli_sec {
            mapped_client_view = Some(super::attr::map_alpc_section_into_current(
                conn_port, sec_id, sec_sz, true,
            )?);
        }
    }

    let mut pending_srv_sec = server_section;
    let owner_ct = crate::process::process::CurrentProcess::get()
        .map_or(0, |p| p.with(crate::process::process::Process::create_time));
    let accept_res = {
        let mut st = STATE.lock();
        let (sec_id, reply_view) = if accept_connection && let Some(ref sv) = pending_srv_sec {
            let id = st.next_section_id;
            st.next_section_id = id.wrapping_add(1).max(1);
            (
                Some(id),
                Some(nk_alpc::ViewTransfer {
                    section_id: id,
                    view_size: sv.size,
                }),
            )
        } else {
            (None, None)
        };
        match st.engine.accept_connect(
            conn_port,
            MessageId(message_id),
            accept_connection,
            port_context.addr(),
            reply_payload,
            reply_view,
            0,
            0,
        ) {
            Ok((srv, wake)) => {
                if let Some(srv_id) = srv {
                    st.engine.set_owner_create_time(srv_id, owner_ct);
                    // Attach the server's `PORT_VIEW` section to the new `ServerComm`
                    // port (not `conn_port`) so it is reclaimed when `srv_id` closes.
                    if let (Some(id), Some(sv)) = (sec_id, pending_srv_sec.take())
                        && let Some(meta) = st.engine.port_meta_mut(srv_id)
                        && meta.sections.try_reserve(1).is_ok()
                    {
                        meta.sections.push(super::AlpcSection {
                            id,
                            section: sv.section,
                            offset: sv.offset,
                            size: sv.size,
                            writable: true,
                            remote_view_base: 0,
                        });
                    }
                }
                Ok((srv, ReadyWake::prepare(&mut st, wake)))
            }
            Err(e) => Err(e),
        }
    };
    drop(pending_srv_sec);
    let (srv_opt, ready_wake) = match accept_res {
        Ok(pair) => {
            remove_delivered_sender(message_id);
            pair
        }
        Err(e) => {
            drop(mapped_client_view);
            return Err(alpc_err(e));
        }
    };

    // Reserve the server handle without firing `ready_wake` yet so the syscall
    // adapter can commit `mapped_client_view` (updating `remote_view_base`) and
    // copy out `server_view`/`client_view` before the client thread wakes!
    let mut pending_handle = None;
    if let Some(srv_id) = srv_opt {
        let srv_obj = match super::alloc_port_object(srv_id, None, false) {
            Ok(o) => o,
            Err(st) => {
                drop(mapped_client_view);
                ready_wake.fire();
                super::rollback_port(srv_id, None);
                return Err(st);
            }
        };
        super::port::bind_port_body_pub(srv_id, &srv_obj);
        match super::reserve_port_handle(rq, &srv_obj, super::PORT_ALL_ACCESS, 0) {
            Ok(p) => pending_handle = Some(p),
            Err(st) => {
                drop(mapped_client_view);
                ready_wake.fire();
                return Err(st);
            }
        }
    }
    Ok(AcceptedLpcConnect {
        pending_handle,
        mapped_client_view,
        ready_wake: Some(ready_wake),
    })
}

/// `NtCompleteConnectPort` (1 arg): validate the port handle and finalize the
/// legacy LPC connection handshake.
pub(super) fn complete_connect_port(rq: &Requestor<'_>, port_handle: Handle) -> NtResult {
    ref_port(rq, port_handle).map_err(|_| nk_ntabi::nt_err!(STATUS_INVALID_PORT_HANDLE))?;
    Ok(NtSuccess::SUCCESS)
}

/// Safe kernel-owned LPC send/receive helper shared by `exports::LpcRequestPort`
/// and `exports::LpcSendWaitReceivePort`.
pub(super) fn lpc_send_wait_receive_owned(
    port_obj: &ObRef<AlpcPort>,
    flags: u32,
    send_owned: Option<(PORT_MESSAGE, alloc::vec::Vec<u8>)>,
    recv_max_total: Option<usize>,
    timeout_val: Option<i64>,
) -> Result<Option<(PORT_MESSAGE, alloc::vec::Vec<u8>)>, NTSTATUS> {
    let port_id = port_obj.id;
    let send_in = match send_owned {
        Some((hdr, payload)) => {
            let kind = STATE.read().engine.port_kind(port_id);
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
        crate::syscall::capture::PreviousMode::Kernel,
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
        |_, _| Ok(()),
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
}
