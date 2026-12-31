//! User-Mode Power Service (`umpo.dll`) kernel ALPC channel (`\PowerPort`).
//!
//! On Windows 10 19045.2006 `\PowerPort` is an object of type `ALPC Port`,
//! and the public symbols name a `PopUmpoInitializeChannel`; NK creates it
//! before user mode boots. When `svchost -k
//! DcomLaunch` starts the `Power` service (`umpo.dll`), it connects to
//! `\PowerPort` to exchange power-setting and policy notifications with the
//! kernel power manager.

use crate::lib::kcore::BootOnce;
use crate::object::handle;
use alloc::vec;
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_ntabi::alpc::{LPC_CONNECTION_REQUEST, LPC_PORT_CLOSED, LPC_REQUEST, PORT_MESSAGE};
use nk_ntabi::ob::{OBJ_CASE_INSENSITIVE, OBJ_KERNEL_HANDLE, OBJ_PERMANENT};
use nk_ntabi::status::*;

/// The greatest payload of a message: NK's choice (`doc/BUGS.md`).
const UMPO_BUF_PAYLOAD: usize = 1024;
const UMPO_MAX_MESSAGE_LENGTH: usize = size_of::<PORT_MESSAGE>() + UMPO_BUF_PAYLOAD;

const fn zero_port_message() -> PORT_MESSAGE {
    PORT_MESSAGE {
        DataLength: 0,
        TotalLength: 0,
        Type: 0,
        DataInfoOffset: 0,
        ClientId: nk_ntabi::user::CLIENT_ID {
            UniqueProcess: nk_ntabi::ob::Handle::NULL,
            UniqueThread: nk_ntabi::ob::Handle::NULL,
        },
        MessageId: 0,
        _pad: 0,
        ClientViewSizeOrCallbackId: 0,
    }
}

/// Kernel-owned permanent `\PowerPort` ALPC connection port.
static POWER_PORT: BootOnce<crate::alpc::KernelPort> = BootOnce::new();

/// Create permanent `\PowerPort` and spawn its kernel ALPC listener thread.
pub(crate) fn init() -> Result<(), &'static str> {
    let name_buf: Vec<u16> = "\\PowerPort".encode_utf16().collect();
    let Ok(port) = crate::alpc::create_kernel_port(
        &name_buf,
        OBJ_CASE_INSENSITIVE | OBJ_PERMANENT | OBJ_KERNEL_HANDLE,
        0,
        UMPO_MAX_MESSAGE_LENGTH,
    ) else {
        return Err("cannot create \\PowerPort");
    };
    POWER_PORT.init(port);

    let mut th_handle: *mut c_void = core::ptr::null_mut();
    // SAFETY: kernel-mode thread creation with valid start routine.
    let st = unsafe {
        crate::process::create_system_thread_raw(
            None,
            &raw mut th_handle,
            0x001F_FFFF,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            Some(umpo_server),
            core::ptr::null_mut(),
        )
    };
    if st != STATUS_SUCCESS {
        return Err("cannot spawn \\PowerPort server thread");
    }
    drop(handle::KernelHandle::adopt(nk_ntabi::ob::Handle::from_raw(
        th_handle,
    )));
    Ok(())
}

/// Dedicated kernel thread servicing `\PowerPort` connections and requests
/// from `umpo.dll`.
///
/// # Safety
/// Must be spawned by [`init`] after `POWER_PORT` is initialized.
unsafe extern "C" fn umpo_server(_ctx: *mut c_void) {
    let port = POWER_PORT.get();
    let mut pending_reply: Option<(PORT_MESSAGE, Vec<u8>)> = None;
    let mut clients: Vec<(usize, crate::alpc::KernelPort)> = Vec::new();
    const MAX_UMPO_CLIENTS: usize = 256;
    let mut consecutive_errs = 0u32;

    loop {
        let send = pending_reply.take();
        let flags = if send.is_some() {
            nk_ntabi::alpc::ALPC_MSGFLG_RELEASE_MESSAGE
        } else {
            0
        };
        let Ok((recv_hdr, recv_payload)) =
            crate::alpc::send_wait_receive_kernel(port, flags, send, UMPO_MAX_MESSAGE_LENGTH)
        else {
            consecutive_errs = consecutive_errs.saturating_add(1);
            if consecutive_errs >= 16 {
                crate::kcore::wait::delay(-100_000); // 10 ms backoff
            } else {
                crate::kcore::thread::yield_now();
            }
            continue;
        };
        consecutive_errs = 0;
        let msg_type = recv_hdr.Type & 0xFF;
        let data_len = recv_payload.len().min(UMPO_BUF_PAYLOAD);
        let client_pid = recv_hdr.ClientId.UniqueProcess.as_usize();
        match msg_type {
            LPC_CONNECTION_REQUEST => {
                if crate::debug::trace_miss() {
                    kprintln!("po-umpo: connect pid={client_pid} len={data_len}");
                }
                let accept = clients.len() < MAX_UMPO_CLIENTS;
                if let Ok(Some(comm_port)) = crate::alpc::accept_kernel_connect(
                    Some(port),
                    &recv_hdr,
                    recv_payload[..data_len].to_vec(),
                    accept,
                ) && accept
                {
                    clients.push((client_pid, comm_port));
                }
            }
            LPC_REQUEST => {
                if crate::debug::trace_miss() {
                    let cmd = if data_len >= 4 {
                        u32::from_le_bytes([
                            recv_payload[0],
                            recv_payload[1],
                            recv_payload[2],
                            recv_payload[3],
                        ])
                    } else {
                        0
                    };
                    kprintln!(
                        "po-umpo: request pid={client_pid} msg_id={} cmd={cmd:#x} len={data_len}",
                        recv_hdr.MessageId
                    );
                }
                let mut hdr = zero_port_message();
                hdr.ClientId = recv_hdr.ClientId;
                hdr.MessageId = recv_hdr.MessageId;
                hdr.DataLength = u16::try_from(data_len).unwrap_or(u16::MAX);
                hdr.TotalLength =
                    u16::try_from(size_of::<PORT_MESSAGE>() + data_len).unwrap_or(u16::MAX);
                pending_reply = Some((hdr, vec![0u8; data_len]));
            }
            LPC_PORT_CLOSED | 8 => {
                if let Some(pos) = clients.iter().position(|(pid, _)| *pid == client_pid) {
                    drop(clients.swap_remove(pos));
                }
            }
            _ => {}
        }
    }
}
