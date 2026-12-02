//! User-Mode Power Service (`umpo.dll`) kernel ALPC channel (`\PowerPort`).
//!
//! On Windows 10, `ntoskrnl!PopUmpoInitializeChannel` creates the permanent
//! `\PowerPort` ALPC connection port before user mode boots. When `svchost -k
//! DcomLaunch` starts the `Power` service (`umpo.dll`), it connects to
//! `\PowerPort` to exchange power-setting and policy notifications with the
//! kernel power manager.

use crate::alpc;
use crate::ob::handle;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicUsize, Ordering};
use nk_ntabi::alpc::{
    ALPC_PORT_ATTRIBUTES, LPC_CONNECTION_REQUEST, LPC_PORT_CLOSED, LPC_REQUEST, PORT_MESSAGE,
};
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::ob::{OBJ_CASE_INSENSITIVE, OBJ_KERNEL_HANDLE, OBJ_PERMANENT, OBJECT_ATTRIBUTES};
use nk_ntabi::status::*;

const UMPO_BUF_PAYLOAD: usize = 1024;

#[repr(C)]
struct UmpoMessage {
    header: PORT_MESSAGE,
    payload: [u8; UMPO_BUF_PAYLOAD],
}

impl UmpoMessage {
    const fn zeroed() -> Self {
        Self {
            header: PORT_MESSAGE {
                DataLength: 0,
                TotalLength: 0,
                Type: 0,
                DataInfoOffset: 0,
                ClientId: nk_ntabi::user::CLIENT_ID {
                    UniqueProcess: core::ptr::null_mut(),
                    UniqueThread: core::ptr::null_mut(),
                },
                MessageId: 0,
                _pad: 0,
                ClientViewSizeOrCallbackId: 0,
            },
            payload: [0u8; UMPO_BUF_PAYLOAD],
        }
    }
}

/// Kernel handle to the permanent `\PowerPort` ALPC connection port.
static POWER_PORT_HANDLE: AtomicUsize = AtomicUsize::new(0);

/// Create permanent `\PowerPort` and spawn its kernel ALPC listener thread.
pub fn init() -> Result<(), &'static str> {
    let mut name_buf: Vec<u16> = "\\PowerPort".encode_utf16().collect();
    let name_us = UNICODE_STRING {
        Length: (name_buf.len() * 2) as u16,
        MaximumLength: (name_buf.len() * 2) as u16,
        Buffer: name_buf.as_mut_ptr(),
    };
    let oa = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: core::ptr::null_mut(),
        ObjectName: &raw const name_us,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_PERMANENT | OBJ_KERNEL_HANDLE,
        SecurityDescriptor: core::ptr::null_mut(),
        SecurityQualityOfService: core::ptr::null_mut(),
    };
    let pa = ALPC_PORT_ATTRIBUTES {
        Flags: 0,
        SecurityQos: nk_ntabi::se::SECURITY_QUALITY_OF_SERVICE {
            Length: size_of::<nk_ntabi::se::SECURITY_QUALITY_OF_SERVICE>() as u32,
            ImpersonationLevel: nk_alpc::SECURITY_IMPERSONATION,
            ContextTrackingMode: 1,
            EffectiveOnly: 0,
        },
        MaxMessageLength: size_of::<UmpoMessage>(),
        MemoryBandwidth: 0,
        MaxPoolUsage: 0,
        MaxSectionSize: 0,
        MaxViewSize: 0,
        MaxTotalSectionSize: 0,
        DupObjectTypes: 0,
        Reserved: 0,
    };
    let mut port_h: *mut c_void = core::ptr::null_mut();
    // SAFETY: kernel-mode call with valid stack-owned descriptors.
    let st = unsafe { alpc::NtAlpcCreatePort(&raw mut port_h, &raw const oa, &raw const pa) };
    if st != STATUS_SUCCESS {
        return Err("cannot create \\PowerPort");
    }
    POWER_PORT_HANDLE.store(port_h.addr(), Ordering::Release);

    let mut th_handle: *mut c_void = core::ptr::null_mut();
    // SAFETY: kernel-mode thread creation with valid start routine.
    let st = unsafe {
        crate::ps::PsCreateSystemThread(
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
    let _ = handle::close_for(th_handle.addr() as u64, nk_ob::handles::Mode::Kernel);
    Ok(())
}

/// Dedicated kernel thread servicing `\PowerPort` connections and requests
/// from `umpo.dll`.
///
/// # Safety
/// Must be spawned by [`init`] after `POWER_PORT_HANDLE` is initialized.
unsafe extern "C" fn umpo_server(_ctx: *mut c_void) {
    let port_h =
        core::ptr::with_exposed_provenance_mut::<c_void>(POWER_PORT_HANDLE.load(Ordering::Acquire));
    let mut recv = UmpoMessage::zeroed();
    let mut reply = UmpoMessage::zeroed();
    let mut have_reply = false;
    let mut clients: Vec<(usize, usize)> = Vec::new();
    const MAX_UMPO_CLIENTS: usize = 256;
    let mut consecutive_errs = 0u32;

    loop {
        let mut buf_len = size_of::<UmpoMessage>();
        let send_ptr = if have_reply {
            &raw const reply.header
        } else {
            core::ptr::null()
        };
        have_reply = false;
        // SAFETY: kernel-mode ALPC receive with valid stack buffers.
        let st = unsafe {
            alpc::NtAlpcSendWaitReceivePort(
                port_h,
                0,
                send_ptr,
                core::ptr::null_mut(),
                &raw mut recv.header,
                &raw mut buf_len,
                core::ptr::null_mut(),
                core::ptr::null(),
            )
        };
        if st != STATUS_SUCCESS {
            consecutive_errs = consecutive_errs.saturating_add(1);
            if consecutive_errs >= 16 {
                // SAFETY: kernel passive-level delay to avoid spinning on repeated ALPC errors.
                let _ = unsafe { crate::ke::wait::wait(None, Some(-100_000)) }; // 10 ms backoff
            } else {
                crate::ke::thread::yield_now();
            }
            continue;
        }
        consecutive_errs = 0;
        let msg_type = recv.header.Type & 0xFF;
        let data_len = (recv.header.DataLength as usize).min(UMPO_BUF_PAYLOAD);
        let client_pid = recv.header.ClientId.UniqueProcess.addr();
        match msg_type {
            LPC_CONNECTION_REQUEST => {
                if crate::kd::trace_miss() {
                    kprintln!("po-umpo: connect pid={client_pid} len={data_len}");
                }
                let accept_flag = u8::from(clients.len() < MAX_UMPO_CLIENTS);
                let mut comm_h: *mut c_void = core::ptr::null_mut();
                let mut accept_msg = UmpoMessage::zeroed();
                accept_msg.header = recv.header;
                accept_msg.payload[..data_len].copy_from_slice(&recv.payload[..data_len]);
                // SAFETY: kernel-mode accept on valid `LPC_CONNECTION_REQUEST`.
                let acc = unsafe {
                    alpc::NtAlpcAcceptConnectPort(
                        &raw mut comm_h,
                        port_h,
                        0,
                        core::ptr::null(),
                        core::ptr::null(),
                        core::ptr::null_mut(),
                        &raw mut accept_msg.header,
                        core::ptr::null_mut(),
                        accept_flag,
                    )
                };
                if acc == STATUS_SUCCESS && accept_flag != 0 && !comm_h.is_null() {
                    clients.push((client_pid, comm_h.addr()));
                }
            }
            LPC_REQUEST => {
                if crate::kd::trace_miss() {
                    let cmd = if data_len >= 4 {
                        u32::from_le_bytes([
                            recv.payload[0],
                            recv.payload[1],
                            recv.payload[2],
                            recv.payload[3],
                        ])
                    } else {
                        0
                    };
                    kprintln!(
                        "po-umpo: request pid={client_pid} msg_id={} cmd={cmd:#x} len={data_len}",
                        recv.header.MessageId
                    );
                }
                reply = UmpoMessage::zeroed();
                reply.header.ClientId = recv.header.ClientId;
                reply.header.MessageId = recv.header.MessageId;
                reply.header.DataLength = data_len as u16;
                reply.header.TotalLength = (size_of::<PORT_MESSAGE>() + data_len) as u16;
                have_reply = true;
            }
            LPC_PORT_CLOSED | 8 => {
                if let Some(pos) = clients.iter().position(|&(pid, _)| pid == client_pid) {
                    let (_, h) = clients.swap_remove(pos);
                    let _ = crate::ob::handle::close(h as u64);
                }
            }
            _ => {}
        }
    }
}
