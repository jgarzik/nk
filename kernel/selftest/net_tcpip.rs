//! Stage 2 networking proof: Microsoft's inbox Filter Manager (`fltmgr.sys`),
//! NDIS 6.x (`ndis.sys`), NetIO (`netio.sys`), WFP (`fwpkclnt.sys`), TCP/IP
//! (`tcpip.sys`), and Intel PRO/1000 MT miniport (`e1g6032e.sys`).
//!
//! - `net.tcpip.boot`: verifies all Stage 2 services/modules are loaded and
//!   running and core TCP/IP/WFP device objects exist.
//! - `net.tcpip.loopback`: registers a WSK 1.0 client via `netio.sys` and runs
//!   an IPv4 TCP echo over `127.0.0.1:7777`.
//! - `net.tcpip.external`: binds a WSK TCP listener on static IPv4
//!   `10.0.2.15:7778`, signals `NK-NET-TCP-READY` for the host `tcpip-peer`
//!   (which proves ARP resolution, ICMP Echo, and external TCP handshake +
//!   payload echo), accepts the peer connection, echoes the payload, and closes
//!   cleanly.

#![allow(non_snake_case)]

use crate::io::{irp, service};
use crate::kcore::wait::{init_event_raw, reset_event_raw, set_event_raw, wait};
use crate::lib::bootinfo::BootInfo;
use crate::loader;
use crate::memory::pool;
use crate::test::{Group, Report};
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_ntabi::io::{DEVICE_OBJECT, IRP, MDL};
use nk_ntabi::ke::KEVENT;
use nk_ntabi::status::{
    NTSTATUS, STATUS_MORE_PROCESSING_REQUIRED, STATUS_PENDING, STATUS_SUCCESS, nt_success,
};

pub(super) static GROUP: Group = Group {
    names: &["net.tcpip.boot", "net.tcpip.loopback", "net.tcpip.external"],
    run,
    manual: true,
};

pub(super) static GROUPS: &[&Group] = &[&GROUP];

const POOL_TAG: u32 = u32::from_le_bytes(*b"NkTc");
const AF_INET: u16 = 2;
const SOCK_STREAM: u16 = 1;
const IPPROTO_TCP: u32 = 6;
const WSK_FLAG_LISTEN_SOCKET: u32 = 0x0000_0001;
const WSK_VERSION_1_0: u16 = 0x0100;
const SL_INVOKE_ALL: u8 = 0xE0;

const LOOPBACK_PORT: u16 = 7777;
const EXTERNAL_PORT: u16 = 7778;
const LOOPBACK_PAYLOAD: &[u8] = b"NK-TCP-LOOPBACK-PING";
const EXTERNAL_PAYLOAD: &[u8] = b"NK-TCP-EXTERNAL-PING";

#[repr(C)]
struct SockAddrIn {
    sin_family: u16,
    sin_port: u16,
    sin_addr: [u8; 4],
    sin_zero: [u8; 8],
}

const _: () = assert!(size_of::<SockAddrIn>() == 16);

impl SockAddrIn {
    const fn new(ip: [u8; 4], port: u16) -> Self {
        Self {
            sin_family: AF_INET,
            sin_port: port.to_be(),
            sin_addr: ip,
            sin_zero: [0; 8],
        }
    }
}

#[repr(C)]
struct WskClientDispatch {
    version: u16,
    reserved: u16,
    _pad: u32,
    wsk_client_event: *const c_void,
}

const _: () = assert!(size_of::<WskClientDispatch>() == 16);

#[repr(C)]
struct WskClientNpi {
    client_context: *mut c_void,
    dispatch: *const WskClientDispatch,
}

const _: () = assert!(size_of::<WskClientNpi>() == 16);

#[repr(C)]
struct WskRegistration {
    reserved: [u64; 8],
}

#[repr(C)]
struct WskProviderNpi {
    client: *mut c_void,
    dispatch: *const WskProviderDispatch,
}

const _: () = assert!(size_of::<WskProviderNpi>() == 16);

type FnWskRegister = unsafe extern "C" fn(*const WskClientNpi, *mut WskRegistration) -> NTSTATUS;
type FnWskCaptureProviderNpi =
    unsafe extern "C" fn(*mut WskRegistration, u32, *mut WskProviderNpi) -> NTSTATUS;
type FnWskReleaseProviderNpi = unsafe extern "C" fn(*mut WskRegistration);
type FnWskDeregister = unsafe extern "C" fn(*mut WskRegistration);

type FnWskSocket = unsafe extern "C" fn(
    *mut c_void,
    u16,
    u16,
    u32,
    u32,
    *mut c_void,
    *const c_void,
    *mut c_void,
    *mut c_void,
    *mut c_void,
    *mut IRP,
) -> NTSTATUS;

type FnWskSocketConnect = unsafe extern "C" fn(
    *mut c_void,
    u16,
    u32,
    *const SockAddrIn,
    *const SockAddrIn,
    u32,
    *mut c_void,
    *const c_void,
    *mut c_void,
    *mut c_void,
    *mut c_void,
    *mut IRP,
) -> NTSTATUS;

#[repr(C)]
struct WskProviderDispatch {
    version: u16,
    reserved: u16,
    _pad: u32,
    wsk_socket: FnWskSocket,
    wsk_socket_connect: FnWskSocketConnect,
    wsk_control_client: *const c_void,
    wsk_get_address_info: *const c_void,
    wsk_free_address_info: *const c_void,
    wsk_get_name_info: *const c_void,
}

#[repr(C)]
struct WskSocket {
    dispatch: *const c_void,
}

type FnWskCloseSocket = unsafe extern "C" fn(*mut WskSocket, *mut IRP) -> NTSTATUS;
type FnWskBind = unsafe extern "C" fn(*mut WskSocket, *const SockAddrIn, u32, *mut IRP) -> NTSTATUS;
type FnWskAccept = unsafe extern "C" fn(
    *mut WskSocket,
    u32,
    *mut c_void,
    *const c_void,
    *mut SockAddrIn,
    *mut SockAddrIn,
    *mut IRP,
) -> NTSTATUS;
type FnWskConnect =
    unsafe extern "C" fn(*mut WskSocket, *const SockAddrIn, u32, *mut IRP) -> NTSTATUS;
type FnWskSendRecv = unsafe extern "C" fn(*mut WskSocket, *mut WskBuf, u32, *mut IRP) -> NTSTATUS;
type FnWskDisconnect = unsafe extern "C" fn(*mut WskSocket, *mut WskBuf, u32, *mut IRP) -> NTSTATUS;

#[repr(C)]
struct WskProviderListenDispatch {
    wsk_control_socket: *const c_void,
    wsk_close_socket: FnWskCloseSocket,
    wsk_bind: FnWskBind,
    wsk_accept: FnWskAccept,
}

#[repr(C)]
struct WskProviderConnectionDispatch {
    wsk_control_socket: *const c_void,
    wsk_close_socket: FnWskCloseSocket,
    wsk_bind: FnWskBind,
    wsk_connect: FnWskConnect,
    wsk_get_local_address: *const c_void,
    wsk_get_remote_address: *const c_void,
    wsk_send: FnWskSendRecv,
    wsk_receive: FnWskSendRecv,
    wsk_disconnect: FnWskDisconnect,
}

#[repr(C)]
struct WskBuf {
    mdl: *mut MDL,
    offset: u32,
    _pad: u32,
    length: usize,
}

const _: () = assert!(size_of::<WskBuf>() == 24);

#[derive(Copy, Clone)]
struct WskApi {
    register: FnWskRegister,
    capture_npi: FnWskCaptureProviderNpi,
    release_npi: FnWskReleaseProviderNpi,
    deregister: FnWskDeregister,
}

impl WskApi {
    fn resolve() -> Option<Self> {
        // SAFETY: exports resolved from loaded `netio.sys` and cast to their
        // documented Windows x64 WSK 1.0 signatures.
        unsafe {
            macro_rules! sym {
                ($name:literal, $ty:ty) => {
                    core::mem::transmute::<u64, $ty>(loader::module_export("netio.sys", $name)?)
                };
            }
            Some(Self {
                register: sym!(b"WskRegister", FnWskRegister),
                capture_npi: sym!(b"WskCaptureProviderNPI", FnWskCaptureProviderNpi),
                release_npi: sym!(b"WskReleaseProviderNPI", FnWskReleaseProviderNpi),
                deregister: sym!(b"WskDeregister", FnWskDeregister),
            })
        }
    }
}

/// WSK IRP completion routine: signals the caller's `KEVENT` and returns
/// `STATUS_MORE_PROCESSING_REQUIRED` so the caller retains ownership of the IRP.
///
/// # Safety
/// `context` points to a live initialized `KEVENT`.
unsafe extern "C" fn wsk_complete(
    _device: *mut DEVICE_OBJECT,
    _irp: *mut IRP,
    context: *mut c_void,
) -> NTSTATUS {
    if !context.is_null() {
        // SAFETY: per the contract, `context` is the caller's `KEVENT`.
        unsafe { set_event_raw(context.cast(), 0) };
    }
    STATUS_MORE_PROCESSING_REQUIRED
}

/// Reusable caller-owned IRP + completion event for WSK calls.
struct WskIrp {
    irp: *mut IRP,
    event: Box<KEVENT>,
}

impl WskIrp {
    fn new() -> Option<Self> {
        let ptr = irp::alloc(1);
        if ptr.is_null() {
            return None;
        }
        // SAFETY: `KEVENT` is all-zeros valid before `KeInitializeEvent`.
        let mut event = Box::new(unsafe { core::mem::zeroed::<KEVENT>() });
        // SAFETY: initialize as NotificationEvent (0), unsignaled (0).
        unsafe {
            init_event_raw(
                &raw mut *event,
                crate::kcore::EventKind::Notification,
                false,
            )
        };
        Some(Self { irp: ptr, event })
    }

    fn prepare(&mut self) -> *mut IRP {
        let ev_ptr = (&raw mut *self.event).cast::<c_void>();
        // SAFETY: `self.irp` is owned by us and idle; `self.event` outlives the IRP.
        unsafe {
            crate::io::exports::IoReuseIrp(self.irp, STATUS_SUCCESS);
            reset_event_raw(&raw mut *self.event);
            let loc = irp::DrvIrp::from_driver(self.irp)
                .next_location()
                .unwrap()
                .as_ptr();
            (*loc).CompletionRoutine = crate::kcore::seh::DriverFn::some(wsk_complete);
            (*loc).Context = ev_ptr;
            (*loc).Control = SL_INVOKE_ALL;
        }
        self.irp
    }

    fn wait(&mut self, mut status: NTSTATUS, timeout_ms: i64) -> Result<usize, NTSTATUS> {
        if status == STATUS_PENDING {
            let timeout = -(timeout_ms * 10_000);
            // SAFETY: `self.event` is initialized and we are at PASSIVE_LEVEL.
            let wait_st =
                unsafe { wait(Some((&raw mut *self.event).cast()), Some(timeout)) as i32 };
            if wait_st != STATUS_SUCCESS {
                // Cancel the pending WSK IRP and wait briefly for completion so
                // the IRP is not freed while still owned by `tcpip.sys`.
                // SAFETY: `self.irp` is still live.
                unsafe {
                    let _ = crate::io::exports::IoCancelIrp(self.irp);
                    let drain = -(2_000 * 10_000i64);
                    let _ = wait(Some((&raw mut *self.event).cast()), Some(drain));
                }
                return Err(wait_st);
            }
            // SAFETY: completion routine ran, so `IoStatus` is populated.
            status = unsafe { (*self.irp).IoStatus.Status };
        }
        if nt_success(status) {
            // SAFETY: IRP completed; read `IoStatus.Information`.
            Ok(unsafe { (*self.irp).IoStatus.Information })
        } else {
            Err(status)
        }
    }
}

impl Drop for WskIrp {
    fn drop(&mut self) {
        if !self.irp.is_null() {
            // SAFETY: IRP was allocated with `irp::alloc(1)` and is idle.
            unsafe { crate::io::exports::IoFreeIrp(self.irp) };
        }
    }
}

/// Nonpaged buffer paired with a locked MDL for `WSK_BUF`.
struct WskBuffer {
    ptr: *mut u8,
    len: usize,
    mdl: *mut MDL,
}

impl WskBuffer {
    fn new(len: usize) -> Option<Self> {
        let ptr = pool::alloc_zeroed(len, POOL_TAG);
        if ptr.is_null() {
            return None;
        }
        // SAFETY: `ptr` is a live nonpaged allocation of `len` bytes.
        let m = unsafe {
            crate::io::exports::IoAllocateMdl(ptr.cast(), len as u32, 0, 0, core::ptr::null_mut())
        };
        if m.is_null() {
            // SAFETY: pool block is uniquely owned and no longer referenced.
            unsafe { pool::free(ptr) }.ok();
            return None;
        }
        // SAFETY: `m` describes the nonpaged pool block `ptr`.
        unsafe { crate::io::exports::MmBuildMdlForNonPagedPool(m) };
        Some(Self { ptr, len, mdl: m })
    }

    fn as_slice(&self) -> &[u8] {
        // SAFETY: `self.ptr` is valid for `self.len` bytes.
        unsafe { core::slice::from_raw_parts(self.ptr, self.len) }
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `self.ptr` is uniquely owned and valid for `self.len` bytes.
        unsafe { core::slice::from_raw_parts_mut(self.ptr, self.len) }
    }

    fn wsk_buf(&self, offset: u32, length: usize) -> WskBuf {
        WskBuf {
            mdl: self.mdl,
            offset,
            _pad: 0,
            length,
        }
    }
}

impl Drop for WskBuffer {
    fn drop(&mut self) {
        // SAFETY: `self.mdl` was allocated by `IoAllocateMdl`; free before pool block.
        unsafe { crate::io::exports::IoFreeMdl(self.mdl) };
        // SAFETY: pool block is uniquely owned and no longer referenced.
        unsafe { pool::free(self.ptr) }.ok();
    }
}

fn close_socket(sock: *mut WskSocket, irp: &mut WskIrp) {
    if sock.is_null() {
        return;
    }
    // SAFETY: `sock` is a live `WSK_SOCKET` whose dispatch starts with `WSK_PROVIDER_BASIC_DISPATCH`.
    let st = unsafe {
        let disp = (*sock).dispatch.cast::<WskProviderListenDispatch>();
        ((*disp).wsk_close_socket)(sock, irp.prepare())
    };
    irp.wait(st, 5000).ok();
}

fn wsk_send_all(
    sock: *mut WskSocket,
    buf: &WskBuffer,
    len: usize,
    irp: &mut WskIrp,
) -> Result<(), NTSTATUS> {
    let mut sent = 0usize;
    while sent < len {
        let mut wb = buf.wsk_buf(sent as u32, len - sent);
        // SAFETY: `sock` is a live connected `WSK_SOCKET`; `wb` and `irp` outlive wait.
        let st = unsafe {
            let disp = (*sock).dispatch.cast::<WskProviderConnectionDispatch>();
            ((*disp).wsk_send)(sock, &raw mut wb, 0, irp.prepare())
        };
        let n = irp.wait(st, 5000)?;
        if n == 0 {
            return Err(0xC000_0001_u32 as NTSTATUS);
        }
        sent += n;
    }
    Ok(())
}

fn wsk_recv_exact(
    sock: *mut WskSocket,
    buf: &WskBuffer,
    len: usize,
    irp: &mut WskIrp,
    timeout_ms: i64,
) -> Result<(), NTSTATUS> {
    let mut got = 0usize;
    while got < len {
        let mut wb = buf.wsk_buf(got as u32, len - got);
        // SAFETY: `sock` is a live connected `WSK_SOCKET`; `wb` and `irp` outlive wait.
        let st = unsafe {
            let disp = (*sock).dispatch.cast::<WskProviderConnectionDispatch>();
            ((*disp).wsk_receive)(sock, &raw mut wb, 0, irp.prepare())
        };
        let n = irp.wait(st, timeout_ms)?;
        if n == 0 {
            return Err(0xC000_020C_u32 as NTSTATUS); // STATUS_CONNECTION_DISCONNECTED
        }
        got += n;
    }
    Ok(())
}

fn test_loopback(provider: &WskProviderNpi) -> Result<String, String> {
    let mut irp_a = WskIrp::new().ok_or_else(|| String::from("IoAllocateIrp failed"))?;
    let mut irp_b = WskIrp::new().ok_or_else(|| String::from("IoAllocateIrp failed"))?;

    // 1. Create and bind listening socket on 127.0.0.1:7777.
    // SAFETY: `provider.dispatch` is a captured WSK 1.0 provider dispatch table.
    let listen_st = unsafe {
        ((*provider.dispatch).wsk_socket)(
            provider.client,
            AF_INET,
            SOCK_STREAM,
            IPPROTO_TCP,
            WSK_FLAG_LISTEN_SOCKET,
            core::ptr::null_mut(),
            core::ptr::null(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            irp_a.prepare(),
        )
    };
    let listen_sock = irp_a
        .wait(listen_st, 5000)
        .map_err(|s| alloc::format!("WskSocket(LISTEN) failed: {s:#010x}"))?
        as *mut WskSocket;

    let res = (|| -> Result<String, String> {
        let listen_addr = SockAddrIn::new([127, 0, 0, 1], LOOPBACK_PORT);
        // SAFETY: `listen_sock` is a valid WSK listening socket.
        let bind_st = unsafe {
            let disp = (*listen_sock).dispatch.cast::<WskProviderListenDispatch>();
            ((*disp).wsk_bind)(listen_sock, &raw const listen_addr, 0, irp_a.prepare())
        };
        irp_a
            .wait(bind_st, 5000)
            .map_err(|s| alloc::format!("WskBind(127.0.0.1:{LOOPBACK_PORT}) failed: {s:#010x}"))?;

        // 2. Post asynchronous WskAccept on `irp_a` before connecting on `irp_b`.
        let mut accepted_local = SockAddrIn::new([0; 4], 0);
        let mut accepted_remote = SockAddrIn::new([0; 4], 0);
        // SAFETY: `listen_sock` is bound; `irp_a` stays alive until `wait` below.
        let accept_st = unsafe {
            let disp = (*listen_sock).dispatch.cast::<WskProviderListenDispatch>();
            ((*disp).wsk_accept)(
                listen_sock,
                0,
                core::ptr::null_mut(),
                core::ptr::null(),
                &raw mut accepted_local,
                &raw mut accepted_remote,
                irp_a.prepare(),
            )
        };

        // 3. Connect client socket via WskSocketConnect to 127.0.0.1:7777.
        let client_local = SockAddrIn::new([127, 0, 0, 1], 0);
        // SAFETY: `provider.dispatch` is valid; `client_local` and `listen_addr` live through wait.
        let conn_st = unsafe {
            ((*provider.dispatch).wsk_socket_connect)(
                provider.client,
                SOCK_STREAM,
                IPPROTO_TCP,
                &raw const client_local,
                &raw const listen_addr,
                0,
                core::ptr::null_mut(),
                core::ptr::null(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                irp_b.prepare(),
            )
        };
        let client_sock = irp_b.wait(conn_st, 5000).map_err(|s| {
            alloc::format!("WskSocketConnect(127.0.0.1:{LOOPBACK_PORT}) failed: {s:#010x}")
        })? as *mut WskSocket;

        let accepted_sock = match irp_a.wait(accept_st, 5000) {
            Ok(ptr) => ptr as *mut WskSocket,
            Err(s) => {
                close_socket(client_sock, &mut irp_b);
                return Err(alloc::format!("WskAccept(loopback) failed: {s:#010x}"));
            }
        };

        let mut tx = WskBuffer::new(LOOPBACK_PAYLOAD.len())
            .ok_or_else(|| String::from("WskBuffer alloc failed"))?;
        let srv_rx = WskBuffer::new(LOOPBACK_PAYLOAD.len())
            .ok_or_else(|| String::from("WskBuffer alloc failed"))?;
        let cli_rx = WskBuffer::new(LOOPBACK_PAYLOAD.len())
            .ok_or_else(|| String::from("WskBuffer alloc failed"))?;
        tx.as_mut_slice().copy_from_slice(LOOPBACK_PAYLOAD);

        let xfer = (|| -> Result<(), String> {
            // Client -> Server
            wsk_send_all(client_sock, &tx, LOOPBACK_PAYLOAD.len(), &mut irp_b)
                .map_err(|s| alloc::format!("loopback client WskSend failed: {s:#010x}"))?;
            wsk_recv_exact(
                accepted_sock,
                &srv_rx,
                LOOPBACK_PAYLOAD.len(),
                &mut irp_a,
                5000,
            )
            .map_err(|s| alloc::format!("loopback server WskReceive failed: {s:#010x}"))?;
            if srv_rx.as_slice() != LOOPBACK_PAYLOAD {
                return Err(String::from("loopback server received mismatched payload"));
            }

            // Server -> Client echo
            wsk_send_all(accepted_sock, &srv_rx, LOOPBACK_PAYLOAD.len(), &mut irp_a)
                .map_err(|s| alloc::format!("loopback server WskSend failed: {s:#010x}"))?;
            wsk_recv_exact(
                client_sock,
                &cli_rx,
                LOOPBACK_PAYLOAD.len(),
                &mut irp_b,
                5000,
            )
            .map_err(|s| alloc::format!("loopback client WskReceive failed: {s:#010x}"))?;
            if cli_rx.as_slice() != LOOPBACK_PAYLOAD {
                return Err(String::from("loopback client echo mismatch"));
            }
            Ok(())
        })();

        close_socket(client_sock, &mut irp_b);
        close_socket(accepted_sock, &mut irp_a);
        xfer?;
        Ok(alloc::format!(
            "127.0.0.1:{LOOPBACK_PORT} WSK TCP echo ({} bytes) ok",
            LOOPBACK_PAYLOAD.len()
        ))
    })();

    close_socket(listen_sock, &mut irp_a);
    res
}

fn test_external(provider: &WskProviderNpi) -> Result<String, String> {
    let mut irp_a = WskIrp::new().ok_or_else(|| String::from("IoAllocateIrp failed"))?;

    // 1. Create listening socket and wait until 10.0.2.15 is assigned on e1g6032e
    //    (binding to 10.0.2.15:7778 succeeds once tcpip.sys finishes adapter init).
    // SAFETY: `provider.dispatch` is a captured WSK 1.0 provider dispatch table.
    let listen_st = unsafe {
        ((*provider.dispatch).wsk_socket)(
            provider.client,
            AF_INET,
            SOCK_STREAM,
            IPPROTO_TCP,
            WSK_FLAG_LISTEN_SOCKET,
            core::ptr::null_mut(),
            core::ptr::null(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            irp_a.prepare(),
        )
    };
    let listen_sock = irp_a
        .wait(listen_st, 5000)
        .map_err(|s| alloc::format!("WskSocket(EXTERNAL LISTEN) failed: {s:#010x}"))?
        as *mut WskSocket;

    let res = (|| -> Result<String, String> {
        let bind_addr = SockAddrIn::new([10, 0, 2, 15], EXTERNAL_PORT);
        let mut bound = false;
        let mut last_bind_err: NTSTATUS = STATUS_SUCCESS;
        for _ in 0..40 {
            // SAFETY: `listen_sock` is a valid WSK listening socket.
            let bind_st = unsafe {
                let disp = (*listen_sock).dispatch.cast::<WskProviderListenDispatch>();
                ((*disp).wsk_bind)(listen_sock, &raw const bind_addr, 0, irp_a.prepare())
            };
            match irp_a.wait(bind_st, 2000) {
                Ok(_) => {
                    bound = true;
                    break;
                }
                Err(s) => {
                    last_bind_err = s;
                    let mut delay = -(200 * 10_000i64);
                    // SAFETY: sleep 200ms at PASSIVE_LEVEL before retrying WskBind.
                    let _ = unsafe {
                        crate::kcore::exports::KeDelayExecutionThread(0, 0, &raw mut delay)
                    };
                }
            }
        }
        if !bound {
            return Err(alloc::format!(
                "WskBind(10.0.2.15:{EXTERNAL_PORT}) failed after 8s: {last_bind_err:#010x}"
            ));
        }

        // 2. Post WskAccept first, then print `NK-NET-TCP-READY` so the host
        //    `tcpip-peer` starts ARP -> ICMP -> TCP against 10.0.2.15:7778.
        let mut local_out = SockAddrIn::new([0; 4], 0);
        let mut remote_out = SockAddrIn::new([0; 4], 0);
        // SAFETY: `listen_sock` is bound on 10.0.2.15:7778.
        let accept_st = unsafe {
            let disp = (*listen_sock).dispatch.cast::<WskProviderListenDispatch>();
            ((*disp).wsk_accept)(
                listen_sock,
                0,
                core::ptr::null_mut(),
                core::ptr::null(),
                &raw mut local_out,
                &raw mut remote_out,
                irp_a.prepare(),
            )
        };
        kprintln!("NK-NET-TCP-READY 10.0.2.15:{EXTERNAL_PORT}");

        let conn_sock = irp_a
            .wait(accept_st, 20_000)
            .map_err(|s| alloc::format!("WskAccept(10.0.2.15:{EXTERNAL_PORT}) failed: {s:#010x}"))?
            as *mut WskSocket;

        let buf = WskBuffer::new(EXTERNAL_PAYLOAD.len())
            .ok_or_else(|| String::from("WskBuffer alloc failed"))?;

        let echo_res = (|| -> Result<(), String> {
            wsk_recv_exact(conn_sock, &buf, EXTERNAL_PAYLOAD.len(), &mut irp_a, 10_000)
                .map_err(|s| alloc::format!("external WskReceive failed: {s:#010x}"))?;
            if buf.as_slice() != EXTERNAL_PAYLOAD {
                return Err(String::from("external peer payload mismatch"));
            }
            wsk_send_all(conn_sock, &buf, EXTERNAL_PAYLOAD.len(), &mut irp_a)
                .map_err(|s| alloc::format!("external WskSend failed: {s:#010x}"))?;
            // Graceful half-close so peer sees clean FIN after receiving the echo.
            // SAFETY: `conn_sock` is a live connected WSK socket.
            let disc_st = unsafe {
                let disp = (*conn_sock)
                    .dispatch
                    .cast::<WskProviderConnectionDispatch>();
                ((*disp).wsk_disconnect)(conn_sock, core::ptr::null_mut(), 0, irp_a.prepare())
            };
            irp_a.wait(disc_st, 3000).ok();
            Ok(())
        })();

        close_socket(conn_sock, &mut irp_a);
        echo_res?;
        Ok(alloc::format!(
            "10.0.2.15:{EXTERNAL_PORT} accepted peer {}.{}.{}.{}:{} and echoed {} bytes",
            remote_out.sin_addr[0],
            remote_out.sin_addr[1],
            remote_out.sin_addr[2],
            remote_out.sin_addr[3],
            u16::from_be(remote_out.sin_port),
            EXTERNAL_PAYLOAD.len(),
        ))
    })();

    close_socket(listen_sock, &mut irp_a);
    res
}

fn exists(name: &str) -> bool {
    let wide: Vec<u16> = name.encode_utf16().collect();
    crate::object::lookup(None, &wide).is_ok_and(|(_, rest)| rest.is_empty())
}

fn run(r: &mut Report, _: &BootInfo) {
    if [
        "fltmgr.sys",
        "ndis.sys",
        "netio.sys",
        "fwpkclnt.sys",
        "tcpip.sys",
        "tdi.sys",
        "afd.sys",
        "e1g6032e.sys",
    ]
    .iter()
    .any(|file| loader::boot_file(file).is_none())
    {
        r.skip_rest(format_args!("Stage 2 networking binaries not provided"));
        return;
    }

    crate::pnp::settle();
    crate::test::keeps_what_it_started();

    let fltmgr_ok = service::running("FltMgr");
    let ndis_ok = service::running("NDIS");
    let tcpip_ok = service::running("Tcpip");
    let afd_ok = service::running("AFD");
    let e1g60_ok = service::running("E1G60");
    let netio_ok = loader::module_named("netio.sys").is_some();
    let fwp_ok = loader::module_named("fwpkclnt.sys").is_some();
    let tdi_ok = loader::module_named("tdi.sys").is_some();
    let ale_ok = exists("\\Device\\WfpAle");
    let wfp_ok = exists("\\Device\\WFP");

    if fltmgr_ok
        && ndis_ok
        && tcpip_ok
        && afd_ok
        && e1g60_ok
        && netio_ok
        && fwp_ok
        && tdi_ok
        && ale_ok
        && wfp_ok
    {
        r.ok_with(
            "net.tcpip.boot",
            format_args!(
                "FltMgr + NDIS + netio + fwpkclnt + Tcpip + tdi + AFD + E1G60 running; \\Device\\WfpAle and \\Device\\WFP present"
            ),
        );
    } else {
        r.fail(
            "net.tcpip.boot",
            format_args!(
                "fltmgr={fltmgr_ok} ndis={ndis_ok} tcpip={tcpip_ok} afd={afd_ok} e1g60={e1g60_ok} netio={netio_ok} fwp={fwp_ok} tdi={tdi_ok} ale={ale_ok} wfp={wfp_ok}"
            ),
        );
        r.skip("net.tcpip.loopback", format_args!("TCP/IP boot failed"));
        r.skip("net.tcpip.external", format_args!("TCP/IP boot failed"));
        return;
    }

    let Some(api) = WskApi::resolve() else {
        r.fail(
            "net.tcpip.loopback",
            format_args!("failed to resolve WSK exports from netio.sys"),
        );
        r.skip(
            "net.tcpip.external",
            format_args!("WSK exports unavailable"),
        );
        return;
    };

    let client_dispatch = WskClientDispatch {
        version: WSK_VERSION_1_0,
        reserved: 0,
        _pad: 0,
        wsk_client_event: core::ptr::null(),
    };
    let client_npi = WskClientNpi {
        client_context: core::ptr::null_mut(),
        dispatch: &raw const client_dispatch,
    };
    let mut registration = WskRegistration { reserved: [0; 8] };
    // SAFETY: `client_npi` and `registration` stay valid until `WskDeregister`.
    let reg_st = unsafe { (api.register)(&raw const client_npi, &raw mut registration) };
    if !nt_success(reg_st) {
        r.fail(
            "net.tcpip.loopback",
            format_args!("WskRegister failed: {reg_st:#010x}"),
        );
        r.skip("net.tcpip.external", format_args!("WskRegister failed"));
        return;
    }

    let mut provider = WskProviderNpi {
        client: core::ptr::null_mut(),
        dispatch: core::ptr::null(),
    };
    // SAFETY: capture WSK provider NPI registered by `tcpip.sys` (up to 5s).
    let cap_st = unsafe { (api.capture_npi)(&raw mut registration, 5000, &raw mut provider) };
    if !nt_success(cap_st) || provider.dispatch.is_null() {
        // SAFETY: deregister WSK client on capture failure.
        unsafe { (api.deregister)(&raw mut registration) };
        r.fail(
            "net.tcpip.loopback",
            format_args!("WskCaptureProviderNPI failed: {cap_st:#010x}"),
        );
        r.skip(
            "net.tcpip.external",
            format_args!("WskCaptureProviderNPI failed"),
        );
        return;
    }

    match test_loopback(&provider) {
        Ok(detail) => r.ok_with("net.tcpip.loopback", format_args!("{detail}")),
        Err(err) => r.fail("net.tcpip.loopback", format_args!("{err}")),
    }

    match test_external(&provider) {
        Ok(detail) => r.ok_with("net.tcpip.external", format_args!("{detail}")),
        Err(err) => r.fail("net.tcpip.external", format_args!("{err}")),
    }

    // SAFETY: all sockets closed; release provider NPI and deregister client.
    unsafe {
        (api.release_npi)(&raw mut registration);
        (api.deregister)(&raw mut registration);
    }
}
