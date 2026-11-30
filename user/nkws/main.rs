//! NK Stage 3 userspace Winsock2 proof binary (`nkws.exe`, staged as
//! `C:\Windows\System32\wininit.exe` under `smss.exe` -> `csrss.exe`).
//!
//! Imports unmodified Microsoft `ws2_32.dll` and `kernel32.dll` via stable-Rust
//! `raw-dylib` (backed by `mswsock.dll` + `wshtcpip.dll` -> `afd.sys` ->
//! `tcpip.sys` -> `e1g6032e.sys`) and proves:
//! 1. Loopback IPv4 TCP echo (`127.0.0.1:17777`) exercising `WSAStartup`,
//!    `socket`, `setsockopt(SO_REUSEADDR)`, `bind`, `listen`, `accept`,
//!    `connect`, `getsockname`, `select`, `send`, `recv`, `closesocket`.
//! 2. Loopback IPv4 UDP echo (`127.0.0.1:17778`) exercising `sendto`/`recvfrom`.
//! 3. External IPv4 TCP echo (`10.0.2.15:7778`) against host `winsock-peer`.
//! 4. External IPv4 UDP echo (`10.0.2.15:7779`) against host `winsock-peer`.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::fmt::{self, Write};
use core::mem::size_of;
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicI32, AtomicU32, Ordering};

type Handle = *mut c_void;
type Socket = usize;
type NtStatus = i32;

const INVALID_SOCKET: Socket = usize::MAX;
const SOCKET_ERROR: i32 = -1;
const AF_INET: i32 = 2;
const AF_INET6: i32 = 23;
const SOCK_STREAM: i32 = 1;
const SOCK_DGRAM: i32 = 2;
const IPPROTO_TCP: i32 = 6;
const IPPROTO_UDP: i32 = 17;
const SOL_SOCKET: i32 = 0xFFFF;
const SO_REUSEADDR: i32 = 0x0004;
const OBJ_CASE_INSENSITIVE: u32 = 0x40;
const EVENT_ALL_ACCESS: u32 = 0x001F_0003;
const STATUS_SUCCESS: NtStatus = 0;

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: Handle,
    object_name: *const UnicodeString,
    attributes: u32,
    security_descriptor: *mut c_void,
    security_qos: *mut c_void,
}

#[repr(C)]
struct WsaData {
    version: u16,
    high_version: u16,
    max_sockets: u16,
    max_udp_dg: u16,
    vendor_info: *mut u8,
    description: [u8; 257],
    system_status: [u8; 129],
    _pad: [u8; 6],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockAddrIn {
    sin_family: u16,
    sin_port: u16,
    sin_addr: [u8; 4],
    sin_zero: [u8; 8],
}

impl SockAddrIn {
    const fn new(ip: [u8; 4], port: u16) -> Self {
        Self {
            sin_family: AF_INET as u16,
            sin_port: port.to_be(),
            sin_addr: ip,
            sin_zero: [0; 8],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockAddrIn6 {
    sin6_family: u16,
    sin6_port: u16,
    sin6_flowinfo: u32,
    sin6_addr: [u8; 16],
    sin6_scope_id: u32,
}

const _: () = assert!(size_of::<SockAddrIn6>() == 28);

impl SockAddrIn6 {
    const fn new(addr: [u8; 16], port: u16, scope_id: u32) -> Self {
        Self {
            sin6_family: AF_INET6 as u16,
            sin6_port: port.to_be(),
            sin6_flowinfo: 0,
            sin6_addr: addr,
            sin6_scope_id: scope_id,
        }
    }
}

#[repr(C)]
struct FdSet {
    fd_count: u32,
    _pad: u32,
    fd_array: [Socket; 64],
}

#[repr(C)]
struct TimeVal {
    tv_sec: i32,
    tv_usec: i32,
}

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn NtDisplayString(string: *const UnicodeString) -> NtStatus;
    fn NtOpenEvent(
        event_handle: *mut Handle,
        desired_access: u32,
        object_attributes: *const ObjectAttributes,
    ) -> NtStatus;
    fn NtSetEvent(event_handle: Handle, previous_state: *mut i32) -> NtStatus;
    fn NtClose(handle: Handle) -> NtStatus;
}

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn CreateThread(
        thread_attributes: *const c_void,
        stack_size: usize,
        start_address: unsafe extern "system" fn(*mut c_void) -> u32,
        parameter: *mut c_void,
        creation_flags: u32,
        thread_id: *mut u32,
    ) -> Handle;
    fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
    fn CloseHandle(handle: Handle) -> i32;
    fn Sleep(milliseconds: u32);
    fn ExitProcess(exit_code: u32) -> !;
}

#[link(name = "ws2_32", kind = "raw-dylib")]
unsafe extern "system" {
    fn WSAStartup(version_requested: u16, wsa_data: *mut WsaData) -> i32;
    fn WSACleanup() -> i32;
    fn WSAGetLastError() -> i32;
    fn socket(af: i32, sock_type: i32, protocol: i32) -> Socket;
    fn setsockopt(s: Socket, level: i32, optname: i32, optval: *const u8, optlen: i32) -> i32;
    #[link_name = "bind"]
    fn sys_bind(s: Socket, name: *const c_void, namelen: i32) -> i32;
    fn listen(s: Socket, backlog: i32) -> i32;
    #[link_name = "accept"]
    fn sys_accept(s: Socket, addr: *mut c_void, addrlen: *mut i32) -> Socket;
    #[link_name = "connect"]
    fn sys_connect(s: Socket, name: *const c_void, namelen: i32) -> i32;
    #[link_name = "getsockname"]
    fn sys_getsockname(s: Socket, name: *mut c_void, namelen: *mut i32) -> i32;
    fn select(
        nfds: i32,
        readfds: *mut FdSet,
        writefds: *mut FdSet,
        exceptfds: *mut FdSet,
        timeout: *const TimeVal,
    ) -> i32;
    fn send(s: Socket, buf: *const u8, len: i32, flags: i32) -> i32;
    fn recv(s: Socket, buf: *mut u8, len: i32, flags: i32) -> i32;
    #[link_name = "sendto"]
    fn sys_sendto(
        s: Socket,
        buf: *const u8,
        len: i32,
        flags: i32,
        to: *const c_void,
        tolen: i32,
    ) -> i32;
    #[link_name = "recvfrom"]
    fn sys_recvfrom(
        s: Socket,
        buf: *mut u8,
        len: i32,
        flags: i32,
        from: *mut c_void,
        fromlen: *mut i32,
    ) -> i32;
    fn closesocket(s: Socket) -> i32;
}

/// # Safety
/// Same as WinSock2 `bind`.
unsafe fn bind(s: Socket, name: *const SockAddrIn, namelen: i32) -> i32 {
    // SAFETY: per caller contract.
    unsafe { sys_bind(s, name.cast(), namelen) }
}
/// # Safety
/// Same as WinSock2 `accept`.
unsafe fn accept(s: Socket, addr: *mut SockAddrIn, addrlen: *mut i32) -> Socket {
    // SAFETY: per caller contract.
    unsafe { sys_accept(s, addr.cast(), addrlen) }
}
/// # Safety
/// Same as WinSock2 `connect`.
unsafe fn connect(s: Socket, name: *const SockAddrIn, namelen: i32) -> i32 {
    // SAFETY: per caller contract.
    unsafe { sys_connect(s, name.cast(), namelen) }
}
/// # Safety
/// Same as WinSock2 `getsockname`.
unsafe fn getsockname(s: Socket, name: *mut SockAddrIn, namelen: *mut i32) -> i32 {
    // SAFETY: per caller contract.
    unsafe { sys_getsockname(s, name.cast(), namelen) }
}
/// # Safety
/// Same as WinSock2 `sendto`.
unsafe fn sendto(
    s: Socket,
    buf: *const u8,
    len: i32,
    flags: i32,
    to: *const SockAddrIn,
    tolen: i32,
) -> i32 {
    // SAFETY: per caller contract.
    unsafe { sys_sendto(s, buf, len, flags, to.cast(), tolen) }
}
/// # Safety
/// Same as WinSock2 `recvfrom`.
unsafe fn recvfrom(
    s: Socket,
    buf: *mut u8,
    len: i32,
    flags: i32,
    from: *mut SockAddrIn,
    fromlen: *mut i32,
) -> i32 {
    // SAFETY: per caller contract.
    unsafe { sys_recvfrom(s, buf, len, flags, from.cast(), fromlen) }
}
/// # Safety
/// Same as WinSock2 `bind` for IPv6.
unsafe fn bind6(s: Socket, name: *const SockAddrIn6, namelen: i32) -> i32 {
    // SAFETY: per caller contract.
    unsafe { sys_bind(s, name.cast(), namelen) }
}
/// # Safety
/// Same as WinSock2 `accept` for IPv6.
unsafe fn accept6(s: Socket, addr: *mut SockAddrIn6, addrlen: *mut i32) -> Socket {
    // SAFETY: per caller contract.
    unsafe { sys_accept(s, addr.cast(), addrlen) }
}
/// # Safety
/// Same as WinSock2 `connect` for IPv6.
unsafe fn connect6(s: Socket, name: *const SockAddrIn6, namelen: i32) -> i32 {
    // SAFETY: per caller contract.
    unsafe { sys_connect(s, name.cast(), namelen) }
}
/// # Safety
/// Same as WinSock2 `sendto` for IPv6.
unsafe fn sendto6(
    s: Socket,
    buf: *const u8,
    len: i32,
    flags: i32,
    to: *const SockAddrIn6,
    tolen: i32,
) -> i32 {
    // SAFETY: per caller contract.
    unsafe { sys_sendto(s, buf, len, flags, to.cast(), tolen) }
}
/// # Safety
/// Same as WinSock2 `recvfrom` for IPv6.
unsafe fn recvfrom6(
    s: Socket,
    buf: *mut u8,
    len: i32,
    flags: i32,
    from: *mut SockAddrIn6,
    fromlen: *mut i32,
) -> i32 {
    // SAFETY: per caller contract.
    unsafe { sys_recvfrom(s, buf, len, flags, from.cast(), fromlen) }
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    display_ascii(b"NKWS panic\n");
    signal_event("\\BaseNamedObjects\\NkWinsockDone");
    // SAFETY: terminates current process cleanly.
    unsafe { ExitProcess(0xDEAD) }
}

struct LineBuf {
    buf: [u8; 512],
    len: usize,
}

impl LineBuf {
    const fn new() -> Self {
        Self {
            buf: [0; 512],
            len: 0,
        }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl Write for LineBuf {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        let avail = self.buf.len().saturating_sub(self.len);
        let n = bytes.len().min(avail);
        self.buf[self.len..self.len + n].copy_from_slice(&bytes[..n]);
        self.len += n;
        Ok(())
    }
}

fn wide_buf<const N: usize>(s: &str) -> ([u16; N], usize) {
    let mut out = [0u16; N];
    let mut n = 0usize;
    for ch in s.encode_utf16() {
        if n + 1 >= N {
            break;
        }
        out[n] = ch;
        n += 1;
    }
    (out, n)
}

fn display_ascii(msg: &[u8]) {
    let mut w = [0u16; 128];
    let mut i = 0;
    while i < msg.len() {
        let chunk = (msg.len() - i).min(w.len());
        for (dst, &b) in w[..chunk].iter_mut().zip(&msg[i..i + chunk]) {
            *dst = u16::from(b);
        }
        let us = UnicodeString {
            length: (chunk * 2) as u16,
            maximum_length: (chunk * 2) as u16,
            buffer: w.as_mut_ptr(),
        };
        // SAFETY: `us` points to valid UTF-16 on the stack.
        unsafe {
            let _ = NtDisplayString(&raw const us);
        }
        i += chunk;
    }
}

fn log_line(args: fmt::Arguments<'_>) {
    let mut lb = LineBuf::new();
    let _ = lb.write_fmt(args);
    let _ = lb.write_str("\n");
    display_ascii(lb.as_bytes());
}

fn signal_event(name: &str) {
    let (ebuf, elen) = wide_buf::<64>(name);
    let eus = UnicodeString {
        length: (elen * 2) as u16,
        maximum_length: (elen * 2) as u16,
        buffer: ebuf.as_ptr().cast_mut(),
    };
    let eoa = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: core::ptr::null_mut(),
        object_name: &raw const eus,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: core::ptr::null_mut(),
        security_qos: core::ptr::null_mut(),
    };
    let mut eh: Handle = core::ptr::null_mut();
    // SAFETY: stack structs are valid.
    if unsafe { NtOpenEvent(&raw mut eh, EVENT_ALL_ACCESS, &raw const eoa) } == STATUS_SUCCESS {
        // SAFETY: `eh` is a valid event handle.
        unsafe {
            let _ = NtSetEvent(eh, core::ptr::null_mut());
            let _ = NtClose(eh);
        }
    }
}

fn wsa_err() -> i32 {
    // SAFETY: `WSAGetLastError` reads per-thread Winsock error state.
    unsafe { WSAGetLastError() }
}

// Loopback server synchronization state (atomics only; no `static mut`).
static LO_TCP_STATE: AtomicU32 = AtomicU32::new(0); // 1 = ready, 2 = failed
static LO_TCP_ERR: AtomicI32 = AtomicI32::new(0);
static LO_UDP_STATE: AtomicU32 = AtomicU32::new(0);
static LO_UDP_ERR: AtomicI32 = AtomicI32::new(0);

const LO_TCP_PORT: u16 = 17777;
const LO_UDP_PORT: u16 = 17778;
const EXT_TCP_PORT: u16 = 7778;
const EXT_UDP_PORT: u16 = 7779;

/// Loopback TCP echo server thread on `127.0.0.1:17777`.
///
/// # Safety
/// Invoked by `kernel32!CreateThread` with null parameter.
unsafe extern "system" fn loopback_tcp_server(_param: *mut c_void) -> u32 {
    // SAFETY: standard Winsock2 calls with valid stack structures.
    let srv = unsafe { socket(AF_INET, SOCK_STREAM, IPPROTO_TCP) };
    if srv == INVALID_SOCKET {
        LO_TCP_ERR.store(wsa_err(), Ordering::Release);
        LO_TCP_STATE.store(2, Ordering::Release);
        return 1;
    }
    let one: i32 = 1;
    // SAFETY: `one` is a valid 4-byte `BOOL` option value.
    let _ = unsafe {
        setsockopt(
            srv,
            SOL_SOCKET,
            SO_REUSEADDR,
            (&raw const one).cast::<u8>(),
            size_of::<i32>() as i32,
        )
    };
    let addr = SockAddrIn::new([127, 0, 0, 1], LO_TCP_PORT);
    // SAFETY: `addr` is a valid `SOCKADDR_IN`.
    if unsafe { bind(srv, &raw const addr, size_of::<SockAddrIn>() as i32) } == SOCKET_ERROR {
        LO_TCP_ERR.store(wsa_err(), Ordering::Release);
        LO_TCP_STATE.store(2, Ordering::Release);
        // SAFETY: valid socket.
        unsafe {
            let _ = closesocket(srv);
        }
        return 2;
    }
    // SAFETY: `srv` is bound.
    if unsafe { listen(srv, 4) } == SOCKET_ERROR {
        LO_TCP_ERR.store(wsa_err(), Ordering::Release);
        LO_TCP_STATE.store(2, Ordering::Release);
        // SAFETY: valid socket.
        unsafe {
            let _ = closesocket(srv);
        }
        return 3;
    }
    LO_TCP_STATE.store(1, Ordering::Release);

    let mut peer = SockAddrIn::new([0; 4], 0);
    let mut peer_len = size_of::<SockAddrIn>() as i32;
    // SAFETY: `peer` and `peer_len` are writable stack locals.
    let conn = unsafe { accept(srv, &raw mut peer, &raw mut peer_len) };
    if conn == INVALID_SOCKET {
        LO_TCP_ERR.store(wsa_err(), Ordering::Release);
        // SAFETY: valid socket.
        unsafe {
            let _ = closesocket(srv);
        }
        return 4;
    }
    let mut buf = [0u8; 64];
    // SAFETY: `buf` is writable.
    let n = unsafe { recv(conn, buf.as_mut_ptr(), buf.len() as i32, 0) };
    if n > 0 {
        // SAFETY: `buf[..n]` is initialized.
        let _ = unsafe { send(conn, buf.as_ptr(), n, 0) };
    }
    // SAFETY: valid sockets.
    unsafe {
        let _ = closesocket(conn);
        let _ = closesocket(srv);
    }
    if n > 0 { 0 } else { 5 }
}

/// Loopback UDP echo server thread on `127.0.0.1:17778`.
///
/// # Safety
/// Invoked by `kernel32!CreateThread` with null parameter.
unsafe extern "system" fn loopback_udp_server(_param: *mut c_void) -> u32 {
    // SAFETY: standard Winsock2 call.
    let srv = unsafe { socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP) };
    if srv == INVALID_SOCKET {
        LO_UDP_ERR.store(wsa_err(), Ordering::Release);
        LO_UDP_STATE.store(2, Ordering::Release);
        return 1;
    }
    let addr = SockAddrIn::new([127, 0, 0, 1], LO_UDP_PORT);
    // SAFETY: `addr` is a valid `SOCKADDR_IN`.
    if unsafe { bind(srv, &raw const addr, size_of::<SockAddrIn>() as i32) } == SOCKET_ERROR {
        LO_UDP_ERR.store(wsa_err(), Ordering::Release);
        LO_UDP_STATE.store(2, Ordering::Release);
        // SAFETY: valid socket.
        unsafe {
            let _ = closesocket(srv);
        }
        return 2;
    }
    LO_UDP_STATE.store(1, Ordering::Release);

    let mut peer = SockAddrIn::new([0; 4], 0);
    let mut peer_len = size_of::<SockAddrIn>() as i32;
    let mut buf = [0u8; 64];
    // SAFETY: stack buffers are valid.
    let n = unsafe {
        recvfrom(
            srv,
            buf.as_mut_ptr(),
            buf.len() as i32,
            0,
            &raw mut peer,
            &raw mut peer_len,
        )
    };
    if n > 0 {
        // SAFETY: `buf[..n]` and `peer` are initialized.
        let _ = unsafe { sendto(srv, buf.as_ptr(), n, 0, &raw const peer, peer_len) };
    }
    // SAFETY: valid socket.
    unsafe {
        let _ = closesocket(srv);
    }
    if n > 0 { 0 } else { 3 }
}

fn test_loopback_tcp() -> bool {
    LO_TCP_STATE.store(0, Ordering::Release);
    let mut tid = 0u32;
    // SAFETY: `loopback_tcp_server` has the exact `LPTHREAD_START_ROUTINE` ABI.
    let th = unsafe {
        CreateThread(
            core::ptr::null(),
            0,
            loopback_tcp_server,
            core::ptr::null_mut(),
            0,
            &raw mut tid,
        )
    };
    if th.is_null() {
        log_line(format_args!("NKWS lo-tcp CreateThread failed"));
        return false;
    }
    for _ in 0..200 {
        let st = LO_TCP_STATE.load(Ordering::Acquire);
        if st != 0 {
            break;
        }
        // SAFETY: sleep 10ms waiting for server bind/listen.
        unsafe { Sleep(10) };
    }
    if LO_TCP_STATE.load(Ordering::Acquire) != 1 {
        log_line(format_args!(
            "NKWS lo-tcp server init failed err={}",
            LO_TCP_ERR.load(Ordering::Acquire)
        ));
        // SAFETY: close thread handle.
        unsafe {
            let _ = CloseHandle(th);
        }
        return false;
    }

    // SAFETY: standard Winsock2 calls.
    let cli = unsafe { socket(AF_INET, SOCK_STREAM, IPPROTO_TCP) };
    if cli == INVALID_SOCKET {
        log_line(format_args!("NKWS lo-tcp client socket err={}", wsa_err()));
        // SAFETY: close handle.
        unsafe {
            let _ = CloseHandle(th);
        }
        return false;
    }
    let dst = SockAddrIn::new([127, 0, 0, 1], LO_TCP_PORT);
    // SAFETY: valid address.
    if unsafe { connect(cli, &raw const dst, size_of::<SockAddrIn>() as i32) } == SOCKET_ERROR {
        log_line(format_args!("NKWS lo-tcp connect err={}", wsa_err()));
        // SAFETY: cleanup.
        unsafe {
            let _ = closesocket(cli);
            let _ = CloseHandle(th);
        }
        return false;
    }
    let mut local = SockAddrIn::new([0; 4], 0);
    let mut local_len = size_of::<SockAddrIn>() as i32;
    // SAFETY: valid stack locals.
    let gsn = unsafe { getsockname(cli, &raw mut local, &raw mut local_len) };

    let payload = b"nk-winsock-lo-tcp";
    // SAFETY: `payload` is valid.
    let sent = unsafe { send(cli, payload.as_ptr(), payload.len() as i32, 0) };
    let mut rset = FdSet {
        fd_count: 1,
        _pad: 0,
        fd_array: [0; 64],
    };
    rset.fd_array[0] = cli;
    let tv = TimeVal {
        tv_sec: 5,
        tv_usec: 0,
    };
    // SAFETY: `rset` and `tv` are valid stack structs.
    let sel = unsafe {
        select(
            0,
            &raw mut rset,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            &raw const tv,
        )
    };
    let mut got = [0u8; 64];
    let recvd = if sel > 0 {
        // SAFETY: `got` is writable.
        unsafe { recv(cli, got.as_mut_ptr(), got.len() as i32, 0) }
    } else {
        -1
    };
    // SAFETY: cleanup socket and join server thread.
    unsafe {
        let _ = closesocket(cli);
        let _ = WaitForSingleObject(th, 5000);
        let _ = CloseHandle(th);
    }
    let ok = gsn == 0
        && sent == payload.len() as i32
        && sel == 1
        && recvd == payload.len() as i32
        && &got[..payload.len()] == payload;
    log_line(format_args!(
        "NKWS lo-tcp ok={ok} gsn={gsn} sent={sent} sel={sel} recvd={recvd} lport={}",
        u16::from_be(local.sin_port)
    ));
    ok
}

fn test_loopback_udp() -> bool {
    LO_UDP_STATE.store(0, Ordering::Release);
    let mut tid = 0u32;
    // SAFETY: `loopback_udp_server` has the exact `LPTHREAD_START_ROUTINE` ABI.
    let th = unsafe {
        CreateThread(
            core::ptr::null(),
            0,
            loopback_udp_server,
            core::ptr::null_mut(),
            0,
            &raw mut tid,
        )
    };
    if th.is_null() {
        log_line(format_args!("NKWS lo-udp CreateThread failed"));
        return false;
    }
    for _ in 0..200 {
        if LO_UDP_STATE.load(Ordering::Acquire) != 0 {
            break;
        }
        // SAFETY: sleep 10ms waiting for server bind.
        unsafe { Sleep(10) };
    }
    if LO_UDP_STATE.load(Ordering::Acquire) != 1 {
        log_line(format_args!(
            "NKWS lo-udp server init failed err={}",
            LO_UDP_ERR.load(Ordering::Acquire)
        ));
        // SAFETY: close thread handle.
        unsafe {
            let _ = CloseHandle(th);
        }
        return false;
    }

    // SAFETY: standard Winsock2 calls.
    let cli = unsafe { socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP) };
    if cli == INVALID_SOCKET {
        log_line(format_args!("NKWS lo-udp client socket err={}", wsa_err()));
        // SAFETY: close handle.
        unsafe {
            let _ = CloseHandle(th);
        }
        return false;
    }
    let dst = SockAddrIn::new([127, 0, 0, 1], LO_UDP_PORT);
    let payload = b"nk-winsock-lo-udp";
    // SAFETY: `payload` and `dst` are valid.
    let sent = unsafe {
        sendto(
            cli,
            payload.as_ptr(),
            payload.len() as i32,
            0,
            &raw const dst,
            size_of::<SockAddrIn>() as i32,
        )
    };
    let mut from = SockAddrIn::new([0; 4], 0);
    let mut from_len = size_of::<SockAddrIn>() as i32;
    let mut got = [0u8; 64];
    // SAFETY: stack buffers are writable.
    let recvd = unsafe {
        recvfrom(
            cli,
            got.as_mut_ptr(),
            got.len() as i32,
            0,
            &raw mut from,
            &raw mut from_len,
        )
    };
    // SAFETY: cleanup socket and join server thread.
    unsafe {
        let _ = closesocket(cli);
        let _ = WaitForSingleObject(th, 5000);
        let _ = CloseHandle(th);
    }
    let ok = sent == payload.len() as i32
        && recvd == payload.len() as i32
        && &got[..payload.len()] == payload
        && u16::from_be(from.sin_port) == LO_UDP_PORT;
    log_line(format_args!(
        "NKWS lo-udp ok={ok} sent={sent} recvd={recvd} peer_port={}",
        u16::from_be(from.sin_port)
    ));
    ok
}

fn test_external_tcp_udp() -> bool {
    // SAFETY: standard Winsock2 calls.
    let tcp_srv = unsafe { socket(AF_INET, SOCK_STREAM, IPPROTO_TCP) };
    if tcp_srv == INVALID_SOCKET {
        log_line(format_args!("NKWS ext-tcp socket err={}", wsa_err()));
        return false;
    }
    let tcp_addr = SockAddrIn::new([10, 0, 2, 15], EXT_TCP_PORT);
    let mut bound = false;
    let mut last_err = 0i32;
    for _ in 0..40 {
        // SAFETY: `tcp_addr` is a valid `SOCKADDR_IN`.
        if unsafe { bind(tcp_srv, &raw const tcp_addr, size_of::<SockAddrIn>() as i32) } == 0 {
            bound = true;
            break;
        }
        last_err = wsa_err();
        // SAFETY: wait 200ms for `tcpip.sys` to bring up 10.0.2.15 on `e1g6032e`.
        unsafe { Sleep(200) };
    }
    if !bound {
        log_line(format_args!(
            "NKWS ext-tcp bind(10.0.2.15:7778) failed err={last_err}"
        ));
        // SAFETY: cleanup.
        unsafe {
            let _ = closesocket(tcp_srv);
        }
        return false;
    }
    // SAFETY: `tcp_srv` is bound.
    if unsafe { listen(tcp_srv, 4) } == SOCKET_ERROR {
        log_line(format_args!("NKWS ext-tcp listen err={}", wsa_err()));
        // SAFETY: cleanup.
        unsafe {
            let _ = closesocket(tcp_srv);
        }
        return false;
    }

    // Bind external UDP listener before advertising readiness to host peer.
    // SAFETY: standard Winsock2 call.
    let udp_srv = unsafe { socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP) };
    if udp_srv == INVALID_SOCKET {
        log_line(format_args!("NKWS ext-udp socket err={}", wsa_err()));
        // SAFETY: cleanup.
        unsafe {
            let _ = closesocket(tcp_srv);
        }
        return false;
    }
    let udp_addr = SockAddrIn::new([10, 0, 2, 15], EXT_UDP_PORT);
    // SAFETY: `udp_addr` is valid.
    if unsafe { bind(udp_srv, &raw const udp_addr, size_of::<SockAddrIn>() as i32) } == SOCKET_ERROR
    {
        log_line(format_args!("NKWS ext-udp bind err={}", wsa_err()));
        // SAFETY: cleanup.
        unsafe {
            let _ = closesocket(udp_srv);
            let _ = closesocket(tcp_srv);
        }
        return false;
    }

    // Signal host `winsock-peer` that both 10.0.2.15:7778 (TCP) and :7779 (UDP) are ready.
    display_ascii(b"NK-NET-TCP-READY\n");

    let mut tcp_peer = SockAddrIn::new([0; 4], 0);
    let mut tcp_peer_len = size_of::<SockAddrIn>() as i32;
    // SAFETY: stack locals are writable.
    let conn = unsafe { accept(tcp_srv, &raw mut tcp_peer, &raw mut tcp_peer_len) };
    let tcp_ok = if conn != INVALID_SOCKET {
        let mut buf = [0u8; 128];
        // SAFETY: `buf` is writable.
        let n = unsafe { recv(conn, buf.as_mut_ptr(), buf.len() as i32, 0) };
        let s = if n > 0 {
            // SAFETY: `buf[..n]` is initialized.
            unsafe { send(conn, buf.as_ptr(), n, 0) }
        } else {
            -1
        };
        // Give the peer a brief window to ACK/FIN before closing.
        // SAFETY: short sleep so peer receives echo cleanly before FIN.
        unsafe { Sleep(100) };
        // SAFETY: close accepted socket.
        unsafe {
            let _ = closesocket(conn);
        }
        log_line(format_args!("NKWS ext-tcp recvd={n} sent={s}"));
        n > 0 && s == n
    } else {
        log_line(format_args!("NKWS ext-tcp accept err={}", wsa_err()));
        false
    };

    let mut udp_peer = SockAddrIn::new([0; 4], 0);
    let mut udp_peer_len = size_of::<SockAddrIn>() as i32;
    let mut ubuf = [0u8; 128];
    // SAFETY: stack buffers are writable.
    let un = unsafe {
        recvfrom(
            udp_srv,
            ubuf.as_mut_ptr(),
            ubuf.len() as i32,
            0,
            &raw mut udp_peer,
            &raw mut udp_peer_len,
        )
    };
    let us = if un > 0 {
        // SAFETY: `ubuf[..un]` and `udp_peer` are valid.
        unsafe {
            sendto(
                udp_srv,
                ubuf.as_ptr(),
                un,
                0,
                &raw const udp_peer,
                udp_peer_len,
            )
        }
    } else {
        -1
    };
    log_line(format_args!(
        "NKWS ext-udp recvd={un} sent={us} peer={}.{}.{}.{}:{}",
        udp_peer.sin_addr[0],
        udp_peer.sin_addr[1],
        udp_peer.sin_addr[2],
        udp_peer.sin_addr[3],
        u16::from_be(udp_peer.sin_port),
    ));
    let udp_ok = un > 0 && us == un;

    // SAFETY: close listening sockets.
    unsafe {
        let _ = closesocket(udp_srv);
        let _ = closesocket(tcp_srv);
    }
    tcp_ok && udp_ok
}

const LOOPBACK6: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const UNSPEC6: [u8; 16] = [0; 16];
const LO_TCP6_PORT: u16 = 17780;
const LO_UDP6_PORT: u16 = 17781;
const EXT_TCP6_PORT: u16 = 7780;
const EXT_UDP6_PORT: u16 = 7781;

static LO_TCP6_CLIENT_OK: AtomicI32 = AtomicI32::new(0);

/// Loopback IPv6 TCP client thread.
///
/// # Safety
/// Invoked by `CreateThread` after `WSAStartup` and while the listener is bound.
unsafe extern "system" fn lo_tcp6_client_thread(_: *mut c_void) -> u32 {
    // SAFETY: WinSock2 `AF_INET6` client socket.
    let s = unsafe { socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP) };
    if s == INVALID_SOCKET {
        log_line(format_args!("NKWS lo-tcp6 client socket err={}", wsa_err()));
        return 1;
    }
    let dst = SockAddrIn6::new(LOOPBACK6, LO_TCP6_PORT, 0);
    // SAFETY: `dst` is valid for 28 bytes.
    if unsafe { connect6(s, &raw const dst, size_of::<SockAddrIn6>() as i32) } == SOCKET_ERROR {
        log_line(format_args!("NKWS lo-tcp6 connect err={}", wsa_err()));
        // SAFETY: valid socket.
        unsafe {
            let _ = closesocket(s);
        }
        return 1;
    }
    let msg = b"NK-WS-LO-TCP6";
    // SAFETY: `msg` is readable.
    let sent = unsafe { send(s, msg.as_ptr(), msg.len() as i32, 0) };
    let mut reply = [0u8; 32];
    // SAFETY: `reply` is writable.
    let recvd = unsafe { recv(s, reply.as_mut_ptr(), reply.len() as i32, 0) };
    // SAFETY: valid socket.
    unsafe {
        let _ = closesocket(s);
    }
    if sent == msg.len() as i32 && recvd == msg.len() as i32 && &reply[..recvd as usize] == msg {
        LO_TCP6_CLIENT_OK.store(1, Ordering::Release);
        0
    } else {
        log_line(format_args!(
            "NKWS lo-tcp6 mismatch sent={sent} recvd={recvd}"
        ));
        1
    }
}

fn test_loopback_tcp6() -> bool {
    LO_TCP6_CLIENT_OK.store(0, Ordering::Release);
    // SAFETY: WinSock2 `AF_INET6` listening socket.
    let srv = unsafe { socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP) };
    if srv == INVALID_SOCKET {
        log_line(format_args!("NKWS lo-tcp6 socket err={}", wsa_err()));
        return false;
    }
    let one: i32 = 1;
    // SAFETY: `one` is 4 bytes.
    let _ = unsafe { setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, (&raw const one).cast(), 4) };
    let addr = SockAddrIn6::new(LOOPBACK6, LO_TCP6_PORT, 0);
    // SAFETY: `addr` is 28 bytes and `srv` is a valid socket.
    let bind_rc = unsafe { bind6(srv, &raw const addr, size_of::<SockAddrIn6>() as i32) };
    let listen_rc = if bind_rc != SOCKET_ERROR {
        // SAFETY: `srv` is a valid bound socket.
        unsafe { listen(srv, 4) }
    } else {
        SOCKET_ERROR
    };
    if bind_rc == SOCKET_ERROR || listen_rc == SOCKET_ERROR {
        log_line(format_args!("NKWS lo-tcp6 bind/listen err={}", wsa_err()));
        // SAFETY: valid socket.
        unsafe {
            let _ = closesocket(srv);
        }
        return false;
    }
    let mut tid = 0u32;
    // SAFETY: valid thread start routine.
    let th = unsafe {
        CreateThread(
            core::ptr::null(),
            0,
            lo_tcp6_client_thread,
            core::ptr::null_mut(),
            0,
            &raw mut tid,
        )
    };
    if th.is_null() {
        // SAFETY: valid socket.
        unsafe {
            let _ = closesocket(srv);
        }
        return false;
    }
    let mut peer = SockAddrIn6::new(UNSPEC6, 0, 0);
    let mut plen = size_of::<SockAddrIn6>() as i32;
    // SAFETY: `peer` is writable.
    let conn = unsafe { accept6(srv, &raw mut peer, &raw mut plen) };
    let mut ok = false;
    if conn != INVALID_SOCKET {
        let mut buf = [0u8; 64];
        // SAFETY: `buf` is writable.
        let n = unsafe { recv(conn, buf.as_mut_ptr(), buf.len() as i32, 0) };
        if n > 0 {
            // SAFETY: `buf[..n]` is initialized.
            let s = unsafe { send(conn, buf.as_ptr(), n, 0) };
            ok = s == n;
        }
        // SAFETY: valid socket.
        unsafe {
            let _ = closesocket(conn);
        }
    }
    // SAFETY: wait for client thread and close handles.
    unsafe {
        let _ = WaitForSingleObject(th, 5000);
        let _ = CloseHandle(th);
        let _ = closesocket(srv);
    }
    let passed = ok && LO_TCP6_CLIENT_OK.load(Ordering::Acquire) == 1;
    log_line(format_args!("NKWS lo-tcp6 ok={passed}"));
    passed
}

fn test_loopback_udp6() -> bool {
    // SAFETY: WinSock2 `AF_INET6` UDP sockets.
    let srv = unsafe { socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP) };
    // SAFETY: WinSock2 `AF_INET6` UDP socket.
    let cli = unsafe { socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP) };
    if srv == INVALID_SOCKET || cli == INVALID_SOCKET {
        log_line(format_args!("NKWS lo-udp6 socket err={}", wsa_err()));
        return false;
    }
    let addr = SockAddrIn6::new(LOOPBACK6, LO_UDP6_PORT, 0);
    // SAFETY: `addr` is 28 bytes.
    if unsafe { bind6(srv, &raw const addr, size_of::<SockAddrIn6>() as i32) } == SOCKET_ERROR {
        log_line(format_args!("NKWS lo-udp6 bind err={}", wsa_err()));
        // SAFETY: valid sockets.
        unsafe {
            let _ = closesocket(cli);
            let _ = closesocket(srv);
        }
        return false;
    }
    let msg = b"NK-WS-LO-UDP6";
    // SAFETY: valid sendto6 args.
    let sent = unsafe {
        sendto6(
            cli,
            msg.as_ptr(),
            msg.len() as i32,
            0,
            &raw const addr,
            size_of::<SockAddrIn6>() as i32,
        )
    };
    let mut from = SockAddrIn6::new(UNSPEC6, 0, 0);
    let mut flen = size_of::<SockAddrIn6>() as i32;
    let mut buf = [0u8; 64];
    // SAFETY: valid recvfrom6 args.
    let recvd = unsafe {
        recvfrom6(
            srv,
            buf.as_mut_ptr(),
            buf.len() as i32,
            0,
            &raw mut from,
            &raw mut flen,
        )
    };
    // SAFETY: close sockets.
    unsafe {
        let _ = closesocket(cli);
        let _ = closesocket(srv);
    }
    let passed =
        sent == msg.len() as i32 && recvd == msg.len() as i32 && &buf[..recvd as usize] == msg;
    log_line(format_args!("NKWS lo-udp6 ok={passed}"));
    passed
}

fn test_external_tcp6_udp6() -> bool {
    // SAFETY: WinSock2 `AF_INET6` sockets.
    let tcp_srv = unsafe { socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP) };
    // SAFETY: WinSock2 `AF_INET6` socket.
    let udp_srv = unsafe { socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP) };
    if tcp_srv == INVALID_SOCKET || udp_srv == INVALID_SOCKET {
        log_line(format_args!("NKWS ext6 socket err={}", wsa_err()));
        return false;
    }
    let one: i32 = 1;
    // SAFETY: 4-byte optval.
    let _ = unsafe {
        setsockopt(
            tcp_srv,
            SOL_SOCKET,
            SO_REUSEADDR,
            (&raw const one).cast(),
            4,
        )
    };
    let tcp_addr = SockAddrIn6::new(UNSPEC6, EXT_TCP6_PORT, 0);
    let udp_addr = SockAddrIn6::new(UNSPEC6, EXT_UDP6_PORT, 0);
    // SAFETY: `tcp_addr` and `udp_addr` are valid 28-byte `SockAddrIn6` structs.
    let bind_tcp = unsafe {
        bind6(
            tcp_srv,
            &raw const tcp_addr,
            size_of::<SockAddrIn6>() as i32,
        )
    };
    let listen_tcp = if bind_tcp != SOCKET_ERROR {
        // SAFETY: `tcp_srv` is a valid bound listening socket.
        unsafe { listen(tcp_srv, 4) }
    } else {
        SOCKET_ERROR
    };
    let bind_udp = if listen_tcp != SOCKET_ERROR {
        // SAFETY: `udp_addr` is a valid 28-byte `SockAddrIn6` struct.
        unsafe {
            bind6(
                udp_srv,
                &raw const udp_addr,
                size_of::<SockAddrIn6>() as i32,
            )
        }
    } else {
        SOCKET_ERROR
    };
    if bind_tcp == SOCKET_ERROR || listen_tcp == SOCKET_ERROR || bind_udp == SOCKET_ERROR {
        log_line(format_args!("NKWS ext6 bind/listen err={}", wsa_err()));
        // SAFETY: valid sockets.
        unsafe {
            let _ = closesocket(udp_srv);
            let _ = closesocket(tcp_srv);
        }
        return false;
    }

    display_ascii(b"NK-NET-TCP6-READY\n");

    let mut peer = SockAddrIn6::new(UNSPEC6, 0, 0);
    let mut plen = size_of::<SockAddrIn6>() as i32;
    // SAFETY: writable `peer`.
    let conn = unsafe { accept6(tcp_srv, &raw mut peer, &raw mut plen) };
    let tcp_ok = if conn != INVALID_SOCKET {
        let mut buf = [0u8; 128];
        // SAFETY: writable `buf`.
        let n = unsafe { recv(conn, buf.as_mut_ptr(), buf.len() as i32, 0) };
        let s = if n > 0 {
            // SAFETY: `buf[..n]` is initialized.
            unsafe { send(conn, buf.as_ptr(), n, 0) }
        } else {
            -1
        };
        // SAFETY: brief grace window before closing.
        unsafe {
            Sleep(100);
            let _ = closesocket(conn);
        }
        log_line(format_args!("NKWS ext-tcp6 recvd={n} sent={s}"));
        n > 0 && s == n
    } else {
        log_line(format_args!("NKWS ext-tcp6 accept err={}", wsa_err()));
        false
    };

    let mut upeer = SockAddrIn6::new(UNSPEC6, 0, 0);
    let mut uplen = size_of::<SockAddrIn6>() as i32;
    let mut ubuf = [0u8; 128];
    // SAFETY: writable `ubuf` and `upeer`.
    let un = unsafe {
        recvfrom6(
            udp_srv,
            ubuf.as_mut_ptr(),
            ubuf.len() as i32,
            0,
            &raw mut upeer,
            &raw mut uplen,
        )
    };
    let us = if un > 0 {
        // SAFETY: `ubuf[..un]` and `upeer` are valid.
        unsafe { sendto6(udp_srv, ubuf.as_ptr(), un, 0, &raw const upeer, uplen) }
    } else {
        -1
    };
    log_line(format_args!("NKWS ext-udp6 recvd={un} sent={us}"));
    let udp_ok = un > 0 && us == un;

    // SAFETY: close sockets.
    unsafe {
        let _ = closesocket(udp_srv);
        let _ = closesocket(tcp_srv);
    }
    tcp_ok && udp_ok
}

/// Entry point invoked by `ntdll!RtlUserThreadStart`.
#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    display_ascii(b"NKWS start\n");
    let mut wsa = WsaData {
        version: 0,
        high_version: 0,
        max_sockets: 0,
        max_udp_dg: 0,
        vendor_info: core::ptr::null_mut(),
        description: [0; 257],
        system_status: [0; 129],
        _pad: [0; 6],
    };
    // SAFETY: `wsa` is a writable `WSADATA` struct.
    let wsa_rc = unsafe { WSAStartup(0x0202, &raw mut wsa) };
    if wsa_rc != 0 {
        log_line(format_args!("NKWS WSAStartup failed rc={wsa_rc}"));
        signal_event("\\BaseNamedObjects\\NkWinsockDone");
        // SAFETY: terminates cleanly.
        unsafe { ExitProcess(1) }
    }
    log_line(format_args!(
        "NKWS WSAStartup ok ver={:#x} hi={:#x}",
        wsa.version, wsa.high_version
    ));

    let lo_tcp_ok = test_loopback_tcp();
    let lo_udp_ok = test_loopback_udp();
    let ext_ok = test_external_tcp_udp();
    let lo_tcp6_ok = test_loopback_tcp6();
    let lo_udp6_ok = test_loopback_udp6();
    let ext6_ok = test_external_tcp6_udp6();

    // SAFETY: paired with `WSAStartup`.
    let _ = unsafe { WSACleanup() };

    let all_ok = lo_tcp_ok && lo_udp_ok && ext_ok && lo_tcp6_ok && lo_udp6_ok && ext6_ok;
    log_line(format_args!(
        "NKWS summary lo_tcp={lo_tcp_ok} lo_udp={lo_udp_ok} ext={ext_ok} lo_tcp6={lo_tcp6_ok} lo_udp6={lo_udp6_ok} ext6={ext6_ok} all_ok={all_ok}"
    ));
    if all_ok {
        signal_event("\\BaseNamedObjects\\NkWinsockOk");
    }
    signal_event("\\BaseNamedObjects\\NkWinsockDone");
    // SAFETY: terminates cleanly.
    unsafe { ExitProcess(u32::from(!all_ok)) }
}
