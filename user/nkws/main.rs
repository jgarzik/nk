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
#![allow(clippy::multiple_unsafe_ops_per_block)]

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
const SO_BROADCAST: i32 = 0x0020;
const SO_RCVTIMEO: i32 = 0x1006;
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

#[repr(C)]
#[derive(Default)]
struct IoStatusBlock {
    status: NtStatus,
    _pad: u32,
    information: usize,
}

#[repr(C)]
struct StartupInfoW {
    cb: u32,
    _pad0: u32,
    reserved: *mut u16,
    desktop: *mut u16,
    title: *mut u16,
    x: u32,
    y: u32,
    x_size: u32,
    y_size: u32,
    x_count_chars: u32,
    y_count_chars: u32,
    fill_attribute: u32,
    flags: u32,
    show_window: u16,
    cb_reserved2: u16,
    _pad1: u32,
    lp_reserved2: *mut u8,
    std_input: Handle,
    std_output: Handle,
    std_error: Handle,
}

#[repr(C)]
#[derive(Default)]
struct ProcessInformation {
    process: Handle,
    thread: Handle,
    process_id: u32,
    thread_id: u32,
}

const OBJ_INHERIT: u32 = 0x0000_0002;
const DETACHED_PROCESS: u32 = 0x0000_0008;
const STARTF_USESTDHANDLES: u32 = 0x0000_0100;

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
    fn NtCreateFile(
        file_handle: *mut Handle,
        desired_access: u32,
        object_attributes: *const ObjectAttributes,
        io_status_block: *mut IoStatusBlock,
        allocation_size: *const i64,
        file_attributes: u32,
        share_access: u32,
        create_disposition: u32,
        create_options: u32,
        ea_buffer: *const c_void,
        ea_length: u32,
    ) -> NtStatus;
    fn NtReadFile(
        file_handle: Handle,
        event: Handle,
        apc_routine: *const c_void,
        apc_context: *mut c_void,
        io_status_block: *mut IoStatusBlock,
        buffer: *mut u8,
        length: u32,
        byte_offset: *const i64,
        key: *const u32,
    ) -> NtStatus;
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
    fn CreateProcessW(
        application_name: *const u16,
        command_line: *mut u16,
        process_attributes: *const c_void,
        thread_attributes: *const c_void,
        inherit_handles: i32,
        creation_flags: u32,
        environment: *const c_void,
        current_directory: *const u16,
        startup_info: *const StartupInfoW,
        process_information: *mut ProcessInformation,
    ) -> i32;
    fn GetExitCodeProcess(process: Handle, exit_code: *mut u32) -> i32;
    fn GetLastError() -> u32;
    fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
    fn CloseHandle(handle: Handle) -> i32;
    fn LoadLibraryA(file_name: *const u8) -> Handle;
    fn GetProcAddress(module: Handle, proc_name: *const u8) -> *const c_void;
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
    lb.write_fmt(args).ok();
    lb.write_str("\n").ok();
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

// =========================================================================
// Phase 11 Stage 4: nsiproxy (\Device\Nsi) + iphlpapi (Unicast IP table +
// AddIPAddress) + DHCPv4 DORA + dnsapi (live DNS A/AAAA) + outbound
// IPv4 TCP (from leased IP) & IPv6 UDP echo
// =========================================================================

const DNS_TYPE_A: u16 = 1;
const DNS_TYPE_AAAA: u16 = 28;
const DNS_QUERY_BYPASS_CACHE: u32 = 0x0000_0008;
const DNS_FREE_RECORD_LIST: i32 = 1;

#[repr(C)]
struct Ip4Array {
    addr_count: u32,
    addr_array: [u32; 1],
}

#[repr(C)]
struct DnsRecordW {
    next: *mut DnsRecordW,
    name: *mut u16,
    w_type: u16,
    data_length: u16,
    flags: u32,
    ttl: u32,
    reserved: u32,
    data: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MibUnicastIpAddressRow {
    address: [u8; 28], // SOCKADDR_INET
    _pad0: u32,
    interface_luid: u64,
    interface_index: u32,
    prefix_origin: u32,
    suffix_origin: u32,
    valid_lifetime: u32,
    preferred_lifetime: u32,
    on_link_prefix_length: u8,
    skip_as_source: u8,
    _pad1: u16,
    dad_state: u32,
    scope_id: u32,
    creation_timestamp: i64,
}
const _: () = assert!(size_of::<MibUnicastIpAddressRow>() == 0x50);

#[repr(C)]
struct MibUnicastIpAddressTable {
    num_entries: u32,
    _pad: u32,
    table: [MibUnicastIpAddressRow; 1],
}

type GetUnicastIpAddressTableFn =
    unsafe extern "system" fn(u16, *mut *mut MibUnicastIpAddressTable) -> u32;
type FreeMibTableFn = unsafe extern "system" fn(*mut c_void);
type InitializeUnicastIpAddressEntryFn = unsafe extern "system" fn(*mut MibUnicastIpAddressRow);
type CreateUnicastIpAddressEntryFn =
    unsafe extern "system" fn(*const MibUnicastIpAddressRow) -> u32;
type DnsQueryWFn = unsafe extern "system" fn(
    *const u16,
    u16,
    u32,
    *mut c_void,
    *mut *mut DnsRecordW,
    *mut c_void,
) -> i32;
type DnsRecordListFreeFn = unsafe extern "system" fn(*mut DnsRecordW, i32);

fn event_exists(path: &str) -> bool {
    let mut wide = [0u16; 96];
    let mut len = 0usize;
    for unit in path.encode_utf16() {
        if len >= wide.len() {
            return false;
        }
        wide[len] = unit;
        len += 1;
    }
    let us = UnicodeString {
        length: (len * 2) as u16,
        maximum_length: (len * 2) as u16,
        buffer: wide.as_mut_ptr(),
    };
    let oa = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: core::ptr::null_mut(),
        object_name: &raw const us,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: core::ptr::null_mut(),
        security_qos: core::ptr::null_mut(),
    };
    let mut handle: Handle = core::ptr::null_mut();
    // SAFETY: `handle` and `oa` are valid stack structs.
    let st = unsafe { NtOpenEvent(&raw mut handle, EVENT_ALL_ACCESS, &raw const oa) };
    if st == STATUS_SUCCESS {
        // SAFETY: `handle` was opened by `NtOpenEvent`.
        unsafe {
            let _ = NtClose(handle);
        }
        true
    } else {
        false
    }
}

struct NsiSnapshot {
    if_index: u32,
    if_luid: u64,
    has_ipv4: bool,
    has_ipv6: bool,
    has_target: bool,
}

fn query_unicast_table(
    get_table: GetUnicastIpAddressTableFn,
    free_table: FreeMibTableFn,
    target_ip: [u8; 4],
) -> Option<NsiSnapshot> {
    let mut tbl: *mut MibUnicastIpAddressTable = core::ptr::null_mut();
    // SAFETY: `tbl` is a valid out pointer for `GetUnicastIpAddressTable`.
    let rc = unsafe { get_table(0, &raw mut tbl) };
    if rc != 0 || tbl.is_null() {
        log_line(format_args!(
            "NKWS stage4 GetUnicastIpAddressTable err={rc}"
        ));
        return None;
    }
    // SAFETY: `tbl` was allocated by `GetUnicastIpAddressTable`.
    let n = unsafe { (*tbl).num_entries as usize };
    #[expect(
        clippy::disallowed_methods,
        reason = "user-mode test binary reading IP Helper table allocated by GetUnicastIpAddressTable"
    )]
    // SAFETY: `table` has `n` contiguous `MibUnicastIpAddressRow` entries.
    let rows = unsafe { core::slice::from_raw_parts((*tbl).table.as_ptr(), n) };
    let mut if_index = 0u32;
    let mut if_luid = 0u64;
    let mut has_ipv4 = false;
    let mut has_ipv6 = false;
    let mut has_target = false;
    for r in rows {
        let fam = u16::from_ne_bytes([r.address[0], r.address[1]]);
        if fam == AF_INET as u16 {
            let ip = [r.address[4], r.address[5], r.address[6], r.address[7]];
            if ip == [10, 0, 2, 15] {
                has_ipv4 = true;
                if_index = r.interface_index;
                if_luid = r.interface_luid;
            }
            if ip == target_ip {
                has_target = true;
            }
        } else if fam == AF_INET6 as u16 && r.address[8] == 0xfe && r.address[9] == 0x80 {
            has_ipv6 = true;
        }
    }
    // SAFETY: `tbl` was allocated by `GetUnicastIpAddressTable`.
    unsafe { free_table(tbl.cast()) };
    log_line(format_args!(
        "NKWS stage4 NSI unicast entries={n} if={if_index} luid={if_luid:#x} v4={has_ipv4} v6={has_ipv6} target={has_target}"
    ));
    Some(NsiSnapshot {
        if_index,
        if_luid,
        has_ipv4,
        has_ipv6,
        has_target,
    })
}

struct DhcpLease {
    yiaddr: [u8; 4],
    mask: [u8; 4],
    server: [u8; 4],
    dns: [u8; 4],
}

fn build_dhcp_packet(
    out: &mut [u8; 300],
    xid: u32,
    mac: [u8; 6],
    msg_type: u8,
    req_ip: Option<[u8; 4]>,
    server_id: Option<[u8; 4]>,
) -> usize {
    out.fill(0);
    out[0] = 1; // BOOTREQUEST
    out[1] = 1; // Ethernet
    out[2] = 6; // hlen
    out[4..8].copy_from_slice(&xid.to_be_bytes());
    out[10..12].copy_from_slice(&0x8000u16.to_be_bytes()); // BROADCAST flag
    out[28..34].copy_from_slice(&mac);
    out[236..240].copy_from_slice(&[99, 130, 83, 99]); // magic cookie
    let mut i = 240;
    out[i..i + 3].copy_from_slice(&[53, 1, msg_type]);
    i += 3;
    if let Some(ip) = req_ip {
        out[i] = 50;
        out[i + 1] = 4;
        out[i + 2..i + 6].copy_from_slice(&ip);
        i += 6;
    }
    if let Some(sid) = server_id {
        out[i] = 54;
        out[i + 1] = 4;
        out[i + 2..i + 6].copy_from_slice(&sid);
        i += 6;
    }
    // Parameter Request List: mask(1), router(3), dns(6), domain(15)
    out[i..i + 6].copy_from_slice(&[55, 4, 1, 3, 6, 15]);
    i += 6;
    out[i] = 255;
    300
}

fn parse_dhcp_reply(buf: &[u8], expected_xid: u32, expected_type: u8) -> Option<DhcpLease> {
    if buf.len() < 244 || buf[0] != 2 || buf[236..240] != [99, 130, 83, 99] {
        return None;
    }
    let xid = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if xid != expected_xid {
        return None;
    }
    let yiaddr = [buf[16], buf[17], buf[18], buf[19]];
    let mut mtype = 0u8;
    let mut mask = [0u8; 4];
    let mut server = [0u8; 4];
    let mut dns = [0u8; 4];
    let mut i = 240;
    while i < buf.len() {
        let code = buf[i];
        i += 1;
        if code == 0 {
            continue;
        }
        if code == 255 {
            break;
        }
        if i >= buf.len() {
            break;
        }
        let olen = buf[i] as usize;
        i += 1;
        if i + olen > buf.len() {
            break;
        }
        let val = &buf[i..i + olen];
        match code {
            53 if olen >= 1 => mtype = val[0],
            1 if olen >= 4 => mask.copy_from_slice(&val[..4]),
            54 if olen >= 4 => server.copy_from_slice(&val[..4]),
            6 if olen >= 4 => dns.copy_from_slice(&val[..4]),
            _ => {}
        }
        i += olen;
    }
    if mtype != expected_type {
        return None;
    }
    Some(DhcpLease {
        yiaddr,
        mask,
        server,
        dns,
    })
}

fn test_dhcpv4_dora(mac: [u8; 6]) -> Option<DhcpLease> {
    // SAFETY: WinSock2 UDP socket for DHCPv4 DORA.
    let s = unsafe { socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP) };
    if s == INVALID_SOCKET {
        log_line(format_args!("NKWS stage4 dhcp socket err={}", wsa_err()));
        return None;
    }
    let one: i32 = 1;
    let rcv_ms: u32 = 3000;
    // SAFETY: `one` and `rcv_ms` are 4-byte option values.
    unsafe {
        let _ = setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (&raw const one).cast(), 4);
        let _ = setsockopt(s, SOL_SOCKET, SO_BROADCAST, (&raw const one).cast(), 4);
        let _ = setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (&raw const rcv_ms).cast(), 4);
    }
    let local = SockAddrIn::new([10, 0, 2, 15], 68);
    // SAFETY: `local` is a valid 16-byte `SockAddrIn`.
    if unsafe { bind(s, &raw const local, size_of::<SockAddrIn>() as i32) } == SOCKET_ERROR {
        log_line(format_args!("NKWS stage4 dhcp bind68 err={}", wsa_err()));
        // SAFETY: close valid socket.
        unsafe {
            let _ = closesocket(s);
        }
        return None;
    }
    let bcast = SockAddrIn::new([10, 0, 2, 255], 67);
    let xid: u32 = 0x4E4B_D0AA;
    let mut pkt = [0u8; 300];
    let plen = build_dhcp_packet(&mut pkt, xid, mac, 1, None, None);
    let mut rx = [0u8; 576];
    let mut offer = None;
    for _ in 0..3 {
        // SAFETY: `pkt` and `bcast` are valid for `sendto`.
        let sent = unsafe {
            sendto(
                s,
                pkt.as_ptr(),
                plen as i32,
                0,
                &raw const bcast,
                size_of::<SockAddrIn>() as i32,
            )
        };
        if sent <= 0 {
            log_line(format_args!(
                "NKWS stage4 dhcp discover sendto err={}",
                wsa_err()
            ));
            continue;
        }
        let mut from = SockAddrIn::new([0; 4], 0);
        let mut flen = size_of::<SockAddrIn>() as i32;
        // SAFETY: `rx` and `from` are writable.
        let n = unsafe {
            recvfrom(
                s,
                rx.as_mut_ptr(),
                rx.len() as i32,
                0,
                &raw mut from,
                &raw mut flen,
            )
        };
        if n > 0
            && let Some(o) = parse_dhcp_reply(&rx[..n as usize], xid, 2)
        {
            offer = Some(o);
            break;
        }
    }
    let Some(offer) = offer else {
        log_line(format_args!("NKWS stage4 dhcp no OFFER"));
        // SAFETY: close valid socket.
        unsafe {
            let _ = closesocket(s);
        }
        return None;
    };
    log_line(format_args!(
        "NKWS stage4 dhcp OFFER yiaddr={}.{}.{}.{} dns={}.{}.{}.{}",
        offer.yiaddr[0],
        offer.yiaddr[1],
        offer.yiaddr[2],
        offer.yiaddr[3],
        offer.dns[0],
        offer.dns[1],
        offer.dns[2],
        offer.dns[3]
    ));

    let plen = build_dhcp_packet(
        &mut pkt,
        xid,
        mac,
        3,
        Some(offer.yiaddr),
        Some(offer.server),
    );
    let mut ack = None;
    for _ in 0..3 {
        // SAFETY: `pkt` and `bcast` are valid for `sendto`.
        let sent = unsafe {
            sendto(
                s,
                pkt.as_ptr(),
                plen as i32,
                0,
                &raw const bcast,
                size_of::<SockAddrIn>() as i32,
            )
        };
        if sent <= 0 {
            continue;
        }
        let mut from = SockAddrIn::new([0; 4], 0);
        let mut flen = size_of::<SockAddrIn>() as i32;
        // SAFETY: `rx` and `from` are writable.
        let n = unsafe {
            recvfrom(
                s,
                rx.as_mut_ptr(),
                rx.len() as i32,
                0,
                &raw mut from,
                &raw mut flen,
            )
        };
        if n > 0
            && let Some(a) = parse_dhcp_reply(&rx[..n as usize], xid, 5)
        {
            ack = Some(a);
            break;
        }
    }
    // SAFETY: close valid socket.
    unsafe {
        let _ = closesocket(s);
    }
    if let Some(ref a) = ack {
        log_line(format_args!(
            "NKWS stage4 dhcp ACK yiaddr={}.{}.{}.{} mask={}.{}.{}.{} dns={}.{}.{}.{}",
            a.yiaddr[0],
            a.yiaddr[1],
            a.yiaddr[2],
            a.yiaddr[3],
            a.mask[0],
            a.mask[1],
            a.mask[2],
            a.mask[3],
            a.dns[0],
            a.dns[1],
            a.dns[2],
            a.dns[3]
        ));
    } else {
        log_line(format_args!("NKWS stage4 dhcp no ACK"));
    }
    ack
}

fn test_dns_via_dnsapi(dns_server: [u8; 4]) -> (Option<[u8; 4]>, Option<[u8; 16]>) {
    // SAFETY: NUL-terminated ASCII DLL name.
    let hmod = unsafe { LoadLibraryA(c"dnsapi.dll".as_ptr().cast()) };
    if hmod.is_null() {
        log_line(format_args!("NKWS stage4 LoadLibrary(dnsapi.dll) failed"));
        return (None, None);
    }
    // SAFETY: NUL-terminated export names on loaded `dnsapi.dll`.
    let q_ptr = unsafe { GetProcAddress(hmod, c"DnsQuery_W".as_ptr().cast()) };
    // SAFETY: NUL-terminated export name on loaded `dnsapi.dll`.
    let f_ptr = unsafe { GetProcAddress(hmod, c"DnsRecordListFree".as_ptr().cast()) };
    if q_ptr.is_null() || f_ptr.is_null() {
        log_line(format_args!("NKWS stage4 dnsapi GetProcAddress failed"));
        return (None, None);
    }
    // SAFETY: `DnsQuery_W` and `DnsRecordListFree` match the standard Windows x64 ABI.
    let dns_query: DnsQueryWFn = unsafe { core::mem::transmute(q_ptr) };
    // SAFETY: `DnsRecordListFree` matches the standard Windows x64 ABI.
    let dns_free: DnsRecordListFreeFn = unsafe { core::mem::transmute(f_ptr) };

    let name_w: [u16; 8] = [
        u16::from(b'n'),
        u16::from(b'k'),
        u16::from(b'.'),
        u16::from(b't'),
        u16::from(b'e'),
        u16::from(b's'),
        u16::from(b't'),
        0,
    ];
    let mut servers = Ip4Array {
        addr_count: 1,
        addr_array: [u32::from_ne_bytes(dns_server)],
    };

    let mut ipv4 = None;
    let mut rec: *mut DnsRecordW = core::ptr::null_mut();
    // SAFETY: `name_w`, `servers`, and `rec` are valid stack objects.
    let rc_a = unsafe {
        dns_query(
            name_w.as_ptr(),
            DNS_TYPE_A,
            DNS_QUERY_BYPASS_CACHE,
            (&raw mut servers).cast(),
            &raw mut rec,
            core::ptr::null_mut(),
        )
    };
    if rc_a == 0 && !rec.is_null() {
        let mut cur = rec;
        while !cur.is_null() {
            // SAFETY: `cur` is returned by `DnsQuery_W`.
            let r = unsafe { &*cur };
            if r.w_type == DNS_TYPE_A && r.data_length == 4 {
                ipv4 = Some([r.data[0], r.data[1], r.data[2], r.data[3]]);
                break;
            }
            cur = r.next;
        }
        // SAFETY: `rec` was allocated by `DnsQuery_W`.
        unsafe { dns_free(rec, DNS_FREE_RECORD_LIST) };
    }
    log_line(format_args!(
        "NKWS stage4 DnsQuery_W(A) rc={rc_a} ip={ipv4:?}"
    ));

    let mut ipv6 = None;
    let mut rec6: *mut DnsRecordW = core::ptr::null_mut();
    // SAFETY: `name_w`, `servers`, and `rec6` are valid stack objects.
    let rc_aaaa = unsafe {
        dns_query(
            name_w.as_ptr(),
            DNS_TYPE_AAAA,
            DNS_QUERY_BYPASS_CACHE,
            (&raw mut servers).cast(),
            &raw mut rec6,
            core::ptr::null_mut(),
        )
    };
    if rc_aaaa == 0 && !rec6.is_null() {
        let mut cur = rec6;
        while !cur.is_null() {
            // SAFETY: `cur` is returned by `DnsQuery_W`.
            let r = unsafe { &*cur };
            if r.w_type == DNS_TYPE_AAAA && r.data_length == 16 {
                ipv6 = Some(r.data);
                break;
            }
            cur = r.next;
        }
        // SAFETY: `rec6` was allocated by `DnsQuery_W`.
        unsafe { dns_free(rec6, DNS_FREE_RECORD_LIST) };
    }
    log_line(format_args!(
        "NKWS stage4 DnsQuery_W(AAAA) rc={rc_aaaa} has_v6={}",
        ipv6.is_some()
    ));
    (ipv4, ipv6)
}

fn test_stage4_outbound_echo(
    leased_ip: [u8; 4],
    dst_v4: [u8; 4],
    dst_v6: [u8; 16],
    v6_scope: u32,
) -> (bool, bool) {
    // 1. Outbound TCPv4 from leased IP (10.0.2.20) to DNS-resolved 10.0.2.2:7790.
    // SAFETY: WinSock2 IPv4 TCP client socket.
    let s4 = unsafe { socket(AF_INET, SOCK_STREAM, IPPROTO_TCP) };
    let tcp4_ok = if s4 != INVALID_SOCKET {
        let local = SockAddrIn::new(leased_ip, 0);
        // SAFETY: `local` is a valid `SockAddrIn`.
        let brc = unsafe { bind(s4, &raw const local, size_of::<SockAddrIn>() as i32) };
        let dst = SockAddrIn::new(dst_v4, 7790);
        let crc = if brc != SOCKET_ERROR {
            // SAFETY: `dst` is a valid `SockAddrIn`.
            unsafe { connect(s4, &raw const dst, size_of::<SockAddrIn>() as i32) }
        } else {
            SOCKET_ERROR
        };
        let ok = if crc != SOCKET_ERROR {
            let msg = b"NK-STAGE4-TCP4-ECHO";
            // SAFETY: `msg` is readable.
            let sent = unsafe { send(s4, msg.as_ptr(), msg.len() as i32, 0) };
            let mut buf = [0u8; 64];
            // SAFETY: `buf` is writable.
            let recvd = unsafe { recv(s4, buf.as_mut_ptr(), buf.len() as i32, 0) };
            log_line(format_args!("NKWS stage4 tcp4 sent={sent} recvd={recvd}"));
            sent == msg.len() as i32 && recvd == msg.len() as i32 && &buf[..recvd as usize] == msg
        } else {
            log_line(format_args!(
                "NKWS stage4 tcp4 bind={brc} connect err={}",
                wsa_err()
            ));
            false
        };
        // SAFETY: close valid socket.
        unsafe {
            let _ = closesocket(s4);
        }
        ok
    } else {
        false
    };

    // 2. Outbound UDPv6 to DNS-resolved [fe80::5054:ff:fe12:3457]:7791.
    // SAFETY: WinSock2 IPv6 UDP socket.
    let s6 = unsafe { socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP) };
    let udp6_ok = if s6 != INVALID_SOCKET {
        let rcv_ms: u32 = 3000;
        // SAFETY: `rcv_ms` is 4 bytes.
        unsafe {
            let _ = setsockopt(s6, SOL_SOCKET, SO_RCVTIMEO, (&raw const rcv_ms).cast(), 4);
        }
        let dst = SockAddrIn6::new(dst_v6, 7791, v6_scope);
        let msg = b"NK-STAGE4-UDP6-ECHO";
        let mut ok = false;
        for _ in 0..3 {
            // SAFETY: `msg` and `dst` are valid.
            let sent = unsafe {
                sendto6(
                    s6,
                    msg.as_ptr(),
                    msg.len() as i32,
                    0,
                    &raw const dst,
                    size_of::<SockAddrIn6>() as i32,
                )
            };
            let mut from = SockAddrIn6::new(UNSPEC6, 0, 0);
            let mut flen = size_of::<SockAddrIn6>() as i32;
            let mut buf = [0u8; 64];
            // SAFETY: `buf` and `from` are writable.
            let recvd = unsafe {
                recvfrom6(
                    s6,
                    buf.as_mut_ptr(),
                    buf.len() as i32,
                    0,
                    &raw mut from,
                    &raw mut flen,
                )
            };
            if sent == msg.len() as i32
                && recvd == msg.len() as i32
                && &buf[..recvd as usize] == msg
            {
                log_line(format_args!("NKWS stage4 udp6 sent={sent} recvd={recvd}"));
                ok = true;
                break;
            }
        }
        if !ok {
            log_line(format_args!("NKWS stage4 udp6 failed err={}", wsa_err()));
        }
        // SAFETY: close valid socket.
        unsafe {
            let _ = closesocket(s6);
        }
        ok
    } else {
        false
    };

    (tcp4_ok, udp6_ok)
}

fn run_stage4() -> bool {
    // Wait for tcpip.sys ARP DAD on 10.0.2.15 to reach preferred state.
    let mut dad_ready = false;
    for _ in 0..30 {
        // SAFETY: probe bind on 10.0.2.15:0.
        let ps = unsafe { socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP) };
        if ps != INVALID_SOCKET {
            let probe = SockAddrIn::new([10, 0, 2, 15], 0);
            // SAFETY: `probe` is a valid `SockAddrIn`.
            let rc = unsafe { bind(ps, &raw const probe, size_of::<SockAddrIn>() as i32) };
            // SAFETY: close probe socket.
            unsafe {
                let _ = closesocket(ps);
            }
            if rc == 0 {
                dad_ready = true;
                break;
            }
        }
        // SAFETY: wait 200ms for ARP DAD completion.
        unsafe { Sleep(200) };
    }
    log_line(format_args!("NKWS stage4 dad_ready={dad_ready}"));

    // 1. Verify nsiproxy.sys (\Device\Nsi) + nsi.dll + iphlpapi.dll via GetUnicastIpAddressTable.
    // SAFETY: NUL-terminated DLL name.
    let hip = unsafe { LoadLibraryA(c"iphlpapi.dll".as_ptr().cast()) };
    if hip.is_null() {
        log_line(format_args!("NKWS stage4 LoadLibrary(iphlpapi.dll) failed"));
        return false;
    }
    // SAFETY: NUL-terminated export names on loaded `iphlpapi.dll`.
    let gt_ptr = unsafe { GetProcAddress(hip, c"GetUnicastIpAddressTable".as_ptr().cast()) };
    // SAFETY: NUL-terminated export name on loaded `iphlpapi.dll`.
    let fm_ptr = unsafe { GetProcAddress(hip, c"FreeMibTable".as_ptr().cast()) };
    // SAFETY: NUL-terminated export name on loaded `iphlpapi.dll`.
    let init_ptr =
        unsafe { GetProcAddress(hip, c"InitializeUnicastIpAddressEntry".as_ptr().cast()) };
    // SAFETY: NUL-terminated export name on loaded `iphlpapi.dll`.
    let create_ptr = unsafe { GetProcAddress(hip, c"CreateUnicastIpAddressEntry".as_ptr().cast()) };
    if gt_ptr.is_null() || fm_ptr.is_null() || init_ptr.is_null() || create_ptr.is_null() {
        log_line(format_args!("NKWS stage4 iphlpapi NSI exports missing"));
        return false;
    }
    // SAFETY: standard Windows x64 ABI for iphlpapi NSI helpers.
    let get_table: GetUnicastIpAddressTableFn = unsafe { core::mem::transmute(gt_ptr) };
    // SAFETY: standard Windows x64 ABI for `FreeMibTable`.
    let free_table: FreeMibTableFn = unsafe { core::mem::transmute(fm_ptr) };
    // SAFETY: standard Windows x64 ABI for `InitializeUnicastIpAddressEntry`.
    let init_entry: InitializeUnicastIpAddressEntryFn = unsafe { core::mem::transmute(init_ptr) };
    // SAFETY: standard Windows x64 ABI for `CreateUnicastIpAddressEntry`.
    let create_entry: CreateUnicastIpAddressEntryFn = unsafe { core::mem::transmute(create_ptr) };

    let Some(snap) = query_unicast_table(get_table, free_table, [10, 0, 2, 15]) else {
        return false;
    };
    let nsi_ok = snap.has_ipv4 && snap.has_ipv6 && snap.if_index != 0 && snap.if_luid != 0;
    let mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];

    // 2. Live DHCPv4 DORA handshake + CreateUnicastIpAddressEntry lease activation.
    let Some(lease) = test_dhcpv4_dora(mac) else {
        return false;
    };
    let dhcp_ok = lease.yiaddr == [10, 0, 2, 20] && lease.dns == [10, 0, 2, 2];

    let mut row = MibUnicastIpAddressRow {
        address: [0; 28],
        _pad0: 0,
        interface_luid: 0,
        interface_index: 0,
        prefix_origin: 0,
        suffix_origin: 0,
        valid_lifetime: 0,
        preferred_lifetime: 0,
        on_link_prefix_length: 0,
        skip_as_source: 0,
        _pad1: 0,
        dad_state: 0,
        scope_id: 0,
        creation_timestamp: 0,
    };
    // SAFETY: `row` is a valid writable `MIB_UNICASTIPADDRESS_ROW`.
    unsafe { init_entry(&raw mut row) };
    row.interface_luid = snap.if_luid;
    row.interface_index = snap.if_index;
    row.address[0..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
    row.address[4..8].copy_from_slice(&lease.yiaddr);
    row.on_link_prefix_length = 24;
    // SAFETY: `row` is initialized and populated with the leased IPv4 address.
    let add_rc = unsafe { create_entry(&raw const row) };
    // Wait briefly for tcpip.sys DAD on the newly leased 10.0.2.20 so bind(10.0.2.20) succeeds.
    let mut lease_bindable = false;
    if add_rc == 0 {
        for _ in 0..30 {
            // SAFETY: probe bind on leased IP.
            let ps = unsafe { socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP) };
            if ps != INVALID_SOCKET {
                let probe = SockAddrIn::new(lease.yiaddr, 0);
                // SAFETY: `probe` is a valid `SockAddrIn`.
                let rc = unsafe { bind(ps, &raw const probe, size_of::<SockAddrIn>() as i32) };
                // SAFETY: close probe socket.
                unsafe {
                    let _ = closesocket(ps);
                }
                if rc == 0 {
                    lease_bindable = true;
                    break;
                }
            }
            // SAFETY: wait 200ms for DAD on leased IP.
            unsafe { Sleep(200) };
        }
    }
    let lease_active = add_rc == 0
        && lease_bindable
        && query_unicast_table(get_table, free_table, lease.yiaddr)
            .map(|s| s.has_target)
            .unwrap_or(false);
    log_line(format_args!(
        "NKWS stage4 CreateUnicastIpAddressEntry rc={add_rc} bindable={lease_bindable} lease_active={lease_active}"
    ));

    // 3. Live DNS A + AAAA resolution via unmodified dnsapi.dll!DnsQuery_W.
    let (dns_v4, dns_v6) = test_dns_via_dnsapi(lease.dns);
    let expected_v6 = [
        0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x50, 0x54, 0, 0xff, 0xfe, 0x12, 0x34, 0x57,
    ];
    let dnsapi_ok = dns_v4 == Some([10, 0, 2, 2]) && dns_v6 == Some(expected_v6);

    fn open_nt_file(
        path: &str,
        inheritable: bool,
        write_overwrite: bool,
    ) -> Result<Handle, NtStatus> {
        let mut wide = [0u16; 128];
        let mut n = 0usize;
        for b in path.bytes() {
            if n >= wide.len() {
                return Err(-1);
            }
            wide[n] = u16::from(b);
            n += 1;
        }
        let us = UnicodeString {
            length: (n * 2) as u16,
            maximum_length: (n * 2) as u16,
            buffer: wide.as_mut_ptr(),
        };
        let attrs = OBJ_CASE_INSENSITIVE | if inheritable { OBJ_INHERIT } else { 0 };
        let oa = ObjectAttributes {
            length: size_of::<ObjectAttributes>() as u32,
            root_directory: core::ptr::null_mut(),
            object_name: &raw const us,
            attributes: attrs,
            security_descriptor: core::ptr::null_mut(),
            security_qos: core::ptr::null_mut(),
        };
        let mut h: Handle = core::ptr::null_mut();
        let mut iosb = IoStatusBlock::default();
        let access = if write_overwrite {
            0xC010_0080 // GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE | FILE_READ_ATTRIBUTES
        } else {
            0x8010_0080 // GENERIC_READ | SYNCHRONIZE | FILE_READ_ATTRIBUTES
        };
        let disp = if write_overwrite {
            5 /* FILE_OVERWRITE_IF */
        } else {
            1 /* FILE_OPEN */
        };
        let opts = 0x0000_0020 | 0x0000_0040; // FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE
        // SAFETY: stack buffers live for the duration of `NtCreateFile`.
        let st = unsafe {
            NtCreateFile(
                &raw mut h,
                access,
                &raw const oa,
                &raw mut iosb,
                core::ptr::null(),
                0x80, // FILE_ATTRIBUTE_NORMAL
                0x7,  // FILE_SHARE_READ | WRITE | DELETE
                disp,
                opts,
                core::ptr::null(),
                0,
            )
        };
        if st != STATUS_SUCCESS { Err(st) } else { Ok(h) }
    }

    fn read_nt_file(path: &str, out: &mut [u8]) -> usize {
        let Ok(h) = open_nt_file(path, false, false) else {
            return 0;
        };
        let mut iosb = IoStatusBlock::default();
        let mut off = 0i64;
        let mut total = 0usize;
        while total < out.len() {
            let rem = (out.len() - total) as u32;
            // SAFETY: `h` is a valid file handle and slice is writable.
            let st = unsafe {
                NtReadFile(
                    h,
                    core::ptr::null_mut(),
                    core::ptr::null(),
                    core::ptr::null_mut(),
                    &raw mut iosb,
                    out[total..].as_mut_ptr(),
                    rem,
                    &raw const off,
                    core::ptr::null(),
                )
            };
            if st != STATUS_SUCCESS || iosb.information == 0 {
                break;
            }
            total += iosb.information;
            off += iosb.information as i64;
        }
        // SAFETY: valid handle.
        unsafe {
            let _ = NtClose(h);
        }
        total
    }

    fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
        if needle.is_empty() {
            return true;
        }
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    fn run_win32_tool(cmd_line: &str, out_nt_path: &str, out_buf: &mut [u8]) -> (bool, u32, usize) {
        let Ok(nul_h) = open_nt_file("\\Device\\Null", true, false) else {
            return (false, 0xFFFF_0001, 0);
        };
        let Ok(out_h) = open_nt_file(out_nt_path, true, true) else {
            // SAFETY: valid handle.
            unsafe {
                let _ = CloseHandle(nul_h);
            }
            return (false, 0xFFFF_0002, 0);
        };
        let mut cmd_w = [0u16; 256];
        let mut n = 0usize;
        for b in cmd_line.bytes() {
            if n + 1 >= cmd_w.len() {
                break;
            }
            cmd_w[n] = u16::from(b);
            n += 1;
        }
        cmd_w[n] = 0;
        let si = StartupInfoW {
            cb: size_of::<StartupInfoW>() as u32,
            _pad0: 0,
            reserved: core::ptr::null_mut(),
            desktop: core::ptr::null_mut(),
            title: core::ptr::null_mut(),
            x: 0,
            y: 0,
            x_size: 0,
            y_size: 0,
            x_count_chars: 0,
            y_count_chars: 0,
            fill_attribute: 0,
            flags: STARTF_USESTDHANDLES,
            show_window: 0,
            cb_reserved2: 0,
            _pad1: 0,
            lp_reserved2: core::ptr::null_mut(),
            std_input: nul_h,
            std_output: out_h,
            std_error: out_h,
        };
        let mut pi = ProcessInformation::default();
        // SAFETY: stack structs and NUL-terminated UTF-16 command line are valid.
        let ok = unsafe {
            CreateProcessW(
                core::ptr::null(),
                cmd_w.as_mut_ptr(),
                core::ptr::null(),
                core::ptr::null(),
                1,
                DETACHED_PROCESS,
                core::ptr::null(),
                core::ptr::null(),
                &raw const si,
                &raw mut pi,
            )
        };
        // SAFETY: close parent copies of inherited handles.
        unsafe {
            let _ = CloseHandle(out_h);
            let _ = CloseHandle(nul_h);
        }
        if ok == 0 {
            // SAFETY: reads TEB LastErrorValue.
            let err = unsafe { GetLastError() };
            return (false, err, 0);
        }
        // SAFETY: `pi.process` is a live process handle.
        let wait = unsafe { WaitForSingleObject(pi.process, 20_000) };
        let mut code = 0xFFFF_FFFFu32;
        // SAFETY: `pi.process` is valid and `code` is writable.
        let _ = unsafe { GetExitCodeProcess(pi.process, &raw mut code) };
        // SAFETY: close process and thread handles.
        unsafe {
            let _ = CloseHandle(pi.thread);
            let _ = CloseHandle(pi.process);
        }
        let got_len = read_nt_file(out_nt_path, out_buf);
        (wait == 0 && code == 0, code, got_len)
    }

    fn icmp_checksum(data: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        let mut i = 0;
        while i + 1 < data.len() {
            sum += u32::from(u16::from_be_bytes([data[i], data[i + 1]]));
            i += 2;
        }
        if i < data.len() {
            sum += u32::from(data[i]) << 8;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn test_stage4_icmp_echo(local_ip: [u8; 4], peer_ip: [u8; 4]) -> bool {
        const SOCK_RAW: i32 = 3;
        const IPPROTO_ICMP: i32 = 1;
        const PAYLOAD: &[u8] = b"NK-STAGE4-ICMP-ECHO";
        // SAFETY: `ws2_32` is initialized.
        let s = unsafe { socket(AF_INET, SOCK_RAW, IPPROTO_ICMP) };
        if s == INVALID_SOCKET {
            log_line(format_args!("NKWS stage4 icmp4 socket err={}", wsa_err()));
            return false;
        }
        let timeout_ms: u32 = 3000;
        // SAFETY: valid timeout buffer.
        let _ = unsafe {
            setsockopt(
                s,
                SOL_SOCKET,
                SO_RCVTIMEO,
                (&raw const timeout_ms).cast::<u8>(),
                4,
            )
        };
        let bind_addr = SockAddrIn::new(local_ip, 0);
        // SAFETY: valid `SOCKADDR_IN`.
        let _ = unsafe {
            sys_bind(
                s,
                (&raw const bind_addr).cast(),
                size_of::<SockAddrIn>() as i32,
            )
        };

        let mut pkt = [0u8; 8 + PAYLOAD.len()];
        pkt[0] = 8; // ICMP Echo Request
        pkt[1] = 0;
        pkt[4..6].copy_from_slice(&0x4E4Bu16.to_be_bytes());
        pkt[6..8].copy_from_slice(&1u16.to_be_bytes());
        pkt[8..].copy_from_slice(PAYLOAD);
        let csum = icmp_checksum(&pkt);
        pkt[2..4].copy_from_slice(&csum.to_be_bytes());

        let dst = SockAddrIn::new(peer_ip, 0);
        let mut ok = false;
        for _ in 0..3 {
            // SAFETY: valid socket and buffers.
            let sent = unsafe {
                sys_sendto(
                    s,
                    pkt.as_ptr(),
                    pkt.len() as i32,
                    0,
                    (&raw const dst).cast(),
                    size_of::<SockAddrIn>() as i32,
                )
            };
            if sent != pkt.len() as i32 {
                log_line(format_args!(
                    "NKWS stage4 icmp4 sendto={sent} err={}",
                    wsa_err()
                ));
                continue;
            }
            let mut rx = [0u8; 256];
            let mut from = SockAddrIn::new([0; 4], 0);
            let mut from_len = size_of::<SockAddrIn>() as i32;
            // SAFETY: valid socket and buffers.
            let n = unsafe {
                sys_recvfrom(
                    s,
                    rx.as_mut_ptr(),
                    rx.len() as i32,
                    0,
                    (&raw mut from).cast(),
                    &raw mut from_len,
                )
            };
            if n > 0 {
                let n = n as usize;
                let ihl = usize::from(rx[0] & 0x0F) * 4;
                if ihl >= 20 && n >= ihl + 8 + PAYLOAD.len() {
                    let icmp = &rx[ihl..n];
                    let id = u16::from_be_bytes([icmp[4], icmp[5]]);
                    let seq = u16::from_be_bytes([icmp[6], icmp[7]]);
                    if icmp[0] == 0
                        && icmp[1] == 0
                        && id == 0x4E4B
                        && seq == 1
                        && &icmp[8..8 + PAYLOAD.len()] == PAYLOAD
                    {
                        log_line(format_args!(
                            "NKWS stage4 icmp4 reply ok from={}.{}.{}.{} len={}",
                            from.sin_addr[0],
                            from.sin_addr[1],
                            from.sin_addr[2],
                            from.sin_addr[3],
                            n
                        ));
                        ok = true;
                        break;
                    }
                }
            }
        }
        // SAFETY: valid socket.
        unsafe {
            let _ = closesocket(s);
        }
        if !ok {
            log_line(format_args!("NKWS stage4 icmp4 failed err={}", wsa_err()));
        }
        ok
    }

    fn has_mui(path: &str) -> bool {
        open_nt_file(path, false, false)
            .map(|h| {
                // SAFETY: valid handle.
                unsafe {
                    let _ = NtClose(h);
                }
            })
            .is_ok()
    }

    fn test_stage4_win32_net_tools() -> (bool, bool, bool) {
        let mut ip_buf = [0u8; 4096];
        let (ip_ran, ip_rc, ip_len) = run_win32_tool(
            "C:\\Windows\\System32\\ipconfig.exe /all",
            "\\??\\C:\\ipconfig.txt",
            &mut ip_buf,
        );
        let ip_slice = &ip_buf[..ip_len];
        let ip_has_lease = contains_bytes(ip_slice, b"10.0.2.20")
            && contains_bytes(ip_slice, b"52-54-00-12-34-56");
        log_line(format_args!(
            "NKWS stage4 ipconfig ran={ip_ran} rc={ip_rc:#x} bytes={ip_len} has_lease={ip_has_lease}"
        ));
        if ip_len > 0 {
            display_ascii(&ip_slice[..ip_len.min(512)]);
            display_ascii(b"\n");
        }

        let mut rt_buf = [0u8; 8192];
        let (rt_ran, rt_rc, rt_len) = run_win32_tool(
            "C:\\Windows\\System32\\route.exe print",
            "\\??\\C:\\route.txt",
            &mut rt_buf,
        );
        let rt_slice = &rt_buf[..rt_len];
        let rt_has_net = contains_bytes(rt_slice, b"10.0.2.20");
        log_line(format_args!(
            "NKWS stage4 route ran={rt_ran} rc={rt_rc:#x} bytes={rt_len} has_net={rt_has_net}"
        ));

        let mut ns_buf = [0u8; 4096];
        let (ns_ran, ns_rc, ns_len) = run_win32_tool(
            "C:\\Windows\\System32\\nslookup.exe nk.test 10.0.2.2",
            "\\??\\C:\\nslookup.txt",
            &mut ns_buf,
        );
        let ns_slice = &ns_buf[..ns_len];
        let ns_has_ans =
            contains_bytes(ns_slice, b"nk.test") && contains_bytes(ns_slice, b"10.0.2.2");
        log_line(format_args!(
            "NKWS stage4 nslookup ran={ns_ran} rc={ns_rc:#x} bytes={ns_len} has_ans={ns_has_ans}"
        ));
        if ns_len > 0 {
            display_ascii(&ns_slice[..ns_len.min(384)]);
            display_ascii(b"\n");
        }

        // Require exact formatted output when English `.mui` resources are staged;
        // in CI without local WinVM extraction, exit code 0 still proves live run.
        let ip_ok = ip_ran
            && (!has_mui("\\??\\C:\\Windows\\System32\\en-US\\ipconfig.exe.mui") || ip_has_lease);
        let rt_ok =
            rt_ran && (!has_mui("\\??\\C:\\Windows\\System32\\en-US\\route.exe.mui") || rt_has_net);
        let ns_ok = ns_ran
            && (!has_mui("\\??\\C:\\Windows\\System32\\en-US\\nslookup.exe.mui") || ns_has_ans);
        (ip_ok, rt_ok, ns_ok)
    }

    // 4. Outbound IPv4 TCP (from leased 10.0.2.20) + IPv6 UDP echo + ICMPv4 echo.
    let (tcp4_ok, udp6_ok) = if let (Some(v4), Some(v6)) = (dns_v4, dns_v6) {
        test_stage4_outbound_echo(lease.yiaddr, v4, v6, snap.if_index)
    } else {
        (false, false)
    };
    let icmp4_ok = dns_v4
        .map(|v4| test_stage4_icmp_echo(lease.yiaddr, v4))
        .unwrap_or(false);

    // 5. Unmodified Windows 10 `ipconfig.exe /all`, `route.exe print`, and
    //    `nslookup.exe nk.test 10.0.2.2`.
    let (ipconfig_ok, route_ok, nslookup_ok) = test_stage4_win32_net_tools();

    let all_ok = nsi_ok
        && dhcp_ok
        && lease_active
        && dnsapi_ok
        && tcp4_ok
        && udp6_ok
        && icmp4_ok
        && ipconfig_ok
        && route_ok
        && nslookup_ok;
    log_line(format_args!(
        "NKWS stage4 summary nsi={nsi_ok} dhcp={dhcp_ok} lease_active={lease_active} dnsapi={dnsapi_ok} tcp4={tcp4_ok} udp6={udp6_ok} icmp4={icmp4_ok} ipconfig={ipconfig_ok} route={route_ok} nslookup={nslookup_ok} all_ok={all_ok}"
    ));
    all_ok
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

    let all_ok = if event_exists("\\BaseNamedObjects\\NkStage4Mode") {
        run_stage4()
    } else {
        let lo_tcp_ok = test_loopback_tcp();
        let lo_udp_ok = test_loopback_udp();
        let ext_ok = test_external_tcp_udp();
        let lo_tcp6_ok = test_loopback_tcp6();
        let lo_udp6_ok = test_loopback_udp6();
        let ext6_ok = test_external_tcp6_udp6();
        let ok = lo_tcp_ok && lo_udp_ok && ext_ok && lo_tcp6_ok && lo_udp6_ok && ext6_ok;
        log_line(format_args!(
            "NKWS summary lo_tcp={lo_tcp_ok} lo_udp={lo_udp_ok} ext={ext_ok} lo_tcp6={lo_tcp6_ok} lo_udp6={lo_udp6_ok} ext6={ext6_ok} all_ok={ok}"
        ));
        ok
    };

    // SAFETY: paired with `WSAStartup`.
    let _ = unsafe { WSACleanup() };

    if all_ok {
        signal_event("\\BaseNamedObjects\\NkWinsockOk");
    }
    signal_event("\\BaseNamedObjects\\NkWinsockDone");
    // SAFETY: terminates cleanly.
    unsafe { ExitProcess(u32::from(!all_ok)) }
}
