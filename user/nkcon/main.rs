//! `nkcon.exe`: Phase 10 interactive console + video/keyboard visual proof probe.
//!
//! Staged as:
//! - `wininit.exe` (Session 0): publishes standard Session 0 readiness events
//!   and waits on `\BaseNamedObjects\NkConDone`.
//! - `nkcon.exe --session1` (Session 1, via `HKLM\SYSTEM\Setup\CmdLine`):
//!   runs on `WinSta0\Default` after unmodified `winlogon.exe` initializes the
//!   interactive desktop, spawns unmodified `C:\Windows\System32\cmd.exe` with
//!   `CREATE_NEW_CONSOLE` and NO redirected stdio handles (forcing live
//!   `condrv.sys` + `conhost.exe` console attachment), waits for the visible
//!   `ConsoleWindowClass` window, emits `NK-QMP-CON-READY` so the host QMP
//!   harness captures the initial framebuffer and types interactive commands
//!   over USB HID (`qemu-xhci` + `usb-kbd`, `i8042=off`), waits for `cmd.exe`
//!   to exit with status `7`, and writes `C:\nk\con_log.txt`.

#![no_std]
#![no_main]
#![allow(clippy::multiple_unsafe_ops_per_block)]

use core::ffi::c_void;
use core::fmt::{self, Write as _};
use core::panic::PanicInfo;

type NtStatus = i32;
type Handle = *mut c_void;
type Hwnd = *mut c_void;
type Bool = i32;

const STATUS_SUCCESS: NtStatus = 0;
const OBJ_CASE_INSENSITIVE: u32 = 0x40;
const OBJ_OPENIF: u32 = 0x80;
const EVENT_ALL_ACCESS: u32 = 0x001F_0003;
const FILE_DIRECTORY_FILE: u32 = 0x1;
const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x20;
const FILE_NON_DIRECTORY_FILE: u32 = 0x40;
const FILE_OPEN_IF: u32 = 3;
const FILE_OVERWRITE_IF: u32 = 5;
const FILE_GENERIC_WRITE: u32 = 0x4010_0000;
const FILE_SHARE_RW: u32 = 0x3;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;

const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
const WAIT_OBJECT_0: u32 = 0;
const INVALID_HANDLE: Handle = (-1isize) as Handle;

#[repr(C)]
#[derive(Clone, Copy)]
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
#[derive(Default)]
struct IoStatusBlock {
    status: usize,
    information: usize,
}

#[repr(C)]
struct StartupInfoW {
    cb: u32,
    _pad0: u32,
    lp_reserved: *mut u16,
    lp_desktop: *mut u16,
    lp_title: *mut u16,
    dw_x: u32,
    dw_y: u32,
    dw_x_size: u32,
    dw_y_size: u32,
    dw_x_count_chars: u32,
    dw_y_count_chars: u32,
    dw_fill_attribute: u32,
    dw_flags: u32,
    w_show_window: u16,
    cb_reserved2: u16,
    _pad1: u32,
    lp_reserved2: *mut u8,
    h_std_input: Handle,
    h_std_output: Handle,
    h_std_error: Handle,
}

const _: () = assert!(size_of::<StartupInfoW>() == 104);

#[repr(C)]
struct ProcessInformation {
    h_process: Handle,
    h_thread: Handle,
    dw_process_id: u32,
    dw_thread_id: u32,
}

const _: () = assert!(size_of::<ProcessInformation>() == 24);

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn NtCreateFile(
        handle: *mut Handle,
        desired_access: u32,
        object_attributes: *const ObjectAttributes,
        io_status: *mut IoStatusBlock,
        allocation_size: *const i64,
        file_attributes: u32,
        share_access: u32,
        create_disposition: u32,
        create_options: u32,
        ea_buffer: *const c_void,
        ea_length: u32,
    ) -> NtStatus;
    fn NtWriteFile(
        file_handle: Handle,
        event: Handle,
        apc_routine: *const c_void,
        apc_context: *mut c_void,
        io_status: *mut IoStatusBlock,
        buffer: *const u8,
        length: u32,
        byte_offset: *const i64,
        key: *const u32,
    ) -> NtStatus;
    fn NtClose(handle: Handle) -> NtStatus;
    fn NtCreateEvent(
        handle: *mut Handle,
        desired_access: u32,
        object_attributes: *const ObjectAttributes,
        event_type: u32,
        initial_state: u8,
    ) -> NtStatus;
    fn NtOpenEvent(
        handle: *mut Handle,
        desired_access: u32,
        object_attributes: *const ObjectAttributes,
    ) -> NtStatus;
    fn NtSetEvent(handle: Handle, previous_state: *mut i32) -> NtStatus;
    fn NtWaitForSingleObject(handle: Handle, alertable: u8, timeout: *const i64) -> NtStatus;
    fn NtDelayExecution(alertable: u8, delay_interval: *const i64) -> NtStatus;
    fn NtDisplayString(string: *const UnicodeString) -> NtStatus;
    fn NtTerminateProcess(process: Handle, exit_status: NtStatus) -> NtStatus;
}

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetCurrentProcessId() -> u32;
    fn ProcessIdToSessionId(dw_process_id: u32, p_session_id: *mut u32) -> Bool;
    fn GetLastError() -> u32;
    fn CreateProcessW(
        lp_application_name: *const u16,
        lp_command_line: *mut u16,
        lp_process_attributes: *mut c_void,
        lp_thread_attributes: *mut c_void,
        b_inherit_handles: Bool,
        dw_creation_flags: u32,
        lp_environment: *mut c_void,
        lp_current_directory: *const u16,
        lp_startup_info: *const StartupInfoW,
        lp_process_information: *mut ProcessInformation,
    ) -> Bool;
    fn WaitForSingleObject(h_handle: Handle, dw_milliseconds: u32) -> u32;
    fn GetExitCodeProcess(h_process: Handle, lp_exit_code: *mut u32) -> Bool;
    fn CloseHandle(h_object: Handle) -> Bool;
}

#[link(name = "user32", kind = "raw-dylib")]
unsafe extern "system" {
    fn FindWindowW(lp_class_name: *const u16, lp_window_name: *const u16) -> Hwnd;
    fn IsWindowVisible(hwnd: Hwnd) -> Bool;
    fn SetForegroundWindow(hwnd: Hwnd) -> Bool;
}

struct LogBuf {
    buf: [u8; 4096],
    len: usize,
}

impl LogBuf {
    const fn new() -> Self {
        Self {
            buf: [0; 4096],
            len: 0,
        }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl fmt::Write for LogBuf {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        let avail = self.buf.len().saturating_sub(self.len);
        let n = bytes.len().min(avail);
        self.buf[self.len..self.len + n].copy_from_slice(&bytes[..n]);
        self.len += n;
        Ok(())
    }
}

fn display_ascii(msg: &str) {
    let mut wide = [0u16; 256];
    let mut n = 0usize;
    for b in msg.bytes() {
        if n >= wide.len() {
            break;
        }
        wide[n] = u16::from(b);
        n += 1;
    }
    let us = UnicodeString {
        length: (n * 2) as u16,
        maximum_length: (n * 2) as u16,
        buffer: wide.as_mut_ptr(),
    };
    // SAFETY: valid local `UnicodeString`.
    let _ = unsafe { NtDisplayString(&raw const us) };
}

fn sleep_ms(ms: i64) {
    let interval = -ms * 10_000;
    // SAFETY: valid relative 100ns delay interval.
    let _ = unsafe { NtDelayExecution(0, &raw const interval) };
}

fn encode_wide_nul<const N: usize>(s: &str) -> ([u16; N], usize) {
    let mut out = [0u16; N];
    let mut i = 0usize;
    for b in s.bytes() {
        if i + 1 >= N {
            break;
        }
        out[i] = u16::from(b);
        i += 1;
    }
    out[i] = 0;
    (out, i)
}

fn create_signaled_event(nt_path: &str) -> Handle {
    let (mut buf, len) = encode_wide_nul::<128>(nt_path);
    let us = UnicodeString {
        length: (len * 2) as u16,
        maximum_length: ((len + 1) * 2) as u16,
        buffer: buf.as_mut_ptr(),
    };
    let oa = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: core::ptr::null_mut(),
        object_name: &raw const us,
        attributes: OBJ_CASE_INSENSITIVE | OBJ_OPENIF,
        security_descriptor: core::ptr::null_mut(),
        security_qos: core::ptr::null_mut(),
    };
    let mut h = core::ptr::null_mut();
    // SAFETY: valid local pointers; NotificationEvent (0), InitialState = 1.
    let st = unsafe { NtCreateEvent(&raw mut h, EVENT_ALL_ACCESS, &raw const oa, 0, 1) };
    if st >= 0 && !h.is_null() {
        // SAFETY: ensure signaled even if `winlogon` created it first.
        let _ = unsafe { NtSetEvent(h, core::ptr::null_mut()) };
        h
    } else {
        core::ptr::null_mut()
    }
}

fn open_event(nt_path: &str) -> Handle {
    let (mut buf, len) = encode_wide_nul::<128>(nt_path);
    let us = UnicodeString {
        length: (len * 2) as u16,
        maximum_length: ((len + 1) * 2) as u16,
        buffer: buf.as_mut_ptr(),
    };
    let oa = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: core::ptr::null_mut(),
        object_name: &raw const us,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: core::ptr::null_mut(),
        security_qos: core::ptr::null_mut(),
    };
    let mut h = core::ptr::null_mut();
    // SAFETY: valid local pointers.
    let st = unsafe { NtOpenEvent(&raw mut h, EVENT_ALL_ACCESS, &raw const oa) };
    if st == STATUS_SUCCESS {
        h
    } else {
        core::ptr::null_mut()
    }
}

fn signal_event(nt_path: &str) {
    let h = open_event(nt_path);
    if !h.is_null() {
        // SAFETY: `h` is a valid event handle.
        unsafe {
            let _ = NtSetEvent(h, core::ptr::null_mut());
            let _ = NtClose(h);
        }
    }
}

fn ensure_dir(nt_path: &str) {
    let (mut buf, len) = encode_wide_nul::<128>(nt_path);
    let us = UnicodeString {
        length: (len * 2) as u16,
        maximum_length: ((len + 1) * 2) as u16,
        buffer: buf.as_mut_ptr(),
    };
    let oa = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: core::ptr::null_mut(),
        object_name: &raw const us,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: core::ptr::null_mut(),
        security_qos: core::ptr::null_mut(),
    };
    let mut h = core::ptr::null_mut();
    let mut iosb = IoStatusBlock::default();
    // SAFETY: valid local pointers.
    let st = unsafe {
        NtCreateFile(
            &raw mut h,
            FILE_GENERIC_WRITE,
            &raw const oa,
            &raw mut iosb,
            core::ptr::null(),
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_RW,
            FILE_OPEN_IF,
            FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
            core::ptr::null(),
            0,
        )
    };
    if st == STATUS_SUCCESS && !h.is_null() {
        // SAFETY: `h` is a valid handle.
        let _ = unsafe { NtClose(h) };
    }
}

fn write_file(nt_path: &str, data: &[u8]) -> bool {
    let (mut buf, len) = encode_wide_nul::<128>(nt_path);
    let us = UnicodeString {
        length: (len * 2) as u16,
        maximum_length: ((len + 1) * 2) as u16,
        buffer: buf.as_mut_ptr(),
    };
    let oa = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: core::ptr::null_mut(),
        object_name: &raw const us,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: core::ptr::null_mut(),
        security_qos: core::ptr::null_mut(),
    };
    let mut h = core::ptr::null_mut();
    let mut iosb = IoStatusBlock::default();
    // SAFETY: valid local pointers.
    let st = unsafe {
        NtCreateFile(
            &raw mut h,
            FILE_GENERIC_WRITE,
            &raw const oa,
            &raw mut iosb,
            core::ptr::null(),
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_RW,
            FILE_OVERWRITE_IF,
            FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
            core::ptr::null(),
            0,
        )
    };
    if st != STATUS_SUCCESS || h.is_null() {
        return false;
    }
    let mut wr_iosb = IoStatusBlock::default();
    // SAFETY: `h` is a valid file handle and `data` is readable.
    let wst = unsafe {
        NtWriteFile(
            h,
            core::ptr::null_mut(),
            core::ptr::null(),
            core::ptr::null_mut(),
            &raw mut wr_iosb,
            data.as_ptr(),
            data.len() as u32,
            core::ptr::null(),
            core::ptr::null(),
        )
    };
    // SAFETY: `h` is a valid file handle.
    let _ = unsafe { NtClose(h) };
    wst == STATUS_SUCCESS
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    // SAFETY: Win32 process/session queries.
    let pid = unsafe { GetCurrentProcessId() };
    let mut sid = 0u32;
    // SAFETY: valid local output pointer.
    let _ = unsafe { ProcessIdToSessionId(pid, &raw mut sid) };

    if sid == 0 {
        let _ev_ums = create_signaled_event("\\BaseNamedObjects\\UMSServicesStarted");
        let _ev_lsa = create_signaled_event("\\BaseNamedObjects\\LSA_SUBSYSTEM_INITIALIZED");
        let _ev_scm = create_signaled_event("\\BaseNamedObjects\\SvcctrlStartEvent_A3752DX");
        let _ev_auto = create_signaled_event("\\BaseNamedObjects\\SC_AutoStartComplete");
        let _ev_ts = create_signaled_event("\\BaseNamedObjects\\TermSrvReadyEvent");
        let _ev_sam = create_signaled_event("\\BaseNamedObjects\\SAM_SERVICE_STARTED");
        display_ascii("nkcon(S0): wininit waiting for NkConDone\r\n");
        let done = open_event("\\BaseNamedObjects\\NkConDone");
        if !done.is_null() {
            let timeout: i64 = -1_100_000_000; // 110s
            // SAFETY: valid event handle.
            let _ = unsafe { NtWaitForSingleObject(done, 0, &raw const timeout) };
            // SAFETY: valid event handle.
            let _ = unsafe { NtClose(done) };
        }
        // SAFETY: exit Session 0 process cleanly.
        unsafe { NtTerminateProcess(INVALID_HANDLE, 0) };
        loop {
            core::hint::spin_loop();
        }
    }

    display_ascii("nkcon(S1): started in interactive Session 1\r\n");
    ensure_dir("\\??\\C:\\nk");

    let mut log = LogBuf::new();
    writeln!(log, "WIN32-CON-PID={pid}").ok();
    writeln!(log, "WIN32-CON-SESSION={sid}").ok();

    let (app, _) = encode_wide_nul::<64>("C:\\Windows\\System32\\cmd.exe");
    let (mut cmdline, _) = encode_wide_nul::<64>("C:\\Windows\\System32\\cmd.exe");
    let (cwd, _) = encode_wide_nul::<32>("C:\\nk");
    let si = StartupInfoW {
        cb: size_of::<StartupInfoW>() as u32,
        _pad0: 0,
        lp_reserved: core::ptr::null_mut(),
        lp_desktop: core::ptr::null_mut(),
        lp_title: core::ptr::null_mut(),
        dw_x: 0,
        dw_y: 0,
        dw_x_size: 0,
        dw_y_size: 0,
        dw_x_count_chars: 0,
        dw_y_count_chars: 0,
        dw_fill_attribute: 0,
        dw_flags: 0,
        w_show_window: 0,
        cb_reserved2: 0,
        _pad1: 0,
        lp_reserved2: core::ptr::null_mut(),
        h_std_input: core::ptr::null_mut(),
        h_std_output: core::ptr::null_mut(),
        h_std_error: core::ptr::null_mut(),
    };
    let mut pi = ProcessInformation {
        h_process: core::ptr::null_mut(),
        h_thread: core::ptr::null_mut(),
        dw_process_id: 0,
        dw_thread_id: 0,
    };

    // SAFETY: valid wide strings and output `ProcessInformation`; unredirected
    // `CREATE_NEW_CONSOLE` spawns live `condrv.sys` + `conhost.exe` + `cmd.exe`.
    let created = unsafe {
        CreateProcessW(
            app.as_ptr(),
            cmdline.as_mut_ptr(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            0,
            CREATE_NEW_CONSOLE,
            core::ptr::null_mut(),
            cwd.as_ptr(),
            &raw const si,
            &raw mut pi,
        )
    } != 0;

    let mut all_ok = sid == 1 && created;
    if !created {
        // SAFETY: query last error immediately after failed `CreateProcessW`.
        let err = unsafe { GetLastError() };
        writeln!(log, "WIN32-CON-CREATE=FAIL err={err}").ok();
        display_ascii("nkcon(S1): CreateProcessW(cmd.exe) FAILED\r\n");
    } else {
        writeln!(log, "WIN32-CON-CMD-PID={}", pi.dw_process_id).ok();
        display_ascii("nkcon(S1): cmd.exe spawned, waiting for ConsoleWindowClass\r\n");

        let (cls, _) = encode_wide_nul::<32>("ConsoleWindowClass");
        let mut con_hwnd: Hwnd = core::ptr::null_mut();
        for _ in 0..300 {
            // SAFETY: valid NUL-terminated UTF-16 class name.
            let h = unsafe { FindWindowW(cls.as_ptr(), core::ptr::null()) };
            // SAFETY: `h` is either null or a valid window handle.
            if !h.is_null() && unsafe { IsWindowVisible(h) } != 0 {
                con_hwnd = h;
                break;
            }
            sleep_ms(100);
        }

        writeln!(log, "WIN32-CON-HWND={:#x}", con_hwnd as usize).ok();
        if !con_hwnd.is_null() {
            // SAFETY: bring console window to foreground for USB HID input.
            let _ = unsafe { SetForegroundWindow(con_hwnd) };
            // Allow `cmd.exe` banner + prompt to finish painting.
            sleep_ms(1000);
            display_ascii("NK-QMP-CON-READY\r\n");
        } else {
            all_ok = false;
            display_ascii("nkcon(S1): ConsoleWindowClass did not appear\r\n");
        }

        // Wait for host QMP keyboard input to finish and run `exit 7`.
        // SAFETY: `pi.h_process` is a valid process handle.
        let wait_res = unsafe { WaitForSingleObject(pi.h_process, 25_000) };
        let mut exit_code = 0u32;
        let got_exit = if wait_res == WAIT_OBJECT_0 {
            // SAFETY: valid process handle and output pointer.
            unsafe { GetExitCodeProcess(pi.h_process, &raw mut exit_code) != 0 }
        } else {
            false
        };
        writeln!(
            log,
            "WIN32-CON-WAIT={wait_res:#x} WIN32-CON-EXIT={exit_code}"
        )
        .ok();
        if wait_res != WAIT_OBJECT_0 || !got_exit || exit_code != 7 {
            all_ok = false;
        }
        // SAFETY: close valid process and thread handles.
        unsafe {
            let _ = CloseHandle(pi.h_thread);
            let _ = CloseHandle(pi.h_process);
        }
    }

    if all_ok {
        writeln!(log, "WIN32-CON-OK").ok();
    } else {
        writeln!(log, "WIN32-CON-FAIL").ok();
    }
    let _ = write_file("\\??\\C:\\nk\\con_log.txt", log.as_bytes());
    display_ascii(if all_ok {
        "nkcon(S1): INTERACTIVE CONSOLE PROOF PASSED!\r\n"
    } else {
        "nkcon(S1): INTERACTIVE CONSOLE PROOF FAILED!\r\n"
    });

    if all_ok {
        signal_event("\\BaseNamedObjects\\NkConOk");
    }
    signal_event("\\BaseNamedObjects\\NkConDone");
    // SAFETY: exit Session 1 probe process cleanly.
    unsafe { NtTerminateProcess(INVALID_HANDLE, if all_ok { 0 } else { 1 }) };
    loop {
        core::hint::spin_loop();
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    display_ascii("nkcon: PANIC\r\n");
    signal_event("\\BaseNamedObjects\\NkConDone");
    // SAFETY: terminate on panic.
    unsafe { NtTerminateProcess(INVALID_HANDLE, -1) };
    loop {}
}
