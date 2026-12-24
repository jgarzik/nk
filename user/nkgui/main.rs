//! `nkgui.exe`: Phase 10 Win32 GUI, DWM, and WinSxS ComCtl v6 proof probe.
//!
//! Staged as:
//! - `wininit.exe` (Session 0): sleeps on `\BaseNamedObjects\NkGuiDone` so
//!   Session 0 stays alive while `smss.exe` creates Session 1 and launches
//!   unmodified `winlogon.exe`.
//! - `nkgui.exe --session1` (Session 1, via `HKLM\SYSTEM\Setup\CmdLine`):
//!   runs on `WinSta0\Default` after `winlogon.exe` starts `dwm.exe` and
//!   `fontdrvhost.exe`, proving:
//!   1. Session 1 + `WinSta0\Default` desktop + running `winlogon`/`dwm`/`fontdrvhost`.
//!   2. Real `win32k` `CreateWindowExW` / `ShowWindow` / `SendMessageW`
//!      `KeUserModeCallback` round-trip with a nested syscall inside `WndProc`,
//!      and callbacks nested as deep as Windows lets them be.
//!   3. Real WinSxS ComCtl v6 activation context (`CreateActCtxW` +
//!      `ActivateActCtx` + `QueryActCtxW` + v6 `comctl32.dll` load +
//!      `InitCommonControlsEx` + `BUTTON` control creation) plus negative
//!      missing-dependency failure (`ERROR_SXS_CANT_GEN_ACTCTX = 14001`).
//!   4. A process in a job with user-interface restrictions, as Windows'
//!      search indexer starts its filter host, gets its window
//!      (`nkgui.exe --in-job`, whose exit code says so).

#![no_std]
#![no_main]
#![allow(clippy::multiple_unsafe_ops_per_block)]

use core::ffi::c_void;
use core::fmt::{self, Write as _};
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicIsize, AtomicU32, Ordering};

type NtStatus = i32;
type Handle = *mut c_void;
type Hwnd = *mut c_void;
type Hinstance = *mut c_void;
type Hmodule = *mut c_void;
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

const WM_CREATE: u32 = 0x0001;
const WM_APP_PROBE: u32 = 0x8001;
const WS_OVERLAPPEDWINDOW: u32 = 0x00CF_0000;
const WS_VISIBLE: u32 = 0x1000_0000;
const WS_CHILD: u32 = 0x4000_0000;
const SW_SHOW: i32 = 5;
const GWLP_USERDATA: i32 = -21;
const UOI_NAME: u32 = 2;
const INVALID_HANDLE: Handle = (-1isize) as Handle;
const ERROR_SXS_CANT_GEN_ACTCTX: u32 = 14001;
const CREATE_SUSPENDED: u32 = 0x4;
const JOB_OBJECT_BASIC_UI_RESTRICTIONS: i32 = 4;
/// Every `JOB_OBJECT_UILIMIT_*` there is.
static JOB_OBJECT_UILIMIT_ALL: u32 = 0xFF;
/// The exit code of a job member that got its window.
const WINDOW_MADE: u32 = 0x4E4B;
const ICC_STANDARD_CLASSES: u32 = 0x0000_4000;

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
struct WndClassExW {
    cb_size: u32,
    style: u32,
    lpfn_wnd_proc: unsafe extern "system" fn(Hwnd, u32, usize, isize) -> isize,
    cb_cls_extra: i32,
    cb_wnd_extra: i32,
    h_instance: Hinstance,
    h_icon: Handle,
    h_cursor: Handle,
    hbr_background: Handle,
    lpsz_menu_name: *const u16,
    lpsz_class_name: *const u16,
    h_icon_sm: Handle,
}

#[repr(C)]
struct ActCtxW {
    cb_size: u32,
    dw_flags: u32,
    lp_source: *const u16,
    w_processor_architecture: u16,
    w_lang_id: u16,
    lp_assembly_directory: *const u16,
    lp_resource_name: *const u16,
    lp_application_name: *const u16,
    h_module: Hmodule,
}

#[repr(C)]
#[derive(Default)]
struct ActivationContextBasicInformation {
    h_act_ctx: Handle,
    dw_flags: u32,
    _pad: u32,
}

#[repr(C)]
struct InitCommonControlsExStruct {
    dw_size: u32,
    dw_icc: u32,
}

#[repr(C)]
struct StartupInfoW {
    cb: u32,
    reserved: *mut u16,
    desktop: *mut u16,
    title: *mut u16,
    position_and_size: [u32; 7],
    flags: u32,
    show_window: u16,
    cb_reserved2: u16,
    reserved2: *mut u8,
    std_handles: [Handle; 3],
}

#[repr(C)]
struct ProcessInformation {
    process: Handle,
    thread: Handle,
    process_id: u32,
    thread_id: u32,
}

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
    fn NtDisplayString(string: *const UnicodeString) -> NtStatus;
    fn NtTerminateProcess(process: Handle, exit_status: NtStatus) -> NtStatus;
}

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetCurrentProcessId() -> u32;
    fn GetCurrentThreadId() -> u32;
    fn ProcessIdToSessionId(dw_process_id: u32, p_session_id: *mut u32) -> Bool;
    fn GetModuleHandleW(lp_module_name: *const u16) -> Hmodule;
    fn GetModuleFileNameW(h_module: Hmodule, lp_filename: *mut u16, n_size: u32) -> u32;
    fn LoadLibraryW(lp_lib_file_name: *const u16) -> Hmodule;
    fn GetProcAddress(h_module: Hmodule, lp_proc_name: *const u8) -> *const c_void;
    fn GetLastError() -> u32;
    fn GetCommandLineW() -> *const u16;
    fn CreateProcessW(
        application: *const u16,
        command_line: *mut u16,
        process_attributes: *const c_void,
        thread_attributes: *const c_void,
        inherit_handles: Bool,
        creation_flags: u32,
        environment: *const c_void,
        current_directory: *const u16,
        startup_info: *const StartupInfoW,
        process_information: *mut ProcessInformation,
    ) -> Bool;
    fn CreateJobObjectW(attributes: *const c_void, name: *const u16) -> Handle;
    fn SetInformationJobObject(job: Handle, class: i32, info: *const c_void, length: u32) -> Bool;
    fn AssignProcessToJobObject(job: Handle, process: Handle) -> Bool;
    fn ResumeThread(thread: Handle) -> u32;
    fn GetExitCodeProcess(process: Handle, code: *mut u32) -> Bool;
    fn CreateActCtxW(p_act_ctx: *const ActCtxW) -> Handle;
    fn ActivateActCtx(h_act_ctx: Handle, lp_cookie: *mut usize) -> Bool;
    fn DeactivateActCtx(dw_flags: u32, ul_cookie: usize) -> Bool;
    fn ReleaseActCtx(h_act_ctx: Handle);
    fn QueryActCtxW(
        dw_flags: u32,
        h_act_ctx: Handle,
        pv_sub_instance: *const c_void,
        ul_info_class: u32,
        pv_buffer: *mut c_void,
        cb_buffer: usize,
        pcb_written_or_required: *mut usize,
    ) -> Bool;
}

#[link(name = "user32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetThreadDesktop(dw_thread_id: u32) -> Handle;
    fn GetUserObjectInformationW(
        h_obj: Handle,
        n_index: i32,
        pv_info: *mut c_void,
        n_length: u32,
        lpn_length_needed: *mut u32,
    ) -> Bool;
    fn RegisterClassExW(lpwcx: *const WndClassExW) -> u16;
    fn CreateWindowExW(
        dw_ex_style: u32,
        lp_class_name: *const u16,
        lp_window_name: *const u16,
        dw_style: u32,
        x: i32,
        y: i32,
        n_width: i32,
        n_height: i32,
        h_wnd_parent: Hwnd,
        h_menu: Handle,
        h_instance: Hinstance,
        lp_param: *mut c_void,
    ) -> Hwnd;
    fn DefWindowProcW(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize;
    fn ShowWindow(hwnd: Hwnd, n_cmd_show: i32) -> Bool;
    fn UpdateWindow(hwnd: Hwnd) -> Bool;
    fn SendMessageW(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize;
    fn SetWindowLongPtrW(hwnd: Hwnd, n_index: i32, dw_new_long: isize) -> isize;
    fn GetWindowLongPtrW(hwnd: Hwnd, n_index: i32) -> isize;
    fn DestroyWindow(hwnd: Hwnd) -> Bool;
    fn EnumDisplayMonitors(
        hdc: Handle,
        clip: *const c_void,
        callback: unsafe extern "system" fn(Handle, Handle, *mut c_void, isize) -> Bool,
        data: isize,
    ) -> Bool;
}

static CREATE_SEEN: AtomicU32 = AtomicU32::new(0);
static NESTED_USERDATA: AtomicIsize = AtomicIsize::new(0);
/// How many monitor callbacks are running, one inside the other, and the
/// most there have been.
static MONITOR_DEPTH: AtomicU32 = AtomicU32::new(0);
static MONITOR_DEEPEST: AtomicU32 = AtomicU32::new(0);

/// How deep Windows 10 19045.2006 lets kernel-to-user callbacks nest:
/// the same program there, and one that makes a window in each window's
/// `WM_CREATE`, get 31 levels, and the call that would make the next one
/// fails.
const CALLBACK_LEVELS: u32 = 31;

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

/// Window procedure for the Phase 10 Win32k callback probe window.
///
/// # Safety
/// Invoked by `user32.dll` / `win32kfull.sys` via `KeUserModeCallback` with a
/// valid `HWND`.
unsafe extern "system" fn wnd_proc(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize {
    if msg == WM_CREATE {
        CREATE_SEEN.fetch_add(1, Ordering::AcqRel);
        return 0;
    }
    if msg == WM_APP_PROBE {
        // Exercise a nested Win32k/NT syscall inside `KeUserModeCallback`!
        // SAFETY: `hwnd` is the live window being messaged.
        let ud = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) };
        NESTED_USERDATA.store(ud, Ordering::Release);
        // SAFETY: pure Win32 query.
        let pid = unsafe { GetCurrentProcessId() } as usize;
        if wparam == 0x1234 && lparam == 0x5678 {
            return (0xCAFE_0000usize | (pid & 0xFFFF)) as isize;
        }
        return -1;
    }
    // SAFETY: forward all other messages to `DefWindowProcW`.
    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}

/// Ask for the monitors again from inside the callback, until win32k is
/// refused another callback.
///
/// # Safety
/// Invoked by `user32.dll` through `KeUserModeCallback`.
unsafe extern "system" fn nest_monitors(_: Handle, _: Handle, _: *mut c_void, _: isize) -> Bool {
    let depth = MONITOR_DEPTH.fetch_add(1, Ordering::AcqRel) + 1;
    // Only a level not seen before goes deeper: more than one monitor
    // must not make this exponential.
    if depth > MONITOR_DEEPEST.fetch_max(depth, Ordering::AcqRel) && depth < 100 {
        enum_monitors_nested();
    }
    MONITOR_DEPTH.fetch_sub(1, Ordering::AcqRel);
    1
}

fn enum_monitors_nested() {
    // SAFETY: no device context, no clipping, a callback of this image.
    unsafe { EnumDisplayMonitors(core::ptr::null_mut(), core::ptr::null(), nest_monitors, 0) };
}

fn contains_ascii_ci(hay: &[u16], needle: &str) -> bool {
    let nb = needle.as_bytes();
    if nb.is_empty() || hay.len() < nb.len() {
        return false;
    }
    'outer: for start in 0..=hay.len() - nb.len() {
        for (j, &b) in nb.iter().enumerate() {
            let h = hay[start + j];
            if h >= 128 || !(h as u8).eq_ignore_ascii_case(&b) {
                continue 'outer;
            }
        }
        return true;
    }
    false
}

/// Whether this is the copy [`window_in_restricted_job`] starts.
fn is_job_member() -> bool {
    // SAFETY: the process's command line, which ends in a NUL.
    let line = unsafe { GetCommandLineW() };
    let mut text = [0u16; 256];
    for (i, unit) in text.iter_mut().enumerate() {
        // SAFETY: no unit after the NUL is read.
        *unit = unsafe { *line.add(i) };
        if *unit == 0 {
            return contains_ascii_ci(&text[..i], "--in-job");
        }
    }
    false
}

/// Make a window and end with [`WINDOW_MADE`], or with the error.
fn job_member() -> ! {
    let (class, _) = encode_wide_nul::<16>("STATIC");
    // SAFETY: a window class of the system's and no parameters.
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class.as_ptr(),
            class.as_ptr(),
            WS_OVERLAPPEDWINDOW,
            0,
            0,
            100,
            100,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
    };
    let code = if hwnd.is_null() {
        // SAFETY: query last error.
        unsafe { GetLastError() }
    } else {
        WINDOW_MADE
    };
    loop {
        // SAFETY: ends this process.
        unsafe { NtTerminateProcess(INVALID_HANDLE, code as NtStatus) };
    }
}

/// Start a copy of this program in a job with every user-interface
/// restriction and give its exit code, or the step that failed.
fn window_in_restricted_job() -> Result<u32, &'static str> {
    let mut path = [0u16; 260];
    // SAFETY: valid buffer of that length.
    if unsafe { GetModuleFileNameW(core::ptr::null_mut(), path.as_mut_ptr(), 260) } == 0 {
        return Err("path");
    }
    // SAFETY: neither attributes nor a name.
    let job = unsafe { CreateJobObjectW(core::ptr::null(), core::ptr::null()) };
    if job.is_null() {
        return Err("job");
    }
    // SAFETY: the class takes one `u32`.
    let set = unsafe {
        SetInformationJobObject(
            job,
            JOB_OBJECT_BASIC_UI_RESTRICTIONS,
            (&raw const JOB_OBJECT_UILIMIT_ALL).cast(),
            4,
        )
    };
    if set == 0 {
        return Err("restrict");
    }
    let (mut line, _) = encode_wide_nul::<32>("nkgui.exe --in-job");
    let startup = StartupInfoW {
        cb: size_of::<StartupInfoW>() as u32,
        reserved: core::ptr::null_mut(),
        desktop: core::ptr::null_mut(),
        title: core::ptr::null_mut(),
        position_and_size: [0; 7],
        flags: 0,
        show_window: 0,
        cb_reserved2: 0,
        reserved2: core::ptr::null_mut(),
        std_handles: [core::ptr::null_mut(); 3],
    };
    let mut made = ProcessInformation {
        process: core::ptr::null_mut(),
        thread: core::ptr::null_mut(),
        process_id: 0,
        thread_id: 0,
    };
    // SAFETY: NUL-terminated strings and valid local blocks.
    let started = unsafe {
        CreateProcessW(
            path.as_ptr(),
            line.as_mut_ptr(),
            core::ptr::null(),
            core::ptr::null(),
            0,
            CREATE_SUSPENDED,
            core::ptr::null(),
            core::ptr::null(),
            &raw const startup,
            &raw mut made,
        )
    };
    if started == 0 {
        return Err("start");
    }
    // SAFETY: live handles of this process.
    if unsafe { AssignProcessToJobObject(job, made.process) } == 0 {
        // SAFETY: as above.
        unsafe { NtTerminateProcess(made.process, 1) };
        return Err("assign");
    }
    let timeout: i64 = -300_000_000; // 30 s
    // SAFETY: live handles of this process.
    let waited = unsafe {
        ResumeThread(made.thread);
        NtWaitForSingleObject(made.process, 0, &raw const timeout)
    };
    let mut code = 0;
    // SAFETY: a live handle and a valid local.
    if waited != STATUS_SUCCESS || unsafe { GetExitCodeProcess(made.process, &raw mut code) } == 0 {
        return Err("wait");
    }
    // SAFETY: handles of this process, not used again.
    unsafe {
        NtClose(made.thread);
        NtClose(made.process);
        NtClose(job);
    }
    Ok(code)
}

const COMCTL_V6_MANIFEST: &[u8] = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="amd64" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
</assembly>
"#;

const MISSING_DEP_MANIFEST: &[u8] = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.NonExistent.Assembly" version="9.9.9.9" processorArchitecture="amd64" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
</assembly>
"#;

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    // SAFETY: Win32 process/session queries.
    let pid = unsafe { GetCurrentProcessId() };
    let mut sid = 0u32;
    // SAFETY: valid local output pointer.
    let _ = unsafe { ProcessIdToSessionId(pid, &raw mut sid) };

    if sid == 0 {
        // Publish standard Session 0 readiness events that stock `winlogon.exe`
        // waits on before launching DWM and `HKLM\SYSTEM\Setup\CmdLine`.
        let _ev_ums = create_signaled_event("\\BaseNamedObjects\\UMSServicesStarted");
        let _ev_lsa = create_signaled_event("\\BaseNamedObjects\\LSA_SUBSYSTEM_INITIALIZED");
        let _ev_scm = create_signaled_event("\\BaseNamedObjects\\SvcctrlStartEvent_A3752DX");
        let _ev_auto = create_signaled_event("\\BaseNamedObjects\\SC_AutoStartComplete");
        let _ev_ts = create_signaled_event("\\BaseNamedObjects\\TermSrvReadyEvent");
        let _ev_sam = create_signaled_event("\\BaseNamedObjects\\SAM_SERVICE_STARTED");
        display_ascii("nkgui(S0): wininit waiting for NkGuiDone\r\n");
        let done = open_event("\\BaseNamedObjects\\NkGuiDone");
        if !done.is_null() {
            let timeout: i64 = -900_000_000; // 90s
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

    if is_job_member() {
        job_member();
    }

    display_ascii("nkgui(S1): started in interactive Session 1!\r\n");
    ensure_dir("\\??\\C:\\nk");

    let mut log = LogBuf::new();
    let mut all_ok = true;

    writeln!(log, "WIN32-GUI-PID={pid}").ok();
    writeln!(log, "WIN32-GUI-SESSION={sid}").ok();
    if sid != 1 {
        all_ok = false;
    }

    // 1. Desktop identity check.
    // SAFETY: query current thread's desktop name.
    let desk = unsafe { GetThreadDesktop(GetCurrentThreadId()) };
    let mut desk_name = [0u16; 64];
    let mut desk_needed = 0u32;
    let desk_ok = !desk.is_null()
        // SAFETY: valid buffer for `GetUserObjectInformationW`.
        && unsafe {
            GetUserObjectInformationW(
                desk,
                UOI_NAME as i32,
                desk_name.as_mut_ptr().cast(),
                (desk_name.len() * 2) as u32,
                &raw mut desk_needed,
            )
        } != 0;
    writeln!(log, "WIN32-GUI-DESKTOP-OK={desk_ok}").ok();
    display_ascii(if desk_ok {
        "nkgui(S1): desktop query OK\r\n"
    } else {
        "nkgui(S1): desktop query FAILED\r\n"
    });

    // 2. Real Win32k + KeUserModeCallback windowing & nested syscall round-trip.
    // SAFETY: null returns current module handle.
    let hinst = unsafe { GetModuleHandleW(core::ptr::null()) };
    let (cls_name, _) = encode_wide_nul::<32>("NkGuiProbeClass");
    let (wnd_title, _) = encode_wide_nul::<32>("NK Phase 10 GUI");
    let wc = WndClassExW {
        cb_size: size_of::<WndClassExW>() as u32,
        style: 0,
        lpfn_wnd_proc: wnd_proc,
        cb_cls_extra: 0,
        cb_wnd_extra: 0,
        h_instance: hinst,
        h_icon: core::ptr::null_mut(),
        h_cursor: core::ptr::null_mut(),
        hbr_background: core::ptr::null_mut(),
        lpsz_menu_name: core::ptr::null(),
        lpsz_class_name: cls_name.as_ptr(),
        h_icon_sm: core::ptr::null_mut(),
    };
    // SAFETY: valid `WndClassExW`.
    let atom = unsafe { RegisterClassExW(&raw const wc) };
    let hwnd = if atom != 0 {
        // SAFETY: create real top-level window (triggers WM_NCCREATE + WM_CREATE callbacks).
        unsafe {
            CreateWindowExW(
                0,
                cls_name.as_ptr(),
                wnd_title.as_ptr(),
                WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                40,
                40,
                320,
                240,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                hinst,
                core::ptr::null_mut(),
            )
        }
    } else {
        core::ptr::null_mut()
    };
    let mut wnd_ok = false;
    if !hwnd.is_null() {
        // SAFETY: `hwnd` is a valid live window handle.
        unsafe {
            let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0x5A5A_1122);
            let _ = ShowWindow(hwnd, SW_SHOW);
            let _ = UpdateWindow(hwnd);
        }
        // SAFETY: synchronous `SendMessageW` round-trips through `win32k` -> `KeUserModeCallback`.
        let ret = unsafe { SendMessageW(hwnd, WM_APP_PROBE, 0x1234, 0x5678) };
        let expected = (0xCAFE_0000usize | ((pid as usize) & 0xFFFF)) as isize;
        let create_cnt = CREATE_SEEN.load(Ordering::Acquire);
        let nested_ud = NESTED_USERDATA.load(Ordering::Acquire);
        wnd_ok = ret == expected && create_cnt > 0 && nested_ud == 0x5A5A_1122;
        writeln!(
            log,
            "WIN32-GUI-WNDPROC={} ret={:#x} create={} ud={:#x}",
            if wnd_ok { "OK" } else { "FAIL" },
            ret,
            create_cnt,
            nested_ud
        )
        .ok();
    } else {
        // SAFETY: query last error.
        let err = unsafe { GetLastError() };
        writeln!(log, "WIN32-GUI-WNDPROC=FAIL atom={atom} err={err}").ok();
    }
    if !wnd_ok {
        all_ok = false;
    }
    display_ascii(if wnd_ok {
        "nkgui(S1): WndProc KeUserModeCallback OK\r\n"
    } else {
        "nkgui(S1): WndProc KeUserModeCallback FAILED\r\n"
    });

    // Callbacks nest as deep as on Windows and no deeper.
    enum_monitors_nested();
    let deepest = MONITOR_DEEPEST.load(Ordering::Acquire);
    let nest_ok = deepest == CALLBACK_LEVELS;
    writeln!(
        log,
        "WIN32-GUI-NEST={} depth={deepest}",
        if nest_ok { "OK" } else { "FAIL" }
    )
    .ok();
    if !nest_ok {
        all_ok = false;
    }

    // A process in a job with user-interface restrictions gets its window.
    let in_job = window_in_restricted_job();
    let job_ok = in_job == Ok(WINDOW_MADE);
    writeln!(
        log,
        "WIN32-GUI-JOB={} {in_job:x?}",
        if job_ok { "OK" } else { "FAIL" }
    )
    .ok();
    if !job_ok {
        all_ok = false;
    }

    // 3. WinSxS ComCtl v6 activation context (positive + negative).
    let mut v6_ok = false;
    if write_file("\\??\\C:\\nk\\comctl_v6.manifest", COMCTL_V6_MANIFEST) {
        let (manifest_path, _) = encode_wide_nul::<64>("C:\\nk\\comctl_v6.manifest");
        let act = ActCtxW {
            cb_size: size_of::<ActCtxW>() as u32,
            dw_flags: 0,
            lp_source: manifest_path.as_ptr(),
            w_processor_architecture: 0,
            w_lang_id: 0,
            lp_assembly_directory: core::ptr::null(),
            lp_resource_name: core::ptr::null(),
            lp_application_name: core::ptr::null(),
            h_module: core::ptr::null_mut(),
        };
        // SAFETY: valid `ActCtxW`.
        let h_act = unsafe { CreateActCtxW(&raw const act) };
        if h_act != INVALID_HANDLE && !h_act.is_null() {
            let mut cookie = 0usize;
            // SAFETY: valid activation context handle.
            let activated = unsafe { ActivateActCtx(h_act, &raw mut cookie) } != 0;
            let mut basic = ActivationContextBasicInformation::default();
            let mut written = 0usize;
            // SAFETY: query `ActivationContextBasicInformation` (class 1).
            let queried = unsafe {
                QueryActCtxW(
                    0,
                    h_act,
                    core::ptr::null(),
                    1,
                    (&raw mut basic).cast(),
                    size_of::<ActivationContextBasicInformation>(),
                    &raw mut written,
                )
            } != 0;
            let (comctl_name, _) = encode_wide_nul::<32>("comctl32.dll");
            // SAFETY: load ComCtl v6 under active WinSxS context.
            let hmod = unsafe { LoadLibraryW(comctl_name.as_ptr()) };
            let mut path_buf = [0u16; 260];
            let plen = if !hmod.is_null() {
                // SAFETY: query resolved module path.
                (unsafe { GetModuleFileNameW(hmod, path_buf.as_mut_ptr(), path_buf.len() as u32) })
                    as usize
            } else {
                0
            };
            let is_winsxs_v6 = plen > 0
                && contains_ascii_ci(&path_buf[..plen], "winsxs")
                && contains_ascii_ci(&path_buf[..plen], "6.0.19041.1110");

            let mut icc_ok = false;
            let mut btn_ok = false;
            if !hmod.is_null() {
                let proc =
                    // SAFETY: NUL-terminated ASCII export name.
                    unsafe { GetProcAddress(hmod, c"InitCommonControlsEx".as_ptr().cast()) };
                if !proc.is_null() {
                    // SAFETY: `InitCommonControlsEx` has signature `extern "system" fn(*const InitCommonControlsExStruct) -> Bool`.
                    let init_fn: unsafe extern "system" fn(
                        *const InitCommonControlsExStruct,
                    ) -> Bool = unsafe { core::mem::transmute(proc) };
                    let icc = InitCommonControlsExStruct {
                        dw_size: size_of::<InitCommonControlsExStruct>() as u32,
                        dw_icc: ICC_STANDARD_CLASSES,
                    };
                    // SAFETY: valid `INITCOMMONCONTROLSEX`.
                    icc_ok = unsafe { init_fn(&raw const icc) } != 0;
                }
                if !hwnd.is_null() {
                    let (btn_cls, _) = encode_wide_nul::<16>("BUTTON");
                    let (btn_txt, _) = encode_wide_nul::<16>("OK");
                    // SAFETY: create standard ComCtl v6 child button.
                    let hbtn = unsafe {
                        CreateWindowExW(
                            0,
                            btn_cls.as_ptr(),
                            btn_txt.as_ptr(),
                            WS_CHILD | WS_VISIBLE,
                            10,
                            10,
                            80,
                            24,
                            hwnd,
                            core::ptr::null_mut(),
                            hinst,
                            core::ptr::null_mut(),
                        )
                    };
                    btn_ok = !hbtn.is_null();
                }
            }
            if activated {
                // SAFETY: valid activation cookie.
                unsafe {
                    let _ = DeactivateActCtx(0, cookie);
                }
            }
            // SAFETY: valid activation context handle.
            unsafe { ReleaseActCtx(h_act) };
            v6_ok = activated && queried && is_winsxs_v6 && icc_ok && btn_ok;
            writeln!(
                log,
                "WIN32-GUI-ACTCTX-V6={} act={} qry={} winsxs={} icc={} btn={}",
                if v6_ok { "OK" } else { "FAIL" },
                activated,
                queried,
                is_winsxs_v6,
                icc_ok,
                btn_ok
            )
            .ok();
        } else {
            // SAFETY: query last error.
            let err = unsafe { GetLastError() };
            writeln!(log, "WIN32-GUI-ACTCTX-V6=FAIL create_err={err}").ok();
        }
    }
    if !v6_ok {
        all_ok = false;
    }

    // Negative WinSxS test: missing dependency manifest must fail with ERROR_SXS_CANT_GEN_ACTCTX (14001).
    let mut neg_ok = false;
    if write_file("\\??\\C:\\nk\\missing_dep.manifest", MISSING_DEP_MANIFEST) {
        let (neg_path, _) = encode_wide_nul::<64>("C:\\nk\\missing_dep.manifest");
        let act = ActCtxW {
            cb_size: size_of::<ActCtxW>() as u32,
            dw_flags: 0,
            lp_source: neg_path.as_ptr(),
            w_processor_architecture: 0,
            w_lang_id: 0,
            lp_assembly_directory: core::ptr::null(),
            lp_resource_name: core::ptr::null(),
            lp_application_name: core::ptr::null(),
            h_module: core::ptr::null_mut(),
        };
        // SAFETY: valid `ActCtxW`.
        let h_neg = unsafe { CreateActCtxW(&raw const act) };
        // SAFETY: query last error immediately after failed `CreateActCtxW`.
        let err = unsafe { GetLastError() };
        neg_ok = h_neg == INVALID_HANDLE && err == ERROR_SXS_CANT_GEN_ACTCTX;
        if h_neg != INVALID_HANDLE && !h_neg.is_null() {
            // SAFETY: release unexpected handle.
            unsafe { ReleaseActCtx(h_neg) };
        }
        writeln!(
            log,
            "WIN32-GUI-ACTCTX-NEG={} err={err}",
            if neg_ok { "OK" } else { "FAIL" }
        )
        .ok();
    }
    if !neg_ok {
        all_ok = false;
    }

    if !hwnd.is_null() {
        // SAFETY: destroy test window.
        let _ = unsafe { DestroyWindow(hwnd) };
    }

    if all_ok {
        writeln!(log, "WIN32-GUI-OK").ok();
    } else {
        writeln!(log, "WIN32-GUI-FAIL").ok();
    }
    let _ = write_file("\\??\\C:\\nk\\gui_log.txt", log.as_bytes());
    display_ascii(if all_ok {
        "nkgui(S1): ALL GUI PROOFS PASSED!\r\n"
    } else {
        "nkgui(S1): GUI PROOFS FAILED!\r\n"
    });

    if all_ok {
        signal_event("\\BaseNamedObjects\\NkGuiOk");
    }
    signal_event("\\BaseNamedObjects\\NkGuiDone");
    // SAFETY: exit Session 1 probe process cleanly.
    unsafe { NtTerminateProcess(INVALID_HANDLE, if all_ok { 0 } else { 1 }) };
    loop {
        core::hint::spin_loop();
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    display_ascii("nkgui: PANIC\r\n");
    signal_event("\\BaseNamedObjects\\NkGuiDone");
    // SAFETY: terminate on panic.
    unsafe { NtTerminateProcess(INVALID_HANDLE, -1) };
    loop {}
}
