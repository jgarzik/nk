//! `nkwin.exe`: NK's in-tree `/subsystem:console` Session-0 test harness,
//! staged as `\Windows\System32\wininit.exe` for Phase 9 Win32 base proofs.
//!
//! Unmodified `smss.exe` spawns `csrss.exe` (`csrsrv` + `basesrv` + `sxssrv`),
//! registers Session 0 with `csrss.exe` via `SbCreateSession` (populating
//! `CsrNtSessionList`), and launches `wininit.exe`. `nkwin` then spawns four
//! unmodified detached `cmd.exe` proofs (`ver`, `echo`/`dir`/`type`, nested
//! `cmd /c cmd /c ver`, `exit 7`), writes `C:\nk\win32_log.txt`, and signals
//! `\BaseNamedObjects\NkWin32Done`.

#![no_std]
#![no_main]
#![allow(clippy::multiple_unsafe_ops_per_block)]

use core::ffi::c_void;
use core::fmt::{self, Write as _};
use core::panic::PanicInfo;

type NtStatus = i32;
type Handle = *mut c_void;

const STATUS_SUCCESS: NtStatus = 0;
const OBJ_INHERIT: u32 = 0x2;
const OBJ_CASE_INSENSITIVE: u32 = 0x40;
const FILE_DIRECTORY_FILE: u32 = 0x1;
const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x20;
const FILE_NON_DIRECTORY_FILE: u32 = 0x40;
const FILE_OPEN_IF: u32 = 3;
const FILE_OVERWRITE_IF: u32 = 5;
const FILE_GENERIC_READ: u32 = 0x8010_0000;
const FILE_GENERIC_WRITE: u32 = 0x4010_0000;
const FILE_SHARE_RW: u32 = 0x3;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
const EVENT_ALL_ACCESS: u32 = 0x001F_0003;
const PROCESS_ALL_ACCESS: u32 = 0x001F_FFFF;
const THREAD_ALL_ACCESS: u32 = 0x001F_FFFF;
const PROCESS_CREATE_FLAGS_INHERIT_HANDLES: u32 = 0x4;
const RTL_USER_PROC_PARAMS_NORMALIZED: u32 = 0x1;
const PS_ATTRIBUTE_IMAGE_NAME: usize = 0x20005;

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
#[derive(Default)]
struct ProcessBasicInformation {
    exit_status: NtStatus,
    _pad0: u32,
    peb_base_address: *mut c_void,
    affinity_mask: usize,
    base_priority: i32,
    _pad1: u32,
    unique_process_id: usize,
    inherited_from_unique_process_id: usize,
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
    fn NtOpenEvent(
        handle: *mut Handle,
        desired_access: u32,
        object_attributes: *const ObjectAttributes,
    ) -> NtStatus;
    fn NtSetEvent(handle: Handle, previous_state: *mut i32) -> NtStatus;
    fn NtWaitForSingleObject(handle: Handle, alertable: u8, timeout: *const i64) -> NtStatus;
    fn NtDelayExecution(alertable: u8, delay_interval: *const i64) -> NtStatus;
    fn NtDisplayString(string: *const UnicodeString) -> NtStatus;
    fn NtQueryInformationProcess(
        process: Handle,
        info_class: u32,
        buffer: *mut c_void,
        length: u32,
        return_length: *mut u32,
    ) -> NtStatus;
    fn RtlCreateProcessParametersEx(
        process_parameters: *mut *mut c_void,
        image_path_name: *const UnicodeString,
        dll_path: *const UnicodeString,
        current_directory: *const UnicodeString,
        command_line: *const UnicodeString,
        environment: *const c_void,
        window_title: *const UnicodeString,
        desktop_info: *const UnicodeString,
        shell_info: *const UnicodeString,
        runtime_data: *const UnicodeString,
        flags: u32,
    ) -> NtStatus;
    fn RtlDestroyProcessParameters(process_parameters: *mut c_void) -> NtStatus;
    fn NtCreateUserProcess(
        process_handle: *mut Handle,
        thread_handle: *mut Handle,
        process_desired_access: u32,
        thread_desired_access: u32,
        process_object_attributes: *const ObjectAttributes,
        thread_object_attributes: *const ObjectAttributes,
        process_flags: u32,
        thread_flags: u32,
        process_parameters: *mut c_void,
        create_info: *mut c_void,
        attribute_list: *mut c_void,
    ) -> NtStatus;
}

struct Log {
    buf: [u8; 2048],
    len: usize,
}

impl Log {
    const fn new() -> Self {
        Self {
            buf: [0; 2048],
            len: 0,
        }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl fmt::Write for Log {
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
    for b in s.bytes() {
        if n + 1 >= N {
            break;
        }
        out[n] = u16::from(b);
        n += 1;
    }
    (out, n)
}

fn display_ascii(bytes: &[u8]) {
    let mut wide = [0u16; 256];
    let mut i = 0usize;
    while i < bytes.len() {
        let chunk = (bytes.len() - i).min(wide.len());
        for (dst, &src) in wide[..chunk].iter_mut().zip(&bytes[i..i + chunk]) {
            *dst = u16::from(src);
        }
        let us = UnicodeString {
            length: (chunk * 2) as u16,
            maximum_length: (chunk * 2) as u16,
            buffer: wide.as_mut_ptr(),
        };
        // SAFETY: `us` points to `wide[..chunk]`.
        unsafe {
            let _ = NtDisplayString(&raw const us);
        }
        i += chunk;
    }
}

fn open_inheritable_file(path: &str, create_dir: bool, write: bool) -> Result<Handle, NtStatus> {
    let (pbuf, plen) = wide_buf::<128>(path);
    let pus = UnicodeString {
        length: (plen * 2) as u16,
        maximum_length: (plen * 2) as u16,
        buffer: pbuf.as_ptr().cast_mut(),
    };
    let oa = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: core::ptr::null_mut(),
        object_name: &raw const pus,
        attributes: OBJ_CASE_INSENSITIVE | OBJ_INHERIT,
        security_descriptor: core::ptr::null_mut(),
        security_qos: core::ptr::null_mut(),
    };
    let mut iosb = IoStatusBlock::default();
    let mut h: Handle = core::ptr::null_mut();
    let access = if write {
        FILE_GENERIC_WRITE | FILE_GENERIC_READ
    } else {
        FILE_GENERIC_READ
    };
    let disp = if create_dir {
        FILE_OPEN_IF
    } else if write {
        FILE_OVERWRITE_IF
    } else {
        1
    };
    let opts = if create_dir {
        FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT
    } else {
        FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT
    };
    // SAFETY: stack structs are valid for the call.
    let st = unsafe {
        NtCreateFile(
            &raw mut h,
            access,
            &raw const oa,
            &raw mut iosb,
            core::ptr::null(),
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_RW,
            disp,
            opts,
            core::ptr::null(),
            0,
        )
    };
    if st != STATUS_SUCCESS { Err(st) } else { Ok(h) }
}

fn write_file_bytes(path: &str, data: &[u8]) {
    if let Ok(h) = open_inheritable_file(path, false, true) {
        let mut iosb = IoStatusBlock::default();
        // SAFETY: `h` is a valid file handle and `data` is readable.
        unsafe {
            let _ = NtWriteFile(
                h,
                core::ptr::null_mut(),
                core::ptr::null(),
                core::ptr::null_mut(),
                &raw mut iosb,
                data.as_ptr(),
                data.len() as u32,
                core::ptr::null(),
                core::ptr::null(),
            );
            let _ = NtClose(h);
        }
    }
}

fn run_detached_cmd(cmd_line: &str, stdout_path: Option<&str>) -> (NtStatus, NtStatus) {
    let nul_h = match open_inheritable_file("\\Device\\Null", false, true) {
        Ok(h) => h,
        Err(st) => return (st, -1),
    };
    let out_h = match stdout_path {
        Some(p) => match open_inheritable_file(p, false, true) {
            Ok(h) => h,
            Err(st) => {
                // SAFETY: valid handle.
                unsafe {
                    let _ = NtClose(nul_h);
                }
                return (st, -1);
            }
        },
        None => nul_h,
    };

    let (img_nt_buf, img_nt_len) = wide_buf::<64>("\\??\\C:\\Windows\\System32\\cmd.exe");
    let (img_dos_buf, img_dos_len) = wide_buf::<64>("C:\\Windows\\System32\\cmd.exe");
    let (dll_buf, dll_len) = wide_buf::<64>("C:\\Windows\\System32");
    let (cwd_buf, cwd_len) = wide_buf::<32>("C:\\nk");
    let (cmd_buf, cmd_len) = wide_buf::<256>(cmd_line);
    let env_str = "ComSpec=C:\\Windows\\System32\\cmd.exe\0OS=Windows_NT\0Path=C:\\Windows\\System32;C:\\Windows\0SystemDrive=C:\0SystemRoot=C:\\Windows\0TEMP=C:\\nk\0TMP=C:\\nk\0WINDIR=C:\\Windows\0\0";
    let mut env_buf = [0u16; 256];
    for (i, b) in env_str.bytes().enumerate() {
        env_buf[i] = u16::from(b);
    }

    let img_us = UnicodeString {
        length: (img_dos_len * 2) as u16,
        maximum_length: (img_dos_len * 2) as u16,
        buffer: img_dos_buf.as_ptr().cast_mut(),
    };
    let dll_us = UnicodeString {
        length: (dll_len * 2) as u16,
        maximum_length: (dll_len * 2) as u16,
        buffer: dll_buf.as_ptr().cast_mut(),
    };
    let cwd_us = UnicodeString {
        length: (cwd_len * 2) as u16,
        maximum_length: (cwd_len * 2) as u16,
        buffer: cwd_buf.as_ptr().cast_mut(),
    };
    let cmd_us = UnicodeString {
        length: (cmd_len * 2) as u16,
        maximum_length: (cmd_len * 2) as u16,
        buffer: cmd_buf.as_ptr().cast_mut(),
    };

    let mut params: *mut c_void = core::ptr::null_mut();
    // SAFETY: all input strings live on stack for the call.
    let st_p = unsafe {
        RtlCreateProcessParametersEx(
            &raw mut params,
            &raw const img_us,
            &raw const dll_us,
            &raw const cwd_us,
            &raw const cmd_us,
            env_buf.as_ptr().cast(),
            &raw const img_us,
            core::ptr::null(),
            core::ptr::null(),
            core::ptr::null(),
            RTL_USER_PROC_PARAMS_NORMALIZED,
        )
    };
    if st_p != STATUS_SUCCESS || params.is_null() {
        // SAFETY: valid handles.
        unsafe {
            if out_h != nul_h {
                let _ = NtClose(out_h);
            }
            let _ = NtClose(nul_h);
        }
        return (st_p, -1);
    }

    // Configure detached console (`ConsoleHandle = -1`), redirected standard
    // handles, and `WindowFlags = STARTF_USESTDHANDLES (0x100)`.
    // SAFETY: `params` is a valid `RTL_USER_PROCESS_PARAMETERS`.
    unsafe {
        let base = params.cast::<u8>();
        base.add(0x10).cast::<Handle>().write((-1isize) as Handle);
        base.add(0x20).cast::<Handle>().write(nul_h);
        base.add(0x28).cast::<Handle>().write(out_h);
        base.add(0x30).cast::<Handle>().write(out_h);
        base.add(0xA4).cast::<u32>().write(0x100);
    }

    #[repr(C)]
    struct PsAttr {
        attribute: usize,
        size: usize,
        value: usize,
        return_length: *mut usize,
    }
    #[repr(C)]
    struct PsAttrList1 {
        total_length: usize,
        attr: PsAttr,
    }
    let mut create_info = [0u8; 88];
    create_info[0..8].copy_from_slice(&88usize.to_le_bytes());
    let mut attr_list = PsAttrList1 {
        total_length: size_of::<PsAttrList1>(),
        attr: PsAttr {
            attribute: PS_ATTRIBUTE_IMAGE_NAME,
            size: img_nt_len * 2,
            value: img_nt_buf.as_ptr().addr(),
            return_length: core::ptr::null_mut(),
        },
    };

    let mut proc_h: Handle = core::ptr::null_mut();
    let mut thr_h: Handle = core::ptr::null_mut();
    // SAFETY: stack structs and `params` are valid.
    let st = unsafe {
        NtCreateUserProcess(
            &raw mut proc_h,
            &raw mut thr_h,
            PROCESS_ALL_ACCESS,
            THREAD_ALL_ACCESS,
            core::ptr::null(),
            core::ptr::null(),
            PROCESS_CREATE_FLAGS_INHERIT_HANDLES,
            0,
            params,
            create_info.as_mut_ptr().cast(),
            (&raw mut attr_list).cast(),
        )
    };
    // SAFETY: release process parameters and our copies of child std handles.
    unsafe {
        let _ = RtlDestroyProcessParameters(params);
        if out_h != nul_h {
            let _ = NtClose(out_h);
        }
        let _ = NtClose(nul_h);
    }
    if st != STATUS_SUCCESS {
        return (st, -1);
    }

    let timeout: i64 = -200_000_000;
    // SAFETY: `proc_h` is a live process handle.
    let wst = unsafe { NtWaitForSingleObject(proc_h, 0, &raw const timeout) };
    let mut pbi = ProcessBasicInformation::default();
    let mut ret_len = 0u32;
    // SAFETY: `proc_h` is valid and `pbi` is writable.
    let qst = unsafe {
        NtQueryInformationProcess(
            proc_h,
            0,
            (&raw mut pbi).cast(),
            size_of::<ProcessBasicInformation>() as u32,
            &raw mut ret_len,
        )
    };
    // SAFETY: close handles.
    unsafe {
        let _ = NtClose(thr_h);
        let _ = NtClose(proc_h);
    }
    if wst != STATUS_SUCCESS {
        return (wst, -2);
    }
    if qst != STATUS_SUCCESS {
        return (qst, -3);
    }
    (STATUS_SUCCESS, pbi.exit_status)
}

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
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
    fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
    fn GetExitCodeProcess(process: Handle, exit_code: *mut u32) -> i32;
    fn GetLastError() -> u32;
    fn CloseHandle(handle: Handle) -> i32;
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

const DETACHED_PROCESS: u32 = 0x0000_0008;
const STARTF_USESTDHANDLES: u32 = 0x0000_0100;

fn run_cmd_via_win32(cmd_line: &str, out_nt_path: &str) -> (i32, i32) {
    let nul_h = match open_inheritable_file("\\Device\\Null", false, false) {
        Ok(h) => h,
        Err(st) => return (st, -1),
    };
    let out_h = match open_inheritable_file(out_nt_path, false, true) {
        Ok(h) => h,
        Err(st) => {
            // SAFETY: valid handle.
            unsafe {
                let _ = NtClose(nul_h);
            }
            return (st, -1);
        }
    };
    let (mut cmd_buf, _) = wide_buf::<256>(cmd_line);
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
    // SAFETY: stack structs and mutable UTF-16 buffer are valid for the call.
    let ok = unsafe {
        CreateProcessW(
            core::ptr::null(),
            cmd_buf.as_mut_ptr(),
            core::ptr::null(),
            core::ptr::null(),
            1, // bInheritHandles = TRUE
            DETACHED_PROCESS,
            core::ptr::null(),
            core::ptr::null(),
            &raw const si,
            &raw mut pi,
        )
    };
    // SAFETY: parent no longer needs its copies of child's redirected handles.
    unsafe {
        let _ = CloseHandle(out_h);
        let _ = CloseHandle(nul_h);
    }
    if ok == 0 {
        // SAFETY: `GetLastError` reads TEB.LastErrorValue.
        let err = unsafe { GetLastError() } as i32;
        return (err, -1);
    }
    // SAFETY: `pi.process` is a live process handle.
    let wait = unsafe { WaitForSingleObject(pi.process, 20_000) };
    let mut code = 0u32;
    // SAFETY: `pi.process` is valid and `code` is writable.
    let got = unsafe { GetExitCodeProcess(pi.process, &raw mut code) };
    // SAFETY: close handles returned by `CreateProcessW`.
    unsafe {
        let _ = CloseHandle(pi.thread);
        let _ = CloseHandle(pi.process);
    }
    if wait != 0 {
        return (wait as i32, -2);
    }
    if got == 0 {
        return (-3, -3);
    }
    (0, code as i32)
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
        // SAFETY: valid handle.
        unsafe {
            let _ = NtSetEvent(eh, core::ptr::null_mut());
            let _ = NtClose(eh);
        }
    }
}

/// Console subsystem entry point invoked by `ntdll!RtlUserThreadStart`.
#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let mut log = Log::new();
    writeln!(log, "NKWIN start").ok();
    display_ascii(b"NKWIN start\n");

    if let Ok(dh) = open_inheritable_file("\\Device\\HarddiskVolume1\\nk", true, true) {
        // SAFETY: valid handle.
        unsafe {
            let _ = NtClose(dh);
        }
    }

    let (s1, e1) = run_detached_cmd(
        "cmd.exe /c ver",
        Some("\\Device\\HarddiskVolume1\\nk\\ver.txt"),
    );
    writeln!(log, "NKWIN ver spawn={:#x} exit={}", s1 as u32, e1).ok();
    display_ascii(b"NKWIN ver done\n");

    let (s2, e2) = run_detached_cmd(
        "cmd.exe /c \"echo nk_phase9> C:\\nk\\a.txt & dir C:\\nk > C:\\nk\\dir.txt & type C:\\nk\\a.txt > C:\\nk\\type.txt\"",
        Some("\\Device\\HarddiskVolume1\\nk\\ops.txt"),
    );
    writeln!(log, "NKWIN ops spawn={:#x} exit={}", s2 as u32, e2).ok();
    display_ascii(b"NKWIN ops done\n");

    let (s3, e3) = run_cmd_via_win32(
        "C:\\Windows\\System32\\cmd.exe /c ver",
        "\\Device\\HarddiskVolume1\\nk\\child.txt",
    );
    writeln!(log, "NKWIN child spawn={:#x} exit={}", s3 as u32, e3).ok();
    display_ascii(b"NKWIN child done\n");

    let (s4, e4) = run_detached_cmd("cmd.exe /c exit 7", None);
    writeln!(log, "NKWIN exit7 spawn={:#x} EXIT7={}", s4 as u32, e4).ok();

    let all_ok =
        s1 == 0 && e1 == 0 && s2 == 0 && e2 == 0 && s3 == 0 && e3 == 0 && s4 == 0 && e4 == 7;
    if all_ok {
        writeln!(log, "WIN32-CMD-OK").ok();
    }
    display_ascii(log.as_bytes());
    write_file_bytes(
        "\\Device\\HarddiskVolume1\\nk\\win32_log.txt",
        log.as_bytes(),
    );

    if all_ok {
        signal_event("\\BaseNamedObjects\\NkWin32Ok");
    }
    signal_event("\\BaseNamedObjects\\NkWin32Done");

    // Stay alive as Session 0's `wininit.exe` until the kernel test shuts down.
    let nap: i64 = -10_000_000;
    loop {
        // SAFETY: valid relative delay interval.
        unsafe {
            let _ = NtDelayExecution(0, &raw const nap);
        }
    }
}

#[panic_handler]
fn panic(_: &PanicInfo<'_>) -> ! {
    signal_event("\\BaseNamedObjects\\NkWin32Done");
    let nap: i64 = -10_000_000;
    loop {
        // SAFETY: valid relative delay interval.
        unsafe {
            let _ = NtDelayExecution(0, &raw const nap);
        }
    }
}
