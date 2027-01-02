//! User-mode process and thread creation: PEB (`MmCreatePeb`), TEB
//! (`MmCreateTeb`), user stack reservation/commit/guard, initial `CONTEXT`
//! handoff to `ntdll!LdrInitializeThunk`, and first-process bootstrap.

use super::sysdll::{self, MappedSysDll};
use crate::arch;
use crate::arch::seh::Context;
use crate::kcore::thread;
use crate::lib::bootinfo::BootInfo;
use crate::lib::memory::protect::{
    MEM_COMMIT, MEM_RESERVE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_READWRITE,
};
use crate::lib::memory::vad::{ALLOC_GRANULARITY, USER_PROBE_VA};
use crate::memory::{self, PAGE_SIZE};
use crate::object::object::ObRef;
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use nk_ntabi::mm::SECTION_IMAGE_INFORMATION;
use nk_ntabi::process as proc_layout;
use nk_ntabi::status::*;
use nk_ntabi::thread as thread_layout;
use nk_ntabi::user::{
    CLIENT_ID, PEB, PS_CREATE_NOTIFY_INFO, RTL_USER_PROC_PARAMS_NORMALIZED,
    RTL_USER_PROCESS_PARAMETERS, TEB, TEB_SAME_INITIAL_THREAD,
};

/// Minimum user stack reserve (256 KiB) and commit (16 KiB).
const MIN_STACK_RESERVE: u64 = 256 * 1024;
const MIN_STACK_COMMIT: u64 = 16 * 1024;

/// Maximum `PROCESS_MITIGATION_POLICY` enum index persisted per process.
pub(crate) const MAX_MITIGATION_POLICIES: usize = 24;

fn new_unsignaled_notification_event() -> Option<ObRef<nk_ntabi::ke::KEVENT>> {
    crate::object::create_notification_event_ref()
}

/// NK's per-process user-mode state stored inside [`super::process::Process`].
pub(crate) struct UserProcessState {
    pub sysdll: MappedSysDll,
    pub peb_va: u64,
    pub entry_va: u64,
    pub image_info: SECTION_IMAGE_INFORMATION,
    pub image_path: Vec<u16>,
    pub cmd_line: Vec<u16>,
    // ATOMIC(protocol(Lock-Free Publication and Claims)): live user-thread count driving final process-exit teardown
    pub active_threads: AtomicU32,
    /// Latched once when final process-exit teardown (`finalize_process_exit`)
    /// runs in the last exiting thread's context (or the terminator when a
    /// process has zero threads).
    // ATOMIC(protocol(Lock-Free Publication and Claims)): one-shot latch guaranteeing single finalize_process_exit
    pub exit_finalized: AtomicBool,
    /// Authoritative thread-creation rundown gate: `create_thread` holds a
    /// [`crate::executive::rundown::RundownGuard`] while setting up and publishing a
    /// new thread, and termination drains all in-flight holders via
    /// [`Self::drain_thread_creation`] before enumerating siblings.
    pub thread_rundown: crate::executive::rundown::Rundown,
    /// Notification event signaled once [`Self::thread_rundown`] has finished
    /// draining so concurrent terminators wait without polling.
    thread_rundown_done: ObRef<nk_ntabi::ke::KEVENT>,
    pub cookie: u32,
}

impl UserProcessState {
    /// Close the thread-creation gate and block until every in-flight
    /// [`create_thread`] call has finished. Returns `true` to the single
    /// caller that initiated rundown, or `false` if another caller already
    /// started (and once that caller finishes draining).
    pub(crate) fn drain_thread_creation(&self) -> bool {
        if self.thread_rundown.wait_for_release() {
            crate::object::event::signal_event_ref(&self.thread_rundown_done);
            true
        } else {
            crate::object::event::wait_event_ref(&self.thread_rundown_done);
            false
        }
    }

    /// Minimal `UserProcessState` for selftest processes created via
    /// `process::create_minimal` (dropped automatically in `process::deleted`).
    #[cfg(feature = "selftest")]
    pub(crate) fn minimal_for_test() -> Box<Self> {
        let thread_rundown_done =
            new_unsignaled_notification_event().expect("selftest thread_rundown_done event");
        Box::new(Self {
            sysdll: MappedSysDll {
                ntdll_base: 0,
                ldr_initialize_thunk: 0,
                ki_user_apc_dispatcher: 0,
                ki_user_exception_dispatcher: 0,
                ki_user_callback_dispatcher: 0,
                rtl_user_thread_start: 0,
                ansi_cp_va: 0,
                oem_cp_va: 0,
                unicode_case_va: 0,
                apiset_va: 0,
            },
            peb_va: 0,
            entry_va: 0,
            image_info: nk_pod::zeroed(),
            image_path: Vec::new(),
            cmd_line: Vec::new(),
            active_threads: AtomicU32::new(0),
            exit_finalized: AtomicBool::new(false),
            thread_rundown: crate::executive::rundown::Rundown::new(),
            thread_rundown_done,
            cookie: crate::executive::entropy::random_u32() | 1,
        })
    }
}

fn wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(core::iter::once(0)).collect()
}

fn leaf_ascii_name(path: &str) -> [u8; proc_layout::IMAGE_FILE_NAME_LEN] {
    let leaf = path.rsplit('\\').next().unwrap_or(path);
    let mut out = [0u8; proc_layout::IMAGE_FILE_NAME_LEN];
    let n = leaf.len().min(proc_layout::IMAGE_FILE_NAME_LEN - 1);
    out[..n].copy_from_slice(&leaf.as_bytes()[..n]);
    out
}

/// Allocate user virtual memory inside the currently attached process.
fn alloc_in_attached(size: usize, protect: u32) -> Result<u64, NtError> {
    let (base, _) = crate::memory::vm::allocate_in_current_process(
        0,
        size as u64,
        MEM_RESERVE | MEM_COMMIT,
        protect,
    )?;
    Ok(base)
}

/// Write a `UNICODE_STRING` buffer into user memory at `cursor`, advancing `cursor`.
///
/// Zero-initialized byte-image encoder for C ABI user-space structures
/// (`PEB`, `TEB`, `RTL_USER_PROCESS_PARAMETERS`) written via [`crate::syscall::capture::UserHalf`].
///
/// Encoding into a zeroed `Vec<u8>` guarantees every padding byte is
/// deterministically zero without `core::mem::zeroed()` or stack-frame bloat.
struct WireStruct(Vec<u8>);

impl WireStruct {
    fn new(size: usize) -> Result<Self, NtError> {
        let mut buf = crate::rt::try_vec_with_capacity::<u8>(size)?;
        buf.resize(size, 0);
        Ok(Self(buf))
    }

    fn put_bytes(&mut self, offset: usize, bytes: &[u8]) {
        self.0[offset..offset + bytes.len()].copy_from_slice(bytes);
    }

    fn put_u8(&mut self, offset: usize, v: u8) {
        self.0[offset] = v;
    }

    fn put_u16(&mut self, offset: usize, v: u16) {
        self.put_bytes(offset, &v.to_le_bytes());
    }

    fn put_u32(&mut self, offset: usize, v: u32) {
        self.put_bytes(offset, &v.to_le_bytes());
    }

    fn put_i64(&mut self, offset: usize, v: i64) {
        self.put_bytes(offset, &v.to_le_bytes());
    }

    fn put_u64(&mut self, offset: usize, v: u64) {
        self.put_bytes(offset, &v.to_le_bytes());
    }

    fn put_usize(&mut self, offset: usize, v: usize) {
        self.put_bytes(offset, &v.to_le_bytes());
    }

    fn put_us(&mut self, offset: usize, us: (u16, u16, u64)) {
        self.put_u16(offset, us.0);
        self.put_u16(offset + 2, us.1);
        self.put_u64(offset + 8, us.2);
    }

    fn put_cid(&mut self, offset: usize, pid: u64, tid: u64) {
        self.put_u64(offset, pid);
        self.put_u64(offset + 8, tid);
    }

    fn put_list_entry(&mut self, offset: usize, flink: u64, blink: u64) {
        self.put_u64(offset, flink);
        self.put_u64(offset + 8, blink);
    }

    fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Write UTF-16 `units` at `*cursor` inside the attached process via `uh`,
/// advancing `*cursor` (8-byte aligned), and return `(Length, MaximumLength, BufferVa)`.
fn write_user_unicode(
    uh: &crate::syscall::capture::UserHalf<'_>,
    cursor: &mut u64,
    units: &[u16],
) -> Result<(u16, u16, u64), NtError> {
    let byte_len = units.len().saturating_sub(1) * 2;
    let total_bytes = units.len() * 2;
    let length = u16::try_from(byte_len).map_err(|_| nk_ntabi::nt_err!(STATUS_NAME_TOO_LONG))?;
    let max_length =
        u16::try_from(total_bytes).map_err(|_| nk_ntabi::nt_err!(STATUS_NAME_TOO_LONG))?;
    let addr = *cursor;
    uh.user_out_buf(crate::rt::usize_from_u64(addr), total_bytes)
        .copy_from_slice(nk_pod::as_bytes_slice(units))?;
    *cursor = (addr + total_bytes as u64).next_multiple_of(8);
    Ok((length, max_length, addr))
}

/// Allocate and initialize `PEB` + `RTL_USER_PROCESS_PARAMETERS` in the
/// currently attached user process (`MmCreatePeb`).
#[allow(clippy::too_many_arguments)]
fn create_peb_in_attached(
    att: &super::process::Attached<'_>,
    image_base: u64,
    image_info: &SECTION_IMAGE_INFORMATION,
    sysdll: &MappedSysDll,
    image_path: &str,
    cmd_line: &str,
    caller_params: Option<&super::create::CapturedParams>,
    session_id: u32,
    peb_bit_field: u8,
    primary_group: u16,
) -> Result<(u64, u64), NtError> {
    let uh = crate::syscall::capture::UserHalf::attached(att);
    let img_w = match caller_params.filter(|p| !p.image_path.is_empty()) {
        Some(p) => p.image_path.clone(),
        None => wide_nul(image_path),
    };
    let cmd_w = match caller_params.filter(|p| !p.command_line.is_empty()) {
        Some(p) => p.command_line.clone(),
        None => wide_nul(cmd_line),
    };
    let winpe = crate::registry::is_winpe();
    let cur_dir_w = match caller_params.filter(|p| !p.current_dir.is_empty()) {
        Some(p) => p.current_dir.clone(),
        None => wide_nul(if winpe { "X:\\" } else { "C:\\" }),
    };
    let dll_path_w = match caller_params.filter(|p| !p.dll_path.is_empty()) {
        Some(p) => p.dll_path.clone(),
        None => wide_nul(if winpe {
            "X:\\Windows\\System32"
        } else {
            "C:\\Windows\\System32"
        }),
    };
    let win_title_w = match caller_params.filter(|p| !p.window_title.is_empty()) {
        Some(p) => p.window_title.clone(),
        None => wide_nul(image_path),
    };
    let desktop_w = caller_params
        .map(|p| p.desktop_info.clone())
        .unwrap_or_default();
    let shell_w = caller_params
        .map(|p| p.shell_info.clone())
        .unwrap_or_default();
    let runtime_w = caller_params
        .map(|p| p.runtime_data.clone())
        .unwrap_or_default();
    let env_w: Vec<u16> = match caller_params.filter(|p| !p.environment.is_empty()) {
        Some(p) => p.environment.clone(),
        None => (if winpe {
            "SystemRoot=X:\\Windows\0Path=X:\\Windows\\System32\0\0"
        } else {
            "SystemRoot=C:\\Windows\0Path=C:\\Windows\\System32\0\0"
        })
        .encode_utf16()
        .collect(),
    };

    let extra_bytes = (img_w.len()
        + cmd_w.len()
        + cur_dir_w.len()
        + dll_path_w.len()
        + win_title_w.len()
        + desktop_w.len()
        + shell_w.len()
        + runtime_w.len()
        + env_w.len())
        * 2
        + 512;
    let params_alloc = (size_of::<RTL_USER_PROCESS_PARAMETERS>() + extra_bytes)
        .max(4 * PAGE_SIZE)
        .next_multiple_of(PAGE_SIZE);

    // Allocate PEB (1 page) + ProcessParameters + strings + environment.
    let peb_va = alloc_in_attached(PAGE_SIZE, PAGE_READWRITE)?;
    let params_va = alloc_in_attached(params_alloc, PAGE_READWRITE)?;

    let mut cursor =
        params_va + (size_of::<RTL_USER_PROCESS_PARAMETERS>() as u64).next_multiple_of(16);
    let img_us = write_user_unicode(&uh, &mut cursor, &img_w)?;
    let cmd_us = write_user_unicode(&uh, &mut cursor, &cmd_w)?;
    let cur_us = write_user_unicode(&uh, &mut cursor, &cur_dir_w)?;
    let dll_us = write_user_unicode(&uh, &mut cursor, &dll_path_w)?;
    let title_us = write_user_unicode(&uh, &mut cursor, &win_title_w)?;
    let desk_us = if desktop_w.is_empty() {
        (0, 0, 0)
    } else {
        write_user_unicode(&uh, &mut cursor, &desktop_w)?
    };
    let shell_us = if shell_w.is_empty() {
        (0, 0, 0)
    } else {
        write_user_unicode(&uh, &mut cursor, &shell_w)?
    };
    let rt_us = if runtime_w.is_empty() {
        (0, 0, 0)
    } else {
        write_user_unicode(&uh, &mut cursor, &runtime_w)?
    };
    let env_va = cursor;
    let env_bytes = env_w.len() * 2;
    uh.user_out_buf(crate::rt::usize_from_u64(env_va), env_bytes)
        .copy_from_slice(nk_pod::as_bytes_slice(&env_w))?;
    cursor = (env_va + env_bytes as u64).next_multiple_of(8);
    let params_len = u32::try_from(cursor - params_va)
        .map_err(|_| nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
    let params_max_len = u32::try_from(params_alloc)
        .map_err(|_| nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;

    let mut params = WireStruct::new(size_of::<RTL_USER_PROCESS_PARAMETERS>())?;
    params.put_u32(
        core::mem::offset_of!(RTL_USER_PROCESS_PARAMETERS, MaximumLength),
        params_max_len,
    );
    params.put_u32(
        core::mem::offset_of!(RTL_USER_PROCESS_PARAMETERS, Length),
        params_len,
    );
    params.put_u32(
        core::mem::offset_of!(RTL_USER_PROCESS_PARAMETERS, Flags),
        RTL_USER_PROC_PARAMS_NORMALIZED,
    );
    params.put_us(
        core::mem::offset_of!(RTL_USER_PROCESS_PARAMETERS, CurrentDirectory.DosPath),
        cur_us,
    );
    params.put_us(
        core::mem::offset_of!(RTL_USER_PROCESS_PARAMETERS, DllPath),
        dll_us,
    );
    params.put_us(
        core::mem::offset_of!(RTL_USER_PROCESS_PARAMETERS, ImagePathName),
        img_us,
    );
    params.put_us(
        core::mem::offset_of!(RTL_USER_PROCESS_PARAMETERS, CommandLine),
        cmd_us,
    );
    params.put_us(
        core::mem::offset_of!(RTL_USER_PROCESS_PARAMETERS, WindowTitle),
        title_us,
    );
    params.put_us(
        core::mem::offset_of!(RTL_USER_PROCESS_PARAMETERS, DesktopInfo),
        desk_us,
    );
    params.put_us(
        core::mem::offset_of!(RTL_USER_PROCESS_PARAMETERS, ShellInfo),
        shell_us,
    );
    params.put_us(
        core::mem::offset_of!(RTL_USER_PROCESS_PARAMETERS, RuntimeData),
        rt_us,
    );
    params.put_u64(
        core::mem::offset_of!(RTL_USER_PROCESS_PARAMETERS, Environment),
        env_va,
    );
    params.put_usize(
        core::mem::offset_of!(RTL_USER_PROCESS_PARAMETERS, EnvironmentSize),
        env_bytes,
    );
    if let Some(cp) = caller_params {
        params.put_usize(
            core::mem::offset_of!(RTL_USER_PROCESS_PARAMETERS, StandardInput),
            cp.std_input.addr(),
        );
        params.put_usize(
            core::mem::offset_of!(RTL_USER_PROCESS_PARAMETERS, StandardOutput),
            cp.std_output.addr(),
        );
        params.put_usize(
            core::mem::offset_of!(RTL_USER_PROCESS_PARAMETERS, StandardError),
            cp.std_error.addr(),
        );
        params.put_usize(
            core::mem::offset_of!(RTL_USER_PROCESS_PARAMETERS, ConsoleHandle),
            cp.console_handle.addr(),
        );
        params.put_u32(
            core::mem::offset_of!(RTL_USER_PROCESS_PARAMETERS, ConsoleFlags),
            cp.console_flags,
        );
        params.put_u32(
            core::mem::offset_of!(RTL_USER_PROCESS_PARAMETERS, WindowFlags),
            cp.window_flags,
        );
        params.put_u32(
            core::mem::offset_of!(RTL_USER_PROCESS_PARAMETERS, ShowWindowFlags),
            cp.show_window_flags,
        );
    }
    uh.user_out_buf(
        crate::rt::usize_from_u64(params_va),
        size_of::<RTL_USER_PROCESS_PARAMETERS>(),
    )
    .copy_from_slice(params.as_bytes())?;

    let mut peb = WireStruct::new(size_of::<PEB>())?;
    peb.put_u8(core::mem::offset_of!(PEB, BitField), peb_bit_field);
    peb.put_usize(core::mem::offset_of!(PEB, Mutant), usize::MAX);
    peb.put_u64(core::mem::offset_of!(PEB, ImageBaseAddress), image_base);
    peb.put_u64(core::mem::offset_of!(PEB, ProcessParameters), params_va);
    peb.put_u64(core::mem::offset_of!(PEB, ApiSetMap), sysdll.apiset_va);
    peb.put_u64(
        core::mem::offset_of!(PEB, AnsiCodePageData),
        sysdll.ansi_cp_va,
    );
    peb.put_u64(
        core::mem::offset_of!(PEB, OemCodePageData),
        sysdll.oem_cp_va,
    );
    peb.put_u64(
        core::mem::offset_of!(PEB, UnicodeCaseTableData),
        sysdll.unicode_case_va,
    );
    peb.put_u32(
        core::mem::offset_of!(PEB, NumberOfProcessors),
        crate::kcore::smp::active_processor_count(primary_group),
    );
    peb.put_i64(
        core::mem::offset_of!(PEB, CriticalSectionTimeout),
        -25_920_000_000_000, // 30 days relative
    );
    peb.put_usize(core::mem::offset_of!(PEB, HeapSegmentReserve), 0x10_0000);
    peb.put_usize(core::mem::offset_of!(PEB, HeapSegmentCommit), 0x2000);
    peb.put_usize(
        core::mem::offset_of!(PEB, HeapDeCommitTotalFreeThreshold),
        0x1_0000,
    );
    peb.put_usize(
        core::mem::offset_of!(PEB, HeapDeCommitFreeBlockThreshold),
        0x1000,
    );
    peb.put_u32(core::mem::offset_of!(PEB, OSMajorVersion), 10);
    peb.put_u32(core::mem::offset_of!(PEB, OSMinorVersion), 0);
    peb.put_u16(core::mem::offset_of!(PEB, OSBuildNumber), 19045);
    peb.put_u32(core::mem::offset_of!(PEB, OSPlatformId), 2); // VER_PLATFORM_WIN32_NT
    peb.put_u32(
        core::mem::offset_of!(PEB, ImageSubsystem),
        image_info.SubSystemType,
    );
    peb.put_u32(
        core::mem::offset_of!(PEB, ImageSubsystemMajorVersion),
        u32::from(image_info.SubSystemMajorVersion),
    );
    peb.put_u32(
        core::mem::offset_of!(PEB, ImageSubsystemMinorVersion),
        u32::from(image_info.SubSystemMinorVersion),
    );
    peb.put_usize(
        core::mem::offset_of!(PEB, ActiveProcessAffinityMask),
        crate::rt::usize_from_u64(crate::kcore::smp::online_group(primary_group)),
    );
    peb.put_u32(core::mem::offset_of!(PEB, SessionId), session_id);
    peb.put_usize(core::mem::offset_of!(PEB, MinimumStackCommit), 0);

    uh.user_out_buf(crate::rt::usize_from_u64(peb_va), size_of::<PEB>())
        .copy_from_slice(peb.as_bytes())?;

    Ok((peb_va, params_va))
}

/// Create a user-mode process backed by the PE32+ image at `image_path`
/// (e.g. `\SystemRoot\System32\nkt.exe`).
fn create_process(
    image_path: &str,
    cmd_line: &str,
    environment: Vec<u16>,
) -> Result<ObRef<super::process::Process>, NtError> {
    let params = super::create::CapturedParams {
        image_path: wide_nul(image_path),
        command_line: wide_nul(cmd_line),
        current_dir: Vec::new(),
        dll_path: Vec::new(),
        window_title: Vec::new(),
        desktop_info: Vec::new(),
        shell_info: Vec::new(),
        runtime_data: Vec::new(),
        environment,
        std_input: core::ptr::null_mut(),
        std_output: core::ptr::null_mut(),
        std_error: core::ptr::null_mut(),
        console_handle: core::ptr::null_mut(),
        console_flags: 0,
        window_flags: 0,
        show_window_flags: 0,
    };
    let (proc_ref, _) = create_process_with_params(
        image_path,
        Some(&params),
        super::process::system_ref(),
        false,
        0,
    )?;
    Ok(proc_ref)
}

/// Create a user-mode process with optional caller-captured
/// `RTL_USER_PROCESS_PARAMETERS` and initial `session_id`, using `KernelMode`
/// when opening the executable image.
pub(crate) fn create_process_with_params(
    image_path: &str,
    caller_params: Option<&super::create::CapturedParams>,
    parent: &super::process::Process,
    inherit_handles: bool,
    session_id: u32,
) -> Result<(ObRef<super::process::Process>, u64), NtError> {
    create_process_with_params_as(
        image_path,
        caller_params,
        parent,
        inherit_handles,
        session_id,
        None,
        None,
        None,
    )
}

/// Create a user-mode process with optional caller-captured
/// `RTL_USER_PROCESS_PARAMETERS`, initial `session_id`, explicit
/// `requestor_mode` for executable file access checks, and optional
/// `explicit_token` (installed BEFORE `publish_cid` so `EPROCESS.Token` is
/// immutable once visible), returning `(process_ref, params_va)`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn create_process_with_params_as(
    image_path: &str,
    caller_params: Option<&super::create::CapturedParams>,
    parent: &super::process::Process,
    inherit_handles: bool,
    session_id: u32,
    rq: Option<&crate::syscall::capture::Requestor<'_>>,
    explicit_token: Option<ObRef<crate::security::token::TokenBody>>,
    explicit_sd: Option<&[u8]>,
) -> Result<(ObRef<super::process::Process>, u64), NtError> {
    sysdll::ensure_loaded()?;
    let exe_bytes = match rq {
        Some(rq) => crate::io::file::read_file_bytes_as(image_path, rq)?,
        None => crate::io::file::read_kernel_file_bytes(image_path)?,
    };
    let entry_rva = crate::lib::pe::Pe::parse(&exe_bytes)
        .map_err(|_| nk_ntabi::nt_err!(STATUS_INVALID_IMAGE_FORMAT))?
        .headers()
        .entry_rva;
    let image_path_w: Vec<u16> = image_path.encode_utf16().collect();
    let exe_sec = memory::view::create_image_section_from_bytes(&image_path_w, &exe_bytes)?;
    // SAFETY: `exe_sec` is a live `SEC_IMAGE` section.
    let image_info = unsafe { memory::view::image_info(exe_sec.as_ptr()) }
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_IMAGE_FORMAT))?;

    let short_name = leaf_ascii_name(image_path);
    let short_len = short_name
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(short_name.len());
    let proc_ref = super::process::create_minimal_unpublished(
        &short_name[..short_len],
        parent,
        inherit_handles,
        explicit_token,
        explicit_sd,
    )?;

    // Assign the process to its session (`EPROCESS.Session`, per-session PDPT
    // in PML4 slot 498, and primary token session ID).
    let st = super::session::set_process_session(&proc_ref, session_id);
    NtSuccess::from_status(st)?;

    let space = proc_ref
        .space()
        .ok_or(nk_ntabi::nt_err!(STATUS_UNSUCCESSFUL))?;
    // SAFETY: `exe_sec` is a live `SEC_IMAGE` section.
    let (image_base, _, _) = unsafe {
        memory::view::map_view_in_space(
            exe_sec.as_ptr(),
            space,
            0,
            0,
            0,
            0,
            PAGE_EXECUTE_WRITECOPY,
            USER_PROBE_VA,
        )
    }?;

    // Map `ntdll.dll`, NLS, API-Set and patch `LdrSystemDllInitBlock`.
    let mapped_sysdll = sysdll::map_into_process(&proc_ref)?;

    // Kernel-spawned initial boot user processes (Windows' `smss.exe`, or
    // standalone user-mode selftest binaries run before `smss.exe`) run as
    // Protected Process Light (`IsProtectedProcess | IsProtectedProcessLight`)
    // so `ntdll!LdrpInitializeProcess` tolerates `\KnownDlls` not existing yet
    // — `smss.exe` itself creates `\KnownDlls` during initialization.
    let peb_bit_field = if parent.is_system() { 0x42 } else { 0 };

    // Allocate & populate PEB + RTL_USER_PROCESS_PARAMETERS inside `proc_ref`.
    let (peb_va, params_va) = super::process::with_attached_process(&proc_ref, |att| {
        create_peb_in_attached(
            att,
            image_base,
            &image_info,
            &mapped_sysdll,
            image_path,
            image_path,
            caller_params,
            session_id,
            peb_bit_field,
            proc_ref.primary_group(),
        )
    })?;

    // Record `EPROCESS` user fields and `UserProcessState`.
    let cookie = crate::executive::entropy::random_u32() | 1;
    let cmd_w: Vec<u16> = match caller_params.filter(|p| !p.command_line.is_empty()) {
        Some(p) => {
            let len = p
                .command_line
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(p.command_line.len());
            p.command_line[..len].to_vec()
        }
        None => image_path.encode_utf16().collect(),
    };
    let parent_pid = proc_ref.parent_pid();
    let thread_rundown_done = new_unsignaled_notification_event()
        .ok_or(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES))?;
    let state = Box::new(UserProcessState {
        sysdll: mapped_sysdll,
        peb_va,
        entry_va: image_base.wrapping_add(u64::from(entry_rva)),
        image_info,
        image_path: image_path_w,
        cmd_line: cmd_w,
        active_threads: AtomicU32::new(0),
        exit_finalized: AtomicBool::new(false),
        thread_rundown: crate::executive::rundown::Rundown::new(),
        thread_rundown_done,
        cookie,
    });
    proc_ref.lock_config().console_host_process = parent_pid;
    proc_ref.set_user_image_fields(peb_va, image_base, exe_sec);
    proc_ref.set_user_state(state);
    // Publish into `PspCidTable` only after all process fields (`Session`,
    // `PEB`, `SectionObject`, `UserProcessState`) are initialized.
    super::process::Process::publish_cid(&proc_ref);

    // Dispatch process-creation notify routines (`cng.sys`, etc.).
    let pid = proc_ref.pid();
    let parent_pid = parent.pid();
    let (mut img_us, mut cmd_us) = match proc_ref.user_state() {
        Some(s) => (
            crate::lib::rtl::counted::unicode_string_clamped(&s.image_path),
            crate::lib::rtl::counted::unicode_string_clamped(&s.cmd_line),
        ),
        None => (
            crate::lib::rtl::counted::unicode_string_clamped(&[]),
            crate::lib::rtl::counted::unicode_string_clamped(&[]),
        ),
    };
    let mut notify_info = PS_CREATE_NOTIFY_INFO {
        Size: size_of::<PS_CREATE_NOTIFY_INFO>(),
        Flags: 0,
        _pad0: 0,
        ParentProcessId: nk_ntabi::ob::Handle::from_u64(parent_pid).as_raw(),
        CreatingThreadId: CLIENT_ID {
            UniqueProcess: nk_ntabi::ob::Handle::from_usize(super::process::current_pid()),
            UniqueThread: nk_ntabi::ob::Handle::from_usize(super::process::current_tid()),
        },
        FileObject: core::ptr::null_mut(),
        ImageFileName: &raw mut img_us,
        CommandLine: &raw mut cmd_us,
        CreationStatus: STATUS_SUCCESS,
        _pad1: 0,
    };
    // SAFETY: `notify_info` points to live stack `UNICODE_STRING`s for this call.
    let notify_st = unsafe {
        super::notify::dispatch_process(&proc_ref, parent_pid, pid, Some(&mut notify_info))
    };
    NtSuccess::from_status(notify_st)?;

    Ok((proc_ref, params_va))
}

/// Startup parameters handed to a new user thread's kernel trampoline.
struct UserThreadStart {
    teb_va: u64,
    ldr_init_rip: u64,
    init_rsp: u64,
    ctx_va: u64,
    ntdll_base: u64,
}

/// Pending user-thread startup records indexed by slot number so
/// `user_thread_trampoline` never casts an integer argument back into a pointer.
static PENDING_USER_STARTS: crate::kcore::SpinLock<alloc::vec::Vec<Option<UserThreadStart>>> =
    crate::kcore::SpinLock::new(crate::kcore::Rank::TableLeaf, alloc::vec::Vec::new());

fn store_user_start(start: UserThreadStart) -> Result<usize, NtError> {
    let mut slots = PENDING_USER_STARTS.lock();
    if let Some(idx) = slots.iter().position(Option::is_none) {
        slots[idx] = Some(start);
        return Ok(idx);
    }
    if slots.try_reserve(1).is_err() {
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
    }
    let idx = slots.len();
    slots.push(Some(start));
    Ok(idx)
}

fn update_user_start(slot: usize, teb_va: u64, ctx_va: u64, init_rsp: u64) {
    if let Some(Some(start)) = PENDING_USER_STARTS.lock().get_mut(slot) {
        start.teb_va = teb_va;
        start.ctx_va = ctx_va;
        start.init_rsp = init_rsp;
    }
}

fn take_user_start(slot: usize) -> Option<UserThreadStart> {
    let mut slots = PENDING_USER_STARTS.lock();
    let val = slots.get_mut(slot).and_then(Option::take);
    if slots.iter().all(Option::is_none) {
        slots.clear();
        slots.shrink_to_fit();
    }
    val
}

fn user_thread_trampoline(slot: usize) {
    let start = take_user_start(slot)
        .expect("user_thread_trampoline started without pending UserThreadStart slot");
    let me = thread::CurrentThread::current();
    crate::kcore::suspend::before_first_entry(start.ctx_va);
    // If terminated before ever entering Ring 3 (e.g. `CREATE_SUSPENDED` thread
    // killed by `NtTerminateProcess`), exit cleanly after freeing `start`.
    if me.is_terminating() {
        let st = me.exit_status();
        notify_thread_exit(st);
        // SAFETY: `start` has been freed and no guards or callback frames are active.
        unsafe { thread::exit() };
    }
    arch::set_user_gs_base(start.teb_va);
    // SAFETY: thread belongs to the target user process whose `ntdll.dll`,
    // `PEB`, `TEB`, stack, and initial `CONTEXT` are mapped.
    unsafe {
        arch::enter_user_mode(
            start.ldr_init_rip,
            start.init_rsp,
            start.ctx_va,
            start.ntdll_base,
        )
    }
}

/// Create a user-mode thread in `process` whose initial `CONTEXT` begins at
/// `ntdll!RtlUserThreadStart(start_address, start_param)`, entered through
/// `ntdll!LdrInitializeThunk(ctx_va, ntdll_base)`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn create_thread(
    process: &super::process::Process,
    start_address: u64,
    start_param: u64,
    stack_reserve: u64,
    stack_commit: u64,
    initial_thread: bool,
    suspended: bool,
    explicit_sd: Option<&[u8]>,
) -> Result<ObRef<thread::Thread>, NtError> {
    let state = process
        .user_state()
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
    let create_guard = state
        .thread_rundown
        .try_acquire()
        .ok_or(nk_ntabi::nt_err!(STATUS_PROCESS_IS_TERMINATING))?;
    crate::kcore::seh::drop_on_unwind(create_guard, |_| {
        let sysdll = state.sysdll;
        let peb_va = state.peb_va;
        const MAX_STACK_RESERVE: u64 = 1024 * 1024 * 1024; // 1 GiB
        let reserve = stack_reserve
            .max(MIN_STACK_RESERVE)
            .checked_next_multiple_of(ALLOC_GRANULARITY)
            .filter(|&r| r <= MAX_STACK_RESERVE)
            .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
        let commit = stack_commit
            .max(MIN_STACK_COMMIT)
            .min(reserve - 2 * PAGE_SIZE as u64)
            .checked_next_multiple_of(PAGE_SIZE as u64)
            .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;

        // Create the kernel thread first (unstarted) so we know its TID for `TEB.ClientId`.
        let start_slot = store_user_start(UserThreadStart {
            teb_va: 0,
            ldr_init_rip: sysdll.ldr_initialize_thunk,
            init_rsp: 0,
            ctx_va: 0,
            ntdll_base: sysdll.ntdll_base,
        })?;
        let Ok(th) = thread::create_unstarted_unpublished_in_group(
            user_thread_trampoline,
            start_slot,
            thread::NORMAL_PRIORITY,
            process.primary_group_affinity(),
        ) else {
            let _ = take_user_start(start_slot);
            return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
        };
        if let Some(sd_bytes) = explicit_sd {
            // SAFETY: `th` is unstarted and unpublished; install any caller-supplied SD
            // before `publish_cid` and create-notify dispatch so the thread is never
            // globally visible with a less-restrictive default SD.
            if !unsafe { crate::object::security::set(th.as_ptr().cast(), sd_bytes) } {
                th.discard();
                let _ = take_user_start(start_slot);
                return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
            }
        }
        // SAFETY: `th` is unstarted and exclusive to this creator.
        unsafe { super::process::assign_thread(&th, process) };
        let [pid, tid] = th.cid();

        // Attach to `process` to allocate user stack + guard + TEB + initial CONTEXT.
        let setup: Result<(u64, u64, u64), NtError> =
            super::process::with_attached_process(process, |att| {
                let uh = crate::syscall::capture::UserHalf::attached(att);
                let mut stack_alloc_va: Option<u64> = None;
                let mut teb_alloc_va: Option<u64> = None;
                let r = (|| -> Result<(u64, u64, u64), NtError> {
                    // 1. Reserve full stack region.
                    let (stack_reserve_lo, res_sz) =
                        crate::memory::vm::allocate_in_current_process(
                            0,
                            reserve,
                            MEM_RESERVE,
                            PAGE_READWRITE,
                        )?;
                    stack_alloc_va = Some(stack_reserve_lo);
                    let stack_top = stack_reserve_lo + res_sz;
                    let commit_lo = stack_top - commit;
                    let guard_va = commit_lo - PAGE_SIZE as u64;

                    // 2. Commit top `commit` bytes RW.
                    let _ = crate::memory::vm::allocate_in_current_process(
                        commit_lo,
                        commit,
                        MEM_COMMIT,
                        PAGE_READWRITE,
                    )?;

                    // 3. Commit 1 guard page directly below `commit_lo`.
                    let _ = crate::memory::vm::allocate_in_current_process(
                        guard_va,
                        PAGE_SIZE as u64,
                        MEM_COMMIT,
                        PAGE_READWRITE | PAGE_GUARD,
                    )?;

                    // 4. Allocate 2-page TEB (6200 bytes -> 8 KiB).
                    let teb_va = alloc_in_attached(2 * PAGE_SIZE, PAGE_READWRITE)?;
                    teb_alloc_va = Some(teb_va);
                    let mut teb = WireStruct::new(size_of::<TEB>())?;
                    teb.put_u64(core::mem::offset_of!(TEB, NtTib.StackBase), stack_top);
                    teb.put_u64(core::mem::offset_of!(TEB, NtTib.StackLimit), commit_lo);
                    teb.put_u64(core::mem::offset_of!(TEB, NtTib.SelfPtr), teb_va);
                    teb.put_cid(core::mem::offset_of!(TEB, ClientId), pid, tid);
                    teb.put_cid(core::mem::offset_of!(TEB, RealClientId), pid, tid);
                    teb.put_u64(core::mem::offset_of!(TEB, ProcessEnvironmentBlock), peb_va);
                    teb.put_u32(
                        core::mem::offset_of!(TEB, CurrentLocale),
                        crate::executive::locale::user(),
                    );
                    let act_va = teb_va + core::mem::offset_of!(TEB, ActivationStack) as u64;
                    let flc_va = act_va
                        + core::mem::offset_of!(
                            nk_ntabi::user::ACTIVATION_CONTEXT_STACK,
                            FrameListCache
                        ) as u64;
                    teb.put_list_entry(
                        core::mem::offset_of!(TEB, ActivationStack.FrameListCache),
                        flc_va,
                        flc_va,
                    );
                    // `ACTIVATION_CONTEXT_STACK_FLAG_STATIC` (2): embedded inside TEB,
                    // so `RtlFreeActivationContextStack` must not pass it to `RtlFreeHeap`.
                    teb.put_u32(core::mem::offset_of!(TEB, ActivationStack.Flags), 2);
                    teb.put_u32(
                        core::mem::offset_of!(TEB, ActivationStack.NextCookieSequenceNumber),
                        1,
                    );
                    teb.put_u64(
                        core::mem::offset_of!(TEB, ActivationContextStackPointer),
                        act_va,
                    );
                    let static_buf_va =
                        teb_va + core::mem::offset_of!(TEB, StaticUnicodeBuffer) as u64;
                    teb.put_us(
                        core::mem::offset_of!(TEB, StaticUnicodeString),
                        (0, 522, static_buf_va),
                    );
                    teb.put_u64(
                        core::mem::offset_of!(TEB, DeallocationStack),
                        stack_reserve_lo,
                    );
                    if initial_thread {
                        teb.put_u16(
                            core::mem::offset_of!(TEB, SameTebFlags),
                            TEB_SAME_INITIAL_THREAD,
                        );
                    }
                    uh.user_out_buf(crate::rt::usize_from_u64(teb_va), size_of::<TEB>())
                        .copy_from_slice(teb.as_bytes())?;

                    // 5. Place initial `CONTEXT` on the user stack for `LdrInitializeThunk`
                    //    to resume via `NtContinue(ctx_va, TRUE)` -> `RtlUserThreadStart(start, param)`.
                    let ctx_va = (stack_top - 0x40 - size_of::<Context>() as u64) & !0xFu64;
                    let ctx = arch::initial_user_context(
                        sysdll.rtl_user_thread_start,
                        stack_top,
                        start_address,
                        start_param,
                    );
                    uh.user_out::<Context>(crate::rt::usize_from_u64(ctx_va))
                        .write(ctx)?;

                    // Stack pointer when entering `LdrInitializeThunk(ctx_va, ntdll_base)`:
                    // 32 bytes shadow space + 8-byte fake return address slot below `ctx_va`.
                    let init_rsp = ((ctx_va - 0x30) & !0xFu64) + 8;
                    Ok((teb_va, ctx_va, init_rsp))
                })();
                if r.is_err() {
                    if let Some(va) = teb_alloc_va {
                        crate::memory::vm::free_in_current_process(
                            va,
                            0,
                            crate::lib::memory::protect::MEM_RELEASE,
                        )
                        .ok();
                    }
                    if let Some(va) = stack_alloc_va {
                        crate::memory::vm::free_in_current_process(
                            va,
                            0,
                            crate::lib::memory::protect::MEM_RELEASE,
                        )
                        .ok();
                    }
                }
                r
            });

        let (teb_va, ctx_va, init_rsp) = match setup {
            Ok(v) => v,
            Err(st) => {
                th.discard();
                let _ = take_user_start(start_slot);
                return Err(st);
            }
        };

        // Reserve our active-thread slot before re-checking process rundown
        // (`SeqCst` pairs with `notify_thread_exit`'s `active_threads.fetch_sub(1)`
        // followed by `thread_rundown.wait_for_release()`). If the process started
        // terminating while `setup` ran, roll back and fail instead of publishing
        // or starting a thread into a tearing-down process.
        state.active_threads.fetch_add(1, Ordering::SeqCst);
        if state.thread_rundown.is_running_down_seqcst() {
            state.active_threads.fetch_sub(1, Ordering::SeqCst);
            th.discard();
            let _ = take_user_start(start_slot);
            return Err(nk_ntabi::nt_err!(STATUS_PROCESS_IS_TERMINATING));
        }

        update_user_start(start_slot, teb_va, ctx_va, init_rsp);
        // SAFETY: `th` is still unstarted; populate `KTHREAD.Teb` before publishing.
        unsafe { thread::set_teb(&th, teb_va) };
        let start_slot_ptr = th.field_ptr(thread_layout::field::START_ADDRESS);
        // SAFETY: `th` is still unstarted; populate `ETHREAD.StartAddress` before publishing.
        unsafe { start_slot_ptr.write(start_address) };
        process
            .active_threads_atomic()
            .fetch_add(1, Ordering::AcqRel);
        // Before anyone else can suspend it as well.
        if suspended {
            th.mark_suspended();
        }
        thread::Thread::publish_cid(&th);

        super::notify::dispatch_thread(pid, tid, true);

        thread::Thread::begin(&th);
        Ok(th)
    })
}

/// Terminate all live threads belonging to `proc` OTHER than the calling
/// thread and wait for them to exit. Returns `true` if every sibling thread
/// exited within the wait timeout, or `false` if any sibling is still running
/// (e.g. blocked inside a kernel driver).
pub(crate) fn terminate_other_threads(
    proc: &super::process::Process,
    exit_status: NTSTATUS,
) -> bool {
    if proc.is_system() {
        return true;
    }
    let pid = proc.pid();
    let me = thread::CurrentThread::current().ptr();
    let threads = super::cid::snapshot_process_threads(pid);
    for th_ref in &threads {
        if th_ref.as_ptr() != me {
            th_ref.request_terminate(exit_status);
        }
    }
    // Wait for each sibling thread to finish exiting (bounded safety timeout).
    let timeout: i64 = -50_000_000; // 5 seconds relative
    let mut all_exited = true;
    for th_ref in &threads {
        let th = th_ref.as_ptr();
        if th != me {
            // SAFETY: `th_ref` keeps `th` alive and `th` is a dispatcher object.
            let st = unsafe { crate::kcore::wait::wait(Some(th.cast()), Some(timeout)) as i32 };
            if st != STATUS_SUCCESS {
                all_exited = false;
            }
        }
    }
    all_exited
}

/// Run final process-exit teardown once every thread of `proc` has exited
/// (in the last exiting thread's context, or in the terminator's context for
/// processes with zero threads).
fn finalize_process_exit(proc: &super::process::Process) {
    if let Some(state) = proc.user_state() {
        if state.exit_finalized.swap(true, Ordering::AcqRel) {
            return;
        }
        // Wait for any in-flight `create_thread` calls that entered before
        // termination began.
        let _ = state.drain_thread_creation();
    }
    // Drain any active `PsAcquireProcessExitSynchronization` holders before
    // closing handles and tearing down user virtual mappings.
    proc.wait_exit_rundown();
    // Run Win32 process teardown FIRST (matching Windows `PspExitThread`:
    // `PspExitProcess` -> `W32pProcessCallout(FALSE)` before `ObKillProcess`),
    // while every handle owned by `proc` (including `RawInputManager` and
    // `Composition` objects) still holds `PointerCount >= 1`, so
    // `DestroyProcessInfo -> RIMOnProcessDestroy -> RIMLockExclusive ->
    // ObReferenceObjectByPointer` cannot race a zero-refcount object whose
    // deletion was deferred.
    super::win32::on_process_exit(proc);
    // Close user handles while user mappings are still intact.
    crate::object::handle::close_all_handles(proc);
    if let Some(space) = proc.space() {
        space.clean_user_mappings();
    }
    // Release `EPROCESS.SectionObject` at exit time so the executable image
    // file is unpinned immediately even while a parent still holds a handle
    // to the terminated process.
    proc.release_section_object();
    let pid = proc.pid();
    let parent_pid = proc.parent_pid();
    // SAFETY: `create_info` is `None`.
    unsafe { super::notify::dispatch_process(proc, parent_pid, pid, None) };
    super::job::on_process_exit(proc);
    proc.release_timer_resolution();
    crate::executive::wnf::on_process_exit(pid);
    crate::tracing::trace::on_process_exit(pid);
    proc.signal_exit();
}

/// Mark `proc` terminated with `exit_status`, close its thread-creation
/// gate, and request termination of all sibling threads. Final teardown
/// (handle-table close, Win32 process exit, mapping teardown, exit notify
/// callbacks, job/WNF/ETW hooks, and `EPROCESS` signaling) runs in the last
/// exiting thread's context inside [`notify_thread_exit`], or directly here if
/// `proc` has zero threads.
pub(crate) fn mark_process_terminated(proc: &super::process::Process, exit_status: NTSTATUS) {
    if proc.is_system() {
        return;
    }
    let was_pending = proc
        .exit_status_atomic()
        .compare_exchange(
            STATUS_PENDING.cast_unsigned(),
            exit_status.cast_unsigned(),
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_ok();
    let first_to_terminate = if let Some(state) = proc.user_state() {
        // Closes thread creation and drains every in-flight `create_thread`
        // holder before sibling enumeration below.
        state.drain_thread_creation()
    } else {
        was_pending
    };
    if !first_to_terminate {
        return;
    }
    // Said here, where every way a process ends comes through once:
    // its own exit, another process's `NtTerminateProcess`, its job's end.
    if crate::debug::trace_miss() {
        let pid = proc.pid();
        let name_buf = proc.image_file_name();
        let end = name_buf
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(name_buf.len());
        let img = core::str::from_utf8(&name_buf[..end]).unwrap_or("?");
        kprintln!(
            "ps-exit: pid={pid} image=\"{img}\" status={:#x}",
            exit_status.cast_unsigned()
        );
    }
    // Terminate sibling threads and wait for them to finish exiting. When
    // `proc` has live threads, the last exiting thread runs
    // `finalize_process_exit` in `proc`'s own context inside
    // `notify_thread_exit`. If a sibling failed to exit within the wait
    // timeout, mark the address space terminating and let that thread run
    // final teardown when it eventually exits (or `process::deleted` at final
    // dereference). For zero-thread processes (e.g. suspended/minimal
    // processes killed before starting any thread), finalize here.
    let all_exited = terminate_other_threads(proc, exit_status);
    let no_live_threads = all_exited
        && proc
            .user_state()
            .is_none_or(|s| s.active_threads.load(Ordering::Acquire) == 0);
    if no_live_threads {
        finalize_process_exit(proc);
    } else if !all_exited && let Some(space) = proc.space() {
        space.mark_terminating();
    }
}

/// Mark the calling user thread's owning process terminated with `exit_status`
/// and request clean termination of the calling thread at the syscall or trap
/// boundary (unwinding any active `KeUserModeCallback` frames first).
pub(crate) fn request_terminate_current_process(exit_status: NTSTATUS) {
    let me = thread::CurrentThread::current();
    me.request_terminate(exit_status);
    let proc_ptr = me
        .atomic_ptr(thread_layout::field::PROCESS)
        .load(Ordering::Acquire)
        .cast::<super::process::Process>();
    if proc_ptr.is_null() {
        return;
    }
    // SAFETY: `proc_ptr` is kept alive by `me`; `Process` is a `SafeBody`.
    let proc = unsafe { &*proc_ptr };
    mark_process_terminated(proc, exit_status);
}

/// Called when a user-mode thread is terminating: decrements its owning
/// process's active thread count, dispatches thread-exit notify, and signals
/// the `EPROCESS` dispatcher object if it was the last thread.
pub(crate) fn notify_thread_exit(exit_status: NTSTATUS) {
    let cur = thread::CurrentThread::current();
    let me = cur.ptr();
    let proc_ptr = cur
        .atomic_ptr(thread_layout::field::PROCESS)
        .load(Ordering::Acquire)
        .cast::<super::process::Process>();
    let [pid, tid] = cur.cid();
    if proc_ptr.is_null() || proc_ptr == super::process::system() {
        return;
    }
    // SAFETY: `me` is the exiting running thread (`SafeBody`).
    unsafe { crate::executive::tp::on_thread_exit(me) };
    // SAFETY: `me` is the exiting running thread (`SafeBody`).
    let me_ref = unsafe { &*me };
    // SAFETY: `proc_ptr` is kept alive by `me`'s process reference (`SafeBody`).
    let proc = unsafe { &*proc_ptr };
    // Release any `WIN32_STATE_INITING` claim owned by `me` (e.g. if `me`
    // terminated mid-`CALLOUT_PROCESS(1)`) before `on_thread_exit` and
    // `finalize_process_exit -> on_process_exit`.
    super::win32::release_init_claim_for_thread(proc, me);
    super::win32::on_thread_exit(me_ref);
    crate::alpc::notify_thread_terminated(
        me.addr(),
        usize::try_from(pid).unwrap_or(0),
        usize::try_from(tid).unwrap_or(0),
        me_ref.create_time(),
        proc.exception_port().as_ref(),
    );
    super::notify::dispatch_thread(pid, tid, false);
    let Some(state) = proc.user_state() else {
        return;
    };
    // SeqCst: pairs with `create_thread`'s `fetch_add` and `drain_thread_creation` rundown.
    let prev = state.active_threads.fetch_sub(1, Ordering::SeqCst);
    proc.active_threads_atomic().fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        // Last thread of the process exited: ensure termination flags/status
        // are published (for natural last-thread exit without
        // `NtTerminateProcess`), drain any in-flight `create_thread` calls via
        // `drain_thread_creation()` (`thread_rundown`), terminate any thread
        // that slipped in before `thread_rundown` closed, and run final
        // process-exit teardown in this thread's context
        // (`PsGetCurrentProcess() == proc`) only once zero active threads
        // remain.
        proc.exit_status_atomic()
            .compare_exchange(
                STATUS_PENDING.cast_unsigned(),
                exit_status.cast_unsigned(),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .ok();
        let _ = state.drain_thread_creation();
        let mut no_live_threads = state.active_threads.load(Ordering::Acquire) == 0;
        if !no_live_threads {
            let all_exited = terminate_other_threads(proc, exit_status);
            no_live_threads = all_exited && state.active_threads.load(Ordering::Acquire) == 0;
            if !all_exited && let Some(space) = proc.space() {
                space.mark_terminating();
            }
        }
        if no_live_threads {
            finalize_process_exit(proc);
        }
    }
}

/// Create a Session-0 user process with `ntdll.dll`, `PEB`, and `ApiSetMap`
/// mapped, without starting an initial thread.
#[allow(dead_code)] // Called by selftests.
pub(crate) fn create_suspended_process(
    info: &BootInfo,
    image_path: &str,
    cmd_line: &str,
) -> Result<ObRef<super::process::Process>, NtError> {
    sysdll::ensure_system_root(info)?;
    create_process(image_path, cmd_line, Vec::new())
}

/// Bootstrap the first user-mode process (`image_path`, `cmd_line`) after
/// resolving `\Device\BootDevice` and `\SystemRoot` from `info`.
/// Returns `(process_ref, initial_thread_ref)`.
pub(crate) fn start_first(
    info: &BootInfo,
    image_path: &str,
    cmd_line: &str,
) -> Result<(ObRef<super::process::Process>, ObRef<thread::Thread>), NtError> {
    sysdll::ensure_system_root(info)?;
    let drive = if crate::registry::is_winpe() {
        'X'
    } else {
        'C'
    };
    let environment = crate::lib::process::params::first_process_environment(drive);
    let proc_ref = create_process(image_path, cmd_line, environment)?;
    let s = proc_ref
        .user_state()
        .ok_or(nk_ntabi::nt_err!(STATUS_UNSUCCESSFUL))?;
    let (entry, peb_va, stack_reserve, stack_commit) = (
        s.entry_va,
        s.peb_va,
        s.image_info.MaximumStackSize,
        s.image_info.CommittedStackSize,
    );
    let th_ref = create_thread(
        &proc_ref,
        entry,
        peb_va,
        stack_reserve,
        stack_commit,
        true,
        false,
        None,
    )?;
    Ok((proc_ref, th_ref))
}

/// Write `session_id` into `proc`'s user-mode `PEB.SessionId` (if it has one).
pub(crate) fn update_peb_session_id(proc: &super::process::Process, session_id: u32) {
    let Some(peb_va) = proc.user_state().map(|s| s.peb_va) else {
        return;
    };
    if peb_va == 0 {
        return;
    }
    super::process::with_attached_process(proc, |att| {
        let field_va = peb_va + core::mem::offset_of!(PEB, SessionId) as u64;
        crate::syscall::capture::UserHalf::attached(att)
            .user_out::<u32>(crate::rt::usize_from_u64(field_va))
            .write(session_id)
            .ok();
    });
}
