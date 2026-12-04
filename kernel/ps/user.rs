//! User-mode process and thread creation: PEB (`MmCreatePeb`), TEB
//! (`MmCreateTeb`), user stack reservation/commit/guard, initial `CONTEXT`
//! handoff to `ntdll!LdrInitializeThunk`, and first-process bootstrap.

#![allow(dead_code)]

use super::sysdll::{self, MappedSysDll};
use crate::arch;
use crate::ke::thread;
use crate::mm::{self, PAGE_SIZE};
use crate::ob::object::{self, ObRef};
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};
use nk_bootinfo::BootInfo;
use nk_mm::protect::{MEM_COMMIT, MEM_RESERVE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_READWRITE};
use nk_mm::vad::{ALLOC_GRANULARITY, USER_PROBE_VA};
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::mm::SECTION_IMAGE_INFORMATION;
use nk_ntabi::process as proc_layout;
use nk_ntabi::seh::x64::{CONTEXT, CONTEXT_CONTROL, CONTEXT_FULL, CONTEXT_SEGMENTS};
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
pub const MAX_MITIGATION_POLICIES: usize = 24;

/// Bit 31 of [`UserProcessState::thread_gate`]: set when `mark_process_terminated`
/// starts tearing down the process so no new `create_thread` can begin.
const THREAD_GATE_TERMINATED: u32 = 1 << 31;

/// RAII guard decrementing [`UserProcessState::thread_gate`]'s in-flight
/// `create_thread` counter on drop.
#[must_use]
struct ThreadCreateGate<'a>(&'a AtomicU32);

impl<'a> ThreadCreateGate<'a> {
    /// Enter the thread-creation gate unless termination has already closed it.
    fn enter(gate: &'a AtomicU32) -> Option<Self> {
        gate.try_update(Ordering::AcqRel, Ordering::Acquire, |v| {
            ((v & THREAD_GATE_TERMINATED) == 0 && (v & !THREAD_GATE_TERMINATED) < u32::MAX / 2)
                .then_some(v + 1)
        })
        .ok()
        .map(|_| Self(gate))
    }
}

impl Drop for ThreadCreateGate<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// NK's per-process user-mode state stored inside [`super::process::Process`].
pub struct UserProcessState {
    pub sysdll: MappedSysDll,
    pub peb_va: u64,
    pub image_base: u64,
    pub entry_va: u64,
    pub image_info: SECTION_IMAGE_INFORMATION,
    pub image_path: Vec<u16>,
    pub cmd_line: Vec<u16>,
    pub active_threads: AtomicU32,
    pub terminated: AtomicBool,
    /// Latched once when final process-exit teardown (`finalize_process_exit`)
    /// runs in the last exiting thread's context (or the terminator when a
    /// process has zero threads).
    pub exit_finalized: AtomicBool,
    /// Synchronizes `create_thread` against `mark_process_terminated`: bit 31
    /// is [`THREAD_GATE_TERMINATED`], bits 0..31 count in-flight `create_thread`
    /// calls so teardown waits until every in-flight thread creation has either
    /// rolled back or published into `PspCidTable`.
    pub thread_gate: AtomicU32,
    pub cookie: u32,
    /// `ProcessDefaultHardErrorMode` (class 12).
    pub default_hard_error_mode: AtomicU32,
    /// `ProcessPriorityClass` (class 18): low byte = Foreground, high byte = PriorityClass.
    pub priority_class: AtomicU16,
    /// `ProcessBreakOnTermination` (class 29).
    pub break_on_termination: AtomicU32,
    /// `ProcessExecuteFlags` (class 34; defaults to DEP enabled + permanent `0x0A`).
    pub execute_flags: AtomicU32,
    /// `ProcessConsoleHostProcess` (class 49 / `0x31`).
    pub console_host_process: AtomicU64,
    /// `ProcessRaiseUMExceptionOnInvalidHandleClose` (class 71).
    pub raise_on_invalid_handle_close: AtomicU32,
    /// `ProcessMitigationPolicy` (class 52): stored flags payload per policy enum.
    pub mitigation_policies: [AtomicU64; MAX_MITIGATION_POLICIES],
}

impl UserProcessState {
    /// Minimal `UserProcessState` for selftest processes created via
    /// `process::create_minimal` (dropped automatically in `process::deleted`).
    #[cfg(feature = "selftest")]
    pub fn minimal_for_test() -> Box<Self> {
        Box::new(Self {
            sysdll: MappedSysDll {
                ntdll_base: 0,
                ntdll_size: 0,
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
            image_base: 0,
            entry_va: 0,
            // SAFETY: POD `#[repr(C)]` struct.
            image_info: unsafe { core::mem::zeroed() },
            image_path: Vec::new(),
            cmd_line: Vec::new(),
            active_threads: AtomicU32::new(0),
            terminated: AtomicBool::new(false),
            exit_finalized: AtomicBool::new(false),
            thread_gate: AtomicU32::new(0),
            cookie: crate::ex::entropy::random_u32() | 1,
            default_hard_error_mode: AtomicU32::new(0),
            priority_class: AtomicU16::new(2u16 << 8),
            break_on_termination: AtomicU32::new(0),
            execute_flags: AtomicU32::new(0x0A),
            console_host_process: AtomicU64::new(0),
            raise_on_invalid_handle_close: AtomicU32::new(0),
            mitigation_policies: [const { AtomicU64::new(0) }; MAX_MITIGATION_POLICIES],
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

/// Allocate user virtual memory inside the currently attached process via
/// `ZwAllocateVirtualMemory`.
fn alloc_in_attached(size: usize, protect: u32) -> Result<u64, NTSTATUS> {
    let mut base: *mut c_void = core::ptr::null_mut();
    let mut region = size;
    // SAFETY: kernel-mode `ZwAllocateVirtualMemory` targeting current attached process.
    let st = unsafe {
        crate::svc::zw::ZwAllocateVirtualMemory(
            nk_ntabi::ob::Handle::CURRENT_PROCESS,
            &raw mut base,
            0,
            &raw mut region,
            MEM_RESERVE | MEM_COMMIT,
            protect,
        )
    };
    if st != STATUS_SUCCESS {
        return Err(st);
    }
    Ok(base.addr() as u64)
}

/// Write a `UNICODE_STRING` buffer into user memory at `cursor`, advancing `cursor`.
///
/// # Safety
/// The target user process is attached and `[cursor, cursor + units.len() * 2]` is writable.
unsafe fn write_user_unicode(cursor: &mut u64, units: &[u16]) -> Result<UNICODE_STRING, NTSTATUS> {
    let byte_len = units.len().saturating_sub(1) * 2;
    let total_bytes = units.len() * 2;
    let addr = *cursor;
    // SAFETY: per the contract; `mm::user::copy` fault-protects the write.
    unsafe {
        mm::user::copy(
            core::ptr::with_exposed_provenance_mut(addr as usize),
            units.as_ptr().cast::<u8>(),
            total_bytes,
        )
    }
    .map_err(|_| STATUS_ACCESS_VIOLATION)?;
    *cursor = (addr + total_bytes as u64).next_multiple_of(8);
    Ok(UNICODE_STRING {
        Length: byte_len as u16,
        MaximumLength: total_bytes as u16,
        Buffer: core::ptr::with_exposed_provenance_mut(addr as usize),
    })
}

/// Allocate and initialize `PEB` + `RTL_USER_PROCESS_PARAMETERS` in the
/// currently attached user process (`MmCreatePeb`).
///
/// # Safety
/// Caller is attached to `process` (`KeStackAttachProcess`).
#[allow(clippy::too_many_arguments)]
unsafe fn create_peb_in_attached(
    image_base: u64,
    image_info: &SECTION_IMAGE_INFORMATION,
    sysdll: &MappedSysDll,
    image_path: &str,
    cmd_line: &str,
    caller_params: Option<&super::create::CapturedParams>,
    session_id: u32,
    peb_bit_field: u8,
) -> Result<(u64, u64), NTSTATUS> {
    let img_w = match caller_params.filter(|p| !p.image_path.is_empty()) {
        Some(p) => p.image_path.clone(),
        None => wide_nul(image_path),
    };
    let cmd_w = match caller_params.filter(|p| !p.command_line.is_empty()) {
        Some(p) => p.command_line.clone(),
        None => wide_nul(cmd_line),
    };
    let winpe = crate::cm::is_winpe();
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
    // SAFETY: attached to target process; `params_va` has `params_alloc` RW bytes.
    let (img_us, cmd_us, cur_us, dll_us, title_us, desk_us, shell_us, rt_us, env_va, env_bytes) = unsafe {
        let img_us = write_user_unicode(&mut cursor, &img_w)?;
        let cmd_us = write_user_unicode(&mut cursor, &cmd_w)?;
        let cur_us = write_user_unicode(&mut cursor, &cur_dir_w)?;
        let dll_us = write_user_unicode(&mut cursor, &dll_path_w)?;
        let title_us = write_user_unicode(&mut cursor, &win_title_w)?;
        let desk_us = if desktop_w.is_empty() {
            core::mem::zeroed()
        } else {
            write_user_unicode(&mut cursor, &desktop_w)?
        };
        let shell_us = if shell_w.is_empty() {
            core::mem::zeroed()
        } else {
            write_user_unicode(&mut cursor, &shell_w)?
        };
        let rt_us = if runtime_w.is_empty() {
            core::mem::zeroed()
        } else {
            write_user_unicode(&mut cursor, &runtime_w)?
        };
        let env_va = cursor;
        let env_bytes = env_w.len() * 2;
        mm::user::copy(
            core::ptr::with_exposed_provenance_mut(env_va as usize),
            env_w.as_ptr().cast::<u8>(),
            env_bytes,
        )
        .map_err(|_| STATUS_ACCESS_VIOLATION)?;
        cursor = (env_va + env_bytes as u64).next_multiple_of(8);
        (
            img_us, cmd_us, cur_us, dll_us, title_us, desk_us, shell_us, rt_us, env_va, env_bytes,
        )
    };
    let params_len = (cursor - params_va) as u32;

    // SAFETY: `RTL_USER_PROCESS_PARAMETERS` is all-zero valid.
    let mut params: RTL_USER_PROCESS_PARAMETERS = unsafe { core::mem::zeroed() };
    params.MaximumLength = params_alloc as u32;
    params.Length = params_len;
    params.Flags = RTL_USER_PROC_PARAMS_NORMALIZED;
    params.CurrentDirectory.DosPath = cur_us;
    params.DllPath = dll_us;
    params.ImagePathName = img_us;
    params.CommandLine = cmd_us;
    params.WindowTitle = title_us;
    params.DesktopInfo = desk_us;
    params.ShellInfo = shell_us;
    params.RuntimeData = rt_us;
    params.Environment = core::ptr::with_exposed_provenance_mut(env_va as usize);
    params.EnvironmentSize = env_bytes;
    if let Some(cp) = caller_params {
        params.StandardInput = cp.std_input;
        params.StandardOutput = cp.std_output;
        params.StandardError = cp.std_error;
        params.ConsoleHandle = cp.console_handle;
        params.ConsoleFlags = cp.console_flags;
        params.WindowFlags = cp.window_flags;
        params.ShowWindowFlags = cp.show_window_flags;
    }

    // SAFETY: `params_va` is writable user memory in the attached process.
    unsafe {
        mm::user::copy(
            core::ptr::with_exposed_provenance_mut(params_va as usize),
            (&raw const params).cast::<u8>(),
            size_of::<RTL_USER_PROCESS_PARAMETERS>(),
        )
    }
    .map_err(|_| STATUS_ACCESS_VIOLATION)?;

    // SAFETY: `PEB` is all-zero valid.
    let mut peb: PEB = unsafe { core::mem::zeroed() };
    peb.BitField = peb_bit_field;
    peb.Mutant = (-1isize) as *mut c_void;
    peb.ImageBaseAddress = core::ptr::with_exposed_provenance_mut(image_base as usize);
    peb.ProcessParameters = core::ptr::with_exposed_provenance_mut(params_va as usize);
    peb.ApiSetMap = core::ptr::with_exposed_provenance_mut(sysdll.apiset_va as usize);
    peb.AnsiCodePageData = core::ptr::with_exposed_provenance_mut(sysdll.ansi_cp_va as usize);
    peb.OemCodePageData = core::ptr::with_exposed_provenance_mut(sysdll.oem_cp_va as usize);
    peb.UnicodeCaseTableData =
        core::ptr::with_exposed_provenance_mut(sysdll.unicode_case_va as usize);
    peb.NumberOfProcessors = crate::ke::smp::online_count() as u32;
    peb.CriticalSectionTimeout = -25_920_000_000_000; // 30 days relative
    peb.HeapSegmentReserve = 0x10_0000;
    peb.HeapSegmentCommit = 0x2000;
    peb.HeapDeCommitTotalFreeThreshold = 0x1_0000;
    peb.HeapDeCommitFreeBlockThreshold = 0x1000;
    peb.OSMajorVersion = 10;
    peb.OSMinorVersion = 0;
    peb.OSBuildNumber = 19045;
    peb.OSPlatformId = 2; // VER_PLATFORM_WIN32_NT
    peb.ImageSubsystem = image_info.SubSystemType;
    peb.ImageSubsystemMajorVersion = u32::from(image_info.SubSystemMajorVersion);
    peb.ImageSubsystemMinorVersion = u32::from(image_info.SubSystemMinorVersion);
    peb.ActiveProcessAffinityMask = crate::ke::smp::online() as usize;
    peb.SessionId = session_id;
    peb.MinimumStackCommit = 0;

    // SAFETY: `peb_va` is writable user memory in the attached process.
    unsafe {
        mm::user::copy(
            core::ptr::with_exposed_provenance_mut(peb_va as usize),
            (&raw const peb).cast::<u8>(),
            size_of::<PEB>(),
        )
    }
    .map_err(|_| STATUS_ACCESS_VIOLATION)?;

    Ok((peb_va, params_va))
}

/// Create a user-mode process backed by the PE32+ image at `image_path`
/// (e.g. `\SystemRoot\System32\nkt.exe`).
///
/// # Safety
/// `parent` is a live `EPROCESS`.
pub unsafe fn create_process(
    image_path: &str,
    cmd_line: &str,
    parent: *mut super::process::Process,
    inherit_handles: bool,
) -> Result<ObRef<super::process::Process>, NTSTATUS> {
    let params = super::create::CapturedParams {
        image_path: wide_nul(image_path),
        command_line: wide_nul(cmd_line),
        current_dir: Vec::new(),
        dll_path: Vec::new(),
        window_title: Vec::new(),
        desktop_info: Vec::new(),
        shell_info: Vec::new(),
        runtime_data: Vec::new(),
        environment: Vec::new(),
        std_input: core::ptr::null_mut(),
        std_output: core::ptr::null_mut(),
        std_error: core::ptr::null_mut(),
        console_handle: core::ptr::null_mut(),
        console_flags: 0,
        window_flags: 0,
        show_window_flags: 0,
    };
    // SAFETY: per the contract.
    let (proc_ref, _) = unsafe {
        create_process_with_params(image_path, Some(&params), parent, inherit_handles, 0)
    }?;
    Ok(proc_ref)
}

/// Create a user-mode process with optional caller-captured
/// `RTL_USER_PROCESS_PARAMETERS` and initial `session_id`, using `KernelMode`
/// when opening the executable image.
///
/// # Safety
/// `parent` is a live `EPROCESS`.
pub unsafe fn create_process_with_params(
    image_path: &str,
    caller_params: Option<&super::create::CapturedParams>,
    parent: *mut super::process::Process,
    inherit_handles: bool,
    session_id: u32,
) -> Result<(ObRef<super::process::Process>, u64), NTSTATUS> {
    // SAFETY: per the contract.
    unsafe {
        create_process_with_params_as(
            image_path,
            caller_params,
            parent,
            inherit_handles,
            session_id,
            nk_ntabi::io::KERNEL_MODE,
            None,
            None,
        )
    }
}

/// Create a user-mode process with optional caller-captured
/// `RTL_USER_PROCESS_PARAMETERS`, initial `session_id`, explicit
/// `requestor_mode` for executable file access checks (`SEC-7`), and optional
/// `explicit_token` (installed BEFORE `publish_cid` so `EPROCESS.Token` is
/// immutable once visible), returning `(process_ref, params_va)`.
///
/// # Safety
/// `parent` is a live `EPROCESS`.
#[allow(clippy::too_many_arguments)]
pub unsafe fn create_process_with_params_as(
    image_path: &str,
    caller_params: Option<&super::create::CapturedParams>,
    parent: *mut super::process::Process,
    inherit_handles: bool,
    session_id: u32,
    requestor_mode: i8,
    explicit_token: Option<ObRef>,
    explicit_sd: Option<&[u8]>,
) -> Result<(ObRef<super::process::Process>, u64), NTSTATUS> {
    sysdll::ensure_loaded()?;
    let exe_bytes = crate::io::file::read_file_bytes_as(image_path, requestor_mode)?;
    let entry_rva = nk_pe::Pe::parse(&exe_bytes)
        .map_err(|_| STATUS_INVALID_IMAGE_FORMAT)?
        .headers()
        .entry_rva;
    let image_path_w: Vec<u16> = image_path.encode_utf16().collect();
    let exe_sec = mm::view::create_image_section_from_bytes(&image_path_w, &exe_bytes)?;
    // SAFETY: `exe_sec` is a live `SEC_IMAGE` section.
    let image_info =
        unsafe { mm::view::image_info(exe_sec.as_ptr()) }.ok_or(STATUS_INVALID_IMAGE_FORMAT)?;

    let short_name = leaf_ascii_name(image_path);
    let short_len = short_name
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(short_name.len());
    // SAFETY: `parent` is a live `EPROCESS` per the contract.
    let proc_ref = unsafe {
        super::process::create_minimal_unpublished(
            &short_name[..short_len],
            parent,
            inherit_handles,
            explicit_sd,
        )
    }?;
    let proc_body = proc_ref.as_ptr();

    // Install any explicit primary token BEFORE `set_process_session` and
    // `publish_cid` so `EPROCESS.Token` is immutable once globally visible.
    if let Some(tok) = explicit_token {
        // SAFETY: `proc_body` is unpublished and exclusively owned here.
        unsafe { super::process::replace_primary_token(proc_body, tok) };
    }

    // Assign the process to its session (`EPROCESS.Session`, per-session PDPT
    // in PML4 slot 498, and primary token session ID).
    // SAFETY: `proc_body` is a live `EPROCESS`.
    let st = unsafe { super::session::set_process_session(proc_body, session_id) };
    if !nt_success(st) {
        return Err(st);
    }

    // SAFETY: `proc_body` is a live non-System `EPROCESS`.
    let space = unsafe { super::process::address_space(proc_body) }.ok_or(STATUS_UNSUCCESSFUL)?;
    // SAFETY: `exe_sec` is a live `SEC_IMAGE` section.
    let (image_base, _, _) = unsafe {
        mm::view::map_view_in_space(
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
    // SAFETY: `proc_body` is a live non-System `EPROCESS`.
    let mapped_sysdll = unsafe { sysdll::map_into_process(proc_body) }?;

    // Kernel-spawned initial boot user processes (Windows' `smss.exe`, or
    // standalone user-mode selftest binaries run before `smss.exe`) run as
    // Protected Process Light (`IsProtectedProcess | IsProtectedProcessLight`)
    // so `ntdll!LdrpInitializeProcess` tolerates `\KnownDlls` not existing yet
    // — `smss.exe` itself creates `\KnownDlls` during initialization.
    let peb_bit_field = if core::ptr::eq(parent, super::process::system()) {
        0x42
    } else {
        0
    };

    // Allocate & populate PEB + RTL_USER_PROCESS_PARAMETERS inside `proc_body`.
    let (peb_va, params_va) = super::process::with_attached_process(&proc_ref, || {
        // SAFETY: attached to `proc_ref`'s live address space.
        unsafe {
            create_peb_in_attached(
                image_base,
                &image_info,
                &mapped_sysdll,
                image_path,
                image_path,
                caller_params,
                session_id,
                peb_bit_field,
            )
        }
    })?;

    // Record `EPROCESS` user fields and `UserProcessState`.
    let cookie = crate::ex::entropy::random_u32() | 1;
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
    // SAFETY: `proc_body` is newly created and `INHERITED_FROM_UNIQUE_PROCESS_ID`
    // was written by `process::create_user_process`.
    let parent_pid = unsafe {
        proc_body
            .cast::<u8>()
            .add(proc_layout::INHERITED_FROM_UNIQUE_PROCESS_ID)
            .cast::<u64>()
            .read()
    };
    let state = Box::new(UserProcessState {
        sysdll: mapped_sysdll,
        peb_va,
        image_base,
        entry_va: image_base.wrapping_add(u64::from(entry_rva)),
        image_info,
        image_path: image_path_w,
        cmd_line: cmd_w,
        active_threads: AtomicU32::new(0),
        terminated: AtomicBool::new(false),
        exit_finalized: AtomicBool::new(false),
        thread_gate: AtomicU32::new(0),
        cookie,
        default_hard_error_mode: AtomicU32::new(0),
        priority_class: AtomicU16::new(2u16 << 8), // Foreground=0, PriorityClass=NORMAL(2)
        break_on_termination: AtomicU32::new(0),
        execute_flags: AtomicU32::new(0x0A),
        console_host_process: AtomicU64::new(parent_pid),
        raise_on_invalid_handle_close: AtomicU32::new(0),
        mitigation_policies: [const { AtomicU64::new(0) }; MAX_MITIGATION_POLICIES],
    });
    // Transfer the `exe_sec` reference into `EPROCESS.SectionObject` (dropped in `process::deleted`).
    let sec_ptr = exe_sec.into_typed_raw().cast::<u8>();
    // SAFETY: `proc_body` is newly created and exclusively owned here.
    unsafe {
        let proc_raw = proc_body.cast::<u8>();
        proc_raw.add(proc_layout::PEB).cast::<u64>().write(peb_va);
        proc_raw
            .add(proc_layout::SECTION_BASE_ADDRESS)
            .cast::<u64>()
            .write(image_base);
        proc_raw
            .add(proc_layout::SECTION_OBJECT)
            .cast::<*mut u8>()
            .write(sec_ptr);
        super::process::set_user_state(proc_body, state);
        // Publish into `PspCidTable` only after all process fields (`Session`,
        // `PEB`, `SectionObject`, `UserProcessState`) are initialized.
        super::process::publish_cid(proc_body);
    }

    // Dispatch process-creation notify routines (`cng.sys`, etc.).
    // SAFETY: `proc_body` and `parent` are live processes.
    let (pid, parent_pid) = unsafe {
        (
            super::process::PsGetProcessId(proc_body).addr() as u64,
            super::process::PsGetProcessId(parent).addr() as u64,
        )
    };
    // SAFETY: `state` lives inside `proc_ref` for the duration of the notify
    // dispatch below; `unicode_string_clamped` computes byte lengths from the
    // stored UTF-16 slices rather than UTF-8 byte counts.
    let (mut img_us, mut cmd_us) = unsafe {
        match super::process::user_state(proc_body) {
            Some(s) => (
                nk_rtl::counted::unicode_string_clamped(&s.image_path),
                nk_rtl::counted::unicode_string_clamped(&s.cmd_line),
            ),
            None => (
                nk_rtl::counted::unicode_string_clamped(&[]),
                nk_rtl::counted::unicode_string_clamped(&[]),
            ),
        }
    };
    let mut notify_info = PS_CREATE_NOTIFY_INFO {
        Size: size_of::<PS_CREATE_NOTIFY_INFO>(),
        Flags: 0,
        _pad0: 0,
        ParentProcessId: core::ptr::with_exposed_provenance_mut(parent_pid as usize),
        CreatingThreadId: CLIENT_ID {
            UniqueProcess: super::process::PsGetCurrentProcessId(),
            UniqueThread: super::process::PsGetCurrentThreadId(),
        },
        FileObject: core::ptr::null_mut(),
        ImageFileName: &raw mut img_us,
        CommandLine: &raw mut cmd_us,
        CreationStatus: STATUS_SUCCESS,
        _pad1: 0,
    };
    // SAFETY: `proc_body` and `notify_info` are valid for the call.
    let notify_st = unsafe {
        super::notify::dispatch_process(proc_body, parent_pid, pid, Some(&mut notify_info))
    };
    if !nt_success(notify_st) {
        return Err(notify_st);
    }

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

fn user_thread_trampoline(arg: usize) {
    // SAFETY: boxed by `create_thread` and leaked exclusively to this thread.
    let start = *unsafe { Box::from_raw(arg as *mut UserThreadStart) };
    let me = thread::current();
    // If terminated before ever entering Ring 3 (e.g. `CREATE_SUSPENDED` thread
    // killed by `NtTerminateProcess`), exit cleanly after freeing `start`.
    // SAFETY: `me` is the running thread.
    if unsafe { thread::is_terminating(me) } {
        // SAFETY: as above.
        let st = unsafe { thread::exit_status(me) };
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
///
/// # Safety
/// `process` is a live user `EPROCESS` created by [`create_process`].
#[allow(clippy::too_many_arguments)]
pub unsafe fn create_thread(
    process: *mut super::process::Process,
    start_address: u64,
    start_param: u64,
    stack_reserve: u64,
    stack_commit: u64,
    initial_thread: bool,
    suspended: bool,
    explicit_sd: Option<&[u8]>,
) -> Result<ObRef<thread::Thread>, NTSTATUS> {
    // SAFETY: per the contract.
    let state = unsafe { super::process::user_state(process) }.ok_or(STATUS_INVALID_PARAMETER)?;
    let _create_gate =
        ThreadCreateGate::enter(&state.thread_gate).ok_or(STATUS_PROCESS_IS_TERMINATING)?;
    if state.terminated.load(Ordering::Acquire) {
        return Err(STATUS_PROCESS_IS_TERMINATING);
    }
    let sysdll = state.sysdll;
    let peb_va = state.peb_va;
    const MAX_STACK_RESERVE: u64 = 1024 * 1024 * 1024; // 1 GiB
    let reserve = stack_reserve
        .max(MIN_STACK_RESERVE)
        .checked_next_multiple_of(ALLOC_GRANULARITY)
        .filter(|&r| r <= MAX_STACK_RESERVE)
        .ok_or(STATUS_INVALID_PARAMETER)?;
    let commit = stack_commit
        .max(MIN_STACK_COMMIT)
        .min(reserve - 2 * PAGE_SIZE as u64)
        .checked_next_multiple_of(PAGE_SIZE as u64)
        .ok_or(STATUS_INVALID_PARAMETER)?;

    // Create the kernel thread first (unstarted) so we know its TID for `TEB.ClientId`.
    let start_box = Box::into_raw(Box::new(UserThreadStart {
        teb_va: 0,
        ldr_init_rip: sysdll.ldr_initialize_thunk,
        init_rsp: 0,
        ctx_va: 0,
        ntdll_base: sysdll.ntdll_base,
    }));
    let Ok(th) = thread::create_unstarted_unpublished(
        user_thread_trampoline,
        start_box.addr(),
        thread::NORMAL_PRIORITY,
        thread::ANYWHERE,
    ) else {
        // SAFETY: thread creation failed, so `start_box` is still ours.
        drop(unsafe { Box::from_raw(start_box) });
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    };
    // SAFETY: `th` is unstarted and unpublished; install any caller-supplied SD
    // before `publish_cid` and create-notify dispatch so the thread is never
    // globally visible with a less-restrictive default SD.
    let (pid, tid) = unsafe {
        if let Some(sd_bytes) = explicit_sd
            && !crate::ob::security::set(th.cast(), sd_bytes)
        {
            thread::discard(th);
            object::dereference(th.cast());
            drop(Box::from_raw(start_box));
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        thread::assign_process(th, process);
        let cid = thread::object_field::<[u64; 2]>(th, thread_layout::CID).read();
        (cid[0], cid[1])
    };

    // Attach to `process` to allocate user stack + guard + TEB + initial CONTEXT.
    // SAFETY: `process` is live.
    let setup: Result<(u64, u64, u64), NTSTATUS> = unsafe {
        super::process::with_attached_process_ptr(process, || {
            let mut stack_alloc_va: Option<u64> = None;
            let mut teb_alloc_va: Option<u64> = None;
            let r = (|| -> Result<(u64, u64, u64), NTSTATUS> {
                // 1. Reserve full stack region.
                let mut stack_base_ptr: *mut c_void = core::ptr::null_mut();
                let mut res_sz = reserve as usize;
                let st = crate::svc::zw::ZwAllocateVirtualMemory(
                    nk_ntabi::ob::Handle::CURRENT_PROCESS,
                    &raw mut stack_base_ptr,
                    0,
                    &raw mut res_sz,
                    MEM_RESERVE,
                    PAGE_READWRITE,
                );
                if st != STATUS_SUCCESS {
                    return Err(st);
                }
                let stack_reserve_lo = stack_base_ptr.addr() as u64;
                stack_alloc_va = Some(stack_reserve_lo);
                let stack_top = stack_reserve_lo + res_sz as u64;
                let commit_lo = stack_top - commit;
                let guard_va = commit_lo - PAGE_SIZE as u64;

                // 2. Commit top `commit` bytes RW.
                let mut commit_ptr =
                    core::ptr::with_exposed_provenance_mut::<c_void>(commit_lo as usize);
                let mut commit_sz = commit as usize;
                let st = crate::svc::zw::ZwAllocateVirtualMemory(
                    nk_ntabi::ob::Handle::CURRENT_PROCESS,
                    &raw mut commit_ptr,
                    0,
                    &raw mut commit_sz,
                    MEM_COMMIT,
                    PAGE_READWRITE,
                );
                if st != STATUS_SUCCESS {
                    return Err(st);
                }

                // 3. Commit 1 guard page directly below `commit_lo`.
                let mut guard_ptr =
                    core::ptr::with_exposed_provenance_mut::<c_void>(guard_va as usize);
                let mut guard_sz = PAGE_SIZE;
                let st = crate::svc::zw::ZwAllocateVirtualMemory(
                    nk_ntabi::ob::Handle::CURRENT_PROCESS,
                    &raw mut guard_ptr,
                    0,
                    &raw mut guard_sz,
                    MEM_COMMIT,
                    PAGE_READWRITE | PAGE_GUARD,
                );
                if st != STATUS_SUCCESS {
                    return Err(st);
                }

                // 4. Allocate 2-page TEB (6200 bytes -> 8 KiB).
                let teb_va = alloc_in_attached(2 * PAGE_SIZE, PAGE_READWRITE)?;
                teb_alloc_va = Some(teb_va);
                let mut teb: TEB = core::mem::zeroed();
                teb.NtTib.ExceptionList = core::ptr::null_mut();
                teb.NtTib.StackBase = core::ptr::with_exposed_provenance_mut(stack_top as usize);
                teb.NtTib.StackLimit = core::ptr::with_exposed_provenance_mut(commit_lo as usize);
                teb.NtTib.SelfPtr = core::ptr::with_exposed_provenance_mut(teb_va as usize);
                let cid = CLIENT_ID {
                    UniqueProcess: core::ptr::with_exposed_provenance_mut(pid as usize),
                    UniqueThread: core::ptr::with_exposed_provenance_mut(tid as usize),
                };
                teb.ClientId = cid;
                teb.RealClientId = cid;
                teb.ProcessEnvironmentBlock =
                    core::ptr::with_exposed_provenance_mut(peb_va as usize);
                teb.CurrentLocale = 0x0409; // en-US
                let act_va = teb_va + core::mem::offset_of!(TEB, ActivationStack) as u64;
                let flc_va = act_va
                    + core::mem::offset_of!(
                        nk_ntabi::user::ACTIVATION_CONTEXT_STACK,
                        FrameListCache
                    ) as u64;
                teb.ActivationStack.FrameListCache = nk_ntabi::ke::LIST_ENTRY {
                    Flink: core::ptr::with_exposed_provenance_mut(flc_va as usize),
                    Blink: core::ptr::with_exposed_provenance_mut(flc_va as usize),
                };
                // `ACTIVATION_CONTEXT_STACK_FLAG_STATIC` (2): embedded inside TEB,
                // so `RtlFreeActivationContextStack` must not pass it to `RtlFreeHeap`.
                teb.ActivationStack.Flags = 2;
                teb.ActivationStack.NextCookieSequenceNumber = 1;
                teb.ActivationContextStackPointer =
                    core::ptr::with_exposed_provenance_mut(act_va as usize);
                let static_buf_va = teb_va + core::mem::offset_of!(TEB, StaticUnicodeBuffer) as u64;
                teb.StaticUnicodeString = UNICODE_STRING {
                    Length: 0,
                    MaximumLength: 522,
                    Buffer: core::ptr::with_exposed_provenance_mut(static_buf_va as usize),
                };
                teb.DeallocationStack =
                    core::ptr::with_exposed_provenance_mut(stack_reserve_lo as usize);
                if initial_thread {
                    teb.SameTebFlags = TEB_SAME_INITIAL_THREAD;
                }
                mm::user::copy(
                    core::ptr::with_exposed_provenance_mut(teb_va as usize),
                    (&raw const teb).cast::<u8>(),
                    size_of::<TEB>(),
                )
                .map_err(|_| STATUS_ACCESS_VIOLATION)?;

                // 5. Place initial `CONTEXT` on the user stack for `LdrInitializeThunk`
                //    to resume via `NtContinue(ctx_va, TRUE)` -> `RtlUserThreadStart(start, param)`.
                let ctx_va = (stack_top - 0x40 - size_of::<CONTEXT>() as u64) & !0xFu64;
                let target_rsp = stack_top - 0x28; // 16n + 8 at function entry
                let mut ctx: CONTEXT = core::mem::zeroed();
                ctx.ContextFlags = CONTEXT_FULL | CONTEXT_CONTROL | CONTEXT_SEGMENTS;
                ctx.MxCsr = 0x1F80;
                ctx.SegCs = 0x33;
                ctx.SegDs = 0x2B;
                ctx.SegEs = 0x2B;
                ctx.SegFs = 0;
                ctx.SegGs = 0x2B;
                ctx.SegSs = 0x2B;
                ctx.EFlags = 0x202;
                ctx.Rip = sysdll.rtl_user_thread_start;
                ctx.Rsp = target_rsp;
                ctx.Rcx = start_address;
                ctx.Rdx = start_param;
                ctx.FltSave.ControlWord = 0x027F;
                ctx.FltSave.MxCsr = 0x1F80;
                ctx.FltSave.MxCsr_Mask = 0xFFFF;
                mm::user::copy(
                    core::ptr::with_exposed_provenance_mut(ctx_va as usize),
                    (&raw const ctx).cast::<u8>(),
                    size_of::<CONTEXT>(),
                )
                .map_err(|_| STATUS_ACCESS_VIOLATION)?;

                // Stack pointer when entering `LdrInitializeThunk(ctx_va, ntdll_base)`:
                // 32 bytes shadow space + 8-byte fake return address slot below `ctx_va`.
                let init_rsp = ((ctx_va - 0x30) & !0xFu64) + 8;
                Ok((teb_va, ctx_va, init_rsp))
            })();
            if r.is_err() {
                if let Some(va) = teb_alloc_va {
                    let mut base = core::ptr::with_exposed_provenance_mut::<c_void>(va as usize);
                    let mut sz = 0usize;
                    let _ = crate::svc::zw::ZwFreeVirtualMemory(
                        nk_ntabi::ob::Handle::CURRENT_PROCESS,
                        &raw mut base,
                        &raw mut sz,
                        nk_mm::protect::MEM_RELEASE,
                    );
                }
                if let Some(va) = stack_alloc_va {
                    let mut base = core::ptr::with_exposed_provenance_mut::<c_void>(va as usize);
                    let mut sz = 0usize;
                    let _ = crate::svc::zw::ZwFreeVirtualMemory(
                        nk_ntabi::ob::Handle::CURRENT_PROCESS,
                        &raw mut base,
                        &raw mut sz,
                        nk_mm::protect::MEM_RELEASE,
                    );
                }
            }
            r
        })
    };

    let (teb_va, ctx_va, init_rsp) = match setup {
        Ok(v) => v,
        Err(st) => {
            // SAFETY: `th` was never started; discard it and free `start_box`.
            unsafe {
                thread::discard(th);
                object::dereference(th.cast());
                drop(Box::from_raw(start_box));
            }
            return Err(st);
        }
    };

    // Reserve our active-thread slot before re-checking process termination
    // (`SeqCst` pairs with `notify_thread_exit`'s `active_threads.fetch_sub(1)`
    // followed by `thread_gate.fetch_or(THREAD_GATE_TERMINATED)`). If the
    // process started terminating while `setup` ran, roll back and fail
    // instead of publishing or starting a thread into a tearing-down process.
    state.active_threads.fetch_add(1, Ordering::SeqCst);
    if (state.thread_gate.load(Ordering::SeqCst) & THREAD_GATE_TERMINATED) != 0
        || state.terminated.load(Ordering::SeqCst)
    {
        state.active_threads.fetch_sub(1, Ordering::SeqCst);
        // SAFETY: `th` was never published or started; discard it and free `start_box`.
        unsafe {
            thread::discard(th);
            object::dereference(th.cast());
            drop(Box::from_raw(start_box));
        }
        return Err(STATUS_PROCESS_IS_TERMINATING);
    }

    // SAFETY: `th` is still unstarted and `process` is live; fill in
    // `start_box`, `KTHREAD.Teb`, start address, `EPROCESS.ActiveThreads`, and
    // publish into `PspCidTable` only after all fields are populated.
    unsafe {
        (*start_box).teb_va = teb_va;
        (*start_box).ctx_va = ctx_va;
        (*start_box).init_rsp = init_rsp;
        thread::set_teb(th, teb_va);
        thread::object_field::<u64>(th, thread_layout::START_ADDRESS).write(start_address);
        let slot = process
            .cast::<u8>()
            .add(proc_layout::ACTIVE_THREADS)
            .cast::<AtomicU32>();
        (*slot).fetch_add(1, Ordering::AcqRel);
        thread::publish_cid(th);
    }

    super::notify::dispatch_thread(pid, tid, true);

    // SAFETY: `th` has one caller reference from `create_unstarted`; wrap in `ObRef<Thread>`.
    let th_ref = unsafe { ObRef::adopt_typed(th) };
    if suspended {
        // SAFETY: `th` is unstarted.
        unsafe { thread::mark_suspended(th) };
    } else {
        // SAFETY: `th` is fully initialized and unstarted.
        unsafe { thread::begin(th) };
    }
    Ok(th_ref)
}

/// Terminate all live threads belonging to `proc_ptr` OTHER than the calling
/// thread and wait for them to exit. Returns `true` if every sibling thread
/// exited within the wait timeout, or `false` if any sibling is still running
/// (e.g. blocked inside a kernel driver).
///
/// # Safety
/// `proc_ptr` is a live non-System `EPROCESS`.
pub unsafe fn terminate_other_threads(
    proc_ptr: *mut super::process::Process,
    exit_status: NTSTATUS,
) -> bool {
    if proc_ptr.is_null() || proc_ptr == super::process::system() {
        return true;
    }
    // SAFETY: per the contract.
    let pid = unsafe {
        proc_ptr
            .cast::<u8>()
            .add(proc_layout::UNIQUE_PROCESS_ID)
            .cast::<u64>()
            .read()
    };
    let me = thread::current();
    let threads = super::cid::snapshot_process_threads(pid);
    for th_ref in &threads {
        let th = th_ref.as_ptr();
        if th != me {
            // SAFETY: `th_ref` keeps `th` alive and `th != me`.
            unsafe { thread::request_terminate(th, exit_status) };
        }
    }
    // Wait for each sibling thread to finish exiting (bounded safety timeout).
    let timeout: i64 = -50_000_000; // 5 seconds relative
    let mut all_exited = true;
    for th_ref in &threads {
        let th = th_ref.as_ptr();
        if th != me {
            // SAFETY: `th_ref` keeps `th` alive and `th` is a dispatcher object.
            let st = unsafe {
                crate::ke::wait::KeWaitForSingleObject(th.cast(), 0, 0, 0, &raw const timeout)
            };
            if st != STATUS_SUCCESS {
                all_exited = false;
            }
        }
    }
    all_exited
}

/// Run final process-exit teardown once every thread of `proc_ptr` has exited
/// (in the last exiting thread's context, or in the terminator's context for
/// processes with zero threads).
///
/// # Safety
/// `proc_ptr` is a live non-System `EPROCESS` with no remaining active user
/// threads.
unsafe fn finalize_process_exit(proc_ptr: *mut super::process::Process) {
    let proc_raw = proc_ptr.cast::<u8>();
    // SAFETY: `proc_ptr` is live and has no remaining active user threads.
    unsafe {
        if let Some(state) = super::process::user_state(proc_ptr) {
            if state.exit_finalized.swap(true, Ordering::AcqRel) {
                return;
            }
            // Wait for any in-flight `create_thread` calls that entered before
            // `THREAD_GATE_TERMINATED` was published.
            while (state.thread_gate.load(Ordering::Acquire) & !THREAD_GATE_TERMINATED) != 0 {
                thread::yield_now();
            }
        }
        // Drain any active `PsAcquireProcessExitSynchronization` holders before
        // closing handles and tearing down user virtual mappings.
        super::process::wait_exit_rundown(proc_ptr);
        // Close user handles while `W32PROCESS` and user mappings are still
        // intact so `DesktopCloseProcedure` / `WindowStationCloseProcedure`
        // observe a valid Win32 process state.
        crate::ob::handle::close_all_handles(proc_ptr);
        // Run Win32 process teardown after every thread has finished
        // `win32::on_thread_exit` and before `clean_user_mappings` removes the
        // user address space.
        super::win32::on_process_exit(proc_ptr);
        if let Some(space) = super::process::address_space(proc_ptr) {
            space.clean_user_mappings();
        }
        // Release `EPROCESS.SectionObject` at exit time so the executable image
        // file is unpinned immediately even while a parent still holds a handle
        // to the terminated process.
        let sec_slot = proc_raw
            .add(proc_layout::SECTION_OBJECT)
            .cast::<core::sync::atomic::AtomicPtr<u8>>();
        let sec = (*sec_slot).swap(core::ptr::null_mut(), Ordering::AcqRel);
        if !sec.is_null() {
            object::dereference(sec);
        }
        let pid = proc_raw
            .add(proc_layout::UNIQUE_PROCESS_ID)
            .cast::<u64>()
            .read();
        let parent_pid = proc_raw
            .add(proc_layout::INHERITED_FROM_UNIQUE_PROCESS_ID)
            .cast::<u64>()
            .read();
        super::notify::dispatch_process(proc_ptr, parent_pid, pid, None);
        super::job::on_process_exit(proc_ptr);
        crate::ex::wnf::on_process_exit(pid);
        crate::etw::trace::on_process_exit(pid);
        let header = proc_ptr.cast::<nk_ntabi::ke::DISPATCHER_HEADER>();
        let woken = {
            let _lock = crate::ke::object::ObjectLock::take(header);
            crate::ke::object::signal(header).store(1, Ordering::Release);
            crate::ke::object::satisfy(header)
        };
        woken.ready();
    }
}

/// Mark `proc_ptr` terminated with `exit_status`, close its thread-creation
/// gate, and request termination of all sibling threads. Final teardown
/// (handle-table close, Win32 process exit, mapping teardown, exit notify
/// callbacks, job/WNF/ETW hooks, and `EPROCESS` signaling) runs in the last
/// exiting thread's context inside [`notify_thread_exit`], or directly here if
/// `proc_ptr` has zero threads.
///
/// # Safety
/// `proc_ptr` is a live non-System `EPROCESS`.
pub unsafe fn mark_process_terminated(
    proc_ptr: *mut super::process::Process,
    exit_status: NTSTATUS,
) {
    if proc_ptr.is_null() || proc_ptr == super::process::system() {
        return;
    }
    let proc_raw = proc_ptr.cast::<u8>();
    // SAFETY: `proc_ptr` is live.
    let first_to_terminate = unsafe {
        let st_ptr = proc_raw.add(proc_layout::EXIT_STATUS).cast::<AtomicU32>();
        let was_pending = (*st_ptr)
            .compare_exchange(
                STATUS_PENDING as u32,
                exit_status as u32,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok();
        if let Some(state) = super::process::user_state(proc_ptr) {
            state
                .thread_gate
                .fetch_or(THREAD_GATE_TERMINATED, Ordering::AcqRel);
            !state.terminated.swap(true, Ordering::AcqRel)
        } else {
            was_pending
        }
    };
    if !first_to_terminate {
        return;
    }
    // Wait for any in-flight `create_thread` calls that entered before
    // `THREAD_GATE_TERMINATED` was set so every thread belonging to `proc_ptr`
    // is either rolled back or published in `PspCidTable` before we enumerate
    // and terminate siblings.
    // SAFETY: `proc_ptr` is live.
    if let Some(state) = unsafe { super::process::user_state(proc_ptr) } {
        while (state.thread_gate.load(Ordering::Acquire) & !THREAD_GATE_TERMINATED) != 0 {
            thread::yield_now();
        }
    }
    // Terminate sibling threads and wait for them to finish exiting. When
    // `proc_ptr` has live threads, the last exiting thread runs
    // `finalize_process_exit` in `proc_ptr`'s own context inside
    // `notify_thread_exit`. If a sibling failed to exit within the wait
    // timeout, mark the address space terminating and let that thread run
    // final teardown when it eventually exits (or `process::deleted` at final
    // dereference). For zero-thread processes (e.g. suspended/minimal
    // processes killed before starting any thread), finalize here.
    // SAFETY: `proc_ptr` is live.
    unsafe {
        let all_exited = terminate_other_threads(proc_ptr, exit_status);
        let no_live_threads = all_exited
            && super::process::user_state(proc_ptr)
                .is_none_or(|s| s.active_threads.load(Ordering::Acquire) == 0);
        if no_live_threads {
            finalize_process_exit(proc_ptr);
        } else if !all_exited && let Some(space) = super::process::address_space(proc_ptr) {
            space.mark_terminating();
        }
    }
}

/// Mark the calling user thread's owning process terminated with `exit_status`
/// and request clean termination of the calling thread at the syscall or trap
/// boundary (unwinding any active `KeUserModeCallback` frames first, `ARCH-7`).
pub fn request_terminate_current_process(exit_status: NTSTATUS) {
    let me = thread::current();
    // SAFETY: `me` is the running thread.
    let proc_ptr = unsafe {
        thread::request_terminate(me, exit_status);
        super::process::PsGetThreadProcess(me)
    };
    if crate::kd::trace_miss() && !proc_ptr.is_null() {
        let proc_raw = proc_ptr.cast::<u8>();
        // SAFETY: `proc_ptr` is kept alive by `me`.
        let pid = unsafe {
            proc_raw
                .add(nk_ntabi::process::UNIQUE_PROCESS_ID)
                .cast::<u64>()
                .read()
        };
        let mut name_buf = [0u8; 16];
        // SAFETY: `proc_ptr` is a live `EPROCESS` with `IMAGE_FILE_NAME` (15 bytes).
        unsafe {
            core::ptr::copy_nonoverlapping(
                proc_raw.add(nk_ntabi::process::IMAGE_FILE_NAME),
                name_buf.as_mut_ptr(),
                15,
            );
        }
        let end = name_buf.iter().position(|&b| b == 0).unwrap_or(15);
        let img = core::str::from_utf8(&name_buf[..end]).unwrap_or("?");
        kprintln!(
            "ps-exit: pid={pid} image=\"{img}\" status={:#x}",
            exit_status as u32
        );
    }
    // SAFETY: `proc_ptr` is kept alive by `me`.
    unsafe { mark_process_terminated(proc_ptr, exit_status) };
}

/// Called when a user-mode thread is terminating: decrements its owning
/// process's active thread count, dispatches thread-exit notify, and signals
/// the `EPROCESS` dispatcher object if it was the last thread.
pub fn notify_thread_exit(exit_status: NTSTATUS) {
    let me = thread::current();
    // SAFETY: `me` is the running thread.
    let (proc_ptr, pid, tid) = unsafe {
        let p = super::process::PsGetThreadProcess(me);
        let cid = thread::object_field::<[u64; 2]>(me, thread_layout::CID).read();
        (p, cid[0], cid[1])
    };
    if proc_ptr.is_null() || proc_ptr == super::process::system() {
        return;
    }
    // SAFETY: `me` is the exiting running thread.
    unsafe {
        crate::ex::tp::on_thread_exit(me);
        super::win32::on_thread_exit(me);
    }
    crate::alpc::notify_thread_terminated(me.addr());
    super::notify::dispatch_thread(pid, tid, false);
    // SAFETY: `proc_ptr` is kept alive by `me`'s process reference.
    let Some(state) = (unsafe { super::process::user_state(proc_ptr) }) else {
        return;
    };
    let prev = state.active_threads.fetch_sub(1, Ordering::SeqCst);
    // SAFETY: `proc_ptr` is live.
    unsafe {
        let slot = proc_ptr
            .cast::<u8>()
            .add(proc_layout::ACTIVE_THREADS)
            .cast::<AtomicU32>();
        (*slot).fetch_sub(1, Ordering::AcqRel);
    }
    if prev == 1 {
        // Last thread of the process exited: ensure termination flags/status
        // are published (for natural last-thread exit without
        // `NtTerminateProcess`), drain any in-flight `create_thread` calls,
        // terminate any thread that slipped in before `THREAD_GATE_TERMINATED`
        // was visible, and run final process-exit teardown in this thread's
        // context (`PsGetCurrentProcess() == proc_ptr`) only once zero active
        // threads remain.
        // SAFETY: `proc_ptr` is kept alive by `me`'s process reference.
        unsafe {
            let st_ptr = proc_ptr
                .cast::<u8>()
                .add(proc_layout::EXIT_STATUS)
                .cast::<AtomicU32>();
            let _ = (*st_ptr).compare_exchange(
                STATUS_PENDING as u32,
                exit_status as u32,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
            state
                .thread_gate
                .fetch_or(THREAD_GATE_TERMINATED, Ordering::SeqCst);
            state.terminated.store(true, Ordering::SeqCst);
            while (state.thread_gate.load(Ordering::Acquire) & !THREAD_GATE_TERMINATED) != 0 {
                thread::yield_now();
            }
            let mut no_live_threads = state.active_threads.load(Ordering::Acquire) == 0;
            if !no_live_threads {
                let all_exited = terminate_other_threads(proc_ptr, exit_status);
                no_live_threads = all_exited && state.active_threads.load(Ordering::Acquire) == 0;
                if !all_exited && let Some(space) = super::process::address_space(proc_ptr) {
                    space.mark_terminating();
                }
            }
            if no_live_threads {
                finalize_process_exit(proc_ptr);
            }
        }
    }
}

/// Create a Session-0 user process with `ntdll.dll`, `PEB`, and `ApiSetMap`
/// mapped, without starting an initial thread.
pub fn create_suspended_process(
    info: &BootInfo,
    image_path: &str,
    cmd_line: &str,
) -> Result<ObRef<super::process::Process>, NTSTATUS> {
    sysdll::ensure_system_root(info)?;
    // SAFETY: `system()` is always live.
    unsafe { create_process(image_path, cmd_line, super::process::system(), false) }
}

/// Bootstrap the first user-mode process (`image_path`, `cmd_line`) after
/// resolving `\Device\BootDevice` and `\SystemRoot` from `info`.
/// Returns `(process_ref, initial_thread_ref)`.
pub fn start_first(
    info: &BootInfo,
    image_path: &str,
    cmd_line: &str,
) -> Result<(ObRef<super::process::Process>, ObRef<thread::Thread>), NTSTATUS> {
    sysdll::ensure_system_root(info)?;
    // SAFETY: `system()` is always live.
    let proc_ref =
        unsafe { create_process(image_path, cmd_line, super::process::system(), false) }?;
    // SAFETY: `proc_ref` is a live user process created above.
    let (entry, peb_va, stack_reserve, stack_commit) = unsafe {
        let s = super::process::user_state(proc_ref.as_ptr()).ok_or(STATUS_UNSUCCESSFUL)?;
        (
            s.entry_va,
            s.peb_va,
            s.image_info.MaximumStackSize,
            s.image_info.CommittedStackSize,
        )
    };
    // SAFETY: `proc_ref` is live.
    let th_ref = unsafe {
        create_thread(
            proc_ref.as_ptr(),
            entry,
            peb_va,
            stack_reserve,
            stack_commit,
            true,
            false,
            None,
        )
    }?;
    Ok((proc_ref, th_ref))
}

/// Write `session_id` into `proc_ptr`'s user-mode `PEB.SessionId` (if it has one).
///
/// # Safety
/// `proc_ptr` must be a live `EPROCESS`.
pub unsafe fn update_peb_session_id(proc_ptr: *mut super::process::Process, session_id: u32) {
    // SAFETY: per the contract.
    let Some(peb_va) = unsafe { super::process::user_state(proc_ptr) }.map(|s| s.peb_va) else {
        return;
    };
    if peb_va == 0 {
        return;
    }
    // SAFETY: `proc_ptr` is a live `EPROCESS`.
    unsafe {
        super::process::with_attached_process_ptr(proc_ptr, || {
            let field_va = peb_va + core::mem::offset_of!(PEB, SessionId) as u64;
            let bytes = session_id.to_le_bytes();
            let _ = crate::mm::user::copy(field_va as *mut u8, bytes.as_ptr(), bytes.len());
        });
    }
}
