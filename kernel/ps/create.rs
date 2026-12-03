//! `NtCreateUserProcess` (slot 200, 11 args / 7 stack): create a new user-mode
//! process and its initial thread from a PE32+ executable path, caller-supplied
//! `RTL_USER_PROCESS_PARAMETERS`, `PS_CREATE_INFO`, and `PS_ATTRIBUTE_LIST`.

#![allow(non_snake_case)]

use super::{job, process, session, user};
use crate::ob::handle;
use crate::ob::object::ObRef;
use crate::svc::capture;
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::size_of;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::ob::{OBJ_INHERIT, OBJECT_ATTRIBUTES};
use nk_ntabi::status::*;
use nk_ntabi::user::{CLIENT_ID, RTL_USER_PROCESS_PARAMETERS};
use nk_ob::handles::Attributes;

const PROCESS_CREATE_FLAGS_INHERIT_HANDLES: u32 = 0x0000_0004;
/// Windows `PROCESS_CREATE_FLAGS_CREATE_SESSION` (`ntdll!RtlCreateUserProcessEx`
/// maps `RTL_USER_PROCESS_PARAMETERS.Flags & 0x40000` (`RTL_USER_PROC_SESSION_LEADER`)
/// to `ProcessFlags |= 0x80` when `smss.exe` spawns a session leader).
const PROCESS_CREATE_FLAGS_CREATE_SESSION: u32 = 0x0000_0080;
const THREAD_CREATE_FLAGS_CREATE_SUSPENDED: u32 = 0x0000_0001;
const RTL_USER_PROC_PARAMS_NORMALIZED: u32 = 0x0000_0001;

const PROCESS_CREATE_PROCESS: u32 = 0x0080;
const PROCESS_ALL_ACCESS: u32 = 0x001F_FFFF;
const THREAD_ALL_ACCESS: u32 = 0x001F_FFFF;
const TOKEN_ASSIGN_PRIMARY: u32 = 0x0001;
const JOB_OBJECT_ASSIGN_PROCESS: u32 = 0x0001;
const STATUS_BAD_TOKEN_TYPE: NTSTATUS = 0xC000_00A8u32 as i32;

// `PS_CREATE_STATE`.
const PS_CREATE_SUCCESS: u32 = 6;

// `PS_ATTRIBUTE` numbers (low 16 bits of `Attribute`).
const PS_ATTR_PARENT_PROCESS: usize = 0;
const PS_ATTR_TOKEN: usize = 2;
const PS_ATTR_CLIENT_ID: usize = 3;
const PS_ATTR_TEB_ADDRESS: usize = 4;
const PS_ATTR_IMAGE_NAME: usize = 5;
const PS_ATTR_IMAGE_INFO: usize = 6;
const PS_ATTR_HANDLE_LIST: usize = 11;
const PS_ATTR_JOB_LIST: usize = 19;

/// `PS_CREATE_INFO` (88 bytes on 64-bit).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PsCreateInfo {
    pub size: usize,
    pub state: u32,
    pub _pad0: u32,
    pub output_flags: u32,
    pub additional_file_access: u32,
    pub file_handle: *mut c_void,
    pub section_handle: *mut c_void,
    pub user_process_parameters_native: u64,
    pub user_process_parameters_wow64: u32,
    pub current_parameter_flags: u32,
    pub peb_address_native: u64,
    pub peb_address_wow64: u32,
    pub _pad1: u32,
    pub manifest_address: u64,
    pub manifest_size: u32,
    pub _pad2: u32,
}

/// `PS_ATTRIBUTE` (32 bytes on 64-bit).
#[repr(C)]
#[derive(Clone, Copy)]
struct PsAttribute {
    attribute: usize,
    size: usize,
    value: usize,
    return_length: *mut usize,
}

const _: () = {
    assert!(size_of::<PsCreateInfo>() == 88);
    assert!(size_of::<PsAttribute>() == 32);
};

/// Captured `RTL_USER_PROCESS_PARAMETERS` strings and environment from caller.
pub struct CapturedParams {
    pub image_path: Vec<u16>,
    pub command_line: Vec<u16>,
    pub current_dir: Vec<u16>,
    pub dll_path: Vec<u16>,
    pub window_title: Vec<u16>,
    pub desktop_info: Vec<u16>,
    pub shell_info: Vec<u16>,
    pub runtime_data: Vec<u16>,
    pub environment: Vec<u16>,
    pub std_input: *mut c_void,
    pub std_output: *mut c_void,
    pub std_error: *mut c_void,
    pub console_handle: *mut c_void,
    pub console_flags: u32,
    pub window_flags: u32,
    pub show_window_flags: u32,
}

/// Read a UTF-16 `UNICODE_STRING` embedded inside `params` (handling both
/// normalized absolute pointers and denormalized offsets relative to `base`).
///
/// # Safety
/// `base` satisfies `mode`.
unsafe fn read_param_string(
    base: usize,
    normalized: bool,
    us: UNICODE_STRING,
    mode: i8,
) -> Result<Vec<u16>, NTSTATUS> {
    if us.Length == 0 || us.Buffer.is_null() {
        return Ok(Vec::new());
    }
    let ptr_addr = if normalized {
        us.Buffer.addr()
    } else {
        base.wrapping_add(us.Buffer.addr())
    };
    let units = usize::from(us.Length) / 2;
    if units > 32768 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    // SAFETY: per the contract.
    let raw = unsafe {
        capture::capture_bytes(
            core::ptr::with_exposed_provenance::<u8>(ptr_addr),
            units * 2,
            mode,
        )
    }?;
    let mut out = crate::rt::try_vec_with_capacity::<u16>(units + 1)?;
    for c in raw.as_chunks::<2>().0 {
        out.push(u16::from_le_bytes(*c));
    }
    out.push(0);
    Ok(out)
}

/// Capture caller's `RTL_USER_PROCESS_PARAMETERS` including strings and environment.
///
/// # Safety
/// `params_ptr` satisfies `mode`.
unsafe fn capture_process_params(
    params_ptr: *const c_void,
    mode: i8,
) -> Result<Option<CapturedParams>, NTSTATUS> {
    if params_ptr.is_null() {
        return Ok(None);
    }
    // SAFETY: per the contract.
    let pp = unsafe { capture::read(params_ptr.cast::<RTL_USER_PROCESS_PARAMETERS>(), mode) }?;
    let base = params_ptr.addr();
    let normalized = (pp.Flags & RTL_USER_PROC_PARAMS_NORMALIZED) != 0;

    // SAFETY: per the contract.
    let image_path = unsafe { read_param_string(base, normalized, pp.ImagePathName, mode) }?;
    // SAFETY: per the contract.
    let command_line = unsafe { read_param_string(base, normalized, pp.CommandLine, mode) }?;
    // SAFETY: per the contract.
    let current_dir =
        unsafe { read_param_string(base, normalized, pp.CurrentDirectory.DosPath, mode) }?;
    // SAFETY: per the contract.
    let dll_path = unsafe { read_param_string(base, normalized, pp.DllPath, mode) }?;
    // SAFETY: per the contract.
    let window_title = unsafe { read_param_string(base, normalized, pp.WindowTitle, mode) }?;
    // SAFETY: per the contract.
    let desktop_info = unsafe { read_param_string(base, normalized, pp.DesktopInfo, mode) }?;
    // SAFETY: per the contract.
    let shell_info = unsafe { read_param_string(base, normalized, pp.ShellInfo, mode) }?;
    // SAFETY: per the contract.
    let runtime_data = unsafe { read_param_string(base, normalized, pp.RuntimeData, mode) }?;

    // Capture environment block (double-NUL-terminated UTF-16).
    let mut environment = Vec::new();
    if !pp.Environment.is_null() {
        let env_addr = if normalized || pp.Environment.addr() > 0x10000 {
            pp.Environment.addr()
        } else {
            base.wrapping_add(pp.Environment.addr())
        };
        let env_ptr = core::ptr::with_exposed_provenance::<u16>(env_addr);
        if pp.EnvironmentSize > 0 && pp.EnvironmentSize <= 256 * 1024 {
            let bytes_len = pp.EnvironmentSize & !1;
            // SAFETY: per the contract.
            let raw = unsafe { capture::capture_bytes(env_ptr.cast::<u8>(), bytes_len, mode) }?;
            environment.reserve(bytes_len / 2 + 2);
            for c in raw.as_chunks::<2>().0 {
                environment.push(u16::from_le_bytes(*c));
            }
        } else {
            // Scan until double-NUL (up to 64 KiB).
            let mut prev_nul = false;
            for i in 0..32768usize {
                let Some(ch_addr) = env_addr.checked_add(i * size_of::<u16>()) else {
                    return Err(STATUS_ACCESS_VIOLATION);
                };
                // SAFETY: `capture::read` probes user addresses.
                let ch = unsafe {
                    capture::read(core::ptr::with_exposed_provenance::<u16>(ch_addr), mode)
                }?;
                environment.push(ch);
                if ch == 0 {
                    if prev_nul || i == 0 {
                        break;
                    }
                    prev_nul = true;
                } else {
                    prev_nul = false;
                }
            }
        }
        // Guarantee double-NUL termination.
        if !environment.ends_with(&[0, 0]) {
            if environment.last() != Some(&0) {
                environment.push(0);
            }
            environment.push(0);
        }
    }

    Ok(Some(CapturedParams {
        image_path,
        command_line,
        current_dir,
        dll_path,
        window_title,
        desktop_info,
        shell_info,
        runtime_data,
        environment,
        std_input: pp.StandardInput,
        std_output: pp.StandardOutput,
        std_error: pp.StandardError,
        console_handle: pp.ConsoleHandle,
        console_flags: pp.ConsoleFlags,
        window_flags: pp.WindowFlags,
        show_window_flags: pp.ShowWindowFlags,
    }))
}

/// `PsCaptureUserProcessParameters` (exported by `ntoskrnl.exe` as ordinal `#1`;
/// imported by `condrv.sys`): capture and normalize a caller-supplied
/// `RTL_USER_PROCESS_PARAMETERS` block into a single contiguous kernel pool
/// allocation that the caller frees with `ExFreePoolWithTag(ptr, 0)`.
///
/// # Safety
/// `out_params` must be a writable kernel pointer; `in_params` must point to a
/// readable `RTL_USER_PROCESS_PARAMETERS` in either user or kernel space.
pub unsafe extern "C" fn PsCaptureUserProcessParameters(
    out_params: *mut *mut c_void,
    in_params: *const c_void,
) -> NTSTATUS {
    if out_params.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    unsafe { out_params.write(core::ptr::null_mut()) };
    if in_params.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mode = if (in_params.addr() as u64) < crate::mm::user::USER_PROBE_ADDRESS {
        nk_ntabi::io::USER_MODE
    } else {
        nk_ntabi::io::KERNEL_MODE
    };
    // SAFETY: `in_params` is validated against `mode`.
    let orig = match unsafe { capture::read(in_params.cast::<RTL_USER_PROCESS_PARAMETERS>(), mode) }
    {
        Ok(pp) => pp,
        Err(st) => return st,
    };
    // SAFETY: `in_params` is validated against `mode`.
    let Some(cap) = (match unsafe { capture_process_params(in_params, mode) } {
        Ok(c) => c,
        Err(st) => return st,
    }) else {
        return STATUS_INVALID_PARAMETER;
    };

    let header_size = size_of::<RTL_USER_PROCESS_PARAMETERS>().next_multiple_of(8);
    let str_bytes = |s: &[u16]| -> usize {
        if s.is_empty() {
            0
        } else {
            (s.len() * 2).next_multiple_of(8)
        }
    };
    let env_bytes = if cap.environment.is_empty() {
        0
    } else {
        (cap.environment.len() * 2).next_multiple_of(8)
    };
    let Some(total) = header_size
        .checked_add(str_bytes(&cap.current_dir))
        .and_then(|n| n.checked_add(str_bytes(&cap.dll_path)))
        .and_then(|n| n.checked_add(str_bytes(&cap.image_path)))
        .and_then(|n| n.checked_add(str_bytes(&cap.command_line)))
        .and_then(|n| n.checked_add(str_bytes(&cap.window_title)))
        .and_then(|n| n.checked_add(str_bytes(&cap.desktop_info)))
        .and_then(|n| n.checked_add(str_bytes(&cap.shell_info)))
        .and_then(|n| n.checked_add(str_bytes(&cap.runtime_data)))
        .and_then(|n| n.checked_add(env_bytes))
    else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    if total > 512 * 1024 {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    let block = crate::mm::pool::alloc(total, u32::from_le_bytes(*b"PsPp"));
    if block.is_null() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    // SAFETY: `block` is a fresh `total`-byte zeroed pool allocation.
    unsafe {
        core::ptr::write_bytes(block, 0, total);
        let pp = block.cast::<RTL_USER_PROCESS_PARAMETERS>();
        pp.write(orig);
        (*pp).MaximumLength = total as u32;
        (*pp).Length = total as u32;
        (*pp).Flags = orig.Flags | RTL_USER_PROC_PARAMS_NORMALIZED;

        let mut cursor = header_size;
        let mut pack_str = |s: &[u16]| -> UNICODE_STRING {
            if s.is_empty() {
                return UNICODE_STRING {
                    Length: 0,
                    MaximumLength: 0,
                    Buffer: core::ptr::null_mut(),
                };
            }
            let dst = block.add(cursor).cast::<u16>();
            core::ptr::copy_nonoverlapping(s.as_ptr(), dst, s.len());
            cursor += (s.len() * 2).next_multiple_of(8);
            let char_len = s.iter().position(|&c| c == 0).unwrap_or(s.len());
            UNICODE_STRING {
                Length: (char_len * 2) as u16,
                MaximumLength: (s.len() * 2) as u16,
                Buffer: dst,
            }
        };

        (*pp).CurrentDirectory.DosPath = pack_str(&cap.current_dir);
        (*pp).DllPath = pack_str(&cap.dll_path);
        (*pp).ImagePathName = pack_str(&cap.image_path);
        (*pp).CommandLine = pack_str(&cap.command_line);
        (*pp).WindowTitle = pack_str(&cap.window_title);
        (*pp).DesktopInfo = pack_str(&cap.desktop_info);
        (*pp).ShellInfo = pack_str(&cap.shell_info);
        (*pp).RuntimeData = pack_str(&cap.runtime_data);
        (*pp).RedirectionDllName = UNICODE_STRING {
            Length: 0,
            MaximumLength: 0,
            Buffer: core::ptr::null_mut(),
        };
        (*pp).HeapPartitionName = UNICODE_STRING {
            Length: 0,
            MaximumLength: 0,
            Buffer: core::ptr::null_mut(),
        };

        if !cap.environment.is_empty() {
            let dst = block.add(cursor).cast::<u16>();
            core::ptr::copy_nonoverlapping(cap.environment.as_ptr(), dst, cap.environment.len());
            (*pp).Environment = dst.cast();
            (*pp).EnvironmentSize = cap.environment.len() * 2;
        } else {
            (*pp).Environment = core::ptr::null_mut();
            (*pp).EnvironmentSize = 0;
        }
        out_params.write(block.cast());
    }
    STATUS_SUCCESS
}

/// `NtCreateUserProcess` (slot 200, 11 args / 7 stack).
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtCreateUserProcess(
    process_handle: *mut nk_ntabi::ob::Handle,
    thread_handle: *mut nk_ntabi::ob::Handle,
    process_desired_access: u32,
    thread_desired_access: u32,
    process_object_attributes: *const OBJECT_ATTRIBUTES,
    thread_object_attributes: *const OBJECT_ATTRIBUTES,
    process_flags: u32,
    thread_flags: u32,
    process_parameters: *const c_void,
    create_info: *mut PsCreateInfo,
    attribute_list: *const c_void,
) -> NTSTATUS {
    let mode = capture::mode();
    let hmode = capture::handle_mode(mode);

    // Capture optional object attributes for handle inheritance / kernel-handle bits
    // and explicit process/thread security descriptors (`SEC-7`).
    let (proc_oa_attrs, proc_sd_ptr) = if process_object_attributes.is_null() {
        (0, core::ptr::null_mut())
    } else {
        // SAFETY: per the contract.
        match unsafe { capture::capture_object_attributes(process_object_attributes, mode) } {
            Ok(Some(o)) => (o.attributes, o.security_descriptor),
            Ok(None) => (0, core::ptr::null_mut()),
            Err(st) => return st,
        }
    };
    let (thr_oa_attrs, thr_sd_ptr) = if thread_object_attributes.is_null() {
        (0, core::ptr::null_mut())
    } else {
        // SAFETY: per the contract.
        match unsafe { capture::capture_object_attributes(thread_object_attributes, mode) } {
            Ok(Some(o)) => (o.attributes, o.security_descriptor),
            Ok(None) => (0, core::ptr::null_mut()),
            Err(st) => return st,
        }
    };
    // Capture and validate any explicit process/thread SDs up front so invalid
    // caller descriptors fail before creating process/thread objects (`SEC-7`).
    let proc_assigned_sd = if proc_sd_ptr.is_null() {
        None
    } else {
        // SAFETY: `proc_sd_ptr` satisfies `mode`.
        match unsafe {
            crate::se::assign_created_sd(
                proc_sd_ptr,
                false,
                crate::ob::object::PROCESS_TYPE.generic_mapping(),
                mode,
            )
        } {
            Ok(sd) => sd,
            Err(st) => return st,
        }
    };
    let thr_assigned_sd = if thr_sd_ptr.is_null() {
        None
    } else {
        // SAFETY: `thr_sd_ptr` satisfies `mode`.
        match unsafe {
            crate::se::assign_created_sd(
                thr_sd_ptr,
                false,
                crate::ob::object::THREAD_TYPE.generic_mapping(),
                mode,
            )
        } {
            Ok(sd) => sd,
            Err(st) => return st,
        }
    };

    // Capture caller's `RTL_USER_PROCESS_PARAMETERS`.
    // SAFETY: per the contract.
    let captured_params = match unsafe { capture_process_params(process_parameters, mode) } {
        Ok(p) => p,
        Err(st) => return st,
    };

    // Parse `PS_ATTRIBUTE_LIST`.
    let mut image_name_nt: Option<String> = None;
    let mut parent_handle: Option<u64> = None;
    let mut token_handle: Option<u64> = None;
    let mut job_handles: Vec<u64> = Vec::new();
    let mut explicit_handles: Vec<u64> = Vec::new();
    let mut has_handle_list = false;
    let mut out_client_id: Option<(usize, usize, *mut usize)> = None;
    let mut out_teb_addr: Option<(usize, usize, *mut usize)> = None;
    let mut out_image_info: Option<(usize, usize, *mut usize)> = None;

    if !attribute_list.is_null() {
        // SAFETY: per the contract.
        let total_len = match unsafe { capture::read(attribute_list.cast::<usize>(), mode) } {
            Ok(l) => l,
            Err(st) => return st,
        };
        if total_len < size_of::<usize>() || total_len > 64 * 1024 {
            return STATUS_INVALID_PARAMETER;
        }
        let count = (total_len - size_of::<usize>()) / size_of::<PsAttribute>();
        let Some(arr_base) = attribute_list.addr().checked_add(size_of::<usize>()) else {
            return STATUS_ACCESS_VIOLATION;
        };
        for i in 0..count {
            let Some(entry_addr) = i
                .checked_mul(size_of::<PsAttribute>())
                .and_then(|off| arr_base.checked_add(off))
            else {
                return STATUS_ACCESS_VIOLATION;
            };
            let entry_ptr = core::ptr::with_exposed_provenance::<PsAttribute>(entry_addr);
            // SAFETY: per the contract.
            let attr = match unsafe { capture::read(entry_ptr, mode) } {
                Ok(a) => a,
                Err(st) => return st,
            };
            let num = attr.attribute & 0xFFFF;
            match num {
                PS_ATTR_IMAGE_NAME => {
                    if attr.size > 0 && attr.size <= 65536 {
                        // SAFETY: per the contract.
                        let bytes = match unsafe {
                            capture::capture_bytes(
                                core::ptr::with_exposed_provenance::<u8>(attr.value),
                                attr.size,
                                mode,
                            )
                        } {
                            Ok(b) => b,
                            Err(st) => return st,
                        };
                        let units: Vec<u16> = bytes
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|c| u16::from_le_bytes(*c))
                            .take_while(|&c| c != 0)
                            .collect();
                        image_name_nt = Some(String::from_utf16_lossy(&units));
                    }
                }
                PS_ATTR_PARENT_PROCESS => {
                    if attr.value != 0 {
                        parent_handle = Some(attr.value as u64);
                    }
                }
                PS_ATTR_TOKEN => {
                    if attr.value != 0 {
                        token_handle = Some(attr.value as u64);
                    }
                }
                PS_ATTR_HANDLE_LIST => {
                    has_handle_list = true;
                    let n_handles = attr.size / size_of::<usize>();
                    if n_handles > 0 && n_handles <= 256 && attr.value != 0 {
                        for j in 0..n_handles {
                            let Some(haddr) = j
                                .checked_mul(size_of::<usize>())
                                .and_then(|off| attr.value.checked_add(off))
                            else {
                                return STATUS_ACCESS_VIOLATION;
                            };
                            let hptr = core::ptr::with_exposed_provenance::<usize>(haddr);
                            // SAFETY: per the contract.
                            let h = match unsafe { capture::read(hptr, mode) } {
                                Ok(v) => v,
                                Err(st) => return st,
                            };
                            if h != 0 {
                                explicit_handles.push(h as u64);
                            }
                        }
                    }
                }
                PS_ATTR_JOB_LIST => {
                    let n_jobs = attr.size / size_of::<usize>();
                    if n_jobs > 0 && n_jobs <= 64 && attr.value != 0 {
                        for j in 0..n_jobs {
                            let Some(haddr) = j
                                .checked_mul(size_of::<usize>())
                                .and_then(|off| attr.value.checked_add(off))
                            else {
                                return STATUS_ACCESS_VIOLATION;
                            };
                            let hptr = core::ptr::with_exposed_provenance::<usize>(haddr);
                            // SAFETY: per the contract.
                            let h = match unsafe { capture::read(hptr, mode) } {
                                Ok(v) => v,
                                Err(st) => return st,
                            };
                            if h != 0 {
                                job_handles.push(h as u64);
                            }
                        }
                    }
                }
                PS_ATTR_CLIENT_ID => {
                    out_client_id = Some((attr.value, attr.size, attr.return_length));
                }
                PS_ATTR_TEB_ADDRESS => {
                    out_teb_addr = Some((attr.value, attr.size, attr.return_length));
                }
                PS_ATTR_IMAGE_INFO => {
                    out_image_info = Some((attr.value, attr.size, attr.return_length));
                }
                _ => {}
            }
        }
    }

    // Determine image path (prefer `PS_ATTRIBUTE_IMAGE_NAME`, fall back to `ImagePathName`).
    let image_path = match image_name_nt {
        Some(p) if !p.is_empty() => p,
        _ => match captured_params
            .as_ref()
            .filter(|p| !p.image_path.is_empty())
        {
            Some(p) => {
                let len = p
                    .image_path
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(p.image_path.len());
                String::from_utf16_lossy(&p.image_path[..len])
            }
            None => return STATUS_INVALID_PARAMETER,
        },
    };

    if crate::kd::trace_miss() {
        let caller_pid = process::PsGetCurrentProcessId().addr();
        let cmd = captured_params
            .as_ref()
            .map(|p| alloc::string::String::from_utf16_lossy(&p.command_line))
            .unwrap_or_default();
        crate::kd::print(format_args!(
            "ps-spawn: caller={caller_pid} image=\"{image_path}\" cmd=\"{cmd}\"\n"
        ));
    }

    // Resolve parent process (default: current process).
    let parent_ref: Option<ObRef<process::Process>> = if let Some(ph) = parent_handle {
        match handle::reference_typed::<process::Process>(
            nk_ntabi::ob::Handle::from_u64(ph),
            PROCESS_CREATE_PROCESS,
            hmode,
        ) {
            Ok((r, _)) => Some(r),
            Err(st) => return st,
        }
    } else {
        None
    };
    let parent_ptr = parent_ref
        .as_ref()
        .map_or_else(|| process::PsGetCurrentProcess(), ObRef::as_ptr);

    // Resolve optional explicit primary token (requires `TOKEN_ASSIGN_PRIMARY`,
    // `TokenType::Primary`, and `SeAssignPrimaryTokenPrivilege` in `UserMode`).
    let token_ref: Option<ObRef<crate::se::token::TokenBody>> = if let Some(th) = token_handle {
        let (r, _) = match handle::reference_typed::<crate::se::token::TokenBody>(
            nk_ntabi::ob::Handle::from_u64(th),
            TOKEN_ASSIGN_PRIMARY,
            hmode,
        ) {
            Ok(found) => found,
            Err(st) => return st,
        };
        // SAFETY: `r` is a live `TOKEN_TYPE` object.
        if unsafe { crate::se::token::of(r.as_ptr()).token_type }
            != nk_se::token::TokenType::Primary
        {
            return STATUS_BAD_TOKEN_TYPE;
        }
        let priv_ok = crate::se::access::SeSinglePrivilegeCheck(
            nk_ntabi::se::LUID {
                LowPart: nk_se::token::SE_ASSIGNPRIMARYTOKEN_PRIVILEGE as u32,
                HighPart: 0,
            },
            mode,
        );
        if priv_ok == 0 {
            // Windows `PspAssignPrimaryToken` / `SeIsChildTokenByPointer`:
            // allow assigning a child or sibling token without requiring
            // `SeAssignPrimaryTokenPrivilege`.
            let mut subj =
                core::mem::MaybeUninit::<nk_ntabi::se::SECURITY_SUBJECT_CONTEXT>::zeroed();
            // SAFETY: local `SECURITY_SUBJECT_CONTEXT`, released before return.
            let assignable = unsafe {
                crate::se::token::SeCaptureSubjectContext(subj.as_mut_ptr());
                let eff = crate::se::token::effective_body(subj.as_ptr());
                let ok = crate::se::token::is_child_or_sibling(eff, r.as_ptr());
                if !ok && crate::kd::trace_miss() {
                    let c_auth = crate::se::token::of(eff).authentication_id;
                    let t_auth = crate::se::token::of(r.as_ptr()).authentication_id;
                    let t_orig = crate::se::token::get_origin(r.as_ptr());
                    kprintln!(
                        "ps-token-deny: caller_auth={c_auth:#x} target_auth={t_auth:#x} target_origin={t_orig:#x}"
                    );
                }
                crate::se::token::SeReleaseSubjectContext(subj.as_mut_ptr());
                ok
            };
            if !assignable {
                return STATUS_PRIVILEGE_NOT_HELD;
            }
        }
        Some(r)
    } else {
        None
    };

    // Resolve optional job list before creating the process.
    let mut job_refs: Vec<ObRef<job::Job>> = Vec::new();
    for jh in job_handles {
        match handle::reference_typed::<job::Job>(
            nk_ntabi::ob::Handle::from_u64(jh),
            JOB_OBJECT_ASSIGN_PROCESS,
            hmode,
        ) {
            Ok((r, _)) => job_refs.push(r),
            Err(st) => return st,
        }
    }

    // Determine initial session ID:
    // - `PROCESS_CREATE_FLAGS_CREATE_SESSION` (`smss.exe` spawning a session
    //   leader) requires `SeTcbPrivilege` in `UserMode` (SEC-1) and allocates
    //   a fresh session ID (`0`, `1`, ...).
    // - Otherwise, explicit token's session, else parent's session.
    let initial_session_id = if (process_flags & PROCESS_CREATE_FLAGS_CREATE_SESSION) != 0 {
        if capture::is_user(mode)
            && crate::se::access::SeSinglePrivilegeCheck(
                nk_ntabi::se::LUID {
                    LowPart: nk_se::token::SE_TCB_PRIVILEGE as u32,
                    HighPart: 0,
                },
                mode,
            ) == 0
        {
            return STATUS_PRIVILEGE_NOT_HELD;
        }
        session::alloc_session_id()
    } else if let Some(ref tr) = token_ref {
        // SAFETY: `tr` is a live `TOKEN_TYPE` object.
        unsafe { crate::se::token::get_session_id(tr.as_ptr()) }
    } else {
        // SAFETY: `parent_ptr` is a live `EPROCESS`.
        unsafe { process::PsGetProcessSessionId(parent_ptr) }
    };
    let inherit_handles = (process_flags & PROCESS_CREATE_FLAGS_INHERIT_HANDLES) != 0;
    // When `PS_ATTR_HANDLE_LIST` is supplied, suppress bulk handle inheritance
    // and inherit only the explicitly listed inheritable handles (plus the
    // caller's own `ConsoleHandle` when `parent == current`).
    let bulk_inherit = inherit_handles && !has_handle_list;
    // Duplicate any explicit primary token (`PS_ATTRIBUTE_TOKEN`) BEFORE
    // creating & publishing the process so `EPROCESS.Token` is set before
    // `publish_cid` and `notify::dispatch_process` (eliminating UAF vs
    // concurrent `PsReferencePrimaryToken`).
    let explicit_token = if let Some(tr) = token_ref {
        // SAFETY: `tr` is a live `TOKEN_TYPE` object.
        let Some(dup_ptr) = (unsafe {
            crate::se::token::duplicate(tr.as_ptr(), nk_se::token::TokenType::Primary, 0, false)
        }) else {
            return STATUS_INSUFFICIENT_RESOURCES;
        };
        // SAFETY: `duplicate` returned one owned reference.
        Some(unsafe { ObRef::adopt(dup_ptr.cast()) })
    } else {
        None
    };

    // SAFETY: `parent_ptr` is live; enforce caller `mode` when opening the image (`SEC-7`).
    let (proc_ref, params_va) = match unsafe {
        user::create_process_with_params_as(
            &image_path,
            captured_params.as_ref(),
            parent_ptr,
            bulk_inherit,
            initial_session_id,
            mode,
            explicit_token,
        )
    } {
        Ok(r) => r,
        Err(st) => return st,
    };
    if let Some(sd) = proc_assigned_sd {
        // SAFETY: `proc_ref` is a live `PROCESS_TYPE` object.
        if !unsafe { crate::ob::security::set(proc_ref.as_ptr().cast(), &sd) } {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
    }

    let caller_suspended = (thread_flags & THREAD_CREATE_FLAGS_CREATE_SUSPENDED) != 0;

    // Run all post-creation setup with the initial thread suspended so any
    // failure (job assignment, bad output pointers, handle allocation) can roll
    // back cleanly without leaving a runnable or job-attached orphan process.
    let setup_res = (|| -> Result<ObRef<crate::ke::thread::Thread>, NTSTATUS> {
        // Duplicate `ConsoleHandle` (only when spawning from the current process,
        // matching Windows `PspSetupUserProcessAddressSpace` which shares the
        // console handle even without `OBJ_INHERIT`), inheritable standard I/O
        // handles (when not constrained by `PS_ATTR_HANDLE_LIST`), and any
        // inheritable `PS_ATTR_HANDLE_LIST` handles when `INHERIT_HANDLES` is set.
        let same_parent = core::ptr::eq(parent_ptr, process::PsGetCurrentProcess());
        if let Some(ref cp) = captured_params {
            if same_parent {
                // SAFETY: `parent_ptr` and `proc_ref` are live `EPROCESS` objects.
                unsafe {
                    handle::duplicate_into_child_same_slot(
                        parent_ptr,
                        proc_ref.as_ptr(),
                        cp.console_handle as u64,
                        false,
                    )
                }?;
            }
            if inherit_handles && !has_handle_list {
                for h in [cp.std_input, cp.std_output, cp.std_error] {
                    // SAFETY: `parent_ptr` and `proc_ref` are live `EPROCESS` objects.
                    unsafe {
                        handle::duplicate_into_child_same_slot(
                            parent_ptr,
                            proc_ref.as_ptr(),
                            h as u64,
                            true,
                        )
                    }?;
                }
            }
        }
        if inherit_handles {
            for &h in &explicit_handles {
                // SAFETY: `parent_ptr` and `proc_ref` are live `EPROCESS` objects.
                unsafe {
                    handle::duplicate_into_child_same_slot(parent_ptr, proc_ref.as_ptr(), h, true)
                }?;
            }
        }

        // Bind process to its session record.
        if initial_session_id != 0 {
            // SAFETY: `proc_ref` is live.
            let st = unsafe { session::set_process_session(proc_ref.as_ptr(), initial_session_id) };
            if !nt_success(st) {
                return Err(st);
            }
        }

        // Assign process to any requested jobs (or inherit parent's job if none listed).
        if let Some(first_job) = job_refs.first() {
            // SAFETY: both `first_job` and `proc_ref` are live.
            let st = unsafe { job::assign_process(first_job.as_ptr(), proc_ref.as_ptr()) };
            if !nt_success(st) {
                return Err(st);
            }
        } else {
            // SAFETY: `parent_ptr` is live.
            if let Some(jr) = unsafe { process::reference_job(parent_ptr) } {
                // SAFETY: both `jr` and `proc_ref` are live.
                let st = unsafe { job::assign_process(jr.as_ptr(), proc_ref.as_ptr()) };
                if !nt_success(st) {
                    return Err(st);
                }
            }
        }

        // Always create the initial user thread suspended; resume only after
        // every output buffer and handle has succeeded.
        // SAFETY: `proc_ref` is a live user process.
        let (entry, peb_va, stack_reserve, stack_commit, image_info) =
            match unsafe { process::user_state(proc_ref.as_ptr()) } {
                Some(s) => (
                    s.entry_va,
                    s.peb_va,
                    s.image_info.MaximumStackSize,
                    s.image_info.CommittedStackSize,
                    s.image_info,
                ),
                None => return Err(STATUS_UNSUCCESSFUL),
            };
        // SAFETY: `proc_ref` is live.
        let th_ref = unsafe {
            user::create_thread(
                proc_ref.as_ptr(),
                entry,
                peb_va,
                stack_reserve,
                stack_commit,
                true,
                true,
            )
        }?;
        if let Some(sd) = thr_assigned_sd {
            // SAFETY: `th_ref` is a live `THREAD_TYPE` object.
            if !unsafe { crate::ob::security::set(th_ref.as_ptr().cast(), &sd) } {
                return Err(STATUS_INSUFFICIENT_RESOURCES);
            }
        }

        // Read child PID, TID, and TEB VA for output attributes.
        // SAFETY: `proc_ref` and `th_ref` are live.
        let (child_pid, child_tid, teb_va) = unsafe {
            let pid = process::PsGetProcessId(proc_ref.as_ptr());
            let real_tid =
                crate::ke::thread::object_field::<[u64; 2]>(th_ref.as_ptr(), nk_ntabi::thread::CID)
                    .read()[1];
            let teb = process::PsGetThreadTeb(th_ref.as_ptr());
            (
                pid,
                core::ptr::with_exposed_provenance_mut::<c_void>(real_tid as usize),
                teb,
            )
        };

        // Populate output attributes, propagating copy-out faults.
        if let Some((addr, size, ret_len)) = out_client_id
            && addr != 0
            && size >= size_of::<CLIENT_ID>()
        {
            let cid = CLIENT_ID {
                UniqueProcess: child_pid,
                UniqueThread: child_tid,
            };
            // SAFETY: per the contract.
            unsafe {
                capture::write(
                    core::ptr::with_exposed_provenance_mut::<CLIENT_ID>(addr),
                    cid,
                    mode,
                )
            }?;
            if !ret_len.is_null() {
                // SAFETY: per the contract.
                unsafe { capture::write(ret_len, size_of::<CLIENT_ID>(), mode) }?;
            }
        }
        if let Some((addr, size, ret_len)) = out_teb_addr
            && addr != 0
            && size >= size_of::<*mut c_void>()
        {
            // SAFETY: per the contract.
            unsafe {
                capture::write(
                    core::ptr::with_exposed_provenance_mut::<*mut c_void>(addr),
                    teb_va,
                    mode,
                )
            }?;
            if !ret_len.is_null() {
                // SAFETY: per the contract.
                unsafe { capture::write(ret_len, size_of::<*mut c_void>(), mode) }?;
            }
        }
        if let Some((addr, size, ret_len)) = out_image_info
            && addr != 0
            && size >= size_of::<nk_ntabi::mm::SECTION_IMAGE_INFORMATION>()
        {
            // SAFETY: per the contract.
            unsafe {
                capture::write(
                    core::ptr::with_exposed_provenance_mut::<nk_ntabi::mm::SECTION_IMAGE_INFORMATION>(
                        addr,
                    ),
                    image_info,
                    mode,
                )
            }?;
            if !ret_len.is_null() {
                // SAFETY: per the contract.
                unsafe {
                    capture::write(
                        ret_len,
                        size_of::<nk_ntabi::mm::SECTION_IMAGE_INFORMATION>(),
                        mode,
                    )
                }?;
            }
        }

        // Populate `PS_CREATE_INFO` output fields.
        if !create_info.is_null() {
            let out_ci = PsCreateInfo {
                size: size_of::<PsCreateInfo>(),
                state: PS_CREATE_SUCCESS,
                _pad0: 0,
                output_flags: 0,
                additional_file_access: 0,
                file_handle: core::ptr::null_mut(),
                section_handle: core::ptr::null_mut(),
                user_process_parameters_native: params_va,
                user_process_parameters_wow64: 0,
                current_parameter_flags: 0,
                peb_address_native: peb_va,
                peb_address_wow64: 0,
                _pad1: 0,
                manifest_address: 0,
                manifest_size: 0,
                _pad2: 0,
            };
            // SAFETY: per the contract.
            unsafe { capture::write(create_info, out_ci, mode) }?;
        }

        // Open handles to the new process and thread in the caller's handle table.
        let p_kh = handle::is_kernel_handle_open(mode, proc_oa_attrs);
        let t_kh = handle::is_kernel_handle_open(mode, thr_oa_attrs);
        let p_acc = if process_desired_access == 0 {
            PROCESS_ALL_ACCESS
        } else {
            process_desired_access
        };
        let t_acc = if thread_desired_access == 0 {
            THREAD_ALL_ACCESS
        } else {
            thread_desired_access
        };
        // SAFETY: `proc_ref` keeps the process alive.
        let ph = unsafe {
            handle::open_with(
                proc_ref.as_ptr().cast(),
                p_acc,
                Attributes {
                    inherit: (proc_oa_attrs & OBJ_INHERIT) != 0,
                    protect_from_close: false,
                },
                p_kh,
            )
        }?;
        // SAFETY: `th_ref` keeps the thread alive.
        let th = match unsafe {
            handle::open_with(
                th_ref.as_ptr().cast(),
                t_acc,
                Attributes {
                    inherit: (thr_oa_attrs & OBJ_INHERIT) != 0,
                    protect_from_close: false,
                },
                t_kh,
            )
        } {
            Ok(h) => h,
            Err(st) => {
                let _ = handle::close_for(ph, hmode);
                return Err(st);
            }
        };

        // SAFETY: per the contract.
        let wr_p =
            unsafe { capture::write(process_handle, nk_ntabi::ob::Handle::from_u64(ph), mode) };
        // SAFETY: per the contract.
        let wr_t =
            unsafe { capture::write(thread_handle, nk_ntabi::ob::Handle::from_u64(th), mode) };
        if let Err(st) = wr_p.and(wr_t) {
            let _ = handle::close_for(ph, hmode);
            let _ = handle::close_for(th, hmode);
            return Err(st);
        }

        Ok(th_ref)
    })();

    let th_ref = match setup_res {
        Ok(t) => t,
        Err(st) => {
            // Roll back the partially created process: terminate/reap the
            // suspended initial thread, close child handles, and detach jobs.
            // SAFETY: `proc_ref` is a live non-System `EPROCESS`.
            unsafe { user::mark_process_terminated(proc_ref.as_ptr(), STATUS_CANCELLED) };
            return st;
        }
    };

    if !caller_suspended {
        // SAFETY: `th_ref` is a live suspended `ETHREAD`.
        unsafe { crate::ke::thread::resume_thread(th_ref.as_ptr()) };
    }
    STATUS_SUCCESS
}
