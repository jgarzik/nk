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

crate::impl_pod_struct!(PsCreateInfo {
    size: usize,
    state: u32,
    _pad0: u32,
    output_flags: u32,
    additional_file_access: u32,
    file_handle: *mut c_void,
    section_handle: *mut c_void,
    user_process_parameters_native: u64,
    user_process_parameters_wow64: u32,
    current_parameter_flags: u32,
    peb_address_native: u64,
    peb_address_wow64: u32,
    _pad1: u32,
    manifest_address: u64,
    manifest_size: u32,
    _pad2: u32,
});

crate::impl_pod_struct!(PsAttribute {
    attribute: usize,
    size: usize,
    value: usize,
    return_length: *mut usize,
});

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

/// Read a UTF-16 `UNICODE_STRING` embedded inside `params` at `field_off`
/// (handling both normalized absolute pointers and denormalized offsets relative
/// to `params`).
fn read_param_string(
    params: capture::CallerInBuf,
    normalized: bool,
    field_off: usize,
    us: UNICODE_STRING,
) -> Result<Vec<u16>, NTSTATUS> {
    if us.Length == 0 || us.Buffer.is_null() {
        return Ok(Vec::new());
    }
    let units = usize::from(us.Length) / 2;
    if units > 32768 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    // SAFETY: `us.Length` (`units * 2`) and `Buffer` come from the same
    // caller `UNICODE_STRING` at `field_off`; `UserMode` reads are probed.
    let raw = unsafe {
        params.read_rel_or_abs_in_buf(
            field_off + core::mem::offset_of!(UNICODE_STRING, Buffer),
            normalized,
            units * 2,
        )
    }?
    .capture_bytes(units * 2)?;
    let mut out = crate::rt::try_vec_with_capacity::<u16>(units + 1)?;
    for c in raw.as_chunks::<2>().0 {
        out.push(u16::from_le_bytes(*c));
    }
    out.push(0);
    Ok(out)
}

/// Capture caller's `RTL_USER_PROCESS_PARAMETERS` including strings and environment.
fn capture_process_params(
    params: capture::CallerInBuf,
) -> Result<Option<CapturedParams>, NTSTATUS> {
    if params.is_null() {
        return Ok(None);
    }
    let pp = params.read::<RTL_USER_PROCESS_PARAMETERS>()?;
    let normalized = (pp.Flags & RTL_USER_PROC_PARAMS_NORMALIZED) != 0;

    let image_path = read_param_string(
        params,
        normalized,
        core::mem::offset_of!(RTL_USER_PROCESS_PARAMETERS, ImagePathName),
        pp.ImagePathName,
    )?;
    let command_line = read_param_string(
        params,
        normalized,
        core::mem::offset_of!(RTL_USER_PROCESS_PARAMETERS, CommandLine),
        pp.CommandLine,
    )?;
    let current_dir = read_param_string(
        params,
        normalized,
        core::mem::offset_of!(RTL_USER_PROCESS_PARAMETERS, CurrentDirectory)
            + core::mem::offset_of!(nk_ntabi::user::CURDIR, DosPath),
        pp.CurrentDirectory.DosPath,
    )?;
    let dll_path = read_param_string(
        params,
        normalized,
        core::mem::offset_of!(RTL_USER_PROCESS_PARAMETERS, DllPath),
        pp.DllPath,
    )?;
    let window_title = read_param_string(
        params,
        normalized,
        core::mem::offset_of!(RTL_USER_PROCESS_PARAMETERS, WindowTitle),
        pp.WindowTitle,
    )?;
    let desktop_info = read_param_string(
        params,
        normalized,
        core::mem::offset_of!(RTL_USER_PROCESS_PARAMETERS, DesktopInfo),
        pp.DesktopInfo,
    )?;
    let shell_info = read_param_string(
        params,
        normalized,
        core::mem::offset_of!(RTL_USER_PROCESS_PARAMETERS, ShellInfo),
        pp.ShellInfo,
    )?;
    let runtime_data = read_param_string(
        params,
        normalized,
        core::mem::offset_of!(RTL_USER_PROCESS_PARAMETERS, RuntimeData),
        pp.RuntimeData,
    )?;

    // Capture environment block (double-NUL-terminated UTF-16).
    let mut environment = Vec::new();
    if !pp.Environment.is_null() {
        let env_abs = normalized || pp.Environment.addr() > 0x10000;
        let env_off = core::mem::offset_of!(RTL_USER_PROCESS_PARAMETERS, Environment);
        if pp.EnvironmentSize > 0 && pp.EnvironmentSize <= 256 * 1024 {
            let bytes_len = pp.EnvironmentSize & !1;
            // SAFETY: `Environment` and `EnvironmentSize` come from the same
            // caller `RTL_USER_PROCESS_PARAMETERS`; `UserMode` reads are probed.
            let env_buf = unsafe { params.read_rel_or_abs_in_buf(env_off, env_abs, bytes_len) }?;
            let raw = env_buf.capture_bytes(bytes_len)?;
            environment.reserve(bytes_len / 2 + 2);
            for c in raw.as_chunks::<2>().0 {
                environment.push(u16::from_le_bytes(*c));
            }
        } else {
            // Scan until double-NUL (up to 64 KiB).
            let max_bytes = if env_abs {
                64 * 1024
            } else {
                params
                    .len_checked()?
                    .saturating_sub(pp.Environment.addr())
                    .min(64 * 1024)
            };
            // SAFETY: when `EnvironmentSize == 0`, NT's `RTL_USER_PROCESS_PARAMETERS`
            // contract requires a double-NUL-terminated UTF-16 block (stopped at the
            // terminator below); `UserMode` reads are probed page-by-page.
            let env_buf = unsafe { params.read_rel_or_abs_in_buf(env_off, env_abs, max_bytes) }?;
            let mut prev_nul = false;
            for i in 0..(env_buf.len_checked()? / size_of::<u16>()) {
                let ch = env_buf.read_at::<u16>(i * size_of::<u16>())?;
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
    // SAFETY: `in_params` is validated against `mode`; length read from header.
    let in_len = match unsafe { capture::read_process_params_len(in_params, mode) } {
        Ok(n) => n,
        Err(st) => return st,
    };
    // SAFETY: `in_params` is validated against `mode` for `in_len` bytes.
    let in_buf = unsafe { capture::CallerInBuf::new(in_params.cast(), in_len, mode) };
    let orig = match in_buf.read::<RTL_USER_PROCESS_PARAMETERS>() {
        Ok(pp) => pp,
        Err(st) => return st,
    };
    let Some(cap) = (match capture_process_params(in_buf) {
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
#[allow(clippy::too_many_arguments)]
pub fn create_user_process(
    process_handle: capture::CallerOut<nk_ntabi::ob::Handle>,
    thread_handle: capture::CallerOut<nk_ntabi::ob::Handle>,
    process_desired_access: u32,
    thread_desired_access: u32,
    process_object_attributes: capture::CallerIn<OBJECT_ATTRIBUTES>,
    thread_object_attributes: capture::CallerIn<OBJECT_ATTRIBUTES>,
    process_flags: u32,
    thread_flags: u32,
    process_parameters: capture::CallerInBuf,
    create_info: capture::CallerOut<PsCreateInfo>,
    attribute_list: capture::CallerInBuf,
) -> NTSTATUS {
    let mode = process_handle.mode();
    let hmode = capture::handle_mode(mode);

    // Capture optional object attributes for handle inheritance / kernel-handle bits
    // and explicit process/thread security descriptors (`SEC-7`).
    let proc_oa = match process_object_attributes.capture_oa() {
        Ok(o) => o,
        Err(st) => return st,
    };
    let thr_oa = match thread_object_attributes.capture_oa() {
        Ok(o) => o,
        Err(st) => return st,
    };
    let proc_oa_attrs = proc_oa.as_ref().map_or(0, |o| o.attributes());
    let thr_oa_attrs = thr_oa.as_ref().map_or(0, |o| o.attributes());
    // Capture and validate any explicit process/thread SDs up front so invalid
    // caller descriptors fail before creating process/thread objects (`SEC-7`).
    let proc_assigned_sd = match proc_oa.as_ref() {
        Some(o) if o.has_security_descriptor() => {
            match crate::se::assign_created_sd_from_oa(
                Some(o),
                false,
                &crate::ob::object::PROCESS_TYPE.generic_mapping_copy(),
                capture::PreviousMode::from_raw(mode),
            ) {
                Ok(sd) => sd,
                Err(st) => return st,
            }
        }
        _ => None,
    };
    let thr_assigned_sd = match thr_oa.as_ref() {
        Some(o) if o.has_security_descriptor() => {
            match crate::se::assign_created_sd_from_oa(
                Some(o),
                false,
                &crate::ob::object::THREAD_TYPE.generic_mapping_copy(),
                capture::PreviousMode::from_raw(mode),
            ) {
                Ok(sd) => sd,
                Err(st) => return st,
            }
        }
        _ => None,
    };

    // Capture caller's `RTL_USER_PROCESS_PARAMETERS`.
    let captured_params = match capture_process_params(process_parameters) {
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
    let mut out_client_id: Option<(
        capture::CallerOut<CLIENT_ID>,
        usize,
        capture::CallerOut<usize>,
    )> = None;
    let mut out_teb_addr: Option<(
        capture::CallerOut<*mut c_void>,
        usize,
        capture::CallerOut<usize>,
    )> = None;
    let mut out_image_info: Option<(
        capture::CallerOut<nk_ntabi::mm::SECTION_IMAGE_INFORMATION>,
        usize,
        capture::CallerOut<usize>,
    )> = None;

    if !attribute_list.is_null() {
        let total_len = match attribute_list.read::<usize>() {
            Ok(l) => l,
            Err(st) => return st,
        };
        if total_len < size_of::<usize>() || total_len > 64 * 1024 {
            return STATUS_INVALID_PARAMETER;
        }
        let count = (total_len - size_of::<usize>()) / size_of::<PsAttribute>();
        for i in 0..count {
            let entry_off = size_of::<usize>() + i * size_of::<PsAttribute>();
            let attr = match attribute_list.read_at::<PsAttribute>(entry_off) {
                Ok(a) => a,
                Err(st) => return st,
            };
            let value_off = entry_off + core::mem::offset_of!(PsAttribute, value);
            let ret_off = entry_off + core::mem::offset_of!(PsAttribute, return_length);
            let num = attr.attribute & 0xFFFF;
            match num {
                PS_ATTR_IMAGE_NAME => {
                    if attr.size > 0 && attr.size <= 65536 {
                        // SAFETY: `attr.value` (`value_off`) and `attr.size` come from
                        // the same caller `PsAttribute`; `UserMode` reads are probed.
                        let bytes = match unsafe {
                            attribute_list.read_nested_in_buf(value_off, attr.size)
                        }
                        .and_then(|b| b.capture_bytes(attr.size))
                        {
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
                        // SAFETY: `attr.value` (`value_off`) and `attr.size` come from
                        // the same caller `PsAttribute`; `UserMode` reads are probed.
                        let hbuf = match unsafe {
                            attribute_list
                                .read_nested_in_buf(value_off, n_handles * size_of::<usize>())
                        } {
                            Ok(b) => b,
                            Err(st) => return st,
                        };
                        for j in 0..n_handles {
                            let h = match hbuf.read_at::<usize>(j * size_of::<usize>()) {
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
                        // SAFETY: `attr.value` (`value_off`) and `attr.size` come from
                        // the same caller `PsAttribute`; `UserMode` reads are probed.
                        let jbuf = match unsafe {
                            attribute_list
                                .read_nested_in_buf(value_off, n_jobs * size_of::<usize>())
                        } {
                            Ok(b) => b,
                            Err(st) => return st,
                        };
                        for j in 0..n_jobs {
                            let h = match jbuf.read_at::<usize>(j * size_of::<usize>()) {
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
                    let dst = match attribute_list.read_nested_out::<CLIENT_ID>(value_off) {
                        Ok(d) => d,
                        Err(st) => return st,
                    };
                    let ret = match attribute_list.read_nested_out::<usize>(ret_off) {
                        Ok(r) => r,
                        Err(st) => return st,
                    };
                    out_client_id = Some((dst, attr.size, ret));
                }
                PS_ATTR_TEB_ADDRESS => {
                    let dst = match attribute_list.read_nested_out::<*mut c_void>(value_off) {
                        Ok(d) => d,
                        Err(st) => return st,
                    };
                    let ret = match attribute_list.read_nested_out::<usize>(ret_off) {
                        Ok(r) => r,
                        Err(st) => return st,
                    };
                    out_teb_addr = Some((dst, attr.size, ret));
                }
                PS_ATTR_IMAGE_INFO => {
                    let dst = match attribute_list
                        .read_nested_out::<nk_ntabi::mm::SECTION_IMAGE_INFORMATION>(value_off)
                    {
                        Ok(d) => d,
                        Err(st) => return st,
                    };
                    let ret = match attribute_list.read_nested_out::<usize>(ret_off) {
                        Ok(r) => r,
                        Err(st) => return st,
                    };
                    out_image_info = Some((dst, attr.size, ret));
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
        if r.token().token_type != nk_se::token::TokenType::Primary {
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
            let assignable = crate::ke::thread::CurrentThread::get()
                .and_then(|t| t.effective_token())
                .is_some_and(|(eff, _)| {
                    let ok = eff.is_child_or_sibling(&r);
                    if !ok && crate::kd::trace_miss() {
                        let c_auth = eff.authentication_id();
                        let t_auth = r.authentication_id();
                        let t_orig = r.origin();
                        kprintln!(
                            "ps-token-deny: caller_auth={c_auth:#x} target_auth={t_auth:#x} target_origin={t_orig:#x}"
                        );
                    }
                    ok
                });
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
        tr.session_id()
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
        let Some(dup) = tr.duplicate(nk_se::token::TokenType::Primary, 0, false) else {
            return STATUS_INSUFFICIENT_RESOURCES;
        };
        Some(dup.into_untyped())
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
        if let Some((dst, size, ret_len)) = out_client_id
            && !dst.is_null()
            && size >= size_of::<CLIENT_ID>()
        {
            let cid = CLIENT_ID {
                UniqueProcess: child_pid,
                UniqueThread: child_tid,
            };
            dst.write(cid)?;
            ret_len.write_opt(size_of::<CLIENT_ID>())?;
        }
        if let Some((dst, size, ret_len)) = out_teb_addr
            && !dst.is_null()
            && size >= size_of::<*mut c_void>()
        {
            dst.write(teb_va)?;
            ret_len.write_opt(size_of::<*mut c_void>())?;
        }
        if let Some((dst, size, ret_len)) = out_image_info
            && !dst.is_null()
            && size >= size_of::<nk_ntabi::mm::SECTION_IMAGE_INFORMATION>()
        {
            dst.write(image_info)?;
            ret_len.write_opt(size_of::<nk_ntabi::mm::SECTION_IMAGE_INFORMATION>())?;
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
            create_info.write(out_ci)?;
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

        let wr_p = process_handle.write(nk_ntabi::ob::Handle::from_u64(ph));
        let wr_t = thread_handle.write(nk_ntabi::ob::Handle::from_u64(th));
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
