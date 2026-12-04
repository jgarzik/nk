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

/// Read a UTF-16 `UNICODE_STRING` embedded inside `raw_block` (handling both
/// normalized absolute pointers and denormalized offsets relative to the
/// single-fetched `RTL_USER_PROCESS_PARAMETERS` block).
fn read_param_string(
    raw_block: &[u8],
    rq: &capture::Requestor<'_>,
    normalized: bool,
    us: UNICODE_STRING,
) -> Result<Vec<u16>, NTSTATUS> {
    if us.Length == 0 || us.Buffer.is_null() {
        return Ok(Vec::new());
    }
    let units = usize::from(us.Length) / 2;
    if units > 32768 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let byte_len = units * 2;
    let mut out = crate::rt::try_vec_with_capacity::<u16>(units + 1)?;
    if normalized {
        // SAFETY: `us.Buffer` and `us.Length` came from the single-fetched
        // `RTL_USER_PROCESS_PARAMETERS` snapshot; probed/fault-copied for `UserMode`.
        let raw = unsafe { capture::capture_bytes(us.Buffer.cast(), byte_len, rq.raw_mode()) }?;
        for c in raw.as_chunks::<2>().0 {
            out.push(u16::from_le_bytes(*c));
        }
    } else {
        let off = us.Buffer.addr();
        let end = off.checked_add(byte_len).ok_or(STATUS_ACCESS_VIOLATION)?;
        let slice = raw_block.get(off..end).ok_or(STATUS_ACCESS_VIOLATION)?;
        for c in slice.as_chunks::<2>().0 {
            out.push(u16::from_le_bytes(*c));
        }
    }
    out.push(0);
    Ok(out)
}

/// Parse a single-fetched `RTL_USER_PROCESS_PARAMETERS` byte block into its
/// header copy and captured strings/environment (`SVC-5`).
fn capture_process_params_bytes(
    raw_block: &[u8],
    rq: &capture::Requestor<'_>,
) -> Result<(RTL_USER_PROCESS_PARAMETERS, CapturedParams), NTSTATUS> {
    if raw_block.len() < size_of::<RTL_USER_PROCESS_PARAMETERS>() {
        return Err(STATUS_INFO_LENGTH_MISMATCH);
    }
    // SAFETY: `RTL_USER_PROCESS_PARAMETERS: FromBytes` and `raw_block.len() >= size_of`.
    let pp = unsafe {
        core::ptr::read_unaligned(raw_block.as_ptr().cast::<RTL_USER_PROCESS_PARAMETERS>())
    };
    let normalized = (pp.Flags & RTL_USER_PROC_PARAMS_NORMALIZED) != 0;

    let image_path = read_param_string(raw_block, rq, normalized, pp.ImagePathName)?;
    let command_line = read_param_string(raw_block, rq, normalized, pp.CommandLine)?;
    let current_dir = read_param_string(raw_block, rq, normalized, pp.CurrentDirectory.DosPath)?;
    let dll_path = read_param_string(raw_block, rq, normalized, pp.DllPath)?;
    let window_title = read_param_string(raw_block, rq, normalized, pp.WindowTitle)?;
    let desktop_info = read_param_string(raw_block, rq, normalized, pp.DesktopInfo)?;
    let shell_info = read_param_string(raw_block, rq, normalized, pp.ShellInfo)?;
    let runtime_data = read_param_string(raw_block, rq, normalized, pp.RuntimeData)?;

    // Capture environment block (double-NUL-terminated UTF-16).
    let mut environment = Vec::new();
    if !pp.Environment.is_null() {
        let env_raw = pp.Environment.addr();
        let env_abs = normalized || env_raw > 0x10000;
        if pp.EnvironmentSize > 0 && pp.EnvironmentSize <= 256 * 1024 {
            let bytes_len = pp.EnvironmentSize & !1;
            if env_abs {
                // SAFETY: `pp.Environment` and `pp.EnvironmentSize` come from the
                // single-fetched `RTL_USER_PROCESS_PARAMETERS` snapshot (`SVC-4`).
                let raw = unsafe {
                    capture::capture_bytes(
                        core::ptr::with_exposed_provenance(env_raw),
                        bytes_len,
                        rq.raw_mode(),
                    )
                }?;
                environment.reserve(bytes_len / 2 + 2);
                for c in raw.as_chunks::<2>().0 {
                    environment.push(u16::from_le_bytes(*c));
                }
            } else {
                let end = env_raw
                    .checked_add(bytes_len)
                    .ok_or(STATUS_ACCESS_VIOLATION)?;
                let slice = raw_block.get(env_raw..end).ok_or(STATUS_ACCESS_VIOLATION)?;
                environment.reserve(bytes_len / 2 + 2);
                for c in slice.as_chunks::<2>().0 {
                    environment.push(u16::from_le_bytes(*c));
                }
            }
        } else if env_abs {
            // Scan until double-NUL (up to 64 KiB) from caller memory.
            let max_units = (64 * 1024) / size_of::<u16>();
            let mut prev_nul = false;
            for i in 0..max_units {
                let addr = env_raw
                    .checked_add(i * size_of::<u16>())
                    .ok_or(STATUS_ACCESS_VIOLATION)?;
                // SAFETY: `UserMode` reads are probed/fault-protected per `u16`;
                // `KernelMode` contract requires double-NUL termination.
                let ch = unsafe {
                    capture::read::<u16>(core::ptr::with_exposed_provenance(addr), rq.raw_mode())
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
        } else if let Some(slice) = raw_block.get(env_raw..) {
            let max_bytes = slice.len().min(64 * 1024);
            let mut prev_nul = false;
            for (i, c) in slice[..max_bytes].as_chunks::<2>().0.iter().enumerate() {
                let ch = u16::from_le_bytes(*c);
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

    Ok((
        pp,
        CapturedParams {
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
        },
    ))
}

/// Capture caller's `RTL_USER_PROCESS_PARAMETERS` in a single fetch (`SVC-5`).
fn capture_process_params(
    params: capture::UserCounted<'_, capture::ProcessParamsSpec>,
    rq: &capture::Requestor<'_>,
) -> Result<Option<CapturedParams>, NTSTATUS> {
    let Some(raw) = params.capture_full(1024 * 1024)? else {
        return Ok(None);
    };
    let (_, cap) = capture_process_params_bytes(&raw, rq)?;
    Ok(Some(cap))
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
        capture::PreviousMode::User
    } else {
        capture::PreviousMode::Kernel
    };
    // SAFETY: `mode` matches the address half of `in_params` per the contract.
    let rq = unsafe { capture::Requestor::from_mode(mode) };
    // SAFETY: `in_params` is validated against `rq`.
    let counted = unsafe {
        capture::UserCounted::<capture::ProcessParamsSpec>::from_raw(in_params.cast(), &rq)
    };
    let Some(raw) = (match counted.capture_full(1024 * 1024) {
        Ok(r) => r,
        Err(st) => return st,
    }) else {
        return STATUS_INVALID_PARAMETER;
    };
    let (orig, cap) = match capture_process_params_bytes(&raw, &rq) {
        Ok(pair) => pair,
        Err(st) => return st,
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
pub fn create_user_process<'s>(
    rq: &'s capture::Requestor<'s>,
    process_handle: capture::UserOut<'s, nk_ntabi::ob::Handle>,
    thread_handle: capture::UserOut<'s, nk_ntabi::ob::Handle>,
    process_desired_access: u32,
    thread_desired_access: u32,
    process_object_attributes: capture::UserIn<'s, OBJECT_ATTRIBUTES>,
    thread_object_attributes: capture::UserIn<'s, OBJECT_ATTRIBUTES>,
    process_flags: u32,
    thread_flags: u32,
    process_parameters: capture::UserCounted<'s, capture::ProcessParamsSpec>,
    create_info: capture::UserOut<'s, PsCreateInfo>,
    attribute_list: capture::UserCounted<'s, capture::PsAttrListSpec>,
) -> Result<NTSTATUS, NTSTATUS> {
    let mode = rq.raw_mode();
    let hmode = rq.handle_mode();

    let proc_oa = process_object_attributes.capture_oa()?;
    let thr_oa = thread_object_attributes.capture_oa()?;
    let proc_oa_attrs = proc_oa.as_ref().map_or(0, |o| o.attributes());
    let thr_oa_attrs = thr_oa.as_ref().map_or(0, |o| o.attributes());
    let proc_assigned_sd = match proc_oa.as_ref() {
        Some(o) if o.has_security_descriptor() => crate::se::assign_created_sd_from_oa(
            Some(o),
            false,
            &crate::ob::object::PROCESS_TYPE.generic_mapping_copy(),
            rq.mode(),
        )?,
        _ => None,
    };
    let thr_assigned_sd = match thr_oa.as_ref() {
        Some(o) if o.has_security_descriptor() => crate::se::assign_created_sd_from_oa(
            Some(o),
            false,
            &crate::ob::object::THREAD_TYPE.generic_mapping_copy(),
            rq.mode(),
        )?,
        _ => None,
    };

    let captured_params = capture_process_params(process_parameters, rq)?;

    let mut image_name_nt: Option<String> = None;
    let mut parent_handle: Option<u64> = None;
    let mut token_handle: Option<u64> = None;
    let mut job_handles: Vec<u64> = Vec::new();
    let mut explicit_handles: Vec<u64> = Vec::new();
    let mut has_handle_list = false;
    let mut out_client_id: Option<(
        capture::UserOut<'s, CLIENT_ID>,
        usize,
        capture::UserOut<'s, usize>,
    )> = None;
    let mut out_teb_addr: Option<(
        capture::UserOut<'s, *mut c_void>,
        usize,
        capture::UserOut<'s, usize>,
    )> = None;
    let mut out_image_info: Option<(
        capture::UserOut<'s, nk_ntabi::mm::SECTION_IMAGE_INFORMATION>,
        usize,
        capture::UserOut<'s, usize>,
    )> = None;

    if let Some(attrs) = attribute_list.capture_attributes::<PsAttribute>(64 * 1024)? {
        let ret_field = crate::nested_out!(PsAttribute, return_length: *mut usize);
        for attr in attrs {
            let num = attr.attribute & 0xFFFF;
            match num {
                PS_ATTR_IMAGE_NAME => {
                    if attr.size > 0 && attr.size <= 65536 {
                        // SAFETY: `attr.value` and `attr.size` come from the single
                        // captured `PsAttribute` snapshot `attr` with tag `PS_ATTR_IMAGE_NAME`.
                        let bytes = unsafe {
                            attr.nested_user_in_buf(
                                core::ptr::with_exposed_provenance(attr.value),
                                attr.size,
                                rq,
                            )
                        }
                        .capture_bytes(attr.size)?;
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
                        let byte_len = n_handles * size_of::<usize>();
                        // SAFETY: `attr.value` and `attr.size` come from the single
                        // captured `PsAttribute` snapshot `attr` with tag `PS_ATTR_HANDLE_LIST`.
                        let raw = unsafe {
                            attr.nested_user_in_buf(
                                core::ptr::with_exposed_provenance(attr.value),
                                byte_len,
                                rq,
                            )
                        }
                        .capture_bytes(byte_len)?;
                        for c in raw.as_chunks::<{ size_of::<usize>() }>().0 {
                            let h = usize::from_le_bytes(*c);
                            if h != 0 {
                                explicit_handles.push(h as u64);
                            }
                        }
                    }
                }
                PS_ATTR_JOB_LIST => {
                    let n_jobs = attr.size / size_of::<usize>();
                    if n_jobs > 0 && n_jobs <= 64 && attr.value != 0 {
                        let byte_len = n_jobs * size_of::<usize>();
                        // SAFETY: `attr.value` and `attr.size` come from the single
                        // captured `PsAttribute` snapshot `attr` with tag `PS_ATTR_JOB_LIST`.
                        let raw = unsafe {
                            attr.nested_user_in_buf(
                                core::ptr::with_exposed_provenance(attr.value),
                                byte_len,
                                rq,
                            )
                        }
                        .capture_bytes(byte_len)?;
                        for c in raw.as_chunks::<{ size_of::<usize>() }>().0 {
                            let h = usize::from_le_bytes(*c);
                            if h != 0 {
                                job_handles.push(h as u64);
                            }
                        }
                    }
                }
                PS_ATTR_CLIENT_ID => {
                    // SAFETY: tag `PS_ATTR_CLIENT_ID` selects `attr.value` as `*mut CLIENT_ID`.
                    let dst = unsafe {
                        attr.nested_user_out_union::<CLIENT_ID>(
                            core::ptr::with_exposed_provenance_mut(attr.value),
                            rq,
                        )
                    };
                    let ret = attr.nested_user_out(ret_field, rq);
                    out_client_id = Some((dst, attr.size, ret));
                }
                PS_ATTR_TEB_ADDRESS => {
                    // SAFETY: tag `PS_ATTR_TEB_ADDRESS` selects `attr.value` as `*mut *mut c_void`.
                    let dst = unsafe {
                        attr.nested_user_out_union::<*mut c_void>(
                            core::ptr::with_exposed_provenance_mut(attr.value),
                            rq,
                        )
                    };
                    let ret = attr.nested_user_out(ret_field, rq);
                    out_teb_addr = Some((dst, attr.size, ret));
                }
                PS_ATTR_IMAGE_INFO => {
                    // SAFETY: tag `PS_ATTR_IMAGE_INFO` selects `attr.value` as `*mut SECTION_IMAGE_INFORMATION`.
                    let dst = unsafe {
                        attr.nested_user_out_union::<nk_ntabi::mm::SECTION_IMAGE_INFORMATION>(
                            core::ptr::with_exposed_provenance_mut(attr.value),
                            rq,
                        )
                    };
                    let ret = attr.nested_user_out(ret_field, rq);
                    out_image_info = Some((dst, attr.size, ret));
                }
                _ => {}
            }
        }
    }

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
            None => return Err(STATUS_INVALID_PARAMETER),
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

    let parent_ref: Option<ObRef<process::Process>> = if let Some(ph) = parent_handle {
        Some(
            handle::reference_typed::<process::Process>(
                nk_ntabi::ob::Handle::from_u64(ph),
                PROCESS_CREATE_PROCESS,
                hmode,
            )?
            .0,
        )
    } else {
        None
    };
    let parent_ptr = parent_ref
        .as_ref()
        .map_or_else(|| process::PsGetCurrentProcess(), ObRef::as_ptr);

    let token_ref: Option<ObRef<crate::se::token::TokenBody>> = if let Some(th) = token_handle {
        let (r, _) = handle::reference_typed::<crate::se::token::TokenBody>(
            nk_ntabi::ob::Handle::from_u64(th),
            TOKEN_ASSIGN_PRIMARY,
            hmode,
        )?;
        if r.token().token_type != nk_se::token::TokenType::Primary {
            return Err(STATUS_BAD_TOKEN_TYPE);
        }
        let priv_ok = crate::se::access::SeSinglePrivilegeCheck(
            nk_ntabi::se::LUID {
                LowPart: nk_se::token::SE_ASSIGNPRIMARYTOKEN_PRIVILEGE as u32,
                HighPart: 0,
            },
            mode,
        );
        if priv_ok == 0 {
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
                return Err(STATUS_PRIVILEGE_NOT_HELD);
            }
        }
        Some(r)
    } else {
        None
    };

    let mut job_refs: Vec<ObRef<job::Job>> = Vec::new();
    for jh in job_handles {
        let (r, _) = handle::reference_typed::<job::Job>(
            nk_ntabi::ob::Handle::from_u64(jh),
            JOB_OBJECT_ASSIGN_PROCESS,
            hmode,
        )?;
        job_refs.push(r);
    }

    let initial_session_id = if (process_flags & PROCESS_CREATE_FLAGS_CREATE_SESSION) != 0 {
        if rq.is_user()
            && crate::se::access::SeSinglePrivilegeCheck(
                nk_ntabi::se::LUID {
                    LowPart: nk_se::token::SE_TCB_PRIVILEGE as u32,
                    HighPart: 0,
                },
                mode,
            ) == 0
        {
            return Err(STATUS_PRIVILEGE_NOT_HELD);
        }
        session::alloc_session_id()
    } else if let Some(ref tr) = token_ref {
        tr.session_id()
    } else {
        // SAFETY: `parent_ptr` is a live `EPROCESS`.
        unsafe { process::PsGetProcessSessionId(parent_ptr) }
    };
    let inherit_handles = (process_flags & PROCESS_CREATE_FLAGS_INHERIT_HANDLES) != 0;
    let bulk_inherit = inherit_handles && !has_handle_list;
    let explicit_token = if let Some(tr) = token_ref {
        let dup = tr
            .duplicate(nk_se::token::TokenType::Primary, 0, false)
            .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
        Some(dup.into_untyped())
    } else {
        None
    };

    // SAFETY: `parent_ptr` is live; enforce caller `mode` when opening the image (`SEC-7`).
    let (proc_ref, params_va) = unsafe {
        user::create_process_with_params_as(
            &image_path,
            captured_params.as_ref(),
            parent_ptr,
            bulk_inherit,
            initial_session_id,
            mode,
            explicit_token,
        )
    }?;
    if let Some(sd) = proc_assigned_sd {
        // SAFETY: `proc_ref` is a live `PROCESS_TYPE` object.
        if !unsafe { crate::ob::security::set(proc_ref.as_ptr().cast(), &sd) } {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
    }

    let caller_suspended = (thread_flags & THREAD_CREATE_FLAGS_CREATE_SUSPENDED) != 0;

    let setup_res = (|| -> Result<ObRef<crate::ke::thread::Thread>, NTSTATUS> {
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

        if initial_session_id != 0 {
            // SAFETY: `proc_ref` is live.
            let st = unsafe { session::set_process_session(proc_ref.as_ptr(), initial_session_id) };
            if !nt_success(st) {
                return Err(st);
            }
        }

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
            // SAFETY: `proc_ref` is a live non-System `EPROCESS`.
            unsafe { user::mark_process_terminated(proc_ref.as_ptr(), STATUS_CANCELLED) };
            return Err(st);
        }
    };

    if !caller_suspended {
        // SAFETY: `th_ref` is a live suspended `ETHREAD`.
        unsafe { crate::ke::thread::resume_thread(th_ref.as_ptr()) };
    }
    Ok(STATUS_SUCCESS)
}
