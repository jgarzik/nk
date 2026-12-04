//! User-mode process & thread information queries, termination, creation,
//! and resume/suspend.

#![allow(non_snake_case)]

use super::{process, user};
use crate::ke::thread;
use crate::ob::{handle, object};
use crate::svc::capture;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::size_of;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::ob::OBJECT_ATTRIBUTES;
use nk_ntabi::process as proc_layout;
use nk_ntabi::status::*;
use nk_ntabi::thread as thread_layout;
use nk_ntabi::user::*;
use nk_ob::handles::Attributes;

use nk_ntabi::ob::OBJ_INHERIT;
const THREAD_CREATE_FLAGS_CREATE_SUSPENDED: u32 = 0x1;

/// `STATUS_PORT_NOT_SET` (returned by `ProcessDebugObjectHandle` when no debugger is attached).
const STATUS_PORT_NOT_SET: NTSTATUS = 0xC000_0353u32 as NTSTATUS;

/// Write `bytes` to caller buffer `(buf, len)` with optional `return_length`,
/// returning `STATUS_INFO_LENGTH_MISMATCH` if `len < bytes.len()`.
fn write_info_out(
    mut buf: capture::UserOutBuf<'_>,
    len: u32,
    return_length: capture::UserOut<'_, u32>,
    bytes: &[u8],
) -> Result<NTSTATUS, NTSTATUS> {
    let needed = bytes.len() as u32;
    return_length.write_opt(needed)?;
    if (len as usize) < bytes.len() {
        return Ok(STATUS_INFO_LENGTH_MISMATCH);
    }
    buf.copy_from_slice(bytes)?;
    Ok(STATUS_SUCCESS)
}

/// [`NtTerminateProcess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwterminateprocess).
pub fn terminate_process(
    rq: &capture::Requestor<'_>,
    process_handle: nk_ntabi::ob::Handle,
    exit_status: NTSTATUS,
) -> Result<NTSTATUS, NTSTATUS> {
    if process_handle.is_null() {
        let me_proc = process::PsGetCurrentProcess();
        // SAFETY: current process is live for the duration of this syscall.
        unsafe { user::terminate_other_threads(me_proc, exit_status) };
        return Ok(STATUS_SUCCESS);
    }
    if process_handle == nk_ntabi::ob::Handle::CURRENT_PROCESS {
        if rq.is_user() || !crate::ke::thread::callback_frame().is_null() {
            user::request_terminate_current_process(exit_status);
            return Ok(STATUS_SUCCESS);
        }
        // SAFETY: direct kernel-mode `ZwTerminateProcess(-1)` with no active
        // callback frames or live NK guards.
        unsafe { user::terminate_current_process(exit_status) };
    }
    let (target, _) = handle::reference_typed::<process::Process>(
        process_handle,
        PROCESS_TERMINATE,
        rq.handle_mode(),
    )?;
    let me_proc = process::PsGetCurrentProcess();
    if target.as_ptr() == me_proc {
        drop(target);
        if rq.is_user() || !crate::ke::thread::callback_frame().is_null() {
            user::request_terminate_current_process(exit_status);
            return Ok(STATUS_SUCCESS);
        }
        // SAFETY: `target` dropped; direct kernel-mode self-termination with
        // no active callback frames or live NK guards.
        unsafe { user::terminate_current_process(exit_status) };
    }
    // SAFETY: `target` holds a live reference to `EPROCESS`.
    unsafe { user::mark_process_terminated(target.as_ptr(), exit_status) };
    Ok(STATUS_SUCCESS)
}

/// `NtGetNextProcess`: enumerate live processes in PID order.
pub fn get_next_process(
    rq: &capture::Requestor<'_>,
    process_handle: nk_ntabi::ob::Handle,
    desired_access: u32,
    handle_attributes: u32,
    _flags: u32,
    new_process_handle: capture::UserOut<'_, nk_ntabi::ob::Handle>,
) -> Result<NTSTATUS, NTSTATUS> {
    let mode = rq.raw_mode();
    let hmode = rq.handle_mode();
    let after_pid: u64 = if process_handle.is_null() {
        0
    } else {
        let (prev, _) = handle::reference_typed::<process::Process>(process_handle, 0, hmode)?;
        // SAFETY: `prev` holds a live `EPROCESS`.
        unsafe {
            prev.as_ptr()
                .cast::<u8>()
                .add(nk_ntabi::process::UNIQUE_PROCESS_ID)
                .cast::<u64>()
                .read()
        }
    };
    let (procs, _) = super::cid::snapshot_all();
    let mut candidates: alloc::vec::Vec<(u64, usize)> = procs
        .iter()
        .enumerate()
        .filter_map(|(idx, p)| {
            // SAFETY: `p` holds a live `EPROCESS`.
            let pid = unsafe {
                p.as_ptr()
                    .cast::<u8>()
                    .add(nk_ntabi::process::UNIQUE_PROCESS_ID)
                    .cast::<u64>()
                    .read()
            };
            (pid > after_pid).then_some((pid, idx))
        })
        .collect();
    candidates.sort_unstable_by_key(|&(pid, _)| pid);
    for (_, idx) in candidates {
        let next = &procs[idx];
        let mut h_out = nk_ntabi::ob::Handle::NULL;
        // SAFETY: `next` holds a live `EPROCESS`; enforces `SeAccessCheck` for `UserMode`.
        let st = unsafe {
            crate::ob::handle::ObOpenObjectByPointer(
                next.as_ptr().cast(),
                handle_attributes,
                core::ptr::null_mut(),
                desired_access,
                &raw const object::PROCESS_TYPE,
                mode,
                &raw mut h_out,
            )
        };
        if st == STATUS_ACCESS_DENIED {
            continue;
        }
        if st != STATUS_SUCCESS {
            return Err(st);
        }
        if let Err(err) = new_process_handle.write(h_out) {
            let _ = handle::close_for(h_out.as_u64(), hmode);
            return Err(err);
        }
        return Ok(STATUS_SUCCESS);
    }
    Err(STATUS_NO_MORE_ENTRIES)
}

/// `NtGetNextThread`: enumerate live threads belonging to `process_handle` in TID order.
pub fn get_next_thread(
    rq: &capture::Requestor<'_>,
    process_handle: nk_ntabi::ob::Handle,
    thread_handle: nk_ntabi::ob::Handle,
    desired_access: u32,
    handle_attributes: u32,
    _flags: u32,
    new_thread_handle: capture::UserOut<'_, nk_ntabi::ob::Handle>,
) -> Result<NTSTATUS, NTSTATUS> {
    const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
    let mode = rq.raw_mode();
    let hmode = rq.handle_mode();
    let req_access = if rq.is_user() {
        PROCESS_QUERY_INFORMATION
    } else {
        0
    };
    let (proc_ref, _) =
        handle::reference_typed::<process::Process>(process_handle, req_access, hmode)?;
    // SAFETY: `proc_ref` holds a live `EPROCESS`.
    let target_pid = unsafe {
        proc_ref
            .as_ptr()
            .cast::<u8>()
            .add(nk_ntabi::process::UNIQUE_PROCESS_ID)
            .cast::<u64>()
            .read()
    };
    let after_tid: u64 = if thread_handle.is_null() {
        0
    } else {
        let (prev, _) = handle::reference_typed::<thread::Thread>(thread_handle, 0, hmode)?;
        // SAFETY: `prev` holds a live `ETHREAD`.
        let cid = unsafe {
            prev.as_ptr()
                .cast::<u8>()
                .add(nk_ntabi::thread::CID)
                .cast::<[u64; 2]>()
                .read_unaligned()
        };
        if cid[0] != target_pid {
            return Err(STATUS_INVALID_PARAMETER);
        }
        cid[1]
    };
    let (_, threads) = super::cid::snapshot_all();
    let mut best: Option<(u64, usize)> = None;
    for (idx, t) in threads.iter().enumerate() {
        // SAFETY: `t` holds a live `ETHREAD`.
        let cid = unsafe {
            t.as_ptr()
                .cast::<u8>()
                .add(nk_ntabi::thread::CID)
                .cast::<[u64; 2]>()
                .read_unaligned()
        };
        if cid[0] == target_pid && cid[1] > after_tid && best.is_none_or(|(btid, _)| cid[1] < btid)
        {
            best = Some((cid[1], idx));
        }
    }
    let (_, idx) = best.ok_or(STATUS_NO_MORE_ENTRIES)?;
    let next = &threads[idx];
    let mut h_out = nk_ntabi::ob::Handle::NULL;
    // SAFETY: `next` holds a live `ETHREAD`; enforces `SeAccessCheck` for `UserMode`.
    let st = unsafe {
        crate::ob::handle::ObOpenObjectByPointer(
            next.as_ptr().cast(),
            handle_attributes,
            core::ptr::null_mut(),
            desired_access,
            &raw const object::THREAD_TYPE,
            mode,
            &raw mut h_out,
        )
    };
    if st != STATUS_SUCCESS {
        return Err(st);
    }
    if let Err(err) = new_thread_handle.write(h_out) {
        let _ = handle::close_for(h_out.as_u64(), hmode);
        return Err(err);
    }
    Ok(STATUS_SUCCESS)
}

/// [`NtQueryInformationProcess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwqueryinformationprocess).
pub fn query_information_process(
    rq: &capture::Requestor<'_>,
    process_handle: nk_ntabi::ob::Handle,
    class: u32,
    information: capture::UserInOutBuf<'_>,
    length: u32,
    return_length: capture::UserOut<'_, u32>,
) -> Result<NTSTATUS, NTSTATUS> {
    let (target, info) =
        handle::reference_typed::<process::Process>(process_handle, 0, rq.handle_mode())?;
    if rq.is_user()
        && (info.granted & (PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION)) == 0
    {
        return Err(STATUS_ACCESS_DENIED);
    }
    let proc_body = target.as_ptr();
    let proc_raw = proc_body.cast::<u8>();
    match class {
        PROCESS_BASIC_INFORMATION_CLASS => {
            const BASIC_LEN: u32 = size_of::<PROCESS_BASIC_INFORMATION>() as u32;
            const EXT_LEN: u32 = BASIC_LEN + 16; // `PROCESS_EXTENDED_BASIC_INFORMATION` (64 bytes)
            if length != BASIC_LEN && length != EXT_LEN {
                let _ = return_length.write_opt(BASIC_LEN);
                return Ok(STATUS_INFO_LENGTH_MISMATCH);
            }
            let out_buf = information.into_out();
            // SAFETY: `proc_body` is a live `EPROCESS` referenced by `target`.
            let pbi = unsafe {
                PROCESS_BASIC_INFORMATION {
                    ExitStatus: core::sync::atomic::AtomicU32::from_ptr(
                        proc_raw.add(proc_layout::EXIT_STATUS).cast::<u32>(),
                    )
                    .load(core::sync::atomic::Ordering::Acquire)
                        as NTSTATUS,
                    _pad0: 0,
                    PebBaseAddress: proc_raw.add(proc_layout::PEB).cast::<*mut PEB>().read(),
                    AffinityMask: crate::ke::smp::online() as usize,
                    BasePriority: i32::from(
                        core::sync::atomic::AtomicU8::from_ptr(
                            proc_raw.add(proc_layout::BASE_PRIORITY),
                        )
                        .load(core::sync::atomic::Ordering::Acquire) as i8,
                    ),
                    _pad1: 0,
                    UniqueProcessId: proc_raw
                        .add(proc_layout::UNIQUE_PROCESS_ID)
                        .cast::<usize>()
                        .read(),
                    InheritedFromUniqueProcessId: proc_raw
                        .add(proc_layout::INHERITED_FROM_UNIQUE_PROCESS_ID)
                        .cast::<usize>()
                        .read(),
                }
            };
            // SAFETY: `pbi` is a plain `#[repr(C)]` struct.
            let pbi_bytes = unsafe {
                core::slice::from_raw_parts(
                    (&raw const pbi).cast::<u8>(),
                    size_of::<PROCESS_BASIC_INFORMATION>(),
                )
            };
            if length == EXT_LEN {
                let mut ext = [0u8; 64];
                ext[0..8].copy_from_slice(&u64::from(EXT_LEN).to_le_bytes());
                ext[8..56].copy_from_slice(pbi_bytes);
                write_info_out(out_buf, length, return_length, &ext)
            } else {
                write_info_out(out_buf, length, return_length, pbi_bytes)
            }
        }
        PROCESS_TIMES_CLASS => {
            // SAFETY: `proc_body` is live.
            let create = unsafe { proc_raw.add(proc_layout::CREATE_TIME).cast::<i64>().read() };
            let times: [i64; 4] = [create, 0, 0, 0];
            // SAFETY: `[i64; 4]` is 32 contiguous bytes.
            let bytes = unsafe { core::slice::from_raw_parts(times.as_ptr().cast::<u8>(), 32) };
            write_info_out(information.into_out(), length, return_length, bytes)
        }
        PROCESS_DEBUG_PORT_CLASS | PROCESS_WOW64_INFORMATION_CLASS => {
            let zero = 0u64.to_le_bytes();
            write_info_out(information.into_out(), length, return_length, &zero)
        }
        PROCESS_DEBUG_OBJECT_HANDLE_CLASS => Err(STATUS_PORT_NOT_SET),
        PROCESS_DEBUG_FLAGS_CLASS => {
            let val = 1u32.to_le_bytes();
            write_info_out(information.into_out(), length, return_length, &val)
        }
        PROCESS_DEFAULT_HARD_ERROR_MODE_CLASS => {
            // SAFETY: `proc_body` is live.
            let v = unsafe { process::user_state(proc_body) }.map_or(0u32, |s| {
                s.default_hard_error_mode
                    .load(core::sync::atomic::Ordering::Acquire)
            });
            let val = v.to_le_bytes();
            write_info_out(information.into_out(), length, return_length, &val)
        }
        PROCESS_BREAK_ON_TERMINATION_CLASS => {
            // SAFETY: `proc_body` is live.
            let v = unsafe { process::user_state(proc_body) }.map_or(0u32, |s| {
                s.break_on_termination
                    .load(core::sync::atomic::Ordering::Acquire)
            });
            let val = v.to_le_bytes();
            write_info_out(information.into_out(), length, return_length, &val)
        }
        PROCESS_SESSION_INFORMATION_CLASS => {
            // SAFETY: `proc_body` is live.
            let sid = unsafe { process::PsGetProcessSessionId(proc_body) };
            let val = sid.to_le_bytes();
            write_info_out(information.into_out(), length, return_length, &val)
        }
        PROCESS_SUBSYSTEM_INFORMATION_CLASS => {
            let val = 0u32.to_le_bytes();
            write_info_out(information.into_out(), length, return_length, &val)
        }
        23 => {
            let (drive_map, drive_type) = crate::ob::query_dos_device_map();
            let mut dm = [0u8; size_of::<proc_layout::PROCESS_DEVICEMAP_INFORMATION_QUERY>()];
            dm[0..4].copy_from_slice(&drive_map.to_le_bytes());
            dm[4..36].copy_from_slice(&drive_type);
            write_info_out(information.into_out(), length, return_length, &dm)
        }
        28 => {
            let val = 0u32.to_le_bytes();
            write_info_out(information.into_out(), length, return_length, &val)
        }
        PROCESS_EXECUTE_FLAGS_CLASS => {
            // SAFETY: `proc_body` is live.
            let v = unsafe { process::user_state(proc_body) }.map_or(0x0Au32, |s| {
                s.execute_flags.load(core::sync::atomic::Ordering::Acquire)
            });
            let val = v.to_le_bytes();
            write_info_out(information.into_out(), length, return_length, &val)
        }
        PROCESS_PRIORITY_CLASS => {
            // SAFETY: `proc_body` is live.
            let packed = unsafe {
                if let Some(s) = process::user_state(proc_body) {
                    s.priority_class.load(core::sync::atomic::Ordering::Acquire)
                } else {
                    u16::from(process::PsGetProcessPriorityClass(proc_body)) << 8
                }
            };
            let val = packed.to_le_bytes();
            write_info_out(information.into_out(), length, return_length, &val)
        }
        PROCESS_HANDLE_COUNT_CLASS => {
            // SAFETY: `proc_body` is live.
            let cnt = unsafe { handle::process_handle_count(proc_body) };
            let val = cnt.to_le_bytes();
            write_info_out(information.into_out(), length, return_length, &val)
        }
        49 => {
            // SAFETY: `proc_body` is live.
            let v = unsafe { process::user_state(proc_body) }.map_or(0u64, |s| {
                s.console_host_process
                    .load(core::sync::atomic::Ordering::Acquire)
            });
            let val = v.to_le_bytes();
            write_info_out(information.into_out(), length, return_length, &val)
        }
        71 => {
            // SAFETY: `proc_body` is live.
            let v = unsafe { process::user_state(proc_body) }.map_or(0u32, |s| {
                s.raise_on_invalid_handle_close
                    .load(core::sync::atomic::Ordering::Acquire)
            });
            let val = v.to_le_bytes();
            write_info_out(information.into_out(), length, return_length, &val)
        }
        92 => {
            // SAFETY: `proc_body` is live.
            let seq = unsafe {
                proc_raw
                    .add(proc_layout::UNIQUE_PROCESS_ID)
                    .cast::<u64>()
                    .read()
            };
            let val = seq.to_le_bytes();
            write_info_out(information.into_out(), length, return_length, &val)
        }
        1 => {
            if length != 48 && length != 88 {
                let _ = return_length.write_opt(48u32);
                return Ok(STATUS_INFO_LENGTH_MISMATCH);
            }
            let mut out = [0u8; 88];
            let pool_lim: usize = 256 * 1024 * 1024;
            let ws_min: usize = 200 * 1024;
            let ws_max: usize = 512 * 1024 * 1024;
            let pf_lim: usize = usize::MAX;
            out[0..8].copy_from_slice(&pool_lim.to_le_bytes());
            out[8..16].copy_from_slice(&pool_lim.to_le_bytes());
            out[16..24].copy_from_slice(&ws_min.to_le_bytes());
            out[24..32].copy_from_slice(&ws_max.to_le_bytes());
            out[32..40].copy_from_slice(&pf_lim.to_le_bytes());
            write_info_out(
                information.into_out(),
                length,
                return_length,
                &out[..length as usize],
            )
        }
        3 => {
            if length != 88 && length != 96 && length != 112 {
                let _ = return_length.write_opt(88u32);
                return Ok(STATUS_INFO_LENGTH_MISMATCH);
            }
            let mut out = [0u8; 112];
            let ws: usize = 16 * 1024 * 1024;
            let vs: usize = 64 * 1024 * 1024;
            out[0..8].copy_from_slice(&vs.to_le_bytes());
            out[8..16].copy_from_slice(&vs.to_le_bytes());
            out[24..32].copy_from_slice(&ws.to_le_bytes());
            out[32..40].copy_from_slice(&ws.to_le_bytes());
            out[72..80].copy_from_slice(&ws.to_le_bytes());
            out[80..88].copy_from_slice(&ws.to_le_bytes());
            out[88..96].copy_from_slice(&ws.to_le_bytes());
            write_info_out(
                information.into_out(),
                length,
                return_length,
                &out[..length as usize],
            )
        }
        PROCESS_COOKIE_CLASS => {
            if rq.is_user() && !core::ptr::eq(proc_body, process::PsGetCurrentProcess()) {
                return Err(STATUS_INVALID_PARAMETER);
            }
            // SAFETY: `proc_body` is live.
            let cookie =
                unsafe { process::user_state(proc_body) }.map_or(0x4E4B_0001u32, |s| s.cookie);
            let val = cookie.to_le_bytes();
            write_info_out(information.into_out(), length, return_length, &val)
        }
        37 => {
            // SAFETY: `proc_body` is live.
            let info = unsafe { process::user_state(proc_body) }
                .map(|s| s.image_info)
                .ok_or(STATUS_INVALID_INFO_CLASS)?;
            // SAFETY: `SECTION_IMAGE_INFORMATION` is a plain `#[repr(C)]` struct.
            let bytes = unsafe {
                core::slice::from_raw_parts(
                    (&raw const info).cast::<u8>(),
                    size_of::<nk_ntabi::mm::SECTION_IMAGE_INFORMATION>(),
                )
            };
            write_info_out(information.into_out(), length, return_length, bytes)
        }
        PROCESS_IMAGE_FILE_NAME_CLASS | PROCESS_IMAGE_FILE_NAME_WIN32_CLASS => {
            // SAFETY: `proc_body` is live; `image_path` is immutable after creation.
            let path: &[u16] =
                unsafe { process::user_state(proc_body) }.map_or(&[], |s| s.image_path.as_slice());
            let str_bytes = path.len() * 2;
            let total = size_of::<UNICODE_STRING>() + str_bytes + 2;
            return_length.write_opt(total as u32)?;
            if (length as usize) < total {
                return Ok(STATUS_INFO_LENGTH_MISMATCH);
            }
            let info_addr = information.addr();
            if rq.is_user() && !crate::mm::user::in_range(info_addr, total) {
                return Err(STATUS_ACCESS_VIOLATION);
            }
            let buf_va = info_addr
                .checked_add(size_of::<UNICODE_STRING>())
                .ok_or(STATUS_ACCESS_VIOLATION)?;
            let us_len = u16::try_from(str_bytes).map_err(|_| STATUS_NAME_TOO_LONG)?;
            let us_max = u16::try_from(str_bytes + 2).map_err(|_| STATUS_NAME_TOO_LONG)?;
            let us = UNICODE_STRING {
                Length: us_len,
                MaximumLength: us_max,
                Buffer: core::ptr::with_exposed_provenance_mut(buf_va),
            };
            let mut out = crate::rt::try_vec_with_capacity::<u8>(total)?;
            // SAFETY: `UNICODE_STRING` is plain data.
            out.extend_from_slice(unsafe {
                core::slice::from_raw_parts(
                    (&raw const us).cast::<u8>(),
                    size_of::<UNICODE_STRING>(),
                )
            });
            for &unit in path {
                out.extend_from_slice(&unit.to_le_bytes());
            }
            out.extend_from_slice(&0u16.to_le_bytes());
            let mut out_buf = information.into_out();
            out_buf.copy_from_slice(&out)?;
            Ok(STATUS_SUCCESS)
        }
        PROCESS_MITIGATION_POLICY_CLASS => {
            if !(8..=64).contains(&length) {
                return Err(STATUS_INFO_LENGTH_MISMATCH);
            }
            let (policy_u32, out_buf) = information.read_for_write::<u32>()?;
            let policy = policy_u32 as usize;
            if policy >= user::MAX_MITIGATION_POLICIES {
                return Err(STATUS_INVALID_PARAMETER);
            }
            let mut buf = [0u8; 64];
            buf[0..4].copy_from_slice(&policy_u32.to_le_bytes());
            // SAFETY: `proc_body` is live.
            let stored = unsafe { process::user_state(proc_body) }.map_or(0u64, |s| {
                s.mitigation_policies[policy].load(core::sync::atomic::Ordering::Acquire)
            });
            let payload_len = (length as usize - 4).min(8);
            buf[4..4 + payload_len].copy_from_slice(&stored.to_le_bytes()[..payload_len]);
            write_info_out(out_buf, length, return_length, &buf[..length as usize])
        }
        61 => {
            if length != 1 {
                let _ = return_length.write_opt(1u32);
                return Ok(STATUS_INFO_LENGTH_MISMATCH);
            }
            write_info_out(information.into_out(), length, return_length, &[0u8])
        }
        _ => Err(STATUS_INVALID_INFO_CLASS),
    }
}

/// [`NtSetInformationProcess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwsetinformationprocess).
pub fn set_information_process(
    rq: &capture::Requestor<'_>,
    process_handle: nk_ntabi::ob::Handle,
    class: u32,
    information: capture::UserInOutBuf<'_>,
    length: u32,
) -> Result<NTSTATUS, NTSTATUS> {
    let mode = rq.raw_mode();
    let (target, _) = handle::reference_typed::<process::Process>(
        process_handle,
        PROCESS_SET_INFORMATION,
        rq.handle_mode(),
    )?;
    if information.is_null() && length != 0 {
        return Err(STATUS_ACCESS_VIOLATION);
    }
    let proc_body = target.as_ptr();
    // SAFETY: `target` keeps `proc_body` alive.
    let state = unsafe { process::user_state(proc_body) };
    match class {
        PROCESS_DEFAULT_HARD_ERROR_MODE_CLASS => {
            if length != 4 {
                return Err(STATUS_INFO_LENGTH_MISMATCH);
            }
            let val = information.read::<u32>()?;
            if let Some(s) = state {
                s.default_hard_error_mode
                    .store(val, core::sync::atomic::Ordering::Release);
            }
            Ok(STATUS_SUCCESS)
        }
        PROCESS_PRIORITY_CLASS => {
            if length != 2 {
                return Err(STATUS_INFO_LENGTH_MISMATCH);
            }
            let bytes = information.read::<[u8; 2]>()?;
            if bytes[1] == 0 || bytes[1] > 6 {
                return Err(STATUS_INVALID_PARAMETER);
            }
            if bytes[1] == 4
                && rq.is_user()
                && crate::se::access::SeSinglePrivilegeCheck(
                    nk_ntabi::se::LUID {
                        LowPart: nk_se::token::SE_INC_BASE_PRIORITY_PRIVILEGE as u32,
                        HighPart: 0,
                    },
                    mode,
                ) == 0
            {
                return Err(STATUS_PRIVILEGE_NOT_HELD);
            }
            // SAFETY: `proc_body` is live.
            unsafe { process::PsSetProcessPriorityClass(proc_body, bytes[1]) };
            if let Some(s) = state {
                s.priority_class.store(
                    u16::from_le_bytes(bytes),
                    core::sync::atomic::Ordering::Release,
                );
            }
            Ok(STATUS_SUCCESS)
        }
        PROCESS_BREAK_ON_TERMINATION_CLASS => {
            if rq.is_user()
                && crate::se::access::SeSinglePrivilegeCheck(
                    nk_ntabi::se::LUID {
                        LowPart: nk_se::token::SE_DEBUG_PRIVILEGE as u32,
                        HighPart: 0,
                    },
                    mode,
                ) == 0
            {
                return Err(STATUS_PRIVILEGE_NOT_HELD);
            }
            if length != 4 {
                return Err(STATUS_INFO_LENGTH_MISMATCH);
            }
            let val = information.read::<u32>()?;
            if let Some(s) = state {
                s.break_on_termination
                    .store(u32::from(val != 0), core::sync::atomic::Ordering::Release);
            }
            Ok(STATUS_SUCCESS)
        }
        PROCESS_SESSION_INFORMATION_CLASS => {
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
            if length != 4 {
                return Err(STATUS_INFO_LENGTH_MISMATCH);
            }
            let sid = information.read::<u32>()?;
            // SAFETY: `target` keeps `proc_body` alive.
            Ok(unsafe { super::session::set_process_session(proc_body, sid) })
        }
        PROCESS_EXECUTE_FLAGS_CLASS => {
            const MEM_EXECUTE_OPTION_PERMANENT: u32 = 0x08;
            if length != 4 {
                return Err(STATUS_INFO_LENGTH_MISMATCH);
            }
            let val = information.read::<u32>()?;
            if let Some(s) = state {
                let updated = s.execute_flags.try_update(
                    core::sync::atomic::Ordering::AcqRel,
                    core::sync::atomic::Ordering::Acquire,
                    |old| {
                        if rq.is_user() && (old & MEM_EXECUTE_OPTION_PERMANENT) != 0 {
                            None
                        } else {
                            Some(val)
                        }
                    },
                );
                if updated.is_err() {
                    return Err(STATUS_ACCESS_DENIED);
                }
            }
            Ok(STATUS_SUCCESS)
        }
        PROCESS_MITIGATION_POLICY_CLASS => {
            if !(8..=64).contains(&length) {
                return Err(STATUS_INFO_LENGTH_MISMATCH);
            }
            let mut buf = [0u8; 64];
            let _ = information.copy_to_slice_for_write(&mut buf[..length as usize])?;
            let policy = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
            if policy >= user::MAX_MITIGATION_POLICIES {
                return Err(STATUS_INVALID_PARAMETER);
            }
            let mut payload = [0u8; 8];
            let payload_len = (length as usize - 4).min(8);
            payload[..payload_len].copy_from_slice(&buf[4..4 + payload_len]);
            let new_val = u64::from_le_bytes(payload);
            if let Some(s) = state {
                let updated = s.mitigation_policies[policy].try_update(
                    core::sync::atomic::Ordering::AcqRel,
                    core::sync::atomic::Ordering::Acquire,
                    |old| {
                        if rq.is_user() && (old & !new_val) != 0 {
                            None
                        } else {
                            Some(new_val)
                        }
                    },
                );
                if updated.is_err() {
                    return Err(STATUS_ACCESS_DENIED);
                }
            }
            Ok(STATUS_SUCCESS)
        }
        5 => {
            if length != 4 {
                return Err(STATUS_INFO_LENGTH_MISMATCH);
            }
            let prio = information.read::<i32>()?;
            let clamped = prio.clamp(1, 31) as u8;
            let allow_raise = !rq.is_user()
                || crate::se::access::SeSinglePrivilegeCheck(
                    nk_ntabi::se::LUID {
                        LowPart: nk_se::token::SE_INC_BASE_PRIORITY_PRIVILEGE as u32,
                        HighPart: 0,
                    },
                    mode,
                ) != 0;
            // SAFETY: `target` keeps `proc_body` alive.
            let atom = unsafe {
                core::sync::atomic::AtomicU8::from_ptr(
                    proc_body.cast::<u8>().add(nk_ntabi::process::BASE_PRIORITY),
                )
            };
            if allow_raise {
                atom.store(clamped, core::sync::atomic::Ordering::Release);
            } else {
                let mut cur = atom.load(core::sync::atomic::Ordering::Acquire);
                loop {
                    if prio > i32::from(cur) {
                        return Err(STATUS_PRIVILEGE_NOT_HELD);
                    }
                    match atom.compare_exchange_weak(
                        cur,
                        clamped,
                        core::sync::atomic::Ordering::AcqRel,
                        core::sync::atomic::Ordering::Acquire,
                    ) {
                        Ok(_) => break,
                        Err(now) => cur = now,
                    }
                }
            }
            Ok(STATUS_SUCCESS)
        }
        8 => {
            if length != size_of::<*mut c_void>() as u32
                && length != (size_of::<*mut c_void>() * 2) as u32
            {
                return Err(STATUS_INFO_LENGTH_MISMATCH);
            }
            let port_h = information.read::<*mut c_void>()?;
            if !port_h.is_null() {
                let _ = handle::reference_for(
                    port_h as u64,
                    Some(&raw const object::ALPC_PORT_TYPE),
                    0,
                    rq.handle_mode(),
                )?;
            }
            Ok(STATUS_SUCCESS)
        }
        25 => {
            if length < 1 {
                return Err(STATUS_INFO_LENGTH_MISMATCH);
            }
            let _ = information.read::<u8>()?;
            Ok(STATUS_SUCCESS)
        }
        35 => {
            // SAFETY: `target` keeps `proc_body` alive.
            unsafe { set_process_tls_information(rq, proc_body, information, length) }
        }
        49 => {
            if length != size_of::<u64>() as u32 {
                return Err(STATUS_INFO_LENGTH_MISMATCH);
            }
            let val = information.read::<u64>()?;
            if let Some(s) = state {
                s.console_host_process
                    .store(val, core::sync::atomic::Ordering::Release);
            }
            Ok(STATUS_SUCCESS)
        }
        54 => {
            if length != 4 {
                return Err(STATUS_INFO_LENGTH_MISMATCH);
            }
            let _ = information.read::<u32>()?;
            Ok(STATUS_SUCCESS)
        }
        68 => Ok(STATUS_SUCCESS),
        71 => {
            if length != 4 {
                return Err(STATUS_INFO_LENGTH_MISMATCH);
            }
            let val = information.read::<u32>()?;
            if let Some(s) = state {
                s.raise_on_invalid_handle_close
                    .store(val, core::sync::atomic::Ordering::Release);
            }
            Ok(STATUS_SUCCESS)
        }
        _ => Err(STATUS_NOT_IMPLEMENTED),
    }
}

/// Implement `NtSetInformationProcess(ProcessTlsInformation = 35)` (single-fetch).
///
/// # Safety
/// `proc_body` is a live `EPROCESS`.
unsafe fn set_process_tls_information(
    rq: &capture::Requestor<'_>,
    proc_body: *mut process::Process,
    information: capture::UserInOutBuf<'_>,
    length: u32,
) -> Result<NTSTATUS, NTSTATUS> {
    const HDR_LEN: usize = 16;
    const ENTRY_LEN: usize = 24;
    const OP_REPLACE_INDEX: u32 = 0;
    const OP_REPLACE_VECTOR: u32 = 1;
    const FLAG_REPLACED: u32 = 2;
    const MAX_TLS_INFO_BYTES: usize = 256 * 1024;
    const MAX_TLS_SLOTS: usize = 4096;

    if proc_body != process::PsGetCurrentProcess() {
        return Err(STATUS_ACCESS_DENIED);
    }
    let len = length as usize;
    if len < HDR_LEN {
        return Err(STATUS_INFO_LENGTH_MISMATCH);
    }
    if len > MAX_TLS_INFO_BYTES {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }
    // Single-fetch the validated caller buffer once (`SVC-5`, `SVC-6`).
    let (mut buf, mut out_buf) = information.capture_for_write(len)?;
    let reserved = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let operation = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let count = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]) as usize;
    let index_or_prev_len = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]) as usize;
    if reserved != 0 || (operation != OP_REPLACE_INDEX && operation != OP_REPLACE_VECTOR) {
        return Err(STATUS_INVALID_PARAMETER);
    }
    if index_or_prev_len > MAX_TLS_SLOTS
        || (operation == OP_REPLACE_INDEX && index_or_prev_len >= MAX_TLS_SLOTS)
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let expected = count
        .checked_mul(ENTRY_LEN)
        .and_then(|n| n.checked_add(HDR_LEN))
        .ok_or(STATUS_INFO_LENGTH_MISMATCH)?;
    if len < expected {
        return Err(STATUS_INFO_LENGTH_MISMATCH);
    }
    if rq.is_user() {
        out_buf.copy_from_slice(&buf)?;
    }

    // SAFETY: `proc_body` is a live `EPROCESS`.
    let pid = unsafe {
        proc_body
            .cast::<u8>()
            .add(proc_layout::UNIQUE_PROCESS_ID)
            .cast::<u64>()
            .read()
    };
    let threads = super::cid::snapshot_process_threads(pid);
    let mut live_tebs: Vec<(usize, u64)> = Vec::new();
    for th_ref in &threads {
        let th = th_ref.as_ptr();
        // SAFETY: `th_ref` keeps `th` alive.
        let (state, teb, tid) = unsafe {
            (
                thread::object_field::<u8>(th, thread_layout::STATE).read(),
                thread::object_field::<*mut TEB>(th, thread_layout::TEB).read(),
                thread::object_field::<[u64; 2]>(th, thread_layout::CID).read()[1],
            )
        };
        if state != thread_layout::state::TERMINATED && !teb.is_null() {
            live_tebs.push((teb as usize, tid));
        }
    }

    let mut copy_tmp: Vec<u8> = Vec::new();
    if operation == OP_REPLACE_VECTOR && index_or_prev_len > 0 {
        let copy_bytes = index_or_prev_len
            .checked_mul(8)
            .ok_or(STATUS_INVALID_PARAMETER)?;
        if copy_tmp.try_reserve_exact(copy_bytes).is_err() {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        copy_tmp.resize(copy_bytes, 0);
    }

    let run_tls = || {
        struct PlannedUpdate {
            target_va: usize,
            new_ptr: u64,
            old_out: u64,
            tid: u64,
            off: usize,
        }
        let tls_off = core::mem::offset_of!(TEB, ThreadLocalStoragePointer);
        let mut planned: Vec<PlannedUpdate> = Vec::new();
        let mut status = STATUS_SUCCESS;
        let mut entry_idx = 0usize;
        for &(teb_va, tid) in &live_tebs {
            let Some(teb_tls_va) = teb_va.checked_add(tls_off) else {
                status = STATUS_ACCESS_VIOLATION;
                break;
            };
            // SAFETY: target process is attached; `capture::read` probes user VA.
            let old_vec = match unsafe {
                capture::read::<u64>(
                    core::ptr::with_exposed_provenance(teb_tls_va),
                    nk_ntabi::io::USER_MODE,
                )
            } {
                Ok(v) => v,
                Err(st) => {
                    status = st;
                    break;
                }
            };
            if old_vec == 0 {
                continue;
            }
            if entry_idx >= count {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            let off = HDR_LEN + entry_idx * ENTRY_LEN;
            let new_ptr = u64::from_le_bytes(buf[off + 8..off + 16].try_into().unwrap_or([0; 8]));
            let is_sentinel = old_vec == teb_tls_va as u64;

            let (target_va, old_out) = if operation == OP_REPLACE_VECTOR {
                if !is_sentinel && !copy_tmp.is_empty() {
                    // SAFETY: attached to target process; `capture` probes user VAs.
                    if let Err(st) = unsafe {
                        capture::copy_from_caller(
                            &mut copy_tmp,
                            core::ptr::with_exposed_provenance(old_vec as usize),
                            nk_ntabi::io::USER_MODE,
                        )
                    } {
                        status = st;
                        break;
                    }
                    // SAFETY: attached to target process; `capture` probes user VAs.
                    if let Err(st) = unsafe {
                        capture::copy_to_caller(
                            core::ptr::with_exposed_provenance_mut(new_ptr as usize),
                            &copy_tmp,
                            nk_ntabi::io::USER_MODE,
                        )
                    } {
                        status = st;
                        break;
                    }
                }
                (teb_tls_va, if is_sentinel { 0 } else { old_vec })
            } else {
                if is_sentinel {
                    continue;
                }
                let Some(slot_va) =
                    (old_vec as usize).checked_add(index_or_prev_len.saturating_mul(8))
                else {
                    status = STATUS_ACCESS_VIOLATION;
                    break;
                };
                // SAFETY: attached to target process; `capture::read` probes user VA.
                let old_slot = match unsafe {
                    capture::read::<u64>(
                        core::ptr::with_exposed_provenance(slot_va),
                        nk_ntabi::io::USER_MODE,
                    )
                } {
                    Ok(v) => v,
                    Err(st) => {
                        status = st;
                        break;
                    }
                };
                (slot_va, old_slot)
            };
            if planned.try_reserve(1).is_err() {
                status = STATUS_INSUFFICIENT_RESOURCES;
                break;
            }
            planned.push(PlannedUpdate {
                target_va,
                new_ptr,
                old_out,
                tid,
                off,
            });
            entry_idx += 1;
        }

        if status == STATUS_SUCCESS {
            for u in &planned {
                // SAFETY: attached to target process; `capture::write` probes user VA.
                if let Err(st) = unsafe {
                    capture::write::<u64>(
                        core::ptr::with_exposed_provenance_mut(u.target_va),
                        u.new_ptr,
                        nk_ntabi::io::USER_MODE,
                    )
                } {
                    status = st;
                    break;
                }
                buf[u.off..u.off + 4].copy_from_slice(&FLAG_REPLACED.to_le_bytes());
                buf[u.off + 8..u.off + 16].copy_from_slice(&u.old_out.to_le_bytes());
                buf[u.off + 16..u.off + 24].copy_from_slice(&u.tid.to_le_bytes());
            }
        }
        status
    };
    // SAFETY: `proc_body` is a live `EPROCESS` kept alive by the caller.
    let status = unsafe { process::with_attached_process_ptr(proc_body, run_tls) };
    if status != STATUS_SUCCESS {
        return Err(status);
    }
    out_buf.copy_from_slice(&buf)?;
    Ok(STATUS_SUCCESS)
}

/// [`NtQueryInformationThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwqueryinformationthread).
pub fn query_information_thread(
    rq: &capture::Requestor<'_>,
    thread_handle: nk_ntabi::ob::Handle,
    class: u32,
    mut information: capture::UserOutBuf<'_>,
    length: u32,
    return_length: capture::UserOut<'_, u32>,
) -> Result<NTSTATUS, NTSTATUS> {
    let (target, info) =
        handle::reference_typed::<thread::Thread>(thread_handle, 0, rq.handle_mode())?;
    if rq.is_user()
        && (info.granted & (THREAD_QUERY_INFORMATION | THREAD_QUERY_LIMITED_INFORMATION)) == 0
    {
        return Err(STATUS_ACCESS_DENIED);
    }
    let th = target.as_ptr();
    match class {
        THREAD_BASIC_INFORMATION_CLASS => {
            // SAFETY: `th` is a live `ETHREAD` referenced by `target`.
            let tbi = unsafe {
                let state = thread::object_field::<u8>(th, thread_layout::STATE).read();
                let cid = thread::object_field::<[u64; 2]>(th, thread_layout::CID).read();
                THREAD_BASIC_INFORMATION {
                    ExitStatus: if state == thread_layout::state::TERMINATED {
                        let st = thread::exit_status(th);
                        if st == STATUS_PENDING {
                            STATUS_SUCCESS
                        } else {
                            st
                        }
                    } else {
                        STATUS_PENDING
                    },
                    _pad0: 0,
                    TebBaseAddress: thread::object_field::<*mut TEB>(th, thread_layout::TEB).read(),
                    ClientId: CLIENT_ID {
                        UniqueProcess: core::ptr::with_exposed_provenance_mut(cid[0] as usize),
                        UniqueThread: core::ptr::with_exposed_provenance_mut(cid[1] as usize),
                    },
                    AffinityMask: thread::object_field::<u64>(th, thread_layout::AFFINITY).read()
                        as usize,
                    Priority: i32::from(
                        thread::object_field::<u8>(th, thread_layout::PRIORITY).read() as i8,
                    ),
                    BasePriority: i32::from(
                        thread::object_field::<u8>(th, thread_layout::BASE_PRIORITY).read() as i8,
                    ),
                }
            };
            // SAFETY: plain `#[repr(C)]` struct.
            let bytes = unsafe {
                core::slice::from_raw_parts(
                    (&raw const tbi).cast::<u8>(),
                    size_of::<THREAD_BASIC_INFORMATION>(),
                )
            };
            write_info_out(information, length, return_length, bytes)
        }
        THREAD_TIMES_CLASS => {
            let zeros = [0u8; 32];
            write_info_out(information, length, return_length, &zeros)
        }
        THREAD_QUERY_SET_WIN32_START_ADDRESS_CLASS => {
            // SAFETY: `th` is live.
            let addr =
                unsafe { thread::object_field::<u64>(th, thread_layout::START_ADDRESS).read() };
            let val = addr.to_le_bytes();
            write_info_out(information, length, return_length, &val)
        }
        THREAD_IS_IO_PENDING_CLASS => {
            let val = 0u32.to_le_bytes();
            write_info_out(information, length, return_length, &val)
        }
        20 => {
            // SAFETY: `th` is a live `ETHREAD` referenced by `target`.
            let state = unsafe { thread::object_field::<u8>(th, thread_layout::STATE).read() };
            // SAFETY: `th` is live.
            let term =
                state == thread_layout::state::TERMINATED || unsafe { thread::is_terminating(th) };
            let val = u32::from(term).to_le_bytes();
            write_info_out(information, length, return_length, &val)
        }
        12 => {
            // SAFETY: `th` is a live `ETHREAD` referenced by `target`.
            let proc = unsafe {
                thread::object_field::<*mut process::Process>(th, thread_layout::PROCESS).read()
            };
            // SAFETY: `proc` is the live owning `EPROCESS` of `th`.
            let is_last: u32 = match unsafe { process::user_state(proc) } {
                Some(st) => u32::from(
                    st.active_threads
                        .load(core::sync::atomic::Ordering::Acquire)
                        <= 1,
                ),
                None => 0,
            };
            let val = is_last.to_le_bytes();
            write_info_out(information, length, return_length, &val)
        }
        THREAD_HIDE_FROM_DEBUGGER_CLASS => {
            // SAFETY: `th` is live.
            let val = [u8::from(unsafe { thread::hide_from_debugger(th) })];
            write_info_out(information, length, return_length, &val)
        }
        THREAD_IDEAL_PROCESSOR_CLASS => {
            // SAFETY: `th` is live.
            let val = unsafe { thread::ideal_processor(th) }.to_le_bytes();
            write_info_out(information, length, return_length, &val)
        }
        THREAD_NAME_INFORMATION_CLASS => {
            // SAFETY: `th` is live.
            let name = unsafe { thread::name(th) };
            let str_bytes = name.len() * 2;
            let total = size_of::<UNICODE_STRING>() + str_bytes;
            return_length.write_opt(total as u32)?;
            if (length as usize) < total {
                return Ok(STATUS_BUFFER_TOO_SMALL);
            }
            if rq.is_user() && !crate::mm::user::in_range(information.addr(), total) {
                return Err(STATUS_ACCESS_VIOLATION);
            }
            let buf_va = information
                .addr()
                .checked_add(size_of::<UNICODE_STRING>())
                .ok_or(STATUS_ACCESS_VIOLATION)?;
            let us = UNICODE_STRING {
                Length: str_bytes as u16,
                MaximumLength: str_bytes as u16,
                Buffer: core::ptr::with_exposed_provenance_mut(buf_va),
            };
            let mut out = Vec::new();
            if out.try_reserve_exact(total).is_err() {
                return Err(STATUS_INSUFFICIENT_RESOURCES);
            }
            // SAFETY: `UNICODE_STRING` is plain data.
            out.extend_from_slice(unsafe {
                core::slice::from_raw_parts(
                    (&raw const us).cast::<u8>(),
                    size_of::<UNICODE_STRING>(),
                )
            });
            for unit in name {
                out.extend_from_slice(&unit.to_le_bytes());
            }
            information.copy_from_slice(&out)?;
            Ok(STATUS_SUCCESS)
        }
        _ => Err(STATUS_INVALID_INFO_CLASS),
    }
}

/// `NtCreateThreadEx`: create a user-mode thread in `process_handle`.
#[allow(clippy::too_many_arguments)]
pub fn create_thread_ex<'s>(
    rq: &'s capture::Requestor<'s>,
    thread_handle: capture::UserOut<'s, nk_ntabi::ob::Handle>,
    desired_access: u32,
    object_attributes: capture::UserIn<'s, OBJECT_ATTRIBUTES>,
    process_handle: nk_ntabi::ob::Handle,
    start_routine: capture::UserVa,
    argument: capture::UserVa,
    create_flags: u32,
    _zero_bits: usize,
    stack_size: usize,
    maximum_stack_size: usize,
    attribute_list: capture::UserCounted<'s, capture::PsAttrListSpec>,
) -> Result<NTSTATUS, NTSTATUS> {
    const PS_ATTR_CLIENT_ID: usize = 3;
    const PS_ATTR_TEB_ADDRESS: usize = 4;
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct PsAttribute {
        attribute: usize,
        size: usize,
        value: usize,
        return_length: *mut usize,
    }
    crate::impl_pod_struct!(PsAttribute {
        attribute: usize,
        size: usize,
        value: usize,
        return_length: *mut usize,
    });

    let mode = rq.raw_mode();
    let oa = object_attributes.capture_oa()?;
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
    if let Some(attrs) = attribute_list.capture_attributes::<PsAttribute>(64 * 1024)? {
        let ret_field = crate::nested_out!(PsAttribute, return_length: *mut usize);
        for attr in attrs {
            match attr.attribute & 0xFFFF {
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
                _ => {}
            }
        }
    }
    let (target_proc, _) = handle::reference_typed::<process::Process>(
        process_handle,
        PROCESS_CREATE_THREAD,
        rq.handle_mode(),
    )?;
    let caller_suspended = (create_flags & THREAD_CREATE_FLAGS_CREATE_SUSPENDED) != 0;
    // SAFETY: `target_proc` holds a live `EPROCESS`.
    let th_ref = unsafe {
        user::create_thread(
            target_proc.as_ptr(),
            start_routine.addr() as u64,
            argument.addr() as u64,
            maximum_stack_size as u64,
            stack_size as u64,
            false,
            true,
        )
    }?;

    if let Some((dst, size, ret_len)) = out_client_id
        && !dst.is_null()
        && size >= size_of::<CLIENT_ID>()
    {
        // SAFETY: `target_proc` and `th_ref` are live.
        let cid = unsafe {
            let raw = thread::object_field::<[u64; 2]>(th_ref.as_ptr(), thread_layout::CID).read();
            CLIENT_ID {
                UniqueProcess: core::ptr::with_exposed_provenance_mut(raw[0] as usize),
                UniqueThread: core::ptr::with_exposed_provenance_mut(raw[1] as usize),
            }
        };
        if let Err(st) = dst.write(cid) {
            // SAFETY: `th_ref` is a live suspended thread.
            unsafe { thread::request_terminate(th_ref.as_ptr(), STATUS_CANCELLED) };
            return Err(st);
        }
        let _ = ret_len.write_opt(size_of::<CLIENT_ID>());
    }
    if let Some((dst, size, ret_len)) = out_teb_addr
        && !dst.is_null()
        && size >= size_of::<*mut c_void>()
    {
        // SAFETY: `th_ref` is live.
        let teb_va = unsafe { process::PsGetThreadTeb(th_ref.as_ptr()) };
        if let Err(st) = dst.write(teb_va) {
            // SAFETY: `th_ref` is a live suspended thread.
            unsafe { thread::request_terminate(th_ref.as_ptr(), STATUS_CANCELLED) };
            return Err(st);
        }
        let _ = ret_len.write_opt(size_of::<*mut c_void>());
    }

    let attrs = oa.as_ref().map_or(0, |a| a.attributes());
    if let Some(ref a) = oa
        && a.has_security_descriptor()
    {
        let sd = match crate::se::assign_created_sd_from_oa(
            Some(a),
            false,
            &object::THREAD_TYPE.generic_mapping_copy(),
            rq.mode(),
        ) {
            Ok(sd) => sd,
            Err(st) => {
                // SAFETY: `th_ref` is a live suspended thread.
                unsafe { thread::request_terminate(th_ref.as_ptr(), STATUS_CANCELLED) };
                return Err(st);
            }
        };
        if let Some(ref sd_bytes) = sd {
            // SAFETY: `th_ref` keeps the thread alive.
            let _ = unsafe { crate::ob::security::set(th_ref.as_ptr().cast(), sd_bytes) };
        }
    }
    let kernel_handle = handle::is_kernel_handle_open(mode, attrs);
    // SAFETY: `th_ref` keeps the thread alive while opening the handle.
    let h = match unsafe {
        handle::open_with(
            th_ref.as_ptr().cast(),
            desired_access,
            Attributes {
                inherit: (attrs & OBJ_INHERIT) != 0,
                protect_from_close: false,
            },
            kernel_handle,
        )
    } {
        Ok(h) => h,
        Err(st) => {
            // SAFETY: `th_ref` is a live suspended thread.
            unsafe { thread::request_terminate(th_ref.as_ptr(), STATUS_CANCELLED) };
            return Err(st);
        }
    };
    if let Err(st) = thread_handle.write(nk_ntabi::ob::Handle::from_u64(h)) {
        let _ = handle::close_for(h, rq.handle_mode());
        // SAFETY: `th_ref` is a live suspended thread.
        unsafe { thread::request_terminate(th_ref.as_ptr(), STATUS_CANCELLED) };
        return Err(st);
    }
    if !caller_suspended {
        // SAFETY: `th_ref` is a live suspended thread.
        unsafe { thread::resume_thread(th_ref.as_ptr()) };
    }
    Ok(STATUS_SUCCESS)
}

/// `NtResumeThread`: resume a suspended thread and optionally return its previous suspend count.
pub fn resume_thread(
    rq: &capture::Requestor<'_>,
    thread_handle: nk_ntabi::ob::Handle,
    previous_suspend_count: capture::UserOut<'_, u32>,
) -> Result<NTSTATUS, NTSTATUS> {
    let (target, _) = handle::reference_typed::<thread::Thread>(
        thread_handle,
        THREAD_SUSPEND_RESUME,
        rq.handle_mode(),
    )?;
    // SAFETY: `target` holds a live `ETHREAD`.
    let prev = unsafe { thread::resume_thread(target.as_ptr()) };
    previous_suspend_count.write_opt(prev)?;
    Ok(STATUS_SUCCESS)
}

/// `NtSuspendThread`: stub returning `STATUS_NOT_IMPLEMENTED` for active threads.
pub fn suspend_thread(
    _rq: &capture::Requestor<'_>,
    _thread_handle: nk_ntabi::ob::Handle,
    _previous_suspend_count: capture::UserOut<'_, u32>,
) -> Result<NTSTATUS, NTSTATUS> {
    Err(STATUS_NOT_IMPLEMENTED)
}
