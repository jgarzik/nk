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
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
unsafe fn write_info_out(
    buf: *mut u8,
    len: u32,
    return_length: *mut u32,
    bytes: &[u8],
    mode: i8,
) -> NTSTATUS {
    let needed = bytes.len() as u32;
    if !return_length.is_null() {
        // SAFETY: per the contract; `capture::write` probes user pointers.
        if let Err(st) = unsafe { capture::write(return_length, needed, mode) } {
            return st;
        }
    }
    if (len as usize) < bytes.len() {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    // SAFETY: per the contract; `capture::copy_to_caller` probes user pointers.
    match unsafe { capture::copy_to_caller(buf, bytes, mode) } {
        Ok(()) => STATUS_SUCCESS,
        Err(st) => st,
    }
}

/// [`NtTerminateProcess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwterminateprocess).
pub extern "C" fn NtTerminateProcess(
    process_handle: nk_ntabi::ob::Handle,
    exit_status: NTSTATUS,
) -> NTSTATUS {
    if process_handle.is_null() {
        // `NtTerminateProcess(NULL, status)` terminates all OTHER threads in the
        // current process without terminating the calling thread (used by
        // `ntdll!RtlExitUserProcess` right before `NtTerminateProcess(-1, status)`).
        let me_proc = process::PsGetCurrentProcess();
        // SAFETY: current process is live for the duration of this syscall.
        unsafe { user::terminate_other_threads(me_proc, exit_status) };
        return STATUS_SUCCESS;
    }
    if process_handle == nk_ntabi::ob::Handle::CURRENT_PROCESS {
        user::terminate_current_process(exit_status);
    }
    let mode = capture::handle_mode(capture::mode());
    let (target, _) = match handle::reference_typed::<process::Process>(
        process_handle,
        PROCESS_TERMINATE,
        mode,
    ) {
        Ok(found) => found,
        Err(st) => return st,
    };
    let me_proc = process::PsGetCurrentProcess();
    if target.as_ptr() == me_proc {
        drop(target);
        user::terminate_current_process(exit_status);
    }
    // SAFETY: `target` holds a live reference to `EPROCESS`.
    unsafe { user::mark_process_terminated(target.as_ptr(), exit_status) };
    STATUS_SUCCESS
}

/// `NtGetNextProcess`: enumerate live processes in PID order, returning an
/// opened handle to the next process after `process_handle` (or the first
/// process when `process_handle` is null).
///
/// # Safety
/// `new_process_handle` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtGetNextProcess(
    process_handle: nk_ntabi::ob::Handle,
    desired_access: u32,
    handle_attributes: u32,
    _flags: u32,
    new_process_handle: *mut nk_ntabi::ob::Handle,
) -> NTSTATUS {
    let mode = capture::mode();
    let hmode = capture::handle_mode(mode);
    let after_pid: u64 = if process_handle.is_null() {
        0
    } else {
        let (prev, _) = match handle::reference_typed::<process::Process>(process_handle, 0, hmode)
        {
            Ok(found) => found,
            Err(st) => return st,
        };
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
            // Skip inaccessible processes (e.g. System PID 4 for non-admin callers)
            // instead of aborting enumeration on the first denied entry.
            continue;
        }
        if st != STATUS_SUCCESS {
            return st;
        }
        // SAFETY: per the contract.
        if let Err(err) = unsafe { capture::write(new_process_handle, h_out, mode) } {
            let _ = handle::close_for(h_out.as_u64(), hmode);
            return err;
        }
        return STATUS_SUCCESS;
    }
    STATUS_NO_MORE_ENTRIES
}

/// `NtGetNextThread`: enumerate live threads belonging to `process_handle` in
/// TID order, returning an opened handle to the next thread after
/// `thread_handle` (or the first thread when `thread_handle` is null).
///
/// # Safety
/// `new_thread_handle` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtGetNextThread(
    process_handle: nk_ntabi::ob::Handle,
    thread_handle: nk_ntabi::ob::Handle,
    desired_access: u32,
    handle_attributes: u32,
    _flags: u32,
    new_thread_handle: *mut nk_ntabi::ob::Handle,
) -> NTSTATUS {
    const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
    let mode = capture::mode();
    let hmode = capture::handle_mode(mode);
    let req_access = if capture::is_user(mode) {
        PROCESS_QUERY_INFORMATION
    } else {
        0
    };
    let (proc_ref, _) =
        match handle::reference_typed::<process::Process>(process_handle, req_access, hmode) {
            Ok(found) => found,
            Err(st) => return st,
        };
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
        let (prev, _) = match handle::reference_typed::<thread::Thread>(thread_handle, 0, hmode) {
            Ok(found) => found,
            Err(st) => return st,
        };
        // SAFETY: `prev` holds a live `ETHREAD`.
        let cid = unsafe {
            prev.as_ptr()
                .cast::<u8>()
                .add(nk_ntabi::thread::CID)
                .cast::<[u64; 2]>()
                .read_unaligned()
        };
        if cid[0] != target_pid {
            return STATUS_INVALID_PARAMETER;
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
    let Some((_, idx)) = best else {
        return STATUS_NO_MORE_ENTRIES;
    };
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
        return st;
    }
    // SAFETY: per the contract.
    if let Err(err) = unsafe { capture::write(new_thread_handle, h_out, mode) } {
        let _ = handle::close_for(h_out.as_u64(), hmode);
        return err;
    }
    STATUS_SUCCESS
}

/// [`NtQueryInformationProcess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwqueryinformationprocess).
///
/// # Safety
/// Output buffer and `return_length` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtQueryInformationProcess(
    process_handle: nk_ntabi::ob::Handle,
    class: u32,
    information: *mut u8,
    length: u32,
    return_length: *mut u32,
) -> NTSTATUS {
    let mode = capture::mode();
    let (target, info) = match handle::reference_typed::<process::Process>(
        process_handle,
        0,
        capture::handle_mode(mode),
    ) {
        Ok(found) => found,
        Err(st) => return st,
    };
    if capture::is_user(mode)
        && (info.granted & (PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION)) == 0
    {
        return STATUS_ACCESS_DENIED;
    }
    let proc_body = target.as_ptr();
    let proc_raw = proc_body.cast::<u8>();
    match class {
        PROCESS_BASIC_INFORMATION_CLASS => {
            const BASIC_LEN: u32 = size_of::<PROCESS_BASIC_INFORMATION>() as u32;
            const EXT_LEN: u32 = BASIC_LEN + 16; // `PROCESS_EXTENDED_BASIC_INFORMATION` (64 bytes)
            if length != BASIC_LEN && length != EXT_LEN {
                if !return_length.is_null() {
                    // SAFETY: per the contract.
                    let _ = unsafe { capture::write(return_length, BASIC_LEN, mode) };
                }
                return STATUS_INFO_LENGTH_MISMATCH;
            }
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
                // SAFETY: per the contract.
                unsafe { write_info_out(information, length, return_length, &ext, mode) }
            } else {
                // SAFETY: per the contract.
                unsafe { write_info_out(information, length, return_length, pbi_bytes, mode) }
            }
        }
        PROCESS_TIMES_CLASS => {
            // `KERNEL_USER_TIMES` = 4 * i64 = 32 bytes: CreateTime, ExitTime, KernelTime, UserTime.
            // SAFETY: `proc_body` is live.
            let create = unsafe { proc_raw.add(proc_layout::CREATE_TIME).cast::<i64>().read() };
            let times: [i64; 4] = [create, 0, 0, 0];
            // SAFETY: `[i64; 4]` is 32 contiguous bytes.
            let bytes = unsafe { core::slice::from_raw_parts(times.as_ptr().cast::<u8>(), 32) };
            // SAFETY: per the contract.
            unsafe { write_info_out(information, length, return_length, bytes, mode) }
        }
        PROCESS_DEBUG_PORT_CLASS | PROCESS_WOW64_INFORMATION_CLASS => {
            let zero = 0u64.to_le_bytes();
            // SAFETY: per the contract.
            unsafe { write_info_out(information, length, return_length, &zero, mode) }
        }
        PROCESS_DEBUG_OBJECT_HANDLE_CLASS => STATUS_PORT_NOT_SET,
        PROCESS_DEBUG_FLAGS_CLASS => {
            // `NoDebugInherit = 1` (no debugger attached).
            let val = 1u32.to_le_bytes();
            // SAFETY: per the contract.
            unsafe { write_info_out(information, length, return_length, &val, mode) }
        }
        PROCESS_DEFAULT_HARD_ERROR_MODE_CLASS => {
            // SAFETY: `proc_body` is live.
            let v = unsafe { process::user_state(proc_body) }.map_or(0u32, |s| {
                s.default_hard_error_mode
                    .load(core::sync::atomic::Ordering::Acquire)
            });
            let val = v.to_le_bytes();
            // SAFETY: per the contract.
            unsafe { write_info_out(information, length, return_length, &val, mode) }
        }
        PROCESS_BREAK_ON_TERMINATION_CLASS => {
            // SAFETY: `proc_body` is live.
            let v = unsafe { process::user_state(proc_body) }.map_or(0u32, |s| {
                s.break_on_termination
                    .load(core::sync::atomic::Ordering::Acquire)
            });
            let val = v.to_le_bytes();
            // SAFETY: per the contract.
            unsafe { write_info_out(information, length, return_length, &val, mode) }
        }
        PROCESS_SESSION_INFORMATION_CLASS => {
            // SAFETY: `proc_body` is live.
            let sid = unsafe { process::PsGetProcessSessionId(proc_body) };
            let val = sid.to_le_bytes();
            // SAFETY: per the contract.
            unsafe { write_info_out(information, length, return_length, &val, mode) }
        }
        PROCESS_SUBSYSTEM_INFORMATION_CLASS => {
            let val = 0u32.to_le_bytes();
            // SAFETY: per the contract.
            unsafe { write_info_out(information, length, return_length, &val, mode) }
        }
        23 => {
            // `ProcessDeviceMap` (23): `PROCESS_DEVICEMAP_INFORMATION` query
            // layout (36 bytes): live drive symlinks from `\GLOBAL??` / `\??`.
            let (drive_map, drive_type) = crate::ob::query_dos_device_map();
            let mut dm = [0u8; size_of::<proc_layout::PROCESS_DEVICEMAP_INFORMATION_QUERY>()];
            dm[0..4].copy_from_slice(&drive_map.to_le_bytes());
            dm[4..36].copy_from_slice(&drive_type);
            // SAFETY: per the contract.
            unsafe { write_info_out(information, length, return_length, &dm, mode) }
        }
        28 => {
            // `ProcessWx86Information` (28): 0 (no VDM/Wx86).
            let val = 0u32.to_le_bytes();
            // SAFETY: per the contract.
            unsafe { write_info_out(information, length, return_length, &val, mode) }
        }
        PROCESS_EXECUTE_FLAGS_CLASS => {
            // SAFETY: `proc_body` is live.
            let v = unsafe { process::user_state(proc_body) }.map_or(0x0Au32, |s| {
                s.execute_flags.load(core::sync::atomic::Ordering::Acquire)
            });
            let val = v.to_le_bytes();
            // SAFETY: per the contract.
            unsafe { write_info_out(information, length, return_length, &val, mode) }
        }
        PROCESS_PRIORITY_CLASS => {
            // `PROCESS_PRIORITY_CLASS`: `[foreground: u8, priority_class: u8]` (NORMAL = 2).
            // SAFETY: `proc_body` is live.
            let packed = unsafe {
                if let Some(s) = process::user_state(proc_body) {
                    s.priority_class.load(core::sync::atomic::Ordering::Acquire)
                } else {
                    u16::from(process::PsGetProcessPriorityClass(proc_body)) << 8
                }
            };
            let val = packed.to_le_bytes();
            // SAFETY: per the contract.
            unsafe { write_info_out(information, length, return_length, &val, mode) }
        }
        PROCESS_HANDLE_COUNT_CLASS => {
            // SAFETY: `proc_body` is live.
            let cnt = unsafe { handle::process_handle_count(proc_body) };
            let val = cnt.to_le_bytes();
            // SAFETY: per the contract.
            unsafe { write_info_out(information, length, return_length, &val, mode) }
        }
        49 => {
            // `ProcessConsoleHostProcess` (class 49 / `0x31`): 8-byte `ULONG_PTR`.
            // SAFETY: `proc_body` is live.
            let v = unsafe { process::user_state(proc_body) }.map_or(0u64, |s| {
                s.console_host_process
                    .load(core::sync::atomic::Ordering::Acquire)
            });
            let val = v.to_le_bytes();
            // SAFETY: per the contract.
            unsafe { write_info_out(information, length, return_length, &val, mode) }
        }
        71 => {
            // `ProcessRaiseUMExceptionOnInvalidHandleClose` (71).
            // SAFETY: `proc_body` is live.
            let v = unsafe { process::user_state(proc_body) }.map_or(0u32, |s| {
                s.raise_on_invalid_handle_close
                    .load(core::sync::atomic::Ordering::Acquire)
            });
            let val = v.to_le_bytes();
            // SAFETY: per the contract.
            unsafe { write_info_out(information, length, return_length, &val, mode) }
        }
        92 => {
            // `ProcessSequenceNumber` (class 92 / `0x5c`): 8-byte strictly
            // monotonic per-process sequence number checked by `basesrv`
            // (`parent_seq < child_seq`). NK PIDs are strictly monotonic and
            // never reused.
            // SAFETY: `proc_body` is live.
            let seq = unsafe {
                proc_raw
                    .add(proc_layout::UNIQUE_PROCESS_ID)
                    .cast::<u64>()
                    .read()
            };
            let val = seq.to_le_bytes();
            // SAFETY: per the contract.
            unsafe { write_info_out(information, length, return_length, &val, mode) }
        }
        1 => {
            // `ProcessQuotaLimits` (1): `QUOTA_LIMITS` (48 bytes) or `QUOTA_LIMITS_EX` (88 bytes).
            if length != 48 && length != 88 {
                if !return_length.is_null() {
                    // SAFETY: per the contract.
                    let _ = unsafe { capture::write(return_length, 48u32, mode) };
                }
                return STATUS_INFO_LENGTH_MISMATCH;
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
            // SAFETY: per the contract.
            unsafe {
                write_info_out(
                    information,
                    length,
                    return_length,
                    &out[..length as usize],
                    mode,
                )
            }
        }
        3 => {
            // `ProcessVmCounters` (3): `VM_COUNTERS` (88), `VM_COUNTERS_EX` (96),
            // or `VM_COUNTERS_EX2` (112).
            if length != 88 && length != 96 && length != 112 {
                if !return_length.is_null() {
                    // SAFETY: per the contract.
                    let _ = unsafe { capture::write(return_length, 88u32, mode) };
                }
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let mut out = [0u8; 112];
            let ws: usize = 16 * 1024 * 1024;
            let vs: usize = 64 * 1024 * 1024;
            out[0..8].copy_from_slice(&vs.to_le_bytes()); // PeakVirtualSize
            out[8..16].copy_from_slice(&vs.to_le_bytes()); // VirtualSize
            out[24..32].copy_from_slice(&ws.to_le_bytes()); // PeakWorkingSetSize
            out[32..40].copy_from_slice(&ws.to_le_bytes()); // WorkingSetSize
            out[72..80].copy_from_slice(&ws.to_le_bytes()); // PagefileUsage
            out[80..88].copy_from_slice(&ws.to_le_bytes()); // PeakPagefileUsage
            out[88..96].copy_from_slice(&ws.to_le_bytes()); // PrivateUsage
            // SAFETY: per the contract.
            unsafe {
                write_info_out(
                    information,
                    length,
                    return_length,
                    &out[..length as usize],
                    mode,
                )
            }
        }
        PROCESS_COOKIE_CLASS => {
            if capture::is_user(mode) && !core::ptr::eq(proc_body, process::PsGetCurrentProcess()) {
                return STATUS_INVALID_PARAMETER;
            }
            // SAFETY: `proc_body` is live.
            let cookie =
                unsafe { process::user_state(proc_body) }.map_or(0x4E4B_0001u32, |s| s.cookie);
            let val = cookie.to_le_bytes();
            // SAFETY: per the contract.
            unsafe { write_info_out(information, length, return_length, &val, mode) }
        }
        37 => {
            // `ProcessImageInformation` (37): `SECTION_IMAGE_INFORMATION` (64 bytes).
            // SAFETY: `proc_body` is live.
            let Some(info) = unsafe { process::user_state(proc_body) }.map(|s| s.image_info) else {
                return STATUS_INVALID_INFO_CLASS;
            };
            // SAFETY: `SECTION_IMAGE_INFORMATION` is a plain `#[repr(C)]` struct.
            let bytes = unsafe {
                core::slice::from_raw_parts(
                    (&raw const info).cast::<u8>(),
                    size_of::<nk_ntabi::mm::SECTION_IMAGE_INFORMATION>(),
                )
            };
            // SAFETY: per the contract.
            unsafe { write_info_out(information, length, return_length, bytes, mode) }
        }
        PROCESS_IMAGE_FILE_NAME_CLASS | PROCESS_IMAGE_FILE_NAME_WIN32_CLASS => {
            // SAFETY: `proc_body` is live; `image_path` is immutable after creation.
            let path: &[u16] =
                unsafe { process::user_state(proc_body) }.map_or(&[], |s| s.image_path.as_slice());
            let str_bytes = path.len() * 2;
            let total = size_of::<UNICODE_STRING>() + str_bytes + 2;
            if !return_length.is_null() {
                // SAFETY: per the contract.
                if let Err(st) = unsafe { capture::write(return_length, total as u32, mode) } {
                    return st;
                }
            }
            if (length as usize) < total {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            if capture::is_user(mode) && !crate::mm::user::in_range(information.addr(), total) {
                return STATUS_ACCESS_VIOLATION;
            }
            let Some(buf_va) = information.addr().checked_add(size_of::<UNICODE_STRING>()) else {
                return STATUS_ACCESS_VIOLATION;
            };
            let Ok(us_len) = u16::try_from(str_bytes) else {
                return STATUS_NAME_TOO_LONG;
            };
            let Ok(us_max) = u16::try_from(str_bytes + 2) else {
                return STATUS_NAME_TOO_LONG;
            };
            let us = UNICODE_STRING {
                Length: us_len,
                MaximumLength: us_max,
                Buffer: core::ptr::with_exposed_provenance_mut(buf_va),
            };
            let Ok(mut out) = crate::rt::try_vec_with_capacity::<u8>(total) else {
                return STATUS_INSUFFICIENT_RESOURCES;
            };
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
            // SAFETY: per the contract.
            match unsafe { capture::copy_to_caller(information, &out, mode) } {
                Ok(()) => STATUS_SUCCESS,
                Err(st) => st,
            }
        }
        PROCESS_MITIGATION_POLICY_CLASS => {
            // Windows `PROCESS_MITIGATION_POLICY_INFORMATION` is a small fixed
            // struct (8..=64 bytes): `[Policy: u32, Flags: u32/u64, ...]`.
            if !(8..=64).contains(&length) {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: per the contract; read the requested `Policy` discriminant.
            let policy = match unsafe { capture::read(information.cast::<u32>(), mode) } {
                Ok(p) => p as usize,
                Err(st) => return st,
            };
            if policy >= user::MAX_MITIGATION_POLICIES {
                return STATUS_INVALID_PARAMETER;
            }
            let mut buf = [0u8; 64];
            buf[0..4].copy_from_slice(&(policy as u32).to_le_bytes());
            // SAFETY: `proc_body` is live.
            let stored = unsafe { process::user_state(proc_body) }.map_or(0u64, |s| {
                s.mitigation_policies[policy].load(core::sync::atomic::Ordering::Acquire)
            });
            let payload_len = (length as usize - 4).min(8);
            buf[4..4 + payload_len].copy_from_slice(&stored.to_le_bytes()[..payload_len]);
            // SAFETY: per the contract.
            unsafe {
                write_info_out(
                    information,
                    length,
                    return_length,
                    &buf[..length as usize],
                    mode,
                )
            }
        }
        61 => {
            // `ProcessProtectionInformation`: `PS_PROTECTION` is 1 byte
            // (`Type:3 | Audit:1 | Signer:4`); 0 = `PsProtectedTypeNone`.
            if length != 1 {
                if !return_length.is_null() {
                    // SAFETY: per the contract.
                    let _ = unsafe { capture::write(return_length, 1u32, mode) };
                }
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: per the contract.
            unsafe { write_info_out(information, length, return_length, &[0u8], mode) }
        }
        _ => STATUS_INVALID_INFO_CLASS,
    }
}

/// [`NtSetInformationProcess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwsetinformationprocess).
///
/// # Safety
/// `information` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtSetInformationProcess(
    process_handle: nk_ntabi::ob::Handle,
    class: u32,
    information: *const c_void,
    length: u32,
) -> NTSTATUS {
    let mode = capture::mode();
    let (target, _) = match handle::reference_typed::<process::Process>(
        process_handle,
        PROCESS_SET_INFORMATION,
        capture::handle_mode(mode),
    ) {
        Ok(found) => found,
        Err(st) => return st,
    };
    if information.is_null() && length != 0 {
        return STATUS_ACCESS_VIOLATION;
    }
    let proc_body = target.as_ptr();
    // SAFETY: `target` keeps `proc_body` alive.
    let state = unsafe { process::user_state(proc_body) };
    match class {
        PROCESS_DEFAULT_HARD_ERROR_MODE_CLASS => {
            if length != 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: per the contract.
            let val = match unsafe { capture::read(information.cast::<u32>(), mode) } {
                Ok(v) => v,
                Err(st) => return st,
            };
            if let Some(s) = state {
                s.default_hard_error_mode
                    .store(val, core::sync::atomic::Ordering::Release);
            }
            STATUS_SUCCESS
        }
        PROCESS_PRIORITY_CLASS => {
            if length != 2 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: per the contract.
            let bytes = match unsafe { capture::read(information.cast::<[u8; 2]>(), mode) } {
                Ok(b) => b,
                Err(st) => return st,
            };
            if bytes[1] == 0 || bytes[1] > 6 {
                return STATUS_INVALID_PARAMETER;
            }
            // Realtime priority class (4) requires `SeIncreaseBasePriorityPrivilege` (`SEC-4`).
            if bytes[1] == 4 && capture::is_user(mode) {
                let ok = crate::se::access::SeSinglePrivilegeCheck(
                    nk_ntabi::se::LUID {
                        LowPart: nk_se::token::SE_INC_BASE_PRIORITY_PRIVILEGE as u32,
                        HighPart: 0,
                    },
                    mode,
                );
                if ok == 0 {
                    return STATUS_PRIVILEGE_NOT_HELD;
                }
            }
            // SAFETY: `proc_body` is live.
            unsafe { process::PsSetProcessPriorityClass(proc_body, bytes[1]) };
            if let Some(s) = state {
                s.priority_class.store(
                    u16::from_le_bytes(bytes),
                    core::sync::atomic::Ordering::Release,
                );
            }
            STATUS_SUCCESS
        }
        PROCESS_BREAK_ON_TERMINATION_CLASS => {
            if capture::is_user(mode) {
                let ok = crate::se::access::SeSinglePrivilegeCheck(
                    nk_ntabi::se::LUID {
                        LowPart: nk_se::token::SE_DEBUG_PRIVILEGE as u32,
                        HighPart: 0,
                    },
                    mode,
                );
                if ok == 0 {
                    return STATUS_PRIVILEGE_NOT_HELD;
                }
            }
            if length != 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: per the contract.
            let val = match unsafe { capture::read(information.cast::<u32>(), mode) } {
                Ok(v) => v,
                Err(st) => return st,
            };
            if let Some(s) = state {
                s.break_on_termination
                    .store(u32::from(val != 0), core::sync::atomic::Ordering::Release);
            }
            STATUS_SUCCESS
        }
        PROCESS_SESSION_INFORMATION_CLASS => {
            if capture::is_user(mode) {
                let ok = crate::se::access::SeSinglePrivilegeCheck(
                    nk_ntabi::se::LUID {
                        LowPart: nk_se::token::SE_TCB_PRIVILEGE as u32,
                        HighPart: 0,
                    },
                    mode,
                );
                if ok == 0 {
                    return STATUS_PRIVILEGE_NOT_HELD;
                }
            }
            if length != 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: per the contract.
            let sid = match unsafe { capture::read(information.cast::<u32>(), mode) } {
                Ok(v) => v,
                Err(st) => return st,
            };
            // SAFETY: `target` keeps `proc_body` alive.
            unsafe { super::session::set_process_session(proc_body, sid) }
        }
        PROCESS_EXECUTE_FLAGS_CLASS => {
            const MEM_EXECUTE_OPTION_PERMANENT: u32 = 0x08;
            if length != 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: per the contract.
            let val = match unsafe { capture::read(information.cast::<u32>(), mode) } {
                Ok(v) => v,
                Err(st) => return st,
            };
            if let Some(s) = state {
                let updated = s.execute_flags.try_update(
                    core::sync::atomic::Ordering::AcqRel,
                    core::sync::atomic::Ordering::Acquire,
                    |old| {
                        if capture::is_user(mode) && (old & MEM_EXECUTE_OPTION_PERMANENT) != 0 {
                            None
                        } else {
                            Some(val)
                        }
                    },
                );
                if updated.is_err() {
                    return STATUS_ACCESS_DENIED;
                }
            }
            STATUS_SUCCESS
        }
        PROCESS_MITIGATION_POLICY_CLASS => {
            if !(8..=64).contains(&length) {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let mut buf = [0u8; 64];
            // SAFETY: per the contract.
            if let Err(st) = unsafe {
                capture::copy_from_caller(&mut buf[..length as usize], information.cast(), mode)
            } {
                return st;
            }
            let policy = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
            if policy >= user::MAX_MITIGATION_POLICIES {
                return STATUS_INVALID_PARAMETER;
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
                        // Mitigation policy bits are sticky/monotonic once enabled (`SEC-4`).
                        if capture::is_user(mode) && (old & !new_val) != 0 {
                            None
                        } else {
                            Some(new_val)
                        }
                    },
                );
                if updated.is_err() {
                    return STATUS_ACCESS_DENIED;
                }
            }
            STATUS_SUCCESS
        }
        5 => {
            // `ProcessBasePriority` (class 5): 4-byte `KPRIORITY` (`i32`).
            if length != 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: per the contract.
            let prio = match unsafe { capture::read(information.cast::<i32>(), mode) } {
                Ok(v) => v,
                Err(st) => return st,
            };
            let clamped = prio.clamp(1, 31) as u8;
            let allow_raise = !capture::is_user(mode)
                || crate::se::access::SeSinglePrivilegeCheck(
                    nk_ntabi::se::LUID {
                        LowPart: nk_se::token::SE_INC_BASE_PRIORITY_PRIVILEGE as u32,
                        HighPart: 0,
                    },
                    mode,
                ) != 0;
            // SAFETY: `target` keeps `proc_body` alive; CAS enforces monotonic
            // non-privileged priority updates race-free.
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
                        return STATUS_PRIVILEGE_NOT_HELD;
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
            STATUS_SUCCESS
        }
        8 => {
            // `ProcessExceptionPort` (class 8): accepts either 8-byte `HANDLE`
            // or 16-byte `PROCESS_EXCEPTION_PORT { ExceptionPortHandle, StateFlags }`.
            if length != size_of::<*mut c_void>() as u32
                && length != (size_of::<*mut c_void>() * 2) as u32
            {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: per the contract.
            let port_h = match unsafe { capture::read(information.cast::<*mut c_void>(), mode) } {
                Ok(h) => h,
                Err(st) => return st,
            };
            if !port_h.is_null()
                && let Err(st) = handle::reference_for(
                    port_h as u64,
                    Some(&raw const object::ALPC_PORT_TYPE),
                    0,
                    capture::handle_mode(mode),
                )
            {
                return st;
            }
            STATUS_SUCCESS
        }
        25 => {
            // `ProcessForegroundInformation` (class 25 / 0x19): 1-byte `BOOLEAN`
            // (`PROCESS_FOREGROUND_BACKGROUND`) set by `csrss.exe`.
            if length < 1 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: per the contract.
            if let Err(st) = unsafe { capture::read(information.cast::<u8>(), mode) } {
                return st;
            }
            STATUS_SUCCESS
        }
        35 => {
            // `ProcessTlsInformation` (class 35 / 0x23): `PROCESS_TLS_INFORMATION`
            // (in/out) used by `ntdll!LdrpHandleTlsData` to grow or update per-thread
            // `TEB.ThreadLocalStoragePointer` across all live threads in the process.
            // SAFETY: `target` keeps `proc_body` alive; `information` obeys `mode`.
            unsafe { set_process_tls_information(proc_body, information.cast_mut(), length, mode) }
        }
        49 => {
            // `ProcessConsoleHostProcess` (class 49 / `0x31`): 8-byte `ULONG_PTR`.
            if length != size_of::<u64>() as u32 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: per the contract.
            let val = match unsafe { capture::read(information.cast::<u64>(), mode) } {
                Ok(v) => v,
                Err(st) => return st,
            };
            if let Some(s) = state {
                s.console_host_process
                    .store(val, core::sync::atomic::Ordering::Release);
            }
            STATUS_SUCCESS
        }
        54 => {
            // `ProcessHandleCheckingMode` (class 54 / 0x36): 4-byte `ULONG`.
            if length != 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: per the contract.
            if let Err(st) = unsafe { capture::read(information.cast::<u32>(), mode) } {
                return st;
            }
            STATUS_SUCCESS
        }
        68 => {
            // `ProcessSubsystemProcess` (class 68 / 0x44): mark `csrss.exe` as a
            // Win32 subsystem server process (takes 0-byte buffer).
            STATUS_SUCCESS
        }
        71 => {
            // `ProcessRaiseUMExceptionOnInvalidHandleClose` (71).
            if length != 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: per the contract.
            let val = match unsafe { capture::read(information.cast::<u32>(), mode) } {
                Ok(v) => v,
                Err(st) => return st,
            };
            if let Some(s) = state {
                s.raise_on_invalid_handle_close
                    .store(val, core::sync::atomic::Ordering::Release);
            }
            STATUS_SUCCESS
        }
        _ => STATUS_NOT_IMPLEMENTED,
    }
}

/// Implement `NtSetInformationProcess(ProcessTlsInformation = 35)`.
///
/// # Safety
/// `proc_body` is a live `EPROCESS`; `information` obeys `PreviousMode`.
unsafe fn set_process_tls_information(
    proc_body: *mut process::Process,
    information: *mut c_void,
    length: u32,
    mode: i8,
) -> NTSTATUS {
    const HDR_LEN: usize = 16;
    const ENTRY_LEN: usize = 24;
    const OP_REPLACE_INDEX: u32 = 0;
    const OP_REPLACE_VECTOR: u32 = 1;
    const FLAG_REPLACED: u32 = 2;
    const MAX_TLS_INFO_BYTES: usize = 256 * 1024;
    const MAX_TLS_SLOTS: usize = 4096;

    if proc_body != process::PsGetCurrentProcess() {
        return STATUS_ACCESS_DENIED;
    }
    let len = length as usize;
    if len < HDR_LEN {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    if len > MAX_TLS_INFO_BYTES {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    // Capture and validate the 16-byte header on the stack before allocating.
    let mut hdr = [0u8; HDR_LEN];
    // SAFETY: per the contract; `capture::copy_from_caller` probes user pointers.
    if let Err(st) = unsafe { capture::copy_from_caller(&mut hdr, information.cast(), mode) } {
        return st;
    }
    let reserved = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let operation = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    let count = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
    let index_or_prev_len = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]) as usize;
    if reserved != 0 || (operation != OP_REPLACE_INDEX && operation != OP_REPLACE_VECTOR) {
        return STATUS_INVALID_PARAMETER;
    }
    if index_or_prev_len > MAX_TLS_SLOTS
        || (operation == OP_REPLACE_INDEX && index_or_prev_len >= MAX_TLS_SLOTS)
    {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(expected) = count
        .checked_mul(ENTRY_LEN)
        .and_then(|n| n.checked_add(HDR_LEN))
    else {
        return STATUS_INFO_LENGTH_MISMATCH;
    };
    if len < expected {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    // Fallible allocation for the validated caller buffer.
    let mut buf: Vec<u8> = Vec::new();
    if buf.try_reserve_exact(len).is_err() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    buf.resize(len, 0);
    // SAFETY: per the contract; `capture::copy_from_caller` probes user pointers.
    if let Err(st) = unsafe { capture::copy_from_caller(&mut buf, information.cast(), mode) } {
        return st;
    }
    // Verify the caller's in/out buffer is writable before mutating any thread's TEB.
    if mode != nk_ntabi::io::KERNEL_MODE {
        // SAFETY: `buf` holds the exact bytes we just read from `information`.
        if let Err(st) = unsafe { capture::copy_to_caller(information.cast(), &buf, mode) } {
            return st;
        }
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
    // Collect live threads that have a user TEB.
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

    // Fallible scratch buffer for `OP_REPLACE_VECTOR` copies (reused across threads).
    let mut copy_tmp: Vec<u8> = Vec::new();
    if operation == OP_REPLACE_VECTOR && index_or_prev_len > 0 {
        let Some(copy_bytes) = index_or_prev_len.checked_mul(8) else {
            return STATUS_INVALID_PARAMETER;
        };
        if copy_tmp.try_reserve_exact(copy_bytes).is_err() {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        copy_tmp.resize(copy_bytes, 0);
    }

    let run_tls = || {
        // Phase 1 (validate & prepare): read every thread's current TLS pointer,
        // verify `count` is sufficient, and copy prior vector contents into the
        // caller's fresh replacement vectors BEFORE modifying any live thread's TEB.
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
            // Threads that have not yet run `LdrpAllocateTls` have
            // `TEB.ThreadLocalStoragePointer == NULL` and are not counted in
            // `LdrpActiveThreadCount`; skip them.
            if old_vec == 0 {
                continue;
            }
            if entry_idx >= count {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            let off = HDR_LEN + entry_idx * ENTRY_LEN;
            let new_ptr = u64::from_le_bytes(buf[off + 8..off + 16].try_into().unwrap_or([0; 8]));
            // `LdrpAllocateTls` initializes an empty TLS vector to the self-pointer
            // `&TEB.ThreadLocalStoragePointer`; treat that sentinel as no prior
            // heap vector so `ntdll` does not attempt to free the TEB.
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
                // `OP_REPLACE_INDEX`: replace `old_vec[tls_index] = new_ptr`.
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

        // Phase 2 (commit): only mutate thread TEB/TLS pointers after all entries
        // validated cleanly.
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
        return status;
    }
    // SAFETY: per the contract; `capture::copy_to_caller` probes user pointers.
    match unsafe { capture::copy_to_caller(information.cast(), &buf, mode) } {
        Ok(()) => STATUS_SUCCESS,
        Err(st) => st,
    }
}

/// [`NtQueryInformationThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwqueryinformationthread).
///
/// # Safety
/// Output buffer and `return_length` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtQueryInformationThread(
    thread_handle: nk_ntabi::ob::Handle,
    class: u32,
    information: *mut u8,
    length: u32,
    return_length: *mut u32,
) -> NTSTATUS {
    let mode = capture::mode();
    let (target, info) = match handle::reference_typed::<thread::Thread>(
        thread_handle,
        0,
        capture::handle_mode(mode),
    ) {
        Ok(found) => found,
        Err(st) => return st,
    };
    if capture::is_user(mode)
        && (info.granted & (THREAD_QUERY_INFORMATION | THREAD_QUERY_LIMITED_INFORMATION)) == 0
    {
        return STATUS_ACCESS_DENIED;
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
            // SAFETY: per the contract.
            unsafe { write_info_out(information, length, return_length, bytes, mode) }
        }
        THREAD_TIMES_CLASS => {
            let zeros = [0u8; 32];
            // SAFETY: per the contract.
            unsafe { write_info_out(information, length, return_length, &zeros, mode) }
        }
        THREAD_QUERY_SET_WIN32_START_ADDRESS_CLASS => {
            // SAFETY: `th` is live.
            let addr =
                unsafe { thread::object_field::<u64>(th, thread_layout::START_ADDRESS).read() };
            let val = addr.to_le_bytes();
            // SAFETY: per the contract.
            unsafe { write_info_out(information, length, return_length, &val, mode) }
        }
        THREAD_IS_IO_PENDING_CLASS => {
            let val = 0u32.to_le_bytes();
            // SAFETY: per the contract.
            unsafe { write_info_out(information, length, return_length, &val, mode) }
        }
        // `ThreadIsTerminated` (20 / 0x14): 1 if thread is terminating/terminated, else 0.
        20 => {
            // SAFETY: `th` is a live `ETHREAD` referenced by `target`.
            let state = unsafe { thread::object_field::<u8>(th, thread_layout::STATE).read() };
            // SAFETY: `th` is live.
            let term =
                state == thread_layout::state::TERMINATED || unsafe { thread::is_terminating(th) };
            let val = u32::from(term).to_le_bytes();
            // SAFETY: per the contract.
            unsafe { write_info_out(information, length, return_length, &val, mode) }
        }
        // `ThreadAmILastThread` (12): 1 if this is the only live thread in its process.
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
            // SAFETY: per the contract.
            unsafe { write_info_out(information, length, return_length, &val, mode) }
        }
        THREAD_HIDE_FROM_DEBUGGER_CLASS => {
            // SAFETY: `th` is live.
            let val = [u8::from(unsafe { thread::hide_from_debugger(th) })];
            // SAFETY: per the contract.
            unsafe { write_info_out(information, length, return_length, &val, mode) }
        }
        THREAD_IDEAL_PROCESSOR_CLASS => {
            // SAFETY: `th` is live.
            let val = unsafe { thread::ideal_processor(th) }.to_le_bytes();
            // SAFETY: per the contract.
            unsafe { write_info_out(information, length, return_length, &val, mode) }
        }
        THREAD_NAME_INFORMATION_CLASS => {
            // SAFETY: `th` is live.
            let name = unsafe { thread::name(th) };
            let str_bytes = name.len() * 2;
            let total = size_of::<UNICODE_STRING>() + str_bytes;
            if !return_length.is_null() {
                // SAFETY: per the contract.
                if let Err(st) = unsafe { capture::write(return_length, total as u32, mode) } {
                    return st;
                }
            }
            if (length as usize) < total {
                return STATUS_BUFFER_TOO_SMALL;
            }
            if capture::is_user(mode) && !crate::mm::user::in_range(information.addr(), total) {
                return STATUS_ACCESS_VIOLATION;
            }
            let Some(buf_va) = information.addr().checked_add(size_of::<UNICODE_STRING>()) else {
                return STATUS_ACCESS_VIOLATION;
            };
            let us = UNICODE_STRING {
                Length: str_bytes as u16,
                MaximumLength: str_bytes as u16,
                Buffer: core::ptr::with_exposed_provenance_mut(buf_va),
            };
            let mut out = Vec::new();
            if out.try_reserve_exact(total).is_err() {
                return STATUS_INSUFFICIENT_RESOURCES;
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
            // SAFETY: per the contract.
            match unsafe { capture::copy_to_caller(information, &out, mode) } {
                Ok(()) => STATUS_SUCCESS,
                Err(st) => st,
            }
        }
        _ => STATUS_INVALID_INFO_CLASS,
    }
}

/// `NtCreateThreadEx`: create a user-mode thread in `process_handle`.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn NtCreateThreadEx(
    thread_handle: *mut nk_ntabi::ob::Handle,
    desired_access: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
    process_handle: nk_ntabi::ob::Handle,
    start_routine: *mut c_void,
    argument: *mut c_void,
    create_flags: u32,
    _zero_bits: usize,
    stack_size: usize,
    maximum_stack_size: usize,
    attribute_list: *mut c_void,
) -> NTSTATUS {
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

    let mode = capture::mode();
    // SAFETY: per the contract.
    let oa = match unsafe { capture::capture_object_attributes(object_attributes, mode) } {
        Ok(oa) => oa,
        Err(st) => return st,
    };
    let mut out_client_id: Option<(usize, usize, *mut usize)> = None;
    let mut out_teb_addr: Option<(usize, usize, *mut usize)> = None;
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
        let arr_base = attribute_list.addr() + size_of::<usize>();
        for i in 0..count {
            let entry_ptr = core::ptr::with_exposed_provenance::<PsAttribute>(
                arr_base + i * size_of::<PsAttribute>(),
            );
            // SAFETY: per the contract.
            let attr = match unsafe { capture::read(entry_ptr, mode) } {
                Ok(a) => a,
                Err(st) => return st,
            };
            match attr.attribute & 0xFFFF {
                PS_ATTR_CLIENT_ID => {
                    out_client_id = Some((attr.value, attr.size, attr.return_length));
                }
                PS_ATTR_TEB_ADDRESS => {
                    out_teb_addr = Some((attr.value, attr.size, attr.return_length));
                }
                _ => {}
            }
        }
    }
    let (target_proc, _) = match handle::reference_typed::<process::Process>(
        process_handle,
        PROCESS_CREATE_THREAD,
        capture::handle_mode(mode),
    ) {
        Ok(found) => found,
        Err(st) => return st,
    };
    let caller_suspended = (create_flags & THREAD_CREATE_FLAGS_CREATE_SUSPENDED) != 0;
    // Always create suspended first so output attributes (`CLIENT_ID`, `TEB`)
    // and the thread handle are published before the new thread begins running.
    // SAFETY: `target_proc` holds a live `EPROCESS`.
    let th_ref = match unsafe {
        user::create_thread(
            target_proc.as_ptr(),
            start_routine.addr() as u64,
            argument.addr() as u64,
            maximum_stack_size as u64,
            stack_size as u64,
            false,
            true,
        )
    } {
        Ok(t) => t,
        Err(st) => return st,
    };

    // Populate optional output attributes (`PS_ATTRIBUTE_CLIENT_ID`, `PS_ATTRIBUTE_TEB_ADDRESS`).
    if let Some((addr, size, ret_len)) = out_client_id
        && addr != 0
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
        // SAFETY: per the contract.
        let wr = unsafe {
            capture::write(
                core::ptr::with_exposed_provenance_mut::<CLIENT_ID>(addr),
                cid,
                mode,
            )
        };
        if let Err(st) = wr {
            // SAFETY: `th_ref` is a live suspended thread.
            unsafe { thread::request_terminate(th_ref.as_ptr(), STATUS_CANCELLED) };
            return st;
        }
        if !ret_len.is_null() {
            // SAFETY: per the contract.
            let _ = unsafe { capture::write(ret_len, size_of::<CLIENT_ID>(), mode) };
        }
    }
    if let Some((addr, size, ret_len)) = out_teb_addr
        && addr != 0
        && size >= size_of::<*mut c_void>()
    {
        // SAFETY: `th_ref` is live.
        let teb_va = unsafe { process::PsGetThreadTeb(th_ref.as_ptr()) };
        // SAFETY: per the contract.
        let wr = unsafe {
            capture::write(
                core::ptr::with_exposed_provenance_mut::<*mut c_void>(addr),
                teb_va,
                mode,
            )
        };
        if let Err(st) = wr {
            // SAFETY: `th_ref` is a live suspended thread.
            unsafe { thread::request_terminate(th_ref.as_ptr(), STATUS_CANCELLED) };
            return st;
        }
        if !ret_len.is_null() {
            // SAFETY: per the contract.
            let _ = unsafe { capture::write(ret_len, size_of::<*mut c_void>(), mode) };
        }
    }

    let (attrs, sd_ptr) = match oa {
        Some(a) => (a.attributes, a.security_descriptor),
        None => (0, core::ptr::null_mut()),
    };
    if !sd_ptr.is_null() {
        // SAFETY: `sd_ptr` satisfies `mode`; `THREAD_TYPE.generic_mapping()` is static.
        let sd = match unsafe {
            crate::se::assign_created_sd(sd_ptr, false, object::THREAD_TYPE.generic_mapping(), mode)
        } {
            Ok(sd) => sd,
            Err(st) => {
                // SAFETY: `th_ref` is a live suspended thread.
                unsafe { thread::request_terminate(th_ref.as_ptr(), STATUS_CANCELLED) };
                return st;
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
            return st;
        }
    };
    // SAFETY: per the contract.
    let wr = unsafe { capture::write(thread_handle, nk_ntabi::ob::Handle::from_u64(h), mode) };
    if let Err(st) = wr {
        let _ = handle::close_for(h, capture::handle_mode(mode));
        // SAFETY: `th_ref` is a live suspended thread.
        unsafe { thread::request_terminate(th_ref.as_ptr(), STATUS_CANCELLED) };
        return st;
    }
    if !caller_suspended {
        // SAFETY: `th_ref` is a live suspended thread.
        unsafe { thread::resume_thread(th_ref.as_ptr()) };
    }
    STATUS_SUCCESS
}

/// `NtResumeThread`: resume a suspended thread and optionally return its previous suspend count.
///
/// # Safety
/// `previous_suspend_count` is null or satisfies `PreviousMode`.
pub unsafe extern "C" fn NtResumeThread(
    thread_handle: nk_ntabi::ob::Handle,
    previous_suspend_count: *mut u32,
) -> NTSTATUS {
    let mode = capture::mode();
    let (target, _) = match handle::reference_typed::<thread::Thread>(
        thread_handle,
        THREAD_SUSPEND_RESUME,
        capture::handle_mode(mode),
    ) {
        Ok(found) => found,
        Err(st) => return st,
    };
    // SAFETY: `target` holds a live `ETHREAD`.
    let prev = unsafe { thread::resume_thread(target.as_ptr()) };
    if !previous_suspend_count.is_null() {
        // SAFETY: per the contract.
        if let Err(st) = unsafe { capture::write(previous_suspend_count, prev, mode) } {
            return st;
        }
    }
    STATUS_SUCCESS
}

/// `NtSuspendThread`: stub returning `STATUS_NOT_IMPLEMENTED` for active threads.
///
/// # Safety
/// `previous_suspend_count` is null or satisfies `PreviousMode`.
pub unsafe extern "C" fn NtSuspendThread(
    _thread_handle: nk_ntabi::ob::Handle,
    _previous_suspend_count: *mut u32,
) -> NTSTATUS {
    STATUS_NOT_IMPLEMENTED
}
