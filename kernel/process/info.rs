//! User-mode process & thread information queries, termination, creation,
//! and resume/suspend.

#![allow(non_snake_case)]

use super::{process, user};
use crate::kcore::thread;
use crate::object::{handle, object};
use crate::syscall::capture;
use crate::syscall::pod::IntoBytes;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::size_of;
use nk_ntabi::io::UNICODE_STRING64;
use nk_ntabi::ob::OBJECT_ATTRIBUTES;
use nk_ntabi::process as proc_layout;
use nk_ntabi::status::*;
use nk_ntabi::thread as thread_layout;
use nk_ntabi::user::*;
use nk_object::handles::Attributes;

use nk_ntabi::ob::OBJ_INHERIT;
const THREAD_CREATE_FLAGS_CREATE_SUSPENDED: u32 = 0x1;

/// `STATUS_PORT_NOT_SET` (returned by `ProcessDebugObjectHandle` when no debugger is attached).
const STATUS_PORT_NOT_SET: NTSTATUS = 0xC000_0353u32 as NTSTATUS;

/// Write a padding-free [`IntoBytes`] struct to caller buffer `(buf, len)` with
/// optional `return_length`, returning `STATUS_INFO_LENGTH_MISMATCH` if
/// `len < size_of::<T>()`.
fn write_info_struct<T: IntoBytes>(
    mut buf: capture::UserOutBuf<'_>,
    len: u32,
    return_length: capture::UserOut<'_, u32>,
    value: T,
) -> NtResult {
    const { assert!(size_of::<T>() <= u32::MAX as usize) };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "size_of::<T>() is compile-time asserted to fit in u32"
    )]
    let needed = size_of::<T>() as u32;
    return_length.write_opt(needed)?;
    if (len as usize) < size_of::<T>() {
        return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
    }
    buf.write(value)?;
    Ok(NtSuccess::SUCCESS)
}

/// Write `bytes` to caller buffer `(buf, len)` with optional `return_length`,
/// returning `STATUS_INFO_LENGTH_MISMATCH` if `len < bytes.len()`.
fn write_info_out(
    mut buf: capture::UserOutBuf<'_>,
    len: u32,
    return_length: capture::UserOut<'_, u32>,
    bytes: &[u8],
) -> NtResult {
    let needed =
        u32::try_from(bytes.len()).map_err(|_| nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH))?;
    return_length.write_opt(needed)?;
    if (len as usize) < bytes.len() {
        return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
    }
    buf.copy_from_slice(bytes)?;
    Ok(NtSuccess::SUCCESS)
}

/// [`NtTerminateProcess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwterminateprocess).
pub(crate) fn terminate_process(
    rq: &capture::Requestor<'_>,
    process_handle: nk_ntabi::ob::Handle,
    exit_status: NTSTATUS,
) -> NtResult {
    if process_handle.is_null() {
        if let Some(me_proc) = process::active_address_space_ref() {
            user::terminate_other_threads(&me_proc, exit_status);
        }
        return Ok(NtSuccess::SUCCESS);
    }
    if process_handle == nk_ntabi::ob::Handle::CURRENT_PROCESS {
        // Defer actual thread exit to the syscall/trap boundary in every mode
        // so Rust service/Zw frames and any live NK guards unwind cleanly
        // instead of abandoning frames or tripping `thread::exit`'s 0x139 check.
        user::request_terminate_current_process(exit_status);
        return Ok(NtSuccess::SUCCESS);
    }
    let target = handle::lookup::<process::Process, process::ProcessTerminate>(process_handle, rq)?;
    if process::CurrentProcess::get().is_some_and(|cp| cp.ptr_eq(&target)) {
        drop(target);
        user::request_terminate_current_process(exit_status);
        return Ok(NtSuccess::SUCCESS);
    }
    user::mark_process_terminated(&target, exit_status);
    Ok(NtSuccess::SUCCESS)
}

/// `NtGetNextProcess` flag: walk towards older processes.
const GET_NEXT_PROCESS_REVERSE: u32 = 1;

/// `NtGetNextProcess`: open the live process after `process_handle`'s (the
/// first if null) in creation (PID) order, or before it with
/// `GET_NEXT_PROCESS_REVERSE` (the last if null), skipping processes the
/// caller may not open. Any other flag bit is `STATUS_INVALID_PARAMETER`,
/// as in the pinned kernel.
pub(crate) fn get_next_process(
    rq: &capture::Requestor<'_>,
    process_handle: nk_ntabi::ob::Handle,
    desired_access: u32,
    handle_attributes: u32,
    flags: u32,
    new_process_handle: capture::UserOut<'_, nk_ntabi::ob::Handle>,
) -> NtResult {
    if flags & !GET_NEXT_PROCESS_REVERSE != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let reverse = flags & GET_NEXT_PROCESS_REVERSE != 0;
    let from_pid: Option<u64> = if process_handle.is_null() {
        None
    } else {
        let prev = handle::lookup::<process::Process, handle::NoAccess>(process_handle, rq)?;
        Some(prev.pid())
    };
    let (procs, _) = super::cid::snapshot_all();
    let mut candidates: alloc::vec::Vec<(u64, usize)> = procs
        .iter()
        .enumerate()
        .filter_map(|(idx, p)| {
            let pid = p.pid();
            let next = match (from_pid, reverse) {
                (None, _) => true,
                (Some(from), false) => pid > from,
                (Some(from), true) => pid < from,
            };
            next.then_some((pid, idx))
        })
        .collect();
    candidates.sort_unstable_by_key(|&(pid, _)| pid);
    if reverse {
        candidates.reverse();
    }
    for (_, idx) in candidates {
        let next = &procs[idx];
        let pending = match handle::PendingHandle::reserve_by_ref(
            next,
            handle_attributes,
            desired_access,
            rq,
        ) {
            Ok(p) => p,
            Err(STATUS_ACCESS_DENIED) => continue,
            Err(st) => return Err(st.into()),
        };
        pending.publish_to(new_process_handle)?;
        return Ok(NtSuccess::SUCCESS);
    }
    Err(nk_ntabi::nt_err!(STATUS_NO_MORE_ENTRIES))
}

/// `NtGetNextThread`: enumerate live threads belonging to `process_handle` in TID order.
pub(crate) fn get_next_thread(
    rq: &capture::Requestor<'_>,
    process_handle: nk_ntabi::ob::Handle,
    thread_handle: nk_ntabi::ob::Handle,
    desired_access: u32,
    handle_attributes: u32,
    _flags: u32,
    new_thread_handle: capture::UserOut<'_, nk_ntabi::ob::Handle>,
) -> NtResult {
    let proc_ref =
        handle::lookup::<process::Process, process::ProcessQueryInformation>(process_handle, rq)?;
    let target_pid = proc_ref.pid();
    let after_tid: u64 = if thread_handle.is_null() {
        0
    } else {
        let prev = handle::lookup::<thread::Thread, handle::NoAccess>(thread_handle, rq)?;
        let cid_slot = prev
            .as_ptr()
            .cast::<u8>()
            .wrapping_add(nk_ntabi::thread::CID)
            .cast::<[u64; 2]>();
        // SAFETY: `prev` holds a live `ETHREAD`; `CID` is immutable after creation.
        let cid = unsafe { cid_slot.read_unaligned() };
        if cid[0] != target_pid {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
        }
        cid[1]
    };
    let (_, threads) = super::cid::snapshot_all();
    let mut best: Option<(u64, usize)> = None;
    for (idx, t) in threads.iter().enumerate() {
        let cid_slot = t
            .as_ptr()
            .cast::<u8>()
            .wrapping_add(nk_ntabi::thread::CID)
            .cast::<[u64; 2]>();
        // SAFETY: `t` holds a live `ETHREAD`; `CID` is immutable after creation.
        let cid = unsafe { cid_slot.read_unaligned() };
        if cid[0] == target_pid && cid[1] > after_tid && best.is_none_or(|(btid, _)| cid[1] < btid)
        {
            best = Some((cid[1], idx));
        }
    }
    let (_, idx) = best.ok_or(STATUS_NO_MORE_ENTRIES)?;
    let next = &threads[idx];
    let pending =
        handle::PendingHandle::reserve_by_ref(next, handle_attributes, desired_access, rq)?;
    pending.publish_to(new_thread_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// [`NtQueryInformationProcess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwqueryinformationprocess).
pub(crate) fn query_information_process(
    rq: &capture::Requestor<'_>,
    process_handle: nk_ntabi::ob::Handle,
    class: u32,
    information: capture::UserInOutBuf<'_>,
    length: u32,
    return_length: capture::UserOut<'_, u32>,
) -> NtResult {
    let target =
        handle::lookup_any::<process::Process, process::ProcessQueryAny>(process_handle, rq)?;
    let lock_cfg = || target.lock_config();
    let Some(query) = nk_process::info::ProcessQuery::from_raw(class) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS));
    };
    match query {
        nk_process::info::ProcessQuery::Basic => {
            const { assert!(size_of::<PROCESS_BASIC_INFORMATION>() <= u32::MAX as usize) };
            #[expect(
                clippy::cast_possible_truncation,
                reason = "PROCESS_BASIC_INFORMATION is 48 bytes"
            )]
            const BASIC_LEN: u32 = size_of::<PROCESS_BASIC_INFORMATION>() as u32;
            const EXT_LEN: u32 = BASIC_LEN + 16; // `PROCESS_EXTENDED_BASIC_INFORMATION` (64 bytes)
            if length != BASIC_LEN && length != EXT_LEN {
                return_length.write_opt(BASIC_LEN).ok();
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let out_buf = information.into_out();
            let pbi = PROCESS_BASIC_INFORMATION {
                ExitStatus: target.exit_status(),
                _pad0: 0,
                PebBaseAddress: nk_ntabi::UserVa::from_u64(target.peb()),
                AffinityMask: crate::rt::usize_from_u64(crate::kcore::smp::online_group(
                    target.primary_group(),
                )),
                BasePriority: i32::from(target.base_priority() as i8),
                _pad1: 0,
                UniqueProcessId: crate::rt::usize_from_u64(target.pid()),
                InheritedFromUniqueProcessId: crate::rt::usize_from_u64(target.parent_pid()),
            };
            if length == EXT_LEN {
                return_length.write_opt(EXT_LEN)?;
                let mut out_buf = out_buf;
                out_buf.write_at(0, u64::from(EXT_LEN))?;
                out_buf.write_at(8, pbi)?;
                out_buf.write_at(56, 0u64)?;
                Ok(NtSuccess::SUCCESS)
            } else {
                write_info_struct(out_buf, length, return_length, pbi)
            }
        }
        nk_process::info::ProcessQuery::Times => {
            let times: [i64; 4] = [target.create_time(), 0, 0, 0];
            write_info_struct(information.into_out(), length, return_length, times)
        }
        nk_process::info::ProcessQuery::DebugPort
        | nk_process::info::ProcessQuery::Wow64Information => {
            let zero = 0u64.to_le_bytes();
            write_info_out(information.into_out(), length, return_length, &zero)
        }
        nk_process::info::ProcessQuery::DebugObjectHandle => {
            Err(nk_ntabi::nt_err!(STATUS_PORT_NOT_SET))
        }
        nk_process::info::ProcessQuery::DebugFlags => {
            let val = 1u32.to_le_bytes();
            write_info_out(information.into_out(), length, return_length, &val)
        }
        nk_process::info::ProcessQuery::DefaultHardErrorMode => {
            let v = lock_cfg().default_hard_error_mode;
            let val = v.to_le_bytes();
            write_info_out(information.into_out(), length, return_length, &val)
        }
        nk_process::info::ProcessQuery::BreakOnTermination => {
            let v = lock_cfg().break_on_termination;
            let val = v.to_le_bytes();
            write_info_out(information.into_out(), length, return_length, &val)
        }
        nk_process::info::ProcessQuery::SessionInformation => {
            let sid = target.session_id_opt().unwrap_or(0);
            let val = sid.to_le_bytes();
            write_info_out(information.into_out(), length, return_length, &val)
        }
        nk_process::info::ProcessQuery::SubsystemInformation => {
            let val = 0u32.to_le_bytes();
            write_info_out(information.into_out(), length, return_length, &val)
        }
        nk_process::info::ProcessQuery::DeviceMap => {
            let (drive_map, drive_type) = crate::object::query_dos_device_map();
            let mut dm = [0u8; size_of::<proc_layout::PROCESS_DEVICEMAP_INFORMATION_QUERY>()];
            dm[0..4].copy_from_slice(&drive_map.to_le_bytes());
            dm[4..36].copy_from_slice(&drive_type);
            write_info_out(information.into_out(), length, return_length, &dm)
        }
        nk_process::info::ProcessQuery::LuidDeviceMapsEnabled => {
            let val = 0u32.to_le_bytes();
            write_info_out(information.into_out(), length, return_length, &val)
        }
        nk_process::info::ProcessQuery::ExecuteFlags => {
            let v = lock_cfg().execute_flags;
            let val = v.to_le_bytes();
            write_info_out(information.into_out(), length, return_length, &val)
        }
        nk_process::info::ProcessQuery::PriorityClass => {
            let packed = lock_cfg().priority_class;
            let val = packed.to_le_bytes();
            write_info_out(information.into_out(), length, return_length, &val)
        }
        nk_process::info::ProcessQuery::HandleCount => {
            let cnt = handle::process_handle_count(&target);
            let val = cnt.to_le_bytes();
            write_info_out(information.into_out(), length, return_length, &val)
        }
        nk_process::info::ProcessQuery::ConsoleHostProcess => {
            let v = lock_cfg().console_host_process;
            let val = v.to_le_bytes();
            write_info_out(information.into_out(), length, return_length, &val)
        }
        nk_process::info::ProcessQuery::RaiseOnInvalidHandleClose => {
            let v = lock_cfg().raise_on_invalid_handle_close;
            let val = v.to_le_bytes();
            write_info_out(information.into_out(), length, return_length, &val)
        }
        nk_process::info::ProcessQuery::SequenceNumber => {
            let val = target.pid().to_le_bytes();
            write_info_out(information.into_out(), length, return_length, &val)
        }
        nk_process::info::ProcessQuery::QuotaLimits => {
            if length != 48 && length != 88 {
                return_length.write_opt(48u32).ok();
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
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
        nk_process::info::ProcessQuery::VmCounters => {
            if length != 88 && length != 96 && length != 112 {
                return_length.write_opt(88u32).ok();
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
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
        nk_process::info::ProcessQuery::Cookie => {
            if rq.is_user() && !process::in_address_space(&target) {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            let cookie = target.user_state().map_or(0x4E4B_0001u32, |s| s.cookie);
            let val = cookie.to_le_bytes();
            write_info_out(information.into_out(), length, return_length, &val)
        }
        nk_process::info::ProcessQuery::ImageInformation => {
            let info = target
                .user_state()
                .map(|s| s.image_info)
                .ok_or(STATUS_INVALID_INFO_CLASS)?;
            write_info_struct(information.into_out(), length, return_length, info)
        }
        nk_process::info::ProcessQuery::ImageFileName
        | nk_process::info::ProcessQuery::ImageFileNameWin32 => {
            let path: &[u16] = target.user_state().map_or(&[], |s| s.image_path.as_slice());
            let str_bytes = path.len() * 2;
            let total = size_of::<UNICODE_STRING64>() + str_bytes + 2;
            let total_u32 =
                u32::try_from(total).map_err(|_| nk_ntabi::nt_err!(STATUS_NAME_TOO_LONG))?;
            return_length.write_opt(total_u32)?;
            if (length as usize) < total {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let info_addr = information.addr();
            if rq.is_user() && crate::memory::user::UserRange::new(info_addr, total).is_none() {
                return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
            }
            let buf_va = info_addr
                .checked_add(size_of::<UNICODE_STRING64>())
                .ok_or(STATUS_ACCESS_VIOLATION)?;
            let us_len = u16::try_from(str_bytes).map_err(|_| STATUS_NAME_TOO_LONG)?;
            let us_max = u16::try_from(str_bytes + 2).map_err(|_| STATUS_NAME_TOO_LONG)?;
            let us = UNICODE_STRING64 {
                Length: us_len,
                MaximumLength: us_max,
                _pad0: 0,
                Buffer: buf_va as u64,
            };
            let mut tail = crate::rt::try_vec_with_capacity::<u8>(str_bytes + 2)?;
            for &unit in path {
                tail.extend_from_slice(&unit.to_le_bytes());
            }
            tail.extend_from_slice(&0u16.to_le_bytes());
            let mut out_buf = information.into_out();
            out_buf.write_struct_then_tail(us, &tail)?;
            Ok(NtSuccess::SUCCESS)
        }
        nk_process::info::ProcessQuery::MitigationPolicy => {
            if !(8..=64).contains(&length) {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let (policy_u32, out_buf) = information.read_for_write::<u32>()?;
            let policy = policy_u32 as usize;
            if policy >= user::MAX_MITIGATION_POLICIES {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            let mut buf = [0u8; 64];
            buf[0..4].copy_from_slice(&policy_u32.to_le_bytes());
            let stored = lock_cfg().mitigation_policies[policy];
            let payload_len = (length as usize - 4).min(8);
            buf[4..4 + payload_len].copy_from_slice(&stored.to_le_bytes()[..payload_len]);
            write_info_out(out_buf, length, return_length, &buf[..length as usize])
        }
        nk_process::info::ProcessQuery::GroupInformation => {
            let group = target.primary_group().to_le_bytes();
            write_info_out(information.into_out(), length, return_length, &group)
        }
        nk_process::info::ProcessQuery::ProtectionInformation => {
            if length != 1 {
                return_length.write_opt(1u32).ok();
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            write_info_out(information.into_out(), length, return_length, &[0u8])
        }
    }
}

/// [`NtSetInformationProcess`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwsetinformationprocess).
pub(crate) fn set_information_process(
    rq: &capture::Requestor<'_>,
    process_handle: nk_ntabi::ob::Handle,
    class: u32,
    information: capture::UserInOutBuf<'_>,
    length: u32,
) -> NtResult {
    let target =
        handle::lookup::<process::Process, process::ProcessSetInformation>(process_handle, rq)?;
    if information.is_null() && length != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
    }
    let lock_cfg = || target.lock_config();
    let Some(set_class) = nk_process::info::ProcessSet::from_raw(class) else {
        return Err(nk_ntabi::nt_err!(STATUS_NOT_IMPLEMENTED));
    };
    match set_class {
        nk_process::info::ProcessSet::DefaultHardErrorMode => {
            if length != 4 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let val = information.read::<u32>()?;
            lock_cfg().default_hard_error_mode = val;
            Ok(NtSuccess::SUCCESS)
        }
        nk_process::info::ProcessSet::PriorityClass => {
            if length != 2 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let bytes = information.read::<[u8; 2]>()?;
            let Some((packed, needs_priv)) = nk_process::info::validate_priority_class(bytes)
            else {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            };
            if needs_priv {
                rq.require_privilege(nk_security::token::SE_INC_BASE_PRIORITY_PRIVILEGE)?;
            }
            lock_cfg().priority_class = packed;
            Ok(NtSuccess::SUCCESS)
        }
        nk_process::info::ProcessSet::BreakOnTermination => {
            rq.require_privilege(nk_security::token::SE_DEBUG_PRIVILEGE)?;
            if length != 4 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let val = information.read::<u32>()?;
            lock_cfg().break_on_termination = u32::from(val != 0);
            Ok(NtSuccess::SUCCESS)
        }
        nk_process::info::ProcessSet::SessionInformation => {
            rq.require_privilege(nk_security::token::SE_TCB_PRIVILEGE)?;
            if length != 4 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let sid = information.read::<u32>()?;
            NtSuccess::from_status(super::session::set_process_session(&target, sid))
        }
        nk_process::info::ProcessSet::ExecuteFlags => {
            const MEM_EXECUTE_OPTION_PERMANENT: u32 = 0x08;
            if length != 4 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let val = information.read::<u32>()?;
            let mut cfg = lock_cfg();
            if rq.is_user() && (cfg.execute_flags & MEM_EXECUTE_OPTION_PERMANENT) != 0 {
                return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
            }
            cfg.execute_flags = val;
            Ok(NtSuccess::SUCCESS)
        }
        nk_process::info::ProcessSet::MitigationPolicy => {
            if !(8..=64).contains(&length) {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let mut buf = [0u8; 64];
            information
                .copy_to_slice_for_write(&mut buf[..length as usize])?
                .ignore("ProcessMitigationPolicy set-info reads input payload only");
            let policy = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
            if policy >= user::MAX_MITIGATION_POLICIES {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            let mut payload = [0u8; 8];
            let payload_len = (length as usize - 4).min(8);
            payload[..payload_len].copy_from_slice(&buf[4..4 + payload_len]);
            let new_val = u64::from_le_bytes(payload);
            let mut cfg = lock_cfg();
            let old = cfg.mitigation_policies[policy];
            if !nk_process::info::mitigation_update_allowed(old, new_val, rq.is_user()) {
                return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
            }
            cfg.mitigation_policies[policy] = new_val;
            Ok(NtSuccess::SUCCESS)
        }
        nk_process::info::ProcessSet::BasePriority => {
            if length != 4 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let prio = information.read::<i32>()?;
            let clamped = u8::try_from(prio.clamp(1, 31)).expect("clamped to 1..=31");
            let allow_raise = rq.has_privilege(nk_security::token::SE_INC_BASE_PRIORITY_PRIVILEGE);
            let atom = target.base_priority_atomic();
            if allow_raise {
                atom.store(clamped, core::sync::atomic::Ordering::Release);
            } else {
                let mut cur = atom.load(core::sync::atomic::Ordering::Acquire);
                loop {
                    if prio > i32::from(cur) {
                        return Err(nk_ntabi::nt_err!(STATUS_PRIVILEGE_NOT_HELD));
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
            Ok(NtSuccess::SUCCESS)
        }
        nk_process::info::ProcessSet::ExceptionPort => {
            if length as usize != size_of::<*mut c_void>()
                && length as usize != size_of::<*mut c_void>() * 2
            {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let port_h = information.read::<*mut c_void>()?;
            if !port_h.is_null() {
                let _ = handle::reference_for(port_h as u64, Some(&object::ALPC_PORT_TYPE), 0, rq)?;
            }
            Ok(NtSuccess::SUCCESS)
        }
        nk_process::info::ProcessSet::PriorityBoost => {
            if length < 1 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let _ = information.read::<u8>()?;
            Ok(NtSuccess::SUCCESS)
        }
        nk_process::info::ProcessSet::TlsInformation => {
            set_process_tls_information(rq, &target, information, length)
        }
        nk_process::info::ProcessSet::ConsoleHostProcess => {
            if length as usize != size_of::<u64>() {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let val = information.read::<u64>()?;
            lock_cfg().console_host_process = val;
            Ok(NtSuccess::SUCCESS)
        }
        nk_process::info::ProcessSet::FaultInformation => {
            if length != 4 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let _ = information.read::<u32>()?;
            Ok(NtSuccess::SUCCESS)
        }
        nk_process::info::ProcessSet::TelemetryCoverage => Ok(NtSuccess::SUCCESS),
        nk_process::info::ProcessSet::RaiseOnInvalidHandleClose => {
            if length != 4 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let val = information.read::<u32>()?;
            lock_cfg().raise_on_invalid_handle_close = val;
            Ok(NtSuccess::SUCCESS)
        }
    }
}

/// Implement `NtSetInformationProcess(ProcessTlsInformation = 35)` (single-fetch).
fn set_process_tls_information(
    rq: &capture::Requestor<'_>,
    proc: &process::Process,
    information: capture::UserInOutBuf<'_>,
    length: u32,
) -> NtResult {
    use nk_process::tls::{self, ThreadTlsStep, TlsError, TlsRequestHeader};

    let map_tls_err = |e: TlsError| match e {
        TlsError::InfoLengthMismatch => STATUS_INFO_LENGTH_MISMATCH,
        TlsError::InsufficientResources => STATUS_INSUFFICIENT_RESOURCES,
        TlsError::InvalidParameter => STATUS_INVALID_PARAMETER,
    };

    if !process::in_address_space(proc) {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
    }
    let len = length as usize;
    TlsRequestHeader::check_length(len).map_err(map_tls_err)?;
    // Single-fetch the validated caller buffer once.
    let (mut buf, mut out_buf) = information.capture_for_write(len)?;
    let hdr = TlsRequestHeader::parse(&buf).map_err(map_tls_err)?;
    if rq.is_user() {
        out_buf.copy_from_slice(&buf)?;
    }

    let pid = proc.pid();
    let threads = super::cid::snapshot_process_threads(pid);
    let mut live_tebs: Vec<(usize, u64)> = Vec::new();
    for th_ref in &threads {
        let th = th_ref.as_ptr();
        let state_slot = thread::object_field!(th, thread_layout::STATE, u8);
        // SAFETY: `th_ref` keeps `th` alive for this `STATE` byte read.
        let state = unsafe { state_slot.read() };
        let teb_slot = thread::object_field!(th, thread_layout::TEB, *mut TEB);
        // SAFETY: `th_ref` keeps `th` alive for this `TEB` pointer read.
        let teb = unsafe { teb_slot.read() };
        let cid_slot = thread::object_field!(th, thread_layout::CID, [u64; 2]);
        // SAFETY: `th_ref` keeps `th` alive for this `CID` read.
        let tid = unsafe { cid_slot.read() }[1];
        if state != thread_layout::state::TERMINATED && !teb.is_null() {
            live_tebs.push((teb as usize, tid));
        }
    }

    let copy_bytes = hdr.copy_bytes();
    let mut copy_tmp: Vec<u8> = Vec::new();
    if copy_bytes > 0 {
        if copy_tmp.try_reserve_exact(copy_bytes).is_err() {
            return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
        }
        copy_tmp.resize(copy_bytes, 0);
    }

    let run_tls = |att: &process::Attached<'_>| {
        struct PlannedUpdate {
            target_va: usize,
            new_ptr: u64,
            old_out: u64,
            tid: u64,
            off: usize,
        }
        let user = capture::UserHalf::attached(att);
        let tls_off = core::mem::offset_of!(TEB, ThreadLocalStoragePointer);
        let mut planned: Vec<PlannedUpdate> = Vec::new();
        let mut status = STATUS_SUCCESS;
        let mut entry_idx = 0usize;
        for &(teb_va, tid) in &live_tebs {
            let Some(teb_tls_va) = teb_va.checked_add(tls_off) else {
                status = STATUS_ACCESS_VIOLATION;
                break;
            };
            let old_vec = match user.user_in::<u64>(teb_tls_va).read() {
                Ok(v) => v,
                Err(st) => {
                    status = st;
                    break;
                }
            };
            let Some(step) = tls::plan_thread_step(hdr.operation, teb_tls_va, old_vec) else {
                status = STATUS_ACCESS_VIOLATION;
                break;
            };
            if step == ThreadTlsStep::Skip {
                continue;
            }
            if entry_idx >= hdr.count {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            let Some(off) = tls::entry_offset(entry_idx) else {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            };
            let new_ptr = tls::entry_new_ptr(&buf, off).unwrap_or(0);

            let (target_va, old_out) = match step {
                ThreadTlsStep::Skip => unreachable!(),
                ThreadTlsStep::ReplaceVector {
                    target_va,
                    copy_from_old,
                    old_out,
                } => {
                    if let Some(src_va) = copy_from_old {
                        if let Err(st) = user
                            .user_in_buf(src_va, copy_tmp.len())
                            .copy_to_slice(&mut copy_tmp)
                        {
                            status = st;
                            break;
                        }
                        if let Err(st) = user
                            .user_out_buf(crate::rt::usize_from_u64(new_ptr), copy_tmp.len())
                            .copy_from_slice(&copy_tmp)
                        {
                            status = st;
                            break;
                        }
                    }
                    (target_va, old_out)
                }
                ThreadTlsStep::ReplaceIndex { slot_va } => {
                    let old_slot = match user.user_in::<u64>(slot_va).read() {
                        Ok(v) => v,
                        Err(st) => {
                            status = st;
                            break;
                        }
                    };
                    (slot_va, old_slot)
                }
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
                if let Err(st) = user.user_out::<u64>(u.target_va).write(u.new_ptr) {
                    status = st;
                    break;
                }
                let _ = tls::write_entry_result(&mut buf, u.off, u.old_out, u.tid);
            }
        }
        status
    };
    let status = process::with_attached_process(proc, run_tls);
    if status != STATUS_SUCCESS {
        return Err(status.into());
    }
    out_buf.copy_from_slice(&buf)?;
    Ok(NtSuccess::SUCCESS)
}

/// [`NtQueryInformationThread`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwqueryinformationthread).
pub(crate) fn query_information_thread(
    rq: &capture::Requestor<'_>,
    thread_handle: nk_ntabi::ob::Handle,
    class: u32,
    mut information: capture::UserOutBuf<'_>,
    length: u32,
    return_length: capture::UserOut<'_, u32>,
) -> NtResult {
    let target = handle::lookup_any::<thread::Thread, thread::ThreadQueryAny>(thread_handle, rq)?;
    let Some(tquery) = nk_process::info::ThreadQuery::from_raw(class) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS));
    };
    match tquery {
        nk_process::info::ThreadQuery::Basic => {
            let state = target.state();
            let cid = target.cid();
            let teb = target
                .atomic_u64(thread_layout::field::TEB)
                .load(core::sync::atomic::Ordering::Acquire) as *mut TEB;
            let affinity = target
                .atomic_u64(thread_layout::field::AFFINITY)
                .load(core::sync::atomic::Ordering::Acquire);
            let tbi = THREAD_BASIC_INFORMATION {
                ExitStatus: if state == thread_layout::state::TERMINATED {
                    let st = target.exit_status();
                    if st == STATUS_PENDING {
                        STATUS_SUCCESS
                    } else {
                        st
                    }
                } else {
                    STATUS_PENDING
                },
                _pad0: 0,
                TebBaseAddress: nk_ntabi::UserVa::from_usize(teb.addr()),
                ClientId: CLIENT_ID {
                    UniqueProcess: nk_ntabi::ob::Handle::from_u64(cid[0]),
                    UniqueThread: nk_ntabi::ob::Handle::from_u64(cid[1]),
                },
                AffinityMask: crate::rt::usize_from_u64(affinity),
                Priority: i32::from(target.priority() as i8),
                BasePriority: i32::from(target.base_priority() as i8),
            };
            write_info_struct(information, length, return_length, tbi)
        }
        nk_process::info::ThreadQuery::Times => {
            let zeros = [0u8; 32];
            write_info_out(information, length, return_length, &zeros)
        }
        nk_process::info::ThreadQuery::QuerySetWin32StartAddress => {
            // SAFETY: `target` keeps the `ETHREAD` live; `START_ADDRESS` is initialized before start.
            let addr = unsafe { target.field_ptr(thread_layout::field::START_ADDRESS).read() };
            let val = addr.to_le_bytes();
            write_info_out(information, length, return_length, &val)
        }
        nk_process::info::ThreadQuery::IsIoPending => {
            let val = 0u32.to_le_bytes();
            write_info_out(information, length, return_length, &val)
        }
        nk_process::info::ThreadQuery::IsTerminated => {
            let term =
                target.state() == thread_layout::state::TERMINATED || target.is_terminating();
            let val = u32::from(term).to_le_bytes();
            write_info_out(information, length, return_length, &val)
        }
        nk_process::info::ThreadQuery::AmILastThread => {
            let proc = target
                .atomic_ptr(thread_layout::field::PROCESS)
                .load(core::sync::atomic::Ordering::Acquire)
                .cast::<process::Process>();
            // SAFETY: `target` is a live `ETHREAD` whose owning `EPROCESS` outlives it (`SafeBody`).
            let is_last: u32 = match unsafe { &*proc }.user_state() {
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
        nk_process::info::ThreadQuery::HideFromDebugger => {
            let val = [u8::from(target.hide_from_debugger())];
            write_info_out(information, length, return_length, &val)
        }
        nk_process::info::ThreadQuery::IdealProcessor => {
            let flat = target.ideal_processor();
            let in_group = crate::kcore::smp::topology()
                .number_from_index(flat)
                .map_or(0, |(_, n)| u32::from(n));
            let val = in_group.to_le_bytes();
            write_info_out(information, length, return_length, &val)
        }
        nk_process::info::ThreadQuery::GroupInformation => {
            let ga = target.affinity().to_abi();
            write_info_struct(information, length, return_length, ga)
        }
        nk_process::info::ThreadQuery::NameInformation => {
            let name = target.name();
            let str_bytes = name.len() * 2;
            let total = size_of::<UNICODE_STRING64>() + str_bytes;
            let total_u32 =
                u32::try_from(total).map_err(|_| nk_ntabi::nt_err!(STATUS_NAME_TOO_LONG))?;
            return_length.write_opt(total_u32)?;
            if (length as usize) < total {
                return Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
            }
            if rq.is_user()
                && crate::memory::user::UserRange::new(information.addr(), total).is_none()
            {
                return Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
            }
            let buf_va = information
                .addr()
                .checked_add(size_of::<UNICODE_STRING64>())
                .ok_or(STATUS_ACCESS_VIOLATION)?;
            let us_len = u16::try_from(str_bytes).map_err(|_| STATUS_NAME_TOO_LONG)?;
            let us = UNICODE_STRING64 {
                Length: us_len,
                MaximumLength: us_len,
                _pad0: 0,
                Buffer: buf_va as u64,
            };
            let mut tail = crate::rt::try_vec_with_capacity::<u8>(str_bytes)?;
            for unit in name {
                tail.extend_from_slice(&unit.to_le_bytes());
            }
            information.write_struct_then_tail(us, &tail)?;
            Ok(NtSuccess::SUCCESS)
        }
    }
}

/// `NtCreateThreadEx`: create a user-mode thread in `process_handle`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn create_thread_ex<'s>(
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
) -> NtResult {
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
    crate::impl_from_bytes_struct!(PsAttribute {
        attribute: usize,
        size: usize,
        value: usize,
        return_length: *mut usize,
    });

    let oa = object_attributes.capture_oa()?;
    let mut out_client_id: Option<(
        capture::UserOut<'s, CLIENT_ID>,
        usize,
        capture::UserOut<'s, usize>,
    )> = None;
    let mut out_teb_addr: Option<(
        capture::UserOut<'s, nk_ntabi::UserVa>,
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
                        attr.nested_user_out_union::<CLIENT_ID>(capture::nested_va_ptr_mut(
                            nk_ntabi::UserVa::from_usize(attr.value),
                        ))
                    };
                    let ret = attr.nested_user_out(ret_field);
                    out_client_id = Some((dst, attr.size, ret));
                }
                PS_ATTR_TEB_ADDRESS => {
                    // SAFETY: tag `PS_ATTR_TEB_ADDRESS` selects `attr.value` as `*mut UserVa`.
                    let dst = unsafe {
                        attr.nested_user_out_union::<nk_ntabi::UserVa>(capture::nested_va_ptr_mut(
                            nk_ntabi::UserVa::from_usize(attr.value),
                        ))
                    };
                    let ret = attr.nested_user_out(ret_field);
                    out_teb_addr = Some((dst, attr.size, ret));
                }
                _ => {}
            }
        }
    }
    let target_proc =
        handle::lookup::<process::Process, process::ProcessCreateThread>(process_handle, rq)?;
    let caller_suspended = (create_flags & THREAD_CREATE_FLAGS_CREATE_SUSPENDED) != 0;
    let attrs = oa.as_ref().map_or(0, |a| a.attributes());
    let assigned_sd = if let Some(ref a) = oa
        && a.has_security_descriptor()
    {
        crate::security::assign_created_sd_from_oa(
            Some(a),
            false,
            &object::THREAD_TYPE.generic_mapping_copy(),
            rq,
        )?
    } else {
        None
    };
    let th_ref = user::create_thread(
        &target_proc,
        start_routine.addr() as u64,
        argument.addr() as u64,
        maximum_stack_size as u64,
        stack_size as u64,
        false,
        true,
        assigned_sd.as_deref(),
    )?;

    if let Some((dst, size, ret_len)) = out_client_id
        && !dst.is_null()
        && size >= size_of::<CLIENT_ID>()
    {
        let raw = th_ref.cid();
        let cid = CLIENT_ID {
            UniqueProcess: nk_ntabi::ob::Handle::from_u64(raw[0]),
            UniqueThread: nk_ntabi::ob::Handle::from_u64(raw[1]),
        };
        if let Err(st) = dst.write(cid) {
            th_ref.request_terminate(STATUS_CANCELLED);
            return Err(st.into());
        }
        ret_len.write_opt(size_of::<CLIENT_ID>()).ok();
    }
    if let Some((dst, size, ret_len)) = out_teb_addr
        && !dst.is_null()
        && size >= size_of::<nk_ntabi::UserVa>()
    {
        let teb_va = process::thread_teb(&th_ref);
        if let Err(st) = dst.write(nk_ntabi::UserVa::from_usize(teb_va.addr())) {
            th_ref.request_terminate(STATUS_CANCELLED);
            return Err(st.into());
        }
        ret_len.write_opt(size_of::<nk_ntabi::UserVa>()).ok();
    }

    let kernel_handle = handle::is_kernel_handle_open(rq, attrs);
    let pending = match handle::PendingHandle::reserve_typed(
        &th_ref,
        desired_access,
        Attributes {
            inherit: (attrs & OBJ_INHERIT) != 0,
            protect_from_close: false,
        },
        kernel_handle,
    ) {
        Ok(p) => p,
        Err(st) => {
            th_ref.request_terminate(STATUS_CANCELLED);
            return Err(st.into());
        }
    };
    if let Err(st) = pending.publish_to(thread_handle) {
        th_ref.request_terminate(STATUS_CANCELLED);
        return Err(st.into());
    }
    if !caller_suspended {
        let _ = th_ref.resume();
    }
    Ok(NtSuccess::SUCCESS)
}

/// `NtResumeThread`: resume a suspended thread and optionally return its previous suspend count.
pub(crate) fn resume_thread(
    rq: &capture::Requestor<'_>,
    thread_handle: nk_ntabi::ob::Handle,
    previous_suspend_count: capture::UserOut<'_, u32>,
) -> NtResult {
    let target = handle::lookup::<thread::Thread, thread::ThreadSuspendResume>(thread_handle, rq)?;
    let prev = target.resume();
    previous_suspend_count.write_opt(prev)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtSuspendThread`: stub returning `STATUS_NOT_IMPLEMENTED` for active threads.
pub(crate) fn suspend_thread(
    _rq: &capture::Requestor<'_>,
    _thread_handle: nk_ntabi::ob::Handle,
    previous_suspend_count: capture::UserOut<'_, u32>,
) -> NtResult {
    previous_suspend_count.ignore("NtSuspendThread always returns STATUS_NOT_IMPLEMENTED");
    Err(nk_ntabi::nt_err!(STATUS_NOT_IMPLEMENTED))
}
