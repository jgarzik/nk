//! User-mode process & thread information queries, termination, creation,
//! and resume/suspend.

#![allow(non_snake_case)]

use super::{process, user};
use crate::kcore::thread;
use crate::lib::object::handles::Attributes;
use crate::object::object::ObRef;
use crate::object::{handle, object};
use crate::syscall::capture;
use alloc::vec::Vec;
use core::mem::size_of;
use nk_ntabi::ob::OBJ_INHERIT;
use nk_ntabi::process as proc_layout;
use nk_ntabi::status::*;
use nk_ntabi::thread as thread_layout;
use nk_ntabi::user::*;

const THREAD_CREATE_FLAGS_CREATE_SUSPENDED: u32 = 0x1;

/// `STATUS_PORT_NOT_SET` (returned by `ProcessDebugObjectHandle` when no debugger is attached).
const STATUS_PORT_NOT_SET: NTSTATUS = 0xC000_0353u32 as NTSTATUS;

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

/// Core implementation of `NtGetNextProcess`.
pub(super) fn get_next_process_core(
    rq: &capture::Requestor<'_>,
    process_handle: nk_ntabi::ob::Handle,
    desired_access: u32,
    handle_attributes: u32,
    flags: u32,
) -> Result<handle::PendingHandle, NtError> {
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
        match handle::PendingHandle::reserve_by_ref(next, handle_attributes, desired_access, rq) {
            Ok(p) => return Ok(p),
            Err(e) if e == nk_ntabi::nt_err!(STATUS_ACCESS_DENIED) => continue,
            Err(st) => return Err(st),
        }
    }
    Err(nk_ntabi::nt_err!(STATUS_NO_MORE_ENTRIES))
}

/// Core implementation of `NtGetNextThread`.
pub(super) fn get_next_thread_core(
    rq: &capture::Requestor<'_>,
    process_handle: nk_ntabi::ob::Handle,
    thread_handle: nk_ntabi::ob::Handle,
    desired_access: u32,
    handle_attributes: u32,
) -> Result<handle::PendingHandle, NtError> {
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
    let (_, idx) = best.ok_or(nk_ntabi::nt_err!(STATUS_NO_MORE_ENTRIES))?;
    let next = &threads[idx];
    handle::PendingHandle::reserve_by_ref(next, handle_attributes, desired_access, rq)
}

/// Payload returned by [`query_information_process_core`].
pub(super) enum ProcQueryOutput {
    /// Fixed-size `PROCESS_BASIC_INFORMATION` (48 bytes).
    Basic(PROCESS_BASIC_INFORMATION),
    /// Extended `PROCESS_EXTENDED_BASIC_INFORMATION` (64 bytes).
    ExtBasic(PROCESS_BASIC_INFORMATION),
    /// `[i64; 4]` process times.
    Times([i64; 4]),
    /// `SECTION_IMAGE_INFORMATION`.
    ImageInfo(nk_ntabi::mm::SECTION_IMAGE_INFORMATION),
    /// Inline fixed-size byte buffer (`len <= 112`).
    Inline { buf: [u8; 112], len: usize },
    /// UTF-16 image file name to format as `UNICODE_STRING64` + NUL-terminated tail.
    ImageFileName(Vec<u16>),
    /// Length mismatch after best-effort `return_length` writeback (`needed`).
    LengthMismatchBestEffort(u32),
}

/// Core implementation of `NtQueryInformationProcess`.
pub(super) fn query_information_process_core(
    rq: &capture::Requestor<'_>,
    process_handle: nk_ntabi::ob::Handle,
    class: u32,
    length: u32,
    read_mitigation_policy: impl FnOnce() -> Result<u32, NtError>,
) -> Result<ProcQueryOutput, NtError> {
    let target =
        handle::lookup_any::<process::Process, process::ProcessQueryAny>(process_handle, rq)?;
    let lock_cfg = || target.lock_config();
    let Some(query) = crate::lib::process::info::ProcessQuery::from_raw(class) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS));
    };
    let inline = |bytes: &[u8]| -> ProcQueryOutput {
        let mut buf = [0u8; 112];
        buf[..bytes.len()].copy_from_slice(bytes);
        ProcQueryOutput::Inline {
            buf,
            len: bytes.len(),
        }
    };
    match query {
        crate::lib::process::info::ProcessQuery::Basic => {
            const { assert!(size_of::<PROCESS_BASIC_INFORMATION>() <= u32::MAX as usize) };
            #[expect(
                clippy::cast_possible_truncation,
                reason = "PROCESS_BASIC_INFORMATION is 48 bytes"
            )]
            const BASIC_LEN: u32 = size_of::<PROCESS_BASIC_INFORMATION>() as u32;
            const EXT_LEN: u32 = BASIC_LEN + 16;
            if length != BASIC_LEN && length != EXT_LEN {
                return Ok(ProcQueryOutput::LengthMismatchBestEffort(BASIC_LEN));
            }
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
                Ok(ProcQueryOutput::ExtBasic(pbi))
            } else {
                Ok(ProcQueryOutput::Basic(pbi))
            }
        }
        crate::lib::process::info::ProcessQuery::Times => Ok(ProcQueryOutput::Times([
            target.create_time(),
            0,
            target.kernel_time(),
            target.user_time(),
        ])),
        crate::lib::process::info::ProcessQuery::DebugPort
        | crate::lib::process::info::ProcessQuery::Wow64Information => {
            Ok(inline(&0u64.to_le_bytes()))
        }
        crate::lib::process::info::ProcessQuery::DebugObjectHandle => {
            Err(nk_ntabi::nt_err!(STATUS_PORT_NOT_SET))
        }
        crate::lib::process::info::ProcessQuery::DebugFlags => Ok(inline(&1u32.to_le_bytes())),
        crate::lib::process::info::ProcessQuery::DefaultHardErrorMode => {
            Ok(inline(&lock_cfg().default_hard_error_mode.to_le_bytes()))
        }
        crate::lib::process::info::ProcessQuery::BreakOnTermination => {
            Ok(inline(&lock_cfg().break_on_termination.to_le_bytes()))
        }
        crate::lib::process::info::ProcessQuery::SessionInformation => {
            let sid = target.session_id_opt().unwrap_or(0);
            Ok(inline(&sid.to_le_bytes()))
        }
        crate::lib::process::info::ProcessQuery::SubsystemInformation => {
            Ok(inline(&0u32.to_le_bytes()))
        }
        crate::lib::process::info::ProcessQuery::DeviceMap => {
            // Windows tells a process of no drives but its own.
            if !process::CurrentProcess::get().is_some_and(|own| own.ptr_eq(&target)) {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            let (drive_map, drive_type) = crate::object::dos_devices::drives()?;
            let mut dm = [0u8; size_of::<proc_layout::PROCESS_DEVICEMAP_INFORMATION_QUERY>()];
            dm[0..4].copy_from_slice(&drive_map.to_le_bytes());
            dm[4..36].copy_from_slice(&drive_type);
            Ok(inline(&dm))
        }
        crate::lib::process::info::ProcessQuery::LuidDeviceMapsEnabled => {
            Ok(inline(&1u32.to_le_bytes()))
        }
        crate::lib::process::info::ProcessQuery::ExecuteFlags => {
            Ok(inline(&lock_cfg().execute_flags.to_le_bytes()))
        }
        crate::lib::process::info::ProcessQuery::PriorityClass => {
            Ok(inline(&lock_cfg().priority_class.to_le_bytes()))
        }
        crate::lib::process::info::ProcessQuery::HandleCount => {
            Ok(inline(&handle::process_handle_count(&target).to_le_bytes()))
        }
        crate::lib::process::info::ProcessQuery::ConsoleHostProcess => {
            Ok(inline(&lock_cfg().console_host_process.to_le_bytes()))
        }
        crate::lib::process::info::ProcessQuery::RaiseOnInvalidHandleClose => Ok(inline(
            &lock_cfg().raise_on_invalid_handle_close.to_le_bytes(),
        )),
        crate::lib::process::info::ProcessQuery::SequenceNumber => {
            Ok(inline(&target.pid().to_le_bytes()))
        }
        crate::lib::process::info::ProcessQuery::QuotaLimits => {
            if length != 48 && length != 88 {
                return Ok(ProcQueryOutput::LengthMismatchBestEffort(48));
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
            Ok(inline(&out[..length as usize]))
        }
        crate::lib::process::info::ProcessQuery::VmCounters => {
            if length != 88 && length != 96 && length != 112 {
                return Ok(ProcQueryOutput::LengthMismatchBestEffort(88));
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
            Ok(inline(&out[..length as usize]))
        }
        crate::lib::process::info::ProcessQuery::Cookie => {
            if rq.is_user() && !process::in_address_space(&target) {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            let cookie = target.user_state().map_or(0x4E4B_0001u32, |s| s.cookie);
            Ok(inline(&cookie.to_le_bytes()))
        }
        crate::lib::process::info::ProcessQuery::ImageInformation => {
            let info = target
                .user_state()
                .map(|s| s.image_info)
                .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS))?;
            Ok(ProcQueryOutput::ImageInfo(info))
        }
        crate::lib::process::info::ProcessQuery::ImageFileName
        | crate::lib::process::info::ProcessQuery::ImageFileNameWin32 => {
            let path = target
                .user_state()
                .map(|s| s.image_path.clone())
                .unwrap_or_default();
            Ok(ProcQueryOutput::ImageFileName(path))
        }
        crate::lib::process::info::ProcessQuery::MitigationPolicy => {
            if !(8..=64).contains(&length) {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let policy_u32 = read_mitigation_policy()?;
            let policy = policy_u32 as usize;
            if policy >= user::MAX_MITIGATION_POLICIES {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            let mut buf = [0u8; 64];
            buf[0..4].copy_from_slice(&policy_u32.to_le_bytes());
            let stored = lock_cfg().mitigation_policies[policy];
            let payload_len = (length as usize - 4).min(8);
            buf[4..4 + payload_len].copy_from_slice(&stored.to_le_bytes()[..payload_len]);
            Ok(inline(&buf[..length as usize]))
        }
        crate::lib::process::info::ProcessQuery::GroupInformation => {
            Ok(inline(&target.primary_group().to_le_bytes()))
        }
        crate::lib::process::info::ProcessQuery::ProtectionInformation => {
            if length != 1 {
                return Ok(ProcQueryOutput::LengthMismatchBestEffort(1));
            }
            Ok(inline(&[0u8]))
        }
    }
}

/// Look up a process with `PROCESS_SET_INFORMATION` access.
pub(super) fn lookup_process_set(
    rq: &capture::Requestor<'_>,
    process_handle: nk_ntabi::ob::Handle,
) -> Result<ObRef<process::Process>, NtError> {
    Ok(
        handle::lookup::<process::Process, process::ProcessSetInformation>(process_handle, rq)?
            .into_inner(),
    )
}

/// Owned command captured for `NtSetInformationProcess`.
pub(super) enum ProcSetCommand {
    DeviceMap(object::ObRef<object::DirectoryBody>),
    DefaultHardErrorMode(u32),
    PriorityClass([u8; 2]),
    BreakOnTermination(u32),
    SessionInformation(u32),
    ExecuteFlags(u32),
    MitigationPolicy { policy: usize, new_val: u64 },
    BasePriority(i32),
    ExceptionPort(nk_ntabi::ob::Handle),
    ConsoleHostProcess(u64),
    RaiseOnInvalidHandleClose(u32),
    NoOp,
}

/// Apply a captured `NtSetInformationProcess` command to `target`.
pub(super) fn apply_process_set(
    rq: &capture::Requestor<'_>,
    target: &process::Process,
    cmd: ProcSetCommand,
) -> NtResult {
    let lock_cfg = || target.lock_config();
    match cmd {
        ProcSetCommand::DeviceMap(directory) => {
            crate::object::dos_devices::set_for_process(target, directory)?;
            Ok(NtSuccess::SUCCESS)
        }
        ProcSetCommand::DefaultHardErrorMode(val) => {
            lock_cfg().default_hard_error_mode = val;
            Ok(NtSuccess::SUCCESS)
        }
        ProcSetCommand::PriorityClass(bytes) => {
            let Some((packed, needs_priv)) =
                crate::lib::process::info::validate_priority_class(bytes)
            else {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            };
            if needs_priv {
                rq.require_privilege(crate::lib::security::token::SE_INC_BASE_PRIORITY_PRIVILEGE)?;
            }
            lock_cfg().priority_class = packed;
            Ok(NtSuccess::SUCCESS)
        }
        ProcSetCommand::BreakOnTermination(val) => {
            lock_cfg().break_on_termination = u32::from(val != 0);
            Ok(NtSuccess::SUCCESS)
        }
        ProcSetCommand::SessionInformation(sid) => {
            NtSuccess::from_status(super::session::set_process_session(target, sid))
        }
        ProcSetCommand::ExecuteFlags(val) => {
            const MEM_EXECUTE_OPTION_PERMANENT: u32 = 0x08;
            let mut cfg = lock_cfg();
            if rq.is_user() && (cfg.execute_flags & MEM_EXECUTE_OPTION_PERMANENT) != 0 {
                return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
            }
            cfg.execute_flags = val;
            Ok(NtSuccess::SUCCESS)
        }
        ProcSetCommand::MitigationPolicy { policy, new_val } => {
            if policy >= user::MAX_MITIGATION_POLICIES {
                return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
            }
            let mut cfg = lock_cfg();
            let old = cfg.mitigation_policies[policy];
            if !crate::lib::process::info::mitigation_update_allowed(old, new_val, rq.is_user()) {
                return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
            }
            cfg.mitigation_policies[policy] = new_val;
            Ok(NtSuccess::SUCCESS)
        }
        ProcSetCommand::BasePriority(prio) => {
            let clamped = u8::try_from(prio.clamp(1, 31)).expect("clamped to 1..=31");
            let allow_raise =
                rq.has_privilege(crate::lib::security::token::SE_INC_BASE_PRIORITY_PRIVILEGE);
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
        ProcSetCommand::ExceptionPort(port_h) => {
            rq.require_privilege(crate::lib::security::token::SE_TCB_PRIVILEGE)?;
            let port = crate::alpc::harderror::reference_port(rq, port_h)?;
            if let Some(before) = target.set_exception_port(port) {
                crate::alpc::harderror::unregistered(&before, target.pid());
            }
            Ok(NtSuccess::SUCCESS)
        }
        ProcSetCommand::ConsoleHostProcess(val) => {
            lock_cfg().console_host_process = val;
            Ok(NtSuccess::SUCCESS)
        }
        ProcSetCommand::RaiseOnInvalidHandleClose(val) => {
            lock_cfg().raise_on_invalid_handle_close = val;
            Ok(NtSuccess::SUCCESS)
        }
        ProcSetCommand::NoOp => Ok(NtSuccess::SUCCESS),
    }
}

/// Verify caller is in `proc`'s address space before `ProcessTlsInformation`.
pub(super) fn check_process_tls_access(proc: &process::Process) -> Result<(), NtError> {
    if !process::in_address_space(proc) {
        return Err(nk_ntabi::nt_err!(STATUS_ACCESS_DENIED));
    }
    Ok(())
}

/// Execute `ProcessTlsInformation` on the single-fetched buffer `buf`.
pub(super) fn apply_process_tls(
    proc: &process::Process,
    hdr: crate::lib::process::tls::TlsRequestHeader,
    buf: &mut [u8],
) -> Result<(), NtError> {
    use crate::lib::process::tls::{self, ThreadTlsStep};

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
        let mut status: Result<(), NtError> = Ok(());
        let mut entry_idx = 0usize;
        for &(teb_va, tid) in &live_tebs {
            let Some(teb_tls_va) = teb_va.checked_add(tls_off) else {
                status = Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
                break;
            };
            let old_vec = match user.user_in::<u64>(teb_tls_va).read() {
                Ok(v) => v,
                Err(st) => {
                    status = Err(st);
                    break;
                }
            };
            let Some(step) = tls::plan_thread_step(hdr.operation, teb_tls_va, old_vec) else {
                status = Err(nk_ntabi::nt_err!(STATUS_ACCESS_VIOLATION));
                break;
            };
            if step == ThreadTlsStep::Skip {
                continue;
            }
            if entry_idx >= hdr.count {
                status = Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
                break;
            }
            let Some(off) = tls::entry_offset(entry_idx) else {
                status = Err(nk_ntabi::nt_err!(STATUS_BUFFER_TOO_SMALL));
                break;
            };
            let new_ptr = tls::entry_new_ptr(buf, off).unwrap_or(0);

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
                            status = Err(st);
                            break;
                        }
                        if let Err(st) = user
                            .user_out_buf(crate::rt::usize_from_u64(new_ptr), copy_tmp.len())
                            .copy_from_slice(&copy_tmp)
                        {
                            status = Err(st);
                            break;
                        }
                    }
                    (target_va, old_out)
                }
                ThreadTlsStep::ReplaceIndex { slot_va } => {
                    let old_slot = match user.user_in::<u64>(slot_va).read() {
                        Ok(v) => v,
                        Err(st) => {
                            status = Err(st);
                            break;
                        }
                    };
                    (slot_va, old_slot)
                }
            };
            if planned.try_reserve(1).is_err() {
                status = Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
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

        if status.is_ok() {
            for u in &planned {
                if let Err(st) = user.user_out::<u64>(u.target_va).write(u.new_ptr) {
                    status = Err(st);
                    break;
                }
                let _ = tls::write_entry_result(buf, u.off, u.old_out, u.tid);
            }
        }
        status
    };
    process::with_attached_process(proc, run_tls)
}

/// Payload returned by [`query_information_thread_core`].
pub(super) enum ThreadQueryOutput {
    Basic(THREAD_BASIC_INFORMATION),
    Group(nk_ntabi::interrupt::GROUP_AFFINITY),
    Inline { buf: [u8; 32], len: usize },
    Name(Vec<u16>),
}

/// Core implementation of `NtQueryInformationThread`.
pub(super) fn query_information_thread_core(
    rq: &capture::Requestor<'_>,
    thread_handle: nk_ntabi::ob::Handle,
    class: u32,
) -> Result<ThreadQueryOutput, NtError> {
    let target = handle::lookup_any::<thread::Thread, thread::ThreadQueryAny>(thread_handle, rq)?;
    let Some(tquery) = crate::lib::process::info::ThreadQuery::from_raw(class) else {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS));
    };
    let inline = |bytes: &[u8]| -> ThreadQueryOutput {
        let mut buf = [0u8; 32];
        buf[..bytes.len()].copy_from_slice(bytes);
        ThreadQueryOutput::Inline {
            buf,
            len: bytes.len(),
        }
    };
    match tquery {
        crate::lib::process::info::ThreadQuery::Basic => {
            let state = target.state();
            let cid = target.cid();
            let teb = target
                .atomic_u64(thread_layout::field::TEB)
                .load(core::sync::atomic::Ordering::Acquire) as *mut TEB;
            let affinity = target
                .atomic_u64(thread_layout::field::AFFINITY)
                .load(core::sync::atomic::Ordering::Acquire);
            Ok(ThreadQueryOutput::Basic(THREAD_BASIC_INFORMATION {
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
            }))
        }
        crate::lib::process::info::ThreadQuery::Times => {
            let mut times = [0u8; 32];
            times[0..8].copy_from_slice(&target.create_time().to_le_bytes());
            times[16..24].copy_from_slice(&target.kernel_time().to_le_bytes());
            times[24..32].copy_from_slice(&target.user_time().to_le_bytes());
            Ok(inline(&times))
        }
        crate::lib::process::info::ThreadQuery::QuerySetWin32StartAddress => {
            // SAFETY: `target` keeps the `ETHREAD` live; `START_ADDRESS` is initialized before start.
            let addr = unsafe { target.field_ptr(thread_layout::field::START_ADDRESS).read() };
            Ok(inline(&addr.to_le_bytes()))
        }
        crate::lib::process::info::ThreadQuery::IsIoPending => Ok(inline(&0u32.to_le_bytes())),
        crate::lib::process::info::ThreadQuery::IsTerminated => {
            let term =
                target.state() == thread_layout::state::TERMINATED || target.is_terminating();
            Ok(inline(&u32::from(term).to_le_bytes()))
        }
        crate::lib::process::info::ThreadQuery::AmILastThread => {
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
            Ok(inline(&is_last.to_le_bytes()))
        }
        crate::lib::process::info::ThreadQuery::HideFromDebugger => {
            Ok(inline(&[u8::from(target.hide_from_debugger())]))
        }
        crate::lib::process::info::ThreadQuery::IdealProcessor => {
            let flat = target.ideal_processor();
            let in_group = crate::kcore::smp::topology()
                .number_from_index(flat)
                .map_or(0, |(_, n)| u32::from(n));
            Ok(inline(&in_group.to_le_bytes()))
        }
        crate::lib::process::info::ThreadQuery::IoPriority => {
            Ok(inline(&target.io_priority().to_le_bytes()))
        }
        crate::lib::process::info::ThreadQuery::PagePriority => {
            Ok(inline(&target.page_priority().to_le_bytes()))
        }
        crate::lib::process::info::ThreadQuery::ActualBasePriority => Ok(inline(
            &i32::from(target.base_priority() as i8).to_le_bytes(),
        )),
        crate::lib::process::info::ThreadQuery::GroupInformation => {
            Ok(ThreadQueryOutput::Group(target.affinity().to_abi()))
        }
        crate::lib::process::info::ThreadQuery::IdealProcessorEx => {
            let flat = target.ideal_processor();
            let (group, num) = crate::kcore::smp::topology()
                .number_from_index(flat)
                .unwrap_or((0, 0));
            let g = group.to_le_bytes();
            Ok(inline(&[g[0], g[1], num, 0]))
        }
        crate::lib::process::info::ThreadQuery::NameInformation => {
            Ok(ThreadQueryOutput::Name(target.name()?))
        }
    }
}

/// Owned input for [`create_thread_ex_core`].
pub(super) struct CreateThreadExInput {
    pub(super) desired_access: u32,
    pub(super) oa: Option<capture::CapturedObjectAttributes>,
    pub(super) process_handle: nk_ntabi::ob::Handle,
    pub(super) start_routine: capture::UserVa,
    pub(super) argument: capture::UserVa,
    pub(super) create_flags: u32,
    pub(super) stack_size: usize,
    pub(super) maximum_stack_size: usize,
}

/// Core implementation of `NtCreateThreadEx` after parameter capture.
pub(super) fn create_thread_ex_core(
    rq: &capture::Requestor<'_>,
    input: CreateThreadExInput,
    write_attrs: impl FnOnce(CLIENT_ID, nk_ntabi::UserVa) -> Result<(), NtError>,
    publish_handle: impl FnOnce(handle::PendingHandle) -> Result<(), NtError>,
) -> NtResult {
    let target_proc =
        handle::lookup::<process::Process, process::ProcessCreateThread>(input.process_handle, rq)?;
    let caller_suspended = (input.create_flags & THREAD_CREATE_FLAGS_CREATE_SUSPENDED) != 0;
    let attrs = input.oa.as_ref().map_or(0, |a| a.attributes());
    let assigned_sd = if let Some(ref a) = input.oa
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
        input.start_routine.addr() as u64,
        input.argument.addr() as u64,
        input.maximum_stack_size as u64,
        input.stack_size as u64,
        false,
        true,
        assigned_sd.as_deref(),
    )?;

    let raw = th_ref.cid();
    let cid = CLIENT_ID {
        UniqueProcess: nk_ntabi::ob::Handle::from_u64(raw[0]),
        UniqueThread: nk_ntabi::ob::Handle::from_u64(raw[1]),
    };
    let teb_va = nk_ntabi::UserVa::from_usize(process::thread_teb(&th_ref).addr());
    if let Err(st) = write_attrs(cid, teb_va) {
        th_ref.request_terminate(STATUS_CANCELLED);
        return Err(st);
    }

    let kernel_handle = handle::is_kernel_handle_open(rq, attrs);
    let pending = match handle::PendingHandle::reserve_typed(
        &th_ref,
        input.desired_access,
        Attributes::inheritable((attrs & OBJ_INHERIT) != 0),
        kernel_handle,
    ) {
        Ok(p) => p,
        Err(st) => {
            th_ref.request_terminate(STATUS_CANCELLED);
            return Err(st);
        }
    };
    if let Err(st) = publish_handle(pending) {
        th_ref.request_terminate(STATUS_CANCELLED);
        return Err(st);
    }
    if !caller_suspended {
        let _ = th_ref.resume();
    }
    Ok(NtSuccess::SUCCESS)
}

/// Core implementation of `NtResumeThread`.
pub(super) fn resume_thread_core(
    rq: &capture::Requestor<'_>,
    thread_handle: nk_ntabi::ob::Handle,
) -> Result<u32, NtError> {
    let target = handle::lookup_any::<thread::Thread, thread::ThreadResumeAny>(thread_handle, rq)?;
    Ok(target.resume())
}
