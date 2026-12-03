//! Job objects (`JOB_TYPE`): process grouping, accounting, limits,
//! `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, and all 6 `Nt*JobObject` syscalls.

#![allow(non_snake_case)]

use crate::ex::pushlock::PushLock;
use crate::io::completion;
use crate::ke::wait;
use crate::ob::object::ObRef;
use crate::ob::{self, handle, object};
use crate::svc::capture;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::size_of;
use core::sync::atomic::{AtomicU32, Ordering};
use nk_ntabi::ke::KEVENT;
use nk_ntabi::ob::{OBJ_INHERIT, OBJ_OPENIF, OBJ_PERMANENT, OBJECT_ATTRIBUTES};
use nk_ntabi::status::*;
use nk_ob::handles::Attributes;

const JOB_OBJECT_ASSIGN_PROCESS: u32 = 0x0001;
const JOB_OBJECT_SET_ATTRIBUTES: u32 = 0x0002;
const JOB_OBJECT_QUERY: u32 = 0x0004;
const JOB_OBJECT_TERMINATE: u32 = 0x0008;
const JOB_OBJECT_ALL_ACCESS: u32 = 0x001F_001F;
const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
const PROCESS_TERMINATE: u32 = 0x0001;
const PROCESS_SET_QUOTA: u32 = 0x0100;
const IO_COMPLETION_MODIFY_STATE: u32 = 0x0002;

// `JOBOBJECTINFOCLASS` values (`winnt.h`).
const JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION: u32 = 1;
const JOB_OBJECT_BASIC_LIMIT_INFORMATION: u32 = 2;
const JOB_OBJECT_BASIC_PROCESS_ID_LIST: u32 = 3;
const JOB_OBJECT_BASIC_UI_RESTRICTIONS: u32 = 4;
const JOB_OBJECT_SECURITY_LIMIT_INFORMATION: u32 = 5;
const JOB_OBJECT_END_OF_JOB_TIME_INFORMATION: u32 = 6;
const JOB_OBJECT_ASSOCIATE_COMPLETION_PORT_INFORMATION: u32 = 7;
const JOB_OBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION: u32 = 8;
const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: u32 = 9;
const JOB_OBJECT_GROUP_INFORMATION: u32 = 11;
const JOB_OBJECT_CPU_RATE_CONTROL_INFORMATION: u32 = 15;

// Job IOCP notification message IDs (`winnt.h`).
const JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO: usize = 4;
const JOB_OBJECT_MSG_NEW_PROCESS: usize = 6;
const JOB_OBJECT_MSG_EXIT_PROCESS: usize = 7;

/// `JOBOBJECT_BASIC_ACCOUNTING_INFORMATION` (48 bytes on 64-bit).
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct JobBasicAccounting {
    total_user_time: i64,
    total_kernel_time: i64,
    this_period_total_user_time: i64,
    this_period_total_kernel_time: i64,
    total_page_fault_count: u32,
    total_processes: u32,
    active_processes: u32,
    total_terminated_processes: u32,
}

/// `JOBOBJECT_BASIC_LIMIT_INFORMATION` (64 bytes on 64-bit).
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct JobBasicLimits {
    per_process_user_time_limit: i64,
    per_job_user_time_limit: i64,
    limit_flags: u32,
    _pad0: u32,
    minimum_working_set_size: usize,
    maximum_working_set_size: usize,
    active_process_limit: u32,
    _pad1: u32,
    affinity: usize,
    priority_class: u32,
    scheduling_class: u32,
}

/// `IO_COUNTERS` (48 bytes).
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct IoCounters {
    read_op: u64,
    write_op: u64,
    other_op: u64,
    read_bytes: u64,
    write_bytes: u64,
    other_bytes: u64,
}

/// `JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION` (96 bytes).
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct JobBasicAndIoAccounting {
    basic: JobBasicAccounting,
    io: IoCounters,
}

/// `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` (144 bytes on 64-bit).
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct JobExtendedLimits {
    basic: JobBasicLimits,
    io: IoCounters,
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory_used: usize,
    peak_job_memory_used: usize,
}

/// `JOBOBJECT_ASSOCIATE_COMPLETION_PORT` (16 bytes on 64-bit).
#[repr(C)]
#[derive(Clone, Copy)]
struct JobAssociateCompletionPort {
    completion_key: *mut c_void,
    completion_port: *mut c_void,
}

const _: () = {
    assert!(size_of::<JobBasicAccounting>() == 48);
    assert!(size_of::<JobBasicLimits>() == 64);
    assert!(size_of::<JobBasicAndIoAccounting>() == 96);
    assert!(size_of::<JobExtendedLimits>() == 144);
    assert!(size_of::<JobAssociateCompletionPort>() == 16);
};

/// Owned IOCP reference stored inside `JobInner`.
struct IocpBinding {
    body: usize,
    key: usize,
}

impl Drop for IocpBinding {
    fn drop(&mut self) {
        if self.body != 0 {
            let ptr = core::ptr::with_exposed_provenance_mut::<u8>(self.body);
            // SAFETY: `IocpBinding` owns one reference to `IO_COMPLETION_TYPE`.
            unsafe { object::dereference(ptr) };
        }
    }
}

struct JobInner {
    /// Raw `EPROCESS` pointers of live member processes (weak pointers; cleaned
    /// up by [`on_process_exit`] before process teardown).
    members: Vec<usize>,
    /// Member PIDs kept in sync for `JobObjectBasicProcessIdList`.
    member_pids: Vec<usize>,
    total_processes: u32,
    terminated_processes: u32,
    extended_limits: JobExtendedLimits,
    ui_restrictions: u32,
    iocp: Option<IocpBinding>,
}

/// Body of a `JOB_TYPE` object (`EJOB`).
#[repr(C)]
pub struct Job {
    /// Signaled when the job is terminated (`NotificationEvent`). First field
    /// so `NtWaitForSingleObject` can wait on a job handle.
    ready: KEVENT,
    /// `EJOB.JobLock` (`ERESOURCE`) exposed via `PsGetJobLock`.
    job_lock: nk_ntabi::ex::ERESOURCE,
    /// Session ID associated with this job (`EJOB.SessionId`).
    session_id: AtomicU32,
    inner: PushLock<JobInner>,
}

/// `JOB_TYPE` handle-close hook: enforce `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`
/// when the last handle to the job is closed.
///
/// # Safety
/// `object` is a live `Job`.
pub unsafe extern "C" fn closing(
    process: *mut c_void,
    object: *mut c_void,
    process_handle_count: usize,
    system_handle_count: usize,
) {
    // Release namespace name for temporary named jobs when last handle closes.
    // SAFETY: per the contract.
    unsafe { ob::event_handle_closed(process, object, process_handle_count, system_handle_count) };
    if system_handle_count != 1 {
        return;
    }
    let body = object.cast::<u8>();
    let job = body.cast::<Job>();
    // SAFETY: `body` is a live `Job`.
    let kill_on_close = unsafe {
        let g = (*job).inner.lock();
        (g.extended_limits.basic.limit_flags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) != 0
    };
    if kill_on_close {
        // SAFETY: `body` is a live `Job`; zero-allocation chunked termination (`RUST-3`).
        unsafe { terminate_job_members(body, STATUS_SUCCESS) };
    }
}

/// `JOB_TYPE` delete procedure.
///
/// # Safety
/// `body` is a live `Job` with zero remaining references.
pub unsafe extern "C" fn deleted(body: *mut c_void) {
    // SAFETY: exclusive access during object deletion.
    unsafe {
        crate::ps::silo::clear_properties(body.addr());
        let job = body.cast::<Job>();
        let _ = crate::ex::resource::ExDeleteResourceLite(&raw mut (*job).job_lock);
        core::ptr::drop_in_place(job);
    }
}

/// `PsGetJobLock`: return the `ERESOURCE*` lock of `job`.
///
/// # Safety
/// `job` is a live `Job` (`EJOB`).
pub unsafe extern "C" fn PsGetJobLock(job: *mut c_void) -> *mut nk_ntabi::ex::ERESOURCE {
    if job.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: per the contract.
    unsafe { &raw mut (*job.cast::<Job>()).job_lock }
}

/// `PsGetJobUIRestrictionsClass`: return the job's `UIRestrictionsClass` mask.
///
/// # Safety
/// `job` is a live `Job` (`EJOB`).
pub unsafe extern "C" fn PsGetJobUIRestrictionsClass(job: *mut c_void) -> u32 {
    if job.is_null() {
        return 0;
    }
    // SAFETY: per the contract.
    unsafe { (*job.cast::<Job>()).inner.lock().ui_restrictions }
}

/// `PsGetJobSessionId`: return the session ID of `job` (`u32::MAX` if null).
///
/// # Safety
/// `job` is null or a live `Job` (`EJOB`).
pub unsafe extern "C" fn PsGetJobSessionId(job: *mut c_void) -> u32 {
    if job.is_null() {
        return u32::MAX;
    }
    // SAFETY: per the contract.
    unsafe { (*job.cast::<Job>()).session_id.load(Ordering::Acquire) }
}

/// `PsGetProcessCommonJob`: return the common job shared by two processes, or null.
///
/// # Safety
/// `process1` and `process2` are null or live `EPROCESS` pointers.
pub unsafe extern "C" fn PsGetProcessCommonJob(
    process1: *mut super::process::Process,
    process2: *mut super::process::Process,
) -> *mut c_void {
    if process1.is_null() || process2.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: per the contract.
    let j1 = unsafe { super::process::reference_job(process1) };
    // SAFETY: per the contract.
    let j2 = unsafe { super::process::reference_job(process2) };
    match (j1, j2) {
        (Some(a), Some(b)) if a.body() == b.body() => a.body().cast(),
        _ => core::ptr::null_mut(),
    }
}

fn post_job_msg(iocp: Option<(ObRef, usize)>, msg: usize, pid: usize) {
    if let Some((port, key)) = iocp {
        // SAFETY: `port` keeps the `IO_COMPLETION_TYPE` object alive.
        let _ = unsafe { completion::post(port.body(), key, pid, msg as NTSTATUS, 0) };
    }
}

fn clone_iocp(inner: &JobInner) -> Option<(ObRef, usize)> {
    let b = inner.iocp.as_ref()?;
    let ptr = core::ptr::with_exposed_provenance_mut::<u8>(b.body);
    // SAFETY: `IocpBinding` holds a live reference while `inner` is locked.
    unsafe { Some((ObRef::new(ptr), b.key)) }
}

/// Terminate every still-live member `EPROCESS` in `job_body` using fixed
/// stack-buffered chunks (zero heap allocation on teardown, `RUST-3`), then
/// signal the job's notification event.
///
/// # Safety
/// `job_body` must be a live referenced `Job`.
unsafe fn terminate_job_members(job_body: *mut u8, exit_status: NTSTATUS) {
    const CHUNK: usize = 16;
    let job = job_body.cast::<Job>();
    let mut cursor: usize = 0;
    loop {
        let mut refs: [Option<ObRef<super::process::Process>>; CHUNK] =
            core::array::from_fn(|_| None);
        let mut nrefs = 0usize;
        let mut max_addr = cursor;
        {
            // SAFETY: `job_body` is live; holding `inner` prevents `process::deleted`
            // from freeing any member before `ObRef::try_new_typed` pins it.
            let inner = unsafe { (*job).inner.lock() };
            let mut chosen = [usize::MAX; CHUNK];
            let mut len = 0usize;
            for &proc_addr in &inner.members {
                if proc_addr <= cursor {
                    continue;
                }
                if len == CHUNK && proc_addr >= chosen[CHUNK - 1] {
                    continue;
                }
                let pos = chosen[..len].partition_point(|&a| a < proc_addr);
                if pos < len && chosen[pos] == proc_addr {
                    continue;
                }
                if len < CHUNK {
                    len += 1;
                }
                chosen.copy_within(pos..len - 1, pos + 1);
                chosen[pos] = proc_addr;
            }
            for &proc_addr in &chosen[..len] {
                max_addr = proc_addr;
                let proc_ptr =
                    core::ptr::with_exposed_provenance_mut::<super::process::Process>(proc_addr);
                // SAFETY: `proc_ptr` cannot be freed while `inner` is locked.
                if let Some(held) = unsafe { ObRef::try_new_typed(proc_ptr) } {
                    refs[nrefs] = Some(held);
                    nrefs += 1;
                }
            }
        }
        if max_addr == cursor {
            break;
        }
        cursor = max_addr;
        for held in refs[..nrefs].iter().flatten() {
            // SAFETY: `held` keeps `EPROCESS` alive.
            unsafe { super::user::mark_process_terminated(held.as_ptr(), exit_status) };
        }
    }
    // SAFETY: `job_body` is live.
    unsafe { wait::KeSetEvent(&raw mut (*job).ready, 0, 0) };
}

/// Assign `proc_body` (`EPROCESS`) to `job_body` (`Job`). Used by both
/// `NtAssignProcessToJobObject` and `NtCreateUserProcess` (`PS_ATTRIBUTE_JOB_LIST`).
///
/// # Safety
/// Both `job_body` and `proc_body` must be live referenced objects.
pub unsafe fn assign_process(
    job_body: *mut u8,
    proc_body: *mut super::process::Process,
) -> NTSTATUS {
    // SAFETY: per the contract.
    if unsafe { super::process::is_terminating(proc_body) } {
        return STATUS_PROCESS_IS_TERMINATING;
    }
    // SAFETY: per the contract.
    let pid = unsafe { super::process::PsGetProcessId(proc_body) }.addr();
    let job = job_body.cast::<Job>();

    let iocp = {
        // Hold `inner` across CAS + member insertion so a racing `on_process_exit`
        // that takes `EPROCESS.Job` must wait until `proc_body` is inserted into
        // `inner.members` and will always find and remove it.
        // SAFETY: `job_body` is live.
        let mut inner = unsafe { (*job).inner.lock() };

        // Take one reference on `job_body` owned by `EPROCESS.Job`.
        // SAFETY: `job_body` is live.
        unsafe { object::reference(job_body) };
        // SAFETY: `proc_body` is live.
        if !unsafe { super::process::try_set_job_ptr(proc_body, job_body.cast()) } {
            // Process already belongs to a job; undo the reference.
            // SAFETY: balances the reference taken immediately above.
            unsafe { object::dereference(job_body) };
            return STATUS_ACCESS_DENIED;
        }

        // Re-check termination after publishing `EPROCESS.Job`: if the process
        // started terminating concurrently, reclaim `EPROCESS.Job` if possible.
        // SAFETY: `proc_body` is live.
        if unsafe { super::process::is_terminating(proc_body) } {
            // SAFETY: `proc_body` is live.
            let reclaimed = unsafe { super::process::take_job_ptr(proc_body) };
            if !reclaimed.is_null() {
                // SAFETY: we reclaimed `EPROCESS.Job`'s reference before `on_process_exit`.
                unsafe { object::dereference(reclaimed.cast()) };
                return STATUS_PROCESS_IS_TERMINATING;
            }
            // `on_process_exit` already took `EPROCESS.Job` and is waiting for
            // `inner`; insert so `on_process_exit` removes us symmetrically.
            inner.members.push(proc_body.expose_provenance());
            inner.member_pids.push(pid);
            inner.total_processes = inner.total_processes.saturating_add(1);
            return STATUS_PROCESS_IS_TERMINATING;
        }

        inner.members.push(proc_body.expose_provenance());
        inner.member_pids.push(pid);
        inner.total_processes = inner.total_processes.saturating_add(1);
        clone_iocp(&inner)
    };
    post_job_msg(iocp, JOB_OBJECT_MSG_NEW_PROCESS, pid);
    STATUS_SUCCESS
}

/// Notify a process's job (if any) that `proc_body` is exiting and release
/// `EPROCESS.Job`'s reference.
///
/// # Safety
/// `proc_body` is a live `EPROCESS` during exit or teardown.
pub unsafe fn on_process_exit(proc_body: *mut super::process::Process) {
    // SAFETY: per the contract.
    let job_ptr = unsafe { super::process::take_job_ptr(proc_body) };
    if job_ptr.is_null() {
        return;
    }
    // SAFETY: `proc_body` is live.
    let pid = unsafe { super::process::PsGetProcessId(proc_body) }.addr();
    let proc_addr = proc_body.addr();
    let job = job_ptr.cast::<Job>();
    let (iocp, became_empty) = {
        // SAFETY: `EPROCESS.Job` held a reference to `job_ptr`.
        let mut inner = unsafe { (*job).inner.lock() };
        if let Some(pos) = inner.members.iter().position(|&a| a == proc_addr) {
            inner.members.swap_remove(pos);
            inner.member_pids.swap_remove(pos);
        }
        inner.terminated_processes = inner.terminated_processes.saturating_add(1);
        let empty = inner.members.is_empty();
        (clone_iocp(&inner), empty)
    };
    post_job_msg(
        iocp.as_ref().map(|(r, k)| {
            // SAFETY: `r` is live.
            (unsafe { ObRef::new(r.body()) }, *k)
        }),
        JOB_OBJECT_MSG_EXIT_PROCESS,
        pid,
    );
    if became_empty {
        post_job_msg(iocp, JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO, 0);
    }
    // SAFETY: release `EPROCESS.Job`'s reference.
    unsafe { object::dereference(job_ptr.cast()) };
}

// ============================================================================
// 6 Nt*JobObject system services
// ============================================================================

/// `NtCreateJobObject`: create a named or unnamed `JOB_TYPE` object.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtCreateJobObject(
    job_handle: *mut *mut c_void,
    desired_access: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
) -> NTSTATUS {
    let mode = capture::mode();
    // SAFETY: per the contract.
    let oa = match unsafe { capture::capture_object_attributes(object_attributes, mode) } {
        Ok(oa) => oa,
        Err(st) => return st,
    };
    let (root, name, attrs, sd_ptr) = match oa {
        Some(o) => (
            o.root,
            o.name.unwrap_or_default(),
            o.attributes,
            o.security_descriptor,
        ),
        None => (core::ptr::null_mut(), Vec::new(), 0, core::ptr::null_mut()),
    };
    // SAFETY: `sd_ptr` satisfies `mode`; `JOB_TYPE.generic_mapping()` is static.
    let sd = match unsafe {
        crate::se::assign_created_sd(sd_ptr, false, object::JOB_TYPE.generic_mapping(), mode)
    } {
        Ok(sd) => sd,
        Err(st) => return st,
    };
    let start = match ob::resolve_namespace_root(root, name.is_empty(), mode) {
        Ok(s) => s,
        Err(st) => return st,
    };
    let body = if name.is_empty() {
        object::create(&object::JOB_TYPE, size_of::<Job>())
    } else {
        object::create_named(&object::JOB_TYPE, size_of::<Job>(), ob::leaf(&name))
    };
    let Some(body) = body else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    if let Some(ref sd_bytes) = sd
        // SAFETY: `body` is a fresh `JOB_TYPE` object.
        && !unsafe { ob::security::set(body, sd_bytes) }
    {
        // SAFETY: release creation reference on failure.
        unsafe { object::dereference(body) };
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    let job = body.cast::<Job>();
    // SAFETY: current process is live.
    let creator_sid =
        unsafe { super::process::PsGetProcessSessionId(super::process::PsGetCurrentProcess()) };
    // SAFETY: freshly allocated `Job` storage.
    unsafe {
        wait::KeInitializeEvent(&raw mut (*job).ready, 0 /* NotificationEvent */, 0);
        (&raw mut (*job).job_lock).write_bytes(0, 1);
        let _ = crate::ex::resource::ExInitializeResourceLite(&raw mut (*job).job_lock);
        (&raw mut (*job).session_id).write(AtomicU32::new(creator_sid));
        (&raw mut (*job).inner).write(PushLock::ranked(
            crate::ex::pushlock::PassiveRank::Job,
            JobInner {
                members: Vec::new(),
                member_pids: Vec::new(),
                total_processes: 0,
                terminated_processes: 0,
                extended_limits: JobExtendedLimits::default(),
                ui_restrictions: 0,
                iocp: None,
            },
        ));
    }
    // SAFETY: creator holds 1 reference.
    let held = unsafe { ObRef::adopt(body) };

    let (target_ref, existed) = if !name.is_empty() {
        // SAFETY: `held` is a fresh named `JOB_TYPE` object.
        match unsafe {
            ob::insert_named_as(
                start.as_ref().map(ObRef::body),
                &name,
                held.body(),
                &object::JOB_TYPE,
                (attrs & OBJ_PERMANENT) != 0,
                (attrs & OBJ_OPENIF) != 0,
                mode,
            )
        } {
            Ok((found, true)) => {
                // SAFETY: `insert_named` returned a new reference to the existing object.
                (unsafe { ObRef::adopt(found) }, true)
            }
            Ok((_, false)) => (held, false),
            Err(st) => return st,
        }
    } else {
        (held, false)
    };

    let kernel_handle = handle::is_kernel_handle_open(mode, attrs);
    let access = if desired_access == 0 {
        JOB_OBJECT_ALL_ACCESS
    } else {
        desired_access
    };
    // SAFETY: `target_ref` keeps the job alive.
    let h = match unsafe {
        handle::open_with(
            target_ref.body(),
            access,
            Attributes {
                inherit: (attrs & OBJ_INHERIT) != 0,
                protect_from_close: false,
            },
            kernel_handle,
        )
    } {
        Ok(h) => h,
        Err(st) => return st,
    };
    // SAFETY: per the contract.
    if let Err(st) = unsafe { capture::write(job_handle, h as *mut c_void, mode) } {
        let _ = handle::close_for(h, capture::handle_mode(mode));
        return st;
    }
    if existed {
        STATUS_OBJECT_NAME_EXISTS
    } else {
        STATUS_SUCCESS
    }
}

/// `NtOpenJobObject`: open an existing named `JOB_TYPE` object.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtOpenJobObject(
    job_handle: *mut *mut c_void,
    desired_access: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
) -> NTSTATUS {
    let mode = capture::mode();
    // SAFETY: per the contract.
    let Some(oa) = (match unsafe { capture::capture_object_attributes(object_attributes, mode) } {
        Ok(o) => o,
        Err(st) => return st,
    }) else {
        return STATUS_INVALID_PARAMETER;
    };
    let name = oa.name.unwrap_or_default();
    if name.is_empty() {
        return STATUS_OBJECT_NAME_INVALID;
    }
    // SAFETY: `parse_context` is null.
    let (found, granted) = match unsafe {
        ob::open_by_name(
            oa.root,
            &name,
            oa.attributes,
            Some(&object::JOB_TYPE),
            desired_access,
            mode,
            core::ptr::null_mut(),
        )
    } {
        Ok(r) => r,
        Err(st) => return st,
    };
    let kernel_handle = handle::is_kernel_handle_open(mode, oa.attributes);
    // SAFETY: `found` keeps the job alive.
    let h = match unsafe {
        handle::open_with(
            found.body(),
            granted,
            Attributes {
                inherit: (oa.attributes & OBJ_INHERIT) != 0,
                protect_from_close: false,
            },
            kernel_handle,
        )
    } {
        Ok(h) => h,
        Err(st) => return st,
    };
    // SAFETY: per the contract.
    if let Err(st) = unsafe { capture::write(job_handle, h as *mut c_void, mode) } {
        let _ = handle::close_for(h, capture::handle_mode(mode));
        return st;
    }
    STATUS_SUCCESS
}

/// `NtAssignProcessToJobObject`: assign `process_handle` to `job_handle`.
pub extern "C" fn NtAssignProcessToJobObject(
    job_handle: *mut c_void,
    process_handle: *mut c_void,
) -> NTSTATUS {
    let mode = capture::mode();
    let hmode = capture::handle_mode(mode);
    let (job_ref, _) = match handle::reference_for(
        job_handle as u64,
        Some(&raw const object::JOB_TYPE),
        JOB_OBJECT_ASSIGN_PROCESS,
        hmode,
    ) {
        Ok(r) => r,
        Err(st) => return st,
    };
    let (proc_ref, _) = match handle::reference_typed::<super::process::Process>(
        nk_ntabi::ob::Handle::from_raw(process_handle),
        PROCESS_SET_QUOTA | PROCESS_TERMINATE,
        hmode,
    ) {
        Ok(r) => r,
        Err(st) => return st,
    };
    // SAFETY: both `job_ref` and `proc_ref` are live referenced objects.
    unsafe { assign_process(job_ref.body(), proc_ref.as_ptr()) }
}

/// `NtQueryInformationJobObject` (5 args, 1 stack).
///
/// # Safety
/// Output buffer and `return_length` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtQueryInformationJobObject(
    job_handle: *mut c_void,
    info_class: u32,
    info: *mut u8,
    length: u32,
    return_length: *mut u32,
) -> NTSTATUS {
    let mode = capture::mode();
    // Note: Windows allows `job_handle == NULL` to query the current process's job!
    let job_ref = if job_handle.is_null() {
        let cur = super::process::PsGetCurrentProcess();
        // SAFETY: current process is live.
        match unsafe { super::process::reference_job(cur) } {
            Some(r) => r,
            None => return STATUS_ACCESS_DENIED,
        }
    } else {
        match handle::reference_for(
            job_handle as u64,
            Some(&raw const object::JOB_TYPE),
            JOB_OBJECT_QUERY,
            capture::handle_mode(mode),
        ) {
            Ok((r, _)) => r,
            Err(st) => return st,
        }
    };

    let job = job_ref.body().cast::<Job>();
    let write_struct = |bytes: &[u8]| -> NTSTATUS {
        let needed = bytes.len() as u32;
        if !return_length.is_null() {
            // SAFETY: per the contract.
            let _ = unsafe { capture::write(return_length, needed, mode) };
        }
        if length < needed {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        // SAFETY: per the contract.
        match unsafe { capture::copy_to_caller(info, bytes, mode) } {
            Ok(()) => STATUS_SUCCESS,
            Err(st) => st,
        }
    };

    // Snapshot all fields under `(*job).inner.read()` and drop the `PushLock`
    // BEFORE calling `capture::write` / `capture::copy_to_caller` so a user-mode
    // page fault cannot re-enter lower passive ranks while holding `Job (14)`.
    match info_class {
        JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION => {
            let acct = {
                // SAFETY: `job_ref` keeps `Job` alive.
                let inner = unsafe { (*job).inner.read() };
                JobBasicAccounting {
                    total_processes: inner.total_processes,
                    active_processes: inner.members.len() as u32,
                    total_terminated_processes: inner.terminated_processes,
                    ..JobBasicAccounting::default()
                }
            };
            // SAFETY: POD struct.
            let raw = unsafe {
                core::slice::from_raw_parts(
                    (&raw const acct).cast::<u8>(),
                    size_of::<JobBasicAccounting>(),
                )
            };
            write_struct(raw)
        }
        JOB_OBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION => {
            let acct = {
                // SAFETY: `job_ref` keeps `Job` alive.
                let inner = unsafe { (*job).inner.read() };
                JobBasicAndIoAccounting {
                    basic: JobBasicAccounting {
                        total_processes: inner.total_processes,
                        active_processes: inner.members.len() as u32,
                        total_terminated_processes: inner.terminated_processes,
                        ..JobBasicAccounting::default()
                    },
                    io: IoCounters::default(),
                }
            };
            // SAFETY: POD struct.
            let raw = unsafe {
                core::slice::from_raw_parts(
                    (&raw const acct).cast::<u8>(),
                    size_of::<JobBasicAndIoAccounting>(),
                )
            };
            write_struct(raw)
        }
        JOB_OBJECT_BASIC_LIMIT_INFORMATION => {
            // SAFETY: `job_ref` keeps `Job` alive.
            let lim = unsafe { (*job).inner.read().extended_limits.basic };
            // SAFETY: POD struct.
            let raw = unsafe {
                core::slice::from_raw_parts(
                    (&raw const lim).cast::<u8>(),
                    size_of::<JobBasicLimits>(),
                )
            };
            write_struct(raw)
        }
        JOB_OBJECT_EXTENDED_LIMIT_INFORMATION => {
            // SAFETY: `job_ref` keeps `Job` alive.
            let lim = unsafe { (*job).inner.read().extended_limits };
            // SAFETY: POD struct.
            let raw = unsafe {
                core::slice::from_raw_parts(
                    (&raw const lim).cast::<u8>(),
                    size_of::<JobExtendedLimits>(),
                )
            };
            write_struct(raw)
        }
        JOB_OBJECT_BASIC_UI_RESTRICTIONS => {
            // SAFETY: `job_ref` keeps `Job` alive.
            let ui = unsafe { (*job).inner.read().ui_restrictions };
            write_struct(&ui.to_le_bytes())
        }
        JOB_OBJECT_BASIC_PROCESS_ID_LIST => {
            let (count, needed, out_res) = {
                // SAFETY: `job_ref` keeps `Job` alive.
                let inner = unsafe { (*job).inner.read() };
                let count = inner.member_pids.len();
                let needed = (8 + count * size_of::<usize>()) as u32;
                let out_res = if length < 8 {
                    Err(STATUS_INFO_LENGTH_MISMATCH)
                } else {
                    let max_fit = ((length as usize) - 8) / size_of::<usize>();
                    let fit = count.min(max_fit);
                    match crate::rt::try_vec_with_capacity::<u8>(8 + fit * size_of::<usize>()) {
                        Ok(mut out) => {
                            out.extend_from_slice(&(count as u32).to_le_bytes());
                            out.extend_from_slice(&(fit as u32).to_le_bytes());
                            for &pid in inner.member_pids.iter().take(fit) {
                                out.extend_from_slice(&pid.to_le_bytes());
                            }
                            Ok((out, fit))
                        }
                        Err(_) => Err(STATUS_INSUFFICIENT_RESOURCES),
                    }
                };
                (count, needed, out_res)
            };
            if !return_length.is_null() {
                // SAFETY: per the contract.
                let _ = unsafe { capture::write(return_length, needed, mode) };
            }
            let (out, fit) = match out_res {
                Ok(v) => v,
                Err(st) => return st,
            };
            // SAFETY: per the contract.
            if let Err(st) = unsafe { capture::copy_to_caller(info, &out, mode) } {
                return st;
            }
            if fit < count {
                STATUS_MORE_ENTRIES
            } else {
                STATUS_SUCCESS
            }
        }
        JOB_OBJECT_GROUP_INFORMATION => write_struct(&0u16.to_le_bytes()),
        JOB_OBJECT_CPU_RATE_CONTROL_INFORMATION => {
            let zeros = [0u8; 16];
            write_struct(&zeros)
        }
        _ => STATUS_INVALID_INFO_CLASS,
    }
}

/// `NtSetInformationJobObject` (4 args).
///
/// # Safety
/// `info` must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtSetInformationJobObject(
    job_handle: *mut c_void,
    info_class: u32,
    info: *const u8,
    length: u32,
) -> NTSTATUS {
    let mode = capture::mode();
    let (job_ref, _) = match handle::reference_for(
        job_handle as u64,
        Some(&raw const object::JOB_TYPE),
        JOB_OBJECT_SET_ATTRIBUTES,
        capture::handle_mode(mode),
    ) {
        Ok(r) => r,
        Err(st) => return st,
    };
    let job = job_ref.body().cast::<Job>();
    match info_class {
        JOB_OBJECT_BASIC_LIMIT_INFORMATION => {
            if length as usize != size_of::<JobBasicLimits>() {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: per the contract.
            let lim = match unsafe { capture::read(info.cast::<JobBasicLimits>(), mode) } {
                Ok(v) => v,
                Err(st) => return st,
            };
            // SAFETY: `job_ref` keeps `Job` alive.
            unsafe { (*job).inner.lock().extended_limits.basic = lim };
            STATUS_SUCCESS
        }
        JOB_OBJECT_EXTENDED_LIMIT_INFORMATION => {
            if length as usize != size_of::<JobExtendedLimits>() {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: per the contract.
            let lim = match unsafe { capture::read(info.cast::<JobExtendedLimits>(), mode) } {
                Ok(v) => v,
                Err(st) => return st,
            };
            // SAFETY: `job_ref` keeps `Job` alive.
            unsafe { (*job).inner.lock().extended_limits = lim };
            STATUS_SUCCESS
        }
        JOB_OBJECT_BASIC_UI_RESTRICTIONS => {
            if length != 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: per the contract.
            let val = match unsafe { capture::read(info.cast::<u32>(), mode) } {
                Ok(v) => v,
                Err(st) => return st,
            };
            // SAFETY: `job_ref` keeps `Job` alive.
            unsafe { (*job).inner.lock().ui_restrictions = val };
            STATUS_SUCCESS
        }
        JOB_OBJECT_ASSOCIATE_COMPLETION_PORT_INFORMATION => {
            if length as usize != size_of::<JobAssociateCompletionPort>() {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // SAFETY: per the contract.
            let assoc =
                match unsafe { capture::read(info.cast::<JobAssociateCompletionPort>(), mode) } {
                    Ok(v) => v,
                    Err(st) => return st,
                };
            let binding = if assoc.completion_port.is_null() {
                None
            } else {
                let (port_ref, _) = match handle::reference_for(
                    assoc.completion_port as u64,
                    Some(&raw const object::IO_COMPLETION_TYPE),
                    IO_COMPLETION_MODIFY_STATE,
                    capture::handle_mode(mode),
                ) {
                    Ok(r) => r,
                    Err(st) => return st,
                };
                Some(IocpBinding {
                    body: port_ref.into_raw().expose_provenance(),
                    key: assoc.completion_key.addr(),
                })
            };
            // Drop any replaced `IocpBinding` (`ObRef`) outside `Job::inner.lock()`.
            // SAFETY: `job_ref` keeps `Job` alive.
            let old = unsafe { core::mem::replace(&mut (*job).inner.lock().iocp, binding) };
            drop(old);
            STATUS_SUCCESS
        }
        JOB_OBJECT_END_OF_JOB_TIME_INFORMATION
        | JOB_OBJECT_SECURITY_LIMIT_INFORMATION
        | JOB_OBJECT_CPU_RATE_CONTROL_INFORMATION => STATUS_SUCCESS,
        _ => STATUS_INVALID_INFO_CLASS,
    }
}

/// `NtTerminateJobObject`: terminate all member processes of `job_handle` with
/// `exit_status` and signal the job object.
pub extern "C" fn NtTerminateJobObject(job_handle: *mut c_void, exit_status: NTSTATUS) -> NTSTATUS {
    let mode = capture::mode();
    let (job_ref, _) = match handle::reference_for(
        job_handle as u64,
        Some(&raw const object::JOB_TYPE),
        JOB_OBJECT_TERMINATE,
        capture::handle_mode(mode),
    ) {
        Ok(r) => r,
        Err(st) => return st,
    };
    // SAFETY: `job_ref` keeps `Job` alive; zero-allocation chunked termination (`RUST-3`).
    unsafe { terminate_job_members(job_ref.body(), exit_status) };
    STATUS_SUCCESS
}

/// `NtIsProcessInJob`: test whether `process_handle` belongs to `job_handle`
/// (or any job when `job_handle` is null).
pub extern "C" fn NtIsProcessInJob(
    process_handle: *mut c_void,
    job_handle: *mut c_void,
) -> NTSTATUS {
    let mode = capture::mode();
    let hmode = capture::handle_mode(mode);
    let proc_ref: ObRef<super::process::Process> = if process_handle as isize == -1 {
        let cur = super::process::PsGetCurrentProcess();
        // SAFETY: current process is live; take a reference.
        unsafe { ObRef::new_typed(cur) }
    } else {
        match handle::reference_typed::<super::process::Process>(
            nk_ntabi::ob::Handle::from_raw(process_handle),
            0,
            hmode,
        ) {
            Ok((r, _)) => r,
            Err(st) => return st,
        }
    };
    const STATUS_PROCESS_NOT_IN_JOB_CODE: NTSTATUS = 0x0000_0123;
    const STATUS_PROCESS_IN_JOB_CODE: NTSTATUS = 0x0000_0124;
    // SAFETY: `proc_ref` is a live `EPROCESS`.
    let Some(assigned) = (unsafe { super::process::reference_job(proc_ref.as_ptr()) }) else {
        return STATUS_PROCESS_NOT_IN_JOB_CODE;
    };
    if job_handle.is_null() {
        return STATUS_PROCESS_IN_JOB_CODE;
    }
    let (job_ref, _) = match handle::reference_for(
        job_handle as u64,
        Some(&raw const object::JOB_TYPE),
        0,
        hmode,
    ) {
        Ok(r) => r,
        Err(st) => return st,
    };
    if assigned.body() == job_ref.body() {
        STATUS_PROCESS_IN_JOB_CODE
    } else {
        STATUS_PROCESS_NOT_IN_JOB_CODE
    }
}
