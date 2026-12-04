//! Job objects (`JOB_TYPE`): process grouping, accounting, limits,
//! `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, and all 6 `Nt*JobObject` syscalls.

#![allow(non_snake_case)]

use crate::ex::pushlock::PushLock;
use crate::io::completion;
use crate::ke::wait;
use crate::ob::object::ObRef;
use crate::ob::{self, handle, object};
use crate::svc::capture::{Requestor, UserIn, UserInBuf, UserOut, UserOutBuf};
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

crate::impl_pod_struct!(JobBasicAccounting {
    total_user_time: i64,
    total_kernel_time: i64,
    this_period_total_user_time: i64,
    this_period_total_kernel_time: i64,
    total_page_fault_count: u32,
    total_processes: u32,
    active_processes: u32,
    total_terminated_processes: u32,
});

crate::impl_pod_struct!(JobBasicLimits {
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
});

crate::impl_pod_struct!(IoCounters {
    read_op: u64,
    write_op: u64,
    other_op: u64,
    read_bytes: u64,
    write_bytes: u64,
    other_bytes: u64,
});

crate::impl_pod_struct!(JobBasicAndIoAccounting {
    basic: JobBasicAccounting,
    io: IoCounters,
});

crate::impl_pod_struct!(JobExtendedLimits {
    basic: JobBasicLimits,
    io: IoCounters,
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory_used: usize,
    peak_job_memory_used: usize,
});

crate::impl_pod_struct!(JobAssociateCompletionPort {
    completion_key: *mut c_void,
    completion_port: *mut c_void,
});

const _: () = {
    assert!(size_of::<JobBasicAccounting>() == 48);
    assert!(size_of::<JobBasicLimits>() == 64);
    assert!(size_of::<JobBasicAndIoAccounting>() == 96);
    assert!(size_of::<JobExtendedLimits>() == 144);
    assert!(size_of::<JobAssociateCompletionPort>() == 16);
};

/// Owned IOCP reference stored inside `JobInner`.
struct IocpBinding {
    port: ObRef<completion::IoCompletion>,
    key: usize,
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
    ready: object::Opaque<KEVENT>,
    /// `EJOB.JobLock` (`ERESOURCE`) exposed via `PsGetJobLock`.
    job_lock: object::Opaque<nk_ntabi::ex::ERESOURCE>,
    /// Session ID associated with this job (`EJOB.SessionId`).
    session_id: AtomicU32,
    inner: PushLock<JobInner>,
}

// SAFETY: `JOB_TYPE` bodies are `Job` initialized before publication.
unsafe impl object::TypedBody for Job {
    const TYPE: &'static object::ObjectType = &object::JOB_TYPE;
}

// SAFETY: `Job` is NK-private; `ready` and `job_lock` are wrapped in `Opaque<T>`
// (mutated exclusively via raw dispatcher/resource pointers), `session_id` is
// atomic, and `inner` is synchronized by `PushLock`.
unsafe impl object::SafeBody for Job {}

impl Job {
    /// Allocate and initialize a new `Job` body (named or unnamed).
    fn create(name: &[u16], creator_sid: u32) -> Option<ObRef<Self>> {
        let init = Self {
            // SAFETY: `KEVENT` is POD and initialized immediately below.
            ready: object::Opaque::new(unsafe { core::mem::zeroed() }),
            // SAFETY: `ERESOURCE` is POD and initialized immediately below.
            job_lock: object::Opaque::new(unsafe { core::mem::zeroed() }),
            session_id: AtomicU32::new(creator_sid),
            inner: PushLock::ranked(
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
            ),
        };
        let held = if name.is_empty() {
            object::create_typed(init)?
        } else {
            object::create_named_typed(ob::leaf(name), init)?
        };
        // SAFETY: `held.ready` and `held.job_lock` are freshly allocated and unshared.
        unsafe {
            wait::KeInitializeEvent(held.ready.as_ptr(), 0 /* NotificationEvent */, 0);
            let _ = crate::ex::resource::ExInitializeResourceLite(held.job_lock.as_ptr());
        }
        Some(held)
    }

    /// Terminate every still-live member `EPROCESS` in `self` using fixed
    /// stack-buffered chunks (zero heap allocation on teardown, `RUST-3`), then
    /// signal the job's notification event.
    fn terminate_members(&self, exit_status: NTSTATUS) {
        const CHUNK: usize = 16;
        let mut cursor: usize = 0;
        loop {
            let mut refs: [Option<ObRef<super::process::Process>>; CHUNK] =
                core::array::from_fn(|_| None);
            let mut nrefs = 0usize;
            let mut max_addr = cursor;
            {
                // Holding `inner` prevents `process::deleted` from freeing any
                // member before `ObRef::try_new_typed` pins it.
                let inner = self.inner.lock();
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
                    let proc_ptr = core::ptr::with_exposed_provenance_mut::<super::process::Process>(
                        proc_addr,
                    );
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
        // SAFETY: `self.ready` is an initialized `KEVENT` inside `self`.
        unsafe { wait::KeSetEvent(self.ready.as_ptr(), 0, 0) };
    }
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
    // SAFETY: `object` is a live `Job` (`Job: SafeBody`).
    let job = unsafe { &*object.cast::<Job>() };
    let kill_on_close = {
        let g = job.inner.lock();
        (g.extended_limits.basic.limit_flags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) != 0
    };
    if kill_on_close {
        job.terminate_members(STATUS_SUCCESS);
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
        let _ = crate::ex::resource::ExDeleteResourceLite((*job).job_lock.as_ptr());
        core::ptr::drop_in_place(job);
    }
}

/// `PsGetJobLock`: return the `ERESOURCE*` lock of `job`.
///
/// # Safety
/// `job` is a live `Job` (`EJOB`).
pub unsafe extern "C" fn PsGetJobLock(job: *mut Job) -> *mut nk_ntabi::ex::ERESOURCE {
    if job.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: per the contract.
    unsafe { (*job).job_lock.as_ptr() }
}

/// `PsGetJobUIRestrictionsClass`: return the job's `UIRestrictionsClass` mask.
///
/// # Safety
/// `job` is a live `Job` (`EJOB`).
pub unsafe extern "C" fn PsGetJobUIRestrictionsClass(job: *mut Job) -> u32 {
    if job.is_null() {
        return 0;
    }
    // SAFETY: per the contract.
    unsafe { (*job).inner.lock().ui_restrictions }
}

/// `PsGetJobSessionId`: return the session ID of `job` (`u32::MAX` if null).
///
/// # Safety
/// `job` is null or a live `Job` (`EJOB`).
pub unsafe extern "C" fn PsGetJobSessionId(job: *mut Job) -> u32 {
    if job.is_null() {
        return u32::MAX;
    }
    // SAFETY: per the contract.
    unsafe { (*job).session_id.load(Ordering::Acquire) }
}

/// `PsGetProcessCommonJob`: return the common job shared by two processes, or null.
///
/// # Safety
/// `process1` and `process2` are null or live `EPROCESS` pointers.
pub unsafe extern "C" fn PsGetProcessCommonJob(
    process1: *mut super::process::Process,
    process2: *mut super::process::Process,
) -> *mut Job {
    if process1.is_null() || process2.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: per the contract.
    let j1 = unsafe { super::process::reference_job(process1) };
    // SAFETY: per the contract.
    let j2 = unsafe { super::process::reference_job(process2) };
    match (j1, j2) {
        (Some(a), Some(b)) if a.as_ptr() == b.as_ptr() => a.as_ptr(),
        _ => core::ptr::null_mut(),
    }
}

fn post_job_msg(iocp: Option<(ObRef<completion::IoCompletion>, usize)>, msg: usize, pid: usize) {
    if let Some((port, key)) = iocp {
        let _ = port.post(key, pid, msg as NTSTATUS, 0);
    }
}

fn clone_iocp(inner: &JobInner) -> Option<(ObRef<completion::IoCompletion>, usize)> {
    let b = inner.iocp.as_ref()?;
    Some((b.port.clone_ref(), b.key))
}

/// Assign `proc_body` (`EPROCESS`) to `job` (`Job`). Used by both
/// `NtAssignProcessToJobObject` and `NtCreateUserProcess` (`PS_ATTRIBUTE_JOB_LIST`).
///
/// # Safety
/// Both `job` and `proc_body` must be live referenced objects.
pub unsafe fn assign_process(job: *mut Job, proc_body: *mut super::process::Process) -> NTSTATUS {
    // SAFETY: per the contract.
    if unsafe { super::process::is_terminating(proc_body) } {
        return STATUS_PROCESS_IS_TERMINATING;
    }
    // SAFETY: per the contract.
    let pid = unsafe { super::process::PsGetProcessId(proc_body) }.addr();

    let iocp = {
        // Hold `inner` across CAS + member insertion so a racing `on_process_exit`
        // that takes `EPROCESS.Job` must wait until `proc_body` is inserted into
        // `inner.members` and will always find and remove it.
        // SAFETY: `job` is live.
        let mut inner = unsafe { (*job).inner.lock() };

        // Take one reference on `job` owned by `EPROCESS.Job`.
        // SAFETY: `job` is live.
        unsafe { object::reference(job.cast()) };
        // SAFETY: `proc_body` is live.
        if !unsafe { super::process::try_set_job_ptr(proc_body, job) } {
            // Process already belongs to a job; undo the reference.
            // SAFETY: balances the reference taken immediately above.
            unsafe { object::dereference(job.cast()) };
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
        iocp.as_ref().map(|(r, k)| (r.clone(), *k)),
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
pub(crate) fn create_job_object(
    rq: &Requestor<'_>,
    job_handle: UserOut<'_, nk_ntabi::ob::Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
) -> Result<NTSTATUS, NTSTATUS> {
    let mode = rq.raw_mode();
    let oa = object_attributes.capture_oa()?;
    let (root, name, attrs) = match oa.as_ref() {
        Some(o) => (
            o.root(),
            o.name().map(|n| n.to_vec()).unwrap_or_default(),
            o.attributes(),
        ),
        None => (core::ptr::null_mut(), Vec::new(), 0),
    };
    let sd = crate::se::assign_created_sd_from_oa(
        oa.as_ref(),
        false,
        &object::JOB_TYPE.generic_mapping_copy(),
        rq.mode(),
    )?;
    let start = ob::resolve_namespace_root(root, name.is_empty(), mode)?;
    // SAFETY: current process is live.
    let creator_sid =
        unsafe { super::process::PsGetProcessSessionId(super::process::PsGetCurrentProcess()) };
    let held = Job::create(&name, creator_sid).ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
    if let Some(ref sd_bytes) = sd
        && !ob::security::set_typed(&held, sd_bytes)
    {
        return Err(STATUS_INSUFFICIENT_RESOURCES);
    }

    let inserted = if !name.is_empty() {
        ob::insert_named_typed(
            start.as_ref(),
            &name,
            held,
            (attrs & OBJ_PERMANENT) != 0,
            (attrs & OBJ_OPENIF) != 0,
            mode,
        )?
    } else {
        ob::Inserted::Created(held)
    };

    let kernel_handle = handle::is_kernel_handle_open(mode, attrs);
    let desired = if desired_access == 0 {
        JOB_OBJECT_ALL_ACCESS
    } else {
        desired_access
    };
    let (target_ref, access, existed) = inserted.authorize_or_resolve(
        desired,
        rq,
        (attrs & nk_ntabi::ob::OBJ_FORCE_ACCESS_CHECK) != 0,
    )?;
    let h = handle::open_typed(
        &target_ref,
        access,
        Attributes {
            inherit: (attrs & OBJ_INHERIT) != 0,
            protect_from_close: false,
        },
        kernel_handle,
    )?;
    if let Err(st) = job_handle.write(h) {
        let _ = handle::close_for(h.as_u64(), rq.handle_mode());
        return Err(st);
    }
    Ok(if existed {
        STATUS_OBJECT_NAME_EXISTS
    } else {
        STATUS_SUCCESS
    })
}

/// `NtOpenJobObject`: open an existing named `JOB_TYPE` object.
pub(crate) fn open_job_object(
    rq: &Requestor<'_>,
    job_handle: UserOut<'_, nk_ntabi::ob::Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
) -> Result<NTSTATUS, NTSTATUS> {
    let mode = rq.raw_mode();
    let oa = object_attributes
        .capture_oa()?
        .ok_or(STATUS_INVALID_PARAMETER)?;
    let root = oa.root();
    let oa_attrs = oa.attributes();
    let name = oa.into_name().unwrap_or_default();
    if name.is_empty() {
        return Err(STATUS_OBJECT_NAME_INVALID);
    }
    let (found, granted) =
        ob::open_by_name_typed::<Job>(root, &name, oa_attrs, desired_access, mode)?;
    let kernel_handle = handle::is_kernel_handle_open(mode, oa_attrs);
    let h = handle::open_typed(
        &found,
        granted,
        Attributes {
            inherit: (oa_attrs & OBJ_INHERIT) != 0,
            protect_from_close: false,
        },
        kernel_handle,
    )?;
    if let Err(st) = job_handle.write(h) {
        let _ = handle::close_for(h.as_u64(), rq.handle_mode());
        return Err(st);
    }
    Ok(STATUS_SUCCESS)
}

/// `NtAssignProcessToJobObject`: assign `process_handle` to `job_handle`.
pub(crate) fn assign_process_to_job_object(
    rq: &Requestor<'_>,
    job_handle: nk_ntabi::ob::Handle,
    process_handle: nk_ntabi::ob::Handle,
) -> Result<NTSTATUS, NTSTATUS> {
    let job_ref = handle::lookup::<Job, JobAssignProcess>(job_handle, rq)?;
    let proc_ref = handle::lookup::<super::process::Process, ProcessAssignJob>(process_handle, rq)?;
    // SAFETY: both `job_ref` and `proc_ref` are live referenced objects.
    Ok(unsafe { assign_process(job_ref.as_ptr(), proc_ref.as_ptr()) })
}

/// `NtQueryInformationJobObject` (5 args, 1 stack).
pub(crate) fn query_information_job_object(
    rq: &Requestor<'_>,
    job_handle: nk_ntabi::ob::Handle,
    info_class: u32,
    mut info: UserOutBuf<'_>,
    length: u32,
    return_length: UserOut<'_, u32>,
) -> Result<NTSTATUS, NTSTATUS> {
    let job_ref = if job_handle.is_null() {
        let cur = super::process::PsGetCurrentProcess();
        // SAFETY: current process is live.
        unsafe { super::process::reference_job(cur) }.ok_or(STATUS_ACCESS_DENIED)?
    } else {
        handle::lookup::<Job, JobQuery>(job_handle, rq)?.into_inner()
    };

    let write_struct = |bytes: &[u8],
                        mut info: UserOutBuf<'_>,
                        return_length: UserOut<'_, u32>|
     -> Result<NTSTATUS, NTSTATUS> {
        let needed = bytes.len() as u32;
        let _ = return_length.write_opt(needed);
        if length < needed {
            return Ok(STATUS_INFO_LENGTH_MISMATCH);
        }
        info.copy_from_slice(bytes)?;
        Ok(STATUS_SUCCESS)
    };

    match info_class {
        JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION => {
            let acct = {
                let inner = job_ref.inner.read();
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
            write_struct(raw, info, return_length)
        }
        JOB_OBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION => {
            let acct = {
                let inner = job_ref.inner.read();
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
            write_struct(raw, info, return_length)
        }
        JOB_OBJECT_BASIC_LIMIT_INFORMATION => {
            let lim = job_ref.inner.read().extended_limits.basic;
            // SAFETY: POD struct.
            let raw = unsafe {
                core::slice::from_raw_parts(
                    (&raw const lim).cast::<u8>(),
                    size_of::<JobBasicLimits>(),
                )
            };
            write_struct(raw, info, return_length)
        }
        JOB_OBJECT_EXTENDED_LIMIT_INFORMATION => {
            let lim = job_ref.inner.read().extended_limits;
            // SAFETY: POD struct.
            let raw = unsafe {
                core::slice::from_raw_parts(
                    (&raw const lim).cast::<u8>(),
                    size_of::<JobExtendedLimits>(),
                )
            };
            write_struct(raw, info, return_length)
        }
        JOB_OBJECT_BASIC_UI_RESTRICTIONS => {
            let ui = job_ref.inner.read().ui_restrictions;
            write_struct(&ui.to_le_bytes(), info, return_length)
        }
        JOB_OBJECT_BASIC_PROCESS_ID_LIST => {
            let (count, needed, out_res) = {
                let inner = job_ref.inner.read();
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
            let _ = return_length.write_opt(needed);
            let (out, fit) = out_res?;
            info.copy_from_slice(&out)?;
            Ok(if fit < count {
                STATUS_MORE_ENTRIES
            } else {
                STATUS_SUCCESS
            })
        }
        JOB_OBJECT_GROUP_INFORMATION => write_struct(&0u16.to_le_bytes(), info, return_length),
        JOB_OBJECT_CPU_RATE_CONTROL_INFORMATION => {
            let zeros = [0u8; 16];
            write_struct(&zeros, info, return_length)
        }
        _ => Err(STATUS_INVALID_INFO_CLASS),
    }
}

/// `NtSetInformationJobObject` (4 args).
pub(crate) fn set_information_job_object(
    rq: &Requestor<'_>,
    job_handle: nk_ntabi::ob::Handle,
    info_class: u32,
    info: UserInBuf<'_>,
    length: u32,
) -> Result<NTSTATUS, NTSTATUS> {
    let job_ref = handle::lookup::<Job, JobSetAttributes>(job_handle, rq)?;
    match info_class {
        JOB_OBJECT_BASIC_LIMIT_INFORMATION => {
            if length as usize != size_of::<JobBasicLimits>() {
                return Err(STATUS_INFO_LENGTH_MISMATCH);
            }
            let lim = info.read::<JobBasicLimits>()?;
            job_ref.inner.lock().extended_limits.basic = lim;
            Ok(STATUS_SUCCESS)
        }
        JOB_OBJECT_EXTENDED_LIMIT_INFORMATION => {
            if length as usize != size_of::<JobExtendedLimits>() {
                return Err(STATUS_INFO_LENGTH_MISMATCH);
            }
            let lim = info.read::<JobExtendedLimits>()?;
            job_ref.inner.lock().extended_limits = lim;
            Ok(STATUS_SUCCESS)
        }
        JOB_OBJECT_BASIC_UI_RESTRICTIONS => {
            if length != 4 {
                return Err(STATUS_INFO_LENGTH_MISMATCH);
            }
            let val = info.read::<u32>()?;
            job_ref.inner.lock().ui_restrictions = val;
            Ok(STATUS_SUCCESS)
        }
        JOB_OBJECT_ASSOCIATE_COMPLETION_PORT_INFORMATION => {
            if length as usize != size_of::<JobAssociateCompletionPort>() {
                return Err(STATUS_INFO_LENGTH_MISMATCH);
            }
            let assoc = info.read::<JobAssociateCompletionPort>()?;
            let binding = if assoc.completion_port.is_null() {
                None
            } else {
                let (port_ref, _) = handle::reference_typed::<completion::IoCompletion>(
                    nk_ntabi::ob::Handle::from_raw(assoc.completion_port),
                    IO_COMPLETION_MODIFY_STATE,
                    rq.handle_mode(),
                )?;
                Some(IocpBinding {
                    port: port_ref,
                    key: assoc.completion_key.addr(),
                })
            };
            let old = core::mem::replace(&mut job_ref.inner.lock().iocp, binding);
            drop(old);
            Ok(STATUS_SUCCESS)
        }
        JOB_OBJECT_END_OF_JOB_TIME_INFORMATION
        | JOB_OBJECT_SECURITY_LIMIT_INFORMATION
        | JOB_OBJECT_CPU_RATE_CONTROL_INFORMATION => Ok(STATUS_SUCCESS),
        _ => Err(STATUS_INVALID_INFO_CLASS),
    }
}

crate::define_right!(Job =>
    struct JobAssignProcess = JOB_OBJECT_ASSIGN_PROCESS;
    struct JobSetAttributes = JOB_OBJECT_SET_ATTRIBUTES;
    struct JobQuery = JOB_OBJECT_QUERY;
    struct JobTerminate = JOB_OBJECT_TERMINATE;
);

crate::define_right!(super::process::Process =>
    struct ProcessAssignJob = PROCESS_SET_QUOTA | PROCESS_TERMINATE;
    struct ProcessQueryAny =
        nk_ntabi::user::PROCESS_QUERY_INFORMATION
        | nk_ntabi::user::PROCESS_QUERY_LIMITED_INFORMATION;
);

/// `NtTerminateJobObject`: terminate all member processes of `job_handle` with
/// `exit_status` and signal the job object.
pub(crate) fn terminate_job_object(
    rq: &Requestor<'_>,
    job_handle: nk_ntabi::ob::Handle,
    exit_status: NTSTATUS,
) -> Result<NTSTATUS, NTSTATUS> {
    let job_ref = handle::lookup::<Job, JobTerminate>(job_handle, rq)?;
    job_ref.terminate_members(exit_status);
    Ok(STATUS_SUCCESS)
}

/// `NtIsProcessInJob`: test whether `process_handle` belongs to `job_handle`
/// (or any job when `job_handle` is null).
pub(crate) fn is_process_in_job(
    rq: &Requestor<'_>,
    process_handle: nk_ntabi::ob::Handle,
    job_handle: nk_ntabi::ob::Handle,
) -> Result<NTSTATUS, NTSTATUS> {
    let proc_ref =
        handle::lookup_any::<super::process::Process, ProcessQueryAny>(process_handle, rq)?;
    let job_ref = if job_handle.is_null() {
        None
    } else {
        Some(handle::lookup::<Job, JobQuery>(job_handle, rq)?)
    };
    const STATUS_PROCESS_NOT_IN_JOB_CODE: NTSTATUS = 0x0000_0123;
    const STATUS_PROCESS_IN_JOB_CODE: NTSTATUS = 0x0000_0124;
    // SAFETY: `proc_ref` is a live `EPROCESS`.
    let Some(assigned) = (unsafe { super::process::reference_job(proc_ref.as_ptr()) }) else {
        return Ok(STATUS_PROCESS_NOT_IN_JOB_CODE);
    };
    Ok(match job_ref {
        None => STATUS_PROCESS_IN_JOB_CODE,
        Some(job_ref) if assigned.as_ptr() == job_ref.as_ptr() => STATUS_PROCESS_IN_JOB_CODE,
        Some(_) => STATUS_PROCESS_NOT_IN_JOB_CODE,
    })
}
