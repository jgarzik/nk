//! Job objects (`JOB_TYPE`): process grouping, accounting, limits,
//! `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, and all 6 `Nt*JobObject` syscalls.

#![allow(non_snake_case)]

use crate::executive::pushlock::PushLock;
use crate::io::completion;
use crate::kcore::wait;
use crate::object::object::ObRef;
use crate::object::{handle, object};
use crate::syscall::capture::{Requestor, UserIn, UserInBuf, UserOut, UserOutBuf};
use crate::syscall::pod::IntoBytes;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::size_of;
use nk_ntabi::ke::KEVENT;
use nk_ntabi::ob::{OBJ_INHERIT, OBJ_OPENIF, OBJ_PERMANENT, OBJECT_ATTRIBUTES};
use nk_ntabi::status::*;
use nk_object::handles::Attributes;

const JOB_OBJECT_ASSIGN_PROCESS: u32 = 0x0001;
const JOB_OBJECT_SET_ATTRIBUTES: u32 = 0x0002;
const JOB_OBJECT_QUERY: u32 = 0x0004;
const JOB_OBJECT_TERMINATE: u32 = 0x0008;
const JOB_OBJECT_ALL_ACCESS: u32 = 0x001F_001F;
const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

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
const JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO: NTSTATUS = 4;
const JOB_OBJECT_MSG_NEW_PROCESS: NTSTATUS = 6;
const JOB_OBJECT_MSG_EXIT_PROCESS: NTSTATUS = 7;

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

crate::impl_from_bytes_struct!(JobAssociateCompletionPort {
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

// SAFETY: `on_process_exit` (invoked from `process::deleted` before freeing)
// acquires `job.inner` and removes the member weak reference before returning.
unsafe impl object::WeakGuarded<JobInner> for super::process::Process {}

struct JobInner {
    /// Lock-witnessed weak references to live member processes (cleaned up by
    /// [`on_process_exit`] before process teardown).
    members: Vec<object::Weak<super::process::Process, JobInner>>,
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
pub(crate) struct Job {
    /// Signaled when the job is terminated (`NotificationEvent`). First field
    /// so `NtWaitForSingleObject` can wait on a job handle.
    ready: object::Opaque<KEVENT>,
    /// `EJOB.JobLock` (`ERESOURCE`) exposed via `PsGetJobLock`.
    job_lock: object::Opaque<nk_ntabi::ex::ERESOURCE>,
    /// Session ID associated with this job (`EJOB.SessionId`), immutable after creation.
    session_id: u32,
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
        let init = object::InitPinned::new(
            Self {
                ready: object::Opaque::zeroed(),
                job_lock: object::Opaque::zeroed(),
                session_id: creator_sid,
                inner: PushLock::ranked(
                    crate::executive::pushlock::PassiveRank::Job,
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
            },
            |placed| {
                placed.init_event(|j| &j.ready, 0 /* NotificationEvent */, 0);
                let st = placed.init_resource(|j| &j.job_lock);
                if st != STATUS_SUCCESS {
                    return Err(st);
                }
                Ok(())
            },
        );
        let res = if name.is_empty() {
            object::try_create_in_place(init)
        } else {
            object::try_create_named_in_place(crate::object::leaf(name), init)
        };
        res.ok().flatten()
    }

    /// Terminate every still-live member `EPROCESS` in `self` using fixed
    /// stack-buffered chunks (zero heap allocation on teardown), then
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
                // member before `Weak::upgrade` pins it.
                let inner = self.inner.lock();
                let witness = inner.witness();
                let mut chosen: [usize; CHUNK] = [0; CHUNK];
                let mut len = 0usize;
                for (idx, member) in inner.members.iter().enumerate() {
                    let proc_addr = member.ptr_addr();
                    if proc_addr <= cursor {
                        continue;
                    }
                    if len == CHUNK && proc_addr >= inner.members[chosen[CHUNK - 1]].ptr_addr() {
                        continue;
                    }
                    let pos =
                        chosen[..len].partition_point(|&i| inner.members[i].ptr_addr() < proc_addr);
                    if pos < len && inner.members[chosen[pos]].ptr_addr() == proc_addr {
                        continue;
                    }
                    if len < CHUNK {
                        len += 1;
                    }
                    chosen.copy_within(pos..len - 1, pos + 1);
                    chosen[pos] = idx;
                }
                for &idx in &chosen[..len] {
                    let member = &inner.members[idx];
                    max_addr = member.ptr_addr();
                    // SAFETY: `member` resides in `self.inner.members` under
                    // this job's lock and is unlinked by `on_process_exit`
                    // under `self.inner` before the process is freed.
                    if let Some(held) = unsafe { member.upgrade(witness) } {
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
                super::user::mark_process_terminated(held, exit_status);
            }
        }
        // SAFETY: `self.ready` is an initialized `KEVENT` inside `self`.
        unsafe { wait::set_event_raw(self.ready.as_ptr(), 0) };
    }
}

/// `JOB_TYPE` handle-close hook: enforce `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`
/// when the last handle to the job is closed.
///
/// # Safety
/// `object` is a live `Job`.
pub(crate) unsafe extern "C" fn closing(
    _process: *mut c_void,
    object: *mut c_void,
    _process_handle_count: usize,
    system_handle_count: usize,
) {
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
pub(crate) unsafe extern "C" fn deleted(body: *mut c_void) {
    crate::process::silo::clear_properties(body.addr());
    let job = body.cast::<Job>();
    // SAFETY: `job` is live with exclusive access during object deletion.
    let lock_ptr = unsafe { (*job).job_lock.as_ptr() };
    // SAFETY: `lock_ptr` points to the initialized `ERESOURCE` owned by this deleting `Job`.
    let _ = unsafe { crate::executive::resource::delete(lock_ptr) };
    // SAFETY: `job` has zero remaining references and is ready for in-place drop.
    unsafe { core::ptr::drop_in_place(job) };
}

/// `PsGetJobLock`: return the `ERESOURCE*` lock of `job`.
///
/// # Safety
/// `job` is a live `Job` (`EJOB`).
pub(crate) unsafe extern "C" fn PsGetJobLock(job: *mut Job) -> *mut nk_ntabi::ex::ERESOURCE {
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
pub(crate) unsafe extern "C" fn PsGetJobUIRestrictionsClass(job: *mut Job) -> u32 {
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
pub(crate) unsafe extern "C" fn PsGetJobSessionId(job: *mut Job) -> u32 {
    if job.is_null() {
        return u32::MAX;
    }
    // SAFETY: per the contract.
    unsafe { (*job).session_id }
}

/// `PsGetProcessCommonJob`: return the common job shared by two processes, or null.
///
/// # Safety
/// `process1` and `process2` are null or live `EPROCESS` pointers.
pub(crate) unsafe extern "C" fn PsGetProcessCommonJob(
    process1: *mut super::process::Process,
    process2: *mut super::process::Process,
) -> *mut Job {
    if process1.is_null() || process2.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    let j1 = unsafe { &*process1 }.reference_job();
    // SAFETY: per the contract; `Process` is a `SafeBody`.
    let j2 = unsafe { &*process2 }.reference_job();
    match (j1, j2) {
        (Some(a), Some(b)) if a.as_ptr() == b.as_ptr() => a.as_ptr(),
        _ => core::ptr::null_mut(),
    }
}

fn post_job_msg(iocp: Option<(ObRef<completion::IoCompletion>, usize)>, msg: NTSTATUS, pid: usize) {
    if let Some((port, key)) = iocp {
        let _ = port.post(key, pid, msg, 0);
    }
}

fn clone_iocp(inner: &JobInner) -> Option<(ObRef<completion::IoCompletion>, usize)> {
    let b = inner.iocp.as_ref()?;
    Some((b.port.clone_ref(), b.key))
}

/// Assign `proc` (`EPROCESS`) to `job` (`Job`). Used by both
/// `NtAssignProcessToJobObject` and `NtCreateUserProcess` (`PS_ATTRIBUTE_JOB_LIST`).
pub(crate) fn assign_process(job: &ObRef<Job>, proc: &ObRef<super::process::Process>) -> NTSTATUS {
    if proc.is_terminating() {
        return STATUS_PROCESS_IS_TERMINATING;
    }
    let pid = crate::rt::usize_from_u64(proc.pid());

    let mut dropped_job: Option<ObRef<Job>> = None;
    let outcome = {
        // Hold `inner` across CAS + member insertion so a racing `on_process_exit`
        // that takes `EPROCESS.Job` must wait until `proc` is inserted into
        // `inner.members` and will always find and remove it.
        let mut guard = job.inner.lock();
        let (inner, witness) = guard.split_mut();

        // Install one reference on `job` owned by `EPROCESS.Job`; `try_assign_job`
        // re-checks `is_terminating` under `JOB_LINK_LOCK` so a concurrent exit
        // cannot leave an unassigned terminating process behind.
        if let Err((st, returned)) = proc.try_assign_job(job.clone_ref()) {
            dropped_job = Some(returned);
            Err(st)
        } else if proc.is_terminating() {
            // Re-check termination after publishing `EPROCESS.Job`: reclaim ONLY
            // our own `job` pointer (never stealing another job), and drop any
            // reclaimed `ObRef<Job>` outside `inner`.
            if let Some(reclaimed) = proc.take_job_if_eq(job) {
                dropped_job = Some(reclaimed);
                Err(STATUS_PROCESS_IS_TERMINATING)
            } else {
                // `on_process_exit` already took `EPROCESS.Job` and is waiting
                // for `inner`; insert so `on_process_exit` removes us symmetrically.
                inner.members.push(object::Weak::new(proc, witness));
                inner.member_pids.push(pid);
                inner.total_processes = inner.total_processes.saturating_add(1);
                Err(STATUS_PROCESS_IS_TERMINATING)
            }
        } else {
            inner.members.push(object::Weak::new(proc, witness));
            inner.member_pids.push(pid);
            inner.total_processes = inner.total_processes.saturating_add(1);
            Ok(clone_iocp(inner))
        }
    };
    drop(dropped_job);
    match outcome {
        Ok(iocp) => {
            post_job_msg(iocp, JOB_OBJECT_MSG_NEW_PROCESS, pid);
            STATUS_SUCCESS
        }
        Err(st) => st,
    }
}

/// Notify a process's job (if any) that `proc` is exiting and release
/// `EPROCESS.Job`'s reference.
pub(crate) fn on_process_exit(proc: &super::process::Process) {
    let Some(job) = proc.take_job() else {
        return;
    };
    let pid = crate::rt::usize_from_u64(proc.pid());
    let proc_addr = proc.addr();
    let (iocp, became_empty) = {
        let mut inner = job.inner.lock();
        if let Some(pos) = inner.members.iter().position(|w| w.ptr_addr() == proc_addr) {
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
    drop(job);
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
) -> NtResult {
    let oa = object_attributes.capture_oa()?;
    let (root, name, attrs) = match oa.as_ref() {
        Some(o) => (
            o.root(),
            o.name().map(|n| n.to_vec()).unwrap_or_default(),
            o.attributes(),
        ),
        None => (core::ptr::null_mut(), Vec::new(), 0),
    };
    let sd = crate::security::assign_created_sd_from_oa(
        oa.as_ref(),
        false,
        &object::JOB_TYPE.generic_mapping_copy(),
        rq,
    )?;
    let start = crate::object::resolve_namespace_root(
        nk_ntabi::ob::Handle::from_raw(root),
        name.is_empty(),
        rq,
    )?;
    let creator_sid = super::process::CurrentProcess::get()
        .map_or(0, |cp| cp.with(|p| p.session_id_opt().unwrap_or(0)));
    let held = Job::create(&name, creator_sid).ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
    if let Some(ref sd_bytes) = sd
        && !crate::object::security::set_typed(&held, sd_bytes)
    {
        return Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES));
    }

    let inserted = if !name.is_empty() {
        crate::object::insert_named_typed(
            start.as_ref(),
            &name,
            held,
            (attrs & OBJ_PERMANENT) != 0,
            (attrs & OBJ_OPENIF) != 0,
            rq,
        )?
    } else {
        crate::object::Inserted::unnamed(held)
    };

    let kernel_handle = handle::is_kernel_handle_open(rq, attrs);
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
    let pending = handle::PendingHandle::reserve_typed(
        &target_ref,
        access,
        Attributes {
            inherit: (attrs & OBJ_INHERIT) != 0,
            protect_from_close: false,
        },
        kernel_handle,
    )?;
    pending.publish_to(job_handle)?;
    target_ref.commit();
    Ok(if existed {
        NtSuccess::OBJECT_NAME_EXISTS
    } else {
        NtSuccess::SUCCESS
    })
}

/// `NtOpenJobObject`: open an existing named `JOB_TYPE` object.
pub(crate) fn open_job_object(
    rq: &Requestor<'_>,
    job_handle: UserOut<'_, nk_ntabi::ob::Handle>,
    desired_access: u32,
    object_attributes: UserIn<'_, OBJECT_ATTRIBUTES>,
) -> NtResult {
    let oa = object_attributes
        .capture_oa()?
        .ok_or(STATUS_INVALID_PARAMETER)?;
    let root = oa.root();
    let oa_attrs = oa.attributes();
    let name = oa.into_name().unwrap_or_default();
    if name.is_empty() {
        return Err(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_INVALID));
    }
    let (found, granted) = crate::object::open_by_name_typed::<Job>(
        nk_ntabi::ob::Handle::from_raw(root),
        &name,
        oa_attrs,
        desired_access,
        rq,
    )?;
    let kernel_handle = handle::is_kernel_handle_open(rq, oa_attrs);
    let pending = handle::PendingHandle::reserve_typed(
        &found,
        granted,
        Attributes {
            inherit: (oa_attrs & OBJ_INHERIT) != 0,
            protect_from_close: false,
        },
        kernel_handle,
    )?;
    pending.publish_to(job_handle)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtAssignProcessToJobObject`: assign `process_handle` to `job_handle`.
pub(crate) fn assign_process_to_job_object(
    rq: &Requestor<'_>,
    job_handle: nk_ntabi::ob::Handle,
    process_handle: nk_ntabi::ob::Handle,
) -> NtResult {
    let job_ref = handle::lookup::<Job, JobAssignProcess>(job_handle, rq)?;
    let proc_ref = handle::lookup::<super::process::Process, super::process::ProcessAssignJob>(
        process_handle,
        rq,
    )?;
    NtSuccess::from_status(assign_process(&job_ref, &proc_ref))
}

/// `NtQueryInformationJobObject` (5 args, 1 stack).
pub(crate) fn query_information_job_object(
    rq: &Requestor<'_>,
    job_handle: nk_ntabi::ob::Handle,
    info_class: u32,
    mut info: UserOutBuf<'_>,
    length: u32,
    return_length: UserOut<'_, u32>,
) -> NtResult {
    let job_ref = if job_handle.is_null() {
        super::process::CurrentProcess::get()
            .and_then(|cp| cp.with(super::process::Process::reference_job))
            .ok_or(STATUS_ACCESS_DENIED)?
    } else {
        handle::lookup::<Job, JobQuery>(job_handle, rq)?.into_inner()
    };

    fn write_pod<T: IntoBytes>(
        value: T,
        length: u32,
        mut info: UserOutBuf<'_>,
        return_length: UserOut<'_, u32>,
    ) -> NtResult {
        const { assert!(size_of::<T>() <= u32::MAX as usize) };
        #[expect(
            clippy::cast_possible_truncation,
            reason = "size_of::<T>() is compile-time asserted to fit in u32"
        )]
        let needed = size_of::<T>() as u32;
        return_length.write_opt(needed).ok();
        if length < needed {
            return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
        }
        info.write(value)?;
        Ok(NtSuccess::SUCCESS)
    }

    match info_class {
        JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION => {
            let acct = {
                let inner = job_ref.inner.read();
                JobBasicAccounting {
                    total_processes: inner.total_processes,
                    active_processes: u32::try_from(inner.members.len()).unwrap_or(u32::MAX),
                    total_terminated_processes: inner.terminated_processes,
                    ..JobBasicAccounting::default()
                }
            };
            write_pod(acct, length, info, return_length)
        }
        JOB_OBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION => {
            let acct = {
                let inner = job_ref.inner.read();
                JobBasicAndIoAccounting {
                    basic: JobBasicAccounting {
                        total_processes: inner.total_processes,
                        active_processes: u32::try_from(inner.members.len()).unwrap_or(u32::MAX),
                        total_terminated_processes: inner.terminated_processes,
                        ..JobBasicAccounting::default()
                    },
                    io: IoCounters::default(),
                }
            };
            write_pod(acct, length, info, return_length)
        }
        JOB_OBJECT_BASIC_LIMIT_INFORMATION => {
            let lim = job_ref.inner.read().extended_limits.basic;
            write_pod(lim, length, info, return_length)
        }
        JOB_OBJECT_EXTENDED_LIMIT_INFORMATION => {
            let lim = job_ref.inner.read().extended_limits;
            write_pod(lim, length, info, return_length)
        }
        JOB_OBJECT_BASIC_UI_RESTRICTIONS => {
            let ui = job_ref.inner.read().ui_restrictions;
            write_pod(ui, length, info, return_length)
        }
        JOB_OBJECT_BASIC_PROCESS_ID_LIST => {
            let (count, needed, out_res) = {
                let inner = job_ref.inner.read();
                let count = inner.member_pids.len();
                let needed =
                    u32::try_from(8usize.saturating_add(count.saturating_mul(size_of::<usize>())))
                        .unwrap_or(u32::MAX);
                let out_res = if length < 8 {
                    Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH))
                } else {
                    let max_fit = ((length as usize) - 8) / size_of::<usize>();
                    let fit = count.min(max_fit);
                    match crate::rt::try_vec_with_capacity::<u8>(8 + fit * size_of::<usize>()) {
                        Ok(mut out) => {
                            let count_u32 = u32::try_from(count).unwrap_or(u32::MAX);
                            let fit_u32 = u32::try_from(fit).unwrap_or(u32::MAX);
                            out.extend_from_slice(&count_u32.to_le_bytes());
                            out.extend_from_slice(&fit_u32.to_le_bytes());
                            for &pid in inner.member_pids.iter().take(fit) {
                                out.extend_from_slice(&pid.to_le_bytes());
                            }
                            Ok((out, fit))
                        }
                        Err(_) => Err(nk_ntabi::nt_err!(STATUS_INSUFFICIENT_RESOURCES)),
                    }
                };
                (count, needed, out_res)
            };
            return_length.write_opt(needed).ok();
            let (out, fit) = out_res?;
            info.copy_from_slice(&out)?;
            Ok(if fit < count {
                NtSuccess::MORE_ENTRIES
            } else {
                NtSuccess::SUCCESS
            })
        }
        JOB_OBJECT_GROUP_INFORMATION => write_pod(0u16, length, info, return_length),
        JOB_OBJECT_CPU_RATE_CONTROL_INFORMATION => {
            write_pod([0u8; 16], length, info, return_length)
        }
        _ => Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS)),
    }
}

/// `NtSetInformationJobObject` (4 args).
pub(crate) fn set_information_job_object(
    rq: &Requestor<'_>,
    job_handle: nk_ntabi::ob::Handle,
    info_class: u32,
    info: UserInBuf<'_>,
    length: u32,
) -> NtResult {
    let job_ref = handle::lookup::<Job, JobSetAttributes>(job_handle, rq)?;
    match info_class {
        JOB_OBJECT_BASIC_LIMIT_INFORMATION => {
            if length as usize != size_of::<JobBasicLimits>() {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let lim = info.read::<JobBasicLimits>()?;
            job_ref.inner.lock().extended_limits.basic = lim;
            Ok(NtSuccess::SUCCESS)
        }
        JOB_OBJECT_EXTENDED_LIMIT_INFORMATION => {
            if length as usize != size_of::<JobExtendedLimits>() {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let lim = info.read::<JobExtendedLimits>()?;
            job_ref.inner.lock().extended_limits = lim;
            Ok(NtSuccess::SUCCESS)
        }
        JOB_OBJECT_BASIC_UI_RESTRICTIONS => {
            if length != 4 {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let val = info.read::<u32>()?;
            job_ref.inner.lock().ui_restrictions = val;
            Ok(NtSuccess::SUCCESS)
        }
        JOB_OBJECT_ASSOCIATE_COMPLETION_PORT_INFORMATION => {
            if length as usize != size_of::<JobAssociateCompletionPort>() {
                return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
            }
            let assoc = info.read::<JobAssociateCompletionPort>()?;
            let binding = if assoc.completion_port.is_null() {
                None
            } else {
                let port_ref = handle::lookup::<
                    completion::IoCompletion,
                    completion::IoCompletionModifyState,
                >(
                    nk_ntabi::ob::Handle::from_raw(assoc.completion_port), rq
                )?
                .into_inner();
                Some(IocpBinding {
                    port: port_ref,
                    key: assoc.completion_key.addr(),
                })
            };
            let old = core::mem::replace(&mut job_ref.inner.lock().iocp, binding);
            drop(old);
            Ok(NtSuccess::SUCCESS)
        }
        JOB_OBJECT_END_OF_JOB_TIME_INFORMATION
        | JOB_OBJECT_SECURITY_LIMIT_INFORMATION
        | JOB_OBJECT_CPU_RATE_CONTROL_INFORMATION => Ok(NtSuccess::SUCCESS),
        _ => Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS)),
    }
}

crate::define_right!(Job =>
    pub(crate) struct JobAssignProcess = JOB_OBJECT_ASSIGN_PROCESS;
    struct JobSetAttributes = JOB_OBJECT_SET_ATTRIBUTES;
    struct JobQuery = JOB_OBJECT_QUERY;
    struct JobTerminate = JOB_OBJECT_TERMINATE;
);

/// `NtTerminateJobObject`: terminate all member processes of `job_handle` with
/// `exit_status` and signal the job object.
pub(crate) fn terminate_job_object(
    rq: &Requestor<'_>,
    job_handle: nk_ntabi::ob::Handle,
    exit_status: NTSTATUS,
) -> NtResult {
    let job_ref = handle::lookup::<Job, JobTerminate>(job_handle, rq)?;
    job_ref.terminate_members(exit_status);
    Ok(NtSuccess::SUCCESS)
}

/// `NtIsProcessInJob`: test whether `process_handle` belongs to `job_handle`
/// (or any job when `job_handle` is null).
pub(crate) fn is_process_in_job(
    rq: &Requestor<'_>,
    process_handle: nk_ntabi::ob::Handle,
    job_handle: nk_ntabi::ob::Handle,
) -> NtResult {
    let proc_ref = handle::lookup_any::<super::process::Process, super::process::ProcessQueryAny>(
        process_handle,
        rq,
    )?;
    let job_ref = if job_handle.is_null() {
        None
    } else {
        Some(handle::lookup::<Job, JobQuery>(job_handle, rq)?)
    };
    const STATUS_PROCESS_NOT_IN_JOB_CODE: NTSTATUS = 0x0000_0123;
    const STATUS_PROCESS_IN_JOB_CODE: NTSTATUS = 0x0000_0124;
    let Some(assigned) = proc_ref.reference_job() else {
        return Ok(nk_ntabi::nt_ok!(STATUS_PROCESS_NOT_IN_JOB_CODE));
    };
    Ok(match job_ref {
        None => nk_ntabi::nt_ok!(STATUS_PROCESS_IN_JOB_CODE),
        Some(job_ref) if assigned.as_ptr() == job_ref.as_ptr() => {
            nk_ntabi::nt_ok!(STATUS_PROCESS_IN_JOB_CODE)
        }
        Some(_) => nk_ntabi::nt_ok!(STATUS_PROCESS_NOT_IN_JOB_CODE),
    })
}
