//! WDK driver DDI exports extracted from `kernel/process/job.rs`.

#![allow(non_snake_case)]

use super::super::job::*;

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
    process1: *mut super::super::process::Process,
    process2: *mut super::super::process::Process,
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
