//! Kernel core system call adapters (`NtDelayExecution`, `NtYieldExecution`,
//! `NtAlertThreadByThreadId`, `NtWaitForAlertByThreadId`, `NtQueueApcThread*`,
//! `NtTestAlert`, `NtQueryPerformanceCounter`, `NtQuerySystemTime`,
//! `NtSetSystemTime`, `NtQueryTimerResolution`, `NtSetTimerResolution`,
//! `NtFlushProcessWriteBuffers`).

#![deny(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::{apc, thread, time, wait};
use crate::syscall::capture::{Requestor, UserIn, UserOut, UserVa};
use nk_ntabi::ob::Handle;
use nk_ntabi::status::{NtResult, NtSuccess, STATUS_INVALID_PARAMETER};

/// `NtAlertThreadByThreadId`: signal the target thread's per-thread alert latch.
pub(crate) fn alert_thread_by_thread_id(rq: &Requestor<'_>, thread_id: UserVa) -> NtResult {
    thread::alert_thread_by_thread_id(rq, thread_id)
}

/// `NtWaitForAlertByThreadId`: wait on the calling thread's per-thread alert latch.
pub(crate) fn wait_for_alert_by_thread_id(
    _rq: &Requestor<'_>,
    address: UserVa,
    timeout: UserIn<'_, i64>,
) -> NtResult {
    address.ignore("alert-by-thread-id waits on the thread latch; address is diagnostic only");
    let due = timeout.read_opt()?;
    thread::wait_for_alert_by_thread_id_captured(due)
}

/// [`NtDelayExecution`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kedelayexecutionthread):
/// sleep for `delay_interval` (negative = relative 100ns, positive = absolute).
pub(crate) fn delay_execution(
    rq: &Requestor<'_>,
    alertable: u8,
    delay_interval: UserIn<'_, i64>,
) -> NtResult {
    let interval = delay_interval.read()?;
    wait::delay_execution_captured(rq, alertable != 0, interval)
}

/// `NtYieldExecution`: yield the current processor timeslice.
pub(crate) fn yield_execution(rq: &Requestor<'_>) -> NtResult {
    wait::yield_execution(rq)
}

/// `NtQueueApcThread`: queue a user-mode APC to the thread named by `thread_handle`.
pub(crate) fn queue_apc_thread(
    rq: &Requestor<'_>,
    thread_handle: Handle,
    apc_routine: UserVa,
    apc_arg1: UserVa,
    apc_arg2: UserVa,
    apc_arg3: UserVa,
) -> NtResult {
    apc::queue_apc_thread(rq, thread_handle, apc_routine, apc_arg1, apc_arg2, apc_arg3)
}

/// `NtQueueApcThreadEx`: queue a user-mode APC (special user APCs supported).
pub(crate) fn queue_apc_thread_ex(
    rq: &Requestor<'_>,
    thread_handle: Handle,
    reserve_handle: Handle,
    apc_routine: UserVa,
    apc_arg1: UserVa,
    apc_arg2: UserVa,
    apc_arg3: UserVa,
) -> NtResult {
    apc::queue_apc_thread_ex(
        rq,
        thread_handle,
        reserve_handle,
        apc_routine,
        apc_arg1,
        apc_arg2,
        apc_arg3,
    )
}

/// `NtTestAlert`: check and clear the calling thread's alert flag.
pub(crate) fn test_alert(rq: &Requestor<'_>) -> NtResult {
    apc::test_alert(rq)
}

/// `NtFlushProcessWriteBuffers`: execute a full memory barrier on every online processor.
pub(crate) fn flush_process_write_buffers(rq: &Requestor<'_>) -> NtResult {
    super::flush_process_write_buffers(rq)
}

/// `NtQueryPerformanceCounter`: return the monotonic performance counter and optional frequency.
pub(crate) fn query_performance_counter(
    _rq: &Requestor<'_>,
    counter: UserOut<'_, i64>,
    frequency_out: UserOut<'_, i64>,
) -> NtResult {
    let count = time::performance_counter();
    counter.write(count)?;
    frequency_out.write_opt(time::frequency().cast_signed())?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtQuerySystemTime`: return current UTC system time (100ns since 1601-01-01).
pub(crate) fn query_system_time(_rq: &Requestor<'_>, current_time: UserOut<'_, i64>) -> NtResult {
    let now = time::system_time().cast_signed();
    current_time.write(now)?;
    Ok(NtSuccess::SUCCESS)
}

/// [`NtSetSystemTime`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwsetsystemtime):
/// set the current UTC system wall clock and optionally return the prior wall-clock time.
pub(crate) fn set_system_time(
    _rq: &Requestor<'_>,
    new_time: UserIn<'_, i64>,
    previous_time: UserOut<'_, i64>,
) -> NtResult {
    let requested = new_time
        .read_opt()?
        .ok_or(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER))?;
    if requested < 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let old = time::system_time().cast_signed();
    previous_time.write_opt(old)?;
    time::set_system_time_captured(requested.cast_unsigned());
    Ok(NtSuccess::SUCCESS)
}

/// `NtQueryTimerResolution`: return maximum, minimum, and current timer resolution.
pub(crate) fn query_timer_resolution(
    _rq: &Requestor<'_>,
    maximum_time: UserOut<'_, u32>,
    minimum_time: UserOut<'_, u32>,
    current_time: UserOut<'_, u32>,
) -> NtResult {
    let (max_t, min_t, cur_t) = time::query_timer_resolution();
    maximum_time.write(max_t)?;
    minimum_time.write(min_t)?;
    current_time.write(cur_t)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtSetTimerResolution`: request or release a timer resolution and report the active resolution.
pub(crate) fn set_timer_resolution(
    _rq: &Requestor<'_>,
    desired_time: u32,
    set_resolution: u8,
    current_time: UserOut<'_, u32>,
) -> NtResult {
    let enabling = set_resolution != 0;
    let active = time::set_timer_resolution(desired_time, enabling);
    if let Err(err) = current_time.write(active) {
        if enabling {
            let _ = time::set_timer_resolution(desired_time, false);
        }
        return Err(err);
    }
    Ok(NtSuccess::SUCCESS)
}
