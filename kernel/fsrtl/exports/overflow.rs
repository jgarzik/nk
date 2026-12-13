//! WDK driver DDI exports extracted from `kernel/fsrtl/overflow.rs`.

#![allow(non_snake_case)]

use super::super::overflow::*;
use core::ffi::c_void;
use nk_ntabi::ke::KEVENT;

/// [`FsRtlPostStackOverflow`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlpoststackoverflow):
/// queue a normal file-system stack-overflow routine onto the dedicated overflow thread.
///
/// # Safety
/// `routine` may be invoked on the worker thread with `(context, event)`.
pub(crate) unsafe extern "C" fn FsRtlPostStackOverflow(
    context: *mut c_void,
    event: *mut KEVENT,
    stack_overflow_routine: StackOverflowRoutine,
) {
    NORMAL_QUEUE.post(OverflowItem {
        context,
        event,
        routine: stack_overflow_routine,
    });
}

/// [`FsRtlPostPagingFileStackOverflow`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlpostpagingfilestackoverflow):
/// queue a paging-file stack-overflow routine onto the dedicated paging-file overflow thread.
///
/// # Safety
/// `routine` may be invoked on the worker thread with `(context, event)`.
pub(crate) unsafe extern "C" fn FsRtlPostPagingFileStackOverflow(
    context: *mut c_void,
    event: *mut KEVENT,
    stack_overflow_routine: StackOverflowRoutine,
) {
    PAGING_QUEUE.post(OverflowItem {
        context,
        event,
        routine: stack_overflow_routine,
    });
}
