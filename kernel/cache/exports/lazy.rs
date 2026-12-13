//! WDK driver DDI exports extracted from `kernel/cache/lazy.rs`.

#![allow(non_snake_case)]

use super::super::DIRTY;
use super::super::lazy::*;
use crate::kcore::wait;
use core::mem::MaybeUninit;
use nk_ntabi::ke::KEVENT;
use nk_ntabi::status::*;

/// [`CcWaitForCurrentLazyWriterActivity`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccwaitforcurrentlazywriteractivity):
/// run a scan now and wait until its work and everything queued before
/// is done. NK's scan here writes every dirty page.
pub(crate) extern "C" fn CcWaitForCurrentLazyWriterActivity() -> NTSTATUS {
    crate::kcore::irql::expect_passive("CcWaitForCurrentLazyWriterActivity");
    let mut event = MaybeUninit::<KEVENT>::uninit();
    // SAFETY: an event on this stack, signalled before it ends.
    unsafe {
        wait::init_event_raw(
            event.as_mut_ptr(),
            crate::kcore::EventKind::Notification,
            false,
        )
    };
    let mut barrier = Barrier {
        next: core::ptr::null_mut(),
        event: event.as_mut_ptr(),
    };
    let b = &raw mut barrier;
    {
        let mut d = DIRTY.lock();
        let q = &mut d.queue;
        // SAFETY: the fresh barrier, the list's until signalled.
        unsafe { (*b).next = q.post_tick };
        q.post_tick = b;
        q.everything = true;
        q.scan_active = true;
        q.scan_pending = true;
    }
    wake();
    // SAFETY: as above.
    unsafe { wait::wait(Some(event.as_mut_ptr().cast()), None) };
    STATUS_SUCCESS
}
