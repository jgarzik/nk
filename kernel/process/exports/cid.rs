//! WDK driver DDI exports extracted from `kernel/process/cid.rs`.

#![allow(non_snake_case)]

use super::super::cid::*;
use core::ffi::c_void;
use nk_ntabi::status::*;

/// [`PsLookupProcessByProcessId`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-pslookupprocessbyprocessid):
/// return a referenced `PEPROCESS` for `process_id`, or `STATUS_INVALID_CID`.
///
/// # Safety
/// `process` points to writable storage for a `*mut Process`.
pub(crate) unsafe extern "C" fn PsLookupProcessByProcessId(
    process_id: *mut c_void,
    process: *mut *mut super::super::process::Process,
) -> NTSTATUS {
    match lookup_process(process_id.addr() as u64) {
        Ok(ob) => {
            // SAFETY: per the contract.
            unsafe { process.write_unaligned(ob.into_typed_raw()) };
            STATUS_SUCCESS
        }
        Err(st) => {
            // SAFETY: per the contract; Windows leaves null on failure.
            unsafe { process.write_unaligned(core::ptr::null_mut()) };
            st.as_raw()
        }
    }
}

/// [`PsLookupThreadByThreadId`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-pslookupthreadbythreadid):
/// return a referenced `PETHREAD` for `thread_id`, or `STATUS_INVALID_CID`.
///
/// # Safety
/// `thread` points to writable storage for a `*mut Thread`.
pub(crate) unsafe extern "C" fn PsLookupThreadByThreadId(
    thread_id: *mut c_void,
    thread: *mut *mut crate::kcore::thread::Thread,
) -> NTSTATUS {
    match lookup_thread(thread_id.addr() as u64) {
        Ok(ob) => {
            // SAFETY: per the contract.
            unsafe { thread.write_unaligned(ob.into_typed_raw()) };
            STATUS_SUCCESS
        }
        Err(st) => {
            // SAFETY: per the contract.
            unsafe { thread.write_unaligned(core::ptr::null_mut()) };
            st.as_raw()
        }
    }
}
