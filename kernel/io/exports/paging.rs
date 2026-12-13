//! WDK driver DDI exports extracted from `kernel/io/paging.rs`.

#![allow(non_snake_case)]

use super::super::paging::*;
use nk_ntabi::io::*;
use nk_ntabi::ke::KEVENT;
use nk_ntabi::status::NTSTATUS;

/// [`IoPageRead`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iopageread):
/// exported paging read entry point.
///
/// # Safety
/// `file`, `mdl`, `offset`, `event`, and `iosb` must be valid for the duration
/// of the paging read.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoPageRead(
    file: *mut FILE_OBJECT,
    mdl: *mut MDL,
    offset: *const i64,
    event: *mut KEVENT,
    iosb: *mut IO_STATUS_BLOCK,
) -> NTSTATUS {
    // Windows masks bit 0 of `mdl` (internal high-priority flag).
    let raw_mdl = mdl.map_addr(|a| a & !1);
    // SAFETY: caller guarantees `offset` points to a readable `i64`.
    let off = unsafe { offset.read_unaligned() };
    // SAFETY: caller guarantees `file`, `raw_mdl`, `event`, and `iosb` stay valid until completion.
    unsafe { page_read(file, raw_mdl, off, event, iosb) }
}

/// [`IoSynchronousPageWrite`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-iosynchronouspagewrite):
/// exported synchronous paging write entry point.
///
/// # Safety
/// `file`, `mdl`, `offset`, `event`, and `iosb` must be valid for the duration
/// of the paging write.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoSynchronousPageWrite(
    file: *mut FILE_OBJECT,
    mdl: *mut MDL,
    offset: *const i64,
    event: *mut KEVENT,
    iosb: *mut IO_STATUS_BLOCK,
) -> NTSTATUS {
    // SAFETY: caller guarantees `offset` points to a readable `i64`.
    let off = unsafe { offset.read_unaligned() };
    // SAFETY: caller guarantees `file`, `mdl`, `event`, and `iosb` stay valid until completion.
    unsafe { synchronous_page_write(file, mdl, off, event, iosb, 0) }
}
