//! WDK driver DDI exports extracted from `kernel/cache/copy.rs`.

#![allow(non_snake_case)]

use super::super::copy::*;
use crate::kcore::seh::{self, Guard};
use nk_ntabi::cc::{CC_ASYNC_READ_CONTEXT, FO_WRITE_THROUGH};
use nk_ntabi::io::{FILE_OBJECT, IO_STATUS_BLOCK};
use nk_ntabi::status::*;

/// [`CcAsyncCopyRead`](https://microsoft.github.io/windows-docs-rs/doc/windows/Wdk/Storage/FileSystem/fn.CcAsyncCopyRead.html)
/// (`ntifs.h`): a cached read the file system has already pended. TRUE
/// says the read is taken on: the caller returns `STATUS_PENDING` and
/// touches the request no more, and the routine in `async_read_context`
/// is called once, after `iosb` holds the result, to complete it. FALSE
/// says it was not taken on and nothing will be called.
///
/// Windows hands the read to a worker and returns at once. NK reads in
/// the calling thread, waiting for the pages, and calls the routine
/// before it returns: the caller's buffer is addressable there, so the
/// context's MDL is not needed, and a caller written for a completion
/// that can run on another processor before the call returns cannot tell
/// the two apart. `wait` therefore changes nothing, and the read is not
/// charged to `io_issuer_thread`. A failed read is the status in `iosb`,
/// which the routine reads; nothing is raised.
///
/// # Safety
/// The pointers are what the WDK contract says: a cached file object, a
/// buffer of `length` bytes, a writable status block, and a context that
/// is readable for this call.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn CcAsyncCopyRead(
    file: *mut FILE_OBJECT,
    offset: *const i64,
    length: u32,
    _wait: u8,
    buffer: *mut u8,
    iosb: *mut IO_STATUS_BLOCK,
    _io_issuer_thread: *mut core::ffi::c_void,
    async_read_context: *const CC_ASYNC_READ_CONTEXT,
) -> u8 {
    if file.is_null() || offset.is_null() || iosb.is_null() || async_read_context.is_null() {
        return 0;
    }
    // SAFETY: readable per the caller's contract.
    let off = unsafe { offset.read_unaligned() }.cast_unsigned();
    // SAFETY: readable per the caller's contract; copied out, so nothing of
    // the caller's is referenced after this.
    let context = unsafe { async_read_context.read_unaligned() };
    let Some(routine) = context.CompletionRoutine else {
        return 0;
    };
    // SAFETY: per caller contract.
    let status = match unsafe { copy_read(file, off, length, true, buffer) } {
        Ok(true) => STATUS_SUCCESS,
        Ok(false) => STATUS_UNSUCCESSFUL,
        Err(st) => st,
    };
    let out = IO_STATUS_BLOCK {
        Status: status,
        Information: if nt_error(status) { 0 } else { length as usize },
    };
    // SAFETY: `iosb` is writable per contract.
    unsafe { iosb.write_unaligned(out) };
    // SAFETY: the file system's completion routine, called as its contract
    // says, through SEH.
    unsafe {
        seh::call(
            routine as *const () as usize,
            [context.Context.addr(), 0, 0, 0],
            &Guard::Nothing,
        );
    }
    1
}

/// [`CcCopyWriteWontFlush`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-cccopywritewontflush):
/// true (`1`) if a cached write of `length` bytes on `file` will not require
/// an immediate synchronous flush (matches Win10 `ntoskrnl.exe` threshold check).
///
/// # Safety
/// `file` is a live `FILE_OBJECT`.
pub(crate) unsafe extern "C" fn CcCopyWriteWontFlush(
    file: *mut FILE_OBJECT,
    _offset: *const i64,
    length: u32,
) -> u8 {
    if file.is_null() || length >= 0x0100_0000 {
        return 0;
    }
    // SAFETY: per caller contract.
    let flags = unsafe { (*file).Flags.load(core::sync::atomic::Ordering::Acquire) };
    if (flags & FO_WRITE_THROUGH) != 0 {
        return 0;
    }
    u8::from(super::super::throttle::can_i_write(length, false, false))
}
