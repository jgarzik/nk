//! WDK driver DDI exports extracted from `kernel/cache/copy.rs`.

#![allow(non_snake_case)]

use super::super::copy::*;
use crate::kcore::seh::{self, Guard};
use alloc::boxed::Box;
use core::ffi::c_void;
use nk_ntabi::cc::{CC_ASYNC_READ_CONTEXT, FO_WRITE_THROUGH};
use nk_ntabi::ex::{CRITICAL_WORK_QUEUE, WORK_QUEUE_ITEM};
use nk_ntabi::io::{FILE_OBJECT, IO_STATUS_BLOCK};
use nk_ntabi::ke::LIST_ENTRY;
use nk_ntabi::status::*;

/// Heap-allocated work item for [`CcAsyncCopyRead`], holding an `ObRef` on the
/// target `FILE_OBJECT` (and an optional private [`crate::io::mdl::IoLockedMdl`]
/// when the caller did not supply an already-locked MDL for a user-space
/// buffer) until the worker finishes the read and invokes the file system's
/// completion callback.
#[repr(C)]
struct AsyncReadJob {
    work: WORK_QUEUE_ITEM,
    file: crate::object::object::ObRef<FILE_OBJECT>,
    owned_mdl: Option<crate::io::mdl::IoLockedMdl>,
    offset: u64,
    length: u32,
    buffer: *mut u8,
    iosb: *mut IO_STATUS_BLOCK,
    routine: usize,
    context_arg: usize,
}

const _: () = assert!(core::mem::offset_of!(AsyncReadJob, work) == 0);

/// Worker routine for [`CcAsyncCopyRead`]: performs the cached read, fills
/// `iosb`, releases any private MDL lock/mapping, invokes the caller's
/// completion routine via SEH, and drops the job (releasing its `FILE_OBJECT`
/// reference).
///
/// # Safety
/// `param` is a live `Box<AsyncReadJob>` queued by [`CcAsyncCopyRead`].
unsafe extern "C" fn async_read_worker(param: *mut c_void) {
    // SAFETY: `CcAsyncCopyRead` allocated `job` via `try_box` and transferred
    // unique ownership through `queue_raw`.
    let job = unsafe { Box::from_raw(param.cast::<AsyncReadJob>()) };
    let AsyncReadJob {
        file,
        owned_mdl,
        offset,
        length,
        buffer,
        iosb,
        routine,
        context_arg,
        ..
    } = *job;
    seh::drop_on_unwind(file, |file| {
        // Release any private MDL mapping/pins right after `copy_read` (before
        // invoking the file system's completion callback), and on SEH unwind.
        let status = seh::drop_on_unwind(owned_mdl, |_| {
            // SAFETY: `file` is kept alive by `file: ObRef<FILE_OBJECT>`;
            // `buffer` is either a kernel buffer or a system-mapped MDL VA.
            match unsafe { copy_read(file.as_ptr(), offset, length, true, buffer) } {
                Ok(true) => STATUS_SUCCESS,
                Ok(false) => STATUS_UNSUCCESSFUL,
                Err(st) => st,
            }
        });
        let out = IO_STATUS_BLOCK {
            Status: status,
            Information: if nt_error(status) { 0 } else { length as usize },
        };
        // SAFETY: `iosb` stays live until the completion routine runs per
        // the `CcAsyncCopyRead` contract.
        unsafe { iosb.write_unaligned(out) };
        // SAFETY: invoke the file system's completion routine through SEH.
        unsafe {
            seh::call(routine, [context_arg, 0, 0, 0], &Guard::Nothing);
        }
    });
}

/// [`CcAsyncCopyRead`](https://microsoft.github.io/windows-docs-rs/doc/windows/Wdk/Storage/FileSystem/fn.CcAsyncCopyRead.html)
/// (`ntifs.h`): a cached read the file system has already pended. TRUE
/// says the read is taken on: the caller returns `STATUS_PENDING` and
/// touches the request no more, and the routine in `async_read_context`
/// is called once on a critical worker thread, after `iosb` holds the
/// result, to complete it. FALSE says it was not taken on and nothing
/// will be called.
///
/// # Safety
/// The pointers are what the WDK contract says: a cached file object, a
/// buffer (or MDL) of `length` bytes, a writable status block that outlives
/// the completion callback, and a context readable for this call.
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
    let mode = crate::syscall::capture::PreviousMode::from_raw(context.RequestorMode);
    // SAFETY: `context.Mdl` and `buffer` satisfy the `CcAsyncCopyRead` contract.
    let Some((target_buf, owned_mdl)) =
        (unsafe { crate::io::mdl::resolve_async_read_buffer(context.Mdl, buffer, length, mode) })
    else {
        return 0;
    };
    // SAFETY: `file` is a live referenced `FILE_OBJECT` per caller contract.
    let file_ref = unsafe { crate::object::object::ObRef::new_typed(file) };
    let Ok(job) = crate::rt::try_box(AsyncReadJob {
        work: WORK_QUEUE_ITEM {
            List: LIST_ENTRY {
                Flink: core::ptr::null_mut(),
                Blink: core::ptr::null_mut(),
            },
            WorkerRoutine: nk_ntabi::DriverFn::new(Some(async_read_worker)),
            Parameter: core::ptr::null_mut(),
        },
        file: file_ref,
        owned_mdl,
        offset: off,
        length,
        buffer: target_buf,
        iosb,
        routine: routine as *const () as usize,
        context_arg: context.Context.addr(),
    }) else {
        return 0;
    };
    let raw = Box::into_raw(job);
    // SAFETY: `raw` is uniquely owned and not yet queued.
    unsafe { (*raw).work.Parameter = raw.cast() };
    let work_ptr = raw.cast::<WORK_QUEUE_ITEM>();
    // SAFETY: `AsyncReadJob` is `#[repr(C)]` with `work` at offset 0 and not yet queued.
    unsafe { crate::executive::work::queue_raw(work_ptr, CRITICAL_WORK_QUEUE) };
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
