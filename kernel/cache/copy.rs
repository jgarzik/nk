//! Copying between a caller's buffer and the cache: `CcCopyReadEx`,
//! `CcCopyWrite` and `CcCopyWriteEx`, view by view.
//!
//! A read makes the view's pages resident (without waiting, it gives up
//! with FALSE if one would need a read), copies, and rotates the file
//! object's read history. A write makes no read of a page it overwrites
//! whole or of one wholly at or beyond the valid data length in the FCB
//! header (its other bytes become zero: `MmCopyToCachedPage`), reads the
//! rest, copies, and marks the range dirty in the map's bitmap; a write
//! through a file object opened for write-through is flushed at once.
//! A fault on the caller's buffer is raised as
//! `STATUS_INVALID_USER_BUFFER`; a failed read as its status, or
//! `STATUS_UNEXPECTED_IO_ERROR` if a file system would not expect it.

use super::flush::{flush_scm, set_dirty_in_mask};
use super::vacb::{self, MappedView};
use super::{MASTER, Scm, cache_manager_bugcheck, cached, io_status};
use super::{or_raise, pcm_of};
use crate::arch::seh::{Context, fourth_argument, stack_argument};
use crate::kcore::seh::{self, Guard};
use crate::memory::cache::{self, Resident};
use crate::memory::user;
use nk_ntabi::cc::{CC_ASYNC_READ_CONTEXT, FO_WRITE_THROUGH};
use nk_ntabi::fsrtl::FSRTL_COMMON_FCB_HEADER;
use nk_ntabi::io::{FILE_OBJECT, IO_STATUS_BLOCK};
use nk_ntabi::status::*;

/// Each view `[offset, offset + length)` touches, in order: `f` gets the
/// view (one more user, released on return or SEH unwind) and the part of the
/// range in it. Stops at the first `Ok(false)` or error.
fn each_view(
    scm: &Scm,
    offset: u64,
    length: u64,
    wait: bool,
    mut f: impl FnMut(&MappedView, u64, u64) -> Result<bool, NTSTATUS>,
) -> Result<bool, NTSTATUS> {
    let (mut at, end) = (offset, offset.saturating_add(length));
    while at < end {
        let Some(v) = vacb::get_va_wait(scm, at, wait)? else {
            return Ok(false);
        };
        let part = u64::from(v.left()).min(end - at);
        let r = seh::drop_on_unwind(v, |v| f(v, at, part));
        if !r? {
            return Ok(false);
        }
        at += part;
    }
    Ok(true)
}

/// What `CcCopyReadEx` is entered as: the fourth argument is `Wait`,
/// then the buffer, the status block and the issuing thread.
///
/// # Safety
/// Called by a file system as `CcCopyReadEx` on a cached file, with
/// `context` from `nk_with_caller_context`.
#[unsafe(no_mangle)]
unsafe extern "C" fn nk_cc_copy_read_ex(
    file: *mut FILE_OBJECT,
    offset: *const i64,
    length: u32,
    context: *mut Context,
) -> u8 {
    // SAFETY: `context` is the live caller frame from `nk_with_caller_context`.
    let ctx = unsafe { &*context };
    let wait = (fourth_argument(ctx) & 0xff) != 0;
    // SAFETY: `CcCopyReadEx` passes `Buffer` as the 5th argument on the caller stack.
    let buffer = unsafe { stack_argument(ctx, 4) as *mut u8 };
    // SAFETY: `CcCopyReadEx` passes `IoStatus` as the 6th argument on the caller stack.
    let iosb = unsafe { stack_argument(ctx, 5) as *mut IO_STATUS_BLOCK };
    // SAFETY: `offset` is a readable `LARGE_INTEGER` pointer from `CcCopyReadEx`.
    let off = unsafe { offset.read_unaligned() }.cast_unsigned();
    // SAFETY: per `CcCopyReadEx` caller contract.
    let r = unsafe { copy_read(file, off, length, wait, buffer) };
    // SAFETY: `context` is the caller's live frame from `nk_with_caller_context`.
    let done = unsafe { or_raise(context, r) };
    if done {
        // SAFETY: `iosb` is writable per `CcCopyReadEx` caller contract.
        unsafe {
            iosb.write(IO_STATUS_BLOCK {
                Status: STATUS_SUCCESS,
                Information: length as usize,
            });
        }
    }
    u8::from(done)
}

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
    u8::from(super::throttle::can_i_write(length, false, false))
}

/// Validated caller buffer for a cache copy operation: either a full
/// [`user::UserRange`] validated up front (so multi-chunk copies cannot cross
/// `USER_PROBE_ADDRESS` into the kernel path) or a non-wrapping kernel range.
#[derive(Clone, Copy)]
enum CopyBuf {
    User(user::UserRange),
    Kernel,
}

impl CopyBuf {
    fn validate(addr: usize, len: usize) -> Option<Self> {
        if (addr as u64) < user::SYSTEM_RANGE_START {
            user::UserRange::new(addr, len).map(Self::User)
        } else {
            addr.checked_add(len).map(|_| Self::Kernel)
        }
    }
}

/// `CcCopyReadEx`'s work.
///
/// # Safety
/// `file` is a cached file object; `buffer` the caller's, `length`
/// bytes.
pub(crate) unsafe fn copy_read(
    file: *mut FILE_OBJECT,
    offset: u64,
    length: u32,
    wait: bool,
    buffer: *mut u8,
) -> Result<bool, NTSTATUS> {
    // SAFETY: per the contract.
    let scm = unsafe { cached(file, "CcCopyReadEx") };
    let file_size = scm.file_size.peek_acquire();
    if offset
        .checked_add(u64::from(length))
        .is_none_or(|end| end > file_size.cast_unsigned())
    {
        cache_manager_bugcheck(format_args!(
            "CcCopyReadEx of {length:#x} bytes at {offset:#x} passes the end of the file \
             ({file_size:#x}) (0x273)"
        ));
    }
    if buffer.is_null() {
        return Err(STATUS_INVALID_USER_BUFFER);
    }
    let copy_buf =
        CopyBuf::validate(buffer.addr(), length as usize).ok_or(STATUS_INVALID_USER_BUFFER)?;
    let done = each_view(scm, offset, u64::from(length), wait, |v, at, part| {
        let mode = if wait {
            Resident::FaultIn
        } else {
            Resident::NoIo
        };
        let len = crate::rt::usize_from_u64(part);
        if !cache::make_resident(v.va(), len, mode).map_err(io_status)? {
            return Ok(false);
        }
        let chunk_off = crate::rt::usize_from_u64(at - offset);
        match copy_buf {
            CopyBuf::User(full) => {
                let range = full
                    .subrange(chunk_off, len)
                    .ok_or(STATUS_INVALID_USER_BUFFER)?;
                // SAFETY: the cache view's bytes are resident; `range` is validated.
                unsafe { user::copy_to_user_raw(range, v.va() as *const u8) }
                    .map_err(|_| STATUS_INVALID_USER_BUFFER)?;
            }
            CopyBuf::Kernel => {
                // SAFETY: validated non-wrapping kernel-mode caller buffer and resident cache view.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        v.va() as *const u8,
                        buffer.wrapping_add(chunk_off),
                        len,
                    )
                };
            }
        }
        Ok(true)
    })?;
    if done {
        // SAFETY: per the contract.
        if let Some(pcm) = unsafe { pcm_of(file) } {
            let (before, mask) = {
                let mut m = MASTER.lock();
                let before = pcm.history.read(&m);
                pcm.history
                    .set(&mut m, before.after(offset, u64::from(length)));
                (before, pcm.read_ahead_mask.read(&m))
            };
            // SAFETY: `file` is a live `FILE_OBJECT` per caller contract.
            unsafe { super::lazy::schedule_read_ahead(file, scm, before, offset, length, mask) };
        }
    }
    Ok(done)
}

/// The valid data length in the file's FCB header.
///
/// # Safety
/// `file` is a live file object of a file system.
unsafe fn valid_data_length(file: *mut FILE_OBJECT) -> u64 {
    // SAFETY: `file` is a live `FILE_OBJECT` from the caller.
    let header = unsafe { (*file).FsContext.cast::<FSRTL_COMMON_FCB_HEADER>() };
    if header.is_null() {
        0
    } else {
        // SAFETY: `header` is a live non-null `FSRTL_COMMON_FCB_HEADER` attached to `file`.
        unsafe { (*header).ValidDataLength }.cast_unsigned()
    }
}

/// `CcCopyWriteEx`'s work.
///
/// # Safety
/// As [`copy_read`], the buffer readable.
pub(crate) unsafe fn copy_write(
    file: *mut FILE_OBJECT,
    offset: u64,
    length: u32,
    wait: bool,
    buffer: *const u8,
) -> Result<bool, NTSTATUS> {
    // SAFETY: `file` is a live cached `FILE_OBJECT` from the caller.
    let scm = unsafe { cached(file, "CcCopyWriteEx") };
    // SAFETY: `file` is a live `FILE_OBJECT` from the caller.
    let flags = unsafe { (*file).Flags.load(core::sync::atomic::Ordering::Acquire) };
    // SAFETY: `file` is a live `FILE_OBJECT` from the caller.
    let vdl = unsafe { valid_data_length(file) };
    if !wait && flags & FO_WRITE_THROUGH != 0 {
        return Ok(false);
    }
    let vdl_off = nk_cache::FileOffset::new(vdl);
    // Preflight no-wait writes across the entire requested range before
    // modifying any cache byte so a cold partial page below valid data
    // length (or a busy VACB) returns `FALSE` without leaving earlier
    // pages modified.
    if !wait {
        let ready = each_view(scm, offset, u64::from(length), false, |v, at, part| {
            let slice_range = nk_cache::FileRange::from_len(nk_cache::FileOffset::new(at), part)
                .expect("validated view slice");
            for chunk in slice_range.page_chunks() {
                if !chunk.whole_page && chunk.page_start < vdl_off {
                    let va = v.va() + crate::rt::usize_from_u64(chunk.range.start().raw() - at);
                    if !cache::make_resident(
                        va,
                        crate::rt::usize_from_u64(chunk.range.len()),
                        Resident::NoIo,
                    )
                    .map_err(io_status)?
                    {
                        return Ok(false);
                    }
                }
            }
            Ok(true)
        })?;
        if !ready {
            return Ok(false);
        }
    }
    let copy_buf = if length == 0 {
        None
    } else {
        Some(CopyBuf::validate(buffer.addr(), length as usize).ok_or(STATUS_INVALID_USER_BUFFER)?)
    };
    let done = each_view(scm, offset, u64::from(length), wait, |v, at, part| {
        let slice_range = nk_cache::FileRange::from_len(nk_cache::FileOffset::new(at), part)
            .expect("validated view slice");
        for chunk in slice_range.page_chunks() {
            let p = chunk.range.start().raw();
            let len_u64 = chunk.range.len();
            let va = v.va() + crate::rt::usize_from_u64(p - at);
            let chunk_off = crate::rt::usize_from_u64(p - offset);
            let src = buffer.wrapping_add(chunk_off);
            if chunk.whole_page || chunk.page_start >= vdl_off {
                // Record dirty before mutating the page so a source-buffer
                // fault mid-copy never leaves modified bytes untracked, and
                // a bitmap allocation failure aborts before changing bytes.
                set_dirty_in_mask(scm, p, len_u64)?;
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "page chunk offset is strictly less than PAGE_SIZE (4096)"
                )]
                let page_off = (p - chunk.page_start.raw()) as u32;
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "page chunk length is at most PAGE_SIZE (4096)"
                )]
                let page_len = len_u64 as u32;
                // SAFETY: the view's page; the caller's bytes, whose
                // faults are an error.
                unsafe { cache::copy_to_cached_page(va, src, page_off, page_len) }.map_err(
                    |status| {
                        if status == STATUS_ACCESS_VIOLATION {
                            STATUS_INVALID_USER_BUFFER
                        } else {
                            io_status(status)
                        }
                    },
                )?;
            } else {
                let mode = if wait {
                    Resident::FaultIn
                } else {
                    Resident::NoIo
                };
                let len = crate::rt::usize_from_u64(len_u64);
                if !cache::make_resident(va, len, mode).map_err(io_status)? {
                    return Ok(false);
                }
                set_dirty_in_mask(scm, p, len_u64)?;
                match copy_buf {
                    Some(CopyBuf::User(full)) => {
                        let range = full
                            .subrange(chunk_off, len)
                            .ok_or(STATUS_INVALID_USER_BUFFER)?;
                        // SAFETY: cache view is resident; `range` is validated.
                        unsafe { user::copy_from_user_raw(va as *mut u8, range) }
                            .map_err(|_| STATUS_INVALID_USER_BUFFER)?;
                    }
                    Some(CopyBuf::Kernel) => {
                        // SAFETY: validated non-wrapping kernel-mode source buffer and resident cache view.
                        unsafe { core::ptr::copy_nonoverlapping(src, va as *mut u8, len) };
                    }
                    None => {}
                }
            }
        }
        Ok(true)
    })?;
    if done && flags & FO_WRITE_THROUGH != 0 {
        let written = flush_scm(scm, Some((offset, length)), None);
        if nt_error(written.Status) {
            return Err(io_status(written.Status));
        }
    }
    Ok(done)
}

/// What `CcCopyWriteEx` is entered as: the fourth argument is `Wait`,
/// then the buffer and the issuing thread.
///
/// # Safety
/// As [`nk_cc_copy_read_ex`], for `CcCopyWriteEx`.
#[unsafe(no_mangle)]
unsafe extern "C" fn nk_cc_copy_write_ex(
    file: *mut FILE_OBJECT,
    offset: *const i64,
    length: u32,
    context: *mut Context,
) -> u8 {
    // SAFETY: `context` is the live caller frame from `nk_with_caller_context`.
    let ctx = unsafe { &*context };
    let wait = (fourth_argument(ctx) & 0xff) != 0;
    // SAFETY: `CcCopyWriteEx` passes `Buffer` as the 5th argument on the caller stack.
    let buffer = unsafe { stack_argument(ctx, 4) as *const u8 };
    // SAFETY: `offset` is a readable `LARGE_INTEGER` pointer from `CcCopyWriteEx`.
    let off = unsafe { offset.read_unaligned() }.cast_unsigned();
    // SAFETY: `file` and `buffer` are live `CcCopyWriteEx` caller arguments.
    let r = unsafe { copy_write(file, off, length, wait, buffer) };
    // SAFETY: `context` is the live caller frame from `nk_with_caller_context`.
    u8::from(unsafe { or_raise(context, r) })
}

/// [`CcFastCopyRead`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccfastcopyread):
/// blocking 32-bit-offset cached read entered through `nk_entry_CcFastCopyRead`.
///
/// # Safety
/// Called as `CcFastCopyRead(file, file_offset, length, page_count, buffer, iosb)`
/// with `context` from `nk_with_caller_context`.
#[unsafe(no_mangle)]
unsafe extern "C" fn nk_cc_fast_copy_read(
    file: *mut FILE_OBJECT,
    file_offset: u32,
    length: u32,
    context: *mut Context,
) {
    // SAFETY: `context` is the live caller frame from `nk_with_caller_context`.
    let ctx = unsafe { &*context };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "ULONG page count ABI argument occupies the low 32 bits of the register"
    )]
    let _page_count = fourth_argument(ctx) as u32;
    // SAFETY: `CcFastCopyRead` passes `Buffer` as the 5th argument on the caller stack.
    let buffer = unsafe { stack_argument(ctx, 4) as *mut u8 };
    // SAFETY: `CcFastCopyRead` passes `IoStatus` as the 6th argument on the caller stack.
    let iosb = unsafe { stack_argument(ctx, 5) as *mut IO_STATUS_BLOCK };
    // SAFETY: `file` and `buffer` are live `CcFastCopyRead` caller arguments.
    let r = unsafe { copy_read(file, u64::from(file_offset), length, true, buffer) };
    // SAFETY: `context` is the live caller frame from `nk_with_caller_context`.
    let done = unsafe { or_raise(context, r) };
    if done && !iosb.is_null() {
        // SAFETY: `iosb` is a writable `IO_STATUS_BLOCK` pointer from `CcFastCopyRead`.
        unsafe {
            iosb.write_unaligned(IO_STATUS_BLOCK {
                Status: STATUS_SUCCESS,
                Information: length as usize,
            });
        }
    }
}

/// [`CcFastCopyWrite`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccfastcopywrite):
/// blocking 32-bit-offset cached write entered through `nk_entry_CcFastCopyWrite`.
///
/// # Safety
/// Called as `CcFastCopyWrite(file, file_offset, length, buffer)` with `context`
/// from `nk_with_caller_context`.
#[unsafe(no_mangle)]
unsafe extern "C" fn nk_cc_fast_copy_write(
    file: *mut FILE_OBJECT,
    file_offset: u32,
    length: u32,
    context: *mut Context,
) {
    // SAFETY: `context` is the live caller frame from `nk_with_caller_context`.
    let ctx = unsafe { &*context };
    let buffer = fourth_argument(ctx) as *const u8;
    // SAFETY: `file` and `buffer` are live `CcFastCopyWrite` caller arguments.
    let r = unsafe { copy_write(file, u64::from(file_offset), length, true, buffer) };
    // SAFETY: `context` is the live caller frame from `nk_with_caller_context`.
    let _ = unsafe { or_raise(context, r) };
}
