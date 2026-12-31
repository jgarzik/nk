//! The cached paths a file system's fast-I/O table points at:
//! `FsRtlCopyRead`, `FsRtlCopyWrite`, `FsRtlMdlReadDev`,
//! `FsRtlPrepareMdlWriteDev` and their completions.
//!
//! Per WDK `FsRtlCopyRead`/`FsRtlPrepareMdlWriteDev` semantics: return
//! `FALSE` (take the IRP path) when a top-level IRP is set; acquire the FCB
//! header's main resource, shared, or exclusive for a write that appends or
//! passes the valid data length,
//! inside a critical region; FALSE unless the file is cached and fast
//! I/O is possible; reads clamped to the file size; writes refused past
//! the allocation size or more than 8 KiB beyond the valid data length,
//! the gap below the write zeroed (`CcZeroData`), the file size raised
//! first (under the paging resource) and put back on failure, and the
//! cache map's file size raised on success. The top-level IRP is
//! `FSRTL_FAST_IO_TOP_LEVEL_IRP` around the cache manager's call; a
//! failure in it is FALSE.
//!
//! NK's difference: a file whose fast I/O is questionable takes the IRP
//! path at once; Windows asks the file system's `FastIoCheckIfPossible`
//! first, which takes eight arguments, more than NK's guarded call into
//! a driver passes. Either way the caller falls back to an IRP when told
//! FALSE.

pub(super) use crate::cache;
pub(super) use crate::io::fs::{set_top_level_irp, top_level_irp};
pub(super) use crate::kcore::seh;
use core::ffi::c_void;
pub(super) use nk_ntabi::cc::*;
pub(super) use nk_ntabi::ex::ERESOURCE;
pub(super) use nk_ntabi::fsrtl::FSRTL_COMMON_FCB_HEADER;
pub(super) use nk_ntabi::io::{FILE_OBJECT, IO_STATUS_BLOCK, MDL};
pub(super) use nk_ntabi::status::*;

/// `FSRTL_FAST_IO_TOP_LEVEL_IRP`.
const FAST_IO_TOP_LEVEL_IRP: usize = 4;
/// `IsFastIoPossible` values.
const FAST_IO_IS_NOT_POSSIBLE: u8 = 0;
const FAST_IO_IS_QUESTIONABLE: u8 = 2;
/// Larger writes never take the fast path (`CcCopyWriteWontFlush`).
const WONT_FLUSH_LIMIT: u32 = 0x100_0000;

/// The header of `file`.
///
/// # Safety
/// `file` is a live `FILE_OBJECT` of a file system.
unsafe fn header(file: *const FILE_OBJECT) -> *mut FSRTL_COMMON_FCB_HEADER {
    let slot = file
        .wrapping_byte_add(core::mem::offset_of!(FILE_OBJECT, FsContext))
        .cast::<*mut c_void>();
    // SAFETY: `file` is a live `FILE_OBJECT` whose `FsContext` points to its FCB header.
    unsafe { slot.read() }.cast()
}

/// Whether fast I/O may go ahead on `file` with its header's resource
/// held: cached, and fast I/O neither impossible nor questionable.
///
/// # Safety
/// `file` is a live `FILE_OBJECT` with a valid FCB header in `FsContext`.
pub(super) unsafe fn possible(file: *const FILE_OBJECT) -> bool {
    // SAFETY: `file` is a live `FILE_OBJECT` with a valid FCB header.
    let h = unsafe { header(file) };
    let fast_io_slot = h
        .wrapping_byte_add(core::mem::offset_of!(
            FSRTL_COMMON_FCB_HEADER,
            IsFastIoPossible
        ))
        .cast::<u8>();
    // SAFETY: `h` is the live `FSRTL_COMMON_FCB_HEADER` for `file`.
    let state = unsafe { fast_io_slot.read() };
    let pcm_slot = file
        .wrapping_byte_add(core::mem::offset_of!(FILE_OBJECT, PrivateCacheMap))
        .cast::<*mut c_void>();
    // SAFETY: `file` is a live `FILE_OBJECT`.
    let cached = !unsafe { pcm_slot.read() }.is_null();
    cached && state != FAST_IO_IS_NOT_POSSIBLE && state != FAST_IO_IS_QUESTIONABLE
}

/// Take `resource` shared or exclusive in a critical region; `None` (with the
/// critical region left) if it cannot be had without waiting.
///
/// The returned tuple drops [`ResourceGuard`] before [`CriticalRegionGuard`],
/// matching Windows' release-then-leave-critical-region ordering.
///
/// # Safety
/// `resource` is an initialised resource.
unsafe fn take(
    resource: *mut ERESOURCE,
    exclusive: bool,
    wait: bool,
) -> Option<(
    crate::executive::resource::ResourceGuard,
    crate::kcore::mutex::CriticalRegionGuard,
)> {
    let crit = crate::kcore::mutex::CriticalRegionGuard::enter();
    let shared = (!exclusive).then_some(crate::executive::resource::Shared::Plain);
    // SAFETY: `resource` is an initialized `ERESOURCE` and `crit` witnesses the critical region.
    let res = unsafe {
        crate::executive::resource::ResourceGuard::acquire(resource, wait, shared, &crit)
    }?;
    Some((res, crit))
}

/// Run `f` with the top-level IRP set to the fast-I/O value, restoring it even
/// on SEH unwind.
fn as_fast_io<R>(f: impl FnOnce() -> R) -> R {
    struct TopLevelIrpGuard;
    impl Drop for TopLevelIrpGuard {
        fn drop(&mut self) {
            set_top_level_irp(0);
        }
    }
    set_top_level_irp(FAST_IO_TOP_LEVEL_IRP);
    seh::drop_on_unwind(TopLevelIrpGuard, |_| f())
}

/// The read paths' common shape: `read` runs with the header's resource
/// shared once the request is clamped to the file size; it returns
/// whether it did the read.
///
/// # Safety
/// `file` is a file object of a file system with an FCB header;
/// `offset` readable; `iosb` writable.
pub(super) unsafe fn read_path(
    file: *mut FILE_OBJECT,
    offset: *const i64,
    length: u32,
    wait: bool,
    iosb: *mut IO_STATUS_BLOCK,
    read: impl FnOnce(u64, u32) -> Result<bool, NTSTATUS>,
) -> u8 {
    if !top_level_irp().is_null() {
        return 0;
    }
    // SAFETY: `offset` is a caller-supplied readable `i64` file offset.
    let start = unsafe { offset.read_unaligned() };
    match crate::lib::fsrtl::fastio::check_read_request(start, length) {
        crate::lib::fsrtl::fastio::ReadCheck::Zero => {
            // SAFETY: `iosb` is a caller-supplied writable `IO_STATUS_BLOCK`.
            unsafe {
                iosb.write(IO_STATUS_BLOCK {
                    Status: STATUS_SUCCESS,
                    Information: 0,
                })
            };
            return 1;
        }
        crate::lib::fsrtl::fastio::ReadCheck::Invalid => {
            // SAFETY: `iosb` is a caller-supplied writable `IO_STATUS_BLOCK`.
            unsafe {
                iosb.write(IO_STATUS_BLOCK {
                    Status: STATUS_INVALID_PARAMETER,
                    Information: 0,
                })
            };
            return 0;
        }
        crate::lib::fsrtl::fastio::ReadCheck::Ok => {}
    }
    // SAFETY: `file` is a live `FILE_OBJECT` with a valid FCB header.
    let h = unsafe { header(file) };
    // SAFETY: `h` is the live `FSRTL_COMMON_FCB_HEADER` for `file`.
    let resource = unsafe { (*h).Resource };
    // SAFETY: `resource` is the initialized main `ERESOURCE` of `h`.
    let Some(held) = (unsafe { take(resource, false, wait) }) else {
        return 0;
    };
    let done = seh::drop_on_unwind(held, |_| {
        // SAFETY: `file` is a live `FILE_OBJECT` with its FCB header resource held.
        if !unsafe { possible(file) } {
            return false;
        }
        // SAFETY: `h` is the live FCB header for `file`, locked by `held`.
        let size = unsafe { (*h).FileSize };
        let Some(length) = crate::lib::fsrtl::fastio::clamp_read(start, length, size) else {
            // SAFETY: `iosb` is a caller-supplied writable `IO_STATUS_BLOCK`.
            unsafe {
                iosb.write(IO_STATUS_BLOCK {
                    Status: STATUS_END_OF_FILE,
                    Information: 0,
                })
            };
            return true;
        };
        let Ok(start_u64) = u64::try_from(start) else {
            return false;
        };
        match as_fast_io(|| read(start_u64, length)) {
            Ok(true) => {
                // SAFETY: `iosb` is a caller-supplied writable `IO_STATUS_BLOCK`.
                unsafe {
                    iosb.write(IO_STATUS_BLOCK {
                        Status: STATUS_SUCCESS,
                        Information: length as usize,
                    })
                };
                // SAFETY: `file` is a live `FILE_OBJECT`.
                unsafe { crate::io::file::set_file_flags(file, FO_FILE_FAST_IO_READ) };
                // SAFETY: `file` is a live `FILE_OBJECT` whose `CurrentByteOffset` is updated on read.
                unsafe { (*file).CurrentByteOffset = start + i64::from(length) };
                true
            }
            Ok(false) | Err(_) => false,
        }
    });
    u8::from(done)
}

/// The write paths' common shape: `write` runs with the header's
/// resource held and the file size raised for it, once the request
/// passes the checks; it returns whether it did the write. On success
/// the valid data length and the cache map's file size follow the
/// write.
///
/// # Safety
/// As [`read_path`].
pub(super) unsafe fn write_path(
    file: *mut FILE_OBJECT,
    offset: *const i64,
    length: u32,
    wait: bool,
    iosb: *mut IO_STATUS_BLOCK,
    write: impl FnOnce(u64, u32) -> Result<bool, NTSTATUS>,
) -> u8 {
    if !top_level_irp().is_null() {
        return 0;
    }
    let can_write = cache::throttle::can_i_write(length, wait, false);
    let flags_slot = file
        .wrapping_byte_add(core::mem::offset_of!(FILE_OBJECT, Flags))
        .cast::<core::sync::atomic::AtomicU32>();
    // SAFETY: `file` is a live `FILE_OBJECT` whose `Flags` is an aligned `AtomicU32`.
    let file_flags = unsafe { &*flags_slot }.load(core::sync::atomic::Ordering::Acquire);
    if !can_write || file_flags & FO_WRITE_THROUGH != 0 || length >= WONT_FLUSH_LIMIT {
        return 0;
    }
    if length == 0 {
        // SAFETY: `iosb` is a caller-supplied writable `IO_STATUS_BLOCK`.
        unsafe {
            iosb.write(IO_STATUS_BLOCK {
                Status: STATUS_SUCCESS,
                Information: 0,
            })
        };
        return 1;
    }
    // SAFETY: `file` is a live `FILE_OBJECT` with a valid FCB header.
    let h = unsafe { header(file) };
    // SAFETY: `h` is the live `FSRTL_COMMON_FCB_HEADER` for `file`.
    let resource = unsafe { (*h).Resource };
    // SAFETY: `h` is the live `FSRTL_COMMON_FCB_HEADER` for `file`.
    let paging = unsafe { (*h).PagingIoResource };
    // SAFETY: `offset` is a caller-supplied readable `i64` file offset.
    let requested = unsafe { offset.read_unaligned() };
    let append = requested == -1;
    // SAFETY: `h` is the live `FSRTL_COMMON_FCB_HEADER` for `file`.
    let valid = unsafe { (*h).ValidDataLength };
    let Some(exclusive) =
        crate::lib::fsrtl::fastio::write_needs_exclusive(requested, length, valid)
    else {
        return 0;
    };
    // SAFETY: `resource` is the initialized main `ERESOURCE` of `h`.
    let Some(held) = (unsafe { take(resource, exclusive, wait) }) else {
        return 0;
    };
    let h_base = h.cast::<u8>();
    let file_size_ptr = h_base
        .wrapping_add(core::mem::offset_of!(FSRTL_COMMON_FCB_HEADER, FileSize))
        .cast::<i64>();
    let vdl_ptr = h_base
        .wrapping_add(core::mem::offset_of!(
            FSRTL_COMMON_FCB_HEADER,
            ValidDataLength
        ))
        .cast::<i64>();
    let done = seh::drop_on_unwind(held, |(_res, crit)| {
        // SAFETY: `file` is a live `FILE_OBJECT` with its FCB header resource held.
        if !unsafe { possible(file) } {
            return false;
        }
        // SAFETY: `h` is the live FCB header for `file`, locked by `held`.
        let size = unsafe { (*h).FileSize };
        // SAFETY: `h` is the live FCB header for `file`, locked by `held`.
        let valid = unsafe { (*h).ValidDataLength };
        // SAFETY: `h` is the live FCB header for `file`, locked by `held`.
        let alloc_size = unsafe { (*h).AllocationSize };
        let start = if append { size } else { requested };
        let Some(end) =
            crate::lib::fsrtl::fastio::write_end(start, length, valid, alloc_size, exclusive)
        else {
            return false;
        };
        let grows = end > size;
        let set = |field: *mut i64, value: i64| {
            let _pg = (!paging.is_null()).then(|| {
                // SAFETY: `paging` is the live `PagingIoResource` of `h`.
                unsafe {
                    crate::executive::resource::ResourceGuard::acquire(paging, true, None, crit)
                }
            });
            // SAFETY: `field` points to a size field inside `h`, protected by `held` and `_pg`.
            unsafe { field.write(value) };
        };
        struct FileSizeGuard<'a> {
            field: *mut i64,
            paging: *mut ERESOURCE,
            crit: &'a crate::kcore::mutex::CriticalRegionGuard,
            restore: core::cell::Cell<Option<i64>>,
        }
        impl Drop for FileSizeGuard<'_> {
            fn drop(&mut self) {
                if let Some(old_size) = self.restore.take() {
                    let _pg = (!self.paging.is_null()).then(|| {
                        // SAFETY: `self.paging` is the live `PagingIoResource` under `held`.
                        unsafe {
                            crate::executive::resource::ResourceGuard::acquire(
                                self.paging,
                                true,
                                None,
                                self.crit,
                            )
                        }
                    });
                    // SAFETY: `self.field` points to `FileSize` in the live FCB header under `held`.
                    unsafe { self.field.write(old_size) };
                }
            }
        }
        if grows {
            set(file_size_ptr, end);
        }
        let Ok(start_u64) = u64::try_from(start) else {
            return false;
        };
        let r = seh::drop_on_unwind(
            FileSizeGuard {
                field: file_size_ptr,
                paging,
                crit,
                restore: core::cell::Cell::new(grows.then_some(size)),
            },
            |fs_guard| {
                let r = as_fast_io(|| {
                    if start > valid {
                        let Ok(from_u64) = u64::try_from(valid) else {
                            return Ok(false);
                        };
                        // SAFETY: `file` is a cached `FILE_OBJECT` locked by `held`.
                        let zeroed =
                            unsafe { cache::size::zero_data(file, from_u64, start_u64, wait) }?;
                        if !zeroed {
                            return Ok(false);
                        }
                    }
                    write(start_u64, length)
                });
                if matches!(r, Ok(true)) {
                    fs_guard.restore.set(None);
                }
                r
            },
        );
        if !matches!(r, Ok(true)) {
            return false;
        }
        if end > valid {
            set(vdl_ptr, end);
        }
        // SAFETY: `file` is a live `FILE_OBJECT`.
        unsafe { crate::io::file::set_file_flags(file, FO_FILE_MODIFIED) };
        if grows {
            // SAFETY: `file` is a live `FILE_OBJECT`.
            let scm_ptr = unsafe { cache::scm_of(file) };
            // SAFETY: `scm_ptr` is null or points to the live `SharedCacheMap` of `file`.
            if let Some(scm) = unsafe { scm_ptr.as_ref() } {
                let mut m = cache::MASTER.lock();
                scm.file_size.set_release(&mut m, end);
            }
            // SAFETY: `file` is a live `FILE_OBJECT`.
            unsafe { crate::io::file::set_file_flags(file, FO_FILE_SIZE_CHANGED) };
        }
        // SAFETY: `file` is a live `FILE_OBJECT` whose `CurrentByteOffset` is updated on write.
        unsafe { (*file).CurrentByteOffset = end };
        // SAFETY: `iosb` is a caller-supplied writable `IO_STATUS_BLOCK`.
        unsafe {
            iosb.write(IO_STATUS_BLOCK {
                Status: STATUS_SUCCESS,
                Information: length as usize,
            })
        };
        true
    });
    u8::from(done)
}

/// What `FsRtlMdlWriteCompleteDev` is entered as: the MDL write is
/// over (`CcMdlWriteComplete2`); a write-through failure is raised.
///
/// # Safety
/// `chain` came from a prepared MDL write of `file` at `offset`; with
/// `context` from `nk_with_caller_context`.
#[unsafe(no_mangle)]
unsafe extern "C" fn nk_fsrtl_mdl_write_complete_dev(
    file: *mut FILE_OBJECT,
    offset: *const i64,
    chain: *mut MDL,
    context: *mut crate::arch::seh::Context,
) -> u8 {
    // SAFETY: `offset` is a caller-supplied readable `i64` file offset.
    let byte_offset = unsafe { offset.read_unaligned() }.cast_unsigned();
    // SAFETY: `chain` came from a prepared MDL write of `file` at `byte_offset`.
    let r = unsafe { cache::mdl::mdl_write_complete2(file, byte_offset, chain) };
    // SAFETY: `context` was captured by `nk_with_caller_context` for SEH raising.
    unsafe { cache::or_raise(context, r) };
    1
}
