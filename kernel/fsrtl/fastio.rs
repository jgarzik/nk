//! The cached paths a file system's fast-I/O table points at:
//! `FsRtlCopyRead`, `FsRtlCopyWrite`, `FsRtlMdlReadDev`,
//! `FsRtlPrepareMdlWriteDev` and their completions.
//!
//! As the pinned kernel does them: FALSE (take the IRP path) when a
//! top-level IRP is set; the FCB header's main resource, shared, or
//! exclusive for a write that appends or passes the valid data length,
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

use crate::cache;
use crate::io::fs::{set_top_level_irp, top_level_irp};
use crate::kcore::seh;
use core::ffi::c_void;
use nk_ntabi::cc::*;
use nk_ntabi::ex::ERESOURCE;
use nk_ntabi::fsrtl::FSRTL_COMMON_FCB_HEADER;
use nk_ntabi::io::{FILE_OBJECT, IO_STATUS_BLOCK, MDL};
use nk_ntabi::status::*;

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
unsafe fn possible(file: *const FILE_OBJECT) -> bool {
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
unsafe fn read_path(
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
    match nk_fsrtl::fastio::check_read_request(start, length) {
        nk_fsrtl::fastio::ReadCheck::Zero => {
            // SAFETY: `iosb` is a caller-supplied writable `IO_STATUS_BLOCK`.
            unsafe {
                iosb.write(IO_STATUS_BLOCK {
                    Status: STATUS_SUCCESS,
                    Information: 0,
                })
            };
            return 1;
        }
        nk_fsrtl::fastio::ReadCheck::Invalid => {
            // SAFETY: `iosb` is a caller-supplied writable `IO_STATUS_BLOCK`.
            unsafe {
                iosb.write(IO_STATUS_BLOCK {
                    Status: STATUS_INVALID_PARAMETER,
                    Information: 0,
                })
            };
            return 0;
        }
        nk_fsrtl::fastio::ReadCheck::Ok => {}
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
        let Some(length) = nk_fsrtl::fastio::clamp_read(start, length, size) else {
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

/// [`FsRtlCopyRead`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlcopyread).
///
/// # Safety
/// As the fast-I/O read routine of a file system using the cache.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn FsRtlCopyRead(
    file: *mut FILE_OBJECT,
    offset: *const i64,
    length: u32,
    wait: u8,
    _lock_key: u32,
    buffer: *mut c_void,
    iosb: *mut IO_STATUS_BLOCK,
    _device: *mut nk_ntabi::io::DEVICE_OBJECT,
) -> u8 {
    let do_read = |at, len| {
        // SAFETY: `file` is a cached `FILE_OBJECT` and `buffer` is writable for `len` bytes.
        unsafe { cache::copy::copy_read(file, at, len, wait != 0, buffer.cast()) }
    };
    // SAFETY: `file`, `offset`, and `iosb` are live caller-supplied fast-I/O read arguments.
    unsafe { read_path(file, offset, length, wait != 0, iosb, do_read) }
}

/// [`FsRtlMdlRead`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlmdlread):
/// fast-I/O cached MDL read without an explicit device pointer.
///
/// # Safety
/// As [`FsRtlMdlReadDev`].
pub(crate) unsafe extern "C" fn FsRtlMdlRead(
    file: *mut FILE_OBJECT,
    offset: *const i64,
    length: u32,
    _lock_key: u32,
    chain: *mut *mut MDL,
    iosb: *mut IO_STATUS_BLOCK,
) -> u8 {
    let do_read = |at, len| {
        // SAFETY: `file` is a cached `FILE_OBJECT` and `chain` is a writable output MDL pointer.
        unsafe { cache::mdl::mdl_read(file, at, len, chain) }.map(|()| true)
    };
    // SAFETY: per the contract.
    unsafe { read_path(file, offset, length, true, iosb, do_read) }
}

/// [`FsRtlMdlReadComplete`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlmdlreadcomplete):
/// release an MDL chain returned by [`FsRtlMdlRead`].
///
/// # Safety
/// `chain` came from an MDL read of `file`.
pub(crate) unsafe extern "C" fn FsRtlMdlReadComplete(
    _file: *mut FILE_OBJECT,
    chain: *mut MDL,
) -> u8 {
    // SAFETY: per the contract.
    unsafe { cache::mdl::mdl_read_complete2(chain) };
    1
}

/// [`FsRtlMdlReadDev`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlmdlreaddev).
///
/// # Safety
/// As the fast-I/O MDL read routine of a file system using the cache;
/// `chain` writable.
pub(crate) unsafe extern "C" fn FsRtlMdlReadDev(
    file: *mut FILE_OBJECT,
    offset: *const i64,
    length: u32,
    _lock_key: u32,
    chain: *mut *mut MDL,
    iosb: *mut IO_STATUS_BLOCK,
    _device: *mut nk_ntabi::io::DEVICE_OBJECT,
) -> u8 {
    let do_read = |at, len| {
        // SAFETY: `file` is a cached `FILE_OBJECT` and `chain` is a writable output MDL pointer.
        unsafe { cache::mdl::mdl_read(file, at, len, chain) }.map(|()| true)
    };
    // SAFETY: `file`, `offset`, and `iosb` are live caller-supplied fast-I/O MDL read arguments.
    unsafe { read_path(file, offset, length, true, iosb, do_read) }
}

/// [`FsRtlMdlReadCompleteDev`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlmdlreadcompletedev):
/// let go of an MDL read's pages.
///
/// # Safety
/// `chain` came from an MDL read of `file`.
pub(crate) unsafe extern "C" fn FsRtlMdlReadCompleteDev(
    _file: *mut FILE_OBJECT,
    chain: *mut MDL,
    _device: *mut nk_ntabi::io::DEVICE_OBJECT,
) -> u8 {
    // SAFETY: per the contract.
    unsafe { cache::mdl::mdl_read_complete2(chain) };
    1
}

/// The write paths' common shape: `write` runs with the header's
/// resource held and the file size raised for it, once the request
/// passes the checks; it returns whether it did the write. On success
/// the valid data length and the cache map's file size follow the
/// write.
///
/// # Safety
/// As [`read_path`].
unsafe fn write_path(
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
    let Some(exclusive) = nk_fsrtl::fastio::write_needs_exclusive(requested, length, valid) else {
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
        let Some(end) = nk_fsrtl::fastio::write_end(start, length, valid, alloc_size, exclusive)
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

/// [`FsRtlCopyWrite`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlcopywrite).
///
/// # Safety
/// As the fast-I/O write routine of a file system using the cache.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe extern "C" fn FsRtlCopyWrite(
    file: *mut FILE_OBJECT,
    offset: *const i64,
    length: u32,
    wait: u8,
    _lock_key: u32,
    buffer: *mut c_void,
    iosb: *mut IO_STATUS_BLOCK,
    _device: *mut nk_ntabi::io::DEVICE_OBJECT,
) -> u8 {
    let do_write = |at, len| {
        // SAFETY: `file` is a cached `FILE_OBJECT` and `buffer` is readable for `len` bytes.
        unsafe { cache::copy::copy_write(file, at, len, wait != 0, buffer.cast_const().cast()) }
    };
    // SAFETY: `file`, `offset`, and `iosb` are live caller-supplied fast-I/O write arguments.
    unsafe { write_path(file, offset, length, wait != 0, iosb, do_write) }
}

/// [`FsRtlPrepareMdlWriteDev`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlpreparemdlwritedev).
///
/// # Safety
/// As the fast-I/O prepare-MDL-write routine of a file system using the
/// cache; `chain` writable.
pub(crate) unsafe extern "C" fn FsRtlPrepareMdlWriteDev(
    file: *mut FILE_OBJECT,
    offset: *const i64,
    length: u32,
    _lock_key: u32,
    chain: *mut *mut MDL,
    iosb: *mut IO_STATUS_BLOCK,
    _device: *mut nk_ntabi::io::DEVICE_OBJECT,
) -> u8 {
    let do_write = |at, len| {
        // SAFETY: `file` is a cached `FILE_OBJECT` and `chain` is a writable output MDL pointer.
        unsafe { cache::mdl::prepare_mdl_write(file, at, len, chain) }.map(|()| true)
    };
    // SAFETY: `file`, `offset`, and `iosb` are live caller-supplied fast-I/O write arguments.
    unsafe { write_path(file, offset, length, true, iosb, do_write) }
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

/// [`FsRtlMdlReadEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlmdlreadex):
/// fast-I/O MDL read returning `NTSTATUS` (trying fast I/O, returning
/// `STATUS_UNSUCCESSFUL` if the caller must fall back to an IRP).
///
/// # Safety
/// As [`FsRtlMdlRead`].
pub(crate) unsafe extern "C" fn FsRtlMdlReadEx(
    file: *mut FILE_OBJECT,
    offset: *const i64,
    length: u32,
    _lock_key: u32,
    chain: *mut *mut MDL,
    iosb: *mut IO_STATUS_BLOCK,
) -> nk_ntabi::status::NTSTATUS {
    if file.is_null() || offset.is_null() || chain.is_null() || iosb.is_null() {
        return nk_ntabi::status::STATUS_INVALID_PARAMETER;
    }
    let do_read = |at, len| {
        // SAFETY: `file` is a cached `FILE_OBJECT` and `chain` is a writable output MDL pointer.
        unsafe { cache::mdl::mdl_read(file, at, len, chain) }.map(|()| true)
    };
    // SAFETY: per caller contract.
    let ok = unsafe { read_path(file, offset, length, true, iosb, do_read) };
    if ok != 0 {
        // SAFETY: `read_path` populated `iosb`.
        unsafe { (*iosb).Status }
    } else {
        nk_ntabi::status::STATUS_UNSUCCESSFUL
    }
}

/// [`FsRtlPrepareMdlWriteEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-fsrtlpreparemdlwriteex):
/// fast-I/O prepare-MDL-write returning `NTSTATUS`.
///
/// # Safety
/// As [`FsRtlPrepareMdlWriteDev`].
pub(crate) unsafe extern "C" fn FsRtlPrepareMdlWriteEx(
    file: *mut FILE_OBJECT,
    offset: *const i64,
    length: u32,
    _lock_key: u32,
    chain: *mut *mut MDL,
    iosb: *mut IO_STATUS_BLOCK,
) -> nk_ntabi::status::NTSTATUS {
    if file.is_null() || offset.is_null() || chain.is_null() || iosb.is_null() {
        return nk_ntabi::status::STATUS_INVALID_PARAMETER;
    }
    let do_write = |at, len| {
        // SAFETY: `file` is a cached `FILE_OBJECT` and `chain` is a writable output MDL pointer.
        unsafe { cache::mdl::prepare_mdl_write(file, at, len, chain) }.map(|()| true)
    };
    // SAFETY: per caller contract.
    let ok = unsafe { write_path(file, offset, length, true, iosb, do_write) };
    if ok != 0 {
        // SAFETY: `write_path` populated `iosb`.
        unsafe { (*iosb).Status }
    } else {
        nk_ntabi::status::STATUS_UNSUCCESSFUL
    }
}

/// `FsRtlIncrementCcFastMdlReadWait`: fast MDL read wait counter (no-op; no
/// reader is exposed).
pub(crate) extern "C" fn FsRtlIncrementCcFastMdlReadWait() {}

/// `FsRtlIncrementCcFastReadNoWait`: fast read no-wait counter (no-op; no
/// reader is exposed).
pub(crate) extern "C" fn FsRtlIncrementCcFastReadNoWait() {}

/// `FsRtlIncrementCcFastReadNotPossible`: fast read not-possible counter
/// (no-op; no reader is exposed).
pub(crate) extern "C" fn FsRtlIncrementCcFastReadNotPossible() {}

/// `FsRtlIncrementCcFastReadResourceMiss`: fast read resource-miss counter
/// (no-op; no reader is exposed).
pub(crate) extern "C" fn FsRtlIncrementCcFastReadResourceMiss() {}

/// `FsRtlIncrementCcFastReadWait`: fast read wait counter (no-op; no reader
/// is exposed).
pub(crate) extern "C" fn FsRtlIncrementCcFastReadWait() {}
