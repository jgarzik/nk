//! WDK driver DDI exports extracted from `kernel/fsrtl/fastio.rs`.

#![allow(non_snake_case)]

use super::super::fastio::*;
use crate::cache;
use core::ffi::c_void;
use nk_ntabi::io::{FILE_OBJECT, IO_STATUS_BLOCK, MDL};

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
