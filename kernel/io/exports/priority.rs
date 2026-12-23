//! WDK driver DDI exports extracted from `kernel/io/priority.rs`.

#![allow(non_snake_case)]

use super::super::priority::*;
use core::sync::atomic::Ordering;
use nk_ntabi::io::DRIVER_OBJECT;
use nk_ntabi::status::{
    NTSTATUS, STATUS_ALREADY_REGISTERED, STATUS_INVALID_PARAMETER, STATUS_SUCCESS,
};

/// `IoRegisterPriorityCallback` (undocumented): register `routine` as
/// `driver`'s. A driver that has one already is
/// `STATUS_ALREADY_REGISTERED`; a ninth routine is
/// `STATUS_INVALID_PARAMETER`, as in Windows' own routine.
///
/// # Safety
/// `driver` is a live driver object.
pub(crate) unsafe extern "C" fn IoRegisterPriorityCallback(
    driver: *mut DRIVER_OBJECT,
    _routine: usize,
) -> NTSTATUS {
    let key = driver.addr();
    let mut table = REGISTERED.lock();
    // SAFETY: per the contract; `driver` is a live driver object.
    if unsafe { (*driver).Flags.load(Ordering::Acquire) } & DRVO_PRIORITY_CALLBACK != 0 {
        return STATUS_ALREADY_REGISTERED;
    }
    for slot in table.iter_mut() {
        if *slot == 0 {
            *slot = key;
            // SAFETY: per the contract.
            unsafe { super::super::driver::set_driver_flags(driver, DRVO_PRIORITY_CALLBACK) };
            return STATUS_SUCCESS;
        }
    }
    STATUS_INVALID_PARAMETER
}

/// `IoUnregisterPriorityCallback` (undocumented): take `driver`'s
/// routine back. Nothing, for a driver that has none.
///
/// # Safety
/// `driver` is a live driver object.
pub(crate) unsafe extern "C" fn IoUnregisterPriorityCallback(driver: *mut DRIVER_OBJECT) {
    let key = driver.addr();
    let mut table = REGISTERED.lock();
    // SAFETY: per the contract.
    if unsafe { (*driver).Flags.load(Ordering::Acquire) } & DRVO_PRIORITY_CALLBACK == 0 {
        return;
    }
    for slot in table.iter_mut() {
        if *slot == key {
            *slot = 0;
        }
    }
    // SAFETY: per the contract.
    unsafe { super::super::driver::clear_driver_flags(driver, DRVO_PRIORITY_CALLBACK) };
}

/// `IoBoostThreadIo`: temporarily boost I/O priority for `thread` (`fvevol.sys`).
/// Rejects non-zero `flags` with `STATUS_INVALID_PARAMETER`; remaining
/// parameters are unused while NK schedules all I/O uniformly.
#[allow(non_snake_case)]
pub(crate) extern "C" fn IoBoostThreadIo(
    _thread: *mut crate::kcore::thread::Thread,
    _reserved: u32,
    _boost: u8,
    flags: u32,
) -> NTSTATUS {
    if flags != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

/// `IoGetFsTrackOffsetState`: query storage filesystem track-offset state on
/// `irp` (`spaceport.sys`, `fvevol.sys`). Returns `STATUS_NOT_FOUND` when no
/// track-offset context is attached; output parameters are unused on absence.
#[allow(non_snake_case)]
pub(crate) extern "C" fn IoGetFsTrackOffsetState(
    _irp: *mut core::ffi::c_void,
    _state: *mut core::ffi::c_void,
    _length: *mut u32,
) -> NTSTATUS {
    nk_ntabi::status::STATUS_NOT_FOUND
}

/// `IoSetAdapterCryptoEngineExtension`: attach an inline hardware crypto engine
/// extension to a storage adapter (`fvevol.sys`). NK has no inline adapter
/// crypto hardware; `_device` and `_extension` are unused and the call returns
/// `STATUS_NOT_SUPPORTED`.
#[allow(non_snake_case)]
pub(crate) extern "C" fn IoSetAdapterCryptoEngineExtension(
    _device: *mut DRIVER_OBJECT,
    _extension: *mut core::ffi::c_void,
) -> NTSTATUS {
    nk_ntabi::status::STATUS_NOT_SUPPORTED
}

/// `IoClearAdapterCryptoEngineExtension`: detach an inline hardware crypto
/// engine extension (`fvevol.sys`). `_device` is unused while inline crypto
/// hardware is absent.
#[allow(non_snake_case)]
pub(crate) extern "C" fn IoClearAdapterCryptoEngineExtension(
    _device: *mut nk_ntabi::io::DEVICE_OBJECT,
) {
}

/// [`IoAllocateSfioStreamIdentifier`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioallocatesfiostreamidentifier):
/// allocate and associate a zeroed `length`-byte SFIO stream identifier block
/// keyed by `signature` inside `file_object`'s [`super::super::file::NkFileExt`].
///
/// # Safety
/// `file_object` is a live `FILE_OBJECT`; `status` is null or writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoAllocateSfioStreamIdentifier(
    file_object: *mut nk_ntabi::io::FILE_OBJECT,
    length: u32,
    signature: *mut core::ffi::c_void,
    status: *mut NTSTATUS,
) -> *mut core::ffi::c_void {
    let set_status = |st: NTSTATUS| {
        if !status.is_null() {
            // SAFETY: per caller contract.
            unsafe { status.write_unaligned(st) };
        }
    };
    if file_object.is_null() || length == 0 || signature.is_null() {
        set_status(STATUS_INVALID_PARAMETER);
        return core::ptr::null_mut();
    }
    // SAFETY: per caller contract, `file_object` is a live `FILE_OBJECT`.
    let Some(ext) = (unsafe { super::super::file::ext_raw(file_object) }) else {
        set_status(STATUS_INVALID_PARAMETER);
        return core::ptr::null_mut();
    };
    let sig = signature.addr();
    let existing = {
        let mut table = ext.sfio.lock();
        table
            .iter_mut()
            .find(|(s, _)| *s == sig)
            .map(|(_, block)| block.as_mut_ptr().cast())
    };
    if let Some(ptr) = existing {
        set_status(STATUS_SUCCESS);
        return ptr;
    }
    let Ok(mut block) = crate::memory::pool::PoolBlock::try_alloc_zeroed(length as usize, TAG_SFIO)
    else {
        set_status(nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES);
        return core::ptr::null_mut();
    };
    let raw = block.as_mut_ptr();
    let mut table = ext.sfio.lock();
    if let Some((_, existing_block)) = table.iter_mut().find(|(s, _)| *s == sig) {
        let ptr = existing_block.as_mut_ptr().cast();
        drop(table);
        drop(block);
        set_status(STATUS_SUCCESS);
        return ptr;
    }
    if table.try_reserve(1).is_err() {
        drop(table);
        drop(block);
        set_status(nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES);
        return core::ptr::null_mut();
    }
    table.push((sig, block));
    drop(table);
    set_status(STATUS_SUCCESS);
    raw.cast()
}

/// [`IoGetSfioStreamIdentifier`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetsfiostreamidentifier):
/// look up the SFIO stream identifier block for `(file_object, signature)`, or null.
///
/// # Safety
/// `file_object` must be null or a live `FILE_OBJECT` referenced by the caller.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoGetSfioStreamIdentifier(
    file_object: *mut nk_ntabi::io::FILE_OBJECT,
    signature: *mut core::ffi::c_void,
) -> *mut core::ffi::c_void {
    if file_object.is_null() || signature.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: per the contract.
    let Some(ext) = (unsafe { super::super::file::ext_raw(file_object) }) else {
        return core::ptr::null_mut();
    };
    let sig = signature.addr();
    let mut table = ext.sfio.lock();
    table
        .iter_mut()
        .find(|(s, _)| *s == sig)
        .map_or(core::ptr::null_mut(), |(_, block)| {
            block.as_mut_ptr().cast()
        })
}

/// [`IoFreeSfioStreamIdentifier`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iofreesfiostreamidentifier):
/// remove and free the SFIO stream identifier block for `(file_object, signature)`.
///
/// # Safety
/// `file_object` must be null or a live `FILE_OBJECT` referenced by the caller.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoFreeSfioStreamIdentifier(
    file_object: *mut nk_ntabi::io::FILE_OBJECT,
    signature: *mut core::ffi::c_void,
) -> NTSTATUS {
    if file_object.is_null() || signature.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let Some(ext) = (unsafe { super::super::file::ext_raw(file_object) }) else {
        return STATUS_INVALID_PARAMETER;
    };
    let sig = signature.addr();
    let removed = {
        let mut table = ext.sfio.lock();
        table
            .iter()
            .position(|(s, _)| *s == sig)
            .map(|i| table.swap_remove(i))
    };
    match removed {
        Some((_, block)) => {
            drop(block);
            STATUS_SUCCESS
        }
        None => nk_ntabi::status::STATUS_NOT_FOUND,
    }
}
