//! I/O priority boosts: a storage class driver registers a routine to
//! be told when a thread's I/O priority is raised, so that it can
//! raise the requests it holds for that thread.
//!
//! NK never raises a thread's I/O priority, so a registered routine is
//! never called. The registration itself is real and behaves as
//! Windows': eight routines system-wide, one per driver.

#![allow(non_snake_case)]

use core::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};
use nk_ntabi::io::DRIVER_OBJECT;
use nk_ntabi::status::{NTSTATUS, STATUS_INVALID_PARAMETER, STATUS_SUCCESS};

/// `STATUS_ALREADY_REGISTERED`.
const STATUS_ALREADY_REGISTERED: NTSTATUS = 0xC000_0718u32 as NTSTATUS;

/// The driver-object flag Windows sets on a driver that has a routine
/// registered.
const DRVO_PRIORITY_CALLBACK: u32 = 0x200;

/// How many routines there can be, as on Windows.
const ROUTINES: usize = 8;

/// A registered routine: its driver, null for a free place, and the
/// routine.
struct Routine {
    driver: AtomicPtr<DRIVER_OBJECT>,
    routine: AtomicUsize,
}

static REGISTERED: [Routine; ROUTINES] = [const {
    Routine {
        driver: AtomicPtr::new(core::ptr::null_mut()),
        routine: AtomicUsize::new(0),
    }
}; ROUTINES];

/// `IoRegisterPriorityCallback` (undocumented): register `routine` as
/// `driver`'s. A driver that has one already is
/// `STATUS_ALREADY_REGISTERED`; a ninth routine is
/// `STATUS_INVALID_PARAMETER`, as in Windows' own routine.
///
/// # Safety
/// `driver` is a live driver object.
pub unsafe extern "C" fn IoRegisterPriorityCallback(
    driver: *mut DRIVER_OBJECT,
    routine: usize,
) -> NTSTATUS {
    // SAFETY: per the contract; a driver registers from its own entry
    // point or unload path, one at a time.
    unsafe {
        if (*driver).Flags & DRVO_PRIORITY_CALLBACK != 0 {
            return STATUS_ALREADY_REGISTERED;
        }
        for place in &REGISTERED {
            let free = core::ptr::null_mut();
            if place
                .driver
                .compare_exchange(free, driver, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                place.routine.store(routine, Ordering::Release);
                super::driver::set_driver_flags(driver, DRVO_PRIORITY_CALLBACK);
                return STATUS_SUCCESS;
            }
        }
    }
    STATUS_INVALID_PARAMETER
}

/// `IoUnregisterPriorityCallback` (undocumented): take `driver`'s
/// routine back. Nothing, for a driver that has none.
///
/// # Safety
/// `driver` is a live driver object.
pub unsafe extern "C" fn IoUnregisterPriorityCallback(driver: *mut DRIVER_OBJECT) {
    // SAFETY: per the contract.
    unsafe {
        if (*driver).Flags & DRVO_PRIORITY_CALLBACK == 0 {
            return;
        }
        for place in &REGISTERED {
            if place.driver.load(Ordering::Acquire) == driver {
                place.routine.store(0, Ordering::Release);
                place.driver.store(core::ptr::null_mut(), Ordering::Release);
            }
        }
        super::driver::clear_driver_flags(driver, DRVO_PRIORITY_CALLBACK);
    }
}

/// `IoBoostThreadIo`: temporarily boost I/O priority for `thread` (`fvevol.sys`).
/// Parameters are unused while NK schedules all I/O uniformly.
#[allow(non_snake_case)]
pub extern "C" fn IoBoostThreadIo(
    _thread: *mut crate::ke::thread::Thread,
    _flags: u32,
) -> NTSTATUS {
    STATUS_SUCCESS
}

/// `IoGetFsTrackOffsetState`: query storage filesystem track-offset state on
/// `irp` (`spaceport.sys`, `fvevol.sys`). Returns `STATUS_NOT_FOUND` when no
/// track-offset context is attached; output parameters are unused on absence.
#[allow(non_snake_case)]
pub extern "C" fn IoGetFsTrackOffsetState(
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
pub extern "C" fn IoSetAdapterCryptoEngineExtension(
    _device: *mut DRIVER_OBJECT,
    _extension: *mut core::ffi::c_void,
) -> NTSTATUS {
    nk_ntabi::status::STATUS_NOT_SUPPORTED
}

/// `IoClearAdapterCryptoEngineExtension`: detach an inline hardware crypto
/// engine extension (`fvevol.sys`). `_device` is unused while inline crypto
/// hardware is absent.
#[allow(non_snake_case)]
pub extern "C" fn IoClearAdapterCryptoEngineExtension(_device: *mut nk_ntabi::io::DEVICE_OBJECT) {}

/// Pool tag for SFIO stream identifiers (`IoAllocateSfioStreamIdentifier`).
const TAG_SFIO: u32 = u32::from_le_bytes(*b"SfIo");

/// [`IoAllocateSfioStreamIdentifier`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioallocatesfiostreamidentifier):
/// allocate and associate a zeroed `length`-byte SFIO stream identifier block
/// keyed by `signature` inside `file_object`'s [`super::file::NkFileExt`].
///
/// # Safety
/// `file_object` is a live `FILE_OBJECT`; `status` is null or writable.
#[allow(non_snake_case)]
pub unsafe extern "C" fn IoAllocateSfioStreamIdentifier(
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
    let Some(ext) = (unsafe { super::file::ext_raw(file_object) }) else {
        set_status(STATUS_INVALID_PARAMETER);
        return core::ptr::null_mut();
    };
    let sig = signature.addr();
    let existing = {
        let table = ext.sfio.lock();
        table
            .iter()
            .find(|&&(s, _)| s == sig)
            .map(|&(_, data)| data)
    };
    if let Some(data) = existing {
        set_status(STATUS_SUCCESS);
        return core::ptr::with_exposed_provenance_mut(data);
    }
    let raw = crate::mm::pool::alloc_zeroed(length as usize, TAG_SFIO);
    if raw.is_null() {
        set_status(nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES);
        return core::ptr::null_mut();
    }
    let addr = raw.expose_provenance();
    let mut table = ext.sfio.lock();
    if let Some(&(_, data)) = table.iter().find(|&&(s, _)| s == sig) {
        let ptr = core::ptr::with_exposed_provenance_mut(data);
        drop(table);
        // SAFETY: pool block is uniquely owned and no longer referenced.
        let _ = unsafe { crate::mm::pool::free(raw) };
        set_status(STATUS_SUCCESS);
        return ptr;
    }
    if table.try_reserve(1).is_err() {
        drop(table);
        // SAFETY: pool block is uniquely owned and no longer referenced.
        let _ = unsafe { crate::mm::pool::free(raw) };
        set_status(nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES);
        return core::ptr::null_mut();
    }
    table.push((sig, addr));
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
pub unsafe extern "C" fn IoGetSfioStreamIdentifier(
    file_object: *mut nk_ntabi::io::FILE_OBJECT,
    signature: *mut core::ffi::c_void,
) -> *mut core::ffi::c_void {
    if file_object.is_null() || signature.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: per the contract.
    let Some(ext) = (unsafe { super::file::ext_raw(file_object) }) else {
        return core::ptr::null_mut();
    };
    let sig = signature.addr();
    let table = ext.sfio.lock();
    table
        .iter()
        .find(|&&(s, _)| s == sig)
        .map_or(core::ptr::null_mut(), |&(_, data)| {
            core::ptr::with_exposed_provenance_mut(data)
        })
}

/// [`IoFreeSfioStreamIdentifier`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iofreesfiostreamidentifier):
/// remove and free the SFIO stream identifier block for `(file_object, signature)`.
///
/// # Safety
/// `file_object` must be null or a live `FILE_OBJECT` referenced by the caller.
#[allow(non_snake_case)]
pub unsafe extern "C" fn IoFreeSfioStreamIdentifier(
    file_object: *mut nk_ntabi::io::FILE_OBJECT,
    signature: *mut core::ffi::c_void,
) -> NTSTATUS {
    if file_object.is_null() || signature.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let Some(ext) = (unsafe { super::file::ext_raw(file_object) }) else {
        return STATUS_INVALID_PARAMETER;
    };
    let sig = signature.addr();
    let removed = {
        let mut table = ext.sfio.lock();
        table
            .iter()
            .position(|&(s, _)| s == sig)
            .map(|i| table.swap_remove(i))
    };
    match removed {
        Some((_, data)) => {
            // SAFETY: pool block is uniquely owned and no longer referenced.
            let _ = unsafe { crate::mm::pool::free(core::ptr::with_exposed_provenance_mut(data)) };
            STATUS_SUCCESS
        }
        None => nk_ntabi::status::STATUS_NOT_FOUND,
    }
}

#[cfg(feature = "selftest")]
/// For the self-tests, with a driver object of the test's own.
///
/// # Safety
/// `driver` is a live driver object nothing else is registering.
pub unsafe fn test(driver: *mut DRIVER_OBJECT) -> Result<(), &'static str> {
    // SAFETY: per the contract.
    unsafe {
        if IoRegisterPriorityCallback(driver, test as *const () as usize) != STATUS_SUCCESS
            || (*driver).Flags & DRVO_PRIORITY_CALLBACK == 0
        {
            return Err("a driver's routine was not registered");
        }
        if IoRegisterPriorityCallback(driver, test as *const () as usize)
            != STATUS_ALREADY_REGISTERED
        {
            return Err("a driver's second routine was not refused");
        }
        IoUnregisterPriorityCallback(driver);
        if (*driver).Flags & DRVO_PRIORITY_CALLBACK != 0
            || REGISTERED
                .iter()
                .any(|place| place.driver.load(Ordering::Acquire) == driver)
        {
            return Err("a driver's routine was not taken back");
        }
        // Taking back what is not registered does nothing.
        IoUnregisterPriorityCallback(driver);
    }
    Ok(())
}
