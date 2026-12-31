//! WDK driver DDI exports extracted from `kernel/io/build.rs`.

#![allow(non_snake_case)]

use super::super::build::*;
use super::super::device::DevPtr;
use super::super::irp::DrvIrp;
use core::ffi::c_void;
use core::sync::atomic::{AtomicI32, Ordering};

/// [`IoBuildSynchronousFsdRequest`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iobuildsynchronousfsdrequest):
/// a request of `major` for `device`'s stack ([`fsd_request`]), which
/// the caller sends with `IoCallDriver` and waits for on `event`.
///
/// # Safety
/// As [`fsd_request`]; `event` is valid until the request completes.
pub(crate) unsafe extern "C" fn IoBuildSynchronousFsdRequest(
    major: u32,
    device: *mut DEVICE_OBJECT,
    buffer: *mut c_void,
    length: u32,
    starting_offset: *const i64,
    event: *mut KEVENT,
    status_block: *mut IO_STATUS_BLOCK,
) -> *mut IRP {
    // SAFETY: caller guarantees `device`, `buffer`, `starting_offset`, and `status_block` are valid.
    let request =
        unsafe { fsd_request(major, device, buffer, length, starting_offset, status_block) };
    // SAFETY: `request` is null or the freshly built `IRP` from `fsd_request`.
    if let Some(view) = unsafe { DrvIrp::try_from_driver(request) } {
        // SAFETY: caller guarantees `event` stays valid until the request completes.
        unsafe { view.set_user_event(event) };
    }
    request
}

/// [`IoBuildAsynchronousFsdRequest`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iobuildasynchronousfsdrequest):
/// [`IoBuildSynchronousFsdRequest`] with no event. A caller whose
/// completion routine keeps the request (`STATUS_MORE_PROCESSING_REQUIRED`)
/// frees it, unlocking and freeing its MDL first, as `partmgr.sys` does
/// after each sector it reads; one that lets it complete has final
/// completion free it.
///
/// # Safety
/// As [`fsd_request`].
pub(crate) unsafe extern "C" fn IoBuildAsynchronousFsdRequest(
    major: u32,
    device: *mut DEVICE_OBJECT,
    buffer: *mut c_void,
    length: u32,
    starting_offset: *const i64,
    status_block: *mut IO_STATUS_BLOCK,
) -> *mut IRP {
    // SAFETY: per the contract.
    unsafe { fsd_request(major, device, buffer, length, starting_offset, status_block) }
}

/// # Safety
/// `device` is a live device object; the buffers are kernel memory
/// valid for their lengths until the request completes, as are `event`
/// and `status_block`.
#[deprecated(
    note = "NT export shim; interior code must call `io::build::build_device_ioctl_request`"
)]
pub(crate) unsafe extern "C" fn IoBuildDeviceIoControlRequest(
    code: u32,
    device: *mut DEVICE_OBJECT,
    input: *mut c_void,
    input_len: u32,
    output: *mut c_void,
    output_len: u32,
    internal: u8,
    event: *mut KEVENT,
    status_block: *mut IO_STATUS_BLOCK,
) -> *mut IRP {
    // SAFETY: per the contract.
    let dev = unsafe { DevPtr::from_raw(device) };
    // SAFETY: per the contract.
    unsafe {
        build_device_ioctl_request(
            code,
            &dev,
            input,
            input_len,
            output,
            output_len,
            internal != 0,
            event,
            status_block,
        )
    }
}

/// [`IoSynchronousCallDriver`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iosynchronouscalldriver):
/// send `request` to `device` and wait until the drivers below are done
/// with it. The request comes back to the caller uncompleted, as from a
/// completion routine that answers `STATUS_MORE_PROCESSING_REQUIRED`:
/// it is the caller's to complete or free. Per WDK `IoForwardIrpSynchronously`
/// documentation, returns the status the request was completed with if it
/// was pended, and what the dispatch routine returned if not.
///
/// # Safety
/// As `IoCallDriver`; the caller has set no completion routine in the
/// next stack location, and is at an IRQL where it may wait.
pub(crate) unsafe extern "C" fn IoSynchronousCallDriver(
    device: *mut DEVICE_OBJECT,
    request: *mut IRP,
) -> NTSTATUS {
    // SAFETY: caller guarantees `device` is a live `DEVICE_OBJECT`.
    let dev = unsafe { DevPtr::from_raw(device) };
    // SAFETY: caller guarantees `request` is a live `IRP`.
    let req = unsafe { DrvIrp::from_driver(request) };
    synchronous_call(&dev, &req)
}

/// [`IoSetMasterIrpStatus`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iosetmasterirpstatus):
/// fold the status one part of a split request completed with into the
/// master request's (`nk_ntabi::io::master_irp_status`). Parts complete
/// on any processor: the status is replaced in one atomic step.
///
/// # Safety
/// `master` is a live IRP.
pub(crate) unsafe extern "C" fn IoSetMasterIrpStatus(master: *mut IRP, status: NTSTATUS) {
    // SAFETY: caller guarantees `master` is a live `IRP`.
    let master_view = unsafe { DrvIrp::from_driver(master) };
    // SAFETY: `master` is live and its status word is only ever written whole.
    let word = unsafe { AtomicI32::from_ptr(master_view.status_ptr()) };
    let mut current = word.load(Ordering::Acquire);
    while let Some(new) = master_irp_status(current, status) {
        match word.compare_exchange_weak(current, new, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return,
            Err(seen) => current = seen,
        }
    }
}
