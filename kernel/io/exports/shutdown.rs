//! WDK driver DDI exports extracted from `kernel/io/shutdown.rs`.

#![allow(non_snake_case)]

use super::super::shutdown::*;
use nk_ntabi::io::DEVICE_OBJECT;
use nk_ntabi::status::*;

/// [`IoRegisterShutdownNotification`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioregistershutdownnotification).
///
/// # Safety
/// `device` is a live device object.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoRegisterShutdownNotification(
    device: *mut DEVICE_OBJECT,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { register(device, false) }
}

/// [`IoRegisterLastChanceShutdownNotification`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioregisterlastchanceshutdownnotification).
///
/// # Safety
/// `device` is a live device object.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoRegisterLastChanceShutdownNotification(
    device: *mut DEVICE_OBJECT,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { register(device, true) }
}

/// [`IoUnregisterShutdownNotification`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iounregistershutdownnotification):
/// take `device` out of both queues. Also done when the device is
/// deleted.
///
/// # Safety
/// `device` is a live device object.
#[allow(non_snake_case)]
#[deprecated(note = "NT export shim; interior code must call `io::shutdown::unregister`")]
pub(crate) unsafe extern "C" fn IoUnregisterShutdownNotification(device: *mut DEVICE_OBJECT) {
    // SAFETY: per the contract.
    let dev = unsafe { super::super::device::DevPtr::from_raw(device) };
    unregister(&dev);
}
