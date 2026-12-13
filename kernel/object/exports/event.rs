//! WDK driver DDI exports extracted from `kernel/object/event.rs`.

#![allow(non_snake_case)]

use super::super::event::*;
use alloc::vec::Vec;
use nk_ntabi::ob::Handle;

/// [`IoCreateNotificationEvent`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iocreatenotificationevent):
/// open or create a named notification `KEVENT` in the object namespace, writing
/// its kernel handle to `*event_handle` and returning the `KEVENT` body pointer.
///
/// # Safety
/// `event_name` is null (unnamed event) or points to a readable `UNICODE_STRING`;
/// `event_handle` is writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoCreateNotificationEvent(
    event_name: *const nk_ntabi::io::UNICODE_STRING,
    event_handle: *mut Handle,
) -> *mut nk_ntabi::ke::KEVENT {
    if event_handle.is_null() {
        return core::ptr::null_mut();
    }
    let name = if event_name.is_null() {
        Vec::new()
    } else {
        // SAFETY: per caller contract, `event_name` is a readable kernel `UNICODE_STRING`.
        let Ok(name) = (unsafe {
            crate::syscall::capture::ddi::capture_unicode_string(
                event_name,
                crate::syscall::capture::PreviousMode::Kernel,
            )
        }) else {
            return core::ptr::null_mut();
        };
        name
    };
    let Some((h, ptr)) = create_io_event(&name, 0) else {
        return core::ptr::null_mut();
    };
    // SAFETY: per caller contract, `event_handle` is a writable kernel pointer.
    unsafe { event_handle.write_unaligned(h) };
    ptr
}

/// [`IoCreateSynchronizationEvent`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iocreatesynchronizationevent):
/// open or create a named synchronization `KEVENT` (initially signaled),
/// writing its kernel handle to `*event_handle` and returning the `KEVENT`.
///
/// # Safety
/// `event_name` is null or a readable `UNICODE_STRING`; `event_handle` is writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn IoCreateSynchronizationEvent(
    event_name: *const nk_ntabi::io::UNICODE_STRING,
    event_handle: *mut Handle,
) -> *mut nk_ntabi::ke::KEVENT {
    if event_handle.is_null() {
        return core::ptr::null_mut();
    }
    let name = if event_name.is_null() {
        Vec::new()
    } else {
        // SAFETY: per caller contract, `event_name` is a readable kernel `UNICODE_STRING`.
        let Ok(name) = (unsafe {
            crate::syscall::capture::ddi::capture_unicode_string(
                event_name,
                crate::syscall::capture::PreviousMode::Kernel,
            )
        }) else {
            return core::ptr::null_mut();
        };
        name
    };
    let Some((h, ptr)) = create_io_event(&name, 1) else {
        return core::ptr::null_mut();
    };
    // SAFETY: per caller contract, `event_handle` is a writable kernel pointer.
    unsafe { event_handle.write_unaligned(h) };
    ptr
}
