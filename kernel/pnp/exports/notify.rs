//! WDK driver DDI exports extracted from `kernel/pnp/notify.rs`.

#![allow(non_snake_case)]

use super::super::notify::*;
use crate::lib::pnp::notify::{Spec, Unregistered};
use crate::object::object;
use core::ffi::c_void;
use nk_ntabi::io::DRIVER_OBJECT;
use nk_ntabi::ke::KEVENT;
use nk_ntabi::pnp::*;
use nk_ntabi::status::*;

/// [`IoRegisterPlugPlayNotification`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioregisterplugplaynotification):
/// have `callback` called with `context` for events of `category`. The
/// registration holds a reference to `driver` until it is taken back.
///
/// For interface changes, `data` is the class's GUID, and with
/// `PNPNOTIFY_DEVICE_INTERFACE_INCLUDE_EXISTING_INTERFACES` the
/// callback is called, before this returns, for each interface of the
/// class that is enabled now. Target-device registrations receive custom
/// events (`IoReportTargetDeviceChangeAsynchronous`) and removal
/// notifications (`GUID_TARGET_DEVICE_REMOVE_COMPLETE`); hardware-profile
/// registrations are kept and never called.
///
/// # Safety
/// `driver` is a live driver object; `callback` is a notification
/// callback of that driver; for interface changes `data` points to a
/// GUID; `handle` is writable.
pub(crate) unsafe extern "C" fn IoRegisterPlugPlayNotification(
    category: u32,
    flags: u32,
    data: *const c_void,
    driver: *mut DRIVER_OBJECT,
    callback: usize,
    context: usize,
    handle: *mut *mut c_void,
) -> NTSTATUS {
    crate::kcore::irql::expect_passive("IoRegisterPlugPlayNotification");
    let class = match category {
        EVENT_CATEGORY_DEVICE_INTERFACE_CHANGE => {
            if data.is_null() {
                return STATUS_INVALID_PARAMETER;
            }
            // SAFETY: per the contract.
            unsafe { data.cast::<[u8; 16]>().read_unaligned() }
        }
        EVENT_CATEGORY_HARDWARE_PROFILE_CHANGE | EVENT_CATEGORY_TARGET_DEVICE_CHANGE => [0; 16],
        _ => return STATUS_INVALID_DEVICE_REQUEST,
    };
    if driver.is_null() || callback == 0 || handle.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // A device's changes are those of the device the file's stack says
    // it is (`TargetDeviceRelation`), as Windows asks.
    let (target_ref, file) = if category == EVENT_CATEGORY_TARGET_DEVICE_CHANGE {
        // SAFETY: per the contract, `data` is an open file object.
        match unsafe { related_target(data.cast_mut().cast()) } {
            Ok(target) => (Some(target), data as usize),
            Err(status) => return status,
        }
    } else {
        (None, 0)
    };
    // Reference `driver` BEFORE publishing the entry into `REGISTRATIONS`
    // so a concurrent callback/unregistration can never dereference `driver`
    // before the registration's reference is taken.
    // SAFETY: per the contract, `driver` is a live `DRIVER_OBJECT`.
    let driver_ref = unsafe { object::ObRef::<DRIVER_OBJECT>::new_typed(driver) };
    let spec = Spec {
        category,
        class,
        target: target_ref.as_ref().map_or(0, |t| t.as_ptr().addr()),
        file,
        driver: driver_ref.as_ptr().addr(),
        callback,
        context,
    };
    let Some(id) = REGISTRATIONS.lock().register(spec) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let _ = driver_ref.into_typed_raw();
    if let Some(t) = target_ref {
        let _ = t.into_raw();
    }
    // SAFETY: per the contract: caller's place for the opaque handle value.
    unsafe {
        handle
            .cast::<usize>()
            .write_unaligned(crate::rt::usize_from_u64(id));
    }
    if category == EVENT_CATEGORY_DEVICE_INTERFACE_CHANGE
        && flags & PNPNOTIFY_DEVICE_INTERFACE_INCLUDE_EXISTING_INTERFACES != 0
    {
        for link in super::super::interface::enabled_of(&class) {
            tell(&[id], &class, &link, true);
        }
    }
    STATUS_SUCCESS
}

/// [`IoUnregisterPlugPlayNotificationEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iounregisterplugplaynotificationex):
/// take a registration back. No callback begins after this is called;
/// one in progress on another thread is waited for via a kernel event.
/// Called from inside the registration's own callback, it does not wait for
/// itself.
///
/// # Safety
/// `handle` came from `IoRegisterPlugPlayNotification` and has not
/// been taken back.
pub(crate) unsafe extern "C" fn IoUnregisterPlugPlayNotificationEx(
    handle: *mut c_void,
) -> NTSTATUS {
    let id = handle.addr() as u64;
    let me = crate::kcore::pcr::current_thread() as usize;
    // Pre-allocate the notification event outside `REGISTRATIONS` (a spinlock
    // at DISPATCH) only when we can wait at `PASSIVE_LEVEL`. Keep `waiter_ev`
    // in an outer binding so it drops strictly after `REGISTRATIONS` unlocks.
    let mut waiter_ev = (crate::kcore::irql::current() == crate::kcore::irql::PASSIVE_LEVEL)
        .then(crate::object::create_notification_event_ref)
        .flatten();
    let mut parked_ev: Option<object::ObRef<KEVENT>> = None;
    let outcome = {
        let mut registrations = REGISTRATIONS.lock();
        registrations.unregister(id, me, || {
            let ev = waiter_ev.take()?;
            parked_ev = Some(ev.clone());
            Some(ev)
        })
    };
    drop(waiter_ev);
    let release = match outcome {
        Unregistered::Invalid => return STATUS_INVALID_PARAMETER,
        Unregistered::WhenItReturns => None,
        Unregistered::Gone(refs) => Some(refs),
        Unregistered::Wait => {
            crate::kcore::irql::expect_passive("IoUnregisterPlugPlayNotificationEx");
            if let Some(ev) = parked_ev {
                crate::object::event::wait_event_ref(&ev);
            }
            None
        }
        Unregistered::WaitFallback => {
            crate::kcore::irql::expect_passive("IoUnregisterPlugPlayNotificationEx");
            loop {
                if let Some(refs) = REGISTRATIONS.lock().try_finalize_fallback(id) {
                    break Some(refs);
                }
                // SAFETY: relative fallback delay if event allocation failed.
                unsafe { crate::kcore::wait::wait(None, Some(-10_000)) };
            }
        }
    };
    if let Some(refs) = release {
        // SAFETY: `refs` are the removed registration's own OB references.
        unsafe { release_refs(refs) };
    }
    STATUS_SUCCESS
}

/// # Safety
/// `device` is a physical device object; `notification` is readable for
/// its `Size`; `callback` is null or a routine of the caller's.
#[deprecated(note = "NT export shim; interior code must call `pnp::notify::report_target_change`")]
pub(crate) unsafe extern "C" fn IoReportTargetDeviceChangeAsynchronous(
    device: *mut nk_ntabi::io::DEVICE_OBJECT,
    notification: *const TARGET_DEVICE_CUSTOM_NOTIFICATION,
    callback: usize,
    context: usize,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { report_target_change(device, notification, false, callback, context) }
}

/// [`IoReportTargetDeviceChange`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioreporttargetdevicechange):
/// synchronously deliver a custom target-device PnP notification (`fvevol.sys`).
///
/// # Safety
/// Same as [`IoReportTargetDeviceChangeAsynchronous`], called at `PASSIVE_LEVEL`.
pub(crate) unsafe extern "C" fn IoReportTargetDeviceChange(
    physical_device_object: *mut nk_ntabi::io::DEVICE_OBJECT,
    notification_structure: *const TARGET_DEVICE_CUSTOM_NOTIFICATION,
) -> NTSTATUS {
    // SAFETY: per caller contract.
    unsafe { report_target_change(physical_device_object, notification_structure, true, 0, 0) }
}
