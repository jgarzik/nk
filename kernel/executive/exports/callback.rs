//! WDK driver DDI exports extracted from `kernel/executive/callback.rs`.

#![allow(non_snake_case)]

use super::super::callback::*;
use crate::object::object;
use core::ffi::c_void;
use nk_ntabi::ob::OBJ_PERMANENT;
use nk_ntabi::ob::OBJECT_ATTRIBUTES;

/// [`ExCreateCallback`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-excreatecallback):
/// open the callback object the attributes name, or make one if there
/// is none and `create` says to. The caller gets a reference, to drop
/// with `ObDereferenceObject`.
///
/// Partial: see the top of the file.
///
/// # Safety
/// `callback_object` is writable and `object_attributes` points to
/// initialised `OBJECT_ATTRIBUTES`.
pub(crate) unsafe extern "C" fn ExCreateCallback(
    callback_object: *mut *mut Callback,
    object_attributes: *const OBJECT_ATTRIBUTES,
    create: u8,
    allow_multiple_callbacks: u8,
) -> NTSTATUS {
    // SAFETY: caller guarantees `object_attributes` points to initialized `OBJECT_ATTRIBUTES`.
    let oa = unsafe { object_attributes.read_unaligned() };
    let (root, name, attributes) = (oa.RootDirectory, oa.ObjectName, oa.Attributes);
    // SAFETY: per the contract, a counted string or null.
    let path = (!name.is_null()).then(|| unsafe { crate::rtl::copy_unicode(name) });
    // An object of that name, if there is one.
    let mut status = STATUS_UNSUCCESSFUL;
    if let Some(path) = &path {
        // SAFETY: `ExCreateCallback` is a kernel-mode driver export.
        let rq = unsafe { crate::syscall::capture::Requestor::kernel() };
        match crate::object::open_by_name(
            nk_ntabi::ob::Handle::from_raw(root),
            path,
            attributes,
            Some(&object::CALLBACK_TYPE),
            0,
            &rq,
            crate::object::ParseContext::None,
        ) {
            Ok((body, _)) => {
                // SAFETY: per the contract; the reference is the driver's.
                unsafe { callback_object.write_unaligned(body.into_raw().cast()) };
                return STATUS_SUCCESS;
            }
            Err(why) => status = why.as_raw(),
        }
    }
    if create == 0 {
        return status;
    }
    let allow_multiple = allow_multiple_callbacks != 0;
    let made = match &path {
        Some(_) if !root.is_null() => Err(STATUS_NOT_IMPLEMENTED),
        Some(path) if attributes & OBJ_PERMANENT != 0 => {
            create_permanent(path, allow_multiple)
                .map_err(NtError::as_raw)
                .map(|body| {
                    // SAFETY: the permanent namespace entry keeps `body` alive;
                    // take a second reference and transfer it to the caller.
                    unsafe { object::ObRef::new_typed(body) }.into_typed_raw()
                })
        }
        _ => self::create(None, allow_multiple)
            .map(object::ObRef::into_typed_raw)
            .ok_or(STATUS_INSUFFICIENT_RESOURCES),
    };
    match made {
        Ok(body) => {
            // SAFETY: per the contract.
            unsafe { callback_object.write_unaligned(body) };
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

/// [`ExRegisterCallback`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exregistercallback):
/// have `callback_function(context, argument1, argument2)` called at
/// every notification of the object. Returns what to unregister with;
/// null if there is no memory, or the object takes one routine and has
/// one.
///
/// # Safety
/// `callback_object` is a callback object the caller holds a reference
/// to; the routine may be called so until it is unregistered.
#[deprecated(note = "NT export shim; interior code must call `executive::callback::register`")]
pub(crate) unsafe extern "C" fn ExRegisterCallback(
    callback_object: *mut Callback,
    callback_function: *const c_void,
    callback_context: *mut c_void,
) -> *mut Registration {
    // SAFETY: caller guarantees `callback_object` is a live `Callback` (`SafeBody`).
    let cb = unsafe { &*callback_object };
    // SAFETY: caller guarantees `callback_function` is valid with `callback_context` until unregistered.
    unsafe { register(cb, callback_function.addr(), callback_context.addr()) }
}

/// [`ExUnregisterCallback`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exunregistercallback):
/// stop the routine being called, waiting for any call of it that is
/// under way. For below `DISPATCH_LEVEL`, and not for the routine
/// itself.
///
/// # Safety
/// `callback_registration` came from `ExRegisterCallback` and is
/// unregistered once.
#[deprecated(note = "NT export shim; interior code must call `executive::callback::unregister`")]
pub(crate) unsafe extern "C" fn ExUnregisterCallback(callback_registration: *mut Registration) {
    // SAFETY: per the contract.
    unsafe { unregister(callback_registration) };
}

/// [`ExNotifyCallback`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exnotifycallback):
/// call every routine registered with the object, oldest first, each
/// with its own context and these two arguments, at the caller's IRQL.
///
/// # Safety
/// `callback_object` is null or a callback object the caller holds a
/// reference to.
pub(crate) unsafe extern "C" fn ExNotifyCallback(
    callback_object: *mut Callback,
    argument1: *mut c_void,
    argument2: *mut c_void,
) {
    if callback_object.is_null() {
        return;
    }
    // SAFETY: per the contract, `callback_object` is a live `Callback` (`SafeBody`).
    notify(
        unsafe { &*callback_object },
        argument1.addr(),
        argument2.addr(),
    );
}
