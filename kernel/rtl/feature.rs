//! Feature configuration: the store through which Windows turns
//! staged features of its own binaries on or off, per machine.
//!
//! NK's store is empty and never changes. A binary that asks about a
//! feature is told there is no configuration for it, and runs the
//! feature in the state it was built with; one that asks to be told of
//! changes is registered and never called.

#![cfg_attr(not(feature = "selftest"), deny(unsafe_code))]
#![allow(non_snake_case)]

#[cfg(feature = "selftest")]
use core::ffi::c_void;
#[cfg(feature = "selftest")]
use nk_ntabi::status::{STATUS_NOT_FOUND, STATUS_SUCCESS};

/// Pool tag of a change registration.
pub(super) const TAG: u32 = u32::from_le_bytes(*b"NkFc");

#[cfg(feature = "selftest")]
/// For the self-tests.
pub(crate) fn test() -> Result<(), &'static str> {
    let mut stamp = 7u64;
    // SAFETY: a local for the stamp; no configuration is written.
    let status = unsafe {
        super::exports::RtlQueryFeatureConfiguration(1, 0, &raw mut stamp, core::ptr::null_mut())
    };
    if status != STATUS_NOT_FOUND
        || stamp != 0
        || super::exports::RtlQueryFeatureConfigurationChangeStamp() != 0
    {
        return Err("a feature had a configuration, or the store a change");
    }
    let mut registration = core::ptr::null_mut();
    // SAFETY: locals; the callback is never called.
    let status = unsafe {
        super::exports::RtlRegisterFeatureConfigurationChangeNotification(
            test as *const c_void,
            core::ptr::null_mut(),
            &raw mut stamp,
            &raw mut registration,
        )
    };
    if status != STATUS_SUCCESS || registration.is_null() {
        return Err("a change notification was not registered");
    }
    // SAFETY: the registration just made.
    if unsafe { super::exports::RtlUnregisterFeatureConfigurationChangeNotification(registration) }
        != STATUS_SUCCESS
    {
        return Err("a change notification was not unregistered");
    }
    Ok(())
}
