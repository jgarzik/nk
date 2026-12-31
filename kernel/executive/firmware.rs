//! System firmware table providers (`SystemRegisterFirmwareTableInformationHandler`,
//! `SystemFirmwareTableInformation`, `ExGetSystemFirmwareTable`, `ExVerifySuite`).
//!
//! `NtSetSystemInformation` lives in [`super::sysinfo`] and dispatches class
//! `0x4B` (`SYSTEM_REGISTER_FIRMWARE_TABLE_INFORMATION_HANDLER_CLASS`) into
//! [`register_provider`].

#![allow(non_snake_case)]

pub(super) use crate::kcore::spinlock::{Rank, SpinLock};
use crate::lib::executive::firmware::{Changed, Provider, Providers};
pub(super) use crate::object::object::ObRef;
pub(super) use nk_ntabi::status::*;
pub(super) use nk_ntabi::sysinfo::SYSTEM_FIRMWARE_TABLE_HANDLER;

/// The firmware table providers drivers have registered.
static PROVIDERS: SpinLock<Providers> = SpinLock::new(Rank::TableLeaf, Providers::new());

/// Register or unregister a kernel firmware table provider
/// (`SYSTEM_REGISTER_FIRMWARE_TABLE_INFORMATION_HANDLER_CLASS`).
pub(crate) fn register_provider(
    rq: &crate::syscall::capture::Requestor<'_>,
    request: SYSTEM_FIRMWARE_TABLE_HANDLER,
) -> NTSTATUS {
    if rq.is_user() {
        return STATUS_ACCESS_DENIED;
    }
    let provider = Provider {
        signature: request.ProviderSignature,
        handler: request.FirmwareTableHandler.addr(),
        driver: request.DriverObject.addr(),
    };
    let changed = {
        let mut providers = PROVIDERS.lock();
        let changed = providers.change(provider, request.Register != 0);
        if changed == Ok(Changed::Registered) {
            // Under the lock: the provider is never listed without
            // its reference.
            // SAFETY: `rq` is `KernelMode`; kernel caller supplies a live driver object.
            let _ = unsafe { ObRef::new(request.DriverObject.cast()) }.into_raw();
        }
        changed
    };
    match changed {
        Ok(Changed::Registered) => STATUS_SUCCESS,
        Ok(Changed::Unregistered) => {
            // SAFETY: adopts and releases the reference taken when it was registered.
            drop(unsafe { ObRef::adopt(request.DriverObject.cast()) });
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

#[cfg(feature = "selftest")]
/// For the self-tests: the routine and the driver object registered
/// for `signature`.
pub(crate) fn test_provider(signature: u32) -> Option<(usize, usize)> {
    PROVIDERS
        .lock()
        .find(signature)
        .map(|provider| (provider.handler, provider.driver))
}

/// Query a registered firmware table provider (`SystemFirmwareTableInformation`,
/// class `0x4C`), as `ExpGetSystemFirmwareTableInformation`.
///
/// `buffer` must be at least 4-byte aligned because the registered C provider
/// (`PFNFTH`) receives it as `PSYSTEM_FIRMWARE_TABLE_INFORMATION`.
pub(crate) fn query_table(buffer: &mut [u8]) -> (NTSTATUS, Option<u32>) {
    use nk_ntabi::sysinfo::SYSTEM_FIRMWARE_TABLE_INFORMATION_HEADER as HEADER;
    #[expect(clippy::cast_possible_truncation, reason = "header size is 16 bytes")]
    const HEADER_U32: u32 = HEADER as u32;
    let Ok(length) = u32::try_from(buffer.len()) else {
        return (STATUS_INFO_LENGTH_MISMATCH, None);
    };
    if buffer.len() < HEADER {
        return (STATUS_INFO_LENGTH_MISMATCH, None);
    }
    if !buffer.as_ptr().addr().is_multiple_of(4) {
        return (STATUS_DATATYPE_MISALIGNMENT, None);
    }
    let payload = length - HEADER_U32;
    buffer[0xC..0x10].copy_from_slice(&payload.to_le_bytes());
    let signature = u32::from_le_bytes([buffer[0], buffer[1], buffer[2], buffer[3]]);
    let found = {
        let providers = PROVIDERS.lock();
        providers.find(signature).map(|provider| {
            // Pin the provider's driver object while we invoke its callback
            // outside the lock.
            // SAFETY: registered providers hold a live driver object reference.
            let driver_ref = unsafe { ObRef::new(provider.driver as *mut u8) };
            (provider.handler, driver_ref)
        })
    };
    let Some((handler, driver_ref)) = found else {
        return (STATUS_NOT_IMPLEMENTED, None);
    };
    use crate::kcore::seh::{self, DriverCall, Guard, driver_fn_from_addr};
    type FirmwareTableHandler = unsafe extern "C" fn(*mut u8) -> NTSTATUS;
    // SAFETY: `handler` is a registered `PFNFTH` (`NTSTATUS (*)(PSYSTEM_FIRMWARE_TABLE_INFORMATION)`).
    let func = unsafe { driver_fn_from_addr::<FirmwareTableHandler>(handler) };
    let buf_ptr = buffer.as_mut_ptr();
    let status = seh::drop_on_unwind(driver_ref, |_| {
        // SAFETY: `buffer` is 4-byte aligned, >= `HEADER` bytes, and not accessed through
        // Rust references while the callback runs (`Reg::to_reg` exposes provenance).
        unsafe { func.call((buf_ptr,), &Guard::Nothing) }.unwrap_or(STATUS_NOT_IMPLEMENTED)
    });
    let written = u32::from_le_bytes([buffer[0xC], buffer[0xD], buffer[0xE], buffer[0xF]]);
    (status, Some(written.saturating_add(HEADER_U32)))
}
