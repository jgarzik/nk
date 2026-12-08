//! System firmware table providers (`SystemRegisterFirmwareTableInformationHandler`,
//! `SystemFirmwareTableInformation`, `ExGetSystemFirmwareTable`, `ExVerifySuite`).
//!
//! `NtSetSystemInformation` lives in [`super::sysinfo`] and dispatches class
//! `0x4B` (`SYSTEM_REGISTER_FIRMWARE_TABLE_INFORMATION_HANDLER_CLASS`) into
//! [`register_provider`].

#![allow(non_snake_case)]

use crate::kcore::spinlock::{Rank, SpinLock};
use crate::object::object;
use core::ffi::c_void;
use nk_executive::firmware::{Changed, Provider, Providers};
use nk_ntabi::status::*;
use nk_ntabi::sysinfo::SYSTEM_FIRMWARE_TABLE_HANDLER;

/// The firmware table providers drivers have registered.
static PROVIDERS: SpinLock<Providers> = SpinLock::new(Rank::TableLeaf, Providers::new());

/// Register or unregister a kernel firmware table provider
/// (`SYSTEM_REGISTER_FIRMWARE_TABLE_INFORMATION_HANDLER_CLASS`).
///
/// # Safety
/// `information` is null or readable for `length` bytes in `KernelMode`.
pub(crate) unsafe fn register_provider(information: *mut c_void, length: u32) -> NTSTATUS {
    if information.is_null() || (length as usize) < size_of::<SYSTEM_FIRMWARE_TABLE_HANDLER>() {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    // SAFETY: kernel-mode buffer, long enough.
    let request = unsafe {
        information
            .cast::<SYSTEM_FIRMWARE_TABLE_HANDLER>()
            .read_unaligned()
    };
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
            // SAFETY: per the contract, a live driver object.
            unsafe { object::reference(request.DriverObject.cast()) };
        }
        changed
    };
    match changed {
        Ok(Changed::Registered) => STATUS_SUCCESS,
        Ok(Changed::Unregistered) => {
            // SAFETY: the reference taken when it was registered.
            unsafe { object::dereference(request.DriverObject.cast()) };
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

/// SEH unwind cleanup for [`query_table`]: drop the driver reference held across
/// the firmware-table callback if the provider raises an exception.
///
/// # Safety
/// `context` is the `driver` `OBJECT` body pointer referenced before `seh::call`.
unsafe fn query_table_unwind(context: *mut c_void) {
    // SAFETY: releases the driver reference taken in `query_table`.
    unsafe { object::dereference(context.cast()) };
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
            unsafe { object::reference(provider.driver as *mut u8) };
            (provider.handler, provider.driver)
        })
    };
    let Some((handler, driver)) = found else {
        return (STATUS_NOT_IMPLEMENTED, None);
    };
    use crate::kcore::seh::{DriverCall, Guard, driver_fn_from_addr};
    type FirmwareTableHandler = unsafe extern "C" fn(*mut u8) -> NTSTATUS;
    // SAFETY: `handler` is a registered `PFNFTH` (`NTSTATUS (*)(PSYSTEM_FIRMWARE_TABLE_INFORMATION)`).
    let func = unsafe { driver_fn_from_addr::<FirmwareTableHandler>(handler) };
    // SAFETY: `buffer` is 4-byte aligned, >= `HEADER` bytes, and not accessed through
    // Rust references while the callback runs (`Reg::to_reg` exposes provenance).
    let status = unsafe {
        func.call(
            (buffer.as_mut_ptr(),),
            &Guard::Undo {
                undo: query_table_unwind,
                context: core::ptr::with_exposed_provenance_mut(driver),
            },
        )
    }
    .unwrap_or(STATUS_NOT_IMPLEMENTED);
    // SAFETY: releases the reference taken above.
    unsafe { object::dereference(driver as *mut u8) };
    let written = u32::from_le_bytes([buffer[0xC], buffer[0xD], buffer[0xE], buffer[0xF]]);
    (status, Some(written.saturating_add(HEADER_U32)))
}

/// [`ExGetSystemFirmwareTable`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-exgetsystemfirmwaretable):
/// query a firmware table (ACPI / SMBIOS / registered provider) into
/// `table_buffer[..buffer_length]` (`spaceport.sys`).
///
/// # Safety
/// `table_buffer` is null or writable for `buffer_length` bytes;
/// `return_length` is null or writable.
pub(crate) unsafe extern "C" fn ExGetSystemFirmwareTable(
    provider_signature: u32,
    table_id: u32,
    table_buffer: *mut c_void,
    buffer_length: u32,
    return_length: *mut u32,
) -> NTSTATUS {
    use nk_ntabi::sysinfo::SYSTEM_FIRMWARE_TABLE_INFORMATION_HEADER as HEADER;
    #[expect(clippy::cast_possible_truncation, reason = "header size is 16 bytes")]
    const HEADER_U32: u32 = HEADER as u32;
    const MAX_FIRMWARE_TABLE_BYTES: usize = 64 * 1024 * 1024;
    let Some(total) = HEADER.checked_add(buffer_length as usize) else {
        return STATUS_INVALID_PARAMETER;
    };
    if u32::try_from(total).is_err() {
        return STATUS_INVALID_PARAMETER;
    }
    if total > MAX_FIRMWARE_TABLE_BYTES {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    let mut scratch = match crate::rt::try_zeroed_bytes(total) {
        Ok(b) => b,
        Err(st) => return st,
    };
    // `SYSTEM_FIRMWARE_TABLE_INFORMATION`: ProviderSignature(0), Action=1(4), TableID(8), TableBufferLength(12).
    scratch[0..4].copy_from_slice(&provider_signature.to_le_bytes());
    scratch[4..8].copy_from_slice(&1u32.to_le_bytes());
    scratch[8..12].copy_from_slice(&table_id.to_le_bytes());
    scratch[12..16].copy_from_slice(&buffer_length.to_le_bytes());

    let (status, out_total) = query_table(&mut scratch);
    let payload_len = out_total.unwrap_or(HEADER_U32).saturating_sub(HEADER_U32);
    if !return_length.is_null() {
        // SAFETY: per caller contract.
        unsafe { return_length.write_unaligned(payload_len) };
    }
    if status == STATUS_SUCCESS && !table_buffer.is_null() && payload_len > 0 {
        let copy_len = (payload_len as usize).min(buffer_length as usize);
        let src = scratch[HEADER..].as_ptr();
        // SAFETY: `table_buffer` is writable for `buffer_length` bytes (`>= copy_len`)
        // and does not overlap kernel-allocated `scratch`.
        unsafe {
            table_buffer
                .cast::<u8>()
                .copy_from_nonoverlapping(src, copy_len);
        }
    }
    status
}

/// [`ExVerifySuite`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exverifysuite):
/// check whether the running Windows product suite includes `suite_type`
/// (`sacdrv.sys`). Reports `TerminalServer` (`4`) and `SingleUserTS` (`8`),
/// matching workstation/WinPE (`KUSER_SHARED_DATA.SuiteMask = 0x110`).
pub(crate) extern "C" fn ExVerifySuite(suite_type: u32) -> u8 {
    // `TerminalServer` = 4 (`VER_SUITE_TERMINAL`), `SingleUserTS` = 8 (`VER_SUITE_SINGLEUSERTS`).
    u8::from(suite_type == 4 || suite_type == 8)
}
