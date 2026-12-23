//! WDK driver DDI exports extracted from `kernel/executive/firmware.rs`.

#![allow(non_snake_case)]

use super::super::firmware::*;
use core::ffi::c_void;
use nk_ntabi::status::*;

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
        Err(st) => return st.as_raw(),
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
