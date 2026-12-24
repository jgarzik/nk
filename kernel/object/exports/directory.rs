//! WDK driver DDI exports extracted from `kernel/object/directory.rs`.

#![allow(non_snake_case)]

use nk_ntabi::status::*;

/// [`ObIsDosDeviceLocallyMapped`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-obisdosdevicelocallymapped):
/// report whether drive index `index` (`1..=26`, `'A'..='Z'`) is mapped in the
/// caller's local (per-LUID) DOS device map rather than `\GLOBAL??`.
///
/// # Safety
/// `is_locally_mapped` is null or writable.
#[allow(non_snake_case)]
pub(crate) unsafe extern "C" fn ObIsDosDeviceLocallyMapped(
    index: u32,
    is_locally_mapped: *mut u8,
) -> NTSTATUS {
    if is_locally_mapped.is_null() || index == 0 || index > 26 {
        return STATUS_INVALID_PARAMETER;
    }
    let mapped = match super::super::dos_devices::is_locally_mapped(index as usize - 1) {
        Ok(mapped) => mapped,
        Err(error) => return error.as_raw(),
    };
    // SAFETY: checked non-null; per the contract.
    unsafe { is_locally_mapped.write_unaligned(u8::from(mapped)) };
    STATUS_SUCCESS
}
