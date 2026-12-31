//! WDK driver DDI exports extracted from `kernel/executive/uuid.rs`.

#![allow(non_snake_case)]

use super::super::uuid::*;
use crate::lib::executive::uuid::RPC_NT_UUID_LOCAL_ONLY;
use nk_ntabi::ex::GUID;
use nk_ntabi::status::NTSTATUS;

/// [`ExUuidCreate`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-exuuidcreate):
/// a new version-1 UUID, later in time than every one before it.
/// Always `RPC_NT_UUID_LOCAL_ONLY`: see the top of the file. Windows'
/// `STATUS_RETRY`, for a caller faster than its clock, is never
/// returned.
///
/// # Safety
/// `uuid` points to writable storage for a `GUID`.
#[deprecated(note = "NT export shim; interior code must call `executive::uuid::create`")]
pub(crate) unsafe extern "C" fn ExUuidCreate(uuid: *mut GUID) -> NTSTATUS {
    let g = create();
    // SAFETY: per the contract.
    unsafe { uuid.write_unaligned(g) };
    RPC_NT_UUID_LOCAL_ONLY as NTSTATUS
}
