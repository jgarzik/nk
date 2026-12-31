//! Correlation vectors (`cldflt.sys`): the driver's `CORRELATION_VECTOR`
//! handed to the rules of `crate::lib::rtl::correlation`.

#![allow(non_snake_case)]

use crate::lib::rtl::correlation;
use nk_ntabi::rtl::CORRELATION_VECTOR;
use nk_ntabi::status::{
    NTSTATUS, STATUS_BUFFER_OVERFLOW, STATUS_INVALID_PARAMETER, STATUS_SUCCESS,
};

/// [`RtlInitializeCorrelationVector`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlinitializecorrelationvector).
///
/// # Safety
/// `vector` is writable; `guid` is null or points to a GUID.
pub(crate) unsafe extern "C" fn RtlInitializeCorrelationVector(
    vector: *mut CORRELATION_VECTOR,
    version: i32,
    guid: *const [u8; 16],
) -> NTSTATUS {
    if guid.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: not null, so a GUID per the contract.
    let Some((text, _)) = correlation::initialize(version, &unsafe { guid.read_unaligned() })
    else {
        return STATUS_INVALID_PARAMETER;
    };
    let made = CORRELATION_VECTOR {
        Version: version.to_le_bytes()[0],
        Vector: text,
    };
    // SAFETY: per the contract.
    unsafe { vector.write(made) };
    STATUS_SUCCESS
}

/// Change the text of `vector` with `change`, if it can be.
///
/// # Safety
/// `vector` is a `CORRELATION_VECTOR` nothing else changes meanwhile.
unsafe fn update(
    vector: *mut CORRELATION_VECTOR,
    change: fn(u8, &mut [u8; correlation::TEXT]) -> bool,
) -> NTSTATUS {
    // SAFETY: per the contract.
    let mut copy = unsafe { vector.read() };
    if !change(copy.Version, &mut copy.Vector) {
        return STATUS_BUFFER_OVERFLOW;
    }
    // SAFETY: per the contract.
    unsafe { vector.write(copy) };
    STATUS_SUCCESS
}

/// [`RtlIncrementCorrelationVector`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlincrementcorrelationvector).
///
/// # Safety
/// `vector` was initialised, and nothing else changes it meanwhile.
pub(crate) unsafe extern "C" fn RtlIncrementCorrelationVector(
    vector: *mut CORRELATION_VECTOR,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { update(vector, correlation::increment) }
}

/// [`RtlExtendCorrelationVector`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlextendcorrelationvector).
///
/// # Safety
/// As [`RtlIncrementCorrelationVector`].
pub(crate) unsafe extern "C" fn RtlExtendCorrelationVector(
    vector: *mut CORRELATION_VECTOR,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { update(vector, correlation::extend) }
}
