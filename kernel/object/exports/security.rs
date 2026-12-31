//! WDK driver DDI exports extracted from `kernel/object/security.rs`.

#![allow(non_snake_case)]

use super::super::object;
use super::super::security::*;
use crate::lib::object::descriptors::Entry;
use crate::memory::pool;
use core::ffi::c_void;
use nk_ntabi::status::*;

/// `ObLogSecurityDescriptor` (`ntoskrnl.exe` exports it; the kit's
/// headers do not declare it): the stored copy of a self-relative
/// security descriptor, the same copy for the same bytes, with
/// `ref_bias` references the caller gives up through
/// [`ObDereferenceSecurityDescriptor`]. The descriptor's length is what
/// [`RtlLengthSecurityDescriptor`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtllengthsecuritydescriptor)
/// says. Nothing is written without memory
/// (`STATUS_INSUFFICIENT_RESOURCES`).
///
/// # Safety
/// `input` points to a self-relative security descriptor; `output`
/// points to room for a pointer.
pub(crate) unsafe extern "C" fn ObLogSecurityDescriptor(
    input: *const c_void,
    output: *mut *mut c_void,
    ref_bias: u32,
) -> NTSTATUS {
    if input.is_null() || output.is_null() || ref_bias == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees `input` points to a self-relative security descriptor.
    let length = unsafe { crate::security::sd_length_raw(input) } as usize;
    if length == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `input` is readable for `length` bytes returned by `RtlLengthSecurityDescriptor`.
    match unsafe { log(input.cast(), length, ref_bias as usize) } {
        Some(stored) => {
            // SAFETY: caller guarantees `output` is writable.
            unsafe { output.write_unaligned(stored.cast()) };
            STATUS_SUCCESS
        }
        None => STATUS_INSUFFICIENT_RESOURCES,
    }
}

/// `ObReferenceSecurityDescriptor`: `count` more references to a stored
/// descriptor the caller already holds one to.
///
/// # Safety
/// `descriptor` is a stored descriptor the caller holds a reference
/// to.
pub(crate) unsafe extern "C" fn ObReferenceSecurityDescriptor(descriptor: *mut c_void, count: u32) {
    if descriptor.is_null() || count == 0 {
        return;
    }
    // SAFETY: per the contract.
    if !unsafe { Entry::add(Entry::of(descriptor.cast()), count as usize) } {
        corrupt();
    }
}

/// `ObDereferenceSecurityDescriptor`: give up `count` references to a
/// stored descriptor; with the last it leaves the store and is freed.
///
/// # Safety
/// `descriptor` is a stored descriptor and the caller owns `count` of
/// its references.
pub(crate) unsafe extern "C" fn ObDereferenceSecurityDescriptor(
    descriptor: *mut c_void,
    count: u32,
) {
    if descriptor.is_null() || count == 0 {
        return;
    }
    // SAFETY: per the contract.
    unsafe { release_many(descriptor.cast(), count as usize) };
}

/// [`ObGetObjectSecurity`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-obgetobjectsecurity):
/// retrieve the security descriptor of `object`. Objects with a custom
/// `ObjectType::security_procedure` copy into a pool block
/// (`*memory_allocated = 1`); other objects take a reference in the
/// deduplicated descriptor store (`*memory_allocated = 0`).
///
/// # Safety
/// `object` is a live referenced object; `security_descriptor` and
/// `memory_allocated` are writable.
pub(crate) unsafe extern "C" fn ObGetObjectSecurity(
    object: *mut c_void,
    security_descriptor: *mut *mut c_void,
    memory_allocated: *mut u8,
) -> NTSTATUS {
    if object.is_null() || security_descriptor.is_null() || memory_allocated.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let body = object.cast::<u8>();
    // SAFETY: caller guarantees `object` is a live referenced object.
    let proc = unsafe { object::type_of(body) }.security_procedure();
    if proc.is_some() {
        // SAFETY: `body` is a live referenced object compatible with `proc`.
        match unsafe { query_via_procedure(body, proc, ALL_SECURITY_INFORMATION) } {
            Ok(Some(copy)) => {
                let Ok(mut block) = pool::PoolBlock::try_alloc(copy.len(), TAG) else {
                    return STATUS_INSUFFICIENT_RESOURCES;
                };
                // SAFETY: `block` is a fresh allocation of `copy.len()` bytes.
                unsafe {
                    block
                        .as_mut_ptr()
                        .copy_from_nonoverlapping(copy.as_ptr(), copy.len())
                };
                // SAFETY: caller guarantees `security_descriptor` is writable.
                unsafe { security_descriptor.write_unaligned(block.into_raw().cast()) };
                // SAFETY: caller guarantees `memory_allocated` is writable.
                unsafe { memory_allocated.write(1) };
                return STATUS_SUCCESS;
            }
            Ok(None) => {}
            Err(st) => return st.as_raw(),
        }
    } else {
        // SAFETY: `body` is a live referenced object at IRQL <= `DISPATCH_LEVEL`.
        let sd = unsafe { reference(body) };
        if !sd.is_null() {
            // SAFETY: caller guarantees `security_descriptor` is writable.
            unsafe { security_descriptor.write_unaligned(sd.cast()) };
            // SAFETY: caller guarantees `memory_allocated` is writable.
            unsafe { memory_allocated.write(0) };
            return STATUS_SUCCESS;
        }
    }
    // Objects created without an explicit descriptor still carry Windows'
    // default self-relative security descriptor rather than a null pointer.
    let Some(default_sd) = crate::security::default_device_sd() else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    // SAFETY: caller guarantees `security_descriptor` is writable.
    unsafe { security_descriptor.write_unaligned(default_sd.into_raw().cast()) };
    // SAFETY: caller guarantees `memory_allocated` is writable.
    unsafe { memory_allocated.write(1) };
    STATUS_SUCCESS
}

/// [`ObReleaseObjectSecurity`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-obreleaseobjectsecurity):
/// release a descriptor obtained from [`ObGetObjectSecurity`].
///
/// # Safety
/// `security_descriptor` and `memory_allocated` came from a matching
/// `ObGetObjectSecurity` call.
pub(crate) unsafe extern "C" fn ObReleaseObjectSecurity(
    security_descriptor: *mut c_void,
    memory_allocated: u8,
) {
    if security_descriptor.is_null() {
        return;
    }
    if memory_allocated != 0 {
        // SAFETY: pool block is uniquely owned and no longer referenced.
        drop(unsafe { pool::PoolBlock::adopt(security_descriptor.cast()) });
    } else {
        // SAFETY: per the contract, a reference from `reference`.
        unsafe { release(security_descriptor.cast()) };
    }
}
