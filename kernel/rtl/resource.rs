//! The length encodings of memory and port resource descriptors. The
//! rules are `nk_rtl::resource`; here a driver's descriptor is read and
//! written field by field.

#![allow(non_snake_case)]

use core::mem::offset_of;
use nk_ntabi::resource::{CM_PARTIAL_RESOURCE_DESCRIPTOR, IO_RESOURCE_DESCRIPTOR};
use nk_ntabi::status::*;
use nk_rtl::resource::{self, EncodeError};

/// [`RtlCmDecodeMemIoResource`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlcmdecodememioresource):
/// the length in bytes of a port or memory resource, and where it
/// starts.
///
/// # Safety
/// `descriptor` is readable and `start` is null or writable.
pub(crate) unsafe extern "C" fn RtlCmDecodeMemIoResource(
    descriptor: *const CM_PARTIAL_RESOURCE_DESCRIPTOR,
    start: *mut u64,
) -> u64 {
    // SAFETY: caller guarantees `descriptor` is readable.
    let desc = unsafe { descriptor.read_unaligned() };
    // SAFETY: memory/port resource descriptors use the `Generic` union view.
    let generic = unsafe { desc.u.Generic };
    if !start.is_null() {
        // SAFETY: caller guarantees non-null `start` is writable.
        unsafe { start.write_unaligned(generic.Start.cast_unsigned()) };
    }
    resource::cm_decode(desc.Type, desc.Flags, generic.Length)
}

/// [`RtlCmEncodeMemIoResource`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlcmencodememioresource):
/// make `descriptor` a port or memory resource of `length` bytes at
/// `start`. A length no encoding holds is `STATUS_UNSUCCESSFUL`, with
/// the start stored and the large-memory flags cleared, as on Windows.
///
/// # Safety
/// `descriptor` is writable.
pub(crate) unsafe extern "C" fn RtlCmEncodeMemIoResource(
    descriptor: *mut CM_PARTIAL_RESOURCE_DESCRIPTOR,
    resource_type: u8,
    length: u64,
    start: u64,
) -> NTSTATUS {
    let flags_slot = descriptor
        .wrapping_byte_add(offset_of!(CM_PARTIAL_RESOURCE_DESCRIPTOR, Flags))
        .cast::<u16>();
    // SAFETY: caller guarantees `descriptor` is readable and writable.
    let old_flags = unsafe { flags_slot.read_unaligned() };
    let encoded = resource::encode(resource_type, old_flags, length, 0);
    if encoded != Err(EncodeError::InvalidParameter) {
        let start_slot = descriptor
            .wrapping_byte_add(offset_of!(CM_PARTIAL_RESOURCE_DESCRIPTOR, u.Generic.Start))
            .cast::<i64>();
        // SAFETY: caller guarantees `descriptor` is writable.
        unsafe { start_slot.write_unaligned(start as i64) };
    }
    match encoded {
        Ok(encoded) => {
            let type_slot = descriptor
                .wrapping_byte_add(offset_of!(CM_PARTIAL_RESOURCE_DESCRIPTOR, Type))
                .cast::<u8>();
            // SAFETY: caller guarantees `descriptor` is writable.
            unsafe { type_slot.write(encoded.resource_type) };
            // SAFETY: caller guarantees `descriptor` is writable.
            unsafe { flags_slot.write_unaligned(encoded.flags) };
            let len_slot = descriptor
                .wrapping_byte_add(offset_of!(CM_PARTIAL_RESOURCE_DESCRIPTOR, u.Generic.Length))
                .cast::<u32>();
            // SAFETY: caller guarantees `descriptor` is writable.
            unsafe { len_slot.write_unaligned(encoded.length) };
            STATUS_SUCCESS
        }
        Err(EncodeError::Unsuccessful { flags: cleared }) => {
            // SAFETY: caller guarantees `descriptor` is writable.
            unsafe { flags_slot.write_unaligned(cleared) };
            STATUS_UNSUCCESSFUL
        }
        Err(EncodeError::InvalidParameter) => STATUS_INVALID_PARAMETER,
    }
}

/// [`RtlIoDecodeMemIoResource`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtliodecodememioresource):
/// the length in bytes of a port or memory requirement, its alignment
/// and the range it may come from.
///
/// # Safety
/// `descriptor` is readable and each of the others is null or writable.
pub(crate) unsafe extern "C" fn RtlIoDecodeMemIoResource(
    descriptor: *const IO_RESOURCE_DESCRIPTOR,
    alignment: *mut u64,
    minimum: *mut u64,
    maximum: *mut u64,
) -> u64 {
    // SAFETY: caller guarantees `descriptor` is readable.
    let desc = unsafe { descriptor.read_unaligned() };
    // SAFETY: memory/port requirement descriptors use the `Generic` union view.
    let generic = unsafe { desc.u.Generic };
    let (ty, flags, raw_len, raw_align, min_addr, max_addr) = (
        desc.Type,
        desc.Flags,
        generic.Length,
        generic.Alignment,
        generic.MinimumAddress.cast_unsigned(),
        generic.MaximumAddress.cast_unsigned(),
    );
    let (length, aligned) = resource::io_decode(ty, flags, raw_len, raw_align);
    for (dst, val) in [
        (alignment, aligned),
        (minimum, min_addr),
        (maximum, max_addr),
    ] {
        if !dst.is_null() {
            // SAFETY: per the contract.
            unsafe { dst.write_unaligned(val) };
        }
    }
    length
}

/// [`RtlIoEncodeMemIoResource`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlioencodememioresource):
/// make `descriptor` a port or memory requirement. What no encoding
/// holds is `STATUS_UNSUCCESSFUL`, with the range stored and the
/// large-memory flags cleared, as on Windows.
///
/// # Safety
/// `descriptor` is writable.
pub(crate) unsafe extern "C" fn RtlIoEncodeMemIoResource(
    descriptor: *mut IO_RESOURCE_DESCRIPTOR,
    resource_type: u8,
    length: u64,
    alignment: u64,
    minimum: u64,
    maximum: u64,
) -> NTSTATUS {
    let flags_slot = descriptor
        .wrapping_byte_add(offset_of!(IO_RESOURCE_DESCRIPTOR, Flags))
        .cast::<u16>();
    // SAFETY: caller guarantees `descriptor` is readable and writable.
    let old_flags = unsafe { flags_slot.read_unaligned() };
    let encoded = resource::encode(resource_type, old_flags, length, alignment);
    if encoded != Err(EncodeError::InvalidParameter) {
        let min_slot = descriptor
            .wrapping_byte_add(offset_of!(IO_RESOURCE_DESCRIPTOR, u.Generic.MinimumAddress))
            .cast::<i64>();
        // SAFETY: caller guarantees `descriptor` is writable.
        unsafe { min_slot.write_unaligned(minimum as i64) };
        let max_slot = descriptor
            .wrapping_byte_add(offset_of!(IO_RESOURCE_DESCRIPTOR, u.Generic.MaximumAddress))
            .cast::<i64>();
        // SAFETY: caller guarantees `descriptor` is writable.
        unsafe { max_slot.write_unaligned(maximum as i64) };
    }
    match encoded {
        Ok(encoded) => {
            let type_slot = descriptor
                .wrapping_byte_add(offset_of!(IO_RESOURCE_DESCRIPTOR, Type))
                .cast::<u8>();
            // SAFETY: caller guarantees `descriptor` is writable.
            unsafe { type_slot.write(encoded.resource_type) };
            // SAFETY: caller guarantees `descriptor` is writable.
            unsafe { flags_slot.write_unaligned(encoded.flags) };
            let len_slot = descriptor
                .wrapping_byte_add(offset_of!(IO_RESOURCE_DESCRIPTOR, u.Generic.Length))
                .cast::<u32>();
            // SAFETY: caller guarantees `descriptor` is writable.
            unsafe { len_slot.write_unaligned(encoded.length) };
            let align_slot = descriptor
                .wrapping_byte_add(offset_of!(IO_RESOURCE_DESCRIPTOR, u.Generic.Alignment))
                .cast::<u32>();
            // SAFETY: caller guarantees `descriptor` is writable.
            unsafe { align_slot.write_unaligned(encoded.alignment) };
            STATUS_SUCCESS
        }
        Err(EncodeError::Unsuccessful { flags: cleared }) => {
            // SAFETY: caller guarantees `descriptor` is writable.
            unsafe { flags_slot.write_unaligned(cleared) };
            STATUS_UNSUCCESSFUL
        }
        Err(EncodeError::InvalidParameter) => STATUS_INVALID_PARAMETER,
    }
}

/// [`RtlFindClosestEncodableLength`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfindclosestencodablelength).
///
/// # Safety
/// `target` is writable.
pub(crate) unsafe extern "C" fn RtlFindClosestEncodableLength(
    source: u64,
    target: *mut u64,
) -> NTSTATUS {
    let (length, found) = resource::closest_encodable(source);
    // SAFETY: per the contract.
    unsafe { target.write_unaligned(length) };
    if found {
        STATUS_SUCCESS
    } else {
        STATUS_UNSUCCESSFUL
    }
}
