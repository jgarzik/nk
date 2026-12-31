//! Strings in the OEM code page (437, `crate::lib::rtl::codepage::OEM_437`), in
//! which FAT keeps short names: conversion to and from UTF-16 (per WDK
//! `ntifs.h` documentation and `oracle/user/rtl*.txt`).
//!
//! The counted forms carry no terminator. Converting to OEM reports
//! `STATUS_UNMAPPABLE_CHARACTER` when a character of the source had no
//! byte and became the page's default character, `?`, as Windows'
//! check after the conversion does: a file system takes that to mean
//! the name cannot be a short name.

#![allow(non_snake_case)]

use super::string::{Wide, with_allocated_buffer};
pub(super) use crate::lib::rtl::codepage::OEM_437;
pub(super) use core::mem::offset_of;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::rtl::STRING;
use nk_ntabi::status::*;

/// The OEM page's default character, which a unit it lacks becomes.
const DEFAULT: u8 = b'?';

/// Obtain the target buffer of a counted conversion (`destination`'s own
/// buffer or a pool block allocated for it) and run `fill(to)`. `Length` is
/// stored first, as Windows stores it before it knows the text fits. An empty
/// result leaves the destination empty with no buffer, the caller's included.
/// When `allocate` is true, any SEH unwind or non-success status frees the
/// pool block automatically and clears `destination.Buffer` on failure.
///
/// # Safety
/// `destination` is a writable counted string (of either width: the
/// header is the same) whose buffer, unless one is to be allocated,
/// has `MaximumLength` bytes.
pub(super) unsafe fn with_counted_target(
    destination: *mut STRING,
    length: u32,
    allocate: bool,
    fill: impl FnOnce(*mut u8) -> NTSTATUS,
) -> NTSTATUS {
    if length == 0 {
        // SAFETY: caller guarantees `destination` is writable.
        unsafe {
            destination.write_unaligned(STRING {
                Length: 0,
                MaximumLength: 0,
                Buffer: core::ptr::null_mut(),
            });
        }
        return STATUS_SUCCESS;
    }
    let Ok(length) = u16::try_from(length) else {
        return STATUS_INVALID_PARAMETER_2;
    };
    let len_slot = destination
        .wrapping_byte_add(offset_of!(STRING, Length))
        .cast::<u16>();
    // SAFETY: caller guarantees `destination` is writable.
    unsafe { len_slot.write_unaligned(length) };
    if allocate {
        let max_slot = destination
            .wrapping_byte_add(offset_of!(STRING, MaximumLength))
            .cast::<u16>();
        let buf_slot = destination
            .wrapping_byte_add(offset_of!(STRING, Buffer))
            .cast::<*mut u8>();
        let Some(status) = with_allocated_buffer(usize::from(length), |to| {
            // Populate `to` before writing `destination.Buffer` so a source
            // fault never leaves a dangling pointer in `destination`.
            let status = fill(to);
            // SAFETY: caller guarantees `destination` is writable.
            unsafe { max_slot.write_unaligned(length) };
            if status != STATUS_SUCCESS {
                // SAFETY: caller guarantees `destination` is writable.
                unsafe { buf_slot.write_unaligned(core::ptr::null_mut()) };
                (false, status)
            } else {
                // SAFETY: caller guarantees `destination` is writable.
                unsafe { buf_slot.write_unaligned(to) };
                (true, status)
            }
        }) else {
            // SAFETY: caller guarantees `destination` is writable.
            unsafe { max_slot.write_unaligned(length) };
            // SAFETY: caller guarantees `destination` is writable.
            unsafe { buf_slot.write_unaligned(core::ptr::null_mut()) };
            return STATUS_NO_MEMORY;
        };
        return status;
    }
    let max_slot = destination
        .wrapping_byte_add(offset_of!(STRING, MaximumLength))
        .cast::<u16>();
    // SAFETY: caller guarantees `destination` points to a valid `STRING`.
    let max_len = unsafe { max_slot.read_unaligned() };
    if length > max_len {
        return STATUS_BUFFER_OVERFLOW;
    }
    let buf_slot = destination
        .wrapping_byte_add(offset_of!(STRING, Buffer))
        .cast::<*mut u8>();
    // SAFETY: caller guarantees `destination` points to a valid `STRING`.
    let to = unsafe { buf_slot.read_unaligned() };
    fill(to)
}

/// The body of the two conversions to counted OEM strings: each unit,
/// upper-cased first if asked, to its byte. A unit that became the
/// default character without being it makes the status
/// `STATUS_UNMAPPABLE_CHARACTER`; a buffer allocated for a conversion
/// that fails is freed.
///
/// # Safety
/// As [`RtlUnicodeStringToCountedOemString`].
pub(super) unsafe fn to_counted_oem(
    destination: *mut STRING,
    source: *const UNICODE_STRING,
    allocate: bool,
    upper: bool,
) -> NTSTATUS {
    // SAFETY: caller guarantees `source` points to a valid `UNICODE_STRING`.
    let from = unsafe { Wide::of(source) };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "UNICODE_STRING unit count fits in u16"
    )]
    let unit_len = from.len() as u32;
    let fill = |to: *mut u8| {
        let mut status = STATUS_SUCCESS;
        for (at, unit) in from.units().enumerate() {
            let byte = OEM_437.encode(if upper {
                crate::lib::rtl::upcase_char(unit)
            } else {
                unit
            });
            // SAFETY: `with_counted_target` ensured `to` holds `from.len()` writable bytes.
            unsafe { to.wrapping_add(at).write(byte) };
            if byte == DEFAULT && unit != u16::from(DEFAULT) {
                status = STATUS_UNMAPPABLE_CHARACTER;
            }
        }
        status
    };
    // SAFETY: caller guarantees `destination` is a writable `STRING`.
    unsafe { with_counted_target(destination, unit_len, allocate, fill) }
}

/// Convert `source` to a NUL-terminated OEM string (`RtlUnicodeStringToOemString`
/// / `RtlUpcaseUnicodeStringToOemString`).
///
/// # Safety
/// Same as [`RtlUnicodeStringToCountedOemString`].
pub(super) unsafe fn to_oem_terminated(
    destination: *mut STRING,
    source: *const UNICODE_STRING,
    allocate: bool,
    upper: bool,
) -> NTSTATUS {
    if destination.is_null() || source.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees `source` points to a valid `UNICODE_STRING`.
    let from = unsafe { Wide::of(source) };
    let len = from.len();
    let needed = len + 1;
    let Ok(len16) = u16::try_from(len) else {
        return STATUS_INVALID_PARAMETER_2;
    };
    let Ok(needed16) = u16::try_from(needed) else {
        return STATUS_INVALID_PARAMETER_2;
    };
    let write_body = |to: *mut u8| {
        let len_slot = destination
            .wrapping_byte_add(offset_of!(STRING, Length))
            .cast::<u16>();
        // SAFETY: caller guarantees `destination` is writable.
        unsafe { len_slot.write_unaligned(len16) };
        for (at, unit) in from.units().enumerate() {
            let byte = OEM_437.encode(if upper {
                crate::lib::rtl::upcase_char(unit)
            } else {
                unit
            });
            // SAFETY: `to` is writable for at least `needed = len + 1` bytes.
            unsafe { to.wrapping_add(at).write(byte) };
        }
        // SAFETY: `to` has room for the trailing NUL byte at `len`.
        unsafe { to.wrapping_add(len).write(0) };
    };
    if allocate {
        let Some(status) = with_allocated_buffer(needed, |p| {
            // Populate `p` before publishing `destination.Buffer` so a source
            // fault never leaves a dangling pointer in `destination`.
            write_body(p);
            let max_slot = destination
                .wrapping_byte_add(offset_of!(STRING, MaximumLength))
                .cast::<u16>();
            // SAFETY: caller guarantees `destination` is writable.
            unsafe { max_slot.write_unaligned(needed16) };
            let buf_slot = destination
                .wrapping_byte_add(offset_of!(STRING, Buffer))
                .cast::<*mut u8>();
            // SAFETY: caller guarantees `destination` is writable.
            unsafe { buf_slot.write_unaligned(p) };
            (true, STATUS_SUCCESS)
        }) else {
            // SAFETY: caller guarantees `destination` is writable.
            unsafe {
                destination.write_unaligned(STRING {
                    Length: 0,
                    MaximumLength: 0,
                    Buffer: core::ptr::null_mut(),
                });
            }
            return STATUS_NO_MEMORY;
        };
        return status;
    }
    let max_slot = destination
        .wrapping_byte_add(offset_of!(STRING, MaximumLength))
        .cast::<u16>();
    // SAFETY: caller guarantees `destination` points to a valid `STRING`.
    let max_len = unsafe { max_slot.read_unaligned() };
    if needed16 > max_len {
        return STATUS_BUFFER_OVERFLOW;
    }
    let buf_slot = destination
        .wrapping_byte_add(offset_of!(STRING, Buffer))
        .cast::<*mut u8>();
    // SAFETY: caller guarantees `destination` points to a valid `STRING`.
    let p = unsafe { buf_slot.read_unaligned() };
    if p.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    write_body(p);
    STATUS_SUCCESS
}
