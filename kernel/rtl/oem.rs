//! Strings in the OEM code page (437, `crate::lib::rtl::codepage::OEM_437`), in
//! which FAT keeps short names: conversion to and from UTF-16, as the
//! pinned kernel does it.
//!
//! The counted forms carry no terminator. Converting to OEM reports
//! `STATUS_UNMAPPABLE_CHARACTER` when a character of the source had no
//! byte and became the page's default character, `?`, as Windows'
//! check after the conversion does: a file system takes that to mean
//! the name cannot be a short name.

#![allow(non_snake_case)]

use super::string::{Wide, buffer};
pub(super) use crate::lib::rtl::codepage::OEM_437;
pub(super) use crate::memory::pool;
pub(super) use core::mem::offset_of;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::rtl::STRING;
use nk_ntabi::status::*;

/// The OEM page's default character, which a unit it lacks becomes.
const DEFAULT: u8 = b'?';

/// Where a counted conversion writes: the destination's own buffer, or
/// one allocated for it, `length` bytes; `Length` is stored first, as
/// Windows stores it before it knows the text fits. An empty result
/// leaves the destination empty with no buffer, the caller's included.
///
/// # Safety
/// `destination` is a writable counted string (of either width: the
/// header is the same) whose buffer, unless one is to be allocated,
/// has `MaximumLength` bytes.
pub(super) unsafe fn counted_target(
    destination: *mut STRING,
    length: u32,
    allocate: bool,
) -> Result<Option<*mut u8>, NTSTATUS> {
    if length == 0 {
        // SAFETY: caller guarantees `destination` is writable.
        unsafe {
            destination.write_unaligned(STRING {
                Length: 0,
                MaximumLength: 0,
                Buffer: core::ptr::null_mut(),
            });
        }
        return Ok(None);
    }
    let Ok(length) = u16::try_from(length) else {
        return Err(STATUS_INVALID_PARAMETER_2);
    };
    let len_slot = destination
        .wrapping_byte_add(offset_of!(STRING, Length))
        .cast::<u16>();
    // SAFETY: caller guarantees `destination` is writable.
    unsafe { len_slot.write_unaligned(length) };
    if allocate {
        let to = buffer(usize::from(length));
        let max_slot = destination
            .wrapping_byte_add(offset_of!(STRING, MaximumLength))
            .cast::<u16>();
        // SAFETY: caller guarantees `destination` is writable.
        unsafe { max_slot.write_unaligned(length) };
        let buf_slot = destination
            .wrapping_byte_add(offset_of!(STRING, Buffer))
            .cast::<*mut u8>();
        // SAFETY: caller guarantees `destination` is writable.
        unsafe { buf_slot.write_unaligned(to) };
        if to.is_null() {
            return Err(STATUS_NO_MEMORY);
        }
        return Ok(Some(to));
    }
    let max_slot = destination
        .wrapping_byte_add(offset_of!(STRING, MaximumLength))
        .cast::<u16>();
    // SAFETY: caller guarantees `destination` points to a valid `STRING`.
    let max_len = unsafe { max_slot.read_unaligned() };
    if length > max_len {
        return Err(STATUS_BUFFER_OVERFLOW);
    }
    let buf_slot = destination
        .wrapping_byte_add(offset_of!(STRING, Buffer))
        .cast::<*mut u8>();
    // SAFETY: caller guarantees `destination` points to a valid `STRING`.
    Ok(Some(unsafe { buf_slot.read_unaligned() }))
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
    // SAFETY: caller guarantees `destination` is a writable `STRING`.
    let to = match unsafe { counted_target(destination, unit_len, allocate) } {
        Ok(Some(to)) => to,
        Ok(None) => return STATUS_SUCCESS,
        Err(status) => return status,
    };
    let mut status = STATUS_SUCCESS;
    for (at, unit) in from.units().enumerate() {
        let byte = OEM_437.encode(if upper {
            crate::lib::rtl::upcase_char(unit)
        } else {
            unit
        });
        // SAFETY: `counted_target` ensured `to` holds `from.len()` writable bytes.
        unsafe { to.wrapping_add(at).write(byte) };
        if byte == DEFAULT && unit != u16::from(DEFAULT) {
            status = STATUS_UNMAPPABLE_CHARACTER;
        }
    }
    if status != STATUS_SUCCESS && allocate {
        // SAFETY: `to` was just allocated from the pool by `counted_target` and is uniquely owned.
        drop(unsafe { pool::PoolBlock::adopt(to) });
        let buf_slot = destination
            .wrapping_byte_add(offset_of!(STRING, Buffer))
            .cast::<*mut u8>();
        // SAFETY: caller guarantees `destination` is writable.
        unsafe { buf_slot.write_unaligned(core::ptr::null_mut()) };
    }
    status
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
    let to = if allocate {
        let p = buffer(needed);
        if p.is_null() {
            // SAFETY: caller guarantees `destination` is writable.
            unsafe {
                destination.write_unaligned(STRING {
                    Length: 0,
                    MaximumLength: 0,
                    Buffer: core::ptr::null_mut(),
                });
            }
            return STATUS_NO_MEMORY;
        }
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
        p
    } else {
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
        p
    };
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
    STATUS_SUCCESS
}
