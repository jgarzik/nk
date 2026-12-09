//! Strings in the OEM code page (437, `nk_rtl::codepage::OEM_437`), in
//! which FAT keeps short names: conversion to and from UTF-16, as the
//! pinned kernel does it.
//!
//! The counted forms carry no terminator. Converting to OEM reports
//! `STATUS_UNMAPPABLE_CHARACTER` when a character of the source had no
//! byte and became the page's default character, `?`, as Windows'
//! check after the conversion does: a file system takes that to mean
//! the name cannot be a short name.

#![allow(non_snake_case)]

use super::counted::{Narrow, from_narrow};
use super::string::{Wide, buffer};
use crate::memory::pool;
use core::mem::offset_of;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::rtl::STRING;
use nk_ntabi::status::*;
use nk_rtl::codepage::{self, OEM_437};

/// The OEM page's default character, which a unit it lacks becomes.
const DEFAULT: u8 = b'?';

/// [`RtlOemToUnicodeN`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtloemtounicoden):
/// OEM bytes to UTF-16, as many as fit; no terminator. As
/// `RtlMultiByteToUnicodeN`: bytes that do not fit are left out with
/// `STATUS_SUCCESS`, and the count stored tells.
///
/// # Safety
/// `unicode` is writable for `max_bytes` bytes, `oem` readable for
/// `bytes`, and `converted` is null or writable.
pub(crate) unsafe extern "C" fn RtlOemToUnicodeN(
    unicode: *mut u16,
    max_bytes: u32,
    converted: *mut u32,
    oem: *const u8,
    bytes: u32,
) -> NTSTATUS {
    let chars = codepage::multibyte_to_unicode_chars(max_bytes, bytes);
    for at in 0..chars as usize {
        // SAFETY: caller guarantees `oem` is readable for `bytes >= chars` bytes.
        let byte = unsafe { oem.wrapping_add(at).read() };
        // SAFETY: caller guarantees `unicode` is writable for `chars` `u16` units.
        unsafe {
            unicode
                .wrapping_add(at)
                .write_unaligned(OEM_437.to_unicode(byte));
        }
    }
    if !converted.is_null() {
        // SAFETY: caller guarantees non-null `converted` is writable.
        unsafe { converted.write_unaligned(chars * 2) };
    }
    STATUS_SUCCESS
}

/// `RtlxOemStringToUnicodeSize`, which the WDK's
/// `RtlOemStringToUnicodeSize` calls: the bytes the string takes in
/// UTF-16, terminator included.
///
/// # Safety
/// `string` points to a counted string.
pub(crate) unsafe extern "C" fn RtlxOemStringToUnicodeSize(string: *const STRING) -> u32 {
    let len_slot = string
        .wrapping_byte_add(offset_of!(STRING, Length))
        .cast::<u16>();
    // SAFETY: caller guarantees `string` points to a valid `STRING`.
    codepage::ansi_to_unicode_size(unsafe { len_slot.read_unaligned() })
}

/// [`RtlOemStringToUnicodeString`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtloemstringtounicodestring):
/// as `RtlAnsiStringToUnicodeString`, from the OEM page.
///
/// # Safety
/// `source` points to a counted string; `destination` is writable and,
/// unless a buffer is to be allocated, its buffer has `MaximumLength`
/// bytes.
pub(crate) unsafe extern "C" fn RtlOemStringToUnicodeString(
    destination: *mut UNICODE_STRING,
    source: *const STRING,
    allocate: u8,
) -> NTSTATUS {
    // SAFETY: caller guarantees `source` points to a valid `STRING`.
    let from = unsafe { Narrow::of(source) };
    // SAFETY: caller guarantees `destination` is writable per `RtlOemStringToUnicodeString`.
    unsafe { from_narrow(destination, from.bytes(), allocate != 0, &OEM_437) }
}

/// Where a counted conversion writes: the destination's own buffer, or
/// one allocated for it, `length` bytes; `Length` is stored first, as
/// Windows stores it before it knows the text fits. An empty result
/// leaves the destination empty with no buffer, the caller's included.
///
/// # Safety
/// `destination` is a writable counted string (of either width: the
/// header is the same) whose buffer, unless one is to be allocated,
/// has `MaximumLength` bytes.
unsafe fn counted_target(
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

/// [`RtlOemStringToCountedUnicodeString`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtloemstringtocountedunicodestring):
/// the source as UTF-16, with no terminator, in the destination's
/// buffer or one allocated for it.
///
/// # Safety
/// As [`RtlOemStringToUnicodeString`].
pub(crate) unsafe extern "C" fn RtlOemStringToCountedUnicodeString(
    destination: *mut UNICODE_STRING,
    source: *const STRING,
    allocate: u8,
) -> NTSTATUS {
    // SAFETY: caller guarantees `source` points to a valid `STRING`.
    let from = unsafe { Narrow::of(source) };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "counted STRING byte length is a u16"
    )]
    let needed_bytes = from.bytes().len() as u32 * 2;
    // SAFETY: caller guarantees `destination` is a writable `UNICODE_STRING`.
    let to = match unsafe { counted_target(destination.cast(), needed_bytes, allocate != 0) } {
        Ok(Some(to)) => to.cast::<u16>(),
        Ok(None) => return STATUS_SUCCESS,
        Err(status) => return status,
    };
    for (at, byte) in from.bytes().enumerate() {
        // SAFETY: `counted_target` ensured `to` holds `from.bytes().len()` writable `u16` units.
        unsafe {
            to.wrapping_add(at)
                .write_unaligned(OEM_437.to_unicode(byte))
        };
    }
    STATUS_SUCCESS
}

/// The body of the two conversions to counted OEM strings: each unit,
/// upper-cased first if asked, to its byte. A unit that became the
/// default character without being it makes the status
/// `STATUS_UNMAPPABLE_CHARACTER`; a buffer allocated for a conversion
/// that fails is freed.
///
/// # Safety
/// As [`RtlUnicodeStringToCountedOemString`].
unsafe fn to_counted_oem(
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
        let byte = OEM_437.from_unicode(if upper {
            nk_rtl::upcase_char(unit)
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

/// [`RtlUnicodeStringToCountedOemString`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlunicodestringtocountedoemstring):
/// the source in the OEM page, with no terminator, in the destination's
/// buffer or one allocated for it.
///
/// # Safety
/// `source` points to a counted string; `destination` is writable and,
/// unless a buffer is to be allocated, its buffer has `MaximumLength`
/// bytes.
pub(crate) unsafe extern "C" fn RtlUnicodeStringToCountedOemString(
    destination: *mut STRING,
    source: *const UNICODE_STRING,
    allocate: u8,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { to_counted_oem(destination, source, allocate != 0, false) }
}

/// [`RtlUpcaseUnicodeStringToCountedOemString`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlupcaseunicodestringtocountedoemstring):
/// as [`RtlUnicodeStringToCountedOemString`], each unit upper-cased
/// first.
///
/// # Safety
/// As [`RtlUnicodeStringToCountedOemString`].
pub(crate) unsafe extern "C" fn RtlUpcaseUnicodeStringToCountedOemString(
    destination: *mut STRING,
    source: *const UNICODE_STRING,
    allocate: u8,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { to_counted_oem(destination, source, allocate != 0, true) }
}

/// Convert `source` to a NUL-terminated OEM string (`RtlUnicodeStringToOemString`
/// / `RtlUpcaseUnicodeStringToOemString`).
///
/// # Safety
/// Same as [`RtlUnicodeStringToCountedOemString`].
unsafe fn to_oem_terminated(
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
        let byte = OEM_437.from_unicode(if upper {
            nk_rtl::upcase_char(unit)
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

/// [`RtlUnicodeStringToOemString`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlunicodestringtooemstring):
/// convert `source` to a NUL-terminated OEM string.
///
/// # Safety
/// As [`RtlUnicodeStringToCountedOemString`].
pub(crate) unsafe extern "C" fn RtlUnicodeStringToOemString(
    destination: *mut STRING,
    source: *const UNICODE_STRING,
    allocate: u8,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { to_oem_terminated(destination, source, allocate != 0, false) }
}

/// [`RtlUpcaseUnicodeStringToOemString`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlupcaseunicodestringtooemstring):
/// convert `source` to an upper-cased, NUL-terminated OEM string.
///
/// # Safety
/// As [`RtlUnicodeStringToCountedOemString`].
pub(crate) unsafe extern "C" fn RtlUpcaseUnicodeStringToOemString(
    destination: *mut STRING,
    source: *const UNICODE_STRING,
    allocate: u8,
) -> NTSTATUS {
    // SAFETY: per the contract.
    unsafe { to_oem_terminated(destination, source, allocate != 0, true) }
}

/// [`RtlxUnicodeStringToOemSize`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlxunicodestringtooemsize):
/// byte length (including terminating NUL) of `source` in the single-byte OEM
/// code page (`bowser.sys`, `mrxsmb.sys`).
///
/// # Safety
/// `source` points to a valid `UNICODE_STRING`.
pub(crate) unsafe extern "C" fn RtlxUnicodeStringToOemSize(source: *const UNICODE_STRING) -> u32 {
    if source.is_null() {
        return 1;
    }
    // SAFETY: per the contract.
    let len = unsafe { (*source).Length };
    u32::from(len / 2) + 1
}

/// [`RtlUpcaseUnicodeToOemN`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlupcaseunicodetooemn):
/// convert `unicode_bytes / 2` UTF-16 units to upper-cased OEM bytes
/// (`bowser.sys`).
///
/// # Safety
/// `oem_out` is writable for `max_oem_bytes`; `unicode_in` is readable for
/// `unicode_bytes`; `oem_bytes_out` is null or writable.
pub(crate) unsafe extern "C" fn RtlUpcaseUnicodeToOemN(
    oem_out: *mut u8,
    max_oem_bytes: u32,
    oem_bytes_out: *mut u32,
    unicode_in: *const u16,
    unicode_bytes: u32,
) -> NTSTATUS {
    let units = (unicode_bytes / 2) as usize;
    let count = units.min(max_oem_bytes as usize);
    if count > 0 && (oem_out.is_null() || unicode_in.is_null()) {
        return STATUS_INVALID_PARAMETER;
    }
    for i in 0..count {
        // SAFETY: caller guarantees `unicode_in` is readable for `count` `u16` units.
        let u = unsafe { unicode_in.wrapping_add(i).read_unaligned() };
        let b = OEM_437.from_unicode(nk_rtl::upcase_char(u));
        // SAFETY: caller guarantees `oem_out` is writable for `count` bytes.
        unsafe { oem_out.wrapping_add(i).write(b) };
    }
    if !oem_bytes_out.is_null() {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "count <= max_oem_bytes <= u32::MAX"
        )]
        let written_bytes = count as u32;
        // SAFETY: per the contract.
        unsafe { oem_bytes_out.write_unaligned(written_bytes) };
    }
    STATUS_SUCCESS
}

/// [`RtlUTF8ToUnicodeN`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlutf8tounicoden):
/// decode UTF-8 bytes into UTF-16LE code units (`msquic.sys`).
///
/// # Safety
/// `utf8_src` is readable for `utf8_bytes`; `actual_bytes` is writable;
/// `unicode_dst` is null (size query) or writable for `unicode_max_bytes`.
pub(crate) unsafe extern "C" fn RtlUTF8ToUnicodeN(
    unicode_dst: *mut u16,
    unicode_max_bytes: u32,
    actual_bytes: *mut u32,
    utf8_src: *const u8,
    utf8_bytes: u32,
) -> NTSTATUS {
    if actual_bytes.is_null() || (utf8_bytes > 0 && utf8_src.is_null()) {
        return STATUS_INVALID_PARAMETER;
    }
    let src = if utf8_bytes == 0 {
        crate::foreign::ForeignSlice::empty()
    } else {
        // SAFETY: per the contract.
        let Some(view) =
            (unsafe { crate::foreign::ForeignSlice::from_raw(utf8_src, utf8_bytes as usize) })
        else {
            return STATUS_INVALID_PARAMETER;
        };
        view
    };
    let max_units = (unicode_max_bytes / 2) as usize;
    let mut off = 0usize;
    let outcome = nk_rtl::codepage::utf8_to_utf16(
        !unicode_dst.is_null(),
        max_units,
        |buf| {
            let take = (src.len() - off).min(buf.len());
            if take > 0 {
                let _ = src.copy_elements_at(off, &mut buf[..take]);
                off += take;
            }
            take
        },
        |idx, unit| {
            // SAFETY: `idx < max_units` and `unicode_dst` has `unicode_max_bytes`.
            unsafe { unicode_dst.wrapping_add(idx).write_unaligned(unit) };
        },
    );
    let units_out = if unicode_dst.is_null() {
        outcome.needed
    } else {
        outcome.written
    };
    let Some(out_bytes) = units_out.checked_mul(2).and_then(|b| u32::try_from(b).ok()) else {
        return STATUS_BUFFER_OVERFLOW;
    };
    // SAFETY: per the contract.
    unsafe { actual_bytes.write_unaligned(out_bytes) };
    if unicode_dst.is_null() {
        if outcome.some_not_mapped {
            STATUS_SOME_NOT_MAPPED
        } else {
            STATUS_SUCCESS
        }
    } else if outcome.overflow {
        STATUS_BUFFER_TOO_SMALL
    } else if outcome.some_not_mapped {
        STATUS_SOME_NOT_MAPPED
    } else {
        STATUS_SUCCESS
    }
}

/// [`RtlUnicodeToUTF8N`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlunicodetoutf8n):
/// encode UTF-16LE code units into UTF-8 bytes (`mrxsmb.sys`).
///
/// # Safety
/// `unicode_src` is readable for `unicode_bytes`; `actual_bytes` is writable;
/// `utf8_dst` is null (size query) or writable for `utf8_max_bytes`.
pub(crate) unsafe extern "C" fn RtlUnicodeToUTF8N(
    utf8_dst: *mut u8,
    utf8_max_bytes: u32,
    actual_bytes: *mut u32,
    unicode_src: *const u16,
    unicode_bytes: u32,
) -> NTSTATUS {
    if actual_bytes.is_null() || (unicode_bytes > 0 && unicode_src.is_null()) {
        return STATUS_INVALID_PARAMETER;
    }
    let unit_count = (unicode_bytes / 2) as usize;
    let units = (0..unit_count).map(|idx| {
        // SAFETY: caller guarantees `unicode_src` is readable for `unit_count` `u16` units.
        unsafe { unicode_src.wrapping_add(idx).read_unaligned() }
    });
    let outcome = nk_rtl::codepage::utf16_to_utf8(
        !utf8_dst.is_null(),
        utf8_max_bytes as usize,
        units,
        |written, enc| {
            let dst = utf8_dst.wrapping_add(written);
            // SAFETY: `written + enc.len() <= utf8_max_bytes`.
            unsafe {
                core::ptr::copy_nonoverlapping(enc.as_ptr(), dst, enc.len());
            }
        },
    );
    let bytes_out = if utf8_dst.is_null() {
        outcome.needed
    } else {
        outcome.written
    };
    let Ok(out_bytes) = u32::try_from(bytes_out) else {
        return STATUS_BUFFER_OVERFLOW;
    };
    // SAFETY: per the contract.
    unsafe { actual_bytes.write_unaligned(out_bytes) };
    if utf8_dst.is_null() {
        if outcome.some_not_mapped {
            STATUS_SOME_NOT_MAPPED
        } else {
            STATUS_SUCCESS
        }
    } else if outcome.overflow {
        STATUS_BUFFER_TOO_SMALL
    } else if outcome.some_not_mapped {
        STATUS_SOME_NOT_MAPPED
    } else {
        STATUS_SUCCESS
    }
}
