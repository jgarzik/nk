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
use core::ffi::c_void;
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
    // SAFETY: per the contract; `chars` fit both blocks.
    unsafe {
        for at in 0..chars as usize {
            unicode
                .add(at)
                .write_unaligned(OEM_437.to_unicode(oem.add(at).read()));
        }
        if !converted.is_null() {
            converted.write_unaligned(chars * 2);
        }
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
    // SAFETY: per the contract.
    codepage::ansi_to_unicode_size(unsafe { (&raw const (*string).Length).read_unaligned() })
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
    // SAFETY: per the contract.
    unsafe {
        from_narrow(
            destination,
            Narrow::of(source).bytes(),
            allocate != 0,
            &OEM_437,
        )
    }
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
    // SAFETY: per the contract.
    unsafe {
        if length == 0 {
            destination.write_unaligned(STRING {
                Length: 0,
                MaximumLength: 0,
                Buffer: core::ptr::null_mut(),
            });
            return Ok(None);
        }
        let Ok(length) = u16::try_from(length) else {
            return Err(STATUS_INVALID_PARAMETER_2);
        };
        (&raw mut (*destination).Length).write_unaligned(length);
        if allocate {
            (&raw mut (*destination).MaximumLength).write_unaligned(length);
            let to = buffer(usize::from(length));
            (&raw mut (*destination).Buffer).write_unaligned(to);
            if to.is_null() {
                return Err(STATUS_NO_MEMORY);
            }
            return Ok(Some(to));
        }
        if length > (&raw const (*destination).MaximumLength).read_unaligned() {
            return Err(STATUS_BUFFER_OVERFLOW);
        }
        Ok(Some((&raw const (*destination).Buffer).read_unaligned()))
    }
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
    // SAFETY: per the contract; the target holds the source's length in
    // units.
    unsafe {
        let from = Narrow::of(source);
        let to = match counted_target(
            destination.cast(),
            from.bytes().len() as u32 * 2,
            allocate != 0,
        ) {
            Ok(Some(to)) => to.cast::<u16>(),
            Ok(None) => return STATUS_SUCCESS,
            Err(status) => return status,
        };
        for (at, byte) in from.bytes().enumerate() {
            to.add(at).write_unaligned(OEM_437.to_unicode(byte));
        }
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
    // SAFETY: per the contract; the target holds one byte per unit.
    unsafe {
        let from = Wide::of(source);
        let to = match counted_target(destination, from.len() as u32, allocate) {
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
            to.add(at).write(byte);
            if byte == DEFAULT && unit != u16::from(DEFAULT) {
                status = STATUS_UNMAPPABLE_CHARACTER;
            }
        }
        if status != STATUS_SUCCESS && allocate {
            pool::ExFreePoolWithTag(to.cast::<c_void>(), 0);
            (&raw mut (*destination).Buffer).write_unaligned(core::ptr::null_mut());
        }
        status
    }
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
    // SAFETY: per the contract.
    unsafe {
        let from = Wide::of(source);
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
                (&raw mut (*destination).Length).write_unaligned(0);
                (&raw mut (*destination).MaximumLength).write_unaligned(0);
                (&raw mut (*destination).Buffer).write_unaligned(core::ptr::null_mut());
                return STATUS_NO_MEMORY;
            }
            (&raw mut (*destination).MaximumLength).write_unaligned(needed16);
            (&raw mut (*destination).Buffer).write_unaligned(p);
            p
        } else {
            if needed16 > (&raw const (*destination).MaximumLength).read_unaligned() {
                return STATUS_BUFFER_OVERFLOW;
            }
            let p = (&raw const (*destination).Buffer).read_unaligned();
            if p.is_null() {
                return STATUS_INVALID_PARAMETER;
            }
            p
        };
        (&raw mut (*destination).Length).write_unaligned(len16);
        for (at, unit) in from.units().enumerate() {
            let byte = OEM_437.from_unicode(if upper {
                nk_rtl::upcase_char(unit)
            } else {
                unit
            });
            to.add(at).write(byte);
        }
        to.add(len).write(0);
    }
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

/// [`RtlFreeOemString`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlfreeoemstring):
/// free a string's buffer, which a conversion routine allocated, and
/// empty the string.
///
/// # Safety
/// `string` is a counted string whose buffer is null or from the pool.
pub(crate) unsafe extern "C" fn RtlFreeOemString(string: *mut STRING) {
    // SAFETY: per the contract; an OEM string is an ANSI string.
    unsafe { super::string::RtlFreeAnsiString(string.cast()) }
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
        // SAFETY: per the contract.
        let u = unsafe { unicode_in.add(i).read_unaligned() };
        let b = OEM_437.from_unicode(nk_rtl::upcase_char(u));
        // SAFETY: per the contract.
        unsafe { oem_out.add(i).write(b) };
    }
    if !oem_bytes_out.is_null() {
        // SAFETY: per the contract.
        unsafe { oem_bytes_out.write_unaligned(count as u32) };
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
    let mut written_units = 0usize;
    let mut needed_units = 0usize;
    let mut overflow = false;
    let mut some_not_mapped = false;
    let mut emit_char = |ch: char| {
        let mut pair = [0u16; 2];
        let enc = ch.encode_utf16(&mut pair);
        needed_units += enc.len();
        if !unicode_dst.is_null() && !overflow {
            if written_units + enc.len() <= max_units {
                for &u in enc.iter() {
                    // SAFETY: `written_units < max_units` and `unicode_dst` has `unicode_max_bytes`.
                    unsafe { unicode_dst.add(written_units).write_unaligned(u) };
                    written_units += 1;
                }
            } else {
                overflow = true;
            }
        }
    };
    let mut chunk = [0u8; 64];
    let mut carry = 0usize;
    let mut off = 0usize;
    while off < src.len() || carry > 0 {
        let take = (src.len() - off).min(chunk.len() - carry);
        if take > 0 {
            let _ = src.copy_elements_at(off, &mut chunk[carry..carry + take]);
            off += take;
        }
        let filled = carry + take;
        let at_eof = off == src.len();
        let mut pos = 0usize;
        carry = 0;
        while pos < filled {
            match core::str::from_utf8(&chunk[pos..filled]) {
                Ok(valid) => {
                    for ch in valid.chars() {
                        emit_char(ch);
                    }
                    pos = filled;
                }
                Err(err) => {
                    let good = err.valid_up_to();
                    if good > 0 {
                        if let Ok(valid) = core::str::from_utf8(&chunk[pos..pos + good]) {
                            for ch in valid.chars() {
                                emit_char(ch);
                            }
                        }
                        pos += good;
                    }
                    match err.error_len() {
                        Some(bad) => {
                            some_not_mapped = true;
                            pos += bad.max(1);
                            emit_char('\u{FFFD}');
                        }
                        None if !at_eof => {
                            carry = filled - pos;
                            chunk.copy_within(pos..filled, 0);
                            break;
                        }
                        None => {
                            some_not_mapped = true;
                            pos = filled;
                            emit_char('\u{FFFD}');
                        }
                    }
                }
            }
        }
    }
    let out_bytes = if unicode_dst.is_null() {
        (needed_units * 2) as u32
    } else {
        (written_units * 2) as u32
    };
    // SAFETY: per the contract.
    unsafe { actual_bytes.write_unaligned(out_bytes) };
    const STATUS_SOME_NOT_MAPPED: NTSTATUS = 0x0000_0107;
    if unicode_dst.is_null() {
        if some_not_mapped {
            STATUS_SOME_NOT_MAPPED
        } else {
            STATUS_SUCCESS
        }
    } else if overflow {
        STATUS_BUFFER_TOO_SMALL
    } else if some_not_mapped {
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
        // SAFETY: per the contract.
        unsafe { unicode_src.add(idx).read_unaligned() }
    });
    let mut written = 0usize;
    let mut needed = 0usize;
    let mut overflow = false;
    let mut some_not_mapped = false;
    for res in core::char::decode_utf16(units) {
        let ch = match res {
            Ok(c) => c,
            Err(_) => {
                some_not_mapped = true;
                '\u{FFFD}'
            }
        };
        let mut buf = [0u8; 4];
        let enc = ch.encode_utf8(&mut buf).as_bytes();
        needed += enc.len();
        if !utf8_dst.is_null() && !overflow {
            if written + enc.len() <= utf8_max_bytes as usize {
                // SAFETY: `written + enc.len() <= utf8_max_bytes`.
                unsafe {
                    core::ptr::copy_nonoverlapping(enc.as_ptr(), utf8_dst.add(written), enc.len());
                }
                written += enc.len();
            } else {
                overflow = true;
            }
        }
    }
    let out_bytes = if utf8_dst.is_null() {
        needed as u32
    } else {
        written as u32
    };
    // SAFETY: per the contract.
    unsafe { actual_bytes.write_unaligned(out_bytes) };
    const STATUS_SOME_NOT_MAPPED: NTSTATUS = 0x0000_0107;
    if utf8_dst.is_null() {
        if some_not_mapped {
            STATUS_SOME_NOT_MAPPED
        } else {
            STATUS_SUCCESS
        }
    } else if overflow {
        STATUS_BUFFER_TOO_SMALL
    } else if some_not_mapped {
        STATUS_SOME_NOT_MAPPED
    } else {
        STATUS_SUCCESS
    }
}
