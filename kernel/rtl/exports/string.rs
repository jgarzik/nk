//! WDK driver DDI exports extracted from `kernel/rtl/string.rs`.

#![allow(non_snake_case)]

use super::super::string::*;
use crate::lib::rtl::codepage::{self, ANSI_1252};
use crate::memory::pool;
use core::ffi::c_void;
use core::mem::offset_of;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::rtl::{ANSI_STRING, GUID};
use nk_ntabi::status::*;

/// [`RtlCompareMemory`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlcomparememory):
/// how many bytes, from the start, two blocks have in common.
///
/// # Safety
/// Both blocks are readable for `length` bytes.
pub(crate) unsafe extern "C" fn RtlCompareMemory(
    a: *const c_void,
    b: *const c_void,
    length: usize,
) -> usize {
    if length == 0 || a.is_null() || b.is_null() {
        return 0;
    }
    // SAFETY: per the contract; both blocks are readable for `length` bytes.
    unsafe { crate::arch::bytes::compare(a.cast::<u8>(), b.cast::<u8>(), length) }
}

/// [`RtlPrefixUnicodeString`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlprefixunicodestring):
/// whether `string` starts with `prefix`.
///
/// # Safety
/// Both point to counted strings.
pub(crate) unsafe extern "C" fn RtlPrefixUnicodeString(
    prefix: *const UNICODE_STRING,
    string: *const UNICODE_STRING,
    ignore_case: u8,
) -> u8 {
    // SAFETY: caller guarantees `prefix` points to a valid `UNICODE_STRING`.
    let prefix = unsafe { Wide::of(prefix) };
    // SAFETY: caller guarantees `string` points to a valid `UNICODE_STRING`.
    let string = unsafe { Wide::of(string) };
    u8::from(crate::lib::rtl::upcase::prefix_units(
        prefix.units(),
        string.units(),
        ignore_case != 0,
    ))
}

/// [`RtlUpcaseUnicodeChar`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlupcaseunicodechar).
pub(crate) extern "C" fn RtlUpcaseUnicodeChar(character: u16) -> u16 {
    crate::lib::rtl::upcase_char(character)
}

/// BMP 1-to-1 lowercase conversion (`RtlDowncaseUnicodeChar`).
pub(crate) extern "C" fn RtlDowncaseUnicodeChar(character: u16) -> u16 {
    downcase_unicode_char(character)
}

/// [`RtlDowncaseUnicodeString`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtldowncaseunicodestring):
/// the source in lower case, in the destination's buffer or in one allocated
/// for it. The two may be one string.
///
/// # Safety
/// `source` points to a counted string; `destination` is writable and,
/// unless a buffer is to be allocated, its buffer has `MaximumLength` bytes.
pub(crate) unsafe extern "C" fn RtlDowncaseUnicodeString(
    destination: *mut UNICODE_STRING,
    source: *const UNICODE_STRING,
    allocate: u8,
) -> NTSTATUS {
    // SAFETY: caller guarantees `source` points to a valid `UNICODE_STRING`.
    let from = unsafe { Wide::of(source) };
    let length = from.byte_len();
    let convert = |to: *mut u16| {
        for at in 0..from.len() {
            let ch = downcase_unicode_char(from.unit(at));
            // SAFETY: `to` holds at least `from.len()` writable `u16` units;
            // reading each unit before writing allows `source` == `destination`.
            unsafe { to.wrapping_add(at).write_unaligned(ch) };
        }
        let len_slot = destination
            .wrapping_byte_add(offset_of!(UNICODE_STRING, Length))
            .cast::<u16>();
        // SAFETY: caller guarantees `destination` is writable.
        unsafe { len_slot.write_unaligned(length) };
    };
    if allocate != 0 {
        return with_allocated_buffer(usize::from(length), |raw| {
            let to = raw.cast::<u16>();
            // Populate `to` before writing `destination.Buffer` so a source
            // fault never leaves a dangling pointer in `destination`.
            convert(to);
            let max_slot = destination
                .wrapping_byte_add(offset_of!(UNICODE_STRING, MaximumLength))
                .cast::<u16>();
            // SAFETY: caller guarantees `destination` is writable.
            unsafe { max_slot.write_unaligned(length) };
            let buf_slot = destination
                .wrapping_byte_add(offset_of!(UNICODE_STRING, Buffer))
                .cast::<*mut u16>();
            // SAFETY: caller guarantees `destination` is writable.
            unsafe { buf_slot.write_unaligned(to) };
            (true, STATUS_SUCCESS)
        })
        .unwrap_or(STATUS_NO_MEMORY);
    }
    let max_slot = destination
        .wrapping_byte_add(offset_of!(UNICODE_STRING, MaximumLength))
        .cast::<u16>();
    // SAFETY: caller guarantees `destination` points to a valid `UNICODE_STRING`.
    let maximum = unsafe { max_slot.read_unaligned() };
    if crate::lib::rtl::upcase::upcase_string_length(length, maximum).is_none() {
        return STATUS_BUFFER_OVERFLOW;
    }
    let buf_slot = destination
        .wrapping_byte_add(offset_of!(UNICODE_STRING, Buffer))
        .cast::<*mut u16>();
    // SAFETY: caller guarantees `destination` points to a valid `UNICODE_STRING`.
    let to = unsafe { buf_slot.read_unaligned() };
    convert(to);
    STATUS_SUCCESS
}

/// [`RtlUpcaseUnicodeString`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlupcaseunicodestring):
/// the source in upper case, in the destination's buffer or in one
/// allocated for it (which has room for the text and no terminator).
/// The two may be one string.
///
/// # Safety
/// `source` points to a counted string; `destination` is writable and,
/// unless a buffer is to be allocated, its buffer has `MaximumLength`
/// bytes.
pub(crate) unsafe extern "C" fn RtlUpcaseUnicodeString(
    destination: *mut UNICODE_STRING,
    source: *const UNICODE_STRING,
    allocate: u8,
) -> NTSTATUS {
    // SAFETY: caller guarantees `source` points to a valid `UNICODE_STRING`.
    let from = unsafe { Wide::of(source) };
    let length = from.byte_len();
    let convert = |to: *mut u16| {
        for at in 0..from.len() {
            let ch = crate::lib::rtl::upcase_char(from.unit(at));
            // SAFETY: `to` holds at least `from.len()` writable `u16` units;
            // reading each unit before writing allows `source` == `destination`.
            unsafe { to.wrapping_add(at).write_unaligned(ch) };
        }
        let len_slot = destination
            .wrapping_byte_add(offset_of!(UNICODE_STRING, Length))
            .cast::<u16>();
        // SAFETY: caller guarantees `destination` is writable.
        unsafe { len_slot.write_unaligned(length) };
    };
    if allocate != 0 {
        return with_allocated_buffer(usize::from(length), |raw| {
            let to = raw.cast::<u16>();
            // Populate `to` before writing `destination.Buffer` so a source
            // fault never leaves a dangling pointer in `destination`.
            convert(to);
            let max_slot = destination
                .wrapping_byte_add(offset_of!(UNICODE_STRING, MaximumLength))
                .cast::<u16>();
            // SAFETY: caller guarantees `destination` is writable.
            unsafe { max_slot.write_unaligned(length) };
            let buf_slot = destination
                .wrapping_byte_add(offset_of!(UNICODE_STRING, Buffer))
                .cast::<*mut u16>();
            // SAFETY: caller guarantees `destination` is writable.
            unsafe { buf_slot.write_unaligned(to) };
            (true, STATUS_SUCCESS)
        })
        .unwrap_or(STATUS_NO_MEMORY);
    }
    let max_slot = destination
        .wrapping_byte_add(offset_of!(UNICODE_STRING, MaximumLength))
        .cast::<u16>();
    // SAFETY: caller guarantees `destination` points to a valid `UNICODE_STRING`.
    let maximum = unsafe { max_slot.read_unaligned() };
    if crate::lib::rtl::upcase::upcase_string_length(length, maximum).is_none() {
        return STATUS_BUFFER_OVERFLOW;
    }
    let buf_slot = destination
        .wrapping_byte_add(offset_of!(UNICODE_STRING, Buffer))
        .cast::<*mut u16>();
    // SAFETY: caller guarantees `destination` points to a valid `UNICODE_STRING`.
    let to = unsafe { buf_slot.read_unaligned() };
    convert(to);
    STATUS_SUCCESS
}

/// [`RtlMultiByteToUnicodeN`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlmultibytetounicoden):
/// ANSI bytes to UTF-16, as many as fit; no terminator. Bytes that do
/// not fit are left out without a word: the status is `STATUS_SUCCESS`,
/// as on Windows, and the count stored tells how many were converted.
///
/// # Safety
/// `unicode` is writable for `max_bytes` bytes, `multibyte` readable for
/// `bytes`, and `converted` is null or writable.
pub(crate) unsafe extern "C" fn RtlMultiByteToUnicodeN(
    unicode: *mut u16,
    max_bytes: u32,
    converted: *mut u32,
    multibyte: *const u8,
    bytes: u32,
) -> NTSTATUS {
    let chars = codepage::multibyte_to_unicode_chars(max_bytes, bytes);
    for at in 0..chars as usize {
        // SAFETY: caller guarantees `multibyte` is readable for `bytes >= chars` bytes.
        let byte = unsafe { multibyte.wrapping_add(at).read() };
        // SAFETY: caller guarantees `unicode` is writable for `chars` `u16` units.
        unsafe {
            unicode
                .wrapping_add(at)
                .write_unaligned(ANSI_1252.to_unicode(byte));
        }
    }
    if !converted.is_null() {
        // SAFETY: caller guarantees non-null `converted` is writable.
        unsafe { converted.write_unaligned(chars * 2) };
    }
    STATUS_SUCCESS
}

/// [`RtlUnicodeToMultiByteN`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlunicodetomultibyten):
/// UTF-16 to ANSI bytes, as many as fit; no terminator. A character the
/// code page lacks becomes its best fit by Windows' table, or `?`.
///
/// # Safety
/// `multibyte` is writable for `max_bytes` bytes, `unicode` readable for
/// `bytes`, and `converted` is null or writable.
pub(crate) unsafe extern "C" fn RtlUnicodeToMultiByteN(
    multibyte: *mut u8,
    max_bytes: u32,
    converted: *mut u32,
    unicode: *const u16,
    bytes: u32,
) -> NTSTATUS {
    let (chars, all) = codepage::unicode_to_multibyte_chars(max_bytes, bytes);
    for at in 0..chars as usize {
        // SAFETY: caller guarantees `unicode` is readable for `chars` `u16` units.
        let unit = unsafe { unicode.wrapping_add(at).read_unaligned() };
        // SAFETY: caller guarantees `multibyte` is writable for `chars` bytes.
        unsafe { multibyte.wrapping_add(at).write(ANSI_1252.encode(unit)) };
    }
    if !converted.is_null() {
        // SAFETY: caller guarantees non-null `converted` is writable.
        unsafe { converted.write_unaligned(chars) };
    }
    if all {
        STATUS_SUCCESS
    } else {
        STATUS_BUFFER_OVERFLOW
    }
}

/// [`RtlUnicodeStringToAnsiString`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlunicodestringtoansistring):
/// the source in the ANSI code page, terminated, in the destination's
/// buffer or in one allocated for it. A buffer too small gets what
/// fits, terminated, and `STATUS_BUFFER_OVERFLOW`.
///
/// # Safety
/// `source` points to a counted string; `destination` is writable and,
/// unless a buffer is to be allocated, its buffer has `MaximumLength`
/// bytes.
pub(crate) unsafe extern "C" fn RtlUnicodeStringToAnsiString(
    destination: *mut ANSI_STRING,
    source: *const UNICODE_STRING,
    allocate: u8,
) -> NTSTATUS {
    // SAFETY: caller guarantees `source` points to a valid `UNICODE_STRING`.
    let from = unsafe { Wide::of(source) };
    let (whole, needed) = codepage::unicode_to_ansi_lengths(from.byte_len());
    let write_ansi = |to: *mut u8, length: u16| {
        for at in 0..usize::from(length) {
            let byte = ANSI_1252.encode(from.unit(at));
            // SAFETY: `to` is writable for at least `length + 1` bytes.
            unsafe { to.wrapping_add(at).write(byte) };
        }
        // SAFETY: `to` has room for the trailing NUL byte at `length`.
        unsafe { to.wrapping_add(usize::from(length)).write(0) };
        let len_slot = destination
            .wrapping_byte_add(offset_of!(ANSI_STRING, Length))
            .cast::<u16>();
        // SAFETY: caller guarantees `destination` is writable.
        unsafe { len_slot.write_unaligned(length) };
    };
    if allocate != 0 {
        return with_allocated_buffer(usize::from(needed), |to| {
            // Populate `to` before writing `destination.Buffer` so a source
            // fault never leaves a dangling pointer in `destination`.
            write_ansi(to, whole);
            let max_slot = destination
                .wrapping_byte_add(offset_of!(ANSI_STRING, MaximumLength))
                .cast::<u16>();
            // SAFETY: caller guarantees `destination` is writable.
            unsafe { max_slot.write_unaligned(needed) };
            let buf_slot = destination
                .wrapping_byte_add(offset_of!(ANSI_STRING, Buffer))
                .cast::<*mut u8>();
            // SAFETY: caller guarantees `destination` is writable.
            unsafe { buf_slot.write_unaligned(to) };
            (true, STATUS_SUCCESS)
        })
        .unwrap_or(STATUS_NO_MEMORY);
    }
    let max_slot = destination
        .wrapping_byte_add(offset_of!(ANSI_STRING, MaximumLength))
        .cast::<u16>();
    // SAFETY: caller guarantees `destination` points to a valid `ANSI_STRING`.
    let maximum = unsafe { max_slot.read_unaligned() };
    let Some((length, all)) = codepage::unicode_to_ansi_stored(from.byte_len(), maximum) else {
        return STATUS_BUFFER_OVERFLOW;
    };
    let buf_slot = destination
        .wrapping_byte_add(offset_of!(ANSI_STRING, Buffer))
        .cast::<*mut u8>();
    // SAFETY: caller guarantees `destination` points to a valid `ANSI_STRING`.
    let buf = unsafe { buf_slot.read_unaligned() };
    write_ansi(buf, length);
    if all {
        STATUS_SUCCESS
    } else {
        STATUS_BUFFER_OVERFLOW
    }
}

/// [`RtlFreeAnsiString`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfreeansistring):
/// free a string's buffer, which a conversion routine allocated, and
/// empty the string.
///
/// # Safety
/// `string` is a counted string whose buffer is null or from the pool.
pub(crate) unsafe extern "C" fn RtlFreeAnsiString(string: *mut ANSI_STRING) {
    let buf_slot = string
        .wrapping_byte_add(offset_of!(ANSI_STRING, Buffer))
        .cast::<*mut u8>();
    // SAFETY: caller guarantees `string` points to a valid `ANSI_STRING`.
    let buffer = unsafe { buf_slot.read_unaligned() };
    // SAFETY: caller guarantees `string.Buffer` came from the pool and is uniquely owned.
    drop(unsafe { pool::PoolBlock::adopt(buffer) });
    // SAFETY: caller guarantees `string` is writable.
    unsafe {
        string.write_unaligned(ANSI_STRING {
            Length: 0,
            MaximumLength: 0,
            Buffer: core::ptr::null_mut(),
        });
    }
}

/// [`RtlStringFromGUID`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlstringfromguid):
/// the text form of a GUID, braces and lower-case digits, in a buffer
/// the caller frees with `RtlFreeUnicodeString`.
///
/// # Safety
/// `guid` points to a GUID and `string` is writable.
pub(crate) unsafe extern "C" fn RtlStringFromGUID(
    guid: *const GUID,
    string: *mut UNICODE_STRING,
) -> NTSTATUS {
    // SAFETY: caller guarantees `guid` points to a readable `GUID`.
    let guid = unsafe { guid.read_unaligned() };
    let text = crate::lib::rtl::string::guid_text(guid.Data1, guid.Data2, guid.Data3, &guid.Data4);
    // SAFETY: caller guarantees `string` is writable.
    unsafe { allocated(string, &text) }
}
