//! Counted strings a driver initialises, fills, compares and converts:
//! the routines beside those of `string`. The length rules are
//! `nk_rtl::counted`, the conversions `nk_rtl::convert` and
//! `nk_rtl::codepage`; here the characters are moved, in the driver's
//! memory.

#![allow(non_snake_case)]

use super::string::{Wide, buffer};
use core::mem::offset_of;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::rtl::{ANSI_STRING, GUID, STRING, TIME_FIELDS};
use nk_ntabi::status::*;
use nk_rtl::codepage::{self, ANSI_1252, CodePage};
use nk_rtl::counted::{self, DuplicateError, Header};
use nk_rtl::{convert, upcase};

/// A driver's byte string, where it lies, scoped to the lifetime `'a` of the
/// call that vouches for the underlying buffer.
pub(crate) struct Narrow<'a> {
    buffer: *const u8,
    length: usize,
    _lifetime: core::marker::PhantomData<&'a [u8]>,
}

impl<'a> Narrow<'a> {
    /// # Safety
    /// `string` points to a counted string whose buffer holds `Length`
    /// bytes, and stays valid for `'a`.
    pub(crate) unsafe fn of(string: *const STRING) -> Self {
        // SAFETY: caller guarantees `string` points to a valid `STRING`.
        // Drivers may pack strings, so read unaligned.
        let hdr = unsafe { string.read_unaligned() };
        Self {
            buffer: hdr.Buffer,
            length: usize::from(hdr.Length),
            _lifetime: core::marker::PhantomData,
        }
    }

    /// The bytes in order, each read when it is asked for.
    pub(crate) fn bytes(&self) -> impl ExactSizeIterator<Item = u8> + '_ {
        (0..self.length).map(|at| {
            assert!(at < self.length);
            // SAFETY: `of`'s contract guarantees `buffer` holds `length` bytes for `'a`.
            unsafe { self.buffer.wrapping_add(at).read() }
        })
    }
}

/// [`RtlInitString`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlinitstring):
/// point `destination` at the NUL-terminated string `source` without
/// copying it.
///
/// # Safety
/// `destination` is writable; `source` is null or NUL-terminated.
pub(crate) unsafe extern "C" fn RtlInitString(destination: *mut STRING, source: *const u8) {
    let (length, maximum) = if source.is_null() {
        (0, 0)
    } else {
        // SAFETY: the caller guarantees a terminator, and every byte before it is readable.
        let chars = unsafe { crate::arch::bytes::scan8(source, 0, counted::INIT_STRING_SCAN) };
        counted::init_string_lengths(chars)
    };
    // SAFETY: the caller guarantees `destination` is writable.
    unsafe {
        destination.write_unaligned(STRING {
            Length: length,
            MaximumLength: maximum,
            Buffer: source.cast_mut(),
        });
    }
}

/// `RtlxAnsiStringToUnicodeSize`, which the WDK's
/// [`RtlAnsiStringToUnicodeSize`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlansistringtounicodesize)
/// calls: the bytes the string takes in UTF-16, terminator included.
///
/// # Safety
/// `string` points to a counted string.
pub(crate) unsafe extern "C" fn RtlxAnsiStringToUnicodeSize(string: *const ANSI_STRING) -> u32 {
    let len_slot = string
        .wrapping_byte_add(offset_of!(ANSI_STRING, Length))
        .cast::<u16>();
    // SAFETY: caller guarantees `string` points to a valid `ANSI_STRING`.
    codepage::ansi_to_unicode_size(unsafe { len_slot.read_unaligned() })
}

/// `RtlxUnicodeStringToAnsiSize`, which the WDK's
/// [`RtlUnicodeStringToAnsiSize`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlunicodestringtoansisize)
/// calls: the bytes the string takes in the ANSI code page (1 byte per UTF-16
/// unit in SBCS CP1252), NUL terminator included.
///
/// # Safety
/// `string` points to a counted `UNICODE_STRING`.
pub(crate) unsafe extern "C" fn RtlxUnicodeStringToAnsiSize(string: *const UNICODE_STRING) -> u32 {
    let len_slot = string
        .wrapping_byte_add(offset_of!(UNICODE_STRING, Length))
        .cast::<u16>();
    // SAFETY: caller guarantees `string` points to a valid `UNICODE_STRING`.
    u32::from(unsafe { len_slot.read_unaligned() } / 2) + 1
}

/// `RtlAnsiCharToUnicodeChar` (`ntifs.h`): the UTF-16 unit of the
/// character `*source` points to, and `*source` moved past it. Every
/// character of the ANSI page is one byte.
///
/// # Safety
/// `source` points to a pointer to a readable byte.
pub(crate) unsafe extern "C" fn RtlAnsiCharToUnicodeChar(source: *mut *mut u8) -> u16 {
    // SAFETY: caller guarantees `source` is readable.
    let at = unsafe { source.read_unaligned() };
    // SAFETY: caller guarantees `source` is writable.
    unsafe { source.write_unaligned(at.wrapping_add(1)) };
    // SAFETY: caller guarantees `*source` pointed to a readable byte.
    ANSI_1252.to_unicode(unsafe { at.read() })
}

/// Fill `destination` with `bytes` of `page` as UTF-16 and a
/// terminator, in its own buffer or in one allocated for it: the body
/// of `RtlAnsiStringToUnicodeString` and `RtlOemStringToUnicodeString`.
///
/// # Safety
/// `destination` is writable and, unless a buffer is to be allocated,
/// its buffer has `MaximumLength` bytes.
pub(crate) unsafe fn from_narrow(
    destination: *mut UNICODE_STRING,
    bytes: impl ExactSizeIterator<Item = u8>,
    allocate: bool,
    page: &CodePage,
) -> NTSTATUS {
    let Some((length, needed)) = u16::try_from(bytes.len())
        .ok()
        .and_then(codepage::ansi_to_unicode_lengths)
    else {
        return STATUS_INVALID_PARAMETER_2;
    };
    // Windows stores the length before it knows the text fits.
    let len_slot = destination
        .wrapping_byte_add(offset_of!(UNICODE_STRING, Length))
        .cast::<u16>();
    // SAFETY: caller guarantees `destination` is writable.
    unsafe { len_slot.write_unaligned(length) };
    let to = if allocate {
        let max_slot = destination
            .wrapping_byte_add(offset_of!(UNICODE_STRING, MaximumLength))
            .cast::<u16>();
        // SAFETY: caller guarantees `destination` is writable.
        unsafe { max_slot.write_unaligned(needed) };
        let to = buffer(usize::from(needed)).cast::<u16>();
        let buf_slot = destination
            .wrapping_byte_add(offset_of!(UNICODE_STRING, Buffer))
            .cast::<*mut u16>();
        // SAFETY: caller guarantees `destination` is writable.
        unsafe { buf_slot.write_unaligned(to) };
        if to.is_null() {
            return STATUS_NO_MEMORY;
        }
        to
    } else {
        let max_slot = destination
            .wrapping_byte_add(offset_of!(UNICODE_STRING, MaximumLength))
            .cast::<u16>();
        // SAFETY: caller guarantees `destination` points to a readable `UNICODE_STRING`.
        if needed > unsafe { max_slot.read_unaligned() } {
            return STATUS_BUFFER_OVERFLOW;
        }
        let buf_slot = destination
            .wrapping_byte_add(offset_of!(UNICODE_STRING, Buffer))
            .cast::<*mut u16>();
        // SAFETY: caller guarantees `destination` points to a readable `UNICODE_STRING`.
        unsafe { buf_slot.read_unaligned() }
    };
    let mut at = 0;
    for byte in bytes {
        // SAFETY: `to` holds `needed` writable bytes (`bytes.len() + 1` units).
        unsafe { to.wrapping_add(at).write_unaligned(page.to_unicode(byte)) };
        at += 1;
    }
    // SAFETY: `to` has room for the trailing NUL unit at `at`.
    unsafe { to.wrapping_add(at).write_unaligned(0) };
    STATUS_SUCCESS
}

/// [`RtlAnsiStringToUnicodeString`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlansistringtounicodestring):
/// the source as UTF-16, terminated, in the destination's buffer or in
/// one allocated for it, which `RtlFreeUnicodeString` frees. A buffer
/// without room for the text and its terminator gets nothing but the
/// `Length` the text would have, and `STATUS_BUFFER_OVERFLOW`.
///
/// # Safety
/// `source` points to a counted string; `destination` is writable and,
/// unless a buffer is to be allocated, its buffer has `MaximumLength`
/// bytes.
pub(crate) unsafe extern "C" fn RtlAnsiStringToUnicodeString(
    destination: *mut UNICODE_STRING,
    source: *const ANSI_STRING,
    allocate: u8,
) -> NTSTATUS {
    // SAFETY: caller guarantees `source` points to a valid `ANSI_STRING`.
    let from = unsafe { Narrow::of(source) };
    // SAFETY: caller guarantees `destination` is writable per `from_narrow`'s contract.
    unsafe { from_narrow(destination, from.bytes(), allocate != 0, &ANSI_1252) }
}

/// [`RtlIntegerToUnicodeString`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlintegertounicodestring):
/// the digits of `value` in the caller's buffer, as
/// [`RtlAnsiStringToUnicodeString`] stores them.
///
/// # Safety
/// `string` is a counted string whose buffer has `MaximumLength` bytes.
pub(crate) unsafe extern "C" fn RtlIntegerToUnicodeString(
    value: u32,
    base: u32,
    string: *mut UNICODE_STRING,
) -> NTSTATUS {
    let Some((text, count)) = convert::integer_text(value, base) else {
        return STATUS_INVALID_PARAMETER;
    };
    // SAFETY: per the contract.
    unsafe { from_narrow(string, text[..count].iter().copied(), false, &ANSI_1252) }
}

/// `RtlIntegerToUnicode`: format `value` in `base` (0 -> 10, 2, 8, 10, 16) as
/// UTF-16 into `string`, whose capacity is `length` bytes (negative `length`
/// requests zero-padding to `(-length) / 2` wide characters).
///
/// # Safety
/// `string` points to writable storage for `length.unsigned_abs()` bytes.
pub(crate) unsafe extern "C" fn RtlIntegerToUnicode(
    value: u32,
    base: u32,
    length: i32,
    string: *mut u16,
) -> NTSTATUS {
    if string.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some((text, count)) = convert::integer_text(value, base) else {
        return STATUS_INVALID_PARAMETER;
    };
    let (pad, byte_len) = (length < 0, length.unsigned_abs() as usize);
    let max_chars = byte_len / 2;
    if count > max_chars {
        return STATUS_BUFFER_OVERFLOW;
    }
    if pad {
        let zeros = max_chars - count;
        for i in 0..zeros {
            // SAFETY: `i < zeros <= max_chars`, within caller's writable `string`.
            unsafe { string.wrapping_add(i).write_unaligned(u16::from(b'0')) };
        }
        for (i, &b) in text[..count].iter().enumerate() {
            // SAFETY: `zeros + i < max_chars`, within caller's writable `string`.
            unsafe { string.wrapping_add(zeros + i).write_unaligned(u16::from(b)) };
        }
    } else {
        for (i, &b) in text[..count].iter().enumerate() {
            // SAFETY: `i < count <= max_chars`, within caller's writable `string`.
            unsafe { string.wrapping_add(i).write_unaligned(u16::from(b)) };
        }
        if count < max_chars {
            // SAFETY: `count < max_chars`, within caller's writable `string`.
            unsafe { string.wrapping_add(count).write_unaligned(0) };
        }
    }
    STATUS_SUCCESS
}

/// [`RtlUnicodeStringToInteger`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlunicodestringtointeger).
/// What the page leaves open is stated in `nk_rtl::convert`.
///
/// # Safety
/// `string` points to a counted string and `value` is writable.
pub(crate) unsafe extern "C" fn RtlUnicodeStringToInteger(
    string: *const UNICODE_STRING,
    base: u32,
    value: *mut u32,
) -> NTSTATUS {
    let len_slot = string
        .wrapping_byte_add(offset_of!(UNICODE_STRING, Length))
        .cast::<u16>();
    // SAFETY: caller guarantees `string` points to a valid `UNICODE_STRING`.
    let length = unsafe { len_slot.read_unaligned() };
    // SAFETY: caller guarantees `string` points to a valid `UNICODE_STRING`.
    let wide = unsafe { Wide::of(string) };
    let number = convert::unicode_to_integer(length, wide.units(), base);
    // SAFETY: caller guarantees `value` is writable.
    unsafe { value.write_unaligned(number.unwrap_or(0)) };
    match number {
        Some(_) => STATUS_SUCCESS,
        None => STATUS_INVALID_PARAMETER,
    }
}

/// [`RtlAppendUnicodeToString`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlappendunicodetostring):
/// append the NUL-terminated `source` (nothing if it is null), with a
/// terminator if there is room for one. A source too long for a counted
/// string, or one the destination cannot hold, is
/// `STATUS_BUFFER_TOO_SMALL`, as the pinned kernel answers both.
///
/// # Safety
/// `destination` points to a counted string whose buffer has
/// `MaximumLength` bytes; `source` is null or NUL-terminated.
pub(crate) unsafe extern "C" fn RtlAppendUnicodeToString(
    destination: *mut UNICODE_STRING,
    source: *const u16,
) -> NTSTATUS {
    if source.is_null() {
        return STATUS_SUCCESS;
    }
    let mut units = 0usize;
    // SAFETY: caller guarantees `source` is NUL-terminated UTF-16.
    while unsafe { source.wrapping_add(units).read_unaligned() } != 0 {
        units += 1;
    }
    // `RtlInitUnicodeStringEx`'s limit.
    let Ok(from) = u16::try_from(units * 2) else {
        return STATUS_BUFFER_TOO_SMALL;
    };
    if from > 0xFFFC {
        return STATUS_BUFFER_TOO_SMALL;
    }
    // SAFETY: caller guarantees `destination` points to a valid `UNICODE_STRING`.
    let dst = unsafe { destination.read_unaligned() };
    if u32::from(dst.Length) + u32::from(from) > u32::from(dst.MaximumLength) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    let to = dst.Buffer.wrapping_add(usize::from(dst.Length) / 2);
    // SAFETY: `dst.Length + from <= dst.MaximumLength`; `copy` tolerates overlap.
    unsafe { core::ptr::copy(source.cast::<u8>(), to.cast::<u8>(), usize::from(from)) };
    let total = dst.Length + from;
    let len_slot = destination
        .wrapping_byte_add(offset_of!(UNICODE_STRING, Length))
        .cast::<u16>();
    // SAFETY: caller guarantees `destination` is writable.
    unsafe { len_slot.write_unaligned(total) };
    if u32::from(total) + 1 < u32::from(dst.MaximumLength) {
        // SAFETY: `total + 2 <= dst.MaximumLength`, so the NUL unit at `to + units` fits.
        unsafe { to.wrapping_add(units).write_unaligned(0) };
    }
    STATUS_SUCCESS
}

/// [`RtlAppendUnicodeStringToString`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlappendunicodestringtostring).
///
/// # Safety
/// Both point to counted strings, and the destination's buffer has
/// `MaximumLength` bytes.
pub(crate) unsafe extern "C" fn RtlAppendUnicodeStringToString(
    destination: *mut UNICODE_STRING,
    source: *const UNICODE_STRING,
) -> NTSTATUS {
    // SAFETY: caller guarantees `source` points to a valid `UNICODE_STRING`.
    let src = unsafe { source.read_unaligned() };
    // SAFETY: caller guarantees `destination` points to a valid `UNICODE_STRING`.
    let dst = unsafe { destination.read_unaligned() };
    let Some((total, terminate)) = counted::append(dst.Length, dst.MaximumLength, src.Length)
    else {
        return STATUS_BUFFER_TOO_SMALL;
    };
    if src.Length != 0 {
        // The end of the text, at a whole unit as Windows takes it.
        let to = dst.Buffer.wrapping_add(usize::from(dst.Length) / 2);
        // The two may overlap.
        // SAFETY: `counted::append` verified `src.Length` fits within `dst.MaximumLength`.
        unsafe {
            core::ptr::copy(
                src.Buffer.cast::<u8>(),
                to.cast::<u8>(),
                usize::from(src.Length),
            );
        }
        let len_slot = destination
            .wrapping_byte_add(offset_of!(UNICODE_STRING, Length))
            .cast::<u16>();
        // SAFETY: caller guarantees `destination` is writable.
        unsafe { len_slot.write_unaligned(total) };
        if terminate {
            // SAFETY: `terminate` is true only when `total + 2 <= dst.MaximumLength`.
            unsafe {
                to.wrapping_add(usize::from(src.Length) / 2)
                    .write_unaligned(0)
            };
        }
    }
    STATUS_SUCCESS
}

/// [`RtlCopyUnicodeString`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlcopyunicodestring):
/// as much of the source as the destination's buffer holds; no source
/// empties the destination.
///
/// # Safety
/// `destination` is a counted string whose buffer has `MaximumLength`
/// bytes; `source` is null or points to a counted string.
pub(crate) unsafe extern "C" fn RtlCopyUnicodeString(
    destination: *mut UNICODE_STRING,
    source: *const UNICODE_STRING,
) {
    let len_slot = destination
        .wrapping_byte_add(offset_of!(UNICODE_STRING, Length))
        .cast::<u16>();
    if source.is_null() {
        // SAFETY: caller guarantees `destination` is writable.
        unsafe { len_slot.write_unaligned(0) };
        return;
    }
    // SAFETY: caller guarantees `destination` points to a valid `UNICODE_STRING`.
    let dst = unsafe { destination.read_unaligned() };
    // SAFETY: caller guarantees `source` points to a valid `UNICODE_STRING`.
    let src = unsafe { source.read_unaligned() };
    let (length, terminate) = counted::copy(src.Length, dst.MaximumLength);
    // SAFETY: caller guarantees `destination` is writable.
    unsafe { len_slot.write_unaligned(length) };
    // SAFETY: `length <= src.Length` and `length <= dst.MaximumLength`; `copy` tolerates overlap.
    unsafe {
        core::ptr::copy(
            src.Buffer.cast::<u8>(),
            dst.Buffer.cast::<u8>(),
            usize::from(length),
        );
    }
    if terminate {
        // SAFETY: `terminate` is true only when `length + 2 <= dst.MaximumLength`.
        unsafe {
            dst.Buffer
                .wrapping_add(usize::from(length) / 2)
                .write_unaligned(0)
        };
    }
}

/// [`RtlDuplicateUnicodeString`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlduplicateunicodestring):
/// a copy of the source in a buffer from the pool, which
/// `RtlFreeUnicodeString` frees.
///
/// # Safety
/// `source` is null or points to a counted string; `destination` is
/// null or writable.
pub(crate) unsafe extern "C" fn RtlDuplicateUnicodeString(
    flags: u32,
    source: *const UNICODE_STRING,
    destination: *mut UNICODE_STRING,
) -> NTSTATUS {
    if destination.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let header = (!source.is_null()).then(|| {
        // SAFETY: caller guarantees non-null `source` points to a valid `UNICODE_STRING`.
        let src = unsafe { source.read_unaligned() };
        Header {
            length: src.Length,
            maximum: src.MaximumLength,
            buffer_is_null: src.Buffer.is_null(),
        }
    });
    let (length, maximum) = match counted::duplicate(flags, header) {
        Ok(lengths) => lengths,
        Err(DuplicateError::InvalidParameter) => return STATUS_INVALID_PARAMETER,
        Err(DuplicateError::NameTooLong) => return STATUS_NAME_TOO_LONG,
    };
    let mut to = core::ptr::null_mut();
    if maximum != 0 {
        to = buffer(usize::from(maximum)).cast::<u16>();
        if to.is_null() {
            return STATUS_NO_MEMORY;
        }
        if length != 0 {
            // SAFETY: `length != 0` implies `source` was non-null and valid.
            let from = unsafe { Wide::of(source) };
            for at in 0..from.len() {
                // SAFETY: `to` is a fresh pool block of `maximum >= length` bytes.
                unsafe { to.wrapping_add(at).write(from.unit(at)) };
            }
        }
        if maximum > length {
            // SAFETY: `maximum > length` leaves room for the trailing NUL unit.
            unsafe { to.wrapping_add(usize::from(length) / 2).write(0) };
        }
    }
    // SAFETY: caller guarantees `destination` is writable.
    unsafe {
        destination.write_unaligned(UNICODE_STRING {
            Length: length,
            MaximumLength: maximum,
            Buffer: to,
        });
    }
    STATUS_SUCCESS
}

/// [`RtlCompareString`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlcomparestring).
///
/// # Safety
/// Both point to counted strings.
pub(crate) unsafe extern "C" fn RtlCompareString(
    a: *const STRING,
    b: *const STRING,
    ignore_case: u8,
) -> i32 {
    // SAFETY: caller guarantees `a` points to a valid `STRING`.
    let a = unsafe { Narrow::of(a) };
    // SAFETY: caller guarantees `b` points to a valid `STRING`.
    let b = unsafe { Narrow::of(b) };
    codepage::compare_string(&ANSI_1252, a.bytes(), b.bytes(), ignore_case != 0)
}

/// [`RtlCompareUnicodeString`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlcompareunicodestring).
///
/// # Safety
/// Both point to counted strings.
pub(crate) unsafe extern "C" fn RtlCompareUnicodeString(
    a: *const UNICODE_STRING,
    b: *const UNICODE_STRING,
    ignore_case: u8,
) -> i32 {
    // SAFETY: caller guarantees `a` points to a valid `UNICODE_STRING`.
    let a = unsafe { Wide::of(a) };
    // SAFETY: caller guarantees `b` points to a valid `UNICODE_STRING`.
    let b = unsafe { Wide::of(b) };
    upcase::compare_units(a.units(), b.units(), ignore_case != 0)
}

/// [`RtlEqualUnicodeString`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlequalunicodestring).
///
/// # Safety
/// Both point to counted strings.
pub(crate) unsafe extern "C" fn RtlEqualUnicodeString(
    a: *const UNICODE_STRING,
    b: *const UNICODE_STRING,
    ignore_case: u8,
) -> u8 {
    // SAFETY: caller guarantees `a` points to a valid `UNICODE_STRING`.
    let a = unsafe { Wide::of(a) };
    // SAFETY: caller guarantees `b` points to a valid `UNICODE_STRING`.
    let b = unsafe { Wide::of(b) };
    u8::from(upcase::equal_units(a.units(), b.units(), ignore_case != 0))
}

/// [`RtlGUIDFromString`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlguidfromstring).
/// A string that is not a GUID's leaves `guid` as it was.
///
/// # Safety
/// `string` points to a counted string and `guid` is writable.
pub(crate) unsafe extern "C" fn RtlGUIDFromString(
    string: *const UNICODE_STRING,
    guid: *mut GUID,
) -> NTSTATUS {
    // SAFETY: caller guarantees `string` points to a valid `UNICODE_STRING`.
    let wide = unsafe { Wide::of(string) };
    let Some((data1, data2, data3, data4)) = convert::guid_from_text(wide.units()) else {
        return STATUS_INVALID_PARAMETER;
    };
    // SAFETY: caller guarantees `guid` is writable.
    unsafe {
        guid.write_unaligned(GUID {
            Data1: data1,
            Data2: data2,
            Data3: data3,
            Data4: data4,
        });
    }
    STATUS_SUCCESS
}

/// [`RtlTimeToTimeFields`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtltimetotimefields).
///
/// # Safety
/// `time` is readable and `fields` writable.
pub(crate) unsafe extern "C" fn RtlTimeToTimeFields(time: *const i64, fields: *mut TIME_FIELDS) {
    // SAFETY: caller guarantees `time` is readable.
    let raw_time = unsafe { time.read_unaligned() }.cast_unsigned();
    let [
        year,
        month,
        day,
        hour,
        minute,
        second,
        milliseconds,
        weekday,
    ] = convert::time_fields(raw_time);
    // SAFETY: caller guarantees `fields` is writable.
    unsafe {
        fields.write_unaligned(TIME_FIELDS {
            Year: year,
            Month: month,
            Day: day,
            Hour: hour,
            Minute: minute,
            Second: second,
            Milliseconds: milliseconds,
            Weekday: weekday,
        });
    }
}

/// [`RtlTimeToElapsedTimeFields`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtltimetoelapsedtimefields):
/// split an elapsed 100 ns interval into days, hours, minutes, seconds, and
/// milliseconds (`Year`, `Month`, and `Weekday` are set to 0).
///
/// # Safety
/// `time` is readable and `fields` is writable.
pub(crate) unsafe extern "C" fn RtlTimeToElapsedTimeFields(
    time: *const i64,
    fields: *mut TIME_FIELDS,
) {
    // SAFETY: caller guarantees `time` is readable.
    let raw_time = unsafe { time.read_unaligned() }.cast_unsigned();
    let [
        year,
        month,
        day,
        hour,
        minute,
        second,
        milliseconds,
        weekday,
    ] = convert::elapsed_time_fields(raw_time);
    // SAFETY: caller guarantees `fields` is writable.
    unsafe {
        fields.write_unaligned(TIME_FIELDS {
            Year: year,
            Month: month,
            Day: day,
            Hour: hour,
            Minute: minute,
            Second: second,
            Milliseconds: milliseconds,
            Weekday: weekday,
        });
    }
}

/// [`RtlTimeFieldsToTime`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtltimefieldstotime):
/// the time the fields name; false, the time left alone, for fields
/// Windows refuses (`nk_rtl::convert::fields_time`). The weekday is not
/// looked at. NK keeps no leap seconds, as Windows without them.
///
/// # Safety
/// `fields` is readable and `time` writable.
pub(crate) unsafe extern "C" fn RtlTimeFieldsToTime(
    fields: *const TIME_FIELDS,
    time: *mut i64,
) -> u8 {
    // SAFETY: caller guarantees `fields` is readable.
    let f = unsafe { fields.read_unaligned() };
    match convert::fields_time([
        f.Year,
        f.Month,
        f.Day,
        f.Hour,
        f.Minute,
        f.Second,
        f.Milliseconds,
        f.Weekday,
    ]) {
        Some(t) => {
            // SAFETY: caller guarantees `time` is writable.
            unsafe { time.write_unaligned(t as i64) };
            1
        }
        None => 0,
    }
}

/// `RtlComputeCrc32` (exported, not documented): the CRC-32 of a block,
/// carried on from the sum of what came before it.
///
/// # Safety
/// `buffer` is readable for `length` bytes.
pub(crate) unsafe extern "C" fn RtlComputeCrc32(
    partial: u32,
    buffer: *const u8,
    length: u32,
) -> u32 {
    // SAFETY: caller guarantees `buffer` is readable for `length` bytes.
    let bytes = (0..length as usize).map(|at| unsafe { buffer.wrapping_add(at).read() });
    convert::crc32(partial, bytes)
}

/// [`RtlCompareUnicodeStrings`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlcompareunicodestrings):
/// compare two UTF-16 buffers of `len1` and `len2` `WCHAR`s.
///
/// # Safety
/// `s1` holds `len1` readable `u16`s; `s2` holds `len2` readable `u16`s.
pub(crate) unsafe extern "C" fn RtlCompareUnicodeStrings(
    s1: *const u16,
    len1: usize,
    s2: *const u16,
    len2: usize,
    case_insensitive: u8,
) -> i32 {
    let common = len1.min(len2);
    let fold = case_insensitive != 0;
    for i in 0..common {
        // SAFETY: `i < common <= len1`, within `s1`.
        let mut a = unsafe { s1.wrapping_add(i).read_unaligned() };
        // SAFETY: `i < common <= len2`, within `s2`.
        let mut b = unsafe { s2.wrapping_add(i).read_unaligned() };
        if fold {
            a = nk_rtl::upcase_char(a);
            b = nk_rtl::upcase_char(b);
        }
        if a != b {
            return i32::from(a) - i32::from(b);
        }
    }
    len1.cmp(&len2) as i32
}

/// [`RtlEqualString`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlequalstring):
/// whether two counted byte strings match.
///
/// # Safety
/// `s1` and `s2` point to valid `STRING`s.
pub(crate) unsafe extern "C" fn RtlEqualString(
    s1: *const nk_ntabi::rtl::STRING,
    s2: *const nk_ntabi::rtl::STRING,
    case_insensitive: u8,
) -> u8 {
    // SAFETY: caller guarantees `s1` points to a valid `STRING`.
    let a = unsafe { s1.read_unaligned() };
    // SAFETY: caller guarantees `s2` points to a valid `STRING`.
    let b = unsafe { s2.read_unaligned() };
    if a.Length != b.Length {
        return 0;
    }
    let fold = case_insensitive != 0;
    for i in 0..usize::from(a.Length) {
        // SAFETY: `i < a.Length`, within `a.Buffer`.
        let mut x = unsafe { a.Buffer.wrapping_add(i).read() };
        // SAFETY: `i < b.Length`, within `b.Buffer`.
        let mut y = unsafe { b.Buffer.wrapping_add(i).read() };
        if fold {
            x = x.to_ascii_uppercase();
            y = y.to_ascii_uppercase();
        }
        if x != y {
            return 0;
        }
    }
    1
}

/// [`RtlCreateUnicodeString`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlcreateunicodestring):
/// allocate a pool-backed copy of NUL-terminated `source` into `destination`.
///
/// # Safety
/// `destination` is writable; `source` is null or NUL-terminated UTF-16.
pub(crate) unsafe extern "C" fn RtlCreateUnicodeString(
    destination: *mut UNICODE_STRING,
    source: *const u16,
) -> u8 {
    if destination.is_null() {
        return 0;
    }
    if source.is_null() {
        // SAFETY: caller guarantees `destination` is writable.
        unsafe {
            destination.write_unaligned(UNICODE_STRING {
                Length: 0,
                MaximumLength: 0,
                Buffer: core::ptr::null_mut(),
            });
        }
        return 1;
    }
    let mut len = 0usize;
    while len < nk_rtl::MAX_INIT_LENGTH / 2 {
        // SAFETY: caller guarantees `source` is NUL-terminated UTF-16.
        if unsafe { source.wrapping_add(len).read_unaligned() } == 0 {
            break;
        }
        len += 1;
    }
    let (byte_len, max_len) = nk_rtl::init_unicode_lengths(len);
    let Ok(buf_block) = crate::memory::pool::PoolBlock::try_alloc(
        usize::from(max_len),
        u32::from_le_bytes(*b"Strg"),
    ) else {
        return 0;
    };
    let buf = buf_block.into_raw().cast::<u16>();
    for i in 0..len {
        // SAFETY: `i < len`, before `source`'s NUL terminator.
        let ch = unsafe { source.wrapping_add(i).read_unaligned() };
        // SAFETY: `buf` is a fresh pool block holding `len + 1` `u16` units.
        unsafe { buf.wrapping_add(i).write(ch) };
    }
    // SAFETY: `buf` holds `len + 1` `u16` units.
    unsafe { buf.wrapping_add(len).write(0) };
    // SAFETY: caller guarantees `destination` is writable.
    unsafe {
        destination.write_unaligned(UNICODE_STRING {
            Length: byte_len,
            MaximumLength: max_len,
            Buffer: buf,
        });
    }
    1
}

/// [`RtlInt64ToUnicodeString`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlint64tounicodestring).
///
/// # Safety
/// `string` points to a `UNICODE_STRING` whose buffer holds `MaximumLength` bytes.
pub(crate) unsafe extern "C" fn RtlInt64ToUnicodeString(
    value: u64,
    base: u32,
    string: *mut UNICODE_STRING,
) -> NTSTATUS {
    let Some((digits, count)) = convert::int64_text(value, base) else {
        return STATUS_INVALID_PARAMETER;
    };
    // SAFETY: caller guarantees `string` points to a readable `UNICODE_STRING`.
    let mut header = unsafe { string.read_unaligned() };
    let bytes = count * 2;
    if usize::from(header.MaximumLength) < bytes || header.Buffer.is_null() {
        return STATUS_BUFFER_OVERFLOW;
    }
    for (i, &b) in digits[..count].iter().enumerate() {
        // SAFETY: `bytes <= header.MaximumLength`, so `i < count` is within `header.Buffer`.
        unsafe { header.Buffer.wrapping_add(i).write_unaligned(u16::from(b)) };
    }
    if usize::from(header.MaximumLength) >= bytes + 2 {
        // SAFETY: `bytes + 2 <= header.MaximumLength`, so NUL fits at `count`.
        unsafe { header.Buffer.wrapping_add(count).write_unaligned(0) };
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "bytes <= header.MaximumLength <= u16::MAX"
    )]
    {
        header.Length = bytes as u16;
    }
    // SAFETY: caller guarantees `string` is writable.
    unsafe { string.write_unaligned(header) };
    STATUS_SUCCESS
}

/// [`RtlCharToInteger`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlchartointeger).
///
/// # Safety
/// `string` is NUL-terminated; `value` is writable.
pub(crate) unsafe extern "C" fn RtlCharToInteger(
    string: *const u8,
    base: u32,
    value: *mut u32,
) -> NTSTATUS {
    if string.is_null() || value.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mut units = alloc::vec::Vec::new();
    let mut p = string;
    while units.len() < usize::from(u16::MAX / 2) {
        // SAFETY: per the contract.
        let b = unsafe { p.read() };
        if b == 0 {
            break;
        }
        units.push(u16::from(b));
        p = p.wrapping_add(1);
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "units.len() is bounded by u16::MAX / 2"
    )]
    let byte_len = (units.len() * 2) as u16;
    match convert::unicode_to_integer(byte_len, units.into_iter(), base) {
        Some(v) => {
            // SAFETY: checked non-null; per the contract.
            unsafe { value.write_unaligned(v) };
            STATUS_SUCCESS
        }
        None => STATUS_INVALID_PARAMETER,
    }
}

/// [`RtlIsNameLegalDOS8Dot3`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlisnamelegaldos8dot3).
///
/// # Safety
/// `name` is a valid `UNICODE_STRING`; `oem_name` and `name_contains_spaces`
/// are null or writable.
pub(crate) unsafe extern "C" fn RtlIsNameLegalDOS8Dot3(
    name: *const UNICODE_STRING,
    oem_name: *mut nk_ntabi::rtl::STRING,
    name_contains_spaces: *mut u8,
) -> u8 {
    if name.is_null() {
        return 0;
    }
    // SAFETY: per the contract.
    let units = unsafe { super::copy_unicode(name) };
    let Ok(mut oem_bytes) = crate::rt::try_vec_with_capacity::<u8>(units.len()) else {
        return 0;
    };
    for &u in &units {
        if u > 0x7F {
            return 0;
        }
        #[expect(clippy::cast_possible_truncation, reason = "u <= 0x7F checked above")]
        oem_bytes.push((u as u8).to_ascii_uppercase());
    }
    let has_spaces = oem_bytes.contains(&b' ');
    if !name_contains_spaces.is_null() {
        // SAFETY: per the contract.
        unsafe { name_contains_spaces.write(u8::from(has_spaces)) };
    }
    if !nk_rtl::fatname::is_fat_legal(&oem_bytes, false) {
        return 0;
    }
    if !oem_name.is_null() {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "FAT 8.3 name length is at most 12 bytes"
        )]
        let oem_len = oem_bytes.len() as u16;
        // SAFETY: caller guarantees non-null `oem_name` is readable.
        let mut dest = unsafe { oem_name.read_unaligned() };
        if dest.Buffer.is_null() {
            let Ok(buf_block) = crate::memory::pool::PoolBlock::try_alloc(
                oem_bytes.len() + 1,
                u32::from_le_bytes(*b"Oem8"),
            ) else {
                return 0;
            };
            dest.Buffer = buf_block.into_raw();
            dest.MaximumLength = oem_len + 1;
        }
        if usize::from(dest.MaximumLength) < oem_bytes.len() {
            return 0;
        }
        for (i, &b) in oem_bytes.iter().enumerate() {
            // SAFETY: `i < oem_bytes.len() <= dest.MaximumLength`, within `dest.Buffer`.
            unsafe { dest.Buffer.wrapping_add(i).write(b) };
        }
        dest.Length = oem_len;
        // SAFETY: caller guarantees non-null `oem_name` is writable.
        unsafe { oem_name.write_unaligned(dest) };
    }
    1
}

/// [`RtlSecondsSince1970ToTime`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlsecondssince1970totime):
/// convert seconds since 1970-01-01 to NT 100 ns time since 1601-01-01.
///
/// # Safety
/// `time` is writable.
pub(crate) unsafe extern "C" fn RtlSecondsSince1970ToTime(elapsed_seconds: u32, time: *mut i64) {
    const EPOCH_DIFF_SECS: u64 = 11_644_473_600;
    const TICKS_PER_SEC: u64 = 10_000_000;
    let nt = (u64::from(elapsed_seconds) + EPOCH_DIFF_SECS) * TICKS_PER_SEC;
    // SAFETY: per the contract.
    unsafe { time.write_unaligned(nt as i64) };
}

/// [`RtlSystemTimeToLocalTime`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlsystemtimetolocaltime):
/// convert UTC system time to local time (NK runs UTC, bias 0).
///
/// # Safety
/// `system_time` is readable and `local_time` is writable.
pub(crate) unsafe extern "C" fn RtlSystemTimeToLocalTime(
    system_time: *const i64,
    local_time: *mut i64,
) -> NTSTATUS {
    // SAFETY: caller guarantees `system_time` is readable.
    let val = unsafe { system_time.read_unaligned() };
    // SAFETY: caller guarantees `local_time` is writable.
    unsafe { local_time.write_unaligned(val) };
    STATUS_SUCCESS
}

/// `RtlQueryPackageIdentity`: query the AppX package identity associated with a
/// token. NK runs no packaged MSIX/AppX processes, so this reports unpackaged
/// (`*packaged = 0` when non-null) and returns `STATUS_NOT_FOUND`.
///
/// # Safety
/// Non-null output pointers must be writable.
pub(crate) unsafe extern "C" fn RtlQueryPackageIdentity(
    _token_handle: *mut core::ffi::c_void,
    _package_full_name: *mut u16,
    _package_size: *mut usize,
    _package_relative_app_id: *mut u16,
    _app_id_size: *mut usize,
    packaged: *mut u8,
) -> NTSTATUS {
    if !packaged.is_null() {
        // SAFETY: per the contract.
        unsafe { packaged.write_unaligned(0) };
    }
    STATUS_NOT_FOUND
}
