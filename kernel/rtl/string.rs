//! Counted strings: comparison, upper case, conversion between the ANSI
//! code page and UTF-16, and text forms. The rules are `nk_rtl`; here a
//! driver's strings are read and written in place, one unit at a time.
//!
//! The ANSI code page is Windows-1252 and the upper-case table is
//! `nk_rtl::upcase` (`doc/design/rtl.md`, "Strings").

#![allow(non_snake_case)]

use crate::memory::pool;
use core::ffi::c_void;
use core::mem::offset_of;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::rtl::{ANSI_STRING, GUID};
use nk_ntabi::status::*;
use nk_rtl::codepage::{self, ANSI_1252};

/// Pool tag of strings these routines allocate.
const TAG: u32 = u32::from_le_bytes(*b"Strg");

/// A buffer of `bytes` bytes for a string, from the pool; null without
/// memory. An empty string still gets a block, which the routines that
/// free strings give back.
pub(crate) fn buffer(bytes: usize) -> *mut u8 {
    pool::PoolBlock::try_alloc(bytes.max(1), TAG)
        .map_or(core::ptr::null_mut(), pool::PoolBlock::into_raw)
}

/// A driver's wide string, where it lies, scoped to the lifetime `'a` of the
/// call that vouches for the underlying buffer.
pub(crate) struct Wide<'a> {
    buffer: *const u16,
    /// In units.
    length: usize,
    _lifetime: core::marker::PhantomData<&'a [u16]>,
}

impl<'a> Wide<'a> {
    /// # Safety
    /// `string` points to a counted string whose buffer holds `Length`
    /// bytes, and stays valid for `'a`.
    pub(crate) unsafe fn of(string: *const UNICODE_STRING) -> Self {
        // SAFETY: caller guarantees `string` points to a valid `UNICODE_STRING`.
        // Drivers may pack strings, so read unaligned.
        let hdr = unsafe { string.read_unaligned() };
        Self {
            buffer: hdr.Buffer,
            length: usize::from(hdr.Length) / 2,
            _lifetime: core::marker::PhantomData,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.length
    }

    pub(crate) fn byte_len(&self) -> u16 {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "Wide::of sets length = usize::from(Length) / 2, so length * 2 <= u16::MAX"
        )]
        {
            (self.length * 2) as u16
        }
    }

    pub(crate) fn unit(&self, at: usize) -> u16 {
        assert!(
            at < self.length,
            "Wide::unit index {at} out of bounds for len {}",
            self.length
        );
        // SAFETY: `of`'s contract guarantees `buffer` holds `length` units for `'a`,
        // and `at < self.length` was checked above.
        unsafe { self.buffer.wrapping_add(at).read_unaligned() }
    }

    /// The units in order, each read when it is asked for.
    pub(crate) fn units(&self) -> impl ExactSizeIterator<Item = u16> + '_ {
        (0..self.length).map(|at| self.unit(at))
    }
}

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
    u8::from(nk_rtl::upcase::prefix_units(
        prefix.units(),
        string.units(),
        ignore_case != 0,
    ))
}

/// [`RtlUpcaseUnicodeChar`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlupcaseunicodechar).
pub(crate) extern "C" fn RtlUpcaseUnicodeChar(character: u16) -> u16 {
    nk_rtl::upcase_char(character)
}

/// BMP 1-to-1 lowercase conversion.
pub(crate) fn downcase_unicode_char(character: u16) -> u16 {
    let Some(ch) = char::from_u32(u32::from(character)) else {
        return character;
    };
    let mut it = ch.to_lowercase();
    let Some(first) = it.next() else {
        return character;
    };
    if it.next().is_some() {
        return character;
    }
    u16::try_from(u32::from(first)).unwrap_or(character)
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
    let to = if allocate != 0 {
        let to = buffer(usize::from(length)).cast::<u16>();
        if to.is_null() {
            return STATUS_NO_MEMORY;
        }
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
        to
    } else {
        let max_slot = destination
            .wrapping_byte_add(offset_of!(UNICODE_STRING, MaximumLength))
            .cast::<u16>();
        // SAFETY: caller guarantees `destination` points to a valid `UNICODE_STRING`.
        let maximum = unsafe { max_slot.read_unaligned() };
        if nk_rtl::upcase::upcase_string_length(length, maximum).is_none() {
            return STATUS_BUFFER_OVERFLOW;
        }
        let buf_slot = destination
            .wrapping_byte_add(offset_of!(UNICODE_STRING, Buffer))
            .cast::<*mut u16>();
        // SAFETY: caller guarantees `destination` points to a valid `UNICODE_STRING`.
        unsafe { buf_slot.read_unaligned() }
    };
    for at in 0..from.len() {
        let ch = downcase_unicode_char(from.unit(at));
        // SAFETY: `to` holds at least `from.len()` writable `u16` units; each unit
        // is read before writing the same index so `source` and `destination` may alias.
        unsafe { to.wrapping_add(at).write_unaligned(ch) };
    }
    let len_slot = destination
        .wrapping_byte_add(offset_of!(UNICODE_STRING, Length))
        .cast::<u16>();
    // SAFETY: caller guarantees `destination` is writable.
    unsafe { len_slot.write_unaligned(length) };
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
    let to = if allocate != 0 {
        let to = buffer(usize::from(length)).cast::<u16>();
        if to.is_null() {
            return STATUS_NO_MEMORY;
        }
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
        to
    } else {
        let max_slot = destination
            .wrapping_byte_add(offset_of!(UNICODE_STRING, MaximumLength))
            .cast::<u16>();
        // SAFETY: caller guarantees `destination` points to a valid `UNICODE_STRING`.
        let maximum = unsafe { max_slot.read_unaligned() };
        if nk_rtl::upcase::upcase_string_length(length, maximum).is_none() {
            return STATUS_BUFFER_OVERFLOW;
        }
        let buf_slot = destination
            .wrapping_byte_add(offset_of!(UNICODE_STRING, Buffer))
            .cast::<*mut u16>();
        // SAFETY: caller guarantees `destination` points to a valid `UNICODE_STRING`.
        unsafe { buf_slot.read_unaligned() }
    };
    for at in 0..from.len() {
        let ch = nk_rtl::upcase_char(from.unit(at));
        // SAFETY: `to` holds at least `from.len()` writable `u16` units; each unit
        // is read before writing the same index so `source` and `destination` may alias.
        unsafe { to.wrapping_add(at).write_unaligned(ch) };
    }
    let len_slot = destination
        .wrapping_byte_add(offset_of!(UNICODE_STRING, Length))
        .cast::<u16>();
    // SAFETY: caller guarantees `destination` is writable.
    unsafe { len_slot.write_unaligned(length) };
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
        unsafe {
            multibyte
                .wrapping_add(at)
                .write(ANSI_1252.from_unicode(unit))
        };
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
    let (to, length, all) = if allocate != 0 {
        let to = buffer(usize::from(needed));
        if to.is_null() {
            return STATUS_NO_MEMORY;
        }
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
        (to, whole, true)
    } else {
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
        (buf, length, all)
    };
    for at in 0..usize::from(length) {
        let byte = ANSI_1252.from_unicode(from.unit(at));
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

/// Give `string` a pool buffer holding `text`, which is a GUID's or a
/// SID's and so far shorter than a counted string can be, and a
/// terminator.
///
/// # Safety
/// `string` is writable.
pub(crate) unsafe fn allocated(string: *mut UNICODE_STRING, text: &[u16]) -> NTSTATUS {
    let (length, maximum) = nk_rtl::init_unicode_lengths(text.len());
    let to = buffer(usize::from(maximum)).cast::<u16>();
    if to.is_null() {
        return STATUS_NO_MEMORY;
    }
    for (at, &unit) in text.iter().chain(&[0]).enumerate() {
        // SAFETY: `to` is a fresh pool block of `maximum >= (text.len() + 1) * 2` bytes.
        unsafe { to.wrapping_add(at).write(unit) };
    }
    // SAFETY: caller guarantees `string` is writable.
    unsafe {
        string.write_unaligned(UNICODE_STRING {
            Length: length,
            MaximumLength: maximum,
            Buffer: to,
        });
    }
    STATUS_SUCCESS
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
    let text = nk_rtl::string::guid_text(guid.Data1, guid.Data2, guid.Data3, &guid.Data4);
    // SAFETY: caller guarantees `string` is writable.
    unsafe { allocated(string, &text) }
}
