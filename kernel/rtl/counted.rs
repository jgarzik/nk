//! Counted strings a driver initialises, fills, compares and converts:
//! the routines beside those of `string`. The length rules are
//! `crate::lib::rtl::counted`, the conversions `crate::lib::rtl::convert` and
//! `crate::lib::rtl::codepage`; here the characters are moved, in the driver's
//! memory.

#![allow(non_snake_case)]

use super::string::with_allocated_buffer;
pub(super) use crate::lib::rtl::codepage::{self, CodePage};
pub(super) use core::mem::offset_of;
pub(super) use nk_ntabi::io::UNICODE_STRING;
pub(super) use nk_ntabi::rtl::STRING;
pub(super) use nk_ntabi::status::*;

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
    let write_units = |to: *mut u16| {
        let mut at = 0;
        for byte in bytes {
            // SAFETY: `to` holds `needed` writable bytes (`bytes.len() + 1` units).
            unsafe { to.wrapping_add(at).write_unaligned(page.to_unicode(byte)) };
            at += 1;
        }
        // SAFETY: `to` has room for the trailing NUL unit at `at`.
        unsafe { to.wrapping_add(at).write_unaligned(0) };
    };
    if allocate {
        let max_slot = destination
            .wrapping_byte_add(offset_of!(UNICODE_STRING, MaximumLength))
            .cast::<u16>();
        let buf_slot = destination
            .wrapping_byte_add(offset_of!(UNICODE_STRING, Buffer))
            .cast::<*mut u16>();
        let Some(status) = with_allocated_buffer(usize::from(needed), |raw| {
            let to = raw.cast::<u16>();
            // Fill the pool buffer before publishing `destination.Buffer` so a
            // faulting source read never leaves a dangling pointer behind.
            write_units(to);
            // SAFETY: caller guarantees `destination` is writable.
            unsafe { max_slot.write_unaligned(needed) };
            // SAFETY: caller guarantees `destination` is writable.
            unsafe { buf_slot.write_unaligned(to) };
            (true, STATUS_SUCCESS)
        }) else {
            // SAFETY: caller guarantees `destination` is writable.
            unsafe { max_slot.write_unaligned(needed) };
            // SAFETY: caller guarantees `destination` is writable.
            unsafe { buf_slot.write_unaligned(core::ptr::null_mut()) };
            return STATUS_NO_MEMORY;
        };
        return status;
    }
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
    let to = unsafe { buf_slot.read_unaligned() };
    write_units(to);
    STATUS_SUCCESS
}
