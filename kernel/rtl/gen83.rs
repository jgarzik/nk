//! [`RtlGenerate8dot3Name`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlgenerate8dot3name):
//! the next short name for a long one, by the rules of `nk_rtl::gen83`.

#![allow(non_snake_case)]

use super::string::Wide;
use alloc::vec::Vec;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::rtl::GENERATE_NAME_CONTEXT;
use nk_ntabi::status::*;
use nk_rtl::gen83;

/// `RtlGenerate8dot3Name`: the context, which the caller zeroed before
/// its first call for this long name, carries the base, the extension
/// and the last number. The short name goes in the caller's buffer,
/// which has room for twelve characters; its `Length` is set.
///
/// # Safety
/// `name` points to a counted string; `context` is writable; `short` is a
/// counted string whose buffer holds twelve characters.
pub(crate) unsafe extern "C" fn RtlGenerate8dot3Name(
    name: *const UNICODE_STRING,
    allow_extended: u8,
    context: *mut GENERATE_NAME_CONTEXT,
    short: *mut UNICODE_STRING,
) -> NTSTATUS {
    // SAFETY: caller guarantees `name` points to a valid `UNICODE_STRING`.
    let long: Vec<u16> = unsafe { Wide::of(name) }.units().collect();
    // SAFETY: caller guarantees `context` points to a valid `GENERATE_NAME_CONTEXT`.
    let mut ctx = unsafe { context.read_unaligned() };
    let mut out = [0u16; gen83::MAX_SHORT];
    let made = gen83::generate(
        &long,
        allow_extended != 0,
        crate::fsrtl::safe_extensions(),
        &mut ctx,
        &mut out,
    );
    // SAFETY: caller guarantees `context` is writable.
    unsafe { context.write_unaligned(ctx) };
    let (Ok(length) | Err(length)) = made;
    let buf_slot = short
        .wrapping_byte_add(core::mem::offset_of!(UNICODE_STRING, Buffer))
        .cast::<*mut u16>();
    // SAFETY: caller guarantees `short` points to a valid `UNICODE_STRING`.
    let buffer = unsafe { buf_slot.read_unaligned() };
    for (at, &c) in out[..length].iter().enumerate() {
        // SAFETY: caller guarantees `short.Buffer` holds at least 12 `u16` units.
        unsafe { buffer.wrapping_add(at).write_unaligned(c) };
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "8.3 short name is at most 12 UTF-16 units (24 bytes)"
    )]
    let byte_len = (length * 2) as u16;
    let len_slot = short
        .wrapping_byte_add(core::mem::offset_of!(UNICODE_STRING, Length))
        .cast::<u16>();
    // SAFETY: caller guarantees `short` is writable.
    unsafe { len_slot.write_unaligned(byte_len) };
    match made {
        Ok(_) => STATUS_SUCCESS,
        Err(_) => STATUS_FILE_SYSTEM_LIMITATION,
    }
}
