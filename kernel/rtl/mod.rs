//! Runtime-library exports. The logic is in `lib/rtl`.

#![allow(non_snake_case)]

pub(crate) mod atom;
pub(crate) mod avl;
pub(crate) mod bitmap;
pub(crate) mod compress;
pub(crate) mod counted;
pub(crate) mod crt;
pub(crate) mod exports;
pub(crate) mod feature;
pub(crate) mod generic_table;
pub(crate) mod hashtable;
pub(crate) mod heap;
pub(crate) mod image;
pub(crate) mod ip;
pub(crate) mod name;
pub(crate) mod nls;
pub(crate) mod oem;
pub(crate) mod once;
pub(crate) mod persist;
pub(crate) mod prefix;
pub(crate) mod print;
pub(crate) mod range;
pub(crate) mod splay;
pub(crate) mod string;
pub(crate) mod syscalls;

use nk_ntabi::io::UNICODE_STRING;

/// Copy a driver's counted string out of its memory.
///
/// # Safety
/// `us` must be null or point to a `UNICODE_STRING` whose buffer holds
/// `Length` bytes.
pub(crate) unsafe fn copy_unicode(us: *const UNICODE_STRING) -> alloc::vec::Vec<u16> {
    let mut out = alloc::vec::Vec::new();
    if us.is_null() {
        return out;
    }
    // SAFETY: caller guarantees `us` points to a readable `UNICODE_STRING`.
    // Drivers may pack strings, so read unaligned.
    let hdr = unsafe { us.read_unaligned() };
    let (buf, len) = (hdr.Buffer, usize::from(hdr.Length) / 2);
    if !buf.is_null() {
        out.extend((0..len).map(|i| {
            // SAFETY: caller guarantees `buf` holds at least `Length / 2` `u16` units.
            unsafe { buf.wrapping_add(i).read_unaligned() }
        }));
    }
    out
}

/// The Windows version NK presents: 10.0, build 19045, the build its
/// reference machine runs.
pub(crate) const VERSION: (u32, u32, u32) = (10, 0, 19045);

/// The room `RtlDeriveCapabilitySidsFromName` clears in its callers'
/// buffers: a SID of nine and of ten sub-authorities.
const GROUP_SID_ROOM: usize = 0x2C;
const CAPABILITY_SID_ROOM: usize = 0x30;

/// Static NUL-terminated UTF-16 `C:\Windows` returned by [`RtlGetNtSystemRoot`].
static NT_SYSTEM_ROOT: [u16; 11] = [
    b'C' as u16,
    b':' as u16,
    b'\\' as u16,
    b'W' as u16,
    b'i' as u16,
    b'n' as u16,
    b'd' as u16,
    b'o' as u16,
    b'w' as u16,
    b's' as u16,
    0,
];
