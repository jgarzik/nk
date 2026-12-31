//! Counted strings: comparison, upper case, conversion between the ANSI
//! code page and UTF-16, and text forms. The rules are `crate::lib::rtl`; here
//! a driver's strings are read and written in place, one unit at a time.
//!
//! The ANSI code page is Windows-1252 and the upper-case table is
//! `crate::lib::rtl::upcase` (`doc/design/rtl.md`, "Strings").

#![allow(non_snake_case)]

pub(super) use crate::memory::pool;
use nk_ntabi::io::UNICODE_STRING;
use nk_ntabi::status::*;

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

    /// Where unit `at`, or the end, lies.
    pub(crate) fn place(&self, at: usize) -> *const u16 {
        self.buffer.wrapping_add(at)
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

/// Give `string` a pool buffer holding `text`, which is a GUID's or a
/// SID's and so far shorter than a counted string can be, and a
/// terminator.
///
/// # Safety
/// `string` is writable.
pub(crate) unsafe fn allocated(string: *mut UNICODE_STRING, text: &[u16]) -> NTSTATUS {
    let (length, maximum) = crate::lib::rtl::init_unicode_lengths(text.len());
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
