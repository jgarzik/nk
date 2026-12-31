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

/// Allocate a pool buffer of `bytes` bytes (at least 1) for a string and run
/// `work` under [`crate::kcore::seh::drop_on_unwind_preserving_user`].
///
/// The closure receives the raw buffer pointer and returns `(keep, result)`.
/// When `keep` is `true`, ownership of the pool block transfers to the caller;
/// when `keep` is `false` or an SEH exception unwinds out of `work`, the block
/// is freed automatically with SMAP/PAN re-armed. Returns `None` on OOM.
pub(crate) fn with_allocated_buffer<R>(
    bytes: usize,
    work: impl FnOnce(*mut u8) -> (bool, R),
) -> Option<R> {
    let block = pool::PoolBlock::try_alloc(bytes.max(1), TAG).ok()?;
    let ptr = block.as_ptr().cast_mut();
    Some(crate::kcore::seh::drop_on_unwind_preserving_user(
        core::cell::Cell::new(Some(block)),
        |slot| {
            let (keep, result) = work(ptr);
            if keep && let Some(owned) = slot.take() {
                let _ = owned.into_raw();
            }
            result
        },
    ))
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
    with_allocated_buffer(usize::from(maximum), |raw| {
        let to = raw.cast::<u16>();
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
        (true, STATUS_SUCCESS)
    })
    .unwrap_or(STATUS_NO_MEMORY)
}
