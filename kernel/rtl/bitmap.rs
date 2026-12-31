//! Bitmaps. The header and the buffer are the driver's memory; the
//! rules are `crate::lib::rtl::bitmap`, which is handed the buffer to read and
//! write through raw pointers ([`Driver`]). Nothing is kept here. The
//! caller serialises the calls on one bitmap, as on Windows, except the
//! interlocked ones, which change a `ULONG` at a time atomically.

#![allow(non_snake_case)]

use core::sync::atomic::{AtomicU32, AtomicU64};
use nk_ntabi::rtl::{RTL_BITMAP, RTL_BITMAP_EX};

pub(super) mod adapter {
    use crate::lib::rtl::bitmap::{Bits, Bits64};

    /// A driver's 32-bit bitmap buffer with a hard byte bound.
    ///
    /// # Invariants
    /// - `ptr` is valid for unaligned reads/writes over `[ptr, ptr + len_bytes)`
    ///   (or may be null when `len_bytes == 0`) for the lifetime of this adapter.
    pub(in crate::rtl) struct Driver {
        ptr: *mut u32,
        len_bytes: usize,
    }

    impl Driver {
        /// # Safety
        /// `ptr` must be valid for reads/writes of `len_bytes` bytes (or null
        /// when `len_bytes == 0`) for the duration of this adapter.
        pub(in crate::rtl) unsafe fn new(ptr: *mut u32, len_bytes: usize) -> Self {
            Self { ptr, len_bytes }
        }

        pub(in crate::rtl) fn ptr(&self) -> *mut u32 {
            self.ptr
        }
    }

    impl Bits for Driver {
        fn byte(&self, index: usize) -> u8 {
            assert!(
                index < self.len_bytes,
                "bitmap::Driver::byte index {index} out of bounds for {} bytes",
                self.len_bytes
            );
            // SAFETY: `Driver::new` guarantees `ptr` covers `len_bytes` bytes.
            unsafe { self.ptr.cast::<u8>().wrapping_add(index).read() }
        }

        fn set_byte(&mut self, index: usize, value: u8) {
            assert!(
                index < self.len_bytes,
                "bitmap::Driver::set_byte index {index} out of bounds for {} bytes",
                self.len_bytes
            );
            // SAFETY: `Driver::new` guarantees `ptr` covers `len_bytes` writable bytes.
            unsafe { self.ptr.cast::<u8>().wrapping_add(index).write(value) }
        }

        fn word(&self, index: usize) -> u32 {
            assert!(
                index
                    .checked_add(1)
                    .and_then(|n| n.checked_mul(4))
                    .is_some_and(|e| e <= self.len_bytes),
                "bitmap::Driver::word index {index} out of bounds for {} bytes",
                self.len_bytes
            );
            // SAFETY: `Driver::new` guarantees `ptr` covers `(index + 1) * 4 <= len_bytes` bytes.
            unsafe { self.ptr.wrapping_add(index).read_unaligned() }
        }
    }

    /// Thin `crate::lib::rtl::bitmap::Bits64` adapter over a driver-owned
    /// `RTL_BITMAP_EX` buffer.
    ///
    /// # Invariants
    /// - `ptr` is valid for unaligned `u64` reads/writes of `len_words` elements
    ///   (or may be null when `len_words == 0`) for the lifetime of this adapter.
    pub(in crate::rtl) struct RawBits64 {
        ptr: *mut u64,
        len_words: usize,
    }

    impl RawBits64 {
        /// # Safety
        /// `ptr` must cover `len_words` 64-bit words for the duration of this adapter.
        pub(in crate::rtl) unsafe fn new(ptr: *mut u64, len_words: usize) -> Self {
            Self { ptr, len_words }
        }
    }

    impl Bits64 for RawBits64 {
        fn word64(&self, index: usize) -> u64 {
            assert!(
                index < self.len_words,
                "bitmap::RawBits64::word64 index {index} out of bounds for {} words",
                self.len_words
            );
            // SAFETY: `RawBits64::new` guarantees `ptr` covers `len_words` words.
            unsafe { self.ptr.wrapping_add(index).read_unaligned() }
        }

        fn set_word64(&mut self, index: usize, value: u64) {
            assert!(
                index < self.len_words,
                "bitmap::RawBits64::set_word64 index {index} out of bounds for {} words",
                self.len_words
            );
            // SAFETY: `RawBits64::new` guarantees `ptr` covers `len_words` writable words.
            unsafe { self.ptr.wrapping_add(index).write_unaligned(value) }
        }

        fn byte64(&self, index: usize) -> u8 {
            assert!(
                index / 8 < self.len_words,
                "bitmap::RawBits64::byte64 index {index} out of bounds for {} words",
                self.len_words
            );
            // SAFETY: `RawBits64::new` guarantees `ptr` covers `len_words` words.
            unsafe { self.ptr.cast::<u8>().wrapping_add(index).read() }
        }

        fn set_byte64(&mut self, index: usize, value: u8) {
            assert!(
                index / 8 < self.len_words,
                "bitmap::RawBits64::set_byte64 index {index} out of bounds for {} words",
                self.len_words
            );
            // SAFETY: `RawBits64::new` guarantees `ptr` covers `len_words` writable words.
            unsafe { self.ptr.cast::<u8>().wrapping_add(index).write(value) }
        }
    }
}

use adapter::{Driver, RawBits64};

/// The buffer and the size in bits of the bitmap at `header`.
///
/// # Safety
/// `header` points to an initialised bitmap header, and the buffer holds
/// the bitmap's `ULONG`s for as long as the result is used.
pub(super) unsafe fn of(header: *const RTL_BITMAP) -> (Driver, u32) {
    // SAFETY: caller guarantees `header` points to an initialised `RTL_BITMAP`.
    let hdr = unsafe { header.read() };
    let len_bytes = (hdr.SizeOfBitMap as usize).div_ceil(32).saturating_mul(4);
    // SAFETY: caller guarantees `hdr.Buffer` covers `len_bytes` bytes while used.
    (
        unsafe { Driver::new(hdr.Buffer, len_bytes) },
        hdr.SizeOfBitMap,
    )
}

/// Store a run's start and return its length.
///
/// # Safety
/// `start` is writable.
pub(super) unsafe fn run(start: *mut u32, (index, length): (u32, u32)) -> u32 {
    // SAFETY: per the contract.
    unsafe { start.write_unaligned(index) };
    length
}

/// The `index`th `ULONG` of the bitmap at `header`, as an atomic.
///
/// # Safety
/// `header` is an initialised bitmap whose buffer is aligned as an array
/// of `ULONG`s is and holds that `ULONG`, for as long as the result is
/// used.
pub(super) unsafe fn atomic<'a>(header: *const RTL_BITMAP, index: usize) -> &'a AtomicU32 {
    let buf_slot = header
        .wrapping_byte_add(core::mem::offset_of!(RTL_BITMAP, Buffer))
        .cast::<*mut u32>();
    // SAFETY: caller guarantees `header` is an initialised `RTL_BITMAP`.
    let buf = unsafe { buf_slot.read() };
    // SAFETY: caller guarantees `buf` is `u32`-aligned and covers `index`; an atomic
    // may be accessed concurrently while referenced.
    unsafe { AtomicU32::from_ptr(buf.wrapping_add(index)) }
}

/// The `index`th 64-bit word of the bitmap at `header`, as an atomic.
///
/// # Safety
/// As [`atomic`], for 64-bit words.
pub(super) unsafe fn atomic_ex<'a>(header: *const RTL_BITMAP_EX, index: usize) -> &'a AtomicU64 {
    // SAFETY: caller guarantees `header` is an initialised `RTL_BITMAP_EX`.
    let buffer = unsafe { header.read_unaligned() }.Buffer;
    // SAFETY: caller guarantees the buffer is aligned and covers `index`; an
    // atomic may be accessed concurrently while referenced.
    unsafe { AtomicU64::from_ptr(buffer.wrapping_add(index)) }
}

/// Helper to construct a bounds-checked [`RawBits64`] from an `RTL_BITMAP_EX` header.
///
/// # Safety
/// `header` is an initialised `RTL_BITMAP_EX` whose buffer holds `SizeOfBitMap` bits.
pub(super) unsafe fn of_ex(header: *const RTL_BITMAP_EX) -> (RawBits64, u64) {
    // SAFETY: caller guarantees `header` points to an initialised `RTL_BITMAP_EX`.
    let hdr = unsafe { header.read_unaligned() };
    let words = usize::try_from(hdr.SizeOfBitMap.div_ceil(64)).unwrap_or(usize::MAX);
    // SAFETY: caller guarantees `hdr.Buffer` covers `words` 64-bit words.
    (
        unsafe { RawBits64::new(hdr.Buffer, words) },
        hdr.SizeOfBitMap,
    )
}

/// One run reported by [`RtlFindClearRuns`].
#[repr(C)]
pub(crate) struct RTL_BITMAP_RUN {
    pub StartingIndex: u32,
    pub NumberOfBits: u32,
}
