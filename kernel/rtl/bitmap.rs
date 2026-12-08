//! Bitmaps. The header and the buffer are the driver's memory; the
//! rules are `nk_rtl::bitmap`, which is handed the buffer to read and
//! write through raw pointers ([`Driver`]). Nothing is kept here. The
//! caller serialises the calls on one bitmap, as on Windows, except the
//! interlocked ones, which change a `ULONG` at a time atomically.

#![allow(non_snake_case)]

use core::sync::atomic::{AtomicU32, Ordering};
use nk_ntabi::rtl::{RTL_BITMAP, RTL_BITMAP_EX};
use nk_rtl::bitmap;

mod adapter {
    use nk_rtl::bitmap::{Bits, Bits64};

    /// A driver's 32-bit bitmap buffer with a hard byte bound.
    ///
    /// # Invariants
    /// - `ptr` is valid for unaligned reads/writes over `[ptr, ptr + len_bytes)`
    ///   (or may be null when `len_bytes == 0`) for the lifetime of this adapter.
    pub(super) struct Driver {
        ptr: *mut u32,
        len_bytes: usize,
    }

    impl Driver {
        /// # Safety
        /// `ptr` must be valid for reads/writes of `len_bytes` bytes (or null
        /// when `len_bytes == 0`) for the duration of this adapter.
        pub(super) unsafe fn new(ptr: *mut u32, len_bytes: usize) -> Self {
            Self { ptr, len_bytes }
        }

        pub(super) fn ptr(&self) -> *mut u32 {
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

    /// Thin `nk_rtl::bitmap::Bits64` adapter over a driver-owned `RTL_BITMAP_EX` buffer.
    ///
    /// # Invariants
    /// - `ptr` is valid for unaligned `u64` reads/writes of `len_words` elements
    ///   (or may be null when `len_words == 0`) for the lifetime of this adapter.
    pub(super) struct RawBits64 {
        ptr: *mut u64,
        len_words: usize,
    }

    impl RawBits64 {
        /// # Safety
        /// `ptr` must cover `len_words` 64-bit words for the duration of this adapter.
        pub(super) unsafe fn new(ptr: *mut u64, len_words: usize) -> Self {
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
    }
}

use adapter::{Driver, RawBits64};

/// The buffer and the size in bits of the bitmap at `header`.
///
/// # Safety
/// `header` points to an initialised bitmap header, and the buffer holds
/// the bitmap's `ULONG`s for as long as the result is used.
unsafe fn of(header: *const RTL_BITMAP) -> (Driver, u32) {
    // SAFETY: caller guarantees `header` points to an initialised `RTL_BITMAP`.
    let hdr = unsafe { header.read() };
    let len_bytes = (hdr.SizeOfBitMap as usize).div_ceil(32).saturating_mul(4);
    // SAFETY: caller guarantees `hdr.Buffer` covers `len_bytes` bytes while used.
    (
        unsafe { Driver::new(hdr.Buffer, len_bytes) },
        hdr.SizeOfBitMap,
    )
}

/// [`RtlInitializeBitMap`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlinitializebitmap).
/// The buffer's bits are left as they are.
///
/// # Safety
/// `header` is writable.
pub(crate) unsafe extern "C" fn RtlInitializeBitMap(
    header: *mut RTL_BITMAP,
    buffer: *mut u32,
    size: u32,
) {
    // SAFETY: caller guarantees `header` is writable.
    unsafe {
        header.write(RTL_BITMAP {
            SizeOfBitMap: size,
            Buffer: buffer,
        });
    }
}

/// [`RtlClearAllBits`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlclearallbits).
///
/// # Safety
/// `header` is an initialised bitmap.
pub(crate) unsafe extern "C" fn RtlClearAllBits(header: *mut RTL_BITMAP) {
    // SAFETY: per the contract.
    let (mut bits, size) = unsafe { of(header) };
    bitmap::fill(&mut bits, size, false);
}

/// [`RtlSetAllBits`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlsetallbits).
///
/// # Safety
/// `header` is an initialised bitmap.
pub(crate) unsafe extern "C" fn RtlSetAllBits(header: *mut RTL_BITMAP) {
    // SAFETY: per the contract.
    let (mut bits, size) = unsafe { of(header) };
    bitmap::fill(&mut bits, size, true);
}

/// [`RtlClearBit`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlclearbit).
///
/// # Safety
/// `header` is an initialised bitmap that has bit `index`.
pub(crate) unsafe extern "C" fn RtlClearBit(header: *mut RTL_BITMAP, index: u32) {
    // SAFETY: per the contract.
    let (mut bits, _) = unsafe { of(header) };
    bitmap::set_run(&mut bits, index, 1, false);
}

/// [`RtlSetBit`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlsetbit).
///
/// # Safety
/// `header` is an initialised bitmap that has bit `index`.
pub(crate) unsafe extern "C" fn RtlSetBit(header: *mut RTL_BITMAP, index: u32) {
    // SAFETY: per the contract.
    let (mut bits, _) = unsafe { of(header) };
    bitmap::set_run(&mut bits, index, 1, true);
}

/// [`RtlTestBit`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtltestbit).
///
/// # Safety
/// `header` is an initialised bitmap that has bit `index`.
pub(crate) unsafe extern "C" fn RtlTestBit(header: *const RTL_BITMAP, index: u32) -> u8 {
    // SAFETY: per the contract.
    let (bits, _) = unsafe { of(header) };
    u8::from(bitmap::test(&bits, index))
}

/// [`RtlClearBits`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlclearbits).
///
/// # Safety
/// `header` is an initialised bitmap that has the run.
pub(crate) unsafe extern "C" fn RtlClearBits(header: *mut RTL_BITMAP, start: u32, count: u32) {
    // SAFETY: per the contract.
    let (mut bits, _) = unsafe { of(header) };
    bitmap::set_run(&mut bits, start, count, false);
}

/// [`RtlSetBits`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlsetbits).
///
/// # Safety
/// `header` is an initialised bitmap that has the run.
pub(crate) unsafe extern "C" fn RtlSetBits(header: *mut RTL_BITMAP, start: u32, count: u32) {
    // SAFETY: per the contract.
    let (mut bits, _) = unsafe { of(header) };
    bitmap::set_run(&mut bits, start, count, true);
}

/// [`RtlAreBitsClear`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlarebitsclear).
///
/// # Safety
/// `header` is an initialised bitmap.
pub(crate) unsafe extern "C" fn RtlAreBitsClear(
    header: *const RTL_BITMAP,
    start: u32,
    length: u32,
) -> u8 {
    // SAFETY: per the contract.
    let (bits, size) = unsafe { of(header) };
    u8::from(bitmap::are_clear(&bits, size, start, length))
}

/// [`RtlFindSetBits`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfindsetbits).
///
/// # Safety
/// `header` is an initialised bitmap.
pub(crate) unsafe extern "C" fn RtlFindSetBits(
    header: *const RTL_BITMAP,
    count: u32,
    hint: u32,
) -> u32 {
    // SAFETY: per the contract.
    let (bits, size) = unsafe { of(header) };
    bitmap::find_set(&bits, size, count, hint).unwrap_or(u32::MAX)
}

/// [`RtlFindClearBits`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfindclearbits).
///
/// # Safety
/// `header` is an initialised bitmap.
pub(crate) unsafe extern "C" fn RtlFindClearBits(
    header: *const RTL_BITMAP,
    count: u32,
    hint: u32,
) -> u32 {
    // SAFETY: per the contract.
    let (bits, size) = unsafe { of(header) };
    bitmap::find_clear(&bits, size, count, hint).unwrap_or(u32::MAX)
}

/// [`RtlFindClearBitsAndSet`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfindclearbitsandset):
/// find a clear run of `count` bits starting at `hint`, set those bits, and
/// return the starting index (or `u32::MAX` if no such run exists).
///
/// # Safety
/// `header` is an initialised bitmap.
pub(crate) unsafe extern "C" fn RtlFindClearBitsAndSet(
    header: *mut RTL_BITMAP,
    count: u32,
    hint: u32,
) -> u32 {
    // SAFETY: per the contract.
    let (mut bits, size) = unsafe { of(header) };
    let Some(start) = bitmap::find_clear(&bits, size, count, hint) else {
        return u32::MAX;
    };
    bitmap::set_run(&mut bits, start, count, true);
    start
}

/// Store a run's start and return its length.
///
/// # Safety
/// `start` is writable.
unsafe fn run(start: *mut u32, (index, length): (u32, u32)) -> u32 {
    // SAFETY: per the contract.
    unsafe { start.write_unaligned(index) };
    length
}

/// [`RtlFindFirstRunClear`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfindfirstrunclear).
///
/// # Safety
/// `header` is an initialised bitmap and `start` is writable.
pub(crate) unsafe extern "C" fn RtlFindFirstRunClear(
    header: *const RTL_BITMAP,
    start: *mut u32,
) -> u32 {
    // SAFETY: caller guarantees `header` is an initialised `RTL_BITMAP`.
    let (bits, size) = unsafe { of(header) };
    // SAFETY: caller guarantees `start` is writable.
    unsafe { run(start, bitmap::next_clear_run(&bits, size, 0)) }
}

/// [`RtlFindLongestRunClear`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfindlongestrunclear).
///
/// # Safety
/// `header` is an initialised bitmap and `start` is writable.
pub(crate) unsafe extern "C" fn RtlFindLongestRunClear(
    header: *const RTL_BITMAP,
    start: *mut u32,
) -> u32 {
    // SAFETY: caller guarantees `header` is an initialised `RTL_BITMAP`.
    let (bits, size) = unsafe { of(header) };
    // SAFETY: caller guarantees `start` is writable.
    unsafe { run(start, bitmap::longest_clear_run(&bits, size)) }
}

/// [`RtlFindNextForwardRunClear`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfindnextforwardrunclear).
///
/// # Safety
/// `header` is an initialised bitmap and `start` is writable.
pub(crate) unsafe extern "C" fn RtlFindNextForwardRunClear(
    header: *const RTL_BITMAP,
    from: u32,
    start: *mut u32,
) -> u32 {
    // SAFETY: caller guarantees `header` is an initialised `RTL_BITMAP`.
    let (bits, size) = unsafe { of(header) };
    // SAFETY: caller guarantees `start` is writable.
    unsafe { run(start, bitmap::next_clear_run(&bits, size, from)) }
}

/// [`RtlFindLastBackwardRunClear`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfindlastbackwardrunclear).
///
/// # Safety
/// `header` is an initialised bitmap and `start` is writable.
pub(crate) unsafe extern "C" fn RtlFindLastBackwardRunClear(
    header: *const RTL_BITMAP,
    from: u32,
    start: *mut u32,
) -> u32 {
    // SAFETY: caller guarantees `header` is an initialised `RTL_BITMAP`.
    let (bits, size) = unsafe { of(header) };
    // SAFETY: caller guarantees `start` is writable.
    unsafe { run(start, bitmap::last_clear_run(&bits, size, from)) }
}

/// [`RtlNumberOfClearBits`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlnumberofclearbits).
///
/// # Safety
/// `header` is an initialised bitmap.
pub(crate) unsafe extern "C" fn RtlNumberOfClearBits(header: *const RTL_BITMAP) -> u32 {
    // SAFETY: per the contract.
    let (bits, size) = unsafe { of(header) };
    size - bitmap::count_set(&bits, size)
}

/// [`RtlNumberOfSetBits`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlnumberofsetbits).
///
/// # Safety
/// `header` is an initialised bitmap.
pub(crate) unsafe extern "C" fn RtlNumberOfSetBits(header: *const RTL_BITMAP) -> u32 {
    // SAFETY: per the contract.
    let (bits, size) = unsafe { of(header) };
    bitmap::count_set(&bits, size)
}

/// [`RtlNumberOfSetBitsUlongPtr`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlnumberofsetbitsulongptr).
pub(crate) extern "C" fn RtlNumberOfSetBitsUlongPtr(target: usize) -> u32 {
    target.count_ones()
}

/// [`RtlFindLeastSignificantBit`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfindleastsignificantbit).
pub(crate) extern "C" fn RtlFindLeastSignificantBit(set: u64) -> i8 {
    bitmap::least_significant(set)
}

/// [`RtlFindMostSignificantBit`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfindmostsignificantbit).
pub(crate) extern "C" fn RtlFindMostSignificantBit(set: u64) -> i8 {
    bitmap::most_significant(set)
}

/// [`RtlCopyBitMap`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlcopybitmap):
/// the source's bits, as many as fit, to `target` and after it in the
/// destination. The two may share a buffer.
///
/// # Safety
/// Both are initialised bitmaps.
pub(crate) unsafe extern "C" fn RtlCopyBitMap(
    source: *const RTL_BITMAP,
    destination: *const RTL_BITMAP,
    target: u32,
) {
    // SAFETY: caller guarantees `source` is an initialised `RTL_BITMAP`.
    let (from, from_size) = unsafe { of(source) };
    // SAFETY: caller guarantees `destination` is an initialised `RTL_BITMAP`.
    let (mut to, to_size) = unsafe { of(destination) };
    let count = bitmap::copy_count(from_size, to_size, target);
    // Where each run starts, in bits of the address space: bits that
    // move up are copied last bit first, as `memmove` would.
    let place = |buffer: *mut u32, bit: u32| (buffer as u128) * 8 + u128::from(bit);
    let backward = place(to.ptr(), target) > place(from.ptr(), 0);
    bitmap::copy(&from, &mut to, target, count, backward);
}

/// The `index`th `ULONG` of the bitmap at `header`, as an atomic.
///
/// # Safety
/// `header` is an initialised bitmap whose buffer is aligned as an array
/// of `ULONG`s is and holds that `ULONG`, for as long as the result is
/// used.
unsafe fn atomic<'a>(header: *const RTL_BITMAP, index: usize) -> &'a AtomicU32 {
    let buf_slot = header
        .wrapping_byte_add(core::mem::offset_of!(RTL_BITMAP, Buffer))
        .cast::<*mut u32>();
    // SAFETY: caller guarantees `header` is an initialised `RTL_BITMAP`.
    let buf = unsafe { buf_slot.read() };
    // SAFETY: caller guarantees `buf` is `u32`-aligned and covers `index`; an atomic
    // may be accessed concurrently while referenced.
    unsafe { AtomicU32::from_ptr(buf.wrapping_add(index)) }
}

/// `RtlInterlockedSetBitRun` (`wdm.h`): set a run of bits, each `ULONG`
/// of it atomically. Declared in the WDK and not documented.
///
/// # Safety
/// `header` is an initialised bitmap that has the run.
pub(crate) unsafe extern "C" fn RtlInterlockedSetBitRun(
    header: *mut RTL_BITMAP,
    start: u32,
    count: u32,
) {
    for (index, mask) in bitmap::words(start, count) {
        // SAFETY: per the contract; SeqCst full-barrier ABI required by `RtlInterlockedSetBitRun`.
        unsafe { atomic(header, index) }.fetch_or(mask, Ordering::SeqCst);
    }
}

/// `RtlInterlockedClearBitRun` (`wdm.h`): clear a run of bits, each
/// `ULONG` of it atomically.
///
/// # Safety
/// `header` is an initialised bitmap that has the run.
pub(crate) unsafe extern "C" fn RtlInterlockedClearBitRun(
    header: *mut RTL_BITMAP,
    start: u32,
    count: u32,
) {
    for (index, mask) in bitmap::words(start, count) {
        // SAFETY: per the contract; SeqCst full-barrier ABI required by `RtlInterlockedClearBitRun`.
        unsafe { atomic(header, index) }.fetch_and(!mask, Ordering::SeqCst);
    }
}

/// `RtlInterlockedSetClearRun` (`wdm.h`): take a run of clear bits by
/// setting them, each `ULONG` atomically. Returns 1 with the run set;
/// if a bit of it is set already, returns 0 with the run as it was
/// found (the part taken before the set bit was met is cleared again).
/// The result fills the register, so a caller may read it as a
/// `BOOLEAN` or as a `ULONG`.
///
/// # Safety
/// `header` is an initialised bitmap that has the run.
pub(crate) unsafe extern "C" fn RtlInterlockedSetClearRun(
    header: *mut RTL_BITMAP,
    start: u32,
    count: u32,
) -> u32 {
    for (taken, (index, mask)) in bitmap::words(start, count).enumerate() {
        // SAFETY: per the contract; SeqCst full-barrier ABI required by `RtlInterlockedSetClearRun`.
        let word = unsafe { atomic(header, index) };
        let took = word.try_update(Ordering::SeqCst, Ordering::SeqCst, |bits| {
            (bits & mask == 0).then_some(bits | mask)
        });
        if took.is_err() {
            for (index, mask) in bitmap::words(start, count).take(taken) {
                // SAFETY: per the contract; SeqCst full-barrier ABI rollback.
                unsafe { atomic(header, index) }.fetch_and(!mask, Ordering::SeqCst);
            }
            return 0;
        }
    }
    1
}

/// [`RtlInitializeBitMapEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlinitializebitmapex).
///
/// # Safety
/// `header` is writable.
pub(crate) unsafe extern "C" fn RtlInitializeBitMapEx(
    header: *mut RTL_BITMAP_EX,
    buffer: *mut u64,
    size: u64,
) {
    // SAFETY: caller guarantees `header` is writable.
    unsafe {
        header.write_unaligned(RTL_BITMAP_EX {
            SizeOfBitMap: size,
            Buffer: buffer,
        });
    }
}

/// Helper to construct a bounds-checked [`RawBits64`] from an `RTL_BITMAP_EX` header.
///
/// # Safety
/// `header` is an initialised `RTL_BITMAP_EX` whose buffer holds `SizeOfBitMap` bits.
unsafe fn of_ex(header: *const RTL_BITMAP_EX) -> (RawBits64, u64) {
    // SAFETY: caller guarantees `header` points to an initialised `RTL_BITMAP_EX`.
    let hdr = unsafe { header.read_unaligned() };
    let words = usize::try_from(hdr.SizeOfBitMap.div_ceil(64)).unwrap_or(usize::MAX);
    // SAFETY: caller guarantees `hdr.Buffer` covers `words` 64-bit words.
    (
        unsafe { RawBits64::new(hdr.Buffer, words) },
        hdr.SizeOfBitMap,
    )
}

/// [`RtlClearBitEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlclearbitex).
///
/// # Safety
/// `header` is an initialised 64-bit bitmap containing `bit_number`.
pub(crate) unsafe extern "C" fn RtlClearBitEx(header: *mut RTL_BITMAP_EX, bit_number: u64) {
    // SAFETY: per the contract.
    let (mut bits, _) = unsafe { of_ex(header) };
    bitmap::clear_ex(&mut bits, bit_number);
}

/// [`RtlSetBitEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlsetbitex).
///
/// # Safety
/// `header` is an initialised 64-bit bitmap containing `bit_number`.
pub(crate) unsafe extern "C" fn RtlSetBitEx(header: *mut RTL_BITMAP_EX, bit_number: u64) {
    // SAFETY: per the contract.
    let (mut bits, _) = unsafe { of_ex(header) };
    bitmap::set_ex(&mut bits, bit_number);
}

/// [`RtlTestBitEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtltestbitex).
///
/// # Safety
/// `header` is an initialised 64-bit bitmap containing `bit_number`.
pub(crate) unsafe extern "C" fn RtlTestBitEx(header: *const RTL_BITMAP_EX, bit_number: u64) -> u8 {
    // SAFETY: per the contract.
    let (bits, _) = unsafe { of_ex(header) };
    u8::from(bitmap::test_ex(&bits, bit_number))
}

/// [`RtlFindClearBitsAndSetEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfindclearbitsandsetex):
/// find `number_to_find` contiguous clear bits starting near `hint_index`,
/// set them, and return the starting bit index (or `u64::MAX` if none).
///
/// # Safety
/// `header` is an initialised 64-bit bitmap whose buffer holds `SizeOfBitMap` bits.
pub(crate) unsafe extern "C" fn RtlFindClearBitsAndSetEx(
    header: *mut RTL_BITMAP_EX,
    number_to_find: u64,
    hint_index: u64,
) -> u64 {
    // SAFETY: per the contract.
    let (mut bits, size) = unsafe { of_ex(header) };
    bitmap::find_clear_and_set_ex(&mut bits, size, number_to_find, hint_index).unwrap_or(u64::MAX)
}

/// `RtlClearAllBitsEx`: clear every bit in a 64-bit bitmap (imported by `dxgmms2.sys`).
///
/// # Safety
/// `header` is an initialised `RTL_BITMAP_EX`.
pub(crate) unsafe extern "C" fn RtlClearAllBitsEx(header: *mut RTL_BITMAP_EX) {
    // SAFETY: caller guarantees `header` is an initialised `RTL_BITMAP_EX`.
    let hdr = unsafe { header.read_unaligned() };
    if hdr.Buffer.is_null() || hdr.SizeOfBitMap == 0 {
        return;
    }
    let words = usize::try_from(hdr.SizeOfBitMap.div_ceil(64)).unwrap_or(usize::MAX);
    // SAFETY: caller guarantees `hdr.Buffer` covers `words` 64-bit words.
    let mut bits = unsafe { RawBits64::new(hdr.Buffer, words) };
    bitmap::clear_all_ex(&mut bits, hdr.SizeOfBitMap);
}

/// `RtlCopyBitMapEx`: copy `source` bitmap into `destination` (imported by `dxgmms2.sys`).
///
/// # Safety
/// Both headers are initialised `RTL_BITMAP_EX` structures.
pub(crate) unsafe extern "C" fn RtlCopyBitMapEx(
    source: *const RTL_BITMAP_EX,
    destination: *mut RTL_BITMAP_EX,
    target_bit: u64,
) {
    // SAFETY: caller guarantees `source` is an initialised `RTL_BITMAP_EX`.
    let src_hdr = unsafe { source.read_unaligned() };
    // SAFETY: caller guarantees `destination` is an initialised `RTL_BITMAP_EX`.
    let dst_hdr = unsafe { destination.read_unaligned() };
    if src_hdr.Buffer.is_null() || dst_hdr.Buffer.is_null() {
        return;
    }
    let src_words = usize::try_from(src_hdr.SizeOfBitMap.div_ceil(64)).unwrap_or(usize::MAX);
    let dst_words = usize::try_from(dst_hdr.SizeOfBitMap.div_ceil(64)).unwrap_or(usize::MAX);
    // SAFETY: caller guarantees `src_hdr.Buffer` covers `src_words` 64-bit words.
    let src = unsafe { RawBits64::new(src_hdr.Buffer, src_words) };
    // SAFETY: caller guarantees `dst_hdr.Buffer` covers `dst_words` 64-bit words.
    let mut dst = unsafe { RawBits64::new(dst_hdr.Buffer, dst_words) };
    bitmap::copy_ex(
        &src,
        src_hdr.SizeOfBitMap,
        &mut dst,
        dst_hdr.SizeOfBitMap,
        target_bit,
    );
}

/// `RtlIntersectBitMapsEx`: bitwise AND `source` into `destination` (imported by `dxgmms2.sys`).
///
/// # Safety
/// Both headers are initialised `RTL_BITMAP_EX` structures.
pub(crate) unsafe extern "C" fn RtlIntersectBitMapsEx(
    destination: *mut RTL_BITMAP_EX,
    source: *const RTL_BITMAP_EX,
) {
    // SAFETY: caller guarantees `destination` is an initialised `RTL_BITMAP_EX`.
    let dst_hdr = unsafe { destination.read_unaligned() };
    // SAFETY: caller guarantees `source` is an initialised `RTL_BITMAP_EX`.
    let src_hdr = unsafe { source.read_unaligned() };
    if dst_hdr.Buffer.is_null() || src_hdr.Buffer.is_null() {
        return;
    }
    let dst_words = usize::try_from(dst_hdr.SizeOfBitMap.div_ceil(64)).unwrap_or(usize::MAX);
    let src_words = usize::try_from(src_hdr.SizeOfBitMap.div_ceil(64)).unwrap_or(usize::MAX);
    // SAFETY: caller guarantees `dst_hdr.Buffer` covers `dst_words` 64-bit words.
    let mut dst = unsafe { RawBits64::new(dst_hdr.Buffer, dst_words) };
    // SAFETY: caller guarantees `src_hdr.Buffer` covers `src_words` 64-bit words.
    let src = unsafe { RawBits64::new(src_hdr.Buffer, src_words) };
    bitmap::intersect_ex(&mut dst, dst_hdr.SizeOfBitMap, &src, src_hdr.SizeOfBitMap);
}

/// `RtlAreBitsClearEx`: return `1` if `[starting_index, starting_index + length)`
/// are all clear, else `0` (imported by `dxgmms2.sys`).
///
/// # Safety
/// `header` is an initialised `RTL_BITMAP_EX`.
pub(crate) unsafe extern "C" fn RtlAreBitsClearEx(
    header: *const RTL_BITMAP_EX,
    starting_index: u64,
    length: u64,
) -> u8 {
    // SAFETY: caller guarantees `header` is an initialised `RTL_BITMAP_EX`.
    let hdr = unsafe { header.read_unaligned() };
    if hdr.Buffer.is_null() {
        return 0;
    }
    let words = usize::try_from(hdr.SizeOfBitMap.div_ceil(64)).unwrap_or(usize::MAX);
    // SAFETY: caller guarantees `hdr.Buffer` covers `words` 64-bit words.
    let bits = unsafe { RawBits64::new(hdr.Buffer, words) };
    u8::from(bitmap::are_clear_ex(
        &bits,
        hdr.SizeOfBitMap,
        starting_index,
        length,
    ))
}

/// `RtlFindSetBitsEx`: find `number_to_find` contiguous set bits starting near
/// `hint_index`, or `u64::MAX` if none (imported by `dxgmms2.sys`).
///
/// # Safety
/// `header` is an initialised `RTL_BITMAP_EX`.
pub(crate) unsafe extern "C" fn RtlFindSetBitsEx(
    header: *const RTL_BITMAP_EX,
    number_to_find: u64,
    hint_index: u64,
) -> u64 {
    // SAFETY: caller guarantees `header` is an initialised `RTL_BITMAP_EX`.
    let hdr = unsafe { header.read_unaligned() };
    if hdr.Buffer.is_null() {
        return u64::MAX;
    }
    let words = usize::try_from(hdr.SizeOfBitMap.div_ceil(64)).unwrap_or(usize::MAX);
    // SAFETY: caller guarantees `hdr.Buffer` covers `words` 64-bit words.
    let bits = unsafe { RawBits64::new(hdr.Buffer, words) };
    bitmap::find_set_ex(&bits, hdr.SizeOfBitMap, number_to_find, hint_index).unwrap_or(u64::MAX)
}

/// One run reported by [`RtlFindClearRuns`].
#[repr(C)]
pub(crate) struct RTL_BITMAP_RUN {
    pub StartingIndex: u32,
    pub NumberOfBits: u32,
}

/// [`RtlAreBitsSet`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlarebitsset).
///
/// # Safety
/// `header` is an initialised bitmap.
pub(crate) unsafe extern "C" fn RtlAreBitsSet(
    header: *const RTL_BITMAP,
    starting_index: u32,
    length: u32,
) -> u8 {
    // SAFETY: per the contract.
    let (bits, size) = unsafe { of(header) };
    u8::from(bitmap::are_set(&bits, size, starting_index, length))
}

/// [`RtlExtractBitMap`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlextractbitmap).
///
/// # Safety
/// Both `source` and `destination` are initialised bitmaps.
pub(crate) unsafe extern "C" fn RtlExtractBitMap(
    source: *const RTL_BITMAP,
    destination: *const RTL_BITMAP,
    target_index: u32,
    number_of_bits: u32,
) {
    // SAFETY: caller guarantees `source` is an initialised `RTL_BITMAP`.
    let (src, src_size) = unsafe { of(source) };
    // SAFETY: caller guarantees `destination` is an initialised `RTL_BITMAP`.
    let (mut dst, dst_size) = unsafe { of(destination) };
    bitmap::extract_bitmap(
        &src,
        src_size,
        &mut dst,
        dst_size,
        target_index,
        number_of_bits,
    );
}

/// [`RtlFindClearRuns`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfindclearruns).
///
/// # Safety
/// `header` is an initialised bitmap; `run_array` is writable for
/// `size_of_run_array` entries.
pub(crate) unsafe extern "C" fn RtlFindClearRuns(
    header: *const RTL_BITMAP,
    run_array: *mut RTL_BITMAP_RUN,
    size_of_run_array: u32,
    locate_longest_runs: u8,
) -> u32 {
    if run_array.is_null() || size_of_run_array == 0 {
        return 0;
    }
    // SAFETY: per the contract.
    let (bits, size) = unsafe { of(header) };
    let cap = (size_of_run_array as usize).min(4096);
    let mut tmp = alloc::vec![(0u32, 0u32); cap];
    let found = bitmap::find_clear_runs(&bits, size, &mut tmp, locate_longest_runs != 0);
    for (i, &(start, len)) in tmp.iter().take(found).enumerate() {
        // SAFETY: `i < found <= size_of_run_array`.
        unsafe {
            run_array.wrapping_add(i).write_unaligned(RTL_BITMAP_RUN {
                StartingIndex: start,
                NumberOfBits: len,
            });
        }
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "found is bounded by cap <= 4096"
    )]
    {
        found as u32
    }
}

/// [`RtlNumberOfSetBitsInRange`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlnumberofsetbitsinrange).
///
/// # Safety
/// `header` is an initialised bitmap.
pub(crate) unsafe extern "C" fn RtlNumberOfSetBitsInRange(
    header: *const RTL_BITMAP,
    starting_index: u32,
    length: u32,
) -> u32 {
    // SAFETY: per the contract.
    let (bits, size) = unsafe { of(header) };
    bitmap::count_set_in_range(&bits, size, starting_index, length).unwrap_or(u32::MAX)
}

/// [`RtlNumberOfClearBitsInRange`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlnumberofclearbitsinrange).
///
/// # Safety
/// `header` is an initialised bitmap.
pub(crate) unsafe extern "C" fn RtlNumberOfClearBitsInRange(
    header: *const RTL_BITMAP,
    starting_index: u32,
    length: u32,
) -> u32 {
    // SAFETY: per the contract.
    let (bits, size) = unsafe { of(header) };
    bitmap::count_clear_in_range(&bits, size, starting_index, length).unwrap_or(u32::MAX)
}
