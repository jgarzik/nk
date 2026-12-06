//! Raw views over foreign memory (`ForeignSlice` and `ForeignSliceMut`).
//!
//! Driver-owned, user-mapped, firmware-described, and concurrently-shared
//! buffers must never be accessed through Rust references (`&T`, `&mut T`,
//! `&[T]`, `&mut [T]`) because Rust's aliasing model forbids concurrent
//! external mutation behind any reference (`doc/UNSAFE.md`, Rule 5).
//!
//! `ForeignSlice<'a, T>` and `ForeignSliceMut<'a, T>` carry the caller's
//! lifetime and validated element count while performing every bulk operation
//! through [`crate::arch::bytes`] and every element access through unaligned
//! raw-pointer reads/writes.

use crate::arch::bytes;
use alloc::vec::Vec;
use core::marker::PhantomData;
use core::ops::Range;
use core::ptr::NonNull;
use nk_pod::{ByteSink, ByteSource, FromBytes, Pod};

/// Validate `(ptr, len)` for a slice of `T` elements without dereferencing.
/// Returns a normalized non-null pointer (dangling when `len == 0`) on success,
/// or `None` if `ptr` is null for `len > 0` or the byte extent overflows
/// `isize::MAX` or wraps the address space.
#[inline]
fn validate_raw<T>(ptr: *const T, len: usize) -> Option<NonNull<T>> {
    if len == 0 {
        return Some(NonNull::dangling());
    }
    let nn = NonNull::new(ptr.cast_mut())?;
    let byte_len = len.checked_mul(core::mem::size_of::<T>())?;
    if byte_len > isize::MAX as usize {
        return None;
    }
    ptr.addr().checked_add(byte_len)?;
    Some(nn)
}

/// Read-only raw view over `len` contiguous `T` elements in foreign memory,
/// scoped to `'a`. Never yields `&T` or `&[T]`.
///
/// # Invariants
/// - When `len > 0`, `ptr` is non-null, `len * size_of::<T>() <= isize::MAX`,
///   `ptr.addr() + len * size_of::<T>()` does not wrap, and the underlying
///   memory remains mapped and readable for `'a`.
/// - When `len == 0`, `ptr` is a dangling non-null pointer and is never read.
/// - `T: FromBytes` guarantees every copied bit pattern is a valid `T`.
pub struct ForeignSlice<'a, T: FromBytes> {
    ptr: NonNull<T>,
    len: usize,
    _lifetime: PhantomData<&'a ()>,
}

impl<T: FromBytes> Clone for ForeignSlice<'_, T> {
    #[inline]
    fn clone(&self) -> Self {
        *self
    }
}

impl<T: FromBytes> Copy for ForeignSlice<'_, T> {}

#[allow(dead_code)]
impl<'a, T: FromBytes> ForeignSlice<'a, T> {
    /// An empty foreign view.
    #[inline]
    pub const fn empty() -> Self {
        Self {
            ptr: NonNull::dangling(),
            len: 0,
            _lifetime: PhantomData,
        }
    }

    /// Construct a read-only view over `len` elements at `ptr`.
    ///
    /// Returns `Some(Self::empty())` when `len == 0` (even if `ptr` is null).
    /// Returns `None` if `ptr` is null when `len > 0` or if `len * size_of::<T>()`
    /// overflows `isize::MAX` or wraps the address space.
    ///
    /// # Safety
    /// When `len > 0`, `ptr` must remain mapped and readable for
    /// `len * size_of::<T>()` bytes for the entire lifetime `'a`.
    #[inline]
    pub unsafe fn from_raw(ptr: *const T, len: usize) -> Option<Self> {
        let ptr = validate_raw(ptr, len)?;
        Some(Self {
            ptr,
            len,
            _lifetime: PhantomData,
        })
    }

    /// Number of elements in the view.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the view contains zero elements.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Read the element at `index` by unaligned raw load, or `None` if out of bounds.
    #[inline]
    pub fn get(&self, index: usize) -> Option<T> {
        if index >= self.len {
            return None;
        }
        // SAFETY: `index < self.len`, `self.ptr` is valid for `self.len`
        // elements for `'a`, `read_unaligned` needs no alignment, and
        // `T: FromBytes` accepts all bit patterns.
        Some(unsafe { self.ptr.as_ptr().add(index).read_unaligned() })
    }

    /// Narrow the view to `range`, returning `None` if out of bounds or inverted.
    #[inline]
    pub fn subslice(&self, range: Range<usize>) -> Option<Self> {
        if range.start > range.end || range.end > self.len {
            return None;
        }
        let len = range.end - range.start;
        if len == 0 {
            return Some(Self::empty());
        }
        // SAFETY: `range.start < range.end <= self.len`, so `add(range.start)`
        // stays strictly within the validated allocation and inherits `'a`.
        let ptr = unsafe { NonNull::new_unchecked(self.ptr.as_ptr().add(range.start)) };
        Some(Self {
            ptr,
            len,
            _lifetime: PhantomData,
        })
    }

    /// Copy `dst.len()` elements starting at element `offset` into `dst` via
    /// [`bytes::copy`]. Returns `false` if out of bounds.
    #[inline]
    pub fn copy_elements_at(&self, offset: usize, dst: &mut [T]) -> bool {
        let Some(end) = offset.checked_add(dst.len()) else {
            return false;
        };
        if end > self.len {
            return false;
        }
        if dst.is_empty() {
            return true;
        }
        let byte_len = core::mem::size_of_val(dst);
        // SAFETY: `offset + dst.len() <= self.len`, `self.ptr` is readable for
        // `self.len` elements for `'a`, `dst` is a disjoint Rust slice, and
        // `T: FromBytes` accepts any copied bit pattern.
        unsafe {
            bytes::copy(
                dst.as_mut_ptr().cast::<u8>(),
                self.ptr.as_ptr().add(offset).cast::<u8>(),
                byte_len,
            );
        }
        true
    }

    /// Copy the entire view into a newly allocated kernel `Vec<T>`, returning
    /// `None` if pool allocation fails.
    pub fn try_to_vec(&self) -> Option<Vec<T>> {
        let mut out = Vec::new();
        if self.len == 0 {
            return Some(out);
        }
        out.try_reserve_exact(self.len).ok()?;
        let byte_len = self.len * core::mem::size_of::<T>();
        // SAFETY: `out` has spare capacity for `self.len` elements of `T`,
        // `self.ptr` is readable for `byte_len` bytes, and `T: FromBytes`
        // guarantees every bit pattern is a valid `T`.
        unsafe {
            bytes::copy(
                out.as_mut_ptr().cast::<u8>(),
                self.ptr.as_ptr().cast::<u8>(),
                byte_len,
            );
            out.set_len(self.len);
        }
        Some(out)
    }

    /// Copy all elements into a freshly allocated `Vec<T>` when the caller's
    /// contract allows kernel allocation, or return `None` on OOM.
    #[inline]
    pub fn iter(&self) -> ForeignIter<'_, 'a, T> {
        ForeignIter {
            slice: *self,
            front: 0,
            back: self.len,
            _borrow: PhantomData,
        }
    }

    /// Reinterpret this view as a byte view over the same memory.
    #[inline]
    pub fn as_bytes(&self) -> ForeignSlice<'a, u8> {
        let byte_len = self.len * core::mem::size_of::<T>();
        if byte_len == 0 {
            return ForeignSlice::empty();
        }
        ForeignSlice {
            ptr: self.ptr.cast::<u8>(),
            len: byte_len,
            _lifetime: PhantomData,
        }
    }
}

#[allow(dead_code)]
impl ForeignSlice<'_, u8> {
    /// Count leading matching bytes (`0..=min(self.len(), other.len())`) via
    /// [`bytes::compare`].
    #[inline]
    pub fn compare_bytes(&self, other: ForeignSlice<'_, u8>) -> usize {
        let len = self.len.min(other.len);
        if len == 0 {
            return 0;
        }
        // SAFETY: both views are valid for at least `len` bytes.
        unsafe { bytes::compare(self.ptr.as_ptr(), other.ptr.as_ptr(), len) }
    }

    /// Exact byte-for-byte equality against another foreign byte view.
    #[inline]
    pub fn eq_foreign(&self, other: ForeignSlice<'_, u8>) -> bool {
        self.len == other.len && self.compare_bytes(other) == self.len
    }

    /// Index of the first byte equal to `needle`, or `self.len()` if absent.
    #[inline]
    pub fn scan8(&self, needle: u8) -> usize {
        if self.len == 0 {
            return 0;
        }
        // SAFETY: `self.ptr` is readable for `self.len` bytes.
        unsafe { bytes::scan8(self.ptr.as_ptr(), needle, self.len) }
    }
}

#[allow(dead_code)]
impl ForeignSlice<'_, u16> {
    /// Index of the first `u16` unit equal to `needle`, or `self.len()` if absent.
    #[inline]
    pub fn scan16(&self, needle: u16) -> usize {
        if self.len == 0 {
            return 0;
        }
        // SAFETY: `self.ptr` is readable for `self.len` `u16` units.
        unsafe { bytes::scan16(self.ptr.as_ptr(), needle, self.len) }
    }
}

impl ByteSource for ForeignSlice<'_, u8> {
    #[inline]
    fn len(&self) -> usize {
        self.len
    }

    #[inline]
    fn get_u8(&self, offset: usize) -> Option<u8> {
        self.get(offset)
    }

    #[inline]
    fn copy_at(&self, offset: usize, dst: &mut [u8]) -> bool {
        self.copy_elements_at(offset, dst)
    }

    #[inline]
    fn eq_at(&self, offset: usize, expected: &[u8]) -> bool {
        let Some(end) = offset.checked_add(expected.len()) else {
            return false;
        };
        if end > self.len {
            return false;
        }
        if expected.is_empty() {
            return true;
        }
        // SAFETY: `offset + expected.len() <= self.len` and both ranges are readable.
        unsafe {
            bytes::compare(
                self.ptr.as_ptr().add(offset),
                expected.as_ptr(),
                expected.len(),
            ) == expected.len()
        }
    }
}

/// Iterator yielding owned `T` copies from a [`ForeignSlice`].
pub struct ForeignIter<'b, 'a, T: FromBytes> {
    slice: ForeignSlice<'a, T>,
    front: usize,
    back: usize,
    _borrow: PhantomData<&'b ForeignSlice<'a, T>>,
}

impl<T: FromBytes> Iterator for ForeignIter<'_, '_, T> {
    type Item = T;

    #[inline]
    fn next(&mut self) -> Option<T> {
        if self.front >= self.back {
            return None;
        }
        let idx = self.front;
        self.front += 1;
        self.slice.get(idx)
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let rem = self.back - self.front;
        (rem, Some(rem))
    }
}

impl<T: FromBytes> ExactSizeIterator for ForeignIter<'_, '_, T> {}

impl<T: FromBytes> DoubleEndedIterator for ForeignIter<'_, '_, T> {
    #[inline]
    fn next_back(&mut self) -> Option<T> {
        if self.front >= self.back {
            return None;
        }
        self.back -= 1;
        self.slice.get(self.back)
    }
}

/// Read-write raw view over `len` contiguous `T` elements in foreign memory,
/// scoped to `'a`. Never yields `&T`, `&mut T`, `&[T]`, or `&mut [T]`.
///
/// # Invariants
/// - When `len > 0`, `ptr` is non-null, `len * size_of::<T>() <= isize::MAX`,
///   `ptr.addr() + len * size_of::<T>()` does not wrap, and the underlying
///   memory remains mapped, readable, and writable for `'a`.
/// - When `len == 0`, `ptr` is a dangling non-null pointer and is never accessed.
/// - `T: Pod` guarantees every bit pattern is valid to read and zero padding
///   bytes leak on write.
pub struct ForeignSliceMut<'a, T: Pod> {
    ptr: NonNull<T>,
    len: usize,
    _lifetime: PhantomData<&'a mut ()>,
}

#[allow(dead_code)]
impl<'a, T: Pod> ForeignSliceMut<'a, T> {
    /// An empty mutable foreign view.
    #[inline]
    pub const fn empty() -> Self {
        Self {
            ptr: NonNull::dangling(),
            len: 0,
            _lifetime: PhantomData,
        }
    }

    /// Construct a read-write view over `len` elements at `ptr`.
    ///
    /// Returns `Some(Self::empty())` when `len == 0` (even if `ptr` is null).
    /// Returns `None` if `ptr` is null when `len > 0` or if `len * size_of::<T>()`
    /// overflows `isize::MAX` or wraps the address space.
    ///
    /// # Safety
    /// When `len > 0`, `ptr` must remain mapped, readable, and writable for
    /// `len * size_of::<T>()` bytes for the entire lifetime `'a`.
    #[inline]
    pub unsafe fn from_raw(ptr: *mut T, len: usize) -> Option<Self> {
        let ptr = validate_raw(ptr.cast_const(), len)?;
        Some(Self {
            ptr,
            len,
            _lifetime: PhantomData,
        })
    }

    /// Number of elements in the view.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the view contains zero elements.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Borrow a read-only view over the same foreign range.
    #[inline]
    pub const fn as_readonly(&self) -> ForeignSlice<'_, T> {
        ForeignSlice {
            ptr: self.ptr,
            len: self.len,
            _lifetime: PhantomData,
        }
    }

    /// Read the element at `index` by unaligned raw load, or `None` if out of bounds.
    #[inline]
    pub fn get(&self, index: usize) -> Option<T> {
        self.as_readonly().get(index)
    }

    /// Write `value` at `index` by unaligned raw store, returning `false` if out of bounds.
    #[inline]
    pub fn set(&mut self, index: usize, value: T) -> bool {
        if index >= self.len {
            return false;
        }
        // SAFETY: `index < self.len`, `self.ptr` is writable for `self.len`
        // elements for `'a`, and `T: Pod` carries no uninitialized padding.
        unsafe { self.ptr.as_ptr().add(index).write_unaligned(value) };
        true
    }

    /// Copy `src` into `self` starting at element `offset` via [`bytes::copy`].
    /// Returns `false` if out of bounds.
    #[inline]
    pub fn copy_from_at(&mut self, offset: usize, src: &[T]) -> bool {
        let Some(end) = offset.checked_add(src.len()) else {
            return false;
        };
        if end > self.len {
            return false;
        }
        if src.is_empty() {
            return true;
        }
        let byte_len = core::mem::size_of_val(src);
        // SAFETY: `offset + src.len() <= self.len`, `self.ptr` is writable for
        // `self.len` elements, `src` is a disjoint Rust slice, and `T: Pod`
        // has no uninitialized padding bytes.
        unsafe {
            bytes::copy(
                self.ptr.as_ptr().add(offset).cast::<u8>(),
                src.as_ptr().cast::<u8>(),
                byte_len,
            );
        }
        true
    }
}

#[allow(dead_code)]
impl ForeignSliceMut<'_, u8> {
    /// Fill the entire byte view with `byte` via [`bytes::fill`].
    #[inline]
    pub fn fill_bytes(&mut self, byte: u8) {
        if self.len == 0 {
            return;
        }
        // SAFETY: `self.ptr` is writable for `self.len` bytes.
        unsafe { bytes::fill(self.ptr.as_ptr(), byte, self.len) };
    }
}

impl ByteSource for ForeignSliceMut<'_, u8> {
    #[inline]
    fn len(&self) -> usize {
        self.len
    }

    #[inline]
    fn get_u8(&self, offset: usize) -> Option<u8> {
        self.as_readonly().get_u8(offset)
    }

    #[inline]
    fn copy_at(&self, offset: usize, dst: &mut [u8]) -> bool {
        self.as_readonly().copy_at(offset, dst)
    }

    #[inline]
    fn eq_at(&self, offset: usize, expected: &[u8]) -> bool {
        self.as_readonly().eq_at(offset, expected)
    }
}

impl ByteSink for ForeignSliceMut<'_, u8> {
    #[inline]
    fn cap(&self) -> usize {
        self.len
    }

    #[inline]
    fn put_at(&mut self, offset: usize, src: &[u8]) -> bool {
        self.copy_from_at(offset, src)
    }

    #[inline]
    fn fill_at(&mut self, offset: usize, len: usize, byte: u8) -> bool {
        let Some(end) = offset.checked_add(len) else {
            return false;
        };
        if end > self.len {
            return false;
        }
        if len == 0 {
            return true;
        }
        // SAFETY: `offset + len <= self.len` and `self.ptr` is writable for `self.len` bytes.
        unsafe { bytes::fill(self.ptr.as_ptr().add(offset), byte, len) };
        true
    }
}
