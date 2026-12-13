//! Raw views over foreign memory (`ForeignSlice` and `ForeignSliceMut`).
//!
//! Driver-owned, user-mapped, firmware-described, and concurrently-shared
//! buffers must never be accessed through Rust references (`&T`, `&mut T`,
//! `&[T]`, `&mut [T]`) because Rust's aliasing model forbids concurrent
//! external mutation behind any reference (`doc/BOUNDARIES.md`, Rule 4).
//!
//! `ForeignSlice<'a, T>` and `ForeignSliceMut<'a, T>` carry the caller's
//! lifetime and validated element count while performing every bulk operation
//! through [`crate::arch::bytes`] and every element access through unaligned
//! raw-pointer reads/writes.

use crate::arch::bytes;
use alloc::vec::Vec;
use core::marker::PhantomData;
use core::ptr::NonNull;
use nk_pod::{ByteSink, ByteSource, FromBytes, Pod};

/// Validate `(ptr, len)` for a slice of `$ty` elements without dereferencing.
/// Returns a normalized non-null pointer (dangling when `len == 0`) on success,
/// or `None` if `ptr` is null for `len > 0` or the byte extent overflows
/// `isize::MAX` or wraps the address space.
macro_rules! validate_raw {
    ($ptr:expr, $len:expr, $ty:ty) => {{
        let ptr: *const $ty = $ptr;
        let len: usize = $len;
        if len == 0 {
            Some(NonNull::<$ty>::dangling())
        } else {
            NonNull::new(ptr.cast_mut()).and_then(|nn| {
                let byte_len = len.checked_mul(core::mem::size_of::<$ty>())?;
                if byte_len > isize::MAX as usize {
                    return None;
                }
                ptr.addr().checked_add(byte_len)?;
                Some(nn)
            })
        }
    }};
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
pub(crate) struct ForeignSlice<'a, T: FromBytes> {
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

impl<'a, T: FromBytes> ForeignSlice<'a, T> {
    /// An empty foreign view.
    #[inline]
    pub(crate) const fn empty() -> Self {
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
    pub(crate) unsafe fn from_raw(ptr: *const T, len: usize) -> Option<Self> {
        let ptr = validate_raw!(ptr, len, T)?;
        Some(Self {
            ptr,
            len,
            _lifetime: PhantomData,
        })
    }

    /// Number of elements in the view.
    #[inline]
    pub(crate) const fn len(&self) -> usize {
        self.len
    }

    /// Read the element at `index` by unaligned raw load, or `None` if out of bounds.
    #[inline]
    pub(crate) fn get(&self, index: usize) -> Option<T> {
        if index >= self.len {
            return None;
        }
        // SAFETY: `index < self.len`, `self.ptr` is valid for `self.len`
        // elements for `'a`, `read_unaligned` needs no alignment, and
        // `T: FromBytes` accepts all bit patterns.
        Some(unsafe { self.ptr.as_ptr().wrapping_add(index).read_unaligned() })
    }

    /// Copy `dst.len()` elements starting at element `offset` into `dst` via
    /// [`bytes::copy`]. Returns `false` if out of bounds.
    #[inline]
    pub(crate) fn copy_elements_at(&self, offset: usize, dst: &mut [T]) -> bool {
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
        let src = self.ptr.as_ptr().wrapping_add(offset).cast::<u8>();
        // SAFETY: `offset + dst.len() <= self.len`, `self.ptr` is readable for
        // `self.len` elements for `'a`, `dst` is a disjoint Rust slice, and
        // `T: FromBytes` accepts any copied bit pattern.
        unsafe {
            bytes::copy(dst.as_mut_ptr().cast::<u8>(), src, byte_len);
        }
        true
    }

    /// Copy the entire view into a newly allocated kernel `Vec<T>`, returning
    /// `None` if pool allocation fails.
    pub(crate) fn try_to_vec(&self) -> Option<Vec<T>> {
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
        }
        // SAFETY: all `self.len` elements were initialized by `bytes::copy` above.
        unsafe { out.set_len(self.len) };
        Some(out)
    }

    /// Iterate owned `T` copies from this view.
    #[inline]
    pub(crate) fn iter(&self) -> ForeignIter<'_, 'a, T> {
        ForeignIter {
            slice: *self,
            front: 0,
            back: self.len,
            _borrow: PhantomData,
        }
    }
}

impl ForeignSlice<'_, u8> {
    /// Count leading matching bytes (`0..=min(self.len(), other.len())`) via
    /// [`bytes::compare`].
    #[inline]
    pub(crate) fn compare_bytes(&self, other: ForeignSlice<'_, u8>) -> usize {
        let len = self.len.min(other.len);
        if len == 0 {
            return 0;
        }
        // SAFETY: both views are valid for at least `len` bytes.
        unsafe { bytes::compare(self.ptr.as_ptr(), other.ptr.as_ptr(), len) }
    }

    /// Exact byte-for-byte equality against another foreign byte view.
    #[inline]
    pub(crate) fn eq_foreign(&self, other: ForeignSlice<'_, u8>) -> bool {
        self.len == other.len && self.compare_bytes(other) == self.len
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
        let src = self.ptr.as_ptr().wrapping_add(offset);
        // SAFETY: `offset + expected.len() <= self.len` and both ranges are readable.
        unsafe { bytes::compare(src, expected.as_ptr(), expected.len()) == expected.len() }
    }
}

/// Iterator yielding owned `T` copies from a [`ForeignSlice`].
pub(crate) struct ForeignIter<'b, 'a, T: FromBytes> {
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
pub(crate) struct ForeignSliceMut<'a, T: Pod> {
    ptr: NonNull<T>,
    len: usize,
    _lifetime: PhantomData<&'a mut ()>,
}

impl<'a, T: Pod> ForeignSliceMut<'a, T> {
    /// Construct a read-write view over `len` elements at `ptr`.
    ///
    /// Returns `Some(empty)` when `len == 0` (even if `ptr` is null).
    /// Returns `None` if `ptr` is null when `len > 0` or if `len * size_of::<T>()`
    /// overflows `isize::MAX` or wraps the address space.
    ///
    /// # Safety
    /// When `len > 0`, `ptr` must remain mapped, readable, and writable for
    /// `len * size_of::<T>()` bytes for the entire lifetime `'a`.
    #[inline]
    pub(crate) unsafe fn from_raw(ptr: *mut T, len: usize) -> Option<Self> {
        let ptr = validate_raw!(ptr.cast_const(), len, T)?;
        Some(Self {
            ptr,
            len,
            _lifetime: PhantomData,
        })
    }

    /// Borrow a read-only view over the same foreign range.
    #[inline]
    pub(crate) const fn as_readonly(&self) -> ForeignSlice<'_, T> {
        ForeignSlice {
            ptr: self.ptr,
            len: self.len,
            _lifetime: PhantomData,
        }
    }

    /// Copy `src` into `self` starting at element `offset` via [`bytes::copy`].
    /// Returns `false` if out of bounds.
    #[inline]
    pub(crate) fn copy_from_at(&mut self, offset: usize, src: &[T]) -> bool {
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
        let dst = self.ptr.as_ptr().wrapping_add(offset).cast::<u8>();
        // SAFETY: `offset + src.len() <= self.len`, `self.ptr` is writable for
        // `self.len` elements, `src` is a disjoint Rust slice, and `T: Pod`
        // has no uninitialized padding bytes.
        unsafe {
            bytes::copy(dst, src.as_ptr().cast::<u8>(), byte_len);
        }
        true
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
        let dst = self.ptr.as_ptr().wrapping_add(offset);
        // SAFETY: `offset + len <= self.len` and `self.ptr` is writable for `self.len` bytes.
        unsafe { bytes::fill(dst, byte, len) };
        true
    }
}
