//! Plain-old-data (`FromBytes` / `IntoBytes` / `Pod`) marker traits and
//! compile-time ABI layout proofs for the user/kernel memory boundary.
//!
//! - [`FromBytes`]: every bit pattern of `size_of::<Self>()` bytes is a valid
//!   `Self` value (no `bool`, `char`, `NonNull`, references, or Rust `enum`s).
//!   Required for reading values from untrusted caller memory.
//! - [`IntoBytes`]: every byte of `size_of::<Self>()` is covered by an explicit
//!   initialized field (zero implicit padding bytes). Required for writing
//!   values to user memory so kernel stack bytes can never leak through struct
//!   padding.
//! - [`Pod`]: blanket trait for types that are both [`FromBytes`] and
//!   [`IntoBytes`].

#![cfg_attr(not(test), no_std)]

use core::ffi::c_void;

/// Types for which every bit pattern is a valid value (safe to read from
/// untrusted caller memory via fault-protected copy).
///
/// # Safety
/// Every sequence of `size_of::<Self>()` arbitrary bytes must form a valid
/// value of `Self` with no invalid bit patterns (unlike `bool`, `char`,
/// `NonNull<T>`, `&T`, or Rust `enum`s).
pub unsafe trait FromBytes: Copy + 'static {
    /// Decode a `Self` from the leading `size_of::<Self>()` bytes of `bytes`,
    /// or return `None` if `bytes.len() < size_of::<Self>()`.
    #[inline]
    fn read_from_prefix(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < core::mem::size_of::<Self>() {
            return None;
        }
        // SAFETY: `bytes.len() >= size_of::<Self>()` verified above,
        // `read_unaligned` requires no alignment, and `Self: FromBytes`
        // guarantees every bit pattern is a valid `Self`.
        Some(unsafe { core::ptr::read_unaligned(bytes.as_ptr().cast::<Self>()) })
    }

    /// Decode a `Self` from an exact-size byte slice (`bytes.len() == size_of::<Self>()`).
    #[inline]
    fn read_from(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != core::mem::size_of::<Self>() {
            return None;
        }
        Self::read_from_prefix(bytes)
    }
}

/// Types with zero uninitialized implicit padding bytes (safe to copy to
/// untrusted user memory without leaking kernel stack/pool bytes).
///
/// # Safety
/// Every byte in `0..size_of::<Self>()` must belong to an initialized field
/// (no implicit compiler-inserted padding bytes), and no field may require
/// validity invariants violated by reading its raw bytes.
pub unsafe trait IntoBytes: Copy + 'static {
    /// View `self` as an immutable byte slice of length `size_of::<Self>()`.
    #[inline]
    fn as_bytes(&self) -> &[u8] {
        #[expect(
            clippy::disallowed_methods,
            reason = "IntoBytes views an owned/borrowed Rust value as bytes"
        )]
        // SAFETY: `self` is a valid aligned reference to `Self`, and
        // `Self: IntoBytes` guarantees every byte in `0..size_of::<Self>()`
        // is initialized (zero implicit padding).
        unsafe {
            core::slice::from_raw_parts(
                core::ptr::from_ref(self).cast::<u8>(),
                core::mem::size_of::<Self>(),
            )
        }
    }
}

/// Plain-old-data types that are both [`FromBytes`] and [`IntoBytes`].
pub trait Pod: FromBytes + IntoBytes {}
impl<T: FromBytes + IntoBytes> Pod for T {}

/// Construct an all-zero value of any [`FromBytes`] type safely.
///
/// Sound because [`FromBytes`] guarantees every bit pattern (including
/// all-zero bytes) is a valid value of `T`.
#[inline(always)]
pub const fn zeroed<T: FromBytes>() -> T {
    #[expect(
        clippy::disallowed_methods,
        reason = "nk_pod::zeroed is the sanctioned FromBytes zeroing wrapper"
    )]
    // SAFETY: `T: FromBytes` guarantees all-zero bytes form a valid `T`.
    unsafe {
        core::mem::zeroed()
    }
}

/// View a contiguous Rust slice of [`IntoBytes`] values as an immutable byte
/// slice. Safe because `T: IntoBytes` guarantees zero uninitialized padding
/// bytes across every element of `slice`.
#[inline]
pub fn as_bytes_slice<T: IntoBytes>(slice: &[T]) -> &[u8] {
    let byte_len = core::mem::size_of_val(slice);
    #[expect(
        clippy::disallowed_methods,
        reason = "reinterprets an existing Rust slice of IntoBytes values as bytes"
    )]
    // SAFETY: `slice` is a valid Rust slice of `T: IntoBytes`, so all
    // `byte_len` bytes are initialized and readable for the slice's lifetime.
    unsafe {
        core::slice::from_raw_parts(slice.as_ptr().cast::<u8>(), byte_len)
    }
}

/// View a contiguous mutable Rust slice of [`Pod`] values as a mutable byte
/// slice. Safe because `T: Pod` guarantees zero padding bytes on reads and
/// accepts any bit pattern written into the byte slice.
#[inline]
pub fn as_bytes_slice_mut<T: Pod>(slice: &mut [T]) -> &mut [u8] {
    let byte_len = core::mem::size_of_val(slice);
    #[expect(
        clippy::disallowed_methods,
        reason = "reinterprets an existing uniquely borrowed Rust slice of Pod values as bytes"
    )]
    // SAFETY: `slice` is a valid uniquely borrowed Rust slice of `T: Pod`, so
    // all `byte_len` bytes are initialized, writable, and accept any bit pattern.
    unsafe {
        core::slice::from_raw_parts_mut(slice.as_mut_ptr().cast::<u8>(), byte_len)
    }
}

/// Read-only index-based view of a byte sequence.
///
/// Pure parsers and validators in `lib/` accept `&impl ByteSource` so host
/// unit tests pass plain `&[u8]` while kernel shims pass `ForeignSlice<'_, u8>`
/// over driver-, user-, or firmware-visible memory without ever forming `&[u8]`
/// references into foreign buffers (`doc/BOUNDARIES.md`, Rule 4). Under fat LTO
/// this monomorphizes with zero allocation and zero virtual dispatch overhead.
pub trait ByteSource {
    /// Total length in bytes.
    fn len(&self) -> usize;

    /// Returns `true` if `self.len() == 0`.
    #[inline]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Read a single byte at `offset`, or `None` if `offset >= self.len()`.
    fn get_u8(&self, offset: usize) -> Option<u8>;

    /// Copy `dst.len()` bytes starting at `offset` into `dst`.
    /// Returns `false` (leaving `dst` untouched) if `offset + dst.len() > self.len()`.
    #[inline]
    fn copy_at(&self, offset: usize, dst: &mut [u8]) -> bool {
        let Some(end) = offset.checked_add(dst.len()) else {
            return false;
        };
        if end > self.len() {
            return false;
        }
        for (i, slot) in dst.iter_mut().enumerate() {
            let Some(b) = self.get_u8(offset + i) else {
                return false;
            };
            *slot = b;
        }
        true
    }

    /// Read a little-endian `u16` at `offset`.
    #[inline]
    fn get_u16_le(&self, offset: usize) -> Option<u16> {
        let mut buf = [0u8; 2];
        self.copy_at(offset, &mut buf)
            .then(|| u16::from_le_bytes(buf))
    }

    /// Read a little-endian `u32` at `offset`.
    #[inline]
    fn get_u32_le(&self, offset: usize) -> Option<u32> {
        let mut buf = [0u8; 4];
        self.copy_at(offset, &mut buf)
            .then(|| u32::from_le_bytes(buf))
    }

    /// Read a little-endian `u64` at `offset`.
    #[inline]
    fn get_u64_le(&self, offset: usize) -> Option<u64> {
        let mut buf = [0u8; 8];
        self.copy_at(offset, &mut buf)
            .then(|| u64::from_le_bytes(buf))
    }

    /// Decode a `T: FromBytes` starting at byte `offset`.
    #[inline]
    fn read_pod<T: FromBytes>(&self, offset: usize) -> Option<T> {
        let size = core::mem::size_of::<T>();
        let end = offset.checked_add(size)?;
        if end > self.len() {
            return None;
        }
        let mut uninit = core::mem::MaybeUninit::<T>::uninit();
        #[expect(
            clippy::disallowed_methods,
            reason = "stack-local MaybeUninit<T> byte view owned exclusively by read_pod"
        )]
        // SAFETY: `uninit` is a stack-local buffer exclusively owned by
        // `read_pod` and writable for `size` bytes; `copy_at` only writes
        // bytes and never reads uninitialized elements.
        let dst =
            unsafe { core::slice::from_raw_parts_mut(uninit.as_mut_ptr().cast::<u8>(), size) };
        if !self.copy_at(offset, dst) {
            return None;
        }
        // SAFETY: `copy_at` returned `true`, initializing all `size` bytes of
        // `uninit`, and `T: FromBytes` accepts every bit pattern.
        Some(unsafe { uninit.assume_init() })
    }

    /// Compare `self[offset..offset + bytes.len()]` against `bytes` for equality.
    #[inline]
    fn eq_at(&self, offset: usize, bytes: &[u8]) -> bool {
        let Some(end) = offset.checked_add(bytes.len()) else {
            return false;
        };
        if end > self.len() {
            return false;
        }
        for (i, &expected) in bytes.iter().enumerate() {
            if self.get_u8(offset + i) != Some(expected) {
                return false;
            }
        }
        true
    }
}

/// Write-only index-based view of a byte buffer.
///
/// Pure formatters and packers in `lib/` accept `&mut impl ByteSink` so host
/// unit tests pass `&mut [u8]` while kernel shims pass `ForeignSliceMut<'_, u8>`
/// over foreign output buffers without forming `&mut [u8]` references into
/// driver- or user-visible memory.
pub trait ByteSink {
    /// Total capacity in bytes.
    fn cap(&self) -> usize;

    /// Write `src` starting at `offset`.
    /// Returns `false` (writing nothing) if `offset + src.len() > self.cap()`.
    fn put_at(&mut self, offset: usize, src: &[u8]) -> bool;

    /// Fill `len` bytes starting at `offset` with `byte`.
    /// Returns `false` (writing nothing) if `offset + len > self.cap()`.
    #[inline]
    fn fill_at(&mut self, offset: usize, len: usize, byte: u8) -> bool {
        let Some(end) = offset.checked_add(len) else {
            return false;
        };
        if end > self.cap() {
            return false;
        }
        let buf = [byte; 1];
        for i in 0..len {
            if !self.put_at(offset + i, &buf) {
                return false;
            }
        }
        true
    }

    /// Write a single byte at `offset`.
    #[inline]
    fn put_u8(&mut self, offset: usize, val: u8) -> bool {
        self.put_at(offset, &[val])
    }

    /// Write a little-endian `u16` at `offset`.
    #[inline]
    fn put_u16_le(&mut self, offset: usize, val: u16) -> bool {
        self.put_at(offset, &val.to_le_bytes())
    }

    /// Write a little-endian `u32` at `offset`.
    #[inline]
    fn put_u32_le(&mut self, offset: usize, val: u32) -> bool {
        self.put_at(offset, &val.to_le_bytes())
    }

    /// Write a little-endian `u64` at `offset`.
    #[inline]
    fn put_u64_le(&mut self, offset: usize, val: u64) -> bool {
        self.put_at(offset, &val.to_le_bytes())
    }

    /// Write an [`IntoBytes`] value at `offset`.
    #[inline]
    fn write_pod<T: IntoBytes>(&mut self, offset: usize, val: &T) -> bool {
        self.put_at(offset, val.as_bytes())
    }
}

impl ByteSource for [u8] {
    #[inline]
    fn len(&self) -> usize {
        <[u8]>::len(self)
    }

    #[inline]
    fn get_u8(&self, offset: usize) -> Option<u8> {
        self.get(offset).copied()
    }

    #[inline]
    fn copy_at(&self, offset: usize, dst: &mut [u8]) -> bool {
        let Some(end) = offset.checked_add(dst.len()) else {
            return false;
        };
        let Some(src) = self.get(offset..end) else {
            return false;
        };
        dst.copy_from_slice(src);
        true
    }

    #[inline]
    fn eq_at(&self, offset: usize, bytes: &[u8]) -> bool {
        let Some(end) = offset.checked_add(bytes.len()) else {
            return false;
        };
        self.get(offset..end) == Some(bytes)
    }
}

impl<const N: usize> ByteSource for [u8; N] {
    #[inline]
    fn len(&self) -> usize {
        N
    }

    #[inline]
    fn get_u8(&self, offset: usize) -> Option<u8> {
        self.as_slice().get_u8(offset)
    }

    #[inline]
    fn copy_at(&self, offset: usize, dst: &mut [u8]) -> bool {
        self.as_slice().copy_at(offset, dst)
    }

    #[inline]
    fn eq_at(&self, offset: usize, bytes: &[u8]) -> bool {
        self.as_slice().eq_at(offset, bytes)
    }
}

impl<T: ByteSource + ?Sized> ByteSource for &T {
    #[inline]
    fn len(&self) -> usize {
        (**self).len()
    }

    #[inline]
    fn get_u8(&self, offset: usize) -> Option<u8> {
        (**self).get_u8(offset)
    }

    #[inline]
    fn copy_at(&self, offset: usize, dst: &mut [u8]) -> bool {
        (**self).copy_at(offset, dst)
    }

    #[inline]
    fn eq_at(&self, offset: usize, bytes: &[u8]) -> bool {
        (**self).eq_at(offset, bytes)
    }
}

impl<T: ByteSource + ?Sized> ByteSource for &mut T {
    #[inline]
    fn len(&self) -> usize {
        (**self).len()
    }

    #[inline]
    fn get_u8(&self, offset: usize) -> Option<u8> {
        (**self).get_u8(offset)
    }

    #[inline]
    fn copy_at(&self, offset: usize, dst: &mut [u8]) -> bool {
        (**self).copy_at(offset, dst)
    }

    #[inline]
    fn eq_at(&self, offset: usize, bytes: &[u8]) -> bool {
        (**self).eq_at(offset, bytes)
    }
}

impl ByteSink for [u8] {
    #[inline]
    fn cap(&self) -> usize {
        <[u8]>::len(self)
    }

    #[inline]
    fn put_at(&mut self, offset: usize, src: &[u8]) -> bool {
        let Some(end) = offset.checked_add(src.len()) else {
            return false;
        };
        let Some(dst) = self.get_mut(offset..end) else {
            return false;
        };
        dst.copy_from_slice(src);
        true
    }

    #[inline]
    fn fill_at(&mut self, offset: usize, len: usize, byte: u8) -> bool {
        let Some(end) = offset.checked_add(len) else {
            return false;
        };
        let Some(dst) = self.get_mut(offset..end) else {
            return false;
        };
        dst.fill(byte);
        true
    }
}

impl<const N: usize> ByteSink for [u8; N] {
    #[inline]
    fn cap(&self) -> usize {
        N
    }

    #[inline]
    fn put_at(&mut self, offset: usize, src: &[u8]) -> bool {
        self.as_mut_slice().put_at(offset, src)
    }

    #[inline]
    fn fill_at(&mut self, offset: usize, len: usize, byte: u8) -> bool {
        self.as_mut_slice().fill_at(offset, len, byte)
    }
}

impl<T: ByteSink + ?Sized> ByteSink for &mut T {
    #[inline]
    fn cap(&self) -> usize {
        (**self).cap()
    }

    #[inline]
    fn put_at(&mut self, offset: usize, src: &[u8]) -> bool {
        (**self).put_at(offset, src)
    }

    #[inline]
    fn fill_at(&mut self, offset: usize, len: usize, byte: u8) -> bool {
        (**self).fill_at(offset, len, byte)
    }
}

mod sealed {
    pub trait Sealed {}
    impl<T> Sealed for (T, T) {}
}

/// Sealed exact type-equality witness on a 2-tuple `(A, B)`, used by
/// [`impl_from_bytes_struct!`] and [`impl_pod_struct!`] so neither deref/pointer
/// coercions nor downstream orphan-rule trait impls can slip an invalid field
/// type past the compile-time field check.
#[doc(hidden)]
pub trait SamePair: sealed::Sealed {}
impl<T> SamePair for (T, T) {}

#[doc(hidden)]
pub fn assert_from_bytes<P: FromBytes>() {}

#[doc(hidden)]
pub fn assert_pod<P: Pod>() {}

#[doc(hidden)]
pub fn assert_same<A, B>(_: *mut A)
where
    (A, B): SamePair,
{
}

macro_rules! impl_pod_prim {
    ($($T:ty),* $(,)?) => {
        $(
            // SAFETY: primitive integer type; all bit patterns are valid and
            // there are no padding bytes.
            unsafe impl FromBytes for $T {}
            // SAFETY: primitive integer type; no padding bytes.
            unsafe impl IntoBytes for $T {}
        )*
    };
}

impl_pod_prim!(
    u8, i8, u16, i16, u32, i32, u64, i64, u128, i128, usize, isize
);

// SAFETY: raw pointers carry no validity invariant beyond bit width (like
// integers) and may be read from untrusted input (`FromBytes`). They
// intentionally do NOT implement `IntoBytes`, so structs with raw kernel
// pointers cannot be written to Ring 3 wholesale without an explicit `UserVa`
// or `Handle` field conversion.
unsafe impl<T: 'static> FromBytes for *const T {}
// SAFETY: raw pointers carry no validity invariant beyond bit width.
unsafe impl<T: 'static> FromBytes for *mut T {}

// SAFETY: arrays of `FromBytes` elements are `FromBytes`.
unsafe impl<T: FromBytes, const N: usize> FromBytes for [T; N] {}
// SAFETY: contiguous arrays of padding-free `IntoBytes` elements have no padding.
unsafe impl<T: IntoBytes, const N: usize> IntoBytes for [T; N] {}

// SAFETY: `Handle` is `#[repr(transparent)]` over `usize`.
unsafe impl FromBytes for nk_ntabi::ob::Handle {}
// SAFETY: `Handle` is `#[repr(transparent)]` over `usize` (no padding).
unsafe impl IntoBytes for nk_ntabi::ob::Handle {}

// SAFETY: `UserVa` is `#[repr(transparent)]` over `usize`.
unsafe impl FromBytes for nk_ntabi::UserVa {}
// SAFETY: `UserVa` is `#[repr(transparent)]` over `usize` (no padding).
unsafe impl IntoBytes for nk_ntabi::UserVa {}

/// Declare a `#[repr(C)]` struct as [`FromBytes`] after statically verifying
/// that every listed field exists with the exact [`FromBytes`] type.
///
/// Use this for ABI input structs that contain mandatory C alignment padding
/// (such as `UNICODE_STRING` or `OBJECT_ATTRIBUTES`) and are read from callers
/// rather than written back wholesale.
///
/// # Compile-time rejection examples
///
/// Rejects `bool` fields:
/// ```compile_fail
/// #[repr(C)]
/// #[derive(Clone, Copy)]
/// struct HasBool { flag: bool }
/// nk_pod::impl_from_bytes_struct!(HasBool { flag: bool });
/// ```
///
/// Rejects reference fields even when claimed as their deref target:
/// ```compile_fail
/// #[repr(C)]
/// #[derive(Clone, Copy)]
/// struct HasRef { r: &'static u64 }
/// nk_pod::impl_from_bytes_struct!(HasRef { r: u64 });
/// ```
///
/// Rejects omitted fields:
/// ```compile_fail
/// #[repr(C)]
/// #[derive(Clone, Copy)]
/// struct TwoFields { a: u32, b: bool }
/// nk_pod::impl_from_bytes_struct!(TwoFields { a: u32 });
/// ```
/// Rejects pointer mutability coercions (`*mut u8` claimed as `*const u8`):
/// ```compile_fail
/// #[repr(C)]
/// #[derive(Clone, Copy)]
/// struct CoercedPtr { p: *mut u8 }
/// nk_pod::impl_from_bytes_struct!(CoercedPtr { p: *const u8 });
/// ```
#[macro_export]
macro_rules! impl_from_bytes_struct {
    ($T:path { $($f:ident : $F:ty),* $(,)? }) => {
        const _: () = {
            $( let _ = $crate::assert_from_bytes::<$F>; )*
            fn _check_fields(v: $T) {
                // Exhaustive destructuring guarantees no unlisted field can be
                // added to `$T` without also being checked; `&raw mut $f`
                // produces an invariant `*mut A` blocking all deref, DerefMut,
                // unsizing, and pointer-mutability coercions, and sealed
                // `SamePair` blocks downstream witness forging.
                let $T { $(mut $f),* } = v;
                $( $crate::assert_same::<_, $F>(&raw mut $f); )*
            }
            let _ = _check_fields;
        };
        // SAFETY: every field of `$T` is exhaustively listed and verified to
        // have the exact `FromBytes` type above; all bit patterns are valid for
        // `#[repr(C)]` `$T`.
        unsafe impl $crate::FromBytes for $T {}
    };
}

/// Declare a `#[repr(C)]` struct as both [`FromBytes`] and [`IntoBytes`]
/// ([`Pod`]) after statically verifying that every field has the exact [`Pod`]
/// type and that the sum of field sizes equals `size_of::<$T>()` (zero
/// implicit padding).
///
/// # Compile-time rejection examples
///
/// Rejects structs with implicit alignment padding:
/// ```compile_fail
/// #[repr(C)]
/// #[derive(Clone, Copy)]
/// struct Padded { a: u8, b: u32 }
/// nk_pod::impl_pod_struct!(Padded { a: u8, b: u32 });
/// ```
///
/// Rejects `bool` fields:
/// ```compile_fail
/// #[repr(C)]
/// #[derive(Clone, Copy)]
/// struct HasBool { flag: bool }
/// nk_pod::impl_pod_struct!(HasBool { flag: bool });
/// ```
///
/// Rejects reference fields directly:
/// ```compile_fail
/// #[repr(C)]
/// #[derive(Clone, Copy)]
/// struct HasRef { r: &'static u64 }
/// nk_pod::impl_pod_struct!(HasRef { r: &'static u64 });
/// ```
///
/// Rejects deref-coerced reference fields claimed as their target integer:
/// ```compile_fail
/// #[repr(C)]
/// #[derive(Clone, Copy)]
/// struct CoercedRef { r: &'static u64 }
/// nk_pod::impl_pod_struct!(CoercedRef { r: u64 });
/// ```
///
/// Rejects raw pointer fields (pointers are `FromBytes`-only, never `IntoBytes`):
/// ```compile_fail
/// #[repr(C)]
/// #[derive(Clone, Copy)]
/// struct RawPtrOut { p: *const u8 }
/// nk_pod::impl_pod_struct!(RawPtrOut { p: *const u8 });
/// ```
///
/// Rejects mutable raw pointer fields:
/// ```compile_fail
/// #[repr(C)]
/// #[derive(Clone, Copy)]
/// struct RawMutPtrOut { p: *mut u8 }
/// nk_pod::impl_pod_struct!(RawMutPtrOut { p: *mut u8 });
/// ```
///
/// Rejects custom `Deref` newtypes claimed as their deref target:
/// ```compile_fail
/// #[repr(transparent)]
/// #[derive(Clone, Copy)]
/// struct DerefWrap(&'static u64);
/// impl core::ops::Deref for DerefWrap {
///     type Target = u64;
///     fn deref(&self) -> &u64 { self.0 }
/// }
/// #[repr(C)]
/// #[derive(Clone, Copy)]
/// struct CoercedDeref { w: DerefWrap }
/// nk_pod::impl_pod_struct!(CoercedDeref { w: u64 });
/// ```
///
/// Rejects downstream forging of the type-equality witness via orphan rules:
/// ```compile_fail
/// #[repr(C)]
/// #[derive(Clone, Copy)]
/// struct LocalBool(bool);
/// impl nk_pod::SamePair for (LocalBool, u8) {}
/// #[repr(C)]
/// #[derive(Clone, Copy)]
/// struct Forged { b: LocalBool }
/// nk_pod::impl_pod_struct!(Forged { b: u8 });
/// ```
#[macro_export]
macro_rules! impl_pod_struct {
    ($T:path { $($f:ident : $F:ty),* $(,)? }) => {
        const _: () = {
            $( let _ = $crate::assert_pod::<$F>; )*
            fn _check_fields(v: $T) {
                let $T { $(mut $f),* } = v;
                $( $crate::assert_same::<_, $F>(&raw mut $f); )*
            }
            let _ = _check_fields;
            assert!(
                ::core::mem::size_of::<$T>() == 0usize $(+ ::core::mem::size_of::<$F>())*,
                concat!(stringify!($T), " has implicit padding bytes and cannot implement IntoBytes/Pod")
            );
        };
        // SAFETY: all fields are exhaustively verified to have exact `Pod`
        // types and sum to `size_of::<$T>()` with zero padding.
        unsafe impl $crate::FromBytes for $T {}
        // SAFETY: verified padding-free above.
        unsafe impl $crate::IntoBytes for $T {}
    };
}

// ---- Core `nk_ntabi` boundary structs -----------------------------------

// Input structs with mandatory Windows C alignment padding (`FromBytes` only;
// written out via explicit padding-zeroing helpers such as `write_iosb` or
// `write_unicode_string`):
impl_from_bytes_struct!(nk_ntabi::io::UNICODE_STRING {
    Length: u16,
    MaximumLength: u16,
    Buffer: *mut u16,
});

impl_from_bytes_struct!(nk_ntabi::io::IO_STATUS_BLOCK {
    Status: i32,
    Information: usize,
});

impl_from_bytes_struct!(nk_ntabi::ob::OBJECT_ATTRIBUTES {
    Length: u32,
    RootDirectory: *mut c_void,
    ObjectName: *const nk_ntabi::io::UNICODE_STRING,
    Attributes: u32,
    SecurityDescriptor: *mut c_void,
    SecurityQualityOfService: *mut c_void,
});

impl_from_bytes_struct!(nk_ntabi::se::SID_AND_ATTRIBUTES {
    Sid: *mut c_void,
    Attributes: u32,
});

impl_from_bytes_struct!(nk_ntabi::se::TOKEN_OWNER {
    Owner: *mut c_void,
});

impl_from_bytes_struct!(nk_ntabi::se::TOKEN_PRIMARY_GROUP {
    PrimaryGroup: *mut c_void,
});

impl_from_bytes_struct!(nk_ntabi::se::TOKEN_DEFAULT_DACL {
    DefaultDacl: *mut c_void,
});

impl_from_bytes_struct!(nk_ntabi::se::SECURITY_QUALITY_OF_SERVICE {
    Length: u32,
    ImpersonationLevel: u32,
    ContextTrackingMode: u8,
    EffectiveOnly: u8,
});

impl_from_bytes_struct!(
    nk_ntabi::sysinfo::SYSTEM_INTERRUPT_STEERING_INFORMATION_INPUT {
        Gsiv: u32,
        ControllerInterrupt: u8,
        EdgeInterrupt: u8,
        IsPrimaryInterrupt: u8,
        TargetAffinity: nk_ntabi::interrupt::GROUP_AFFINITY,
    }
);

impl_from_bytes_struct!(nk_ntabi::sysinfo::SYSTEM_ENTROPY_TIMING_INFORMATION {
    EntropyRoutine: *mut c_void,
    InitializationRoutine: *mut c_void,
    InitializationContext: *mut c_void,
});

impl_from_bytes_struct!(nk_ntabi::sysinfo::SYSTEM_FIRMWARE_TABLE_HANDLER {
    ProviderSignature: u32,
    Register: u8,
    FirmwareTableHandler: *mut c_void,
    DriverObject: *mut c_void,
});

impl_from_bytes_struct!(nk_ntabi::user::CURDIR {
    DosPath: nk_ntabi::io::UNICODE_STRING,
    Handle: *mut c_void,
});

impl_from_bytes_struct!(nk_ntabi::user::RTL_DRIVE_LETTER_CURDIR {
    Flags: u16,
    Length: u16,
    TimeStamp: u32,
    DosPath: nk_ntabi::io::UNICODE_STRING,
});

impl_from_bytes_struct!(nk_ntabi::user::RTL_USER_PROCESS_PARAMETERS {
    MaximumLength: u32,
    Length: u32,
    Flags: u32,
    DebugFlags: u32,
    ConsoleHandle: *mut c_void,
    ConsoleFlags: u32,
    _pad0: u32,
    StandardInput: *mut c_void,
    StandardOutput: *mut c_void,
    StandardError: *mut c_void,
    CurrentDirectory: nk_ntabi::user::CURDIR,
    DllPath: nk_ntabi::io::UNICODE_STRING,
    ImagePathName: nk_ntabi::io::UNICODE_STRING,
    CommandLine: nk_ntabi::io::UNICODE_STRING,
    Environment: *mut c_void,
    StartingX: u32,
    StartingY: u32,
    CountX: u32,
    CountY: u32,
    CountCharsX: u32,
    CountCharsY: u32,
    FillAttribute: u32,
    WindowFlags: u32,
    ShowWindowFlags: u32,
    _pad1: u32,
    WindowTitle: nk_ntabi::io::UNICODE_STRING,
    DesktopInfo: nk_ntabi::io::UNICODE_STRING,
    ShellInfo: nk_ntabi::io::UNICODE_STRING,
    RuntimeData: nk_ntabi::io::UNICODE_STRING,
    CurrentDirectores: [nk_ntabi::user::RTL_DRIVE_LETTER_CURDIR; 32],
    EnvironmentSize: usize,
    EnvironmentVersion: usize,
    PackageDependencyData: *mut c_void,
    ProcessGroupId: u32,
    LoaderThreads: u32,
    RedirectionDllName: nk_ntabi::io::UNICODE_STRING,
    HeapPartitionName: nk_ntabi::io::UNICODE_STRING,
    DefaultThreadpoolCpuSetMasks: *mut u64,
    DefaultThreadpoolCpuSetMaskCount: u32,
    DefaultThreadpoolThreadMaximum: u32,
});

impl_pod_struct!(nk_ntabi::seh::x64::XSAVE_FORMAT {
    ControlWord: u16,
    StatusWord: u16,
    TagWord: u8,
    Reserved1: u8,
    ErrorOpcode: u16,
    ErrorOffset: u32,
    ErrorSelector: u16,
    Reserved2: u16,
    DataOffset: u32,
    DataSelector: u16,
    Reserved3: u16,
    MxCsr: u32,
    MxCsr_Mask: u32,
    FloatRegisters: [nk_ntabi::seh::M128A; 8],
    XmmRegisters: [nk_ntabi::seh::M128A; 16],
    Reserved4: [u8; 96],
});

impl_pod_struct!(nk_ntabi::seh::x64::CONTEXT {
    PHome: [u64; 6],
    ContextFlags: u32,
    MxCsr: u32,
    SegCs: u16,
    SegDs: u16,
    SegEs: u16,
    SegFs: u16,
    SegGs: u16,
    SegSs: u16,
    EFlags: u32,
    Dr0: u64,
    Dr1: u64,
    Dr2: u64,
    Dr3: u64,
    Dr6: u64,
    Dr7: u64,
    Rax: u64,
    Rcx: u64,
    Rdx: u64,
    Rbx: u64,
    Rsp: u64,
    Rbp: u64,
    Rsi: u64,
    Rdi: u64,
    R8: u64,
    R9: u64,
    R10: u64,
    R11: u64,
    R12: u64,
    R13: u64,
    R14: u64,
    R15: u64,
    Rip: u64,
    FltSave: nk_ntabi::seh::x64::XSAVE_FORMAT,
    VectorRegister: [nk_ntabi::seh::M128A; 26],
    VectorControl: u64,
    DebugControl: u64,
    LastBranchToRip: u64,
    LastBranchFromRip: u64,
    LastExceptionToRip: u64,
    LastExceptionFromRip: u64,
});

impl_pod_struct!(nk_ntabi::seh::x64::XSTATE_FEATURE {
    Offset: u32,
    Size: u32,
});

impl_pod_struct!(nk_ntabi::seh::x64::CONTEXT_CHUNK {
    Offset: i32,
    Length: u32,
});

impl_pod_struct!(nk_ntabi::seh::x64::CONTEXT_EX {
    All: nk_ntabi::seh::x64::CONTEXT_CHUNK,
    Legacy: nk_ntabi::seh::x64::CONTEXT_CHUNK,
    XState: nk_ntabi::seh::x64::CONTEXT_CHUNK,
});

impl_pod_struct!(nk_ntabi::seh::x64::XSAVE_AREA_HEADER {
    Mask: u64,
    CompactionMask: u64,
    Reserved2: [u64; 6],
});

impl_pod_struct!(nk_ntabi::seh::x64::XSTATE_CONFIGURATION {
    EnabledFeatures: u64,
    EnabledVolatileFeatures: u64,
    Size: u32,
    ControlFlags: u32,
    Features: [nk_ntabi::seh::x64::XSTATE_FEATURE; 64],
    EnabledSupervisorFeatures: u64,
    AlignedFeatures: u64,
    AllFeatureSize: u32,
    AllFeatures: [u32; 64],
    _pad_user_visible: u32,
    EnabledUserVisibleSupervisorFeatures: u64,
});

impl_pod_struct!(nk_ntabi::seh::arm64::NEON128 {
    Low: u64,
    High: i64,
});

impl_pod_struct!(nk_ntabi::seh::arm64::CONTEXT {
    ContextFlags: u32,
    Cpsr: u32,
    X: [u64; 29],
    Fp: u64,
    Lr: u64,
    Sp: u64,
    Pc: u64,
    V: [nk_ntabi::seh::arm64::NEON128; 32],
    Fpcr: u32,
    Fpsr: u32,
    Bcr: [u32; 8],
    Bvr: [u64; 8],
    Wcr: [u32; 2],
    Wvr: [u64; 2],
});

impl_pod_struct!(nk_ntabi::user::PS_SYSTEM_DLL_INIT_BLOCK {
    Size: u32,
    _pad0: u32,
    SystemDllWowRelocation: u64,
    SystemDllNativeRelocation: u64,
    Wow64SharedInformation: [u64; 16],
    RngData: u32,
    Flags: u32,
    MitigationOptionsMap: [u64; 3],
    CfgBitMap: u64,
    CfgBitMapSize: u64,
    Wow64CfgBitMap: u64,
    Wow64CfgBitMapSize: u64,
    MitigationAuditOptionsMap: [u64; 3],
});

// Padding-free `Pod` structs (both `FromBytes` and `IntoBytes`):
impl_pod_struct!(nk_ntabi::interrupt::GROUP_AFFINITY {
    Mask: usize,
    Group: u16,
    Reserved: [u16; 3],
});

impl_pod_struct!(nk_ntabi::ob::GENERIC_MAPPING {
    GenericRead: u32,
    GenericWrite: u32,
    GenericExecute: u32,
    GenericAll: u32,
});

impl_pod_struct!(nk_ntabi::ex::GUID {
    Data1: u32,
    Data2: u16,
    Data3: u16,
    Data4: [u8; 8],
});

impl_pod_struct!(nk_ntabi::se::LUID {
    LowPart: u32,
    HighPart: i32,
});

impl_pod_struct!(nk_ntabi::se::LUID_AND_ATTRIBUTES {
    Luid: nk_ntabi::se::LUID,
    Attributes: u32,
});

impl_pod_struct!(nk_ntabi::se::PRIVILEGE_SET {
    PrivilegeCount: u32,
    Control: u32,
    Privilege: [nk_ntabi::se::LUID_AND_ATTRIBUTES; 1],
});

impl_from_bytes_struct!(nk_ntabi::seh::EXCEPTION_RECORD {
    ExceptionCode: u32,
    ExceptionFlags: u32,
    ExceptionRecord: *mut nk_ntabi::seh::EXCEPTION_RECORD,
    ExceptionAddress: *mut c_void,
    NumberParameters: u32,
    __unusedAlignment: u32,
    ExceptionInformation: [u64; nk_ntabi::seh::EXCEPTION_MAXIMUM_PARAMETERS],
});

impl_pod_struct!(nk_ntabi::seh::USER_EXCEPTION_RECORD {
    ExceptionCode: u32,
    ExceptionFlags: u32,
    ExceptionRecord: nk_ntabi::UserVa,
    ExceptionAddress: nk_ntabi::UserVa,
    NumberParameters: u32,
    __unusedAlignment: u32,
    ExceptionInformation: [u64; nk_ntabi::seh::EXCEPTION_MAXIMUM_PARAMETERS],
});

impl_pod_struct!(nk_ntabi::seh::M128A {
    Low: u64,
    High: i64,
});

impl_pod_struct!(nk_ntabi::user::CLIENT_ID {
    UniqueProcess: nk_ntabi::ob::Handle,
    UniqueThread: nk_ntabi::ob::Handle,
});

impl_pod_struct!(nk_ntabi::user::KCONTINUE_ARGUMENT {
    ContinueType: u32,
    ContinueFlags: u32,
    Reserved: [u64; 2],
});

impl_pod_struct!(nk_ntabi::cm::KEY_VALUE_ENTRY {
    ValueName: nk_ntabi::UserVa,
    DataLength: u32,
    DataOffset: u32,
    Type: u32,
    _pad: u32,
});

impl_from_bytes_struct!(nk_ntabi::io::FILE_COMPLETION_INFORMATION {
    Port: *mut c_void,
    Key: *mut c_void,
});

impl_pod_struct!(nk_ntabi::io::FILE_IO_COMPLETION_NOTIFICATION_INFORMATION { Flags: u32 });

impl_pod_struct!(nk_ntabi::mm::SECTION_BASIC_INFORMATION {
    BaseAddress: u64,
    AllocationAttributes: u32,
    _pad0: u32,
    MaximumSize: i64,
});

impl_pod_struct!(nk_ntabi::mm::SECTION_IMAGE_INFORMATION {
    TransferAddress: u64,
    ZeroBits: u32,
    _pad0: u32,
    MaximumStackSize: u64,
    CommittedStackSize: u64,
    SubSystemType: u32,
    SubSystemMinorVersion: u16,
    SubSystemMajorVersion: u16,
    MajorOperatingSystemVersion: u16,
    MinorOperatingSystemVersion: u16,
    ImageCharacteristics: u16,
    DllCharacteristics: u16,
    Machine: u16,
    ImageContainsCode: u8,
    ImageFlags: u8,
    LoaderFlags: u32,
    ImageFileSize: u32,
    CheckSum: u32,
});

impl_pod_struct!(nk_ntabi::mm::MEMORY_BASIC_INFORMATION {
    BaseAddress: u64,
    AllocationBase: u64,
    AllocationProtect: u32,
    PartitionId: u16,
    _pad0: u16,
    RegionSize: u64,
    State: u32,
    Protect: u32,
    Type: u32,
    _pad1: u32,
});

impl_pod_struct!(nk_ntabi::mm::MEMORY_REGION_INFORMATION {
    AllocationBase: u64,
    AllocationProtect: u32,
    RegionType: u32,
    RegionSize: u64,
    CommitSize: u64,
    PartitionId: u64,
    NodePreference: u64,
});

impl_pod_struct!(nk_ntabi::mm::MEMORY_IMAGE_INFORMATION {
    ImageBase: u64,
    SizeOfImage: u64,
    ImageFlags: u32,
    _pad0: u32,
});

impl_pod_struct!(nk_ntabi::mm::MEM_ADDRESS_REQUIREMENTS {
    LowestStartingAddress: u64,
    HighestEndingAddress: u64,
    Alignment: u64,
});

impl_pod_struct!(nk_ntabi::mm::MEMORY_RANGE_ENTRY {
    VirtualAddress: u64,
    NumberOfBytes: u64,
});

impl_pod_struct!(nk_ntabi::etw::GUID {
    Data1: u32,
    Data2: u16,
    Data3: u16,
    Data4: [u8; 8],
});

impl_pod_struct!(nk_ntabi::etw::EVENT_DESCRIPTOR {
    Id: u16,
    Version: u8,
    Channel: u8,
    Level: u8,
    Opcode: u8,
    Task: u16,
    Keyword: u64,
});

impl_pod_struct!(nk_ntabi::etw::EVENT_DATA_DESCRIPTOR {
    Ptr: u64,
    Size: u32,
    Reserved: u32,
});

impl_pod_struct!(nk_ntabi::etw::WNODE_HEADER {
    BufferSize: u32,
    ProviderId: u32,
    HistoricalContext: u64,
    TimeStamp: i64,
    Guid: nk_ntabi::etw::GUID,
    ClientContext: u32,
    Flags: u32,
});

impl_pod_struct!(nk_ntabi::etw::WMI_LOGGER_INFORMATION {
    Wnode: nk_ntabi::etw::WNODE_HEADER,
    BufferSize: u32,
    MinimumBuffers: u32,
    MaximumBuffers: u32,
    MaximumFileSize: u32,
    LogFileMode: u32,
    FlushTimer: u32,
    EnableFlags: u32,
    AgeLimit: i32,
    Wow: u32,
    _pad54: u32,
    LogFileHandle: u64,
    NumberOfBuffers: u32,
    FreeBuffers: u32,
    EventsLost: u32,
    BuffersWritten: u32,
    LogBuffersLost: u32,
    RealTimeBuffersLost: u32,
    LoggerThreadId: u64,
    LogFileName: nk_ntabi::io::UNICODE_STRING64,
    LoggerName: nk_ntabi::io::UNICODE_STRING64,
    Checksum: u64,
    LoggerExtension: u64,
});

impl_pod_struct!(nk_ntabi::etw::ETW_REALTIME_CONNECT_CONTEXT {
    LoggerId: u32,
    ReserveBufferSpaceSize: u32,
    ReserveBufferSpace: u64,
    BitMapBuffer: u64,
    DisconnectEvent: u64,
    DataAvailableEvent: u64,
    BufferListHead: u64,
    BufferCount: u64,
    Reserved38: [u64; 2],
    RealTimeConnectHandle: u64,
    SystemTime: u64,
    PerfCounter: u64,
});

impl_pod_struct!(nk_ntabi::etw::ETW_TRACE_ENABLE_INFO {
    IsEnabled: u32,
    Level: u8,
    Reserved1: u8,
    LoggerId: u16,
    EnableProperty: u32,
    Reserved2: u32,
    MatchAnyKeyword: u64,
    MatchAllKeyword: u64,
});

impl_pod_struct!(nk_ntabi::etw::ETW_LAST_ENABLE_INFO {
    LoggerId: u16,
    Level: u8,
    Reserved1: u8,
    MatchAnyLow: u32,
    IsEnabled: u32,
    Reserved2: u32,
});

impl_pod_struct!(nk_ntabi::etw::ETW_REGISTER_GUID_INPUT {
    Guid: [u8; 16],
    Reserved10: u32,
    RegIndex: u32,
});

impl_pod_struct!(nk_ntabi::etw::ETW_REGISTER_GUID {
    Guid: [u8; 16],
    Reserved10: u32,
    RegIndex: u32,
    RegHandle: u64,
    Reserved20: [u32; 3],
    Size: u32,
    Reserved30: [u8; 0x40],
    EnableInfo: nk_ntabi::etw::ETW_TRACE_ENABLE_INFO,
    LastEnable: nk_ntabi::etw::ETW_LAST_ENABLE_INFO,
});

impl_pod_struct!(nk_ntabi::etw::ETW_NOTIFICATION_HEADER {
    NotificationType: u32,
    NotificationSize: u32,
    Offset: u32,
    Checksum: u32,
    ReplyRequested: u32,
    ReplyObjectOrCount: u32,
    RegHandle: u64,
    Reserved20: u32,
    SourceProcessId: u32,
    DestinationGuid: [u8; 16],
    SourceGuid: [u8; 16],
});

impl_pod_struct!(nk_ntabi::etw::ETW_ENABLE_NOTIFICATION_PACKET {
    Header: nk_ntabi::etw::ETW_NOTIFICATION_HEADER,
    EnableInfo: nk_ntabi::etw::ETW_TRACE_ENABLE_INFO,
    LastEnable: nk_ntabi::etw::ETW_LAST_ENABLE_INFO,
});

impl_pod_struct!(nk_ntabi::etw::WMI_BUFFER_HEADER {
    BufferSize: u32,
    SavedOffset: u32,
    CurrentOffset: u32,
    ReferenceCount: u32,
    TimeStamp: u64,
    SequenceNumber: u64,
    BufferListEntry: u64,
    ProcessorIndex: u16,
    LoggerId: u16,
    State: u32,
    Offset: u32,
    BufferFlag: u16,
    BufferType: u16,
    Reserved38: [u64; 2],
});

impl_pod_struct!(nk_ntabi::etw::ETW_TRACE_EVENT_INPUT {
    Reserved00: [u8; 0x28],
    EventDescriptor: [u8; 16],
    Reserved38: [u8; 8],
    ActivityId: [u8; 16],
    Reserved50: u32,
    UserDataCount: u32,
    UserData: u64,
});

impl_pod_struct!(nk_ntabi::etw::ETW_EVENT_HEADER {
    Size: u16,
    HeaderType: u8,
    MarkerFlags: u8,
    FlagsAndProperty: u32,
    ThreadId: u32,
    ProcessId: u32,
    TimeStamp: u64,
    ProviderId: [u8; 16],
    EventDescriptor: [u8; 16],
    ProcessorTime: u64,
    ActivityId: [u8; 16],
});

impl_pod_struct!(nk_ntabi::mm::MEM_EXTENDED_PARAMETER {
    Type: u64,
    Value: u64,
});

impl_pod_struct!(nk_ntabi::sysinfo::PROCESSOR_RELATIONSHIP_ENTRY {
    Relationship: u32,
    Size: u32,
    Flags: u8,
    EfficiencyClass: u8,
    Reserved: [u8; 20],
    GroupCount: u16,
    GroupMask: nk_ntabi::interrupt::GROUP_AFFINITY,
});

impl_pod_struct!(nk_ntabi::sysinfo::NUMA_NODE_RELATIONSHIP_ENTRY {
    Relationship: u32,
    Size: u32,
    NodeNumber: u32,
    Reserved: [u8; 20],
    GroupMask: nk_ntabi::interrupt::GROUP_AFFINITY,
});

impl_pod_struct!(nk_ntabi::sysinfo::GROUP_RELATIONSHIP_ENTRY {
    Relationship: u32,
    Size: u32,
    MaximumGroupCount: u16,
    ActiveGroupCount: u16,
    Reserved: [u8; 20],
    MaximumProcessorCount: u8,
    ActiveProcessorCount: u8,
    Reserved2: [u8; 38],
    ActiveProcessorMask: usize,
});

impl_pod_struct!(nk_ntabi::sysinfo::GROUP_RELATIONSHIP_HEADER {
    Relationship: u32,
    Size: u32,
    MaximumGroupCount: u16,
    ActiveGroupCount: u16,
    Reserved: [u8; 20],
});

impl_pod_struct!(nk_ntabi::sysinfo::PROCESSOR_GROUP_INFO {
    MaximumProcessorCount: u8,
    ActiveProcessorCount: u8,
    Reserved: [u8; 38],
    ActiveProcessorMask: usize,
});

impl_pod_struct!(nk_ntabi::sysinfo::SYSTEM_THREAD_CID_PRIORITY_INFORMATION {
    ClientId: nk_ntabi::user::CLIENT_ID,
    Priority: i32,
    _pad: u32,
});

impl_pod_struct!(nk_ntabi::alpc::PORT_MESSAGE {
    DataLength: u16,
    TotalLength: u16,
    Type: u16,
    DataInfoOffset: u16,
    ClientId: nk_ntabi::user::CLIENT_ID,
    MessageId: u32,
    _pad: u32,
    ClientViewSizeOrCallbackId: usize,
});

impl_from_bytes_struct!(nk_ntabi::alpc::ALPC_PORT_ATTRIBUTES {
    Flags: u32,
    SecurityQos: nk_ntabi::se::SECURITY_QUALITY_OF_SERVICE,
    MaxMessageLength: usize,
    MemoryBandwidth: usize,
    MaxPoolUsage: usize,
    MaxSectionSize: usize,
    MaxViewSize: usize,
    MaxTotalSectionSize: usize,
    DupObjectTypes: u32,
    Reserved: u32,
});

impl_pod_struct!(nk_ntabi::alpc::ALPC_MESSAGE_ATTRIBUTES {
    AllocatedAttributes: u32,
    ValidAttributes: u32,
});

impl_pod_struct!(nk_ntabi::alpc::ALPC_DATA_VIEW_ATTR {
    Flags: u32,
    _pad: u32,
    SectionHandle: nk_ntabi::ob::Handle,
    ViewBase: nk_ntabi::UserVa,
    ViewSize: usize,
});

impl_pod_struct!(nk_ntabi::alpc::ALPC_SECURITY_ATTR {
    Flags: u32,
    _pad: u32,
    QoS: nk_ntabi::UserVa,
    ContextHandle: usize,
});

impl_pod_struct!(nk_ntabi::alpc::ALPC_CONTEXT_ATTR {
    PortContext: nk_ntabi::UserVa,
    MessageContext: nk_ntabi::UserVa,
    Sequence: u32,
    MessageId: u32,
    CallbackId: u32,
    _pad: u32,
});

impl_pod_struct!(nk_ntabi::alpc::ALPC_HANDLE_ATTR {
    Flags: u32,
    _pad: u32,
    Handle: nk_ntabi::ob::Handle,
    ObjectType: u32,
    DesiredAccess: u32,
});

impl_pod_struct!(nk_ntabi::alpc::ALPC_TOKEN_ATTR {
    TokenId: i64,
    AuthenticationId: i64,
    ModifiedId: i64,
});

impl_pod_struct!(nk_ntabi::alpc::ALPC_HANDLE_ATTR32 {
    Flags: u32,
    Handle: u32,
    ObjectType: u32,
    DesiredAccess: u32,
});

impl_pod_struct!(nk_ntabi::alpc::ALPC_MESSAGE_HANDLE_INFO {
    Index: u32,
    Flags: u32,
    Handle: u32,
    ObjectType: u32,
    GrantedAccess: u32,
});

impl_from_bytes_struct!(nk_ntabi::alpc::ALPC_PORT_ASSOCIATE_COMPLETION_PORT {
    CompletionKey: *mut c_void,
    CompletionPort: *mut c_void,
});

impl_from_bytes_struct!(nk_ntabi::alpc::ALPC_REGISTER_CALLBACK {
    CallbackObject: *mut c_void,
    CallbackContext: *mut c_void,
});

impl_pod_struct!(nk_ntabi::alpc::ALPC_BASIC_INFORMATION {
    Flags: u32,
    SequenceNo: u32,
    PortContext: nk_ntabi::UserVa,
});

impl_pod_struct!(nk_ntabi::alpc::ALPC_COMPLETION_LIST_HEADER {
    StartMagic: u64,
    TotalSize: u32,
    ListOffset: u32,
    ListSize: u32,
    BitmapOffset: u32,
    BitmapSize: u32,
    DataOffset: u32,
    DataSize: u32,
    AttributeFlags: u32,
    AttributeSize: u32,
    _pad0: [u8; 20],
    State: u64,
    LastMessageId: u32,
    LastCallbackId: u32,
    _pad1: [u8; 48],
    PostCount: u32,
    _pad2: [u8; 60],
    ReturnCount: u32,
    _pad3: [u8; 60],
    LogSequenceNumber: u32,
    _pad4: [u8; 60],
    UserLock: u64,
    EndMagic: u64,
    _pad5: [u8; 48],
});

impl_pod_struct!(nk_ntabi::alpc::ALPC_SERVER_SESSION_INFO {
    SessionId: u32,
    ProcessId: u32,
});

impl_pod_struct!(nk_ntabi::alpc::ALPC_PORT_COMPLETION_LIST_INFORMATION {
    Buffer: nk_ntabi::UserVa,
    Size: u32,
    ConcurrencyCount: u32,
    AttributeFlags: u32,
    _pad: u32,
});

impl_pod_struct!(nk_ntabi::alpc::PORT_VIEW {
    Length: u32,
    _pad: u32,
    SectionHandle: nk_ntabi::ob::Handle,
    SectionOffset: u32,
    _pad2: u32,
    ViewSize: usize,
    ViewBase: nk_ntabi::UserVa,
    ViewRemoteBase: nk_ntabi::UserVa,
});

impl_pod_struct!(nk_ntabi::alpc::REMOTE_PORT_VIEW {
    Length: u32,
    _pad: u32,
    ViewSize: usize,
    ViewBase: nk_ntabi::UserVa,
});

impl_pod_struct!(nk_ntabi::io::UNICODE_STRING64 {
    Length: u16,
    MaximumLength: u16,
    _pad0: u32,
    Buffer: u64,
});

impl_pod_struct!(nk_ntabi::user::PROCESS_BASIC_INFORMATION {
    ExitStatus: nk_ntabi::status::NTSTATUS,
    _pad0: u32,
    PebBaseAddress: nk_ntabi::UserVa,
    AffinityMask: usize,
    BasePriority: i32,
    _pad1: u32,
    UniqueProcessId: usize,
    InheritedFromUniqueProcessId: usize,
});

impl_pod_struct!(nk_ntabi::user::THREAD_BASIC_INFORMATION {
    ExitStatus: nk_ntabi::status::NTSTATUS,
    _pad0: u32,
    TebBaseAddress: nk_ntabi::UserVa,
    ClientId: nk_ntabi::user::CLIENT_ID,
    AffinityMask: usize,
    Priority: i32,
    BasePriority: i32,
});

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_from_and_as_bytes_round_trip() {
        let luid = nk_ntabi::se::LUID {
            LowPart: 0x1234_5678,
            HighPart: -7,
        };
        let bytes = luid.as_bytes();
        assert_eq!(bytes.len(), core::mem::size_of::<nk_ntabi::se::LUID>());
        let decoded = nk_ntabi::se::LUID::read_from(bytes).expect("exact slice decodes");
        assert_eq!(decoded.LowPart, 0x1234_5678);
        assert_eq!(decoded.HighPart, -7);
        assert!(nk_ntabi::se::LUID::read_from(&bytes[..bytes.len() - 1]).is_none());
        let mut longer = [0u8; 16];
        longer[1..1 + bytes.len()].copy_from_slice(bytes);
        assert!(nk_ntabi::se::LUID::read_from(&longer).is_none());
        let unaligned =
            nk_ntabi::se::LUID::read_from_prefix(&longer[1..]).expect("unaligned prefix decodes");
        assert_eq!(unaligned.LowPart, 0x1234_5678);
        assert_eq!(unaligned.HighPart, -7);
    }

    #[test]
    fn read_from_prefix_short_returns_none() {
        assert!(u64::read_from_prefix(&[1, 2, 3, 4, 5, 6, 7]).is_none());
        assert_eq!(
            u32::read_from_prefix(&[0x78, 0x56, 0x34, 0x12, 0x99]),
            Some(0x1234_5678)
        );
    }

    #[test]
    fn byte_source_and_sink_slice_and_defaults() {
        struct MinimalSource<'a>(&'a [u8]);
        impl ByteSource for MinimalSource<'_> {
            fn len(&self) -> usize {
                self.0.len()
            }
            fn get_u8(&self, offset: usize) -> Option<u8> {
                self.0.get(offset).copied()
            }
        }
        struct MinimalSink<'a>(&'a mut [u8]);
        impl ByteSink for MinimalSink<'_> {
            fn cap(&self) -> usize {
                self.0.len()
            }
            fn put_at(&mut self, offset: usize, src: &[u8]) -> bool {
                self.0.put_at(offset, src)
            }
        }

        let mut buf = [0u8; 16];
        {
            let mut sink = MinimalSink(&mut buf);
            assert_eq!(sink.cap(), 16);
            assert!(sink.put_u8(0, 0xAA));
            assert!(sink.put_u16_le(1, 0x1234));
            assert!(sink.put_u32_le(3, 0xDEAD_BEEF));
            assert!(sink.put_u64_le(7, 0x0102_0304_0506_0708));
            assert!(sink.fill_at(15, 1, 0x55));
            assert!(!sink.fill_at(15, 2, 0xFF));
            assert!(!sink.fill_at(usize::MAX, 1, 0xFF));
            assert!(!sink.put_at(16, &[1]));
            assert!(!sink.put_at(usize::MAX, &[1]));
        }

        let slice_src: &[u8] = &buf;
        let min_src = MinimalSource(&buf);
        for check in [
            slice_src.get_u16_le(1) == Some(0x1234),
            min_src.get_u16_le(1) == Some(0x1234),
            slice_src.get_u32_le(3) == Some(0xDEAD_BEEF),
            min_src.get_u32_le(3) == Some(0xDEAD_BEEF),
            slice_src.get_u64_le(7) == Some(0x0102_0304_0506_0708),
            min_src.get_u64_le(7) == Some(0x0102_0304_0506_0708),
            slice_src.eq_at(1, &[0x34, 0x12]),
            min_src.eq_at(1, &[0x34, 0x12]),
            !min_src.eq_at(15, &[0x55, 0x00]),
            !min_src.eq_at(usize::MAX, &[0x55]),
            slice_src.read_pod::<u32>(3) == Some(0xDEAD_BEEF),
            min_src.read_pod::<u32>(3) == Some(0xDEAD_BEEF),
            min_src.read_pod::<u32>(14).is_none(),
            min_src.read_pod::<u32>(usize::MAX).is_none(),
        ] {
            assert!(check);
        }

        let mut out = [0u8; 4];
        assert!(min_src.copy_at(3, &mut out));
        assert_eq!(out, 0xDEAD_BEEFu32.to_le_bytes());
        assert!(!min_src.copy_at(14, &mut out));
        assert!(!min_src.copy_at(usize::MAX, &mut out));

        let luid = nk_ntabi::se::LUID {
            LowPart: 7,
            HighPart: -3,
        };
        assert!(buf.as_mut_slice().write_pod(0, &luid));
        let got = buf
            .as_slice()
            .read_pod::<nk_ntabi::se::LUID>(0)
            .expect("aligned LUID decodes");
        assert_eq!((got.LowPart, got.HighPart), (7, -3));
        assert!(!buf.as_mut_slice().write_pod(12, &luid));

        let mut pair = [0x0102u16, 0x0304u16];
        assert_eq!(as_bytes_slice(&pair), &[0x02, 0x01, 0x04, 0x03]);
        assert!(as_bytes_slice::<u32>(&[]).is_empty());
        as_bytes_slice_mut(&mut pair)[0] = 0xAA;
        assert_eq!(pair[0], 0x01AA);
        assert!(as_bytes_slice_mut::<u32>(&mut []).is_empty());

        let z: nk_ntabi::se::LUID = zeroed();
        assert_eq!((z.LowPart, z.HighPart), (0, 0));
    }

    #[test]
    fn byte_source_and_sink_all_blanket_impls_and_error_paths() {
        // Test `[u8; N]`, `&T`, `&mut T`, `[u8]` impls for ByteSource and ByteSink.
        let mut arr = [0u8; 8];
        assert_eq!(arr.cap(), 8);
        assert!(arr.put_at(0, &[1, 2, 3, 4]));
        assert!(arr.fill_at(4, 4, 0xAB));
        assert!(!arr.put_at(6, &[1, 2, 3]));
        assert!(!arr.put_at(usize::MAX, &[1]));
        assert!(!arr.fill_at(6, 4, 0xFF));
        assert!(!arr.fill_at(usize::MAX, 1, 0xFF));

        // `&mut T` ByteSink forwarding.
        fn write_via_mut_ref<S: ByteSink>(mut s: S) {
            assert_eq!(s.cap(), 8);
            assert!(s.put_at(0, &[0x10, 0x20]));
            assert!(s.fill_at(2, 2, 0x30));
        }
        write_via_mut_ref(&mut arr);
        assert_eq!(arr, [0x10, 0x20, 0x30, 0x30, 0xAB, 0xAB, 0xAB, 0xAB]);

        // `[u8]` ByteSink overflow & bounds checks.
        let slice_mut: &mut [u8] = &mut arr;
        assert_eq!(slice_mut.cap(), 8);
        assert!(!slice_mut.put_at(usize::MAX, &[1]));
        assert!(!slice_mut.put_at(8, &[1]));
        assert!(!slice_mut.fill_at(usize::MAX, 1, 0));
        assert!(!slice_mut.fill_at(7, 2, 0));
        assert!(slice_mut.fill_at(6, 2, 0xCD));

        // `[u8; N]` ByteSource.
        assert_eq!(arr.len(), 8);
        assert!(!arr.is_empty());
        let empty: &[u8] = &[];
        assert!(ByteSource::is_empty(empty));
        assert_eq!(arr.get_u8(0), Some(0x10));
        assert_eq!(arr.get_u8(8), None);
        let mut tmp = [0u8; 2];
        assert!(arr.copy_at(0, &mut tmp));
        assert_eq!(tmp, [0x10, 0x20]);
        assert!(!arr.copy_at(usize::MAX, &mut tmp));
        assert!(!arr.copy_at(7, &mut tmp));
        assert!(arr.eq_at(6, &[0xCD, 0xCD]));
        assert!(!arr.eq_at(6, &[0xCD, 0x00]));
        assert!(!arr.eq_at(usize::MAX, &[0xCD]));

        // `&T` and `&mut T` ByteSource forwarding.
        fn read_via_ref<S: ByteSource>(s: S) {
            assert_eq!(s.len(), 8);
            assert_eq!(s.get_u8(1), Some(0x20));
            let mut dst = [0u8; 2];
            assert!(s.copy_at(2, &mut dst));
            assert_eq!(dst, [0x30, 0x30]);
            assert!(s.eq_at(4, &[0xAB, 0xAB]));
        }
        let arr_ref: &[u8; 8] = &arr;
        read_via_ref::<&[u8; 8]>(arr_ref);
        let arr_mut: &mut [u8; 8] = &mut arr;
        read_via_ref::<&mut [u8; 8]>(arr_mut);

        // Failing ByteSource / ByteSink (simulating mid-transfer failure).
        struct FlakySource;
        impl ByteSource for FlakySource {
            fn len(&self) -> usize {
                8
            }
            fn get_u8(&self, offset: usize) -> Option<u8> {
                (offset == 0).then_some(0x42)
            }
        }
        let flaky = FlakySource;
        let mut out = [0u8; 4];
        assert!(!flaky.copy_at(0, &mut out));
        assert!(flaky.read_pod::<u32>(0).is_none());
        assert!(!flaky.eq_at(0, &[0x42, 0x00]));
        assert!(!flaky.eq_at(0, &[0x99]));

        struct FlakySink;
        impl ByteSink for FlakySink {
            fn cap(&self) -> usize {
                8
            }
            fn put_at(&mut self, _offset: usize, _src: &[u8]) -> bool {
                false
            }
        }
        let mut fsink = FlakySink;
        assert!(!fsink.fill_at(0, 4, 0xAA));

        // Verify macro proof helpers directly.
        assert_from_bytes::<u32>();
        assert_pod::<u32>();
        let mut x = 0u32;
        assert_same::<u32, u32>(&raw mut x);
    }
}
