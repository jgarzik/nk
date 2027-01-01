//! Typed offset tokens for opaque Windows kernel prefixes (`EPROCESS`, `ETHREAD`).
//!
//! Private Windows kernel structures carry hundreds of undocumented fields
//! alongside the subset NK maintains. Rather than maintaining sparse `#[repr(C)]`
//! padding arrays or bare `usize` offsets where each call site invents its own
//! pointer cast, a [`Field<S, T>`] token binds one byte offset to one exact
//! Rust representation `T` (plain scalar/pointer/struct or `Atomic*`).
//!
//! `Field::at` checks bounds and natural alignment at compile time, and
//! `lib/ntabi/pdb.rs` verifies both offset and member byte size against
//! Windows 10 19041/19045 public PDB symbols.

use core::marker::PhantomData;

/// Marker trait for an opaque Windows kernel prefix structure whose layout is
/// verified against Windows 10 19041/19045 public PDB symbols (`lib/ntabi/pdb.rs`).
pub trait Prefix {
    /// Total byte size of the Windows prefix structure.
    const SIZE: usize;
}

/// Typed byte-offset token naming one field of type `T` inside prefix `S`.
#[derive(Debug)]
pub struct Field<S, T> {
    offset: usize,
    _marker: PhantomData<fn(&S) -> T>,
}

impl<S, T> Copy for Field<S, T> {}

impl<S, T> Clone for Field<S, T> {
    #[inline(always)]
    fn clone(&self) -> Self {
        *self
    }
}

impl<S: Prefix, T> Field<S, T> {
    /// Construct a field token at byte `offset` within `S`.
    ///
    /// Compile-time assertions verify that the field lies inside `S::SIZE` and
    /// that `offset` is naturally aligned for `T` (assuming a 16-byte-aligned
    /// object body).
    pub const fn at(offset: usize) -> Self {
        assert!(offset <= S::SIZE);
        assert!(size_of::<T>() <= S::SIZE - offset);
        assert!(align_of::<T>() <= 16);
        assert!(offset.is_multiple_of(align_of::<T>()));
        Self {
            offset,
            _marker: PhantomData,
        }
    }

    /// Byte offset of this field from the start of `S`.
    #[inline(always)]
    pub const fn offset(self) -> usize {
        self.offset
    }

    /// Byte size of the field's Rust representation `T`.
    #[inline(always)]
    pub const fn size(self) -> usize {
        size_of::<T>()
    }

    /// Project a raw pointer to the start of an `S` prefix to this field.
    ///
    /// Uses `wrapping_add` to preserve pointer provenance without requiring
    /// `unsafe`; callers are still responsible for pointer validity when
    /// dereferencing the returned pointer.
    #[inline(always)]
    pub const fn ptr(self, base: *const u8) -> *const T {
        base.wrapping_add(self.offset).cast::<T>()
    }

    /// Project a raw mutable pointer to the start of an `S` prefix to this
    /// field.
    #[inline(always)]
    pub const fn ptr_mut(self, base: *mut u8) -> *mut T {
        base.wrapping_add(self.offset).cast::<T>()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::AtomicU32;

    enum Dummy {}
    impl Prefix for Dummy {
        const SIZE: usize = 32;
    }

    #[test]
    fn field_tokens_preserve_offset_size_and_projection() {
        fn clone_val<T: Clone>(v: &T) -> T {
            v.clone()
        }
        let a: Field<Dummy, u64> = Field::at(std::hint::black_box(8));
        let a_copy = clone_val(&a);
        let b: Field<Dummy, AtomicU32> = Field::at(std::hint::black_box(16));
        assert_eq!(a_copy.offset(), 8);
        assert_eq!(a.size(), 8);
        assert_eq!(b.offset(), 16);
        assert_eq!(b.size(), 4);

        let mut buf = [0u8; 32];
        let base = buf.as_mut_ptr();
        assert_eq!(a.ptr(base).addr(), base.addr() + 8);
        assert_eq!(b.ptr_mut(base).addr(), base.addr() + 16);
    }
}
