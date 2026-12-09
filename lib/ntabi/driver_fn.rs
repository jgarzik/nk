//! Non-callable wrapper for driver-supplied C-ABI function pointers.
//!
//! Storing driver callbacks in [`DriverFn<F>`] instead of bare `Option<F>`
//! prevents kernel code from invoking a driver routine directly: calling it
//! requires routing through `ke::seh`, which establishes the SEH guard frame
//! and hardware SMAP/PAN discipline at the driver boundary.

use core::fmt;

mod sealed {
    pub trait Sealed {}
}

/// Register-sized argument value marshaled across the C ABI to a driver callback.
pub trait Reg: sealed::Sealed + Copy {
    fn to_reg(self) -> usize;
}

/// Register-sized return value unmarshaled from a driver callback.
pub trait Ret: sealed::Sealed + Copy {
    fn from_reg(raw: usize) -> Self;
}

impl sealed::Sealed for () {}
impl Ret for () {
    #[inline(always)]
    fn from_reg(_raw: usize) {}
}

macro_rules! impl_reg_ret_unsigned {
    ($($T:ty),*) => {
        $(
            impl sealed::Sealed for $T {}
            impl Reg for $T {
                #[inline(always)]
                fn to_reg(self) -> usize {
                    self as usize
                }
            }
            impl Ret for $T {
                #[inline(always)]
                fn from_reg(raw: usize) -> Self {
                    raw as $T
                }
            }
        )*
    };
}

macro_rules! impl_reg_ret_signed {
    ($($T:ty),*) => {
        $(
            impl sealed::Sealed for $T {}
            impl Reg for $T {
                #[inline(always)]
                fn to_reg(self) -> usize {
                    (self as isize) as usize
                }
            }
            impl Ret for $T {
                #[inline(always)]
                fn from_reg(raw: usize) -> Self {
                    raw as $T
                }
            }
        )*
    };
}

impl_reg_ret_unsigned!(u8, u16, u32, u64, usize);
impl_reg_ret_signed!(i8, i16, i32, i64, isize);

impl<T> sealed::Sealed for *mut T {}
impl<T> Reg for *mut T {
    #[inline(always)]
    fn to_reg(self) -> usize {
        self.expose_provenance()
    }
}
impl<T> Ret for *mut T {
    #[inline(always)]
    fn from_reg(raw: usize) -> Self {
        core::ptr::with_exposed_provenance_mut(raw)
    }
}

impl<T> sealed::Sealed for *const T {}
impl<T> Reg for *const T {
    #[inline(always)]
    fn to_reg(self) -> usize {
        self.expose_provenance()
    }
}
impl<T> Ret for *const T {
    #[inline(always)]
    fn from_reg(raw: usize) -> Self {
        core::ptr::with_exposed_provenance(raw)
    }
}

/// Sealed trait implemented exclusively for C/system-ABI function pointers
/// (`extern "C" fn`, `unsafe extern "C" fn`, `extern "system" fn`, and
/// `unsafe extern "system" fn`, arities 0..=12) whose parameter and return
/// types are register-marshalable ([`Reg`] / [`Ret`]), so uncallable
/// [`DriverFn`] signatures cannot be constructed.
pub trait DriverSig: sealed::Sealed + Copy {
    /// Convert this non-null function pointer into its raw code address.
    fn into_addr(self) -> usize;
}

macro_rules! impl_driver_sig {
    ($($A:ident),*) => {
        impl<R: Ret, $($A: Reg),*> sealed::Sealed for extern "C" fn($($A),*) -> R {}
        impl<R: Ret, $($A: Reg),*> DriverSig for extern "C" fn($($A),*) -> R {
            #[inline(always)]
            fn into_addr(self) -> usize {
                (self as *const ()).addr()
            }
        }
        impl<R: Ret, $($A: Reg),*> sealed::Sealed for unsafe extern "C" fn($($A),*) -> R {}
        impl<R: Ret, $($A: Reg),*> DriverSig for unsafe extern "C" fn($($A),*) -> R {
            #[inline(always)]
            fn into_addr(self) -> usize {
                (self as *const ()).addr()
            }
        }
        impl<R: Ret, $($A: Reg),*> sealed::Sealed for extern "system" fn($($A),*) -> R {}
        impl<R: Ret, $($A: Reg),*> DriverSig for extern "system" fn($($A),*) -> R {
            #[inline(always)]
            fn into_addr(self) -> usize {
                (self as *const ()).addr()
            }
        }
        impl<R: Ret, $($A: Reg),*> sealed::Sealed for unsafe extern "system" fn($($A),*) -> R {}
        impl<R: Ret, $($A: Reg),*> DriverSig for unsafe extern "system" fn($($A),*) -> R {
            #[inline(always)]
            fn into_addr(self) -> usize {
                (self as *const ()).addr()
            }
        }
    };
}

impl_driver_sig!();
impl_driver_sig!(A0);
impl_driver_sig!(A0, A1);
impl_driver_sig!(A0, A1, A2);
impl_driver_sig!(A0, A1, A2, A3);
impl_driver_sig!(A0, A1, A2, A3, A4);
impl_driver_sig!(A0, A1, A2, A3, A4, A5);
impl_driver_sig!(A0, A1, A2, A3, A4, A5, A6);
impl_driver_sig!(A0, A1, A2, A3, A4, A5, A6, A7);
impl_driver_sig!(A0, A1, A2, A3, A4, A5, A6, A7, A8);
impl_driver_sig!(A0, A1, A2, A3, A4, A5, A6, A7, A8, A9);
impl_driver_sig!(A0, A1, A2, A3, A4, A5, A6, A7, A8, A9, A10);
impl_driver_sig!(A0, A1, A2, A3, A4, A5, A6, A7, A8, A9, A10, A11);

/// Opaque, non-callable wrapper around an optional driver-supplied C-ABI
/// function pointer (`F`).
///
/// ABI-identical (`#[repr(transparent)]`) to `Option<F>` (a nullable C function
/// pointer in WDK structs). Because the inner `Option<F>` is private and no
/// call operator or getter exposes `F`, invoking a driver callback directly
/// does not compile — callers must go through `ke::seh`.
#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct DriverFn<F: DriverSig>(Option<F>);

impl<F: DriverSig> DriverFn<F> {
    /// Null (absent) driver callback pointer.
    pub const NULL: Self = Self(None);

    /// Wrap an optional driver function pointer.
    #[inline(always)]
    pub const fn new(f: Option<F>) -> Self {
        Self(f)
    }

    /// Wrap a non-null driver function pointer.
    #[inline(always)]
    pub const fn some(f: F) -> Self {
        Self(Some(f))
    }

    /// Whether this slot holds a non-null callback pointer.
    #[inline(always)]
    pub const fn is_some(self) -> bool {
        self.0.is_some()
    }

    /// Whether this slot is null.
    #[inline(always)]
    pub const fn is_none(self) -> bool {
        self.0.is_none()
    }

    /// Extract the raw function address, or `None` if null.
    #[inline(always)]
    pub fn addr(self) -> Option<usize> {
        self.0.map(DriverSig::into_addr)
    }
}

impl<F: DriverSig> Default for DriverFn<F> {
    #[inline(always)]
    fn default() -> Self {
        Self::NULL
    }
}

impl<F: DriverSig> From<Option<F>> for DriverFn<F> {
    #[inline(always)]
    fn from(f: Option<F>) -> Self {
        Self(f)
    }
}

impl<F: DriverSig> From<F> for DriverFn<F> {
    #[inline(always)]
    fn from(f: F) -> Self {
        Self(Some(f))
    }
}

impl<F: DriverSig> PartialEq for DriverFn<F> {
    #[inline(always)]
    fn eq(&self, other: &Self) -> bool {
        self.addr() == other.addr()
    }
}

impl<F: DriverSig> Eq for DriverFn<F> {}

impl<F: DriverSig> fmt::Debug for DriverFn<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.addr() {
            Some(addr) => write!(f, "DriverFn({addr:#x})"),
            None => f.write_str("DriverFn(null)"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, size_of};

    extern "C" fn sample_cb(_a: usize, _b: u32) -> i32 {
        0
    }

    type SampleSig = unsafe extern "C" fn(usize, u32) -> i32;

    #[test]
    fn abi_layout_matches_option_fn_ptr() {
        assert_eq!(
            size_of::<DriverFn<SampleSig>>(),
            size_of::<Option<SampleSig>>()
        );
        assert_eq!(
            align_of::<DriverFn<SampleSig>>(),
            align_of::<Option<SampleSig>>()
        );
        assert_eq!(size_of::<DriverFn<SampleSig>>(), size_of::<usize>());
    }

    #[test]
    fn null_and_some_behave_as_expected() {
        let null_fn: DriverFn<SampleSig> = DriverFn::NULL;
        assert!(null_fn.is_none());
        assert!(!null_fn.is_some());
        assert_eq!(null_fn.addr(), None);
        assert_eq!(null_fn, DriverFn::default());

        let cb = DriverFn::some(sample_cb as SampleSig);
        assert!(cb.is_some());
        assert!(!cb.is_none());
        assert_eq!(cb.addr(), Some((sample_cb as *const ()).addr()));
        assert_eq!(cb, DriverFn::from(sample_cb as SampleSig));
        assert_ne!(cb, null_fn);
    }
}
