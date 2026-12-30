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

    extern "system" fn sample_sys_cb(_a: u64) -> i32 {
        1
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
        assert_eq!(null_fn, DriverFn::new(None));
        assert_eq!(null_fn, DriverFn::from(None));
        assert_eq!(std::format!("{null_fn:?}"), "DriverFn(null)");

        let cb = DriverFn::some(sample_cb as SampleSig);
        assert!(cb.is_some());
        assert!(!cb.is_none());
        let expected_addr = (sample_cb as *const ()).addr();
        assert_eq!(cb.addr(), Some(expected_addr));
        assert_eq!(cb, DriverFn::new(Some(sample_cb as SampleSig)));
        assert_eq!(cb, DriverFn::from(Some(sample_cb as SampleSig)));
        assert_eq!(cb, DriverFn::from(sample_cb as SampleSig));
        assert_ne!(cb, null_fn);
        assert_eq!(
            std::format!("{cb:?}"),
            std::format!("DriverFn({expected_addr:#x})")
        );

        // Exercise all four ABI DriverSig impls (safe/unsafe x C/system).
        let safe_c: extern "C" fn(usize, u32) -> i32 = sample_cb;
        let safe_sys: extern "system" fn(u64) -> i32 = sample_sys_cb;
        let unsafe_sys: unsafe extern "system" fn(u64) -> i32 = sample_sys_cb;
        assert_eq!(DriverFn::some(safe_c).addr(), Some(expected_addr));
        assert_eq!(
            DriverFn::some(safe_sys).addr(),
            Some((sample_sys_cb as *const ()).addr())
        );
        assert_eq!(
            DriverFn::some(unsafe_sys).addr(),
            Some((sample_sys_cb as *const ()).addr())
        );
        assert_eq!(sample_cb(0, 0), 0);
        assert_eq!(sample_sys_cb(0), 1);
    }

    #[test]
    fn reg_and_ret_round_trip_all_types() {
        <() as Ret>::from_reg(0xDEAD);

        assert_eq!(u8::from_reg(0xABu8.to_reg()), 0xAB);
        assert_eq!(u16::from_reg(0x1234u16.to_reg()), 0x1234);
        assert_eq!(u32::from_reg(0x89AB_CDEFu32.to_reg()), 0x89AB_CDEF);
        assert_eq!(
            u64::from_reg(0x0102_0304_0506_0708u64.to_reg()),
            0x0102_0304_0506_0708
        );
        assert_eq!(usize::from_reg(0xCAFE_BABEusize.to_reg()), 0xCAFE_BABE);

        assert_eq!(i8::from_reg((-5i8).to_reg()), -5);
        assert_eq!(i16::from_reg((-1234i16).to_reg()), -1234);
        assert_eq!(i32::from_reg((-98765i32).to_reg()), -98765);
        assert_eq!(
            i64::from_reg((-0x1234_5678_9ABCi64).to_reg()),
            -0x1234_5678_9ABC
        );
        assert_eq!(isize::from_reg((-42isize).to_reg()), -42);

        let mut x = 7u32;
        let mp: *mut u32 = &raw mut x;
        let cp: *const u32 = &raw const x;
        assert_eq!(<*mut u32>::from_reg(mp.to_reg()), mp);
        assert_eq!(<*const u32>::from_reg(cp.to_reg()), cp);
    }
}
