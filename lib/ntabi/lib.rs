//! Everything a Windows driver can see of the kernel's data: structure
//! layouts, status codes, constants.
//!
//! These are the Windows 10 (NT 10.0.19041 line) definitions for x86-64
//! and arm64, taken from Microsoft's public WDK headers and documentation.
//! Each structure carries size and offset checks. Structures here are
//! exactly as large as Windows makes them: the kernel keeps its own
//! bookkeeping elsewhere, never in extra trailing fields.
//!
//! Drivers write to these objects at will, so the kernel reaches them
//! through raw pointers, never through Rust references.
//!
//! Names keep their Windows spelling so they can be searched for in
//! Microsoft's documentation.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![allow(non_snake_case, non_camel_case_types, clippy::upper_case_acronyms)]

pub mod alpc;
pub mod cc;
pub mod clfs;
pub mod cm;
pub mod disk;
pub mod dma;
pub mod driver_fn;
pub mod em;
pub use driver_fn::{DriverFn, DriverSig, Reg, Ret};
pub mod etw;
pub mod ex;
pub mod field;
pub use field::{Field, Prefix};
pub mod fsrtl;
pub mod hal;
pub mod harderror;
pub mod interrupt;
pub mod io;
pub mod ke;
pub mod mm;
pub mod ob;
pub mod pcr;
pub mod pnp;
pub mod po;
pub mod process;
pub mod resource;
pub mod rtl;
pub mod se;
pub mod seh;
pub mod silo;
pub mod status;
pub mod sysinfo;
pub mod thread;
pub mod user;
pub use user::UserVa;
pub mod whea;

/// Construct a non-dereferenceable NT ABI sentinel pointer (such as
/// `STATUS_TIMEOUT` from `KeRemoveQueue`, `KAPC_STATE_NOT_ATTACHED`,
/// `NOT_FROM_POOL`, or `RtlGetNonVolatileToken`).
///
/// The returned pointer carries no provenance and must never be dereferenced.
#[inline]
pub const fn sentinel_ptr<T>(value: usize) -> *mut T {
    core::ptr::without_provenance_mut(value)
}

#[cfg(test)]
mod tests {
    use super::sentinel_ptr;

    #[test]
    fn sentinel_ptr_preserves_address_without_provenance() {
        assert!(sentinel_ptr::<u8>(0).is_null());
        assert_eq!(sentinel_ptr::<u32>(0x102).addr(), 0x102);
        assert_eq!(sentinel_ptr::<()>(usize::MAX).addr(), usize::MAX);
    }
}

#[cfg(test)]
mod pdb;
#[cfg(test)]
mod probe;
