//! Memory-management logic that needs no hardware: page-table
//! construction, frame, pool and address-space allocator arithmetic, the
//! page-frame-number database, and what Windows' page protections ask of
//! a mapping.
//!
//! Memory is reached through traits, so the same code runs in the loader,
//! in the kernel and in host unit tests against fake memory. Every module
//! except `heap` is safe Rust; `heap::Arena` accesses block headers and guard
//! bytes through raw pointers so live allocations never alias a Rust slice
//! over the whole arena (`doc/BOUNDARIES.md`).

#![cfg_attr(not(test), no_std)]
#![deny(unsafe_code)]

extern crate alloc;

pub mod addr;
pub mod frames;
#[allow(unsafe_code)]
pub mod heap;
pub mod image;
pub mod pagefile;
pub mod pfn;
pub mod pooltab;
pub mod probe;
pub mod protect;
pub mod pt;
pub mod pte;
pub mod reloc;
pub mod section;
pub mod space;
pub mod vad;

pub use addr::{DecodedPte, Pa, PageCount, Pfn, ProtoPte, Pte};
pub const PAGE_SIZE: u64 = 4096;
