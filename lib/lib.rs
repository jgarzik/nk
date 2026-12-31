//! `lib/` as a crate: for its host unit tests, the loader and the tools. The
//! kernel does not link it, but includes the same source (see `mod.rs`).

#![cfg_attr(not(test), no_std)]

extern crate alloc;

#[path = "mod.rs"]
pub mod lib;

pub use lib::*;
