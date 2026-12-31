//! `boot/logic/` as a crate, for its host unit tests (see `mod.rs`).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

#[path = "mod.rs"]
pub mod logic;
