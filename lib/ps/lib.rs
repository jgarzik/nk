//! The process structure's rules as pure functions, so the host can
//! test them: what the kernel decides from numbers alone, before it
//! touches a thread or a process.
//!
//! [`info`] is the thread information classes of
//! `ZwSetInformationThread` and what a base priority does to a thread.
//! [`silo`] is the slots drivers keep their silo contexts under.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod info;
pub mod params;
pub mod silo;
pub mod tls;
