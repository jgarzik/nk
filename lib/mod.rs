//! NK's logic that needs no hardware and no kernel: rules, parsers and state
//! machines, each named for the kernel subsystem it serves.
//!
//! The source is compiled twice. `kernel/main.rs` includes it as a private
//! module, so the compiler reports what the kernel does not use. The crate
//! `nk-lib` ([`lib.rs`](lib.rs)) includes it as a public one, which runs the
//! unit tests on the host and serves the loader and the tools. Both name an
//! item `crate::lib::<subsystem>::...`. Nothing here can name the kernel: the
//! host build would not compile.

#![allow(
    unreachable_pub,
    reason = "public in nk-lib, private in the kernel, from the same source"
)]
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "denied in the kernel's own code only"
)]
#![allow(
    clippy::len_without_is_empty,
    reason = "an `is_empty` the kernel does not call would be dead code"
)]
#![allow(dead_code)]

pub mod acpi;
pub mod alpc;
pub mod apiset;
pub mod bootinfo;
pub mod cache;
pub mod disk;
pub mod executive;
pub mod fsrtl;
pub mod hal;
pub mod hwerror;
pub mod io;
pub mod kcore;
pub mod memory;
pub mod nls;
pub mod object;
#[cfg(any(test, feature = "selftest"))]
pub mod oracle;
pub mod pe;
pub mod pnp;
pub mod power;
pub mod process;
pub mod registry;
pub mod rtl;
pub mod security;
#[cfg(any(test, feature = "selftest"))]
pub mod selftest;
pub mod tracing;
pub mod transaction;
pub mod unwind;
