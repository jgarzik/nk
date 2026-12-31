//! The loader's logic that needs no firmware and no hardware.
//!
//! Compiled twice, as `lib/` is (`lib/mod.rs`): into the loader as a private
//! module, so the compiler reports what it does not use, and as the crate
//! `nk-boot-logic`, which runs the unit tests on the host.

#![allow(
    unreachable_pub,
    reason = "public in nk-boot-logic, private in the loader, from the same source"
)]
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "denied in the code that touches firmware only"
)]

pub mod entropy;
pub mod firmware;
pub mod sha512;
pub mod wim;
