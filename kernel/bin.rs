//! Thin `nkkrnl` binary shell linking `nkkernel` (which exports `nk_entry`).
//!
//! Splitting the kernel into the `nkkernel` library crate and this `panic=abort`
//! binary shell lets `make unwind-audit` compile `nkkernel` with
//! `-C panic=unwind` while keeping every shipping and booted build purely
//! `panic=abort`.
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate nkkernel as _;
