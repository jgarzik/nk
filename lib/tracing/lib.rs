//! Pure bookkeeping and validation for kernel ETW trace providers, WMI device
//! registrations, provider traits, logger queries, and activity IDs
//! (`doc/design/tracing.md`).
//!
//! [`provider`] is the lock-free table of registered kernel providers.
//! [`traits`] validates provider traits blobs. [`logger`] answers kernel
//! `WmiQueryTraceInformation` queries. [`wmi`] tracks WMI data-provider devices
//! and validates registration replies. [`activity`] constructs activity IDs.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod activity;
pub mod logger;
pub mod provider;
pub mod traits;
pub mod wmi;
