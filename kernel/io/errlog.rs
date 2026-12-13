//! The error log: how a driver reports what went wrong with a device
//! ([`IoAllocateErrorLogEntry`], [`IoWriteErrorLogEntry`]).
//!
//! On Windows a written packet goes to the event-log service. NK has
//! none: writing a packet prints one line to the boot log, naming the
//! driver, the device and the error, and frees the packet. The line is
//! there for bringing a driver up: it says what a Microsoft driver
//! complained about.
//!
//! A packet is allocated as the pinned kernel allocates it: behind a
//! header of the I/O manager's (`ERROR_LOG_ENTRY`), within Windows'
//! size limits, counted against Windows' limit on the bytes of packets
//! outstanding, and holding a reference on its device and its driver
//! object until it is written.

#![allow(non_snake_case)]
#![deny(unsafe_code)]

pub(super) use core::sync::atomic::AtomicU32;
pub(super) use nk_ntabi::io::*;

/// Pool tag of error-log packets, as Windows spells it.
pub(super) const TAG: u32 = u32::from_le_bytes(*b"IoEr");

/// The bytes of the packets allocated and not yet written.
// ATOMIC(stat): outstanding error-log packet byte count
pub(super) static OUTSTANDING: AtomicU32 = AtomicU32::new(0);
