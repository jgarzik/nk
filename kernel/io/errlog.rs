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

pub(super) use alloc::string::String;
pub(super) use core::sync::atomic::AtomicU32;
pub(super) use nk_ntabi::io::*;

/// Pool tag of error-log packets, as Windows spells it.
pub(super) const TAG: u32 = u32::from_le_bytes(*b"IoEr");

/// The bytes of the packets allocated and not yet written.
// ATOMIC(stat): outstanding error-log packet byte count
pub(super) static OUTSTANDING: AtomicU32 = AtomicU32::new(0);

/// A counted string, as text for the log.
///
/// # Safety
/// `name` is a valid counted string, or one with no buffer.
pub(super) unsafe fn text(name: UNICODE_STRING) -> String {
    if name.Buffer.is_null() {
        return String::new();
    }
    let count = usize::from(name.Length) / 2;
    let iter = (0..count).map(|i| {
        let elem = name.Buffer.wrapping_add(i);
        // SAFETY: `i < count` keeps `elem` within `name.Buffer`'s `Length` bytes; unaligned read avoids aliasing driver memory.
        unsafe { elem.read_unaligned() }
    });
    char::decode_utf16(iter)
        .map(|c| c.ok().filter(|c| c.is_ascii_graphic()).unwrap_or('?'))
        .collect()
}
