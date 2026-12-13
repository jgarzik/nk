//! I/O priority boosts: a storage class driver registers a routine to
//! be told when a thread's I/O priority is raised, so that it can
//! raise the requests it holds for that thread.
//!
//! NK never raises a thread's I/O priority, so a registered routine is
//! never called. The registration itself is real and behaves as
//! Windows': eight routines system-wide, one per driver.

#![cfg_attr(not(feature = "selftest"), deny(unsafe_code))]
#![allow(non_snake_case)]

pub(super) use crate::kcore::{Rank, SpinLock};
#[cfg(feature = "selftest")]
use core::sync::atomic::Ordering;
#[cfg(feature = "selftest")]
use nk_ntabi::io::DRIVER_OBJECT;
#[cfg(feature = "selftest")]
use nk_ntabi::status::{STATUS_ALREADY_REGISTERED, STATUS_SUCCESS};

/// The driver-object flag Windows sets on a driver that has a routine
/// registered.
pub(super) const DRVO_PRIORITY_CALLBACK: u32 = 0x200;

/// How many routines there can be, as on Windows.
const ROUTINES: usize = 8;

/// Registered priority-hint callback driver addresses (`0` = free slot),
/// serialized by a non-nesting Band 1 leaf spinlock.
pub(super) static REGISTERED: SpinLock<[usize; ROUTINES]> =
    SpinLock::new(Rank::TableLeaf, [0; ROUTINES]);

/// Pool tag for SFIO stream identifiers (`IoAllocateSfioStreamIdentifier`).
pub(super) const TAG_SFIO: u32 = u32::from_le_bytes(*b"SfIo");

#[cfg(feature = "selftest")]
/// For the self-tests, with a driver object of the test's own.
///
/// # Safety
/// `driver` is a live driver object nothing else is registering.
pub(crate) unsafe fn test(driver: *mut DRIVER_OBJECT) -> Result<(), &'static str> {
    // SAFETY: `driver` is a live test `DRIVER_OBJECT` not concurrently registered.
    let reg1 =
        unsafe { super::exports::IoRegisterPriorityCallback(driver, test as *const () as usize) };
    // SAFETY: `driver` is a live `DRIVER_OBJECT` whose atomic `Flags` field is initialized.
    let flags1 = unsafe { (*driver).Flags.load(Ordering::Acquire) };
    if reg1 != STATUS_SUCCESS || flags1 & DRVO_PRIORITY_CALLBACK == 0 {
        return Err("a driver's routine was not registered");
    }
    // SAFETY: `driver` is a live test `DRIVER_OBJECT` already registered above.
    let reg2 =
        unsafe { super::exports::IoRegisterPriorityCallback(driver, test as *const () as usize) };
    if reg2 != STATUS_ALREADY_REGISTERED {
        return Err("a driver's second routine was not refused");
    }
    // SAFETY: `driver` is a live test `DRIVER_OBJECT` registered above.
    unsafe { super::exports::IoUnregisterPriorityCallback(driver) };
    // SAFETY: `driver` is a live `DRIVER_OBJECT` whose atomic `Flags` field is initialized.
    let flags2 = unsafe { (*driver).Flags.load(Ordering::Acquire) };
    if flags2 & DRVO_PRIORITY_CALLBACK != 0
        || REGISTERED.lock().iter().any(|&slot| slot == driver.addr())
    {
        return Err("a driver's routine was not taken back");
    }
    // Taking back what is not registered does nothing.
    // SAFETY: `driver` is a live test `DRIVER_OBJECT`.
    unsafe { super::exports::IoUnregisterPriorityCallback(driver) };
    Ok(())
}
