//! Remove locks: a count of the requests in progress on a device, and a
//! way to wait for them to drain before the device goes away.
//!
//! The lock is the driver's memory, laid out as Windows lays out the
//! free-build `IO_REMOVE_LOCK`: a removed flag, a count that starts at
//! one, and an event set when the count reaches zero. The `Ex` routines
//! are what the documented macros expand to.

#![allow(non_snake_case)]

use crate::kcore::wait;
use core::ffi::c_void;
use core::sync::atomic::Ordering;
use nk_ntabi::io::IO_REMOVE_LOCK;
use nk_ntabi::status::*;

/// The device is being removed.
pub(crate) const STATUS_DELETE_PENDING: NTSTATUS = 0xC000_0056u32 as NTSTATUS;

/// [`IoInitializeRemoveLockEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioinitializeremovelock).
/// The tag and limits are for checked builds; only the common part of
/// the lock is touched.
///
/// # Safety
/// `lock` points to writable storage for an `IO_REMOVE_LOCK`.
pub(crate) unsafe extern "C" fn IoInitializeRemoveLockEx(
    lock: *mut IO_REMOVE_LOCK,
    _allocate_tag: u32,
    _max_locked_minutes: u32,
    _high_watermark: u32,
    _remlock_size: u32,
) {
    // SAFETY: caller guarantees `lock` points to writable `IO_REMOVE_LOCK` storage.
    unsafe { (*lock).Removed.store(0, Ordering::Relaxed) };
    // SAFETY: caller guarantees `lock` points to writable `IO_REMOVE_LOCK` storage.
    unsafe { (*lock).IoCount.store(1, Ordering::Relaxed) };
    let event = lock
        .wrapping_byte_add(core::mem::offset_of!(IO_REMOVE_LOCK, RemoveEvent))
        .cast();
    // SAFETY: `event` points to `lock.RemoveEvent` within writable `IO_REMOVE_LOCK` storage.
    unsafe { wait::init_event_raw(event, crate::kcore::EventKind::Synchronization, false) };
}

/// [`IoAcquireRemoveLockEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioacquireremovelock):
/// count a request in, unless the device is being removed.
///
/// # Safety
/// `lock` is a live, initialised `IO_REMOVE_LOCK`.
pub(crate) unsafe extern "C" fn IoAcquireRemoveLockEx(
    lock: *mut IO_REMOVE_LOCK,
    _tag: *mut c_void,
    _file: *const u8,
    _line: u32,
    _remlock_size: u32,
) -> NTSTATUS {
    // SAFETY: caller guarantees `lock` is a live, initialised `IO_REMOVE_LOCK`.
    // SeqCst prevents store-load reordering between `IoCount` and `Removed`
    // (Dekker race with `IoReleaseRemoveLockAndWaitEx`).
    unsafe { (*lock).IoCount.fetch_add(1, Ordering::SeqCst) };
    // SAFETY: caller guarantees `lock` is a live, initialised `IO_REMOVE_LOCK`.
    // SeqCst: pairs with `IoReleaseRemoveLockAndWaitEx`'s store(Removed) Dekker.
    let removed = unsafe { (*lock).Removed.load(Ordering::SeqCst) };
    if removed == 0 {
        return STATUS_SUCCESS;
    }
    // Too late: count it back out, and wake the remover if that was the last.
    // SAFETY: caller guarantees `lock` is a live, initialised `IO_REMOVE_LOCK`.
    // SeqCst: pairs with `IoReleaseRemoveLockAndWaitEx`'s store(Removed)/fetch_sub(IoCount) Dekker.
    let prev = unsafe { (*lock).IoCount.fetch_sub(1, Ordering::SeqCst) };
    if prev == 1 {
        let event = lock
            .wrapping_byte_add(core::mem::offset_of!(IO_REMOVE_LOCK, RemoveEvent))
            .cast();
        // SAFETY: `event` points to the initialised `RemoveEvent` in `lock`.
        unsafe { wait::set_event_raw(event, 0) };
    }
    STATUS_DELETE_PENDING
}

/// [`IoReleaseRemoveLockEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioreleaseremovelock):
/// count a request out.
///
/// # Safety
/// `lock` is a live, initialised `IO_REMOVE_LOCK` the caller acquired.
pub(crate) unsafe extern "C" fn IoReleaseRemoveLockEx(
    lock: *mut IO_REMOVE_LOCK,
    _tag: *mut c_void,
    _remlock_size: u32,
) {
    // SAFETY: caller guarantees `lock` is a live, initialised `IO_REMOVE_LOCK`.
    let prev = unsafe { (*lock).IoCount.fetch_sub(1, Ordering::AcqRel) };
    if prev == 1 {
        let event = lock
            .wrapping_byte_add(core::mem::offset_of!(IO_REMOVE_LOCK, RemoveEvent))
            .cast();
        // SAFETY: `event` points to the initialised `RemoveEvent` in `lock`.
        unsafe { wait::set_event_raw(event, 0) };
    }
}

/// [`IoReleaseRemoveLockAndWaitEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioreleaseremovelockandwait):
/// mark the device as being removed, give up the caller's own count and
/// the one the lock started with, and wait for every other request to
/// be counted out.
///
/// # Safety
/// `lock` is a live, initialised `IO_REMOVE_LOCK` the caller acquired;
/// the caller is at `PASSIVE_LEVEL`.
pub(crate) unsafe extern "C" fn IoReleaseRemoveLockAndWaitEx(
    lock: *mut IO_REMOVE_LOCK,
    _tag: *mut c_void,
    _remlock_size: u32,
) {
    // SAFETY: caller guarantees `lock` is a live, initialised `IO_REMOVE_LOCK`.
    // SeqCst: pairs with `IoAcquireRemoveLockEx`'s fetch_add(IoCount)/load(Removed) Dekker.
    unsafe { (*lock).Removed.store(1, Ordering::SeqCst) };
    // SAFETY: caller guarantees `lock` is a live, initialised `IO_REMOVE_LOCK`.
    // SeqCst: pairs with `IoAcquireRemoveLockEx`'s fetch_add(IoCount)/load(Removed) Dekker.
    unsafe { (*lock).IoCount.fetch_sub(1, Ordering::SeqCst) };
    // SAFETY: caller guarantees `lock` is a live, initialised `IO_REMOVE_LOCK`.
    // SeqCst: pairs with `IoAcquireRemoveLockEx`'s fetch_add(IoCount)/load(Removed) Dekker.
    let prev = unsafe { (*lock).IoCount.fetch_sub(1, Ordering::SeqCst) };
    if prev > 1 {
        let event = lock
            .wrapping_byte_add(core::mem::offset_of!(IO_REMOVE_LOCK, RemoveEvent))
            .cast();
        // SAFETY: `event` points to `lock.RemoveEvent` and caller is at `PASSIVE_LEVEL`.
        unsafe { wait::wait(Some(event), None) };
    }
}
