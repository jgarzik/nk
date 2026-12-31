//! WDK driver DDI exports extracted from `kernel/executive/slist.rs`.

#![allow(non_snake_case)]

use super::super::slist::*;
use crate::lib::executive::slist::{self};
use core::sync::atomic::{AtomicU64, Ordering};
use nk_ntabi::ex::{SLIST_ENTRY, SLIST_HEADER};

/// [`InitializeSListHead`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-initializeslisthead):
/// an empty list is all zero.
///
/// # Safety
/// `header` points to writable, 16-byte aligned storage for a header
/// nothing else is using.
pub(crate) unsafe extern "C" fn InitializeSListHead(header: *mut SLIST_HEADER) {
    // SAFETY: per the contract.
    unsafe {
        header.write(SLIST_HEADER {
            Alignment: AtomicU64::new(0),
            Region: AtomicU64::new(0),
        });
    }
}

/// [`ExQueryDepthSList`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exquerydepthslist):
/// how many entries the list has.
///
/// # Safety
/// `header` points to a live `SLIST_HEADER`.
pub(crate) unsafe extern "C" fn ExQueryDepthSList(header: *mut SLIST_HEADER) -> u16 {
    // SAFETY: per the contract.
    slist::depth(load(unsafe { &*header }))
}

/// `FirstEntrySList` (`wdm.h`): the entry the list would give next,
/// without taking it; null if the list is empty.
///
/// # Safety
/// `header` points to a live `SLIST_HEADER`.
pub(crate) unsafe extern "C" fn FirstEntrySList(header: *mut SLIST_HEADER) -> *mut SLIST_ENTRY {
    // SAFETY: per the contract.
    match slist::first(load(unsafe { &*header })) {
        #[expect(clippy::cast_possible_truncation, reason = "64-bit target")]
        Some(first) => core::ptr::with_exposed_provenance_mut(first as usize),
        None => core::ptr::null_mut(),
    }
}

/// `ExpInterlockedPushEntrySList`, what
/// [`ExInterlockedPushEntrySList`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exinterlockedpushentryslist)
/// and `InterlockedPushEntrySList` compile to: put `entry` first.
/// Returns the entry that was first, or null.
///
/// # Safety
/// `header` points to a live `SLIST_HEADER`; `entry` to an entry on no
/// list, which stays valid while it is on this one.
pub(crate) unsafe extern "C" fn ExpInterlockedPushEntrySList(
    header: *mut SLIST_HEADER,
    entry: *mut SLIST_ENTRY,
) -> *mut SLIST_ENTRY {
    // SAFETY: per the contract.
    let hdr = unsafe { &*header };
    loop {
        let old = load(hdr);
        let Ok((new, next)) = slist::push(old, entry as u64) else {
            crate::debug::bugcheck(format_args!(
                "0x0000001E KMODE_EXCEPTION_NOT_HANDLED: STATUS_DATATYPE_MISALIGNMENT \
                 (the list entry {entry:p} is not 16-byte aligned)"
            ));
        };
        let next = next as *mut SLIST_ENTRY;
        // SAFETY: per the contract. Until the swap the entry is the caller's alone.
        // Atomic store pairs with the speculative relaxed load in
        // `ExpInterlockedPopEntrySList`; the 16-byte CAS in `swap`
        // publishes the link before another CPU can observe it.
        unsafe { (*entry).Next.store(next, Ordering::Relaxed) };
        if swap(hdr, old, new) {
            return next;
        }
    }
}

/// `ExpInterlockedPopEntrySList`, what
/// [`ExInterlockedPopEntrySList`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exinterlockedpopentryslist)
/// and `InterlockedPopEntrySList` compile to: take the first entry off.
/// Null if the list is empty.
///
/// # Safety
/// `header` points to a live `SLIST_HEADER` whose entries, while
/// listed, are valid, and whose popped entries stay mapped.
pub(crate) unsafe extern "C" fn ExpInterlockedPopEntrySList(
    header: *mut SLIST_HEADER,
) -> *mut SLIST_ENTRY {
    // SAFETY: per the contract.
    let hdr = unsafe { &*header };
    loop {
        let old = load(hdr);
        let Some(first) = slist::first(old) else {
            return core::ptr::null_mut();
        };
        let first = first as *mut SLIST_ENTRY;
        // SAFETY: per the contract. Entries are 16-byte aligned, so an atomic
        // relaxed load avoids a Rust data race if another CPU pops and reuses
        // `first` concurrently; the CAS below decides.
        let next = unsafe { (*first).Next.load(Ordering::Relaxed) };
        if swap(hdr, old, slist::pop(old, next as u64)) {
            return first;
        }
    }
}

/// `ExpInterlockedFlushSList`, what
/// [`ExInterlockedFlushSList`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exinterlockedflushslist)
/// compiles to: take every entry off. Returns the first, which leads to
/// the rest through `Next`; null if the list was empty.
///
/// # Safety
/// `header` points to a live `SLIST_HEADER`.
#[deprecated(note = "NT export shim; interior code must call `executive::slist::flush`")]
pub(crate) unsafe extern "C" fn ExpInterlockedFlushSList(
    header: *mut SLIST_HEADER,
) -> *mut SLIST_ENTRY {
    // SAFETY: per the contract.
    flush(unsafe { &*header })
}
