//! WDK driver DDI exports extracted from `kernel/cache/pin.rs`.

#![allow(non_snake_case)]

use super::super::pin::*;
use super::super::vacb::{self};
use super::super::{TAG_BCB, alloc_in_pool, cache_manager_bugcheck};
use crate::lib::cache::bcblist::{Handle, OBCB_NODE};
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, Ordering};
use nk_ntabi::io::{FILE_OBJECT, IO_STATUS_BLOCK};
use nk_ntabi::status::*;

/// [`CcSetDirtyPinnedData`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccsetdirtypinneddata):
/// the pinned range is dirty. Nothing reaches the memory manager until
/// the range is written.
///
/// # Safety
/// `bcb` is a handle from a pin (`Bcb` or `Obcb`); `lsn` null or readable.
pub(crate) unsafe extern "C" fn CcSetDirtyPinnedData(bcb: *mut c_void, lsn: *const i64) {
    // SAFETY: per caller contract.
    let lsn = (!lsn.is_null()).then(|| unsafe { lsn.read_unaligned() });
    // SAFETY: per caller contract.
    unsafe { set_dirty_pinned_data(bcb.addr(), lsn) };
}

/// [`CcUnpinData`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccunpindata):
/// give back a mapping or a pin.
///
/// # Safety
/// `bcb` is a handle from `CcMapData` or a pin, not given back yet.
pub(crate) unsafe extern "C" fn CcUnpinData(bcb: *mut c_void) {
    // SAFETY: per caller contract.
    match unsafe { kind(bcb.addr()) } {
        Handle::Mapped(address) => {
            if !vacb::release_mapped_handle(address) {
                cache_manager_bugcheck(format_args!(
                    "CcUnpinData was given {bcb:p}, which is no mapping"
                ));
            }
        }
        Handle::Bcb => {
            let release_resource = {
                // SAFETY: `bcb` is a live BCB handle; borrow ends before `unpin`.
                let b = unsafe { bcb_of(bcb.addr(), "CcUnpinData") };
                // SAFETY: a BCB names its live `Scm`.
                let scm = unsafe { &*b.scm };
                scm.with_bcbs(|_, _| b.uses_resource.get())
            };
            // SAFETY: `bcb` is a live BCB handle owned by this unpin.
            unsafe { unpin(bcb.cast(), release_resource) };
        }
        Handle::Obcb => {
            // SAFETY: `bcb` is a live OBCB handle owned by this unpin.
            unsafe { unpin_obcb(bcb.addr(), true) };
        }
        other => cache_manager_bugcheck(format_args!(
            "CcUnpinData was given {bcb:p}, which is no handle the cache manager gave ({other:?})"
        )),
    }
}

/// [`CcRemapBcb`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccremapbcb):
/// return a read-only mapped handle (`Handle::Mapped`) referencing the same
/// underlying VACB without acquiring the BCB's resource, so another thread
/// may release it later with `CcUnpinData` (matching Windows `CcRemapBcb`).
///
/// # Safety
/// `bcb` is a live mapped or pinned BCB handle.
pub(crate) unsafe extern "C" fn CcRemapBcb(bcb: *mut c_void) -> *mut c_void {
    // SAFETY: per caller contract.
    match unsafe { kind(bcb.addr()) } {
        Handle::Mapped(address) => match vacb::dup_mapped_handle(address) {
            Some(()) => bcb,
            None => cache_manager_bugcheck(format_args!(
                "CcRemapBcb was given {bcb:p}, which is no mapping"
            )),
        },
        Handle::Bcb => {
            // SAFETY: `bcb` is a live BCB handle.
            let b = unsafe { bcb_of(bcb.addr(), "CcRemapBcb") };
            // SAFETY: a pinned BCB names its live map and holds a live VACB.
            let scm = unsafe { &*b.scm };
            let v = scm.with_bcbs(|_, _| b.vacb.load(Ordering::Acquire));
            if v == NO_VACB {
                cache_manager_bugcheck(format_args!(
                    "CcRemapBcb was given {bcb:p}, whose BCB has no active VACB"
                ));
            }
            vacb::remap_bcb_vacb(v) as *mut c_void
        }
        Handle::Obcb => {
            let parent_ptr = bcb.cast::<Obcb>();
            let scm = {
                // SAFETY: `bcb` is a live OBCB handle; borrow ends before any `unpin_obcb`.
                let ob = unsafe { obcb_of(bcb.addr()) };
                // Hold a reference on the parent `Obcb` so its contiguous `va_base`
                // mapping and child BCB pins remain valid even if the caller unpins
                // the original handle before unpinning this remapped handle.
                ob.ref_count.fetch_add(1, Ordering::AcqRel);
                ob.scm
            };
            let clone = alloc_in_pool(
                Obcb {
                    node_type: OBCB_NODE,
                    holds_resource: crate::kcore::SpinLock::new(
                        crate::kcore::Rank::TableLeaf,
                        false,
                    ),
                    ref_count: AtomicU32::new(1),
                    scm,
                    parent: parent_ptr,
                    va_base: 0,
                    va_pages: 0,
                    bcbs: Vec::new(),
                },
                TAG_BCB,
            );
            if clone.is_null() {
                // SAFETY: releasing the ref incremented above.
                unsafe { unpin_obcb(parent_ptr.addr(), false) };
                cache_manager_bugcheck(format_args!("CcRemapBcb: out of pool for OBCB clone"));
            }
            clone.cast()
        }
        other => cache_manager_bugcheck(format_args!("CcRemapBcb was given {bcb:p} ({other:?})")),
    }
}

/// [`CcRepinBcb`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccrepinbcb):
/// one more pin, kept past `CcUnpinData` until `CcUnpinRepinnedBcb`;
/// the resource is not touched.
///
/// # Safety
/// `bcb` is a pinned BCB (`Bcb` or `Obcb`).
pub(crate) unsafe extern "C" fn CcRepinBcb(bcb: *mut c_void) {
    // SAFETY: per caller contract.
    match unsafe { kind(bcb.addr()) } {
        Handle::Bcb => {
            // SAFETY: `bcb` is a live BCB handle.
            let b = unsafe { bcb_of(bcb.addr(), "CcRepinBcb (0x2072)") };
            // SAFETY: a BCB names its live map.
            let scm = unsafe { &*b.scm };
            scm.with_bcbs(|_, _| b.pin_count.set(b.pin_count.get() + 1));
        }
        Handle::Obcb => {
            // SAFETY: `bcb` is a live OBCB handle.
            let ob = unsafe { obcb_of(bcb.addr()) };
            ob.ref_count.fetch_add(1, Ordering::AcqRel);
        }
        other => cache_manager_bugcheck(format_args!(
            "CcRepinBcb (0x2072) was given {bcb:p} ({other:?})"
        )),
    }
}

/// [`CcUnpinRepinnedBcb`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccunpinrepinnedbcb):
/// give back a repin; with `write_through`, write the range first if it
/// is dirty, synchronously. For a multi-view `Obcb`, every dirty child is
/// flushed and every pin released, preserving the first failing status if
/// any child flush fails.
///
/// # Safety
/// `bcb` is a repinned BCB (`Bcb` or `Obcb`); `iosb` writable.
pub(crate) unsafe extern "C" fn CcUnpinRepinnedBcb(
    bcb: *mut c_void,
    write_through: u8,
    iosb: *mut IO_STATUS_BLOCK,
) {
    // SAFETY: `iosb` is a writable `IO_STATUS_BLOCK` pointer from `CcUnpinRepinnedBcb`.
    unsafe { (*iosb).Status = STATUS_SUCCESS };
    // SAFETY: `bcb` is a live repinned handle from `CcUnpinRepinnedBcb`.
    match unsafe { kind(bcb.addr()) } {
        Handle::Bcb => {
            if write_through != 0 {
                // SAFETY: `bcb` is a live BCB handle; borrow ends before `unpin`.
                let b = unsafe { bcb_of(bcb.addr(), "CcUnpinRepinnedBcb") };
                if let Some(res) = flush_repinned_one(b) {
                    // SAFETY: `iosb` is a writable `IO_STATUS_BLOCK` pointer from `CcUnpinRepinnedBcb`.
                    unsafe { (*iosb).Status = res.Status };
                }
            } else {
                // SAFETY: `bcb` is a live BCB handle; validate node type before unpinning.
                let _ = unsafe { bcb_of(bcb.addr(), "CcUnpinRepinnedBcb") };
            }
            // SAFETY: `bcb` is a live BCB handle owned by this unpin.
            unsafe { unpin(bcb.cast::<Bcb>(), false) };
            if write_through != 0 {
                super::super::throttle::post_deferred();
            }
        }
        Handle::Obcb => {
            if write_through != 0 {
                // SAFETY: `bcb` is a live OBCB handle; borrow ends before `unpin_obcb`.
                let ob = obcb_root(unsafe { obcb_of(bcb.addr()) });
                let mut first_error: Option<NTSTATUS> = None;
                for (child, _) in &ob.bcbs {
                    // SAFETY: child BCBs live while `ob` is pinned.
                    if let Some(res) = flush_repinned_one(unsafe { &**child })
                        && nt_error(res.Status)
                        && first_error.is_none()
                    {
                        first_error = Some(res.Status);
                    }
                }
                if let Some(err) = first_error {
                    // SAFETY: `iosb` is a writable `IO_STATUS_BLOCK` pointer from `CcUnpinRepinnedBcb`.
                    unsafe { (*iosb).Status = err };
                }
            }
            // SAFETY: `bcb` is a live OBCB handle owned by this unpin.
            unsafe { unpin_obcb(bcb.addr(), false) };
            if write_through != 0 {
                super::super::throttle::post_deferred();
            }
        }
        other => cache_manager_bugcheck(format_args!(
            "CcUnpinRepinnedBcb was given {bcb:p} ({other:?})"
        )),
    }
}

/// [`CcGetFileObjectFromBcb`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ccgetfileobjectfrombcb):
/// the file object the cache manager holds for the BCB's file (the first
/// that cached it, not necessarily the caller's).
///
/// # Safety
/// `bcb` is a pinned BCB (`Bcb` or `Obcb`).
pub(crate) unsafe extern "C" fn CcGetFileObjectFromBcb(bcb: *mut c_void) -> *mut FILE_OBJECT {
    // SAFETY: per caller contract.
    match unsafe { kind(bcb.addr()) } {
        Handle::Bcb => {
            // SAFETY: `bcb` is a live BCB handle.
            let b = unsafe { bcb_of(bcb.addr(), "CcGetFileObjectFromBcb") };
            // SAFETY: a BCB names its live map.
            unsafe { (*b.scm).file_object.peek_acquire() }
        }
        Handle::Obcb => {
            // SAFETY: `bcb` is a live OBCB handle.
            let ob = unsafe { obcb_of(bcb.addr()) };
            // SAFETY: `ob` names its live map.
            unsafe { (*ob.scm).file_object.peek_acquire() }
        }
        other => cache_manager_bugcheck(format_args!(
            "CcGetFileObjectFromBcb was given {bcb:p} ({other:?})"
        )),
    }
}
