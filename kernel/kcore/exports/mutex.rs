//! WDK driver DDI exports extracted from `kernel/kcore/mutex.rs`.

#![allow(non_snake_case)]

use super::super::mutex::*;
use super::super::object::{self};
use nk_ntabi::ke::{FAST_MUTEX, KMUTANT};

/// [`KeInitializeMutex`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keinitializemutex).
/// `_level` is reserved per WDK and ignored.
///
/// # Safety
/// `mutex` points to writable storage for a `KMUTANT`.
#[deprecated(note = "NT export shim; interior code must call `kcore::mutex::init_kernel_mutex`")]
pub(crate) unsafe extern "C" fn KeInitializeMutex(mutex: *mut KMUTANT, _level: u32) {
    // SAFETY: per the contract.
    init_kernel_mutex(unsafe { &mut *mutex.cast::<core::mem::MaybeUninit<KMUTANT>>() });
}

/// [`KeReleaseMutex`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kereleasemutex).
/// Returns the signal state before (`_wait` is ignored: NK never defers
/// dispatcher lock handoff). A release by a thread that does not
/// own the mutex raises `STATUS_MUTANT_NOT_OWNED` on Windows; NK has no
/// exceptions to raise yet, and an unhandled one stops Windows too.
///
/// # Safety
/// `mutex` is a live, initialised `KMUTANT`.
#[deprecated(note = "NT export shim; interior code must call `kcore::mutex::try_release_mutant`")]
pub(crate) unsafe extern "C" fn KeReleaseMutex(mutex: *mut KMUTANT, _wait: u8) -> i32 {
    // SAFETY: per the contract.
    match unsafe { try_release_mutant(mutex) } {
        Ok(previous) => previous,
        Err(_) => crate::debug::bugcheck(format_args!(
            "0x0000001E KMODE_EXCEPTION_NOT_HANDLED: STATUS_MUTANT_NOT_OWNED \
             (a mutex released by a thread that does not own it)"
        )),
    }
}

/// [`KeReadStateMutex`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kereadstatemutex).
///
/// # Safety
/// `mutex` is a live, initialised `KMUTANT`.
pub(crate) unsafe extern "C" fn KeReadStateMutex(mutex: *mut KMUTANT) -> i32 {
    // SAFETY: per the contract.
    unsafe { object::read_signal(mutex.cast()) }
}

/// [`ExAcquireFastMutexUnsafe`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquirefastmutexunsafe):
/// take the mutex without touching the IRQL. The caller is at
/// `APC_LEVEL` or in a critical region.
///
/// # Safety
/// `mutex` is a live `FAST_MUTEX` initialised by `ExInitializeFastMutex`.
#[deprecated(
    note = "NT export shim; interior code must call `FastMutexUnsafeGuard::acquire` or `acquire_fast_mutex`"
)]
pub(crate) unsafe extern "C" fn ExAcquireFastMutexUnsafe(mutex: *mut FAST_MUTEX) {
    // SAFETY: per the contract.
    unsafe { acquire_fast_mutex(mutex, FastMutexMode::Unsafe) };
}

/// [`ExReleaseFastMutexUnsafe`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exreleasefastmutexunsafe).
///
/// # Safety
/// `mutex` is a live `FAST_MUTEX` the calling thread holds.
#[deprecated(
    note = "NT export shim; interior code must call `FastMutexUnsafeGuard` or `release_fast_mutex`"
)]
pub(crate) unsafe extern "C" fn ExReleaseFastMutexUnsafe(mutex: *mut FAST_MUTEX) {
    // SAFETY: per the contract.
    unsafe { release_fast_mutex(mutex, false) };
}

/// `ExEnterCriticalRegionAndAcquireFastMutexUnsafe`: enter a kernel critical
/// region and acquire `mutex` without raising IRQL.
///
/// # Safety
/// `mutex` points to an initialized `FAST_MUTEX`; caller is at or below `APC_LEVEL`.
pub(crate) unsafe extern "C" fn ExEnterCriticalRegionAndAcquireFastMutexUnsafe(
    mutex: *mut FAST_MUTEX,
) {
    enter_critical_region();
    // SAFETY: per the contract.
    unsafe { acquire_fast_mutex(mutex, FastMutexMode::Unsafe) };
}

/// `ExReleaseFastMutexUnsafeAndLeaveCriticalRegion`: release `mutex` and leave
/// the kernel critical region.
///
/// # Safety
/// `mutex` is held by the current thread inside a critical region.
pub(crate) unsafe extern "C" fn ExReleaseFastMutexUnsafeAndLeaveCriticalRegion(
    mutex: *mut FAST_MUTEX,
) {
    // SAFETY: per the contract.
    unsafe { release_fast_mutex(mutex, false) };
    leave_critical_region();
}

/// [`ExAcquireFastMutex`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquirefastmutex):
/// take the mutex and raise the IRQL to `APC_LEVEL`.
///
/// # Safety
/// As `ExAcquireFastMutexUnsafe`; the caller is at or below `APC_LEVEL`.
#[deprecated(
    note = "NT export shim; interior code must call `FastMutexGuard::acquire` or `acquire_fast_mutex`"
)]
pub(crate) unsafe extern "C" fn ExAcquireFastMutex(mutex: *mut FAST_MUTEX) {
    // SAFETY: per the contract.
    unsafe { acquire_fast_mutex(mutex, FastMutexMode::RaiseIrql) };
}

/// [`ExTryToAcquireFastMutex`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-extrytoacquirefastmutex):
/// take the mutex if it is free, without waiting.
///
/// # Safety
/// As `ExAcquireFastMutex`.
#[deprecated(note = "NT export shim; interior code must call `acquire_fast_mutex`")]
pub(crate) unsafe extern "C" fn ExTryToAcquireFastMutex(mutex: *mut FAST_MUTEX) -> u8 {
    // SAFETY: per the contract.
    u8::from(unsafe { acquire_fast_mutex(mutex, FastMutexMode::TryRaiseIrql) })
}

/// [`ExReleaseFastMutex`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exreleasefastmutex):
/// release the mutex and restore the IRQL it was taken at.
///
/// # Safety
/// `mutex` is a live `FAST_MUTEX` the calling thread holds, taken with
/// `ExAcquireFastMutex` or `ExTryToAcquireFastMutex`.
#[deprecated(
    note = "NT export shim; interior code must call `FastMutexGuard` or `release_fast_mutex`"
)]
pub(crate) unsafe extern "C" fn ExReleaseFastMutex(mutex: *mut FAST_MUTEX) {
    // SAFETY: per the contract.
    unsafe { release_fast_mutex(mutex, true) };
}

/// [`KeInitializeGuardedMutex`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keinitializeguardedmutex).
/// A guarded mutex is a fast mutex in this Windows, structure and all:
/// free, unowned, with an event for its waiters.
///
/// # Safety
/// `mutex` points to writable storage for a `KGUARDED_MUTEX`.
#[deprecated(note = "NT export shim; interior code must call `kcore::mutex::init_fast_mutex`")]
pub(crate) unsafe extern "C" fn KeInitializeGuardedMutex(mutex: *mut FAST_MUTEX) {
    // SAFETY: per the contract.
    init_fast_mutex(unsafe { &mut *mutex.cast::<core::mem::MaybeUninit<FAST_MUTEX>>() });
}
