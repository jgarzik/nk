//! WDK driver DDI exports extracted from `kernel/kcore/kspin.rs`.

#![allow(non_snake_case)]

use super::super::irql;
use super::super::kspin::*;
use core::sync::atomic::Ordering;
use nk_ntabi::ke::{KIRQL, KLOCK_QUEUE_HANDLE, KSPIN_LOCK};

/// [`KfRaiseIrql`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keraiseirql):
/// what `KeRaiseIrql` compiles to. Returns the previous level.
pub(crate) extern "C" fn KfRaiseIrql(new_irql: KIRQL) -> KIRQL {
    set_irql(new_irql, true)
}

/// [`KeLowerIrql`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kelowerirql).
pub(crate) extern "C" fn KeLowerIrql(new_irql: KIRQL) {
    set_irql(new_irql, false);
}

/// `KfLowerIrql`: the name arm64 drivers import `KeLowerIrql` under.
pub(crate) extern "C" fn KfLowerIrql(new_irql: KIRQL) {
    set_irql(new_irql, false);
}

/// [`KeInitializeSpinLock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keinitializespinlock).
///
/// # Safety
/// `lock` points to a `KSPIN_LOCK` the caller owns.
pub(crate) unsafe extern "C" fn KeInitializeSpinLock(lock: *mut KSPIN_LOCK) {
    // SAFETY: per the contract.
    unsafe { word(lock) }.store(0, Ordering::Release);
}

/// [`KeAcquireSpinLockRaiseToDpc`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keacquirespinlockraisetodpc):
/// what `KeAcquireSpinLock` compiles to. Returns the previous IRQL.
///
/// # Safety
/// `lock` points to an initialised `KSPIN_LOCK`.
pub(crate) unsafe extern "C" fn KeAcquireSpinLockRaiseToDpc(lock: *mut KSPIN_LOCK) -> KIRQL {
    let old = set_irql(irql::DISPATCH_LEVEL, true);
    // SAFETY: per the contract.
    unsafe { acquire(lock) };
    old
}

/// [`KeReleaseSpinLock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kereleasespinlock).
///
/// # Safety
/// `lock` is held by the caller, taken with the routine above.
pub(crate) unsafe extern "C" fn KeReleaseSpinLock(lock: *mut KSPIN_LOCK, new_irql: KIRQL) {
    // SAFETY: per the contract.
    unsafe { word(lock) }.store(0, Ordering::Release);
    set_irql(new_irql, false);
}

/// [`KeAcquireSpinLockAtDpcLevel`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keacquirespinlockatdpclevel).
///
/// # Safety
/// `lock` points to an initialised `KSPIN_LOCK`; the caller is at
/// DISPATCH_LEVEL or above.
pub(crate) unsafe extern "C" fn KeAcquireSpinLockAtDpcLevel(lock: *mut KSPIN_LOCK) {
    // SAFETY: per the contract.
    unsafe { acquire(lock) };
}

/// [`KeReleaseSpinLockFromDpcLevel`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kereleasespinlockfromdpclevel).
///
/// # Safety
/// `lock` is held by the caller.
pub(crate) unsafe extern "C" fn KeReleaseSpinLockFromDpcLevel(lock: *mut KSPIN_LOCK) {
    // SAFETY: per the contract.
    unsafe { word(lock) }.store(0, Ordering::Release);
}

/// [`KeTryToAcquireSpinLockAtDpcLevel`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ketrytoacquirespinlockatdpclevel):
/// take the lock if it is free; nonzero if taken.
///
/// # Safety
/// As `KeAcquireSpinLockAtDpcLevel`.
pub(crate) unsafe extern "C" fn KeTryToAcquireSpinLockAtDpcLevel(lock: *mut KSPIN_LOCK) -> u8 {
    // SAFETY: per the contract.
    let taken = unsafe { word(lock) }
        .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_ok();
    u8::from(taken)
}

/// [`KeTestSpinLock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ketestspinlock):
/// return `TRUE` if `lock` is currently unowned, `FALSE` if held, without
/// acquiring the lock or changing IRQL.
///
/// # Safety
/// `lock` points to an initialised `KSPIN_LOCK`.
pub(crate) unsafe extern "C" fn KeTestSpinLock(lock: *mut KSPIN_LOCK) -> u8 {
    // SAFETY: per the contract.
    u8::from(unsafe { word(lock) }.load(Ordering::Relaxed) == 0)
}

/// [`KeAcquireInStackQueuedSpinLock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keacquireinstackqueuedspinlock):
/// raise to `DISPATCH_LEVEL` and take the lock, waiting in line: the
/// lock goes to its waiters in the order they came.
///
/// # Safety
/// `lock` points to an initialised `KSPIN_LOCK` used only through the
/// queued routines, and `handle` to storage the caller keeps until the
/// matching release.
pub(crate) unsafe extern "C" fn KeAcquireInStackQueuedSpinLock(
    lock: *mut KSPIN_LOCK,
    handle: *mut KLOCK_QUEUE_HANDLE,
) {
    let old = set_irql(irql::DISPATCH_LEVEL, true);
    let old_irql_slot = handle
        .wrapping_byte_add(core::mem::offset_of!(KLOCK_QUEUE_HANDLE, OldIrql))
        .cast::<KIRQL>();
    // SAFETY: caller guarantees `handle` is writable storage kept until release.
    unsafe { old_irql_slot.write(old) };
    // SAFETY: caller guarantees `lock` is initialized and `handle` stays live until release.
    unsafe { acquire_queued(lock, handle) };
}

/// [`KeReleaseInStackQueuedSpinLock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kereleaseinstackqueuedspinlock).
///
/// # Safety
/// `handle` was filled by the matching acquire and the lock is held.
pub(crate) unsafe extern "C" fn KeReleaseInStackQueuedSpinLock(handle: *mut KLOCK_QUEUE_HANDLE) {
    // The level is read first: the handle is the caller's again once the lock is passed on.
    let old_irql_slot = handle
        .wrapping_byte_add(core::mem::offset_of!(KLOCK_QUEUE_HANDLE, OldIrql))
        .cast::<KIRQL>();
    // SAFETY: `handle` was filled by the matching acquire and is live while held.
    let old = unsafe { old_irql_slot.read() };
    // SAFETY: `handle` was filled by the matching acquire and the lock is held.
    unsafe { release_queued(handle) };
    set_irql(old, false);
}

/// [`KeAcquireInStackQueuedSpinLockAtDpcLevel`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keacquireinstackqueuedspinlockatdpclevel):
/// take the lock without touching the IRQL.
///
/// # Safety
/// As [`KeAcquireInStackQueuedSpinLock`]; the caller is at
/// `DISPATCH_LEVEL` or above.
pub(crate) unsafe extern "C" fn KeAcquireInStackQueuedSpinLockAtDpcLevel(
    lock: *mut KSPIN_LOCK,
    handle: *mut KLOCK_QUEUE_HANDLE,
) {
    // SAFETY: per the contract.
    unsafe { acquire_queued(lock, handle) };
}

/// [`KeReleaseInStackQueuedSpinLockFromDpcLevel`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kereleaseinstackqueuedspinlockfromdpclevel).
///
/// # Safety
/// `handle` was filled by the matching acquire and the lock is held.
pub(crate) unsafe extern "C" fn KeReleaseInStackQueuedSpinLockFromDpcLevel(
    handle: *mut KLOCK_QUEUE_HANDLE,
) {
    // SAFETY: per the contract.
    unsafe { release_queued(handle) };
}

/// [`KeAcquireInStackQueuedSpinLockForDpc`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keacquireinstackqueuedspinlockfordpc):
/// take the lock from a routine that may run as an ordinary DPC or, on
/// Windows, as a threaded one below `DISPATCH_LEVEL`: the IRQL is
/// raised if it is lower, and the handle remembers what it was.
///
/// # Safety
/// As [`KeAcquireInStackQueuedSpinLock`].
pub(crate) unsafe extern "C" fn KeAcquireInStackQueuedSpinLockForDpc(
    lock: *mut KSPIN_LOCK,
    handle: *mut KLOCK_QUEUE_HANDLE,
) {
    let old = irql::current();
    if old < irql::DISPATCH_LEVEL {
        let _ = irql::raise(irql::DISPATCH_LEVEL);
    }
    let old_irql_slot = handle
        .wrapping_byte_add(core::mem::offset_of!(KLOCK_QUEUE_HANDLE, OldIrql))
        .cast::<KIRQL>();
    // SAFETY: caller guarantees `handle` is writable storage kept until release.
    unsafe { old_irql_slot.write(old) };
    // SAFETY: caller guarantees `lock` is initialized and `handle` stays live until release.
    unsafe { acquire_queued(lock, handle) };
}

/// [`KeReleaseInStackQueuedSpinLockForDpc`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kereleaseinstackqueuedspinlockfordpc).
///
/// # Safety
/// `handle` was filled by the matching acquire and the lock is held.
pub(crate) unsafe extern "C" fn KeReleaseInStackQueuedSpinLockForDpc(
    handle: *mut KLOCK_QUEUE_HANDLE,
) {
    let old_irql_slot = handle
        .wrapping_byte_add(core::mem::offset_of!(KLOCK_QUEUE_HANDLE, OldIrql))
        .cast::<KIRQL>();
    // SAFETY: `handle` was filled by the matching acquire and is live while held.
    let old = unsafe { old_irql_slot.read() };
    // SAFETY: `handle` was filled by the matching acquire and the lock is held.
    unsafe { release_queued(handle) };
    if old < irql::DISPATCH_LEVEL {
        set_irql(old, false);
    }
}

/// [`KeAcquireQueuedSpinLock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-keacquirequeuedspinlock):
/// raise to `DISPATCH_LEVEL` and acquire the system queued spin lock numbered
/// `number` (`KSPIN_LOCK_QUEUE_NUMBER`), returning the previous IRQL.
pub(crate) extern "C" fn KeAcquireQueuedSpinLock(number: u32) -> KIRQL {
    const LOCK_QUEUE_IO_VPB_LOCK: usize = 9;
    let idx = number as usize;
    if idx == LOCK_QUEUE_IO_CANCEL_LOCK {
        return crate::io::irp::acquire_cancel_lock();
    }
    if idx == LOCK_QUEUE_IO_VPB_LOCK {
        return crate::io::mount::vpb_lock().acquire_split();
    }
    if idx >= LOCK_QUEUE_MAX {
        crate::debug::bugcheck(format_args!(
            "KeAcquireQueuedSpinLock: invalid lock queue number {idx}"
        ));
    }
    let old = set_irql(irql::DISPATCH_LEVEL, true);
    acquire_ref(&QUEUED_LOCKS[idx]);
    old
}

/// [`KeReleaseQueuedSpinLock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kereleasequeuedspinlock):
/// release system queued spin lock `number` and lower IRQL to `old_irql`.
pub(crate) extern "C" fn KeReleaseQueuedSpinLock(number: u32, old_irql: KIRQL) {
    const LOCK_QUEUE_IO_VPB_LOCK: usize = 9;
    let idx = number as usize;
    if idx == LOCK_QUEUE_IO_CANCEL_LOCK {
        crate::io::irp::release_cancel_lock(old_irql);
        return;
    }
    if idx == LOCK_QUEUE_IO_VPB_LOCK {
        // SAFETY: caller acquired `LockQueueIoVpbLock` via `KeAcquireQueuedSpinLock` or `IoAcquireVpbSpinLock`.
        unsafe { crate::io::mount::vpb_lock().release_split(old_irql) };
        return;
    }
    if idx >= LOCK_QUEUE_MAX {
        crate::debug::bugcheck(format_args!(
            "KeReleaseQueuedSpinLock: invalid lock queue number {idx}"
        ));
    }
    release_ref(&QUEUED_LOCKS[idx], "KeReleaseQueuedSpinLock");
    set_irql(old_irql, false);
}

/// [`KeGetEffectiveIrql`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-kegeteffectiveirql):
/// returns `HIGH_LEVEL` when hardware interrupts are masked below `HIGH_LEVEL`,
/// and `irql::current()` otherwise, matching Windows.
pub(crate) extern "C" fn KeGetEffectiveIrql() -> KIRQL {
    let irq = crate::arch::InterruptsOff::new();
    if !irq.were_enabled() {
        return irql::HIGH_LEVEL;
    }
    irql::current()
}
