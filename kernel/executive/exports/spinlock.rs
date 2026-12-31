//! WDK driver DDI exports extracted from `kernel/executive/spinlock.rs`.

#![allow(non_snake_case)]

use super::super::spinlock::*;
use crate::kcore::{irql, kspin};
use crate::lib::executive::spinlock;
use core::sync::atomic::Ordering;
use nk_ntabi::ex::EX_SPIN_LOCK;
use nk_ntabi::ke::{KIRQL, KSPIN_LOCK, LIST_ENTRY, SINGLE_LIST_ENTRY};

/// [`ExAcquireSpinLockSharedAtDpcLevel`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquirespinlockshareddpclevel).
///
/// # Safety
/// `lock` points to an initialised `EX_SPIN_LOCK`; the caller is at
/// `DISPATCH_LEVEL` or above.
pub(crate) unsafe extern "C" fn ExAcquireSpinLockSharedAtDpcLevel(lock: *mut EX_SPIN_LOCK) {
    // SAFETY: per the contract.
    enter_shared(unsafe { &*lock });
}

/// [`ExReleaseSpinLockSharedFromDpcLevel`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exreleasespinlocksharedfromdpclevel).
///
/// # Safety
/// The caller holds `lock` shared.
pub(crate) unsafe extern "C" fn ExReleaseSpinLockSharedFromDpcLevel(lock: *mut EX_SPIN_LOCK) {
    // SAFETY: per the contract.
    leave_shared(unsafe { &*lock });
}

/// [`ExAcquireSpinLockExclusiveAtDpcLevel`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquirespinlockexclusiveatdpclevel).
///
/// # Safety
/// As [`ExAcquireSpinLockSharedAtDpcLevel`].
pub(crate) unsafe extern "C" fn ExAcquireSpinLockExclusiveAtDpcLevel(lock: *mut EX_SPIN_LOCK) {
    // SAFETY: per the contract.
    enter_exclusive(unsafe { &*lock });
}

/// `ExTryAcquireSpinLockExclusiveAtDpcLevel` (declared in the WDK's
/// `wdm.h`): take `lock` exclusive only if it is wholly free, without
/// waiting (`iorate.sys`, `rdyboost.sys`). Returns nonzero if taken. The
/// pinned kernel claims the word with one compare-exchange from zero, so a
/// reader, a writer or a waiting writer's contention mark all make it fail.
///
/// # Safety
/// `lock` points to a live `EX_SPIN_LOCK`; the caller is at
/// `DISPATCH_LEVEL`.
pub(crate) unsafe extern "C" fn ExTryAcquireSpinLockExclusiveAtDpcLevel(
    lock: *mut EX_SPIN_LOCK,
) -> u32 {
    // SAFETY: per the contract.
    let word = unsafe { &*lock };
    u32::from(
        word.compare_exchange(0, spinlock::EXCLUSIVE, Ordering::Acquire, Ordering::Relaxed)
            .is_ok(),
    )
}

/// [`ExReleaseSpinLockExclusiveFromDpcLevel`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exreleasespinlockexclusivefromdpclevel).
///
/// # Safety
/// The caller holds `lock` exclusive.
pub(crate) unsafe extern "C" fn ExReleaseSpinLockExclusiveFromDpcLevel(lock: *mut EX_SPIN_LOCK) {
    // SAFETY: per the contract.
    unsafe { &*lock }.store(0, Ordering::Release);
}

/// [`ExTryConvertSharedSpinLockExclusive`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-extryconvertsharedspinlockexclusive):
/// atomically upgrade the caller's sole shared hold to exclusive without
/// dropping the lock (`storufs.sys`). Returns nonzero (`1`) if upgraded, `0`
/// if other readers or a waiting writer are present.
///
/// # Safety
/// `lock` points to a live `EX_SPIN_LOCK` held shared by the caller.
pub(crate) unsafe extern "C" fn ExTryConvertSharedSpinLockExclusive(
    lock: *mut EX_SPIN_LOCK,
) -> u32 {
    if lock.is_null() {
        return 0;
    }
    // SAFETY: per the contract.
    let w = unsafe { &*lock };
    let mut cur = w.load(Ordering::Relaxed);
    loop {
        if cur & !spinlock::CONTENDED != 1 {
            return 0;
        }
        match w.compare_exchange_weak(
            cur,
            spinlock::EXCLUSIVE,
            Ordering::AcqRel,
            Ordering::Relaxed,
        ) {
            Ok(_) => return 1,
            Err(actual) => cur = actual,
        }
    }
}

/// [`ExAcquireSpinLockShared`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquirespinlockshared):
/// raise to `DISPATCH_LEVEL` and take the lock shared. Returns the
/// previous IRQL.
///
/// # Safety
/// `lock` points to an initialised `EX_SPIN_LOCK`.
pub(crate) unsafe extern "C" fn ExAcquireSpinLockShared(lock: *mut EX_SPIN_LOCK) -> KIRQL {
    let old = kspin::raise_driver_irql(irql::DISPATCH_LEVEL);
    // SAFETY: per the contract.
    enter_shared(unsafe { &*lock });
    old
}

/// [`ExReleaseSpinLockShared`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exreleasespinlockshared).
///
/// # Safety
/// The caller holds `lock` shared, taken with the routine above.
pub(crate) unsafe extern "C" fn ExReleaseSpinLockShared(lock: *mut EX_SPIN_LOCK, old_irql: KIRQL) {
    // SAFETY: per the contract.
    leave_shared(unsafe { &*lock });
    kspin::lower_driver_irql(old_irql);
}

/// [`ExAcquireSpinLockExclusive`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquirespinlockexclusive):
/// raise to `DISPATCH_LEVEL` and take the lock for the caller alone.
/// Returns the previous IRQL.
///
/// # Safety
/// `lock` points to an initialised `EX_SPIN_LOCK`.
pub(crate) unsafe extern "C" fn ExAcquireSpinLockExclusive(lock: *mut EX_SPIN_LOCK) -> KIRQL {
    let old = kspin::raise_driver_irql(irql::DISPATCH_LEVEL);
    // SAFETY: per the contract.
    enter_exclusive(unsafe { &*lock });
    old
}

/// [`ExReleaseSpinLockExclusive`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exreleasespinlockexclusive).
///
/// # Safety
/// The caller holds `lock` exclusive, taken with the routine above.
pub(crate) unsafe extern "C" fn ExReleaseSpinLockExclusive(
    lock: *mut EX_SPIN_LOCK,
    old_irql: KIRQL,
) {
    // SAFETY: per the contract.
    unsafe { &*lock }.store(0, Ordering::Release);
    kspin::lower_driver_irql(old_irql);
}

/// [`ExInterlockedInsertHeadList`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exinterlockedinsertheadlist):
/// put `entry` first. Returns the entry that was first, or null if the
/// list was empty.
///
/// # Safety
/// `head` is an initialised list guarded by `lock`, and `entry` is
/// writable and on no list.
pub(crate) unsafe extern "C" fn ExInterlockedInsertHeadList(
    head: *mut LIST_ENTRY,
    entry: *mut LIST_ENTRY,
    lock: *mut KSPIN_LOCK,
) -> *mut LIST_ENTRY {
    let op = || {
        // SAFETY: `head` is an initialized circular `LIST_ENTRY` guarded by `lock`.
        let first = unsafe { (*head).Flink };
        // SAFETY: `head` is guarded by `lock` and `entry` is writable and unlinked.
        unsafe { super::super::list::insert_after(head, entry) };
        if first == head {
            core::ptr::null_mut()
        } else {
            first
        }
    };
    // SAFETY: caller guarantees `lock` points to an initialized `KSPIN_LOCK`.
    unsafe { interlocked(lock, op) }
}

/// [`ExInterlockedInsertTailList`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exinterlockedinserttaillist):
/// put `entry` last. Returns the entry that was last, or null if the
/// list was empty.
///
/// # Safety
/// As [`ExInterlockedInsertHeadList`].
pub(crate) unsafe extern "C" fn ExInterlockedInsertTailList(
    head: *mut LIST_ENTRY,
    entry: *mut LIST_ENTRY,
    lock: *mut KSPIN_LOCK,
) -> *mut LIST_ENTRY {
    let op = || {
        // SAFETY: `head` is an initialized circular `LIST_ENTRY` guarded by `lock`.
        let last = unsafe { (*head).Blink };
        // SAFETY: `head` is guarded by `lock` and `entry` is writable and unlinked.
        unsafe { super::super::list::insert_tail(head, entry) };
        if last == head {
            core::ptr::null_mut()
        } else {
            last
        }
    };
    // SAFETY: caller guarantees `lock` points to an initialized `KSPIN_LOCK`.
    unsafe { interlocked(lock, op) }
}

/// [`ExInterlockedRemoveHeadList`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exinterlockedremoveheadlist):
/// take the first entry off the list. Null if the list is empty.
///
/// # Safety
/// `head` is an initialised list guarded by `lock`.
pub(crate) unsafe extern "C" fn ExInterlockedRemoveHeadList(
    head: *mut LIST_ENTRY,
    lock: *mut KSPIN_LOCK,
) -> *mut LIST_ENTRY {
    let op = || {
        // SAFETY: `head` is an initialized circular `LIST_ENTRY` guarded by `lock`.
        unsafe { super::super::list::remove_head(head) }.unwrap_or(core::ptr::null_mut())
    };
    // SAFETY: caller guarantees `lock` points to an initialized `KSPIN_LOCK`.
    unsafe { interlocked(lock, op) }
}

/// [`ExInterlockedPushEntryList`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exinterlockedpushentrylist):
/// put `entry` first on a singly linked list. Returns the entry that
/// was first, or null.
///
/// # Safety
/// `head` is a singly linked list guarded by `lock`, and `entry` is
/// writable and on no list.
pub(crate) unsafe extern "C" fn ExInterlockedPushEntryList(
    head: *mut SINGLE_LIST_ENTRY,
    entry: *mut SINGLE_LIST_ENTRY,
    lock: *mut KSPIN_LOCK,
) -> *mut SINGLE_LIST_ENTRY {
    let op = || {
        // SAFETY: `head` is a valid singly linked list guarded by `lock`.
        let first = unsafe { (*head).Next };
        let entry_next = entry
            .wrapping_byte_add(core::mem::offset_of!(SINGLE_LIST_ENTRY, Next))
            .cast::<*mut SINGLE_LIST_ENTRY>();
        // SAFETY: caller guarantees `entry` is writable and unlinked.
        unsafe { entry_next.write(first) };
        // SAFETY: `head` is writable and guarded by `lock`.
        unsafe { (*head).Next = entry };
        first
    };
    // SAFETY: caller guarantees `lock` points to an initialized `KSPIN_LOCK`.
    unsafe { interlocked(lock, op) }
}

/// [`ExInterlockedPopEntryList`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exinterlockedpopentrylist):
/// take the first entry off a singly linked list. Null if it is empty.
///
/// # Safety
/// `head` is a singly linked list guarded by `lock`.
pub(crate) unsafe extern "C" fn ExInterlockedPopEntryList(
    head: *mut SINGLE_LIST_ENTRY,
    lock: *mut KSPIN_LOCK,
) -> *mut SINGLE_LIST_ENTRY {
    let op = || {
        // SAFETY: `head` is a valid singly linked list guarded by `lock`.
        let first = unsafe { (*head).Next };
        if !first.is_null() {
            // SAFETY: `first` is a live `SINGLE_LIST_ENTRY` on `head`'s list under `lock`.
            let next = unsafe { (*first).Next };
            // SAFETY: `head` is writable and guarded by `lock`.
            unsafe { (*head).Next = next };
        }
        first
    };
    // SAFETY: caller guarantees `lock` points to an initialized `KSPIN_LOCK`.
    unsafe { interlocked(lock, op) }
}

/// [`ExInterlockedAddUlong`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exinterlockedaddulong):
/// add `increment` to `*addend` under `lock` and return the prior value.
///
/// # Safety
/// `addend` is readable/writable and guarded by `lock`.
pub(crate) unsafe extern "C" fn ExInterlockedAddUlong(
    addend: *mut u32,
    increment: u32,
    lock: *mut KSPIN_LOCK,
) -> u32 {
    let op = || {
        // SAFETY: `addend` is readable under `lock` per caller contract.
        let prev = unsafe { addend.read_unaligned() };
        // SAFETY: `addend` is writable under `lock` per caller contract.
        unsafe { addend.write_unaligned(prev.wrapping_add(increment)) };
        prev
    };
    // SAFETY: caller guarantees `lock` points to an initialized `KSPIN_LOCK`.
    unsafe { interlocked(lock, op) }
}

/// [`ExInterlockedAddLargeInteger`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exinterlockedaddlargeinteger):
/// add `increment` to `*addend` under `lock` and return the prior 64-bit value.
///
/// # Safety
/// `addend` is readable/writable and guarded by `lock`.
pub(crate) unsafe extern "C" fn ExInterlockedAddLargeInteger(
    addend: *mut i64,
    increment: i64,
    lock: *mut KSPIN_LOCK,
) -> i64 {
    let op = || {
        // SAFETY: `addend` is readable under `lock` per caller contract.
        let prev = unsafe { addend.read_unaligned() };
        // SAFETY: `addend` is writable under `lock` per caller contract.
        unsafe { addend.write_unaligned(prev.wrapping_add(increment)) };
        prev
    };
    // SAFETY: caller guarantees `lock` points to an initialized `KSPIN_LOCK`.
    unsafe { interlocked(lock, op) }
}
