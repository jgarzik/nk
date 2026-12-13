//! The [reader/writer spin lock](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/reader-writer-spin-locks)
//! (`EX_SPIN_LOCK`) and the lists a driver guards with a spin lock of
//! its own (`ExInterlocked...List`).
//!
//! An `EX_SPIN_LOCK` is a `LONG` the driver owns, with Windows' bits
//! (`nk_executive::spinlock`); NK changes it only by single atomic operations
//! through the driver's pointer and keeps nothing about it. Nobody
//! queues: readers and writers spin, a writer that has claimed the word
//! keeping new readers out while those inside leave.
//!
//! The interlocked list routines take the driver's `KSPIN_LOCK` with
//! the IRQL at `HIGH_LEVEL`, where Windows turns interrupts off: either
//! way nothing on the processor can come between, so the routines may
//! be called at any IRQL, and the lock must not be one the driver also
//! takes with the plain spin-lock routines.

#![allow(non_snake_case)]

use crate::kcore::{irql, kspin};
use core::sync::atomic::{AtomicU32, Ordering};
use nk_executive::spinlock;
use nk_ntabi::ex::EX_SPIN_LOCK;
use nk_ntabi::ke::{KIRQL, KSPIN_LOCK, LIST_ENTRY, SINGLE_LIST_ENTRY};

/// Shared raw `LIST_ENTRY` circular doubly-linked list primitives.
///
/// All reads and writes go through raw pointers (`&raw const` / `&raw mut`)
/// without forming Rust references over intrusive foreign nodes
/// (`doc/BOUNDARIES.md` Rule 4).
pub(crate) mod list {
    use nk_ntabi::ke::LIST_ENTRY;

    /// Initialize `head` as an empty circular doubly-linked list (`Flink = Blink = head`).
    ///
    /// # Safety
    /// `head` points to writable storage for a `LIST_ENTRY`.
    #[inline]
    pub(crate) unsafe fn init_head(head: *mut LIST_ENTRY) {
        // SAFETY: caller guarantees `head` is writable.
        unsafe {
            head.write(LIST_ENTRY {
                Flink: head,
                Blink: head,
            });
        }
    }

    /// Link `entry` immediately after `prev` in a circular doubly-linked list
    /// (inserting at the head when `prev` is the list head).
    ///
    /// # Safety
    /// `prev` is linked in a valid circular `LIST_ENTRY` ring; `entry` is writable
    /// and not currently linked.
    #[inline]
    pub(crate) unsafe fn insert_after(prev: *mut LIST_ENTRY, entry: *mut LIST_ENTRY) {
        // SAFETY: caller guarantees `prev` is a linked `LIST_ENTRY`.
        let next = unsafe { (*prev).Flink };
        // SAFETY: caller guarantees `entry` is writable.
        unsafe {
            entry.write(LIST_ENTRY {
                Flink: next,
                Blink: prev,
            });
        }
        // SAFETY: `next` is a live `LIST_ENTRY` in `prev`'s circular ring.
        unsafe { (*next).Blink = entry };
        // SAFETY: caller guarantees `prev` is writable.
        unsafe { (*prev).Flink = entry };
    }

    /// Append `entry` immediately before `head` (at the tail of the list).
    ///
    /// # Safety
    /// `head` is a valid circular `LIST_ENTRY` ring head; `entry` is writable and
    /// not currently linked.
    #[inline]
    pub(crate) unsafe fn insert_tail(head: *mut LIST_ENTRY, entry: *mut LIST_ENTRY) {
        // SAFETY: caller guarantees `head` is a valid circular `LIST_ENTRY` head.
        let last = unsafe { (*head).Blink };
        // SAFETY: caller guarantees `entry` is writable.
        unsafe {
            entry.write(LIST_ENTRY {
                Flink: head,
                Blink: last,
            });
        }
        // SAFETY: `last` is a live `LIST_ENTRY` in `head`'s circular ring.
        unsafe { (*last).Flink = entry };
        // SAFETY: caller guarantees `head` is writable.
        unsafe { (*head).Blink = entry };
    }

    /// Remove and return the first entry of `head`, or `None` if `head` is empty.
    ///
    /// # Safety
    /// `head` is a valid circular `LIST_ENTRY` ring head.
    #[inline]
    pub(crate) unsafe fn remove_head(head: *mut LIST_ENTRY) -> Option<*mut LIST_ENTRY> {
        // SAFETY: caller guarantees `head` is a valid circular `LIST_ENTRY` head.
        let first = unsafe { (*head).Flink };
        if first == head {
            return None;
        }
        // SAFETY: `first` is a live `LIST_ENTRY` linked after `head`.
        let second = unsafe { (*first).Flink };
        // SAFETY: caller guarantees `head` is writable.
        unsafe { (*head).Flink = second };
        // SAFETY: `second` is a live `LIST_ENTRY` in `head`'s circular ring.
        unsafe { (*second).Blink = head };
        Some(first)
    }

    /// Unlink `entry` from its circular doubly-linked list and self-link it
    /// (`Flink = Blink = entry`).
    ///
    /// # Safety
    /// `entry` is linked in a valid circular `LIST_ENTRY` ring.
    #[inline]
    pub(crate) unsafe fn remove_entry(entry: *mut LIST_ENTRY) {
        // SAFETY: caller guarantees `entry` is a linked `LIST_ENTRY`.
        let next = unsafe { (*entry).Flink };
        // SAFETY: caller guarantees `entry` is a linked `LIST_ENTRY`.
        let prev = unsafe { (*entry).Blink };
        // SAFETY: `prev` is a live `LIST_ENTRY` in `entry`'s circular ring.
        unsafe { (*prev).Flink = next };
        // SAFETY: `next` is a live `LIST_ENTRY` in `entry`'s circular ring.
        unsafe { (*next).Blink = prev };
        // SAFETY: caller guarantees `entry` is writable.
        unsafe {
            entry.write(LIST_ENTRY {
                Flink: entry,
                Blink: entry,
            });
        }
    }
}

/// Leave the note that somebody is spinning, and spin once.
fn spin(word: &AtomicU32, seen: u32) {
    if let Some(noted) = spinlock::note_contended(seen) {
        // Lost to another change, the note is left for the next turn.
        word.compare_exchange_weak(seen, noted, Ordering::Relaxed, Ordering::Relaxed)
            .ok();
    }
    core::hint::spin_loop();
}

fn enter_shared(word: &AtomicU32) {
    loop {
        let old = word.load(Ordering::Relaxed);
        match spinlock::enter_shared(old) {
            Some(new) => {
                if word
                    .compare_exchange_weak(old, new, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
                {
                    return;
                }
            }
            None => spin(word, old),
        }
    }
}

fn enter_exclusive(word: &AtomicU32) {
    // Claim the word against other writers, then wait out the readers.
    loop {
        let old = word.fetch_or(spinlock::EXCLUSIVE, Ordering::Acquire);
        if old & spinlock::EXCLUSIVE == 0 {
            break;
        }
        spin(word, old);
    }
    loop {
        let now = word.load(Ordering::Acquire);
        if spinlock::exclusive_alone(now) {
            return;
        }
        spin(word, now);
    }
}

fn leave_shared(word: &AtomicU32) {
    word.fetch_and(!spinlock::CONTENDED, Ordering::Relaxed);
    word.fetch_sub(1, Ordering::Release);
}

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

/// Run `change` with the driver's lock held and nothing able to
/// interrupt.
///
/// # Safety
/// `lock` points to an initialised `KSPIN_LOCK`.
unsafe fn interlocked<R>(lock: *mut KSPIN_LOCK, change: impl FnOnce() -> R) -> R {
    irql::at(irql::HIGH_LEVEL, || {
        // SAFETY: per the contract.
        unsafe { kspin::acquire(lock) };
        let result = change();
        // SAFETY: taken above.
        unsafe { kspin::word(lock) }.store(0, Ordering::Release);
        result
    })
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
        unsafe { super::list::insert_after(head, entry) };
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
        unsafe { super::list::insert_tail(head, entry) };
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
        unsafe { super::list::remove_head(head) }.unwrap_or(core::ptr::null_mut())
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

#[cfg(feature = "selftest")]
/// The word of a reader/writer spin lock as readers and a writer come
/// and go, with the IRQL the routines leave; and the lists guarded by a
/// spin lock, the sequenced list's first entry among them.
pub(crate) fn self_test() -> Result<(), &'static str> {
    use nk_ntabi::ex::{SLIST_ENTRY, SLIST_HEADER};
    let lock: EX_SPIN_LOCK = EX_SPIN_LOCK::new(0);
    let word = core::ptr::from_ref(&lock).cast_mut();
    let level = irql::current();
    // SAFETY: `lock` is a stack-local initialized `EX_SPIN_LOCK`.
    let old = unsafe { ExAcquireSpinLockShared(word) };
    // SAFETY: `lock` is initialized and we are at `DISPATCH_LEVEL`.
    unsafe { ExAcquireSpinLockSharedAtDpcLevel(word) };
    let inside = (old, irql::current(), lock.load(Ordering::Relaxed));
    // SAFETY: releases one shared hold acquired above at `DISPATCH_LEVEL`.
    unsafe { ExReleaseSpinLockSharedFromDpcLevel(word) };
    let one = lock.load(Ordering::Relaxed);
    // SAFETY: releases the remaining shared hold and restores `old` IRQL.
    unsafe { ExReleaseSpinLockShared(word, old) };
    if inside != (level, irql::DISPATCH_LEVEL, 2) || one != 1 || lock.load(Ordering::Relaxed) != 0 {
        return Err("two readers are not a count of two at DISPATCH_LEVEL");
    }
    if irql::current() != level {
        return Err("releasing a reader/writer spin lock did not restore the IRQL");
    }
    // SAFETY: `lock` is a stack-local initialized `EX_SPIN_LOCK`.
    let old = unsafe { ExAcquireSpinLockExclusive(word) };
    let inside = (old, irql::current(), lock.load(Ordering::Relaxed));
    // SAFETY: releases the exclusive hold acquired above and restores `old` IRQL.
    unsafe { ExReleaseSpinLockExclusive(word, old) };
    if inside != (level, irql::DISPATCH_LEVEL, spinlock::EXCLUSIVE)
        || lock.load(Ordering::Relaxed) != 0
    {
        return Err("a writer is not bit 31 of the word at DISPATCH_LEVEL");
    }
    // SAFETY: `lock` is a stack-local initialized `EX_SPIN_LOCK`.
    unsafe { ExAcquireSpinLockExclusiveAtDpcLevel(word) };
    let held = lock.load(Ordering::Relaxed);
    // SAFETY: releases the exclusive hold acquired immediately above.
    unsafe { ExReleaseSpinLockExclusiveFromDpcLevel(word) };
    if held != spinlock::EXCLUSIVE || lock.load(Ordering::Relaxed) != 0 || irql::current() != level
    {
        return Err("the routines for DISPATCH_LEVEL moved the IRQL or miskept the word");
    }

    // A doubly linked list under a spin lock.
    let guard_lock: KSPIN_LOCK = KSPIN_LOCK::new(0);
    let guard = core::ptr::from_ref(&guard_lock).cast_mut();
    let empty_le = LIST_ENTRY {
        Flink: core::ptr::null_mut(),
        Blink: core::ptr::null_mut(),
    };
    let mut head = empty_le;
    let mut entries = [empty_le; 3];
    let head = &raw mut head;
    let [a, b, c] =
        [0, 1, 2].map(|index| (&raw mut entries).cast::<LIST_ENTRY>().wrapping_add(index));
    // SAFETY: `head` is a stack-local writable `LIST_ENTRY`.
    unsafe {
        head.write(LIST_ENTRY {
            Flink: head,
            Blink: head,
        });
    }
    let none = core::ptr::null_mut();
    let was = [
        // SAFETY: `head`, `a`, and `guard` are stack locals exclusively owned by this test.
        unsafe { ExInterlockedInsertHeadList(head, a, guard) },
        // SAFETY: `head`, `b`, and `guard` are stack locals exclusively owned by this test.
        unsafe { ExInterlockedInsertTailList(head, b, guard) },
        // SAFETY: `head`, `c`, and `guard` are stack locals exclusively owned by this test.
        unsafe { ExInterlockedInsertHeadList(head, c, guard) },
    ];
    let taken = [
        // SAFETY: `head` and `guard` are live stack locals.
        unsafe { ExInterlockedRemoveHeadList(head, guard) },
        // SAFETY: `head` and `guard` are live stack locals.
        unsafe { ExInterlockedRemoveHeadList(head, guard) },
        // SAFETY: `head` and `guard` are live stack locals.
        unsafe { ExInterlockedRemoveHeadList(head, guard) },
        // SAFETY: `head` and `guard` are live stack locals.
        unsafe { ExInterlockedRemoveHeadList(head, guard) },
    ];
    // SAFETY: `head` is an initialized stack-local `LIST_ENTRY`.
    let head_flink = unsafe { (*head).Flink };
    if was != [none, a, a] || taken != [c, a, b, none] || head_flink != head {
        return Err("the interlocked list routines linked or returned the wrong entries");
    }
    // SAFETY: `head`, `a`, and `guard` are stack locals and `a` was removed above.
    let empty = unsafe { ExInterlockedInsertTailList(head, a, guard) };
    // SAFETY: `head` and `guard` are live stack locals.
    let removed = unsafe { ExInterlockedRemoveHeadList(head, guard) };
    if !empty.is_null() || removed != a {
        return Err("an insert at the tail of an empty list did not return null");
    }
    if guard_lock.load(Ordering::Relaxed) != 0 || irql::current() != level {
        return Err("an interlocked list routine left its lock held or the IRQL raised");
    }

    // A singly linked one.
    let mut stack = SINGLE_LIST_ENTRY {
        Next: core::ptr::null_mut(),
    };
    let mut links = [const {
        SINGLE_LIST_ENTRY {
            Next: core::ptr::null_mut(),
        }
    }; 2];
    let stack = &raw mut stack;
    let [x, y] = [0, 1].map(|index| {
        (&raw mut links)
            .cast::<SINGLE_LIST_ENTRY>()
            .wrapping_add(index)
    });
    let none = core::ptr::null_mut();
    let was = [
        // SAFETY: `stack`, `x`, and `guard` are stack locals exclusively owned by this test.
        unsafe { ExInterlockedPushEntryList(stack, x, guard) },
        // SAFETY: `stack`, `y`, and `guard` are stack locals exclusively owned by this test.
        unsafe { ExInterlockedPushEntryList(stack, y, guard) },
    ];
    let taken = [
        // SAFETY: `stack` and `guard` are live stack locals.
        unsafe { ExInterlockedPopEntryList(stack, guard) },
        // SAFETY: `stack` and `guard` are live stack locals.
        unsafe { ExInterlockedPopEntryList(stack, guard) },
        // SAFETY: `stack` and `guard` are live stack locals.
        unsafe { ExInterlockedPopEntryList(stack, guard) },
    ];
    if was != [none, x] || taken != [y, x, none] {
        return Err("the interlocked push and pop are not last in, first out");
    }

    // A sequenced list's first entry, without taking it.
    let mut header = SLIST_HEADER {
        Alignment: core::sync::atomic::AtomicU64::new(0),
        Region: core::sync::atomic::AtomicU64::new(0),
    };
    let mut entry = SLIST_ENTRY {
        Next: core::sync::atomic::AtomicPtr::new(core::ptr::null_mut()),
    };
    let (header, entry) = (&raw mut header, &raw mut entry);
    // SAFETY: `header` is a 16-byte aligned stack-local `SLIST_HEADER`.
    unsafe { super::slist::InitializeSListHead(header) };
    // SAFETY: `header` was just initialized above.
    let first = unsafe { super::slist::FirstEntrySList(header) };
    // SAFETY: `header` and `entry` are aligned stack locals exclusively owned by this test.
    unsafe { super::slist::ExpInterlockedPushEntrySList(header, entry) };
    // SAFETY: `header` is a live stack-local `SLIST_HEADER`.
    let then = unsafe { super::slist::FirstEntrySList(header) };
    // SAFETY: `header` is a live stack-local `SLIST_HEADER`.
    let depth = unsafe { super::slist::ExQueryDepthSList(header) };
    if !first.is_null() || then != entry || depth != 1 {
        return Err("FirstEntrySList is not the entry a pop would give");
    }

    // `ExAllocatePool` is the pool under the tag `None`.
    let block = crate::memory::exports::ExAllocatePool(0, 40);
    let labelled = crate::memory::pool::info(block.addr());
    // SAFETY: `block` was just allocated by `ExAllocatePool` above.
    drop(unsafe { crate::memory::pool::PoolBlock::adopt(block.cast()) });
    if labelled.map(|(_, tag)| tag) != Some(u32::from_le_bytes(*b"None")) {
        return Err("ExAllocatePool did not allocate under the tag None");
    }
    let (mut longest, mut shortest, mut current) = (0u32, 0u32, 0u32);
    // SAFETY: three locals.
    unsafe {
        crate::kcore::time::ExQueryTimerResolution(
            &raw mut longest,
            &raw mut shortest,
            &raw mut current,
        )
    };
    let tick = crate::kcore::time::time_increment();
    if [longest, shortest, current] != [tick; 3] || tick == 0 {
        return Err("ExQueryTimerResolution is not the clock's tick");
    }
    Ok(())
}
