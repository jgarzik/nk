//! The IRQL and spin-lock routines drivers call.
//!
//! These are Windows' contracts, not NK's own locking (`spinlock.rs`).
//! A `KSPIN_LOCK` is one pointer-sized word the driver owns: zero when
//! free. NK never keeps a reference into it; every access is one atomic
//! operation through the driver's pointer.
//!
//! Misuse by a driver is treated as Windows treats it. Where a normal
//! Windows build would carry on (raising the IRQL to a lower level, say),
//! NK carries on too and reports the misuse on the console (`NK-VERIFY`),
//! which fails a test run without changing what the driver sees.

#![allow(non_snake_case)]

use super::irql;
use core::sync::atomic::{AtomicUsize, Ordering};
use nk_ntabi::ke::{KIRQL, KLOCK_QUEUE_HANDLE, KSPIN_LOCK, KSPIN_LOCK_QUEUE};

/// Maximum `KSPIN_LOCK_QUEUE_NUMBER` (`LockQueueMaximumLock` = 17 on Win10).
const LOCK_QUEUE_MAX: usize = 17;
/// `LockQueueIoCancelLock`: shares the system cancel spin lock (`io::irp`).
const LOCK_QUEUE_IO_CANCEL_LOCK: usize = 7;

/// Pre-allocated system queued spin locks indexed by `KSPIN_LOCK_QUEUE_NUMBER`.
/// Driver-kind locks (acquired here, released there, like `io::irp::CANCEL_LOCK`),
/// backed by the same [`KSPIN_LOCK`] acquire/release helpers as every other
/// driver spin lock.
static QUEUED_LOCKS: [KSPIN_LOCK; LOCK_QUEUE_MAX] = [const { KSPIN_LOCK::new(0) }; LOCK_QUEUE_MAX];

/// The word of a driver's lock.
///
/// # Safety
/// `lock` points to a live, aligned `KSPIN_LOCK`.
pub(crate) unsafe fn word<'a>(lock: *mut KSPIN_LOCK) -> &'a AtomicUsize {
    // SAFETY: per the contract; `KSPIN_LOCK` is `AtomicUsize`.
    unsafe { &*lock }
}

/// Spin until `lock` is acquired.
fn acquire_ref(lock: &KSPIN_LOCK) {
    while lock
        .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
}

/// Release `lock`, reporting via `kd::verify` if it was not held.
fn release_ref(lock: &KSPIN_LOCK, name: &'static str) {
    if lock.swap(0, Ordering::Release) == 0 {
        crate::debug::verify(format_args!("{name} released while not held"));
    }
}

/// Spin until the lock is taken.
///
/// # Safety
/// As `word`.
pub(crate) unsafe fn acquire(lock: *mut KSPIN_LOCK) {
    // SAFETY: per the contract.
    acquire_ref(unsafe { word(lock) });
}

/// Set the IRQL for a driver. A driver asking for a move in the wrong
/// direction gets it, as on Windows, and a report.
fn set_irql(new: KIRQL, raising: bool) -> KIRQL {
    let old = irql::current();
    if raising && new < old {
        crate::debug::verify(format_args!("IRQL raised from {old} down to {new}"));
    } else if !raising && new > old {
        crate::debug::verify(format_args!("IRQL lowered from {old} up to {new}"));
    }
    // SAFETY: driver-facing `KeRaiseIrql`/`KeLowerIrql` already ran verify checks above.
    unsafe { crate::arch::set_irql(new) };
    old
}

/// Raise IRQL to `new` for an unscoped C-ABI driver spinlock export (`ExAcquireSpinLock*`).
pub(crate) fn raise_driver_irql(new: KIRQL) -> KIRQL {
    set_irql(new, true)
}

/// Lower IRQL to `old` for an unscoped C-ABI driver spinlock export (`ExReleaseSpinLock*`).
pub(crate) fn lower_driver_irql(old: KIRQL) {
    set_irql(old, false);
}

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

/// Acquire a kernel-owned `KSPIN_LOCK` (such as the global IRP cancel lock),
/// raising IRQL to at least `DISPATCH_LEVEL` and returning the prior IRQL.
pub(crate) fn acquire_global(lock: &KSPIN_LOCK) -> KIRQL {
    let old = irql::current();
    if old < irql::DISPATCH_LEVEL {
        let _ = irql::raise(irql::DISPATCH_LEVEL);
    }
    acquire_ref(lock);
    old
}

/// Release a kernel-owned `KSPIN_LOCK` acquired via [`acquire_global`] and
/// restore `new_irql`, reporting via `kd::verify` if it was not held.
pub(crate) fn release_global(lock: &KSPIN_LOCK, new_irql: KIRQL, name: &'static str) {
    release_ref(lock, name);
    irql::lower(new_irql);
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

/// RAII guard for a Windows [`KSPIN_LOCK`] backed by a LIFO-checked
/// [`irql::Raised`] guard.
#[must_use = "dropping the guard immediately releases the spin lock"]
pub(crate) struct KSpinLockGuard {
    lock: *mut KSPIN_LOCK,
    _irql: irql::Raised,
    _not_send: core::marker::PhantomData<*mut ()>,
}

impl KSpinLockGuard {
    /// Acquire `lock` raising IRQL to `DISPATCH_LEVEL`; releases on drop.
    ///
    /// # Safety
    /// `lock` points to an initialized `KSPIN_LOCK` that outlives the guard.
    #[inline]
    pub(crate) unsafe fn acquire(lock: *mut KSPIN_LOCK) -> Self {
        let _irql = irql::raise_to(irql::DISPATCH_LEVEL);
        // SAFETY: per the contract.
        unsafe { acquire(lock) };
        Self {
            lock,
            _irql,
            _not_send: core::marker::PhantomData,
        }
    }
}

impl Drop for KSpinLockGuard {
    #[inline]
    fn drop(&mut self) {
        // SAFETY: acquired in `Self::acquire` and outlives this guard.
        // Release the spinlock word BEFORE `_irql` drops and lowers IRQL.
        unsafe { word(self.lock) }.store(0, Ordering::Release);
    }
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

/// Bit 0 of a waiter's `LockQueue.Lock`: it is still waiting. The
/// holder before it clears the bit to hand the lock on.
const QUEUE_WAIT: usize = 1;

/// A field of a waiter's place in the queue, as an atomic.
///
/// # Safety
/// `field` is a pointer-sized field of a live `KSPIN_LOCK_QUEUE`.
unsafe fn queue_field<'a, T>(field: *mut *mut T) -> &'a AtomicUsize {
    // SAFETY: per the contract; other processors read and write it.
    unsafe { AtomicUsize::from_ptr(field.cast()) }
}

/// Take a queued spin lock: join the queue at its tail and spin until
/// the holder before hands the lock on. The lock's word names the last
/// in the queue, as on Windows, and each waiter the one behind it.
///
/// # Safety
/// `lock` points to an initialised `KSPIN_LOCK` used only through the
/// queued routines, and `handle` to storage the caller keeps until the
/// matching release; the caller is at `DISPATCH_LEVEL` or above.
unsafe fn acquire_queued(lock: *mut KSPIN_LOCK, handle: *mut KLOCK_QUEUE_HANDLE) {
    let queue = handle
        .wrapping_byte_add(core::mem::offset_of!(KLOCK_QUEUE_HANDLE, LockQueue))
        .cast::<KSPIN_LOCK_QUEUE>();
    let next_slot = queue
        .wrapping_byte_add(core::mem::offset_of!(KSPIN_LOCK_QUEUE, Next))
        .cast::<*mut KSPIN_LOCK_QUEUE>();
    let lock_slot = queue
        .wrapping_byte_add(core::mem::offset_of!(KSPIN_LOCK_QUEUE, Lock))
        .cast::<*mut KSPIN_LOCK>();
    // SAFETY: caller keeps `handle` live until the matching release; `Next` is pointer-aligned.
    let next = unsafe { queue_field(next_slot) };
    // SAFETY: caller keeps `handle` live until the matching release; `Lock` is pointer-aligned.
    let mine = unsafe { queue_field(lock_slot) };
    next.store(0, Ordering::Relaxed);
    mine.store(lock.addr(), Ordering::Relaxed);
    // SAFETY: caller guarantees `lock` points to an initialized, aligned `KSPIN_LOCK`.
    let lock_word = unsafe { word(lock) };
    let before = lock_word.swap(queue.addr(), Ordering::AcqRel);
    if before != 0 {
        // Waiting, and only then findable by the one before.
        mine.store(lock.addr() | QUEUE_WAIT, Ordering::Release);
        let before = before as *mut KSPIN_LOCK_QUEUE;
        let before_next_slot = before
            .wrapping_byte_add(core::mem::offset_of!(KSPIN_LOCK_QUEUE, Next))
            .cast::<*mut KSPIN_LOCK_QUEUE>();
        // SAFETY: `before` is the predecessor's live queue node waiting for our link.
        let before_next = unsafe { queue_field(before_next_slot) };
        before_next.store(queue.addr(), Ordering::Release);
        while mine.load(Ordering::Acquire) & QUEUE_WAIT != 0 {
            core::hint::spin_loop();
        }
    }
}

/// Give a queued spin lock to the next in the queue, or free it.
///
/// # Safety
/// `handle` was filled by the matching acquire and the lock is held.
unsafe fn release_queued(handle: *mut KLOCK_QUEUE_HANDLE) {
    let queue = handle
        .wrapping_byte_add(core::mem::offset_of!(KLOCK_QUEUE_HANDLE, LockQueue))
        .cast::<KSPIN_LOCK_QUEUE>();
    let next_slot = queue
        .wrapping_byte_add(core::mem::offset_of!(KSPIN_LOCK_QUEUE, Next))
        .cast::<*mut KSPIN_LOCK_QUEUE>();
    let lock_slot = queue
        .wrapping_byte_add(core::mem::offset_of!(KSPIN_LOCK_QUEUE, Lock))
        .cast::<*mut KSPIN_LOCK>();
    // SAFETY: `handle` was filled by the matching acquire and remains live while held.
    let next = unsafe { queue_field(next_slot) };
    // SAFETY: `handle` was filled by the matching acquire and remains live while held.
    let mine_lock = unsafe { queue_field(lock_slot) };
    let lock = (mine_lock.load(Ordering::Relaxed) & !QUEUE_WAIT) as *mut KSPIN_LOCK;
    let mut behind = next.load(Ordering::Acquire);
    if behind == 0 {
        // Nobody behind, unless somebody is just joining: then the
        // word no longer names this handle, and the joiner is about
        // to say who it is.
        // SAFETY: `lock` is the initialized `KSPIN_LOCK` recorded during `acquire_queued`.
        let lock_word = unsafe { word(lock) };
        if lock_word
            .compare_exchange(queue.addr(), 0, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            return;
        }
        loop {
            behind = next.load(Ordering::Acquire);
            if behind != 0 {
                break;
            }
            core::hint::spin_loop();
        }
    }
    let behind = behind as *mut KSPIN_LOCK_QUEUE;
    let behind_lock_slot = behind
        .wrapping_byte_add(core::mem::offset_of!(KSPIN_LOCK_QUEUE, Lock))
        .cast::<*mut KSPIN_LOCK>();
    // SAFETY: `behind` is the next waiter's live queue node spinning on `QUEUE_WAIT`.
    let behind_lock = unsafe { queue_field(behind_lock_slot) };
    behind_lock.fetch_and(!QUEUE_WAIT, Ordering::Release);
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
        irql::lower(old);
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
/// the IRQL. Windows answers `HIGH_LEVEL` instead while the processor
/// has interrupts turned off below that level; NK turns them off only
/// by raising the IRQL, so the level is the answer.
pub(crate) extern "C" fn KeGetEffectiveIrql() -> KIRQL {
    irql::current()
}

#[cfg(feature = "selftest")]
/// A queued spin lock's word names its holder's handle while held and
/// is zero when free; the routines move the IRQL as they say; and a
/// second handle queued behind the first is handed the lock by its
/// release. Returns the handles used.
pub(crate) fn queued_test() -> Result<u32, &'static str> {
    let lock: KSPIN_LOCK = KSPIN_LOCK::new(0);
    let lock_ptr = core::ptr::from_ref(&lock).cast_mut();
    let level = irql::current();
    #[expect(
        clippy::disallowed_methods,
        reason = "selftest initializes stack C ABI KLOCK_QUEUE_HANDLEs"
    )]
    // SAFETY: zeroed `KLOCK_QUEUE_HANDLE`s are valid uninitialized queue handles on the stack.
    let mut handles = unsafe { core::mem::zeroed::<[KLOCK_QUEUE_HANDLE; 2]>() };
    let first = (&raw mut handles).cast::<KLOCK_QUEUE_HANDLE>();
    let second = first.wrapping_add(1);
    // SAFETY: `lock_ptr` and `first` point to live stack storage owned by this test.
    unsafe { KeAcquireInStackQueuedSpinLock(lock_ptr, first) };
    let first_old_irql_slot = first
        .wrapping_byte_add(core::mem::offset_of!(KLOCK_QUEUE_HANDLE, OldIrql))
        .cast::<KIRQL>();
    // SAFETY: `first` was just filled by `KeAcquireInStackQueuedSpinLock`.
    let first_old_irql = unsafe { first_old_irql_slot.read() };
    let held = (
        lock.load(Ordering::Relaxed),
        irql::current(),
        first_old_irql,
    );
    // SAFETY: `first` holds `lock_ptr`.
    unsafe { KeReleaseInStackQueuedSpinLock(first) };
    if held != (first.addr(), irql::DISPATCH_LEVEL, level)
        || lock.load(Ordering::Relaxed) != 0
        || irql::current() != level
    {
        return Err("a queued spin lock held alone is not its handle at DISPATCH_LEVEL");
    }
    // SAFETY: `lock_ptr` and `first` point to live stack storage owned by this test.
    unsafe { KeAcquireInStackQueuedSpinLockForDpc(lock_ptr, first) };
    let raised = irql::current();
    // SAFETY: `first` holds `lock_ptr`.
    unsafe { KeReleaseInStackQueuedSpinLockForDpc(first) };
    if raised != irql::DISPATCH_LEVEL
        || irql::current() != level
        || lock.load(Ordering::Relaxed) != 0
    {
        return Err("the queued lock for a DPC did not raise and restore the IRQL");
    }
    // A waiter, as another processor would leave it: at the tail,
    // marked waiting, and linked behind the holder.
    // SAFETY: `lock_ptr` and `first` point to live stack storage owned by this test.
    unsafe { KeAcquireInStackQueuedSpinLockAtDpcLevel(lock_ptr, first) };
    let queue = second
        .wrapping_byte_add(core::mem::offset_of!(KLOCK_QUEUE_HANDLE, LockQueue))
        .cast::<KSPIN_LOCK_QUEUE>();
    let queue_next_slot = queue
        .wrapping_byte_add(core::mem::offset_of!(KSPIN_LOCK_QUEUE, Next))
        .cast::<*mut KSPIN_LOCK_QUEUE>();
    let queue_lock_slot = queue
        .wrapping_byte_add(core::mem::offset_of!(KSPIN_LOCK_QUEUE, Lock))
        .cast::<*mut KSPIN_LOCK>();
    // SAFETY: `second` is live stack storage owned by this test.
    unsafe { queue_next_slot.write(core::ptr::null_mut()) };
    // SAFETY: `second` is live stack storage owned by this test.
    unsafe { queue_lock_slot.write(lock_ptr.map_addr(|address| address | QUEUE_WAIT)) };
    lock.store(queue.addr(), Ordering::Relaxed);
    let first_next_slot = first
        .wrapping_byte_add(
            core::mem::offset_of!(KLOCK_QUEUE_HANDLE, LockQueue)
                + core::mem::offset_of!(KSPIN_LOCK_QUEUE, Next),
        )
        .cast::<*mut KSPIN_LOCK_QUEUE>();
    // SAFETY: `first` is live stack storage owned by this test.
    unsafe { first_next_slot.write(queue) };
    // SAFETY: `first` holds `lock_ptr` and has `second` linked behind it.
    unsafe { KeReleaseInStackQueuedSpinLockFromDpcLevel(first) };
    // SAFETY: `second` is live stack storage; `first`'s release cleared `QUEUE_WAIT`.
    let handed_lock = unsafe { queue_lock_slot.read() };
    if handed_lock != lock_ptr || lock.load(Ordering::Relaxed) != queue.addr() {
        return Err("releasing a queued spin lock did not hand it to the waiter behind");
    }
    // SAFETY: `second` now holds `lock_ptr`.
    unsafe { KeReleaseInStackQueuedSpinLockFromDpcLevel(second) };
    if lock.load(Ordering::Relaxed) != 0 || irql::current() != level {
        return Err("the last holder's release did not free a queued spin lock");
    }
    if KeGetEffectiveIrql() != level {
        return Err("KeGetEffectiveIrql is not the IRQL");
    }
    Ok(2)
}
