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
pub(super) use core::sync::atomic::{AtomicUsize, Ordering};
use nk_ntabi::ke::{KIRQL, KLOCK_QUEUE_HANDLE, KSPIN_LOCK, KSPIN_LOCK_QUEUE};

/// Maximum `KSPIN_LOCK_QUEUE_NUMBER` (`LockQueueMaximumLock` = 17 on Win10).
pub(super) const LOCK_QUEUE_MAX: usize = 17;
/// `LockQueueIoCancelLock`: shares the system cancel spin lock.
pub(super) const LOCK_QUEUE_IO_CANCEL_LOCK: usize = 7;
/// `LockQueueIoVpbLock`: shares the system VPB spin lock.
pub(super) const LOCK_QUEUE_IO_VPB_LOCK: usize = 9;

/// Pre-allocated system queued spin locks indexed by `KSPIN_LOCK_QUEUE_NUMBER`.
/// Cache-line padded so unrelated system locks never false-share a 64 B line.
pub(super) static QUEUED_LOCKS: [crate::lib::kcore::CachePadded<KSPIN_LOCK>; LOCK_QUEUE_MAX] =
    [const { crate::lib::kcore::CachePadded::new(KSPIN_LOCK::new(0)) }; LOCK_QUEUE_MAX];

/// The global IRP cancel spin lock (`LockQueueIoCancelLock`), shared between
/// `KeAcquireQueuedSpinLock(7)` and `IoAcquireCancelSpinLock`.
// ATOMIC(lock): global driver-visible IRP cancel spin lock (IoAcquireCancelSpinLock)
static IO_CANCEL_LOCK: KSPIN_LOCK = KSPIN_LOCK::new(0);

/// The global VPB spin lock (`LockQueueIoVpbLock`), shared between
/// `KeAcquireQueuedSpinLock(9)` and `IoAcquireVpbSpinLock`.
pub(crate) static IO_VPB_LOCK: super::SpinLock<()> = super::SpinLock::new(super::Rank::Vpb, ());

/// Acquire the global IRP cancel spin lock (`LockQueueIoCancelLock`), raising
/// IRQL to at least `DISPATCH_LEVEL` and returning the prior IRQL.
pub(crate) fn acquire_io_cancel_lock() -> u8 {
    acquire_global(&IO_CANCEL_LOCK)
}

/// Release the global IRP cancel spin lock (`LockQueueIoCancelLock`) and
/// restore `irql`.
pub(crate) fn release_io_cancel_lock(irql: u8) {
    release_global(&IO_CANCEL_LOCK, irql, "the cancel spin lock");
}

/// The word of a driver's lock.
///
/// # Safety
/// `lock` points to a live, aligned `KSPIN_LOCK`.
pub(crate) unsafe fn word<'a>(lock: *mut KSPIN_LOCK) -> &'a AtomicUsize {
    // SAFETY: per the contract; `KSPIN_LOCK` is `AtomicUsize`.
    unsafe { &*lock }
}

/// Spin until `lock` is acquired (TTAS: read-only inner loop avoids RFO storms).
#[inline]
pub(super) fn acquire_ref(lock: &KSPIN_LOCK) {
    loop {
        if lock
            .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            return;
        }
        while lock.load(Ordering::Relaxed) != 0 {
            core::hint::spin_loop();
        }
    }
}

/// Release `lock`, reporting via `kd::verify` if it was not held.
#[inline]
pub(super) fn release_ref(lock: &KSPIN_LOCK, name: &'static str) {
    if lock.load(Ordering::Relaxed) == 0 {
        crate::debug::verify(format_args!("{name} released while not held"));
        return;
    }
    lock.store(0, Ordering::Release);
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
/// direction gets it, as on Windows, and a report; an out-of-range level
/// above `HIGH_LEVEL` is reported and clamped to `HIGH_LEVEL`.
pub(super) fn set_irql(new: KIRQL, raising: bool) -> KIRQL {
    let old = irql::current();
    let new = if new > irql::HIGH_LEVEL {
        crate::debug::verify(format_args!(
            "IRQL {new} exceeds HIGH_LEVEL ({})",
            irql::HIGH_LEVEL
        ));
        irql::HIGH_LEVEL
    } else {
        new
    };
    if raising && new < old {
        crate::debug::verify(format_args!("IRQL raised from {old} down to {new}"));
    } else if !raising && new > old {
        crate::debug::verify(format_args!("IRQL lowered from {old} up to {new}"));
    }
    if !raising && old >= irql::DISPATCH_LEVEL && new < irql::DISPATCH_LEVEL {
        irql::lower_below_dispatch(new);
    } else {
        if new != old {
            if raising && new > old {
                // SAFETY: `new <= HIGH_LEVEL` clamped above and raising.
                unsafe { crate::arch::raise_irql(new) };
            } else {
                // SAFETY: `new <= HIGH_LEVEL` clamped above and verify checks ran.
                unsafe { crate::arch::set_irql(new) };
            }
        }
        if !raising && new >= irql::DISPATCH_LEVEL {
            super::thread::notify_deferred_if_unguarded();
        }
    }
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
pub(super) unsafe fn acquire_queued(lock: *mut KSPIN_LOCK, handle: *mut KLOCK_QUEUE_HANDLE) {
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
pub(super) unsafe fn release_queued(handle: *mut KLOCK_QUEUE_HANDLE) {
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
    // Once this CPU holds the lock, no other CPU writes `mine_lock` until this
    // release finishes, so a plain load + store avoids an unnecessary `lock xchg`.
    let lock_bits = mine_lock.load(Ordering::Relaxed);
    let lock = (lock_bits & !QUEUE_WAIT) as *mut KSPIN_LOCK;
    if lock.is_null() {
        crate::debug::verify(format_args!(
            "release_queued called on an unheld or already-released KLOCK_QUEUE_HANDLE"
        ));
        return;
    }
    mine_lock.store(0, Ordering::Relaxed);
    let mut behind = next.load(Ordering::Acquire);
    if behind == 0 {
        // Nobody behind, unless somebody is just joining: then the
        // word no longer names this handle, and the joiner is about
        // to say who it is.
        // SAFETY: `lock` is the initialized `KSPIN_LOCK` recorded during `acquire_queued`.
        let lock_word = unsafe { word(lock) };
        match lock_word.compare_exchange(queue.addr(), 0, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return,
            Err(0) => {
                crate::debug::verify(format_args!("release_queued called on a free KSPIN_LOCK"));
                return;
            }
            Err(_) => {}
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
    // SAFETY: `behind` is the next waiter's live queue node spinning on `QUEUE_WAIT`,
    // whose `Lock` word holds `lock.addr() | QUEUE_WAIT`. Writing `lock.addr()`
    // with `Release` clears `QUEUE_WAIT` with a plain store (`mov` / `stlr`).
    let behind_lock = unsafe { queue_field(behind_lock_slot) };
    behind_lock.store(lock.addr(), Ordering::Release);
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
    unsafe { super::exports::KeAcquireInStackQueuedSpinLock(lock_ptr, first) };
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
    unsafe { super::exports::KeReleaseInStackQueuedSpinLock(first) };
    if held != (first.addr(), irql::DISPATCH_LEVEL, level)
        || lock.load(Ordering::Relaxed) != 0
        || irql::current() != level
    {
        return Err("a queued spin lock held alone is not its handle at DISPATCH_LEVEL");
    }
    // SAFETY: `lock_ptr` and `first` point to live stack storage owned by this test.
    unsafe { super::exports::KeAcquireInStackQueuedSpinLockForDpc(lock_ptr, first) };
    let raised = irql::current();
    // SAFETY: `first` holds `lock_ptr`.
    unsafe { super::exports::KeReleaseInStackQueuedSpinLockForDpc(first) };
    if raised != irql::DISPATCH_LEVEL
        || irql::current() != level
        || lock.load(Ordering::Relaxed) != 0
    {
        return Err("the queued lock for a DPC did not raise and restore the IRQL");
    }
    // A waiter, as another processor would leave it: at the tail,
    // marked waiting, and linked behind the holder.
    // SAFETY: `lock_ptr` and `first` point to live stack storage owned by this test.
    unsafe { super::exports::KeAcquireInStackQueuedSpinLockAtDpcLevel(lock_ptr, first) };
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
    unsafe { super::exports::KeReleaseInStackQueuedSpinLockFromDpcLevel(first) };
    // SAFETY: `second` is live stack storage; `first`'s release cleared `QUEUE_WAIT`.
    let handed_lock = unsafe { queue_lock_slot.read() };
    if handed_lock != lock_ptr || lock.load(Ordering::Relaxed) != queue.addr() {
        return Err("releasing a queued spin lock did not hand it to the waiter behind");
    }
    // SAFETY: `second` now holds `lock_ptr`.
    unsafe { super::exports::KeReleaseInStackQueuedSpinLockFromDpcLevel(second) };
    if lock.load(Ordering::Relaxed) != 0 || irql::current() != level {
        return Err("the last holder's release did not free a queued spin lock");
    }
    if super::exports::KeGetEffectiveIrql() != level {
        return Err("KeGetEffectiveIrql is not the IRQL");
    }
    let eff_masked = {
        let _irq = crate::arch::InterruptsOff::new();
        super::exports::KeGetEffectiveIrql()
    };
    if eff_masked != irql::HIGH_LEVEL {
        return Err("KeGetEffectiveIrql did not return HIGH_LEVEL with interrupts masked");
    }
    // Real multi-CPU contention on MCS queued spinlock across online Group 0 CPUs.
    let group0_mask = super::smp::online_group(0);
    let workers = (group0_mask.count_ones() as usize).min(4);
    if workers >= 2 {
        use core::sync::atomic::AtomicU64;
        static SMP_LOCK: KSPIN_LOCK = KSPIN_LOCK::new(0);
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        const ITERS: u64 = 500;
        COUNTER.store(0, Ordering::Release);
        fn worker(_: usize) {
            for _ in 0..ITERS {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "selftest initializes stack KLOCK_QUEUE_HANDLE"
                )]
                // SAFETY: zeroed stack storage for `KLOCK_QUEUE_HANDLE`.
                let mut h = unsafe { core::mem::zeroed::<KLOCK_QUEUE_HANDLE>() };
                let lp = core::ptr::from_ref(&SMP_LOCK).cast_mut();
                // SAFETY: `SMP_LOCK` is static and `h` lives until release.
                unsafe { super::exports::KeAcquireInStackQueuedSpinLock(lp, &raw mut h) };
                let v = COUNTER.load(Ordering::Relaxed);
                COUNTER.store(v + 1, Ordering::Relaxed);
                // SAFETY: `h` holds `SMP_LOCK`.
                unsafe { super::exports::KeReleaseInStackQueuedSpinLock(&raw mut h) };
            }
        }
        let before = super::thread::count();
        let mut spawned = 0usize;
        for bit in 0..64 {
            if group0_mask & (1u64 << bit) != 0 {
                super::thread::create(worker, 0, super::thread::NORMAL_PRIORITY, 1u64 << bit)?;
                spawned += 1;
                if spawned == workers {
                    break;
                }
            }
        }
        super::thread::settle(before);
        if COUNTER.load(Ordering::Acquire) != (workers as u64) * ITERS
            || SMP_LOCK.load(Ordering::Acquire) != 0
        {
            return Err("queued spinlock lost updates or stayed locked under SMP contention");
        }
    }
    Ok(2)
}
