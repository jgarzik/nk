//! WDK driver DDI exports extracted from `kernel/executive/pushlock.rs`.

#![allow(non_snake_case)]

use super::super::pushlock::*;
use crate::lib::executive::pushlock::{self, Access};
use core::cell::UnsafeCell;
use core::sync::atomic::Ordering;
use nk_ntabi::ex::EX_PUSH_LOCK;

/// `ExAcquirePushLockExclusiveEx`: take the lock for the caller alone,
/// waiting for every holder to let go. The caller is in a critical
/// region, at or below `APC_LEVEL`.
///
/// # Safety
/// `lock` points to a push lock, zero when it was new, that stays valid
/// until this returns.
#[deprecated(
    note = "NT export shim; interior code must call `executive::pushlock::acquire_exclusive`"
)]
pub(crate) unsafe extern "C" fn ExAcquirePushLockExclusiveEx(lock: *mut EX_PUSH_LOCK, _flags: u32) {
    // SAFETY: per the contract.
    acquire(unsafe { &*lock }, Access::Exclusive);
}

/// `ExAcquirePushLockSharedEx`: take the lock together with any other
/// shared holders. With a thread waiting, the caller waits behind it.
///
/// # Safety
/// As `ExAcquirePushLockExclusiveEx`.
pub(crate) unsafe extern "C" fn ExAcquirePushLockSharedEx(lock: *mut EX_PUSH_LOCK, _flags: u32) {
    // SAFETY: per the contract.
    acquire(unsafe { &*lock }, Access::Shared);
}

/// `ExTryAcquirePushLockExclusiveEx`: take the lock for the caller
/// alone if nobody holds it; never waits. Nonzero if taken.
///
/// # Safety
/// `lock` points to a live push lock.
pub(crate) unsafe extern "C" fn ExTryAcquirePushLockExclusiveEx(
    lock: *mut EX_PUSH_LOCK,
    _flags: u32,
) -> u8 {
    // SAFETY: per the contract.
    u8::from(enter(unsafe { &*lock }, pushlock::acquire_exclusive))
}

/// `ExTryAcquirePushLockSharedEx`: take the lock shared if no exclusive holder
/// or waiter blocks it; never waits. Nonzero if taken.
///
/// # Safety
/// `lock` points to a live push lock.
pub(crate) unsafe extern "C" fn ExTryAcquirePushLockSharedEx(
    lock: *mut EX_PUSH_LOCK,
    _flags: u32,
) -> u8 {
    // SAFETY: per the contract.
    u8::from(enter(unsafe { &*lock }, pushlock::acquire_shared))
}

/// `ExTryConvertPushLockSharedToExclusiveEx`: upgrade the caller's sole shared
/// hold to an exclusive hold without releasing the lock (`ksecdd.sys`).
/// Returns nonzero (`1`) if converted, `0` otherwise.
///
/// # Safety
/// `lock` points to a live push lock held shared by the caller.
pub(crate) unsafe extern "C" fn ExTryConvertPushLockSharedToExclusiveEx(
    lock: *mut EX_PUSH_LOCK,
    _flags: u32,
) -> u8 {
    // SAFETY: per the contract.
    let w = unsafe { &*lock };
    let mut cur = w.load(Ordering::Relaxed);
    loop {
        let Some(next) = pushlock::try_convert_shared_to_exclusive(cur) else {
            return 0;
        };
        match w.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return 1,
            Err(actual) => cur = actual,
        }
    }
}

/// `ExReleasePushLockExclusiveEx`.
///
/// # Safety
/// `lock` points to a live push lock the caller holds exclusively.
pub(crate) unsafe extern "C" fn ExReleasePushLockExclusiveEx(lock: *mut EX_PUSH_LOCK, _flags: u32) {
    // SAFETY: per the contract.
    release(unsafe { &*lock }, pushlock::release_exclusive);
}

/// `ExReleasePushLockSharedEx`.
///
/// # Safety
/// `lock` points to a live push lock the caller holds shared.
pub(crate) unsafe extern "C" fn ExReleasePushLockSharedEx(lock: *mut EX_PUSH_LOCK, _flags: u32) {
    // SAFETY: per the contract.
    release(unsafe { &*lock }, pushlock::release_shared);
}

/// `ExInitializePushLock`: initialize a push lock to the unlocked state (`0`).
///
/// # Safety
/// `lock` points to a writable `EX_PUSH_LOCK`.
pub(crate) unsafe extern "C" fn ExInitializePushLock(lock: *mut EX_PUSH_LOCK) {
    if !lock.is_null() {
        // SAFETY: per the contract.
        unsafe { &*lock }.store(0, Ordering::Release);
    }
}

/// `ExfAcquirePushLockExclusive`: fastcall/register entry for exclusive push-lock
/// acquisition (`fileinfo.sys`).
///
/// # Safety
/// `lock` points to a live push lock.
pub(crate) unsafe extern "C" fn ExfAcquirePushLockExclusive(lock: *mut EX_PUSH_LOCK) {
    // SAFETY: per the contract.
    acquire(unsafe { &*lock }, Access::Exclusive);
}

/// `ExfReleasePushLockExclusive`: fastcall/register entry for exclusive push-lock
/// release (`msquic.sys`).
///
/// # Safety
/// `lock` points to a live push lock the caller holds exclusively.
pub(crate) unsafe extern "C" fn ExfReleasePushLockExclusive(lock: *mut EX_PUSH_LOCK) {
    // SAFETY: per the contract.
    release(unsafe { &*lock }, pushlock::release_exclusive);
}

/// `ExfReleasePushLockShared`: fastcall/register entry for shared push-lock
/// release (`msquic.sys`).
///
/// # Safety
/// `lock` points to a live push lock the caller holds shared.
pub(crate) unsafe extern "C" fn ExfReleasePushLockShared(lock: *mut EX_PUSH_LOCK) {
    // SAFETY: per the contract.
    release(unsafe { &*lock }, pushlock::release_shared)
}

/// `ExfAcquirePushLockShared`: fastcall/register entry for shared push-lock
/// acquisition (`fileinfo.sys`).
///
/// # Safety
/// `lock` points to a live push lock.
pub(crate) unsafe extern "C" fn ExfAcquirePushLockShared(lock: *mut EX_PUSH_LOCK) {
    // SAFETY: per the contract.
    acquire(unsafe { &*lock }, Access::Shared)
}

/// `ExfReleasePushLock`: release a push lock held either exclusively or shared.
///
/// # Safety
/// `lock` points to a live push lock held by the caller.
pub(crate) unsafe extern "C" fn ExfReleasePushLock(lock: *mut EX_PUSH_LOCK) {
    // SAFETY: per the contract.
    release(unsafe { &*lock }, pushlock::release)
}

/// `ExReleasePushLockEx`: give up the caller's hold, whichever kind the
/// word shows.
///
/// # Safety
/// `lock` points to a live push lock the caller holds.
#[deprecated(note = "NT export shim; interior code must call `executive::pushlock::release_any`")]
pub(crate) unsafe extern "C" fn ExReleasePushLockEx(lock: *mut EX_PUSH_LOCK, _flags: u32) {
    // SAFETY: per the contract.
    release(unsafe { &*lock }, pushlock::release);
}

/// [`ExAllocateCacheAwarePushLock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatecacheawarepushlock):
/// allocate and initialize a cache-aware push lock (32 per-CPU slots).
pub(crate) extern "C" fn ExAllocateCacheAwarePushLock(_flags: u32) -> *mut core::ffi::c_void {
    let Ok(mut block) = crate::memory::pool::PoolBlock::try_alloc_zeroed(
        size_of::<CacheAwarePushLock>(),
        TAG_CACHE_AWARE,
    ) else {
        return core::ptr::null_mut();
    };
    let raw = block.as_mut_ptr().cast::<CacheAwarePushLock>();
    let slots_base = raw
        .wrapping_byte_add(core::mem::offset_of!(CacheAwarePushLock, slots))
        .cast::<PaddedPushLock>();
    let locks_base = raw
        .wrapping_byte_add(core::mem::offset_of!(CacheAwarePushLock, locks))
        .cast::<*mut EX_PUSH_LOCK>();
    for i in 0..CACHE_AWARE_SLOTS {
        let slot_ptr = slots_base
            .wrapping_add(i)
            .wrapping_byte_add(core::mem::offset_of!(PaddedPushLock, lock))
            .cast::<EX_PUSH_LOCK>();
        let lock_entry = locks_base.wrapping_add(i);
        // SAFETY: fresh zeroed `CacheAwarePushLock` allocation; `i < CACHE_AWARE_SLOTS`.
        unsafe { lock_entry.write(slot_ptr) };
    }
    block.into_raw().cast()
}

/// [`ExFreeCacheAwarePushLock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exfreecacheawarepushlock):
/// free a cache-aware push lock allocated by [`ExAllocateCacheAwarePushLock`].
///
/// # Safety
/// `lock` is null or was returned by `ExAllocateCacheAwarePushLock` and is no
/// longer held.
pub(crate) unsafe extern "C" fn ExFreeCacheAwarePushLock(lock: *mut core::ffi::c_void) {
    // SAFETY: pool block is uniquely owned and no longer referenced.
    drop(unsafe { crate::memory::pool::PoolBlock::adopt(lock.cast()) });
}

/// [`ExAcquireCacheAwarePushLockExclusive`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquirecacheawarepushlockexclusive):
/// acquire all 32 per-CPU push lock slots exclusively in ascending order.
///
/// # Safety
/// `lock` is a live cache-aware push lock.
pub(crate) unsafe extern "C" fn ExAcquireCacheAwarePushLockExclusive(lock: *mut core::ffi::c_void) {
    let locks_base = lock
        .wrapping_byte_add(core::mem::offset_of!(CacheAwarePushLock, locks))
        .cast::<*mut EX_PUSH_LOCK>();
    for i in 0..CACHE_AWARE_SLOTS {
        let slot_ptr = locks_base.wrapping_add(i);
        // SAFETY: caller guarantees `lock` is a live `CacheAwarePushLock` with 32 slots.
        let slot = unsafe { slot_ptr.read() };
        // SAFETY: `slot` points to an initialized `EX_PUSH_LOCK` inside `lock`.
        acquire(unsafe { &*slot }, Access::Exclusive);
    }
}

/// [`ExReleaseCacheAwarePushLockExclusive`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exreleasecacheawarepushlockexclusive):
/// release all 32 per-CPU push lock slots held exclusively.
///
/// # Safety
/// `lock` is a live cache-aware push lock held exclusively by the caller.
pub(crate) unsafe extern "C" fn ExReleaseCacheAwarePushLockExclusive(lock: *mut core::ffi::c_void) {
    let locks_base = lock
        .wrapping_byte_add(core::mem::offset_of!(CacheAwarePushLock, locks))
        .cast::<*mut EX_PUSH_LOCK>();
    for i in 0..CACHE_AWARE_SLOTS {
        let slot_ptr = locks_base.wrapping_add(i);
        // SAFETY: caller guarantees `lock` is a live `CacheAwarePushLock` with 32 slots.
        let slot = unsafe { slot_ptr.read() };
        // SAFETY: `slot` points to an `EX_PUSH_LOCK` inside `lock` held exclusively.
        release(unsafe { &*slot }, pushlock::release_exclusive);
    }
}

/// `ExAcquireCacheAwarePushLockSharedEx`: acquire the current processor's
/// slot of `lock` shared and return that slot pointer for
/// [`ExReleaseCacheAwarePushLockSharedEx`].
///
/// # Safety
/// `lock` is a live cache-aware push lock.
pub(crate) unsafe extern "C" fn ExAcquireCacheAwarePushLockSharedEx(
    lock: *mut core::ffi::c_void,
    _flags: u32,
) -> *mut EX_PUSH_LOCK {
    let idx = (crate::kcore::pcr::current_processor() as usize) % CACHE_AWARE_SLOTS;
    let slot_ptr = lock
        .wrapping_byte_add(core::mem::offset_of!(CacheAwarePushLock, locks))
        .cast::<*mut EX_PUSH_LOCK>()
        .wrapping_add(idx);
    // SAFETY: caller guarantees `lock` is a live `CacheAwarePushLock` and `idx < CACHE_AWARE_SLOTS`.
    let slot = unsafe { slot_ptr.read() };
    // SAFETY: `slot` points to an initialized `EX_PUSH_LOCK` inside `lock`.
    acquire(unsafe { &*slot }, Access::Shared);
    slot
}

/// `ExReleaseCacheAwarePushLockSharedEx`: release the per-CPU push lock slot
/// previously returned by [`ExAcquireCacheAwarePushLockSharedEx`].
///
/// # Safety
/// `slot` was returned by `ExAcquireCacheAwarePushLockSharedEx` and is held
/// shared by the caller.
pub(crate) unsafe extern "C" fn ExReleaseCacheAwarePushLockSharedEx(
    slot: *mut EX_PUSH_LOCK,
    _flags: u32,
) {
    // SAFETY: per the contract.
    release(unsafe { &*slot }, pushlock::release_shared);
}

/// `ExInitializeAutoExpandPushLock`: initialise a 16-byte
/// `EX_AUTO_EXPAND_PUSH_LOCK` in unexpanded push-lock mode.
///
/// # Safety
/// `lock` points to 16 writable bytes.
pub(crate) unsafe extern "C" fn ExInitializeAutoExpandPushLock(
    lock: *mut core::ffi::c_void,
    flags: u32,
) {
    if lock.is_null() {
        return;
    }
    let words = lock.cast::<u64>();
    let second = words.wrapping_add(1);
    // SAFETY: caller guarantees `lock` points to 16 writable bytes (word 0).
    unsafe { words.write(0) };
    // SAFETY: caller guarantees `lock` points to 16 writable bytes (word 1).
    unsafe { second.write(if flags & 1 == 0 { 4 } else { 0 }) };
}

/// `ExCleanupAutoExpandPushLock`: release any expanded storage of `lock`.
/// Unexpanded auto-expand push locks hold no auxiliary allocations.
///
/// # Safety
/// `lock` points to an initialised `EX_AUTO_EXPAND_PUSH_LOCK`.
pub(crate) unsafe extern "C" fn ExCleanupAutoExpandPushLock(
    _lock: *mut core::ffi::c_void,
    _flags: u32,
) {
}

/// `ExAcquireAutoExpandPushLockExclusive`: acquire `lock` exclusively.
///
/// # Safety
/// `lock` points to an initialised `EX_AUTO_EXPAND_PUSH_LOCK`.
pub(crate) unsafe extern "C" fn ExAcquireAutoExpandPushLockExclusive(
    lock: *mut core::ffi::c_void,
    _flags: u32,
) {
    // SAFETY: the first field of `EX_AUTO_EXPAND_PUSH_LOCK` is an `EX_PUSH_LOCK`.
    acquire(unsafe { &*lock.cast::<EX_PUSH_LOCK>() }, Access::Exclusive);
}

/// `ExReleaseAutoExpandPushLockExclusive`: release `lock` from exclusive ownership.
///
/// # Safety
/// `lock` is held exclusively by the caller.
pub(crate) unsafe extern "C" fn ExReleaseAutoExpandPushLockExclusive(
    lock: *mut core::ffi::c_void,
    _flags: u32,
) {
    // SAFETY: the first field of `EX_AUTO_EXPAND_PUSH_LOCK` is an `EX_PUSH_LOCK`.
    release(
        unsafe { &*lock.cast::<EX_PUSH_LOCK>() },
        pushlock::release_exclusive,
    );
}

/// `ExAcquireAutoExpandPushLockShared`: acquire `lock` shared and return an
/// opaque token (low bit set) for [`ExReleaseAutoExpandPushLockShared`].
///
/// # Safety
/// `lock` points to an initialised `EX_AUTO_EXPAND_PUSH_LOCK`.
pub(crate) unsafe extern "C" fn ExAcquireAutoExpandPushLockShared(
    lock: *mut core::ffi::c_void,
    _flags: u32,
) -> usize {
    // SAFETY: the first field of `EX_AUTO_EXPAND_PUSH_LOCK` is an `EX_PUSH_LOCK`.
    acquire(unsafe { &*lock.cast::<EX_PUSH_LOCK>() }, Access::Shared);
    (lock as usize) | 1
}

/// `ExReleaseAutoExpandPushLockShared`: release the shared lock identified by
/// `token` (returned by [`ExAcquireAutoExpandPushLockShared`]).
///
/// # Safety
/// `token` was returned by `ExAcquireAutoExpandPushLockShared` and is held shared.
pub(crate) unsafe extern "C" fn ExReleaseAutoExpandPushLockShared(token: usize, _flags: u32) {
    let lock = (token & !3) as *mut EX_PUSH_LOCK;
    // SAFETY: stripping the two low tag bits recovers the `EX_PUSH_LOCK` pointer.
    release(unsafe { &*lock }, pushlock::release_shared);
}

/// [`ExBlockOnAddressPushLock`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exblockonaddresspushlock):
/// wait on address-wait push lock `lock` until `*address != *compare_address`
/// or woken by [`ExUnblockOnAddressPushLockEx`] (`mup.sys`).
///
/// Unlike a mutex/condition variable, Windows' address-wait push lock is NOT
/// held by the caller: `*lock` starts at zero and tracks queued waiters (via
/// `ExBlockPushLock` / `ExTimedWaitForUnblockPushLock` in `ntoskrnl.exe`).
///
/// # Safety
/// `lock` is a live `EX_PUSH_LOCK`; `address` and `compare_address` are
/// readable for `address_size` bytes; `timeout` is null or points to a
/// readable `i64`.
pub(crate) unsafe extern "C" fn ExBlockOnAddressPushLock(
    lock: *mut EX_PUSH_LOCK,
    address: *mut core::ffi::c_void,
    compare_address: *mut core::ffi::c_void,
    address_size: usize,
    timeout: *const i64,
) -> nk_ntabi::status::NTSTATUS {
    use nk_ntabi::status::{STATUS_INVALID_PARAMETER, STATUS_SUCCESS, STATUS_TIMEOUT};

    if lock.is_null()
        || address.is_null()
        || compare_address.is_null()
        || !matches!(address_size, 1 | 2 | 4 | 8)
    {
        return STATUS_INVALID_PARAMETER;
    }

    let Ok(event) = crate::kcore::Event::try_boxed(crate::kcore::EventKind::Notification, false)
    else {
        return nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES;
    };
    let Ok(slot) = crate::memory::pool::PoolArc::try_new(
        u32::from_le_bytes(*b"ExAw"),
        AddrWaitSlot {
            lock_addr: lock.addr(),
            event,
            next: UnsafeCell::new(core::ptr::null()),
        },
    ) else {
        return nk_ntabi::status::STATUS_INSUFFICIENT_RESOURCES;
    };
    // Snapshot `*compare_address` at caller's IRQL (`<= APC_LEVEL`) before
    // taking any `DISPATCH_LEVEL` spinlock so paged-pool operands never fault
    // under `ADDR_WAITERS`.
    // SAFETY: checked non-null and valid `address_size` above.
    let expected = unsafe { read_addr_value(compare_address, address_size) };

    let list_ref = crate::memory::pool::PoolArc::into_raw(slot.clone());

    {
        let mut list = ADDR_WAITERS.lock();
        // Publish waiter presence in `*lock` and link `list_ref` under
        // `ADDR_WAITERS`, then drop `ADDR_WAITERS` before reading `*address`.
        // SAFETY: `lock` is a live `EX_PUSH_LOCK` per contract.
        let w = unsafe { &*lock };
        let cur = w.load(Ordering::Relaxed);
        w.store(cur.saturating_add(1), Ordering::Release);
        let next_ptr = UnsafeCell::raw_get(
            list_ref
                .wrapping_byte_add(core::mem::offset_of!(AddrWaitSlot, next))
                .cast::<UnsafeCell<*const AddrWaitSlot>>(),
        );
        // SAFETY: `list_ref` is not yet in any list; `ADDR_WAITERS` is held.
        unsafe { next_ptr.write(list.head) };
        list.head = list_ref;
    }
    // Full Dekker fence pairing with `ExUnblockOnAddressPushLockEx`'s `SeqCst`
    // fence + `*lock` load: either we observe the new `*address` below, or the
    // unblocker observes `*lock != 0` and wakes `list_ref`.
    core::sync::atomic::fence(Ordering::SeqCst);
    // SAFETY: checked non-null and valid `address_size` above; IRQL <= APC_LEVEL.
    let actual = unsafe { read_addr_value(address, address_size) };
    let st = if actual == expected {
        // SAFETY: `timeout` is null or points to a readable due time per caller contract.
        let due = unsafe { (!timeout.is_null()).then(|| timeout.read_unaligned()) };
        slot.event.as_ref().wait(due) as i32
    } else {
        STATUS_SUCCESS
    };
    let unlinked = {
        let mut list = ADDR_WAITERS.lock();
        let mut prev: *const AddrWaitSlot = core::ptr::null();
        let mut cur = list.head;
        let mut found = false;
        while !cur.is_null() {
            let cur_next_ptr = UnsafeCell::raw_get(
                cur.wrapping_byte_add(core::mem::offset_of!(AddrWaitSlot, next))
                    .cast::<UnsafeCell<*const AddrWaitSlot>>(),
            );
            // SAFETY: every linked node holds a `PoolArc` ref under `ADDR_WAITERS`.
            let next = unsafe { cur_next_ptr.read() };
            if cur == list_ref {
                if prev.is_null() {
                    list.head = next;
                } else {
                    let prev_next_ptr = UnsafeCell::raw_get(
                        prev.wrapping_byte_add(core::mem::offset_of!(AddrWaitSlot, next))
                            .cast::<UnsafeCell<*const AddrWaitSlot>>(),
                    );
                    // SAFETY: `prev` is a live linked node under `ADDR_WAITERS`.
                    unsafe { prev_next_ptr.write(next) };
                }
                // SAFETY: `cur` is unlinked under `ADDR_WAITERS`.
                unsafe { cur_next_ptr.write(core::ptr::null()) };
                // SAFETY: `lock` is live until `ExBlockOnAddressPushLock` returns.
                let w = unsafe { &*lock };
                let prev_cnt = w.load(Ordering::Relaxed);
                w.store(prev_cnt.saturating_sub(1), Ordering::Release);
                found = true;
                break;
            }
            prev = cur;
            cur = next;
        }
        found
    };
    if unlinked {
        // SAFETY: we reclaimed the list's `PoolArc` ref; drop outside the lock.
        drop(unsafe { crate::memory::pool::PoolArc::from_raw(list_ref) });
    } else if actual != expected || st == STATUS_TIMEOUT {
        // An unblocker popped our bailing-out or timed-out slot before we could
        // unlink it. Forward one wake so a single-waiter
        // `ExUnblockOnAddressPushLockEx(_, 1)` cannot strand another sleeping
        // waiter on the same address lock.
        // SAFETY: `lock` is a live `EX_PUSH_LOCK` per caller contract.
        unblock_on_address(unsafe { &*lock }, 1);
    }
    if st == STATUS_TIMEOUT {
        STATUS_TIMEOUT
    } else {
        STATUS_SUCCESS
    }
}

/// [`ExUnblockOnAddressPushLockEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exunblockonaddresspushlockex):
/// wake thread(s) blocked on `lock` via [`ExBlockOnAddressPushLock`] (`mup.sys`).
///
/// Two-parameter Windows 10 ABI (`ExUnblockOnAddressPushLockEx`, driver-observed
/// via `mup.sys`; see `doc/BUGS.md`): `(PushLock, Flags)` where `Flags` is a
/// reserved bitmask (`0..=3`, bit 0 unblocking one waiter vs. all).
///
/// # Safety
/// `lock` is null or points to a live `EX_PUSH_LOCK`.
pub(crate) unsafe extern "C" fn ExUnblockOnAddressPushLockEx(lock: *mut EX_PUSH_LOCK, flags: u32) {
    if lock.is_null() {
        return;
    }
    // SAFETY: per the contract.
    unblock_on_address(unsafe { &*lock }, flags);
}
