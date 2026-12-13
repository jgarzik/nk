//! [Run-down protection](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/run-down-protection):
//! a word of the driver's memory that counts the threads using an
//! object and lets its owner wait for them to be done. The word's
//! values are `nk_executive::rundown`'s, Windows' own; here each change is one
//! atomic operation through the driver's pointer.
//!
//! The thread that runs an object down while it has holders sleeps on
//! an event in a block on its own stack, whose address the word then
//! holds; the release that counts the block down to nothing wakes it.
//! The word is left that way, as on Windows, until the driver
//! initialises it again.
//!
//! The cache-aware kind is a word a processor. NK has one group of
//! processors and counts those that are running; the lines the words
//! lie on are [`CACHE_LINE`] bytes.

#![allow(non_snake_case)]

pub(super) use crate::kcore::{pcr, smp, wait};
#[cfg(feature = "selftest")]
pub(super) use crate::memory::pool;
pub(super) use core::ffi::c_void;
pub(super) use core::mem::MaybeUninit;
pub(super) use core::sync::atomic::{AtomicUsize, Ordering};
use nk_executive::rundown::{self, Release};
pub(super) use nk_ntabi::ex::{EX_RUNDOWN_REF, EX_RUNDOWN_REF_CACHE_AWARE};
pub(super) use nk_ntabi::ke::KEVENT;

/// The bytes of a cache line on the processors NK runs on, which is
/// what `KeGetRecommendedSharedDataAlignment` answers.
pub(crate) const CACHE_LINE: u32 = 64;

/// What Windows puts in `PoolToFree` of a cache-aware block whose
/// memory is the caller's.
pub(super) const NOT_FROM_POOL: usize = 0x0BAD_CA11;

/// A thread waiting for an object's holders to be done: on its stack
/// while it sleeps.
#[repr(C)]
pub(super) struct Block {
    /// The holders still to release.
    // ATOMIC(lock): EX_RUNDOWN_REF active holder count and rundown wait bit
    pub(super) count: AtomicUsize,
    /// What the thread sleeps on.
    event: KEVENT,
}

pub(super) fn acquire(word: &AtomicUsize) -> u8 {
    acquire_ex(word, 1)
}

pub(super) fn acquire_ex(word: &AtomicUsize, count: u32) -> u8 {
    let mut old = word.load(Ordering::Relaxed);
    loop {
        let Some(new) = rundown::acquire_ex(old, count) else {
            return 0;
        };
        match word.compare_exchange_weak(old, new, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return 1,
            Err(now) => old = now,
        }
    }
}

pub(super) fn release(word: &AtomicUsize) {
    release_ex(word, 1);
}

pub(super) fn release_ex(word: &AtomicUsize, count: u32) {
    if count == 0 {
        return;
    }
    let mut old = word.load(Ordering::Acquire);
    loop {
        match rundown::release_ex(old, count) {
            Release::Store(new) => {
                match word.compare_exchange_weak(old, new, Ordering::AcqRel, Ordering::Acquire) {
                    Ok(_) => return,
                    Err(now) => old = now,
                }
            }
            Release::CountDown(block) => {
                let block = block as *mut Block;
                // SAFETY: the word names the stack `Block` of a sleeping waiter
                // that stays alive until its count reaches zero.
                let prev = unsafe { (*block).count.fetch_sub(count as usize, Ordering::AcqRel) };
                if prev == count as usize {
                    let event = block
                        .wrapping_byte_add(core::mem::offset_of!(Block, event))
                        .cast::<KEVENT>();
                    // SAFETY: this release brought `count` to zero so the waiter is still
                    // sleeping on `event`.
                    unsafe { wait::set_event_raw(event, 0) };
                }
                return;
            }
            Release::NotHeld => crate::debug::bugcheck(format_args!(
                "run-down protection at {:p} was released after the object was run down",
                word.as_ptr()
            )),
        }
    }
}

/// A block for the calling thread to sleep on, in `storage`.
pub(super) fn block(storage: &mut MaybeUninit<Block>) -> *mut Block {
    let block = storage.as_mut_ptr();
    let count_slot = block
        .wrapping_byte_add(core::mem::offset_of!(Block, count))
        .cast::<AtomicUsize>();
    // SAFETY: `storage` is this frame's uninitialized `Block`, not yet published.
    unsafe { count_slot.write(AtomicUsize::new(0)) };
    let event_slot = block
        .wrapping_byte_add(core::mem::offset_of!(Block, event))
        .cast::<KEVENT>();
    // SAFETY: `storage` is this frame's uninitialized `Block`, not yet published.
    unsafe {
        wait::init_event_raw(event_slot, crate::kcore::EventKind::Synchronization, false);
    }
    block
}

/// Sleep until the last holder has counted `block` down.
///
/// # Safety
/// `block` is the calling thread's, from [`block`].
pub(super) unsafe fn sleep(block: *mut Block) {
    let event = block
        .wrapping_byte_add(core::mem::offset_of!(Block, event))
        .cast();
    // SAFETY: `block` is the calling thread's initialized stack `Block`; its frame
    // remains live until `wait::wait` returns.
    unsafe { wait::wait(Some(event), None) };
}

/// Owned kernel-internal run-down protection backed by one `AtomicUsize`
/// using the exact [`nk_executive::rundown`] encoding.
// ATOMIC(lock): owned kernel-internal rundown refcount and wait-block pointer
pub(crate) struct Rundown(AtomicUsize);

/// Lifetime-bound RAII guard holding one run-down protection reference on a
/// [`Rundown`].
#[must_use = "dropping the guard immediately releases rundown protection"]
pub(crate) struct RundownRef<'a> {
    rundown: &'a Rundown,
    _not_send: core::marker::PhantomData<*mut ()>,
}

impl Drop for RundownRef<'_> {
    #[inline]
    fn drop(&mut self) {
        crate::kcore::thread::guard_leave();
        release(&self.rundown.0);
    }
}

/// Owned RAII guard holding both a [`crate::memory::pool::PoolArc`] reference to
/// `T` and one run-down protection reference on a [`Rundown`] field inside `T`.
///
/// The rundown reference is always released before the `PoolArc<T>` is dropped.
#[must_use = "dropping the guard immediately releases rundown protection"]
pub(crate) struct ArcRundownGuard<T> {
    owner: crate::memory::pool::PoolArc<T>,
    field: fn(&T) -> &Rundown,
    _not_send: core::marker::PhantomData<*mut ()>,
}

impl<T> ArcRundownGuard<T> {
    /// Try to acquire run-down protection on `field(&owner)`. Returns `None`
    /// once rundown has begun.
    #[inline]
    pub(crate) fn try_acquire(
        owner: crate::memory::pool::PoolArc<T>,
        field: fn(&T) -> &Rundown,
    ) -> Option<Self> {
        (acquire(&field(&owner).0) != 0).then(|| {
            crate::kcore::thread::guard_enter();
            Self {
                owner,
                field,
                _not_send: core::marker::PhantomData,
            }
        })
    }
}

impl<T> core::ops::Deref for ArcRundownGuard<T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &T {
        &self.owner
    }
}

impl<T> Drop for ArcRundownGuard<T> {
    #[inline]
    fn drop(&mut self) {
        crate::kcore::thread::guard_leave();
        release(&(self.field)(&self.owner).0);
    }
}

/// Owned RAII guard holding both an [`alloc::sync::Arc`] reference to `T`
/// and one run-down protection reference on a [`Rundown`] field inside `T`.
///
/// The rundown reference is always released before the `Arc<T>` is dropped.
#[must_use = "dropping the guard immediately releases rundown protection"]
pub(crate) struct OwnedRundownGuard<T> {
    owner: alloc::sync::Arc<T>,
    field: fn(&T) -> &Rundown,
    _not_send: core::marker::PhantomData<*mut ()>,
}

impl<T> OwnedRundownGuard<T> {
    /// Try to acquire run-down protection on `field(&owner)`. Returns `None`
    /// once rundown has begun.
    #[inline]
    pub(crate) fn try_acquire(
        owner: alloc::sync::Arc<T>,
        field: fn(&T) -> &Rundown,
    ) -> Option<Self> {
        (acquire(&field(&owner).0) != 0).then(|| {
            crate::kcore::thread::guard_enter();
            Self {
                owner,
                field,
                _not_send: core::marker::PhantomData,
            }
        })
    }
}

impl<T> core::ops::Deref for OwnedRundownGuard<T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &T {
        &self.owner
    }
}

impl<T> Drop for OwnedRundownGuard<T> {
    #[inline]
    fn drop(&mut self) {
        crate::kcore::thread::guard_leave();
        release(&(self.field)(&self.owner).0);
    }
}

impl Rundown {
    /// Create a live, un-drained run-down protection word with zero holders.
    pub(crate) const fn new() -> Self {
        Self(AtomicUsize::new(0))
    }

    /// Create a pre-drained run-down protection word (`ACTIVE` set, refusing
    /// acquires until [`Self::reinit`]).
    pub(crate) const fn new_drained() -> Self {
        Self(AtomicUsize::new(rundown::ACTIVE))
    }

    /// Re-arm a previously drained run-down protection word with zero holders.
    #[inline]
    pub(crate) fn reinit(&self) {
        self.0.store(0, Ordering::Release);
    }

    /// Acquire one unguarded hold for split C-ABI acquire/release pairs
    /// (`PsAcquireProcessExitSynchronization`).
    #[inline]
    pub(crate) fn try_acquire_raw(&self) -> bool {
        acquire(&self.0) != 0
    }

    /// Release one hold acquired by [`Self::try_acquire_raw`].
    #[inline]
    pub(crate) fn release_raw(&self) {
        release(&self.0);
    }

    /// Try to acquire a lifetime-bound [`RundownRef`]; returns `None` once
    /// rundown has begun.
    #[inline]
    pub(crate) fn try_acquire(&self) -> Option<RundownRef<'_>> {
        (acquire(&self.0) != 0).then(|| {
            crate::kcore::thread::guard_enter();
            RundownRef {
                rundown: self,
                _not_send: core::marker::PhantomData,
            }
        })
    }

    /// `true` once rundown has been initiated (`SeqCst` load for Dekker pairs).
    #[inline]
    pub(crate) fn is_running_down_seqcst(&self) -> bool {
        (self.0.load(Ordering::SeqCst) & rundown::ACTIVE) != 0
    }

    /// Initiate rundown and wait at `<= APC_LEVEL` until every active holder
    /// has been dropped.
    ///
    /// Returns `true` to the single caller that transitioned the word into
    /// rundown and drained all holders, or `false` immediately if another
    /// caller had already initiated rundown (which may **still** be draining
    /// holders — callers that may race must wait on a companion completion
    /// event before tearing down protected state).
    #[must_use = "returning `false` means another caller may still be draining holders"]
    pub(crate) fn wait_for_release(&self) -> bool {
        wait_word(&self.0)
    }

    /// Initiate rundown and wait at `<= APC_LEVEL` until every active holder
    /// has been dropped, for callers that serialize teardown externally (e.g.
    /// after exclusively unlinking the owning slot under a lock) so no second
    /// caller can concurrently enter rundown.
    pub(crate) fn drain_exclusive(&self) {
        let _won = wait_word(&self.0);
    }
}

/// Transition `word` into rundown (`ACTIVE`) and sleep until all holders
/// release. Returns `true` to the single caller that initiated rundown, or
/// `false` if `ACTIVE` was already set.
pub(super) fn wait_word(word: &AtomicUsize) -> bool {
    let mut storage = MaybeUninit::uninit();
    let mut mine = core::ptr::null_mut::<Block>();
    let mut old = word.load(Ordering::Relaxed);
    loop {
        if old & rundown::ACTIVE != 0 {
            // Run down already.
            return false;
        }
        let new = if old == 0 {
            rundown::ACTIVE
        } else {
            if mine.is_null() {
                mine = block(&mut storage);
            }
            // SAFETY: the block is this frame's and not yet published.
            unsafe {
                (*mine)
                    .count
                    .store(rundown::holders(old).cast_unsigned(), Ordering::Relaxed)
            };
            rundown::waited_for(mine.addr())
        };
        // `SeqCst` pairs with callers that update an accompanying counter and
        // check `is_running_down_seqcst()` before publishing new work.
        match word.compare_exchange_weak(old, new, Ordering::SeqCst, Ordering::Relaxed) {
            Ok(_) if old == 0 => return true,
            Ok(_) => {
                // SAFETY: the block is this frame's, and now the word's.
                unsafe { sleep(mine) };
                // Clear the stack block pointer before `storage` goes out of
                // scope so the run-down word holds plain `rundown::ACTIVE`.
                word.store(rundown::ACTIVE, Ordering::Release);
                return true;
            }
            Err(now) => old = now,
        }
    }
}

/// The word, of a cache-aware block, of the processor at `index`.
///
/// # Safety
/// `block` points to an initialised cache-aware block with that many
/// words.
pub(super) unsafe fn word_at<'a>(
    block: *mut EX_RUNDOWN_REF_CACHE_AWARE,
    index: u32,
) -> &'a AtomicUsize {
    // SAFETY: caller guarantees `block` is an initialized `EX_RUNDOWN_REF_CACHE_AWARE`.
    let stride = unsafe { (*block).RunRefSize } as usize;
    // SAFETY: caller guarantees `block` is an initialized `EX_RUNDOWN_REF_CACHE_AWARE`.
    let base = unsafe { (*block).RunRefs };
    let slot = base.wrapping_byte_add(stride * index as usize);
    // SAFETY: caller guarantees `index < block.Number` and `RunRefs` holds valid `AtomicUsize` slots.
    unsafe { &*slot }
}

/// The word the calling thread uses now: its processor's.
///
/// # Safety
/// As [`word_at`].
pub(super) unsafe fn word_here<'a>(block: *mut EX_RUNDOWN_REF_CACHE_AWARE) -> &'a AtomicUsize {
    // SAFETY: caller guarantees `block` is an initialized `EX_RUNDOWN_REF_CACHE_AWARE`.
    let number = unsafe { (*block).Number };
    let index = rundown::word_of(pcr::current_processor(), number);
    // SAFETY: `index < number` by `rundown::word_of` and `block` holds `number` words.
    unsafe { word_at(block, index) }
}

/// Fill in a cache-aware block's header and clear its words.
///
/// # Safety
/// `block` is writable, and the words named are too.
pub(super) unsafe fn set_up(
    block: *mut EX_RUNDOWN_REF_CACHE_AWARE,
    run_refs: *mut EX_RUNDOWN_REF,
    words: rundown::Words,
    pool_to_free: *mut c_void,
) {
    // SAFETY: caller guarantees `block` is writable `EX_RUNDOWN_REF_CACHE_AWARE` storage.
    unsafe {
        block.write(EX_RUNDOWN_REF_CACHE_AWARE {
            RunRefs: run_refs,
            PoolToFree: pool_to_free,
            RunRefSize: words.stride,
            Number: words.number,
        });
    }
    for index in 0..words.number {
        // SAFETY: `block` was just initialized with `words.number` writable per-CPU words.
        let slot = unsafe { word_at(block, index) };
        slot.store(0, Ordering::Release);
    }
}

/// Byte size required for a cache-aware rundown protection block on this machine.
pub(crate) fn cache_aware_size() -> usize {
    #[expect(clippy::cast_possible_truncation, reason = "CPU count is at most 64")]
    let cpus = smp::online_count() as u32;
    rundown::cache_aware_size(cpus, CACHE_LINE)
}

#[cfg(feature = "selftest")]
/// The reference the test's two threads share.
static SHARED: AtomicUsize = AtomicUsize::new(0);
#[cfg(feature = "selftest")]
/// The cache-aware block they share.
static SHARED_BLOCK: AtomicUsize = AtomicUsize::new(0);
#[cfg(feature = "selftest")]
/// How many waits for run-down have returned.
static RUN_DOWN: AtomicUsize = AtomicUsize::new(0);

#[cfg(feature = "selftest")]
#[allow(deprecated)]
pub(super) fn waiter(cache_aware: usize) {
    if cache_aware == 0 {
        // SAFETY: `SHARED` is a live static `EX_RUNDOWN_REF` for the test duration.
        unsafe {
            super::exports::ExWaitForRundownProtectionRelease(
                core::ptr::from_ref(&SHARED).cast_mut(),
            )
        };
    } else {
        let block = core::ptr::with_exposed_provenance_mut(SHARED_BLOCK.load(Ordering::Acquire));
        // SAFETY: `SHARED_BLOCK` stays allocated by `self_test` until this thread exits.
        unsafe { super::exports::ExWaitForRundownProtectionReleaseCacheAware(block) };
    }
    RUN_DOWN.fetch_add(1, Ordering::AcqRel);
}

#[cfg(feature = "selftest")]
/// Start a thread that runs the shared object down, and wait until it
/// has closed the door: `closed` says so.
fn run_down(cache_aware: bool, closed: impl Fn() -> bool) -> Result<(), &'static str> {
    use crate::kcore::thread;
    thread::create(
        waiter,
        usize::from(cache_aware),
        thread::NORMAL_PRIORITY,
        thread::ANYWHERE,
    )?;
    if !super::stress::until(super::stress::PROMPT_MS, closed) {
        return Err("a wait for run-down did not close the protection to new holders");
    }
    Ok(())
}

#[cfg(feature = "selftest")]
#[allow(deprecated)]
/// Holders are counted, nobody gets in once run-down has begun, and the
/// thread that runs an object down sleeps until the last holder lets
/// go; for the plain kind and the cache-aware one, allocated and in a
/// buffer of the caller's. Returns the words of the cache-aware block.
pub(crate) fn self_test() -> Result<u32, &'static str> {
    use super::stress;
    let before = crate::kcore::thread::count();
    let reference = core::ptr::from_ref(&SHARED).cast_mut();
    RUN_DOWN.store(0, Ordering::Release);
    SHARED.store(7, Ordering::Release);
    // SAFETY: `SHARED` is a static `EX_RUNDOWN_REF` exclusively used by this test.
    unsafe { super::exports::ExInitializeRundownProtection(reference) };
    // SAFETY: `SHARED` was just initialized above.
    let acq1 = unsafe { super::exports::ExAcquireRundownProtection(reference) };
    // SAFETY: `SHARED` is initialized and not running down.
    let acq2 = unsafe { super::exports::ExAcquireRundownProtection(reference) };
    if acq1 != 1 || acq2 != 1 || SHARED.load(Ordering::Acquire) != 4 {
        return Err("two holders are not counted two to the word");
    }
    // SAFETY: releases one of the two holds acquired above.
    unsafe { super::exports::ExReleaseRundownProtection(reference) };
    run_down(false, || SHARED.load(Ordering::Acquire) & 1 != 0)?;
    // SAFETY: `SHARED` is a live static `EX_RUNDOWN_REF` now running down.
    let acq_after = unsafe { super::exports::ExAcquireRundownProtection(reference) };
    if RUN_DOWN.load(Ordering::Acquire) != 0 || acq_after != 0 {
        return Err("run-down did not wait for a holder, or let a new one in");
    }
    // SAFETY: releases the second hold acquired above, waking `waiter`.
    unsafe { super::exports::ExReleaseRundownProtection(reference) };
    if !stress::until(stress::PROMPT_MS, || RUN_DOWN.load(Ordering::Acquire) == 1) {
        return Err("the last release did not wake the thread running the object down");
    }
    stress::ended(before);
    // Regression: after waiting out holders, the rundown word must
    // be reset to plain `rundown::ACTIVE` (`1`), never leaving a dangling
    // stack waiter pointer behind.
    if SHARED.load(Ordering::Acquire) != 1 {
        return Err("ExWaitForRundownProtectionRelease left non-ACTIVE pointer in rundown word");
    }
    // With nobody inside there is nothing to wait for.
    // SAFETY: `waiter` exited; `SHARED` is exclusively owned by this test.
    unsafe { super::exports::ExInitializeRundownProtection(reference) };
    // SAFETY: `SHARED` is an initialized static `EX_RUNDOWN_REF`.
    unsafe { super::exports::ExWaitForRundownProtectionRelease(reference) };
    // SAFETY: `SHARED` is a live static `EX_RUNDOWN_REF`.
    let acq_empty = unsafe { super::exports::ExAcquireRundownProtection(reference) };
    if SHARED.load(Ordering::Acquire) != 1 || acq_empty != 0 {
        return Err("an object with no holders was not run down at once");
    }

    // The cache-aware kind, from the pool.
    let block =
        super::exports::ExAllocateCacheAwareRundownProtection(0, u32::from_le_bytes(*b"Test"));
    if block.is_null() {
        return Err("no memory for a cache-aware block");
    }
    // SAFETY: `block` was just returned non-null by `ExAllocateCacheAwareRundownProtection`.
    let words = unsafe { (*block).Number };
    // SAFETY: `block` is an initialized `EX_RUNDOWN_REF_CACHE_AWARE`.
    let run_refs = unsafe { (*block).RunRefs };
    if words as usize != smp::online_count() || run_refs.addr() % 8 != 0 {
        // SAFETY: `block` came from `ExAllocateCacheAwareRundownProtection`.
        unsafe { super::exports::ExFreeCacheAwareRundownProtection(block) };
        return Err("a cache-aware block does not have a word a processor");
    }
    SHARED_BLOCK.store(block.expose_provenance(), Ordering::Release);
    // SAFETY: `block` is an initialized cache-aware rundown block.
    let acquired = unsafe { super::exports::ExAcquireRundownProtectionCacheAware(block) };
    let closed = || {
        (0..words).all(|index| {
            // SAFETY: `index < words` and `block` stays live until after `stress::ended`.
            let slot = unsafe { word_at(block, index) };
            slot.load(Ordering::Acquire) & 1 != 0
        })
    };
    let result = run_down(true, closed).and_then(|()| {
        // SAFETY: `block` is a live cache-aware block now running down.
        let acq_closed = unsafe { super::exports::ExAcquireRundownProtectionCacheAware(block) };
        if acquired != 1 || RUN_DOWN.load(Ordering::Acquire) != 1 || acq_closed != 0 {
            return Err("cache-aware run-down did not wait for a holder, or let one in");
        }
        // SAFETY: releases the hold acquired above.
        unsafe { super::exports::ExReleaseRundownProtectionCacheAware(block) };
        if !stress::until(stress::PROMPT_MS, || RUN_DOWN.load(Ordering::Acquire) == 2) {
            return Err("the last cache-aware release did not wake the thread running down");
        }
        Ok(())
    });
    stress::ended(before);
    if result.is_ok() {
        // SAFETY: `waiter` exited; `block` finished running down.
        unsafe { super::exports::ExReInitializeRundownProtectionCacheAware(block) };
    }
    // SAFETY: `block` is a live cache-aware rundown block.
    let again = unsafe { super::exports::ExAcquireRundownProtectionCacheAware(block) };
    if again == 1 {
        // SAFETY: releases the hold acquired immediately above.
        unsafe { super::exports::ExReleaseRundownProtectionCacheAware(block) };
    }
    // SAFETY: `waiter` exited and no holds remain on `block`.
    unsafe { super::exports::ExFreeCacheAwareRundownProtection(block) };
    result?;
    if again != 1 {
        return Err("a cache-aware block let nobody in after it was initialised again");
    }

    // And in memory of the caller's.
    let size = super::exports::ExSizeOfRundownProtectionCacheAware();
    let Ok(mut buffer_block) = pool::PoolBlock::try_alloc(size, u32::from_le_bytes(*b"Test"))
    else {
        return Err("no memory for a caller's cache-aware block");
    };
    let buffer = buffer_block.as_mut_ptr();
    let own = buffer.cast::<EX_RUNDOWN_REF_CACHE_AWARE>();
    // SAFETY: `buffer` is writable for `size` bytes returned by `ExSizeOfRundownProtectionCacheAware`.
    unsafe { super::exports::ExInitializeRundownProtectionCacheAware(own, size) };
    // SAFETY: `own` was just initialized above.
    let own_refs = unsafe { (*own).RunRefs };
    // SAFETY: `own` was just initialized above.
    let own_num = unsafe { (*own).Number };
    // SAFETY: `own` was just initialized above.
    let own_stride = unsafe { (*own).RunRefSize };
    let last = own_refs.wrapping_byte_add((own_num as usize - 1) * own_stride as usize);
    let fits = own_refs.addr() >= buffer.addr() + rundown::CACHE_AWARE_HEADER
        && last.addr() + 8 <= buffer.addr() + size;
    // SAFETY: `own` is an initialized cache-aware rundown block.
    let works = unsafe { super::exports::ExAcquireRundownProtectionCacheAware(own) } == 1;
    if works {
        // SAFETY: releases the hold acquired above.
        unsafe { super::exports::ExReleaseRundownProtectionCacheAware(own) };
    }
    // SAFETY: `own` is an initialized cache-aware rundown block.
    unsafe { super::exports::ExWaitForRundownProtectionReleaseCacheAware(own) };
    // SAFETY: `own` is a live cache-aware rundown block.
    let shut = unsafe { super::exports::ExAcquireRundownProtectionCacheAware(own) } == 0;
    // SAFETY: `own` is an initialized `EX_RUNDOWN_REF_CACHE_AWARE`.
    let pool_to_free = unsafe { (*own).PoolToFree };
    let marked = pool_to_free.addr() == NOT_FROM_POOL && own_num == words;
    drop(buffer_block);
    if !(fits && works && shut && marked) {
        return Err("a cache-aware block in the caller's buffer is not laid out or run down");
    }
    Ok(words)
}
