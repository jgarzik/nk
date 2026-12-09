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

use crate::kcore::{pcr, smp, wait};
use crate::memory::pool;
use core::ffi::c_void;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicUsize, Ordering};
use nk_executive::rundown::{self, Release};
use nk_ntabi::ex::{EX_RUNDOWN_REF, EX_RUNDOWN_REF_CACHE_AWARE};
use nk_ntabi::ke::KEVENT;

/// The bytes of a cache line on the processors NK runs on, which is
/// what `KeGetRecommendedSharedDataAlignment` answers.
pub(crate) const CACHE_LINE: u32 = 64;

/// What Windows puts in `PoolToFree` of a cache-aware block whose
/// memory is the caller's.
const NOT_FROM_POOL: usize = 0x0BAD_CA11;

/// A thread waiting for an object's holders to be done: on its stack
/// while it sleeps.
#[repr(C)]
struct Block {
    /// The holders still to release.
    // ATOMIC(lock): EX_RUNDOWN_REF active holder count and rundown wait bit
    count: AtomicUsize,
    /// What the thread sleeps on.
    event: KEVENT,
}

fn acquire(word: &AtomicUsize) -> u8 {
    acquire_ex(word, 1)
}

fn acquire_ex(word: &AtomicUsize, count: u32) -> u8 {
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

fn release(word: &AtomicUsize) {
    release_ex(word, 1);
}

fn release_ex(word: &AtomicUsize, count: u32) {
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
fn block(storage: &mut MaybeUninit<Block>) -> *mut Block {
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
unsafe fn sleep(block: *mut Block) {
    let event = block
        .wrapping_byte_add(core::mem::offset_of!(Block, event))
        .cast();
    // SAFETY: `block` is the calling thread's initialized stack `Block`; its frame
    // remains live until `wait::wait` returns.
    unsafe { wait::wait(Some(event), None) };
}

/// [`ExInitializeRundownProtection`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exinitializerundownprotection).
///
/// # Safety
/// `reference` is writable and nothing else is using it.
#[deprecated(note = "NT export shim; interior code must use `executive::rundown::Rundown`")]
pub(crate) unsafe extern "C" fn ExInitializeRundownProtection(reference: *mut EX_RUNDOWN_REF) {
    // SAFETY: per the contract; `EX_RUNDOWN_REF` is `AtomicUsize`.
    unsafe { &*reference }.store(0, Ordering::Release);
}

/// [`ExAcquireRundownProtection`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquirerundownprotection):
/// `TRUE` with a hold on the object, `FALSE` once it is being run down.
///
/// # Safety
/// `reference` points to initialised run-down protection.
#[deprecated(note = "NT export shim; interior code must use `executive::rundown::Rundown`")]
pub(crate) unsafe extern "C" fn ExAcquireRundownProtection(reference: *mut EX_RUNDOWN_REF) -> u8 {
    // SAFETY: per the contract; `EX_RUNDOWN_REF` is `AtomicUsize`.
    acquire(unsafe { &*reference })
}

/// [`ExAcquireRundownProtectionEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquirerundownprotectionex).
///
/// # Safety
/// `reference` points to initialised run-down protection.
pub(crate) unsafe extern "C" fn ExAcquireRundownProtectionEx(
    reference: *mut EX_RUNDOWN_REF,
    count: u32,
) -> u8 {
    // SAFETY: per the contract; `EX_RUNDOWN_REF` is `AtomicUsize`.
    acquire_ex(unsafe { &*reference }, count)
}

/// [`ExReleaseRundownProtection`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exreleaserundownprotection).
///
/// # Safety
/// The caller holds the protection `reference` points to.
#[deprecated(note = "NT export shim; interior code must use `executive::rundown::Rundown`")]
pub(crate) unsafe extern "C" fn ExReleaseRundownProtection(reference: *mut EX_RUNDOWN_REF) {
    // SAFETY: per the contract; `EX_RUNDOWN_REF` is `AtomicUsize`.
    release(unsafe { &*reference });
}

/// [`ExReleaseRundownProtectionEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exreleaserundownprotectionex).
///
/// # Safety
/// The caller holds `count` references on the protection `reference` points to.
pub(crate) unsafe extern "C" fn ExReleaseRundownProtectionEx(
    reference: *mut EX_RUNDOWN_REF,
    count: u32,
) {
    // SAFETY: per the contract; `EX_RUNDOWN_REF` is `AtomicUsize`.
    release_ex(unsafe { &*reference }, count);
}

/// [`ExReInitializeRundownProtection`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exreinitializerundownprotection).
///
/// # Safety
/// `reference` points to a rundown-protection structure that has finished running down.
pub(crate) unsafe extern "C" fn ExReInitializeRundownProtection(reference: *mut EX_RUNDOWN_REF) {
    // SAFETY: per the contract; `EX_RUNDOWN_REF` is `AtomicUsize`.
    unsafe { &*reference }.store(0, Ordering::Release);
}

/// [`ExRundownCompleted`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exrundowncompleted):
/// mark the rundown as complete so subsequent acquires fail immediately.
///
/// # Safety
/// `reference` points to a rundown-protection structure whose run-down has completed.
pub(crate) unsafe extern "C" fn ExRundownCompleted(reference: *mut EX_RUNDOWN_REF) {
    // SAFETY: per the contract; `EX_RUNDOWN_REF` is `AtomicUsize`.
    unsafe { &*reference }.store(rundown::ACTIVE, Ordering::Release);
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
fn wait_word(word: &AtomicUsize) -> bool {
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

/// [`ExWaitForRundownProtectionRelease`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exwaitforrundownprotectionrelease):
/// let nobody new in, and wait for the holders there are. For
/// `PASSIVE_LEVEL` and `APC_LEVEL`.
///
/// # Safety
/// `reference` points to initialised run-down protection that stays
/// valid until this returns.
#[deprecated(note = "NT export shim; interior code must use `executive::rundown::Rundown`")]
pub(crate) unsafe extern "C" fn ExWaitForRundownProtectionRelease(reference: *mut EX_RUNDOWN_REF) {
    // SAFETY: per the contract; `EX_RUNDOWN_REF` is `AtomicUsize`.
    let _ = wait_word(unsafe { &*reference });
}

/// The word, of a cache-aware block, of the processor at `index`.
///
/// # Safety
/// `block` points to an initialised cache-aware block with that many
/// words.
unsafe fn word_at<'a>(block: *mut EX_RUNDOWN_REF_CACHE_AWARE, index: u32) -> &'a AtomicUsize {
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
unsafe fn word_here<'a>(block: *mut EX_RUNDOWN_REF_CACHE_AWARE) -> &'a AtomicUsize {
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
unsafe fn set_up(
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

/// [`ExSizeOfRundownProtectionCacheAware`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exsizeofrundownprotectioncacheaware).
pub(crate) extern "C" fn ExSizeOfRundownProtectionCacheAware() -> usize {
    cache_aware_size()
}

/// [`ExInitializeRundownProtectionCacheAware`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exinitializerundownprotectioncacheaware):
/// lay the block out in the caller's buffer.
///
/// # Safety
/// `block` is writable for `size` bytes, which is what
/// `ExSizeOfRundownProtectionCacheAware` returned.
pub(crate) unsafe extern "C" fn ExInitializeRundownProtectionCacheAware(
    block: *mut EX_RUNDOWN_REF_CACHE_AWARE,
    size: usize,
) {
    let base = block.addr();
    let words = rundown::cache_aware_words(base, size, CACHE_LINE);
    let run_refs = block
        .wrapping_byte_add(words.first.wrapping_sub(base))
        .cast::<EX_RUNDOWN_REF>();
    // SAFETY: per the contract; the words lie within the buffer.
    unsafe {
        set_up(
            block,
            run_refs,
            words,
            nk_ntabi::ob::Handle(NOT_FROM_POOL).as_raw(),
        )
    };
}

/// [`ExAllocateCacheAwareRundownProtection`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatecacheawarerundownprotection):
/// a cache-aware block from the pool, or null without memory.
pub(crate) extern "C" fn ExAllocateCacheAwareRundownProtection(
    pool_type: u32,
    tag: u32,
) -> *mut EX_RUNDOWN_REF_CACHE_AWARE {
    let Ok(header_block) =
        pool::PoolBlock::try_alloc_with_tag(pool_type, rundown::CACHE_AWARE_HEADER, tag)
    else {
        return core::ptr::null_mut();
    };
    // The words alone, as a buffer of the caller's would hold them
    // after its header.
    let size = cache_aware_size() - rundown::CACHE_AWARE_HEADER;
    let Ok(memory_block) = pool::PoolBlock::try_alloc_with_tag(pool_type, size, tag) else {
        return core::ptr::null_mut();
    };
    let header = header_block.into_raw().cast::<EX_RUNDOWN_REF_CACHE_AWARE>();
    let memory = memory_block.into_raw();
    let mem_addr = memory.addr();
    let words = rundown::cache_aware_words(
        mem_addr - rundown::CACHE_AWARE_HEADER,
        size + rundown::CACHE_AWARE_HEADER,
        CACHE_LINE,
    );
    let run_refs = memory
        .wrapping_add(words.first.wrapping_sub(mem_addr))
        .cast::<EX_RUNDOWN_REF>();
    // SAFETY: both blocks are fresh; the words lie within the second.
    unsafe { set_up(header, run_refs, words, memory.cast()) };
    header
}

/// [`ExFreeCacheAwareRundownProtection`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exfreecacheawarerundownprotection).
///
/// # Safety
/// `block` came from `ExAllocateCacheAwareRundownProtection` and is not
/// used afterwards.
pub(crate) unsafe extern "C" fn ExFreeCacheAwareRundownProtection(
    block: *mut EX_RUNDOWN_REF_CACHE_AWARE,
) {
    // SAFETY: caller guarantees `block` came from `ExAllocateCacheAwareRundownProtection`.
    let backing = unsafe { (*block).PoolToFree };
    // SAFETY: `backing` is the per-CPU backing pool block allocated alongside `block`.
    drop(unsafe { pool::PoolBlock::adopt(backing.cast()) });
    // SAFETY: `block` is the header pool block returned by `ExAllocateCacheAwareRundownProtection`.
    drop(unsafe { pool::PoolBlock::adopt(block.cast()) });
}

/// [`ExReInitializeRundownProtectionCacheAware`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exreinitializerundownprotectioncacheaware):
/// let holders in again after a run-down.
///
/// # Safety
/// `block` is an initialised cache-aware block that has been run down.
pub(crate) unsafe extern "C" fn ExReInitializeRundownProtectionCacheAware(
    block: *mut EX_RUNDOWN_REF_CACHE_AWARE,
) {
    // SAFETY: caller guarantees `block` is an initialized cache-aware block.
    let count = unsafe { (*block).Number };
    for index in 0..count {
        // SAFETY: `index < count`, so `word_at` points to a valid per-CPU word in `block`.
        let slot = unsafe { word_at(block, index) };
        slot.store(0, Ordering::Release);
    }
}

/// [`ExAcquireRundownProtectionCacheAware`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquirerundownprotectioncacheaware).
///
/// # Safety
/// `block` is an initialised cache-aware block.
pub(crate) unsafe extern "C" fn ExAcquireRundownProtectionCacheAware(
    block: *mut EX_RUNDOWN_REF_CACHE_AWARE,
) -> u8 {
    // SAFETY: per the contract.
    acquire(unsafe { word_here(block) })
}

/// [`ExReleaseRundownProtectionCacheAware`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exreleaserundownprotectioncacheaware).
///
/// # Safety
/// The caller holds the protection of the cache-aware block.
pub(crate) unsafe extern "C" fn ExReleaseRundownProtectionCacheAware(
    block: *mut EX_RUNDOWN_REF_CACHE_AWARE,
) {
    // SAFETY: per the contract.
    release(unsafe { word_here(block) });
}

/// [`ExAcquireRundownProtectionCacheAwareEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquirerundownprotectioncacheawareex).
///
/// # Safety
/// `block` is an initialised cache-aware block.
pub(crate) unsafe extern "C" fn ExAcquireRundownProtectionCacheAwareEx(
    block: *mut EX_RUNDOWN_REF_CACHE_AWARE,
    count: u32,
) -> u8 {
    // SAFETY: per the contract.
    acquire_ex(unsafe { word_here(block) }, count)
}

/// [`ExReleaseRundownProtectionCacheAwareEx`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exreleaserundownprotectioncacheawareex).
///
/// # Safety
/// The caller holds `count` references on the cache-aware block.
pub(crate) unsafe extern "C" fn ExReleaseRundownProtectionCacheAwareEx(
    block: *mut EX_RUNDOWN_REF_CACHE_AWARE,
    count: u32,
) {
    // SAFETY: per the contract.
    release_ex(unsafe { word_here(block) }, count);
}

/// [`ExWaitForRundownProtectionReleaseCacheAware`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exwaitforrundownprotectionreleasecacheaware):
/// let nobody new in on any processor, and wait for the holders there
/// are. For `PASSIVE_LEVEL` and `APC_LEVEL`.
///
/// # Safety
/// `block` is an initialised cache-aware block that stays valid until
/// this returns.
pub(crate) unsafe extern "C" fn ExWaitForRundownProtectionReleaseCacheAware(
    block: *mut EX_RUNDOWN_REF_CACHE_AWARE,
) {
    let mut storage = MaybeUninit::uninit();
    let mine = self::block(&mut storage);
    // Elect a single master waiter by claiming `slot[0]` first; concurrent
    // waiters observing `ACTIVE` on `slot[0]` return immediately without
    // splitting per-CPU slots across two separate waiter blocks.
    let mut holders = 0isize;
    // SAFETY: caller guarantees `block` is an initialized cache-aware block.
    let count = unsafe { (*block).Number };
    if count == 0 {
        return;
    }
    let wait_val = rundown::waited_for(mine.addr());
    {
        // SAFETY: `count > 0` and `block` holds `count` initialized per-CPU words.
        let slot0 = unsafe { word_at(block, 0) };
        let mut old = slot0.load(Ordering::Acquire);
        loop {
            if old & rundown::ACTIVE != 0 {
                return;
            }
            match slot0.compare_exchange_weak(old, wait_val, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    holders = holders.wrapping_add(rundown::holders(old));
                    break;
                }
                Err(now) => old = now,
            }
        }
    }
    for index in 1..count {
        // SAFETY: `index < count` and `block` holds `count` initialized per-CPU words.
        let slot = unsafe { word_at(block, index) };
        let mut old = slot.load(Ordering::Acquire);
        loop {
            if old & rundown::ACTIVE != 0 {
                break;
            }
            match slot.compare_exchange_weak(old, wait_val, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    holders = holders.wrapping_add(rundown::holders(old));
                    break;
                }
                Err(now) => old = now,
            }
        }
    }
    if holders != 0 {
        // SAFETY: `mine` is this frame's initialized stack `Block`.
        let before = unsafe {
            (*mine)
                .count
                .fetch_add(holders.cast_unsigned(), Ordering::AcqRel)
        };
        if before.wrapping_add(holders.cast_unsigned()) != 0 {
            // SAFETY: `mine` stays pinned on this stack frame until every holder releases.
            unsafe { sleep(mine) };
        }
    }
    // Clear the stack block pointer from every per-CPU word before `storage`
    // is destroyed so no subsequent call can dereference our stack frame.
    for index in 0..count {
        // SAFETY: `index < count` and `block` stays valid until this function returns.
        let slot = unsafe { word_at(block, index) };
        slot.compare_exchange(
            wait_val,
            rundown::ACTIVE,
            Ordering::Release,
            Ordering::Relaxed,
        )
        .ok();
    }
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
fn waiter(cache_aware: usize) {
    if cache_aware == 0 {
        // SAFETY: `SHARED` is a live static `EX_RUNDOWN_REF` for the test duration.
        unsafe { ExWaitForRundownProtectionRelease(core::ptr::from_ref(&SHARED).cast_mut()) };
    } else {
        let block = core::ptr::with_exposed_provenance_mut(SHARED_BLOCK.load(Ordering::Acquire));
        // SAFETY: `SHARED_BLOCK` stays allocated by `self_test` until this thread exits.
        unsafe { ExWaitForRundownProtectionReleaseCacheAware(block) };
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
    unsafe { ExInitializeRundownProtection(reference) };
    // SAFETY: `SHARED` was just initialized above.
    let acq1 = unsafe { ExAcquireRundownProtection(reference) };
    // SAFETY: `SHARED` is initialized and not running down.
    let acq2 = unsafe { ExAcquireRundownProtection(reference) };
    if acq1 != 1 || acq2 != 1 || SHARED.load(Ordering::Acquire) != 4 {
        return Err("two holders are not counted two to the word");
    }
    // SAFETY: releases one of the two holds acquired above.
    unsafe { ExReleaseRundownProtection(reference) };
    run_down(false, || SHARED.load(Ordering::Acquire) & 1 != 0)?;
    // SAFETY: `SHARED` is a live static `EX_RUNDOWN_REF` now running down.
    let acq_after = unsafe { ExAcquireRundownProtection(reference) };
    if RUN_DOWN.load(Ordering::Acquire) != 0 || acq_after != 0 {
        return Err("run-down did not wait for a holder, or let a new one in");
    }
    // SAFETY: releases the second hold acquired above, waking `waiter`.
    unsafe { ExReleaseRundownProtection(reference) };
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
    unsafe { ExInitializeRundownProtection(reference) };
    // SAFETY: `SHARED` is an initialized static `EX_RUNDOWN_REF`.
    unsafe { ExWaitForRundownProtectionRelease(reference) };
    // SAFETY: `SHARED` is a live static `EX_RUNDOWN_REF`.
    let acq_empty = unsafe { ExAcquireRundownProtection(reference) };
    if SHARED.load(Ordering::Acquire) != 1 || acq_empty != 0 {
        return Err("an object with no holders was not run down at once");
    }

    // The cache-aware kind, from the pool.
    let block = ExAllocateCacheAwareRundownProtection(0, u32::from_le_bytes(*b"Test"));
    if block.is_null() {
        return Err("no memory for a cache-aware block");
    }
    // SAFETY: `block` was just returned non-null by `ExAllocateCacheAwareRundownProtection`.
    let words = unsafe { (*block).Number };
    // SAFETY: `block` is an initialized `EX_RUNDOWN_REF_CACHE_AWARE`.
    let run_refs = unsafe { (*block).RunRefs };
    if words as usize != smp::online_count() || run_refs.addr() % 8 != 0 {
        // SAFETY: `block` came from `ExAllocateCacheAwareRundownProtection`.
        unsafe { ExFreeCacheAwareRundownProtection(block) };
        return Err("a cache-aware block does not have a word a processor");
    }
    SHARED_BLOCK.store(block.expose_provenance(), Ordering::Release);
    // SAFETY: `block` is an initialized cache-aware rundown block.
    let acquired = unsafe { ExAcquireRundownProtectionCacheAware(block) };
    let closed = || {
        (0..words).all(|index| {
            // SAFETY: `index < words` and `block` stays live until after `stress::ended`.
            let slot = unsafe { word_at(block, index) };
            slot.load(Ordering::Acquire) & 1 != 0
        })
    };
    let result = run_down(true, closed).and_then(|()| {
        // SAFETY: `block` is a live cache-aware block now running down.
        let acq_closed = unsafe { ExAcquireRundownProtectionCacheAware(block) };
        if acquired != 1 || RUN_DOWN.load(Ordering::Acquire) != 1 || acq_closed != 0 {
            return Err("cache-aware run-down did not wait for a holder, or let one in");
        }
        // SAFETY: releases the hold acquired above.
        unsafe { ExReleaseRundownProtectionCacheAware(block) };
        if !stress::until(stress::PROMPT_MS, || RUN_DOWN.load(Ordering::Acquire) == 2) {
            return Err("the last cache-aware release did not wake the thread running down");
        }
        Ok(())
    });
    stress::ended(before);
    if result.is_ok() {
        // SAFETY: `waiter` exited; `block` finished running down.
        unsafe { ExReInitializeRundownProtectionCacheAware(block) };
    }
    // SAFETY: `block` is a live cache-aware rundown block.
    let again = unsafe { ExAcquireRundownProtectionCacheAware(block) };
    if again == 1 {
        // SAFETY: releases the hold acquired immediately above.
        unsafe { ExReleaseRundownProtectionCacheAware(block) };
    }
    // SAFETY: `waiter` exited and no holds remain on `block`.
    unsafe { ExFreeCacheAwareRundownProtection(block) };
    result?;
    if again != 1 {
        return Err("a cache-aware block let nobody in after it was initialised again");
    }

    // And in memory of the caller's.
    let size = ExSizeOfRundownProtectionCacheAware();
    let Ok(mut buffer_block) = pool::PoolBlock::try_alloc(size, u32::from_le_bytes(*b"Test"))
    else {
        return Err("no memory for a caller's cache-aware block");
    };
    let buffer = buffer_block.as_mut_ptr();
    let own = buffer.cast::<EX_RUNDOWN_REF_CACHE_AWARE>();
    // SAFETY: `buffer` is writable for `size` bytes returned by `ExSizeOfRundownProtectionCacheAware`.
    unsafe { ExInitializeRundownProtectionCacheAware(own, size) };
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
    let works = unsafe { ExAcquireRundownProtectionCacheAware(own) } == 1;
    if works {
        // SAFETY: releases the hold acquired above.
        unsafe { ExReleaseRundownProtectionCacheAware(own) };
    }
    // SAFETY: `own` is an initialized cache-aware rundown block.
    unsafe { ExWaitForRundownProtectionReleaseCacheAware(own) };
    // SAFETY: `own` is a live cache-aware rundown block.
    let shut = unsafe { ExAcquireRundownProtectionCacheAware(own) } == 0;
    // SAFETY: `own` is an initialized `EX_RUNDOWN_REF_CACHE_AWARE`.
    let pool_to_free = unsafe { (*own).PoolToFree };
    let marked = pool_to_free.addr() == NOT_FROM_POOL && own_num == words;
    drop(buffer_block);
    if !(fits && works && shut && marked) {
        return Err("a cache-aware block in the caller's buffer is not laid out or run down");
    }
    Ok(words)
}
