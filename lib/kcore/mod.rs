//! Kernel-core logic with no hardware behind it, so the host can test it:
//! the rules for IRQL changes and lock nesting, and the spin lock itself.
//!
//! The kernel wraps these with the per-processor state and the IRQL
//! register; see `kernel/ke`. `doc/LOCKING.md` states the rules.
//!
//! This crate uses `unsafe`: its queues link entries that live in the
//! caller's memory (a thread's block), reached by raw pointer. Each
//! such routine says what the caller owes it.

#[deny(unsafe_code)]
pub mod apc;
#[deny(unsafe_code)]
pub mod bugcheck;
#[deny(unsafe_code)]
pub mod calltrace;
#[deny(unsafe_code)]
pub mod kdpower;
pub mod sched;
#[deny(unsafe_code)]
pub mod topology;
#[deny(unsafe_code)]
pub mod wait;

use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::mem::MaybeUninit;
use core::sync::atomic::{
    AtomicBool, AtomicI64, AtomicPtr, AtomicU8, AtomicU16, AtomicU32, AtomicU64, Ordering,
};

/// A rule broken. Each is a kernel bug; the kernel stops on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Violation {
    /// Raising the IRQL to a level below the current one.
    RaiseBelow { current: u8, new: u8 },
    /// Lowering the IRQL to a level above the current one.
    LowerAbove { current: u8, new: u8 },
    /// Taking a lock this processor already holds.
    Recursive,
    /// Taking a lock whose rank is not above every lock already held.
    Order { held: u8, wanted: u8 },
    /// Releasing a lock this processor does not hold.
    NotHeld,
    /// Releasing a lock while one taken after it is still held.
    NotInnermost,
    /// More locks nested than the kernel ever means to.
    TooDeep,
}

/// May the IRQL go from `current` up to `new`?
pub fn check_raise(current: u8, new: u8) -> Result<(), Violation> {
    if new < current {
        return Err(Violation::RaiseBelow { current, new });
    }
    Ok(())
}

/// May the IRQL go from `current` down to `new`?
pub fn check_lower(current: u8, new: u8) -> Result<(), Violation> {
    if new > current {
        return Err(Violation::LowerAbove { current, new });
    }
    Ok(())
}

/// Most locks one processor may hold at once.
pub const MAX_HELD: usize = 16;

/// Cache-line-aligned wrapper (`64` bytes) to prevent false sharing between
/// independent hot locks and CPU-local vs remotely-contended state.
#[derive(Debug)]
#[repr(align(64))]
pub struct CachePadded<T>(pub T);

impl<T> CachePadded<T> {
    /// Wrap `value` on its own 64-byte cache line.
    pub const fn new(value: T) -> Self {
        Self(value)
    }
}

impl<T> core::ops::Deref for CachePadded<T> {
    type Target = T;
    #[inline(always)]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T> core::ops::DerefMut for CachePadded<T> {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

/// The locks one processor holds, innermost last. Locks are taken in
/// strictly rising rank and released in the reverse order.
///
/// Same-rank address-ordered lock sets (such as `WaitAll` locking up to
/// 64 dispatcher objects in strictly ascending address order) coalesce into
/// one slot via [`Held::acquire_same_sorted`] / [`Held::release_same_sorted`],
/// keeping `MAX_HELD` small while still enforcing strict ascending order and
/// LIFO release.
#[derive(Debug)]
pub struct Held {
    /// Identity of each held lock (for a coalesced same-rank sorted set, the
    /// highest / most recently acquired address). Split from `ranks` to avoid
    /// 7 bytes of per-entry struct padding.
    ids: [usize; MAX_HELD],
    /// Rank of each held lock.
    ranks: [u8; MAX_HELD],
    /// Multiplicity of each slot (`1` for ordinary locks, `>= 1` for sorted
    /// same-rank sets).
    counts: [u8; MAX_HELD],
    depth: usize,
}

impl Held {
    pub const fn new() -> Self {
        Self {
            ids: [0; MAX_HELD],
            ranks: [0; MAX_HELD],
            counts: [0; MAX_HELD],
            depth: 0,
        }
    }

    pub fn depth(&self) -> usize {
        self.depth
    }

    /// Record that the lock `id` of rank `rank` is about to be taken.
    #[inline]
    pub fn acquire(&mut self, id: usize, rank: u8) -> Result<(), Violation> {
        let depth = self.depth;
        if depth > 0 {
            if self.ids[..depth].contains(&id) {
                return Err(Violation::Recursive);
            }
            let top = self.ranks[depth - 1];
            if rank <= top {
                return Err(Violation::Order {
                    held: top,
                    wanted: rank,
                });
            }
            if depth == MAX_HELD {
                return Err(Violation::TooDeep);
            }
        }
        self.ids[depth] = id;
        self.ranks[depth] = rank;
        self.counts[depth] = 1;
        self.depth = depth + 1;
        Ok(())
    }

    /// Record that lock `id` of `rank` is being taken as part of a strictly
    /// ascending address-ordered set (e.g., `WaitAll` dispatcher object locks).
    ///
    /// Returns the previous top identity to pass back to
    /// [`release_same_sorted`](Self::release_same_sorted) (`0` when this
    /// opened a new slot).
    #[inline]
    pub fn acquire_same_sorted(&mut self, id: usize, rank: u8) -> Result<usize, Violation> {
        if self.depth > 0 {
            let top_idx = self.depth - 1;
            let top_rank = self.ranks[top_idx];
            if top_rank == rank {
                let top_id = self.ids[top_idx];
                if id == top_id {
                    return Err(Violation::Recursive);
                }
                if id < top_id {
                    return Err(Violation::Order {
                        held: top_rank,
                        wanted: rank,
                    });
                }
                let Some(next_count) = self.counts[top_idx].checked_add(1) else {
                    return Err(Violation::TooDeep);
                };
                self.ids[top_idx] = id;
                self.counts[top_idx] = next_count;
                return Ok(top_id);
            }
        }
        self.acquire(id, rank)?;
        Ok(0)
    }

    /// Record that the lock `id` is being released.
    #[inline]
    pub fn release(&mut self, id: usize) -> Result<(), Violation> {
        if self.depth > 0 {
            let top = self.depth - 1;
            if self.ids[top] == id {
                if self.counts[top] > 1 {
                    return Err(Violation::NotInnermost);
                }
                self.depth = top;
                self.counts[top] = 0;
                return Ok(());
            }
        }
        if self.ids[..self.depth].contains(&id) {
            Err(Violation::NotInnermost)
        } else {
            Err(Violation::NotHeld)
        }
    }

    /// Record release of a lock acquired via
    /// [`acquire_same_sorted`](Self::acquire_same_sorted), restoring `prev_id`
    /// when earlier locks in the same sorted set remain held.
    #[inline]
    pub fn release_same_sorted(&mut self, id: usize, prev_id: usize) -> Result<(), Violation> {
        if self.depth == 0 {
            return Err(Violation::NotHeld);
        }
        let top_idx = self.depth - 1;
        if self.ids[top_idx] != id {
            return if self.ids[..self.depth].contains(&id) {
                Err(Violation::NotInnermost)
            } else {
                Err(Violation::NotHeld)
            };
        }
        if self.counts[top_idx] > 1 {
            if prev_id == 0 || prev_id >= id {
                return Err(Violation::NotInnermost);
            }
            self.counts[top_idx] -= 1;
            self.ids[top_idx] = prev_id;
            Ok(())
        } else {
            if prev_id != 0 {
                return Err(Violation::NotInnermost);
            }
            self.depth -= 1;
            self.counts[self.depth] = 0;
            Ok(())
        }
    }
}

/// LIFO stack of raised-IRQL guard tokens.
///
/// Each `ke::irql::Raised` guard pushes a unique non-zero token paired with
/// the IRQL it raised from, and pops that token on drop. Dropping two guards
/// out of order returns `Err(Violation::NotInnermost)` instead of silently
/// lowering IRQL below an outer guard.
#[derive(Debug)]
pub struct IrqlStack<const N: usize> {
    tokens: [u16; N],
    old_irqls: [u8; N],
    next_token: u16,
    depth: u8,
}

impl<const N: usize> Default for IrqlStack<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> IrqlStack<N> {
    pub const fn new() -> Self {
        Self {
            tokens: [0; N],
            old_irqls: [0; N],
            next_token: 1,
            depth: 0,
        }
    }

    pub fn depth(&self) -> usize {
        usize::from(self.depth)
    }

    /// Push `old_irql` and return the unique non-zero token to pass to [`pop`](Self::pop).
    pub fn push(&mut self, old_irql: u8) -> Result<u16, Violation> {
        let depth = usize::from(self.depth);
        if depth == N {
            return Err(Violation::TooDeep);
        }
        let token = self.next_token;
        self.next_token = self.next_token.wrapping_add(1);
        if self.next_token == 0 {
            self.next_token = 1;
        }
        self.tokens[depth] = token;
        self.old_irqls[depth] = old_irql;
        self.depth += 1;
        Ok(token)
    }

    /// Pop the innermost guard token, returning its saved `old_irql`.
    /// Returns `Violation::NotInnermost` if `token` is still live beneath a
    /// newer guard, or `Violation::NotHeld` if `token` is not on the stack.
    pub fn pop(&mut self, token: u16) -> Result<u8, Violation> {
        let depth = usize::from(self.depth);
        if depth == 0 {
            return Err(Violation::NotHeld);
        }
        let top = depth - 1;
        if self.tokens[top] == token {
            self.depth -= 1;
            self.tokens[top] = 0;
            return Ok(self.old_irqls[top]);
        }
        if self.tokens[..depth].contains(&token) {
            Err(Violation::NotInnermost)
        } else {
            Err(Violation::NotHeld)
        }
    }
}

/// Most ranked passive push locks one thread may hold at once.
pub const MAX_PASSIVE_HELD: usize = 16;

/// A broken passive-lock ordering rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PassiveViolation {
    /// Taking a passive lock already held by this thread.
    Recursive,
    /// Taking a lower-ranked passive lock while holding a higher-ranked one.
    Order { held: u8, wanted: u8 },
    /// Taking a second same-rank passive lock whose address is not strictly
    /// greater than the already-held same-rank lock.
    SameRankOrder {
        rank: u8,
        held_id: usize,
        wanted_id: usize,
    },
    /// More than `MAX_PASSIVE_HELD` ranked passive locks held simultaneously.
    TooDeep,
}

/// Per-thread stack of ranked passive locks (`ex::pushlock::PushLock`).
///
/// Locks must be acquired in non-decreasing rank order; two locks of the same
/// rank may nest only in strictly ascending address order (e.g., cross-process
/// `AddressSpace` operations). Release removes by identity so Rust guard drops
/// outside strict LIFO order remain legal.
#[derive(Debug)]
pub struct PassiveHeld {
    locks: [usize; MAX_PASSIVE_HELD],
    ranks: [u8; MAX_PASSIVE_HELD],
    depth: u8,
}

impl Default for PassiveHeld {
    fn default() -> Self {
        Self::new()
    }
}

impl PassiveHeld {
    pub const fn new() -> Self {
        Self {
            locks: [0; MAX_PASSIVE_HELD],
            ranks: [0; MAX_PASSIVE_HELD],
            depth: 0,
        }
    }

    pub fn depth(&self) -> usize {
        usize::from(self.depth)
    }

    /// True if passive lock `id` is already held by this thread.
    pub fn contains(&self, id: usize) -> bool {
        self.locks[..usize::from(self.depth)].contains(&id)
    }

    /// Highest passive rank currently held by this thread, or `0` if none.
    pub fn max_rank(&self) -> u8 {
        let depth = usize::from(self.depth);
        if depth == 0 { 0 } else { self.ranks[depth - 1] }
    }

    /// Record acquisition of passive lock `id` at `rank` (non-zero).
    pub fn acquire(&mut self, id: usize, rank: u8) -> Result<(), PassiveViolation> {
        let depth = usize::from(self.depth);
        let held = &self.locks[..depth];
        if held.contains(&id) {
            return Err(PassiveViolation::Recursive);
        }
        if depth > 0 {
            let top_id = self.locks[depth - 1];
            let top_rank = self.ranks[depth - 1];
            if rank < top_rank {
                return Err(PassiveViolation::Order {
                    held: top_rank,
                    wanted: rank,
                });
            }
            if rank == top_rank && id <= top_id {
                return Err(PassiveViolation::SameRankOrder {
                    rank,
                    held_id: top_id,
                    wanted_id: id,
                });
            }
        }
        if depth == MAX_PASSIVE_HELD {
            return Err(PassiveViolation::TooDeep);
        }
        self.locks[depth] = id;
        self.ranks[depth] = rank;
        self.depth += 1;
        Ok(())
    }

    /// Remove passive lock `id` on release.
    pub fn release(&mut self, id: usize) {
        let depth = usize::from(self.depth);
        if let Some(i) = self.locks[..depth].iter().rposition(|&other| other == id) {
            let new_depth = depth - 1;
            let mut j = i;
            while j < new_depth {
                self.locks[j] = self.locks[j + 1];
                self.ranks[j] = self.ranks[j + 1];
                j += 1;
            }
            self.locks[new_depth] = 0;
            self.ranks[new_depth] = 0;
            self.depth = new_depth as u8;
        }
    }
}

/// A fair spin lock: waiters are served in the order they arrived.
///
/// Only the mutual exclusion is here. Raising the IRQL around it and
/// checking the nesting rules is the caller's part.
#[derive(Debug)]
pub struct TicketLock {
    /// The next ticket to hand out.
    next: AtomicU32,
    /// The ticket being served; the lock is free when it equals `next`.
    serving: AtomicU32,
}

impl TicketLock {
    pub const fn new() -> Self {
        Self {
            next: AtomicU32::new(0),
            serving: AtomicU32::new(0),
        }
    }

    /// Take the lock, spinning until this caller's turn.
    pub fn lock(&self) {
        let ticket = self.next.fetch_add(1, Ordering::Relaxed);
        while self.serving.load(Ordering::Acquire) != ticket {
            core::hint::spin_loop();
        }
    }

    /// Take the lock if it is free.
    pub fn try_lock(&self) -> bool {
        // `Acquire` pairs with `unlock()`'s `Release` on `serving` so all
        // previous-holder writes are visible before the caller enters the
        // critical section on weakly ordered architectures (ARM64).
        let serving = self.serving.load(Ordering::Acquire);
        self.next
            .compare_exchange(
                serving,
                serving.wrapping_add(1),
                Ordering::Acquire,
                Ordering::Relaxed,
            )
            .is_ok()
    }

    /// Release the lock. Only its holder may call this.
    #[inline]
    pub fn unlock(&self) {
        // Only the holder writes `serving`, so a relaxed load + Release store
        // avoids a locked RMW (`lock xadd` / `ldaddal`) on every spinlock drop.
        let next = self.serving.load(Ordering::Relaxed).wrapping_add(1);
        self.serving.store(next, Ordering::Release);
    }

    #[cfg(test)]
    pub fn is_locked(&self) -> bool {
        self.next.load(Ordering::Relaxed) != self.serving.load(Ordering::Relaxed)
    }

    /// Take the lock whoever holds it. For the path that stops the
    /// system, where the holder will never run again.
    pub fn force(&self) {
        let serving = self.serving.load(Ordering::Relaxed);
        self.next.store(serving.wrapping_add(1), Ordering::Relaxed);
    }
}

/// A link in a singly linked list: Windows' `SINGLE_LIST_ENTRY`. It lives
/// inside the structure being queued, which a driver owns.
#[repr(C)]
#[derive(Debug)]
pub struct Link {
    pub next: *mut Link,
}

/// A first-in, first-out queue threaded through [`Link`]s embedded in the
/// queued structures. The queue owns no memory and is only ever touched
/// under its owner's lock.
#[derive(Debug)]
pub struct Fifo {
    head: *mut Link,
    tail: *mut Link,
}

// SAFETY: the queue is a pair of pointers; whoever holds the lock around
// it may use it from any processor.
unsafe impl Send for Fifo {}

impl Fifo {
    pub const fn new() -> Self {
        Self {
            head: core::ptr::null_mut(),
            tail: core::ptr::null_mut(),
        }
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.head.is_null()
    }

    /// Add `link` at the back.
    ///
    /// # Safety
    /// `link` points to a writable `Link` that is in no queue and stays
    /// valid until it is popped or removed.
    pub unsafe fn push(&mut self, link: *mut Link) {
        let next_slot = link
            .wrapping_byte_add(core::mem::offset_of!(Link, next))
            .cast::<*mut Link>();
        // SAFETY: caller guarantees `link` points to a writable `Link` not in
        // any queue.
        unsafe { next_slot.write(core::ptr::null_mut()) };
        if self.tail.is_null() {
            self.head = link;
        } else {
            let tail_next = self
                .tail
                .wrapping_byte_add(core::mem::offset_of!(Link, next))
                .cast::<*mut Link>();
            // SAFETY: `self.tail` is a live `Link` currently queued in `self`,
            // exclusively accessed under the queue lock.
            unsafe { tail_next.write(link) };
        }
        self.tail = link;
    }

    /// Add `link` at the front: it is served next.
    ///
    /// # Safety
    /// As [`Fifo::push`].
    pub unsafe fn push_front(&mut self, link: *mut Link) {
        let next_slot = link
            .wrapping_byte_add(core::mem::offset_of!(Link, next))
            .cast::<*mut Link>();
        // SAFETY: caller guarantees `link` points to a writable `Link` not in
        // any queue.
        unsafe { next_slot.write(self.head) };
        if self.head.is_null() {
            self.tail = link;
        }
        self.head = link;
    }

    /// Take the link at the front; null if the queue is empty.
    ///
    /// # Safety
    /// Every link in the queue is still valid.
    pub unsafe fn pop(&mut self) -> *mut Link {
        let link = self.head;
        if !link.is_null() {
            let next_slot = link
                .wrapping_byte_add(core::mem::offset_of!(Link, next))
                .cast::<*mut Link>();
            // SAFETY: `link` is a live `Link` in the queue whose `next` field
            // was initialized when queued.
            self.head = unsafe { next_slot.read() };
            if self.head.is_null() {
                self.tail = core::ptr::null_mut();
            }
        }
        link
    }

    /// Take `link` out, wherever it is. `false` if it is not in the
    /// queue.
    ///
    /// # Safety
    /// Every link in the queue is still valid.
    pub unsafe fn remove(&mut self, link: *mut Link) -> bool {
        let (mut before, mut at) = (core::ptr::null_mut::<Link>(), self.head);
        while !at.is_null() {
            let at_next = at
                .wrapping_byte_add(core::mem::offset_of!(Link, next))
                .cast::<*mut Link>();
            // SAFETY: `at` is a live `Link` in the queue whose `next` field
            // was initialized when queued.
            let next = unsafe { at_next.read() };
            if at == link {
                if before.is_null() {
                    self.head = next;
                } else {
                    let before_next = before
                        .wrapping_byte_add(core::mem::offset_of!(Link, next))
                        .cast::<*mut Link>();
                    // SAFETY: `before` is a live `Link` preceding `at` in the
                    // queue, exclusively accessed under the queue lock.
                    unsafe { before_next.write(next) };
                }
                if self.tail == at {
                    self.tail = before;
                }
                return true;
            }
            (before, at) = (at, next);
        }
        false
    }
}

/// A link in a doubly linked list: Windows' `LIST_ENTRY`, embedded in the
/// structure being listed. [`TimerBuckets`] ends its lists with null
/// rather than making them circular.
#[repr(C)]
#[derive(Debug)]
pub struct ListEntry {
    pub next: *mut ListEntry,
    pub prev: *mut ListEntry,
}

/// Where a thread stands with respect to waiting. One word, changed only
/// by compare-and-swap, decides every race between a thread going to
/// sleep and whatever would wake it:
///
/// - the thread `begin`s before any waker can find it;
/// - when it is ready to give up its processor it `commit`s, which fails
///   if a waker got there first, and then it does not sleep at all;
/// - a waker `claim`s the thread with the status the wait is to return.
///   Exactly one claim succeeds per wait, and it says whether the thread
///   had committed (it sleeps, or is about to: make it ready) or had not
///   (it will see the claim when it tries to commit: leave it alone).
#[derive(Debug)]
#[repr(transparent)]
pub struct WaitRegister(AtomicU32);

/// What a successful claim found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Claimed {
    /// The thread had not yet given up its processor and now will not.
    /// It must not be made ready: it never stopped running.
    BeforeSleep,
    /// The thread is asleep or committed to it. The claimer must make it
    /// ready.
    Asleep,
}

/// Must-use proof that a waker won the single claim on a thread's
/// [`WaitRegister`].
///
/// Non-`Copy` and `#[must_use]` so wakers must inspect whether the thread
/// had committed to sleep (`is_asleep()`) and can present `&WaitClaim` when
/// consuming a dispatcher object on the waiter's behalf, making "claim, then
/// take" the only order that compiles.
#[must_use = "a WaitClaim must be checked (enqueue thread if Claimed::Asleep)"]
#[derive(Debug, PartialEq, Eq)]
pub struct WaitClaim {
    found: Claimed,
}

impl WaitClaim {
    /// `true` if the thread had committed to sleep and must be made ready.
    pub fn is_asleep(&self) -> bool {
        self.found == Claimed::Asleep
    }
}

impl WaitRegister {
    const IDLE: u32 = 0;
    const IN_PROGRESS: u32 = 1;
    const COMMITTED: u32 = 2;
    const WOKEN: u32 = 3;

    pub const fn new() -> Self {
        Self(AtomicU32::new(Self::IDLE))
    }

    /// The thread is about to become findable by wakers.
    pub fn begin(&self) {
        self.0.store(Self::IN_PROGRESS, Ordering::Release);
    }

    /// The thread gives up its processor. `false` if it was claimed
    /// first: it must go on running.
    pub fn commit(&self) -> bool {
        self.0
            .compare_exchange(
                Self::IN_PROGRESS,
                Self::COMMITTED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    /// End this thread's wait with `status`, if nothing else has. `None`
    /// if another waker won, or the thread is not waiting.
    pub fn claim(&self, status: u32) -> Option<WaitClaim> {
        debug_assert!(status < 1 << 30);
        let woken = Self::WOKEN | status << 2;
        for (from, found) in [
            (Self::IN_PROGRESS, Claimed::BeforeSleep),
            (Self::COMMITTED, Claimed::Asleep),
        ] {
            // The thread moves only forward, from in-progress to
            // committed, so trying in that order misses neither.
            if self
                .0
                .compare_exchange(from, woken, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Some(WaitClaim { found });
            }
        }
        None
    }

    /// Self-claim by the waiting thread itself before calling [`commit`](Self::commit)
    /// (for early exit on pending APC, alert, termination, or immediate timeout).
    /// Returns `true` if this call won the claim.
    pub fn claim_self(&self, status: u32) -> bool {
        debug_assert!(status < 1 << 30);
        let woken = Self::WOKEN | status << 2;
        self.0
            .compare_exchange(
                Self::IN_PROGRESS,
                woken,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    /// The status the wait was ended with, once it has been.
    pub fn status(&self) -> Option<u32> {
        let word = self.0.load(Ordering::Acquire);
        (word & 3 == Self::WOKEN).then_some(word >> 2)
    }

    /// The wait is over and cleaned up: wakers will find nothing.
    pub fn finish(&self) {
        self.0.store(Self::IDLE, Ordering::Release);
    }
}

/// Witness that singleton lock `L` is currently held in at least shared (read)
/// mode.
///
/// # Safety
/// Implementors must guarantee that `L` names a single lock instance and that
/// while `&Self` exists, no concurrent holder possesses a [`LockWrite<L>`].
pub unsafe trait LockRead<L> {}

/// Witness that singleton lock `L` is currently held exclusively (write mode).
///
/// # Safety
/// Implementors must guarantee that `L` names a single lock instance and that
/// while `&Self` exists, no other [`LockRead<L>`] or [`LockWrite<L>`] exists
/// for `L`.
pub unsafe trait LockWrite<L>: LockRead<L> {}

/// Implemented by lock guards (`SpinLock::Guard`, `PushLock::WriteGuard`) whose
/// hold prevents any conflicting operation on the lock instance identified by
/// [`LockGuard::lock_id`].
///
/// # Safety
/// While `&self` is live, the lock instance identified by `self.lock_id()`
/// (with payload/family `L`) must remain held by the calling thread/CPU, and
/// `self.lock_id()` must uniquely identify that lock instance (its address).
pub unsafe trait LockGuard<L> {
    /// Non-zero identity (address) of the locked instance.
    fn lock_id(&self) -> usize;
}

/// Zero-cost, `!Send` proof that a specific lock instance of family `L`
/// (identified by `lock_id`) is currently held for lifetime `'g`.
///
/// Unlike borrowing `&Guard<'a, T>` directly, a `LockWitness` can be split out
/// of a mutable lock guard alongside `&mut T` (via `split_mut`) so callers can
/// mutate locked state while passing the witness to weak-upgrade helpers.
///
/// ```compile_fail
/// use nk_lib::kcore::LockWitness;
///
/// struct LockA;
/// struct LockB;
///
/// fn needs_a(_w: LockWitness<'_, LockA>) {}
/// fn bad(w: LockWitness<'_, LockB>) {
///     needs_a(w);
/// }
/// ```
///
/// # Invariants
/// - `lock_id` is the non-zero address of a live lock instance of family `L`
///   that remains held for the entirety of `'g`.
pub struct LockWitness<'g, L> {
    lock_id: usize,
    _life_and_not_send: PhantomData<(&'g (), *mut ())>,
    _lock: PhantomData<fn() -> L>,
}

impl<L> Copy for LockWitness<'_, L> {}

impl<L> Clone for LockWitness<'_, L> {
    #[inline]
    fn clone(&self) -> Self {
        *self
    }
}

impl<'g, L> LockWitness<'g, L> {
    /// Mint a witness tied to the borrow of a live [`LockGuard<L>`].
    #[inline]
    pub fn from_guard<G: LockGuard<L>>(guard: &'g G) -> Self {
        Self {
            lock_id: guard.lock_id(),
            _life_and_not_send: PhantomData,
            _lock: PhantomData,
        }
    }

    /// Construct a witness directly from a lock instance address when
    /// splitting a mutable guard into `(&mut T, LockWitness<'_, T>)`.
    ///
    /// # Safety
    /// The lock instance at `lock_id` (of family `L`) must remain held for the
    /// entire lifetime `'g`.
    #[inline]
    pub unsafe fn from_raw_id(lock_id: usize) -> Self {
        Self {
            lock_id,
            _life_and_not_send: PhantomData,
            _lock: PhantomData,
        }
    }

    /// Identity (address) of the held lock instance.
    #[inline]
    pub fn lock_id(self) -> usize {
        self.lock_id
    }
}

/// Data guarded by a singleton lock `L` that lives outside the lock's own
/// payload (for example, fields inside a shared object guarded by a subsystem
/// global lock such as `PFN_LOCK` or `cc::MASTER`).
///
/// Replaces comment-guarded `Cell<T>` and lock-avoiding `Atomic*` fields:
/// accessing the value without presenting a live lock guard for `L` does not
/// compile.
///
/// ```compile_fail
/// use nk_lib::kcore::{LockRead, LockWrite, LockedCell};
///
/// struct LockA;
/// struct LockB;
/// struct GuardB;
/// unsafe impl LockRead<LockB> for GuardB {}
/// unsafe impl LockWrite<LockB> for GuardB {}
///
/// let cell: LockedCell<u32, LockA> = LockedCell::new(0);
/// let mut gb = GuardB;
/// // Wrong lock guard must be rejected at compile time:
/// cell.set(&mut gb, 1);
/// ```
///
/// ```compile_fail
/// use nk_lib::kcore::{LockRead, LockedCell};
///
/// struct LockA;
/// struct ReadGuardA;
/// unsafe impl LockRead<LockA> for ReadGuardA {}
///
/// let cell: LockedCell<u32, LockA> = LockedCell::new(0);
/// let mut r = ReadGuardA;
/// // Shared read guard must not allow mutation:
/// cell.set(&mut r, 1);
/// ```
///
/// # Invariants
/// - Every read holds `&impl LockRead<L>` and every write holds
///   `&mut impl LockWrite<L>` for the singleton lock `L`.
/// - References returned by [`get`](Self::get) and [`get_mut`](Self::get_mut)
///   borrow the guard for their entire lifetime, preventing aliasing.
#[repr(transparent)]
pub struct LockedCell<T, L> {
    value: UnsafeCell<T>,
    _lock: PhantomData<fn() -> L>,
}

// SAFETY: `LockedCell<T, L>` only allows access when the caller holds a live
// `LockRead<L>` / `LockWrite<L>` witness for singleton lock `L`.
unsafe impl<T: Send + Sync, L> Sync for LockedCell<T, L> {}

impl<T, L> LockedCell<T, L> {
    /// Create a new cell guarded by singleton lock `L`.
    pub const fn new(value: T) -> Self {
        Self {
            value: UnsafeCell::new(value),
            _lock: PhantomData,
        }
    }

    /// Borrow the inner value while holding `L` (shared or exclusive).
    #[inline]
    pub fn get<'g>(&'g self, _guard: &'g impl LockRead<L>) -> &'g T {
        // SAFETY: `_guard` proves no `LockWrite<L>` exists for `'g`.
        unsafe { &*self.value.get() }
    }

    /// Mutably borrow the inner value while holding `L` exclusively.
    #[inline]
    pub fn get_mut<'g>(&'g self, _guard: &'g mut impl LockWrite<L>) -> &'g mut T {
        // SAFETY: `&mut _guard` proves unique, exclusive ownership of singleton
        // lock `L` for `'g`, preventing any concurrent or aliased access.
        unsafe { &mut *self.value.get() }
    }

    /// Copy the inner value while holding `L`.
    #[inline]
    pub fn read(&self, guard: &impl LockRead<L>) -> T
    where
        T: Copy,
    {
        *self.get(guard)
    }

    /// Overwrite the inner value while holding `L` exclusively.
    #[inline]
    pub fn set(&self, guard: &mut impl LockWrite<L>, value: T) {
        *self.get_mut(guard) = value;
    }

    /// Replace the inner value while holding `L` exclusively, returning the old value.
    #[inline]
    pub fn replace(&self, guard: &mut impl LockWrite<L>, value: T) -> T {
        core::mem::replace(self.get_mut(guard), value)
    }

    /// Read-modify-write a `Copy` value while holding `L` exclusively, returning
    /// the new value.
    #[inline]
    pub fn update(&self, guard: &mut impl LockWrite<L>, f: impl FnOnce(T) -> T) -> T
    where
        T: Copy,
    {
        let slot = self.get_mut(guard);
        let next = f(*slot);
        *slot = next;
        next
    }

    /// Mutably borrow the inner value when the caller has exclusive `&mut self`
    /// ownership (e.g., during teardown after detaching from shared lists).
    #[inline]
    pub fn get_mut_unshared(&mut self) -> &mut T {
        self.value.get_mut()
    }
}

impl<T: Default, L> Default for LockedCell<T, L> {
    fn default() -> Self {
        Self::new(T::default())
    }
}

mod sealed {
    pub trait Sealed {}
}

/// Scalar atomic backing storage for [`PeekCell`].
pub trait AtomicScalar: sealed::Sealed {
    type Value: Copy;

    fn load_relaxed(&self) -> Self::Value;
    fn load_acquire(&self) -> Self::Value;
    fn store_relaxed(&self, value: Self::Value);
    fn store_release(&self, value: Self::Value);
}

macro_rules! impl_atomic_scalar {
    ($atom:ty, $val:ty) => {
        impl sealed::Sealed for $atom {}
        impl AtomicScalar for $atom {
            type Value = $val;
            #[inline]
            fn load_relaxed(&self) -> $val {
                self.load(Ordering::Relaxed)
            }
            #[inline]
            fn load_acquire(&self) -> $val {
                self.load(Ordering::Acquire)
            }
            #[inline]
            fn store_relaxed(&self, value: $val) {
                self.store(value, Ordering::Relaxed);
            }
            #[inline]
            fn store_release(&self, value: $val) {
                self.store(value, Ordering::Release);
            }
        }
        impl<L> PeekCell<$atom, L> {
            /// Create a new lock-written, lock-free-peekable cell.
            pub const fn new(value: $val) -> Self {
                Self {
                    inner: <$atom>::new(value),
                    _lock: PhantomData,
                }
            }
        }
    };
}

impl_atomic_scalar!(AtomicBool, bool);
impl_atomic_scalar!(AtomicU16, u16);
impl_atomic_scalar!(AtomicU32, u32);
impl_atomic_scalar!(AtomicU64, u64);
impl_atomic_scalar!(AtomicI64, i64);

impl<T> sealed::Sealed for AtomicPtr<T> {}
impl<T> AtomicScalar for AtomicPtr<T> {
    type Value = *mut T;

    #[inline]
    fn load_relaxed(&self) -> *mut T {
        self.load(Ordering::Relaxed)
    }
    #[inline]
    fn load_acquire(&self) -> *mut T {
        self.load(Ordering::Acquire)
    }
    #[inline]
    fn store_relaxed(&self, value: *mut T) {
        self.store(value, Ordering::Relaxed);
    }
    #[inline]
    fn store_release(&self, value: *mut T) {
        self.store(value, Ordering::Release);
    }
}

impl<T, L> PeekCell<AtomicPtr<T>, L> {
    /// Create a new lock-written, lock-free-peekable pointer cell.
    pub const fn new(value: *mut T) -> Self {
        Self {
            inner: AtomicPtr::new(value),
            _lock: PhantomData,
        }
    }
}

/// Scalar field written exclusively under singleton lock `L`, while permitting
/// explicit, deliberately stale lock-free reads via [`peek`](Self::peek) (or
/// paired [`set_release`](Self::set_release) / [`peek_acquire`](Self::peek_acquire))
/// without data-race UB.
///
/// Updates under `L` use plain `Relaxed` load+store instead of locked RMW
/// instructions because `L` serializes all writers.
///
/// ```compile_fail
/// use nk_lib::kcore::{LockRead, LockWrite, PeekU32};
///
/// struct LockA;
/// struct LockB;
/// struct GuardB;
/// unsafe impl LockRead<LockB> for GuardB {}
/// unsafe impl LockWrite<LockB> for GuardB {}
///
/// let cell: PeekU32<LockA> = PeekU32::new(0);
/// let mut gb = GuardB;
/// // Writing with the wrong lock guard must fail to compile:
/// cell.set(&mut gb, 42);
/// ```
#[repr(transparent)]
pub struct PeekCell<A, L> {
    inner: A,
    _lock: PhantomData<fn() -> L>,
}

pub type PeekBool<L> = PeekCell<AtomicBool, L>;
pub type PeekU16<L> = PeekCell<AtomicU16, L>;
pub type PeekU32<L> = PeekCell<AtomicU32, L>;
pub type PeekU64<L> = PeekCell<AtomicU64, L>;
pub type PeekI64<L> = PeekCell<AtomicI64, L>;
pub type PeekPtr<T, L> = PeekCell<AtomicPtr<T>, L>;

impl<A: AtomicScalar, L> PeekCell<A, L> {
    /// Read the authoritative value while holding lock `L`.
    #[inline]
    pub fn get(&self, _guard: &impl LockRead<L>) -> A::Value {
        self.inner.load_relaxed()
    }

    /// Write a new value while holding lock `L` exclusively (`Relaxed`: lock
    /// provides mutual exclusion and release-on-unlock ordering).
    #[inline]
    pub fn set(&self, _guard: &mut impl LockWrite<L>, value: A::Value) {
        self.inner.store_relaxed(value);
    }

    /// Write a new value with `Release` ordering under lock `L` exclusively,
    /// pairing with lock-free [`peek_acquire`](Self::peek_acquire) readers.
    #[inline]
    pub fn set_release(&self, _guard: &mut impl LockWrite<L>, value: A::Value) {
        self.inner.store_release(value);
    }

    /// Replace the value while holding lock `L` exclusively (`Relaxed`),
    /// returning the previous value.
    #[inline]
    pub fn replace(&self, _guard: &mut impl LockWrite<L>, value: A::Value) -> A::Value {
        let prev = self.inner.load_relaxed();
        self.inner.store_relaxed(value);
        prev
    }

    /// Replace the value while holding lock `L` exclusively (`Release`),
    /// returning the previous value.
    #[inline]
    pub fn replace_release(&self, _guard: &mut impl LockWrite<L>, value: A::Value) -> A::Value {
        let prev = self.inner.load_relaxed();
        self.inner.store_release(value);
        prev
    }

    /// Read-modify-write under lock `L` using plain `Relaxed` load + store
    /// (no locked RMW instruction needed since `L` serializes writers).
    /// Returns the new value.
    #[inline]
    pub fn update(
        &self,
        _guard: &mut impl LockWrite<L>,
        f: impl FnOnce(A::Value) -> A::Value,
    ) -> A::Value {
        let next = f(self.inner.load_relaxed());
        self.inner.store_relaxed(next);
        next
    }

    /// Read-modify-write under lock `L` with a `Release` store, pairing with
    /// lock-free [`peek_acquire`](Self::peek_acquire) readers. Returns the new value.
    #[inline]
    pub fn update_release(
        &self,
        _guard: &mut impl LockWrite<L>,
        f: impl FnOnce(A::Value) -> A::Value,
    ) -> A::Value {
        let next = f(self.inner.load_relaxed());
        self.inner.store_release(next);
        next
    }

    /// Lock-free, deliberately stale read (`Relaxed`). Callers must tolerate
    /// observing an older value or re-check under lock `L` before acting.
    #[inline]
    pub fn peek(&self) -> A::Value {
        self.inner.load_relaxed()
    }

    /// Lock-free `Acquire` read pairing with [`set_release`](Self::set_release).
    #[inline]
    pub fn peek_acquire(&self) -> A::Value {
        self.inner.load_acquire()
    }
}

/// Write-once cell initialized during boot or subsystem registration and read
/// lock-free (`&T`) for the remainder of the kernel's lifetime.
///
/// Collapses multi-word boot/registration records into one published struct
/// with a single `Release`/`Acquire` hand-off.
///
/// # Invariants
/// - `state` transitions strictly `UNINIT (0) -> INITING (1) -> READY (2)`.
/// - `value` is written exclusively by the caller that wins `UNINIT -> INITING`,
///   before publishing `READY` with `Ordering::Release`.
/// - Readers observe `READY` with `Ordering::Acquire` before forming `&T`.
pub struct BootOnce<T> {
    state: AtomicU8,
    value: UnsafeCell<MaybeUninit<T>>,
}

// SAFETY: `value` is written once before `state` becomes `READY` (`Release`),
// and readers only obtain `&T` after observing `READY` (`Acquire`).
unsafe impl<T: Send + Sync> Sync for BootOnce<T> {}

impl<T> BootOnce<T> {
    const UNINIT: u8 = 0;
    const INITING: u8 = 1;
    const READY: u8 = 2;

    /// Create an uninitialized `BootOnce<T>`.
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(Self::UNINIT),
            value: UnsafeCell::new(MaybeUninit::uninit()),
        }
    }

    /// Initialize the cell once, returning `Ok(&T)` on success or `Err(value)`
    /// if initialization has already started or completed.
    pub fn try_init(&self, value: T) -> Result<&T, T> {
        if self
            .state
            .compare_exchange(
                Self::UNINIT,
                Self::INITING,
                Ordering::Acquire,
                Ordering::Relaxed,
            )
            .is_err()
        {
            return Err(value);
        }
        // SAFETY: this thread exclusively won `UNINIT -> INITING`; no reader
        // accesses `value` until `state` becomes `READY`.
        unsafe { (*self.value.get()).write(value) };
        self.state.store(Self::READY, Ordering::Release);
        // SAFETY: `value` was just initialized, `MaybeUninit<T>` is
        // `#[repr(transparent)]`, and the value is immutable for `&self`.
        Ok(unsafe { &*self.value.get().cast::<T>() })
    }

    /// Initialize the cell once, panicking (bugchecking in kernel) if already
    /// initialized.
    pub fn init(&self, value: T) -> &T {
        match self.try_init(value) {
            Ok(r) => r,
            Err(_) => panic!("BootOnce initialized more than once"),
        }
    }

    /// Return `Some(&T)` if initialized, or `None` before initialization completes.
    #[inline]
    pub fn try_get(&self) -> Option<&T> {
        (self.state.load(Ordering::Acquire) == Self::READY).then(|| {
            // SAFETY: `Acquire` load of `READY` synchronizes with the `Release`
            // store in `try_init` after initializing `value`, and
            // `MaybeUninit<T>` is `#[repr(transparent)]`.
            unsafe { &*self.value.get().cast::<T>() }
        })
    }

    /// Return `&T`, panicking (bugchecking in kernel) if not yet initialized.
    #[inline]
    pub fn get(&self) -> &T {
        self.try_get().expect("BootOnce read before initialization")
    }

    /// Return `&T`, initializing once with `init` on first call (spinning if
    /// another caller is concurrently initializing). If an initializing closure
    /// unwinds, state resets to uninitialized and any concurrent or subsequent
    /// caller retries initialization with its own `init`.
    ///
    /// `init` must be fast and **must not block or sleep** (e.g., no I/O or
    /// passive-lock waits), because concurrent callers busy-wait with
    /// `core::hint::spin_loop()`. For blocking initializers, compute outside
    /// and publish with [`try_init`](Self::try_init).
    pub fn get_or_init(&self, init: impl FnOnce() -> T) -> &T {
        loop {
            match self.state.load(Ordering::Acquire) {
                Self::READY => {
                    // SAFETY: `READY` was stored with `Release` after writing
                    // `value`, and `MaybeUninit<T>` is `#[repr(transparent)]`.
                    return unsafe { &*self.value.get().cast::<T>() };
                }
                Self::UNINIT => {
                    if self
                        .state
                        .compare_exchange(
                            Self::UNINIT,
                            Self::INITING,
                            Ordering::Acquire,
                            Ordering::Relaxed,
                        )
                        .is_ok()
                    {
                        struct ResetOnDrop<'a>(Option<&'a AtomicU8>);
                        impl Drop for ResetOnDrop<'_> {
                            fn drop(&mut self) {
                                if let Some(state) = self.0 {
                                    state.store(BootOnce::<()>::UNINIT, Ordering::Release);
                                }
                            }
                        }
                        let mut reset = ResetOnDrop(Some(&self.state));
                        let val = init();
                        reset.0 = None;
                        // SAFETY: this thread exclusively won `UNINIT -> INITING`; no reader
                        // accesses `value` until `state` becomes `READY`.
                        unsafe { (*self.value.get()).write(val) };
                        self.state.store(Self::READY, Ordering::Release);
                        // SAFETY: `value` was just initialized, `MaybeUninit<T>`
                        // is `#[repr(transparent)]`, and it is immutable for `&self`.
                        return unsafe { &*self.value.get().cast::<T>() };
                    }
                }
                _ => core::hint::spin_loop(),
            }
        }
    }

    /// `true` once initialization has completed and been published.
    #[inline]
    pub fn is_initialized(&self) -> bool {
        self.state.load(Ordering::Acquire) == Self::READY
    }
}

impl<T> Default for BootOnce<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> Drop for BootOnce<T> {
    fn drop(&mut self) {
        if *self.state.get_mut() == Self::READY {
            // SAFETY: `&mut self` guarantees exclusive access and `READY`
            // proves `value` was initialized.
            unsafe { self.value.get_mut().assume_init_drop() };
        }
    }
}

/// Write-once, read-forever non-null raw pointer cell for permanent kernel
/// objects or pool allocations published once at boot or on first use.
///
/// Unlike [`BootOnce<T>`], this type stores a raw `*mut T` (preserving pointer
/// provenance without requiring `T: Send + Sync` or integer casts) and performs
/// a single wait-free `compare_exchange` from null to `ptr`, so a racing loser
/// immediately receives the winning pointer from [`try_init`](Self::try_init).
///
/// # Invariants
/// - Transitions at most once from null to a non-null `*mut T` with `AcqRel`.
/// - Every read uses `Acquire`, establishing happens-before with the publisher.
pub struct BootOncePtr<T> {
    ptr: AtomicPtr<T>,
}

impl<T> BootOncePtr<T> {
    /// Create an uninitialized (null) `BootOncePtr<T>`.
    pub const fn new() -> Self {
        Self {
            ptr: AtomicPtr::new(core::ptr::null_mut()),
        }
    }

    /// Publish non-null `ptr` once. Returns `Ok(ptr)` if this call published
    /// it, or `Err(existing)` with the already-published non-null pointer if
    /// another caller initialized it first.
    ///
    /// Panics if `ptr` is null.
    pub fn try_init(&self, ptr: *mut T) -> Result<*mut T, *mut T> {
        assert!(
            !ptr.is_null(),
            "BootOncePtr cannot be initialized with null"
        );
        match self.ptr.compare_exchange(
            core::ptr::null_mut(),
            ptr,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => Ok(ptr),
            Err(existing) => Err(existing),
        }
    }

    /// Publish non-null `ptr` once, panicking if already initialized or null.
    pub fn init(&self, ptr: *mut T) -> *mut T {
        match self.try_init(ptr) {
            Ok(p) => p,
            Err(_) => panic!("BootOncePtr initialized more than once"),
        }
    }

    /// Return `Some(ptr)` if initialized, or `None` before publication.
    #[inline]
    pub fn try_get(&self) -> Option<*mut T> {
        let p = self.ptr.load(Ordering::Acquire);
        (!p.is_null()).then_some(p)
    }

    /// Return the published pointer, or null before publication.
    #[inline]
    pub fn get_or_null(&self) -> *mut T {
        self.ptr.load(Ordering::Acquire)
    }

    /// Return the published non-null pointer, panicking if uninitialized.
    #[inline]
    pub fn get(&self) -> *mut T {
        self.try_get()
            .expect("BootOncePtr read before initialization")
    }
}

impl<T> Default for BootOncePtr<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// Witness proving exclusive ownership of a single-CPU or single-thread
/// context `W` (for example, current CPU with interrupts disabled, or the
/// currently executing thread accessing its own private fields).
///
/// # Safety
/// Implementors must guarantee that while `&Self` exists, no other CPU,
/// thread, or re-entrant interrupt/DPC handler can concurrently access the
/// [`OwnerCell<T, W>`] belonging to this owner. Because [`OwnerCell`] is
/// `Sync`, any safe API that applies an `OwnerWitness<W>` to a shared
/// `&OwnerCell<T, W>` must also prove that the cell belongs to the current
/// CPU or thread (never to a remote peer's structure).
pub unsafe trait OwnerWitness<W> {}

/// Interior-mutable cell owned exclusively by one CPU or one thread, accessed
/// without atomic RMW instructions by presenting an [`OwnerWitness<W>`].
///
/// ```compile_fail
/// use nk_lib::kcore::{OwnerCell, OwnerWitness};
///
/// struct ThisCpu;
/// struct OtherOwner;
/// struct OtherWitness;
/// unsafe impl OwnerWitness<OtherOwner> for OtherWitness {}
///
/// let cell: OwnerCell<u32, ThisCpu> = OwnerCell::new(0);
/// let w = OtherWitness;
/// // Wrong owner witness must fail to compile:
/// cell.set(&w, 1);
/// ```
///
/// ```compile_fail
/// use nk_lib::kcore::OwnerCell;
///
/// struct ThisCpu;
/// // `OwnerCell` is `!Sync` so safe code cannot share a standalone cell across CPUs:
/// static SHARED: OwnerCell<u32, ThisCpu> = OwnerCell::new(0);
/// ```
///
/// # Invariants
/// - Every read and write requires a live `OwnerWitness<W>`, ensuring
///   single-owner non-reentrant access.
/// - `!Sync` (inherited from `UnsafeCell<T>`): enclosing per-CPU/per-thread
///   structures that implement `Sync` are responsible for proving current-CPU /
///   current-thread identity before handing out `&OwnerCell<T, W>`.
/// - Shared-witness methods (`get`, `set`, `replace`, `update`) never expose
///   references to the interior value across user closures or `Drop`, matching
///   `core::cell::Cell`'s aliasing discipline.
#[repr(transparent)]
pub struct OwnerCell<T, W> {
    value: UnsafeCell<T>,
    _witness: PhantomData<fn() -> W>,
}

impl<T, W> OwnerCell<T, W> {
    /// Create a new owner-scoped cell.
    pub const fn new(value: T) -> Self {
        Self {
            value: UnsafeCell::new(value),
            _witness: PhantomData,
        }
    }

    /// Copy the inner value using a live owner witness.
    #[inline]
    pub fn get(&self, _witness: &impl OwnerWitness<W>) -> T
    where
        T: Copy,
    {
        // SAFETY: `_witness` guarantees single-owner non-reentrant access and
        // no mutable reference into `self.value` is live.
        unsafe { *self.value.get() }
    }

    /// Replace the inner value, returning the previous value.
    #[inline]
    pub fn replace(&self, _witness: &impl OwnerWitness<W>, value: T) -> T {
        // SAFETY: `_witness` guarantees single-owner non-reentrant access;
        // `ptr::replace` finishes before any `Drop` runs.
        unsafe { core::ptr::replace(self.value.get(), value) }
    }

    /// Overwrite the inner value (dropping any previous value after the swap).
    #[inline]
    pub fn set(&self, witness: &impl OwnerWitness<W>, value: T) {
        let _old = self.replace(witness, value);
    }

    /// Read-modify-write a `Copy` value without atomic RMW instructions.
    #[inline]
    pub fn update(&self, witness: &impl OwnerWitness<W>, f: impl FnOnce(T) -> T) -> T
    where
        T: Copy,
    {
        let next = f(self.get(witness));
        self.set(witness, next);
        next
    }
}

impl<T: Default, W> Default for OwnerCell<T, W> {
    fn default() -> Self {
        Self::new(T::default())
    }
}

/// Thread priorities run from 0 to 31, as on Windows.
pub const PRIORITIES: usize = 32;

/// One processor's threads that are ready to run: a queue per priority,
/// and a summary word with a bit for each queue that is not empty. The
/// links are inside the threads; the queues own no memory and are only
/// touched under their owner's lock.
#[derive(Debug)]
pub struct ReadyQueues {
    /// `(first, last)` of each priority's queue; null when empty.
    queues: [(*mut ListEntry, *mut ListEntry); PRIORITIES],
    summary: u32,
}

// SAFETY: the queues are pointers; whoever holds the lock around them
// may use them from any processor.
unsafe impl Send for ReadyQueues {}

impl ReadyQueues {
    pub const fn new() -> Self {
        Self {
            queues: [(core::ptr::null_mut(), core::ptr::null_mut()); PRIORITIES],
            summary: 0,
        }
    }

    /// The highest priority with a thread ready, if any is.
    pub fn highest(&self) -> Option<u8> {
        (self.summary != 0).then(|| 31 - self.summary.leading_zeros() as u8)
    }

    /// Queue `entry` at `priority`: at the back, behind threads already
    /// waiting their turn, or at the front when `front` (a thread that
    /// was preempted before its turn was over).
    ///
    /// # Safety
    /// `entry` is a writable link in no queue, valid until removed or
    /// taken; every queued link is valid. `priority` is below 32.
    pub unsafe fn insert(&mut self, entry: *mut ListEntry, priority: u8, front: bool) {
        let (head, tail) = self.queues[usize::from(priority)];
        if front {
            // SAFETY: caller guarantees `entry` is a writable `ListEntry` not
            // in any queue.
            unsafe {
                entry.write(ListEntry {
                    next: head,
                    prev: core::ptr::null_mut(),
                });
            }
            if head.is_null() {
                self.queues[usize::from(priority)] = (entry, entry);
            } else {
                let head_prev = head
                    .wrapping_byte_add(core::mem::offset_of!(ListEntry, prev))
                    .cast::<*mut ListEntry>();
                // SAFETY: `head` is a live `ListEntry` at the front of this
                // queue, exclusively accessed under the scheduler lock.
                unsafe { head_prev.write(entry) };
                self.queues[usize::from(priority)].0 = entry;
            }
        } else {
            // SAFETY: caller guarantees `entry` is a writable `ListEntry` not
            // in any queue.
            unsafe {
                entry.write(ListEntry {
                    next: core::ptr::null_mut(),
                    prev: tail,
                });
            }
            if tail.is_null() {
                self.queues[usize::from(priority)] = (entry, entry);
            } else {
                let tail_next = tail
                    .wrapping_byte_add(core::mem::offset_of!(ListEntry, next))
                    .cast::<*mut ListEntry>();
                // SAFETY: `tail` is a live `ListEntry` at the back of this
                // queue, exclusively accessed under the scheduler lock.
                unsafe { tail_next.write(entry) };
                self.queues[usize::from(priority)].1 = entry;
            }
        }
        self.summary |= 1 << priority;
    }

    /// Take `entry`, queued at `priority`, out of its queue.
    ///
    /// # Safety
    /// As `insert`, except that `entry` is in the queue of `priority`.
    pub unsafe fn remove(&mut self, entry: *mut ListEntry, priority: u8) {
        let queue = &mut self.queues[usize::from(priority)];
        // SAFETY: caller guarantees `entry` is a live `ListEntry` currently
        // queued at `priority`.
        let ListEntry { next, prev } = unsafe { entry.read() };
        if prev.is_null() {
            queue.0 = next;
        } else {
            let prev_next = prev
                .wrapping_byte_add(core::mem::offset_of!(ListEntry, next))
                .cast::<*mut ListEntry>();
            // SAFETY: `prev` is a live `ListEntry` preceding `entry` in this
            // queue, exclusively accessed under the scheduler lock.
            unsafe { prev_next.write(next) };
        }
        if next.is_null() {
            queue.1 = prev;
        } else {
            let next_prev = next
                .wrapping_byte_add(core::mem::offset_of!(ListEntry, prev))
                .cast::<*mut ListEntry>();
            // SAFETY: `next` is a live `ListEntry` following `entry` in this
            // queue, exclusively accessed under the scheduler lock.
            unsafe { next_prev.write(prev) };
        }
        if queue.0.is_null() {
            self.summary &= !(1 << priority);
        }
    }

    /// The first thread `admit` accepts, with its priority, left where
    /// it is: for whoever may have only some of the threads, and must
    /// look at each before deciding to have it. The threads are offered
    /// in the order they would be served: the highest priority first,
    /// and each queue from its front.
    ///
    /// # Safety
    /// Every queued link is valid.
    pub unsafe fn first_where(
        &self,
        mut admit: impl FnMut(*mut ListEntry) -> bool,
    ) -> Option<(*mut ListEntry, u8)> {
        let mut left = self.summary;
        while left != 0 {
            let priority = 31 - left.leading_zeros() as u8;
            let mut entry = self.queues[usize::from(priority)].0;
            while !entry.is_null() {
                if admit(entry) {
                    return Some((entry, priority));
                }
                let entry_next = entry
                    .wrapping_byte_add(core::mem::offset_of!(ListEntry, next))
                    .cast::<*mut ListEntry>();
                // SAFETY: `entry` is a live queued `ListEntry` in this bucket.
                entry = unsafe { entry_next.read() };
            }
            left &= !(1 << priority);
        }
        None
    }

    /// Take the first thread of the highest non-empty queue, if its
    /// priority is at least `floor`. Returns it with its priority.
    ///
    /// # Safety
    /// Every queued link is valid.
    pub unsafe fn take(&mut self, floor: u8) -> Option<(*mut ListEntry, u8)> {
        let priority = self.highest().filter(|&p| p >= floor)?;
        let entry = self.queues[usize::from(priority)].0;
        // SAFETY: per the contract; the summary bit says the queue is
        // not empty.
        unsafe { self.remove(entry, priority) };
        Some((entry, priority))
    }
}

/// How many clock ticks a thread runs before threads of its own priority
/// get a turn: two, as on Windows client systems.
pub const QUANTUM_TICKS: u8 = 2;

/// How many buckets a timer table has, as on Windows.
pub const TIMER_BUCKETS: usize = 256;

/// The bucket for a timer due at `due` (interrupt time, 100 ns units):
/// the clock tick it falls in, modulo the table size. Timers whose ticks
/// are a multiple of the table size apart share a bucket.
pub const fn timer_hand(due: u64) -> usize {
    (ticks_in(due) % TIMER_BUCKETS as u64) as usize
}

/// One processor's pending timers: a bucket per clock tick, each a list
/// in order of due time, earliest first. The table owns no memory; the
/// links are inside the timers. Touched only under its owner's lock.
///
/// Every method takes `due_of`, which reads a listed timer's due time
/// given its link, and those that change a bucket return the earliest
/// due time left in it (`u64::MAX` when empty), which the owner
/// publishes for the clock tick to read without the lock.
#[derive(Debug)]
pub struct TimerBuckets {
    heads: [*mut ListEntry; TIMER_BUCKETS],
}

// SAFETY: the table is an array of pointers; whoever holds the lock
// around it may use it from any processor.
unsafe impl Send for TimerBuckets {}

impl TimerBuckets {
    pub const fn new() -> Self {
        Self {
            heads: [core::ptr::null_mut(); TIMER_BUCKETS],
        }
    }

    /// The earliest due time in bucket `hand`.
    ///
    /// # Safety
    /// Every listed link is valid, and `due_of` may be called on it.
    unsafe fn earliest(&self, hand: usize, due_of: &impl Fn(*mut ListEntry) -> u64) -> u64 {
        match self.heads[hand] {
            head if head.is_null() => u64::MAX,
            head => due_of(head),
        }
    }

    /// List `entry`, whose due time is `due`. Among equal due times the
    /// earlier arrival stays ahead.
    ///
    /// # Safety
    /// `entry` is a writable link in no list, valid until removed or
    /// popped; every listed link is valid, and `due_of` may be called on
    /// any of them.
    pub unsafe fn insert(
        &mut self,
        entry: *mut ListEntry,
        due: u64,
        due_of: impl Fn(*mut ListEntry) -> u64,
    ) -> u64 {
        let hand = timer_hand(due);
        let (mut before, mut at) = (core::ptr::null_mut::<ListEntry>(), self.heads[hand]);
        while !at.is_null() && due_of(at) <= due {
            let at_next = at
                .wrapping_byte_add(core::mem::offset_of!(ListEntry, next))
                .cast::<*mut ListEntry>();
            // SAFETY: `at` is a live `ListEntry` in bucket `hand`.
            let next = unsafe { at_next.read() };
            (before, at) = (at, next);
        }
        // SAFETY: caller guarantees `entry` is a writable `ListEntry` not in
        // any timer list.
        unsafe {
            entry.write(ListEntry {
                next: at,
                prev: before,
            });
        }
        if before.is_null() {
            self.heads[hand] = entry;
        } else {
            let before_next = before
                .wrapping_byte_add(core::mem::offset_of!(ListEntry, next))
                .cast::<*mut ListEntry>();
            // SAFETY: `before` is a live `ListEntry` in bucket `hand`,
            // exclusively accessed under the timer table lock.
            unsafe { before_next.write(entry) };
        }
        if !at.is_null() {
            let at_prev = at
                .wrapping_byte_add(core::mem::offset_of!(ListEntry, prev))
                .cast::<*mut ListEntry>();
            // SAFETY: `at` is a live `ListEntry` in bucket `hand`, exclusively
            // accessed under the timer table lock.
            unsafe { at_prev.write(entry) };
        }
        // SAFETY: every link now listed in bucket `hand` is valid and `due_of`
        // may be called on the head per caller contract.
        unsafe { self.earliest(hand, &due_of) }
    }

    /// Visit every listed entry across all buckets in order.
    ///
    /// # Safety
    /// Every listed link in the table is valid for the duration of the call.
    pub unsafe fn for_each(&self, mut f: impl FnMut(*mut ListEntry)) {
        for &head in &self.heads {
            let mut at = head;
            while !at.is_null() {
                let at_next = at
                    .wrapping_byte_add(core::mem::offset_of!(ListEntry, next))
                    .cast::<*mut ListEntry>();
                // SAFETY: `at` is a live `ListEntry` in this bucket for the
                // duration of `for_each`.
                let next = unsafe { at_next.read() };
                f(at);
                at = next;
            }
        }
    }

    /// Unlist `entry`, which is listed with due time `due`.
    ///
    /// # Safety
    /// As `insert`, except that `entry` is in this table.
    pub unsafe fn remove(
        &mut self,
        entry: *mut ListEntry,
        due: u64,
        due_of: impl Fn(*mut ListEntry) -> u64,
    ) -> u64 {
        let hand = timer_hand(due);
        // SAFETY: caller guarantees `entry` is a live `ListEntry` in bucket `hand`.
        let ListEntry { next, prev } = unsafe { entry.read() };
        if prev.is_null() {
            self.heads[hand] = next;
        } else {
            let prev_next = prev
                .wrapping_byte_add(core::mem::offset_of!(ListEntry, next))
                .cast::<*mut ListEntry>();
            // SAFETY: `prev` is a live `ListEntry` preceding `entry` in bucket
            // `hand`, exclusively accessed under the timer table lock.
            unsafe { prev_next.write(next) };
        }
        if !next.is_null() {
            let next_prev = next
                .wrapping_byte_add(core::mem::offset_of!(ListEntry, prev))
                .cast::<*mut ListEntry>();
            // SAFETY: `next` is a live `ListEntry` following `entry` in bucket
            // `hand`, exclusively accessed under the timer table lock.
            unsafe { next_prev.write(prev) };
        }
        // SAFETY: every link remaining in bucket `hand` is valid and `due_of`
        // may be called on the head per caller contract.
        unsafe { self.earliest(hand, &due_of) }
    }

    /// Unlist and return the first timer of bucket `hand` if it is due at
    /// `now`, with the earliest due time then left in the bucket. A timer
    /// is never returned before its time.
    ///
    /// # Safety
    /// As `insert`, without an `entry`.
    pub unsafe fn pop_due(
        &mut self,
        hand: usize,
        now: u64,
        due_of: impl Fn(*mut ListEntry) -> u64,
    ) -> Option<(*mut ListEntry, u64)> {
        let head = self.heads[hand];
        if head.is_null() || due_of(head) > now {
            return None;
        }
        let head_next = head
            .wrapping_byte_add(core::mem::offset_of!(ListEntry, next))
            .cast::<*mut ListEntry>();
        // SAFETY: `head` is a live `ListEntry` at the front of bucket `hand`.
        let next = unsafe { head_next.read() };
        self.heads[hand] = next;
        if !next.is_null() {
            let next_prev = next
                .wrapping_byte_add(core::mem::offset_of!(ListEntry, prev))
                .cast::<*mut ListEntry>();
            // SAFETY: `next` is a live `ListEntry` now at the front of bucket
            // `hand`, exclusively accessed under the timer table lock.
            unsafe { next_prev.write(core::ptr::null_mut()) };
        }
        // SAFETY: every link remaining in bucket `hand` is valid and `due_of`
        // may be called on the head per caller contract.
        let earliest = unsafe { self.earliest(hand, &due_of) };
        Some((head, earliest))
    }
}

/// The buckets the clock must look at, given that it last looked during
/// tick `checked` and it is now tick `now`: every tick from `checked` to
/// `now`, both included (a timer set after the last look may be due
/// within that same tick), but each bucket once.
pub fn hands_to_check(checked: u64, now: u64) -> impl Iterator<Item = usize> {
    let span = now.saturating_sub(checked).min(TIMER_BUCKETS as u64 - 1);
    (now - span..=now).map(|tick| (tick % TIMER_BUCKETS as u64) as usize)
}

/// How long one deferred procedure call may run before the system stops
/// (`DPC_WATCHDOG_VIOLATION`), in clock ticks: 20 s, as on Windows 10.
pub const DPC_TIME_LIMIT_TICKS: u64 = 1280;

/// The clock tick, in 100 ns units: 15.625 ms, Windows' default, which is
/// what `KeQueryTimeIncrement` reports.
pub const TIME_INCREMENT: u64 = 156_250;

/// A count of a counter running at `frequency` ticks per second, in the
/// 100 ns units Windows measures time in. Exact for any count: the
/// product is taken in 128 bits.
pub const fn counter_to_time(count: u64, frequency: u64) -> u64 {
    (count as u128 * 10_000_000 / frequency as u128) as u64
}

/// Precomputed Q48 fixed-point reciprocal multiplier for converting raw
/// counter ticks to 100 ns units without a 128-bit division (`__udivti3`)
/// on the hot `interrupt_time()` path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CounterScale {
    frequency: u64,
    mul_q48: u64,
}

impl CounterScale {
    /// Minimum frequency (1 kHz) for which `(10_000_000 << 48) / frequency`
    /// fits in `u64` without overflow.
    const MIN_FAST_HZ: u64 = 1_000;

    /// Build a [`CounterScale`] for a counter ticking at `frequency` Hz.
    pub const fn new(frequency: u64) -> Self {
        let mul_q48 = if frequency >= Self::MIN_FAST_HZ {
            let f = frequency as u128;
            (((10_000_000u128 << 48) + f / 2) / f) as u64
        } else {
            0
        };
        Self { frequency, mul_q48 }
    }

    /// Convert `count` counter ticks to 100 ns units.
    #[inline]
    pub const fn to_time(self, count: u64) -> u64 {
        if self.mul_q48 != 0 {
            ((count as u128 * self.mul_q48 as u128) >> 48) as u64
        } else {
            counter_to_time(count, self.frequency)
        }
    }
}

/// Counter ticks in `micros` microseconds, rounded up: a wait must never
/// come out short.
pub const fn micros_to_counter(micros: u64, frequency: u64) -> u64 {
    (micros as u128 * frequency as u128).div_ceil(1_000_000) as u64
}

/// How many clock ticks fit in `time` (100 ns units since boot).
pub const fn ticks_in(time: u64) -> u64 {
    time / TIME_INCREMENT
}

/// `TickCountMultiplier` of the shared data page: the tick length in
/// milliseconds as a fixed-point number with 24 fraction bits, which
/// drivers' in-line code multiplies the tick count by.
pub const TICK_MULTIPLIER: u32 = (TIME_INCREMENT * (1 << 24) / 10_000) as u32;

/// Whether a time counter running at `frequency` ticks per second can be
/// believed and used. One slower than 1 MHz cannot time a microsecond
/// stall, and one faster than 100 GHz is a calibration gone wrong.
pub const fn plausible_frequency(frequency: u64) -> bool {
    1_000_000 <= frequency && frequency <= 100_000_000_000
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::UnsafeCell;
    use std::sync::Arc;

    /// A stand-in for a timer: its due time beside its link.
    #[repr(C)]
    struct FakeTimer {
        link: ListEntry,
        due: u64,
    }

    fn due_of(link: *mut ListEntry) -> u64 {
        // SAFETY: the link is the first field of a live `FakeTimer`.
        unsafe { (*link.cast::<FakeTimer>()).due }
    }

    fn timers(dues: &[u64]) -> Vec<FakeTimer> {
        dues.iter()
            .map(|&due| FakeTimer {
                link: ListEntry {
                    next: core::ptr::dangling_mut(),
                    prev: core::ptr::dangling_mut(),
                },
                due,
            })
            .collect()
    }

    /// One wait, seen from outside: the register, and what the model's
    /// actors did around it.
    struct WaitModel {
        register: WaitRegister,
        /// The waiter is off its processor.
        asleep: bool,
        /// Times the waiter was made ready, and whether any of them came
        /// while it was still on its processor (the bug the register
        /// exists to prevent).
        readied: u32,
        readied_while_running: bool,
        /// Claims that succeeded.
        won: u32,
        /// The waiter went on without sleeping.
        went_on: bool,
        woke: bool,
    }

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Step {
        Begin,
        /// Commit; on success the waiter is committed but still on its
        /// processor until `SwitchOut`.
        Commit,
        SwitchOut,
        /// A waker claims, with its own status, and readies the thread
        /// if told to.
        Wake(u32),
    }

    impl WaitModel {
        fn apply(&mut self, step: Step, committed: &mut bool) {
            match step {
                Step::Begin => self.register.begin(),
                Step::Commit => {
                    *committed = self.register.commit();
                    self.went_on = !*committed;
                }
                Step::SwitchOut => {
                    if *committed {
                        self.asleep = true;
                        // Whoever readied it before now did so while it
                        // was committed: that is allowed (`swap_busy`
                        // makes the processor that takes it wait).
                        if self.readied > 0 {
                            self.woke = true;
                        }
                    }
                }
                Step::Wake(status) => match self.register.claim(status) {
                    Some(claim) if claim.is_asleep() => {
                        self.won += 1;
                        self.readied += 1;
                        if !*committed {
                            self.readied_while_running = true;
                        }
                        if self.asleep {
                            self.woke = true;
                        }
                    }
                    Some(_) => self.won += 1,
                    None => {}
                },
            }
        }
    }

    /// Every way of interleaving the actors' steps, each actor's own
    /// steps staying in order.
    fn interleavings(
        actors: &[&[Step]],
        prefix: &mut Vec<Step>,
        at: &mut Vec<usize>,
        out: &mut Vec<Vec<Step>>,
    ) {
        let mut done = true;
        for a in 0..actors.len() {
            if at[a] < actors[a].len() {
                done = false;
                prefix.push(actors[a][at[a]]);
                at[a] += 1;
                interleavings(actors, prefix, at, out);
                at[a] -= 1;
                prefix.pop();
            }
        }
        if done {
            out.push(prefix.clone());
        }
    }

    #[test]
    fn a_wait_is_ended_exactly_once_in_every_interleaving() {
        let waiter = [Step::Begin, Step::Commit, Step::SwitchOut];
        let (first, second, third) = ([Step::Wake(7)], [Step::Wake(8)], [Step::Wake(9)]);
        for wakers in 0..=3 {
            let mut actors: Vec<&[Step]> = vec![&waiter];
            actors.extend(
                [&first[..], &second[..], &third[..]]
                    .into_iter()
                    .take(wakers),
            );
            let mut orders = Vec::new();
            interleavings(
                &actors,
                &mut Vec::new(),
                &mut vec![0; actors.len()],
                &mut orders,
            );
            // 3 steps and n single steps: (3 + n)! / 3! orders.
            assert_eq!(orders.len(), [1, 4, 20, 120][wakers]);
            for order in orders {
                let mut m = WaitModel {
                    register: WaitRegister::new(),
                    asleep: false,
                    readied: 0,
                    readied_while_running: false,
                    won: 0,
                    went_on: false,
                    woke: false,
                };
                let mut committed = false;
                for &step in &order {
                    m.apply(step, &mut committed);
                }
                let begun_at = order.iter().position(|&s| s == Step::Begin).unwrap();
                let wakes_after_begin = order[begun_at..]
                    .iter()
                    .filter(|s| matches!(s, Step::Wake(_)))
                    .count();
                let context = format!("{order:?}");
                // A wake before the wait began finds nothing; any wake
                // after it ends the wait, and exactly one does.
                assert_eq!(m.won, u32::from(wakes_after_begin > 0), "{context}");
                assert!(!m.readied_while_running, "{context}");
                assert!(m.readied <= 1, "{context}");
                if m.went_on {
                    // Claimed before it slept: never readied, and it
                    // knows why it did not sleep.
                    assert_eq!((m.readied, m.asleep), (0, false), "{context}");
                    assert!(matches!(m.register.status(), Some(7..=9)), "{context}");
                } else if wakes_after_begin > 0 {
                    // It slept, and was woken: no wake was lost.
                    assert!(m.asleep && m.woke && m.readied == 1, "{context}");
                    assert!(matches!(m.register.status(), Some(7..=9)), "{context}");
                } else {
                    // It sleeps, and nothing has tried to wake it.
                    assert!(m.asleep && m.register.status().is_none(), "{context}");
                }
                // The status is the winner's, whole.
                m.register.finish();
                assert_eq!(m.register.status(), None);
                assert_eq!(m.register.claim(1), None, "finished: nothing to claim");
            }
        }
    }

    #[test]
    fn a_wait_register_carries_any_status() {
        let r = WaitRegister::new();
        assert_eq!((r.claim(5), r.status()), (None, None));
        assert!(!r.commit(), "nothing to commit before a wait begins");
        r.begin();
        assert_eq!(r.status(), None);
        assert_eq!(r.claim(0x102).map(|c| c.found), Some(Claimed::BeforeSleep));
        assert_eq!(r.status(), Some(0x102));
        assert!(!r.commit());
        r.finish();
        r.begin();
        assert!(r.commit());
        assert_eq!(r.claim(0).map(|c| c.found), Some(Claimed::Asleep));
        assert_eq!(r.status(), Some(0));
        assert_eq!(r.claim(0xC0), None);
        r.finish();
        r.begin();
        assert!(r.claim_self(0x102));
        assert_eq!(r.status(), Some(0x102));
        assert!(!r.claim_self(0x103));
    }

    #[test]
    fn locked_peek_boot_once_and_owner_cells_enforce_contracts() {
        struct TestLock;
        struct TestReadGuard;
        struct TestWriteGuard;
        // SAFETY: single-threaded host test witness for `TestLock`.
        unsafe impl LockRead<TestLock> for TestReadGuard {}
        // SAFETY: single-threaded host test witness for `TestLock`.
        unsafe impl LockRead<TestLock> for TestWriteGuard {}
        // SAFETY: single-threaded host test witness for `TestLock`.
        unsafe impl LockWrite<TestLock> for TestWriteGuard {}

        let mut lc: LockedCell<u32, TestLock> = LockedCell::new(7);
        let r = TestReadGuard;
        let mut w = TestWriteGuard;
        assert_eq!(lc.read(&r), 7);
        lc.set(&mut w, 11);
        assert_eq!(lc.update(&mut w, |v| v + 2), 13);
        assert_eq!(*lc.get(&w), 13);
        assert_eq!(lc.replace(&mut w, 19), 13);
        *lc.get_mut_unshared() = 23;
        assert_eq!(lc.read(&r), 23);

        let pc: PeekU32<TestLock> = PeekU32::new(3);
        assert_eq!(pc.peek(), 3);
        assert_eq!(pc.update(&mut w, |v| v + 4), 7);
        assert_eq!(pc.get(&r), 7);
        assert_eq!(pc.replace(&mut w, 12), 7);
        assert_eq!(pc.update_release(&mut w, |v| v + 8), 20);
        assert_eq!(pc.replace_release(&mut w, 99), 20);
        assert_eq!(pc.peek_acquire(), 99);

        let mut target = 5u32;
        let pp: PeekPtr<u32, TestLock> = PeekPtr::new(core::ptr::null_mut());
        assert!(pp.peek().is_null());
        assert!(pp.replace_release(&mut w, &raw mut target).is_null());
        assert_eq!(pp.peek_acquire(), &raw mut target);
        assert_eq!(size_of::<LockedCell<u64, TestLock>>(), size_of::<u64>());
        assert_eq!(size_of::<PeekU64<TestLock>>(), size_of::<u64>());

        let bo: BootOnce<(u32, u64)> = BootOnce::new();
        assert!(!bo.is_initialized());
        assert_eq!(bo.try_get(), None);
        assert_eq!(bo.init((1, 2)), &(1, 2));
        assert!(bo.is_initialized());
        assert_eq!(bo.get(), &(1, 2));
        assert_eq!(bo.try_init((3, 4)), Err((3, 4)));

        let lazy_bo: BootOnce<u64> = BootOnce::new();
        let mut runs = 0u32;
        assert_eq!(
            *lazy_bo.get_or_init(|| {
                runs += 1;
                42
            }),
            42
        );
        assert_eq!(
            *lazy_bo.get_or_init(|| {
                runs += 1;
                99
            }),
            42
        );
        assert_eq!(runs, 1);

        struct TestOwner;
        struct TestWitness;
        // SAFETY: single-threaded host test witness for `TestOwner`.
        unsafe impl OwnerWitness<TestOwner> for TestWitness {}

        let oc: OwnerCell<u32, TestOwner> = OwnerCell::new(5);
        let tw = TestWitness;
        assert_eq!(oc.get(&tw), 5);
        assert_eq!(oc.update(&tw, |v| v * 3), 15);
        assert_eq!(oc.replace(&tw, 16), 15);
        assert_eq!(oc.replace(&tw, 0), 16);
        assert_eq!(oc.get(&tw), 0);
    }

    #[test]
    #[should_panic(expected = "BootOnce initialized more than once")]
    fn boot_once_double_init_panics() {
        let bo: BootOnce<u32> = BootOnce::new();
        bo.init(1);
        bo.init(2);
    }

    #[test]
    #[should_panic(expected = "BootOnce read before initialization")]
    fn boot_once_uninit_get_panics() {
        let bo: BootOnce<u32> = BootOnce::new();
        let _ = bo.get();
    }

    #[test]
    fn boot_once_get_or_init_recovers_after_panic() {
        let bo: BootOnce<u32> = BootOnce::new();
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = bo.get_or_init(|| panic!("init failed"));
        }));
        assert!(res.is_err());
        assert!(!bo.is_initialized());
        assert_eq!(bo.try_init(42), Ok(&42));
        assert_eq!(bo.get(), &42);
    }

    #[test]
    fn boot_once_get_or_init_unblocks_concurrent_waiter_after_panic() {
        use std::sync::{Arc, mpsc};
        use std::time::Duration;

        let bo = Arc::new(BootOnce::<u32>::new());
        let entered = Arc::new(AtomicBool::new(false));
        let proceed = Arc::new(AtomicBool::new(false));

        let bo1 = Arc::clone(&bo);
        let entered1 = Arc::clone(&entered);
        let proceed1 = Arc::clone(&proceed);
        let t1 = std::thread::spawn(move || {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _ = bo1.get_or_init(|| {
                    entered1.store(true, Ordering::Release);
                    while !proceed1.load(Ordering::Acquire) {
                        std::thread::yield_now();
                    }
                    panic!("concurrent init failed");
                });
            }))
            .ok();
        });

        while !entered.load(Ordering::Acquire) {
            std::thread::yield_now();
        }

        let (tx, rx) = mpsc::channel();
        let bo2 = Arc::clone(&bo);
        let t2 = std::thread::spawn(move || {
            let v = *bo2.get_or_init(|| 99);
            tx.send(v).ok();
        });

        // Give `t2` time to enter `get_or_init` and observe `INITING`.
        std::thread::sleep(Duration::from_millis(20));
        proceed.store(true, Ordering::Release);
        t1.join().unwrap();

        let got = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("concurrent waiter deadlocked after initializer panicked");
        assert_eq!(got, 99);
        assert_eq!(bo.get(), &99);
        t2.join().unwrap();
    }

    #[test]
    fn boot_once_ptr_lifecycle() {
        let mut a = 1u32;
        let mut b = 2u32;
        let cell: BootOncePtr<u32> = BootOncePtr::new();
        assert_eq!(cell.try_get(), None);
        assert!(cell.get_or_null().is_null());
        assert_eq!(cell.try_init(&raw mut a), Ok(&raw mut a));
        assert_eq!(cell.try_get(), Some(&raw mut a));
        assert_eq!(cell.get(), &raw mut a);
        assert_eq!(cell.get_or_null(), &raw mut a);
        assert_eq!(cell.try_init(&raw mut b), Err(&raw mut a));
    }

    #[test]
    #[should_panic(expected = "null")]
    fn boot_once_ptr_rejects_null() {
        let cell: BootOncePtr<u32> = BootOncePtr::new();
        cell.try_init(core::ptr::null_mut()).ok();
    }

    #[test]
    #[should_panic(expected = "more than once")]
    fn boot_once_ptr_double_init_panics() {
        let mut a = 1u32;
        let cell: BootOncePtr<u32> = BootOncePtr::new();
        cell.init(&raw mut a);
        cell.init(&raw mut a);
    }

    fn entries(n: usize) -> Vec<ListEntry> {
        (0..n)
            .map(|_| ListEntry {
                next: core::ptr::dangling_mut(),
                prev: core::ptr::dangling_mut(),
            })
            .collect()
    }

    fn rq_insert(ready: &mut ReadyQueues, entry: *mut ListEntry, priority: u8, front: bool) {
        // SAFETY: test nodes outlive the queue's use of them.
        unsafe { ready.insert(entry, priority, front) };
    }

    fn rq_take(ready: &mut ReadyQueues, floor: u8) -> Option<(*mut ListEntry, u8)> {
        // SAFETY: every queued test node is live.
        unsafe { ready.take(floor) }
    }

    fn rq_remove(ready: &mut ReadyQueues, entry: *mut ListEntry, priority: u8) {
        // SAFETY: `entry` is queued at `priority` and all test nodes are live.
        unsafe { ready.remove(entry, priority) };
    }

    fn rq_first_where(
        ready: &ReadyQueues,
        admit: impl FnMut(*mut ListEntry) -> bool,
    ) -> Option<(*mut ListEntry, u8)> {
        // SAFETY: every queued test node is live.
        unsafe { ready.first_where(admit) }
    }

    #[test]
    fn ready_queues_serve_the_highest_priority_in_turn() {
        let mut nodes = entries(6);
        let p: Vec<*mut ListEntry> = nodes.iter_mut().map(core::ptr::from_mut).collect();
        let mut ready = ReadyQueues::new();
        assert_eq!((ready.highest(), rq_take(&mut ready, 0)), (None, None));
        rq_insert(&mut ready, p[0], 8, false);
        rq_insert(&mut ready, p[1], 8, false);
        rq_insert(&mut ready, p[2], 31, false);
        rq_insert(&mut ready, p[3], 0, false);
        rq_insert(&mut ready, p[4], 8, true);
        assert_eq!(ready.highest(), Some(31));
        assert_eq!(rq_take(&mut ready, 0), Some((p[2], 31)));
        // At the front goes first; the rest in order of arrival.
        assert_eq!(rq_take(&mut ready, 0), Some((p[4], 8)));
        assert_eq!(rq_take(&mut ready, 0), Some((p[0], 8)));
        // Nothing at or above the floor: left alone.
        assert_eq!(rq_take(&mut ready, 9), None);
        assert_eq!(rq_take(&mut ready, 8), Some((p[1], 8)));
        assert_eq!(ready.highest(), Some(0));
        assert_eq!(rq_take(&mut ready, 1), None);
        assert_eq!(rq_take(&mut ready, 0), Some((p[3], 0)));
        assert_eq!((ready.highest(), rq_take(&mut ready, 0)), (None, None));
        // To the front of an empty queue, then behind it.
        rq_insert(&mut ready, p[5], 4, true);
        rq_insert(&mut ready, p[0], 4, false);
        assert_eq!(rq_take(&mut ready, 0), Some((p[5], 4)));
        assert_eq!(rq_take(&mut ready, 0), Some((p[0], 4)));
    }

    #[test]
    fn ready_queues_offer_every_thread_in_the_order_it_would_be_served() {
        let mut nodes = entries(6);
        let p: Vec<*mut ListEntry> = nodes.iter_mut().map(core::ptr::from_mut).collect();
        let mut ready = ReadyQueues::new();
        assert_eq!(rq_first_where(&ready, |_| true), None);
        rq_insert(&mut ready, p[0], 8, false);
        rq_insert(&mut ready, p[1], 8, false);
        rq_insert(&mut ready, p[2], 8, false);
        rq_insert(&mut ready, p[3], 12, false);
        rq_insert(&mut ready, p[4], 12, false);
        rq_insert(&mut ready, p[5], 3, false);
        // Whoever may have any of them is offered the one `take`
        // would take, and a look takes nothing.
        assert_eq!(rq_first_where(&ready, |_| true), Some((p[3], 12)));
        assert_eq!(rq_first_where(&ready, |_| true), Some((p[3], 12)));
        // Not the best: the next behind it in its queue.
        assert_eq!(rq_first_where(&ready, |e| e != p[3]), Some((p[4], 12)));
        // None of the best queue: the next queue down, from its
        // front, and past those refused there to the one behind.
        let low = |e| e != p[3] && e != p[4];
        assert_eq!(rq_first_where(&ready, low), Some((p[0], 8)));
        assert_eq!(
            rq_first_where(&ready, |e| low(e) && e != p[0]),
            Some((p[1], 8))
        );
        assert_eq!(rq_first_where(&ready, |e| e == p[2]), Some((p[2], 8)));
        assert_eq!(rq_first_where(&ready, |e| e == p[5]), Some((p[5], 3)));
        assert_eq!(rq_first_where(&ready, |_| false), None);
        // Each thread is offered once, in the order of service.
        let mut offered = Vec::new();
        let none = rq_first_where(&ready, |e| {
            offered.push(e);
            false
        });
        assert_eq!(none, None);
        assert_eq!(offered, [p[3], p[4], p[0], p[1], p[2], p[5]]);
        // What was found behind others comes out, and they stay.
        let (found, priority) = rq_first_where(&ready, |e| e == p[1]).unwrap();
        rq_remove(&mut ready, found, priority);
        assert_eq!(rq_take(&mut ready, 0), Some((p[3], 12)));
        assert_eq!(rq_take(&mut ready, 0), Some((p[4], 12)));
        assert_eq!(rq_take(&mut ready, 0), Some((p[0], 8)));
        assert_eq!(rq_take(&mut ready, 0), Some((p[2], 8)));
        assert_eq!(rq_take(&mut ready, 0), Some((p[5], 3)));
        assert_eq!(rq_first_where(&ready, |_| true), None);
    }

    #[test]
    fn ready_queues_give_up_a_thread_from_any_place() {
        for victim in 0..3 {
            let mut nodes = entries(4);
            let p: Vec<*mut ListEntry> = nodes.iter_mut().map(core::ptr::from_mut).collect();
            let mut ready = ReadyQueues::new();
            for &entry in &p[..3] {
                rq_insert(&mut ready, entry, 12, false);
            }
            rq_insert(&mut ready, p[3], 3, false);
            rq_remove(&mut ready, p[victim], 12);
            assert_eq!(ready.highest(), Some(12));
            for i in (0..3).filter(|&i| i != victim) {
                assert_eq!(rq_take(&mut ready, 0), Some((p[i], 12)));
            }
            // The queue emptied by taking: its summary bit is gone.
            assert_eq!(ready.highest(), Some(3));
            rq_remove(&mut ready, p[3], 3);
            assert_eq!(ready.highest(), None);
            // Emptied by removal, a queue is whole again.
            rq_insert(&mut ready, p[victim], 12, true);
            rq_insert(&mut ready, p[3], 12, false);
            assert_eq!(rq_take(&mut ready, 0), Some((p[victim], 12)));
            assert_eq!(rq_take(&mut ready, 0), Some((p[3], 12)));
        }
    }

    const T: u64 = TIME_INCREMENT;
    /// One turn of the table.
    const TURN: u64 = TIMER_BUCKETS as u64 * T;

    fn tb_insert(table: &mut TimerBuckets, entry: *mut ListEntry, due: u64) -> u64 {
        // SAFETY: test timer nodes outlive the table's use of them.
        unsafe { table.insert(entry, due, due_of) }
    }

    fn tb_remove(table: &mut TimerBuckets, entry: *mut ListEntry, due: u64) -> u64 {
        // SAFETY: `entry` is listed in `table` and all test timer nodes are live.
        unsafe { table.remove(entry, due, due_of) }
    }

    fn tb_pop_due(
        table: &mut TimerBuckets,
        hand: usize,
        now: u64,
    ) -> Option<(*mut ListEntry, u64)> {
        // SAFETY: all listed test timer nodes are live.
        unsafe { table.pop_due(hand, now, due_of) }
    }

    #[test]
    fn timer_hands() {
        assert_eq!(timer_hand(0), 0);
        assert_eq!(timer_hand(T - 1), 0);
        assert_eq!(timer_hand(T), 1);
        assert_eq!(timer_hand(255 * T), 255);
        assert_eq!(timer_hand(TURN), 0);
        assert_eq!(timer_hand(TURN + 3 * T + 5), 3);
    }

    #[test]
    fn timers_come_out_in_due_order_and_never_early() {
        // All in bucket 5: two in the same tick, one a turn later, one
        // equal to another.
        let dues = [5 * T + 900, 5 * T + 100, TURN + 5 * T, 5 * T + 100];
        let mut nodes = timers(&dues);
        let p: Vec<*mut ListEntry> = nodes
            .iter_mut()
            .map(|n| core::ptr::from_mut(n).cast::<ListEntry>())
            .collect();
        let mut table = TimerBuckets::new();
        assert_eq!(tb_insert(&mut table, p[0], dues[0]), 5 * T + 900);
        assert_eq!(tb_insert(&mut table, p[1], dues[1]), 5 * T + 100);
        assert_eq!(tb_insert(&mut table, p[2], dues[2]), 5 * T + 100);
        assert_eq!(tb_insert(&mut table, p[3], dues[3]), 5 * T + 100);
        // Not yet due, and nothing in other buckets.
        assert_eq!(tb_pop_due(&mut table, 5, 5 * T + 99), None);
        assert_eq!(tb_pop_due(&mut table, 6, u64::MAX), None);
        // Equal due times: first come, first served.
        assert_eq!(
            tb_pop_due(&mut table, 5, 5 * T + 100),
            Some((p[1], 5 * T + 100))
        );
        assert_eq!(
            tb_pop_due(&mut table, 5, 5 * T + 100),
            Some((p[3], 5 * T + 900))
        );
        assert_eq!(tb_pop_due(&mut table, 5, 5 * T + 100), None);
        assert_eq!(tb_pop_due(&mut table, 5, 6 * T), Some((p[0], TURN + 5 * T)));
        // The one a turn later shares the bucket but is not due.
        assert_eq!(tb_pop_due(&mut table, 5, 6 * T), None);
        assert_eq!(
            tb_pop_due(&mut table, 5, TURN + 5 * T),
            Some((p[2], u64::MAX))
        );
        assert_eq!(tb_pop_due(&mut table, 5, u64::MAX), None);
    }

    #[test]
    fn timers_can_be_removed_from_any_position() {
        let dues = [7 * T + 1, 7 * T + 2, 7 * T + 3];
        for victim in 0..3 {
            let mut nodes = timers(&dues);
            let p: Vec<*mut ListEntry> = nodes
                .iter_mut()
                .map(|n| core::ptr::from_mut(n).cast::<ListEntry>())
                .collect();
            let mut table = TimerBuckets::new();
            // Inserted out of order.
            for i in [2, 0, 1] {
                tb_insert(&mut table, p[i], dues[i]);
            }
            let left: Vec<usize> = (0..3).filter(|&i| i != victim).collect();
            assert_eq!(
                tb_remove(&mut table, p[victim], dues[victim]),
                dues[left[0]]
            );
            assert_eq!(
                tb_pop_due(&mut table, 7, u64::MAX),
                Some((p[left[0]], dues[left[1]]))
            );
            // Removing the last one empties the bucket.
            assert_eq!(tb_remove(&mut table, p[left[1]], dues[left[1]]), u64::MAX);
            assert_eq!(tb_pop_due(&mut table, 7, u64::MAX), None);
            // And the bucket is usable again.
            assert_eq!(tb_insert(&mut table, p[victim], dues[victim]), dues[victim]);
        }
    }

    #[test]
    fn the_clock_checks_each_bucket_it_must_and_once() {
        let hands = |checked, now| hands_to_check(checked, now).collect::<Vec<_>>();
        // The tick last looked at is looked at again.
        assert_eq!(hands(10, 10), [10]);
        assert_eq!(hands(10, 11), [10, 11]);
        assert_eq!(hands(10, 13), [10, 11, 12, 13]);
        // Across the end of the table.
        assert_eq!(hands(254, 257), [254, 255, 0, 1]);
        // A long gap: every bucket, each once, ending at now's.
        let all = hands(0, 1000);
        assert_eq!(all.len(), TIMER_BUCKETS);
        assert_eq!(all.last(), Some(&(1000 % TIMER_BUCKETS)));
        let mut sorted = all.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), TIMER_BUCKETS);
        // Exactly a turn apart is already "every bucket".
        assert_eq!(hands(0, 255).len(), 256);
        assert_eq!(hands(0, 256).len(), 256);
        // The clock never runs backwards, but a stale `checked` must not
        // underflow.
        assert_eq!(hands(11, 10), [10]);
    }

    fn links(n: usize) -> Vec<Link> {
        (0..n)
            .map(|_| Link {
                // Stale on purpose: push must not trust it.
                next: core::ptr::dangling_mut(),
            })
            .collect()
    }

    fn fifo_push(q: &mut Fifo, link: *mut Link) {
        // SAFETY: test links outlive the queue's use of them.
        unsafe { q.push(link) };
    }

    fn fifo_push_front(q: &mut Fifo, link: *mut Link) {
        // SAFETY: test links outlive the queue's use of them.
        unsafe { q.push_front(link) };
    }

    fn fifo_pop(q: &mut Fifo) -> *mut Link {
        // SAFETY: every queued test link is live.
        unsafe { q.pop() }
    }

    fn fifo_remove(q: &mut Fifo, link: *mut Link) -> bool {
        // SAFETY: every queued test link is live.
        unsafe { q.remove(link) }
    }

    #[test]
    fn fifo_serves_in_order() {
        let mut nodes = links(3);
        let p: Vec<*mut Link> = nodes.iter_mut().map(core::ptr::from_mut).collect();
        let mut q = Fifo::new();
        assert!(q.is_empty() && fifo_pop(&mut q).is_null());
        for &link in &p {
            fifo_push(&mut q, link);
        }
        assert!(!q.is_empty());
        assert_eq!(
            [fifo_pop(&mut q), fifo_pop(&mut q), fifo_pop(&mut q)],
            [p[0], p[1], p[2]]
        );
        assert!(q.is_empty() && fifo_pop(&mut q).is_null());
        // Empty again: usable again.
        fifo_push(&mut q, p[1]);
        fifo_push(&mut q, p[0]);
        assert_eq!(
            [fifo_pop(&mut q), fifo_pop(&mut q), fifo_pop(&mut q)],
            [p[1], p[0], core::ptr::null_mut()]
        );
    }

    #[test]
    fn fifo_serves_what_is_put_in_front_first() {
        let mut nodes = links(4);
        let p: Vec<*mut Link> = nodes.iter_mut().map(core::ptr::from_mut).collect();
        let mut q = Fifo::new();
        // Into an empty queue: the only one, and the back too.
        fifo_push_front(&mut q, p[0]);
        fifo_push(&mut q, p[1]);
        fifo_push_front(&mut q, p[2]);
        fifo_push_front(&mut q, p[3]);
        assert_eq!(
            [
                fifo_pop(&mut q),
                fifo_pop(&mut q),
                fifo_pop(&mut q),
                fifo_pop(&mut q),
                fifo_pop(&mut q),
            ],
            [p[3], p[2], p[0], p[1], core::ptr::null_mut()]
        );
        assert!(q.is_empty());
        fifo_push_front(&mut q, p[1]);
        assert!(fifo_remove(&mut q, p[1]) && q.is_empty());
        fifo_push(&mut q, p[0]);
        assert_eq!(fifo_pop(&mut q), p[0]);
    }

    #[test]
    fn fifo_removes_from_any_position() {
        for victim in 0..3 {
            let mut nodes = links(4);
            let p: Vec<*mut Link> = nodes.iter_mut().map(core::ptr::from_mut).collect();
            let mut q = Fifo::new();
            for &link in &p[..3] {
                fifo_push(&mut q, link);
            }
            assert!(!fifo_remove(&mut q, p[3]), "not in the queue");
            assert!(fifo_remove(&mut q, p[victim]));
            assert!(!fifo_remove(&mut q, p[victim]), "already out");
            // The tail is still right: a push lands at the back.
            fifo_push(&mut q, p[3]);
            let mut left: Vec<*mut Link> = p[..3].to_vec();
            left.remove(victim);
            left.push(p[3]);
            let got: Vec<*mut Link> = (0..3).map(|_| fifo_pop(&mut q)).collect();
            assert_eq!(got, left);
            assert!(q.is_empty());
        }
        // The only one.
        let mut nodes = links(1);
        let only: *mut Link = &raw mut nodes[0];
        let mut q = Fifo::new();
        fifo_push(&mut q, only);
        assert!(fifo_remove(&mut q, only) && q.is_empty());
        fifo_push(&mut q, only);
        assert_eq!(fifo_pop(&mut q), only);
    }

    #[test]
    fn irql_moves_one_way_per_call() {
        assert_eq!(check_raise(0, 2), Ok(()));
        assert_eq!(check_raise(2, 2), Ok(()));
        assert_eq!(
            check_raise(2, 1),
            Err(Violation::RaiseBelow { current: 2, new: 1 })
        );
        assert_eq!(check_lower(2, 0), Ok(()));
        assert_eq!(check_lower(2, 2), Ok(()));
        assert_eq!(
            check_lower(0, 2),
            Err(Violation::LowerAbove { current: 0, new: 2 })
        );
    }

    #[test]
    fn locks_nest_in_rising_rank_and_unwind_in_reverse() {
        let mut held = Held::new();
        assert_eq!(held.acquire(0x1000, 10), Ok(()));
        assert_eq!(held.acquire(0x2000, 20), Ok(()));
        assert_eq!(held.acquire(0x3000, 30), Ok(()));
        assert_eq!(held.depth(), 3);
        assert_eq!(held.release(0x3000), Ok(()));
        assert_eq!(held.release(0x2000), Ok(()));
        assert_eq!(held.release(0x1000), Ok(()));
        assert_eq!(held.depth(), 0);
    }

    #[test]
    fn nesting_violations() {
        let mut held = Held::new();
        held.acquire(0x1000, 20).unwrap();
        assert_eq!(held.acquire(0x1000, 20), Err(Violation::Recursive));
        assert_eq!(
            held.acquire(0x1000, 99),
            Err(Violation::Recursive),
            "whatever the rank"
        );
        assert_eq!(
            held.acquire(0x2000, 10),
            Err(Violation::Order {
                held: 20,
                wanted: 10
            })
        );
        assert_eq!(
            held.acquire(0x2000, 20),
            Err(Violation::Order {
                held: 20,
                wanted: 20
            }),
            "two locks of one rank never nest"
        );
        assert_eq!(held.depth(), 1, "a refused lock is not recorded");

        held.acquire(0x2000, 30).unwrap();
        assert_eq!(held.release(0x1000), Err(Violation::NotInnermost));
        assert_eq!(held.release(0x9000), Err(Violation::NotHeld));
        assert_eq!(held.depth(), 2, "a refused release changes nothing");
        held.release(0x2000).unwrap();
        held.release(0x1000).unwrap();
        assert_eq!(held.release(0x1000), Err(Violation::NotHeld));
    }

    #[test]
    fn nesting_has_a_limit() {
        let mut held = Held::new();
        for i in 0..MAX_HELD {
            held.acquire(0x1000 + i, i as u8 + 1).unwrap();
        }
        assert_eq!(held.acquire(0x9000, 200), Err(Violation::TooDeep));
    }

    #[test]
    fn same_rank_sorted_supports_64_objects_and_enforces_order() {
        let mut held = Held::new();
        // Outer lock before sorted dispatcher locks.
        held.acquire(0x100, 10).unwrap();
        let mut prevs = [0usize; 64];
        for (i, slot) in prevs.iter_mut().enumerate() {
            *slot = held.acquire_same_sorted(0x1000 + i * 0x40, 11).unwrap();
        }
        // Coalesced into one slot on top of the outer lock.
        assert_eq!(held.depth(), 2);
        // Duplicate or out-of-order address rejected.
        assert_eq!(
            held.acquire_same_sorted(0x1000 + 63 * 0x40, 11),
            Err(Violation::Recursive)
        );
        assert_eq!(
            held.acquire_same_sorted(0x1000 + 10 * 0x40, 11),
            Err(Violation::Order {
                held: 11,
                wanted: 11
            })
        );
        // Inner higher-rank lock still nests cleanly on top.
        held.acquire(0x9000, 220).unwrap();
        assert_eq!(held.depth(), 3);
        held.release(0x9000).unwrap();
        // Reverse LIFO unwind restores every address.
        for i in (0..64).rev() {
            held.release_same_sorted(0x1000 + i * 0x40, prevs[i])
                .unwrap();
        }
        assert_eq!(held.depth(), 1);
        held.release(0x100).unwrap();
        assert_eq!(held.depth(), 0);
    }

    #[test]
    fn ticket_lock_basics() {
        let lock = TicketLock::new();
        assert!(!lock.is_locked());
        lock.lock();
        assert!(lock.is_locked());
        assert!(!lock.try_lock(), "a held lock cannot be taken");
        lock.unlock();
        assert!(lock.try_lock());
        lock.unlock();
        assert!(!lock.is_locked());
        // Forcing a held lock leaves it held by the forcer.
        lock.lock();
        lock.force();
        assert!(lock.is_locked());
        lock.unlock();
        assert!(!lock.is_locked());
    }

    struct Counter(UnsafeCell<u64>);
    // SAFETY: only touched while holding the lock under test.
    unsafe impl Sync for Counter {}

    /// Eight threads, each incrementing a plain counter under the lock: a
    /// lock that ever lets two in loses increments.
    #[test]
    fn ticket_lock_excludes() {
        const THREADS: u64 = 8;
        const ROUNDS: u64 = 20_000;
        let shared = Arc::new((TicketLock::new(), Counter(UnsafeCell::new(0))));
        let threads: Vec<_> = (0..THREADS)
            .map(|t| {
                let shared = Arc::clone(&shared);
                std::thread::spawn(move || {
                    for i in 0..ROUNDS {
                        // Mix blocking and trying acquisitions.
                        if (i + t) % 3 == 0 {
                            while !shared.0.try_lock() {
                                std::thread::yield_now();
                            }
                        } else {
                            shared.0.lock();
                        }
                        let value = shared.1.0.get();
                        // SAFETY: this thread exclusively holds `shared.0`.
                        let seen = unsafe { value.read() };
                        std::hint::black_box(seen);
                        // SAFETY: this thread exclusively holds `shared.0`.
                        unsafe { value.write(seen + 1) };
                        shared.0.unlock();
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        // SAFETY: every thread has finished.
        assert_eq!(unsafe { *shared.1.0.get() }, THREADS * ROUNDS);
        assert!(!shared.0.is_locked());
    }

    #[test]
    fn counter_arithmetic() {
        // One second of any counter is ten million units.
        for frequency in [1_000_000, 3_579_545, 62_500_000, 2_999_999_999, 1 << 40] {
            assert_eq!(counter_to_time(frequency, frequency), 10_000_000);
            assert_eq!(counter_to_time(0, frequency), 0);
            assert_eq!(micros_to_counter(1_000_000, frequency), frequency);
        }
        // No overflow after a century of a fast counter.
        let century = 3_000_000_000u64 * 86_400 * 365 * 100;
        assert_eq!(
            counter_to_time(century, 3_000_000_000),
            86_400 * 365 * 100 * 10_000_000
        );
        // Rounds down: time never runs ahead of the counter.
        assert_eq!(counter_to_time(1, 3), 3_333_333);
        // A wait rounds up: never short.
        assert_eq!(micros_to_counter(1, 3_579_545), 4);
        assert_eq!(micros_to_counter(0, 3_579_545), 0);
        assert!(counter_to_time(micros_to_counter(1500, 3_579_545), 3_579_545) >= 15_000);
    }

    #[test]
    fn ticks() {
        assert_eq!(ticks_in(0), 0);
        assert_eq!(ticks_in(TIME_INCREMENT - 1), 0);
        assert_eq!(ticks_in(TIME_INCREMENT), 1);
        assert_eq!(ticks_in(10_000_000), 64, "64 ticks a second");
    }

    #[test]
    fn the_tick_multiplier_turns_ticks_into_milliseconds() {
        // What Windows publishes for a 15.625 ms tick.
        assert_eq!(TICK_MULTIPLIER, 0x0FA0_0000);
        // As `GetTickCount` and drivers' in-line code use it.
        let millis = |ticks: u64| (ticks * u64::from(TICK_MULTIPLIER)) >> 24;
        assert_eq!(millis(0), 0);
        assert_eq!(millis(1), 15);
        assert_eq!(millis(2), 31);
        assert_eq!(millis(64), 1000);
        // Exact over days: the tick is a whole number of 1/64 ms.
        let day = 64 * 86_400;
        assert_eq!(millis(49 * day), 49 * 86_400_000);
        // And it agrees with the tick length drivers are told.
        assert_eq!(millis(1 << 20), (TIME_INCREMENT << 20) / 10_000);
    }

    #[test]
    fn a_counter_frequency_is_believed_within_bounds() {
        // Real counters: the ACPI timer is too slow to be the time base,
        // QEMU's arm64 timer and a PC's TSC are not.
        assert!(!plausible_frequency(3_579_545 / 4));
        assert!(plausible_frequency(62_500_000));
        assert!(plausible_frequency(2_999_999_999));
        // The bounds themselves, and one either side.
        assert!(!plausible_frequency(999_999));
        assert!(plausible_frequency(1_000_000));
        assert!(plausible_frequency(100_000_000_000));
        assert!(!plausible_frequency(100_000_000_001));
        // What a failed calibration returns.
        assert!(!plausible_frequency(0));
        assert!(!plausible_frequency(u64::MAX));
        // A believed frequency can time one microsecond without the
        // count rounding to nothing.
        assert!(micros_to_counter(1, 1_000_000) >= 1);
    }

    #[test]
    fn passive_held_allows_ascending_and_address_ordered_same_rank() {
        let mut h = PassiveHeld::new();
        assert_eq!(h.acquire(0x1000, 1), Ok(()));
        assert_eq!(h.acquire(0x2000, 5), Ok(()));
        // Same rank with higher address is allowed.
        assert_eq!(h.acquire(0x3000, 5), Ok(()));
        // Same rank with lower address is rejected.
        assert_eq!(
            h.acquire(0x2500, 5),
            Err(PassiveViolation::SameRankOrder {
                rank: 5,
                held_id: 0x3000,
                wanted_id: 0x2500,
            })
        );
        // Recursive acquisition of an already-held lock is rejected.
        assert_eq!(h.acquire(0x2000, 5), Err(PassiveViolation::Recursive));
        // Lower rank is rejected.
        assert_eq!(
            h.acquire(0x4000, 4),
            Err(PassiveViolation::Order { held: 5, wanted: 4 })
        );
        // Release out of LIFO order keeps remaining locks intact and ordered.
        assert!(h.contains(0x2000));
        assert!(!h.contains(0x9999));
        assert_eq!(h.max_rank(), 5);
        h.release(0x2000);
        assert!(!h.contains(0x2000));
        assert_eq!(h.depth(), 2);
        assert_eq!(h.max_rank(), 5);
        h.release(0x3000);
        assert_eq!(h.max_rank(), 1);
        h.release(0x1000);
        assert_eq!(h.depth(), 0);
        assert_eq!(h.max_rank(), 0);
    }

    #[test]
    fn irql_stack_enforces_strict_lifo_and_capacity() {
        let mut s: IrqlStack<3> = IrqlStack::new();
        assert_eq!(s.depth(), 0);
        assert_eq!(s.pop(1), Err(Violation::NotHeld));

        let t1 = s.push(0).unwrap();
        let t2 = s.push(1).unwrap();
        let t3 = s.push(2).unwrap();
        assert_eq!(s.depth(), 3);
        assert_eq!(s.push(2), Err(Violation::TooDeep));

        // Dropping an outer token while inner tokens remain is rejected.
        assert_eq!(s.pop(t1), Err(Violation::NotInnermost));
        assert_eq!(s.pop(t2), Err(Violation::NotInnermost));
        assert_eq!(s.pop(999), Err(Violation::NotHeld));

        // Strict LIFO pops succeed and restore saved IRQLs.
        assert_eq!(s.pop(t3), Ok(2));
        assert_eq!(s.pop(t2), Ok(1));
        assert_eq!(s.pop(t1), Ok(0));
        assert_eq!(s.depth(), 0);
        assert_eq!(s.pop(t1), Err(Violation::NotHeld));
    }

    #[test]
    fn lock_witness_carries_lock_id() {
        struct DummyLock(usize);
        // SAFETY: test-only mock lock guard carrying a fixed non-zero lock id.
        unsafe impl LockGuard<DummyLock> for DummyLock {
            fn lock_id(&self) -> usize {
                self.0
            }
        }
        let g = DummyLock(0xDEAD_BEE0);
        let w = LockWitness::from_guard(&g);
        let w2 = w;
        assert_eq!(w.lock_id(), 0xDEAD_BEE0);
        assert_eq!(w2.lock_id(), 0xDEAD_BEE0);
    }

    #[test]
    fn counter_scale_matches_exact_division_and_is_monotonic() {
        for freq in [
            1_000u64,
            10_000_000,
            24_000_000,
            62_500_000,
            2_400_000_000,
            3_686_400_000,
            5_000_000_000,
        ] {
            let scale = CounterScale::new(freq);
            let mut counts = [
                0u64,
                1,
                123,
                freq / 1000,
                freq,
                freq.saturating_mul(3600),
                freq.saturating_mul(86_400),
            ];
            counts.sort_unstable();
            let mut prev = 0u64;
            for count in counts {
                let fast = scale.to_time(count);
                let exact = counter_to_time(count, freq);
                assert!(
                    fast.abs_diff(exact) <= 1,
                    "freq={freq} count={count} fast={fast} exact={exact}"
                );
                assert!(fast >= prev);
                prev = fast;
            }
        }
        // Sub-kHz fallback delegates to exact division.
        let slow = CounterScale::new(500);
        assert_eq!(slow.to_time(500), 10_000_000);
    }
}
