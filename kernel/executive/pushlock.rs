//! Push locks (`EX_PUSH_LOCK`): the reader/writer lock that is one word
//! of the driver's memory.
//!
//! Microsoft documents the semantics under the filter manager's names
//! ([`FltAcquirePushLockExclusive`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/fltkernel/nf-fltkernel-fltacquirepushlockexclusive)
//! and its siblings); drivers of this Windows import the `Ex...Ex`
//! routines here, whose second argument, flags, is zero.
//!
//! The word's transitions are `crate::lib::executive::pushlock`'s, which also
//! states the protocol and checks its every interleaving. This file makes each
//! transition one compare-and-swap on the driver's word and supplies what the
//! logic leaves to the kernel:
//!
//! - **The queues.** A thread that must wait describes itself in a
//!   [`Waiter`] on its own stack and links it at the tail of one of
//!   [`QUEUES`] queues, picked by the lock's address. Each queue has a
//!   spin lock (`doc/LOCKING.md`); `WAITING` in a lock's word is set
//!   exactly while a queue holds a waiter for it, both changing only
//!   under that spin lock.
//! - **Sleeping and waking.** A waiter sleeps on a synchronization event
//!   in its `Waiter`. The releaser with the duty to wake takes waiters
//!   off the queue under the spin lock and sets their events after
//!   dropping it. A woken thread starts over: it is not handed the lock.
//!
//! A release of a lock the word says is not held stops the system.
//! Windows does not check; the word would no longer mean anything.

#![allow(non_snake_case)]

pub(super) use crate::kcore::{Rank, SpinLock, wait};
use crate::lib::executive::pushlock::{self, Access, Acquire, NotHeld, Release, Wake};
pub(super) use core::cell::UnsafeCell;
pub(super) use core::mem::MaybeUninit;
pub(super) use core::ops::{Deref, DerefMut};
pub(super) use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
pub(super) use nk_ntabi::ex::EX_PUSH_LOCK;
pub(super) use nk_ntabi::ke::{FAST_MUTEX, KEVENT, KMUTANT};

/// Mandatory passive-lock acquisition rank for all kernel-internal sleeping
/// locks ([`PushLock`], [`RankedMutex`], and [`RankedGuardedMutex`]; see
/// `doc/LOCKING.md`).
///
/// Every kernel passive lock carries an explicit non-zero rank. Acquiring one
/// unconditionally verifies that no passive lock of higher rank (or equal rank
/// with address `>=` this lock) is already held on the current thread, catching
/// passive-lock inversions immediately.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum PassiveRank {
    /// PnP device-tree and driver-lifecycle engine (`pnp::engine::ENGINE`).
    PnpEngine = 1,
    /// Kernel image loader and unload serializer (`ldr::LOADER`).
    LdrLoader = 2,
    /// Silo monitor registration/callback serializer (`ps::silo::MONITORS`).
    SiloMonitors = 3,
    /// Registry flush serializer (`cm::hive::FLUSH_LOCK`).
    CmFlush = 4,
    /// KTM persistent log-file serializer (`tm::TransactionManager::log_lock`).
    /// Ordered strictly before `CmMounts`/`CmHive` because WAL I/O enters
    /// filesystem drivers that may query the registry.
    TmLog = 5,
    /// Device interface registry and link-state serializer (`pnp::interface::INTERFACES`).
    PnpInterface = 6,
    /// Registry mounted-hive table (`cm::hive::MOUNTS`).
    CmMounts = 7,
    /// In-memory registry hive tree (`cm::HIVE`).
    CmHive = 8,
    /// RAW filesystem volume state (`io::raw::Vcb::state`).
    RawVcb = 9,
    /// Wait completion packet associate/cancel serializer (`ex::tp::WaitCompletionPacket::op_lock`).
    WcpOp = 10,
    /// ETW real-time event delivery barrier (`etw::trace::DELIVERY_LOCK`).
    EtwDelivery = 11,
    /// ETW session/provider/consumer registry (`etw::trace::TRACE_STATE`).
    EtwState = 12,
    /// Object manager directory namespace (`ob::NAMESPACE`).
    Namespace = 13,
    /// ALPC engine state (`alpc::STATE`).
    AlpcState = 14,
    /// ALPC delivered-sender table (`alpc::DELIVERED_SENDERS`).
    AlpcDelivered = 15,
    /// Windows Notification Facility state table (`ex::wnf::WNF_TABLE`).
    WnfTable = 16,
    /// Per-job object state (`ps::job::Job::inner`).
    Job = 17,
    /// Active session directory (`ps::session::SESSIONS`).
    Sessions = 18,
    /// Session-loaded driver image table (`ldr::SESSION_IMAGES`).
    SessionImages = 19,
    /// Session image VA allocator (`mm::session::SESSION_IMAGE_VA`).
    SessionImageVa = 20,
    /// Cached system DLL / NLS sections (`ps::sysdll::{SYSDLL, LOCALE_NLS, SORT_DEFAULT_NLS}`).
    SysDll = 21,
    /// Session region-heap registry (`rtl::heap::REGION_HEAPS`).
    RegionHeaps = 22,
    /// Per-heap backing allocator (`rtl::heap::KernelHeap::backing`).
    HeapBacking = 23,
    /// Per-`AddressSpace` multi-phase swap serializer (`mm::space::AddressSpace::swap_lock`).
    AddressSpaceSwap = 24,
    /// Per-`AddressSpace` VAD + PTE lock (`mm::space::AddressSpace::lock`).
    AddressSpace = 25,
    /// Per-session and system view tables (`ps::session::Session::views`, `mm::session::SYSTEM_VIEWS`).
    SessionViews = 26,
    /// Active paging-file registry (`mm::pagefile::PAGEFILES`).
    Pagefiles = 27,
    /// Per-process and kernel handle tables (`ob::handle::HandleTable`).
    HandleTable = 28,
    /// Win32k shadow SSDT registration tables (`Session::shadow_tables`, `svc::shadow::GLOBAL_SHADOW_TABLES`).
    ShadowTables = 29,
    /// Kernel/global atom tables (`rtl::atom::AtomTable::inner`).
    AtomTable = 30,
    /// PnP DeviceApi notification table (`pnp::devapi::NOTIFICATIONS`).
    DevApiNotify = 31,
    /// Per-thread UTF-16 name buffer (`ke::thread::Thread::thread_name`).
    ThreadName = 32,
    /// Cache manager per-`Scm` BCB/MBCB guarded mutex (`cc::Scm::bcb_lock`).
    CcBcb = 33,
    /// FsRtl per-file context list (`fsrtl::context::PerFileControl`).
    FsRtlContext = 34,
    /// Broadcast DPC serializer (`ke::dpc::GENERIC_CALL_LOCK`).
    GenericCallDpc = 35,
    /// UEFI firmware runtime call serializer (`hal::variables::FIRMWARE`).
    Firmware = 36,
    /// Kernel loader library table and VA quarantine state (`ldr::LOADER::state`).
    LdrState = 37,
}

impl PassiveRank {
    const fn ordinal(self) -> usize {
        match self {
            PassiveRank::PnpEngine => 0,
            PassiveRank::LdrLoader => 1,
            PassiveRank::SiloMonitors => 2,
            PassiveRank::CmFlush => 3,
            PassiveRank::TmLog => 4,
            PassiveRank::PnpInterface => 5,
            PassiveRank::CmMounts => 6,
            PassiveRank::CmHive => 7,
            PassiveRank::RawVcb => 8,
            PassiveRank::WcpOp => 9,
            PassiveRank::EtwDelivery => 10,
            PassiveRank::EtwState => 11,
            PassiveRank::Namespace => 12,
            PassiveRank::AlpcState => 13,
            PassiveRank::AlpcDelivered => 14,
            PassiveRank::WnfTable => 15,
            PassiveRank::Job => 16,
            PassiveRank::Sessions => 17,
            PassiveRank::SessionImages => 18,
            PassiveRank::SessionImageVa => 19,
            PassiveRank::SysDll => 20,
            PassiveRank::RegionHeaps => 21,
            PassiveRank::HeapBacking => 22,
            PassiveRank::AddressSpaceSwap => 23,
            PassiveRank::AddressSpace => 24,
            PassiveRank::SessionViews => 25,
            PassiveRank::Pagefiles => 26,
            PassiveRank::HandleTable => 27,
            PassiveRank::ShadowTables => 28,
            PassiveRank::AtomTable => 29,
            PassiveRank::DevApiNotify => 30,
            PassiveRank::ThreadName => 31,
            PassiveRank::CcBcb => 32,
            PassiveRank::FsRtlContext => 33,
            PassiveRank::GenericCallDpc => 34,
            PassiveRank::Firmware => 35,
            PassiveRank::LdrState => 36,
        }
    }
}

const _: () = {
    const ALL: &[PassiveRank] = &[
        PassiveRank::PnpEngine,
        PassiveRank::LdrLoader,
        PassiveRank::SiloMonitors,
        PassiveRank::CmFlush,
        PassiveRank::TmLog,
        PassiveRank::PnpInterface,
        PassiveRank::CmMounts,
        PassiveRank::CmHive,
        PassiveRank::RawVcb,
        PassiveRank::WcpOp,
        PassiveRank::EtwDelivery,
        PassiveRank::EtwState,
        PassiveRank::Namespace,
        PassiveRank::AlpcState,
        PassiveRank::AlpcDelivered,
        PassiveRank::WnfTable,
        PassiveRank::Job,
        PassiveRank::Sessions,
        PassiveRank::SessionImages,
        PassiveRank::SessionImageVa,
        PassiveRank::SysDll,
        PassiveRank::RegionHeaps,
        PassiveRank::HeapBacking,
        PassiveRank::AddressSpaceSwap,
        PassiveRank::AddressSpace,
        PassiveRank::SessionViews,
        PassiveRank::Pagefiles,
        PassiveRank::HandleTable,
        PassiveRank::ShadowTables,
        PassiveRank::AtomTable,
        PassiveRank::DevApiNotify,
        PassiveRank::ThreadName,
        PassiveRank::CcBcb,
        PassiveRank::FsRtlContext,
        PassiveRank::GenericCallDpc,
        PassiveRank::Firmware,
        PassiveRank::LdrState,
    ];
    assert!(ALL.len() == 37, "ALL must cover every PassiveRank variant");
    let mut i = 0;
    while i < ALL.len() {
        assert!(ALL[i].ordinal() == i, "PassiveRank::ALL out of sync");
        let v = ALL[i] as u8;
        assert!(v > 0, "PassiveRank values must be non-zero");
        if i > 0 {
            assert!(
                v > ALL[i - 1] as u8,
                "PassiveRank must be strictly ascending"
            );
        }
        i += 1;
    }
};

/// True if the calling thread holds any inner passive lock (`rank >= SiloMonitors`).
/// Only outer driver/engine mutexes (`PnpEngine`, `LdrLoader`) are excluded:
/// `DRIVER_TYPE`'s delete procedure calls `ldr::unload` (`LdrLoader`), so
/// holding `SiloMonitors(3)` or deeper must defer passive teardown to avoid
/// `SiloMonitors(3) -> LdrLoader(2)` rank inversions.
#[inline]
pub(crate) fn holds_inner_passive_lock() -> bool {
    crate::kcore::thread::passive_ranks_max_rank() >= PassiveRank::SiloMonitors as u8
}

#[inline]
fn enter_passive_rank(id: usize, rank: PassiveRank) {
    let r = rank as u8;
    if let Some(Err(v)) = crate::kcore::thread::passive_ranks_enter(id, r) {
        crate::debug::bugcheck(format_args!(
            "passive lock rank violation acquiring {rank:?} (rank {r}, lock {id:#x}): {v:?}",
        ));
    }
}

#[inline]
fn leave_passive_rank(id: usize) {
    crate::kcore::thread::passive_ranks_leave(id);
}

#[inline]
fn is_passive_held(id: usize) -> bool {
    crate::kcore::thread::passive_ranks_contains(id)
}

/// A kernel-internal re-entrant `KMUTANT` tracked in `Thread::held_passive_ranks`
/// at a mandatory [`PassiveRank`].
///
/// The first (outermost) acquisition by a thread checks and records `rank` in
/// `Thread::held_passive_ranks`; recursive re-entry by the owning thread is
/// permitted without re-entering the rank stack and only leaves the rank stack
/// when the outermost guard drops.
const INIT_UNINIT: u8 = 0;
const INIT_IN_PROGRESS: u8 = 1;
const INIT_READY: u8 = 2;

pub(crate) struct RankedMutex {
    mutant: UnsafeCell<MaybeUninit<KMUTANT>>,
    // ATOMIC(lock): one-shot initialization state machine (`0=uninit, 1=initing, 2=ready`)
    init_state: core::sync::atomic::AtomicU8,
    rank: PassiveRank,
}

// SAFETY: `KMUTANT` is synchronized internally by the kernel dispatcher.
unsafe impl Sync for RankedMutex {}

/// RAII hold on a [`RankedMutex`].
#[must_use = "dropping the guard immediately releases the mutex"]
pub(crate) struct RankedMutexGuard<'a> {
    lock: &'a RankedMutex,
    entered_rank: bool,
    _not_send: core::marker::PhantomData<*mut ()>,
}

impl RankedMutex {
    /// Uninitialized static storage for a ranked `KMUTANT`. Caller must invoke
    /// [`Self::init`] once before the first [`Self::lock`].
    pub(crate) const fn new_uninit(rank: PassiveRank) -> Self {
        Self {
            mutant: UnsafeCell::new(MaybeUninit::uninit()),
            init_state: core::sync::atomic::AtomicU8::new(INIT_UNINIT),
            rank,
        }
    }

    /// Initialize the underlying `KMUTANT` once (idempotent and race-free).
    pub(crate) fn init(&self) {
        if self
            .init_state
            .compare_exchange(
                INIT_UNINIT,
                INIT_IN_PROGRESS,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            // SAFETY: winning `0 -> 1` CAS grants exclusive access to `self.mutant`
            // until `init_state` transitions to `INIT_READY`.
            crate::kcore::mutex::init_kernel_mutex(unsafe { &mut *self.mutant.get() });
            self.init_state.store(INIT_READY, Ordering::Release);
            return;
        }
        while self.init_state.load(Ordering::Acquire) != INIT_READY {
            core::hint::spin_loop();
        }
    }

    /// Acquire the mutex (re-entrant for the current owner), checking
    /// [`PassiveRank`] on the outermost acquisition.
    pub(crate) fn lock(&self) -> RankedMutexGuard<'_> {
        if self.init_state.load(Ordering::Acquire) != INIT_READY {
            crate::debug::bugcheck(format_args!(
                "RankedMutex {:?} at {:p} locked before init()",
                self.rank,
                self.mutant.get()
            ));
        }
        let level = crate::kcore::irql::current();
        if level >= crate::kcore::irql::DISPATCH_LEVEL {
            crate::debug::bugcheck(format_args!(
                "0x0000000A IRQL_NOT_LESS_OR_EQUAL: passive RankedMutex {:?} at {:p} taken at IRQL {level}",
                self.rank,
                self.mutant.get()
            ));
        }
        // Owning the mutex holds normal kernel APCs back. Until it is owned,
        // this does: none may run with the rank already recorded.
        let _region = crate::kcore::mutex::CriticalRegionGuard::enter();
        let id = self.mutant.get().addr();
        let entered_rank = !is_passive_held(id);
        if entered_rank {
            enter_passive_rank(id, self.rank);
        }
        // SAFETY: `mutant` was initialized by `init`.
        unsafe { wait::wait(Some(self.mutant.get().cast()), None) };
        crate::kcore::thread::guard_enter();
        RankedMutexGuard {
            lock: self,
            entered_rank,
            _not_send: core::marker::PhantomData,
        }
    }
}

impl Drop for RankedMutexGuard<'_> {
    fn drop(&mut self) {
        // The release lets normal kernel APCs through: not before the rank
        // is left too.
        let _region = crate::kcore::mutex::CriticalRegionGuard::enter();
        crate::kcore::thread::guard_leave();
        // SAFETY: matching acquisition in `RankedMutex::lock`.
        if unsafe { crate::kcore::mutex::try_release_mutant(self.lock.mutant.get().cast()) }
            .is_err()
        {
            crate::debug::bugcheck(format_args!(
                "0x0000001E KMODE_EXCEPTION_NOT_HANDLED: STATUS_MUTANT_NOT_OWNED \
                 (RankedMutex released by non-owner)"
            ));
        }
        if self.entered_rank {
            leave_passive_rank(self.lock.mutant.get().addr());
        }
    }
}

/// A kernel-internal guarded mutex (`FAST_MUTEX` acquired via
/// `KeAcquireGuardedMutex` at `APC_LEVEL`) tracked in
/// `Thread::held_passive_ranks` at a mandatory [`PassiveRank`].
pub(crate) struct RankedGuardedMutex {
    mutex: UnsafeCell<MaybeUninit<FAST_MUTEX>>,
    // ATOMIC(lock): one-shot initialization state machine (`0=uninit, 1=initing, 2=ready`)
    init_state: core::sync::atomic::AtomicU8,
    rank: PassiveRank,
}

// SAFETY: `FAST_MUTEX` is synchronized internally by `KeAcquireGuardedMutex`.
unsafe impl Sync for RankedGuardedMutex {}

/// RAII hold on a [`RankedGuardedMutex`].
///
/// `_mutex` is wrapped in `ManuallyDrop` and dropped explicitly at the top of
/// `Drop::drop` so the fast mutex is released before `leave_passive_rank` and
/// `irql::lower` (the release order is controlled by `Drop::drop`, not field
/// declaration order).
#[must_use = "dropping the guard immediately releases the guarded mutex"]
pub(crate) struct RankedGuardedMutexGuard<'a> {
    lock: &'a RankedGuardedMutex,
    _mutex: core::mem::ManuallyDrop<crate::kcore::mutex::FastMutexUnsafeGuard>,
    _irql: crate::kcore::irql::Raised,
}

impl RankedGuardedMutex {
    /// Zeroed storage for a ranked guarded mutex; call [`Self::init`] before
    /// first acquisition.
    pub(crate) const fn new_zeroed(rank: PassiveRank) -> Self {
        Self {
            mutex: UnsafeCell::new(MaybeUninit::zeroed()),
            init_state: core::sync::atomic::AtomicU8::new(INIT_UNINIT),
            rank,
        }
    }

    /// Initialize the underlying `FAST_MUTEX` once (idempotent and race-free).
    pub(crate) fn init(&self) {
        if self
            .init_state
            .compare_exchange(
                INIT_UNINIT,
                INIT_IN_PROGRESS,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            // SAFETY: winning `0 -> 1` CAS grants exclusive access to `self.mutex`
            // until `init_state` transitions to `INIT_READY`.
            crate::kcore::mutex::init_fast_mutex(unsafe { &mut *self.mutex.get() });
            self.init_state.store(INIT_READY, Ordering::Release);
            return;
        }
        while self.init_state.load(Ordering::Acquire) != INIT_READY {
            core::hint::spin_loop();
        }
    }

    /// Acquire the guarded mutex (raising to `APC_LEVEL`) after verifying
    /// [`PassiveRank`]. Raising to `APC_LEVEL` before recording the rank and
    /// lowering after leaving the rank ensures no pending kernel APC delivers
    /// while this lock is still on `Thread::held_passive_ranks`.
    pub(crate) fn lock(&self) -> RankedGuardedMutexGuard<'_> {
        if self.init_state.load(Ordering::Acquire) != INIT_READY {
            crate::debug::bugcheck(format_args!(
                "RankedGuardedMutex {:?} at {:p} locked before init()",
                self.rank,
                self.mutex.get()
            ));
        }
        let level = crate::kcore::irql::current();
        if level >= crate::kcore::irql::DISPATCH_LEVEL {
            crate::debug::bugcheck(format_args!(
                "0x0000000A IRQL_NOT_LESS_OR_EQUAL: passive RankedGuardedMutex {:?} at {:p} taken at IRQL {level}",
                self.rank,
                self.mutex.get()
            ));
        }
        let _irql = crate::kcore::irql::raise_to(nk_ntabi::pcr::APC_LEVEL);
        let id = self.mutex.get().addr();
        enter_passive_rank(id, self.rank);
        // SAFETY: `mutex` was initialized by `init` and IRQL is `APC_LEVEL`.
        let guard =
            unsafe { crate::kcore::mutex::FastMutexUnsafeGuard::acquire(self.mutex.get().cast()) };
        RankedGuardedMutexGuard {
            lock: self,
            _mutex: core::mem::ManuallyDrop::new(guard),
            _irql,
        }
    }
}

impl Drop for RankedGuardedMutexGuard<'_> {
    fn drop(&mut self) {
        // SAFETY: dropped once here so the fast mutex releases BEFORE leaving
        // the passive rank and dropping `_irql` to lower IRQL.
        unsafe { core::mem::ManuallyDrop::drop(&mut self._mutex) };
        leave_passive_rank(self.lock.mutex.get().addr());
    }
}

/// A passive reader/writer lock built on [`EX_PUSH_LOCK`].
///
/// Acquiring enters a kernel critical region (`KeEnterCriticalRegion`) for
/// ranks below [`PassiveRank::AddressSpace`] or a guarded region
/// (`KeEnterGuardedRegion`, deferring special kernel APCs such as
/// `IopCompleteRequest`) for ranks `>= PassiveRank::AddressSpace`, and sleeps
/// on contention, so it may only be taken at `<= APC_LEVEL` with no spin lock
/// held. Releasing leaves the matching region. Callers holding a
/// guarded-region `PushLock` must not wait on APC-completed I/O.
pub(crate) struct PushLock<T> {
    lock: EX_PUSH_LOCK,
    /// Exclusive owner `Thread` pointer (`0` when unlocked or held shared),
    /// driving transitive priority inheritance on contended waits.
    // ATOMIC(protocol(PushLock Priority Inheritance)): exclusive owner thread pointer for transitive PI
    owner: AtomicUsize,
    rank: PassiveRank,
    value: UnsafeCell<T>,
}

// SAFETY: the push lock serialises mutable access and synchronises shared
// access to `T`.
unsafe impl<T: Send> Sync for PushLock<T> {}

/// RAII region hold backing a [`PushLock`] acquisition: a critical region for
/// lower passive ranks or a guarded region for `AddressSpace` and above.
enum RegionGuard {
    Critical(crate::kcore::mutex::CriticalRegionGuard),
    Guarded(crate::kcore::apc::GuardedRegionGuard),
}

/// Shared (reader) guard for [`PushLock`].
#[must_use = "dropping the guard immediately releases the push lock"]
pub(crate) struct ReadGuard<'a, T> {
    lock: &'a PushLock<T>,
    // Dropped after `Drop::drop` releases the push lock and passive rank.
    _region: RegionGuard,
}

/// Exclusive (writer) guard for [`PushLock`].
#[must_use = "dropping the guard immediately releases the push lock"]
pub(crate) struct WriteGuard<'a, T> {
    lock: &'a PushLock<T>,
    // Dropped after `Drop::drop` releases the push lock and passive rank.
    _region: RegionGuard,
}

impl<T> PushLock<T> {
    /// A new unlocked push lock with a mandatory passive-lock ordering rank.
    pub(crate) const fn ranked(rank: PassiveRank, value: T) -> Self {
        Self {
            lock: EX_PUSH_LOCK::new(0),
            owner: AtomicUsize::new(0),
            rank,
            value: UnsafeCell::new(value),
        }
    }

    #[inline]
    fn lock_ptr(&self) -> *mut EX_PUSH_LOCK {
        core::ptr::from_ref(&self.lock).cast_mut()
    }

    fn check_irql(&self) {
        let level = crate::kcore::irql::current();
        if level >= crate::kcore::irql::DISPATCH_LEVEL {
            crate::debug::bugcheck(format_args!(
                "0x0000000A IRQL_NOT_LESS_OR_EQUAL: passive PushLock at {:p} taken at IRQL {level}",
                self.lock_ptr()
            ));
        }
    }

    #[inline]
    fn enter_rank(&self) {
        let r = self.rank as u8;
        let id = self.lock_ptr().addr();
        if let Some(Err(v)) = crate::kcore::thread::passive_ranks_enter(id, r) {
            crate::debug::bugcheck(format_args!(
                "passive lock rank violation acquiring {:?} (rank {r}, lock {id:#x}): {v:?}",
                self.rank
            ));
        }
    }

    #[inline]
    fn leave_rank(&self) {
        let id = self.lock_ptr().addr();
        crate::kcore::thread::passive_ranks_leave(id);
    }

    /// Whether this lock's rank is at or above [`PassiveRank::AddressSpace`],
    /// requiring a guarded region (`KeEnterGuardedRegion`) so special kernel
    /// APCs (such as `IopCompleteRequest`, which copies to user memory and may
    /// fault into `AddressSpace`) cannot preempt a holder and invert ranks.
    #[inline]
    const fn is_guarded(&self) -> bool {
        self.rank as u8 >= PassiveRank::AddressSpace as u8
    }

    #[inline]
    fn enter_region(&self) -> RegionGuard {
        if self.is_guarded() {
            RegionGuard::Guarded(crate::kcore::apc::GuardedRegionGuard::enter())
        } else {
            RegionGuard::Critical(crate::kcore::mutex::CriticalRegionGuard::enter())
        }
    }

    /// Acquire exclusive access (writer), entering a critical or guarded region.
    pub(crate) fn lock(&self) -> WriteGuard<'_, T> {
        self.check_irql();
        let _region = self.enter_region();
        self.enter_rank();
        // SAFETY: `self.lock` is a live `EX_PUSH_LOCK` and IRQL <= APC_LEVEL.
        acquire_with_pi(
            unsafe { &*self.lock_ptr() },
            Access::Exclusive,
            Some(&self.owner),
        );
        self.owner
            .store(crate::kcore::thread::current_id(), Ordering::Release);
        WriteGuard {
            lock: self,
            _region,
        }
    }

    /// Acquire shared access (reader), entering a critical or guarded region.
    pub(crate) fn read(&self) -> ReadGuard<'_, T>
    where
        T: Sync,
    {
        self.check_irql();
        let _region = self.enter_region();
        self.enter_rank();
        // SAFETY: `self.lock` is a live `EX_PUSH_LOCK` and IRQL <= APC_LEVEL.
        acquire_with_pi(
            unsafe { &*self.lock_ptr() },
            Access::Shared,
            Some(&self.owner),
        );
        ReadGuard {
            lock: self,
            _region,
        }
    }

    /// Exclusive mutable access when the caller owns `&mut Self` (no lock needed;
    /// safe at any IRQL, e.g., inside `Drop`).
    pub(crate) fn get_mut(&mut self) -> &mut T {
        self.value.get_mut()
    }
}

// SAFETY: holding `&WriteGuard<'_, T>` proves the `PushLock<T>` at `self.lock`
// is held exclusively for the borrow lifetime.
unsafe impl<T> crate::lib::kcore::LockGuard<T> for WriteGuard<'_, T> {
    #[inline]
    fn lock_id(&self) -> usize {
        core::ptr::from_ref(self.lock).addr()
    }
}

impl<T> WriteGuard<'_, T> {
    /// Borrow a [`crate::lib::kcore::LockWitness`] proving this `PushLock<T>`
    /// instance is held.
    #[inline]
    pub(crate) fn witness(&self) -> crate::lib::kcore::LockWitness<'_, T> {
        crate::lib::kcore::LockWitness::from_guard(self)
    }

    /// Split a mutable guard into `(&mut T, LockWitness<'_, T>)` so callers
    /// can mutate the payload while passing the lock witness to weak upgrades.
    #[inline]
    pub(crate) fn split_mut(&mut self) -> (&mut T, crate::lib::kcore::LockWitness<'_, T>) {
        let id = core::ptr::from_ref(self.lock).addr();
        // SAFETY: exclusive hold prevents concurrent readers and writers for
        // the returned borrow lifetime.
        let value = unsafe { &mut *self.lock.value.get() };
        // SAFETY: holding `&mut WriteGuard` proves this `PushLock` (`id`) is held.
        let witness = unsafe { crate::lib::kcore::LockWitness::from_raw_id(id) };
        (value, witness)
    }
}

impl<T> Deref for ReadGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: shared hold prevents concurrent writers.
        unsafe { &*self.lock.value.get() }
    }
}

impl<T> Drop for ReadGuard<'_, T> {
    fn drop(&mut self) {
        // SAFETY: matching shared acquire in `PushLock::read`.
        release(unsafe { &*self.lock.lock_ptr() }, pushlock::release_shared);
        self.lock.leave_rank();
    }
}

impl<T> Deref for WriteGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: exclusive hold prevents concurrent readers and writers.
        unsafe { &*self.lock.value.get() }
    }
}

impl<T> DerefMut for WriteGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        self.split_mut().0
    }
}

impl<T> Drop for WriteGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.owner.store(0, Ordering::Release);
        // SAFETY: matching exclusive acquire in `PushLock::lock`.
        release(
            unsafe { &*self.lock.lock_ptr() },
            pushlock::release_exclusive,
        );
        crate::kcore::thread::pi_release_lock(self.lock.lock_ptr().addr());
        self.lock.leave_rank();
    }
}

/// A thread waiting for a push lock. It lives on that thread's stack,
/// which stays put while the thread sleeps: until its event is set.
struct Waiter {
    /// The lock waited for.
    lock: *mut EX_PUSH_LOCK,
    access: Access,
    /// What the thread sleeps on.
    event: KEVENT,
    /// The next waiter of the queue, newer than this one.
    next: *mut Waiter,
}

/// Waiters, oldest first, for the locks whose addresses lead here.
struct Queue {
    oldest: *mut Waiter,
    newest: *mut Waiter,
}

// SAFETY: the pointers name waiters on the stacks of sleeping threads,
// reached only under the queue's lock, from whichever processor.
unsafe impl Send for Queue {}

/// How many queues the waiters of all push locks are spread over.
const QUEUES: usize = 64;

static WAITERS: [SpinLock<Queue>; QUEUES] = [const {
    SpinLock::new(
        Rank::PushLock,
        Queue {
            oldest: core::ptr::null_mut(),
            newest: core::ptr::null_mut(),
        },
    )
}; QUEUES];

/// The queue the waiters of the lock at `lock_addr` are on.
fn queue_of(lock_addr: usize) -> &'static SpinLock<Queue> {
    // Locks are words inside structures: the low bits say nothing, and
    // the multiplication spreads what is left over the top six.
    let mixed = ((lock_addr as u64) >> 3).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    &WAITERS[(mixed >> 58) as usize]
}

impl Queue {
    /// Link `waiter` in as the newest.
    ///
    /// # Safety
    /// `waiter` is a live `Waiter` on no queue, and stays live until it
    /// is taken off this one.
    unsafe fn push(&mut self, waiter: *mut Waiter) {
        let next_slot = waiter
            .wrapping_byte_add(core::mem::offset_of!(Waiter, next))
            .cast::<*mut Waiter>();
        // SAFETY: caller guarantees `waiter` is writable `Waiter` storage on no queue.
        unsafe { next_slot.write(core::ptr::null_mut()) };
        if self.newest.is_null() {
            self.oldest = waiter;
        } else {
            // SAFETY: `self.newest` is a live initialized `Waiter` on this queue under its lock.
            unsafe { (*self.newest).next = waiter };
        }
        self.newest = waiter;
    }

    /// Take off the waiters of `lock` that a releaser is to wake: the
    /// oldest alone if it wants exclusive access, all of them if it
    /// wants shared. Returns them, oldest first, linked through `next`,
    /// and whether any waiter of `lock` is left.
    fn take(&mut self, lock_addr: usize) -> (*mut Waiter, bool) {
        let mut taken: *mut Waiter = core::ptr::null_mut();
        let mut last_taken: *mut Waiter = core::ptr::null_mut();
        let mut whom = None;
        let mut left = false;
        let mut before: *mut Waiter = core::ptr::null_mut();
        let mut at = self.oldest;
        while !at.is_null() {
            // SAFETY: a queued waiter is live until taken off, and this queue's lock is held.
            let next = unsafe { (*at).next };
            // SAFETY: `at` is a live queued `Waiter` under this queue's lock.
            let at_lock_addr = unsafe { (*at).lock }.addr();
            let wanted = at_lock_addr == lock_addr
                && match *whom.get_or_insert_with(|| {
                    // SAFETY: `at` is a live queued `Waiter` under this queue's lock.
                    let access = unsafe { (*at).access };
                    pushlock::wake(access)
                }) {
                    Wake::Oldest => taken.is_null(),
                    Wake::All => true,
                };
            if wanted {
                if before.is_null() {
                    self.oldest = next;
                } else {
                    // SAFETY: `before` is a live queued `Waiter` under this queue's lock.
                    unsafe { (*before).next = next };
                }
                if self.newest == at {
                    self.newest = before;
                }
                // SAFETY: `at` was unlinked above and stays pinned until woken.
                unsafe { (*at).next = core::ptr::null_mut() };
                if last_taken.is_null() {
                    taken = at;
                } else {
                    // SAFETY: `last_taken` was unlinked above and stays pinned until woken.
                    unsafe { (*last_taken).next = at };
                }
                last_taken = at;
            } else {
                left |= at_lock_addr == lock_addr;
                before = at;
            }
            at = next;
        }
        (taken, left)
    }
}

/// Take the lock if `step` lets the caller in as the word stands; store
/// nothing if it would have to wait.
pub(super) fn enter(word: &AtomicU64, step: fn(u64) -> (u64, Acquire)) -> bool {
    let mut old = word.load(Ordering::Relaxed);
    loop {
        let (new, Acquire::Acquired) = step(old) else {
            return false;
        };
        match word.compare_exchange_weak(old, new, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(now) => old = now,
        }
    }
}

/// Take `word` for the requested access mode, sleeping until granted.
pub(super) fn acquire(word: &EX_PUSH_LOCK, access: Access) {
    acquire_with_pi(word, access, None);
}

/// Take `word` for the requested access mode, propagating transitive priority
/// inheritance to `*owner` (when supplied by [`PushLock`]) while sleeping.
fn acquire_with_pi(word: &EX_PUSH_LOCK, access: Access, owner: Option<&AtomicUsize>) {
    let lock = core::ptr::from_ref(word).cast_mut();
    let step = match access {
        Access::Exclusive => pushlock::acquire_exclusive,
        Access::Shared => pushlock::acquire_shared,
    };
    while !enter(word, step) {
        let mut storage = MaybeUninit::<Waiter>::uninit();
        let me = storage.as_mut_ptr();
        let event = me
            .wrapping_byte_add(core::mem::offset_of!(Waiter, event))
            .cast::<KEVENT>();
        {
            let mut queue = queue_of(lock.addr()).lock();
            // Again, now that no waker can come between the look
            // and the queueing. Refused here, the word says WAITING.
            if pushlock::update(word, step) == Acquire::Acquired {
                return;
            }
            let lock_slot = me
                .wrapping_byte_add(core::mem::offset_of!(Waiter, lock))
                .cast::<*mut EX_PUSH_LOCK>();
            // SAFETY: `me` is this frame's uninitialized `Waiter`, not yet published.
            unsafe { lock_slot.write(lock) };
            let access_slot = me
                .wrapping_byte_add(core::mem::offset_of!(Waiter, access))
                .cast::<Access>();
            // SAFETY: `me` is this frame's uninitialized `Waiter`, not yet published.
            unsafe { access_slot.write(access) };
            // SAFETY: `event` points to `me`'s uninitialized `KEVENT` slot, not yet published.
            unsafe { wait::init_event_raw(event, crate::kcore::EventKind::Synchronization, false) };
            // SAFETY: `me` is initialized and stays pinned on this stack frame until woken.
            unsafe { queue.push(me) };
        }
        let _pi = owner.map(|slot| {
            crate::kcore::thread::PiWaitGuard::enter(lock.addr(), slot.load(Ordering::Acquire))
        });
        // SAFETY: `event` was initialized above and stays on this frame until signaled.
        unsafe { wait::wait(Some(event.cast()), None) };
    }
}

/// Give up a hold, and wake waiters if that falls to this releaser.
pub(super) fn release(word: &EX_PUSH_LOCK, step: fn(u64) -> Result<(u64, Release), NotHeld>) {
    let lock = core::ptr::from_ref(word).cast_mut();
    let mut old = word.load(Ordering::Relaxed);
    let then = loop {
        let Ok((new, then)) = step(old) else {
            crate::debug::bugcheck(format_args!(
                "a push lock at {lock:p} was released by a thread that does not hold it \
                 that way (its word is {old:#x})"
            ));
        };
        match word.compare_exchange_weak(old, new, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => break then,
            Err(now) => old = now,
        }
    };
    if then == Release::Wake {
        let mut woken = {
            let mut queue = queue_of(lock.addr()).lock();
            let (woken, left) = queue.take(lock.addr());
            // The duty is done, and WAITING goes with the last waiter,
            // before another thread can queue.
            pushlock::update(word, |old| (pushlock::end_wake(old, left), ()));
            woken
        };
        while !woken.is_null() {
            // SAFETY: a waiter taken off the queue stays live until its event is set;
            // read `next` before signaling `event`.
            let next = unsafe { (*woken).next };
            let event = woken
                .wrapping_byte_add(core::mem::offset_of!(Waiter, event))
                .cast::<KEVENT>();
            // SAFETY: `woken` is sleeping on `event` and remains pinned until `set_event_raw`.
            unsafe { wait::set_event_raw(event, 0) };
            woken = next;
        }
    }
}

/// RAII exclusive guard for a driver-shared [`EX_PUSH_LOCK`] acquired inside
/// a critical region (released on [`Drop`] before leaving the critical region).
#[must_use = "dropping the guard immediately releases the push lock"]
pub(crate) struct PushLockExclusiveGuard<'a> {
    lock: &'a EX_PUSH_LOCK,
    _crit: crate::kcore::mutex::CriticalRegionGuard,
    _not_send: core::marker::PhantomData<*mut ()>,
}

impl<'a> PushLockExclusiveGuard<'a> {
    /// Enter a critical region and acquire `lock` exclusively.
    #[inline]
    pub(crate) fn acquire(lock: &'a EX_PUSH_LOCK) -> Self {
        let crit = crate::kcore::mutex::CriticalRegionGuard::enter();
        acquire_exclusive(lock);
        Self {
            lock,
            _crit: crit,
            _not_send: core::marker::PhantomData,
        }
    }
}

impl Drop for PushLockExclusiveGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        release_any(self.lock);
    }
}

/// Acquire `lock` exclusively, sleeping until every other holder releases it.
pub(in crate::executive) fn acquire_exclusive(lock: &EX_PUSH_LOCK) {
    acquire(lock, Access::Exclusive);
}

/// Release the current thread's hold on `lock`, whether exclusive or shared.
pub(in crate::executive) fn release_any(lock: &EX_PUSH_LOCK) {
    release(lock, pushlock::release);
}

// ---- cache-aware push locks ---------------------------------------------

/// Number of per-CPU slots in a cache-aware push lock (matching Windows'
/// 32-pointer `EX_PUSH_LOCK_CACHE_AWARE` header of `0x100` bytes).
pub(super) const CACHE_AWARE_SLOTS: usize = 32;

/// Pool tag of cache-aware push locks (`Pclp`).
pub(super) const TAG_CACHE_AWARE: u32 = u32::from_le_bytes(*b"Pclp");

/// One cache-line padded push lock slot.
#[repr(C, align(64))]
pub(super) struct PaddedPushLock {
    pub(super) lock: EX_PUSH_LOCK,
    _pad: [u8; 56],
}

/// Windows' `EX_PUSH_LOCK_CACHE_AWARE`: 32 pointers to per-CPU push locks
/// followed in the same allocation by the 32 cache-line padded slots.
#[repr(C, align(64))]
pub(super) struct CacheAwarePushLock {
    pub(super) locks: [*mut EX_PUSH_LOCK; CACHE_AWARE_SLOTS],
    pub(super) slots: [PaddedPushLock; CACHE_AWARE_SLOTS],
}

/// Waiter entry for `ExBlockOnAddressPushLock` / `ExUnblockOnAddressPushLockEx`.
/// Linked intrusively under `ADDR_WAITERS` keyed by the `EX_PUSH_LOCK` address
/// (matching Windows `ExBlockPushLock` / `ExUnblockOnAddressPushLockEx(PushLock, Flags)`),
/// so no heap allocation or free ever happens while holding `Rank::PushLock`
/// (rank 215 > `Rank::Pool` 100).
pub(super) struct AddrWaitSlot {
    pub(super) lock_addr: usize,
    pub(super) event: core::pin::Pin<alloc::boxed::Box<crate::kcore::Event>>,
    pub(super) next: UnsafeCell<*const AddrWaitSlot>,
}

// SAFETY: `event` is initialized once before insertion into `ADDR_WAITERS` and
// accessed only via `KeWaitForSingleObject` / `KeSetEvent` while `Arc` keeps
// the slot alive; `next` is touched only under `ADDR_WAITERS` or exclusively
// after unlinking.
unsafe impl Sync for AddrWaitSlot {}
// SAFETY: same as `Sync`; moving an `Arc<AddrWaitSlot>` across threads is safe.
unsafe impl Send for AddrWaitSlot {}

pub(super) struct AddrWaitList {
    pub(super) head: *const AddrWaitSlot,
}

// SAFETY: all access is serialized by `ADDR_WAITERS`.
unsafe impl Send for AddrWaitList {}

pub(super) static ADDR_WAITERS: SpinLock<AddrWaitList> = SpinLock::new(
    Rank::PushLockAddr,
    AddrWaitList {
        head: core::ptr::null(),
    },
);

/// Read `size` bytes (`1`, `2`, `4`, or `8`) at `ptr` atomically when naturally
/// aligned (falling back to unaligned load otherwise) at `<= APC_LEVEL`.
///
/// # Safety
/// `ptr` must be readable for `size` bytes.
pub(super) unsafe fn read_addr_value(ptr: *const core::ffi::c_void, size: usize) -> u64 {
    use core::sync::atomic::{AtomicU8, AtomicU16, AtomicU32};
    match size {
        1 => {
            // SAFETY: caller guarantees `ptr` is readable for 1 byte (naturally aligned).
            let atom = unsafe { AtomicU8::from_ptr(ptr.cast_mut().cast()) };
            u64::from(atom.load(Ordering::Acquire))
        }
        2 if ptr.addr().is_multiple_of(2) => {
            // SAFETY: caller guarantees `ptr` is readable for 2 bytes and 2-byte aligned.
            let atom = unsafe { AtomicU16::from_ptr(ptr.cast_mut().cast()) };
            u64::from(atom.load(Ordering::Acquire))
        }
        2 => {
            // SAFETY: caller guarantees `ptr` is readable for 2 bytes.
            u64::from(unsafe { ptr.cast::<u16>().read_unaligned() })
        }
        4 if ptr.addr().is_multiple_of(4) => {
            // SAFETY: caller guarantees `ptr` is readable for 4 bytes and 4-byte aligned.
            let atom = unsafe { AtomicU32::from_ptr(ptr.cast_mut().cast()) };
            u64::from(atom.load(Ordering::Acquire))
        }
        4 => {
            // SAFETY: caller guarantees `ptr` is readable for 4 bytes.
            u64::from(unsafe { ptr.cast::<u32>().read_unaligned() })
        }
        8 if ptr.addr().is_multiple_of(8) => {
            // SAFETY: caller guarantees `ptr` is readable for 8 bytes and 8-byte aligned.
            let atom = unsafe { AtomicU64::from_ptr(ptr.cast_mut().cast()) };
            atom.load(Ordering::Acquire)
        }
        8 => {
            // SAFETY: caller guarantees `ptr` is readable for 8 bytes.
            unsafe { ptr.cast::<u64>().read_unaligned() }
        }
        _ => 0,
    }
}

/// Wake one (`flags & 1 != 0`) or all threads blocked on `lock` via
/// `ExBlockOnAddressPushLock`.
pub(super) fn unblock_on_address(lock: &EX_PUSH_LOCK, flags: u32) {
    // Fast path for `ExUnblockOnAddressPushLockEx` (lock word 0 = no waiters):
    // SeqCst: pairs with `ExBlockOnAddressPushLock`'s Dekker fence before `*address` read.
    core::sync::atomic::fence(Ordering::SeqCst);
    if lock.load(Ordering::Acquire) == 0 {
        return;
    }
    let key = core::ptr::from_ref(lock).addr();
    let single = (flags & 1) != 0;
    let mut taken_head: *const AddrWaitSlot = core::ptr::null();
    {
        let mut list = ADDR_WAITERS.lock();
        let mut prev: *const AddrWaitSlot = core::ptr::null();
        let mut cur = list.head;
        let mut unlinked_count = 0u64;
        while !cur.is_null() {
            let cur_next_ptr = UnsafeCell::raw_get(
                cur.wrapping_byte_add(core::mem::offset_of!(AddrWaitSlot, next))
                    .cast::<UnsafeCell<*const AddrWaitSlot>>(),
            );
            // SAFETY: every linked node holds a `PoolArc` ref under `ADDR_WAITERS`.
            let next = unsafe { cur_next_ptr.read() };
            // SAFETY: `cur` is live under `ADDR_WAITERS`.
            let matches = unsafe { (*cur).lock_addr == key };
            if matches {
                if prev.is_null() {
                    list.head = next;
                } else {
                    let prev_next_ptr = UnsafeCell::raw_get(
                        prev.wrapping_byte_add(core::mem::offset_of!(AddrWaitSlot, next))
                            .cast::<UnsafeCell<*const AddrWaitSlot>>(),
                    );
                    // SAFETY: `prev` is live under `ADDR_WAITERS`.
                    unsafe { prev_next_ptr.write(next) };
                }
                // SAFETY: detach `cur` onto local `taken_head` chain under `ADDR_WAITERS`.
                unsafe { cur_next_ptr.write(taken_head) };
                taken_head = cur;
                unlinked_count += 1;
                if single {
                    break;
                }
            } else {
                prev = cur;
            }
            cur = next;
        }
        if unlinked_count > 0 {
            let prev_cnt = lock.load(Ordering::Relaxed);
            lock.store(prev_cnt.saturating_sub(unlinked_count), Ordering::Release);
        }
    }
    let mut cur = taken_head;
    while !cur.is_null() {
        // SAFETY: balances `PoolArc::into_raw` from `ExBlockOnAddressPushLock`;
        // `cur` is exclusively owned by this unlinked chain.
        let slot = unsafe { crate::memory::pool::PoolArc::from_raw(cur) };
        // SAFETY: `slot` was unlinked above so no other thread touches `slot.next`.
        let next = unsafe { slot.next.get().read() };
        slot.event.as_ref().set();
        drop(slot);
        cur = next;
    }
}

// ---- tests --------------------------------------------------------------

#[cfg(feature = "selftest")]
#[allow(deprecated)]
mod embedded_tests {
    use super::*;

    use super::super::stress;
    use crate::kcore::mutex::{enter_critical_region, leave_critical_region};
    use crate::kcore::thread;
    use crate::lib::executive::pushlock::{LOCKED, SHARE_SHIFT, WAITING};
    use crate::test::Slot;
    use core::sync::atomic::AtomicU32;

    /// The lock under test, as a driver would keep it: a word of its own.
    static LOCK: Slot<EX_PUSH_LOCK> = Slot::new();
    /// Set to let the helper threads let go and end.
    static GO: Slot<KEVENT> = Slot::new();
    /// How many helpers are about to ask for the lock, or have.
    static ASKED: AtomicU32 = AtomicU32::new(0);
    /// How many helpers hold the lock.
    static INSIDE: AtomicU32 = AtomicU32::new(0);
    /// What trying without waiting gave a helper.
    static TRIED: AtomicU32 = AtomicU32::new(0);

    const EXCLUSIVE: usize = 0;
    const SHARED: usize = 1;

    /// `n` shared holders.
    const fn shared_by(n: u64) -> u64 {
        LOCKED | n << SHARE_SHIFT
    }

    fn lock_word() -> u64 {
        // SAFETY: the static word.
        unsafe { &*LOCK.ptr() }.load(Ordering::Acquire)
    }

    fn take(access: usize) {
        if access == EXCLUSIVE {
            // SAFETY: `LOCK` is a static `EX_PUSH_LOCK` initialized by `fresh`.
            unsafe { crate::executive::exports::ExAcquirePushLockExclusiveEx(LOCK.ptr(), 0) };
        } else {
            // SAFETY: `LOCK` is a static `EX_PUSH_LOCK` initialized by `fresh`.
            unsafe { crate::executive::exports::ExAcquirePushLockSharedEx(LOCK.ptr(), 0) };
        }
    }

    fn let_go(access: usize) {
        if access == EXCLUSIVE {
            // SAFETY: `LOCK` is a static `EX_PUSH_LOCK` held exclusively by the caller.
            unsafe { crate::executive::exports::ExReleasePushLockExclusiveEx(LOCK.ptr(), 0) };
        } else {
            // SAFETY: `LOCK` is a static `EX_PUSH_LOCK` held shared by the caller.
            unsafe { crate::executive::exports::ExReleasePushLockSharedEx(LOCK.ptr(), 0) };
        }
    }

    fn try_exclusive() -> bool {
        // SAFETY: the static lock.
        unsafe { crate::executive::exports::ExTryAcquirePushLockExclusiveEx(LOCK.ptr(), 0) != 0 }
    }

    /// A new lock, and nothing left over from the test before.
    fn fresh() {
        // SAFETY: `LOCK` is static test storage not accessed concurrently during setup.
        unsafe { LOCK.ptr().write(EX_PUSH_LOCK::new(0)) };
        // SAFETY: `GO` is static test storage not waited on during setup.
        unsafe { wait::init_event_raw(GO.ptr(), crate::kcore::EventKind::Notification, false) };
        ASKED.store(0, Ordering::Release);
        INSIDE.store(0, Ordering::Release);
        TRIED.store(u32::MAX, Ordering::Release);
    }

    /// A helper thread: ask for the lock, hold it until told to go.
    fn helper(access: usize) {
        enter_critical_region();
        if access == EXCLUSIVE {
            let got = try_exclusive();
            if got {
                let_go(EXCLUSIVE);
            }
            TRIED.store(u32::from(got), Ordering::Release);
        }
        ASKED.fetch_add(1, Ordering::AcqRel);
        take(access);
        INSIDE.fetch_add(1, Ordering::AcqRel);
        // SAFETY: the static event, initialised by `fresh`.
        unsafe { wait::wait(Some(GO.ptr().cast()), None) };
        INSIDE.fetch_sub(1, Ordering::AcqRel);
        let_go(access);
        leave_critical_region();
    }

    fn start(access: usize) -> Result<(), &'static str> {
        thread::create(helper, access, thread::NORMAL_PRIORITY, thread::ANYWHERE).map(|_| ())
    }

    fn inside() -> u32 {
        INSIDE.load(Ordering::Acquire)
    }

    /// Let the helpers go and wait for them to end.
    fn finish(threads_before: u32) -> Result<(), &'static str> {
        // SAFETY: the static event.
        unsafe { wait::set_event_raw(GO.ptr(), 0) };
        stress::ended(threads_before);
        if lock_word() != 0 {
            return Err("the lock was not left free");
        }
        Ok(())
    }

    /// What the word shows of each way to hold the lock, taken and let go by
    /// one thread: the sequence a driver's own code produces.
    pub(crate) fn words_test() -> Result<(), &'static str> {
        fresh();
        enter_critical_region();
        let result = (|| {
            take(EXCLUSIVE);
            if lock_word() != LOCKED {
                return Err("held exclusively, the word is not the Locked bit alone");
            }
            if try_exclusive() || lock_word() != LOCKED {
                return Err("a held lock was had again by trying, or the try changed it");
            }
            let_go(EXCLUSIVE);
            if lock_word() != 0 {
                return Err("released, the word is not zero");
            }
            if !try_exclusive() || lock_word() != LOCKED {
                return Err("a free lock was not had by trying");
            }
            // SAFETY: the static lock, held.
            unsafe { crate::executive::exports::ExReleasePushLockEx(LOCK.ptr(), 0) };
            if lock_word() != 0 {
                return Err("the release that is not told the kind did not free an exclusive hold");
            }
            take(SHARED);
            if lock_word() != shared_by(1) {
                return Err("held shared once, the word is not Locked and a count of one");
            }
            take(SHARED);
            if lock_word() != shared_by(2) {
                return Err("held shared twice, the count is not two");
            }
            if try_exclusive() || lock_word() != shared_by(2) {
                return Err("a lock held shared was had exclusively by trying");
            }
            let_go(SHARED);
            if lock_word() != shared_by(1) {
                return Err("one shared release did not take the count to one");
            }
            // Sole shared holder upgrades to exclusive in place.
            // SAFETY: the static lock, held shared by this thread alone.
            if unsafe {
                crate::executive::exports::ExTryConvertPushLockSharedToExclusiveEx(LOCK.ptr(), 0)
            } == 0
                || lock_word() != LOCKED
            {
                return Err("sole shared hold did not convert to exclusive");
            }
            // Already exclusive: a second conversion must fail.
            // SAFETY: the static lock, held exclusively.
            if unsafe {
                crate::executive::exports::ExTryConvertPushLockSharedToExclusiveEx(LOCK.ptr(), 0)
            } != 0
                || lock_word() != LOCKED
            {
                return Err("exclusive hold converted again or changed the word");
            }
            // SAFETY: the static lock, held exclusively.
            unsafe { crate::executive::exports::ExReleasePushLockEx(LOCK.ptr(), 0) };
            if lock_word() != 0 {
                return Err("the release that is not told the kind did not free a converted hold");
            }
            Ok(())
        })();
        leave_critical_region();
        result?;
        #[cfg(feature = "selftest")]
        crate::selftest::mup::address_wait_unit_test()?;
        Ok(())
    }

    /// This thread holds the lock one way and a helper wants it another.
    /// Unless both are shared the helper must wait, with `Locked` and
    /// `Waiting` in the word, and be let in when this thread lets go.
    fn hand_over(held: usize, wanted: usize) -> Result<(), &'static str> {
        fresh();
        let before = thread::count();
        enter_critical_region();
        take(held);
        let result = start(wanted).and_then(|()| {
            if held == SHARED && wanted == SHARED {
                if !stress::until(stress::PROMPT_MS, || inside() == 1) {
                    return Err("a second shared holder was not let in at once");
                }
                if lock_word() != shared_by(2) {
                    return Err("two shared holders, and the count is not two");
                }
                return Ok(());
            }
            if !stress::until(stress::PROMPT_MS, || lock_word() & WAITING != 0) {
                return Err("a thread refused the lock did not set Waiting");
            }
            if inside() != 0 {
                return Err("a thread was let in to a lock held against it");
            }
            if wanted == EXCLUSIVE && TRIED.load(Ordering::Acquire) != 0 {
                return Err("a held lock was had by trying");
            }
            if lock_word() & 0xF != LOCKED | WAITING {
                return Err("with one waiter the low bits are not Locked and Waiting");
            }
            Ok(())
        });
        let_go(held);
        leave_critical_region();
        result?;
        if !stress::until(stress::PROMPT_MS, || inside() == 1) {
            return Err("a waiter was never let in after the holder let go");
        }
        let expected = if wanted == EXCLUSIVE {
            LOCKED
        } else {
            shared_by(1)
        };
        if lock_word() != expected {
            return Err("the waiter let in does not hold the lock as it asked");
        }
        finish(before)
    }

    /// A waiter is woken when the holder lets go, for each pairing of
    /// exclusive and shared. Returns the pairings tried.
    pub(crate) fn hand_over_test() -> Result<u32, &'static str> {
        let pairs = [
            (EXCLUSIVE, EXCLUSIVE),
            (SHARED, SHARED),
            (SHARED, EXCLUSIVE),
            (EXCLUSIVE, SHARED),
        ];
        for (held, wanted) in pairs {
            hand_over(held, wanted)?;
        }
        #[expect(
            clippy::cast_possible_truncation,
            reason = "fixed 4-element test array"
        )]
        Ok(pairs.len() as u32)
    }

    /// Readers that waited behind a writer are all let in together when it
    /// lets go; and a reader does not join a reader while a writer waits.
    /// Returns the readers let in together.
    pub(crate) fn readers_test() -> Result<u32, &'static str> {
        const READERS: u32 = 3;
        fresh();
        let before = thread::count();
        enter_critical_region();
        take(EXCLUSIVE);
        let started = (0..READERS).try_for_each(|_| start(SHARED));
        // Asking and queueing are two steps: give the last one its moment.
        let queued = started.is_ok()
            && stress::until(stress::PROMPT_MS, || {
                ASKED.load(Ordering::Acquire) == READERS && lock_word() & WAITING != 0
            });
        for _ in 0..30 {
            stress::nap();
        }
        let early = inside();
        let_go(EXCLUSIVE);
        leave_critical_region();
        started?;
        if !queued || early != 0 {
            return Err("readers did not wait for the writer");
        }
        if !stress::until(stress::PROMPT_MS, || inside() == READERS) {
            return Err("the readers that waited were not all let in together");
        }
        if lock_word() != shared_by(u64::from(READERS)) {
            return Err("three readers inside, and the word does not say so");
        }
        finish(before)?;

        // A reader holds; a writer queues; a second reader must queue too.
        fresh();
        enter_critical_region();
        take(SHARED);
        let started = start(EXCLUSIVE);
        let writer_waits =
            started.is_ok() && stress::until(stress::PROMPT_MS, || lock_word() & WAITING != 0);
        let started = started.and_then(|()| start(SHARED));
        let asked = started.is_ok()
            && stress::until(stress::PROMPT_MS, || ASKED.load(Ordering::Acquire) == 2);
        for _ in 0..30 {
            stress::nap();
        }
        let (joined, word_then) = (inside(), lock_word());
        let_go(SHARED);
        leave_critical_region();
        started?;
        if !writer_waits || !asked {
            return Err("the writer or the second reader never asked");
        }
        if joined != 0 || word_then != shared_by(1) | WAITING {
            return Err("a reader joined the holder past a waiting writer");
        }
        // The writer, oldest, is woken alone; the reader after it.
        if !stress::until(stress::PROMPT_MS, || inside() == 1) {
            return Err("the writer was never let in");
        }
        finish(before)?;
        Ok(READERS)
    }

    const THREADS: usize = 4;
    const ROUNDS: u64 = 2000;
    static WRITERS: AtomicU32 = AtomicU32::new(0);
    static READERS: AtomicU32 = AtomicU32::new(0);
    static WRONG: AtomicU32 = AtomicU32::new(0);
    /// Written only under an exclusive hold, by read, dawdle, write: a lost
    /// update shows two writers inside.
    static VALUE: AtomicU64 = AtomicU64::new(0);
    static WRITES: AtomicU64 = AtomicU64::new(0);

    fn contender(index: usize) {
        let lock = LOCK.ptr();
        for round in 0..ROUNDS {
            let kind = (round + index as u64) % 4;
            enter_critical_region();
            let got_exclusive = if kind == 0 {
                // SAFETY: `LOCK` is a live static `EX_PUSH_LOCK` initialized by `fresh`.
                unsafe { crate::executive::exports::ExAcquirePushLockExclusiveEx(lock, 0) };
                true
            } else if kind == 1 {
                // SAFETY: `LOCK` is a live static `EX_PUSH_LOCK` initialized by `fresh`.
                let got =
                    unsafe { crate::executive::exports::ExTryAcquirePushLockExclusiveEx(lock, 0) };
                got != 0
            } else {
                false
            };
            if got_exclusive {
                if WRITERS.fetch_add(1, Ordering::AcqRel) != 0
                    || READERS.load(Ordering::Acquire) != 0
                {
                    WRONG.fetch_add(1, Ordering::Relaxed);
                }
                let seen = VALUE.load(Ordering::Relaxed);
                if round % 64 == 0 {
                    thread::yield_now();
                }
                VALUE.store(seen + 1, Ordering::Relaxed);
                WRITES.fetch_add(1, Ordering::Relaxed);
                WRITERS.fetch_sub(1, Ordering::AcqRel);
                if round % 8 < 4 {
                    // SAFETY: `LOCK` is held exclusively by this thread.
                    unsafe { crate::executive::exports::ExReleasePushLockExclusiveEx(lock, 0) };
                } else {
                    // SAFETY: `LOCK` is held exclusively by this thread.
                    unsafe { crate::executive::exports::ExReleasePushLockEx(lock, 0) };
                }
            } else if kind != 1 {
                // SAFETY: `LOCK` is a live static `EX_PUSH_LOCK` initialized by `fresh`.
                unsafe { crate::executive::exports::ExAcquirePushLockSharedEx(lock, 0) };
                READERS.fetch_add(1, Ordering::AcqRel);
                let seen = VALUE.load(Ordering::Relaxed);
                if round % 64 == 2 {
                    thread::yield_now();
                }
                if WRITERS.load(Ordering::Acquire) != 0 || VALUE.load(Ordering::Relaxed) != seen {
                    WRONG.fetch_add(1, Ordering::Relaxed);
                }
                READERS.fetch_sub(1, Ordering::AcqRel);
                if round % 8 < 4 {
                    // SAFETY: `LOCK` is held shared by this thread.
                    unsafe { crate::executive::exports::ExReleasePushLockSharedEx(lock, 0) };
                } else {
                    // SAFETY: `LOCK` is held shared by this thread.
                    unsafe { crate::executive::exports::ExReleasePushLockEx(lock, 0) };
                }
            }
            leave_critical_region();
        }
    }

    /// Threads take the lock every way at once: a writer is alone inside,
    /// readers see no write, and nobody is left asleep. Returns the writes.
    pub(crate) fn contention_test() -> Result<u64, &'static str> {
        fresh();
        for counter in [&WRITERS, &READERS, &WRONG] {
            counter.store(0, Ordering::Release);
        }
        VALUE.store(0, Ordering::Release);
        WRITES.store(0, Ordering::Release);
        stress::run(THREADS, contender)?;
        let writes = WRITES.load(Ordering::Acquire);
        if WRONG.load(Ordering::Acquire) != 0 || VALUE.load(Ordering::Acquire) != writes {
            return Err("a writer was not alone inside the lock");
        }
        if lock_word() != 0 {
            return Err("the lock was not left free");
        }
        Ok(writes)
    }
}
#[cfg(feature = "selftest")]
pub(crate) use embedded_tests::*;
