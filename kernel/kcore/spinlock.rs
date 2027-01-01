//! NK's lock for its own data: a spin lock with a rank.
//!
//! This is not the driver-visible `KSPIN_LOCK`. Taking one:
//!
//! - raises the IRQL to the level of the lock's rank, so that nothing
//!   which could want the same lock (another thread on this processor, a
//!   DPC, for the console even an interrupt) can run here while it is
//!   held;
//! - waits its turn: waiters are served in order of arrival;
//! - is checked against the locks this processor already holds: ranks
//!   rise strictly inward, and a lock is never taken twice.
//!
//! Releasing must happen in the reverse order of taking, which is what
//! dropping guards in scope order does. A broken rule stops the system;
//! `doc/LOCKING.md` lists the ranks and the reasons.

use super::irql;
use crate::arch;
use crate::lib::kcore::TicketLock;
use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};

/// The order in which locks may nest: a lock may be taken only while every
/// lock held has a lower rank. See `doc/LOCKING.md`.
///
/// Band 1 separates explicit ordered nesting chains (`10..=30`, `50..=55`)
/// from the non-nesting leaf tier [`Rank::TableLeaf`] (`40`): orthogonal
/// subsystem tables share `TableLeaf` so they may NEVER nest with each other,
/// while still legally taking inner Band 1 infrastructure locks (`50..=55`)
/// and Band 2–4 locks (`100..=250`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Rank {
    // ---- Band 1: Dispatcher & Subsystem Tables (10..=55, DISPATCH_LEVEL) ----
    /// `KQUEUE` attach/rundown serialization (`ke::queue::QUEUE_ATTACH_LOCK`);
    /// strictly outer to `KQUEUE`'s [`Rank::DispatcherObject`] lock.
    QueueAttach = 10,
    /// Dispatcher object header lock (`ke::object::ObjectLock`); strictly outer
    /// to all subsystem tables and Band 2–4 locks (supports sorted `WaitAll`).
    DispatcherObject = 11,
    /// Per-thread intrusive IRP list (`ke::thread::Thread.irp_lock`, `io::irp`).
    ThreadIrps = 20,
    /// Per-file intrusive IRP list (`io::file::NkFileExt.irp_lock`, `FILE_OBJECT.IrpList`).
    FileIrps = 21,
    /// Kernel Transaction Manager global registry (`tm::TM_REGISTRY`).
    TmRegistry = 22,
    /// Kernel Transaction Manager freeze-hold table (`tm::FREEZERS`).
    TmFreeze = 23,
    /// KTM per-`TransactionManager` state lock (`tm::TransactionManager`).
    TmManager = 24,
    /// KTM per-`ResourceManager` state lock (`tm::ResourceManager`).
    TmResourceManager = 25,
    /// KTM per-`Transaction` state lock (`tm::Transaction`).
    TmTransaction = 26,
    /// KTM per-`Enlistment` recovery-info lock (`tm::Enlistment`).
    TmEnlistment = 27,
    /// Plug and Play notification registrations (`pnp::notify::REGISTRATIONS`).
    PnpNotifyRegistrations = 28,
    /// Plug and Play serialized notification FIFO (`pnp::notify::DISPATCH_QUEUE`).
    PnpNotifyQueue = 29,
    /// Wait completion packet state (`ex::tp::WaitCompletionPacket`).
    WaitCompletion = 30,
    /// Per-file byte-range lock table (`fsrtl::lock::LockRecord`), outer to
    /// `TableLeaf` (`FILE_LOCK_SPIN` waiter/cancel registry).
    FsRtlLock = 31,
    /// Non-nesting Band 1 leaf tier: orthogonal subsystem tables that may
    /// allocate from `Pool` (Band 2) or take inner Band 1/2/3/4 locks, but
    /// may never nest with another `TableLeaf` lock or with `DispatcherObject`.
    TableLeaf = 40,
    /// Per-`WorkerFactory` state machine (`ex::tp::WorkerFactory`); sits
    /// inner to `TableLeaf` (`WORKER_THREADS`) and outer to `IoCompletion`.
    WorkerFactory = 49,
    /// Volume parameter block mount/refcount lock (`io::mount::VPB_LOCK`).
    Vpb = 50,
    /// Device reference counts, delete-pending marks and attachment chains
    /// (`io::device::DATABASE`).
    IoDatabase = 51,
    /// I/O completion port queues (`io::completion::IoCompletion`).
    IoCompletion = 52,
    /// Live dynamic kernel VA mappings (`mm::map::LIVE`).
    Mappings = 53,
    /// Reserved dynamic kernel VA ranges (`mm::map::RESERVED`).
    MappingsReserved = 54,
    /// Physical MMIO range records (`mm::io::IO_RANGES`).
    IoRanges = 55,
    /// Hardware IOMMU domain & page-table coordinator (`hal::iommu::IOMMU`).
    Iommu = 56,

    // ---- Band 2: Memory & Cache Core (100..=120, DISPATCH_LEVEL) ----
    /// The executive pool (`mm::pool`).
    Pool = 100,
    /// The cache manager's shared cache maps, their counts and lists
    /// (`cc::MASTER`).
    CcMaster = 101,
    /// The cache manager's views (`cc::VACBS`).
    CcVacbs = 102,
    /// The cache manager's dirty-page counts, dirty marks, deferred
    /// writes and work queue (`cc::DIRTY`).
    CcDirty = 103,
    /// Kernel address space and page tables (`mm::map::NEXT_VA`).
    AddressSpace = 110,
    /// Per-CPU single-frame magazine caches (`mm::pfn::FRAME_MAGS`), strictly
    /// outer to [`Rank::Pfn`].
    FrameCache = 119,
    /// The page-frame-number database and the frame allocator
    /// (`mm::pfn`).
    Pfn = 120,

    // ---- Band 3: Scheduler & Low-Level Kernel (200..=236, DISPATCH_LEVEL) ----
    /// The interprocessor call in progress (`ke::ipi`).
    Ipi = 200,
    /// A queue of work items (`ex::work`).
    WorkQueue = 210,
    /// The kernel ChaCha20 CSPRNG (`ex::entropy`).
    Entropy = 211,
    /// Connecting and disconnecting interrupt objects (`ke::kinterrupt`).
    InterruptConnect = 212,
    /// Per-vector interrupt handler registration table (`ke::interrupt`).
    InterruptHandlers = 213,
    /// Intrusive priority-inheritance waiter graph and live-thread index
    /// (`ke::thread::PI_TABLE`).
    PiGraph = 214,
    /// Waiter queues for push locks (`ex::pushlock::WAITERS`).
    PushLock = 215,
    /// Waiter list for address-wait push locks (`ex::pushlock::ADDR_WAITERS`).
    PushLockAddr = 216,
    /// A thread's APC queues (`ke::apc`).
    Apc = 217,
    /// What a boot's UUIDs share (`ex::uuid`).
    Uuid = 218,
    /// Which vector each device interrupt has, and the interrupt
    /// controllers' routing registers (`hal::interrupt`).
    InterruptRouting = 219,
    /// The registrations of every callback object (`ex::callback`).
    Callbacks = 220,
    /// Arm64 GIC private-interrupt enablement and redistributor table
    /// (`arch::aarch64::gic::PRIVATE_STATE`), inner to `InterruptConnect` and
    /// `InterruptRouting`.
    GicPrivate = 221,
    /// A processor's ready queues (`ke::thread`).
    Ready = 222,
    /// A processor's table of pending timers (`ke::timer`).
    TimerTable = 230,
    /// The store of security descriptors (`ob::security`).
    Descriptors = 232,
    /// Silo context slots and the host silo's storage (`ps::silo`).
    Silo = 233,
    /// What every thread impersonates (`se::impersonate`).
    Impersonation = 234,
    /// An object's own lock, a word of its header (`ob::security`).
    ObjectHeader = 235,
    /// Per-thread `MutantListHead` list links (`ke::mutex::MUTANT_LIST_LOCK`):
    /// leaf spinlock taken inside `ObjectLock` or alone during thread exit.
    MutantList = 236,

    // ---- Band 4: Innermost / Any-IRQL (238..=250, HIGH_LEVEL) ----
    /// PCI configuration space (`hal::pci`): read and written from any
    /// context.
    PciConfig = 238,
    /// WHEA hardware error source table (`whea`): queried and reported from
    /// any IRQL up to `HIGH_LEVEL` (no pool allocation while held).
    WheaSources = 239,
    /// A processor's queue of deferred procedure calls (`ke::dpc`).
    DpcQueue = 240,
    /// System wall-clock epoch (`ke::time::CLOCK_LOCK` / `BOOT_TIME`):
    /// updated from any IRQL up to `HIGH_LEVEL` / `IPI_LEVEL`.
    Clock = 241,
    /// The bugcheck callback records drivers registered (`ke::bugcheck`):
    /// registered and taken back at any IRQL.
    BugCheckCallbacks = 242,
    /// Arm64 global ASID allocator (`arch::aarch64::ASID_ALLOC`): leaf lock
    /// taken during address-space switch, targeted TLBI, and space teardown.
    TlbAsid = 243,
    /// The table of loaded images (`ldr`): searched from any context.
    Modules = 245,
    /// The diagnostic console (`kd`): innermost, so anything can print.
    Console = 250,
}

impl Rank {
    /// Boundary separating `DISPATCH_LEVEL` bands (< 237) from `HIGH_LEVEL`
    /// Band 4 (>= 237).
    const HIGH_BAND_MIN: u8 = 237;

    /// The IRQL at which locks of this rank are held.
    const fn level(self) -> u8 {
        match self {
            // Usable from any context, an interrupt included.
            Rank::Console
            | Rank::Modules
            | Rank::TlbAsid
            | Rank::BugCheckCallbacks
            | Rank::Clock
            | Rank::DpcQueue
            | Rank::WheaSources
            | Rank::PciConfig => irql::HIGH_LEVEL,
            _ => irql::DISPATCH_LEVEL,
        }
    }

    /// Exhaustive ordinal for compile-time completeness checking: adding a
    /// `Rank` variant without updating `ALL` is a compile error.
    const fn ordinal(self) -> usize {
        match self {
            Rank::QueueAttach => 0,
            Rank::DispatcherObject => 1,
            Rank::ThreadIrps => 2,
            Rank::FileIrps => 3,
            Rank::TmRegistry => 4,
            Rank::TmFreeze => 5,
            Rank::TmManager => 6,
            Rank::TmResourceManager => 7,
            Rank::TmTransaction => 8,
            Rank::TmEnlistment => 9,
            Rank::PnpNotifyRegistrations => 10,
            Rank::PnpNotifyQueue => 11,
            Rank::WaitCompletion => 12,
            Rank::FsRtlLock => 13,
            Rank::TableLeaf => 14,
            Rank::WorkerFactory => 15,
            Rank::Vpb => 16,
            Rank::IoDatabase => 17,
            Rank::IoCompletion => 18,
            Rank::Mappings => 19,
            Rank::MappingsReserved => 20,
            Rank::IoRanges => 21,
            Rank::Iommu => 22,
            Rank::Pool => 23,
            Rank::CcMaster => 24,
            Rank::CcVacbs => 25,
            Rank::CcDirty => 26,
            Rank::AddressSpace => 27,
            Rank::FrameCache => 28,
            Rank::Pfn => 29,
            Rank::Ipi => 30,
            Rank::WorkQueue => 31,
            Rank::Entropy => 32,
            Rank::InterruptConnect => 33,
            Rank::InterruptHandlers => 34,
            Rank::PiGraph => 35,
            Rank::PushLock => 36,
            Rank::PushLockAddr => 37,
            Rank::Apc => 38,
            Rank::Uuid => 39,
            Rank::InterruptRouting => 40,
            Rank::Callbacks => 41,
            Rank::GicPrivate => 42,
            Rank::Ready => 43,
            Rank::TimerTable => 44,
            Rank::Descriptors => 45,
            Rank::Silo => 46,
            Rank::Impersonation => 47,
            Rank::ObjectHeader => 48,
            Rank::MutantList => 49,
            Rank::PciConfig => 50,
            Rank::WheaSources => 51,
            Rank::DpcQueue => 52,
            Rank::Clock => 53,
            Rank::BugCheckCallbacks => 54,
            Rank::TlbAsid => 55,
            Rank::Modules => 56,
            Rank::Console => 57,
        }
    }
}

// Compile-time rank-band invariant: every `Rank` variant appears in
// `ALL` in strictly ascending order, and every HIGH_LEVEL rank sits at or
// above `HIGH_BAND_MIN` and strictly above every DISPATCH_LEVEL rank.
const _: () = {
    const ALL: &[Rank] = &[
        Rank::QueueAttach,
        Rank::DispatcherObject,
        Rank::ThreadIrps,
        Rank::FileIrps,
        Rank::TmRegistry,
        Rank::TmFreeze,
        Rank::TmManager,
        Rank::TmResourceManager,
        Rank::TmTransaction,
        Rank::TmEnlistment,
        Rank::PnpNotifyRegistrations,
        Rank::PnpNotifyQueue,
        Rank::WaitCompletion,
        Rank::FsRtlLock,
        Rank::TableLeaf,
        Rank::WorkerFactory,
        Rank::Vpb,
        Rank::IoDatabase,
        Rank::IoCompletion,
        Rank::Mappings,
        Rank::MappingsReserved,
        Rank::IoRanges,
        Rank::Iommu,
        Rank::Pool,
        Rank::CcMaster,
        Rank::CcVacbs,
        Rank::CcDirty,
        Rank::AddressSpace,
        Rank::FrameCache,
        Rank::Pfn,
        Rank::Ipi,
        Rank::WorkQueue,
        Rank::Entropy,
        Rank::InterruptConnect,
        Rank::InterruptHandlers,
        Rank::PiGraph,
        Rank::PushLock,
        Rank::PushLockAddr,
        Rank::Apc,
        Rank::Uuid,
        Rank::InterruptRouting,
        Rank::Callbacks,
        Rank::GicPrivate,
        Rank::Ready,
        Rank::TimerTable,
        Rank::Descriptors,
        Rank::Silo,
        Rank::Impersonation,
        Rank::ObjectHeader,
        Rank::MutantList,
        Rank::PciConfig,
        Rank::WheaSources,
        Rank::DpcQueue,
        Rank::Clock,
        Rank::BugCheckCallbacks,
        Rank::TlbAsid,
        Rank::Modules,
        Rank::Console,
    ];
    assert!(ALL.len() == 58, "ALL must cover every Rank variant");
    let mut i = 0;
    let mut max_dispatch: u8 = 0;
    let mut min_high: u8 = u8::MAX;
    while i < ALL.len() {
        let r = ALL[i];
        assert!(r.ordinal() == i, "ALL out of sync with Rank::ordinal()");
        let v = r as u8;
        if i > 0 {
            assert!(
                v > ALL[i - 1] as u8,
                "Rank values must be strictly ascending"
            );
        }
        if r.level() == irql::HIGH_LEVEL {
            assert!(v >= Rank::HIGH_BAND_MIN, "HIGH_LEVEL rank below Band 4");
            if v < min_high {
                min_high = v;
            }
        } else {
            assert!(v < Rank::HIGH_BAND_MIN, "DISPATCH_LEVEL rank in Band 4");
            if v > max_dispatch {
                max_dispatch = v;
            }
        }
        i += 1;
    }
    assert!(
        min_high > max_dispatch,
        "HIGH_LEVEL ranks must exceed all DISPATCH ranks"
    );
};

/// Number of ranked NK spin locks currently held on this processor.
pub(crate) fn held_depth() -> usize {
    let irq = arch::InterruptsOff::new();
    super::percpu::PerCpu::held_depth(&irq)
}

/// Raise to the level of `rank` and enter the lock `id` in the record:
/// the part of taking a lock that is the same for every kind. Returns
/// the IRQL to go back to. Not generic, so one copy serves every
/// `SpinLock<T>`.
fn enter(id: usize, rank: Rank) -> u8 {
    let level = rank.level();
    let res = {
        let irq = arch::InterruptsOff::new();
        let old_irql = irql::current();
        if let Err(v) = crate::lib::kcore::check_raise(old_irql, level) {
            Err(v)
        } else {
            super::percpu::PerCpu::held_acquire(&irq, id, rank as u8).map(|()| {
                if level != old_irql {
                    // SAFETY: `check_raise` verified `level >= old_irql`.
                    unsafe { arch::raise_irql(level) };
                }
                old_irql
            })
        }
    };
    match res {
        Ok(old_irql) => old_irql,
        Err(v) => irql::violation(v),
    }
}

/// Strike the lock `id` from the record and go back to `old_irql`: the
/// reverse of [`enter`], once the lock's word is free.
fn leave(id: usize, old_irql: u8) {
    let irq = arch::InterruptsOff::new();
    if let Err(v) = super::percpu::PerCpu::held_release(&irq, id) {
        drop(irq);
        irql::violation(v);
    }
    let cur = irql::current();
    if let Err(v) = crate::lib::kcore::check_lower(cur, old_irql) {
        drop(irq);
        irql::violation(v);
    }
    irql::lower_masked(irq, cur, old_irql);
}

/// Record entering a single dispatcher [`ObjectLock`](super::object::ObjectLock)
/// at [`Rank::DispatcherObject`]. Raises IRQL to `DISPATCH_LEVEL`, accounts for
/// the RAII spin guard, snapshots `irql_depth`, and verifies rank ordering.
pub(super) fn enter_object_lock(id: usize) -> (u8, u8) {
    enter_guard(id, Rank::DispatcherObject)
}

/// Undo [`enter_object_lock`].
pub(super) fn leave_object_lock(id: usize, old_irql: u8, irql_depth: u8) {
    leave_guard(id, old_irql, Some(irql_depth));
}

/// Record entering one lock in a strictly ascending address-ordered `WaitAll`
/// set of dispatcher [`ObjectLock`](super::object::ObjectLock)s.
pub(super) fn enter_object_lock_sorted(id: usize) -> (u8, usize, u8) {
    let level = Rank::DispatcherObject.level();
    let res = {
        let irq = arch::InterruptsOff::new();
        let old_irql = irql::current();
        if let Err(v) = crate::lib::kcore::check_raise(old_irql, level) {
            Err(v)
        } else {
            let r = super::percpu::PerCpu::held_acquire_same_sorted(
                &irq,
                id,
                Rank::DispatcherObject as u8,
            )
            .map(|prev_id| {
                (
                    old_irql,
                    prev_id,
                    u8::try_from(super::percpu::PerCpu::irql_depth(&irq)).unwrap_or(u8::MAX),
                )
            });
            if r.is_ok() {
                if level != old_irql {
                    // SAFETY: `check_raise` verified `level >= old_irql`.
                    unsafe { arch::raise_irql(level) };
                }
                super::percpu::PerCpu::spin_guard_enter_masked(&irq);
            }
            r
        }
    };
    match res {
        Ok(triple) => triple,
        Err(v) => irql::violation(v),
    }
}

/// Undo [`enter_object_lock_sorted`].
pub(super) fn leave_object_lock_sorted(id: usize, prev_id: usize, old_irql: u8, irql_depth: u8) {
    let irq = arch::InterruptsOff::new();
    if super::percpu::PerCpu::irql_depth(&irq) != usize::from(irql_depth) {
        drop(irq);
        irql::violation(crate::lib::kcore::Violation::NotInnermost);
    }
    super::percpu::PerCpu::spin_guard_leave_masked(&irq);
    if let Err(v) = super::percpu::PerCpu::held_release_same_sorted(&irq, id, prev_id) {
        drop(irq);
        irql::violation(v);
    }
    let cur = irql::current();
    if let Err(v) = crate::lib::kcore::check_lower(cur, old_irql) {
        drop(irq);
        irql::violation(v);
    }
    irql::lower_masked(irq, cur, old_irql);
}

/// Take `lock`, known by `id`, of `rank`: what [`SpinLock::acquire_split`] does.
fn acquire(lock: &TicketLock, id: usize, rank: Rank) -> u8 {
    let old_irql = enter(id, rank);
    lock.lock();
    old_irql
}

/// Free `lock` and undo [`acquire`].
fn release(lock: &TicketLock, id: usize, old_irql: u8) {
    lock.unlock();
    leave(id, old_irql);
}

/// A hold on a lock whose word is not a [`SpinLock`]'s: one that lies
/// where Windows has it, in an object's header. The holder spins on the
/// word itself; this raises the IRQL to the level of `rank` and enters
/// the lock, known by the address `id`, in the processor's record, so
/// the rules of rank apply to it as to any other. Dropping it does the
/// reverse; the word is to be free again by then.
#[must_use = "dropping the guard immediately releases the ranked lock"]
pub(crate) struct Ranked {
    id: usize,
    old_irql: u8,
    _not_send: core::marker::PhantomData<*mut ()>,
}

/// Raise to the level of `rank`, record `id` in the held-lock stack, record
/// RAII guard entry, and snapshot the per-CPU `IrqlStack` depth — all under
/// a single `InterruptsOff` scope.
#[inline]
fn enter_guard(id: usize, rank: Rank) -> (u8, u8) {
    let level = rank.level();
    let res = {
        let irq = arch::InterruptsOff::new();
        let old_irql = irql::current();
        if let Err(v) = crate::lib::kcore::check_raise(old_irql, level) {
            Err(v)
        } else {
            let r = super::percpu::PerCpu::held_acquire(&irq, id, rank as u8).map(|()| {
                (
                    old_irql,
                    u8::try_from(super::percpu::PerCpu::irql_depth(&irq)).unwrap_or(u8::MAX),
                )
            });
            if r.is_ok() {
                if level != old_irql {
                    // SAFETY: `check_raise` verified `level >= old_irql`.
                    unsafe { arch::raise_irql(level) };
                }
                super::percpu::PerCpu::spin_guard_enter_masked(&irq);
            }
            r
        }
    };
    match res {
        Ok(pair) => pair,
        Err(v) => irql::violation(v),
    }
}

/// Verify optional `expected_irql_depth`, record RAII guard exit, release `id`
/// from the held-lock stack, and lower IRQL back to `old_irql` — all under a
/// single `InterruptsOff` scope on the common empty-deferred path.
#[inline]
fn leave_guard(id: usize, old_irql: u8, expected_irql_depth: Option<u8>) {
    let irq = arch::InterruptsOff::new();
    let depth_mismatch = expected_irql_depth
        .is_some_and(|expected| super::percpu::PerCpu::irql_depth(&irq) != usize::from(expected));
    if depth_mismatch {
        drop(irq);
        irql::violation(crate::lib::kcore::Violation::NotInnermost);
    }
    super::percpu::PerCpu::spin_guard_leave_masked(&irq);
    if let Err(v) = super::percpu::PerCpu::held_release(&irq, id) {
        drop(irq);
        irql::violation(v);
    }
    let cur = irql::current();
    if let Err(v) = crate::lib::kcore::check_lower(cur, old_irql) {
        drop(irq);
        irql::violation(v);
    }
    irql::lower_masked(irq, cur, old_irql);
}

impl Ranked {
    pub(crate) fn enter(id: usize, rank: Rank) -> Self {
        let (old_irql, _) = enter_guard(id, rank);
        Self {
            id,
            old_irql,
            _not_send: core::marker::PhantomData,
        }
    }
}

impl Drop for Ranked {
    fn drop(&mut self) {
        leave_guard(self.id, self.old_irql, None);
    }
}

pub(crate) struct SpinLock<T> {
    lock: TicketLock,
    rank: Rank,
    value: UnsafeCell<T>,
}

// SAFETY: the lock gives one holder at a time exclusive access to `T`.
unsafe impl<T: Send> Sync for SpinLock<T> {}

#[must_use = "dropping the guard immediately releases the spin lock"]
pub(crate) struct Guard<'a, T> {
    lock: &'a SpinLock<T>,
    /// The IRQL to return to.
    old_irql: u8,
    /// Per-CPU `ke::irql::Raised` stack depth at acquisition, checked on drop
    /// to enforce strict LIFO nesting between `SpinLock` and `irql::Raised`.
    irql_depth: u8,
    /// `!Send`: a spinlock guard raises IRQL on the acquiring CPU and
    /// must be dropped on the same CPU.
    _not_send: core::marker::PhantomData<*mut ()>,
}

// SAFETY: sharing `&Guard<'_, T>` only exposes `&T`, which is safe when `T: Sync`.
unsafe impl<T: Sync> Sync for Guard<'_, T> {}

/// The lock taken by force on the way to stopping the system. It is never
/// released: nothing runs afterwards.
pub(crate) struct Forced<'a, T>(&'a SpinLock<T>);

impl<T> SpinLock<T> {
    pub(crate) const fn new(rank: Rank, value: T) -> Self {
        Self {
            lock: TicketLock::new(),
            rank,
            value: UnsafeCell::new(value),
        }
    }

    fn id(&self) -> usize {
        core::ptr::from_ref(self).addr()
    }

    pub(crate) fn lock(&self) -> Guard<'_, T> {
        let (old_irql, irql_depth) = enter_guard(self.id(), self.rank);
        self.lock.lock();
        Guard {
            lock: self,
            old_irql,
            irql_depth,
            _not_send: core::marker::PhantomData,
        }
    }

    /// Take the lock only if immediately uncontended; never spins.
    pub(crate) fn try_lock(&self) -> Option<Guard<'_, T>> {
        let (old_irql, irql_depth) = enter_guard(self.id(), self.rank);
        if self.lock.try_lock() {
            Some(Guard {
                lock: self,
                old_irql,
                irql_depth,
                _not_send: core::marker::PhantomData,
            })
        } else {
            leave_guard(self.id(), old_irql, None);
            None
        }
    }

    /// Raw pointer to the guarded value (for pre-publication in-place
    /// initialization of `Opaque<T>` fields before the owning object is shared).
    #[inline(always)]
    pub(in crate::kcore) fn data_ptr(&self) -> *mut T {
        self.value.get()
    }

    /// Take the lock without rank/IRQL checks only if it is currently unheld.
    ///
    /// For fatal diagnostic paths after all peer CPUs have halted: if a halted
    /// CPU was mid-mutation inside the lock, returns `None` rather than reading
    /// torn state.
    ///
    /// # Safety
    /// Every other online processor must be stopped (the sole stopping CPU in
    /// `kd::stop` with `peers_settled_here()`).
    pub(crate) unsafe fn try_force_lock(&self) -> Option<Forced<'_, T>> {
        self.lock.try_lock().then_some(Forced(self))
    }

    /// Take the lock even if it is held, checking nothing. For the path
    /// that stops the system only: the holder will never run again.
    ///
    /// # Safety
    /// Every other online processor must be stopped (or this processor must be
    /// the sole stopping CPU in `kd::stop`), so no live `Guard` can concurrently
    /// mutate `T` while `Forced<'_, T>` holds `&T`.
    pub(crate) unsafe fn force_lock(&self) -> Forced<'_, T> {
        // SAFETY: fatal bugcheck path; the processor will not return.
        unsafe { arch::set_irql(irql::HIGH_LEVEL) };
        self.lock.force();
        Forced(self)
    }
}

impl SpinLock<()> {
    /// Take a lock that guards no value of its own, for a pair of
    /// exports that take it in one call and release it in another
    /// (`IoAcquireVpbSpinLock`). Returns the IRQL to give back.
    pub(crate) fn acquire_split(&self) -> u8 {
        acquire(&self.lock, self.id(), self.rank)
    }

    /// Release a lock taken with [`acquire_split`](Self::acquire_split).
    ///
    /// # Safety
    /// This processor holds the lock from `acquire_split`, which
    /// returned `old_irql`.
    pub(crate) unsafe fn release_split(&self, old_irql: u8) {
        release(&self.lock, self.id(), old_irql);
    }
}

// SAFETY: holding `&Guard<'_, T>` proves the `SpinLock<T>` at `self.lock.id()`
// is exclusively locked for the borrow lifetime.
unsafe impl<T> crate::lib::kcore::LockGuard<T> for Guard<'_, T> {
    #[inline]
    fn lock_id(&self) -> usize {
        self.lock.id()
    }
}

impl<T> Guard<'_, T> {
    /// Borrow a [`crate::lib::kcore::LockWitness`] proving this `SpinLock<T>`
    /// instance is held.
    #[inline]
    pub(crate) fn witness(&self) -> crate::lib::kcore::LockWitness<'_, T> {
        crate::lib::kcore::LockWitness::from_guard(self)
    }

    /// Split a mutable guard into `(&mut T, LockWitness<'_, T>)` so callers
    /// can mutate the payload while passing the lock witness to weak upgrades.
    #[inline]
    pub(crate) fn split_mut(&mut self) -> (&mut T, crate::lib::kcore::LockWitness<'_, T>) {
        let id = self.lock.id();
        // SAFETY: holding `&mut self` holds the spinlock exclusively for the
        // returned borrow lifetime.
        let value = unsafe { &mut *self.lock.value.get() };
        // SAFETY: `id` is the identity of the spinlock currently held by `self`.
        let witness = unsafe { crate::lib::kcore::LockWitness::from_raw_id(id) };
        (value, witness)
    }
}

impl<T> Deref for Guard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: holding the guard means holding the lock.
        unsafe { &*self.lock.value.get() }
    }
}

impl<T> DerefMut for Guard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        self.split_mut().0
    }
}

impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {
        self.lock.lock.unlock();
        leave_guard(self.lock.id(), self.old_irql, Some(self.irql_depth));
    }
}

impl<T> Deref for Forced<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: the system is stopping; this processor is the only one
        // that will touch the value again.
        unsafe { &*self.0.value.get() }
    }
}

// ---- tests --------------------------------------------------------------

#[cfg(feature = "selftest")]
mod embedded_tests {
    use super::*;

    use core::ffi::c_void;
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use nk_ntabi::ke::KDPC;

    /// A lock ordinary code takes, and one an interrupt handler takes.
    static OUTER: SpinLock<u64> = SpinLock::new(Rank::TableLeaf, 0);
    static INNER: SpinLock<u64> = SpinLock::new(Rank::DpcQueue, 0);
    static FLOODING: AtomicBool = AtomicBool::new(false);
    /// Interrupts the handler has taken.
    static HANDLED: AtomicU64 = AtomicU64::new(0);

    /// The most interrupts the test sends.
    const FLOOD: u64 = 200_000;

    struct FloodDpc(UnsafeCell<core::mem::MaybeUninit<KDPC>>);
    // SAFETY: accessed only through the DPC routines, by pointer.
    unsafe impl Sync for FloodDpc {}
    static FLOOD_DPC: FloodDpc = FloodDpc(UnsafeCell::new(core::mem::MaybeUninit::uninit()));

    fn take_inner(_: u32) {
        *INNER.lock() += 1;
        HANDLED.fetch_add(1, Ordering::Release);
    }

    /// Interrupt processor 0 over and over, from another processor.
    ///
    /// # Safety
    /// Called as a DPC routine; it dereferences none of its arguments.
    unsafe extern "C" fn flood(_: *mut KDPC, _: *mut c_void, _: *mut c_void, _: *mut c_void) {
        // As many as fit in a third of a second: an emulated machine is
        // slow, and a DPC must not run long.
        let deadline = super::super::time::interrupt_time() + 3_000_000;
        for sent in 0..FLOOD {
            if super::super::time::interrupt_time() > deadline {
                break;
            }
            arch::interrupt_processor(0, arch::TEST_LOW.0);
            // Wait for it to be taken, so that none merges with the next.
            let mut patience = 100_000;
            while HANDLED.load(Ordering::Acquire) <= sent && patience > 0 {
                core::hint::spin_loop();
                patience -= 1;
            }
        }
        FLOODING.store(false, Ordering::Release);
    }

    fn start_flood(_: usize) {
        let dpc = FLOOD_DPC.0.get().cast::<KDPC>();
        // SAFETY: static storage for a `KDPC` that is not queued.
        unsafe { super::super::dpc::initialize(dpc, Some(flood), core::ptr::null_mut()) };
        // SAFETY: `dpc` was just initialized and stays valid for the lifetime of the test.
        unsafe {
            super::super::dpc::insert_queue(dpc, core::ptr::null_mut(), core::ptr::null_mut())
        };
    }

    /// Interrupts whose handler takes a lock arrive, from another processor
    /// and so at any instant, while this one takes and releases a lock as
    /// fast as it can. The record of locks held must survive. Returns how
    /// many times the handler took its lock.
    pub(crate) fn interrupted_test() -> Result<u64, &'static str> {
        let (vector, level) = arch::TEST_LOW;
        *INNER.lock() = 0;
        HANDLED.store(0, Ordering::Relaxed);
        super::super::interrupt::register(vector, level, take_inner);
        let other = super::super::smp::online_count() - 1;
        let mut taken = 0u64;
        if other == 0 {
            // Alone: the interrupts can only come between the locks.
            for _ in 0..FLOOD / 100 {
                arch::self_interrupt(vector);
                *OUTER.lock() += 1;
                taken += 1;
            }
        } else {
            FLOODING.store(true, Ordering::Release);
            super::super::ipi::call_on(other, start_flood, 0);
            while FLOODING.load(Ordering::Acquire) {
                *OUTER.lock() += 1;
                taken += 1;
            }
        }
        super::super::time::stall(1000);
        super::super::interrupt::unregister(vector);
        let handled = *INNER.lock();
        if taken == 0 || handled == 0 {
            return Err("no lock was taken under interrupts");
        }
        if irql::current() != irql::PASSIVE_LEVEL {
            return Err("the IRQL did not come back down");
        }
        Ok(handled)
    }
}
#[cfg(feature = "selftest")]
pub(crate) use embedded_tests::*;
