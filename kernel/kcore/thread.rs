//! Threads and the dispatcher.
//!
//! A thread is an `ETHREAD`-sized block laid out as Windows lays it out
//! where NK keeps the same facts (`nk_ntabi::thread`), followed by NK's
//! own state, with a kernel stack of its own. `KeGetCurrentThread()`,
//! which drivers compile to a load from the processor control region,
//! yields the block's address.
//!
//! Each processor has ready queues, one per priority, and an idle thread
//! (the context the processor booted in) that runs when they are empty.
//! A ready thread is on one processor's queues. It is put on its ideal
//! processor's if that one is idle, else on those of any idle processor
//! its affinity allows, else on its ideal processor's; and an idle
//! processor with nothing of its own takes a thread from another's. A processor gives up a
//! thread when the thread yields or exits, when a thread of higher
//! priority becomes ready there, or when the thread has run for its
//! quantum and another of its priority is waiting.
//!
//! Preemption is asked for, not done on the spot: readying a thread or
//! the clock tick marks the processor, and the switch happens at the end
//! of the next interrupt that returns below `DISPATCH_LEVEL`
//! (`interrupt::dispatch`). Marking the processor one is running on also
//! requests the DISPATCH-level interrupt, so that end comes as soon as
//! the IRQL allows.
//!
//! Switching, the rules (`doc/LOCKING.md`):
//!
//! - The dispatcher runs at `DISPATCH_LEVEL`. The ready-queue lock is
//!   dropped before the switch itself; no lock is held across it.
//! - A thread put on a queue may still be running on its old stack for a
//!   few more instructions. `swap_busy` says so: it is set before the
//!   thread becomes visible, and cleared by whatever runs next on that
//!   processor, once it is off the old stack. A processor never switches
//!   to a thread whose `swap_busy` is set; it waits.
//! - Only an idle thread waits for a `swap_busy` thread, and only an
//!   idle thread takes from another processor's queues. A thread that
//!   finds its successor still busy switches to its processor's idle
//!   thread instead, which is never busy for long and never wanted
//!   elsewhere; so no ring of processors can form, each waiting for the
//!   thread the next is leaving.
//! - A thread that exits is buried by the thread that runs after it:
//!   its stack is freed, the reference it held on itself while it ran
//!   is dropped, and it is signalled (a thread is an object others can
//!   wait on), in that order as far as anyone can see: whoever learns
//!   that a thread has ended finds it buried. The block itself lives
//!   until the last reference goes.

use alloc::vec::Vec;

pub(super) use super::{Rank, SpinLock, irql, pcr};
pub(super) use crate::arch;
pub(super) use crate::lib::kcore::sched::{self, Leaving};
pub(super) use crate::lib::kcore::topology::GroupAffinity;
pub(super) use crate::lib::kcore::{
    ListEntry, QUANTUM_TICKS, ReadyQueues, RunState, ThreadState, thread_reason,
};
pub(super) use crate::memory::{
    self,
    stack::{KernelStack, StackBounds},
};
pub(super) use crate::object;
pub(super) use core::sync::atomic::{
    AtomicBool, AtomicPtr, AtomicU8, AtomicU16, AtomicU32, AtomicU64, Ordering,
};
pub(super) use nk_ntabi::interrupt::GROUP_AFFINITY;
pub(super) use nk_ntabi::ke::{DISPATCHER_HEADER, KEVENT, KTIMER, KWAIT_BLOCK};
pub(super) use nk_ntabi::pcr::NATIVE as PCR;
pub(super) use nk_ntabi::status::{NtResult, NtSuccess};
pub(super) use nk_ntabi::thread as layout;

/// What a thread runs.
pub(crate) type Entry = fn(argument: usize);

/// Pointer to a field at byte `offset` inside a thread's Windows-shaped block.
macro_rules! object_field {
    ($thread:expr, $offset:expr $(,)?) => {{
        let thread: *mut $crate::kcore::thread::Thread = $thread;
        thread.wrapping_byte_add($offset).cast()
    }};
    ($thread:expr, $offset:expr, $ty:ty $(,)?) => {{
        let thread: *mut $crate::kcore::thread::Thread = $thread;
        thread.wrapping_byte_add($offset).cast::<$ty>()
    }};
}
pub(crate) use object_field;

macro_rules! link_of {
    ($thread:expr) => {{
        let thread: *mut Thread = $thread;
        object_field!(thread, layout::WAIT_LIST_ENTRY, ListEntry)
    }};
}

macro_rules! thread_of {
    ($link:expr) => {{
        let link: *mut ListEntry = $link;
        link.wrapping_byte_sub(layout::WAIT_LIST_ENTRY)
            .cast::<Thread>()
    }};
}

/// Guarded pointer to a thread's intrusive IRP list sentinel head
/// (`IRP.ThreadListEntry`), passed into [`Thread::with_irp_list`] while its
/// `Rank::ThreadIrps` spin lock is held.
pub(crate) struct IrpListHead(*mut nk_ntabi::ke::LIST_ENTRY);

impl IrpListHead {
    #[inline]
    pub(crate) fn as_ptr(&self) -> *mut nk_ntabi::ke::LIST_ENTRY {
        self.0
    }
}

/// The priority of an ordinary system thread, as on Windows.
pub(crate) const NORMAL_PRIORITY: u8 = 8;

// SAFETY: `arch::InterruptsOff` masks local interrupts on the current CPU and
// is `!Send`, preventing preemption, migration, and re-entrant ISR/DPC access
// to the running thread's `OwnerCell` fields.
unsafe impl crate::lib::kcore::OwnerWitness<CurrentThread> for arch::InterruptsOff {}

/// Boot-time lifecycle callbacks registered by higher subsystems so `kcore`
/// never imports `power`, `io`, `security`, `syscall`, `executive`, or
/// `process` directly.
pub(crate) struct ThreadHooks {
    /// Assign a default security descriptor to a freshly allocated `Thread`.
    pub on_create_sd: unsafe fn(*mut u8, bool) -> bool,
    /// Drain shadow-table pins on thread exit (`PASSIVE_LEVEL`).
    pub on_exit_shadow: fn(),
    /// Release power state on thread exit (`PASSIVE_LEVEL`).
    pub on_exit_power: fn(),
    /// Cancel any IRPs queued to the exiting thread (`PASSIVE_LEVEL`).
    pub on_exit_io: unsafe fn(*mut Thread),
    /// Drop impersonation token reference when a `Thread` body is deleted.
    pub on_delete_security: unsafe extern "C" fn(*mut core::ffi::c_void),
    /// Clear per-thread silo properties when a `Thread` body is deleted.
    pub on_delete_silo: fn(usize),
    /// Return an opaque pointer to the permanent System `EPROCESS`.
    pub system_process: fn() -> *mut core::ffi::c_void,
    /// Default `CrossThreadFlags` priorities from the System `EPROCESS`.
    pub system_thread_priorities: fn() -> u32,
    /// Allocate the next unique thread ID (`Cid.UniqueThread`).
    pub new_thread_id: fn() -> u64,
    /// Active session ID of the calling thread (`0` if none).
    pub current_session_id: fn() -> u32,
    /// Publish `(tid, pid, thread)` into `PspCidTable`.
    pub on_publish_cid: fn(u64, u64, &object::object::ObRef<Thread>),
    /// Remove `tid` from `PspCidTable`.
    pub on_remove_cid: fn(u64),
    /// Read `Process::base_priority()` through an opaque `EPROCESS` pointer.
    pub process_base_priority: unsafe fn(*mut core::ffi::c_void) -> u8,
    /// Account CPU cycles to an opaque `EPROCESS` pointer.
    pub process_add_cpu_cycles: unsafe fn(*mut core::ffi::c_void, u64, bool),
    /// Read `Process::page_table_root()` through an opaque `EPROCESS` pointer.
    pub process_page_table_root: unsafe fn(*mut core::ffi::c_void) -> arch::PageTableRoot,
}

static THREAD_HOOKS: crate::lib::kcore::BootOnce<ThreadHooks> = crate::lib::kcore::BootOnce::new();

/// Register higher-subsystem lifecycle hooks once during single-threaded early
/// boot, before [`init_cpu`].
pub(crate) fn register_hooks(hooks: ThreadHooks) {
    THREAD_HOOKS.init(hooks);
}

/// Owning process ID (`Cid.UniqueProcess`) of the running thread, or `0`
/// before the idle thread is initialized.
#[inline]
pub(crate) fn current_pid() -> u64 {
    CurrentThread::get().map_or(0, |me| me.thread().cid()[0])
}

/// Active session ID of the running thread via [`THREAD_HOOKS`], or `0`
/// before hooks are registered.
#[inline]
pub(crate) fn current_session_id() -> u32 {
    THREAD_HOOKS
        .try_get()
        .map_or(0, |hooks| (hooks.current_session_id)())
}

/// Per-thread lifecycle fields guarded exclusively by this thread's own
/// dispatcher [`super::object::ObjectLock`].
struct ThreadObjectState {
    /// How many times the thread is suspended (`super::suspend`).
    suspend_count: u32,
    /// Recorded thread exit status (`STATUS_PENDING` until termination).
    exit_status: nk_ntabi::status::NTSTATUS,
    /// Owning `WorkerFactory` reference (or `None` when unbound), stored
    /// untyped so `kcore` does not depend on `executive::tp`.
    worker_factory: Option<object::object::ObRef>,
    hide_from_debugger: bool,
    cid_published: bool,
    start_claimed: u8,
    worker_factory_exited: bool,
    uncounted_tracked: bool,
    /// Last priority-inheritance floor applied under this thread's `ObjectLock`,
    /// used to reconcile asynchronous `apply_pi_floor` calls against the
    /// authoritative `Thread::pi_floor` published under `PI_TABLE`.
    pi_applied_floor: u8,
}

impl ThreadObjectState {
    const fn new() -> Self {
        Self {
            suspend_count: 0,
            exit_status: nk_ntabi::status::STATUS_PENDING,
            worker_factory: None,
            hide_from_debugger: false,
            cid_published: false,
            start_claimed: 0,
            worker_factory_exited: false,
            uncounted_tracked: false,
            pi_applied_floor: 0,
        }
    }
}

/// Expanded kernel-stack segments, owned strictly by the running
/// thread (and read once by `after_switch` when burying a terminated thread).
/// Counts (`segments_in_use`, `stranded_count`) live as separate `OwnerCell<u8>`
/// fields on [`Thread`] so the common `segments_in_use == 0` context-switch
/// fast path never takes the lists out of their cell.
///
/// [`push_segment`] makes room for a segment, and for its being left by an
/// unwind, before it takes one: nothing else here allocates.
struct StackSegments {
    segments: Vec<Segment>,
    stranded: Vec<KernelStack>,
}

/// A stack segment in use.
struct Segment {
    stack: KernelStack,
    /// The stack pointer it was switched to from.
    entered_from: u64,
}

impl StackSegments {
    const fn new() -> Self {
        Self {
            segments: Vec::new(),
            stranded: Vec::new(),
        }
    }

    /// The segments in use; [`MAX_SEGMENTS`] fits.
    fn in_use(&self) -> u8 {
        u8::try_from(self.segments.len()).unwrap_or(u8::MAX)
    }

    /// The segments left by unwinds; [`MAX_STRANDED`] fits.
    fn stranded_count(&self) -> u8 {
        u8::try_from(self.stranded.len()).unwrap_or(u8::MAX)
    }
}

/// Witness token guarded by [`Thread::apc`] (`Rank::Apc`), serializing
/// `KTHREAD.ApcState`, `SavedApcState`, `ApcStateIndex`, and `ApcStatePointer`.
pub(crate) struct ApcLock;

/// A thread. The Windows-shaped `ETHREAD` prefix comes first (wrapped in
/// [`ob::object::Opaque`] so `&Thread` never claims immutability over
/// driver-visible prefix bytes), so any `PETHREAD` / `PKTHREAD` pointer
/// drivers hold is directly a `*mut Thread`.
#[repr(C, align(16))]
pub(crate) struct Thread {
    /// `ETHREAD`. Drivers hold its address and Microsoft's may read it,
    /// so it is only ever touched through raw pointers and typed
    /// [`nk_ntabi::Field<layout::ETHREAD, T>`] tokens.
    object: object::object::Opaque<[u8; layout::ETHREAD_SIZE]>,
    /// Owned kernel stack allocation (immutable while the thread can run;
    /// taken once on burial or unstarted discard; idle threads retain theirs).
    stack: core::cell::UnsafeCell<Option<KernelStack>>,
    entry: Option<Entry>,
    argument: usize,
    /// The next thread in a waker's list of threads to make ready (written
    /// exclusively by the thread that claimed `wait` asleep, read/cleared by
    /// `Woken::ready_with_boost` before `make_ready`).
    wake_link: core::cell::UnsafeCell<*mut Thread>,
    /// Expanded kernel-stack segments owned by this thread (`ke::expand`).
    segments_state: crate::lib::kcore::OwnerCell<StackSegments, CurrentThread>,
    /// Backing storage for the thread's 64-byte-aligned XSAVE/FXSAVE area
    /// (`KTHREAD.StateSaveArea` points to the aligned slice inside this array).
    xstate_buf: object::object::Opaque<[u8; arch::XSTATE_BUF_SIZE]>,
    /// Active `KEXCEPTION_FRAME` pointer during a user-mode syscall (x86-64).
    active_ef: crate::lib::kcore::OwnerCell<u64, CurrentThread>,
    /// Active `KeUserModeCallback` kernel frame chain head (lives on this
    /// thread's kernel stack while inside a user-mode callback), or null.
    callback_frame: crate::lib::kcore::OwnerCell<*mut u8, CurrentThread>,
    /// Pending `NtCallbackReturn` status to be executed at the assembly boundary
    /// (`nk_syscall_entry` / `nk_trap_common`) once all inner Rust frames have
    /// returned cleanly (`0` = none, `(1 << 32) | (status as u32)` = pending).
    pending_cb_return: crate::lib::kcore::OwnerCell<u64, CurrentThread>,
    /// Per-thread synchronization event used by `NtWaitForAlertByThreadId` /
    /// `NtAlertThreadByThreadId` (SRW locks, condition variables, `RtlWaitOnAddress`).
    tid_alert_event: object::object::Opaque<KEVENT>,
    /// Tracks active cross-CPU `IofCompleteRequest` invocations targeting this
    /// thread by their completion event address (`UserEvent` /
    /// `OriginalFileObject->Event`).
    irp_completions: crate::lib::kcore::wait::IrpCompletionTracker,
    /// Number of waits on this thread currently waiting for an in-flight
    /// cross-CPU IRP completion to finish queuing `IopCompleteRequest`.
    // ATOMIC(protocol(IRP Completion Wake Serialization)): waiter count Dekker-paired with IrpCompletionTracker::end
    irp_drain_waiters: AtomicU32,
    /// Notification event signaled when a tracked cross-CPU IRP completion
    /// finishes while [`Self::irp_drain_waiters`] is non-zero.
    irp_drain_event: object::object::Opaque<KEVENT>,
    /// What suspending the thread and reaching its user context need.
    stops: super::suspend::Stops,
    /// Active `KQUEUE` currently associated with this thread, or null (`ke::queue`).
    queue: crate::lib::kcore::PeekPtr<nk_ntabi::ke::KQUEUE, super::queue::QueueAttachLock>,
    /// Active external concurrency-limited queue (e.g. `IoCompletion`) associated
    /// with this thread, or null (`ke::queue`).
    ext_queue: crate::lib::kcore::PeekPtr<core::ffi::c_void, super::queue::QueueAttachLock>,
    /// Operations table for [`Self::ext_queue`] when non-null.
    ext_queue_ops: crate::lib::kcore::LockedCell<
        Option<&'static super::queue::ConcurrencyOps>,
        super::queue::QueueAttachLock,
    >,
    /// True while this thread currently holds a live concurrency slot on its
    /// associated `KQUEUE` or external queue (cleared while blocked in a wait,
    /// restored on wakeup; guarded by `QUEUE_ATTACH_LOCK`).
    queue_slot_held: crate::lib::kcore::LockedCell<bool, super::queue::QueueAttachLock>,
    /// UTF-16 thread description set by `NtSetInformationThread(ThreadNameInformation)`.
    thread_name: SpinLock<Option<alloc::sync::Arc<[u16]>>>,
    /// Interrupt-time timestamp when this thread was last enqueued on a ready
    /// queue, used for anti-starvation aging boosts.
    ready_since: crate::lib::kcore::LockedCell<u64, ReadyLock>,
    /// Intrusive next pointer while this thread sits on a processor's
    /// `deferred_ready` list (owned exclusively by the waking CPU with
    /// interrupts masked until detached by `flush_deferred_ready`).
    deferred_next: core::cell::UnsafeCell<*mut Thread>,
    /// Intrusive circular sentinel head of in-flight IRPs owned by this thread
    /// (`IRP.ThreadListEntry`), guarded at `Rank::ThreadIrps`.
    irp_list: SpinLock<object::object::Opaque<nk_ntabi::ke::LIST_ENTRY>>,
    /// Intrusive per-thread stack head of active `io::file::parse::OpenPacket`
    /// frames on this thread's kernel stack (zero-lock, zero-allocation).
    open_packet_head: crate::lib::kcore::OwnerCell<*const u8, CurrentThread>,
    /// Intrusive per-thread stack of raw `Arc<ShadowTable>` pins held by
    /// in-flight Win32k shadow syscalls on this thread (nodes live on the
    /// thread's kernel stack; accessed strictly by the running thread itself
    /// and drained in `exit()`).
    shadow_pin_head: core::cell::UnsafeCell<*mut ShadowPinNode>,
    /// Per-thread lifecycle fields (`suspend_count`, `exit_status`,
    /// `worker_factory`, lifecycle flags) accessed solely via
    /// [`Self::with_object_state`] under this thread's own dispatcher
    /// [`super::object::ObjectLock`].
    object_state: core::cell::UnsafeCell<ThreadObjectState>,
    /// Per-thread stack of ranked passive `PushLock`s currently held by this
    /// thread (unconditionally checked in all builds; touched strictly by the
    /// running thread).
    held_passive_ranks: core::cell::UnsafeCell<crate::lib::kcore::PassiveHeld>,
    /// Guards the thread's APC queues (`ke::apc`).
    apc: SpinLock<ApcLock>,
    /// Unified 64-bit atomic thread state word: run state, wait phase,
    /// `SWAP_BUSY`, pending cross-CPU reason bits (`TERMINATING`,
    /// `QUANTUM_RESET`, `COMPLETION_ARRIVING`, `SUSPEND_PENDING`,
    /// `KERNEL_APC_PENDING`, `USER_APC_PENDING`), active cross-CPU IRP
    /// completion count, and 32-bit wait completion status.
    state_word: ThreadState,
    /// The processor whose ready queue the thread is on, plus one; zero
    /// while it is on none. Written under that queue's lock.
    // ATOMIC(protocol(Lock-Free Context Switch)): ready-queue CPU+1 Dekker pair with thread priority
    queued_on: AtomicU32,
    /// Per-thread display/system execution state (`NtSetThreadExecutionState`),
    /// initialized to `ES_CONTINUOUS` (`0x8000_0000`), accessed exclusively by
    /// the running thread itself.
    execution_state: crate::lib::kcore::OwnerCell<u32, CurrentThread>,
    /// Lock-free sequence counter bracketing `KTHREAD.Affinity.{Group, Mask}`
    /// updates under `ObjectLock` so readers at any IRQL observe tear-free pairs.
    affinity_seq: crate::lib::kcore::topology::AffinitySeq,
    /// Per-thread LIFO stack of `APC_LEVEL` `ke::irql::Raised` guards (such as
    /// `FastMutexGuard`), which remain thread-affine across CPU migration.
    apc_irql_stack: core::cell::UnsafeCell<crate::lib::kcore::IrqlStack<16>>,
    /// Number of live thread-affine NK Rust RAII guards currently held on this
    /// thread's stack.
    live_guards: crate::lib::kcore::OwnerCell<u16, CurrentThread>,
    /// Baseline of `live_guards` covered by the innermost enclosing SEH
    /// `Guard::Base` / `Guard::Undo` / `drop_on_unwind` frame.
    unwind_covered: crate::lib::kcore::OwnerCell<u16, CurrentThread>,
    /// Nesting depth of active external-driver `seh::call` / `__C_specific_handler`
    /// frames on this thread; gates `smap_exit` IRQL-lower restoration so NK
    /// internal callers never have SMAP/PAN disarmed.
    driver_call_depth: crate::lib::kcore::OwnerCell<u16, CurrentThread>,
    /// A processor's idle thread: never queued.
    idle: bool,
    /// Counted in [`count`]: every thread but the idle threads and the
    /// executive's worker threads.
    counted: bool,
    /// Clock ticks left before threads of this priority get a turn.
    /// Accessed exclusively on the thread's owner CPU with interrupts masked.
    /// Remaining quantum in 100 ns units (`QUANTUM_100NS` = 31.25 ms),
    /// decremented by elapsed interrupt time so variable clock tick rates
    /// (0.5 ms..=15.625 ms or sub-tick timers) never shrink a thread's slice.
    quantum: crate::lib::kcore::OwnerCell<u64, CurrentThread>,
    /// The priority it is queued at. Guarded by that processor's ready-queue lock.
    queued_at: crate::lib::kcore::LockedCell<u8, ReadyLock>,
    /// Active expanded kernel-stack segment count (`segments_state.segments[..n]`).
    segments_in_use: crate::lib::kcore::OwnerCell<u8, CurrentThread>,
    /// Stranded expanded kernel-stack segment count (`segments_state.stranded[..n]`).
    stranded_count: crate::lib::kcore::OwnerCell<u8, CurrentThread>,
    /// Set by `NtContinue`/`NtRaiseException` so `syscall_dispatch` returns
    /// via full `iretq` without overwriting `tf.Rax`.
    force_iret: crate::lib::kcore::OwnerCell<bool, CurrentThread>,
    /// Per-thread sanitized user-mode hardware debug registers (`Dr0..Dr3`,
    /// `Dr6`, `Dr7` on x86-64; zero-sized on arm64).
    debug_regs: crate::lib::kcore::OwnerCell<arch::DebugRegs, CurrentThread>,
    /// Intrusive per-thread LIFO head of active `KeSaveExtendedProcessorState`
    /// `XSTATE_SAVE` records (linked via `XSTATE_SAVE.Prev`), or null.
    xstate_save_head:
        crate::lib::kcore::OwnerCell<*mut nk_ntabi::seh::x64::XSTATE_SAVE, CurrentThread>,
    /// Accumulated kernel-mode CPU counter cycles executed by this thread.
    // ATOMIC(stat): accumulated kernel CPU cycles executed by this thread
    kernel_cycles: AtomicU64,
    /// Accumulated user-mode CPU counter cycles executed by this thread.
    // ATOMIC(stat): accumulated user CPU cycles executed by this thread
    user_cycles: AtomicU64,
    /// Authoritative dynamic priority floor currently donated to this thread
    /// via transitive priority inheritance (`0` = none active), published under
    /// [`PI_TABLE`] and reconciled against `ThreadObjectState::pi_applied_floor`
    /// under `ObjectLock`.
    // ATOMIC(protocol(Lock-Free Publication and Claims)): authoritative PI donated floor published under PI_TABLE
    pi_floor: AtomicU8,
    /// Intrusive priority-inheritance graph links guarded exclusively by [`PI_TABLE`].
    pi: core::cell::UnsafeCell<PiNode>,
}

// SAFETY: `Thread` is an OB-managed kernel object allocated in place at 16-byte
// alignment. Every field is either `Opaque<T>` (`Send + Sync`), immutable after
// creation (`entry`, `argument`, `idle`, `counted`), a lock/atomic/
// `LockedCell`/`PeekPtr` (`state_word`, `queue`, `thread_name`, `ready_since`,
// `apc`, `irp_list`, `queued_on`, `object_state`, `queued_at`, `affinity_seq`),
// owned exclusively by the `WaitClaim` waker (`wake_link`), immutable while
// runnable and taken once at burial or discard (`stack`), or accessed strictly
// by the running thread itself (and read once by `after_switch` after
// `RunState::Terminated` and `!is_swap_busy()`: `segments_state`, `active_ef`,
// `callback_frame`, `pending_cb_return`, `held_passive_ranks`, `live_guards`,
// `unwind_covered`, `open_packet_head`, `shadow_pin_head`, `execution_state`,
// `quantum`, `force_iret`, `apc_irql_stack`).
unsafe impl Send for Thread {}
// SAFETY: per-field justification above; `&Thread` exposes only synchronized or
// current-thread-verified operations.
unsafe impl Sync for Thread {}

// SAFETY: `THREAD_TYPE` is registered through `Kind<Thread>` and constructed
// exclusively via `object::create_in_place` at 16-byte alignment with `ETHREAD`
// at offset 0.
unsafe impl object::object::TypedBody for Thread {
    const TYPE: &'static object::object::ObjectType = &object::object::THREAD_TYPE;
}

// SAFETY: every `THREAD_TYPE` object is initialized in place before OB header
// publication; all driver-visible prefix bytes and intrusive C structs live
// inside `Opaque<T>`, and every Rust field satisfies the `Send + Sync`
// synchronization invariants documented above.
unsafe impl object::object::SafeBody for Thread {}

const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Thread>();
};

crate::define_right!(Thread =>
    pub(crate) struct ThreadTerminate = 0x0001;
    pub(crate) struct ThreadSuspendResume = 0x0002;
    /// `THREAD_SUSPEND_RESUME` or `THREAD_RESUME`: either lets a caller resume.
    pub(crate) struct ThreadResumeAny = 0x0002 | 0x1000;
    pub(crate) struct ThreadGetContext = 0x0008;
    pub(crate) struct ThreadAlert = 0x0004;
    pub(crate) struct ThreadSetContext = 0x0010;
    pub(crate) struct ThreadSetInformation = 0x0020;
    pub(crate) struct ThreadSetThreadToken = 0x0080;
    pub(crate) struct ThreadImpersonate = 0x0100;
    pub(crate) struct ThreadDirectImpersonation = 0x0200;
    pub(crate) struct ThreadSetLimitedInformation = 0x0400;
    pub(crate) struct ThreadQueryAny = 0x0040 | 0x0800;
);

impl Thread {
    /// Base pointer to the Windows `ETHREAD` / `KTHREAD` prefix at offset 0.
    #[inline(always)]
    fn ethread_base(&self) -> *mut u8 {
        self.object.as_ptr().cast()
    }

    /// Wall-clock creation time (100 ns FILETIME since 1601 UTC).
    #[inline]
    pub(crate) fn create_time(&self) -> i64 {
        // SAFETY: written once, before the thread was published.
        unsafe { self.field_ptr(layout::field::CREATE_TIME).read() }
    }

    /// Accumulated CPU counter cycles for this thread, including the live
    /// slice since the last tick/switch if `self` is currently running here.
    pub(crate) fn cycle_time_now(&self, now: u64) -> u64 {
        let mut total = self
            .kernel_cycles
            .load(Ordering::Relaxed)
            .saturating_add(self.user_cycles.load(Ordering::Relaxed));
        if !self.idle && core::ptr::eq(self, current()) {
            let irq = arch::InterruptsOff::new();
            let prev = arch::percpu()
                .dispatcher()
                .local
                .last_switch_counter
                .get(&irq);
            if prev != 0 {
                total = total.saturating_add(now.saturating_sub(prev));
            }
        }
        total
    }

    /// Accumulated kernel-mode execution time (100 ns units).
    pub(crate) fn kernel_time(&self) -> i64 {
        let mut cyc = self.kernel_cycles.load(Ordering::Relaxed);
        if !self.idle && core::ptr::eq(self, current()) {
            let irq = arch::InterruptsOff::new();
            let prev = arch::percpu()
                .dispatcher()
                .local
                .last_switch_counter
                .get(&irq);
            if prev != 0 {
                cyc = cyc.saturating_add(arch::counter().saturating_sub(prev));
            }
        }
        cycles_to_100ns(cyc)
    }

    /// Accumulated user-mode execution time (100 ns units).
    pub(crate) fn user_time(&self) -> i64 {
        cycles_to_100ns(self.user_cycles.load(Ordering::Relaxed))
    }

    /// Project a typed [`nk_ntabi::Field<layout::ETHREAD, T>`] token onto this
    /// thread's `ETHREAD` prefix.
    #[inline(always)]
    pub(crate) fn field_ptr<T>(&self, f: nk_ntabi::Field<layout::ETHREAD, T>) -> *mut T {
        f.ptr_mut(self.ethread_base())
    }

    /// Borrow an aligned `AtomicI16` field inside this thread's `ETHREAD` prefix.
    #[inline(always)]
    pub(crate) fn atomic_i16(
        &self,
        f: nk_ntabi::Field<layout::ETHREAD, core::sync::atomic::AtomicI16>,
    ) -> &core::sync::atomic::AtomicI16 {
        // SAFETY: `f` is naturally aligned inside the 16-byte-aligned `Opaque`
        // `ETHREAD` prefix and accessed atomically at every site.
        unsafe { &*self.field_ptr(f) }
    }

    /// Borrow an aligned `AtomicU8` field inside this thread's `ETHREAD` prefix.
    #[inline(always)]
    pub(crate) fn atomic_u8(&self, f: nk_ntabi::Field<layout::ETHREAD, AtomicU8>) -> &AtomicU8 {
        // SAFETY: `f` is naturally aligned inside the 16-byte-aligned `Opaque`
        // `ETHREAD` prefix and accessed atomically at every site.
        unsafe { &*self.field_ptr(f) }
    }

    /// Borrow an aligned `AtomicU16` field inside this thread's `ETHREAD` prefix.
    #[inline(always)]
    pub(crate) fn atomic_u16(&self, f: nk_ntabi::Field<layout::ETHREAD, AtomicU16>) -> &AtomicU16 {
        // SAFETY: `f` is naturally aligned inside the 16-byte-aligned `Opaque`
        // `ETHREAD` prefix and accessed atomically at every site.
        unsafe { &*self.field_ptr(f) }
    }

    /// Borrow an aligned `AtomicU32` field inside this thread's `ETHREAD` prefix.
    #[inline(always)]
    pub(crate) fn atomic_u32(&self, f: nk_ntabi::Field<layout::ETHREAD, AtomicU32>) -> &AtomicU32 {
        // SAFETY: `f` is naturally aligned inside the 16-byte-aligned `Opaque`
        // `ETHREAD` prefix and accessed atomically at every site.
        unsafe { &*self.field_ptr(f) }
    }

    /// Borrow an aligned `AtomicPtr<c_void>` field inside this thread's `ETHREAD` prefix.
    #[inline(always)]
    pub(crate) fn atomic_ptr(
        &self,
        f: nk_ntabi::Field<layout::ETHREAD, AtomicPtr<core::ffi::c_void>>,
    ) -> &AtomicPtr<core::ffi::c_void> {
        // SAFETY: `f` is naturally aligned inside the 16-byte-aligned `Opaque`
        // `ETHREAD` prefix and accessed atomically at every site.
        unsafe { &*self.field_ptr(f) }
    }

    /// Borrow an aligned `AtomicU64` field inside this thread's `ETHREAD` prefix.
    #[inline(always)]
    pub(crate) fn atomic_u64(&self, f: nk_ntabi::Field<layout::ETHREAD, AtomicU64>) -> &AtomicU64 {
        // SAFETY: `f` is naturally aligned inside the 16-byte-aligned `Opaque`
        // `ETHREAD` prefix and accessed atomically at every site.
        unsafe { &*self.field_ptr(f) }
    }

    /// Read `(UniqueProcess, UniqueThread)` from `ETHREAD.Cid`.
    #[inline]
    pub(crate) fn cid(&self) -> [u64; 2] {
        // SAFETY: `CID` is initialized before publication and immutable thereafter.
        let cid = unsafe { self.field_ptr(layout::field::CID).read() };
        [cid.UniqueProcess.as_u64(), cid.UniqueThread.as_u64()]
    }

    /// Read this thread's run state (`KTHREAD.State` encoding) atomically.
    #[inline]
    pub(crate) fn state(&self) -> u8 {
        self.state_word.run_state().as_u8()
    }

    /// Snapshot `(kernel_sp, stack_limit, stack_base, wait_obj)` for diagnostic
    /// tracing (`trace=lock`). Meaningfully points into the saved context frame
    /// only while the thread is inactive (`WAITING` or `READY`).
    pub(crate) fn wait_snapshot(&self) -> (u64, u64, u64, usize) {
        // SAFETY: `self` is a live 16-byte-aligned `Thread`; `KERNEL_STACK` is an
        // 8-byte-aligned `u64` inside the `ETHREAD` prefix.
        let sp = unsafe {
            core::sync::atomic::AtomicU64::from_ptr(self.field_ptr(layout::field::KERNEL_STACK))
        }
        .load(Ordering::Relaxed);
        // SAFETY: `self` is a live 16-byte-aligned `Thread`; `STACK_LIMIT` is an
        // 8-byte-aligned `u64` inside the `ETHREAD` prefix.
        let limit = unsafe {
            core::sync::atomic::AtomicU64::from_ptr(self.field_ptr(layout::field::STACK_LIMIT))
        }
        .load(Ordering::Relaxed);
        // SAFETY: `self` is a live 16-byte-aligned `Thread`; `STACK_BASE` is an
        // 8-byte-aligned `u64` inside the `ETHREAD` prefix.
        let base = unsafe {
            core::sync::atomic::AtomicU64::from_ptr(self.field_ptr(layout::field::STACK_BASE))
        }
        .load(Ordering::Relaxed);
        let obj_ptr = self
            .wait_block(0)
            .cast::<u8>()
            .wrapping_add(core::mem::offset_of!(KWAIT_BLOCK, Object))
            .cast::<usize>();
        // SAFETY: `self` is a live 16-byte-aligned `Thread`; `WAIT_BLOCK[0].Object`
        // is an 8-byte-aligned pointer slot inside the `ETHREAD` prefix.
        let obj =
            unsafe { core::sync::atomic::AtomicUsize::from_ptr(obj_ptr) }.load(Ordering::Relaxed);
        (sp, limit, base, obj)
    }

    /// Read `KTHREAD.Priority` atomically.
    #[inline]
    pub(crate) fn priority(&self) -> u8 {
        self.atomic_u8(layout::field::PRIORITY)
            .load(Ordering::Acquire)
    }

    /// Read `KTHREAD.BasePriority` atomically.
    #[inline]
    pub(crate) fn base_priority(&self) -> u8 {
        self.atomic_u8(layout::field::BASE_PRIORITY)
            .load(Ordering::Relaxed)
    }

    /// Borrow `KTHREAD.MiscFlags`.
    #[inline]
    pub(crate) fn misc_flags(&self) -> &AtomicU32 {
        self.atomic_u32(layout::field::MISC_FLAGS)
    }

    /// Borrow `ETHREAD.CrossThreadFlags`.
    #[inline]
    pub(crate) fn cross_thread_flags(&self) -> &AtomicU32 {
        self.atomic_u32(layout::field::CROSS_THREAD_FLAGS)
    }

    /// Read this thread's I/O priority (`CrossThreadFlags.ThreadIoPriority`, `0..=4`).
    #[inline]
    pub(crate) fn io_priority(&self) -> u32 {
        (self.cross_thread_flags().load(Ordering::Acquire) >> layout::THREAD_IO_PRIORITY_SHIFT) & 7
    }

    /// Update this thread's I/O priority (`CrossThreadFlags.ThreadIoPriority`, `0..=4`).
    #[inline]
    pub(crate) fn set_io_priority(&self, priority: u32) {
        let mask = !(7u32 << layout::THREAD_IO_PRIORITY_SHIFT);
        let bits = (priority & 7) << layout::THREAD_IO_PRIORITY_SHIFT;
        self.cross_thread_flags()
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                Some((cur & mask) | bits)
            })
            .ok();
    }

    /// Read this thread's page priority (`CrossThreadFlags.ThreadPagePriority`, `0..=5`).
    #[inline]
    pub(crate) fn page_priority(&self) -> u32 {
        (self.cross_thread_flags().load(Ordering::Acquire) >> layout::THREAD_PAGE_PRIORITY_SHIFT)
            & 7
    }

    /// Update this thread's page priority (`CrossThreadFlags.ThreadPagePriority`, `0..=5`).
    #[inline]
    pub(crate) fn set_page_priority(&self, priority: u32) {
        let mask = !(7u32 << layout::THREAD_PAGE_PRIORITY_SHIFT);
        let bits = (priority & 7) << layout::THREAD_PAGE_PRIORITY_SHIFT;
        self.cross_thread_flags()
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                Some((cur & mask) | bits)
            })
            .ok();
    }

    /// Whether this thread is currently attached to a foreign process's address
    /// space (`KTHREAD.ApcStateIndex != 0`).
    #[inline]
    pub(crate) fn is_attached(&self) -> bool {
        self.atomic_u8(layout::field::APC_STATE_INDEX)
            .load(Ordering::Relaxed)
            != 0
    }

    /// Whether this thread has a pending termination request.
    #[inline]
    pub(crate) fn is_terminating(&self) -> bool {
        self.state_word.has_reason(thread_reason::TERMINATING)
    }

    /// Record this thread's exit status (if still `STATUS_PENDING`).
    #[inline]
    pub(crate) fn set_exit_status(&self, status: nk_ntabi::status::NTSTATUS) {
        self.record_exit_status(status);
    }

    /// Read this thread's recorded exit status (`STATUS_PENDING` if still running).
    #[inline]
    pub(crate) fn exit_status(&self) -> nk_ntabi::status::NTSTATUS {
        self.read_exit_status()
    }

    /// Set `ThreadHideFromDebugger` on this thread.
    #[inline]
    pub(crate) fn set_hide_from_debugger(&self, hide: bool) {
        self.set_hidden(hide);
    }

    /// Read `ThreadHideFromDebugger` on this thread.
    #[inline]
    pub(crate) fn hide_from_debugger(&self) -> bool {
        self.is_hidden()
    }

    /// Read `KTHREAD.Affinity` (`Mask` and `Group`) atomically.
    #[inline]
    pub(crate) fn affinity(&self) -> GroupAffinity {
        self.affinity_seq.read(|| {
            let group = self
                .atomic_u16(layout::field::AFFINITY_GROUP)
                .load(Ordering::Acquire);
            let mask = self
                .atomic_u64(layout::field::AFFINITY)
                .load(Ordering::Acquire);
            GroupAffinity::new(group, mask)
        })
    }

    /// Write `KTHREAD.Affinity` (`Group` and `Mask`) under the tear-free
    /// sequence counter. Callers must hold this thread's `ObjectLock` (or hold
    /// exclusive ownership prior to publication).
    #[inline]
    fn set_affinity_fields(&self, ga: GroupAffinity) {
        self.affinity_seq.write(|| {
            self.atomic_u16(layout::field::AFFINITY_GROUP)
                .store(ga.group, Ordering::Release);
            self.atomic_u64(layout::field::AFFINITY)
                .store(ga.mask, Ordering::Release);
        });
    }

    /// Read `KTHREAD.UserAffinity` (`Mask` and `Group`) atomically.
    #[inline]
    pub(crate) fn user_affinity(&self) -> GroupAffinity {
        let mask = self
            .atomic_u64(layout::field::USER_AFFINITY)
            .load(Ordering::Acquire);
        let group = self
            .atomic_u16(layout::field::USER_AFFINITY_GROUP)
            .load(Ordering::Acquire);
        GroupAffinity::new(group, mask)
    }

    /// Write `KTHREAD.UserAffinity` (`Group` and `Mask`).
    #[inline]
    fn set_user_affinity_fields(&self, ga: GroupAffinity) {
        self.atomic_u16(layout::field::USER_AFFINITY_GROUP)
            .store(ga.group, Ordering::Release);
        self.atomic_u64(layout::field::USER_AFFINITY)
            .store(ga.mask, Ordering::Release);
    }

    /// Store `KTHREAD.UserIdealProcessor` as a Windows `PROCESSOR_NUMBER`
    /// (`Group: u16` in low 16 bits, `Number: u8` in byte 2, `Reserved: u8 = 0`).
    #[inline]
    fn set_user_ideal_processor_number(&self, group: u16, number: u8) {
        let encoded = u32::from(group) | (u32::from(number) << 16);
        self.atomic_u32(layout::field::USER_IDEAL_PROCESSOR)
            .store(encoded, Ordering::Release);
    }

    /// Decode `KTHREAD.UserIdealProcessor` into a flat system processor index.
    #[inline]
    fn user_ideal_processor_index(&self) -> u32 {
        let encoded = self
            .atomic_u32(layout::field::USER_IDEAL_PROCESSOR)
            .load(Ordering::Acquire);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "PROCESSOR_NUMBER.Group is low 16 bits and Number is byte 2"
        )]
        let (group, num) = (encoded as u16, (encoded >> 16) as u8);
        let idx = super::smp::topology().index_from_number(group, num, 0);
        if idx != crate::lib::kcore::topology::INVALID_INDEX {
            idx
        } else {
            0
        }
    }

    /// Update this thread's user/active `GROUP_AFFINITY` (`ThreadGroupInformation`),
    /// migrating immediately if this is the running thread and its current CPU is
    /// no longer allowed.
    pub(crate) fn set_group_affinity(
        &self,
        given: GROUP_AFFINITY,
    ) -> Result<(), nk_ntabi::status::NTSTATUS> {
        let topo = super::smp::topology();
        let online = super::smp::online_set();
        let Some(clamped) = sched::system_group_affinity(
            GroupAffinity::from_abi(given),
            given.Reserved,
            &topo,
            &online,
        ) else {
            return Err(nk_ntabi::status::STATUS_INVALID_PARAMETER);
        };
        let allowed = topo.expand_group_affinity(clamped);
        let is_self = core::ptr::eq(self, current());
        let old = is_self.then(|| hold_processor("NtSetInformationThread(ThreadGroupInformation)"));
        let updated_active = self.with_object_state(|_| {
            let new_ideal = u32::try_from(sched::ideal_within_set(
                &allowed,
                self.ideal_processor() as usize,
            ))
            .unwrap_or(0);
            let (ideal_g, ideal_n) = topo
                .number_from_index(new_ideal)
                .unwrap_or((clamped.group, 0));
            self.set_user_affinity_fields(clamped);
            self.set_user_ideal_processor_number(ideal_g, ideal_n);
            let sys_active = self.misc_flags().load(Ordering::Acquire)
                & layout::MISC_FLAG_SYSTEM_AFFINITY_ACTIVE
                != 0;
            if !sys_active {
                self.set_affinity_fields(clamped);
                let _ = self.set_ideal_processor(new_ideal);
                true
            } else {
                false
            }
        });
        if let Some(old) = old {
            finish_affinity_change(updated_active.then(|| self.affinity()), old);
        }
        Ok(())
    }

    /// Swap `KTHREAD.IdealProcessor` and return the previous value.
    #[inline]
    pub(crate) fn set_ideal_processor(&self, cpu: u32) -> u32 {
        self.atomic_u32(layout::field::IDEAL_PROCESSOR)
            .swap(cpu, Ordering::AcqRel)
    }

    /// Read `KTHREAD.IdealProcessor`.
    #[inline]
    pub(crate) fn ideal_processor(&self) -> u32 {
        self.atomic_u32(layout::field::IDEAL_PROCESSOR)
            .load(Ordering::Acquire)
    }

    /// Persist `ThreadNameInformation` on this thread.
    #[inline]
    pub(crate) fn set_name(&self, name: alloc::vec::Vec<u16>) {
        let next = (!name.is_empty()).then(|| alloc::sync::Arc::<[u16]>::from(name));
        let prev = {
            let mut slot = self.thread_name.lock();
            core::mem::replace(&mut *slot, next)
        };
        drop(prev);
    }

    /// Clone `ThreadNameInformation` from this thread.
    #[inline]
    pub(crate) fn name(&self) -> alloc::vec::Vec<u16> {
        let snap = self.thread_name.lock().clone();
        snap.map_or_else(alloc::vec::Vec::new, |s| s.to_vec())
    }

    pub(super) fn stops(&self) -> &super::suspend::Stops {
        &self.stops
    }

    /// Whether this is a thread of the kernel's, not a user process's.
    pub(super) fn is_system_thread(&self) -> bool {
        self.misc_flags().load(Ordering::Relaxed) & layout::MISC_FLAG_SYSTEM_THREAD != 0
    }

    /// Suspend this thread once more. Returns the count before.
    pub(crate) fn suspend(&self) -> Result<u32, nk_ntabi::status::NtError> {
        if self.is_terminating() {
            return Err(nk_ntabi::nt_err!(
                nk_ntabi::status::STATUS_THREAD_IS_TERMINATING
            ));
        }
        let before = self.with_object_state(|st| {
            let before = st.suspend_count;
            if before < super::suspend::MAXIMUM_SUSPEND_COUNT {
                st.suspend_count = before + 1;
                if before == 0 {
                    self.state_word.set_reason(thread_reason::SUSPEND_PENDING);
                }
            }
            before
        });
        if before == super::suspend::MAXIMUM_SUSPEND_COUNT {
            return Err(nk_ntabi::nt_err!(
                nk_ntabi::status::STATUS_SUSPEND_COUNT_EXCEEDED
            ));
        }
        if before == 0 {
            super::suspend::stop(self);
        }
        Ok(before)
    }

    pub(super) fn suspend_count(&self) -> u32 {
        self.with_object_state(|st| st.suspend_count)
    }

    /// Mark a thread not yet begun as suspended once: it stops before it
    /// first enters user mode.
    #[inline]
    pub(crate) fn mark_suspended(&self) {
        self.set_initial_suspended();
    }

    /// Decrement this thread's suspend count, letting it go on if the count
    /// drops from 1 to 0. Returns the previous suspend count.
    pub(crate) fn resume(&self) -> u32 {
        let prev = self.decrement_suspend_count();
        if prev == 1 {
            super::suspend::go(self);
        }
        prev
    }

    /// Request asynchronous termination of this thread with `status`.
    ///
    /// Wakes waiting threads (even non-alertable waits), resumes unstarted
    /// `CREATE_SUSPENDED` threads so they tear down cleanly, and sends an APC
    /// IPI to a running thread on another CPU so it exits at its next boundary
    /// without leaking kernel stack `ObRef`s.
    pub(crate) fn request_terminate(&self, status: nk_ntabi::status::NTSTATUS) {
        self.record_exit_status(status);
        self.state_word.set_reason(thread_reason::TERMINATING);
        // Set `PS_CROSS_THREAD_FLAGS_TERMINATED` (bit 0) so `PsIsThreadTerminating`
        // returns true immediately (e.g. `win32kfull!xxxRealSleepThread`).
        self.cross_thread_flags().fetch_or(1, Ordering::AcqRel);
        // SeqCst: pairs with `wait_objects_as` (`register.begin()` -> `fence(SeqCst)` -> `is_terminating`) Dekker.
        core::sync::atomic::fence(Ordering::SeqCst);
        match self.state_word.run_state() {
            RunState::Terminated => return,
            RunState::Initialized => {
                self.clear_suspend_count();
                if self
                    .state_word
                    .cas_run_state(RunState::Initialized, RunState::Ready)
                {
                    self.atomic_u8(layout::field::STATE)
                        .store(layout::state::READY, Ordering::Release);
                    self.ready_unstarted();
                }
                return;
            }
            _ => {}
        }
        // Wake if sleeping in `wait_objects` (even non-alertable).
        if let Some(claim) = self.state_word.claim(super::wait::STATUS_KERNEL_APC) {
            if claim.is_asleep() {
                // SAFETY: `claim.is_asleep()` gives exclusive ownership to ready `self`.
                unsafe { make_ready(core::ptr::from_ref(self).cast_mut()) };
            }
            return;
        }
        // Re-read state after `claim` failed so a `READY -> RUNNING`
        // transition during termination is never missed.
        if self.state_word.run_state() == RunState::Running {
            let cpu = self.processor();
            if cpu != pcr::current_processor() as usize {
                arch::interrupt_processor(cpu, arch::APC.0);
            }
        }
    }

    /// Publish this thread into `PspCidTable` once its owning process (`CID[0]`),
    /// TEB, and start address are initialized. Idempotent.
    pub(crate) fn publish_cid(this: &object::object::ObRef<Self>) {
        if !this.claim_cid_publish() {
            return;
        }
        let [pid, tid] = this.cid();
        if let Some(hooks) = THREAD_HOOKS.try_get() {
            (hooks.on_publish_cid)(tid, pid, this);
        }
    }

    /// Ready an unstarted thread whose CID has already been published (used by
    /// `resume` and `request_terminate` on `CREATE_SUSPENDED` threads).
    fn ready_unstarted(&self) {
        if !self.claim_start() {
            return;
        }
        // SAFETY: `claim_start()` won the unique `0 -> 1` transition on this
        // unstarted thread, so it is whole and on no ready queue.
        unsafe { make_ready(core::ptr::from_ref(self).cast_mut()) };
    }

    /// Start an unstarted thread from [`create_unstarted`]. Publishes it into
    /// `PspCidTable` (if not already published) and readies it atomically.
    /// Idempotent (subsequent calls or calls after [`Self::discard`] are no-ops).
    pub(crate) fn begin(this: &object::object::ObRef<Self>) {
        if !this.claim_start() {
            return;
        }
        Self::publish_cid(this);
        // SAFETY: `claim_start()` won the unique `0 -> 1` transition on this
        // unstarted thread, so it is whole and on no ready queue.
        unsafe { make_ready(this.as_ptr()) };
    }

    /// Take back an unstarted thread that will never run: frees its stack,
    /// releases its creation self-reference, and removes any CID entry.
    /// Idempotent (no-op if already started or discarded).
    pub(crate) fn discard(&self) {
        let (claimed, was_published) = self.claim_discard();
        if !claimed {
            return;
        }
        self.state_word.set_run_state(RunState::Terminated);
        self.atomic_u8(layout::field::STATE)
            .store(layout::state::TERMINATED, Ordering::Release);
        let tid = was_published.then(|| self.cid()[1]);
        let counted = self.counted;
        if let Some(tid) = tid
            && let Some(hooks) = THREAD_HOOKS.try_get()
        {
            (hooks.on_remove_cid)(tid);
        }
        // SAFETY: `claim_discard()` won the unique `0 -> 2` transition before
        // this thread ever ran, so its stack is unused and exclusively owned here.
        let unused_stack = unsafe { (*self.stack.get()).take() };
        if let Some(stack) = unused_stack {
            // SAFETY: `stack` was never executed on and is exclusively owned here.
            unsafe { memory::stack::free(stack) };
        }
        // SAFETY: `claim_discard()` won the unique transition before this thread
        // ever ran, so its creation self-reference has not yet been dropped.
        drop(unsafe {
            object::object::ObRef::<Thread>::adopt_typed(core::ptr::from_ref(self).cast_mut())
        });
        crate::testhooks::note_thread_stack_freed(counted, true);
    }

    /// Borrow this thread's unified atomic state word (also serving as its wait
    /// register).
    #[inline]
    pub(crate) fn state_word(&self) -> &ThreadState {
        &self.state_word
    }

    /// Borrow this thread's wait register (alias for [`Self::state_word`]).
    #[inline]
    pub(crate) fn wait_register(&self) -> &ThreadState {
        &self.state_word
    }

    /// Borrow the spin lock guarding this thread's APC queues (`Rank::Apc`).
    #[inline]
    pub(crate) fn apc_lock(&self) -> &SpinLock<ApcLock> {
        &self.apc
    }

    /// The processor this thread currently runs on or is queued for.
    #[inline]
    pub(crate) fn processor(&self) -> usize {
        self.atomic_u32(layout::field::NEXT_PROCESSOR)
            .load(Ordering::Acquire) as usize
    }

    /// Pointer to one of this thread's four built-in `KWAIT_BLOCK`s.
    #[inline]
    pub(crate) fn wait_block(&self, index: usize) -> *mut KWAIT_BLOCK {
        self.field_ptr(layout::field::WAIT_BLOCK)
            .cast::<KWAIT_BLOCK>()
            .wrapping_add(index)
    }

    /// Pointer to this thread's built-in `KTIMER` for timed waits.
    #[inline]
    pub(crate) fn timer(&self) -> *mut KTIMER {
        self.field_ptr(layout::field::TIMER)
    }

    /// Give this thread another priority (`0..32`) and return the previous one.
    pub(crate) fn set_priority(&self, new: u8) -> u8 {
        let thread = core::ptr::from_ref(self).cast_mut();
        let _lock = self.lock_object();
        let old = self.priority();
        let base = self.base_priority();
        if let Some(new) = sched::priority_to_set(base, new) {
            self.atomic_u8(layout::field::PRIORITY_DECREMENT)
                .store(0, Ordering::Release);
            // SAFETY: `self` is live and its dispatcher `ObjectLock` is held above.
            unsafe { apply_priority(thread, old, new) };
        }
        old
    }

    /// Apply a temporary dynamic priority boost (`increment > 0`) to this thread.
    pub(crate) fn boost_priority(&self, increment: i8) {
        if increment <= 0 || self.idle {
            return;
        }
        let thread = core::ptr::from_ref(self).cast_mut();
        let _lock = self.lock_object();
        let old = self.priority();
        let base = self.base_priority();
        if let Some((new, dec)) = sched::boost_priority(base, old, increment) {
            self.atomic_u8(layout::field::PRIORITY_DECREMENT)
                .store(dec, Ordering::Release);
            // SAFETY: `self` is live and its dispatcher `ObjectLock` is held above.
            unsafe { apply_priority(thread, old, new) };
        }
    }

    /// Temporarily boost a still-queued dynamic-band thread (`base in 1..=15`)
    /// up to at least `target.min(15)` (anti-starvation balance-set boost).
    fn boost_to_floor_if_queued(&self, target: u8) {
        let floor = target.min(15);
        if floor <= 1 || self.idle {
            return;
        }
        let thread = core::ptr::from_ref(self).cast_mut();
        let _lock = self.lock_object();
        // Verify the thread did not already leave the ready queue between
        // dropping `dispatcher.ready` and acquiring its `ObjectLock`.
        if self.queued_on.load(Ordering::Acquire) == 0 {
            return;
        }
        let old = self.priority();
        let base = self.base_priority();
        if base == 0 || base >= 16 || old >= floor {
            return;
        }
        let dec = floor.saturating_sub(base);
        self.atomic_u8(layout::field::PRIORITY_DECREMENT)
            .store(dec, Ordering::Release);
        // SAFETY: `self` is live and its dispatcher `ObjectLock` is held above.
        unsafe { apply_priority(thread, old, floor) };
    }

    /// Reconcile this thread's effective priority with the authoritative
    /// transitive priority-inheritance floor (`self.pi_floor`, published under
    /// `PI_TABLE`), raising priority when `floor > current` and restoring it
    /// smoothly to `base.max(floor)` when a previously applied floor drops.
    fn apply_pi_floor(&self) {
        if self.idle {
            return;
        }
        let thread = core::ptr::from_ref(self).cast_mut();
        self.with_object_state(|st| {
            let floor = self.pi_floor.load(Ordering::Acquire).min(15);
            let old = self.priority();
            let base = self.base_priority();
            let prev_floor = st.pi_applied_floor;
            st.pi_applied_floor = if base == 0 || base >= 16 { 0 } else { floor };
            if base == 0 || base >= 16 {
                return;
            }
            if floor > old {
                let dec = floor.saturating_sub(base);
                self.atomic_u8(layout::field::PRIORITY_DECREMENT)
                    .store(dec, Ordering::Release);
                // SAFETY: `self` is live and `with_object_state` holds its `ObjectLock`.
                unsafe { apply_priority(thread, old, floor) };
            } else if floor < prev_floor && old > base {
                let restored = base.max(floor);
                if restored < old {
                    let dec = restored.saturating_sub(base);
                    self.atomic_u8(layout::field::PRIORITY_DECREMENT)
                        .store(dec, Ordering::Release);
                    // SAFETY: `self` is live and `with_object_state` holds its `ObjectLock`.
                    unsafe { apply_priority(thread, old, restored) };
                }
            }
        });
    }

    /// Store `(new_base, new_sat)` and reset dynamic decrement while `self`'s
    /// dispatcher `ObjectLock` is held, applying `apply = Some((old, new))` if
    /// the thread's priority changed.
    fn store_base_priority_locked(
        &self,
        _lock: &super::object::ObjectLock,
        new_base: u8,
        new_sat: i8,
        apply: Option<(u8, u8)>,
    ) {
        let thread = core::ptr::from_ref(self).cast_mut();
        self.atomic_u8(layout::field::BASE_PRIORITY)
            .store(new_base, Ordering::Relaxed);
        // SAFETY: `ObjectLock` serializes `SATURATION` writes.
        unsafe {
            self.field_ptr(layout::field::SATURATION).write(new_sat);
        }
        self.atomic_u8(layout::field::PRIORITY_DECREMENT)
            .store(0, Ordering::Release);
        if let Some((old_prio, new_prio)) = apply {
            // SAFETY: `self` is live and its dispatcher `ObjectLock` is held by `_lock`.
            unsafe { apply_priority(thread, old_prio, new_prio) };
        }
    }

    /// Set this thread's base priority `increment` away from its process's,
    /// returning the previous increment.
    pub(crate) fn set_base_priority(&self, increment: i32) -> i32 {
        let lock = self.lock_object();
        let process = self
            .atomic_ptr(layout::field::PROCESS)
            .load(Ordering::Acquire);
        let old = self.priority();
        let proc_base = if !process.is_null()
            && let Some(hooks) = THREAD_HOOKS.try_get()
        {
            // SAFETY: a live thread's owning `Process` outlives it.
            unsafe { (hooks.process_base_priority)(process) }
        } else {
            NORMAL_PRIORITY
        };
        // SAFETY: `ObjectLock` serializes `SATURATION` reads and writes.
        let sat = unsafe { self.field_ptr(layout::field::SATURATION).read() };
        let change = crate::lib::process::info::set_base_priority(
            proc_base,
            self.base_priority(),
            old,
            sat,
            increment,
        );
        let mut apply = None;
        if change.priority != old {
            apply = Some((old, change.priority));
        }
        self.store_base_priority_locked(&lock, change.base, change.saturation, apply);
        change.was
    }

    /// Set this thread's actual base priority (`1..=31`, `ThreadActualBasePriority`),
    /// resetting saturation and dynamic decrement, and returning the previous base.
    pub(crate) fn set_actual_base_priority(&self, new_base: u8) -> u8 {
        let lock = self.lock_object();
        let old_base = self.base_priority();
        let old_prio = self.priority();
        let clamped = new_base.clamp(1, 31);
        let apply = (clamped != old_prio).then_some((old_prio, clamped));
        self.store_base_priority_locked(&lock, clamped, 0, apply);
        old_base
    }

    /// Run `f` with this thread's intrusive IRP list sentinel head
    /// (`IRP.ThreadListEntry`) while holding its `Rank::ThreadIrps` spin lock.
    pub(crate) fn with_irp_list<R>(&self, f: impl FnOnce(IrpListHead) -> R) -> R {
        let guard = self.irp_list.lock();
        f(IrpListHead(guard.as_ptr()))
    }

    /// Read `KTHREAD.CombinedApcDisable` (`KernelApcDisable | (SpecialApcDisable << 16)`)
    /// atomically from the two `AtomicI16` counters without mixing plain and
    /// atomic accesses.
    #[inline]
    pub(crate) fn combined_apc_disable(&self) -> u32 {
        let kernel = self
            .atomic_i16(layout::field::KERNEL_APC_DISABLE)
            .load(Ordering::Relaxed)
            .cast_unsigned();
        let special = self
            .atomic_i16(layout::field::SPECIAL_APC_DISABLE)
            .load(Ordering::Relaxed)
            .cast_unsigned();
        u32::from(kernel) | (u32::from(special) << 16)
    }

    /// Borrow this thread's pinned per-thread alert event
    /// (`NtWaitForAlertByThreadId` / `NtAlertThreadByThreadId`).
    #[inline]
    pub(crate) fn tid_alert_event(&self) -> core::pin::Pin<&super::Event> {
        super::wait::event_of(&self.tid_alert_event)
    }

    fn irp_drain_event_ptr(&self) -> *mut KEVENT {
        self.irp_drain_event.as_ptr()
    }

    /// Block at `< DISPATCH_LEVEL` until every active cross-CPU IRP completion
    /// targeting this thread on any event in `objects` has finished unwinding
    /// and queuing its Stage 2 `IopCompleteRequest` special kernel APC.
    ///
    /// Fast path is one acquire load when no completion targets this thread;
    /// unrelated events return without blocking unless the 8-slot tracker
    /// overflowed.
    pub(crate) fn wait_for_irp_completion(&self, objects: &[*mut nk_ntabi::ke::DISPATCHER_HEADER]) {
        if !self.irp_completions.is_active() {
            return;
        }
        let mut addrs = [0usize; crate::lib::kcore::wait::MAXIMUM_WAIT_OBJECTS];
        let count = objects.len().min(addrs.len());
        for (dst, &obj) in addrs.iter_mut().zip(objects.iter().take(count)) {
            *dst = obj.addr();
        }
        let addrs = &addrs[..count];
        if !self.irp_completions.matches_any(addrs) {
            return;
        }
        struct WaiterCountGuard<'a>(&'a AtomicU32);
        impl Drop for WaiterCountGuard<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::Release);
            }
        }
        // SeqCst: pairs with `IrpCompletionGuard::drop`'s `SeqCst` load after `end()`.
        self.irp_drain_waiters.fetch_add(1, Ordering::SeqCst);
        let _waiter_guard = WaiterCountGuard(&self.irp_drain_waiters);
        let drain_ev = self.irp_drain_event_ptr();
        loop {
            // SAFETY: `drain_ev` is this live thread's initialized `irp_drain_event`.
            unsafe { super::wait::clear_event_raw(drain_ev) };
            // SeqCst: pairs with `IrpCompletionTracker::end`'s `SeqCst` fetch_sub
            // and `IrpCompletionGuard::drop`'s `SeqCst` load of `irp_drain_waiters`.
            core::sync::atomic::fence(Ordering::SeqCst);
            if !self.irp_completions.matches_any(addrs) {
                return;
            }
            // SAFETY: `drain_ev` is this live thread's initialized `irp_drain_event`
            // and caller is at `< DISPATCH_LEVEL`.
            unsafe { super::wait::wait_irp_drain(drain_ev) };
        }
    }
}

/// Scoped guard pinning a target [`Thread`] and tracking one cross-CPU
/// `IofCompleteRequest` completion on up to two event addresses (`UserEvent`
/// and `OriginalFileObject->Event`).
///
/// Dropping the guard clears the tracked slots, decrements the active counter,
/// and wakes any wait on `target` blocked in [`Thread::wait_for_irp_completion`].
/// Safe to drop at `<= DISPATCH_LEVEL` and on SEH unwind via
/// [`super::seh::drop_on_unwind`].
pub(crate) struct IrpCompletionGuard {
    target: object::object::ObRef<Thread>,
    tokens: [Option<crate::lib::kcore::wait::IrpCompletionToken>; 2],
}

impl Drop for IrpCompletionGuard {
    fn drop(&mut self) {
        for token in self.tokens.into_iter().flatten() {
            self.target.irp_completions.end(token);
            self.target.state_word.dec_completion_arriving();
        }
        // SeqCst: pairs with `Thread::wait_for_irp_completion`'s `SeqCst` fence
        // after clearing `irp_drain_event`.
        if self.target.irp_drain_waiters.load(Ordering::SeqCst) != 0 {
            // SAFETY: `self.target` is pinned by `ObRef<Thread>` and its
            // `irp_drain_event` is initialized and valid at `<= DISPATCH_LEVEL`.
            unsafe { super::wait::set_event_raw(self.target.irp_drain_event_ptr(), 0) };
        }
    }
}

/// Begin tracking a cross-CPU IRP completion targeting `target` for the
/// specified event address(es) (`Some(0)` registers a wildcard match).
///
/// Returns `None` when `target` is null, equals the current thread, is not a
/// live `Thread` object, or `events` contains no entries.
///
/// # Safety
/// `target` must be null or point to a live (not yet freed) kernel object.
pub(crate) unsafe fn begin_irp_completion(
    target: *mut Thread,
    events: [Option<usize>; 2],
) -> Option<IrpCompletionGuard> {
    if target.is_null() || target == current() || events.iter().all(Option::is_none) {
        return None;
    }
    // SAFETY: caller guarantees `target` points to an unfreed kernel object.
    if !unsafe { object::object::is_object_of_type(target.cast(), &object::object::THREAD_TYPE) } {
        return None;
    }
    // SAFETY: verified above to be a `THREAD_TYPE` object whose storage is still live.
    let target_ref = unsafe { object::object::ObRef::<Thread>::try_new_typed(target) }?;
    let mut tokens = [None; 2];
    for (dst, event) in tokens.iter_mut().zip(events) {
        if let Some(addr) = event {
            target_ref.state_word.inc_completion_arriving();
            *dst = Some(target_ref.irp_completions.begin(addr));
        }
    }
    Some(IrpCompletionGuard {
        target: target_ref,
        tokens,
    })
}

impl Thread {
    /// Take this thread's own dispatcher [`super::object::ObjectLock`].
    #[inline]
    pub(super) fn lock_object(&self) -> super::object::ObjectLock {
        // SAFETY: `self` is a live `Thread` whose `DISPATCHER_HEADER` sits at offset 0.
        unsafe { super::object::ObjectLock::take(self.ethread_base().cast()) }
    }

    /// Lock this thread's own dispatcher [`super::object::ObjectLock`] and run
    /// `f` with exclusive access to [`Self::object_state`].
    #[inline]
    fn with_object_state<R>(&self, f: impl FnOnce(&mut ThreadObjectState) -> R) -> R {
        let _lock = self.lock_object();
        // SAFETY: `self.lock_object()` holds this thread's dispatcher
        // `ObjectLock` exclusively, and `object_state` is only ever accessed
        // through `with_object_state` (and dropped after final OB teardown
        // synchronizes on `lock_object()`).
        let state = unsafe { &mut *self.object_state.get() };
        f(state)
    }

    /// Attach `wf` as this thread's owning worker factory if the thread has
    /// not already exited. Returns `true` on success or `false` if already
    /// bound/exited (dropping `wf` outside `object_state`).
    pub(crate) fn bind_worker_factory(&self, wf: object::object::ObRef) -> bool {
        let mut rejected = None;
        let bound = self.with_object_state(|st| {
            if !st.worker_factory_exited && st.worker_factory.is_none() {
                st.worker_factory = Some(wf);
                true
            } else {
                rejected = Some(wf);
                false
            }
        });
        drop(rejected);
        bound
    }

    /// Mark this thread exited in its worker-factory slot and return the bound
    /// factory reference (if any) so the caller can clean up outside the lock.
    pub(crate) fn take_worker_factory_on_exit(&self) -> Option<object::object::ObRef> {
        self.with_object_state(|st| {
            st.worker_factory_exited = true;
            st.worker_factory.take()
        })
    }

    fn claim_cid_publish(&self) -> bool {
        self.with_object_state(|st| !core::mem::replace(&mut st.cid_published, true))
    }

    fn set_initial_suspended(&self) {
        self.with_object_state(|st| {
            st.suspend_count = 1;
            self.state_word.set_reason(thread_reason::SUSPEND_PENDING);
        });
    }

    pub(super) fn clear_suspend_count(&self) {
        self.with_object_state(|st| {
            st.suspend_count = 0;
            self.state_word.clear_reason(thread_reason::SUSPEND_PENDING);
        });
    }

    fn decrement_suspend_count(&self) -> u32 {
        self.with_object_state(|st| {
            let cur = st.suspend_count;
            if cur > 0 {
                st.suspend_count = cur - 1;
                if cur == 1 {
                    self.state_word.clear_reason(thread_reason::SUSPEND_PENDING);
                }
            }
            cur
        })
    }

    fn record_exit_status(&self, status: nk_ntabi::status::NTSTATUS) {
        self.with_object_state(|st| {
            if st.exit_status == nk_ntabi::status::STATUS_PENDING {
                st.exit_status = status;
            }
        });
    }

    fn read_exit_status(&self) -> nk_ntabi::status::NTSTATUS {
        self.with_object_state(|st| st.exit_status)
    }

    fn set_hidden(&self, hide: bool) {
        self.with_object_state(|st| st.hide_from_debugger = hide);
    }

    fn is_hidden(&self) -> bool {
        self.with_object_state(|st| st.hide_from_debugger)
    }

    fn claim_start(&self) -> bool {
        self.with_object_state(|st| {
            if st.start_claimed == 0 {
                st.start_claimed = 1;
                true
            } else {
                false
            }
        })
    }

    fn claim_discard(&self) -> (bool, bool) {
        self.with_object_state(|st| {
            if st.start_claimed == 0 {
                st.start_claimed = 2;
                let was_published = core::mem::replace(&mut st.cid_published, false);
                (true, was_published)
            } else {
                (false, false)
            }
        })
    }

    fn mark_uncounted_tracked(&self) {
        self.with_object_state(|st| st.uncounted_tracked = true);
    }

    fn take_uncounted_tracked(&self) -> bool {
        self.with_object_state(|st| core::mem::replace(&mut st.uncounted_tracked, false))
    }
}

/// Pinned `(Arc<ShadowTable>, Option<SessionRef>)` raw opaque pointers carried
/// on [`ShadowPinNode`]. Typed ownership lives in `syscall::shadow`.
pub(crate) struct ShadowPin {
    pub raw: *const core::ffi::c_void,
    pub session: *mut core::ffi::c_void,
}

/// Stack-allocated node linking an in-flight Win32k shadow syscall's pinned
/// shadow-table pointers onto the running thread's `shadow_pin_head` chain.
#[repr(C)]
pub(crate) struct ShadowPinNode {
    pub raw: *const core::ffi::c_void,
    pub session: *mut core::ffi::c_void,
    pub prev: *mut ShadowPinNode,
}

const _: () = {
    assert!(core::mem::offset_of!(Thread, object) == 0);
    assert!(core::mem::offset_of!(Thread, xstate_buf).is_multiple_of(16));
    // Keep `OBJECT_BODY + size_of::<Thread>()` strictly below
    // `mm::pool::LARGE_MIN` (`4032` bytes) so thread objects stay in pool
    // arenas rather than consuming per-thread large-block physical frames.
    assert!(core::mem::size_of::<Thread>() + nk_ntabi::ob::OBJECT_BODY < 4032);
};

/// The most segments unwinds can have left with frames still on them:
/// each such segment holds the stack pointer, or the place a segment in
/// use was switched to from.
const MAX_STRANDED: usize = MAX_SEGMENTS + 1;

/// How many `KeUserModeCallback` calls a thread can be in at once. On
/// Windows 10 19045.2006 a program that asks for its monitors from inside
/// the monitor callback, and one that makes a window in each window's
/// `WM_CREATE`, get 31 levels deep and no deeper; `user/nkgui` checks the
/// first.
pub(crate) const MAX_CALLBACK_NESTING: u8 = 31;

/// The most stack segments a thread runs on at once, beyond its own
/// stack: one for each callback, and eight for `kcore::expand`.
pub(crate) const MAX_SEGMENTS: usize = MAX_CALLBACK_NESTING as usize + 8;

/// Full thread quantum in 100 ns units (`QUANTUM_TICKS * TIME_INCREMENT` = 31.25 ms),
/// independent of the active hardware clock interrupt period.
const QUANTUM_100NS: u64 = (QUANTUM_TICKS as u64) * crate::lib::kcore::TIME_INCREMENT;

/// Elapsed interrupt-time interval between anti-starvation aging scans
/// (`20 * TIME_INCREMENT` = 312.5 ms), independent of clock tick frequency.
const AGE_SCAN_INTERVAL_100NS: u64 = 20 * crate::lib::kcore::TIME_INCREMENT;

/// Interrupt-time wait threshold (300 ms in 100 ns units) before a ready
/// dynamic-band thread receives an anti-starvation priority boost to 15.
const STARVE_THRESHOLD_100NS: u64 = 3_000_000;

/// Lock witness tag for a CPU's [`Dispatcher::ready`] (`Rank::Ready`) lock.
struct ReadyLock;

/// Per-CPU ready queues serialized under `Rank::Ready`. Private to this module
/// so external code cannot forge a [`ReadyLock`] witness.
struct ReadyState {
    queues: ReadyQueues,
}

// SAFETY: `ReadyState` is private to `ke::thread`, and every write to
// `Dispatcher::running_state` passes `&mut ready` from the owning CPU's
// `Dispatcher::ready` lock.
unsafe impl crate::lib::kcore::LockRead<ReadyLock> for super::spinlock::Guard<'_, ReadyState> {}
// SAFETY: as above.
unsafe impl crate::lib::kcore::LockWrite<ReadyLock> for super::spinlock::Guard<'_, ReadyState> {}

impl ReadyState {
    const fn new() -> Self {
        Self {
            queues: ReadyQueues::new(),
        }
    }
}

/// Pack `(idling, running_priority)` into a single `u16` so lock-free
/// preemptive placement peeks never observe a torn pair.
#[inline]
const fn pack_running_state(idling: bool, running_priority: u8) -> u16 {
    ((idling as u16) << 8) | (running_priority as u16)
}

/// Unpack `(idling, running_priority)` from [`pack_running_state`].
#[inline]
const fn unpack_running_state(packed: u16) -> (bool, u8) {
    ((packed >> 8) != 0, packed.to_le_bytes()[0])
}

/// Maximum transitive priority-inheritance propagation depth.
const MAX_PI_HOPS: usize = 8;
/// Hash buckets for O(1) live-`Thread` validation under [`PI_TABLE`].
const PI_BUCKETS: usize = 256;

/// Intrusive per-thread priority-inheritance graph node guarded solely by
/// [`PI_TABLE`] (`Rank::PiGraph`). Zero heap allocation.
struct PiNode {
    hash_next: *mut Thread,
    registered: bool,
    wait_lock: usize,
    waiting_on: *mut Thread,
    waiter_next: *mut Thread,
    waiters_head: *mut Thread,
    waiter_prio: u8,
    donated_floor: u8,
}

impl PiNode {
    const fn new() -> Self {
        Self {
            hash_next: core::ptr::null_mut(),
            registered: false,
            wait_lock: 0,
            waiting_on: core::ptr::null_mut(),
            waiter_next: core::ptr::null_mut(),
            waiters_head: core::ptr::null_mut(),
            waiter_prio: 0,
            donated_floor: 0,
        }
    }
}

struct PiTable {
    buckets: [*mut Thread; PI_BUCKETS],
}

// SAFETY: every pointer in `buckets` is a live `Thread` registered in
// `allocate()` and unregistered in `deleted()` under `PI_TABLE`.
unsafe impl Send for PiTable {}

static PI_TABLE: SpinLock<PiTable> = SpinLock::new(
    Rank::PiGraph,
    PiTable {
        buckets: [core::ptr::null_mut(); PI_BUCKETS],
    },
);

#[inline]
fn pi_bucket(addr: usize) -> usize {
    let mixed = ((addr as u64) >> 4).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    ((mixed >> 56) as usize) & (PI_BUCKETS - 1)
}

/// Borrow `thread`'s [`PiNode`] mutably while [`PI_TABLE`] is locked.
///
/// # Safety
/// `thread` is a live `Thread` and [`PI_TABLE`] is exclusively held by the
/// caller, with no aliasing borrow of `thread`'s `PiNode`.
#[inline]
unsafe fn pi_node<'a>(thread: *mut Thread) -> &'a mut PiNode {
    // SAFETY: `thread` is a live `Thread` per caller contract.
    let cell = unsafe { &(*thread).pi };
    // SAFETY: `PI_TABLE` serializes all access to every thread's `PiNode`.
    unsafe { &mut *cell.get() }
}

type PiUpdates = ([Option<object::object::ObRef<Thread>>; MAX_PI_HOPS], usize);

impl PiTable {
    fn contains(&self, addr: usize) -> Option<*mut Thread> {
        if addr == 0 || (addr & 0xF) != 0 {
            return None;
        }
        let mut cur = self.buckets[pi_bucket(addr)];
        while !cur.is_null() {
            if cur.addr() == addr {
                return Some(cur);
            }
            // SAFETY: every thread in `buckets` is live while `PI_TABLE` is locked.
            cur = unsafe { pi_node(cur) }.hash_next;
        }
        None
    }

    /// Insert `thread` into the live-thread PI hash table.
    ///
    /// # Safety
    /// `thread` is a live, pinned `Thread` that remains valid until
    /// [`pi_unregister_thread`] is called on it.
    unsafe fn register(&mut self, thread: *mut Thread) {
        // SAFETY: `thread` is live and `PI_TABLE` is locked.
        let node = unsafe { pi_node(thread) };
        if node.registered {
            return;
        }
        let idx = pi_bucket(thread.addr());
        node.hash_next = self.buckets[idx];
        node.registered = true;
        self.buckets[idx] = thread;
    }

    /// Unlink `waiter` from `owner`'s intrusive waiter list.
    ///
    /// # Safety
    /// Both `waiter` and `owner` are live registered threads and `PI_TABLE` is locked.
    unsafe fn unlink_waiter_from_owner(waiter: *mut Thread, owner: *mut Thread) {
        // SAFETY: `owner` is a live registered thread under `PI_TABLE`.
        let mut cur = unsafe { pi_node(owner) }.waiters_head;
        let mut prev: *mut Thread = core::ptr::null_mut();
        while !cur.is_null() {
            // SAFETY: `cur` is a live waiter linked under `PI_TABLE`.
            let next = unsafe { pi_node(cur) }.waiter_next;
            if cur == waiter {
                if prev.is_null() {
                    // SAFETY: `owner` is live under `PI_TABLE`.
                    unsafe { pi_node(owner) }.waiters_head = next;
                } else {
                    // SAFETY: `prev` is live under `PI_TABLE`.
                    unsafe { pi_node(prev) }.waiter_next = next;
                }
                // SAFETY: `waiter` is live under `PI_TABLE`.
                let w_pi = unsafe { pi_node(waiter) };
                w_pi.waiter_next = core::ptr::null_mut();
                w_pi.waiting_on = core::ptr::null_mut();
                w_pi.wait_lock = 0;
                return;
            }
            prev = cur;
            cur = next;
        }
    }

    /// Compute the maximum priority donated by direct and transitive waiters of `thread`.
    ///
    /// # Safety
    /// `thread` and every waiter linked in `thread.pi.waiters_head` are live under `PI_TABLE`.
    unsafe fn recompute_floor(thread: *mut Thread) -> u8 {
        let mut best = 0u8;
        // SAFETY: `thread` is live under `PI_TABLE`.
        let mut cur = unsafe { pi_node(thread) }.waiters_head;
        while !cur.is_null() {
            // SAFETY: `cur` is a live waiter under `PI_TABLE`.
            let w_pi = unsafe { pi_node(cur) };
            let contrib = w_pi.waiter_prio.max(w_pi.donated_floor);
            if contrib > best {
                best = contrib;
            }
            cur = w_pi.waiter_next;
        }
        best
    }

    /// Recompute `donated_floor` along the ancestor chain starting at `cur`
    /// (up to `MAX_PI_HOPS`, cycle-safe), publish each thread's authoritative
    /// `pi_floor` under `PI_TABLE`, and collect `ObRef<Thread>` handles to
    /// reconcile under `ObjectLock` AFTER dropping `PI_TABLE`.
    ///
    /// # Safety
    /// `cur` (when non-null) and every thread reachable via `waiting_on` are
    /// live registered threads while `PI_TABLE` is locked.
    unsafe fn propagate_up(&self, mut cur: *mut Thread) -> PiUpdates {
        let mut updates: [Option<object::object::ObRef<Thread>>; MAX_PI_HOPS] =
            [const { None }; MAX_PI_HOPS];
        let mut visited = [core::ptr::null_mut::<Thread>(); MAX_PI_HOPS];
        let mut n = 0usize;
        let mut hops = 0usize;
        while !cur.is_null() && hops < MAX_PI_HOPS {
            if visited[..hops].contains(&cur) {
                break;
            }
            visited[hops] = cur;
            hops += 1;
            // SAFETY: `cur` is a live registered thread under `PI_TABLE`.
            let new_floor = unsafe { Self::recompute_floor(cur) };
            // SAFETY: `cur` is a live registered thread under `PI_TABLE`.
            let node = unsafe { pi_node(cur) };
            if new_floor == node.donated_floor {
                break;
            }
            node.donated_floor = new_floor;
            let next = node.waiting_on;
            // SAFETY: `cur` is a live registered thread under `PI_TABLE`.
            unsafe { (*cur).pi_floor.store(new_floor, Ordering::Release) };
            // SAFETY: `cur` is live in `PI_TABLE` and cannot be freed while locked.
            if let Some(tref) = unsafe { object::object::ObRef::<Thread>::try_new_typed(cur) } {
                updates[n] = Some(tref);
                n += 1;
            }
            cur = next;
        }
        (updates, n)
    }
}

fn apply_pi_updates(
    mut updates: [Option<object::object::ObRef<Thread>>; MAX_PI_HOPS],
    count: usize,
) {
    for slot in &mut updates[..count] {
        if let Some(tref) = slot.take() {
            tref.apply_pi_floor();
        }
    }
}

/// Register a newly allocated `Thread` in [`PI_TABLE`].
///
/// # Safety
/// `thread` is a live, pinned `Thread` that will be unregistered in [`deleted`].
unsafe fn pi_register_thread(thread: *mut Thread) {
    // SAFETY: per caller contract.
    unsafe { PI_TABLE.lock().register(thread) };
}

/// Unregister `thread` from [`PI_TABLE`] during teardown and detach any
/// residual PI wait links.
///
/// # Safety
/// `thread` is a live `Thread` currently running its [`deleted`] teardown.
unsafe fn pi_unregister_thread(thread: *mut Thread) {
    let (updates, count) = {
        let mut table = PI_TABLE.lock();
        let (registered, owner, mut w) = {
            // SAFETY: `thread` is live until `deleted` finishes and `PI_TABLE` is locked.
            let node = unsafe { pi_node(thread) };
            let r = node.registered;
            let o = node.waiting_on;
            let head = core::mem::replace(&mut node.waiters_head, core::ptr::null_mut());
            (r, o, head)
        };
        if !registered {
            return;
        }
        if !owner.is_null() {
            // SAFETY: both `thread` and `owner` are live registered threads under `PI_TABLE`.
            unsafe { PiTable::unlink_waiter_from_owner(thread, owner) };
        }
        // Detach any remaining waiters that were still pointing at `thread`.
        while !w.is_null() {
            // SAFETY: `w` is a live waiter under `PI_TABLE`.
            let w_pi = unsafe { pi_node(w) };
            let next = w_pi.waiter_next;
            w_pi.waiter_next = core::ptr::null_mut();
            w_pi.waiting_on = core::ptr::null_mut();
            w_pi.wait_lock = 0;
            w = next;
        }
        let idx = pi_bucket(thread.addr());
        let mut prev: *mut Thread = core::ptr::null_mut();
        let mut cur = table.buckets[idx];
        while !cur.is_null() {
            // SAFETY: every thread in `buckets` is live under `PI_TABLE`.
            let next = unsafe { pi_node(cur) }.hash_next;
            if cur == thread {
                if prev.is_null() {
                    table.buckets[idx] = next;
                } else {
                    // SAFETY: `prev` is live under `PI_TABLE`.
                    unsafe { pi_node(prev) }.hash_next = next;
                }
                break;
            }
            prev = cur;
            cur = next;
        }
        // SAFETY: `thread` is live under `PI_TABLE`.
        let node = unsafe { pi_node(thread) };
        node.hash_next = core::ptr::null_mut();
        node.registered = false;
        node.donated_floor = 0;
        // SAFETY: `thread` is live under `PI_TABLE`.
        unsafe { (*thread).pi_floor.store(0, Ordering::Release) };
        if !owner.is_null() {
            // SAFETY: `owner` is a live registered thread under `PI_TABLE`.
            unsafe { table.propagate_up(owner) }
        } else {
            ([const { None }; MAX_PI_HOPS], 0)
        }
    };
    apply_pi_updates(updates, count);
}

/// RAII priority-inheritance wait registration. Links the current thread onto
/// `owner_addr`'s waiter list, transitively boosts the owner chain up to
/// [`MAX_PI_HOPS`] levels deep, and cleanly detaches/restores on [`Drop`].
///
/// Must be created and dropped with no spinlocks held (typically bracketing
/// `wait::wait` in `PushLock` and `ERESOURCE`).
pub(crate) struct PiWaitGuard {
    active: bool,
}

impl PiWaitGuard {
    /// Register that the current thread is blocking on `lock_addr` held by
    /// `owner_addr` and propagate any needed priority boost transitively.
    pub(crate) fn enter(lock_addr: usize, owner_addr: usize) -> Self {
        let me = current();
        if me.is_null() || owner_addr == 0 || owner_addr == me.addr() || (owner_addr & 0xF) != 0 {
            return Self { active: false };
        }
        // SAFETY: `me` is the live running thread.
        let my_prio = unsafe { priority(me) }.min(15);
        if my_prio <= 1 {
            return Self { active: false };
        }
        let (updates, count, active) = {
            let table = PI_TABLE.lock();
            let Some(owner) = table.contains(owner_addr) else {
                return Self { active: false };
            };
            // SAFETY: `me` is a live registered thread under `PI_TABLE`.
            let prev_owner = unsafe { pi_node(me) }.waiting_on;
            if !prev_owner.is_null() {
                // SAFETY: `me` and `prev_owner` are live registered threads under `PI_TABLE`.
                unsafe { PiTable::unlink_waiter_from_owner(me, prev_owner) };
            }
            let prev_head = {
                // SAFETY: `owner` is a live registered thread under `PI_TABLE` and distinct from `me`.
                let owner_pi = unsafe { pi_node(owner) };
                core::mem::replace(&mut owner_pi.waiters_head, me)
            };
            // SAFETY: `me` is a live registered thread under `PI_TABLE`.
            let me_pi = unsafe { pi_node(me) };
            me_pi.wait_lock = lock_addr;
            me_pi.waiting_on = owner;
            me_pi.waiter_prio = my_prio;
            me_pi.waiter_next = prev_head;
            // SAFETY: `owner` is a live registered thread under `PI_TABLE`.
            let (u, c) = unsafe { table.propagate_up(owner) };
            (u, c, true)
        };
        apply_pi_updates(updates, count);
        Self { active }
    }
}

impl Drop for PiWaitGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let me = current();
        if me.is_null() {
            return;
        }
        let (updates, count) = {
            let table = PI_TABLE.lock();
            // SAFETY: `me` is live and `PI_TABLE` is locked.
            let owner = unsafe { pi_node(me) }.waiting_on;
            if owner.is_null() {
                return;
            }
            // SAFETY: `me` and `owner` are live registered threads under `PI_TABLE`.
            unsafe { PiTable::unlink_waiter_from_owner(me, owner) };
            // SAFETY: `owner` is live under `PI_TABLE`.
            unsafe { table.propagate_up(owner) }
        };
        apply_pi_updates(updates, count);
    }
}

/// Detach any priority-inheritance waiters that were blocked on `lock_addr`
/// owned by the current thread, and restore the current thread's priority
/// immediately to the maximum of its base priority and any remaining held locks.
///
/// Fast-paths with a single relaxed atomic load when no PI boost is active.
#[inline]
pub(crate) fn pi_release_lock(lock_addr: usize) {
    let me = current();
    if me.is_null() {
        return;
    }
    // SAFETY: `me` is the live running thread.
    if unsafe { (&*me).pi_floor.load(Ordering::Acquire) } == 0 {
        return;
    }
    // SAFETY: `me` is the live running thread.
    unsafe { pi_release_lock_slow(me, lock_addr) };
}

/// Slow path for [`pi_release_lock`].
///
/// # Safety
/// `me` is the live running `Thread` on this CPU.
#[cold]
unsafe fn pi_release_lock_slow(me: *mut Thread, lock_addr: usize) {
    let (updates, count) = {
        let table = PI_TABLE.lock();
        // SAFETY: `me` is live under `PI_TABLE`.
        let mut cur = unsafe { pi_node(me) }.waiters_head;
        let mut prev: *mut Thread = core::ptr::null_mut();
        while !cur.is_null() {
            let (next, matches_lock) = {
                // SAFETY: `cur` is a live waiter under `PI_TABLE`.
                let w_pi = unsafe { pi_node(cur) };
                (w_pi.waiter_next, w_pi.wait_lock == lock_addr)
            };
            if matches_lock {
                if prev.is_null() {
                    // SAFETY: `me` is live under `PI_TABLE`.
                    unsafe { pi_node(me) }.waiters_head = next;
                } else {
                    // SAFETY: `prev` is live under `PI_TABLE`.
                    unsafe { pi_node(prev) }.waiter_next = next;
                }
                // SAFETY: `cur` is live under `PI_TABLE`.
                let w_pi = unsafe { pi_node(cur) };
                w_pi.waiter_next = core::ptr::null_mut();
                w_pi.waiting_on = core::ptr::null_mut();
                w_pi.wait_lock = 0;
            } else {
                prev = cur;
            }
            cur = next;
        }
        // SAFETY: `me` is a live registered thread under `PI_TABLE`.
        unsafe { table.propagate_up(me) }
    };
    apply_pi_updates(updates, count);
}

/// Convert raw CPU counter cycles (`arch::counter()`) to Windows 100 ns units.
#[inline]
pub(crate) fn cycles_to_100ns(cycles: u64) -> i64 {
    let freq = super::time::frequency();
    if freq == 0 {
        return 0;
    }
    let ticks = u128::from(cycles).saturating_mul(10_000_000) / u128::from(freq);
    i64::try_from(ticks).unwrap_or(i64::MAX)
}

/// Charge `delta` CPU counter cycles to `thread` and its owning `Process`.
///
/// # Safety
/// `thread` is a live `Thread` currently executing on this CPU with interrupts off.
#[inline]
unsafe fn charge_thread_cycles(thread: *mut Thread, delta: u64, in_user: bool) {
    if delta == 0 {
        return;
    }
    // SAFETY: `thread` is live on this CPU.
    let th = unsafe { &*thread };
    arch::percpu().charge_cycles(th.idle, in_user, delta);
    if th.idle {
        return;
    }
    if in_user {
        th.user_cycles.fetch_add(delta, Ordering::Relaxed);
    } else {
        th.kernel_cycles.fetch_add(delta, Ordering::Relaxed);
    }
    // SAFETY: a live thread's owning `Process` outlives it.
    let proc =
        unsafe { object_field!(thread, layout::APC_STATE_PROCESS, *mut core::ffi::c_void).read() };
    if !proc.is_null()
        && let Some(hooks) = THREAD_HOOKS.try_get()
    {
        // SAFETY: `proc` is `thread`'s live owning `Process`.
        unsafe { (hooks.process_add_cpu_cycles)(proc, delta, in_user) };
    }
}

/// Number of 64-bit words in [`IDLE_CPUS`] (`4 * 64 = 256` CPUs).
const IDLE_CPU_WORDS: usize = 4;
/// Global bitmask of processors currently running their idle thread, claimed
/// atomically on wake placement so wake bursts fan out across distinct CPUs.
// ATOMIC(protocol(Idle CPU Claim and Ready Queue Summary)): idle CPU bitmask claimed atomically on wake
static IDLE_CPUS: [AtomicU64; IDLE_CPU_WORDS] = [const { AtomicU64::new(0) }; IDLE_CPU_WORDS];

/// Mark processor `cpu` as idle in [`IDLE_CPUS`].
#[inline]
fn mark_cpu_idle(cpu: usize) {
    let word = cpu / 64;
    if word < IDLE_CPU_WORDS {
        IDLE_CPUS[word].fetch_or(1u64 << (cpu % 64), Ordering::Release);
    }
}

/// Clear processor `cpu`'s idle bit in [`IDLE_CPUS`].
#[inline]
fn clear_cpu_idle(cpu: usize) {
    let word = cpu / 64;
    if word < IDLE_CPU_WORDS {
        IDLE_CPUS[word].fetch_and(!(1u64 << (cpu % 64)), Ordering::Release);
    }
}

/// Whether `cpu` may stretch its one-shot clock deadline into bounded tickless
/// idle (`<= 100 ms`). Only idle APs stretch; CPU 0 (the `KUSER_SHARED_DATA`
/// timekeeper) stays capped at `active_resolution()` so busy APs always
/// observe a fresh shared-page timestamp without cross-CPU wakeup IPIs.
pub(crate) fn clock_idle_stretch_allowed(cpu: usize) -> bool {
    if cpu == 0 {
        return false;
    }
    let word = cpu / 64;
    word < IDLE_CPU_WORDS && (IDLE_CPUS[word].load(Ordering::Acquire) & (1u64 << (cpu % 64))) != 0
}

/// Atomically claim processor `cpu`'s idle bit if set.
#[inline]
fn try_claim_cpu_idle(cpu: usize) -> bool {
    let word = cpu / 64;
    if word >= IDLE_CPU_WORDS {
        return false;
    }
    let bit = 1u64 << (cpu % 64);
    if (IDLE_CPUS[word].load(Ordering::Acquire) & bit) == 0 {
        return false;
    }
    (IDLE_CPUS[word].fetch_and(!bit, Ordering::AcqRel) & bit) != 0
}

/// Atomically claim a distinct idle processor in `allowed`, preferring `ideal`.
fn try_claim_idle_cpu(
    allowed: &crate::lib::kcore::topology::CpuSet,
    ideal: usize,
) -> Option<usize> {
    if allowed.contains(ideal) && try_claim_cpu_idle(ideal) {
        return Some(ideal);
    }
    allowed
        .iter()
        .find(|&cpu| cpu != ideal && try_claim_cpu_idle(cpu))
}

/// CPU-local dispatcher fields touched only by the owning processor (most with
/// interrupts masked), isolated on their own cache line from remote wake/steal
/// traffic on `ready` and `switch_wanted`.
struct LocalDispatcher {
    /// The thread this processor just switched away from, until the
    /// thread it switched to has cleaned up after it.
    // ATOMIC(protocol(Lock-Free Context Switch)): departing thread retired by successor in after_switch
    previous: AtomicPtr<Thread>,
    /// Switches made here.
    // ATOMIC(stat): per-CPU context-switch diagnostic counter
    switches: AtomicU64,
    /// Hardware counter timestamp at the last context switch or tick accounting
    /// sample on this CPU (`0` before first sample).
    last_switch_counter: crate::lib::kcore::OwnerCell<u64, super::percpu::ThisCpu>,
    /// Interrupt-time (100 ns) timestamp of the last quantum accounting charge
    /// on this CPU (`0` before first sample).
    last_quantum_100ns: crate::lib::kcore::OwnerCell<u64, super::percpu::ThisCpu>,
    /// Interrupt-time (100 ns) timestamp of the last anti-starvation age scan
    /// on this CPU (`0` before first sample).
    last_age_100ns: crate::lib::kcore::OwnerCell<u64, super::percpu::ThisCpu>,
    /// Set by `tick()` when the dispatcher should scan for starved ready threads.
    age_wanted: crate::lib::kcore::OwnerCell<bool, super::percpu::ThisCpu>,
    /// Head of this processor's FIFO deferred-ready list for threads woken at
    /// `>= DISPATCH_LEVEL`. Owned exclusively by this processor with
    /// interrupts masked.
    deferred_head: crate::lib::kcore::OwnerCell<*mut Thread, super::percpu::ThisCpu>,
    /// Tail of this processor's FIFO deferred-ready list.
    deferred_tail: crate::lib::kcore::OwnerCell<*mut Thread, super::percpu::ThisCpu>,
    /// Whether a `DISPATCH_LEVEL` self-interrupt has been armed to flush
    /// `deferred_head` when an unguarded caller (such as a WDK driver that
    /// raised `CR8` inline) lowers IRQL below `DISPATCH_LEVEL`.
    deferred_notified: crate::lib::kcore::OwnerCell<bool, super::percpu::ThisCpu>,
}

/// One processor's dispatcher state.
#[repr(C)]
pub(crate) struct Dispatcher {
    ready: SpinLock<ReadyState>,
    /// Packed `(idling, running_priority)` written under this CPU's `ready`
    /// lock and read lock-free via `peek_acquire()` during thread placement.
    running_state: crate::lib::kcore::PeekU16<ReadyLock>,
    /// Lock-free mirror of `ready.queues.summary()` so `steal()` and load
    /// balancing skip empty remote queues without taking `Rank::Ready`.
    // ATOMIC(protocol(Idle CPU Claim and Ready Queue Summary)): lock-free mirror of ready-queue priority bitmap
    ready_mask: AtomicU32,
    /// Lock-free mirror of `ready.queues.count()` for periodic load balancing.
    // ATOMIC(protocol(Idle CPU Claim and Ready Queue Summary)): lock-free mirror of ready-queue thread count
    ready_count: AtomicU32,
    // ATOMIC(protocol(Lock-Free Context Switch)): per-CPU idle thread pointer published at CPU init
    idle: AtomicPtr<Thread>,
    /// Something happened that may call for a different thread here.
    // ATOMIC(protocol(Lock-Free Context Switch)): cross-CPU preemption request latch paired with reschedule
    switch_wanted: AtomicBool,
    local: crate::lib::kcore::CachePadded<LocalDispatcher>,
}

impl Dispatcher {
    pub(crate) const fn new() -> Self {
        Self {
            ready: SpinLock::new(Rank::Ready, ReadyState::new()),
            running_state: crate::lib::kcore::PeekU16::new(pack_running_state(true, 0)),
            ready_mask: AtomicU32::new(0),
            ready_count: AtomicU32::new(0),
            idle: AtomicPtr::new(core::ptr::null_mut()),
            switch_wanted: AtomicBool::new(false),
            local: crate::lib::kcore::CachePadded::new(LocalDispatcher {
                previous: AtomicPtr::new(core::ptr::null_mut()),
                switches: AtomicU64::new(0),
                last_switch_counter: crate::lib::kcore::OwnerCell::new(0),
                last_quantum_100ns: crate::lib::kcore::OwnerCell::new(0),
                last_age_100ns: crate::lib::kcore::OwnerCell::new(0),
                age_wanted: crate::lib::kcore::OwnerCell::new(false),
                deferred_head: crate::lib::kcore::OwnerCell::new(core::ptr::null_mut()),
                deferred_tail: crate::lib::kcore::OwnerCell::new(core::ptr::null_mut()),
                deferred_notified: crate::lib::kcore::OwnerCell::new(false),
            }),
        }
    }

    #[inline]
    fn sync_ready_summary(&self, ready: &ReadyState) {
        self.ready_mask
            .store(ready.queues.summary(), Ordering::Release);
        self.ready_count
            .store(ready.queues.count(), Ordering::Release);
    }
}

#[cfg(feature = "selftest")]
/// `(epoch, in_flight)` for uncounted worker thread lifecycle transitions.
pub(crate) fn uncounted_state() -> (u64, usize) {
    crate::testhooks::uncounted_state()
}

#[cfg(feature = "selftest")]
/// The threads that exist, but for the idle threads and the executive's
/// worker threads, which come and go as work waits for them
/// ([`create_uncounted`]): a test waits for this to fall back to what it
/// was, once the threads it made have ended.
pub(crate) fn count() -> u32 {
    crate::testhooks::thread_count()
}

#[cfg(feature = "selftest")]
/// Pool blocks, pool bytes and stack frames currently held by live
/// uncounted worker threads (`create_uncounted`), so leak checks around
/// test groups do not mistake dynamic worker scaling for a leak.
pub(crate) fn uncounted_storage() -> (usize, usize, u64) {
    let (blocks, stacks) = crate::testhooks::uncounted_counts();
    let block_bytes =
        (nk_ntabi::ob::OBJECT_BODY + size_of::<Thread>()).next_multiple_of(align_of::<u16>());
    (
        blocks,
        blocks * block_bytes,
        (stacks * memory::stack::STACK_PAGES) as u64,
    )
}

/// The thread's priority, where Windows keeps it. Another thread may
/// change it at any moment (`set_priority`), so it is only ever read
/// and written whole.
///
/// # Safety
/// `thread` is a live thread.
unsafe fn priority_of<'a>(thread: *mut Thread) -> &'a AtomicU8 {
    // SAFETY: per the contract: a byte of the thread's block.
    unsafe { AtomicU8::from_ptr(object_field!(thread, layout::PRIORITY)) }
}

/// # Safety
/// `thread` is a live thread.
pub(super) unsafe fn priority(thread: *mut Thread) -> u8 {
    // SAFETY: per the contract.
    // SeqCst: pairs with `apply_priority`'s store(priority)/load(queued_on) Dekker.
    unsafe { priority_of(thread) }.load(Ordering::SeqCst)
}

/// The processor whose ready queue the thread uses, where Windows
/// keeps it.
///
/// # Safety
/// `thread` is a live thread.
unsafe fn next_processor<'a>(thread: *mut Thread) -> &'a AtomicU32 {
    // SAFETY: per the contract: an aligned field of the thread's block.
    unsafe { AtomicU32::from_ptr(object_field!(thread, layout::NEXT_PROCESSOR)) }
}

/// Put `thread` on `ready`, the queues of processor `processor`, at
/// its priority, which is returned.
///
/// Where it is queued is published before its priority is read, and
/// whoever changes a thread's priority writes it before looking where
/// the thread is queued (`apply_priority`): one of the two sees the
/// other, so a thread is never left queued at a priority it no longer
/// has. A change that finds the thread on no queue leaves the rest to
/// whoever queues it: the caller has that processor look at its queues
/// afterwards, or has decided what runs there on the priority returned.
///
/// # Safety
/// `ready` is that processor's, locked; `thread` is live and on no
/// queue.
unsafe fn enqueue(
    ready: &mut super::spinlock::Guard<'_, ReadyState>,
    processor: usize,
    thread: *mut Thread,
    front: bool,
) -> u8 {
    // SAFETY: caller guarantees `thread` is live and on no queue while `ready` is locked.
    let th = unsafe { &*thread };
    // SeqCst: pairs with `apply_priority`'s store(priority)/load(queued_on) Dekker.
    th.queued_on.store(
        u32::try_from(processor).unwrap_or(u32::MAX - 1) + 1,
        Ordering::SeqCst,
    );
    th.ready_since.set(ready, super::time::interrupt_time());
    // SAFETY: `thread` is live while `ready` is locked.
    let level = unsafe { priority(thread) };
    th.queued_at.set(ready, level);
    // SAFETY: `thread` is live and unlinked; `ready` lock is held.
    unsafe { ready.queues.insert(link_of!(thread), level, front) };
    level
}

/// Take the best thread off `ready` whose priority is at least `floor`.
///
/// # Safety
/// `ready` is locked; every queued thread is live.
unsafe fn dequeue(ready: &mut ReadyQueues, floor: u8) -> Option<*mut Thread> {
    // SAFETY: `ready` is locked and every queued thread is live.
    let (link, _) = unsafe { ready.take(floor) }?;
    let thread = thread_of!(link);
    // SAFETY: `thread` was just popped from `ready` and is live.
    // SeqCst: pairs with `apply_priority`'s load(queued_on) Dekker check.
    unsafe { (*thread).queued_on.store(0, Ordering::SeqCst) };
    Some(thread)
}

/// Mirror `state` into the driver-visible `KTHREAD.State` and `KTHREAD.Running`
/// ABI bytes without modifying [`Thread::state_word`].
///
/// # Safety
/// `thread` is a live thread that the caller may update the ABI state bytes of.
#[inline]
unsafe fn sync_abi_state(thread: *mut Thread, state: u8) {
    // SAFETY: `thread` is live; other processors read `STATE` atomically
    // (`ke::apc`), and `Release` publishes `next_processor` before `RUNNING`.
    let state_slot = unsafe { AtomicU8::from_ptr(object_field!(thread, layout::STATE)) };
    state_slot.store(state, Ordering::Release);
    // SAFETY: `thread` is live; `RUNNING` is an interior-mutable byte field.
    let running_slot = unsafe { AtomicU8::from_ptr(object_field!(thread, layout::RUNNING)) };
    running_slot.store(u8::from(state == layout::state::RUNNING), Ordering::Relaxed);
}

/// Update both [`Thread::state_word`]'s `RunState` and the `KTHREAD.State` /
/// `KTHREAD.Running` ABI mirror.
///
/// # Safety
/// `thread` is a live thread that the caller may change the state of.
unsafe fn set_state(thread: *mut Thread, state: u8) {
    // SAFETY: caller guarantees `thread` is live.
    unsafe {
        (*thread)
            .state_word
            .set_run_state(RunState::from_raw(state))
    };
    // SAFETY: caller guarantees `thread` is live.
    unsafe { sync_abi_state(thread, state) };
}

/// Zero-sized capability witnessing that the calling code is executing on a
/// live kernel thread.
///
/// `!Send` and `!Sync` so the capability cannot escape the running thread; its
/// mere existence proves [`Self::ptr`] is non-null and live for the duration
/// of the current call without requiring callers to repeat raw-pointer safety
/// contracts.
#[derive(Clone, Copy)]
pub(crate) struct CurrentThread(core::marker::PhantomData<*mut ()>);

impl CurrentThread {
    /// Obtain the capability for the currently running thread, or `None`
    /// during early boot before the idle thread is installed, inside a DPC
    /// routine, or at ISR level (`IRQL > DISPATCH_LEVEL`).
    #[inline]
    pub(crate) fn get() -> Option<Self> {
        if current().is_null()
            || super::dpc::running()
            || super::irql::current() > super::irql::DISPATCH_LEVEL
        {
            None
        } else {
            Some(Self(core::marker::PhantomData))
        }
    }

    /// Obtain the capability for the currently running thread, panicking if
    /// called during early boot before the idle thread is installed, in a DPC,
    /// or at ISR level.
    #[inline]
    pub(crate) fn current() -> Self {
        Self::get().expect("CurrentThread::current outside thread context")
    }

    /// Obtain the capability for the thread currently assigned to this CPU
    /// even inside a DPC (for dispatcher internals such as `ke::wait` that
    /// allow zero-timeout polls in DPCs and explicitly enforce
    /// `ATTEMPTED_SWITCH_FROM_DPC` bugchecks before blocking).
    #[inline]
    pub(super) fn running_any_context() -> Self {
        assert!(
            !current().is_null(),
            "CurrentThread::running_any_context before thread init"
        );
        Self(core::marker::PhantomData)
    }

    /// Borrow the running thread as a `&Thread` (`SafeBody`).
    ///
    /// Valid for `&self` because `CurrentThread` is `!Send + !Sync` and the
    /// running thread holds its own OB self-reference until `after_switch`
    /// buries it after context switch.
    #[inline]
    pub(crate) fn thread(&self) -> &Thread {
        // SAFETY: `self` witnesses the live currently executing `Thread` (`SafeBody`).
        unsafe { &*current() }
    }

    /// Non-null raw pointer to the running thread's [`Thread`] block.
    #[inline]
    pub(crate) fn ptr(self) -> *mut Thread {
        current()
    }

    /// Acquire a counted [`object::object::ObRef<Thread>`] to the running thread.
    #[inline]
    pub(crate) fn reference(self) -> crate::object::object::ObRef<Thread> {
        // SAFETY: `self` witnesses the live currently executing `Thread` (`TypedBody`).
        unsafe { crate::object::object::ObRef::new_typed(self.ptr()) }
    }
}

impl core::ops::Deref for CurrentThread {
    type Target = Thread;

    #[inline]
    fn deref(&self) -> &Thread {
        self.thread()
    }
}

/// The thread running on this processor (confined to `kernel/kcore/`).
pub(in crate::kcore) fn current() -> *mut Thread {
    pcr::current_thread().cast()
}

/// Opaque address of the thread assigned to this processor (safe at any IRQL,
/// including DPCs, for `ERESOURCE_THREAD` owner keys and identity checks).
#[inline]
pub(crate) fn current_id() -> usize {
    current().addr()
}

/// Borrow the thread currently assigned to this processor as `&Thread`
/// (`SafeBody`), or `None` during early boot before the idle thread is
/// installed. Wait-free and valid at any IRQL (including DPCs); prefer
/// [`CurrentThread::get`] / [`CurrentThread::current`] whenever thread context
/// is required.
#[inline]
pub(crate) fn with_running_thread<R>(f: impl FnOnce(&Thread) -> R) -> Option<R> {
    if current().is_null() {
        None
    } else {
        Some(f(CurrentThread::running_any_context().thread()))
    }
}

/// Whether the running thread is currently attached to a foreign process's
/// address space (`KTHREAD.ApcStateIndex != 0`).
#[inline]
pub(crate) fn is_attached() -> bool {
    CurrentThread::get().is_some_and(|t| t.is_attached())
}

/// The current thread's `KTHREAD.PreviousMode` (`Kernel` or `User`).
/// Returns `PreviousMode::Kernel` during early boot before the idle thread
/// is installed.
pub(crate) fn previous_mode() -> super::PreviousMode {
    let me = current();
    if me.is_null() {
        return super::PreviousMode::Kernel;
    }
    // SAFETY: `me` is the running thread; only this thread reads or
    // modifies its own `PreviousMode`.
    let raw = unsafe { object_field!(me, layout::PREVIOUS_MODE, i8).read() };
    super::PreviousMode::from_raw(raw)
}

/// Set the current thread's `KTHREAD.PreviousMode`, returning its
/// previous value.
///
/// # Safety
/// Only the syscall/trap boundary (or `with_kernel_previous_mode` / selftest
/// harnesses) may alter `PreviousMode`. Flipping `PreviousMode` to
/// `KernelMode` while holding user-supplied pointers or handles bypasses
/// probe and access checks.
pub(crate) unsafe fn set_previous_mode(mode: super::PreviousMode) -> super::PreviousMode {
    let me = current();
    if me.is_null() {
        return super::PreviousMode::Kernel;
    }
    let slot = object_field!(me, layout::PREVIOUS_MODE, i8);
    // SAFETY: `me` is the running thread; only this thread reads its own `PreviousMode`.
    let old = super::PreviousMode::from_raw(unsafe { slot.read() });
    // SAFETY: `me` is the running thread; only this thread writes its own `PreviousMode`.
    unsafe { slot.write(mode.as_i8()) };
    old
}

/// Switch `KTHREAD.PreviousMode` to `KernelMode`, execute `work` behind an SEH
/// [`drop_on_unwind`](super::seh::drop_on_unwind) frame, and restore the
/// previous mode on both normal return and SEH unwind.
///
/// # Safety
/// Caller must only execute trusted kernel-mode operations inside `work`;
/// running untrusted user-supplied pointers or handles under `KernelMode`
/// bypasses probe and handle-access checks.
pub(crate) unsafe fn with_kernel_previous_mode<R>(work: impl FnOnce() -> R) -> R {
    struct RestoreMode(super::PreviousMode);
    impl Drop for RestoreMode {
        fn drop(&mut self) {
            // SAFETY: restoring the thread's prior `PreviousMode` on exit or unwind.
            unsafe { set_previous_mode(self.0) };
        }
    }
    // SAFETY: paired with `RestoreMode` drop on both normal return and SEH unwind.
    let saved = unsafe { set_previous_mode(super::PreviousMode::Kernel) };
    super::seh::drop_on_unwind(RestoreMode(saved), |_| work())
}

#[cfg(feature = "selftest")]
/// The stack the running thread is running on: its own, or the last
/// segment it was given (`ke::expand`).
pub(crate) fn current_stack() -> StackBounds {
    let me = CurrentThread::running_any_context();
    active_stack(me.thread())
}

/// Read-only bounds of `thread`'s own primary stack while the thread is alive.
fn own_stack_bounds(thread: &Thread) -> StackBounds {
    // SAFETY: `thread.stack` is populated before the thread can run and is
    // only taken after `STATE == TERMINATED` (in `discard` or `after_switch`).
    unsafe {
        (*thread.stack.get())
            .as_ref()
            .map_or(StackBounds::EMPTY, KernelStack::bounds)
    }
}

/// The stack `thread` runs on, or will when it next runs.
fn active_stack(thread: &Thread) -> StackBounds {
    let irq = arch::InterruptsOff::new();
    match thread.segments_in_use.get(&irq) {
        0 => own_stack_bounds(thread),
        n => {
            let segs = thread.segments_state.replace(&irq, StackSegments::new());
            let bounds = segs.segments[usize::from(n) - 1].stack.bounds();
            thread.segments_state.set(&irq, segs);
            bounds
        }
    }
}

/// Every stack the running thread may have frames on: its own first,
/// then the segments it runs on, outermost first, then those an unwind
/// left (`pop_segment`): an unwind out of a segment goes on walking,
/// and running, there after the thread has left it.
pub(crate) fn current_stacks() -> impl Iterator<Item = StackBounds> {
    let me = CurrentThread::running_any_context();
    let thread = me.thread();
    let irq = arch::InterruptsOff::new();
    let own = own_stack_bounds(thread);
    let in_use = usize::from(thread.segments_in_use.get(&irq));
    let left = usize::from(thread.stranded_count.get(&irq));
    let mut seg_bounds = [StackBounds::EMPTY; MAX_SEGMENTS];
    let mut stranded_bounds = [StackBounds::EMPTY; MAX_STRANDED];
    if in_use != 0 || left != 0 {
        let segs = thread.segments_state.replace(&irq, StackSegments::new());
        for (dst, segment) in seg_bounds.iter_mut().zip(&segs.segments) {
            *dst = segment.stack.bounds();
        }
        for (dst, stack) in stranded_bounds.iter_mut().zip(&segs.stranded) {
            *dst = stack.bounds();
        }
        thread.segments_state.set(&irq, segs);
    }
    core::iter::once(own)
        .chain(seg_bounds.into_iter().take(in_use))
        .chain(stranded_bounds.into_iter().take(left))
}

/// The stack pointer, near enough: the address of a local of the caller.
#[inline(always)]
fn stack_pointer() -> u64 {
    let here = 0u8;
    core::hint::black_box(&raw const here).addr() as u64
}

/// Run the running thread on `fresh`, a stack from `mm::stack`, as one
/// more segment from now on, and say so where drivers and the overflow
/// check look. Gives `fresh` back if the thread runs on as many as it
/// may, or there is no memory to note one more. The counts are read and
/// changed at `DISPATCH_LEVEL`, so an APC that expands the stack in
/// between finds them whole.
///
/// # Safety
/// `fresh` must be a valid kernel stack allocated by `mm::stack::alloc` and
/// exclusively owned by the calling thread until popped via
/// [`pop_segment`] / [`pop_segment_returning`].
pub(crate) unsafe fn push_segment(fresh: KernelStack) -> Result<(), KernelStack> {
    let me = current();
    let sp = stack_pointer();
    let (rejected, dead) = {
        let _irql = irql::raise_to(irql::DISPATCH_LEVEL);
        // SAFETY: `me` is the live running thread; at `DISPATCH_LEVEL` nothing else runs on it.
        let thread = unsafe { &*me };
        if !reserve_segment(thread) {
            return Err(fresh);
        }
        let irq = arch::InterruptsOff::new();
        let mut segs = thread.segments_state.replace(&irq, StackSegments::new());
        let dead = reap_stranded(&mut segs, sp);
        let stranded_count = segs.stranded_count();
        let rejected = if segs.segments.len() < MAX_SEGMENTS {
            let bounds = fresh.bounds();
            segs.segments.push(Segment {
                stack: fresh,
                entered_from: sp,
            });
            let in_use = segs.in_use();
            thread.segments_state.set(&irq, segs);
            thread.segments_in_use.set(&irq, in_use);
            thread.stranded_count.set(&irq, stranded_count);
            drop(irq);
            // SAFETY: `me` is the running thread at `DISPATCH_LEVEL`.
            unsafe { publish_stack(me, bounds) };
            None
        } else {
            thread.segments_state.set(&irq, segs);
            thread.stranded_count.set(&irq, stranded_count);
            Some(fresh)
        };
        (rejected, dead)
    };
    dead.free();
    match rejected {
        None => Ok(()),
        Some(fresh) => Err(fresh),
    }
}

/// Make room to note one more segment of the running `thread`, unless it
/// has all it may have; false if there is no memory for it. The room is
/// allocated with interrupts on.
fn reserve_segment(thread: &Thread) -> bool {
    let full = {
        let irq = arch::InterruptsOff::new();
        let segs = thread.segments_state.replace(&irq, StackSegments::new());
        let (held, room) = (segs.segments.len(), segs.segments.capacity());
        thread.segments_state.set(&irq, segs);
        held == room && held < MAX_SEGMENTS
    };
    if !full {
        return true;
    }
    let room = {
        let irq = arch::InterruptsOff::new();
        (usize::from(thread.segments_in_use.get(&irq)) * 2).clamp(4, MAX_SEGMENTS)
    };
    let (Ok(segments), Ok(stranded)) = (
        crate::rt::try_vec_with_capacity(room),
        // `MAX_STRANDED` for this many.
        crate::rt::try_vec_with_capacity(room + 1),
    ) else {
        return false;
    };
    let mut larger = StackSegments { segments, stranded };
    let emptied = {
        let irq = arch::InterruptsOff::new();
        let mut segs = thread.segments_state.replace(&irq, StackSegments::new());
        larger.segments.append(&mut segs.segments);
        larger.stranded.append(&mut segs.stranded);
        thread.segments_state.set(&irq, larger);
        segs
    };
    drop(emptied);
    true
}

/// The running thread is back on the stack it ran on before its last
/// segment. Unless `unwinding`, it is running there already and the
/// segment is freed. An unwind out of a segment still runs on it: the
/// segment is kept, walkable, until no frame can be left on it
/// (`reap_stranded`).
/// Pop the top expanded-stack segment and return it when `!unwinding` so
/// callers that lent a pre-allocated segment (e.g. `CalloutStackPool`) can
/// recycle it instead of freeing it.
///
/// # Safety
/// Must pair with a prior [`push_segment`] on the running thread, and when
/// `!unwinding` the thread must already have switched back off the popped
/// segment.
pub(crate) unsafe fn pop_segment_returning(unwinding: bool) -> Option<KernelStack> {
    let me = current();
    let sp = stack_pointer();
    let (returned, dead, emptied) = {
        let _irql = irql::raise_to(irql::DISPATCH_LEVEL);
        // SAFETY: `me` is the live running thread.
        let thread = unsafe { &*me };
        let irq = arch::InterruptsOff::new();
        let mut segs = thread.segments_state.replace(&irq, StackSegments::new());
        let segment = segs
            .segments
            .pop()
            .expect("pop_segment_returning without a segment")
            .stack;
        let next_active = segs
            .segments
            .last()
            .map_or_else(|| own_stack_bounds(thread), |under| under.stack.bounds());
        let dead = reap_stranded(&mut segs, sp);
        let returned = if unwinding {
            segs.stranded.push(segment);
            None
        } else {
            Some(segment)
        };
        let (in_use, stranded_count) = (segs.in_use(), segs.stranded_count());
        // With the last segment the lists go too.
        let emptied = if in_use == 0 && stranded_count == 0 {
            Some(segs)
        } else {
            thread.segments_state.set(&irq, segs);
            None
        };
        thread.segments_in_use.set(&irq, in_use);
        thread.stranded_count.set(&irq, stranded_count);
        drop(irq);
        // SAFETY: `me` is the running thread at `DISPATCH_LEVEL`.
        unsafe { publish_stack(me, next_active) };
        (returned, dead, emptied)
    };
    dead.free();
    drop(emptied);
    returned
}

/// Pop and free the top expanded-stack segment.
///
/// # Safety
/// As [`pop_segment_returning`].
pub(crate) unsafe fn pop_segment(unwinding: bool) {
    // SAFETY: per caller contract.
    if let Some(segment) = unsafe { pop_segment_returning(unwinding) } {
        // SAFETY: kernel stack is no longer in use by any thread or CPU.
        unsafe { memory::stack::free(segment) };
    }
}

/// Segments taken off a thread, to free once the IRQL is down.
struct Dead {
    stacks: [Option<KernelStack>; MAX_STRANDED],
    count: usize,
}

impl Dead {
    fn free(mut self) {
        for slot in &mut self.stacks[..self.count] {
            if let Some(segment) = slot.take() {
                // SAFETY: kernel stack is no longer in use by any thread or CPU.
                unsafe { memory::stack::free(segment) };
            }
        }
    }
}

/// Take off `segs`'s stranded segments those no frame can be on: neither
/// the stack pointer `sp` nor the place any segment in use was switched
/// to from is on them.
fn reap_stranded(segs: &mut StackSegments, sp: u64) -> Dead {
    let mut dead = Dead {
        stacks: [const { None }; MAX_STRANDED],
        count: 0,
    };
    let StackSegments { segments, stranded } = segs;
    let live = |stack: &KernelStack| {
        core::iter::once(sp)
            .chain(segments.iter().map(|segment| segment.entered_from))
            .any(|at| (stack.base()..stack.top()).contains(&at))
    };
    let mut index = 0;
    while let Some(stack) = stranded.get(index) {
        if live(stack) {
            index += 1;
        } else {
            dead.stacks[dead.count] = Some(stranded.remove(index));
            dead.count += 1;
        }
    }
    dead
}

#[cfg(feature = "selftest")]
/// How many segments the running thread runs on.
pub(crate) fn segments_in_use() -> usize {
    let irq = arch::InterruptsOff::new();
    usize::from(CurrentThread::current().segments_in_use.get(&irq))
}

/// Say that the running thread `me` now runs on `stack`: in its
/// `KTHREAD`, as Windows reports a segment, and to this processor's
/// overflow check.
///
/// # Safety
/// `me` is the running thread, at `DISPATCH_LEVEL`.
unsafe fn publish_stack(me: *mut Thread, stack: StackBounds) {
    // SAFETY: `me` is the running thread at `DISPATCH_LEVEL`.
    unsafe { object_field!(me, layout::INITIAL_STACK, u64).write(stack.top) };
    // SAFETY: `me` is the running thread at `DISPATCH_LEVEL`.
    unsafe { object_field!(me, layout::STACK_BASE, u64).write(stack.top) };
    // SAFETY: `me` is the running thread at `DISPATCH_LEVEL`.
    unsafe { object_field!(me, layout::STACK_LIMIT, u64).write(stack.base) };
    // SAFETY: `stack` is the running thread's live kernel stack.
    unsafe { arch::set_kernel_stack(stack) };
}

/// # Safety
/// `thread` must point to a live `Thread` that is now running on this processor.
unsafe fn set_current(thread: *mut Thread) {
    let slot = arch::pcr()
        .wrapping_add(PCR.current_thread)
        .cast::<*mut Thread>();
    // SAFETY: the field is this processor's, an aligned pointer; drivers
    // read it but never write it.
    unsafe { slot.write(thread) };
}

/// Allocate a thread block in place via [`ob::object::create_in_place`] and
/// fill in what every thread has.
fn allocate(
    stack_bounds: StackBounds,
    entry: Option<Entry>,
    argument: usize,
    thread_priority: u8,
    state: u8,
    idle: bool,
    counted: bool,
) -> Option<object::object::ObRef<Thread>> {
    let held = object::object::create_in_place(object::object::InitPinned::infallible(
        Thread {
            object: object::object::Opaque::zeroed(),
            stack: core::cell::UnsafeCell::new(None),
            entry,
            argument,
            wake_link: core::cell::UnsafeCell::new(core::ptr::null_mut()),
            deferred_next: core::cell::UnsafeCell::new(core::ptr::null_mut()),
            segments_state: crate::lib::kcore::OwnerCell::new(StackSegments::new()),
            xstate_buf: object::object::Opaque::zeroed(),
            active_ef: crate::lib::kcore::OwnerCell::new(0),
            callback_frame: crate::lib::kcore::OwnerCell::new(core::ptr::null_mut()),
            pending_cb_return: crate::lib::kcore::OwnerCell::new(0),
            tid_alert_event: object::object::Opaque::zeroed(),
            irp_completions: crate::lib::kcore::wait::IrpCompletionTracker::new(),
            irp_drain_waiters: AtomicU32::new(0),
            irp_drain_event: object::object::Opaque::zeroed(),
            stops: super::suspend::Stops::new(),
            queue: crate::lib::kcore::PeekPtr::new(core::ptr::null_mut()),
            ext_queue: crate::lib::kcore::PeekPtr::new(core::ptr::null_mut()),
            ext_queue_ops: crate::lib::kcore::LockedCell::new(None),
            queue_slot_held: crate::lib::kcore::LockedCell::new(false),
            thread_name: SpinLock::new(Rank::TableLeaf, None),
            ready_since: crate::lib::kcore::LockedCell::new(0),
            held_passive_ranks: core::cell::UnsafeCell::new(crate::lib::kcore::PassiveHeld::new()),
            live_guards: crate::lib::kcore::OwnerCell::new(0),
            unwind_covered: crate::lib::kcore::OwnerCell::new(0),
            driver_call_depth: crate::lib::kcore::OwnerCell::new(0),
            irp_list: SpinLock::new(Rank::ThreadIrps, object::object::Opaque::zeroed()),
            open_packet_head: crate::lib::kcore::OwnerCell::new(core::ptr::null()),
            shadow_pin_head: core::cell::UnsafeCell::new(core::ptr::null_mut()),
            apc: SpinLock::new(Rank::Apc, ApcLock),
            state_word: ThreadState::new_with(RunState::from_raw(state)),
            queued_on: AtomicU32::new(0),
            execution_state: crate::lib::kcore::OwnerCell::new(0x8000_0000),
            affinity_seq: crate::lib::kcore::topology::AffinitySeq::new(),
            object_state: core::cell::UnsafeCell::new(ThreadObjectState::new()),
            idle,
            counted,
            quantum: crate::lib::kcore::OwnerCell::new(QUANTUM_100NS),
            queued_at: crate::lib::kcore::LockedCell::new(0),
            segments_in_use: crate::lib::kcore::OwnerCell::new(0),
            stranded_count: crate::lib::kcore::OwnerCell::new(0),
            force_iret: crate::lib::kcore::OwnerCell::new(false),
            debug_regs: crate::lib::kcore::OwnerCell::new(arch::DebugRegs::empty()),
            xstate_save_head: crate::lib::kcore::OwnerCell::new(core::ptr::null_mut()),
            kernel_cycles: AtomicU64::new(0),
            user_cycles: AtomicU64::new(0),
            pi_floor: AtomicU8::new(0),
            pi: core::cell::UnsafeCell::new(PiNode::new()),
            apc_irql_stack: core::cell::UnsafeCell::new(crate::lib::kcore::IrqlStack::new()),
        },
        |placed| {
            placed.init_event(|t| &t.tid_alert_event, 1, 0);
            placed.init_event(|t| &t.irp_drain_event, 0, 0);
            let th = placed.get();
            let thread = core::ptr::from_ref(th).cast_mut();
            let hooks = THREAD_HOOKS.try_get();
            let process = hooks.map_or(core::ptr::null_mut(), |h| (h.system_process)());
            let process_field = th.field_ptr(layout::field::PROCESS);
            let irp_head = th.irp_list.data_ptr().cast::<nk_ntabi::ke::LIST_ENTRY>();
            // `placed` is exclusively owned at its final pinned OB address prior
            // to header publication.
            // SAFETY: `irp_head` lies within the exclusively owned unpublished `Thread`.
            unsafe {
                irp_head.write(nk_ntabi::ke::LIST_ENTRY {
                    Flink: irp_head,
                    Blink: irp_head,
                });
            }
            // SAFETY: `thread` is exclusively owned unpublished `Thread` storage.
            unsafe { super::object::init_wait_list(thread.cast()) };
            let xstate_area = arch::xstate_align_area(&th.xstate_buf);
            // SAFETY: `xstate_area` lies inside `th.xstate_buf`, exclusively owned here.
            unsafe { arch::xstate_init_area(xstate_area) };
            // SAFETY: `th` is exclusively owned unpublished `Thread` storage.
            unsafe {
                th.field_ptr(layout::field::STATE_SAVE_AREA)
                    .write(xstate_area);
            }
            // SAFETY: `th` is exclusively owned unpublished `Thread` storage.
            unsafe {
                th.field_ptr(layout::field::CREATE_TIME)
                    .write(super::time::system_time() as i64);
            }
            // Every thread NK makes starts as a system thread.
            th.atomic_u32(layout::field::MISC_FLAGS)
                .store(layout::MISC_FLAG_SYSTEM_THREAD, Ordering::Relaxed);
            // SAFETY: `thread` is exclusively owned unpublished `Thread` storage.
            unsafe { super::apc::init_thread(thread) };
            // SAFETY: as above, and its APC queues are ready.
            unsafe { super::suspend::init_thread(thread) };
            super::wait::init_thread(th);
            // SAFETY: `thread` is exclusively owned unpublished `Thread` storage.
            unsafe { super::mutex::init_thread(thread) };
            // SAFETY: `thread` is exclusively owned unpublished `Thread` storage.
            unsafe { object_field!(thread, 0, u8).write(layout::THREAD_OBJECT) };
            // SAFETY: `th` is exclusively owned unpublished `Thread` storage.
            unsafe {
                th.field_ptr(layout::field::INITIAL_STACK)
                    .write(stack_bounds.top);
            }
            // SAFETY: `th` is exclusively owned unpublished `Thread` storage.
            unsafe {
                th.field_ptr(layout::field::STACK_BASE)
                    .write(stack_bounds.top);
            }
            // SAFETY: `th` is exclusively owned unpublished `Thread` storage.
            unsafe {
                th.field_ptr(layout::field::STACK_LIMIT)
                    .write(stack_bounds.base);
            }
            th.atomic_u8(layout::field::PRIORITY)
                .store(thread_priority, Ordering::Relaxed);
            th.atomic_u8(layout::field::BASE_PRIORITY)
                .store(thread_priority, Ordering::Relaxed);
            th.atomic_u32(layout::field::NEXT_PROCESSOR)
                .store(pcr::current_processor(), Ordering::Relaxed);
            // SAFETY: `th` is exclusively owned unpublished `Thread` storage.
            unsafe {
                th.field_ptr(layout::field::SILO)
                    .cast::<usize>()
                    .write(nk_ntabi::silo::THREAD_NOT_ATTACHED);
            }
            // SAFETY: `process_field` lies within unpublished `Thread` storage.
            unsafe { process_field.write(AtomicPtr::new(process)) };
            let sys_prios = hooks.map_or(0, |h| (h.system_thread_priorities)());
            th.atomic_u32(layout::field::CROSS_THREAD_FLAGS)
                .store(sys_prios, Ordering::Relaxed);
            // SAFETY: `th` is exclusively owned unpublished `Thread` storage.
            unsafe {
                th.field_ptr(layout::field::APC_STATE_PROCESS)
                    .write(AtomicPtr::new(process));
            }
            let tid = hooks.map_or(0, |h| (h.new_thread_id)());
            // SAFETY: `thread` is exclusively owned unpublished `Thread` storage.
            unsafe {
                object_field!(thread, layout::CID, [u64; 2])
                    .write([nk_ntabi::process::SYSTEM_PROCESS_ID, tid]);
            }
            th.atomic_u8(layout::field::STATE)
                .store(state, Ordering::Relaxed);
            Ok(())
        },
    ))?;
    // Assign default security descriptor before the thread can be published
    // or returned; fail closed on pool exhaustion instead of leaving a null SD.
    if let Some(hooks) = THREAD_HOOKS.try_get() {
        // SAFETY: `held` is a live unpublished `THREAD_TYPE` object.
        if !unsafe { (hooks.on_create_sd)(held.as_ptr().cast(), false) } {
            return None;
        }
    }
    // SAFETY: `held` is a newly created live `Thread` that will unregister in `deleted`.
    unsafe { pi_register_thread(held.as_ptr()) };
    Some(held)
}

/// Register `THREAD_TYPE`'s `SafeBody` kind and delete procedure with the
/// object manager.
pub(crate) fn register_object_types() {
    // SAFETY: called once during single-threaded early boot before concurrent thread creation.
    unsafe {
        object::object::Kind::<Thread>::new().register(object::object::TypeProcedures {
            delete: Some(deleted),
            nk_private: true,
            delete_at_dispatch: true,
            ..Default::default()
        });
    }
}

/// Make the context this processor is running in its idle thread. Once
/// per processor, on `stack`, before anything else here is used.
pub(crate) fn init_cpu(stack: KernelStack) -> Result<(), &'static str> {
    let Some(held) = allocate(
        stack.bounds(),
        None,
        0,
        0,
        layout::state::RUNNING,
        true,
        false,
    ) else {
        // Boot/AP stack is currently active on this CPU; cannot free it on OOM.
        let _ = stack.leak();
        return Err("no memory for a thread");
    };
    // SAFETY: `held` is unpublished and exclusively owned here.
    unsafe { *held.stack.get() = Some(stack) };
    Thread::publish_cid(&held);
    let thread = held.into_typed_raw();
    arch::percpu()
        .dispatcher()
        .idle
        .store(thread, Ordering::Release);
    // SAFETY: `thread` is this processor's newly created idle thread.
    unsafe { set_current(thread) };
    Ok(())
}

/// The next ideal processor to hand out: threads are spread in turn.
// ATOMIC(stat): round-robin ideal-processor counter
static NEXT_IDEAL: AtomicU32 = AtomicU32::new(0);

/// Every processor: the affinity of a thread that may run anywhere.
pub(crate) const ANYWHERE: u64 = u64::MAX;

/// Create a thread that runs `entry(argument)` at `thread_priority` on
/// `affinity` in any active processor group, and make it ready.
fn create_thread_in_group(
    entry: Entry,
    argument: usize,
    thread_priority: u8,
    affinity: GroupAffinity,
    keep: bool,
) -> Result<*mut Thread, &'static str> {
    let held = new_thread_in_group(entry, argument, thread_priority, affinity, true)?;
    // Publish its CID and take the caller's reference before making it ready:
    // the thread may run and end at once.
    Thread::publish_cid(&held);
    if keep {
        let _ = held.clone().into_typed_raw();
    }
    let thread = held.into_typed_raw();
    // SAFETY: `thread` is live, whole, and on no queue.
    unsafe { make_ready(thread) };
    Ok(thread)
}

/// Create a thread that runs `entry(argument)` at `thread_priority` on
/// the processors in the mask `affinity` (Group 0), and make it ready. With
/// `keep`, the caller gets a reference of its own.
fn create_thread(
    entry: Entry,
    argument: usize,
    thread_priority: u8,
    affinity: u64,
    keep: bool,
) -> Result<*mut Thread, &'static str> {
    create_thread_in_group(
        entry,
        argument,
        thread_priority,
        GroupAffinity::new(0, affinity),
        keep,
    )
}

/// Create a thread as [`create_referenced`] does, but do not make it
/// ready or publish its CID yet: it is published and runs once [`Thread::begin`]
/// has started it, or never, if [`Thread::discard`] takes it back. For a creator
/// that has something to do that may fail before the thread may run.
pub(crate) fn create_unstarted(
    entry: Entry,
    argument: usize,
    thread_priority: u8,
    affinity: u64,
) -> Result<object::object::ObRef<Thread>, &'static str> {
    create_unstarted_unpublished(entry, argument, thread_priority, affinity)
}

/// Create an unstarted thread without publishing it in `PspCidTable` yet;
/// callers that assign a non-System process, TEB, or start address call
/// [`Thread::publish_cid`] after initialization completes.
pub(crate) fn create_unstarted_unpublished(
    entry: Entry,
    argument: usize,
    thread_priority: u8,
    affinity: u64,
) -> Result<object::object::ObRef<Thread>, &'static str> {
    create_unstarted_unpublished_in_group(
        entry,
        argument,
        thread_priority,
        GroupAffinity::new(0, affinity),
    )
}

/// Create an unstarted unpublished thread bound to `affinity` in any active
/// processor group.
pub(crate) fn create_unstarted_unpublished_in_group(
    entry: Entry,
    argument: usize,
    thread_priority: u8,
    affinity: GroupAffinity,
) -> Result<object::object::ObRef<Thread>, &'static str> {
    let self_ref = new_thread_in_group(entry, argument, thread_priority, affinity, true)?;
    let caller_ref = self_ref.clone();
    // Retain the thread's creation self-reference until `bury()` / `discard()`.
    let _ = self_ref.into_typed_raw();
    Ok(caller_ref)
}

/// Assign an unstarted thread to opaque OB `Process` body `process_ptr` with
/// process ID `pid`, taking an object reference on non-System processes
/// (released in [`deleted`]) and updating `MISC_FLAG_SYSTEM_THREAD`.
///
/// # Safety
/// `thread` came from [`create_unstarted`] and has not yet started;
/// `process_ptr` is a live OB `Process` body pointer whose PID is `pid`.
pub(crate) unsafe fn assign_process_raw(
    thread: &Thread,
    process_ptr: *mut core::ffi::c_void,
    pid: u64,
) {
    let old = thread
        .atomic_ptr(layout::field::PROCESS)
        .load(Ordering::Acquire);
    if old != process_ptr {
        let sys = THREAD_HOOKS
            .try_get()
            .map_or(core::ptr::null_mut(), |h| (h.system_process)());
        if process_ptr != sys {
            // SAFETY: `process_ptr` is a live OB `Process` body; transfer +1 ref to `thread`.
            let _ = unsafe { object::object::ObRef::new(process_ptr.cast()) }.into_raw();
        }
        if !old.is_null() && old != sys {
            // SAFETY: adopts and drops the referenced non-System OB `Process` body owned by `thread`.
            drop(unsafe { object::object::ObRef::adopt(old.cast()) });
        }
        thread
            .atomic_ptr(layout::field::PROCESS)
            .store(process_ptr, Ordering::Release);
        thread
            .atomic_ptr(layout::field::APC_STATE_PROCESS)
            .store(process_ptr, Ordering::Release);
        // SAFETY: `thread` is unstarted and exclusive to the caller.
        unsafe {
            thread
                .field_ptr(layout::field::CID)
                .cast::<u64>()
                .write(pid);
        }
        let flags = thread.atomic_u32(layout::field::MISC_FLAGS);
        if process_ptr != sys {
            flags.fetch_and(!layout::MISC_FLAG_SYSTEM_THREAD, Ordering::AcqRel);
        } else {
            flags.fetch_or(layout::MISC_FLAG_SYSTEM_THREAD, Ordering::AcqRel);
        }
    }
}

/// Set `KTHREAD.Teb` for a thread (and update the CPU's user GS base if this
/// is the running thread).
///
/// # Safety
/// `thread` is either the running thread or an unstarted thread.
pub(crate) unsafe fn set_teb(thread: &Thread, teb: u64) {
    thread
        .atomic_u64(layout::field::TEB)
        .store(teb, Ordering::Release);
    if core::ptr::eq(thread, current()) {
        arch::set_user_gs_base(teb);
    }
}

/// Set/get the active syscall `KEXCEPTION_FRAME` pointer on the running thread.
///
/// # Safety
/// `ef` must be `0` or the address of a live `KEXCEPTION_FRAME` on the running
/// thread's kernel stack that outlives this active syscall frame.
#[allow(dead_code)] // x86-64 user-syscall exception frame hook.
pub(crate) unsafe fn swap_active_ef(ef: u64) -> u64 {
    let Some(me) = CurrentThread::get() else {
        return 0;
    };
    let irq = arch::InterruptsOff::new();
    me.thread().active_ef.replace(&irq, ef)
}

/// Opaque pointer to the current thread's intrusive `OpenPacket` stack head.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct OpenPacketHead(pub(crate) *const u8);

impl OpenPacketHead {
    pub(crate) const NULL: Self = Self(core::ptr::null());

    #[inline]
    pub(crate) const fn is_null(self) -> bool {
        self.0.is_null()
    }

    #[inline]
    pub(crate) fn addr(self) -> usize {
        self.0.addr()
    }

    #[inline]
    pub(crate) const fn as_ptr(self) -> *const u8 {
        self.0
    }
}

/// Read the current thread's intrusive `OpenPacket` stack head.
pub(crate) fn open_packet_head() -> OpenPacketHead {
    let Some(me) = CurrentThread::get() else {
        return OpenPacketHead::NULL;
    };
    let irq = arch::InterruptsOff::new();
    OpenPacketHead(me.thread().open_packet_head.get(&irq))
}

/// Replace the current thread's intrusive `OpenPacket` stack head, returning
/// the previous head.
pub(crate) fn swap_open_packet_head(head: OpenPacketHead) -> OpenPacketHead {
    let Some(me) = CurrentThread::get() else {
        return OpenPacketHead::NULL;
    };
    let irq = arch::InterruptsOff::new();
    OpenPacketHead(me.thread().open_packet_head.replace(&irq, head.0))
}

/// Read the active syscall `KEXCEPTION_FRAME` pointer on the running thread.
#[allow(dead_code)] // x86-64 user-syscall exception frame hook.
pub(crate) fn active_ef() -> u64 {
    let Some(me) = CurrentThread::get() else {
        return 0;
    };
    let irq = arch::InterruptsOff::new();
    me.thread().active_ef.get(&irq)
}

/// Mark that the current syscall replaced the user context (`NtContinue` /
/// `NtRaiseException`) and must return via full `iretq` without overwriting `Rax`.
pub(crate) fn set_force_iret(v: bool) {
    if let Some(me) = CurrentThread::get() {
        let irq = arch::InterruptsOff::new();
        me.thread().force_iret.set(&irq, v);
    }
}

/// Read and clear the `force_iret` flag on the running thread.
pub(crate) fn take_force_iret() -> bool {
    let Some(me) = CurrentThread::get() else {
        return false;
    };
    let irq = arch::InterruptsOff::new();
    me.thread().force_iret.replace(&irq, false)
}

/// Read the running thread's saved user-mode debug registers.
#[allow(dead_code)]
pub(crate) fn debug_regs() -> arch::DebugRegs {
    let Some(me) = CurrentThread::get() else {
        return arch::DebugRegs::empty();
    };
    let irq = arch::InterruptsOff::new();
    me.thread().debug_regs.get(&irq)
}

/// Update the running thread's saved user-mode debug registers.
#[allow(dead_code)]
pub(crate) fn set_debug_regs(regs: arch::DebugRegs) {
    if let Some(me) = CurrentThread::get() {
        let irq = arch::InterruptsOff::new();
        me.thread().debug_regs.set(&irq, regs);
    }
}

/// Read the head of the running thread's active `KeSaveExtendedProcessorState`
/// chain (`XSTATE_SAVE.Prev` linked list).
pub(crate) fn xstate_save_head() -> *mut nk_ntabi::seh::x64::XSTATE_SAVE {
    let Some(me) = CurrentThread::get() else {
        return core::ptr::null_mut();
    };
    let irq = arch::InterruptsOff::new();
    me.thread().xstate_save_head.get(&irq)
}

/// Replace the head of the running thread's active `KeSaveExtendedProcessorState`
/// chain and return the previous head.
pub(crate) fn replace_xstate_save_head(
    next: *mut nk_ntabi::seh::x64::XSTATE_SAVE,
) -> *mut nk_ntabi::seh::x64::XSTATE_SAVE {
    let Some(me) = CurrentThread::get() else {
        return core::ptr::null_mut();
    };
    let irq = arch::InterruptsOff::new();
    me.thread().xstate_save_head.replace(&irq, next)
}

/// Read the active `KeUserModeCallback` frame pointer on the running thread.
pub(crate) fn callback_frame() -> *mut u8 {
    let Some(me) = CurrentThread::get() else {
        return core::ptr::null_mut();
    };
    let irq = arch::InterruptsOff::new();
    me.thread().callback_frame.get(&irq)
}

/// Record a pending `NtCallbackReturn` status on the running thread so the
/// syscall assembly exit transfers to `nk_callback_return` only after all
/// inner Rust frames have returned cleanly.
pub(crate) fn set_pending_callback_return(status: nk_ntabi::status::NTSTATUS) {
    let irq = arch::InterruptsOff::new();
    let encoded = (1u64 << 32) | u64::from(status.cast_unsigned());
    if let Some(me) = CurrentThread::get() {
        me.thread().pending_cb_return.set(&irq, encoded);
    }
}

/// Consume any pending `NtCallbackReturn` status recorded on the running thread.
pub(crate) fn take_pending_callback_return() -> Option<nk_ntabi::status::NTSTATUS> {
    let me = CurrentThread::get()?;
    let irq = arch::InterruptsOff::new();
    let raw = me.thread().pending_cb_return.replace(&irq, 0);
    #[expect(
        clippy::cast_possible_truncation,
        reason = "low 32 bits of pending_cb_return hold the encoded NTSTATUS"
    )]
    let status = (raw as u32).cast_signed();
    (raw != 0).then_some(status)
}

/// Set the active `KeUserModeCallback` frame pointer on the running thread.
///
/// # Safety
/// `frame` must be null or point to a live callback frame on the running
/// thread's kernel stack.
pub(crate) unsafe fn set_callback_frame(frame: *mut u8) {
    if let Some(me) = CurrentThread::get() {
        let irq = arch::InterruptsOff::new();
        me.thread().callback_frame.set(&irq, frame);
    }
}

/// Active kernel stack bounds `(base, top)` for the running thread.
#[allow(dead_code)] // Called by aarch64 user-mode trampoline and selftest.
pub(crate) fn active_stack_bounds() -> (u64, u64) {
    let me = CurrentThread::get().expect("active_stack_bounds before thread init");
    let s = active_stack(me.thread());
    (s.base, s.top)
}

/// Push a stack-allocated [`ShadowPinNode`] onto the current thread's intrusive
/// shadow-syscall pin list (lock-free, zero allocation, unbounded nesting).
///
/// # Safety
/// `node` must remain at a fixed stack address on the current thread until
/// popped by [`pop_shadow_pin`] or drained by [`drain_shadow_pins`] on exit.
pub(crate) unsafe fn push_shadow_pin(node: *mut ShadowPinNode) -> bool {
    let me = current();
    if me.is_null() {
        return false;
    }
    // SAFETY: `me` is the live running thread; only it accesses `shadow_pin_head`.
    let head = unsafe { (*me).shadow_pin_head.get() };
    // SAFETY: only the running thread accesses `shadow_pin_head`.
    let old = unsafe { head.read() };
    let prev_slot = node
        .wrapping_byte_add(core::mem::offset_of!(ShadowPinNode, prev))
        .cast::<*mut ShadowPinNode>();
    // SAFETY: caller guarantees `node` is valid stack storage on the current thread.
    unsafe { prev_slot.write(old) };
    // SAFETY: only the running thread accesses `shadow_pin_head`.
    unsafe { head.write(node) };
    true
}

/// Pop `node` from the top of the current thread's intrusive shadow-syscall
/// pin list, returning its pinned raw pointer if still linked.
///
/// # Safety
/// `node` must be the node pushed by the matching [`push_shadow_pin`] call.
pub(crate) unsafe fn pop_shadow_pin(node: *mut ShadowPinNode) -> Option<ShadowPin> {
    let me = current();
    if me.is_null() {
        return None;
    }
    // SAFETY: `me` is the live running thread; only it accesses `shadow_pin_head`.
    let head = unsafe { (*me).shadow_pin_head.get() };
    // SAFETY: only the running thread accesses `shadow_pin_head`.
    if unsafe { head.read() } != node {
        return None;
    }
    let prev_slot = node
        .wrapping_byte_add(core::mem::offset_of!(ShadowPinNode, prev))
        .cast::<*mut ShadowPinNode>();
    let raw_slot = node
        .wrapping_byte_add(core::mem::offset_of!(ShadowPinNode, raw))
        .cast::<*const core::ffi::c_void>();
    let session_slot = node
        .wrapping_byte_add(core::mem::offset_of!(ShadowPinNode, session))
        .cast::<*mut core::ffi::c_void>();
    // SAFETY: `node` is the top live stack node pushed by `push_shadow_pin`.
    let prev = unsafe { prev_slot.read() };
    // SAFETY: only the running thread accesses `shadow_pin_head`.
    unsafe { head.write(prev) };
    // SAFETY: `node` is live stack storage; clear its `prev` link on pop.
    unsafe { prev_slot.write(core::ptr::null_mut()) };
    // SAFETY: `node` is live stack storage on this thread.
    let raw = unsafe { raw_slot.read() };
    // SAFETY: `node` is live stack storage on this thread.
    let session = unsafe { session_slot.read() };
    Some(ShadowPin { raw, session })
}

/// Drain every remaining raw `(Arc<ShadowTable>, SessionRef)` pair from the
/// current thread's intrusive shadow-syscall pin list (called during thread
/// exit before the thread switches off its stack).
pub(crate) fn drain_shadow_pins(mut f: impl FnMut(ShadowPin)) {
    let me = current();
    if me.is_null() {
        return;
    }
    // SAFETY: `me` is the live running thread; only it accesses `shadow_pin_head`.
    let head = unsafe { (*me).shadow_pin_head.get() };
    // SAFETY: only the running thread accesses `shadow_pin_head`.
    let mut cur = unsafe { head.replace(core::ptr::null_mut()) };
    while !cur.is_null() {
        // SAFETY: `cur` is a live stack `ShadowPinNode` on this thread's stack.
        let ShadowPinNode { raw, session, prev } = unsafe { cur.read() };
        cur = prev;
        f(ShadowPin { raw, session });
    }
}

/// Private helper to operate on the running thread's `held_passive_ranks`
/// without exposing `&mut PassiveHeld` to arbitrary re-entrant closures.
fn with_passive_ranks_inner<R>(
    f: impl FnOnce(&mut crate::lib::kcore::PassiveHeld) -> R,
) -> Option<R> {
    let me = current();
    if me.is_null() {
        return None;
    }
    let _irq = arch::InterruptsOff::new();
    // SAFETY: `me` is the live running `Thread` on this processor.
    let slot = unsafe { (*me).held_passive_ranks.get() };
    // SAFETY: interrupts are disabled so neither an APC nor an ISR can re-enter
    // on this CPU, and `f` is a fixed leaf operation inside this module.
    let held = unsafe { &mut *slot };
    Some(f(held))
}

/// Record acquisition of passive lock `id` at `rank` on the running thread.
pub(crate) fn passive_ranks_enter(
    id: usize,
    rank: u8,
) -> Option<Result<(), crate::lib::kcore::PassiveViolation>> {
    with_passive_ranks_inner(|h| h.acquire(id, rank))
}

/// Record release of passive lock `id` on the running thread.
pub(crate) fn passive_ranks_leave(id: usize) {
    let _ = with_passive_ranks_inner(|h| h.release(id));
}

/// Whether the running thread currently holds ranked passive lock `id`.
pub(crate) fn passive_ranks_contains(id: usize) -> bool {
    with_passive_ranks_inner(|h| h.contains(id)).unwrap_or(false)
}

/// Highest passive lock rank held by the running thread, or `0` if none.
pub(crate) fn passive_ranks_max_rank() -> u8 {
    with_passive_ranks_inner(|h| h.max_rank()).unwrap_or(0)
}

/// Number of ranked passive locks currently held by the running thread.
pub(crate) fn passive_ranks_depth() -> usize {
    with_passive_ranks_inner(|h| h.depth()).unwrap_or(0)
}

/// Inspect or update the running thread's `APC_LEVEL` raised-IRQL stack.
/// Returns `None` during early boot before threading starts.
pub(super) fn with_apc_irql_stack<R>(
    f: impl FnOnce(&mut crate::lib::kcore::IrqlStack<16>) -> R,
) -> Option<R> {
    let me = current();
    if me.is_null() {
        return None;
    }
    let _irq = arch::InterruptsOff::new();
    // SAFETY: `me` is the live running thread on this CPU.
    let slot = unsafe { (*me).apc_irql_stack.get() };
    // SAFETY: interrupts are masked on this CPU so `apc_irql_stack` has exclusive access.
    let stack = unsafe { &mut *slot };
    Some(f(stack))
}

/// Record acquisition of a thread-affine NK Rust RAII guard on the current thread.
#[inline]
pub(crate) fn guard_enter() {
    let irq = arch::InterruptsOff::new();
    let me = current();
    if !me.is_null() {
        // SAFETY: `me` is the live running `Thread` on this CPU with interrupts masked.
        unsafe { (*me).live_guards.update(&irq, |n| n + 1) };
    }
}

/// Record drop of a thread-affine NK Rust RAII guard on the current thread.
#[inline]
pub(crate) fn guard_leave() {
    let irq = arch::InterruptsOff::new();
    let me = current();
    if !me.is_null() {
        // SAFETY: `me` is the live running `Thread` on this CPU with interrupts masked.
        let thread = unsafe { &*me };
        let prev = thread.live_guards.get(&irq);
        debug_assert!(prev > 0, "Thread::live_guards underflow");
        let new_depth = prev.saturating_sub(1);
        // Clamp `unwind_covered` down to `new_depth` (mirroring
        // `PerCpu::spin_guard_leave`), so dropping a covered guard early
        // neither leaves `live < covered` nor lets a subsequent uncovered
        // guard inherit the old baseline.
        thread.live_guards.set(&irq, new_depth);
        thread.unwind_covered.update(&irq, |c| c.min(new_depth));
    }
}

/// Current number of live thread-affine NK Rust RAII guards on the current
/// thread, using an already-held `InterruptsOff` witness.
#[inline]
pub(crate) fn live_guards_masked(irq: &arch::InterruptsOff) -> u32 {
    let me = current();
    if me.is_null() {
        0
    } else {
        // SAFETY: `me` is the live running `Thread` on this CPU with interrupts masked.
        u32::from(unsafe { (*me).live_guards.get(irq) })
    }
}

/// Current number of live thread-affine NK Rust RAII guards on the current thread.
#[inline]
pub(crate) fn live_guards() -> u32 {
    let irq = arch::InterruptsOff::new();
    live_guards_masked(&irq)
}

/// Current SEH-covered RAII guard baseline on the current thread, using an
/// already-held `InterruptsOff` witness.
#[inline]
pub(crate) fn unwind_covered_masked(irq: &arch::InterruptsOff) -> u32 {
    let me = current();
    if me.is_null() {
        0
    } else {
        // SAFETY: `me` is the live running `Thread` on this CPU with interrupts masked.
        u32::from(unsafe { (*me).unwind_covered.get(irq) })
    }
}

/// Snapshot the current thread's live RAII guard count and advance
/// `unwind_covered` to match it in one `InterruptsOff` lookup, returning
/// `(live, prev_covered)`.
#[inline]
pub(crate) fn cover_live_guards_masked(irq: &arch::InterruptsOff) -> (u32, u32) {
    let me = current();
    if me.is_null() {
        (0, 0)
    } else {
        // SAFETY: `me` is the live running `Thread` on this CPU with interrupts masked.
        let thread = unsafe { &*me };
        let live = thread.live_guards.get(irq);
        let prev = thread.unwind_covered.replace(irq, live);
        (u32::from(live), u32::from(prev))
    }
}

/// Clamp and restore the current thread's `unwind_covered` baseline to
/// `prev.min(live)` in one `InterruptsOff` lookup, returning `live`.
#[inline]
pub(crate) fn restore_unwind_covered_masked(irq: &arch::InterruptsOff, prev: u32) -> u32 {
    let me = current();
    if me.is_null() {
        0
    } else {
        // SAFETY: `me` is the live running `Thread` on this CPU with interrupts masked.
        let thread = unsafe { &*me };
        let live = thread.live_guards.get(irq);
        let clamped = u16::try_from(prev).unwrap_or(u16::MAX).min(live);
        thread.unwind_covered.set(irq, clamped);
        u32::from(live)
    }
}

/// Record entry into an external driver callback (`seh::call` or driver SEH
/// filter/finally) on the current thread.
#[inline]
pub(crate) fn enter_driver_call() {
    let irq = arch::InterruptsOff::new();
    let me = current();
    if !me.is_null() {
        // SAFETY: `me` is the live running `Thread` on this CPU with interrupts masked.
        unsafe {
            (*me)
                .driver_call_depth
                .update(&irq, |n| n.saturating_add(1))
        };
    }
}

/// Record normal or unwind exit from an external driver callback on the
/// current thread.
#[inline]
pub(crate) fn leave_driver_call() {
    let irq = arch::InterruptsOff::new();
    let me = current();
    if !me.is_null() {
        // SAFETY: `me` is the live running `Thread` on this CPU with interrupts masked.
        unsafe {
            (*me)
                .driver_call_depth
                .update(&irq, |n| n.saturating_sub(1))
        };
    }
}

/// Whether the current thread is executing inside an external driver callback.
#[inline]
pub(crate) fn in_driver_call() -> bool {
    let irq = arch::InterruptsOff::new();
    let me = current();
    if me.is_null() {
        false
    } else {
        // SAFETY: `me` is the live running `Thread` on this CPU with interrupts masked.
        unsafe { (*me).driver_call_depth.get(&irq) != 0 }
    }
}

/// Current scheduling priority of the running thread (`0` during early boot).
#[allow(
    dead_code,
    reason = "used by selftest PI checks and diagnostic queries"
)]
pub(crate) fn current_priority() -> u8 {
    let me = current();
    if me.is_null() {
        return 0;
    }
    // SAFETY: `me` is the live current `Thread`.
    unsafe { priority(me) }
}

/// The current thread's execution state flags.
pub(crate) fn execution_state() -> u32 {
    let irq = arch::InterruptsOff::new();
    CurrentThread::current().execution_state.get(&irq)
}

/// Swap the current thread's execution state flags
/// (`NtSetThreadExecutionState`), returning the previous flags.
pub(crate) fn swap_execution_state(new_flags: u32) -> u32 {
    let irq = arch::InterruptsOff::new();
    CurrentThread::current()
        .execution_state
        .replace(&irq, new_flags)
}

/// `NtWaitForAlertByThreadId` core: wait on the calling thread's per-thread alert
/// latch (used by `ntdll` SRW locks, condition variables, and `RtlWaitOnAddress`).
pub(crate) fn wait_for_alert_by_thread_id_captured(due: Option<i64>) -> NtResult {
    let me = CurrentThread::get().expect("wait_for_alert_by_thread_id before thread init");
    // Always use `USER_MODE` so process termination (`request_terminate`) wakes
    // a thread sleeping here even when invoked from kernel selftest threads.
    let st = me
        .thread()
        .tid_alert_event()
        .wait_as(due, super::PreviousMode::User, false);
    if st == 0 {
        Ok(NtSuccess::ALERTED)
    } else {
        NtSuccess::from_status(st as nk_ntabi::status::NTSTATUS)
    }
}

/// A new thread that will run `entry(argument)`, whole, on no queue
/// and, if `counted`, counted: not yet ready (Group 0 mask convenience wrapper).
fn new_thread(
    entry: Entry,
    argument: usize,
    thread_priority: u8,
    affinity: u64,
    counted: bool,
) -> Result<object::object::ObRef<Thread>, &'static str> {
    new_thread_in_group(
        entry,
        argument,
        thread_priority,
        GroupAffinity::new(0, affinity),
        counted,
    )
}

/// A new thread bound to `affinity` in any active processor group.
fn new_thread_in_group(
    entry: Entry,
    argument: usize,
    thread_priority: u8,
    affinity: GroupAffinity,
    counted: bool,
) -> Result<object::object::ObRef<Thread>, &'static str> {
    let topo = super::smp::topology();
    let online = super::smp::online_set();
    let clamped = topo.clamp_group_affinity(affinity, &online);
    if clamped.is_empty() {
        return Err("a thread's affinity names no running processor");
    }
    let allowed_set = topo.expand_group_affinity(clamped);
    // The ideal processor: the next in turn among those allowed.
    let turn = NEXT_IDEAL.fetch_add(1, Ordering::Relaxed);
    let ideal = sched::ideal_processor_set(&allowed_set, turn).unwrap_or(0);
    let _transition = crate::testhooks::UncountedTransition::begin(!counted);
    let mut stack = memory::stack::alloc().ok_or("no memory for a thread's stack")?;
    let initial_sp = arch::new_context(&mut stack, start);
    let Some(held) = allocate(
        stack.bounds(),
        Some(entry),
        argument,
        thread_priority,
        layout::state::INITIALIZED,
        false,
        counted,
    ) else {
        // SAFETY: kernel stack is no longer in use by any thread or CPU.
        unsafe { memory::stack::free(stack) };
        return Err("no memory for a thread");
    };
    if !counted {
        held.mark_uncounted_tracked();
    }
    let thread = held.as_ptr();
    // Nothing else has the thread yet; the stack is fresh.
    // SAFETY: `held` is exclusively owned unpublished `Thread` storage.
    unsafe { held.stack.get().write(Some(stack)) };
    // SAFETY: `thread` is exclusively owned unpublished `Thread` storage.
    unsafe {
        object_field!(thread, layout::START_ADDRESS, u64).write(entry as *const () as usize as u64);
    }
    held.set_affinity_fields(clamped);
    held.set_user_affinity_fields(clamped);
    let ideal_u32 = u32::try_from(ideal).unwrap_or(u32::MAX);
    let _ = held.set_ideal_processor(ideal_u32);
    let (ideal_group, ideal_num) = topo
        .number_from_index(ideal_u32)
        .unwrap_or((clamped.group, 0));
    held.set_user_ideal_processor_number(ideal_group, ideal_num);
    // SAFETY: `thread` is exclusively owned unpublished `Thread` storage.
    unsafe { object_field!(thread, layout::KERNEL_STACK, u64).write(initial_sp) };
    crate::testhooks::note_thread_created(counted);
    Ok(held)
}

/// Create a thread and forget it: it frees itself when it ends. The
/// pointer returned is for identification only.
pub(crate) fn create(
    entry: Entry,
    argument: usize,
    thread_priority: u8,
    affinity: u64,
) -> Result<*mut Thread, &'static str> {
    create_thread(entry, argument, thread_priority, affinity, false)
}

/// Create a thread pinned to flat processor index `cpu` (in any active group).
#[allow(dead_code)]
pub(crate) fn create_on_cpu(
    entry: Entry,
    argument: usize,
    thread_priority: u8,
    cpu: usize,
) -> Result<*mut Thread, &'static str> {
    let idx = u32::try_from(cpu).map_err(|_| "processor index out of range")?;
    let (group, num) = super::smp::topology()
        .number_from_index(idx)
        .ok_or("a thread's affinity names no running processor")?;
    create_thread_in_group(
        entry,
        argument,
        thread_priority,
        GroupAffinity::single(group, num),
        false,
    )
}

/// Create a thread as [`create`] does, one [`count`] does not count: an
/// executive worker thread, which the work queues make when work waits
/// and end when it has long been idle (`ex::work`).
pub(crate) fn create_uncounted(
    entry: Entry,
    argument: usize,
    thread_priority: u8,
    affinity: u64,
) -> Result<*mut Thread, &'static str> {
    let thread = create_uncounted_unstarted(entry, argument, thread_priority, affinity)?;
    Thread::begin(&thread);
    Ok(thread.as_ptr())
}

/// As [`create_uncounted`], but not yet published or made ready: the caller
/// records the thread in its pool state and then calls [`Thread::begin`], so
/// the thread cannot run or be observed in `PspCidTable` before its pool counts it.
pub(crate) fn create_uncounted_unstarted(
    entry: Entry,
    argument: usize,
    thread_priority: u8,
    affinity: u64,
) -> Result<object::object::ObRef<Thread>, &'static str> {
    let self_ref = new_thread(entry, argument, thread_priority, affinity, false)?;
    let caller_ref = self_ref.clone();
    // Retain the thread's creation self-reference until `bury()` / `discard()`.
    let _ = self_ref.into_typed_raw();
    Ok(caller_ref)
}

#[cfg(feature = "selftest")]
/// Create a thread and keep a reference to it, to wait for its end. The
/// caller drops the reference with `ob::object::dereference`.
pub(crate) fn create_referenced(
    entry: Entry,
    argument: usize,
    thread_priority: u8,
    affinity: u64,
) -> Result<*mut Thread, &'static str> {
    create_thread(entry, argument, thread_priority, affinity, true)
}

/// Lock-free atomic snapshot of `(idling, running_priority)` for processor
/// `number`, packed into one [`PeekU16`] written under that CPU's `Rank::Ready`
/// lock.
fn cpu_ready_state(number: usize) -> (bool, u8) {
    arch::percpu_of(number).map_or((false, u8::MAX), |p| {
        unpack_running_state(p.dispatcher().running_state.peek_acquire())
    })
}

/// Lock-free effective `(idling, effective_priority)` for fallback placement
/// after [`try_claim_idle_cpu`] found no unclaimed idle CPU: combines
/// `running_state` with `ready_mask` so an already-claimed idle CPU whose
/// reschedule IPI has not yet switched out of idle reports the priority of
/// its queued work instead of `(true, 0)`, preventing wake bursts from
/// stacking onto a single freshly-claimed CPU.
fn cpu_effective_state(number: usize) -> (bool, u8) {
    arch::percpu_of(number).map_or((false, u8::MAX), |p| {
        let disp = p.dispatcher();
        let (is_idle, running_prio) = unpack_running_state(disp.running_state.peek_acquire());
        let mask = disp.ready_mask.load(Ordering::Acquire);
        if mask != 0 {
            let queued_max = u8::try_from(31 - mask.leading_zeros()).unwrap_or(31);
            (false, running_prio.max(queued_max))
        } else {
            (is_idle, running_prio)
        }
    })
}

/// Whether processor `number` is running its idle thread.
fn idling(number: usize) -> bool {
    cpu_ready_state(number).0
}

/// Wake one idle processor among `allowed`, other than this one, so
/// that it looks for work to take.
fn wake_an_idle(allowed: GroupAffinity) {
    let me = pcr::current_processor() as usize;
    let allowed_set = super::smp::topology()
        .expand_group_affinity(allowed)
        .without(me);
    let target = try_claim_idle_cpu(&allowed_set, usize::MAX)
        .or_else(|| sched::idle_to_wake_set(&allowed_set, me, idling));
    if let Some(number) = target
        && let Some(there) = arch::percpu_of(number)
    {
        // The request outlives the interrupt: if that processor is
        // between looking for work and halting, it looks again.
        there
            .dispatcher()
            .switch_wanted
            .store(true, Ordering::Release);
        arch::ipi_send(number);
    }
}

/// Take a thread this processor may run from another processor's queues:
/// the best there that its affinity allows here, which need not be the
/// best there is. Uses each remote dispatcher's lock-free `ready_mask` to
/// skip empty queues without locking `Rank::Ready`.
fn steal() -> Option<*mut Thread> {
    let me = pcr::current_processor() as usize;
    let my_info = pcr::current_group_info();
    let my_group = u16::from(my_info.group);
    let my_bit = my_info.group_set_member;
    let processors = super::smp::online_count();
    for other in sched::steal_order(me, processors) {
        let Some(dispatcher) = arch::percpu_of(other).map(|p| p.dispatcher()) else {
            continue;
        };
        if dispatcher.ready_mask.load(Ordering::Acquire) == 0 {
            continue;
        }
        let mut ready = dispatcher.ready.lock();
        let affinity_matches = |link| {
            // SAFETY: queued threads are live and their affinity belongs to `ready`.
            let ga = unsafe { &*thread_of!(link) }.affinity();
            ga.group == my_group && (ga.mask & my_bit) != 0
        };
        // SAFETY: queued threads are live while `dispatcher.ready` is locked.
        let allowed = unsafe { ready.queues.first_where(affinity_matches) };
        let Some((link, level)) = allowed else {
            continue;
        };
        // SAFETY: `link` was just returned by `first_where` under `ready`.
        unsafe { ready.queues.remove(link, level) };
        dispatcher.sync_ready_summary(&ready);
        let thread = thread_of!(link);
        // SAFETY: `thread` was just removed from `ready` and is live.
        // SeqCst: pairs with `apply_priority`'s load(queued_on) Dekker check.
        unsafe { (*thread).queued_on.store(0, Ordering::SeqCst) };
        // SAFETY: `thread` is live and now owned by this processor.
        let next_proc = unsafe { next_processor(thread) };
        next_proc.store(u32::try_from(me).unwrap_or(u32::MAX), Ordering::Release);
        return Some(thread);
    }
    None
}

/// Periodic load balancer: when this processor has no queued ready work, pull
/// one affinity-compatible waiting thread from the most overloaded remote CPU
/// (`ready_count >= 2`) so busy CPUs do not leave queued work stranded on one
/// core while another core finishes its current slice.
fn balance_load(here: usize, dispatcher: &Dispatcher) {
    if dispatcher.ready_mask.load(Ordering::Acquire) != 0 {
        return;
    }
    let processors = super::smp::online_count();
    if processors < 2 {
        return;
    }
    let mut busiest: Option<(usize, u32)> = None;
    for other in sched::steal_order(here, processors) {
        let Some(other_disp) = arch::percpu_of(other).map(|p| p.dispatcher()) else {
            continue;
        };
        let count = other_disp.ready_count.load(Ordering::Acquire);
        if count >= 2 && busiest.is_none_or(|(_, best)| count > best) {
            busiest = Some((other, count));
        }
    }
    let Some((src_cpu, _)) = busiest else {
        return;
    };
    let Some(src_disp) = arch::percpu_of(src_cpu).map(|p| p.dispatcher()) else {
        return;
    };
    let my_info = pcr::current_group_info();
    let my_group = u16::from(my_info.group);
    let my_bit = my_info.group_set_member;
    let pulled = {
        let mut ready = src_disp.ready.lock();
        if ready.queues.count() < 2 {
            None
        } else {
            let affinity_matches = |link| {
                // SAFETY: queued threads are live under `src_disp.ready`.
                let ga = unsafe { &*thread_of!(link) }.affinity();
                ga.group == my_group && (ga.mask & my_bit) != 0
            };
            // SAFETY: queued threads are live under `src_disp.ready`.
            let found = unsafe { ready.queues.first_where(affinity_matches) };
            if let Some((link, level)) = found {
                // SAFETY: `link` was returned by `first_where` under `ready`.
                unsafe { ready.queues.remove(link, level) };
                src_disp.sync_ready_summary(&ready);
                let thread = thread_of!(link);
                // SAFETY: `thread` was just removed from `ready` and is live.
                // SeqCst: pairs with `apply_priority`'s load(queued_on) Dekker check.
                unsafe { (*thread).queued_on.store(0, Ordering::SeqCst) };
                Some(thread)
            } else {
                None
            }
        }
    };
    if let Some(thread) = pulled {
        // SAFETY: `thread` is live and now owned by `here`.
        unsafe { next_processor(thread) }
            .store(u32::try_from(here).unwrap_or(u32::MAX), Ordering::Release);
        let mut ready = dispatcher.ready.lock();
        // SAFETY: `ready` is `here`'s locked ready queue; `thread` is unlinked.
        unsafe { enqueue(&mut ready, here, thread, false) };
        dispatcher.sync_ready_summary(&ready);
        dispatcher.switch_wanted.store(true, Ordering::Release);
    }
}

/// Record what the thread's wait returned, where Windows keeps it.
///
/// # Safety
/// `thread` is the running thread.
pub(crate) unsafe fn set_wait_status(thread: *mut Thread, status: u32) {
    // SAFETY: per the contract.
    unsafe { object_field!(thread, layout::WAIT_STATUS, u64).write(u64::from(status)) };
}

/// Chain `thread`, just claimed asleep, in front of `next`.
///
/// # Safety
/// The caller claimed `thread` asleep and has not yet made it ready.
pub(crate) unsafe fn set_wake_link(thread: *mut Thread, next: *mut Thread) {
    // SAFETY: caller claimed `thread` asleep so `thread` is live and exclusively owned.
    let slot = unsafe { (*thread).wake_link.get() };
    // SAFETY: caller exclusively owns `wake_link` until `make_ready`.
    unsafe { slot.write(next) };
}

/// Unchain `thread`: the thread that was chained after it.
///
/// # Safety
/// As `set_wake_link`.
pub(crate) unsafe fn take_wake_link(thread: *mut Thread) -> *mut Thread {
    // SAFETY: caller claimed `thread` asleep so `thread` is live and exclusively owned.
    let slot = unsafe { (*thread).wake_link.get() };
    // SAFETY: caller exclusively owns `wake_link` until `make_ready`.
    unsafe { slot.replace(core::ptr::null_mut()) }
}

/// Give up the processor until a waker makes this thread ready, unless
/// one has already claimed it. Called at `DISPATCH_LEVEL` by a thread
/// whose wait has begun.
pub(crate) fn sleep() {
    dispatch(Leaving::Wait);
}

/// Whether this processor has threads waiting in its deferred-ready list.
#[inline]
pub(super) fn has_deferred_ready(irq: &arch::InterruptsOff) -> bool {
    !arch::percpu()
        .dispatcher()
        .local
        .deferred_head
        .get(irq)
        .is_null()
}

/// Immediately enqueue `thread` onto its chosen processor's ready queue and
/// notify that processor.
///
/// # Safety
/// `thread` is live, on no queue, and not running (or about to stop:
/// `swap_busy` set).
unsafe fn publish_ready(thread: *mut Thread) {
    // Runs at `<= DISPATCH_LEVEL` (ISRs defer via `make_ready` instead).
    let _irql =
        (irql::current() < irql::DISPATCH_LEVEL).then(|| irql::raise_to(irql::DISPATCH_LEVEL));
    // SAFETY: caller guarantees `thread` is live and on no queue.
    let thread_ref = unsafe { &*thread };
    let prio = thread_ref.priority();
    let ideal = thread_ref.ideal_processor() as usize;
    let allowed = super::smp::topology().expand_group_affinity(thread_ref.affinity());
    let (processor, claimed_idle) = match try_claim_idle_cpu(&allowed, ideal) {
        Some(cpu) => (cpu, true),
        None => (
            sched::place_preemptive_set(&allowed, ideal, prio, cpu_effective_state),
            false,
        ),
    };
    // SAFETY: `thread` is live and on no queue.
    let next_proc = unsafe { next_processor(thread) };
    next_proc.store(
        u32::try_from(processor).unwrap_or(u32::MAX),
        Ordering::Release,
    );
    let dispatcher = arch::percpu_of(processor)
        .expect("a thread for a processor that is not running")
        .dispatcher();
    let should_interrupt = {
        let mut ready = dispatcher.ready.lock();
        // SAFETY: `thread` is live and on no queue; state belongs to `ready` from here.
        unsafe { set_state(thread, layout::state::READY) };
        // SAFETY: `ready` is `processor`'s locked ready queue; `thread` is live and unlinked.
        let enqueued_prio = unsafe { enqueue(&mut ready, processor, thread, false) };
        dispatcher.sync_ready_summary(&ready);
        let (is_idle, running_prio) = unpack_running_state(dispatcher.running_state.get(&ready));
        claimed_idle || is_idle || enqueued_prio > running_prio
    };
    if should_interrupt {
        dispatcher.switch_wanted.store(true, Ordering::Release);
        if processor == pcr::current_processor() as usize {
            arch::self_interrupt(arch::DPC.0);
        } else {
            arch::interrupt_processor(processor, arch::DPC.0);
        }
    }
    drop(_irql);
}

/// Publish every thread deferred on this processor while it was at
/// `>= DISPATCH_LEVEL`. Called at `DISPATCH_LEVEL` with interrupts enabled
/// and no spinlocks held.
pub(super) fn flush_deferred_ready() {
    let dispatcher = arch::percpu().dispatcher();
    loop {
        let head = {
            let irq = arch::InterruptsOff::new();
            let head = dispatcher
                .local
                .deferred_head
                .replace(&irq, core::ptr::null_mut());
            if !head.is_null() {
                dispatcher
                    .local
                    .deferred_tail
                    .set(&irq, core::ptr::null_mut());
            }
            dispatcher.local.deferred_notified.set(&irq, false);
            head
        };
        if head.is_null() {
            return;
        }
        let mut cur = head;
        while !cur.is_null() {
            // SAFETY: `cur` is a live `Thread` on this CPU's detached deferred list.
            let slot = unsafe { (*cur).deferred_next.get() };
            // SAFETY: `slot` is exclusively owned by this CPU until `publish_ready`.
            let next = unsafe { slot.read() };
            // SAFETY: clear link before publishing `cur` to another CPU.
            unsafe { slot.write(core::ptr::null_mut()) };
            // SAFETY: `cur` is live, on no queue, and not running.
            unsafe { publish_ready(cur) };
            cur = next;
        }
    }
}

/// Arm this processor's deferred-ready self-interrupt flag under `irq` if not
/// already armed, returning `true` when the caller should issue the
/// `DISPATCH_LEVEL` self-interrupt.
#[inline]
pub(super) fn arm_deferred_notify(irq: &arch::InterruptsOff) -> bool {
    let local = &arch::percpu().dispatcher().local;
    !local.deferred_notified.get(irq) && {
        local.deferred_notified.set(irq, true);
        true
    }
}

/// Check under an existing `InterruptsOff` window whether this processor has
/// deferred-ready threads and is returning to an unguarded `>= DISPATCH_LEVEL`
/// caller outside a DPC; arms `deferred_notified` and returns `true` when the
/// caller should issue `arch::self_interrupt(arch::DPC.0)` after unmasking.
#[inline]
pub(super) fn should_notify_deferred_masked(irq: &arch::InterruptsOff) -> bool {
    let local = &arch::percpu().dispatcher().local;
    !local.deferred_head.get(irq).is_null()
        && !local.deferred_notified.get(irq)
        && !super::dpc::running_masked(irq)
        && super::percpu::PerCpu::held_depth(irq) == 0
        && super::percpu::PerCpu::irql_depth(irq) == 0
        && {
            local.deferred_notified.set(irq, true);
            true
        }
}

/// If this processor has deferred-ready threads and is returning to an
/// unguarded `>= DISPATCH_LEVEL` caller outside a DPC (e.g. a WDK driver that
/// raised `CR8` inline and may lower it inline without calling `KeLowerIrql`),
/// arm one `DISPATCH_LEVEL` self-interrupt so deferred wakes flush as soon as
/// `CR8` drops below `DISPATCH_LEVEL`.
#[inline]
pub(super) fn notify_deferred_if_unguarded() {
    let notify = {
        let irq = arch::InterruptsOff::new();
        should_notify_deferred_masked(&irq)
    };
    if notify {
        arch::self_interrupt(arch::DPC.0);
    }
}

/// Put `thread` on its target processor's ready queue (immediately when below
/// `DISPATCH_LEVEL`, or deferred on this processor's FIFO `deferred_ready`
/// list while at `>= DISPATCH_LEVEL` until IRQL drops below `DISPATCH_LEVEL`,
/// the current DPC returns, or this processor switches threads).
///
/// Deferring wakes at `>= DISPATCH_LEVEL` ensures a driver completion routine
/// that sets an event at `DISPATCH_LEVEL` cannot let the woken thread resume
/// on another CPU and unwind its stack frame before `io::irp::finish` queues
/// the completion special kernel APC.
///
/// # Safety
/// `thread` is live, on no queue, and not running (or about to stop:
/// `swap_busy` set).
pub(crate) unsafe fn make_ready(thread: *mut Thread) {
    if irql::current() >= irql::DISPATCH_LEVEL {
        let local = &arch::percpu().dispatcher().local;
        let notify = {
            let irq = arch::InterruptsOff::new();
            // SAFETY: caller guarantees `thread` is live and on no queue.
            let thread_slot = unsafe { (*thread).deferred_next.get() };
            // SAFETY: caller exclusively owns `thread` until published.
            unsafe { thread_slot.write(core::ptr::null_mut()) };
            let tail = local.deferred_tail.get(&irq);
            if tail.is_null() {
                local.deferred_head.set(&irq, thread);
            } else {
                // SAFETY: `tail` is the live last node on this CPU's deferred list.
                let tail_slot = unsafe { (*tail).deferred_next.get() };
                // SAFETY: interrupts are masked on the owning CPU.
                unsafe { tail_slot.write(thread) };
            }
            local.deferred_tail.set(&irq, thread);
            // Kernel spinlocks and `irql::Raised` guards flush synchronously
            // when dropping below `DISPATCH_LEVEL` (or arm this interrupt when
            // dropping back to an unguarded `>= DISPATCH_LEVEL` caller), and
            // `dpc::drain` flushes after each DPC routine. Only arm a DPC
            // self-interrupt directly here when no kernel guard or DPC owns
            // the current `>= DISPATCH_LEVEL` window.
            !local.deferred_notified.get(&irq)
                && !super::dpc::running_masked(&irq)
                && super::percpu::PerCpu::held_depth(&irq) == 0
                && super::percpu::PerCpu::irql_depth(&irq) == 0
                && {
                    local.deferred_notified.set(&irq, true);
                    true
                }
        };
        if notify {
            arch::self_interrupt(arch::DPC.0);
        }
        return;
    }
    // SAFETY: per caller contract.
    unsafe { publish_ready(thread) };
}

/// Whether this processor has been asked to reconsider what it runs.
pub(crate) fn switch_wanted() -> bool {
    arch::percpu()
        .dispatcher()
        .switch_wanted
        .load(Ordering::Acquire)
}

/// Reconsider what this processor runs. Called at `DISPATCH_LEVEL`, from
/// the end of an interrupt, with no lock held.
pub(crate) fn preempt() {
    arch::percpu()
        .dispatcher()
        .switch_wanted
        .store(false, Ordering::Release);
    dispatch(Leaving::Preempt);
}

impl Thread {
    /// Consume any pending cross-CPU quantum refill request on this thread's
    /// owner CPU (with interrupts masked). Returns `true` if refilled.
    #[inline]
    fn consume_quantum_reset(&self, irq: &arch::InterruptsOff) -> bool {
        if self.state_word.take_quantum_reset() {
            self.quantum.set(irq, QUANTUM_100NS);
            true
        } else {
            false
        }
    }
}

/// Called from the clock tick with current interrupt time `now_100ns`: charge
/// elapsed cycles and elapsed quantum time, and trigger preemption / aging
/// scans at fixed real-time intervals regardless of clock tick frequency.
pub(crate) fn tick(now_100ns: u64) {
    let irq = arch::InterruptsOff::new();
    let me = current();
    let dispatcher = arch::percpu().dispatcher();
    // Charge elapsed CPU cycles since the previous tick or context switch.
    let now = arch::counter();
    let prev = dispatcher.local.last_switch_counter.replace(&irq, now);
    if prev != 0 {
        let delta = now.saturating_sub(prev);
        // SAFETY: `me` is the live running thread on this CPU with interrupts off.
        let in_user = unsafe { object_field!(me, layout::PREVIOUS_MODE, i8).read() } != 0;
        // SAFETY: `me` is live and executing on this CPU.
        unsafe { charge_thread_cycles(me, delta, in_user) };
    }
    let prev_q = dispatcher.local.last_quantum_100ns.replace(&irq, now_100ns);
    let elapsed_100ns = if prev_q != 0 {
        now_100ns.saturating_sub(prev_q)
    } else {
        0
    };
    // SAFETY: `me` is the running thread on this CPU with interrupts masked.
    let me_ref = unsafe { &*me };
    let left = if me_ref.idle || me_ref.consume_quantum_reset(&irq) {
        QUANTUM_100NS
    } else {
        me_ref
            .quantum
            .update(&irq, |q| q.saturating_sub(elapsed_100ns))
    };
    let prev_age = dispatcher.local.last_age_100ns.get(&irq);
    let trigger_age = if prev_age == 0 {
        dispatcher.local.last_age_100ns.set(&irq, now_100ns);
        false
    } else if now_100ns.saturating_sub(prev_age) >= AGE_SCAN_INTERVAL_100NS {
        dispatcher.local.last_age_100ns.set(&irq, now_100ns);
        dispatcher.local.age_wanted.set(&irq, true);
        true
    } else {
        false
    };
    if left == 0 || trigger_age {
        dispatcher.switch_wanted.store(true, Ordering::Release);
    }
}

/// Scan this processor's ready queues for a starved dynamic-band thread
/// waiting longer than `STARVE_THRESHOLD_100NS` and boost it to priority 15
/// (matching Windows' balance-set anti-starvation boost).
///
/// Must be called at `DISPATCH_LEVEL` with no spin lock held.
fn age_starved_ready(dispatcher: &Dispatcher) {
    let now = super::time::interrupt_time();
    let candidate = {
        let ready = dispatcher.ready.lock();
        let predicate = |link| {
            // SAFETY: queued threads are live under `dispatcher.ready`.
            let t = unsafe { &*thread_of!(link) };
            let level = *t.queued_at.get(&ready);
            if level == 0 || level >= 15 {
                return false;
            }
            let since = *t.ready_since.get(&ready);
            since != 0 && now.saturating_sub(since) >= STARVE_THRESHOLD_100NS
        };
        // SAFETY: `dispatcher.ready` holds all links in `ready.queues` live.
        let found = unsafe { ready.queues.first_where(predicate) };
        found.and_then(|(link, _)| {
            // SAFETY: `link` came from a live queued thread under `dispatcher.ready`.
            unsafe { object::object::ObRef::<Thread>::try_new_typed(thread_of!(link)) }
        })
    };
    if let Some(tref) = candidate {
        tref.boost_to_floor_if_queued(15);
    }
}

/// Pick the next thread for this processor and switch to it. Called at
/// `DISPATCH_LEVEL` with no lock held. Returns (unless `Exit`) when the
/// calling thread next runs, possibly at once.
fn dispatch(leaving: Leaving) {
    {
        let irq = arch::InterruptsOff::new();
        let held = super::percpu::PerCpu::held_depth(&irq);
        let irql_guards = super::percpu::PerCpu::irql_depth(&irq);
        if held != 0 || irql_guards != 0 {
            crate::debug::bugcheck(format_args!(
                "ke::thread::dispatch: context switch with spin state held (locks={held}, irql_guards={irql_guards})"
            ));
        }
    }
    flush_deferred_ready();
    let me = current();
    let dispatcher = arch::percpu().dispatcher();
    // SAFETY: `me` is the live running thread on this processor.
    let me_ref = unsafe { &*me };
    let idle_thread = me_ref.idle;
    // Fuse `age_wanted` and `quantum_expired` checks into one `InterruptsOff`
    // window.
    let (age_due, quantum_expired) = {
        let irq = arch::InterruptsOff::new();
        let age_due = dispatcher.local.age_wanted.replace(&irq, false);
        let quantum_expired =
            !idle_thread && !me_ref.consume_quantum_reset(&irq) && me_ref.quantum.get(&irq) == 0;
        (age_due, quantum_expired)
    };
    if age_due {
        age_starved_ready(dispatcher);
        balance_load(pcr::current_processor() as usize, dispatcher);
    }
    // Decay any active dynamic priority boost by 1 when a thread's quantum
    // expires or when it voluntarily yields (`Leaving::Yield`, matching Windows'
    // `NtYieldExecution`), before taking the ready-queue lock (maintaining lock
    // rank order).
    if !idle_thread && (leaving == Leaving::Yield || quantum_expired) {
        // Fast atomic peek avoids taking `ObjectLock` when no boost is active;
        // mutation always happens under `ObjectLock`.
        let dec_slot = me_ref.atomic_u8(layout::field::PRIORITY_DECREMENT);
        if dec_slot.load(Ordering::Acquire) != 0 {
            let _lock = me_ref.lock_object();
            // SAFETY: `me` is the live running thread.
            let cur = unsafe { priority(me) };
            let base = me_ref.base_priority();
            let dec = dec_slot.load(Ordering::Relaxed);
            let pi_floor = me_ref.pi_floor.load(Ordering::Acquire);
            if let Some((raw_next, raw_dec)) = sched::decay_priority(base, cur, dec) {
                let next = raw_next.max(pi_floor);
                let next_dec = if next > raw_next {
                    next.saturating_sub(base)
                } else {
                    raw_dec
                };
                dec_slot.store(next_dec, Ordering::Release);
                if next != cur {
                    // SAFETY: `me` is the live running thread under `ObjectLock`.
                    let prio_slot = unsafe { priority_of(me) };
                    // SeqCst: pairs with `enqueue`'s store(queued_on)/load(priority) Dekker.
                    prio_slot.store(next, Ordering::SeqCst);
                }
            }
        }
    }
    // SAFETY: `me` is the running thread.
    let my_priority = unsafe { priority(me) };
    let here = pcr::current_processor() as usize;
    // A thread that changed its affinity (`set_affinity`) may be on a
    // processor it no longer allows: whatever brought it here, it moves.
    let my_info = pcr::current_group_info();
    let ga = me_ref.affinity();
    let allows = ga.group == u16::from(my_info.group) && (ga.mask & my_info.group_set_member) != 0;
    let leaving = leaving.or_move(idle_thread, allows);
    if idle_thread && leaving.vacates() {
        crate::debug::bugcheck(format_args!(
            "ke::thread::dispatch: idle thread {me:p} attempted to block/exit ({leaving:?})"
        ));
    }
    if leaving == Leaving::Wait {
        // Atomically transition `WaitPhase: InProgress -> Committed`, set
        // `SWAP_BUSY`, and transition `RunState: Running -> Waiting` in one
        // CAS on `state_word`. If a waker already claimed this wait, neither
        // `SWAP_BUSY` nor `RunState` changes and we return without sleeping.
        if !me_ref.state_word.commit() {
            return;
        }
        if me_ref
            .atomic_u8(layout::field::STATE)
            .compare_exchange(
                layout::state::RUNNING,
                layout::state::WAITING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            me_ref
                .atomic_u8(layout::field::RUNNING)
                .store(0, Ordering::Relaxed);
        }
    }
    let next = {
        let mut ready = dispatcher.ready.lock();
        if !idle_thread {
            dispatcher
                .running_state
                .set_release(&mut ready, pack_running_state(false, my_priority));
        }
        let spent = {
            let irq = arch::InterruptsOff::new();
            let now_100ns = super::time::interrupt_time();
            let prev_q = dispatcher.local.last_quantum_100ns.replace(&irq, now_100ns);
            if !idle_thread && prev_q != 0 {
                let elapsed = now_100ns.saturating_sub(prev_q);
                me_ref.quantum.update(&irq, |q| q.saturating_sub(elapsed));
            }
            !me_ref.consume_quantum_reset(&irq) && me_ref.quantum.get(&irq) == 0
        };
        let floor = leaving.floor(idle_thread, spent, my_priority);
        // SAFETY: queued threads are live.
        let taken = unsafe { dequeue(&mut ready.queues, floor) };
        if taken.is_some() {
            dispatcher.sync_ready_summary(&ready);
        }
        // Start a fresh quantum when the previous quantum expired, when the
        // thread is leaving the processor, or when a yield actually hands the
        // processor to another thread. Never reset the quantum on a no-op
        // `Leaving::Yield` that keeps running, or a spin-yielding thread would
        // never hit quantum expiry.
        if spent || leaving.vacates() || (taken.is_some() && leaving.new_turn(spent)) {
            let irq = arch::InterruptsOff::new();
            me_ref.quantum.set(&irq, QUANTUM_100NS);
        }
        let busy = taken.is_some_and(|thread| {
            // SAFETY: as above.
            unsafe { (*thread).state_word.is_swap_busy() }
        });
        let next = match taken {
            // Still leaving its last stack on another processor: only
            // the idle thread may wait for it.
            Some(thread) if !idle_thread && busy => {
                // SAFETY: as above; back at the front.
                unsafe { enqueue(&mut ready, here, thread, true) };
                dispatcher.sync_ready_summary(&ready);
                dispatcher.idle.load(Ordering::Acquire)
            }
            Some(thread) => thread,
            None if leaving.vacates() => dispatcher.idle.load(Ordering::Acquire),
            None if idle_thread => {
                drop(ready);
                match steal() {
                    Some(thread) => {
                        {
                            let mut ready = dispatcher.ready.lock();
                            // SAFETY: `thread` was just stolen exclusively for this CPU.
                            let prio = unsafe { priority(thread) };
                            dispatcher
                                .running_state
                                .set_release(&mut ready, pack_running_state(false, prio));
                        }
                        clear_cpu_idle(here);
                        me_ref.state_word.commit_switch_out(RunState::Ready);
                        // SAFETY: `me` is this processor's idle thread, on no queue.
                        unsafe { sync_abi_state(me, layout::state::READY) };
                        // SAFETY: `me` runs here and the other thread is ready to run here.
                        return unsafe { switch_to(me, thread) };
                    }
                    None => return,
                }
            }
            None => return,
        };
        // Publish the incoming thread's `(idling, running_priority)` under the
        // existing `ready` lock hold so `switch_to` never re-locks `ready`.
        // SAFETY: `next` is a live thread exclusively selected to run on this CPU.
        let next_idle = unsafe { (*next).idle };
        let next_prio = if next_idle {
            0
        } else {
            // SAFETY: `next` is a live thread exclusively selected to run on this CPU.
            unsafe { priority(next) }
        };
        dispatcher
            .running_state
            .set_release(&mut ready, pack_running_state(next_idle, next_prio));
        if next_idle {
            mark_cpu_idle(here);
        } else {
            clear_cpu_idle(here);
        }
        // From the moment `me` is on a queue another processor may want it:
        // publish `SWAP_BUSY` atomically alongside the departing run state.
        match leaving {
            Leaving::Exit => {
                me_ref.state_word.commit_switch_out(RunState::Terminated);
                // SAFETY: `me` is the live running thread transitioning to `TERMINATED`.
                unsafe { sync_abi_state(me, layout::state::TERMINATED) };
            }
            // `SWAP_BUSY` and `WAITING` were already published atomically by
            // `state_word.commit()`; do not clobber a concurrent waker's `READY`.
            Leaving::Wait => {}
            Leaving::Move => {
                me_ref.state_word.set_swap_busy();
            }
            _ if idle_thread => {
                me_ref.state_word.commit_switch_out(RunState::Ready);
                // SAFETY: `me` is this processor's idle thread.
                unsafe { sync_abi_state(me, layout::state::READY) };
            }
            _ => {
                me_ref.state_word.commit_switch_out(RunState::Ready);
                // SAFETY: `me` is the live running thread being requeued under `ready`.
                unsafe { sync_abi_state(me, layout::state::READY) };
                let front = leaving.requeue_in_front(spent);
                // The thread taken was chosen against the priority
                // this one came in with. If another processor has
                // raised it since, it found this thread on no queue
                // and left the rest to this processor: look again
                // once the switch is made.
                // SAFETY: `ready` is this processor's locked ready queue; `me` is live and unlinked.
                let requeued = unsafe { enqueue(&mut ready, here, me, front) };
                dispatcher.sync_ready_summary(&ready);
                if requeued > my_priority {
                    reconsider(here);
                }
            }
        }
        next
    };
    if leaving == Leaving::Move {
        // SAFETY: `me` is on no queue and about to stop: `swap_busy` is
        // set, so the processor that takes it waits for the switch.
        unsafe { publish_ready(me) };
    } else if !leaving.stops() && !idle_thread {
        // This thread is waiting now; a processor with nothing to do
        // may take it.
        wake_an_idle(me_ref.affinity());
    }
    // SAFETY: `me` runs here and the other thread is ready to run here.
    unsafe { switch_to(me, next) };
}

/// Leave `me`, already marked and queued as its leaving requires, for
/// `next`, which this processor took off a queue or is its idle thread.
///
/// # Safety
/// `me` is the running thread and `next` a live thread ready to run
/// here.
unsafe fn switch_to(me: *mut Thread, next: *mut Thread) {
    // A DPC routine runs on the processor's DPC stack, which the next DPC
    // will use: no thread can be left there. Only a routine that lowered
    // the IRQL gets this far.
    if super::dpc::running() {
        crate::debug::bugcheck(format_args!(
            "0x000000B8 ATTEMPTED_SWITCH_FROM_DPC: a thread switch while a DPC routine runs"
        ));
    }
    let dispatcher = arch::percpu().dispatcher();
    // `next` is this processor's to run; it may still be leaving its last stack,
    // and then `me` is the idle thread (see `dispatch`).
    // SAFETY: caller guarantees `next` is a live thread ready to run here.
    let next_ref = unsafe { &*next };
    while next_ref.state_word.is_swap_busy() {
        core::hint::spin_loop();
    }
    next_ref.consume_quantum_reset(&arch::InterruptsOff::new());
    // SAFETY: `me` is the live running thread on this CPU.
    if unsafe { (*me).idle } && !next_ref.idle {
        super::time::exit_idle();
    }
    // Mask interrupts across the per-CPU state commit (`PCR.CurrentThread`,
    // `TSS.RSP0`, `CR3`/`TTBR0`, user GS base, `XSTATE`, and `context_switch`)
    // so no hardware IRQ can observe a half-switched CPU context.
    // Brand-new threads re-enable interrupts in `start()` right after `xstate_restore`.
    let saved = arch::interrupts_off();
    {
        let irq = arch::InterruptsOff::new();
        let now = arch::counter();
        let prev = dispatcher.local.last_switch_counter.replace(&irq, now);
        if prev != 0 {
            let delta = now.saturating_sub(prev);
            // SAFETY: `me` is the live departing thread with interrupts masked.
            unsafe { charge_thread_cycles(me, delta, false) };
        }
        dispatcher
            .local
            .last_quantum_100ns
            .set(&irq, super::time::interrupt_time());
    }
    // SAFETY: `next` is a live thread transitioning to `RUNNING` on this CPU.
    unsafe { set_state(next, layout::state::RUNNING) };
    // SAFETY: `next` is now the running thread on this processor.
    unsafe { set_current(next) };
    let next_stack = active_stack(next_ref);
    // SAFETY: `next_stack` is `next`'s live kernel stack.
    unsafe { arch::set_kernel_stack(next_stack) };
    // SAFETY: `me` is the live departing thread.
    let old_proc =
        unsafe { object_field!(me, layout::APC_STATE_PROCESS, *mut core::ffi::c_void).read() };
    // SAFETY: `next` is the live incoming thread.
    let new_proc =
        unsafe { object_field!(next, layout::APC_STATE_PROCESS, *mut core::ffi::c_void).read() };
    if old_proc != new_proc
        && let Some(hooks) = THREAD_HOOKS.try_get()
    {
        // SAFETY: `new_proc` is `next`'s live owning `Process`.
        let root = unsafe { (hooks.process_page_table_root)(new_proc) };
        // SAFETY: `root` is `new_proc`'s valid page-table root physical address.
        unsafe { arch::switch_address_space(root) };
    }
    // SAFETY: `me` is the live departing thread.
    let old_teb = unsafe { object_field!(me, layout::TEB, u64).read() };
    // SAFETY: `next` is the live incoming thread.
    let new_teb = unsafe { object_field!(next, layout::TEB, u64).read() };
    // Always reload when switching to (or away from) a user thread: Ring 3
    // can zero its own GS/TPIDR_EL0 base, so `old_teb == new_teb` does not
    // guarantee the hardware register still holds `new_teb`.
    if new_teb != 0 || old_teb != 0 {
        arch::set_user_gs_base(new_teb);
    }
    dispatcher.local.previous.store(me, Ordering::Release);
    let switches = dispatcher
        .local
        .switches
        .load(Ordering::Relaxed)
        .wrapping_add(1);
    dispatcher.local.switches.store(switches, Ordering::Relaxed);
    // Idle threads never execute floating-point or SIMD instructions; skip
    // saving and restoring their XSTATE area across context switches.
    // SAFETY: `me` is the live departing thread.
    let me_idle = unsafe { (*me).idle };
    if !me_idle {
        // SAFETY: `me` is live and its `StateSaveArea` was initialized at allocation.
        let save_area = unsafe { object_field!(me, layout::STATE_SAVE_AREA, *mut u8).read() };
        // SAFETY: `save_area` is `me`'s aligned XSTATE save buffer.
        unsafe { arch::xstate_save(save_area) };
    }
    // SAFETY: `next` is live and its saved kernel stack pointer is valid.
    let next_sp = unsafe { object_field!(next, layout::KERNEL_STACK, u64).read() };
    // SAFETY: switching from `me`'s kernel stack to `next_sp` with interrupts masked.
    unsafe { arch::context_switch(object_field!(me, layout::KERNEL_STACK), next_sp) };
    // Running again, on whatever processor took this thread.
    if !me_idle {
        // SAFETY: `me` is live and its `StateSaveArea` was initialized at allocation.
        let restore_area = unsafe { object_field!(me, layout::STATE_SAVE_AREA, *mut u8).read() };
        // SAFETY: `restore_area` is `me`'s aligned XSTATE save buffer.
        unsafe { arch::xstate_restore(restore_area) };
    }
    arch::interrupts_restore(saved);
    after_switch();
    super::apc::switched_in();
}

/// The first thing a thread does when it gets a processor: release, or
/// bury, the thread that had it before.
fn after_switch() {
    let previous = arch::percpu()
        .dispatcher()
        .local
        .previous
        .swap(core::ptr::null_mut(), Ordering::AcqRel);
    if previous.is_null() {
        return;
    }
    // The previous thread is off its stack now. If it exited, nothing else
    // refers to it and it is on no queue.
    // SAFETY: `previous` is live until its self-reference is dropped below.
    let prev_ref = unsafe { &*previous };
    if prev_ref.state_word.run_state() == RunState::Terminated {
        let header = previous.cast::<DISPATCHER_HEADER>();
        // Its memory is about to be reused: nothing may still point
        // into it. A wait cancels its own timer, so this holds.
        // SAFETY: `prev_ref.timer()` is the exited thread's live `KTIMER`.
        let timer_pending = unsafe { super::timer::pending(prev_ref.timer()) };
        assert!(
            !timer_pending,
            "a thread exited with its wait timer pending"
        );
        // SAFETY: `previous` has exited and has not yet been freed.
        unsafe { super::mutex::check_none_held(previous) };
        let counted = prev_ref.counted;
        let _transition = crate::testhooks::UncountedTransition::begin(!counted);
        // SAFETY: `previous` has exited and is off its stack exclusively.
        let taken_stack = unsafe { (*prev_ref.stack.get()).take() };
        if let Some(stack) = taken_stack {
            // SAFETY: `previous` is permanently off `stack`.
            unsafe { memory::stack::free(stack) };
        }
        crate::testhooks::note_thread_stack_freed(counted, false);
        let segs = {
            let irq = arch::InterruptsOff::new();
            prev_ref.segments_state.replace(&irq, StackSegments::new())
        };
        let in_use = segs.segments.into_iter().map(|segment| segment.stack);
        for segment in in_use.chain(segs.stranded) {
            // SAFETY: `previous` has exited and no frame runs on `segment`.
            unsafe { memory::stack::free(segment) };
        }
        // It has ended: whoever waits for it may go on. They are
        // to find it gone, so the reference it held on itself while
        // it could run is dropped and it is counted out before its
        // lock is let go, which is when its end can first be seen.
        // Others may then drop the last reference at any moment:
        // `deleted` waits for the lock, so the block outlives this
        // hold of it.
        let (woken, buried) = {
            // SAFETY: `previous` is still alive while holding its own reference.
            let lock = unsafe { super::object::ObjectLock::take(header) };
            lock.set_signal_state(1);
            let woken = lock.satisfy();
            // SAFETY: releasing `previous`'s creation self-reference unless it is the last.
            let buried = unsafe { object::object::dereference_unless_last(previous.cast()) };
            if buried && counted {
                crate::testhooks::note_counted_thread_buried();
            }
            (woken, buried)
        };
        woken.ready();
        if !buried {
            // Its own reference was the only one: nobody holds the
            // thread to see it end. Counted out once the memory is
            // back, for whoever waits for the count to fall.
            // SAFETY: adopts and drops `previous`'s sole remaining self-reference.
            drop(unsafe { object::object::ObRef::<Thread>::adopt_typed(previous) });
            if counted {
                crate::testhooks::note_counted_thread_buried();
            }
        }
    } else {
        prev_ref.state_word.clear_swap_busy();
    }
}

/// The object manager's call when the last reference to a thread has
/// gone. The processor that buried the thread may have dropped the
/// thread's own reference a moment ago and still hold the thread's
/// lock (`after_switch`): the block is not freed under it.
///
/// # Safety
/// `body` is a thread object nothing refers to any more.
pub(crate) unsafe extern "C" fn deleted(body: *mut core::ffi::c_void) {
    if let Some(hooks) = THREAD_HOOKS.try_get() {
        (hooks.on_delete_silo)(body.addr());
    }
    let thread = body.cast::<Thread>();
    // SAFETY: `thread` is live until `deleted` finishes.
    unsafe { pi_unregister_thread(thread) };
    // Synchronize with `after_switch()`, which holds `ObjectLock` while
    // dropping the thread's own reference via `dereference_unless_last`.
    let (leftover_wf, tid, proc_ptr, uncounted) = {
        // SAFETY: `body` is live until `deleted` returns and `drop_in_place` runs below.
        let th = unsafe { &*thread };
        drop(th.lock_object());
        let leftover_wf = th.take_worker_factory_on_exit();
        if let Some(hooks) = THREAD_HOOKS.try_get() {
            // SAFETY: `body` is a live `Thread` object being torn down by its delete procedure.
            unsafe { (hooks.on_delete_security)(body) };
        }
        // SAFETY: `thread` is exclusively owned during teardown.
        let tid = unsafe { object_field!(thread, layout::CID, [u64; 2]).read() }[1];
        let proc_slot = object_field!(thread, layout::PROCESS, *mut core::ffi::c_void);
        // SAFETY: `thread` is exclusively owned during teardown.
        let proc_ptr = unsafe { proc_slot.read() };
        // SAFETY: `thread` is exclusively owned during teardown.
        unsafe { proc_slot.write(core::ptr::null_mut()) };
        let uncounted = th.take_uncounted_tracked();
        (leftover_wf, tid, proc_ptr, uncounted)
    };
    // SAFETY: all shared borrows of `thread` have ended and refcount is zero.
    unsafe { core::ptr::drop_in_place(thread) };
    drop(leftover_wf);
    if let Some(hooks) = THREAD_HOOKS.try_get() {
        (hooks.on_remove_cid)(tid);
        if !proc_ptr.is_null() && proc_ptr != (hooks.system_process)() {
            // SAFETY: adopts and drops the live `Process` reference owned by this thread.
            drop(unsafe { object::object::ObRef::adopt(proc_ptr.cast()) });
        }
    }
    if uncounted {
        crate::testhooks::note_uncounted_thread_deleted();
    }
}

/// Where a new thread begins.
extern "C" fn start() -> ! {
    // SAFETY: `current()` is a live thread whose `StateSaveArea` was initialized at allocation.
    let save_area = unsafe { object_field!(current(), layout::STATE_SAVE_AREA, *mut u8).read() };
    // SAFETY: `save_area` is this thread's aligned XSTATE save buffer.
    unsafe { arch::xstate_restore(save_area) };
    // `switch_to` masked interrupts across the context switch; unmask now that
    // `XSTATE` and per-CPU state are fully committed for this new thread.
    // SAFETY: new thread entry holds no masked-IRQ guard.
    unsafe { arch::enable_interrupts() };
    after_switch();
    super::apc::switched_in();
    irql::lower(irql::PASSIVE_LEVEL);
    let me = current();
    // SAFETY: `me` is the live running thread; `entry` and `argument` were written at creation.
    let me_ref = unsafe { &*me };
    let (entry, argument) = (me_ref.entry, me_ref.argument);
    if let Some(entry) = entry {
        entry(argument);
    }
    // SAFETY: thread entry returned cleanly; no Rust guards or stack frames remain live.
    unsafe { exit() }
}

/// Let threads of this thread's priority or above run, if any are ready.
pub(crate) fn yield_now() {
    let old = irql::raise(irql::DISPATCH_LEVEL);
    dispatch(Leaving::Yield);
    irql::lower(old);
}

/// The IRQL a thread changes its affinity at: `DISPATCH_LEVEL`, so that
/// it stays on one processor meanwhile. Returns the caller's.
fn hold_processor(what: &str) -> u8 {
    let old = irql::current();
    if old > irql::DISPATCH_LEVEL {
        crate::debug::bugcheck(format_args!(
            "0x0000000A IRQL_NOT_LESS_OR_EQUAL: {what} at IRQL {old}"
        ));
    }
    // SAFETY: the running thread exists.
    if unsafe { (*current()).idle } {
        crate::debug::bugcheck(format_args!("{what} on a processor's idle thread"));
    }
    // SAFETY: `hold_processor` verified `old <= DISPATCH_LEVEL`; restored by `set_affinity`.
    unsafe { arch::set_irql(irql::DISPATCH_LEVEL) };
    old
}

/// Migrate the calling thread if `affinity` is `Some` and no longer allows its
/// current processor, then restore IRQL `old`. Called at `DISPATCH_LEVEL` with
/// no dispatcher `ObjectLock` held.
///
/// If the thread is on a processor the affinity does not allow, it
/// moves: before this returns if `old` is below `DISPATCH_LEVEL`,
/// otherwise as soon as its IRQL falls below that, as on Windows.
fn finish_affinity_change(affinity: Option<GroupAffinity>, old: u8) {
    if let Some(affinity) = affinity {
        let my_info = pcr::current_group_info();
        let allowed_here = affinity.group == u16::from(my_info.group)
            && (affinity.mask & my_info.group_set_member) != 0;
        if !allowed_here {
            if old < irql::DISPATCH_LEVEL {
                dispatch(Leaving::Yield);
            } else {
                // At the end of the DISPATCH-level interrupt, which arrives
                // when the IRQL allows.
                arch::percpu()
                    .dispatcher()
                    .switch_wanted
                    .store(true, Ordering::Release);
                arch::self_interrupt(arch::DPC.0);
            }
        }
    }
    irql::lower(old);
}

/// Restrict the calling thread's system affinity to `given`, returning
/// `(effective_mask, previous_affinity)`.
pub(crate) fn set_system_group_affinity(given: GROUP_AFFINITY) -> (Option<u64>, GROUP_AFFINITY) {
    let topo = super::smp::topology();
    let online = super::smp::online_set();
    let new = sched::system_group_affinity(
        GroupAffinity::from_abi(given),
        given.Reserved,
        &topo,
        &online,
    );
    let old = hold_processor("KeSetSystemGroupAffinityThread");
    // SAFETY: the running thread.
    let me_ref = unsafe { &*current() };
    let before = me_ref.with_object_state(|_| {
        let was_active = me_ref
            .misc_flags()
            .fetch_or(layout::MISC_FLAG_SYSTEM_AFFINITY_ACTIVE, Ordering::AcqRel)
            & layout::MISC_FLAG_SYSTEM_AFFINITY_ACTIVE
            != 0;
        let before = if was_active {
            me_ref.affinity().to_abi()
        } else {
            GROUP_AFFINITY {
                Mask: 0,
                Group: 0,
                Reserved: [0; 3],
            }
        };
        if let Some(ga) = new {
            let allowed = topo.expand_group_affinity(ga);
            let ideal = u32::try_from(sched::ideal_within_set(
                &allowed,
                me_ref.ideal_processor() as usize,
            ))
            .unwrap_or(u32::MAX);
            me_ref.set_affinity_fields(ga);
            let _ = me_ref.set_ideal_processor(ideal);
        }
        before
    });
    finish_affinity_change(new.map(|_| me_ref.affinity()), old);
    (new.map(|ga| ga.mask), before)
}

/// Restore the calling thread's affinity to `given` (zero mask reverts to
/// user affinity), returning the effective mask if a system affinity was restored.
pub(crate) fn revert_to_user_group_affinity(given: GROUP_AFFINITY) -> Option<u64> {
    // SAFETY: the running thread.
    let me_ref = unsafe { &*current() };
    if me_ref.misc_flags().load(Ordering::Acquire) & layout::MISC_FLAG_SYSTEM_AFFINITY_ACTIVE == 0 {
        return None;
    }
    let topo = super::smp::topology();
    let online = super::smp::online_set();
    let old = hold_processor("KeRevertToUserGroupAffinityThread");
    let (changed, ret) = me_ref.with_object_state(|_| {
        let active = me_ref.misc_flags().load(Ordering::Acquire)
            & layout::MISC_FLAG_SYSTEM_AFFINITY_ACTIVE
            != 0;
        match sched::revert_group_affinity(
            active,
            GroupAffinity::from_abi(given),
            given.Reserved,
            &topo,
            &online,
        ) {
            sched::GroupRevert::Nothing => (false, None),
            sched::GroupRevert::ToUser => {
                me_ref
                    .misc_flags()
                    .fetch_and(!layout::MISC_FLAG_SYSTEM_AFFINITY_ACTIVE, Ordering::AcqRel);
                let own = me_ref.user_affinity();
                let ideal = me_ref.user_ideal_processor_index();
                me_ref.set_affinity_fields(own);
                let _ = me_ref.set_ideal_processor(ideal);
                (true, None)
            }
            sched::GroupRevert::To(ga) => {
                let allowed = topo.expand_group_affinity(ga);
                let ideal = u32::try_from(sched::ideal_within_set(
                    &allowed,
                    me_ref.ideal_processor() as usize,
                ))
                .unwrap_or(u32::MAX);
                me_ref.set_affinity_fields(ga);
                let _ = me_ref.set_ideal_processor(ideal);
                (true, Some(ga.mask))
            }
        }
    });
    finish_affinity_change(changed.then(|| me_ref.affinity()), old);
    ret
}

/// Fast lock-free check: true if the calling thread is currently associated
/// with any `KQUEUE` or external concurrency-limited queue (e.g. `IoCompletion`).
#[inline]
pub(super) fn has_active_queue() -> bool {
    let me = current();
    if me.is_null() {
        return false;
    }
    // SAFETY: `me` is the live running thread.
    let me_ref = unsafe { &*me };
    !me_ref.queue.peek_acquire().is_null() || !me_ref.ext_queue.peek_acquire().is_null()
}

/// Active `KQUEUE` currently associated with the calling thread.
pub(crate) fn active_queue() -> *mut nk_ntabi::ke::KQUEUE {
    let me = current();
    if me.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: `me` is the live running thread.
    unsafe { (*me).queue.peek_acquire() }
}

/// Record the calling thread's active `KQUEUE` association under `QUEUE_ATTACH_LOCK`.
///
/// # Safety
/// `queue` must be null or point to a live `KQUEUE` whose `ObjectLock` guards
/// this thread's membership until cleared or `KeRundownQueue` detaches it.
pub(super) unsafe fn set_active_queue(
    attach: &mut super::spinlock::Guard<'_, super::queue::QueueAttachState>,
    queue: *mut nk_ntabi::ke::KQUEUE,
    slot_held: bool,
) {
    let me = current();
    if !me.is_null() {
        // SAFETY: `me` is the live running thread.
        let me_ref = unsafe { &*me };
        me_ref.queue.set_release(attach, queue);
        me_ref.queue_slot_held.set(attach, slot_held);
    }
}

/// Whether the calling thread currently holds a live concurrency slot on its
/// associated `KQUEUE` or external queue (under `QUEUE_ATTACH_LOCK`).
pub(super) fn queue_slot_held(
    attach: &super::spinlock::Guard<'_, super::queue::QueueAttachState>,
) -> bool {
    let me = current();
    if me.is_null() {
        return false;
    }
    // SAFETY: `me` is the live running thread.
    unsafe { (*me).queue_slot_held.read(attach) }
}

/// Update whether the calling thread holds a live concurrency slot under
/// `QUEUE_ATTACH_LOCK`.
pub(super) fn set_queue_slot_held(
    attach: &mut super::spinlock::Guard<'_, super::queue::QueueAttachState>,
    held: bool,
) {
    let me = current();
    if !me.is_null() {
        // SAFETY: `me` is the live running thread.
        unsafe { (*me).queue_slot_held.set(attach, held) };
    }
}

/// Read the calling thread's external concurrency queue `(ptr, ops)` under
/// `QUEUE_ATTACH_LOCK`, if any.
pub(super) fn active_ext_queue(
    attach: &super::spinlock::Guard<'_, super::queue::QueueAttachState>,
) -> Option<(
    *mut core::ffi::c_void,
    &'static super::queue::ConcurrencyOps,
)> {
    let me = current();
    if me.is_null() {
        return None;
    }
    // SAFETY: `me` is the live running thread.
    let me_ref = unsafe { &*me };
    let ptr = me_ref.ext_queue.get(attach);
    if ptr.is_null() {
        return None;
    }
    me_ref.ext_queue_ops.read(attach).map(|ops| (ptr, ops))
}

/// Update the calling thread's external concurrency queue association under
/// `QUEUE_ATTACH_LOCK`.
///
/// # Safety
/// When `ext` is `Some((ptr, ops))`, `ptr` must remain live until detached via
/// `detach_external_thread` or thread exit.
pub(super) unsafe fn set_active_ext_queue(
    attach: &mut super::spinlock::Guard<'_, super::queue::QueueAttachState>,
    ext: Option<(
        *mut core::ffi::c_void,
        &'static super::queue::ConcurrencyOps,
    )>,
    slot_held: bool,
) {
    let me = current();
    if !me.is_null() {
        // SAFETY: `me` is the live running thread.
        let me_ref = unsafe { &*me };
        match ext {
            Some((ptr, ops)) => {
                me_ref.ext_queue.set_release(attach, ptr);
                me_ref.ext_queue_ops.set(attach, Some(ops));
                me_ref.queue_slot_held.set(attach, slot_held);
            }
            None => {
                me_ref.ext_queue.set_release(attach, core::ptr::null_mut());
                me_ref.ext_queue_ops.set(attach, None);
                me_ref.queue_slot_held.set(attach, false);
            }
        }
    }
}

/// Detach `thread` from external queue `expected_ptr` during that queue's
/// teardown under `QUEUE_ATTACH_LOCK`.
///
/// # Safety
/// `thread` must point to a live `Thread` currently tracked by `expected_ptr`.
pub(super) unsafe fn clear_ext_queue_on_thread(
    attach: &mut super::spinlock::Guard<'_, super::queue::QueueAttachState>,
    thread: *mut Thread,
    expected_ptr: *mut core::ffi::c_void,
) {
    // SAFETY: caller guarantees `thread` is live while `QUEUE_ATTACH_LOCK` is held.
    let th = unsafe { &*thread };
    if th.ext_queue.get(attach) == expected_ptr {
        th.ext_queue.set_release(attach, core::ptr::null_mut());
        th.ext_queue_ops.set(attach, None);
        th.queue_slot_held.set(attach, false);
    }
}

/// Pointer to the calling thread's `KTHREAD.QueueListEntry` (owned by `ke::queue`
/// under the associated queue's `ObjectLock`).
pub(crate) fn queue_link_ptr() -> *mut nk_ntabi::ke::LIST_ENTRY {
    let me = CurrentThread::get().expect("queue_link_ptr before thread init");
    me.thread().field_ptr(layout::field::QUEUE_LIST_ENTRY)
}

/// Recover the owning `Thread` from a `QueueListEntry` pointer and clear its active
/// `KQUEUE` association (used by `KeRundownQueue` under `QUEUE_ATTACH_LOCK`
/// and the queue's `ObjectLock`).
///
/// # Safety
/// `link` must point to the `QueueListEntry` field of a live `Thread`.
pub(super) unsafe fn clear_queue_from_link(
    attach: &mut super::spinlock::Guard<'_, super::queue::QueueAttachState>,
    link: *mut nk_ntabi::ke::LIST_ENTRY,
) {
    let off = layout::QUEUE_LIST_ENTRY;
    let th = link.wrapping_byte_sub(off).cast::<Thread>();
    // SAFETY: caller guarantees `link` points to the `QueueListEntry` of a live `Thread`.
    let th_ref = unsafe { &*th };
    th_ref.queue.set_release(attach, core::ptr::null_mut());
    th_ref.queue_slot_held.set(attach, false);
}

/// End the calling thread.
///
/// # Safety
/// The caller must hold zero live NK RAII guards (`live_guards() == 0`),
/// zero processor spinlock guards, zero ranked passive locks, zero active
/// `KeUserModeCallback` frames (`callback_frame().is_null()`), and zero
/// stack-linked objects on any live Rust frame above this call, because
/// `exit()` switches away permanently without running destructors.
pub(crate) unsafe fn exit() -> ! {
    irql::expect_passive("thread exit");
    let live = live_guards();
    let spin = {
        let _irq = arch::InterruptsOff::new();
        super::percpu::PerCpu::spin_guard_depth()
    };
    let passive = passive_ranks_depth();
    let apc_irql = with_apc_irql_stack(|s| s.depth()).unwrap_or(0);
    let cb_active = !callback_frame().is_null();
    if live != 0 || spin != 0 || passive != 0 || apc_irql != 0 || cb_active {
        crate::debug::bugcheck(format_args!(
            "0x00000139 KERNEL_SECURITY_CHECK_FAILURE: thread::exit with live state \
             (live_guards={live}, spin_guards={spin}, passive_ranks={passive}, \
              apc_irql={apc_irql}, callback_active={cb_active})"
        ));
    }
    if let Some(hooks) = THREAD_HOOKS.try_get() {
        (hooks.on_exit_shadow)();
        (hooks.on_exit_power)();
    }
    super::suspend::on_thread_exit();
    super::queue::thread_exit();
    if let Some(hooks) = THREAD_HOOKS.try_get() {
        // SAFETY: cancelling any IRPs queued to this exiting thread at PASSIVE_LEVEL.
        unsafe { (hooks.on_exit_io)(current()) };
    }
    super::apc::rundown();
    // SAFETY: raising to `DISPATCH_LEVEL` for final thread exit into dispatcher.
    unsafe { arch::set_irql(irql::DISPATCH_LEVEL) };
    dispatch(Leaving::Exit);
    unreachable!("a thread that exited ran again")
}

/// What a processor does when it has nothing else to do: run whatever
/// becomes ready, and otherwise wait for an interrupt.
pub(crate) fn idle_loop() -> ! {
    let dispatcher = arch::percpu().dispatcher();
    loop {
        // Cleared before looking: a request that arrives while this
        // processor looks, or after, is still there when it has looked.
        dispatcher.switch_wanted.store(false, Ordering::Release);
        yield_now();
        // An interrupt between deciding to halt and halting would be
        // slept through, so decide with interrupts off — but never spin
        // on `ready.lock()` with interrupts masked (a remote holder may be
        // preempted into an `IPI_LEVEL` broadcast waiting on this CPU).
        let mask = arch::interrupts_off();
        if let Some(ready) = dispatcher.ready.try_lock() {
            let has_deferred = {
                let irq = arch::InterruptsOff::new();
                has_deferred_ready(&irq)
            };
            let halt = ready.queues.highest().is_none()
                && !dispatcher.switch_wanted.load(Ordering::Acquire)
                && !has_deferred;
            if halt {
                mark_cpu_idle(pcr::current_processor() as usize);
            }
            drop(ready);
            if halt {
                super::time::enter_idle();
                arch::wait_for_interrupt(mask);
                continue;
            }
        }
        arch::interrupts_restore(mask);
        let has_deferred = {
            let irq = arch::InterruptsOff::new();
            has_deferred_ready(&irq)
        };
        if has_deferred {
            let _d = irql::raise_to(irql::DISPATCH_LEVEL);
            flush_deferred_ready();
        }
    }
}

/// Have processor `number` reconsider what it runs, at the end of a
/// `DISPATCH_LEVEL` interrupt (`DPC`). Sending `DPC` rather than an
/// `IPI_LEVEL` interrupt lets hardware coalesce redundant preemption requests
/// while the target is already at `>= DISPATCH_LEVEL` and prevents priority-
/// churn storms from starving remote `CLOCK_LEVEL` timer interrupts.
fn reconsider(number: usize) {
    let Some(there) = arch::percpu_of(number) else {
        return;
    };
    there
        .dispatcher()
        .switch_wanted
        .store(true, Ordering::Release);
    if number == pcr::current_processor() as usize {
        arch::self_interrupt(arch::DPC.0);
    } else {
        arch::interrupt_processor(number, arch::DPC.0);
    }
}

/// Give `thread` the priority `new` in place of `old`, wherever the
/// thread is: running here or on another processor, on a ready queue,
/// waiting, or on its way between those.
///
/// The priority is written first and the queue looked for second; a
/// processor queueing the thread does the two in the other order
/// (`enqueue`). A thread found queued is moved to the back of its new
/// priority's queue under that queue's lock, and its processor looks
/// again. A thread found on no queue is running, waiting or about to
/// be queued, and whoever queues it next reads the new priority; if it
/// was lowered, the processor it runs on is asked to look for a better
/// thread. That processor is read without a lock and may be out of
/// date for a thread that is just then moving: the thread then gives
/// way at its next clock tick instead of at once.
///
/// # Safety
/// `thread` is a live thread whose lock (its header's) the caller
/// holds, at `DISPATCH_LEVEL`.
pub(super) unsafe fn apply_priority(thread: *mut Thread, old: u8, new: u8) {
    let is_current = thread == current();
    // SAFETY: caller holds `thread`'s ObjectLock and guarantees `thread` is live.
    let thread_ref = unsafe { &*thread };
    if is_current {
        let irq = arch::InterruptsOff::new();
        thread_ref.quantum.set(&irq, QUANTUM_100NS);
        thread_ref
            .state_word
            .clear_reason(thread_reason::QUANTUM_RESET);
    } else {
        thread_ref
            .state_word
            .set_reason(thread_reason::QUANTUM_RESET);
    }
    // SAFETY: `thread` is live while its ObjectLock is held.
    // SeqCst: pairs with `enqueue`'s store(queued_on)/load(priority) Dekker.
    unsafe { priority_of(thread) }.store(new, Ordering::SeqCst);
    let on = thread_ref.queued_on.load(Ordering::SeqCst);
    if on != 0 {
        let there = on as usize - 1;
        let mut should_reconsider = false;
        if let Some(dispatcher) = arch::percpu_of(there).map(|p| p.dispatcher()) {
            let mut ready = dispatcher.ready.lock();
            // SAFETY: `thread` is live per contract; `ready` lock is held.
            // SeqCst: pairs with `dequeue`/`steal` clearing `queued_on` under `ready`.
            if unsafe { (*thread).queued_on.load(Ordering::SeqCst) } == on {
                // SAFETY: `thread` is live and queued under `ready`.
                let level = unsafe { *(*thread).queued_at.get(&ready) };
                if level != new {
                    // SAFETY: `thread` is live on `ready.queues` at `level`.
                    unsafe { ready.queues.remove(link_of!(thread), level) };
                    thread_ref.queued_at.set(&mut ready, new);
                    // SAFETY: `thread` is live and unlinked under `ready`.
                    unsafe { ready.queues.insert(link_of!(thread), new, false) };
                    dispatcher.sync_ready_summary(&ready);
                }
                let (is_idle, running_prio) =
                    unpack_running_state(dispatcher.running_state.get(&ready));
                should_reconsider = is_idle || new > running_prio;
            }
        }
        if should_reconsider {
            reconsider(there);
        }
    } else if new < old {
        if is_current {
            let dispatcher = arch::percpu().dispatcher();
            let mut ready = dispatcher.ready.lock();
            dispatcher
                .running_state
                .set_release(&mut ready, pack_running_state(false, new));
            drop(ready);
            reconsider(pcr::current_processor() as usize);
        } else if thread_ref.state_word.run_state() == RunState::Running {
            // SAFETY: `thread` is live per contract.
            reconsider(unsafe { next_processor(thread) }.load(Ordering::Relaxed) as usize);
        }
    } else if is_current {
        let dispatcher = arch::percpu().dispatcher();
        let mut ready = dispatcher.ready.lock();
        dispatcher
            .running_state
            .set_release(&mut ready, pack_running_state(false, new));
    }
}

// ---- selftest helpers ---------------------------------------------------

#[cfg(feature = "selftest")]
/// Wait, yielding, until only `threads` threads exist.
pub(crate) fn settle(threads: u32) {
    while count() != threads {
        yield_now();
        core::hint::spin_loop();
    }
}

#[cfg(feature = "selftest")]
/// [`settle`], for at most `ticks` of interrupt time (100 ns each).
pub(crate) fn settle_within(threads: u32, ticks: u64) -> bool {
    let until = super::time::interrupt_time() + ticks;
    while count() != threads {
        if super::time::interrupt_time() > until {
            return false;
        }
        yield_now();
        core::hint::spin_loop();
    }
    true
}

#[cfg(feature = "selftest")]
/// Processor whose ready queue `thread` is currently on, if any (for `selftest::thread`).
pub(crate) fn queued_on_processor(thread: &Thread) -> Option<usize> {
    let on = thread.queued_on.load(Ordering::SeqCst);
    on.checked_sub(1).map(|n| n as usize)
}

#[cfg(feature = "selftest")]
/// Move the first ready thread of this processor at priority `from` to
/// priority `to` (for `selftest::thread`).
///
/// # Safety
/// The caller is a thread on this processor.
pub(crate) unsafe fn raise_ready_selftest(from: u8, to: u8) -> bool {
    let mut ready = arch::percpu().dispatcher().ready.lock();
    let here = pcr::current_processor() as usize;
    // SAFETY: `ready` is locked and every queued thread is live.
    let Some(thread) = (unsafe { dequeue(&mut ready.queues, from) }) else {
        return false;
    };
    // SAFETY: `thread` was just popped from `ready` and is live.
    if unsafe { priority(thread) } == from {
        // SAFETY: `thread` is live under `ready`.
        let prio_slot = unsafe { priority_of(thread) };
        // SeqCst: pairs with `enqueue`'s store(queued_on)/load(priority) Dekker.
        prio_slot.store(to, Ordering::SeqCst);
    }
    // SAFETY: `thread` is live under `ready`.
    let moved = unsafe { priority(thread) } == to;
    // SAFETY: `ready` is `here`'s locked ready queue; `thread` is live and unlinked.
    unsafe { enqueue(&mut ready, here, thread, !moved) };
    moved
}

#[cfg(feature = "selftest")]
/// Ask processor `number` to reconsider what it runs (for `selftest::thread`).
pub(crate) fn reconsider_selftest(number: usize) {
    reconsider(number);
}

#[cfg(feature = "selftest")]
/// Read this processor's context-switch counter (for `selftest::thread`).
pub(crate) fn switches_here() -> u64 {
    arch::percpu()
        .dispatcher()
        .local
        .switches
        .load(Ordering::Relaxed)
}

#[cfg(feature = "selftest")]
/// Read the running thread's remaining quantum in default-tick units (`0..=2`,
/// for `selftest::thread`).
pub(crate) fn current_quantum() -> u8 {
    let irq = arch::InterruptsOff::new();
    let rem = CurrentThread::current().quantum.get(&irq);
    u8::try_from(rem.div_ceil(crate::lib::kcore::TIME_INCREMENT)).unwrap_or(u8::MAX)
}
