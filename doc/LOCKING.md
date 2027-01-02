# Locking and SMP

How NK coordinates IRQLs, spin locks, passive locks, dispatcher waits, and
cross-CPU state on x86-64 and arm64.

The exact numeric rank of every `kcore::SpinLock` lives in
`kernel/kcore/spinlock.rs` (`pub enum Rank`), and the exact numeric rank of
every kernel passive lock lives in `lib/kcore/mod.rs` (`pub enum PassiveRank`,
re-exported by `kernel/executive/pushlock.rs`). This document defines the
**rank bands**, **cross-subsystem ordering invariants**, and **lock-free /
SMP protocols**.

## IRQL model

IRQL is the hardware interrupt controller's priority mask and nothing else —
NK keeps no shadow IRQL variable in memory:

- **x86-64:** `CR8` (local APIC TPR; vector upper 4 bits = IRQL, matching WDK
  inline code).
- **arm64:** GIC priority mask (`0xF0 - 0x10 * irql`).

| Level | Value | Purpose |
| --- | --- | --- |
| `PASSIVE_LEVEL` | 0 | Threads, driver entry/dispatch/unload, work items, passive push locks & mutexes |
| `APC_LEVEL` | 1 | Fast/guarded mutexes, kernel APC delivery (x86-64 vector `0x1F`, arm64 SGI 4) |
| `DISPATCH_LEVEL` | 2 | Dispatcher, DPCs, ordinary spin locks (x86-64 vector `0x2F`, arm64 SGI 3) |
| Device IRQL (`DIRQL`) | 3–11 | Device ISRs and interrupt spin locks (`SynchronizeIrql`) |
| Clock | 13 | Tick timer (`0xD1` / virtual timer PPI) |
| IPI | 14 | Interprocessor calls (`0xE1` / SGI 1) |
| `HIGH_LEVEL` | 15 | Innermost locks (DPC queues, image table, console, bugcheck) |

Interrupts stay enabled from early boot; IRQL masks them. `raise` never lowers
(`IRQL_NOT_GREATER_OR_EQUAL` 0x9) and `lower` never raises
(`IRQL_NOT_LESS_OR_EQUAL` 0xA). Moving below `DISPATCH_LEVEL` is the only
preemption point, so any held spin lock pins the thread to its CPU. Scoped
`kcore::irql::Raised` guards enforce strict LIFO drop order on two fixed
16-entry stacks: per-CPU `IrqlStack<16>` for `>= DISPATCH_LEVEL` guards and
per-thread `Thread::apc_irql_stack` for `APC_LEVEL` guards (which may migrate
CPUs). Exceeding 16 nested guards bugchecks (`TooDeep`).

## Lock hierarchy (rank bands)

`kcore::SpinLock<T>` is a fair ticket lock that raises IRQL to its rank's
level and checks strict ascending rank against the per-CPU held-lock stack
(`lib::kcore::Held` in `arch::percpu()`, a fixed 16-entry stack updated with
interrupts masked so an ISR never sees a torn stack). Two locks of the same
rank never nest (except `WaitAll`'s address-ordered `DispatcherObject` set,
coalesced into one slot via `Held::acquire_same_sorted`).

```mermaid
flowchart TB
    P["Band 0: Passive Locks (PASSIVE_LEVEL / APC_LEVEL; ALL kernel passive locks ranked via PassiveRank)<br/>Engine/Loader/Silo: PnpEngine(1) -> LdrLoader(2) -> SiloMonitors(3)<br/>Outer I/O & Registry: CmFlush(4) -> TmLog(5) -> PnpInterface(6) -> CmMounts(7) -> CmHive(8) · RawVcb(9) · WcpOp(10)<br/>-> EtwDelivery(11) -> EtwState(12)<br/>Exec/IPC/Session: Namespace(13) -> AlpcState(14) -> AlpcDelivered(15) · WnfTable(16) · Job(17)<br/>-> Sessions(18) -> SessionImages(19) -> SessionImageVa(20) · SysDll(21) · RegionHeaps(22) -> HeapBacking(23)<br/>Memory/Handles: AddressSpaceSwap(24) -> AddressSpace(25) -> SessionViews(26) -> Pagefiles(27) · HandleTable(28)<br/>Leaf Passive: ShadowTables(29) · AtomTable(30) · DevApiNotify(31) · ThreadName(32) · CcBcb(33) · FsRtlContext(34) · GenericCallDpc(35) · Firmware(36) · LdrState(37)"]
    B1["Band 1 (Ranks 10–56, DISPATCH_LEVEL)<br/>Dispatcher: QueueAttach(10) -> DispatcherObject(11) [ObjectLock]<br/>Ordered pairs/chains: ThreadIrps(20) -> FileIrps(21) · TmRegistry(22) -> TmFreeze(23) -> TmManager(24) -> TmResourceManager(25) -> TmTransaction(26) -> TmEnlistment(27)<br/>· PnpNotifyRegistrations(28) -> PnpNotifyQueue(29) · WaitCompletion(30) · FsRtlLock(31)<br/>Non-nesting leaf tier: TableLeaf(40) (orthogonal subsystem tables; two TableLeaf locks NEVER nest)<br/>Inner infra: WorkerFactory(49) · Vpb(50) -> IoDatabase(51) · IoCompletion(52) · Mappings(53) -> MappingsReserved(54) -> IoRanges(55) · Iommu(56)"]
    B2["Band 2 (Ranks 100–120, DISPATCH_LEVEL)<br/>Memory & Cache core:<br/>Pool(100) -> CcMaster(101) -> CcVacbs(102) -> CcDirty(103) -> AddressSpace(110) -> FrameCache(119) -> Pfn(120)"]
    B3["Band 3 (Ranks 200–236, DISPATCH_LEVEL)<br/>Scheduler & Low-level Kernel:<br/>Ipi(200) -> WorkQueue(210) -> Entropy(211) -> InterruptConnect(212) -> InterruptHandlers(213) -> PiGraph(214) -> PushLock(215) -> PushLockAddr(216) -> Apc(217)<br/>-> Uuid(218) -> InterruptRouting(219) -> Callbacks(220) -> GicPrivate(221) -> Ready(222) -> TimerTable(230)<br/>-> Descriptors(232) -> Silo(233) -> Impersonation(234) -> ObjectHeader(235) -> MutantList(236)"]
    B4["Band 4 (Ranks 238–250, HIGH_LEVEL)<br/>Innermost / Any-IRQL:<br/>PciConfig(238) -> WheaSources(239) -> DpcQueue(240) -> Clock(241) -> BugCheckCallbacks(242) -> TlbAsid(243) -> Modules(245) -> Console(250)"]

    P --> B1 --> B2 --> B3 --> B4
```

### Critical cross-subsystem ordering invariants

1. **Passive locks before spin locks:** Sleeping locks (`PushLock`,
   `RankedMutex`, `RankedGuardedMutex`) are never acquired while holding a
   `SpinLock` or above `APC_LEVEL`. Every kernel-internal passive lock carries
   a non-zero `PassiveRank` checked unconditionally on per-thread
   `PassiveHeld` (16-entry stack; `tools/test_locks.py` enforces zero unranked
   kernel passive locks).
   - **Guarded-region band (`PushLock` rank `>= PassiveRank::AddressSpace`):**
     Ranks below `AddressSpace` enter a critical region (allowing special
     kernel APCs); ranks `>= AddressSpace` enter a guarded region (deferring
     special kernel APCs such as `IopCompleteRequest`, which may fault into
     `AddressSpace`). Callers never wait on APC-completed I/O while holding a
     guarded-region `PushLock`.
   - **Key passive chains:** `PnpEngine` -> `LdrLoader` -> `SiloMonitors`;
     `CmFlush` and `TmLog` (which span synchronous filesystem I/O) precede
     `PnpInterface`, `CmMounts`, and `CmHive`; `EtwDelivery` precedes
     `EtwState` and `AddressSpace`; `AddressSpaceSwap` precedes `AddressSpace`
     -> `Pagefiles` -> Band 2 `Pfn`; `SessionViews` may take `Pfn` but never
     `Sessions`; `GenericCallDpc` and `Firmware` are innermost leaf passive
     serializers.
   - **Safe-by-default passive deletion:** Any `ObjectType` with a
     `DeleteProcedure` defers final deletion to a `PASSIVE_LEVEL` worker when
     the last reference drops above `PASSIVE_LEVEL` or while holding a passive
     lock (`>= SiloMonitors`), unless it opts into `delete_at_dispatch: true`
     in `TYPE_META`. Dropping a final reference under a spin lock or above
     `DISPATCH_LEVEL` kicks a static `KDPC` (`Rank::DpcQueue`) rather than
     calling `ExQueueWorkItem` directly.
2. **Dispatcher objects and Band 1 (`10..=56`):**
   - `ObjectLock` (`Rank::DispatcherObject (11)`) sits inner to `QueueAttach`
     and outer to all Band 1 subsystem tables and Band 2–4 locks so
     `SpinLock -> ObjectLock` inversions bugcheck immediately.
   - Orthogonal Band 1 subsystem tables share `Rank::TableLeaf (40)` so two
     leaf tables never nest, while each may still allocate from `Pool (100)`
     or take inner Band 1 infrastructure locks (`49..=56`). Per-file
     byte-range lock records (`FsRtlLock (31)`) sit outer to `TableLeaf (40)`.
3. **Memory and cache core (Band 2):**
   - Band 1 tables hold heap containers, so `Pool (100)` ranks inner to Band 1.
   - `Pool (100)` (16 per-CPU small-block shards, 16 VA-hashed `LARGE_SHARDS`,
     4+4 `EXEC_POOL` shards, and `PAGING_RESERVE`, never nesting two
     `Rank::Pool` locks) and `AddressSpace (110)` each take `FrameCache (119)`
     or `Pfn (120)`, never each other. Per-CPU frame magazines
     (`FrameCache (119)`) drop their lock before refilling from or spilling to
     `Pfn (120)`.
   - `CcMaster (101)` -> `CcVacbs (102)` -> `CcDirty (103)` -> `AddressSpace
     (110)` -> `Pfn (120)`. Because `Cc*` sit inner to `Pool (100)`, no pool
     allocation or freeing `Drop` runs under `CcMaster`/`CcVacbs`/`CcDirty`.
     `cache::lazy` synchronizes its scan timer (`DispatcherObject`) outside
     `CcDirty`. Per-`Scm` BCB mutexes (`PassiveRank::CcBcb`) and per-`Bcb`
     `ERESOURCE`s (ordered by ascending `file_offset`) sit *inside* a
     filesystem's own `ERESOURCE`s.
   - `ObjectHeader (235)` sits inner to `Pool`, so security-descriptor
     replacement frees old blocks after dropping it.
4. **Never call drivers, complete IRPs, or wake waiters under a spin lock:**
   Subsystems collect IRPs, callbacks, objects to dereference, and woken
   threads into locals, drop the spin lock, and only then dispatch them.
5. **IPI, bugcheck, and `HIGH_LEVEL` (Bands 3 and 4):**
   - `Ipi (200)` can be taken under Band 1 or Band 2 locks (e.g., TLB
     shootdown) and is held at `DISPATCH_LEVEL` (below IPI IRQL 14) so a
     waiting CPU still services an incoming IPI without deadlock.
   - Band 4 locks (`HIGH_LEVEL`) allocate nothing, dereference no OB objects,
     and call nothing except the console (innermost).
   - On fatal stops, `debug::stop()` halts peer CPUs (`STOPPED_MASK`) and
     sets `PEERS_SETTLED_BIT` only once every peer acknowledges stop;
     `force_lock()` paths and bugcheck callbacks run only when settled,
     otherwise output falls back to the lock-free `PANIC_UART`.

## Core SMP protocols

### Per-CPU State

Per-CPU data lives behind `GS` (x86-64) or `x18`/`TPIDR_EL1` (arm64). Below
`DISPATCH_LEVEL` a thread may migrate between any two instructions, so
per-CPU fields are accessed either at `>= DISPATCH_LEVEL` or in one atomic
register-relative load (e.g., `gs:[0x188]` for current thread). On arm64,
interrupt exit reloads `x18` from `TPIDR_EL1` rather than the trap frame.

### Lock-Free Context Switch

No spin lock or `irql::Raised` guard is held across a context switch
(fail-stopped at `dispatch()` entry):

- **`swap_busy`:** Set before queueing a departing thread while it still runs
  on its stack; the next thread on that CPU clears it once the old stack is
  retired (or buries an exiting thread — a thread never frees its own stack).
- **Only idle threads wait or steal:** If a non-idle thread picks a successor
  with `swap_busy` set, it switches to the CPU's idle thread to wait, and only
  idle threads steal from remote ready queues. Because no CPU waits for an
  idle thread, circular stack-wait deadlocks are impossible and two ready
  queues are never locked together.
- **Priority changes:** Serialized under the target thread's `ObjectLock`
  using a publish-then-read / write-then-look protocol so a queued thread
  never lingers at a stale priority.
- **Per-CPU deferred-ready list:** Wakes at `>= DISPATCH_LEVEL` append to the
  waking CPU's intrusive FIFO (`Dispatcher::{deferred_head, deferred_tail,
  deferred_notified}` — all `OwnerCell<_, ThisCpu>` under `InterruptsOff`)
  without taking `Rank::Ready`. Flushing detaches the list under
  `InterruptsOff` and publishes each thread with interrupts enabled and zero
  spinlocks held on `irql::lower_below_dispatch`, `dpc::drain`, interrupt
  return to `< DISPATCH_LEVEL`, `dispatch()`, and `idle_loop`. Returning to
  an unguarded `>= DISPATCH_LEVEL` caller outside a DPC arms one
  `DISPATCH_LEVEL` self-interrupt (`deferred_notified`) so inline `CR8` drops
  flush on interrupt entry.

### Waiting and waking

One 64-bit CAS word per thread (`lib::kcore::ThreadState`, model-checked in
`lib/kcore/thread_state.rs`) consolidates run state, wait phase, `SWAP_BUSY`,
pending cross-CPU reason bits (`TERMINATING`, `QUANTUM_RESET`,
`COMPLETION_ARRIVING`, `SUSPEND_PENDING`, `KERNEL_APC_PENDING`,
`USER_APC_PENDING`), active cross-CPU IRP completion count, and full 32-bit
wait status to resolve races between sleeping, switching, and concurrent
wakers (signal, timeout, alert, APC):

1. The waiter calls `state_word.begin()` before linking wait blocks under
   `ObjectLock`.
2. At most one waker claims the wait (`state_word.claim(status)` -> `#[must_use]
   WaitClaim`). If already committed to sleep, the winner readies the thread
   after dropping `ObjectLock` (allowing stack-allocated events to be freed
   immediately on return); otherwise `state_word.commit()` fails without
   setting `SWAP_BUSY` or `Waiting`, and the thread never sleeps.
3. On commit, `state_word.commit()` atomically transitions `WaitPhase` to
   `Committed`, sets `SWAP_BUSY`, and transitions `RunState` from `Running` to
   `Waiting` in one CAS; `KTHREAD.State` is updated as an ABI mirror.
4. Wait-for-all locks all target `ObjectLock`s in ascending pointer order,
   takes all or none, and unlocks in reverse.
5. `KQUEUE` takes `QUEUE_ATTACH_LOCK` before its `ObjectLock` across remove,
   thread exit, and rundown so `KeRundownQueue` cannot return while another
   CPU is still detaching.

### Cross-CPU kernel APC fences

`KeInsertQueueApc` holds the target's APC lock, links the APC, sets
`KernelApcPending`, and issues a `SeqCst` fence before inspecting the target's
wait register, run state, CPU, and disable counts. Every mirror site on the
target issues a `SeqCst` fence between publishing state and checking
`KernelApcPending`, preventing stranded APCs.

### IRP Completion Wake Serialization

Cross-CPU `IofCompleteRequest` on an NK-allocated threaded IRP registers its
completion event address(es) (`UserEvent`, `OriginalFileObject->Event`, or a
wildcard when only `UserIosb` is set) in the target thread's lock-free
`IrpCompletionTracker` (`lib/kcore/wait.rs`) behind an `IrpCompletionGuard`
wrapped in `seh::drop_on_unwind` so `STATUS_MORE_PROCESSING_REQUIRED` and SEH
unwinds release it immediately while normal completions hold it until after
`io::irp::finish` queues `IopCompleteRequest`. When a blocking wait
(`deadline != Some(0)`) at `< DISPATCH_LEVEL` exits, the target thread checks
`IrpCompletionTracker::matches_any`; on a match it increments
`Thread::irp_drain_waiters` (`SeqCst`), clears `Thread::irp_drain_event`,
issues a `SeqCst` fence, and re-checks `matches_any` before sleeping on
`irp_drain_event`. `IrpCompletionGuard::drop` clears its tracker slot
(`Release`), decrements `active` (`SeqCst`), and signals `irp_drain_event` if
`irp_drain_waiters != 0` (`SeqCst`). At `PASSIVE_LEVEL`, the wait exit then
calls `apc::deliver_if_pending` so any queued `IopCompleteRequest` special
kernel APC executes before `KeWaitForSingleObject` returns.

### Lock-Free Interrupt Chain Gate

ISR vector walks cannot acquire `DISPATCH_LEVEL` `InterruptConnect`. Each
vector chain uses a single atomic gate word `(active_walkers, writer_bit)`.
Walkers increment while `writer_bit == 0`; connect/disconnect holds
`InterruptConnect`, raises to `HIGH_LEVEL` (preventing self-deadlock on the
same vector), sets `writer_bit`, spins until `active_walkers == 0`, mutates
the chain, and clears the word.

### IPI and Cross-CPU Barriers

- **IPI broadcast:** Initiator holds `Rank::Ipi`, writes routine/argument
  before publishing `PENDING` (`Release`), raises the IPI, and waits on
  `PENDING` / stack completion counters (`AcqRel`).
- **Generic DPC / flush barriers:** Serialized by `PassiveRank::GenericCallDpc`
  with generation-counted arrival/done/exit barriers and flush countdowns.
- **CPU stop & panic console handoff:** `STOPPER` elects one halting CPU via
  CAS; peers set `STOPPED_MASK` (`Release`) in the NMI/STOP handler;
  `PEERS_SETTLED_BIT` (`Release`) gates `force_lock()` and `fbcon` panic
  handoff, falling back to state-free `PANIC_UART` on timeout.

### Deferred Object Reclamation

`kernel/object/object.rs` defers deletion and namespace-empty checks from
lock-held or elevated-IRQL contexts through two lock-free Treiber stacks
(`DEFERRED`, `DEFERRED_NAME_HEAD`) paired with a single-consumer latch
(`DEFERRED_QUEUED`). Producers push (`SeqCst`) and claim the latch; the
`PASSIVE_LEVEL` worker drains, clears the latch (`SeqCst`), and re-checks
both heads (`SeqCst`) so no pushed item is stranded.

### Lock-Free Publication and Claims

Single-word CAS claims, monotonic state transitions, and publish-once /
acquire-read handoffs whose lifetimes are backed by object references,
rundown protection, or static storage cover:

- **Timers, DPCs, and entropy:** `ExTimer` retirement (`SeqCst` paired with
  `TIMER_PENDING`), per-bucket timer deadlines for ISR fast paths, and
  entropy tri-state gates callable at any IRQL.
- **Runtime registration & dispatch tables:** Extension-host tables paired
  with rundown, cache page-table publication (`Release`/`Acquire`), dynamic
  object-type tables, ISR vector handler tables, and arm64 GIC level tables.
- **Object & lifecycle claims:** Process/session Win32 callout and exit
  claims, token privilege/integrity masks, IRP live/tracking refs, wait
  completion packet wake links, in-flight page-read refs, and KTM/registry
  completion state.

### PushLock Priority Inheritance

Kernel `PushLock<T>` records its exclusive owner thread pointer in
`PushLock::owner` (`AtomicUsize`, `Release` on acquire, cleared with `Release`
before releasing the `EX_PUSH_LOCK` word). Contended waiters read `owner` with
`Acquire` after dropping `Rank::PushLock` and register an intrusive edge in
`ke::thread::PI_TABLE` (`Rank::PiGraph = 214`), which validates the owner in
O(1) against live registered `Thread`s, propagates priority floors transitively
up to 8 hops, drops `PI_TABLE`, and applies `Thread::apply_pi_floor` under
`ObjectLock`. Lock release detaches waiters and restores priority immediately
(fast-pathed with a single relaxed load of `Thread::pi_floor` when unboosted).

### Idle CPU Claim and Ready Queue Summary

- `IDLE_CPUS` (`[AtomicU64; 4]`) tracks processors currently running their idle
  thread. A processor sets its bit (`fetch_or(..., Release)`) when switching to
  idle or before halting in `idle_loop` under `ready.try_lock()`, and clears it
  (`fetch_and(..., Release)`) when switching to a runnable thread.
- `publish_ready` and `wake_an_idle` claim distinct idle processors atomically
  via `try_claim_idle_cpu` (`load(Acquire)` fast-skip + `fetch_and(!bit,
  AcqRel)`), preventing wake bursts from stacking onto one idle CPU.
- Each `Dispatcher` publishes `ready_mask` (`AtomicU32`) and `ready_count`
  (`AtomicU32`) with `Release` under `Rank::Ready`; `steal()` and
  `balance_load()` read them with `Acquire` to skip empty or lightly loaded
  remote queues without taking remote `Rank::Ready` locks.

### PFN Fast Frame Cache

Single-frame kernel allocations and frees bypass the global `PFN` lock using 16
cache-padded per-CPU magazines (`FRAME_MAGS`, `Rank::FrameCache = 119`). To
ensure a pinned non-prototype frame (`FramePin`) is never recycled into a
magazine without passing through `PfnDb::kernel_free`'s deferred-free check:

- `pin_kernel` increments `ACTIVE_KERNEL_PINS` with `Release` under `PFN`.
- `unpin_kernel` decrements `ACTIVE_KERNEL_PINS` with `Release` under `PFN`.
- `free_single_cached` loads `ACTIVE_KERNEL_PINS` with `Acquire`; whenever it
  is non-zero, single-frame frees fall back to global `give_back` under `PFN`.
  `take_single_cached` drops its magazine lock before refilling from `PFN`.

### Pool Arena Directory

Small-block arenas (`512 KiB`) are owned by one of 16 cache-padded `SHARDS`
(and executable RWX arenas by 4 `EXEC_SHARDS`) and published into wait-free
lookup directories (`ARENA_BASES`/`ARENA_SHARDS` and
`EXEC_ARENA_BASES`/`EXEC_ARENA_SHARDS`) so cross-CPU frees lock only the
owning shard:

- After inserting a new arena into `SHARDS[idx]`, `register_arena` claims a
  slot via `ARENA_CLAIM.fetch_add(1, Relaxed)`, stores `ARENA_SHARDS[slot]`
  (`Relaxed`), publishes `ARENA_BASES[slot]` (`Release`), and advances
  `ARENA_HIGH` (`fetch_max(..., Release)`).
- `lookup_arena_shard` loads `ARENA_HIGH` (`Acquire`) and scans
  `ARENA_BASES[i].load(Acquire)` before reading `ARENA_SHARDS[i]` (`Relaxed`).
  Because arenas are never freed once registered, published entries are
  immutable and wait-free to read.

### Architecture memory barriers

- **x86-64:** Page-table writes and UC MMIO xAPIC ICR writes are hardware
  ordered; x2APIC `WRMSR` (`0x830`/`0x83F`) is non-serializing (Intel SDM
  Vol. 3A §10.12.3), so `apic::wrmsr_ordered` emits `mfence; lfence` before
  IPI MSR writes.
- **arm64:** Explicit barriers everywhere: `dsb ishst` before broadcast TLBI
  and GIC line enable, `dsb ish; isb` after TLBI, `dsb ishst; isb` before
  using a new mapping, `dsb ish` before raising a GIC SGI, `dsb sy; isb`
  after `icc_iar1_el1`, `dsb sy` before `icc_eoir1_el1`, and `GICD_CTLR.RWP`
  polling after `GICD_ICENABLER`.

## Atomics rule

Every production `Atomic*` field or static in `kernel/` carries a tag comment
directly above it:

```rust
// ATOMIC(<class>): <justification>
```

Allowed classes:

- **`abi`:** A driver, Win32k caller, or asm stub accesses the word
  interlocked or unsynchronized (restricted to arch/HAL/WDK ABI leaves).
- **`lock`:** Implements a lock, reference count, or rundown primitive.
- **`protocol(<Heading>)`:** A lock-free publication, handoff, or SMP
  protocol whose `<Heading>` matches a heading in this document.
- **`stat`:** A counter, monotonic ID, or harmless read-mostly knob.

Everything else uses `BootOnce`/`BootOncePtr`, `OwnerCell` (with an
`OwnerWitness`), or lock-guarded `SpinLock`/`PushLock`/`LockedCell`/
`PeekCell`. `Relaxed` is for lock-guarded accesses or `stat` counters;
`Release`/`Acquire` for publication/handoff; `SeqCst` only for Dekker pairs
or WDK/ISA full-barrier contracts (with a nearby partner comment).
`tools/unsafe_audit_gate.py` (`make unsafe-check`) enforces tags, `protocol`
headings, `abi` path limits, zero write-only statics, `SeqCst` comments, and
exact ratchets.

### Driver-shared words (`lib/ntabi`)

Driver-visible `#[repr(C)]` fields are typed by concurrency contract so mixed
plain/atomic access fails to compile:

- **Typed `Atomic*`:** ABI interlocked words (`IRP.{CancelRoutine, Cancel}`,
  slists, driver lock/rundown/run-once words, `HalDispatchTable` slots), NK
  header/dispatcher/file-lock/remove-lock words, lock-free publication/counter
  words (`CompletionContext`, `KDPC`, `KAPC_STATE`, `KINTERRUPT` counts), and
  shared flag words without a single cross-driver lock (`FILE_OBJECT`,
  `DEVICE_OBJECT`, `DRIVER_OBJECT` `Flags`).
- **Kept plain behind their lock or single owner:** `IRP.CancelIrql` /
  `DEVICE_OBJECT.CurrentIrp` (`CancelLock`), device/VPB/queue/APC/ERESOURCE/
  dispatcher/cache-map fields under their named locks, and single-owner
  IRP/stack-location/MDL fields.

## Driver-owned locks

Drivers use Windows' unranked lock primitives directly in driver memory
(`KSPIN_LOCK`, queued spin locks, `EX_SPIN_LOCK`, `KINTERRUPT.ActualLock`,
`CANCEL_LOCK`, `KDEVICE_QUEUE.Lock`, `EX_PUSH_LOCK`, `ERESOURCE`, fast/guarded
mutexes).

- NK touches driver lock words strictly via atomic raw-pointer operations and
  never holds a ranked NK spin lock while calling a driver callback or taking
  a driver spin lock (sole exception: `KeIpiGenericCall` holds `Rank::Ipi`
  while broadcasting across CPUs at `IPI_LEVEL`).
- `IoCancelIrp` invokes cancel routines holding `CANCEL_LOCK` at
  `DISPATCH_LEVEL`; the routine releases it via `IoReleaseCancelSpinLock`
  before taking subsystem spin locks.
- Waiter queues for driver `EX_PUSH_LOCK`s live in NK's ranked Band 3 table
  rather than chained through driver stack pointers.
- Driver IRQL violations are honored (matching retail Windows) and emit an
  `NK-VERIFY` line that fails test runs.
