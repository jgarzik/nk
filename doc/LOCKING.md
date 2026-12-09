# Locking and SMP

How NK coordinates IRQLs, spin locks, passive locks, dispatcher waits, and cross-CPU state on x86-64 and arm64.

The exact numeric rank of every `kcore::SpinLock` lives in one authoritative place: `kernel/kcore/spinlock.rs` (`pub enum Rank`). This document defines the **rank bands**, **cross-subsystem ordering invariants**, and **lock-free / SMP protocols**.

---

## IRQL Model

IRQL is the hardware interrupt controller's priority mask and nothing else — NK keeps no shadow IRQL variable in memory:
- **x86-64:** `CR8` (local APIC TPR; vector upper 4 bits = IRQL, matching WDK inline code).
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

**Rules (`kernel/kcore/irql.rs`):** interrupts stay enabled from early boot; IRQL masks them. `raise` may never lower (`IRQL_NOT_GREATER_OR_EQUAL` 0x9) and `lower` may never raise (`IRQL_NOT_LESS_OR_EQUAL` 0xA). Moving below `DISPATCH_LEVEL` is the only point where preemption occurs, so any held spin lock pins the thread to its CPU. Scoped `kcore::irql::Raised` guards enforce strict LIFO drop order on two fixed 16-entry stacks: per-CPU `IrqlStack<16>` for `>= DISPATCH_LEVEL` guards and per-thread `Thread::apc_irql_stack` (`IrqlStack<16>`) for `APC_LEVEL` guards (such as `FastMutexGuard` / `RankedGuardedMutex`, which may migrate CPUs). Exceeding 16 nested guards bugchecks (`TooDeep`).

---

## Lock Hierarchy (Rank Bands)

`kcore::SpinLock<T>` is a fair ticket lock that raises IRQL to its rank's level and checks strict ascending rank against the per-CPU held-lock stack (`nk_kcore::Held` in `arch::percpu()`, a fixed 16-entry stack updated with interrupts masked so an ISR never sees a torn stack). **Two locks of the same rank never nest** (except `WaitAll`'s strictly ascending address-ordered `DispatcherObject` set, coalesced into one slot via `Held::acquire_same_sorted`).

```mermaid
flowchart TB
    P["Band 0: Passive Locks (PASSIVE_LEVEL / APC_LEVEL; ALL kernel passive locks ranked via PassiveRank)<br/>Engine/Loader/Silo: PnpEngine(1) -> LdrLoader(2) -> SiloMonitors(3)<br/>Outer I/O & Registry: CmFlush(4) -> TmLog(5) -> PnpInterface(6) -> CmMounts(7) -> CmHive(8) · RawVcb(9) · WcpOp(10)<br/>-> EtwDelivery(11) -> EtwState(12)<br/>Exec/IPC/Session: Namespace(13) -> AlpcState(14) -> AlpcDelivered(15) · WnfTable(16) · Job(17)<br/>-> Sessions(18) -> SessionImages(19) -> SessionImageVa(20) · SysDll(21) · RegionHeaps(22) -> HeapBacking(23)<br/>Memory/Handles: AddressSpaceSwap(24) -> AddressSpace(25) -> SessionViews(26) -> Pagefiles(27) · HandleTable(28)<br/>Leaf Passive: ShadowTables(29) · AtomTable(30) · DevApiNotify(31) · ThreadName(32) · CcBcb(33) · FsRtlContext(34) · GenericCallDpc(35) · Firmware(36) · LdrState(37)"]
    B1["Band 1 (Ranks 10–56, DISPATCH_LEVEL)<br/>Dispatcher: QueueAttach(10) -> DispatcherObject(11) [ObjectLock]<br/>Ordered pairs/chains: ThreadIrps(20) -> FileIrps(21) · TmRegistry(22) -> TmFreeze(23) -> TmManager(24) -> TmResourceManager(25) -> TmTransaction(26) -> TmEnlistment(27)<br/>· PnpNotifyRegistrations(28) -> PnpNotifyQueue(29) · WaitCompletion(30) · FsRtlLock(31)<br/>Non-nesting leaf tier: TableLeaf(40) (orthogonal subsystem tables; two TableLeaf locks NEVER nest)<br/>Inner infra: WorkerFactory(49) · Vpb(50) -> IoDatabase(51) · IoCompletion(52) · Mappings(53) -> MappingsReserved(54) -> IoRanges(55) · Iommu(56)"]
    B2["Band 2 (Ranks 100–120, DISPATCH_LEVEL)<br/>Memory & Cache core:<br/>Pool(100) -> CcMaster(101) -> CcVacbs(102) -> CcDirty(103) -> AddressSpace(110) -> Pfn(120)"]
    B3["Band 3 (Ranks 200–236, DISPATCH_LEVEL)<br/>Scheduler & Low-level Kernel:<br/>Ipi(200) -> WorkQueue(210) -> Entropy(211) -> InterruptConnect(212) -> PushLock(215) -> PushLockAddr(216) -> Apc(217)<br/>-> Uuid(218) -> InterruptRouting(219) -> Callbacks(220) -> GicPrivate(221) -> Ready(222) -> TimerTable(230)<br/>-> Descriptors(232) -> Silo(233) -> Impersonation(234) -> ObjectHeader(235) -> MutantList(236)"]
    B4["Band 4 (Ranks 238–250, HIGH_LEVEL)<br/>Innermost / Any-IRQL:<br/>PciConfig(238) -> WheaSources(239) -> DpcQueue(240) -> Clock(241) -> BugCheckCallbacks(242) -> Modules(245) -> Console(250)"]

    P --> B1 --> B2 --> B3 --> B4
```

### Critical Cross-Subsystem Ordering Invariants

1. **Passive locks before spin locks (zero unranked kernel passive locks):** Sleeping locks (`PushLock`, `RankedMutex`, `RankedGuardedMutex`) are never acquired while holding any `SpinLock` or above `APC_LEVEL`. Every kernel-internal passive lock carries a mandatory non-zero `PassiveRank` checked unconditionally via per-thread `Thread::held_passive_ranks` (`nk_kcore::PassiveHeld`, fixed 16-entry stack matching `MAX_HELD = 16`; exceeding 16 nested passive locks bugchecks `TooDeep`; enforced in release builds and verified statically by `tools/test_locks.py`).
   - **Guarded-region band (`PushLock` ranks `>= PassiveRank::AddressSpace`):** `PushLock` ranks below `AddressSpace` (`CmFlush`..`AddressSpaceSwap`) enter a critical region (`KeEnterCriticalRegion`, blocking normal kernel APCs while allowing special kernel APCs). `PushLock` ranks `>= PassiveRank::AddressSpace` (`AddressSpace`, `SessionViews`, `Pagefiles`, `HandleTable`, `ShadowTables`..`Firmware`) enter a guarded region (`KeEnterGuardedRegion`/`KeLeaveGuardedRegion`), deferring special kernel APCs (such as `IopCompleteRequest`, which copies to user space and may fault into `AddressSpace`). Because special kernel APCs cannot run while a guarded-region `PushLock` is held, callers must never wait on APC-completed I/O while holding any `PushLock` at rank `>= PassiveRank::AddressSpace`.
   - `pnp::engine::ENGINE` (`PassiveRank::PnpEngine`, re-entrant `RankedMutex`) may acquire `loader::LOADER` (`PassiveRank::LdrLoader`, re-entrant `RankedMutex`) when loading a driver for a device, never the reverse. `process::silo::MONITORS` (`PassiveRank::SiloMonitors`) sits strictly inner to both.
   - `registry::hive::FLUSH_LOCK` (`PassiveRank::CmFlush`) and `transaction::TransactionManager::log_lock` (`PassiveRank::TmLog`) span synchronous filesystem I/O and therefore strictly precede `pnp::interface::INTERFACES` (`PassiveRank::PnpInterface`), `registry::hive::MOUNTS` (`PassiveRank::CmMounts`), and `registry::HIVE` (`PassiveRank::CmHive`).
   - Per-consumer `tracing::trace::RealtimeConsumer::delivery` (`PassiveRank::EtwDelivery`) is acquired outside `TRACE_STATE` (`PassiveRank::EtwState`) and strictly precedes `AddressSpace` (`PassiveRank::AddressSpace`).
   - `AddressSpace::swap_lock` (`PassiveRank::AddressSpaceSwap`) serializes multi-phase swap-outs around `AddressSpace::lock` (`PassiveRank::AddressSpace`) and `memory::pagefile::PAGEFILES` (`PassiveRank::Pagefiles`); `AddressSpace::lock` may call `pagefile::pin_slot`/`free_slot` (`Pagefiles`, higher passive rank) and `PFN` (`Band 2`), never the reverse.
   - `Session::views` / `SYSTEM_VIEWS` (`PassiveRank::SessionViews`) may take `PFN` (`Band 2`), never `process::session::SESSIONS` (`PassiveRank::Sessions`).
   - `kcore::dpc::GENERIC_CALL_LOCK` (`PassiveRank::GenericCallDpc`) and `hal::variables::FIRMWARE` (`PassiveRank::Firmware`) are innermost leaf passive serializers.
   - Because delete procedures may take inner passive locks (including `DRIVER_TYPE`'s `loader::unload` -> `LdrLoader`) or call driver/Win32k/RM callbacks, `ObjectType::deletes_at_passive()` is safe-by-default: any type with a `DeleteProcedure` defers final deletion to a `PASSIVE_LEVEL` worker whenever the last reference drops above `PASSIVE_LEVEL` or while holding an inner passive lock (`rank >= PassiveRank::SiloMonitors`), unless its `TypeProcedures` explicitly declares `delete_at_dispatch: true` in `object::object::TYPE_META` (`THREAD_TYPE`, `DEVICE_TYPE`, `MUTANT_TYPE`, `TOKEN_TYPE`, `IO_COMPLETION_TYPE`, `WAIT_COMPLETION_PACKET_TYPE`; `CALLBACK_TYPE` has no `DeleteProcedure`). When a final reference drops while holding any ranked spin lock or above `DISPATCH_LEVEL`, `object::object::defer` dispatches via a static `KDPC` (`Rank::DpcQueue`) rather than calling `ExQueueWorkItem` (`Rank::WorkQueue` + `DispatcherObject`) directly under the caller's lock.
2. **Dispatcher objects & Band 1 (`10..=56`):**
   - `ObjectLock` is tracked in `nk_kcore::Held` at `Rank::DispatcherObject (11)`, strictly inner to `QueueAttach (10)` and strictly outer to all Band 1 subsystem tables and Band 2–4 locks (so `SpinLock -> ObjectLock` inversions bugcheck immediately).
   - Orthogonal Band 1 subsystem tables share `Rank::TableLeaf (40)` so no two leaf tables can ever nest with each other, while still legally allocating from `Pool (100)` or acquiring inner Band 1 infrastructure locks (`WorkerFactory`/`Vpb`/`IoDatabase`/`IoCompletion`/`Mappings*`/`Iommu`, `49..=56`). Per-file byte-range lock records (`fsrtl::lock::LockRecord`) sit at `Rank::FsRtlLock (31)`, strictly outer to `TableLeaf (40)` (`FILE_LOCK_SPIN` cancel/waiter table).
3. **Memory & Cache core (`Band 2`):**
   - `Band 1` tables (`10..=56`) hold heap-allocated `Vec`/`BTreeMap`s, so they may allocate from `Pool` (100) while held — therefore `Pool` ranks *inner to* (numerically above) all Band 1 subsystem tables.
   - `Pool` (100) and `AddressSpace` (`memory::map::NEXT_VA`, 110) each take `PFN/Frames` (120), never each other; `memory::map`'s `LIVE`/`RESERVED`, `memory::io::IO_RANGES`, and `hal::iommu::IOMMU` sit in Band 1 at `53..=56`.
   - `CcMaster` (101) -> `CcVacbs` (102) -> `CcDirty` (103) -> `AddressSpace` (110) -> `PFN` (120). Because `Cc*` sit strictly inner to `Pool` (100), no pool allocation or `Drop` that frees pool memory may run while holding `CcMaster`, `CcVacbs`, or `CcDirty`. `cache::lazy` synchronizes its scan timer (`KeSetTimer`/`KeCancelTimer`, `DispatcherObject`) outside `CcDirty`. Per-`Scm` BCB/MBCB guarded mutexes (`PassiveRank::CcBcb`, `APC_LEVEL`) and per-`Bcb` `ERESOURCE`s (acquired in ascending `file_offset` order for overlapping BCBs) sit *inside* a filesystem's own `ERESOURCE`s so filesystem lock order is never inverted.
   - `ObjectHeader` (235) sits inner to (numerically above) `Pool` so security-descriptor replacement frees the old block *after* releasing it.
4. **Never call drivers, complete IRPs, or wake waiters under a spin lock:**
   - Every subsystem (`fsrtl::oplock`, `fsrtl::notify`, `fsrtl::lock`, `transaction`, `io::irp`, `pnp::notify`, `kcore::object`) collects IRPs to complete, callbacks to invoke, objects to dereference, and threads to ready (`Woken`) into locals, drops the spin lock, and only then invokes `IofCompleteRequest`, `KeSetEvent`, `woken.ready()`, or `object::dereference`.
5. **IPI, Bugcheck & `HIGH_LEVEL` (`Band 3` / `Band 4`):**
   - `IPI` (200) can be taken while holding any `Band 1` or `Band 2` lock (e.g., TLB shootdown under `AddressSpace` / `Map`); it is held at `DISPATCH_LEVEL` (below IPI IRQL 14) so a CPU waiting for `IPI` still services an in-progress IPI without deadlock.
   - `Band 4` locks (`HIGH_LEVEL`, including `WheaSources(239)`) allocate nothing, dereference no OB objects, and call nothing except the console (innermost).
   - On fatal faults and bugchecks, `debug::stop()` halts peer CPUs (waiting on per-CPU `STOPPED_MASK` for every peer to acknowledge the NMI/STOP SGI) and sets `PEERS_SETTLED_BIT` on `STOPPER` *only* once every peer is confirmed stopped. `CONSOLE.force_lock()`, `loader::FatalLocation` (`MODULES.force_lock()`), and bugcheck callbacks run only when `debug::peers_settled_here()` is true; if a peer times out (e.g. arm64 with DAIF masked), `debug::stop()` skips all `force_lock()` paths and writes through the state-free `PANIC_UART`.

---

## Core SMP Protocols

### Per-CPU State
Per-CPU data lives behind `GS` (x86-64) or `x18`/`TPIDR_EL1` (arm64). Below `DISPATCH_LEVEL`, a thread can migrate between any two instructions, so per-CPU fields are either accessed at `>= DISPATCH_LEVEL` or read in a single atomic register-relative instruction (e.g., `gs:[0x188]` for current thread). On arm64, interrupt exit always reloads `x18` from `TPIDR_EL1` rather than the trap frame in case the thread migrated while preempted.

### Lock-Free Context Switch
No spin lock or `irql::Raised` guard is held across a context switch (`kernel/kcore/thread.rs` and `lib/kcore/sched.rs`, fail-stopped at `dispatch()` entry):
- **`swap_busy`:** Before a departing thread is queued on a ready queue while still executing on its stack, its `swap_busy` flag is set; the *next* thread running on that CPU clears it once the old stack is retired (or buries an exiting thread — a thread never frees its own stack).
- **Only idle threads wait or steal:** If a non-idle thread picks a successor whose `swap_busy` is still set, it switches to the CPU's idle thread to wait, and *only* idle threads steal from another CPU's ready queues. Because no CPU ever waits for an idle thread, circular stack-wait deadlocks are impossible and two ready queues are never locked simultaneously.
- **Priority changes:** Serialized under the target thread's `ObjectLock` (which may take a ready queue lock inside it) using a publish-then-read / write-then-look protocol so a queued thread never lingers at a stale priority.

### Waiting and Waking
The race between a thread going to sleep and concurrent wakers (object signal, timeout expiry, alert, APC) is resolved by one CAS word per thread (`nk_kcore::WaitRegister`, exhaustively model-checked in `lib/kcore`):
1. The waiter calls `register.begin()` *before* linking wait blocks under `ObjectLock`.
2. At most one waker claims the thread per wait (`register.claim(status)`), returning a `#[must_use]` `WaitClaim` witness token. If the thread already committed to sleep, the winner readies it *after* dropping `ObjectLock` (so stack-allocated events can be freed the instant `wait` returns); if not yet committed, the thread's commit fails and it never sleeps.
3. Wait-for-all locks all target `ObjectLock`s in ascending pointer order, takes all or none, and unlocks in reverse.
4. `KQUEUE` adds `QUEUE_ATTACH_LOCK` (Band 1) acquired *before* the queue's `ObjectLock` across `KeRemoveQueue`, `thread_exit`, and `KeRundownQueue` so `KeRundownQueue` cannot return (and the caller cannot free the `KQUEUE`) while another CPU is still detaching in `release_active_slot_locked`.

### Cross-CPU Kernel APC Fences
`KeInsertQueueApc` holds the target's APC lock, links the APC, sets `KernelApcPending`, and executes a `SeqCst` fence before inspecting the target's wait register, run state, CPU, and disable counts. Every mirror site on the target (`interrupts_wait`, `switched_in`, leaving a critical/guarded region) executes a `SeqCst` fence between publishing its state and checking `KernelApcPending`, guaranteeing no APC is ever stranded.

### Lock-Free Interrupt Chain Gate
ISR vector-chain walking (`kernel/kcore/kinterrupt.rs`) cannot take the `DISPATCH_LEVEL` `InterruptConnect` spin lock (only `Band 4` `HIGH_LEVEL` locks are legal from an ISR). Each interrupt vector chain uses a single atomic gate word holding `(active_walkers, writer_bit)`. Walkers increment while `writer_bit == 0`; `IoConnectInterrupt`/`IoDisconnectInterrupt` (serialized by the connect lock at `DISPATCH_LEVEL`) raise to `HIGH_LEVEL` (preventing self-deadlock on the same vector), set `writer_bit`, spin until `active_walkers == 0`, mutate the chain, and clear the word.

### IPI and Cross-CPU Barriers
Cross-CPU broadcasts, bugcheck freezes, and synchronous DPC/IPI barriers coordinate without holding ranked locks across CPUs:
- **IPI broadcast (`kernel/kcore/ipi.rs`):** Initiator holds `Rank::Ipi`, writes `ROUTINE`/`ARGUMENT` before setting target bits in `PENDING` (`Release`), raises the IPI, and waits on `PENDING` / stack-allocated `waiting` counters (`AcqRel`).
- **Generic DPC / flush barriers (`kernel/kcore/dpc.rs`):** Serialized by `GENERIC_CALL_LOCK` (`PassiveRank::GenericCallDpc`) and `GENERIC_CALL_ACTIVE`, with generation-counted `arrived`/`done`/`exited`/`aborted` barriers and `FlushBarrier::left` countdowns.
- **CPU stop & panic console handoff (`kernel/debug/mod.rs`, `kernel/debug/fbcon.rs`, `kernel/kcore/smp.rs`):** `STOPPER` elects one halting CPU via CAS, peer CPUs set their bit in `STOPPED_MASK` (`Release`) inside the NMI/STOP handler, and `STOPPER` publishes `PEERS_SETTLED_BIT` (`Release`) only when every online peer has acknowledged stop (gating `force_lock()` and `fbcon`'s `panic_state` handoff; on timeout, `PANIC_UART` prints state-free without touching any lock). `kcore::smp::ONLINE` publishes online CPUs monotonically.

### Deferred Object Reclamation
`kernel/object/object.rs` defers object deletion and namespace-empty checks from lock-held or elevated-IRQL contexts using two lock-free Treiber stacks (`DEFERRED`, `DEFERRED_NAME_HEAD`) paired with a single-consumer work-item latch (`DEFERRED_QUEUED`). Producers push with `SeqCst` CAS and check/claim `DEFERRED_QUEUED`; the `PASSIVE_LEVEL` worker pops, clears `DEFERRED_QUEUED` (`SeqCst`), and re-checks both stack heads (`SeqCst`) so no pushed item can be stranded.

### Lock-Free Publication and Claims
Single-word CAS claims, monotonic state transitions, and publish-once/acquire-read handoffs where lifetime is guaranteed by object references, rundown protection, or static storage:
- **Timers, DPCs, and entropy (`kernel/executive/timer.rs`, `kernel/kcore/timer.rs`, `kernel/kcore/entropy.rs`):** `ExTimer` `state`/`retiring` use `SeqCst` fences pairing with `TIMER_PENDING` clear; `kcore::timer` publishes per-bucket `earliest` deadlines for ISR fast-path checks; `kcore::entropy` uses a tri-state `gate` (`GATE_IDLE`/`GATE_QUEUED`/`GATE_RUNNING`) and `claimed`/`routine` registration slots callable at any IRQL.
- **Runtime registration & cache tables (`kernel/executive/extension.rs`, `kernel/memory/cache.rs`, `kernel/object/object.rs`, `kernel/kcore/interrupt.rs`, `kernel/arch/aarch64/gic.rs`):** `ExRegisterExtension` pairs `table` with `rundown`; `memory::cache` publishes page-table physical addresses in `TABLES` via CAS (`Release`/`Acquire`); `object::object` publishes dynamic driver object types in `MADE` and static type metadata; `kcore::interrupt` publishes ISR vector handlers in `HANDLERS`, and arm64 `gic` mirrors it with `LEVELS` (published before enabling delivery and read lock-free in the ISR, while private-interrupt enablement and redistributor registration serialize under `PRIVATE_STATE` at `Rank::GicPrivate`).
- **Object & thread/process lifecycle claims (`kernel/process/`, `kernel/security/token.rs`, `kernel/io/`, `kernel/executive/tp.rs`, `kernel/transaction/mod.rs`, `kernel/memory/fault.rs`, `kernel/registry/notify.rs`):** `process::user` `active_threads`/`exit_finalized` (paired with `Rundown`), `process::process` `win32_callout_state` / `session_id_plus_one`, `process::session` `win32_callout`, `process::win32::GLOBAL_WIN32_CALLOUT`, `security::token` CAS-updated privilege/integrity masks, `io::irp` `live_refs`/`tracked_*`, `io::file` `device_hint`/`txn_parameters`, `executive::tp` `WaitCompletionPacket` `wake_link`/`wait_gen`, `memory::fault` `ReadInFlight` `refs`/`status`, `transaction` `enlistment_key`/`key_refs`/`persisted_pins`, `registry::notify` completion `status`, and `rtl::persist::NO_MAP`.

### Architecture Memory Barriers
- **x86-64:** Page-table writes and UC MMIO xAPIC ICR writes are ordered by hardware, whereas x2APIC `WRMSR` (`0x830` ICR / `0x83F` SELF_IPI) is non-serializing (Intel SDM Vol. 3A §10.12.3), so `apic::wrmsr_ordered` emits `mfence; lfence` before writing x2APIC IPI MSRs.
- **arm64:** Explicit barriers are required everywhere: `dsb ishst` before broadcast TLB invalidation and before enabling GIC interrupt lines, `dsb ish; isb` after TLB invalidation, `dsb ishst; isb` before using a new mapping, `dsb ish` before raising a GIC SGI, `dsb sy; isb` after `icc_iar1_el1`, `dsb sy` before `icc_eoir1_el1`, and `GICD_CTLR.RWP` polling after `GICD_ICENABLER`.

---

## Atomics Rule

An `Atomic*` field or static is a deliberate concurrency decision, not a default substitute for locking. Every production `Atomic*` field or static declaration in `kernel/` must carry an explicit tag comment directly above it:

```rust
// ATOMIC(<class>): <justification>
```

Allowed classes:
- **`abi`:** a driver binary, Win32k caller, or assembly stub performs an interlocked or unsynchronised access on that word (naming the WDK macro, export, or asm symbol). Permitted only in `kernel/arch/`, `kernel/hal/dispatch.rs`, `kernel/debug/variables.rs`, `kernel/power/mod.rs` (Win32k `PBOOLEAN`), or `#[unsafe(no_mangle)]` / `pub static` WDK exports.
- **`lock`:** the word implements a lock, reference count, or rundown primitive.
- **`protocol(<Heading>)`:** a written lock-free publication, handoff, or SMP protocol with explicit lifetime protection; `<Heading>` must match a Markdown heading in this document (`doc/LOCKING.md`).
- **`stat`:** a counter, monotonic ID generator, or read-mostly boot/diagnostic knob whose staleness is harmless (never mutable object or protocol state).

Anything else is not an atomic: boot-initialized values use `nk_kcore::BootOnce<T>` or `nk_kcore::BootOncePtr<T>`, CPU/thread-affine state uses `nk_kcore::OwnerCell<T, W>` with an `OwnerWitness`, and lock-guarded state lives inside its lock (`SpinLock<T>` / `PushLock<T>`) or uses `nk_kcore::LockedCell<T, L>` / `nk_kcore::PeekCell<A, L>` / `nk_kcore::PeekPtr<T, L>`. Private static atomics in production code must have at least one reader (zero write-only statics).

**Memory-ordering rule:**
- Use `Relaxed` for accesses guarded by a lock (naming the lock) or harmless `stat` counters.
- Use `Release`/`Acquire` for publication or handoff (naming the pairing reader/writer).
- Use `SeqCst` only for a store-load (Dekker) ordering pair or an explicit WDK/ISA full-barrier ABI contract, with a nearby comment stating the partner (`// SeqCst: pairs with ...` or `// SeqCst: WDK full-barrier ABI ...`).

**Enforcer:** `tools/unsafe_audit_gate.py` (`make unsafe-check` / `make gate-fast`) enforces `// ATOMIC(...)` tags (rejecting the retired `debt(...)` class), `protocol(<Heading>)` heading existence in `doc/LOCKING.md`, `abi` path restrictions, zero write-only private static atomics, `SeqCst` partner comments, and exact-equality ratchets (`atomics`, `seq_cst`) in `tools/unsafe_ratchet.toml`.

### Driver-Shared Words (`lib/ntabi`)

Shared words in driver-visible `#[repr(C)]` structures (`lib/ntabi`) are typed directly by their concurrency contract so mixed plain/atomic access fails to compile — never turned into atomics wholesale:

- **Typed as `Atomic*` in `lib/ntabi`:**
  - *ABI interlocked/unsynchronised words:* `IRP.{CancelRoutine, Cancel}` (Dekker pair consolidated into `io::irp::install_cancel_routine` / `clear_cancel_routine` and `IoCancelIrp`), `SLIST_HEADER.{Alignment, Region}`, `SLIST_ENTRY.Next`, `KSPIN_LOCK`, `EX_SPIN_LOCK`, `EX_PUSH_LOCK`, `EX_RUNDOWN_REF`, `RTL_RUN_ONCE`, `FAST_MUTEX.{Count, Contention}`, `HalDispatchTable` slots.
  - *NK lock/refcount words:* `OBJECT_HEADER.{PointerCount, HandleCount, Lock, TypeIndex, InfoMask, Flags, Reserved}`, `OBJECT_HEADER_NAME_INFO.{Directory, Reserved}`, `DISPATCHER_HEADER.{Type, TimerMiscFlags, SignalState}` (writes require `ObjectLock`; lockless peeks use `kcore::object::read_signal`), `FILE_OBJECT.{Busy, Waiters}` (`io::file::FileObjectLock`), `IO_REMOVE_LOCK.{Removed, IoCount}`.
  - *Publication/claim/counter words:* `FILE_OBJECT.CompletionContext`, `FILE_LOCK.LockInformation`, `KDPC.{Number, DpcData}`, `KAPC_STATE.{InProgressFlags, KernelApcPending, UserApcPendingAll}`, `DEVOBJ_EXTENSION.{StartIoCount, StartIoFlags}`, `KINTERRUPT.{ServiceCount, DispatchCount}`, `KENTROPY_TIMING_STATE.EntropyCount`.
  - *Shared flag words without a single cross-driver lock:* `FILE_OBJECT.Flags`, `DEVICE_OBJECT.Flags`, `DRIVER_OBJECT.Flags` (NK reads atomically and mutates via `fetch_or`/`fetch_and`).
- **Must stay plain behind their named lock or single owner (never `Atomic*`):**
  - `IRP.CancelIrql`, `DEVICE_OBJECT.CurrentIrp` (`io::irp::CancelLock`).
  - `DEVICE_OBJECT.{ReferenceCount, AttachedDevice}` (`io::device::DATABASE` / `Guard<'_, IoDatabase>`).
  - `VPB.{Flags, ReferenceCount}` (`Rank::Vpb`), `KDEVICE_QUEUE.{DeviceListHead, Busy}` (`KDEVICE_QUEUE.Lock`), `KAPC.Inserted` (`Thread.apc` / `Rank::Apc`), `ERESOURCE` fields (`ERESOURCE.SpinLock`), `DISPATCHER_HEADER.WaitListHead` / `KMUTANT.OwnerThread` / `KSEMAPHORE.Limit` / `KQUEUE.*` (`ObjectLock`), `FILE_OBJECT.CurrentByteOffset` (`FileObjectLock`), `FILE_OBJECT.PrivateCacheMap` / `SECTION_OBJECT_POINTERS.*` (`cache::MASTER`), `FAST_MUTEX.{Owner, OldIrql}` (holder-only).
  - Single-owner IRP/MDL fields: `IRP.{PendingReturned, IoStatus, CurrentLocation, MdlAddress, UserIosb, Flags}`, `IO_STACK_LOCATION.Control`, `MDL.{MdlFlags, MappedSystemVa}`.

---

## Driver-Owned Locks

Drivers use Windows' unranked lock primitives directly in driver memory (`KSPIN_LOCK`, queued spin locks, `EX_SPIN_LOCK`, `KINTERRUPT.ActualLock`, `IoAcquireCancelSpinLock`, `KDEVICE_QUEUE.Lock`, `EX_PUSH_LOCK`, `ERESOURCE`, fast/guarded mutexes).

- NK touches driver lock words strictly via atomic raw-pointer operations and never holds any ranked NK spin lock while calling a driver callback or acquiring a driver's `KSPIN_LOCK` / `ERESOURCE` spinlock (the sole documented exception is `KeIpiGenericCall`, which holds `Rank::Ipi` on the initiating CPU while broadcasting the driver's IPI worker across all CPUs at `IPI_LEVEL`).
- Cancel routines (`IoCancelIrp`) enter holding `CANCEL_LOCK` at `DISPATCH_LEVEL` and release it via `IoReleaseCancelSpinLock` before taking any subsystem spin lock.
- Waiter queues for driver `EX_PUSH_LOCK`s live in NK's ranked waiter-queue table (`Band 3`) rather than chained through the driver's lock word.
- If a driver violates IRQL rules, NK honors the move (matching Windows retail behavior) and emits an `NK-VERIFY` line that fails test runs.
