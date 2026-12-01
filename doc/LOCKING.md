# Locking and SMP

How NK coordinates IRQLs, spin locks, passive locks, dispatcher waits, and cross-CPU state on x86-64 and arm64.

The exact numeric rank of every `ke::SpinLock` lives in one authoritative place: `kernel/ke/spinlock.rs` (`pub enum Rank`). This document defines the **rank bands**, **cross-subsystem ordering invariants**, and **lock-free / SMP protocols**.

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

**Rules (`kernel/ke/irql.rs`):** interrupts stay enabled from early boot; IRQL masks them. `raise` may never lower (`IRQL_NOT_GREATER_OR_EQUAL` 0x9) and `lower` may never raise (`IRQL_NOT_LESS_OR_EQUAL` 0xA). Moving below `DISPATCH_LEVEL` is the only point where preemption occurs, so any held spin lock pins the thread to its CPU.

---

## Lock Hierarchy (Rank Bands)

`ke::SpinLock<T>` is a fair ticket lock that raises IRQL to its rank's level and checks strict ascending rank against the per-CPU held-lock stack (`nk_ke::Held` in `arch::percpu()`, a fixed 8-entry stack updated with interrupts masked so an ISR never sees a torn stack). **Two locks of the same rank never nest.**

```mermaid
flowchart TB
    P["Passive Locks (PASSIVE_LEVEL / APC_LEVEL; rank-checked PushLocks)<br/>Mutexes: pnp::ENGINE -> ldr::LOADER · ps::silo::MONITORS · cc::BCB_MUTEX<br/>Ranked PushLocks: CmMounts(1) -> CmHive(2) -> Sessions(3) -> AddressSpaceSwap(4)<br/>-> AddressSpace(5) -> SessionViews(6) -> Pagefiles(7); hal::variables::FIRMWARE"]
    OBJ["Dispatcher ObjectLock (DISPATCH_LEVEL, unranked bit 7 of Header.Type)<br/>Event · Semaphore · Timer · Mutant · KQUEUE · Thread<br/>(Exception: QueueAttach at Band 1 precedes KQUEUE's ObjectLock)"]
    B1["Band 1 (Ranks 10–49, DISPATCH_LEVEL)<br/>Distinct per-subsystem tables: Drivers(10) · Shutdown(11) · FileSystems(12) · AsyncIrps(13)<br/>QueueAttach(14) · IoDeviceHints(15) · IoTxnParameters(16) · PnP(17–22)<br/>ObTypes/Props(23–24) · FsRtl(25–29) · KTM(30–32) · StackExpand(33) · Vpb..Mappings(46)..ProcessJobLink(49)"]
    B2["Band 2 (Ranks 100–120, DISPATCH_LEVEL)<br/>Memory & Cache core:<br/>Pool (100) -> CcMaster (101) -> CcVacbs (102) -> CcDirty (103) -> AddressSpace (110) -> PFN / Frames (120)"]
    B3["Band 3 (Ranks 200–235, DISPATCH_LEVEL)<br/>Scheduler & Low-level Kernel:<br/>IPI (200) -> WorkQueue (210) -> InterruptConnect (212) -> PushLock (215) -> Apc (216)<br/>-> Uuid/Routing/Callbacks (217–219) -> Ready (220) -> TimerTable (230) -> SD/Silo/Impersonation (232–234) -> ObjectHeader (235)"]
    B4["Band 4 (Ranks 238–250, HIGH_LEVEL)<br/>Innermost / Any-IRQL:<br/>PciConfig (238) -> DpcQueue (240) -> BugCheckCallbacks (242) -> Modules (245) -> Console (250)"]

    P --> OBJ --> B1 --> B2 --> B3 --> B4
```

### Critical Cross-Subsystem Ordering Invariants

1. **Passive locks before spin locks:** Sleeping locks (`PushLock`, `KMUTANT`, guarded mutex) are never acquired while holding any `SpinLock` or above `APC_LEVEL`. Ranked `PushLock`s enforce strict ascending `PassiveRank` order via per-thread `Thread::held_passive_ranks` (active in release builds too because `[profile.release]` enables `debug-assertions = true`).
   - `pnp::engine::ENGINE` may acquire `ldr::LOADER` (loading a driver for a device), never the reverse.
   - `AddressSpace::swap_lock` (`PassiveRank::AddressSpaceSwap`) serializes multi-phase swap-outs around `AddressSpace::lock` (`PassiveRank::AddressSpace`) and `mm::pagefile::PAGEFILES` (`PassiveRank::Pagefiles`); `AddressSpace::lock` is taken before `PFN` (`Band 2`) and never held across `PAGEFILES` (it may acquire `PagefileBacking::frames` during `unmap_vad_ptes`, never the reverse).
   - `Session::views` / `SYSTEM_VIEWS` (`PassiveRank::SessionViews`) may take `PagefileBacking::frames`, never `ps::session::SESSIONS` (`PassiveRank::Sessions`).
   - Because delete procedures may take passive locks or call driver/Win32k/RM callbacks, `ObjectType::deletes_at_passive()` is safe-by-default: any type with a `DeleteProcedure` defers final deletion to a `PASSIVE_LEVEL` worker whenever the last reference drops above `PASSIVE_LEVEL`, except the small built-in whitelist of strictly `DISPATCH_LEVEL`-safe destructors (`THREAD_TYPE`, `DEVICE_TYPE`, `TOKEN_TYPE`, `IO_COMPLETION_TYPE`, `WAIT_COMPLETION_PACKET_TYPE`, `CALLBACK_TYPE`).
2. **Memory & Cache core (`Band 2`):**
   - `Band 1` tables (`10..=49`) hold heap-allocated `Vec`/`BTreeMap`s, so they may allocate from `Pool` (100) while held — therefore `Pool` ranks *inner to* (numerically above) all Band 1 subsystem tables.
   - `Pool` (100) and `AddressSpace` (`mm::map::NEXT_VA`, 110) each take `PFN/Frames` (120), never each other; `mm::map`'s `LIVE`/`RESERVED` tables sit in Band 1 at `Mappings` (46).
   - `CcMaster` (101) -> `CcVacbs` (102) -> `CcDirty` (103) -> `AddressSpace` (110) -> `PFN` (120). Cache manager BCB guarded mutexes sit at `APC_LEVEL` *inside* a filesystem's own `ERESOURCE`s so filesystem lock order is never inverted.
   - `ObjectHeader` (235) sits inner to (numerically above) `Pool` so security-descriptor replacement frees the old block *after* releasing it.
3. **Never call drivers, complete IRPs, or wake waiters under a spin lock:**
   - Every subsystem (`fsrtl::oplock`, `fsrtl::notify`, `fsrtl::lock`, `tm`, `io::irp`, `pnp::notify`, `ke::object`) collects IRPs to complete, callbacks to invoke, objects to dereference, and threads to ready (`Woken`) into locals, drops the spin lock, and only then invokes `IofCompleteRequest`, `KeSetEvent`, `woken.ready()`, or `object::dereference`.
4. **IPI & `HIGH_LEVEL` (`Band 3` / `Band 4`):**
   - `IPI` (200) can be taken while holding any `Band 1` or `Band 2` lock (e.g., TLB shootdown under `AddressSpace` / `Map`); it is held at `DISPATCH_LEVEL` (below IPI IRQL 14) so a CPU waiting for `IPI` still services an in-progress IPI without deadlock.
   - `Band 4` locks (`HIGH_LEVEL`) allocate nothing and call nothing except the console (innermost).

---

## Core SMP Protocols

### Per-CPU State
Per-CPU data lives behind `GS` (x86-64) or `x18`/`TPIDR_EL1` (arm64). Below `DISPATCH_LEVEL`, a thread can migrate between any two instructions, so per-CPU fields are either accessed at `>= DISPATCH_LEVEL` or read in a single atomic register-relative instruction (e.g., `gs:[0x188]` for current thread). On arm64, interrupt exit always reloads `x18` from `TPIDR_EL1` rather than the trap frame in case the thread migrated while preempted.

### Lock-Free Context Switch (`swap_busy` & Idle-Only Stealing)
No spin lock is held across a context switch (`kernel/ke/sched.rs`):
- **`swap_busy`:** Before a departing thread is queued on a ready queue while still executing on its stack, its `swap_busy` flag is set; the *next* thread running on that CPU clears it once the old stack is retired (or buries an exiting thread — a thread never frees its own stack).
- **Only idle threads wait or steal:** If a non-idle thread picks a successor whose `swap_busy` is still set, it switches to the CPU's idle thread to wait, and *only* idle threads steal from another CPU's ready queues. Because no CPU ever waits for an idle thread, circular stack-wait deadlocks are impossible and two ready queues are never locked simultaneously.
- **Priority changes:** Serialized under the target thread's `ObjectLock` (which may take a ready queue lock inside it) using a publish-then-read / write-then-look protocol so a queued thread never lingers at a stale priority.

### Waiting and Waking (`nk_ke::WaitRegister`)
The race between a thread going to sleep and concurrent wakers (object signal, timeout expiry, alert, APC) is resolved by one CAS word per thread (`WaitRegister`, exhaustively model-checked in `lib/ke`):
1. The waiter calls `register.begin()` *before* linking wait blocks under `ObjectLock`.
2. At most one waker claims the thread per wait (`register.claim(status)`). If the thread already committed to sleep, the winner readies it *after* dropping `ObjectLock` (so stack-allocated events can be freed the instant `wait` returns); if not yet committed, the thread's commit fails and it never sleeps.
3. Wait-for-all locks all target `ObjectLock`s in ascending pointer order, takes all or none, and unlocks in reverse.
4. `KQUEUE` adds `QUEUE_ATTACH_LOCK` (Band 1) acquired *before* the queue's `ObjectLock` across `KeRemoveQueue`, `thread_exit`, and `KeRundownQueue` so `KeRundownQueue` cannot return (and the caller cannot free the `KQUEUE`) while another CPU is still detaching in `release_active_slot_locked`.

### Cross-CPU Kernel APC Fences
`KeInsertQueueApc` holds the target's APC lock, links the APC, sets `KernelApcPending`, and executes a `SeqCst` fence before inspecting the target's wait register, run state, CPU, and disable counts. Every mirror site on the target (`interrupts_wait`, `switched_in`, leaving a critical/guarded region) executes a `SeqCst` fence between publishing its state and checking `KernelApcPending`, guaranteeing no APC is ever stranded.

### Lock-Free Interrupt Chain Gate (`kernel/ke/kinterrupt.rs`)
ISR vector-chain walking cannot take the `DISPATCH_LEVEL` `InterruptConnect` spin lock (only `Band 4` `HIGH_LEVEL` locks are legal from an ISR). Each interrupt vector chain uses a single atomic gate word holding `(active_walkers, writer_bit)`. Walkers increment while `writer_bit == 0`; `IoConnectInterrupt`/`IoDisconnectInterrupt` (serialized by the connect lock at `DISPATCH_LEVEL`) raise to `HIGH_LEVEL` (preventing self-deadlock on the same vector), set `writer_bit`, spin until `active_walkers == 0`, mutate the chain, and clear the word.

### Other Lock-Free Primitives
- **Tokens (`se`):** Immutable after publication except `luid < 64` privilege bits updated via `AtomicU64` (`NtAdjustPrivilegesToken`).
- **ETW providers (`etw`), entropy timing (`ke::entropy`), `SLIST_HEADER` (16-byte CAS), and rundown protection (`ex::rundown`):** Coordinated atomically without spin locks so drivers can invoke them at any IRQL.

### arm64 Memory Barriers
x86-64 orders page-table writes and APIC ICR writes in hardware; arm64 inserts explicit barriers: `dsb ishst` before broadcast TLB invalidation, `dsb ish; isb` after invalidation, `dsb ishst; isb` before using a new mapping, and `dsb ish` before raising a GIC SGI.

---

## Driver-Owned Locks

Drivers use Windows' unranked lock primitives directly in driver memory (`KSPIN_LOCK`, queued spin locks, `EX_SPIN_LOCK`, `KINTERRUPT.ActualLock`, `IoAcquireCancelSpinLock`, `KDEVICE_QUEUE.Lock`, `EX_PUSH_LOCK`, `ERESOURCE`, fast/guarded mutexes).

- NK touches driver lock words strictly via atomic raw-pointer operations and never holds any ranked NK spin lock while calling a driver callback or acquiring a driver's `KSPIN_LOCK` / `ERESOURCE` spinlock (the sole documented exception is `KeIpiGenericCall`, which holds `Rank::Ipi` on the initiating CPU while broadcasting the driver's IPI worker across all CPUs at `IPI_LEVEL`).
- Cancel routines (`IoCancelIrp`) enter holding `CANCEL_LOCK` at `DISPATCH_LEVEL` and release it via `IoReleaseCancelSpinLock` before taking any subsystem spin lock.
- Waiter queues for driver `EX_PUSH_LOCK`s live in NK's ranked waiter-queue table (`Band 3`) rather than chained through the driver's lock word.
- If a driver violates IRQL rules, NK honors the move (matching Windows retail behavior) and emits an `NK-VERIFY` line that fails test runs.
