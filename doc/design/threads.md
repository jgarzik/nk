# Threads, scheduling, and queues (`kcore`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose and boundary

`kcore` owns thread scheduling, SMP work-stealing, dispatcher waits, mutexes,
`KQUEUE` worker pools, APCs, DPCs, kernel timers, dynamic kernel stack
expansion, and executive work queues. Process creation, PEB/TEB, jobs, and
Ring 3 return live in [processes.md](processes.md); CPU bring-up and clocks
live in [processors.md](processors.md). Pure wait-register, APC, lock-stack,
and scheduler logic lives in `lib/kcore/`; kernel glue lives in
`kernel/kcore/` and `kernel/executive/work.rs`.

## Architecture and flows

### SMP scheduling and context switch

```text
Thread ready (wakeup / create / yield)
  |-- If IRQL >= DISPATCH_LEVEL: append to this CPU's FIFO deferred_ready list
  |     (flushed when IRQL drops below DISPATCH_LEVEL, at DPC exit, interrupt
  |     return to < DISPATCH_LEVEL, dispatch(), or idle_loop; unguarded
  |     >= DISPATCH_LEVEL callers arm a DPC self-interrupt)
  +-- Publish to target CPU's 32-level ReadyQueue
        --> If higher priority than running: raise DISPATCH interrupt / IPI
        --> Dispatcher (DISPATCH_LEVEL):
              |-- Local queue & swap_busy == 0 -> drop lock -> switch_context
              |     (next thread clears old swap_busy or buries exited stack)
              |-- Local queue & swap_busy == 1 -> switch to Idle to wait
              +-- Local queue empty -> Idle steals highest-prio compatible thread
```

### Wait and wake handshake

```text
Waiter thread                         Waker (signal / timer / alert / APC)
  1. ThreadState::begin()
  2. Lock ObjectLock -> check avail
     - Available: take() -> unlock
     - Else: link wait blocks -> unlock
  3. ThreadState::commit()            1. Lock ObjectLock -> signal & find waiter
     (WaitPhase + SWAP_BUSY + Waiting)2. ThreadState::claim(status) [1 winner]
                                      3. Unlock ObjectLock -> woken.ready()
```

## Design decisions and invariants

- **Preemptive priority scheduling and `Thread` body:** 32 priorities
  (`0..=31`), per-CPU ready queues, hard affinity masks honored on enqueue,
  steal, and periodic load balancing (`balance_load`), and `swap_busy` plus
  idle-only stealing so no lock or IRQL guard is ever held across a context
  switch ([LOCKING.md](../LOCKING.md)). `IDLE_CPUS` tracks idling processors
  for atomic wake-burst claim (`try_claim_idle_cpu`), `Dispatcher::{ready_mask,
  ready_count}` allows `steal()` and `balance_load()` to skip empty remote
  queues lock-free, and `publish_ready` skips reschedule IPIs when the target
  is non-idle and running at `>=` the enqueued priority. Per-thread and
  per-process CPU cycles and 100 ns `KernelTime`/`UserTime` are charged at
  every tick and context switch (`KeQueryTotalCycleTimeThread`,
  `ThreadTimes`, `ProcessTimes`, `SystemProcessInformation`). `Thread`
  is an in-place-pinned `SafeBody` whose Windows `ETHREAD`/`KTHREAD` prefix
  and intrusive structs live in `Opaque<T>` accessed via PDB-checked field
  tokens; running-thread-affine fields use `OwnerCell<_, CurrentThread>`.
  Callers outside `kernel/kcore/` access the current thread strictly via
  `CurrentThread` or typed helpers. `PsCreateSystemThread` publishes the
  handle before readying the thread so handle failure never starts it.
- **Dispatcher objects and `ObjectLock`:** Events, semaphores, timers,
  mutants, `KQUEUE`s, threads, processes, files (`FILE_OBJECT.Event`), and
  jobs are waitable (up to 64 objects, wait-any or wait-all). `ObjectLock` is
  a `#[must_use]` `!Send` lock guard at `Rank::DispatcherObject` that owns
  wait-list and signal-state mutations. Wait-for-all locks target objects in
  ascending pointer order, takes all or none, and fixes its deadline once.
  NK-owned events use pinned safe `kcore::Event` / `EventSlot` / `StaticEvent`
  whose `Drop` asserts an empty wait list.
- **Kernel queues (`KQUEUE`) and I/O completion ports (`IoCompletion`):** Both
  enforce their concurrency limit (`MaximumCount` / `NumberOfConcurrentThreads`,
  defaulting to online CPUs when `0`) and release a worker's concurrency slot
  via `queue::BlockGuard` whenever an associated thread blocks in a wait
  (waking another waiting remover immediately if work is queued), restoring
  the slot on wakeup. `QUEUE_ATTACH_LOCK` (`Rank::QueueAttach`) precedes both
  `ObjectLock` (`KQUEUE`) and `IoCompletion::queue` across remove, block,
  unblock, thread exit, and rundown/teardown so `KeRundownQueue` and
  `IoCompletion::deleted` never return while another CPU is detaching.
  `UserMode` waits wake cleanly on user APCs and thread termination. Executive
  work queues (`kernel/executive/work.rs`) scale their dynamic worker caps
  proportionally to online CPUs (`4 * cpus` clamped to 16..=128 for
  critical/delayed, `cpus` clamped to 4..=32 for hypercritical).
- **Mutexes and critical/guarded regions:** Recursive `KMUTANT`s decrement
  `KernelApcDisable` (blocking normal kernel APCs) and transfer ownership
  directly to the woken waiter under `ObjectLock` on release. Fast and
  guarded mutexes raise to `APC_LEVEL`. Leaving the last region delivers
  pending APCs immediately.
- **APCs:** Special kernel APCs sort ahead of normal kernel APCs and run at
  `APC_LEVEL` unless in a guarded region; normal kernel APCs run their kernel
  routine at `APC_LEVEL` and normal routine at `PASSIVE_LEVEL` unless in a
  critical region. Cross-CPU delivery uses symmetric `SeqCst` fences
  ([LOCKING.md](../LOCKING.md)).
- **Suspension and user contexts (`kernel/kcore/suspend.rs`):** Both are done
  by the thread concerned. A suspended thread waits in a normal kernel APC
  (`KTHREAD.SchedulerApc`) for `KTHREAD.SuspendEvent`; `NtGetContextThread`
  and `NtSetContextThread` send it a special kernel APC, which it runs even
  while suspended, that works on the frame it entered the kernel with: its
  system call's, a trap's, or the context it will start with if it has not
  been in user mode. While the frame is being rewritten (`FrameHold`) a
  request waits until the thread lets it go, and a suspension until the
  thread is about to return to user mode. A thread that holds one of NK's
  passive locks is in a critical or guarded region, so it stops once it has
  left that. `KeUserModeCallback` records an entry of its own with interrupts
  off, so that a context set during a callback is the callback's, and the
  outer system call gets its own registers back. A thread made suspended runs
  up to its first entry to user mode and waits there. Ending a thread ends
  its suspension.
- **Deferred wakes at `>= DISPATCH_LEVEL` and IRP completion serialization:**
  `make_ready` at or above `DISPATCH_LEVEL` appends woken threads to the waking
  processor's intrusive FIFO `deferred_ready` list
  (`Dispatcher::{deferred_head,deferred_tail}` via `Thread::deferred_next`)
  without taking `Rank::Ready`. The list is flushed to target ready queues at
  `DISPATCH_LEVEL` with interrupts enabled and no spinlocks held when IRQL
  lowers below `DISPATCH_LEVEL` (`irql::lower_below_dispatch`), after each DPC
  routine (`dpc::drain`), on interrupt return to `< DISPATCH_LEVEL`, and before
  `dispatch()` or `idle_loop` halts. Leaving all kernel locks/IRQL guards while
  still at `>= DISPATCH_LEVEL` outside a DPC arms one `DISPATCH_LEVEL`
  self-interrupt so WDK drivers that lower `CR8` inline also flush promptly.
  Because Windows 10 19045.2006 preserves caller IRQL across `IofCompleteRequest`
  and wakes waiters immediately on `KeSetEvent` inside completion routines, NK
  additionally tracks cross-CPU `IofCompleteRequest` calls per target thread
  and completion event (`IrpCompletionTracker` + `seh::drop_on_unwind` in
  `kernel/io/irp.rs`) so blocking waits (`deadline != Some(0)`,
  `< DISPATCH_LEVEL`) on the completing IRP's event serialize behind Stage 2
  `IopCompleteRequest` queuing and deliver pending special kernel APCs before
  returning, without blocking unrelated waits or zero-timeout polls.
- **DPCs and timers:** Per-CPU DPC queues drain on a dedicated DPC stack
  whenever IRQL drops below `DISPATCH_LEVEL`. Per-CPU timer tables unlink
  expired timers under the table lock, drop it, and signal under `ObjectLock`;
  inserting a timer earlier than the local CPU's armed clock deadline pulls
  the one-shot hardware timer forward down to `100 µs`. Thread quanta
  (`31.25 ms`) and anti-starvation aging scans (`312.5 ms`) charge real
  elapsed interrupt time so variable tick rates never skew scheduling.
- **Dynamic stack expansion and callout pools:**
  `KeExpandKernelStackAndCalloutEx` switches onto guarded stack segments up to
  `0x11800` bytes with full `.pdata` unwind links back to the parent stack.
  Pre-allocated callout pools work at `DISPATCH_LEVEL` and recycle on
  normal return, freeing only on exception unwind.
- **Executive work queues:** `Delayed`, `Critical`, and `HyperCritical` pools
  grow dynamically up to a cap so work items never deadlock on a single worker.

## Departures from Windows

| Area | NK behavior vs. Windows 10 |
| --- | --- |
| Priority boosts and quantum decay | Dynamic I/O/event/APC boosts, 300 ms anti-starvation boosts (to priority 15), transitive priority inheritance across `PushLock` and `ERESOURCE` (with immediate restoration on release), and per-quantum/yield decay are implemented; no foreground/background quantum scaling. |
| Semaphore overflow / unowned mutant release | Bugchecks directly instead of raising a catchable kernel exception. |
| Stack expansion depth | At most 6 nested expanded segments per thread (`STATUS_NO_MEMORY` beyond). |
| Hardware breakpoints in a context | On x86-64, per-thread `Dr0`–`Dr7` (sanitized per Windows 10) and `CONTEXT_XSTATE` (`YMM0H..YMM15H`) are supported with Ring-3 `#DB` delivery on a dedicated `DB_IST` stack; on arm64, `NtSetContextThread` refuses debug registers that enable hardware breakpoints (`STATUS_NOT_SUPPORTED`) and reading them returns zeros. |
| Kernel stack size | 32 KiB per thread (64 KiB aligned with guard page) vs. Windows x64's 24 KiB. |
