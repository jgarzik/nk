# Threads, Scheduling & Queues (`kcore`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose & Boundary

`kcore` owns kernel thread scheduling, SMP work-stealing, dispatcher waits, mutexes, `KQUEUE` worker pools, APCs, DPCs, kernel timers, dynamic kernel stack expansion, and system work queues. User-mode process/thread creation, PEB/TEB, jobs, and Ring 3 bootstrapping live in [processes.md](processes.md); per-CPU hardware setup and interrupts live in [processors.md](processors.md).

- **Pure logic (`lib/kcore/`):** wait-register CAS state machine (`lib.rs`, `wait.rs`), APC queueing/delivery decisions (`apc.rs`), ticket locks, held-lock/IRQL stacks & lock witnesses (`lib.rs`), priority-queue selection (`sched.rs`), CPU topology (`topology.rs`).
- **Kernel glue (`kernel/kcore/`):** `thread.rs`, `object.rs`, `wait.rs`, `queue.rs`, `mutex.rs`, `apc.rs`, `dpc.rs`, `timer.rs`, `expand.rs`, `irql.rs`, `spinlock.rs`, `kspin.rs`, `percpu.rs`, `ipi.rs`; executive work queues live in `kernel/executive/work.rs`.

---

## Architecture & Flows

### SMP Scheduling & Context Switch Flow

```mermaid
flowchart LR
    RDY["Thread Ready<br/>(wakeup / create / yield)"] --> ENQ["Enqueue on target CPU's<br/>32-level priority ReadyQueue"]
    ENQ -->|"Higher prio than running"| KICK["Raise DISPATCH interrupt<br/>(or IPI to target CPU)"]
    KICK --> DISP["Dispatcher (IRQL = DISPATCH_LEVEL)"]
    DISP --> PICK{"Local ReadyQueue<br/>has thread?"}
    PICK -->|"Yes, swap_busy == 0"| SW["Drop lock -> arch::switch_context<br/>Next thread clears old swap_busy / buries exited"]
    PICK -->|"Yes, swap_busy == 1"| IDLE["Switch to local Idle thread<br/>(only Idle waits on swap_busy)"]
    PICK -->|"Empty"| STEAL["Idle thread steals highest-prio<br/>compatible thread from another CPU"]
```

### Wait & Kernel Queue (`KQUEUE`) Flow

```mermaid
sequenceDiagram
    participant T as Waiting Thread
    participant WR as WaitRegister (CAS)
    participant OBJ as Dispatcher ObjectLock
    participant W as Waker (Signal / Timer / Alert)

    T->>WR: begin()
    T->>OBJ: Lock -> check available()
    alt Not available
        T->>OBJ: Link wait block(s) -> Unlock
        T->>WR: commit_sleep()
        W->>OBJ: Lock -> signal & find waiter
        W->>WR: claim(status) [exactly one winner]
        W->>OBJ: Unlock -> woken.ready()
    else Available
        T->>OBJ: take() -> Unlock
    end
```

---

## Key Design Decisions & Invariants

- **Preemptive priority scheduling & `Thread` `SafeBody` (`kernel/kcore/thread.rs`):** 32 priorities (`0..=31`), per-CPU ready queues, hard affinity masks honored on enqueue and steal, `swap_busy` + idle-only stealing to eliminate lock-held-across-switch deadlocks ([LOCKING.md](../LOCKING.md)), and a dispatch-entry fail-stop check asserting zero held spinlocks and zero active `irql::Raised` guards. `Thread` is an `object::object::SafeBody` registered via `Kind<Thread>::register` (`nk_private: true`, `delete_at_dispatch: true`) and constructed in place via `InitPinned`: driver-visible `ETHREAD`/`KTHREAD` prefix bytes and intrusive C structs live in `Opaque<T>` (accessed through PDB-verified `nk_ntabi::thread::field::*` `Field<ETHREAD, T>` tokens), running-thread-affine fields live in `OwnerCell<_, CurrentThread>`, `irp_list` lives in `SpinLock<Opaque<LIST_ENTRY>>`, and `apc` lives in `SpinLock<ApcLock>`. Internal callers outside `kernel/kcore/` access the current thread exclusively through `CurrentThread: Deref<Target = Thread>` (refusing DPC/ISR), `thread::current_id()`, or `thread::with_running_thread(...)` (`thread::current()` is `pub(in crate::kcore)` with `KeGetCurrentThread` confined to `kernel/kcore/thread.rs`, enforced by `thread-current-confinement` and `raw_thread_current = 0` in `tools/unsafe_audit_gate.py`), and hold arbitrary threads via `&Thread` or `ObRef<Thread>`. `PsCreateSystemThread` publishes the creator's handle before readying the thread so a failed handle open never runs the thread.
- **Dispatcher objects, `ObjectLock`, & safe `kcore::Event` (`kernel/kcore/object.rs`, `wait.rs`):** Events, semaphores, timers, mutants (`KMUTANT`), `KQUEUE`s, threads, processes, files (`FILE_OBJECT.Event`), and jobs are waitable (`ZwWaitForSingleObject` / `WaitForMultipleObjects` up to 64 objects, wait-any or wait-all). `ObjectLock` is `#[must_use]` + `!Send`, participates in spinlock/IRQL LIFO guard accounting, and owns all wait-list and signal-state mutations as methods (`available`, `take_object`, `link`, `unlink`, `satisfy`, `satisfy_one`, `abandon_all`). Wait-for-all locks target `ObjectLock`s in ascending pointer order, takes all-or-none, and fixes its timeout deadline once. NK-owned events use pinned safe `kcore::Event` (`Pin<&Event>`), `kcore::EventSlot` (for stack slots via `core::pin::pin!`), and `kcore::StaticEvent` (`BootOnce`-synchronized), whose `Drop` verifies an empty wait list under `ObjectLock`; driver/OB `*mut KEVENT` pointers use `kcore::wait::*_event_raw`, while the exported `Ke{Initialize,Set,Pulse,Reset,Clear,ReadState}Event` C-ABI functions are `#[deprecated]` for interior kernel code.
- **Kernel queues (`KQUEUE`, `kernel/kcore/queue.rs`):** Implements Windows' concurrency-limited LIFO/FIFO dispatcher queue:
  - Enforces `CurrentCount < MaximumCount` across `KeInsertQueue`, `KeInsertHeadQueue`, `KeRemoveQueue`, and `object::available`.
  - Tracks per-thread active queue association (`Thread::queue` / `ThreadListHead`), releasing the slot on queue switch or `thread::exit()`.
  - `QUEUE_ATTACH_LOCK` (acquired before the queue's `ObjectLock`) serializes `KeRemoveQueue`, `thread_exit`, and `KeRundownQueue` so `KeRundownQueue` cannot return while another CPU is still detaching, and wakes all blocked `KeRemoveQueue` callers with `STATUS_ABANDONED_WAIT_0`.
  - `UserMode` `KeRemoveQueue` waits wake cleanly on user APCs and thread termination (`STATUS_USER_APC`).
- **Mutexes & critical/guarded regions (`kernel/kcore/mutex.rs`):** Recursive `KMUTANT`s decrement `KernelApcDisable` (blocking normal kernel APCs); releasing a mutex transfers ownership directly to a woken waiter under the mutex's `ObjectLock` before it runs. Guarded mutexes / fast mutexes raise IRQL to `APC_LEVEL`. Leaving the last critical/guarded region delivers pending APCs immediately.
- **APCs (`kernel/kcore/apc.rs`):** Special kernel APCs (no normal routine) sort ahead of normal kernel APCs and run at `APC_LEVEL` unless in a guarded region (`SpecialApcDisable`); normal kernel APCs run their kernel routine at `APC_LEVEL` and normal routine at `PASSIVE_LEVEL` unless in a critical region. Cross-CPU delivery relies on symmetric `SeqCst` fence pairs ([LOCKING.md](../LOCKING.md)). User-mode APCs deliver on return to Ring 3 ([processes.md](processes.md)).
- **DPCs & timers (`kernel/kcore/dpc.rs`, `timer.rs`):** Per-CPU DPC queues execute on a dedicated DPC stack whenever IRQL drops below `DISPATCH_LEVEL`. Each CPU keeps its own timer table; expiry unlinks under the table lock, drops it, and signals under the timer's `ObjectLock`.
- **Dynamic stack expansion & callout pools (`kernel/kcore/expand.rs`):** `KeExpandKernelStackAndCalloutEx` switches onto dynamically sized guarded stack segments up to `MAXIMUM_EXPANSION` (`0x11800`, supporting >32 KiB NTFS/FltMgr callouts) via `arch::call_on_stack` with full `.pdata` unwind links back to the parent stack. Pre-allocated pools (`KeAllocateCalloutStack{,Ex}`, 64 KiB large stacks) work even at `DISPATCH_LEVEL` and recycle their segment back into `CalloutStackPool` on normal return (`thread::pop_segment_returning`), stranding and freeing only on exception unwind.
- **Work queues (`kernel/executive/work.rs`):** `Delayed`, `Critical`, and `HyperCritical` pools grow dynamically under load (up to a cap) and never deadlock on a fixed single worker.

---

## Departures from Windows & Limits

| Area | NK Behavior vs. Windows 10 |
| --- | --- |
| Priority boosts & quantum decay | Fixed priority levels without dynamic I/O starvation boosts beyond explicit `IofCompleteRequest` boosts; no foreground/background quantum scaling. |
| Semaphore overflow / unowned mutant release | Bugchecks directly instead of raising a catchable kernel exception. |
| Stack expansion depth | At most 6 nested expanded stack segments per thread (`STATUS_NO_MEMORY` beyond). |
| Kernel stack size | 32 KiB per thread (64 KiB aligned with guard page), larger than Windows x64's 24 KiB; no driver may assume exact size. |

---

## Pointers

- Pure logic: `lib/kcore/` (`lib.rs`, `wait.rs`, `apc.rs`, `sched.rs`, `topology.rs`, `bugcheck.rs`)
- Kernel implementation: `kernel/kcore/` (`thread.rs`, `object.rs`, `wait.rs`, `queue.rs`, `mutex.rs`, `apc.rs`, `dpc.rs`, `timer.rs`, `expand.rs`, `irql.rs`, `spinlock.rs`, `kspin.rs`), `kernel/executive/work.rs`
