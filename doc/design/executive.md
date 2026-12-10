# Executive Primitives (`executive`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose & Boundary

`executive` provides driver-facing synchronization, memory-list, timer, rundown, callback, UUID, and kernel extension-host primitives built on top of `kcore` and `memory`.

- **Pure logic (`lib/executive/`):** push-lock bit transitions (`pushlock.rs`), `ERESOURCE` owner/waiter hand-over rules (`resource.rs`), `EX_SPIN_LOCK` bits (`spinlock.rs`), rundown word transitions (`rundown.rs`), lookaside argument checks (`lookaside.rs`), `EX_TIMER` parameter validation (`timer.rs`).
- **Kernel glue (`kernel/executive/`):** `pushlock.rs`, `resource.rs`, `timer.rs`, `rundown.rs`, `spinlock.rs`, `lookaside.rs`, `slist.rs`, `uuid.rs`, `callback.rs`, `extension.rs`, `pcw.rs`, `timezone.rs`.

---

## Key Design Decisions & Invariants

- **Push locks (`EX_PUSH_LOCK`, `kernel/executive/pushlock.rs`):** Driver owns the 64-bit lock word with Windows' exact bit encoding; NK mutates it only via atomic CAS. **Divergence from Windows:** instead of chaining stack waiter blocks through the driver's lock word, NK keeps waiter queues in its own ranked tables (`Rank::PushLock`, `Rank::PushLockAddr`), avoiding foreign-pointer chasing while preserving exact shared/exclusive fairness and wake semantics. Callers must enter a critical region themselves (matching Windows); internal callers outside `kernel/executive/` acquire exclusive push locks via RAII `PushLockExclusiveGuard` (`resource-pushlock-confinement`, `raw_resource_pushlock = 0`).
- **Executive resources (`ERESOURCE`, `kernel/executive/resource.rs`):** State lives in the driver's `ERESOURCE` guarded by its internal `KSPIN_LOCK`. Waiter blocks live on waiting threads' stacks (no lazy event/semaphore pool allocations); owner tables grow/free *outside* the resource's spinlock. Interior callers acquire and release resources exclusively through RAII `ResourceGuard` (requiring a `&CriticalRegionGuard` witness at compile time; raw acquire/release are `pub(in crate::executive)`, enforced by `resource-pushlock-confinement`, `raw_resource_pushlock = 0`). Supports shared/exclusive recursion, `ExConvertExclusiveToSharedLite`, owner pointers (`ExSetResourceOwnerPointer` with low two bits set for async I/O completion on another thread), and `ExEnterCriticalRegionAndAcquireResource{Exclusive,Shared}`. Releasing an unowned resource bugchecks (`RESOURCE_NOT_OWNED`).
- **IR timers (`NtCreateIRTimer`, `kernel/executive/tp.rs`):** As in Windows, `Reserved` points to the timer's identifier: a kind from `ExpIRTimerDescs` (`nk_executive::timer::IR_TIMERS`) in the low word, an instance in the high word. A user-mode creator needs the kind's service SID in its token or, for a kind without one, wake-timer access (`WAKE_TIMER_SDDL`). A kernel-mode creator naming a SID-guarded kind is a `KERNEL_SECURITY_CHECK_FAILURE`.
- **Executive timers (`EX_TIMER`, `kernel/executive/timer.rs`):** Drivers may only wait on an `EX_TIMER`'s address, so NK lays out `Opaque<KTIMER>` at offset 0 followed by NK's `Opaque<KDPC>` and `Opaque<WORK_QUEUE_ITEM>` retirement state, allocated via `PoolBox<ExTimer>`.
  - **Safe retirement across CPUs (why 3× `dpc::flush`):** `ExDeleteTimer` can race a concurrent expiry on another CPU or run from inside the timer's own callback. `retire()` runs: `KeCancelTimer` -> `dpc::flush()` (drains any expiry/callback already in flight before the delete mark) -> `KeCancelTimer` (cancels any re-arming done by that callback) -> `dpc::flush()` -> `dpc::flush()` (drains any DPC queued during that second window) -> `PoolBox` drop -> delete callback. Synchronous delete runs this inline; async delete offloads to a worker thread.
- **Run-down protection (`kernel/executive/rundown.rs`):** Lock-free acquire/release at any IRQL using Windows' word encoding (holder count -> pointer to deleter's stack event block on rundown). Interior kernel owners use `Rundown` with RAII guards (`RundownRef`, `ArcRundownGuard`, `OwnedRundownGuard`) and `wait_for_release` / `drain_exclusive`. Cache-aware variant stripes per-CPU counts on 64-byte cache lines; individual lines may go negative and only their sum is meaningful at rundown.
- **Sequenced & lookaside lists (`slist.rs`, `lookaside.rs`):** `SLIST_HEADER` push/pop/flush execute as a single 16-byte CAS (`arch::swap_pair`) directly on driver memory. Lookaside lists (`ExInitializeNPagedLookasideList`, `ExInitializeLookasideListEx`) wrap `SLIST_HEADER` with caller-supplied or default pool alloc/free routines.
- **Extension hosts & PCW (`extension.rs`, `pcw.rs`):** `ExRegisterExtension` binds a driver's function table under rundown protection into known Windows hosts: `pcw.sys` (host 1), `ksecdd.sys` (host 2), `cng.sys` (host 3), `tcpip.sys` (host 4), and `iorate.sys` (host 6). A host may hand the driver an interface of kernel routines; host 6's is the pinned kernel's twelve-slot `IopIoRateHostTable`, with the routines `iorate.sys` is seen to call implemented and named traps in the rest. `Pcw*` exports forward directly into host 1's table when registered, or return Windows' documented unregistered status otherwise. Unknown defined Windows hosts bugcheck by name; nonexistent hosts return `STATUS_NOT_FOUND`.
- **Minor executive services:**

| Service | NK Design Decision |
| --- | --- |
| `EX_SPIN_LOCK` & `ExInterlocked*List` | Writer-priority unqueued atomic `LONG`; interlocked list ops hold the driver's `KSPIN_LOCK` at `HIGH_LEVEL` so they work at any IRQL. |
| `ExUuidCreate` (`uuid.rs`) | Monotonic RFC 4122 v1 UUIDs with random multicast node (always returns `RPC_NT_UUID_LOCAL_ONLY`, never `STATUS_RETRY`). |
| Callback objects (`callback.rs`) | Named `\Callback\*` objects (`SetSystemTime`, `PowerState`, `ProcessorAdd` created at boot) with busy-counted unregistration; callbacks run outside the list lock. |
| `RtlRunOnceExecuteOnce` | Uses Windows' word bits; contending threads sleep 1 ms and retry instead of queueing on a waiter chain. |
| Licence values (`license.rs`) | `ZwQueryLicenseValue` answers from the SYSTEM hive's `Control\ProductOptions\ProductPolicy`, read once after the registry is up and parsed by `nk_executive::license`; argument checks, sizes and statuses as in the pinned kernel. A hive without a policy (WinPE) knows no names. |
| Time zone (`timezone.rs`) | Always UTC (zero bias); a registry hive configuring a non-zero `Control\TimeZoneInformation` bias fails loudly at boot. |

---

## Departures from Windows & Limits

| Area | NK Behavior vs. Windows 10 |
| --- | --- |
| `EX_TIMER` period & high-res | Periods round up to whole milliseconds (kernel timer granularity); high-resolution timers fire on the standard 64 Hz tick (`ExSetTimer` / `ExAllocateTimer` are `Partial`). |
| `ERESOURCE` priority inheritance & deadlock detection | No priority boosting of resource owners and no built-in deadlock watchdog; `SystemResourcesList` links each resource to itself. |
| Licence values | Only the names in the hive's policy blob are known; Windows also computes a few names itself and takes later policy changes from the licensing service, which NK does not run. |
| `ExRegisterExtension` hosts 2, 3, 4, 6 | Tables for `ksecdd.sys`, `cng.sys`, `tcpip.sys` and `iorate.sys` validate and register under rundown protection; nothing in NK invokes their slots yet. Host 6's interface implements `IoIsProcessAntiMalware`, `IoIsIoPriorityBoostActive` and `IoIsKernelPagingRead`; its job I/O rate control routines are traps. |

---

## Pointers

- Pure logic: `lib/executive/` (`pushlock.rs`, `resource.rs`, `rundown.rs`, `spinlock.rs`, `lookaside.rs`, `timer.rs`)
- Kernel implementation: `kernel/executive/`
