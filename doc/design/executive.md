# Executive primitives (`executive`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose and boundary

`executive` provides driver-facing synchronization, memory-list, timer,
rundown, callback, UUID, license-policy, and extension-host primitives built
on `kcore` and `memory`. Pure lock-word, rundown, lookaside, timer, and
license-policy rules live in `lib/executive/`; kernel glue lives in
`kernel/executive/`.

## Design decisions and invariants

- **Push locks (`EX_PUSH_LOCK`):** The driver owns the 64-bit lock word with
  Windows' exact bit layout; NK mutates it only via atomic CAS and stores
  waiter queues in NK's ranked Band 3 tables rather than chasing driver stack
  pointers, preserving shared/exclusive fairness. Callers enter a critical
  region themselves; interior kernel callers acquire exclusive push locks via
  RAII `PushLockExclusiveGuard`.
- **Executive resources (`ERESOURCE`):** State lives in the driver's
  `ERESOURCE` guarded by its internal spin lock; waiter blocks live on waiting
  threads' stacks, and owner tables grow/free outside the spin lock. Supports
  shared/exclusive recursion, `ExConvertExclusiveToSharedLite`, and async
  owner pointers. Interior callers acquire resources via RAII `ResourceGuard`
  requiring a `&CriticalRegionGuard` witness. Releasing an unowned resource
  bugchecks (`RESOURCE_NOT_OWNED`).
- **IR timers (`NtCreateIRTimer`):** `Reserved` names a kind from
  `ExpIRTimerDescs` (low word) and instance (high word). User-mode creators
  need the kind's service SID or wake-timer access; a kernel-mode creator
  naming a SID-guarded kind fails with `KERNEL_SECURITY_CHECK_FAILURE`.
- **Executive timers (`EX_TIMER`):** Drivers may wait on an `EX_TIMER`
  address, so NK lays out `Opaque<KTIMER>` at offset 0 followed by NK's DPC
  and work-item retirement state inside `PoolBox<ExTimer>`. Retirement runs
  `KeCancelTimer` -> `dpc::flush()` -> `KeCancelTimer` -> `dpc::flush()` ->
  `dpc::flush()` so concurrent expiry or callback re-arming across CPUs
  drains completely before freeing.
- **Run-down protection:** Lock-free acquire/release at any IRQL using
  Windows' word encoding (holder count transitioning to a pointer to the
  deleter's stack event on rundown). Interior owners use RAII `Rundown`
  guards; the cache-aware variant stripes per-CPU counts across 64-byte lines.
- **Sequenced and lookaside lists:** `SLIST_HEADER` operations run as a single
  16-byte CAS (`arch::swap_pair`) directly on driver memory; lookaside lists
  wrap `SLIST_HEADER` with caller or default pool alloc/free routines.
- **Extension hosts and PCW:** `ExRegisterExtension` binds driver function
  tables under rundown protection into known Windows hosts (`pcw.sys` host 1,
  `ksecdd.sys` host 2, `cng.sys` host 3, `tcpip.sys` host 4, `iorate.sys`
  host 6). Host 1 backs `Pcw*` exports; host 6 receives `IopIoRateHostTable`
  with active routines implemented and unused slots trapped. Unknown defined
  hosts bugcheck by name; nonexistent hosts return `STATUS_NOT_FOUND`.
- **Locales and UI languages:** `lib/executive/locale.rs` reads locale values
  and lays out what `NtGetMUIRegistryInfo` returns;
  `kernel/executive/locale.rs` holds the state. The registry is their home:
  `Control\Nls\Language` (`Default`, `InstallLanguage`) and
  `Control\MUI\UILanguages` for the machine, `Control Panel\International`
  and `Control Panel\Desktop` for the user. `NtSetDefaultLocale` writes there
  what it is given and with 0 reads it again; the system locale is one for the
  machine, the user's one for each session, and a new thread's
  `TEB.CurrentLocale` is the user's. The UI language is the one Windows was
  installed in, or en-US if that is not among the installed ones:
  `NtSetDefaultUILanguage` takes a language without effect, as Windows 10
  does, and 0 puts the user's pending choice in place.
- **Hard errors (`NtRaiseHardError`):** `lib/executive/harderror.rs` holds
  the rules, `kernel/executive/harderror.rs` applies them, and
  `kernel/alpc/harderror.rs` asks the port. The arguments are checked in
  full even when nobody will be told. An error of error severity raised with
  `OptionShutdownSystem` (which takes `SeShutdownPrivilege`) stops the system
  at once. Any other goes to the raising process's exception port, or else to
  the default port (`csrss.exe`'s), if the process's error mode or the
  status's override bit asks for it and the thread's `TEB.HardErrorMode` does
  not forbid it; otherwise the call succeeds with response 0. The raising
  thread waits without a time limit for the answer. The string parameters
  stay the caller's own pointers, which the port's owner reads out of the
  raising process. `ExRaiseHardError` follows the same rules, except that it
  does not check the options; it lends the current process copies of its
  strings until the answer is in. `IoRaiseInformationalHardError` leaves the
  error to a system worker, which raises such errors one at a time in the
  System process.
- **Minor services:**

| Service | NK design decision |
| --- | --- |
| `EX_SPIN_LOCK` & `ExInterlocked*List` | Writer-priority unqueued atomic `LONG`; interlocked list ops hold the driver's spin lock at `HIGH_LEVEL`. |
| `ExUuidCreate` | Monotonic RFC 4122 v1 UUIDs with random multicast node (`RPC_NT_UUID_LOCAL_ONLY`). |
| Callback objects | Named `\Callback\*` objects with busy-counted unregistration; callbacks run outside the list lock. |
| `RtlRunOnceExecuteOnce` | Windows' word bits; contending threads sleep 1 ms and retry instead of queueing waiter chains. |
| License values | `ZwQueryLicenseValue` parses `Control\ProductOptions\ProductPolicy` from the SYSTEM hive once at boot. |
| Time zone | Loads full `TimeZoneInformation` (`ActiveTimeBias`, `Bias`, `Standard*`, `Daylight*`, `TimeZoneKeyName`, `DynamicDaylightTimeDisabled`) from the SYSTEM hive (defaulting to UTC), mirrors active bias atomically for lock-free any-IRQL conversion, and serves `KUSER_SHARED_DATA.TimeZoneBias`, `SystemTimeOfDayInformation`, `SystemTimeZoneInformation` (44), and `SystemDynamicTimeZoneInformation` (102). |

## Departures from Windows

| Area | NK behavior vs. Windows 10 |
| --- | --- |
| `EX_TIMER` periods | Periodic `EX_TIMER` intervals round up to whole milliseconds; sub-tick one-shot and high-resolution deadlines pull the local clock forward down to `100 µs`. |
| `ERESOURCE` watchdog | Transitive priority inheritance is implemented, but no deadlock watchdog runs and `SystemResourcesList` links each resource to itself. |
| License values | Hive policy blob names only; no runtime computed names or dynamic policy service updates. |
| Extension hosts 2, 3, 4, 6 | Tables validate and register under rundown; nothing in NK invokes their slots yet, and host 6's job I/O rate control routines trap. |
