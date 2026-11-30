# System calls

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Service table

NK serves the 471 NT system services (`0..=0x1d6`) of Windows 10 19045.2006
x86-64. The committed table in `kernel/svc/services.tsv` records each
service's number, canonical `Nt*` name, 64-bit stack-argument count (matching
`KiArgumentTable[i] / 4`), and whether `ntdll.dll` exports a `syscall` stub
for it (`NtQuerySystemTime`, `#0x5a`, reads `KUSER_SHARED_DATA` directly in
user mode).

- `kernel/build.rs` reads `kernel/svc/services.tsv` at build time and emits
  the `SERVICE_META` table and `nr::Nt*` constants.
- `tools/svctable.py` (tested by `tools/test_svctable.py` in `make test`)
  validates the table and, when `target/fixtures/ntdll.dll` is present,
  re-derives every exported `mov r10, rcx; mov eax, N` stub and requires an
  exact match.
- `kernel/svc/mod.rs` registers every implemented service once via
  `register_services!`, verifying at compile time that its Rust parameter
  count matches `services.tsv`'s stack-argument count.

## Win32k shadow service table (`0x1000..`)

`win32k.sys` registers the 1,316-entry Win32k shadow SSDT (`0x1000..=0x1523`)
and its filtered companion table at runtime via `KeAddSystemServiceTable` /
`KeAddSystemServiceTableEx` (`kernel/svc/shadow.rs`). `kernel/svc/w32_services.tsv`
pins every shadow service number, name, stack-argument count, and `win32u.dll`
stub presence (`tools/svctable.py` validates it; `ledger/x86_64.json` reports
its summary under `shadow_services`). On a thread's first shadow syscall
(`nr >= 0x1000`), `svc::shadow::ShadowCall::invoke` converts the thread to a
GUI thread (`ps::win32::ensure_gui_thread`, invoking Win32k's process and
thread callouts) before dispatching into `win32k.sys`.

## `Nt*` vs `Zw*` and `PreviousMode`

Each thread records its caller mode in `KTHREAD.PreviousMode` (offset
`0x232`, PDB-checked), read by `ExGetPreviousMode`
([PreviousMode](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/previousmode),
[Nt and Zw](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/using-nt-and-zw-versions-of-the-native-system-services-routines)):

- The `Nt*` routine is the single implementation. It honours the current
  thread's `PreviousMode` (copying it to `IRP.RequestorMode`, checking
  handles/access and capturing pointers when `UserMode`).
- The `Zw*` export is a generated thunk (`kernel/svc/mod.rs`, `svc::zw`)
  that saves `KTHREAD.PreviousMode`, sets it to `KernelMode`, calls `Nt*`,
  and restores the prior value on return.

## Argument capture

Every `Nt*` service validates and copies caller pointers through
`kernel/svc/capture.rs` (built on pure, host-tested range/alignment rules in
`lib/mm/probe.rs` and fault-protected copies in `mm::user::copy`):

- When `PreviousMode == UserMode`, pointers are checked against
  `MmUserProbeAddress` (`STATUS_ACCESS_VIOLATION` /
  `STATUS_DATATYPE_MISALIGNMENT`), copied into kernel memory before any spin
  lock is taken, and written back through fault-protected copies.
  `OBJ_KERNEL_HANDLE` is stripped from user-mode `OBJECT_ATTRIBUTES` as
  well as bare handle-attribute parameters (`ObOpenObjectByPointer`,
  `NtDuplicateObject`).
- When `PreviousMode == KernelMode`, caller pointers are trusted directly,
  as on Windows.
- NK never holds a Rust reference (`&T` / `&mut T`) into user memory.

## Absent services and information classes

- An index past `SERVICE_COUNT` (`>= 471`) returns
  `STATUS_INVALID_SYSTEM_SERVICE` (`0xC000001C`).
- An unimplemented service inside `0..SERVICE_COUNT` stops the system naming
  the service (`BUGCHECK: NtXxx: NK does not implement this service`).
- An unimplemented information class that Windows 10 19045.2006 defines
  (e.g. `NtQuerySystemInformation` classes `< MaxSystemInfoClass`) stops the
  system naming the service and class; only classes Windows itself rejects
  return `STATUS_INVALID_INFO_CLASS`.
