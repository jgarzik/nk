# Processes, Jobs & User-Mode Bootstrap (`process`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose & Boundary

`process` owns process and thread objects (`EPROCESS`/`ETHREAD`), Ring 3 process creation (`NtCreateUserProcess`, `NtCreateProcessEx`), PEB/TEB construction, `ntdll.dll` and API-Set Schema v6 mapping, Ring 3 trap/APC/exception return, process attachment (`KeStackAttachProcess`), job objects, host silos, sessions, and process/thread/image notify callbacks.

- **Pure logic (`lib/process/`, `lib/apiset/`, `lib/nls/`):** typed process/thread information-class enums and priority/mitigation rules (`lib/process/info.rs`), `RTL_USER_PROCESS_PARAMETERS` string/environment decoding (`lib/process/params.rs`), `ProcessTlsInformation` / `ThreadZeroTlsCell` validation and planning (`lib/process/tls.rs`), silo slot allocation (`lib/process/silo.rs`), Windows 10 22H2 API-Set Schema v6 binary builder & resolver (`lib/apiset/`), NLS case/codepage tables (`lib/nls/`), and PDB-checked `EPROCESS` (typed `Field<EPROCESS, T>` prefix tokens in `lib/ntabi/process.rs` verified for both offset and byte size against `ntkrnlmp.x64.pdb` in `lib/ntabi/pdb.rs`), `ETHREAD`, `PEB`, and `TEB` layouts (`lib/ntabi/`).
- **Kernel glue (`kernel/process/`, `kernel/arch/{x86_64,aarch64}/user.rs`):** `process.rs`, `user.rs`, `sysdll.rs`, `job.rs`, `session.rs`, `silo.rs`, `notify.rs`, `cid.rs`, `win32.rs`. On arm64, `kernel/arch/aarch64/user.rs` implements EL0 `eret` entry (`TPIDR_EL0`/`x18` TEB), Windows ARM64 `svc #<nr>` SSDT & shadow SSDT dispatch (`x0..x7` + stack args), EL0 exception/APC delivery, `NtContinue`/`NtContinueEx`/`NtRaiseException`, and nested `KeUserModeCallback`/`NtCallbackReturn`.

---

## Architecture & Flows

### User Process Creation & `ntdll` Bootstrap (`NtCreateUserProcess`)

```mermaid
sequenceDiagram
    participant CALLER as Parent (Kernel / smss / kernel32)
    participant PS as process::user (NtCreateUserProcess)
    participant MM as memory::space & memory::view
    participant R3 as New Ring 3 Thread

    CALLER->>PS: NtCreateUserProcess(image path, params, attrs)
    PS->>MM: Create AddressSpace (new CR3 sharing high-half PML4 256..512)
    PS->>MM: Map executable SEC_IMAGE + cached ntdll.dll + API-Set/NLS blobs
    PS->>MM: Map KUSER_SHARED_DATA RO at 0x7FFE_0000
    PS->>PS: Allocate PEB (MmCreatePeb), normalize RTL_USER_PROCESS_PARAMETERS
    PS->>PS: Allocate user stack (reserve + commit + PAGE_GUARD) & TEB (MmCreateTeb)
    PS->>PS: Fire PsSetCreateProcessNotifyRoutine* & CreateThread/LoadImage notifies
    PS->>R3: Initial CONTEXT -> iretq to ntdll!LdrInitializeThunk(CONTEXT*, ntdll_base)
    R3->>R3: ntdll resolves imports via PEB->ApiSetMap & enters image entry point
```

### Return to Ring 3 (User APC & Exception Dispatch)

Every return to Ring 3 (from `SYSCALL`, interrupt, or fault in `kernel/arch/x86_64/user.rs`) checks pending work before executing `SYSRETQ`/`IRETQ`:
- **Pending user APC (`UserApcPending`):** builds a saved `CONTEXT` on the user stack and redirects `RIP` to `ntdll!KiUserApcDispatcher`, which runs the APC routine and calls `NtContinue`.
- **User fault/exception (e.g., `STATUS_ACCESS_VIOLATION`, `STATUS_GUARD_PAGE_VIOLATION`, `STATUS_STACK_OVERFLOW`, `int3`):** writes `EXCEPTION_RECORD` + `CONTEXT` onto the user stack and redirects `RIP` to `ntdll!KiUserExceptionDispatcher` so user-mode VEH and SEH handlers execute natively.
- **Process/thread termination:** terminating a user thread marks `is_terminating`, cancels pending synchronous I/O, wakes `UserMode` waits cleanly (`STATUS_ALERTED`), runs down handles/VADs/address space on last reference, and notifies any bound Job IOCP.

---

## Key Design Decisions & Invariants

- **First process environment.** The kernel gives the boot process a sorted,
  double-NUL-terminated UTF-16 environment containing `Path`, `SystemDrive`,
  and `SystemRoot`. The WinPE boot policy selects `X:\Windows`. The controlled
  NTFS boot uses `C:\Windows`. This seeds the environment inherited from
  `smss.exe` so services can expand paths such as `%SystemDrive%\ProgramData`.
  [Windows environment block format and inheritance](https://learn.microsoft.com/windows/win32/procthread/changing-environment-variables)

- **System vs. user processes (`kernel/process/process.rs`, `cid.rs`):** `Process` is an `object::object::SafeBody` registered via `Kind<Process>` (`nk_private: true`) and constructed in place via `ObInit` (`InitPinned`) with its Windows `EPROCESS` prefix and `EX_RUNDOWN_REF` wrapped in `Opaque<T>`. Internal kernel subsystems access processes through `&Process` / `&ObRef<Process>` / `CurrentProcess` methods backed by typed `nk_ntabi::process::field::*` tokens rather than raw pointers or hand offset arithmetic (`process::current_ptr` / `current_thread_process` are `pub(in crate::process)`, enforced by `process-current-confinement`, `raw_process_current = 0`). User processes are assigned a primary processor group round-robin across active groups (System stays in Group 0), exposed via `PEB`, `ProcessBasicInformation`, `ProcessGroupInformation`, and `ThreadGroupInformation`. PID 4 (`PsInitialSystemProcess`) owns the kernel handle table, has no quota block, and keeps UEFI runtime regions identity-mapped in its low half. Every user process gets its own `AddressSpace` (`CR3`), private handle table (`EPROCESS.ObjectTable`), embedded `exit_rundown` (`EX_RUNDOWN_REF` drained during termination), PID/TID from the shared multiple-of-4 client-ID table (`process::cid::CID_TABLE`, which compacts inline slots in place with zero heap allocation on teardown and visits live user processes in stack-buffered chunks for OOM trimming), and a `PEB`. Processes and threads are published into `PspCidTable` only *after* their core fields (`Session`, `PEB`, `SectionObject`, `UserProcessState`, `CID[0]`, `TEB`, start address) are initialized.
- **Cached system DLL & data sections (`kernel/process/sysdll.rs`):** `ntdll.dll`, the API-Set v6 schema blob, `locale.nls`, and `SortDefault.nls` are loaded once into read-only sections and mapped into every user process without re-reading disk.
- **Process attachment (`KeStackAttachProcess` / `KeUnstackDetachProcess`):** Switches `CR3` and updates `KTHREAD.ApcState.Process` / `SavedApcState` (or writes Windows' `1` marker when attaching to the process the thread is already in). Attaching from a DPC (`INVALID_PROCESS_ATTACH_ATTEMPT`) or detaching without a matching attach (`INVALID_PROCESS_DETACH_ATTEMPT`) bugchecks immediately.
- **Sessions (`kernel/process/session.rs`):** `process::session::SESSIONS` owns live `SessionRef` records (Session 0 permanent for services/`smss`/`csrss`; non-zero sessions reference-counted by member `process_refs` and reclaimed via RAII — along with session PDPTs, session views, session images, `PoolBox<KernelHeap>` region heaps, shadow tables, and Win32 callouts — when their last member exits) and owns per-session `PML4[498]` page tables on x86-64 ([win32.md](win32.md)).
- **Jobs (`kernel/process/job.rs`, `PsJobType`):** Tracks member processes, session ID (`PsGetJobSessionId`), CPU/process accounting, basic/extended limits, `NtTerminateJobObject`, and IOCP notification ports (`JOB_OBJECT_MSG_*`) used by `smss.exe`, `csrss.exe`, and `cmd.exe`. Readers take pinned `ObRef`s via `Process::reference_job` serialized under `JOB_LINK_LOCK` against `Process::take_job` on process exit.
- **Host silo (`kernel/process/silo.rs`):** NK runs drivers in the host silo (`null` pointer), implementing the 288-slot permanent context table (`PsInsertPermanentSiloContext`), `ETHREAD.Silo` attachment (`-3` default), and `PsRegisterSiloMonitor` create/terminate callbacks serialized under `process::silo::MONITORS` (with SEH unwind release).
- **Notify routines (`kernel/process/notify.rs`):** Fixed 64-entry tables matching Windows' rules (including `/INTEGRITYCHECK` enforcement on `PsSetCreateProcessNotifyRoutineEx2` via `loader::with_module_view`). Each slot carries an `EX_RUNDOWN_REF` acquired during dispatch (with SEH `Guard::Undo` release on unwind) and drained on removal so drivers cannot unload while callbacks are in flight.
- **Protection (`EPROCESS.Protection`):** a `PS_PROTECTION` byte at Windows' offset, written before the process is published and only read after; `PsGetProcessProtection` and the I/O rate control host's `IoIsProcessAntiMalware` read it as the pinned kernel does. NK creates no protected process yet, so every process reads as unprotected.
- **Passive teardown:** `PROCESS_TYPE` uses `deletes_at_passive()` so final address-space, handle-table, and VAD cleanup always runs at `PASSIVE_LEVEL` ([LOCKING.md](../LOCKING.md)).

---

## Departures from Windows & Limits

| Area | NK Behavior vs. Windows 10 |
| --- | --- |
| 32-bit / WoW64 | Not supported (`IoIs32bitProcess` is always false; 64-bit Ring 3 only). |
| Server silos / containers | Host silo only; non-null silo pointers stop the system by name. |
| arm64 Ring 3 | User-mode process execution (`SYSCALL`/Ring 3 bootstrap) is x86-64 only until arm64 Windows binaries exist. |
| Quota charging | System process has no quota; user-process pool quotas are tracked minimally without hard paged-pool enforcement. |

---

## Pointers

- Pure logic: `lib/process/`, `lib/apiset/`, `lib/nls/`, `lib/ntabi/{process,thread,user}.rs`
- Kernel implementation: `kernel/process/` (`process.rs`, `user.rs`, `sysdll.rs`, `job.rs`, `session.rs`, `silo.rs`, `notify.rs`, `cid.rs`, `win32.rs`) and `kernel/arch/x86_64/user.rs`
