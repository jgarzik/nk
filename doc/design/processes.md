# Processes, jobs, and user-mode bootstrap (`process`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose and boundary

`process` owns process and thread objects (`EPROCESS`/`ETHREAD`), Ring 3
process creation (`NtCreateUserProcess`, `NtCreateProcessEx`), PEB/TEB setup,
`ntdll.dll` and API-Set Schema v6 mapping, Ring 3 trap/APC/exception return,
process attachment (`KeStackAttachProcess`), job objects, host silos,
sessions, and create/exit/image-load notify callbacks. Pure info-class,
parameter/TLS, silo-slot, API-set v6, and NLS logic lives in `lib/process/`,
`lib/apiset/`, and `lib/nls/`; kernel and EL0/Ring 3 entry glue lives in
`kernel/process/` and `kernel/arch/{x86_64,aarch64}/user.rs`.

## Architecture and flows

### User process creation (`NtCreateUserProcess`)

```text
Parent (kernel / smss / kernel32) -> NtCreateUserProcess(image, params, attrs)
  1. Create AddressSpace (new CR3/TTBR0 sharing kernel high half)
  2. Map SEC_IMAGE + cached ntdll.dll + API-Set v6 + NLS + KUSER_SHARED_DATA
  3. Allocate PEB, normalize process parameters, allocate user stack + TEB
  4. Fire process, thread, and image-load notify callbacks
  5. Enter Ring 3 at ntdll!LdrInitializeThunk(CONTEXT*, ntdll_base)
       -> ntdll resolves imports via PEB->ApiSetMap and calls image entry
```

### Return to user mode (APCs, exceptions, termination)

Every return to Ring 3 / EL0 (from syscall, interrupt, or fault) checks
pending work before `SYSRETQ`/`IRETQ`/`ERET`:

- **Pending user APC:** builds a saved `CONTEXT` on the user stack and
  redirects to `ntdll!KiUserApcDispatcher` (resuming via `NtContinue`).
- **User fault/exception:** writes `EXCEPTION_RECORD` and `CONTEXT` onto the
  user stack and redirects to `ntdll!KiUserExceptionDispatcher` so native
  user VEH/SEH handlers run.
- **Termination:** sets `is_terminating`, cancels pending synchronous I/O,
  wakes `UserMode` waits with `STATUS_ALERTED`, tears down handles/VADs on
  last reference, and notifies any bound Job IOCP.

## Design decisions and invariants

- **First process environment:** The boot process receives a sorted,
  double-NUL-terminated UTF-16 environment (`Path`, `SystemDrive`,
  `SystemRoot` — `X:\Windows` on WinPE, `C:\Windows` on NTFS boot) inherited
  through `smss.exe` so services expand `%SystemDrive%\ProgramData`.
- **System vs. user processes:** `Process` is an in-place-pinned `SafeBody`
  whose Windows `EPROCESS` prefix and `EX_RUNDOWN_REF` live in `Opaque<T>`
  accessed via PDB-checked field tokens; callers outside `kernel/process/`
  hold `&Process`, `ObRef<Process>`, or `CurrentProcess`. PID 4
  (`PsInitialSystemProcess`) owns the kernel handle table and keeps UEFI
  runtime regions identity-mapped in its low half. Each user process owns a
  private `AddressSpace`, handle table, `PEB`, `exit_rundown`, and
  multiple-of-4 PID from `PspCidTable` (published only after core fields are
  initialized), and round-robins its primary processor group across active
  groups.
- **Cached system sections:** `ntdll.dll`, API-Set v6, `locale.nls`, and
  `SortDefault.nls` load once into read-only sections mapped into every user
  process without re-reading disk.
- **Process attachment (`KeStackAttachProcess`):** Switches page tables and
  updates `KTHREAD.ApcState.Process` / `SavedApcState` (writing Windows' `1`
  marker for self-attach). Attaching from a DPC or detaching unmatched
  bugchecks immediately.
- **Sessions:** `SESSIONS` owns permanent Session 0 and refcounted non-zero
  sessions; when a session's last member exits, RAII teardown reclaims its
  `PML4[498]` PDPT, views, session images, region heaps, shadow tables, and
  Win32 callouts ([win32.md](win32.md)).
- **Jobs (`PsJobType`):** Tracks member processes, session ID, basic/extended
  limits, `NtTerminateJobObject`, and IOCP notifications (`smss`, `csrss`,
  `cmd`). `Process::reference_job` and `take_job` serialize under
  `JOB_LINK_LOCK`. The user-interface limits are the Win32 subsystem's to
  enforce: it is told (callout 6) when they are set, when a process with
  windows joins, and when the job goes, in the session that was told first.
- **Host silo:** Drivers run in the host silo (`null`), with the 288-slot
  permanent context table, `ETHREAD.Silo` attachment (`-3` default), and
  silo-monitor callbacks under `MONITORS`.
- **Notify routines:** Fixed 64-entry tables enforcing `/INTEGRITYCHECK` on
  `PsSetCreateProcessNotifyRoutineEx2`. Each slot carries an `EX_RUNDOWN_REF`
  acquired across dispatch (with SEH unwind release) and drained on removal so
  drivers never unload mid-callback.
- **Protection (`EPROCESS.Protection`):** Immutable `PS_PROTECTION` byte at
  Windows' offset; NK creates no protected processes yet, so all read as
  unprotected.
- **Passive teardown:** `PROCESS_TYPE` uses `deletes_at_passive()` so final
  address-space and handle cleanup runs at `PASSIVE_LEVEL`
  ([LOCKING.md](../LOCKING.md)).

## Departures from Windows

| Area | NK behavior vs. Windows 10 |
| --- | --- |
| 32-bit / WoW64 | Unsupported (`IoIs32bitProcess` is always false; 64-bit Ring 3 only). |
| Server silos / containers | Host silo only; non-null silo pointers stop the system by name. |
| arm64 user-mode binaries | EL0 `svc` syscalls, exceptions, APCs, and `KeUserModeCallback` run NK's arm64 user harnesses; Windows 10 user binaries run on x86-64 only because Microsoft publishes no arm64 Windows 10 binaries. |
| Quota charging | System process has no quota; user quotas are tracked minimally without hard paged-pool enforcement. |
