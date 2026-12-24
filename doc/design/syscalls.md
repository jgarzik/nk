# System calls (`syscall`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose and boundary

`syscall` bridges Ring 3 / EL0 system calls and Ring 0 `Zw*` kernel calls into
one unified `Nt*` implementation layer with `PreviousMode` validation,
compile-time-verified service tables, and dynamic Win32k shadow SSDT dispatch.
User pointer range/alignment rules live in `lib/memory/probe.rs`; service
tables, capture handles, and dispatch live in `kernel/syscall/` and
`kernel/arch/{x86_64,aarch64}/user.rs`.

## Architecture and flows

### Syscall entry, dispatch, and return (x86-64)

```text
Ring 3: mov r10, rcx; mov eax, nr; syscall
  --> SWAPGS -> kernel RSP0 -> save KTRAP_FRAME + KEXCEPTION_FRAME
      set PreviousMode = UserMode, record the frame, enable IRQs
  --> Dispatch by nr:
        0..471          : NT SSDT -> copy stack args -> Nt* handler
        0x1000..=0x1523 : Shadow SSDT -> ensure_gui_thread -> win32k
        otherwise       : STATUS_INVALID_SYSTEM_SERVICE
  --> Suspend if put off, deliver a user APC (`suspend::before_user`)
      disable IRQs -> restore PreviousMode & frame -> SWAPGS -> SYSRETQ
```

arm64 (`kernel/arch/aarch64/user.rs`) follows the same dispatch path via EL0
`svc #<nr>` (`x0..x7` + stack args) and `eret`.

### `Nt*` vs. `Zw*` thunking

Each thread records caller mode in `KTHREAD.PreviousMode` (PDB-checked):

- **`Nt*`** is the single implementation. It honors `PreviousMode`: probing
  and copying caller pointers, enforcing handle access rights, and propagating
  `RequestorMode` into IRPs when `UserMode`.
- **`Zw*`** is a generated kernel thunk that sets `PreviousMode = KernelMode`
  inside an SEH-unwind-safe guard, calls `Nt*`, and restores the previous
  mode. Interior kernel code calls typed `&Requestor` entry points directly
  rather than `Nt*`/`Zw*` exports ([BOUNDARIES.md](../BOUNDARIES.md)).

### Typed boundary and safe adapter layer

`register_services!` in `kernel/syscall/mod.rs` is the sole boundary where
raw C ABI arguments become typed, call-scoped Rust handles (raw pointers are
forbidden in `register_services!` signatures):

- **Three dispatch arms:** `typed` (pointer-bearing services: mints
  `Requestor<'s>` and non-`Copy` `User*<'s>` handles), `safe` (scalars/handles
  only), and `usermode_only` (`NtCallbackReturn`, which unwinds cleanly back
  to the assembly trap exit and emits no `Zw*` thunk).
- **Single-minted `Requestor<'s>`:** Carries `PreviousMode` and the entry
  process snapshot, rejects user-mode `User*` access with
  `STATUS_ACCESS_VIOLATION` if attached to another process, and exposes
  mode-aware privilege checks. Deferred completions opt explicitly into
  `DeferredUserOut`, `DeferredIosb`, or `DeferredUserRange`.
- **POD, linear, length-bounded handles (`kernel/syscall/capture.rs`):**
  `UserIn`/`UserOut`/`UserInOut` require `FromBytes`/`IntoBytes` (zero
  padding, no raw pointers) and consume on read to prevent double-fetch bugs;
  buffer handles bind caller lengths at the thunk edge; all handles are
  `#[must_use]`; `Unsupported` rejects non-null ignored inputs with
  `STATUS_NOT_SUPPORTED`; `CapturedObjectAttributes` eagerly copies security
  descriptors; `IoBuffer` bridges IRP transfers; `Granted<T, R>` binds handle
  lookups to compile-time access rights.
- **Safe, total subsystem adapters (`kernel/<subsys>/syscalls.rs`):** Every
  non-`usermode_only` service routes to a `#![deny(unsafe_code)]` adapter
  denying all five totality lints (`unwrap_used`, `expect_used`, `panic`,
  `indexing_slicing`, `arithmetic_side_effects`). Subsystem interiors receive
  owned Rust values and never see `User*` wrappers
  ([BOUNDARIES.md](../BOUNDARIES.md)).

## Design decisions and invariants

- **Pinned, build-verified service tables:** `kernel/syscall/services.tsv`
  pins all 471 NT services of Windows 10 19045.2006 x86-64 with canonical
  names and argument counts; `kernel/build.rs` verifies exact parameter counts
  at compile time, and `tools/svctable.py` verifies stub numbers against
  `ntdll.dll` during `make test`.
- **Dynamic Win32k shadow SSDT:** `win32k.sys` registers per-session shadow
  and filter tables (`w32_services.tsv`, `0x1000..=0x1523`) as
  `Arc<ShadowTable>` behind passive push locks so in-flight calls hold a
  snapshot without holding locks across `win32k`.
- **Safe user capture:** In `UserMode`, caller pointers are checked against
  `MmUserProbeAddress`, copied via `memory::user::copy` before acquiring spin
  locks, and never turned into Rust references. `OBJ_KERNEL_HANDLE` is always
  stripped from user-mode attributes.
- **No fake success:** Indices `>= 471` (outside shadow range) return
  `STATUS_INVALID_SYSTEM_SERVICE`. Unimplemented services in `0..471` log once
  and return `STATUS_NOT_IMPLEMENTED` in `UserMode` (unless `strict-svc=on`)
  and bugcheck by name in `KernelMode`. Info classes past Windows' enum max
  return `STATUS_INVALID_INFO_CLASS`; unimplemented defined classes bugcheck
  by name ([system.md](system.md)).

## Departures from Windows

| Area | NK behavior vs. Windows 10 |
| --- | --- |
| Build revision | Pinned strictly to 10.0.19045.2006 (471 NT services; later builds added 472/473). |
| Non-canonical `SYSRETQ` | User return `RIP` is checked canonical before `SYSRETQ` (falling back to `IRETQ`) to prevent Ring 0 `#GP`. |
