# System Calls (`syscall`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose & Boundary

`syscall` bridges Ring 3 `SYSCALL` instructions and Ring 0 `Zw*` kernel calls into one unified `Nt*` implementation layer with strict `PreviousMode` validation, compile-time-verified service tables, and dynamic Win32k shadow SSDT dispatch.

- **Pure logic (`lib/memory/probe.rs`):** user-pointer range and alignment rules.
- **Generated & kernel glue (`kernel/syscall/`, `kernel/arch/x86_64/user.rs`):** `services.tsv`, `w32_services.tsv`, `mod.rs`, `shadow.rs`, `capture.rs`.

---

## Architecture & Flows

### `SYSCALL` Entry, Dispatch & `SYSRETQ` Exit (x86-64)

```mermaid
flowchart TD
    R3["Ring 3: mov r10, rcx; mov eax, nr; syscall"] --> ENTRY["arch/x86_64/user.rs<br/>SWAPGS -> switch to GS_KERNEL_RSP0<br/>Save KTRAP_FRAME + KEXCEPTION_FRAME (0x2D0)<br/>Set PreviousMode = UserMode, enable IRQs"]
    ENTRY --> KIND{"nr range?"}
    KIND -->|"0..471 (NT SSDT)"| NT["Look up SERVICE_META[nr]<br/>Copy stack args via memory::user::copy -> invoke Nt*"]
    KIND -->|"0x1000..=0x1523 (Shadow SSDT)"| GUI["process::win32::ensure_gui_thread()<br/>(first call invokes Win32k callouts)"]
    GUI --> W32["Pin ShadowTable snapshot (Arc) -> invoke win32k*.sys handler"]
    KIND -->|"Out of range"| INV["Return STATUS_INVALID_SYSTEM_SERVICE"]
    NT & W32 & INV --> EXIT["Check pending User APC -> KiUserApcDispatcher if any<br/>Restore PreviousMode & frame -> SWAPGS -> SYSRETQ"]
```

### `Nt*` vs. `Zw*` Thunking

Each thread stores its caller mode in `KTHREAD.PreviousMode` (offset `0x232`, PDB-checked):
- **`Nt*`** is the single real implementation. It honors `PreviousMode`: probing/copying pointers, enforcing handle access rights, and propagating `RequestorMode` into IRPs when `UserMode`.
- **`Zw*`** is a generated kernel thunk (`kernel/syscall/mod.rs`) that saves `PreviousMode`, sets it to `KernelMode` inside `unsafe { kcore::thread::with_kernel_previous_mode(...) }` (using `kcore::seh::drop_on_unwind` so SEH unwind always restores `PreviousMode`), calls `Nt*`, and restores the previous value on return. Production PE exports reference `syscall::nt_export::Nt*` / `syscall::zw_export::Zw*`; interior kernel code is forbidden from calling `Zw*`/`Nt*` thunks directly (enforced by `tools/unsafe_audit_gate.py`) and calls the typed `&Requestor` interior entry points instead.

### Typed Service Thunks & `Requestor` / `User*` Handles

`register_services!` in `kernel/syscall/mod.rs` is the single boundary where raw C ABI pointers become typed, call-scoped handles. There is no generic `unsafe` service arm, and raw pointers (`*const T` / `*mut T`) are forbidden in `register_services!` signatures (`FromSyscallArg` is not implemented for raw pointers); every entry uses one of three arms:

- **`typed`**: derives both the `unsafe extern "C" fn` boundary thunk in `syscall::nt_export::Nt*` / `syscall::zw_export::Zw*` (re-exported under `#[cfg(feature = "selftest")]` as `syscall::nt::Nt*` / `syscall::zw::Zw*`) and the SSDT trampoline from one `SyscallArg`-typed signature, minting a call-scoped `Requestor<'s>` (`PreviousMode` + entry address space) once, wrapping every caller pointer into a non-`Copy` `User*<'s>` handle bound to `&'s Requestor<'s>`, and calling a safe Rust inner function returning `NtResult` (`Result<NtSuccess, NtError>`).
- **`safe`**: for services that take only scalars/`Handle`s and perform no pointer dereference or non-local control flow; emits `syscall::nt_export::Nt*` (minting `Requestor` and calling the safe `NtResult` inner function), `syscall::zw_export::Zw*`, and the SSDT trampoline.
- **`usermode_only`**: reserved for `NtCallbackReturn`, which records the pending callback return (`Thread::pending_cb_return`) and returns normally through `syscall::dispatch` and `syscall_dispatch` so all Rust frames unwind cleanly before `nk_syscall_entry` / `nk_trap_common` executes disposition 2 (`nk_callback_return`); dispatches only from the Ring 3 / EL0 SSDT trampoline and emits **no** `Zw*` thunk.

The `User*` wrapper family (`kernel/syscall/capture.rs`) enforces POD-only, single-fetch, mode- and address-space-bound access in both `UserMode` and `KernelMode`:

- **Single-minted mode, privilege & address-space token:** `Requestor<'s>` carries `PreviousMode` (`Kernel` / `User`), snapshots the caller's entry `ApcState.Process` once at entry, refuses user-mode `User*` accesses with `STATUS_ACCESS_VIOLATION` if the thread has attached to another process (explicit target-process access uses `UserHalf::attached(&Attached<'_>)`), and exposes `has_privilege` / `has_any_privilege` / `require_privilege` / `require_any_privilege` for mode-aware privilege checks. Every `User*<'s>` handle borrows `&'s Requestor<'s>` so caller pointers cannot escape a syscall frame as raw integers. Deferred writes explicitly opt into `UserOut::defer(self, &CurrentProcess)` -> `DeferredUserOut<T>`, `UserOut::into_deferred_iosb(&CurrentProcess)` -> `DeferredIosb`, or `DeferredUserRange` (used by ETW real-time consumers), each holding an `ObRef<Process>` and attaching/fault-copying on completion.
- **POD-only typed handles (`lib/pod`, re-exported via `kernel/syscall/pod.rs`):** `UserIn<'s, T>`, `UserOut<'s, T>`, `UserInOut<'s, T>` require `T: FromBytes` / `IntoBytes` (exact field types, zero uninitialised padding, no raw pointers in `IntoBytes`, verified by host `compile_fail` doctests in `nk-pod`). `UserIn` and `UserInOut` are non-`Copy` and consume on `capture()` / `read()`, preventing double-fetch bugs by construction. Variable-length `PORT_MESSAGE` receive slots use `UserMsgOut<'s>`, which bounds writes by `BufferLength` (or the port's `MaxMessageLength`) before touching caller memory. Every required read/write rejects null pointers with `STATUS_ACCESS_VIOLATION` in **every** mode, while `read_opt` / `write_opt` treat null as `Ok(None)` / no-op.
- **Length-bounded byte and counted buffers:** `UserInBuf<'s>`, `UserOutBuf<'s>`, `UserInOutBuf<'s>`, and `UserCounted<'s, T>` bind the caller's byte/element count at the thunk boundary (either a sibling scalar length or a `DynLen` reader). All `User*` handles and `Unsupported` are non-`Copy` and `#[must_use]` (enforced workspace-wide via `clippy::let_underscore_must_use = "deny"` and `ignored_user_params = 0`), requiring explicit consumption or `.ignore("reason")`. Every slice, offset, and copy checks bounds in every mode; `UserVa` carries opaque virtual-address arguments that are never dereferenced; `Unsupported` rejects non-null ignored inputs with `STATUS_NOT_SUPPORTED` instead of silently ignoring them.
- **Self-delimiting security handles & eager capture:** `UserSelfDelimited<'s>` isolates self-delimiting Windows structures (`SID`, `ACL`, `SECURITY_DESCRIPTOR`) from length-bounded byte buffers. `CapturedObjectAttributes` eagerly captures the security descriptor bytes into owned kernel memory during `capture_object_attributes` and keeps its fields private.
- **Typed nested pointer projection & `IoBuffer`:** `Captured<'s, T>` and `CapturedBuf<'s>` bind captured snapshots to their originating `&'s Requestor<'s>` and project nested pointers directly inside `kernel/syscall/capture.rs` rather than re-reading caller memory or exposing raw `User*::new` constructors (all raw-pointer `User*` constructors are compiler-sealed to `pub(in crate::syscall)`). For IRP/file transfers that outlive the initial capture call, `UserInBuf::into_io_buffer` / `UserOutBuf::into_io_buffer` produce an opaque `capture::IoBuffer` handle. Irreducible non-SSDT DDI / `METHOD_NEITHER` caller-memory edges use `syscall::capture::ddi` (allowlist-confined in `tools/unsafe_audit_gate.py`) without minting `User*` handles.
- **Safe, total subsystem adapter layer (`kernel/<subsys>/syscalls.rs`):** Every non-`usermode_only` service in `register_services!` routes exclusively to `crate::<subsys>::syscalls::<fn>`, which carries `#![deny(unsafe_code)]` and denies all five totality lints (`clippy::unwrap_used`, `clippy::expect_used`, `clippy::panic`, `clippy::indexing_slicing`, `clippy::arithmetic_side_effects`). Subsystem interior modules receive owned Rust values (and writeback closures or `IosbSink` where atomic rollback is required) and never name `User*`, `KernelOnlyPtr`, or `capture::Unsupported`. Mechanically enforced by `tools/unsafe_audit_gate.py` (`syscall-adapter-boundary`, `syscall-adapter-lints`, `user-wrapper-confinement`, `ddi-capture-confinement`, `memory-user-confinement`, `user-half-confinement`, `requestor-fabrication-confinement`, and `requestor-forge-gadget`, backed by zero-stale monotonic allowlists in `tools/unsafe_ratchet.toml`).
- **Rights-bearing handle lookups:** `object::handle::Granted<T, R>` binds an `ObRef<T>` to a compile-time `Right<T>` witness verified against the handle table's granted access mask.

---

## Key Design Decisions & Invariants

- **Pinned, build-verified service tables:** `kernel/syscall/services.tsv` pins all **471** NT system services (`0..=0x1d6`) of Windows 10 19045.2006 x86-64 with canonical names, exact total parameter counts (`argc`), and stack-argument counts (`KiArgumentTable[i] / 4`). `kernel/build.rs` generates `SERVICE_META` and `nr::Nt*`; `register_services!` verifies at compile time that each Rust handler's exact parameter count matches `services.tsv` (including all 0..=4 register-only services); `tools/svctable.py` verifies exact stub numbers directly against `ntdll.dll` during `make test`. The tables give no count for a service with four arguments or fewer: its `argc` is read from the pinned kernel's `Nt*` routine, and nothing re-checks it.
- **Dynamic Win32k shadow SSDT (`kernel/syscall/shadow.rs`):** `win32k.sys` registers table 1 (`W32pServiceTable`, **1,316** entries `0x1000..=0x1523`, pinned in `w32_services.tsv`) and table 2 (`W32pServiceTableFilter`) via `KeAddSystemServiceTable{,Ex}`. `PRIMARY_TABLE` and `FILTER_TABLE` store `Arc<ShadowTable>` behind passive `PushLock`s so in-flight shadow calls hold a snapshot through return without holding a lock across `win32k`.
- **Safe argument capture (`kernel/syscall/capture.rs`):** When `PreviousMode == UserMode`, every caller pointer is checked against `MmUserProbeAddress` (`STATUS_ACCESS_VIOLATION` / `STATUS_DATATYPE_MISALIGNMENT`), copied into kernel memory via `memory::user::copy` *before* acquiring any spin lock, and written back through fault-protected copy. `OBJ_KERNEL_HANDLE` is always stripped from user-mode `OBJECT_ATTRIBUTES` and handle-attribute arguments. NK never holds a Rust `&T`/`&mut T` into user memory.
- **No fake success on absent services or info classes:**
  - Service index `>= 471` (outside shadow range): returns `STATUS_INVALID_SYSTEM_SERVICE`.
  - Unimplemented service inside `0..471`: for `PreviousMode == UserMode` (unless `strict-svc=on`), logs once per service index (suppressing repeats so Ring 3 cannot flood serial output) and returns `STATUS_NOT_IMPLEMENTED`; for `PreviousMode == KernelMode` (or `strict-svc=on`), bugchecks naming the service (`BUGCHECK: NtXxx: NK does not implement this service`).
  - Information classes: classes beyond Windows' maximum enum value (e.g., `>= MaxSystemInfoClass` = 228 in `NtQuerySystemInformation`) return `STATUS_INVALID_INFO_CLASS` as Windows does; unimplemented *defined* Windows classes bugcheck naming the class so gaps never masquerade as unsupported ([system.md](system.md)).

---

## Departures from Windows & Limits

| Area | NK Behavior vs. Windows 10 |
| --- | --- |
| Build revision | Pinned strictly to 10.0.19045.2006 (471 NT services; later Windows builds added 472/473). |
| arm64 syscall entry | Both `Nt*`/`Zw*` kernel thunks and EL0 `SVC` dispatch (`kernel/arch/aarch64/user.rs`) are wired for NT and shadow service tables. |
| Non-canonical `SYSRETQ` safety | User return `RIP` is validated canonical before `SYSRETQ` (falling back to `IRETQ` if needed) to prevent Intel `#GP` in Ring 0. |

---

## Pointers

- Tables & codegen: `kernel/syscall/services.tsv`, `kernel/syscall/w32_services.tsv`, `kernel/build.rs`, `tools/svctable.py`
- Kernel implementation: `kernel/syscall/` (`mod.rs`, `shadow.rs`, `capture.rs`), `kernel/arch/x86_64/user.rs`, `lib/memory/probe.rs`
