# Exceptions & Unwinding (`kcore::seh`, `unwind`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose & Boundary

Implements Windows Structured Exception Handling (SEH) for kernel drivers (on x86-64 and arm64) and user-mode Ring 3 exception delivery (on x86-64 and arm64), using native PE `.pdata`/`.xdata` unwind metadata without running Rust destructors across foreign unwinds.

- **Pure logic (`lib/unwind/`):** x64 and arm64 `.pdata`/`.xdata` parsers, virtual unwind stepping, scope-table evaluation, and memory-fault disposition (`nk_unwind::dispatch::memory_fault`).
- **Kernel glue (`kernel/kcore/seh.rs`, `kernel/arch/{x86_64,aarch64}/{seh,user}.rs`):** context capture, two-pass dispatch/unwind, `kcore::seh::call` guard frames, and Ring 3 `KiUserExceptionDispatcher` handoff.

---

## Architecture & Flows

### Two-Pass Kernel SEH & `kcore::seh::call` Guard Boundary

```mermaid
flowchart TD
    SRC["Exception Source<br/>(ExRaiseStatus / ProbeFor* / CPU Fault)"] --> CHK{"Catchable in Ring 0?"}
    CHK -->|"Kernel-VA fault, IRQL >= DISPATCH,<br/>stack overflow, or fast-fail"| BC["Immediate Bugcheck<br/>(0x50 / 0xA / 0xD1 / 0x139)"]
    CHK -->|"User-VA fault < DISPATCH,<br/>#DE/#OF/#UD/#BP, or ExRaise*"| P1["Pass 1: Virtual Unwind (.pdata)<br/>Walk frames innermost -> outermost<br/>Call language handlers (__C_specific_handler)"]
    P1 -->|"Reaches Guard::Base / no handler"| UNH["Bugcheck 0x3B / 0x7E / 0x1E"]
    P1 -->|"Handler returns ContinueExecution"| RES["Resume at modified CONTEXT"]
    P1 -->|"Filter accepts (target frame found)"| P2["Pass 2: Collided-Safe Unwind<br/>Run __finally blocks + NK Guard::Undo callbacks<br/>Discard NK Rust frames (no Drop!)"]
    P2 --> EXC["Jump to accepting __except block<br/>with preserved registers & exception code"]
```

**Ring 3 exceptions (x86-64 and arm64):** Faults originating in Ring 3 do not run kernel SEH; `kernel/arch/{x86_64,aarch64}/user.rs` writes `EXCEPTION_RECORD` and `CONTEXT` onto the user stack and redirects execution to `ntdll!KiUserExceptionDispatcher` so user-mode VEH and SEH handlers execute natively (resuming via `NtContinue`).

---

## Key Design Decisions & Invariants

- **Zero-frame gap on raised exceptions:** `ExRaiseStatus`, `ExRaiseAccessViolation`, `ExRaiseDatatypeMisalignment`, `RtlRaiseException`, `ProbeForRead`, `ProbeForWrite`, and `MmProbeAndLockPages` enter through an assembly stub (`for_each_caller_context_export!`) that captures the *caller's* `CONTEXT` as it will look on return, so the exception starts directly in the driver's frame with no NK frame in between (raising non-continuable status/alignment exceptions and continuable access-violation faults, matching Windows 10). Processor faults capture a full continuable `CONTEXT`.
- **Fast-path kernel copies (`memory::user::copy`):** NK's own reads/writes of untrusted user buffers use a single assembly fixup routine; faults jump directly to its error exit without touching SEH or unwinding.
- **No Rust destructors across driver unwinds (`kcore::seh::call`):** Rust *can* emit `"C-unwind"` cleanup tables on `x86_64-unknown-uefi` / `aarch64-unknown-uefi` (targeting `__CxxFrameHandler3`), but linking an unwinding crate against abort-built `core`, `alloc`, `compiler_builtins`, and the kernel binary violates Rust Reference `[link.unwinding.prohibited]`. NK therefore ships as `panic = "abort"`, where SEH unwinding discards intermediate NK Rust frames without running `Drop` — sound under `[undefined.runtime]` only when every crossed frame owns no uncovered destructor. Three strict invariants enforce this:
  1. Every call from NK into a driver wraps the callback in `DriverFn` (with `DriverSig` bounded by `Reg`/`Ret` and strict-provenance pointer marshaling) and enters through `kcore::seh::call` — an assembly frame carrying NK's own language handler and a caller-supplied `Guard`.
  2. Every `#[must_use]` kernel guard increments the per-thread `live_guards` counter (or per-CPU `spin_guard_depth`) on acquisition and decrements it on drop; `seh::call` (`Guard::Nothing` and `Guard::Undo`), `seh::raise`, and kernel-PC `seh::fault` assert `live_guards == unwind_covered` and `spin_guard_depth == spin_guard_covered`. `Guard::Undo` never blesses outer uncovered guards, records `ScopeIndex = 1` before running `undo` so collided unwinds never double-execute cleanup, and `kcore::seh::drop_on_unwind` passes `&G` (requiring interior-mutable `Cell`/`RefCell` for guards updated before `seh::call`, preventing LLVM `noalias` store-sinking) while verifying on both normal return and unwind that its owned `guards` value dropped every guard that became covered on entry. Non-unwinding `Guard::Base` barriers enter through `kcore::seh::call_base` / `DriverCall::call_base`. Any `Drop` value (`ObRef`, `Vec`, lock guard, stack `KEVENT`, `OpenPacketGuard`) that must stay live across an unwind-capable driver call is wrapped in `kcore::seh::drop_on_unwind` (or `for_each_drop_on_unwind`) so an SEH unwind runs its real `Drop`, verified to zero allowlist entries by `make unwind-audit`.
  3. Unwind coverage (`make unwind-check` / `unwind-check-arm`) guarantees every non-leaf kernel symbol has a valid `.pdata` entry so walks never guess.
- **Deferred non-local transfers:** `NtCallbackReturn` records `pending_cb_return` and returns through Rust to the assembly boundary (`nk_syscall_entry` / `nk_trap_common` disposition 2); `NtTerminateProcess` / `NtTerminateThread` defer via `request_terminate` and exit at `syscall_dispatch` / `finish_user_trap_exit`. `thread::exit` bugchecks `0x139` (`KERNEL_SECURITY_CHECK_FAILURE`) if any live guards, spin guards, passive ranks, APC IRQL guards, or callback frames remain held.

### `kcore::seh::call` Guard Taxonomy

| Guard Kind | Unwind Behavior | When Used |
| --- | --- | --- |
| `Guard::Base` | Stops Pass 1 as unhandled -> Windows bugcheck (`0x3B` syscall, `0x7E` system thread, `0x1E` DPC/ISR), and rejects Pass-2 unwind attempts crossing it (`STATUS_INVALID_UNWIND_TARGET`). | Top of a system thread (`DriverEntry`, work item, worker), DPC, ISR, bugcheck callback, or user-mode syscall boundary — no driver frame can lie beneath it. |
| `Guard::Undo` | Invokes one cleanup callback once as unwind passes the frame. | Kernel-to-driver calls that temporarily hold an IRQL raise (`IoStartPacket`, `IoAllocateController`/`run_control`, DMA execution, `KeSynchronizeExecution`, `kcore::apc::deliver`), critical region (NK-sent IRPs), mutex (`process::silo::MONITORS`), reference (`IoWorkItem`), or busy counter (`ExNotifyCallback`, `RtlRunOnceExecuteOnce`, `RtlQueryRegistryValues`, `WHEA`). |
| `Guard::Nothing` | Lets unwind pass through with no cleanup. | Driver-to-driver paths (`IoCallDriver`, completion/cancel routines, CSQ callbacks) where leaving an in-flight IRP or driver-owned lock untouched matches Windows (the driver that raised may still own the IRP). |

- **Nested & collided unwinds:** Exceptions raised inside a filter/handler set `EXCEPTION_NESTED_CALL`; an unwind begun inside a `__finally` takes over the in-progress unwind target so no `__finally` runs twice.
- **Probe semantics:** `ProbeForRead`/`ProbeForWrite` check alignment first (`STATUS_DATATYPE_MISALIGNMENT`), ignore zero-length probes, exclude UEFI runtime regions from the user range, and match Windows' parameter count differences (read probe = 2-param fault record; write probe = 0-param `ExRaiseAccessViolation` after touching every page).

---

## Departures from Windows & Limits

| Area | NK Behavior vs. Windows 10 |
| --- | --- |
| Missing `.pdata` frame | Stops the machine naming the offending function rather than attempting heuristic frame-pointer walking. |
| DPC unwind boundary | Unwind never crosses from a DPC into the interrupted thread (`0x1E`). |
| Unhandled bugcheck codes | Matches Windows exactly: `0x3B` (`SYSTEM_SERVICE_EXCEPTION`), `0x7E` (`SYSTEM_THREAD_EXCEPTION_NOT_HANDLED`), `0x1E` (`KMODE_EXCEPTION_NOT_HANDLED`). |

---

## Pointers

- Pure logic: `lib/unwind/` (`x64.rs`, `arm64.rs`, `scope.rs`, `dispatch.rs`)
- Kernel implementation: `kernel/kcore/seh.rs`, `kernel/arch/{x86_64,aarch64}/{seh,user}.rs`
