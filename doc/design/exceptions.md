# Exceptions and unwinding (`kcore::seh`, `unwind`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose and boundary

Implements Windows Structured Exception Handling (SEH) for kernel drivers and
user-mode Ring 3 / EL0 exception delivery on x86-64 and arm64 using native PE
`.pdata`/`.xdata` unwind metadata without running Rust destructors across
foreign unwinds. Pure `.pdata`/`.xdata` parsing, virtual unwinding, and
scope-table evaluation live in `lib/unwind/`; kernel dispatch and guard frames
live in `kernel/kcore/seh.rs` and `kernel/arch/{x86_64,aarch64}/`.

## Architecture and flows

### Two-pass kernel SEH

```text
Exception (ExRaise* / ProbeFor* / CPU fault)
  |-- Kernel-VA fault, IRQL >= DISPATCH, stack overflow, or fast-fail
  |     -> Immediate bugcheck (0x50 / 0xA / 0xD1 / 0x139)
  +-- Catchable in Ring 0 (user-VA fault < DISPATCH, #DE/#OF/#UD/#BP, ExRaise*)
        -> Pass 1: Virtual unwind (.pdata), invoke language handlers
             |-- Guard::Base / unhandled -> Bugcheck (0x3B / 0x7E / 0x1E)
             |-- ContinueExecution       -> Resume modified CONTEXT
             +-- Filter accepts (target frame found)
                   -> Pass 2: Collided-safe unwind (run __finally + Guard::Undo,
                      discard NK Rust frames without Drop) -> jump to __except
```

Faults originating in Ring 3 / EL0 skip kernel SEH: trap exit writes
`EXCEPTION_RECORD` and `CONTEXT` onto the user stack and redirects to
`ntdll!KiUserExceptionDispatcher` so native user VEH/SEH handlers run.

## Design decisions and invariants

- **Zero-frame gap on raised exceptions:** Raise and probe exports enter
  through an assembly stub capturing the *caller's* `CONTEXT` as it will look
  on return, so dispatch begins directly in the driver's frame with no NK
  frame between (non-continuable for status/alignment raises, continuable for
  access violations, matching Windows 10).
- **Fast-path kernel copies:** NK's own reads/writes of untrusted user buffers
  use one assembly fixup routine (`memory::user::copy`) that returns an error
  directly without invoking SEH.
- **No Rust destructors across driver unwinds (`kcore::seh::call`):** NK ships
  with `panic = "abort"` (mixing `"C-unwind"` against abort-built `core`/
  `alloc` violates Rust linkage rules), so SEH unwind discards intermediate NK
  Rust frames without running `Drop`. Three invariants keep this sound:
  1. Every call from NK into a driver wraps the callback in `DriverFn` and
     enters through `kcore::seh::call`, an assembly frame carrying NK's
     language handler and a caller-supplied `Guard`.
  2. Live kernel guards increment per-thread `live_guards` (or per-CPU
     `spin_guard_depth`) on acquire and decrement on drop; `seh::call`,
     `seh::raise`, and kernel `seh::fault` assert every live guard is covered.
     Any `Drop` value that must stay live across an unwind-capable driver call
     is wrapped in `kcore::seh::drop_on_unwind` (passing `&G` so pre-call
     updates use `Cell`/`RefCell`, preventing LLVM `noalias` store-sinking
     across `seh::call`; verified to zero allowlists by `make unwind-audit`).
  3. `make unwind-check` / `unwind-check-arm` guarantees every non-leaf kernel
     symbol has valid `.pdata` metadata.
- **Deferred non-local transfers:** `NtCallbackReturn` and
  `NtTerminate{Process,Thread}` record pending disposition and unwind cleanly
  through Rust to the assembly trap boundary. `thread::exit` bugchecks `0x139`
  if any live guard, passive rank, or callback frame remains held.

### `kcore::seh::call` guard taxonomy

| Guard kind | Unwind behavior | When used |
| --- | --- | --- |
| `Guard::Base` | Stops Pass 1 as unhandled -> bugcheck (`0x3B`/`0x7E`/`0x1E`); rejects Pass-2 unwinds crossing it. | Top of system thread (`DriverEntry`, worker), DPC, ISR, bugcheck callback, or syscall boundary. |
| `Guard::Undo` | Runs one cleanup callback once as unwind passes (setting `ScopeIndex = 1` first so collided unwinds never double-run). | Calls holding a temporary IRQL raise, critical region, mutex, object reference, or busy counter. |
| `Guard::Nothing` | Lets unwind pass through untouched. | Driver-to-driver paths (`IoCallDriver`, completion/cancel/CSQ) where leaving an in-flight IRP or driver lock matches Windows. |

- **Nested and collided unwinds:** Exceptions raised inside a filter/handler
  set `EXCEPTION_NESTED_CALL`; an unwind begun inside `__finally` takes over
  the active target so no `__finally` runs twice.
- **Probe semantics:** `ProbeForRead` / `ProbeForWrite` check alignment first,
  ignore zero-length probes, exclude UEFI runtime regions, and match Windows'
  exception parameter counts (read = 2-param fault record; write = 0-param
  `ExRaiseAccessViolation` after touching every page).

## Departures from Windows

| Area | NK behavior vs. Windows 10 |
| --- | --- |
| Missing `.pdata` frame | Stops the machine naming the function rather than heuristic frame-pointer walking. |
| DPC unwind boundary | Unwind never crosses from a DPC into the interrupted thread (`0x1E`). |
| Unhandled bugcheck codes | Matches Windows: `0x3B` (syscall), `0x7E` (system thread), `0x1E` (DPC/ISR). |
