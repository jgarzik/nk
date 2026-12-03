# System Calls (`svc`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose & Boundary

`svc` bridges Ring 3 `SYSCALL` instructions and Ring 0 `Zw*` kernel calls into one unified `Nt*` implementation layer with strict `PreviousMode` validation, compile-time-verified service tables, and dynamic Win32k shadow SSDT dispatch.

- **Pure logic (`lib/mm/probe.rs`):** user-pointer range and alignment rules.
- **Generated & kernel glue (`kernel/svc/`, `kernel/arch/x86_64/user.rs`):** `services.tsv`, `w32_services.tsv`, `mod.rs`, `shadow.rs`, `capture.rs`.

---

## Architecture & Flows

### `SYSCALL` Entry, Dispatch & `SYSRETQ` Exit (x86-64)

```mermaid
flowchart TD
    R3["Ring 3: mov r10, rcx; mov eax, nr; syscall"] --> ENTRY["arch/x86_64/user.rs<br/>SWAPGS -> switch to GS_KERNEL_RSP0<br/>Save KTRAP_FRAME + KEXCEPTION_FRAME (0x2D0)<br/>Set PreviousMode = UserMode, enable IRQs"]
    ENTRY --> KIND{"nr range?"}
    KIND -->|"0..471 (NT SSDT)"| NT["Look up SERVICE_META[nr]<br/>Copy stack args via mm::user::copy -> invoke Nt*"]
    KIND -->|"0x1000..=0x1523 (Shadow SSDT)"| GUI["ps::win32::ensure_gui_thread()<br/>(first call invokes Win32k callouts)"]
    GUI --> W32["Pin ShadowTable snapshot (Arc) -> invoke win32k*.sys handler"]
    KIND -->|"Out of range"| INV["Return STATUS_INVALID_SYSTEM_SERVICE"]
    NT & W32 & INV --> EXIT["Check pending User APC -> KiUserApcDispatcher if any<br/>Restore PreviousMode & frame -> SWAPGS -> SYSRETQ"]
```

### `Nt*` vs. `Zw*` Thunking

Each thread stores its caller mode in `KTHREAD.PreviousMode` (offset `0x232`, PDB-checked):
- **`Nt*`** is the single real implementation. It honors `PreviousMode`: probing/copying pointers, enforcing handle access rights, and propagating `RequestorMode` into IRPs when `UserMode`.
- **`Zw*`** is a generated kernel thunk (`kernel/svc/mod.rs`) that saves `PreviousMode`, sets it to `KernelMode` inside `with_kernel_previous_mode` (`ke::seh::with_undo` so SEH unwind always restores `PreviousMode`), calls `Nt*`, and restores the previous value on return.

### Typed Service Thunks & `Caller*` Handles

`register_services!` in `kernel/svc/mod.rs` is the single boundary where raw C ABI pointers become typed, mode-bound handles. There is no generic `unsafe` service arm; every entry uses one of three arms:

- **`typed`**: generates an `unsafe extern "C" fn` boundary thunk in `svc::nt::Nt*` (plus `svc::zw::Zw*` and the SSDT trampoline) that captures `PreviousMode` once, wraps every caller pointer into a `Caller*` handle, and calls a safe Rust inner function.
- **`safe`**: for services that take only scalars/`Handle`s and perform no pointer dereference or non-local control flow; emits `svc::zw::Zw*` and the SSDT trampoline directly over the safe `extern "C" fn`.
- **`usermode_only`**: reserved for `NtCallbackReturn`, which jumps out via `nk_callback_return` skipping Rust frames; dispatches only from the Ring 3 / EL0 SSDT trampoline and emits **no** `Zw*` thunk.

The `Caller*` wrapper family (`kernel/svc/capture.rs`) enforces unforgeable, mode-bound access in both `UserMode` and `KernelMode`:

- **Typed single-value handles:** `CallerIn<T>`, `CallerOut<T>`, `CallerInOut<T>` (only constructible via `unsafe fn new` at the boundary or safe `null(mode)`). Every `read`, `write`, `probe_read`, `probe_write`, and copy rejects null pointers with `STATUS_ACCESS_VIOLATION` in **every** mode (`KernelMode` as well as `UserMode`), while `read_opt` / `write_opt` treat null as `Ok(None)` / no-op.
- **Length-bounded byte buffers:** `CallerInBuf`, `CallerOutBuf`, `CallerInOutBuf` carry a byte length enforced on every `offset`, `read_at`, `write_at`, `copy_to_slice`, `copy_from_slice`, `capture_bytes`, and `probe_read` in every mode. Every `Caller*Buf` parameter in `register_services!` requires an explicit `[len_expr]` — either a sibling scalar length or a `DynLen` reader (`U32`, `UsizeMul`, `HeaderUsize`, `ProcessParams`, `TokenArray`). `DynLen::resolve` uses checked arithmetic without artificial upper caps, rejects undersized `RTL_USER_PROCESS_PARAMETERS.MaximumLength` without clamping up, and defers any length-capture `Err(NTSTATUS)` inside the buffer handle so it surfaces on buffer access without disturbing handle-before-buffer NT error ordering.
- **Self-delimiting security handles:** `CallerSelfDelimited` isolates self-delimiting Windows structures (`SID`, `ACL`, `SECURITY_DESCRIPTOR`) from length-bounded `CallerInBuf`, so a bounded byte buffer cannot be re-read past its length as a security descriptor. Only `register_services!`, `CapturedObjectAttributes::security_descriptor_buf`, and `CallerInBuf::read_ptr_at` can produce one.
- **Nested pointer extraction:** reading a typed nested pointer (`read_nested_in` / `read_nested_out`) or a self-describing header (`open_target_buf`, `open_attr_buf`, `read_with_payload` / `write_with_payload`) ties provenance to the parent buffer; untyped nested pointer+length readers (`read_nested_in_buf`, `read_rel_or_abs_in_buf`) are `unsafe fn` because the caller supplies the byte length.

---

## Key Design Decisions & Invariants

- **Pinned, build-verified service tables:** `kernel/svc/services.tsv` pins all **471** NT system services (`0..=0x1d6`) of Windows 10 19045.2006 x86-64 with canonical names and stack-argument counts (`KiArgumentTable[i] / 4`). `kernel/build.rs` generates `SERVICE_META` and `nr::Nt*`; `register_services!` verifies at compile time that each Rust handler's arity matches `services.tsv`; `tools/svctable.py` verifies exact stub numbers directly against `ntdll.dll` during `make test`.
- **Dynamic Win32k shadow SSDT (`kernel/svc/shadow.rs`):** `win32k.sys` registers table 1 (`W32pServiceTable`, **1,316** entries `0x1000..=0x1523`, pinned in `w32_services.tsv`) and table 2 (`W32pServiceTableFilter`) via `KeAddSystemServiceTable{,Ex}`. `PRIMARY_TABLE` and `FILTER_TABLE` store `Arc<ShadowTable>` behind passive `PushLock`s so in-flight shadow calls hold a snapshot through return without holding a lock across `win32k`.
- **Safe argument capture (`kernel/svc/capture.rs`):** When `PreviousMode == UserMode`, every caller pointer is checked against `MmUserProbeAddress` (`STATUS_ACCESS_VIOLATION` / `STATUS_DATATYPE_MISALIGNMENT`), copied into kernel memory via `mm::user::copy` *before* acquiring any spin lock, and written back through fault-protected copy. `OBJ_KERNEL_HANDLE` is always stripped from user-mode `OBJECT_ATTRIBUTES` and handle-attribute arguments. NK never holds a Rust `&T`/`&mut T` into user memory.
- **No fake success on absent services or info classes:**
  - Service index `>= 471` (outside shadow range): returns `STATUS_INVALID_SYSTEM_SERVICE`.
  - Unimplemented service inside `0..471`: bugchecks naming the service (`BUGCHECK: NtXxx: NK does not implement this service`).
  - Information classes: classes beyond Windows' maximum enum value (e.g., `>= MaxSystemInfoClass` = 228 in `NtQuerySystemInformation`) return `STATUS_INVALID_INFO_CLASS` as Windows does; unimplemented *defined* Windows classes bugcheck naming the class so gaps never masquerade as unsupported ([system.md](system.md)).

---

## Departures from Windows & Limits

| Area | NK Behavior vs. Windows 10 |
| --- | --- |
| Build revision | Pinned strictly to 10.0.19045.2006 (471 NT services; later Windows builds added 472/473). |
| arm64 syscall entry | `Nt*`/`Zw*` kernel thunks exist on both architectures; Ring 3 `SVC` dispatch is not wired on arm64 (no arm64 Windows user-mode binaries). |
| Non-canonical `SYSRETQ` safety | User return `RIP` is validated canonical before `SYSRETQ` (falling back to `IRETQ` if needed) to prevent Intel `#GP` in Ring 0. |

---

## Pointers

- Tables & codegen: `kernel/svc/services.tsv`, `kernel/svc/w32_services.tsv`, `kernel/build.rs`, `tools/svctable.py`
- Kernel implementation: `kernel/svc/` (`mod.rs`, `shadow.rs`, `capture.rs`), `kernel/arch/x86_64/user.rs`, `lib/mm/probe.rs`
