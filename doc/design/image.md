# Kernel Image & Exports (`ldr`, `export`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose & Boundary

Explains how NK builds itself as a native PE32+ image on Rust's UEFI targets, exposes read-only unwind/resource image views, walks `.pdata` frames safely, and binds driver imports by name, ordinal, and API-set contract. Runtime driver/library loading and boot service ordering live in [drivers.md](drivers.md); HAL dispatch tables live in [hal.md](hal.md).

- **Pure logic (`lib/pe/`, `lib/unwind/`, `lib/apiset/`):** PE32+ parser/relocator/import binder, module table (`nk_pe::modules`), resource/message-table reader, `.pdata` unwinder, and Windows 10 22H2 API-Set Schema v6 resolver.
- **Kernel glue:** `kernel/export/` (`mod.rs`, `list/*.rs`), `kernel/ke/unwind.rs`, `kernel/ldr/view.rs`, `kernel/rtl/image.rs`.

---

## Architecture & Flows

### Import Resolution & Read-Only Image Views

```mermaid
flowchart LR
    IMP["Driver PE Import<br/>(module, name or ordinal)"] --> KIND{"Module name?"}
    KIND -->|"ntoskrnl.exe / HAL.dll"| EXP["Static Kernel Export Table<br/>(kernel/export/list/*.rs)<br/>Implemented · Partial · Traps"]
    KIND -->|"api-ms-* / ext-ms-*"| API["API-Set Schema v6 (nk_apiset)<br/>Resolve host image (or Bind::Own<br/>for optional empty ext-ms-*)"]
    KIND -->|"Other .sys / .dll"| MOD["Resident Module / Export Driver<br/>(load on demand under ldr::LOADER)"]
    EXP & API & MOD -->|"Missing symbol"| REJ["Reject load & name missing symbol"]
```

---

## Key Design Decisions & Invariants

- **PE kernel on stock UEFI targets (`x86_64-unknown-uefi`, `aarch64-unknown-uefi`):** Requires no nightly Rust, no `build-std`, and no external linker; `extern "C"` is natively the Windows ABI, and one PE loader (`lib/pe`) maps both `nkkrnl.exe` (in `nkload`) and every driver (in `kernel/ldr`).
- **Safe read-only image views (`kernel/ldr/view.rs`):** Every loaded image (including `nkkrnl.exe`) receives a second read-only kernel mapping where read-only sections map their live pages and writable/unmapped pages map zeros. The stack unwinder and `RtlFindMessage` read this view as an immutable, fault-free slice even while the driver mutates its own data sections.
- **`.pdata` stack walking (`kernel/ke/unwind.rs`):** Built with `-C force-unwind-tables=yes` and `.seh_*` directives on every assembly stub (checked by `make unwind-check` / `unwind-check-arm`). Stacks terminate cleanly at return address `0`, interrupt frames unwind across the trap frame like ordinary frames, and a walk stops with an explicit error (never guessing) if a non-leaf frame lacks an unwind entry or references memory outside the active thread/DPC stack.
- **Single export table driving imports and ledger (`kernel/export/`):** `ntoskrnl.exe` and `HAL.dll` share one static export list (`Implemented`, `Partial`, `Traps`) that feeds both runtime binding and the booted export dump used by `make ledger` (so `ledger/` cannot drift from code). Imports by ordinal resolve through a small pinned ordinal map. Dynamic lookups via `MmGetSystemRoutineAddress` that return null are logged (`looked_up_absent` in `ledger/`).
- **Exported variables:** Unlike functions, imported variables (`HalDispatchTable`, `PsInitialSystemProcess`, `ExEventObjectType`, `KdComPortInUse`, etc.) cannot trap; a variable is exported only when real.

---

## Departures from Windows & Limits

| Area | NK Behavior vs. Windows 10 |
| --- | --- |
| Uncovered unwind slices | Prebuilt `compiler_builtins`, AP bootstrap stubs, and the first/last two instructions of arm64 trap entry/exit lack `.pdata` (`tools/unwind/<arch>.txt`). `core` and `alloc` are LTO-compiled with NK (`lto = "fat"`) and carry full tables. |
| Kernel ordinals | Only the small set of kernel ordinals actually imported by the pinned corpus (e.g., `acpi.sys`) is mapped; NK does not maintain full Windows ordinal numbering. |
| Nested library depth | Circular mutually-importing pairs (e.g., `ndis.sys` <-> `netio.sys`) resolve via two-phase loading ([drivers.md](drivers.md)); chains deeper than 8 nested libraries are refused. |

---

## Pointers

- Pure logic: `lib/pe/`, `lib/unwind/`, `lib/apiset/`
- Kernel implementation: `kernel/export/`, `kernel/ke/unwind.rs`, `kernel/ldr/view.rs`, `kernel/rtl/image.rs`
