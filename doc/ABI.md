# ABI

Target conventions, trap register preservation, SEH unwind rules, and how NK
verifies documented and private Windows structure layouts.

## Target and calling convention

Both `nkload` and `nkkrnl` compile to Rust's UEFI targets
(`x86_64-unknown-uefi`, `aarch64-unknown-uefi`), emitting native PE32+ images
with the Microsoft x64 / arm64 ABI and native `.pdata` unwind tables without
an external C compiler or cross-linker.

- **Soft-float on `x86_64-unknown-uefi`:** Rust's UEFI target disables SSE in
  NK itself while Microsoft drivers use XMM freely. Because x64 passes floats
  in `XMM0..XMM3`, kernel signatures use integer/pointer arguments only.
- **XMM preservation across traps:** x86-64 interrupt, exception and system
  call entries save `XMM0..XMM15`: the volatile ones because kernel code may
  use them, the callee-saved ones so that a thread's user-mode context can be
  read and changed while it is in the kernel. A context switch saves the whole
  `XSAVE`/`FXSAVE` state.
- **Variadic exports:** Stable Rust cannot define C variadics; thin assembly
  thunks in `kernel/arch/{x86_64,aarch64}/` spill register arguments into a
  contiguous `va_list` and forward to Rust.
- **Inline WDK macros:** Hot WDK operations (`IoGetCurrentIrpStackLocation`
  at `IRP+0xB8`, `KeGetCurrentIrql` via `CR8`, `KeGetCurrentThread` via
  `gs:[0x188]` / `[x18, #0x988]`) are binary-contract offsets, not calls.
- **Stack cookies:** `loader` patches each driver's load-config
  `__security_cookie` before calling `DriverEntry`
  ([design/drivers.md](design/drivers.md)).
- **Fast I/O:** NK invokes driver `FAST_IO_DISPATCH` hooks where required
  (device control, Cc/Mm flush locking, MDL completion, detach) and falls back
  to IRPs otherwise.

## SEH and unwind ABI

NK uses native PE `.pdata` / `.xdata` unwind tables on both architectures
(`lib/unwind`, [design/exceptions.md](design/exceptions.md)):

- **x86-64:** `RUNTIME_FUNCTION` + `UNWIND_INFO` (`UWOP_*` codes, chained
  info, and `__C_specific_handler`).
- **arm64:** `IMAGE_ARM64_RUNTIME_FUNCTION_ENTRY` (packed and `.xdata`).
- Every assembly entry point carries matching unwind metadata, checked by
  `make unwind-check` / `make unwind-check-arm` ([TESTING.md](TESTING.md)).

## Structure layout verification

Every binary-visible structure — public WDK or private `ntoskrnl` — lives in
`lib/ntabi/` as `#[repr(C)]` with `const` size and field-offset assertions.

```text
WDK ABI probe (nk-fixtures sizeof/FIELD_OFFSET, x86-64 + arm64) --+
                                                                  v
Pinned ntkrnlmp.pdb (Windows 10 10.0.19041.2006, x86-64) --------> lib/ntabi
                                                                  |
                                                                  v
                                                        make test (hard fail)
```

1. **WDK ABI probe (`lib/ntabi/probe.rs`):** `nk-fixtures` compiles a C table
   of `sizeof` and `FIELD_OFFSET` values with Microsoft's WDK for x86-64 and
   arm64; `make test` checks every public NK struct against it.
2. **Public kernel PDB (`lib/ntabi/pdb.rs`, `tools/pdb`):** Inbox drivers read
   private kernel fields (`KPCR`/`KPRCB`, `ETHREAD`, `EPROCESS`, `KAPC_STATE`,
   `DEVOBJ_EXTENSION`, `DRIVER_EXTENSION`, `FSRTL_ADVANCED_FCB_HEADER`,
   `DMA_OPERATIONS`, `_EX_PUSH_LOCK`, etc.). `make test` parses the pinned
   `ntkrnlmp.pdb` and checks every field against the PDB's largest type
   definition. Inspect structs directly with `tools/pdbinfo`.
3. **Same-commit rule:** Any commit that reads or writes a new private field
   adds its assertion to `lib/ntabi/pdb.rs` in the same commit.

### Notable layout exceptions

| Surface | Status / constraint |
| --- | --- |
| `AUX_ACCESS_DATA` | Caller-allocated private struct (`0xE0` bytes in this build, PDB-checked). |
| `EX_TIMER` | Opaque in headers and PDB; drivers only wait on its address, so NK puts `KTIMER` at offset 0 and private state after it. |
| `ERROR_LOG_ENTRY`, `IO_CONNECT_INTERRUPT_*` | Absent from public PDB/probe; asserted against WDM headers and driver behavior. |
| `SE_EXPORTS` past `0x210` | Verified through `SeUserModeDriversSid` (`0x210`); tail (`0x210..0x230`) unexercised. |
| `SILO_MONITOR_REGISTRATION` | Matches `ntddk.h` and pinned kernel offsets; absent from WDK probe. |
| arm64 private layouts & PCR | No public Windows 10 arm64 PDB exists; public WDK fields are probed, `[x18, #0x988]` follows convention, unobservable private offsets are NK's own. |
| arm64 Pointer Authentication (PAC) | WDK drivers emit `pacibsp`/`autibsp` (NOPs without PAC enabled); NK does not manage PAC keys. |
