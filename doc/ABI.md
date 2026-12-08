# ABI

Compiler target facts, calling conventions, trap register preservation, SEH unwind rules, and how NK verifies documented and private Windows structure layouts.

---

## Target & Calling Convention

Both `nkload` and `nkkrnl` compile to Rust's UEFI targets (`x86_64-unknown-uefi`, `aarch64-unknown-uefi`), which produce native PE32+ images with the Microsoft x64 / arm64 ABI and native `.pdata` unwind tables — no external C compiler or cross-linker is needed.

- **Soft-float quirk on `x86_64-unknown-uefi`:** Rust's UEFI target enables `soft-float`, so the compiler emits no SSE instructions inside NK itself, while Microsoft drivers *do* use XMM registers freely. Because the x64 ABI passes floating-point arguments in `XMM0..XMM3`, kernel code never accepts float parameters in Rust signatures (`extern "C"` integer/pointer ABI only).
- **XMM preservation across traps (`kernel/arch/x86_64/trap.rs`):** On interrupts, exceptions, and syscalls, the kernel saves volatile `XMM0..XMM5` (and full `XSAVE`/`FXSAVE` state on context switch and user traps) so drivers running SIMD code are unaffected. Non-volatile `XMM6..XMM15` are preserved by callee-saved convention across kernel calls.
- **Driver entry points & variadic exports:** Variadic routines (`DbgPrint`, `_snprintf_s`, `RtlStringCbPrintfA`, etc.) cannot be written directly in stable Rust; thin assembly thunks in `kernel/arch/{x86_64,aarch64}/variadic.rs` spill register arguments into a contiguous `va_list` and forward to Rust.
- **Inline WDK macros vs exports:** WDK headers inline hot operations (`IoGetCurrentIrpStackLocation` at `IRP+0xB8`, `KeGetCurrentIrql` via `CR8`, `KeGetCurrentThread` via `gs:[0x188]` / `[x18, #0x988]`). Those fields are binary-contract offsets, never function calls.
- **Compiler stack cookies:** WDK-built drivers verify `__security_cookie` in their entry wrapper before calling `DriverEntry`; `loader` patches the image's load-config cookie before invoking the entry point ([design/drivers.md](design/drivers.md)).
- **Fast I/O:** Drivers install `FAST_IO_DISPATCH` tables; NK invokes fast I/O paths where required (`FastIoDeviceControl`, `AcquireForCcFlush`/`ReleaseForCcFlush`, `AcquireForModWrite`/`ReleaseForModWrite`, `MdlReadComplete`/`MdlWriteComplete`, `FastIoDetachDevice`) and sends IRPs otherwise.

---

## SEH & Unwind ABI

NK uses Windows' native PE `.pdata` / `.xdata` unwind tables on both architectures (`lib/unwind`, [design/exceptions.md](design/exceptions.md)):
- **x86-64:** `RUNTIME_FUNCTION` + `UNWIND_INFO` (`UWOP_*` codes, chained unwind info, C-specific language handler `__C_specific_handler`).
- **arm64:** `IMAGE_ARM64_RUNTIME_FUNCTION_ENTRY` (packed and `.xdata` forms).
- Every assembly entry point in NK carries matching unwind metadata, enforced by `make unwind-check` / `make unwind-check-arm` ([TESTING.md](TESTING.md)).

---

## Structure Layout Verification

All binary-visible structures — documented WDK structs and private `ntoskrnl` structs — are declared in `lib/ntabi/` as `#[repr(C)]` with `const` size and field-offset assertions. Verification follows a strict hierarchy of authority:

```mermaid
flowchart LR
    WDK["WDK ABI Probe<br/>(nk-fixtures compiled sizeof/FIELD_OFFSET)"] -->|"lib/ntabi/probe.rs<br/>(x86-64 + arm64)"| NTABI["lib/ntabi/*.rs<br/>const size & offset asserts"]
    PDB["Pinned ntkrnlmp.pdb<br/>(Windows 10 10.0.19041.2006 / 22H2 19045.2006)"] -->|"lib/pdb + lib/ntabi/pdb.rs<br/>(x86-64)"| NTABI
    NTABI --> TEST["make test<br/>(fails on any mismatch)"]
```

1. **WDK ABI probe (`lib/ntabi/probe.rs`):** `nk-fixtures` compiles a C table of `sizeof` and `FIELD_OFFSET` values with Microsoft's actual WDK for both x86-64 and arm64. `make test` compares every public NK structure against these pinned tables.
2. **Public kernel PDB (`lib/ntabi/pdb.rs`, `lib/pdb`):** Microsoft's inbox drivers read private kernel fields (`KPCR`/`KPRCB`, `ETHREAD`, `EPROCESS`, `KAPC_STATE`, `DEVOBJ_EXTENSION`, `DRIVER_EXTENSION`, `FSRTL_ADVANCED_FCB_HEADER`, `DMA_OPERATIONS`, `_EX_PUSH_LOCK`, etc.). `make test` parses the pinned Windows 10 10.0.19041.2006 `ntkrnlmp.pdb` (the kernel binary family shipped in Windows 10 22H2 19045.2006, fetched from Microsoft's symbol server) and verifies every field NK declares against the PDB's largest type definition (e.g., the full `0xB080`-byte `_KPCR`, requiring the smaller public `0x178`-byte head to agree on all shared fields). Use `tools/pdbinfo` to inspect any struct directly from the PDB.
3. **Rule of thumb:** Whenever a commit starts touching a new private field, that field is added to `lib/ntabi/pdb.rs` in the same commit.

### Notable Layout Exceptions & Unverified Surfaces

| Surface | Status / Constraint |
| --- | --- |
| `AUX_ACCESS_DATA` | Private layout allocated by the *caller* (`SeCreateAccessState` writes `0xE0` bytes in this build; verified against PDB). |
| `EX_TIMER` | Opaque in both headers and PDB; drivers only wait on its address, so NK embeds `KTIMER` at offset 0 and keeps private fields after it. |
| `ERROR_LOG_ENTRY`, `IO_CONNECT_INTERRUPT_*` | Absent from public PDB/probe; verified by const asserts against WDM headers and observed driver behavior. |
| `SE_EXPORTS` past `0x210` | Verified through `SeUserModeDriversSid` (`0x210`) against WDK probe and `cancel.sys`; tail (`0x210..0x230`) unexercised by current fixtures. |
| `SILO_MONITOR_REGISTRATION` | Follows `ntddk.h` and pinned kernel offsets; not in the WDK probe table. |
| arm64 private layouts & PCR | No public Windows 10 arm64 kernel/PDB exists. arm64 verifies all public WDK probe fields; `[x18, #0x988]` follows documented convention while unobservable private offsets are NK's own. |
| arm64 Pointer Authentication (PAC) | WDK arm64 drivers emit `pacibsp`/`autibsp` (NOPs on emulated CPU without PAC enabled); NK does not manage PAC keys. |
