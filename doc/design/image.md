# Kernel image and exports (`loader`, `export`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose and boundary

Covers how NK compiles as a native PE32+ image on stock UEFI targets, exposes
read-only unwind/resource image views, walks `.pdata` frames safely, and binds
driver imports by name, ordinal, and API-set contract. Runtime driver loading
and boot ordering live in [drivers.md](drivers.md); HAL dispatch tables live
in [hal.md](hal.md). Pure PE, unwind, API-set, and `.exp` DSL codegen logic
lives in `lib/pe/`, `lib/unwind/`, `lib/apiset/`, and `lib/export/`; kernel
glue lives in `kernel/export/`, `kernel/loader/`, `kernel/kcore/unwind.rs`,
and `kernel/rtl/image.rs`.

## Architecture and flows

### Driver import resolution

```text
Driver PE import (module, name or ordinal)
  |-- ntoskrnl.exe / HAL.dll -> Compile-time sorted export table (.exp DSL)
  |                               (Implemented / Partial / Traps; SMAP thunks)
  |-- api-ms-* / ext-ms-*    -> API-Set Schema v6 (lib::apiset -> host image)
  +-- Other .sys / .dll      -> Resident module or demand-loaded export driver
  Missing symbol on any path -> Reject load and name the missing symbol
```

## Design decisions and invariants

- **Native PE kernel on stock UEFI targets:** `x86_64-unknown-uefi` and
  `aarch64-unknown-uefi` require no nightly Rust, no `build-std`, and no
  external linker. One PE loader (`lib/pe`) maps both `nkkrnl.exe` in
  `nkload` and every driver in `kernel/loader`.
- **Ref-pinned read-only image views and RO+NX direct map:** Every loaded
  image receives a second read-only kernel mapping (read-only sections map
  live pages; writable/unmapped pages map `ZERO_FRAME`), and direct-map
  aliases of `ZERO_FRAME`, non-writable driver sections, and shared session
  pages are write-protected RO+NX (restored to RW+NX before freeing frames on
  unload). Unwinding, message lookup, and export resolution pin a
  `ModuleView` whose lifetime blocks unmapping until all users drain. Loaded
  `loader::Image` handles are `#[must_use]` and bugcheck on drop unless
  unloaded or explicitly marked resident.
- **`.pdata` stack walking:** Built with `-C force-unwind-tables=yes` and
  `.seh_*` directives on assembly stubs (checked by `make unwind-check`).
  Walks terminate at return address `0`, cross interrupt trap frames cleanly,
  and stop with an explicit error if a non-leaf frame lacks unwind metadata
  or points outside the active stack.
- **Single generated export table:** `ntoskrnl.exe` and `HAL.dll` share one
  compile-time-sorted table generated from `kernel/export/defs/*.exp` via
  `lib/export/`. Each function declares its Rust signature, safety class,
  optional WDK IRQL contract (checked under `selftest`), and SMAP/PAN mode
  (`armed` by default so kernel code runs with SMAP/PAN enabled; `leaf` for
  CRT/RTL routines drivers legally call on probed user pointers inside
  `__try`: those that only read and write plain data the caller hands them,
  which is numbers, text, times, checksums, addresses and SIDs, but not
  security descriptors or the kernel's own structures such as tables, trees
  and bitmaps. Such a routine reads the caller's data where it lies and either
  allocates nothing or holds every allocation inside
  `seh::drop_on_unwind_preserving_user` so a fault on caller memory frees it
  on unwind). Build-time checks reject duplicate symbols and unannotated raw
  pointer parameters, and the same table drives both runtime resolution and
  `make ledger` dumps so `ledger/` cannot drift from code. Absent
  `MmGetSystemRoutineAddress` lookups record into `looked_up_absent`.
- **Exported variables:** Imported data symbols (`HalDispatchTable`,
  `PsInitialSystemProcess`, `ExEventObjectType`, etc.) cannot trap; each is
  exported only when real, unified behind `export::Variable<T>`.

## Departures from Windows

| Area | NK behavior vs. Windows 10 |
| --- | --- |
| Uncovered unwind slices | Prebuilt `compiler_builtins`, AP bootstrap stubs, and the first/last two instructions of arm64 trap entry/exit are allowlisted in `tools/unwind/<arch>.txt`; `core` and `alloc` carry full tables via fat LTO. |
| Kernel ordinals | Only the small set of ordinals imported by the pinned corpus is mapped rather than full Windows ordinal numbering. |
| Nested library depth | Circular mutually-importing pairs resolve via two-phase loading ([drivers.md](drivers.md)); chains deeper than 8 nested libraries are refused. |
