# Loading and starting drivers (`loader`, `io::service`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose and boundary

Owns runtime loading of kernel drivers and export libraries, two-phase
circular import binding, stack-cookie initialization, boot/system service
ordering, reinitialization queues, and safe unload rundown. PE layout and
export binding live in [image.md](image.md). Pure PE and service-order logic
lives in `lib/pe/` and `lib/registry/services.rs`; kernel glue lives in
`kernel/loader/` and `kernel/io/{service,driver}.rs`.

## Architecture and flows

### Driver and export-library lifecycle

```text
Loading (boot service / PnP / ZwLoadDriver / library import)
  --> Mapped: validate PE32+, alloc frames, relocate, patch __security_cookie,
              sync icache (arm64)
  --> Bound: two-phase import bind (handles circular pairs e.g. ndis <-> netio)
  --> Running: library DllInitialize (under loader::LOADER)
               driver DriverEntry (outside loader::LOADER)
        |-- Reinit: IoRegister{Boot,}DriverReinitialization callbacks
        +-- Unloading: claim unload once under loader::LOADER (0 importers)
              -> DriverUnload / DllUnload -> drain CompletionEx -> free image
  (Any failure during Loading/Bound/DriverEntry cleans up with zero leaks)
```

## Design decisions and invariants

- **Serialized load and unload (`loader::LOADER`):** Loading and unloading
  hold the recursive `LOADER` mutex so registration, binding, and importer
  counting are atomic. `DllInitialize` / `DllUnload` run under `LOADER`
  (matching Windows' system load lock); `DriverEntry` / `DriverUnload` run
  outside it so drivers can load dependencies without deadlocking.
- **Two-phase circular loading and driver/library duality:** Mutually
  importing drivers (`ndis.sys` <-> `netio.sys`) map and register export
  directories before resolving imports so cycles bind cleanly. An image first
  loaded as an export library can later start as a boot service reusing the
  resident image while keeping exports live until the last importer unloads.
- **Unified image lookup and protection:** All load paths read images from
  boot modules (`\NK\drivers`) first, falling back to
  `\SystemRoot\System32\drivers\` and `\SystemRoot\System32\` once storage
  mounts. Section protections apply only after relocation, import binding,
  and CSPRNG `__security_cookie` patching (with arm64 I-cache sync). Session
  drivers (`win32k*.sys`, `cdd.dll`) map per-session ([win32.md](win32.md)).
- **Safe unload and leaked-device guard:** Stopping a service claims unload
  once across driver and module tables, runs `DriverUnload`, drains in-flight
  `IoSetCompletionRoutineEx` trampolines, and frees the image.
  `DRIVER_OBJECT` name buffers stay alive until `driver::deleted`. If
  `DriverEntry` fails or `DriverUnload` leaves device objects attached, NK
  pins the image to avoid dangling pointers and emits `NK-VERIFY`.
- **Boot service ordering:** Starts `Start = 0` before `Start = 1`, ordered
  by `ServiceGroupOrder`, `GroupOrderList` tags, and `DependOnService`/
  `DependOnGroup`, with the unlisted `Core` group (`acpi.sys`) first. Missing
  boot images log and skip; critical (`ErrorControl = 3`) start failures stop
  the boot.
- **Reinitialization queues and message tables:** Runs boot reinit once after
  boot/system drivers start, and driver reinit after PnP load, `ZwLoadDriver`,
  and system startup. `RtlFindMessage` reads resource tables through the
  read-only image view (requested language -> primary -> en-US -> first).

## Departures from Windows

| Area | NK behavior vs. Windows 10 |
| --- | --- |
| Driver paging (`MmPageEntireDriver` / `MmLockPagable*`) | No-ops for residency since kernel images stay resident; still return the image base as documented. |
| Last-known-good control set | Single control set only; a critical boot-driver failure stops immediately. |
| `IoGetBootDiskInformationLite` | Returns empty list / `STATUS_TOO_LATE` after startup (UEFI supplies no ARC disk table). |
