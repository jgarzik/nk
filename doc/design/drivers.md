# Loading & Starting Drivers (`loader`, `io::service`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose & Boundary

Owns runtime loading of kernel drivers and export libraries, two-phase circular import binding, stack-cookie initialization, boot/system service dependency ordering, reinitialization queues, and safe unload rundown. PE format details and export resolution live in [image.md](image.md).

- **Pure logic (`lib/pe/`, `lib/registry/services.rs`):** PE layout/relocation, module registry (`nk_pe::modules`), and Windows service boot-ordering rules.
- **Kernel glue (`kernel/loader/mod.rs`, `kernel/io/service.rs`, `kernel/io/driver.rs`):** loader mutex, image mapping, driver object creation, `ZwLoadDriver`, reinitialization queues, and unload rundown.

---

## Architecture & Flows

### Driver & Export-Library Lifecycle

```mermaid
stateDiagram-v2
    [*] --> Loading: Boot service / PnP / ZwLoadDriver / Library import
    Loading --> Mapped: Validate PE32+, allocate frames, relocate, patch __security_cookie, sync icache (arm64)
    Mapped --> Bound: Two-phase import bind (handles circular pairs e.g. ndis <-> netio)
    Bound --> Running: Library: DllInitialize (under loader::LOADER) / Driver: DriverEntry (outside loader::LOADER)
    Running --> Reinit: IoRegister{Boot,}DriverReinitialization callbacks
    Running --> Unloading: Claim unload once under loader::LOADER (0 importers)
    Unloading --> Freed: Run DriverUnload / DllUnload -> drain IoSetCompletionRoutineEx -> free image
    Loading --> Freed: Any validation/import/DriverEntry failure (zero leaks)
```

---

## Key Design Decisions & Invariants

- **Serialized load/unload (`loader::LOADER` mutex):** Loading and unloading hold the recursive `KMUTANT` `loader::LOADER` so an image is registered, bound, and counted against its imported libraries atomically. `DllInitialize` and `DllUnload` run *under* `loader::LOADER` (matching Windows' system load lock); a driver's `DriverEntry` and `DriverUnload` run *outside* it so drivers can load dependencies without deadlocking.
- **Two-phase circular import loading & driver/library duality:** Mutually importing drivers (`ndis.sys` <-> `netio.sys`) map and register their export directories before resolving imports so cycles bind cleanly. An image initially loaded as an export library (`ksecdd.sys`, `wdfldr.sys`, `ucx01000.sys`, `usbd.sys`, `hidclass.sys`) can later start as a boot service via `loader::load_boot` reusing the resident image while keeping its exports live until the last importer unloads.
- **Unified image lookup & protection:** All driver load paths (`io::service`, `pnp::engine`, `loader` library imports, and `MmLoadSystemImage`) read images through `loader::read_driver_image_bytes` / `io::file::read_file_bytes` (no upward `loader -> process` cycle): boot handoff modules in `\NK\drivers` are checked first, falling back to `\SystemRoot\System32\drivers\` and `\SystemRoot\System32\` once the system volume mounts, resolving `\Device\BootDevice` dynamically rather than hardcoding drive letters or volume indices. Section protections apply only *after* relocation, import binding, and `__security_cookie` patching (with arm64 instruction-cache flush). Session-space drivers (`win32k*.sys`, `cdd.dll`) map per-session via `loader::SESSION_IMAGES` ([win32.md](win32.md)).
- **Safe unload, lifetime & leaked-device guard:** Stopping a service claims unload once on both the driver record and module table, runs `DriverUnload`, waits for any in-flight `IoSetCompletionRoutineEx` trampolines to complete, and frees the image. `DRIVER_OBJECT.DriverName` and `DRIVER_EXTENSION.ServiceKeyName` are backed by `DRIVER_OBJECT`-owned pool buffers freed in `driver::deleted`, staying valid as long as any reference to the driver object exists. `drop_importer` re-locates libraries by base after `DllUnload` rather than using pre-call indices, and `loader::with_module_view` serializes image-view inspection against concurrent unloads. If `DriverEntry` fails or `DriverUnload` leaves device objects attached, NK keeps the image/object pinned (preventing dangling device pointers) and emits `NK-VERIFY`.
- **Boot service ordering (`lib/registry/services.rs`):** Starts `Start = 0` (boot) before `Start = 1` (system), sorted by `Control\ServiceGroupOrder`, `Control\GroupOrderList` tags, and `DependOnService`/`DependOnGroup` (case-insensitive). The unlisted `Core` group (`acpi.sys`) always runs first, matching Windows' boot log. Missing boot images are logged and skipped; critical (`ErrorControl = 3`) start failures stop the boot.
- **Reinitialization queues:** Runs `IoRegisterBootDriverReinitialization` once after boot/system drivers start (then closes the queue), and `IoRegisterDriverReinitialization` at Windows' three points (after PnP driver load, after `ZwLoadDriver`, and after system startup — where `mountmgr.sys` assigns drive letters).
- **Resource message tables (`RtlFindMessage`):** Reads message tables through the read-only image view (`nk_pe::resources`), walking requested language -> primary language -> US English -> first available entry.

---

## Departures from Windows & Limits

| Area | NK Behavior vs. Windows 10 |
| --- | --- |
| Driver paging (`MmPageEntireDriver` / `MmLockPagable*`) | No-ops for residency since kernel images stay resident; still return the containing image base as documented. |
| Last-known-good control set | Single control set only; a critical boot-driver failure stops immediately. |
| `IoGetBootDiskInformationLite` | Returns empty list / `STATUS_TOO_LATE` after startup (UEFI loader supplies no ARC disk table). |
| Stack-cookie entropy | Seeded from CPU cycle counter rather than cryptographic RNG ([SECURITY.md](../../SECURITY.md)). |

---

## Pointers

- Pure logic: `lib/pe/`, `lib/registry/services.rs`
- Kernel implementation: `kernel/loader/mod.rs`, `kernel/io/{service,driver}.rs`, `kernel/rtl/image.rs`
