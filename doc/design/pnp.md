# Plug and Play (`pnp`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose & Boundary

`pnp` manages the device tree (`HTREE\ROOT\0` downwards), driver-database device matching, stack construction (`AddDevice`), resource assignment and interrupt translation, `IRP_MN_START_DEVICE`, bus enumeration, two-phase surprise removal, device interfaces, target-device change notifications, and inter-device dependencies.

- **Pure logic (`lib/pnp/`):** `PnpFixupID` and `ParentIdPrefix` hashing (`ids.rs`), resource assignment (`assign.rs`), dependency resolution (`depend.rs`), DevNode lifecycle state machine (`lifecycle.rs`), and notification registration table (`notify.rs`).
- **Kernel glue (`kernel/pnp/`):** `node.rs`, `root.rs`, `engine.rs`, `registry.rs`, `export.rs`, `interface.rs`, `notify.rs`, `depend.rs`, `devapi.rs`, `devquery.rs`.

---

## Architecture & Flows

### `DevNode` Lifecycle State Machine

```mermaid
stateDiagram-v2
    [*] --> New: BusRelations / IoReportDetectedDevice
    New --> Installed: Query IDs/Caps/Reqs -> DriverDatabase match
    Installed --> Started: AddDevice stack -> Assign/Translate resources -> IRP_MN_START_DEVICE
    Installed --> Problem: Invalid ID (9) / Duplicate (42) / No driver (28) / AddDevice fail (31) / Dep wait (51)
    Started --> Problem: Start fail (10) / DeviceState fail (43)
    Started --> SurpriseRemoved: Disappeared from BusRelations -> bottom-up IRP_MN_SURPRISE_REMOVAL
    Started --> RemovePending: Ancestor orderly removal while child holds open refs
    SurpriseRemoved --> Removed: ReferenceCount == 0 -> IRP_MN_REMOVE_DEVICE
    RemovePending --> Removed: Children drain -> IRP_MN_REMOVE_DEVICE
    Removed --> [*]
```

### Single-Engine Serialization (`pnp::engine::ENGINE`)

All tree mutations, IRP sends, driver `AddDevice` calls, resource allocations, and removals are serialized under one `RankedMutex` (`ENGINE`, `PassiveRank::PnpEngine`), driven either by the boot thread or by the PnP engine's **dedicated worker thread** (never a system `executive::work` thread!). Drivers like `acpi.sys` complete start IRPs from `executive::work` items, so keeping `ENGINE` off `executive::work` avoids thread-pool deadlock. Engine-only helpers carry a zero-sized `EngineHeld` witness proving `ENGINE` is held; PDO references across `node`, `engine`, `root`, `export`, `notify`, and `depend` travel as owned `Pdo(ObRef<DEVICE_OBJECT>)` handles, pended wait-removal IRPs use an RAII `PendedIrp` owner, and `\Device\DeviceApi` captures caller buffers via validated `Caller` helpers (`copy_wide_field`) rather than raw pointer casts. Asynchronous driver requests (`IoInvalidateDeviceRelations`, `IoInvalidateDeviceState`) enqueue onto `REQUESTS` and return immediately.

---

## Key Design Decisions & Invariants

- **Private `DEVICE_NODE` shadow block (`kernel/pnp/node.rs`):** Although `DEVICE_NODE` is private in Windows, `partmgr.sys` walks `DeviceNode->Parent->PhysicalDeviceObject` directly. Each NK node allocates a PDB-checked `DEVICE_NODE` block linked from `DEVOBJ_EXTENSION.DeviceNode` and maintains `Sibling`, `Child`, `Parent`, `LastChild`, and `PhysicalDeviceObject` under `pnp::node::TREE` (NK itself never reads it back).
- **Driver-database auto-install (`kernel/pnp/registry.rs`) and user-mode INF install (`kernel/pnp/devapi.rs`, `kernel/pnp/devquery.rs`):** For early boot devices without an existing `Service`/`ClassGUID`/`Driver` key, NK matches hardware/compatible IDs against `DriverDatabase\DeviceIds`, writes `Enum` + `Device Parameters` (e.g., `pci.sys` `MSISupported`), and **re-queries resource requirements** so bus drivers see the newly installed parameters immediately. In Ring 3 (e.g., `wpeinit` / `DrvInst.exe` / `PlugPlay` / `NetSetupSvc`), `\Device\DeviceApi\CMApi` and `\Device\DeviceApi\Dev\Query` support user-mode INF installation, live property read/write, and device start/restart (`E1G6032E.sys`); `NtPlugPlayControl` validates the control class and returns `STATUS_NOT_IMPLEMENTED`.
- **Direct resource assignment with platform reservations & bridge windows (`lib/pnp/assign.rs`, `kernel/pnp/engine.rs`):** On `pnp::engine::init()`, `ENGINE.claims` is seeded from UEFI RAM (hard claims) and firmware/ECAM/APIC/IOAPIC/HPET/GIC MMIO (kept reservations) so relocatable PCI BARs never overlap host memory or fixed platform hardware while fixed ACPI `_CRS` nodes still claim their exact addresses. After `IRP_MN_FILTER_RESOURCE_REQUIREMENTS`, devices under `ACPI\PNP0A08` / `ACPI\PNP0A03` root bridges or `PCI\*` bridges are constrained to their parent's assigned forwarding windows, with 64-bit memory BARs preferring windows above 4 GiB before falling back below 4 GiB. Interrupts translate via `hal::interrupt::translate` (supporting arbitrary MSI-X counts) and are recorded in `io::interrupt::assign` and the device's interrupt connection data (which `pci.sys` reads to program MSI/MSI-X).
- **Two-phase surprise removal & deferred teardown (`kernel/pnp/engine.rs`):** Disappeared subtrees immediately mark the device stack `DOE_REMOVE_PENDING` (blocking new opens/attaches), disable interfaces, deliver `IRP_MN_SURPRISE_REMOVAL` bottom-up, release hardware resource claims and interrupt vectors right after `IRP_MN_SURPRISE_REMOVAL` completes (`take_back`), queue `GUID_TARGET_DEVICE_REMOVE_COMPLETE` notifications so subscribers close open handles, and defer `IRP_MN_REMOVE_DEVICE` until `ReferenceCount == 0`.
- **Serialized FIFO PnP notifications (`lib/pnp/notify.rs`, `kernel/pnp/notify.rs`):** Interface arrivals/removals and target-device custom events (`IoReportTargetDeviceChangeAsynchronous`) append to a single serialized FIFO `DISPATCH_QUEUE` drained one callback at a time on an executive worker so ordering is preserved and one registration's callback never runs concurrently against itself. Callback invocations are wrapped in `Guard::Undo` so an SEH unwind still releases `calls` and finalizes any self-unregistration cleanly. Registrations are managed by pure `nk_pnp::notify::Registrations<ObRef<KEVENT>>` keyed by monotonic ID; external unregister sleeps on a kernel notification event until active callbacks finish while self-unregister defers cleanup until callback return.
- **Reported devices & HAL root:** `IoReportDetectedDevice` creates `ROOT\<service>\0000` (used by `volmgr.sys`, `ramdisk.sys`, and the HAL's `ROOT\ACPI_HAL\0000` -> `ACPI_HAL\PNP0C08\0` for `acpi.sys`).
- **Properties & dependencies:** Computes disk-critical `DEVPKEY_Device_{ClassGuid,BusNumber,Address,Parent}` from node state; `Io{Reserve,Resolve,Set}Dependency` holds dependent devices at problem 51 until their target starts.

---

## Departures from Windows & Limits

| Area | NK Behavior vs. Windows 10 |
| --- | --- |
| Resource arbiters & translators | NK assigns from a single global claim table rather than calling bus-driver arbiter/translator interfaces. |
| Removal types | Supports surprise removal, failed-start removal, `remove_reported_device`, and `\Device\DeviceApi\CMApi` query-remove / restart (driven by `nk_pnp::lifecycle::Machine`); no eject or dynamic resource rebalance. |
| Missing filter images | A registered device/class filter with no boot image is logged and skipped rather than failing the device (`EhStorClass`, `volsnap`). |
| Driver-database ranking | First hardware/compatible ID match by position (no signature/date scoring, no `Services` subtree merge). |
| Duplicate instance paths | Marks the second device problem 42 instead of bugchecking as Windows does. |
| Hardware profiles | Single profile; hardware-profile change notifications never fire. |

---

## Pointers

- Pure logic: `lib/pnp/` (`ids.rs`, `assign.rs`, `depend.rs`, `lifecycle.rs`, `notify.rs`)
- Kernel implementation: `kernel/pnp/` (`node.rs`, `root.rs`, `engine.rs`, `registry.rs`, `export.rs`, `interface.rs`, `notify.rs`, `depend.rs`, `devapi.rs`, `devquery.rs`)
