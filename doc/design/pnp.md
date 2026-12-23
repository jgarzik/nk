# Plug and Play (`pnp`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose and boundary

`pnp` manages the device tree (`HTREE\ROOT\0` downwards), driver-database
matching, stack construction (`AddDevice`), resource assignment and dynamic
rebalancing (including PCI bridge-window expansion), interrupt translation,
bus enumeration, orderly query-remove and eject closures, two-phase surprise
removal, device interfaces, target-device notifications, and inter-device
dependencies. Pure ID hashing, resource/rebalance planners, relation closures,
and lifecycle/notification tables live in `lib/pnp/`; kernel glue and
`\Device\DeviceApi` live in `kernel/pnp/`.

## Architecture and flows

### `DevNode` lifecycle

```text
New (BusRelations / IoReportDetectedDevice)
  --> Query IDs/Caps/Reqs -> DriverDatabase match --> Installed
  --> AddDevice -> Assign/Translate -> START_DEVICE -> Started
        |-- Rebalance: QUERY_STOP --(veto: CANCEL_STOP)--> Started
        |                  +-----(commit: STOP_DEVICE)---> Stopped -> START_DEVICE
        |-- Orderly remove / eject: QUERY_REMOVE -> unlock -> REMOVE_DEVICE -> EJECT
        |-- Disappeared: bottom-up SURPRISE_REMOVAL -> ReferenceCount == 0 -> REMOVE_DEVICE
        +-- Failures at any phase -> Problem (CM_PROB_*)
```

### Single-engine serialization (`pnp::engine::ENGINE`)

All tree mutations, PnP IRPs, `AddDevice` calls, resource allocations, and
removals serialize under one `RankedMutex` (`PassiveRank::PnpEngine`), driven
by the boot thread or PnP's dedicated worker thread — never `executive::work`,
because drivers like `acpi.sys` complete start IRPs from `executive::work`
items. Two-phase stop, query-remove, and slot-unlock transactions use
`#[must_use]` RAII rollback guards that automatically cancel in reverse order
on drop unless committed. Asynchronous driver invalidations enqueue onto
`REQUESTS` and return immediately.

## Design decisions and invariants

- **Private `DEVICE_NODE` shadow block:** `partmgr.sys` walks
  `DeviceNode->Parent->PhysicalDeviceObject` directly, so each NK node keeps
  a PDB-checked `DEVICE_NODE` linked from `DEVOBJ_EXTENSION.DeviceNode`
  maintained under `pnp::node::TREE` (NK itself never reads it back).
- **Driver-database auto-install and user-mode INF install:** Early boot
  devices match hardware/compatible IDs against `DriverDatabase\DeviceIds`,
  write `Enum` + `Device Parameters` (e.g., `MSISupported`), and re-query
  resource requirements so bus drivers see them immediately. From Ring 3
  (`wpeinit`, `DrvInst`, `NetSetupSvc`), `\Device\DeviceApi\CMApi` and
  `\Device\DeviceApi\Dev\Query` handle INF installation, live property updates,
  and device start/restart. `NtPlugPlayControl` validates the class and
  returns `STATUS_NOT_IMPLEMENTED`.
- **Direct resource assignment and bridge windows:** `ENGINE.claims` seeds
  from UEFI RAM (hard claims) and platform MMIO (ECAM/APIC/IOAPIC/HPET/GIC
  reservations) so relocatable PCI BARs never collide with host memory or
  fixed hardware while fixed ACPI `_CRS` nodes still claim their addresses.
  Devices under root or PCI-to-PCI bridges stay inside parent forwarding
  windows (64-bit BARs prefer >4 GiB). Translated interrupts record into
  `io::interrupt::assign` and the device's connection data for `pci.sys`.
- **Stop and dynamic resource rebalance:** Handles both self-initiated
  rebalance (`PNP_DEVICE_RESOURCE_REQUIREMENTS_CHANGED`) and conflict-driven
  rebalance on `CM_PROB_NORMAL_CONFLICT`: `plan_rebalance` displaces a minimal
  set of started peers, and `plan_bridge_rebalance` expands or relocates
  parent PCI bridge windows and repacks children. Stop transactions query
  bottom-up under `QueryStopGuard` (honoring `PNP_DEVICE_NOT_DISABLEABLE`),
  commit `IRP_MN_STOP_DEVICE` bottom-up, and restart top-down.
- **Orderly removal, eject, and surprise removal:** Orderly removal and
  `IoRequestDeviceEject*` compute a cycle-safe bottom-up closure across bus
  descendants, `RemovalRelations`, and `EjectionRelations`, synchronously run
  `GUID_TARGET_DEVICE_QUERY_REMOVE`, check open refs and disableability, run
  `IRP_MN_QUERY_REMOVE_DEVICE`, unlock `LockSupported` slots, tear down
  bottom-up with `IRP_MN_REMOVE_DEVICE`, and issue `IRP_MN_EJECT` once removed.
  Disappeared subtrees immediately set `DOE_REMOVE_PENDING`, disable
  interfaces, deliver bottom-up `IRP_MN_SURPRISE_REMOVAL`, release hardware
  resources and interrupt vectors, notify `GUID_TARGET_DEVICE_REMOVE_COMPLETE`,
  and defer `IRP_MN_REMOVE_DEVICE` until `ReferenceCount == 0`.
- **PnP notifications:** Interface arrivals/removals and removal completions
  drain one-by-one from a serialized FIFO worker queue; query-remove and
  cancel-remove run synchronously at `PASSIVE_LEVEL` outside `REGISTRATIONS`.
  External unregister sleeps until active callbacks finish; self-unregister
  defers cleanup until callback return.
- **Reported devices, properties, and dependencies:** `IoReportDetectedDevice`
  creates `ROOT\<service>\0000` (including the HAL's `ROOT\ACPI_HAL\0000`).
  Disk-critical `DEVPKEY_Device_*` properties compute from node state;
  `Io{Reserve,Resolve,Set}Dependency` holds dependents at problem 51 until
  their target starts.

## Departures from Windows

| Area | NK behavior vs. Windows 10 |
| --- | --- |
| Resource arbiters and translators | Single global claim table rather than calling bus-driver arbiter/translator interfaces. |
| Missing filter images | Registered device/class filters without a boot image (`EhStorClass`, `volsnap`) are logged and skipped. |
| Driver-database ranking | First hardware/compatible ID match by position (no signature/date scoring or `Services` merge). |
| Duplicate instance paths | Marks the second device problem 42 instead of bugchecking. |
| Hardware profiles | Single profile; hardware-profile change notifications never fire. |
