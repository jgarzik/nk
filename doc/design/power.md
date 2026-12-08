# Power Management (`power`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose & Boundary

NK runs an **always-on (S0/D0)** policy: the machine never sleeps, hibernates, or powers devices down for idle. `power` implements the exact NT power contracts drivers expect while in S0/D0 — serialized `PoRequestPowerIrp` dispatch, power-setting callbacks, runtime Power Framework (PoFx) active/idle state transitions, `ZwPowerInformation` levels, and graceful shutdown ordering.

- **Pure logic (`lib/power/`):** PoFx component activation/idle state machine (`fx.rs`), power-request serialization (`request.rs`), power-setting registrations (`setting.rs`), power-state encoding (`state.rs`), power-action checks (`action.rs`), and power-logging rules (`logging.rs`).
- **Kernel glue (`kernel/power/`, `kernel/io/shutdown.rs`):** `mod.rs`, `request.rs`, `fx.rs`, `setting.rs`, `action.rs`, `thermal.rs`, `umpo.rs`, `absent.rs`.

---

## Architecture & Flows

### Graceful Shutdown Sequence (`ZwInitiatePowerAction` -> Power Off)

```mermaid
flowchart LR
    REQ["Shutdown / Power-Off Request"] --> Q1["1. IoRegisterShutdownNotification Queue<br/>(newest first, top of stack)"]
    Q1 --> FS["2. Base File Systems (Disk/CD/Tape)<br/>IRP_MJ_SHUTDOWN -> stop new mounts"]
    FS --> CC["3. Cache Manager Drain<br/>cache::lazy::shutdown_flush()"]
    CC --> Q2["4. Last-Chance Shutdown Queue"]
    Q2 --> OFF["5. hal::firmware_call -> UEFI ResetSystem"]
```

---

## Key Design Decisions & Invariants

- **Serialized power IRPs (`PoRequestPowerIrp`):** Allocates an IRP via `irp::FreshIrp` one stack location deeper than the target stack (top location owned by `power`, initialized to `STATUS_NOT_SUPPORTED`) and tracks it with `PoolBox<Request>` disarmed only after `POWER` registration. Device power query/set IRPs serialize strictly one-at-a-time per device stack (the next dispatches from the thread completing the prior IRP via `FinishPowerRequest` under `seh::drop_on_unwind` so an SEH unwind in a driver's completion routine still advances `turns` and frees resources); wait-wake IRPs dispatch immediately and remain pended until cancelled. Stacks lacking a PnP `DeviceNode` are refused. Per-device power metadata hangs from `DEVOBJ_EXTENSION.Dope` (`PoolBox<Dope>`) and frees with the device.
- **Power settings (`PoRegisterPowerSettingCallback`):** Delivers NK's two boot-initialized values (AC power source, console display on) from a worker thread on registration; all other GUIDs (which depend on absent user-mode power schemes or idle drivers) remain registered silently, matching Windows when a setting has no value. Unregistration waits for any in-flight callback.
- **Runtime Power Framework (`PoFx`, `lib/power/fx.rs`, `kernel/power/fx.rs`):** Tracks component activations across all three `PO_FX_DEVICE` versions with `PoolBox<Fx>`, typed `FxPtr` handles, `ObRef<DEVICE_OBJECT>` ownership, and `Opaque<WORK_QUEUE_ITEM>` for async activation workers. Dropping the last activation invokes `ComponentIdleConditionCallback` at `DISPATCH_LEVEL` until `PoFxCompleteIdleCondition`; reactivating invokes `ComponentActiveConditionCallback` inline (or on a worker if `PO_FX_FLAG_ASYNC_ONLY` or waiting on an in-progress idle transition). Components stay in **F0/D0** — deeper F-state/D-state/directed-power callbacks are recorded and never invoked; completing an unrequested transition triggers Windows' bugcheck. Self-managed perf states (`PO_FX_FLAG_PERF_PEP_OPTIONAL`, used by `stornvme.sys`) succeed; PEP-dependent calls fail as on Windows without a PEP.
- **Power information (`ZwPowerInformation` / `NtPowerInformation`):** Reports non-AOAC `PlatformInformation`, refuses `QueryPotentialDripsConstraint`, accepts `FirmwareTableInformationRegistered` and `SystemPowerLoggingEntry` (`acpi.sys`), serves `SystemPowerCapabilities` (level 4), `SystemBatteryState` (level 5, AC online / no battery), `PowerSettingNotificationName` (level 58, WNF state name lookup), user-presence level 68 (`win32kbase.sys`), and sleep-study helper queries, plus user-mode power-manager (`umpo.rs`) ALPC/notification helpers. All buffers are probed/copied via `syscall::capture`; kernel-pointer levels (`41`, `INTERNAL_DRIPS_*`) reject `UserMode` with `STATUS_ACCESS_DENIED`; unhandled levels return `STATUS_NOT_IMPLEMENTED` to `UserMode` and bugcheck naming themselves in `KernelMode`.

---

## Departures from Windows & Limits

| Area | NK Behavior vs. Windows 10 |
| --- | --- |
| Sleep states & device D-states | S0 and D0 only; no S3/S4/Modern Standby, no idle power-down, no wake events. |
| Platform Extension Plugin (PEP) | Absent; PEP-dependent perf states, power controls, and crash-dump registration report unsupported/not implemented. |
| PoFx provider dependencies | Component-to-component provider dependencies stop the system by name. |
| Power IRP watchdog | Not run (`PoQueryWatchdogTime` reports none). |

---

## Pointers

- Pure logic: `lib/power/` (`fx.rs`, `request.rs`, `setting.rs`, `state.rs`, `action.rs`, `logging.rs`)
- Kernel implementation: `kernel/power/`, `kernel/io/shutdown.rs`
