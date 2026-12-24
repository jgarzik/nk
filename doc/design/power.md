# Power management (`power`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose and boundary

NK runs an always-on (`S0`/`D0`) policy: the machine never sleeps, hibernates,
or powers devices down for idle. `power` implements the NT power contracts
drivers expect in `S0`/`D0` — serialized `PoRequestPowerIrp` dispatch,
power-setting callbacks, runtime Power Framework (`PoFx`) active/idle
transitions, `ZwPowerInformation` levels, and graceful shutdown sequencing.
Pure PoFx/request/setting/action state machines live in `lib/power/`; kernel
glue lives in `kernel/power/` and `kernel/io/shutdown.rs`.

## Architecture and flows

### Graceful shutdown sequence

```text
Shutdown / power-off request (ZwInitiatePowerAction)
  --> 1. IoRegisterShutdownNotification queue (newest first, top of stack)
  --> 2. Base filesystems (Disk/CD/Tape): IRP_MJ_SHUTDOWN, stop new mounts
  --> 3. Cache manager drain (cache::lazy::shutdown_flush)
  --> 4. Last-chance shutdown queue
  --> 5. hal::firmware_call -> UEFI ResetSystem
```

## Design decisions and invariants

- **Serialized power IRPs (`PoRequestPowerIrp`):** Allocates an IRP one stack
  location deeper than the target stack (top location owned by `power`,
  initialized to `STATUS_NOT_SUPPORTED`). Device query/set power IRPs
  serialize strictly one-at-a-time per device stack (advancing the queue from
  the completion thread under `seh::drop_on_unwind` so driver exceptions never
  wedge the queue); wait-wake IRPs dispatch immediately and stay pended until
  cancelled. Stacks without a PnP `DeviceNode` are refused; per-device power
  state hangs from `DEVOBJ_EXTENSION.Dope`.
- **Power settings (`PoRegisterPowerSettingCallback`):** Delivers NK's two
  boot-initialized values (AC power source, console display on) from a worker
  on registration; other GUIDs remain registered silently. Unregistration
  waits for any in-flight callback.
- **Runtime Power Framework (`PoFx`):** Tracks component activations across
  all three `PO_FX_DEVICE` versions. Dropping the last activation invokes
  `ComponentIdleConditionCallback` at `DISPATCH_LEVEL` until
  `PoFxCompleteIdleCondition`; reactivating invokes
  `ComponentActiveConditionCallback` inline (or on a worker if
  `PO_FX_FLAG_ASYNC_ONLY` or an idle transition is in flight). Components stay
  in `F0`/`D0` — deeper F/D-state callbacks never fire, and completing an
  unrequested transition bugchecks. Self-managed perf states
  (`PO_FX_FLAG_PERF_PEP_OPTIONAL`, used by `stornvme.sys`) succeed;
  PEP-dependent calls fail as on Windows without a PEP.
- **Power information (`NtPowerInformation`):** Serves the levels required by
  `acpi.sys`, `win32kbase.sys`, `sleepstudyhelper.sys`, and WinPE (platform
  info, AC power/battery state, WNF setting names, user presence, UMPO
  helpers). Kernel-pointer levels reject `UserMode` with
  `STATUS_ACCESS_DENIED`; unhandled levels return `STATUS_NOT_IMPLEMENTED` to
  `UserMode` and bugcheck by name in `KernelMode`.
- **Execution state (`NtSetThreadExecutionState`):** `power` counts the
  threads that hold a continuous system or display request; a thread's own
  ends with it. `SystemExecutionState` answers with what is held. It holds
  nothing awake: the machine never idles off.

## Departures from Windows

| Area | NK behavior vs. Windows 10 |
| --- | --- |
| Sleep and device D-states | `S0` and `D0` only; no S3/S4/Modern Standby, idle power-down, or wake events. |
| Platform Extension Plugin (PEP) | Absent; PEP-dependent perf states, power controls, and crash-dump registration report unsupported. |
| PoFx provider dependencies | Component-to-component provider dependencies stop the system by name. |
| Power IRP watchdog | Not run (`PoQueryWatchdogTime` reports none). |
