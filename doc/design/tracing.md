# Tracing and WMI (`tracing`, `io::wmi`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose and boundary

Implements kernel-mode ETW provider registration, user-mode ETW trace
sessions and real-time event delivery (`NtTraceControl`, `NtTraceEvent`,
`EtwRegistration`, `EtwConsumer`), and kernel-mode WMI provider registration
and live data-block query dispatch (`win32kbase.sys` querying `kbdclass.sys`).
Pure handle tables, trait validation, WMI record parsing, and activity-ID
logic live in `lib/tracing/`; kernel glue lives in `kernel/tracing/` and
`kernel/io/wmi.rs`.

## Architecture and flows

### Kernel WMI registration and live query

```text
Provider driver (e.g. kbdclass.sys)
  --> IoWMIRegistrationControl(dev, WMIREG_ACTION_REGISTER)
  <-- Worker sends IRP_MJ_SYSTEM_CONTROL / IRP_MN_REGINFO_EX (0x2000 B buf)
  --> Returns WMIREGINFO listing data-block GUIDs (e.g. MSKeyboard_ExtendedID)

Kernel consumer (e.g. win32kbase.sys)
  --> IoWMIOpenBlock(GUID) -> WMI_GUID_TYPE object
  --> IoWMIQuerySingleInstance / IoWMIQueryAllData
        -> NK dispatches IRP_MN_QUERY_* to provider -> returns live WNODE data
```

## Design decisions and invariants

- **Lockless generation-tagged ETW handles:** `EtwRegister` and
  `EtwRegisterClassicProvider` allocate from an atomic CAS slot table with
  monotonic generations so writes work at any IRQL and stale handles never
  alias reused slots (stale handles return `STATUS_INVALID_HANDLE` on write
  and bugcheck `0x11D` on `EtwUnregister`, matching Windows).
- **User-mode ETW sessions vs. kernel-mode ETW:** User-mode sessions
  (`NtTraceControl`, `NtTraceEvent`) enable providers and deliver real-time
  events to consumers (`EventLog`, WinPE services) using compile-time-verified
  `Pod` wire structs in `lib/ntabi/etw.rs`. `EtwRegistration` and
  `EtwConsumer` clean up registrations, drain in-flight deliveries outside
  `TRACE_STATE`, and signal `DisconnectEvent` on drop. Kernel-mode
  `EtwWriteTransfer` is not yet routed into user sessions (`EtwEventEnabled`
  is false, writes succeed without emitting, `EtwSetInformation` validates
  traits in Windows' order).
- **WMI provider lifecycle and queries:** `IoWMIRegistrationControl` assigns
  a monotonic provider ID and queries `IRP_MN_REGINFO_EX` (falling back to
  `IRP_MN_REGINFO`) on a worker thread, retrying once if a larger buffer is
  needed. `IoWMIOpenBlock` returns `STATUS_WMI_GUID_NOT_FOUND` for unknown
  GUIDs and a live `WMI_GUID_TYPE` object for registered blocks. Deregistering
  drains queued requests and waits for in-flight `IRP_MJ_SYSTEM_CONTROL`
  before releasing the device reference.
- **User-mode WMI device (`\Device\WMIDataDevice`):** Created under built-in
  `\Driver\WMIxWDM` with `\GLOBAL??\WMIDataDevice` and Windows 10's device
  security descriptor. Handles `IOCTL_WMI_OPEN_GUID` (`0x224108`),
  `IOCTL_WMI_OPEN_GUID_FOR_QUERYSET` (`0x22413C`, requiring a registered
  provider), `IOCTL_WMI_OPEN_GUID_FOR_EVENTS` (`0x224140`),
  `IOCTL_WMI_QUERY_ALL_DATA` (`0x224000`, querying every registered provider
  for the GUID, synthesizing `<DeviceInstanceId>_N` PDO instance names when
  left to WMI, chaining replies via 8-byte-aligned `WNODE_HEADER.Linkage`, or
  returning 56-byte `WNODE_TOO_SMALL`), and
  `IOCTL_WMI_RECEIVE_NOTIFICATIONS` (`0x228144`, cancel-safe async IRP queue
  fed by `IoWMIWriteEvent` — including `PASSIVE_LEVEL` resolution of
  `WNODE_FLAG_EVENT_REFERENCE` via `IRP_MN_QUERY_SINGLE_INSTANCE` — cancelled
  on `NtCancelIoFileEx`/`IRP_MJ_CLEANUP`, and completed with
  `STATUS_INVALID_HANDLE` when a watched `WmiGuid` handle closes), enforcing
  `SeAccessCheck` against per-GUID `WMI\Security` overrides or Windows 10's
  default `WmiGuid` descriptor. Event blocks register in `WMI_NOTIF` only when
  `WMIGUID_NOTIFICATION` is granted (capped at 512 open blocks), sending
  `IRP_MN_ENABLE_EVENTS` on first consumer / late provider registration and
  `IRP_MN_DISABLE_EVENTS` when the last consumer closes. `WmiGuid` objects
  embed an unsignaled notification event at offset 0 so
  `NtWaitForSingleObject` and `NtAssociateWaitCompletionPacket` match Windows
  10 19045.2006's idle state (event-arrival signaling is unmeasured; see
  `doc/BUGS.md`).

## Departures from Windows

| Area | NK behavior vs. Windows 10 |
| --- | --- |
| ETW autologgers & kernel routing | User-mode sessions and real-time delivery run; boot autologgers and kernel `EtwWriteTransfer` routing into user sessions are not wired yet. Unimplemented `NtTraceControl` opcodes return `STATUS_SUCCESS` with length 0 for WinPE compatibility; `NtTraceEvent` matches `(provider_guid, logger_id)` without level/keyword re-filtering. |
| WMI notifications & methods | `WMIREG_FLAG_CALLBACK` returns `STATUS_UNSUCCESSFUL`. |
| `EtwActivityIdControl` | Generates boot-scoped IDs; system-thread get/set returns `STATUS_NOT_SUPPORTED` (no TEB). |
