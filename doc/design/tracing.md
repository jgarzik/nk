# Tracing & WMI (`tracing`, `io::wmi`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose & Boundary

Implements kernel-mode ETW provider registration/teardown (`kernel/tracing/mod.rs`), user-mode ETW trace sessions and real-time event delivery (`NtTraceControl`, `NtTraceEvent`, `\ObjectTypes\EtwRegistration`, `\ObjectTypes\EtwConsumer` in `kernel/tracing/trace.rs`), and kernel-mode WMI provider registration and live data-block query dispatch (`kernel/io/wmi.rs`, e.g., `win32kbase.sys` querying `kbdclass.sys`).

- **Pure logic (`lib/tracing/`):** lockless generation-tagged handle table (`provider.rs`), provider trait validation (`traits.rs`), WMI registration record parsing and provider table (`wmi.rs`), session handle queries (`logger.rs`), and activity-ID generation (`activity.rs`).
- **Kernel glue:** `kernel/tracing/`, `kernel/io/wmi.rs`.

---

## Architecture & Flows

### Kernel WMI Registration & Live Query Flow (`kernel/io/wmi.rs`)

```mermaid
sequenceDiagram
    participant DRV as Provider Driver (e.g., kbdclass.sys)
    participant WMI as NK WMI (kernel/io/wmi.rs)
    participant CON as Kernel Consumer (e.g., win32kbase.sys)

    DRV->>WMI: IoWMIRegistrationControl(dev, WMIREG_ACTION_REGISTER)
    WMI->>DRV: Worker sends IRP_MJ_SYSTEM_CONTROL / IRP_MN_REGINFO_EX (0x2000 B buf)
    DRV-->>WMI: Returns WMIREGINFO listing data-block GUIDs (e.g., MSKeyboard_ExtendedID)
    CON->>WMI: IoWMIOpenBlock(GUID) -> returns WMI_GUID_TYPE object
    CON->>WMI: IoWMIQuerySingleInstance / IoWMIQueryAllData
    WMI->>DRV: Dispatch IRP_MN_QUERY_SINGLE_INSTANCE / IRP_MN_QUERY_ALL_DATA
    DRV-->>CON: Returns live WNODE data
```

---

## Key Design Decisions & Invariants

- **Lockless generation-tagged ETW handles (`kernel/tracing/`):** `EtwRegister` and `EtwRegisterClassicProvider` allocate from a fixed atomic CAS slot table carrying a monotonic generation number so writes (`EtwWriteTransfer`) work safely at any IRQL and stale handles can never alias a reused slot. A stale handle returns `STATUS_INVALID_HANDLE` on write/set and bugchecks `EVENT_TRACING_FATAL_ERROR` (`0x11D`) on `EtwUnregister` (matching Windows).
- **Kernel-mode ETW stub contract vs. user-mode trace sessions:** User-mode ETW sessions (`NtTraceControl`, `NtTraceEvent`, `\ObjectTypes\EtwRegistration`, `\ObjectTypes\EtwConsumer` in `kernel/tracing/trace.rs`) enable user providers and deliver real-time events to consumers (e.g., `EventLog`), decoding and encoding `EVENT_TRACE_PROPERTIES` / `WNODE_HEADER` / registration / real-time packets through compile-time-verified `Pod` wire structs in `lib/ntabi/etw.rs`. Both `\ObjectTypes\EtwRegistration` and `\ObjectTypes\EtwConsumer` rely on `Drop` via `object::Kind::register` so teardown removes registrations, drains in-flight deliveries outside `TRACE_STATE`, and signals `DisconnectEvent` automatically. Kernel-mode `EtwRegister`/`EtwWriteTransfer` (`kernel/tracing/mod.rs`) are not yet wired into user trace sessions, so kernel-mode `EtwEventEnabled` is false, `EtwWriteTransfer` drops events with `STATUS_SUCCESS`, `EtwSetInformation` validates traits in Windows' order without storing payloads, `WmiTraceMessage` returns `STATUS_INVALID_HANDLE` before reading arguments, and `WmiQueryTraceInformation` answers stateless handle-unpacking classes while failing session-lookup classes as Windows does before boot autologgers start.
- **WMI provider lifecycle & kernel queries (`kernel/io/wmi.rs`):**
  - `IoWMIRegistrationControl` assigns a monotonic provider ID and sends `IRP_MN_REGINFO_EX` (falling back to `IRP_MN_REGINFO`) on a worker thread, retrying once if the driver requests a larger buffer (guarding against non-increasing retry loops where Windows loops forever).
  - `IoWMIOpenBlock` returns `STATUS_WMI_GUID_NOT_FOUND` for unregistered GUIDs and a live `WMI_GUID_TYPE` object for registered data blocks, enabling `IoWMIHandleToInstanceName`, `IoWMIQuerySingleInstance`, and `IoWMIQueryAllData`.
  - Deregistering drains queued requests and waits for any in-flight `IRP_MJ_SYSTEM_CONTROL` before releasing the device reference. `IoWMIWriteEvent` frees the event block since no user-mode WMI consumer exists.

---

## Departures from Windows & Limits

| Area | NK Behavior vs. Windows 10 |
| --- | --- |
| ETW sessions & autologgers | User-mode sessions (`Start`/`Stop`/`Query`/`Update`/`Flush`), provider registration (`ETW_REG_TYPE`), enable notifications, and real-time consumer delivery (`ETW_CONSUMER_TYPE`, `NtTraceControl`/`NtTraceEvent`) run for `EventLog` and WinPE networking services; `Control\WMI\Autologger` boot autologgers and kernel-mode `EtwWriteTransfer` routing into user sessions are not wired yet. Unimplemented `NtTraceControl` opcodes return `STATUS_SUCCESS` with `ReturnLength = 0` for compatibility with WinPE callers; `NtTraceEvent` matches enabled `(provider_guid, logger_id)` pairs without per-event level/keyword re-filtering. |
| WMI events & methods | Opening a block for notifications (`WMIGUID_NOTIFICATION`) stops by name (`Partial`); `IoWMIExecuteMethod` traps; legacy `WMIREG_FLAG_CALLBACK` returns `STATUS_UNSUCCESSFUL`. |
| `EtwActivityIdControl` thread IDs | Generates boot-scoped activity IDs (`lib/tracing/activity.rs`); system-thread get/set returns `STATUS_NOT_SUPPORTED` (no TEB). |

---

## Pointers

- Pure logic: `lib/tracing/` (`provider.rs`, `traits.rs`, `wmi.rs`, `logger.rs`, `activity.rs`)
- Kernel implementation: `kernel/tracing/`, `kernel/io/wmi.rs`
