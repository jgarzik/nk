# System info, WHEA, and diagnostics (`sysinfo`, `hwerror`, `debug`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose and boundary

Covers kernel-wide system-information services (`NtQuery/SetSystemInformation`,
`NtQuerySystemInformationEx`), Windows Hardware Error Architecture (WHEA)
error sources, fatal bugchecks and callbacks, diagnostic console sinks,
`DbgPrint` filtering, and breakpoint stubs. UEFI variables and HAL tables
live in [hal.md](hal.md). Pure class-length rules, WHEA validation, bugcheck
checksums, debug filter masks, and framebuffer console rendering live in
`lib/executive/`, `lib/hwerror/`, `lib/kcore/`, `lib/rtl/`, and
`lib/bootinfo/`; kernel glue lives in `kernel/executive/`, `kernel/hwerror/`,
`kernel/kcore/bugcheck.rs`, and `kernel/debug/`.

## Design decisions and invariants

- **System information queries and honest class policy:**
  - `NtQuerySystemInformation` and `NtSetSystemInformation` serve both user
    mode and kernel mode with `PreviousMode` capture across the classes
    reached by inbox drivers and Windows 10 user mode (basic/process/thread/
    handle/module snapshots, boot graphics/entropy, code integrity,
    hypervisor, isolated user mode, firmware table providers, session/GDI
    driver loading, service-table extension, and WER callouts).
  - Classes `>= MAX_SYSTEM_INFO_CLASS` (`228`) return
    `STATUS_INVALID_INFO_CLASS` as Windows does; unimplemented defined Windows
    classes `< 228` bugcheck by name so gaps never silently fail
    ([syscalls.md](syscalls.md)).
  - `NtQuerySystemInformationEx` answers multi-group processor relationships,
    NUMA node distances, supported architectures, and interrupt steering.
  - Module lists report `ntoskrnl.exe` and `hal.dll` first (both naming NK)
    followed by loaded drivers, copied outside the module lock.
- **Hardware errors (WHEA):** Tracks driver error sources internally while
  keeping driver-visible descriptors in pool blocks. Failed `Initialize` frees
  the source without reusing its ID; removal waits for active calls, runs
  `Uninitialize`, frees NK packets, and leaves the descriptor marked removed.
  Non-fatal reports log a summary; fatal reports and `HalBugCheckSystem` stop
  with `0x124` (`WHEA_UNCORRECTABLE_ERROR`) or `0x80` (non-hypervisor NMI).
  `pshed.dll` loads as an export library for `pci.sys`.
- **Diagnostic console sinks and early GOP framebuffer:** `debug::CONSOLE`
  fans output across attached sinks: slot 0 holds the zero-alloc boot UART,
  and dynamic sinks attach once `memory::map` is up (replaying a 4 KiB
  early-boot buffer). High-volume ledger dumps route to UART only. When a
  validated GOP framebuffer is present, `FbSink` maps visible pixels
  Write-Combined with a RAM text-cell shadow grid (zero VRAM reads), auto-
  enabling when no UART exists (`fbcon=on|off`, bugcheck-only under
  `bugcheck=halt`). `InbvNotifyDisplayOwnershipChange` pauses `FbSink` when
  `dxgkrnl.sys` takes ownership; fatal stops reclaim it safely via a tri-state
  atomic guard.
- **Bugchecks and callbacks:** First CPU entering `debug::bugcheck` halts all
  peers (NMI on x86-64, highest SGI on arm64), publishes `KiBugCheckData`,
  prints `BUGCHECK:` and the stopping PID/TID, invokes validated
  `KbCallbackReserved1` and `KbCallbackTriageDumpData` callbacks at
  `HIGH_LEVEL`, and powers off via UEFI `ResetSystem` (or halts under
  `bugcheck=halt`).
- **Debug output and breakpoints:** `DbgPrint`/`DbgPrintEx` filter through
  Windows' component mask (error level at boot). `DbgBreakPoint` raises
  `STATUS_BREAKPOINT` by default or logs and continues under `debug=on`. NK
  speaks no KD wire protocol (`STATUS_DEBUGGER_INACTIVE`). `__chkstk` probes
  every page of large stack frames so overflows hit the guard page cleanly.

## Departures from Windows

| Area | NK behavior vs. Windows 10 |
| --- | --- |
| Cross-session WER callout | `NtSetSystemInformation(177)` (`SystemWin32WerStartCallout`) runs only for the caller's own session; targeting another session returns `STATUS_NOT_IMPLEMENTED`. |
| Crash dumps & kernel debugger | No dump files written and no KD wire protocol (`DbgkWerCaptureLiveKernelDump` returns `STATUS_DEVICE_NOT_READY`). |
| WHEA firmware sources & `pshed.dll` | No firmware/platform WHEA sources (driver IDs start at 0); `PshedInitialize` is not called. |
| `WheaReportHwError` generic packets | Fatal packets bugcheck `0x124`; corrected/recoverable/informational packets log and succeed without `CreateRecord`/`Recover`. |
