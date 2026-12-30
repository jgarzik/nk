# Window system, sessions, and console (`win32k`, `condrv`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose and boundary

Covers the kernel infrastructure that runs unmodified Windows 10 display,
window-system, and console stacks (`dxgkrnl`, `BasicDisplay`, `BasicRender`,
`win32k*.sys`, `cdd.dll`, `condrv.sys`, `csrss`, `winlogon`, `conhost`,
`cmd.exe`) over UEFI GOP and USB HID. Implementation spans
`kernel/memory/session.rs`, `kernel/process/{session,win32}.rs`,
`kernel/syscall/shadow.rs`, `kernel/arch/*/user.rs`, `kernel/loader/`,
`kernel/rtl/heap.rs`, and `kernel/io/file/`.

## Architecture and flows

### Session boot and interactive console pipeline

```text
smss.exe (Session 0) --[create Session 1 + win32k*.sys]--> csrss.exe (Session 1)
  +--> winlogon -> fontdrvhost -> WinSta0\Default -> cmd.exe
         cmd.exe <--[FastIoDeviceControl, \Device\ConDrv\Server]--> condrv.sys
         condrv.sys <--[spawns & resumes]--> conhost.exe (user32/gdi32/win32u)
         conhost.exe --[Shadow SSDT & KeUserModeCallback]--> win32k*.sys
         win32k*.sys --[cdd + dxgkrnl + BasicDisplay]--> UEFI GOP (WC MMIO)
         USB HID kbd --[kbdhid -> kbdclass -> rimInputApc]--> win32kbase.sys
```

### Per-session address space (`x86-64`, `PML4[498]`)

```text
PML4[498]: 0xFFFF_F900_0000_0000 .. 0xFFFF_F980_0000_0000
  |-- ..0xF940_0000_0000 : session views & Win32k session heaps
  +-- ..0xF980_0000_0000 : session driver images (win32k*.sys, cdd.dll)
```

Processes in the same `Session` share one `PML4[498]` PDPT across their `CR3`
roots while staying isolated from other sessions. `MmAttachSession` /
`MmDetachSession` temporarily switch `PML4[498]` for cross-session kernel
threads.

## Design decisions and invariants

- **Session-space driver images:** `win32k*.sys` and `cdd.dll` load via
  `NtSetSystemInformation` into session-scoped VA mappings so each session
  gets isolated writable data sections while sharing read-only code templates.
- **Shadow SSDT and GUI-thread promotion:** `win32k.sys` registers per-session
  shadow and filter service tables (`0x1000..=0x1523`) as `Arc<ShadowTable>`
  behind passive push locks. Active shadow-call pins drain on `thread::exit()`
  so a Win32k handler terminating its own thread never deadlocks table
  removal. On a thread's first shadow syscall, `ensure_gui_thread` runs the
  session's Win32k process/thread callouts (`EPROCESS.Win32Process`,
  `ETHREAD.Win32Thread`). `win32::on_process_exit` atomically transitions
  `win32_callout_state` to `WIN32_STATE_EXITED` so `CALLOUT_PROCESS(0)` runs
  at most once per process and never re-enters from `process::deleted` with
  `PointerCount == 0`.
- **Win32 OB deferred-delete session routing:** The six Win32k OB object types
  (`WindowStation`, `Desktop`, `Composition`, `RawInputManager`,
  `CoreMessaging`, `Activation`) carry a 16-byte `own_front` prefix recording
  their creating session id on `ObCreateObject` so deferred deletion
  (`ObDereferenceObjectDeferDelete` or `PASSIVE_LEVEL` worker) re-attaches to
  a live member of that session before invoking `win32k`'s delete callout.
- **Nested user-mode callbacks:** `KeUserModeCallback` saves the current
  kernel trap/callout frame, copies arguments onto the user stack, and enters
  `ntdll!KiUserCallbackDispatcher`; `NtCallbackReturn` unwinds cleanly back
  to the exact kernel caller across arbitrary nesting on both x86-64 and
  arm64.
- **Display handoff (`BootInfo::framebuffer` -> `dxgkrnl.sys`):** `nkload`
  passes GOP geometry and physical base in `BootInfo`; NK exposes it via
  `SystemBootGraphicsInformation` and `Bgk*`/`Inbv*` mapped Write-Combined
  ([devices.md](devices.md)). Once `dxgkrnl.sys` claims display ownership via
  `InbvNotifyDisplayOwnershipChange(1)`, NK's early GOP framebuffer console
  pauses normal output until a fatal bugcheck reclaims it
  ([system.md](system.md)).
- **Console and raw input:** Relative opens against `\Device\ConDrv\Server`
  accept leading-backslash sub-paths; `FAST_IO_DEVICE_CONTROL` supports user
  probing, IOCP posting, and shared waitable `FILE_OBJECT`s; USB HID input
  reaches `win32kbase.sys`'s Raw Input Thread via `kbdclass.sys` kernel I/O
  completion APCs (`rimInputApc`) paired with `ZwPowerInformation(68)`
  user-presence acks.

## Departures from Windows

| Area | NK behavior vs. Windows 10 |
| --- | --- |
| DWM composition | `dwm.exe` runs on `x86_64-win10-ntfs` over Basic Display/Render; WinPE rescue-disk console boot renders without DWM. |
| arm64 session space | `session_space_supported()` is false; session-view mapping fails closed with `STATUS_NOT_SUPPORTED`. |
| Hardware GPU drivers | Basic Display / Basic Render only; vendor WDDM GPU miniports are out of scope. |
