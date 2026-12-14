# Window System, Sessions & Interactive Console (`win32k`, `condrv`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose & Boundary

Documents the kernel infrastructure that lets unmodified Windows 10 22H2 display, window-system, and console binaries (`watchdog.sys`, `dxgkrnl.sys`, `BasicDisplay.sys`, `BasicRender.sys`, `win32k*.sys`, `cdd.dll`, `condrv.sys`, `csrss.exe`, `winlogon.exe`, `fontdrvhost.exe`, `conhost.exe`, `cmd.exe`) boot and run interactively over UEFI GOP and USB HID.

- **Kernel implementation:** `kernel/memory/session.rs`, `kernel/process/{session,win32}.rs`, `kernel/syscall/shadow.rs`, `kernel/arch/{x86_64,aarch64}/user.rs`, `kernel/loader/mod.rs` (session images), `kernel/rtl/heap.rs` (session heaps), `kernel/io/file/` (`try_fast_device_control`, `\Device\ConDrv\Server` sub-paths).

---

## Architecture & Flows

### Session 0 -> Session 1 Boot & Interactive Console Input/Output Pipeline

```mermaid
flowchart TB
    SMSS["smss.exe (Session 0)"] -->|"Create Session 1 + load win32k*.sys"| CSR1["csrss.exe (Session 1)<br/>winsrv.dll · winsrvext.dll · sxssrv.dll"]
    SMSS --> WL["winlogon.exe -> fontdrvhost.exe -> WinSta0\\Default"]
    WL --> CMD["cmd.exe (CREATE_NEW_CONSOLE)"]
    CMD <-->|"FastIoDeviceControl + Waitable FILE_OBJECT<br/>\Device\ConDrv\Server"| CONDRV["condrv.sys"]
    CONDRV <-->|"Spawns & resumes (PsResumeProcess)"| CONHOST["conhost.exe (user32/gdi32/win32u)"]
    CONHOST -->|"Shadow SSDT (0x1000..=0x1523)<br/>& KeUserModeCallback"| W32K["win32k.sys / win32kbase.sys / win32kfull.sys"]
    W32K -->|"cdd.dll + dxgkrnl.sys + BasicDisplay.sys"| GOP["UEFI GOP Linear Framebuffer<br/>(PAT1 Write-Combined MMIO)"]
    USB["USB HID Keyboard (qemu-xhci + usb-kbd)"] -->|"kbdhid -> kbdclass -> kernel APC rimInputApc"| W32K
```

### Per-Session Virtual Address Space (`x86-64`, `PML4[498]`)

```mermaid
flowchart LR
    P4["PML4[498]<br/>0xFFFF_F900_0000_0000 .. 0xFFFF_F980_0000_0000"] --> V1["0xFFFF_F900_0000_0000 .. 0xFFFF_F940_0000_0000<br/>Session-mapped section views (MmMapViewInSessionSpace)<br/>& Win32k session RTL heaps (session_id, base)"]
    P4 --> V2["0xFFFF_F940_0000_0000 .. 0xFFFF_F980_0000_0000<br/>Per-session driver images<br/>(win32k.sys, win32kbase.sys, win32kfull.sys, cdd.dll)"]
```

Processes in the same `process::session::Session` share one dedicated `PML4[498]` PDPT across their `CR3` roots while staying isolated from every other session. `MmAttachSession`/`MmDetachSession` switch `PML4[498]` temporarily when a kernel thread operates across sessions.

---

## Key Design Decisions & Invariants

- **Session-space driver images (`loader::SESSION_IMAGES`, `memory::session::SESSION_IMAGE_VA`):** `win32k*.sys` and `cdd.dll` are loaded via `NtSetSystemInformation(SystemExtendServiceTableInformation / SystemLoadGdiDriverInSystemSpace)` into session-scoped VA mappings so each session gets isolated writable data sections while sharing read-only code templates.
- **Shadow SSDT & GUI-thread promotion (`kernel/syscall/shadow.rs`, `kernel/process/win32.rs`):** `win32k.sys` registers per-session 1,316-entry shadow service tables (`0x1000..=0x1523`) and filter companions via `KeAddSystemServiceTable{,Ex}` (`Arc<ShadowTable>` keyed by session ID behind passive `PushLock`s). Active shadow-call pins live in `ACTIVE_SHADOW_CALLS` and are drained in `kcore::thread::exit()`, so a Win32k handler terminating its own thread never deadlocks `KeRemoveSystemServiceTable`. On a thread's first shadow syscall (`nr >= 0x1000`), `ensure_gui_thread` runs the calling session's Win32k process/thread callouts registered via `PsEstablishWin32Callouts{,Ex}`, populating `EPROCESS.Win32Process` and `ETHREAD.Win32Thread`.
- **Nested user-mode callbacks (`kernel/arch/{x86_64,aarch64}/user.rs`):** `KeUserModeCallback` saves the current kernel trap/callout frame (`KTRAP_FRAME`/`KCALLOUT_FRAME`), copies the argument payload onto the Ring 3 stack, and returns to `ntdll!KiUserCallbackDispatcher`. When user mode invokes `NtCallbackReturn`, NK unwinds cleanly back to the exact kernel caller (supporting arbitrary nesting, as `user32` window creation and painting require).
- **Display handoff (`BootInfo::framebuffer` -> `dxgkrnl.sys`):** `nkload` passes UEFI GOP framebuffer geometry, pixel format, and physical base in `BootInfo`; NK exposes it via `SystemBootGraphicsInformation` and `Bgk*`/`Inbv*` routines mapped Write-Combined (`MmWriteCombined`, [devices.md](devices.md)) so unmodified `watchdog.sys`, `dxgkrnl.sys`, `BasicDisplay.sys`, and `BasicRender.sys` bind directly. Once `dxgkrnl.sys` claims display ownership via `InbvNotifyDisplayOwnershipChange(1)`, NK's early GOP framebuffer text console (`debug::fbcon`) automatically pauses normal output until a fatal bugcheck reclaims it ([system.md](system.md)).
- **Console & Raw Input Thread (`condrv.sys`, `kbdclass.sys`):**
  - Relative opens against `\Device\ConDrv\Server` accept leading-backslash sub-paths (`\Reference`, `\Connect`, `\Input`, `\Output`).
  - `io::file::try_fast_device_control` dispatches `FAST_IO_DEVICE_CONTROL` with user probing and IOCP posting while preserving `FILE_OBJECT.Event` for multi-thread async sharing, and `FILE_OBJECT` handles are directly waitable.
  - USB HID keyboard input (`i8042=off`) reaches `win32kbase.sys`'s Raw Input Thread via `kbdclass.sys` completing reads through kernel-mode I/O completion APCs (`rimInputApc`), paired with `ZwPowerInformation(68)` user-presence acks.

---

## Departures from Windows & Limits

| Area | NK Behavior vs. Windows 10 |
| --- | --- |
| DWM composition | `dwm.exe` starts and stays up on `x86_64-win10-ntfs` over `dxgkrnl.sys` + `BasicDisplay.sys` + `BasicRender.sys` + `monitor.sys`; WinPE rescue-disk console boot renders directly without DWM. |
| arm64 session space | `arch::session_space_supported()` returns `false`; session-view mapping fails closed with `STATUS_NOT_SUPPORTED`. |
| Hardware GPU drivers | Basic Display / Basic Render only; vendor WDDM GPU miniports are out of scope. |

---

## Pointers

- Session memory & heaps: `kernel/memory/session.rs`, `kernel/rtl/heap.rs`, `kernel/loader/mod.rs`
- Win32 callouts, callbacks & shadow SSDT: `kernel/process/{session,win32}.rs`, `kernel/syscall/shadow.rs`, `kernel/arch/{x86_64,aarch64}/user.rs`
