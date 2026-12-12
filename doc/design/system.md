# System Information, WHEA & Diagnostics (`executive::sysinfo`, `hwerror`, `debug`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose & Boundary

Covers kernel-wide queries (`NtQuery/SetSystemInformation`, `NtQuerySystemInformationEx`), Windows Hardware Error Architecture (WHEA) source tracking, fatal bugchecks and bugcheck callbacks, `DbgPrint` filtering, and breakpoint/debugger stubs. UEFI firmware variables and HAL tables live in [hal.md](hal.md).

- **Pure logic (`lib/executive/`, `lib/hwerror/`, `lib/kcore/bugcheck.rs`, `lib/rtl/dbgfilter.rs`, `lib/bootinfo/{fbcon,font8x16}.rs`):** info-class length rules (`sysinfo.rs`, `sysinfo_ex.rs`), WHEA descriptor/packet validation (`lib/hwerror/`), bugcheck-callback checksum/state rules, component debug filter masks, and write-only 8×16 GOP framebuffer console rendering.
- **Kernel glue:** `kernel/executive/{sysinfo,sysinfo_ex,firmware,bootgfx}.rs`, `kernel/hwerror/`, `kernel/kcore/bugcheck.rs`, `kernel/debug/{mod,console,fbcon,debugger,variables}.rs`.

---

## Key Design Decisions & Invariants

- **System information queries & honest class policy (`kernel/executive/sysinfo.rs`, `sysinfo_ex.rs`, `firmware.rs`):**
  - `NtQuerySystemInformation` (Ring 3 and Ring 0, with `PreviousMode` capture) answers the classes reached by drivers and Windows 10 user mode (basic info, process/thread/handle snapshots, module lists, boot graphics, boot entropy, code integrity, hypervisor, isolated user mode, etc.).
  - **Policy (consistent with [syscalls.md](syscalls.md)):** classes `>= MAX_SYSTEM_INFO_CLASS` (`228`) return `STATUS_INVALID_INFO_CLASS` (matching Windows); unimplemented *defined* Windows classes `< 228` bugcheck naming the class so gaps never silently fail.
  - `NtQuerySystemInformationEx` answers multi-group processor relationships (`RelationNumaNode`, `RelationGroup`), `SystemNodeDistanceInformation` across all active NUMA nodes/groups, supported processor architectures, and interrupt steering (disabled), bugchecking on any other kernel class.
  - `NtSetSystemInformation` handles firmware table provider registration (`75`, `acpi.sys`), interrupt-entropy callback registration (`0x83`, `cng.sys`), GDI/session driver loading (`26`, `54`), crash-dump state (`34`), extended service table loading (`38`, `win32k.sys`), and the Win32 subsystem's error-reporting start callout (`177`, `SystemWin32WerStartCallout`), which NK runs only for a process in the caller's own session: calling into another session's `win32k` needs an attach to that session, which NK lacks, so that case answers `STATUS_NOT_IMPLEMENTED`.
  - Module lists (`SystemModuleInformation`, `RtlQueryModuleInformation`) report `ntoskrnl.exe` and `hal.dll` first (both naming NK's range) followed by loaded drivers, copied outside the image-table lock.
- **Hardware errors (`kernel/hwerror/`, `lib/hwerror/`):**
  - Tracks device-driver error sources (`WheaAddErrorSourceDeviceDriverV1`, `WheaAddErrorSource`, `WheaConfigureErrorSource`, `WheaRemoveErrorSource`) using NK's internal state table while keeping driver-visible descriptors in pool blocks. Failed `Initialize` frees the source without reusing its ID; removal waits for active calls, invokes `Uninitialize`, frees NK-allocated packets, and leaves the descriptor in the removed state as Windows does.
  - Non-fatal reports (`WheaReportHwErrorDeviceDriverEx`) validate limits and print a summary (no event log); fatal reports and `HalBugCheckSystem` stop with `0x124 WHEA_UNCORRECTABLE_ERROR` (or `0x80 NMI_HARDWARE_FAILURE` for non-hypervisor NMI records).
  - `pshed.dll` loads as an export library for `pci.sys`, though NK does not invoke `PshedInitialize` (which requires Windows' private loader block; QEMU test PCIe ports lack AER).
- **Diagnostic console sinks & early GOP framebuffer (`kernel/debug/{console,fbcon}.rs`, `lib/bootinfo/fbcon.rs`):**
  - `debug::CONSOLE` (`Rank::Console`) fans output out across attached `ConsoleSink` backends: dedicated slot 0 holds the zero-alloc boot UART (`arch::Uart`) attached before `memory::init`, while dynamic sinks attach into `1..MAX_SINKS` once `memory::map` is up (replaying a 4 KiB static early-boot buffer so pre-`memory::map` lines remain visible). High-volume machine-parsed ledger dumps (`NK-EXPORT`/`NK-SVC`) route to UART only (`debug::print_serial`) so they never flood the GOP framebuffer at `HIGH_LEVEL`.
  - When a validated 4-byte-aligned UEFI GOP linear framebuffer is present, `debug::init_framebuffer` maps only the visible `stride * height * 4` bytes Write-Combined (`PAGE_WRITECOMBINE`) and attaches `FbSink` with a RAM text-cell shadow grid (zero VRAM reads on scroll, skipping unchanged cells). It auto-enables normal boot output when no UART is present (bare-metal PCs without COM1), supports `fbcon=on|off`, and attaches in bugcheck-only mode when `bugcheck=halt` is set alongside a UART (zero normal VRAM traffic). `InbvNotifyDisplayOwnershipChange` synchronizes against `debug::CONSOLE` so no in-flight VRAM writes survive a driver claim and resuming after release cleanly clears stale driver pixels. On fatal stops (`debug::stop`), a tri-state atomic guard lets `on_bugcheck_forced` / `write_str_forced` reclaim the framebuffer through `&self` without aliasing mutable state or recursing on a secondary VRAM fault.
- **Bugchecks & callbacks (`kernel/debug/`, `kernel/kcore/bugcheck.rs`):**
  - First CPU entering `debug::bugcheck` halts all other CPUs (NMI on x86-64, highest SGI on arm64), publishes `KiBugCheckData`, notifies console sinks (`on_bugcheck_forced`), prints `BUGCHECK:` and the stopping thread's process and thread ids (`THREAD: pid= tid=`, zeros before the processor has a thread), invokes registered `KbCallbackReserved1` and `KbCallbackTriageDumpData` callbacks at `HIGH_LEVEL` (verifying pointer alignment, list link, state, and checksum), and powers off via UEFI `ResetSystem` (or halts when `bugcheck=halt` is set). Any secondary error inside a callback terminates the walk and powers off immediately.
- **Debug output & breakpoints (`kernel/debug/debugger.rs`, `kernel/arch/*/chkstk.rs`):**
  - `DbgPrint` / `DbgPrintEx` filter through Windows' per-component mask (`lib/rtl/dbgfilter.rs`, error level only at boot) and write to the diagnostic console.
  - `DbgBreakPoint` (`int3` / `brk #0xF000`) raises `STATUS_BREAKPOINT` (`0x80000003`) by default, or logs and continues when `debug=on` is on `\NK\cmdline.txt`. NK speaks no KD wire protocol (`KdDisableDebugger`/`KdEnableDebugger` return `STATUS_DEBUGGER_INACTIVE`).
  - `__chkstk` probes every page of large stack frames so overflows hit the unmapped guard gap cleanly.

---

## Departures from Windows & Limits

| Area | NK Behavior vs. Windows 10 |
| --- | --- |
| Crash dumps & kernel debugger | No dump files written (`KbCallbackSecondaryDumpData` / `DumpIo` / `AddPages` callbacks are never called) and no KD protocol (`DbgkWerCaptureLiveKernelDump` returns `STATUS_DEVICE_NOT_READY`). |
| WHEA firmware sources & `pshed.dll` | No firmware/platform WHEA sources (driver IDs start at 0) and `PshedInitialize` is not called. |
| `WheaReportHwError` generic packets | Fatal packets from a started source bugcheck `0x124` (`WHEA_UNCORRECTABLE_ERROR`); corrected, recoverable, and informational packets are logged and acknowledged (`STATUS_SUCCESS`) rather than invoking `CreateRecord`/`Recover`. |

---

## Pointers

- Pure logic: `lib/executive/{sysinfo,sysinfo_ex}.rs`, `lib/hwerror/`, `lib/kcore/bugcheck.rs`, `lib/rtl/dbgfilter.rs`
- Kernel implementation: `kernel/executive/{sysinfo,sysinfo_ex,firmware}.rs`, `kernel/hwerror/`, `kernel/kcore/bugcheck.rs`, `kernel/debug/`
