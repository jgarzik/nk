# Window system, sessions, and interactive console

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Per-session address space

On x86-64, each non-System session (`ps::session::Session`) owns a dedicated
high-half page-directory-pointer table installed in PML4 slot `498`
(`0xFFFF_F900_0000_0000..0xFFFF_F980_0000_0000`, `mm::session`). Processes
belonging to the same session share PML4[498] across their `CR3` roots while
remaining isolated from other sessions. `MmMapViewInSessionSpace`,
`MmUnmapViewInSessionSpace`, `MmSessionCreate`, `MmSessionDelete`, and
`MmAttachSession`/`MmDetachSession` manage session-mapped views and Win32k
session pool/heap regions (`kernel/rtl/heap.rs`, keyed by `(session_id, base)`).
On arm64, `arch::session_space_supported()` returns `false` and session-view
mapping fails closed with `STATUS_NOT_SUPPORTED`.

## Shadow SSDT, Win32 callouts, and user-mode callbacks

- **Shadow SSDT (`kernel/svc/shadow.rs`):** `win32k.sys` loads through
  `NtSetSystemInformation(SystemExtendServiceTableInformation)` and registers
  table 1 (`W32pServiceTable`, 1,316 entries `0x1000..=0x1523`) and table 2
  (`W32pServiceTableFilter`) via `KeAddSystemServiceTable`. `PRIMARY_TABLE`
  and `FILTER_TABLE` store `Arc<ShadowTable>` behind passive `PushLock`s so
  active syscalls pin their table snapshot through handler return.
- **Win32 callouts (`kernel/ps/win32.rs`):** `PsEstablishWin32Callouts` /
  `PsEstablishWin32CalloutsEx` register `win32kbase.sys`'s process, thread,
  window-station, desktop, and global-atom-table callouts (`CALLOUT_PROCESS`,
  `CALLOUT_THREAD`, `CALLOUT_GLOBAL_ATOM_TABLE`, etc.), storing per-process
  and per-thread Win32 pointers (`EPROCESS.Win32Process`,
  `ETHREAD.Win32Thread`, `W32PROCESS` / `W32THREAD` accessors).
- **User-mode callbacks (`kernel/ke/callback.rs`):** `KeUserModeCallback`
  switches from kernel mode back to Ring 3 `ntdll!KiUserCallbackDispatcher`
  with an argument payload copied onto the user stack and nested `KTRAP_FRAME`
  / `KCALLOUT_FRAME` preservation, unwinding back to the kernel caller when
  user mode invokes `NtCallbackReturn` (supporting nested callbacks).

## Display handoff and WDDM basic display

`nkload` captures the UEFI Graphics Output Protocol (GOP) framebuffer
geometry, pixel format, and physical address in `BootInfo` (`lib/bootinfo`).
NK exposes it via `NtQuerySystemInformation(SystemBootGraphicsInformation)`
and the `Bgk*`/`Inbv*` boot graphics routines, with PAT/MAIR write-combining
(`MmWriteCombined`) for framebuffer mappings. Unmodified `watchdog.sys`,
`dxgkrnl.sys`, `BasicDisplay.sys`, and `BasicRender.sys` bind on top of this
handoff (`x86_64-display`), providing the display adapter and surfaces that
`win32kfull.sys` and `cdd.dll` paint to.

## Interactive console (`condrv.sys`, `conhost.exe`, USB HID)

Unmodified `condrv.sys` (`FILE_DEVICE_CONSOLE = 0x50`, `Start = 1` in
`fixtures/registry-win32-console.txt`) mediates console I/O between
unredirected `cmd.exe` (`CREATE_NEW_CONSOLE`) and `conhost.exe` on
`WinSta0\Default`:

- Relative opens against `\Device\ConDrv\Server` accept leading-backslash
  sub-paths (`\Reference`, `\Connect`, `\Input`, `\Output`) in
  `io::file::parse_file`.
- `io::file::try_fast_device_control` dispatches `FAST_IO_DEVICE_CONTROL`
  (slot 9) with user-mode buffer probing for non-`METHOD_NEITHER` IOCTLs,
  `Wait = TRUE`, and IOCP posting while preserving `FILE_OBJECT.Event` state
  for multi-thread async sharing on `\Device\ConDrv\Server`.
- `FILE_OBJECT` handles are waitable via `&FILE_OBJECT.Event` in
  `NtWaitForSingleObject`, `NtWaitForMultipleObjects`, and
  `ObWaitForMultipleObjects`.
- `PsResumeProcess` resumes the suspended `conhost.exe` process created by
  `condrv.sys`.
- Keyboard input reaches `win32kbase.sys`'s Raw Input Thread exclusively
  over USB HID (`-machine q35,i8042=off`, `qemu-xhci` + `usb-kbd`,
  `kbdclass.sys`), with kernel-mode I/O completion APC delivery
  (`ke::apc::queue_kernel_apc_to_thread`) delivering `rimInputApc` on
  `\Device\KeyboardClass0` and `ZwPowerInformation(68)` acknowledging user
  presence.
- `x86_64-win32-console` verifies the live interactive console end-to-end
  using QMP `send-key` + `screendump`, deterministic 8x16 monochrome glyph
  decoding (`tools/screendump.py`, calibrated against live `conhost.exe`
  output), and offline FAT32 witness inspection (`tools/fatdisk.py`).
