# NK

A Windows NT-compatible kernel written in Rust, for x86-64 and arm64.

## What it does

NK replaces the Windows 10 kernel and HAL, and nothing else. Its rule: an
unmodified Windows kernel-mode driver cannot tell NK from Windows. The
same `.sys` file that loads on Windows 10 (2004-22H2) loads on NK.

Under QEMU on x86-64 and arm64, NK boots from UEFI through its own
loader, runs every processor with preemptive threads, waits, timers,
DPCs and work items, and loads unmodified driver binaries: on x86-64
Microsoft's own, among them the named pipe and mailslot file systems
and the libraries drivers import from; on both architectures
Microsoft's WDM samples and NK's conformance drivers
([ledger/](ledger/README.md) lists them). It reads its registry from a
hive file Windows wrote and starts the boot drivers that hive names.
Drivers and the files they open are objects in an NT object namespace,
opened by handle, with tokens and access checks behind them; a driver
may import from another driver and send it requests. NK sends drivers
real IRPs, which they may pend, complete later or have cancelled, and
what they answer matches a recording made on real Windows 10, request
by request. Their `__try` blocks work: exceptions, kernel-raised or
from a processor fault, are dispatched and unwound as on Windows.

On x86-64, Microsoft's `acpi.sys` and `pci.sys` enumerate QEMU's q35
machine through NK's Plug and Play and power managers;
`storport.sys`, `storahci.sys`, `stornvme.sys` and `disk.sys` read and
write AHCI and PCIe NVMe disks with device interrupts and DMA;
`partmgr.sys`, `volmgr.sys` and `mountmgr.sys` find the volume on them
and name it `C:`; Microsoft's `fastfat.sys` mounts that FAT32 volume
through NK's cache manager, memory sections, paging I/O, `FsRtl` and
kernel APCs, reading and writing files verified afterwards by host
tools; `pcw.sys`, `cng.sys` and `ksecdd.sys` start as boot drivers with
boot entropy gathered by `nkload`; Microsoft's KMDF runtime
(`wdfldr.sys`, `wdf01000.sys`, `sleepstudyhelper.sys`) runs the WDK
`echo.x64.sys` sample on `ROOT\ECHO\0000`, `msisadrv.sys`, `serial.sys`
and `serenum.sys` drive COM2 bidirectionally while COM1 stays NK's log
port, and Microsoft's nine-driver USB 3.0 xHCI and HID keyboard stack
(`usbxhci.sys`, `ucx01000.sys`, `usbhub3.sys`, `usbd.sys`, `hidusb.sys`,
`hidclass.sys`, `hidparse.sys`, `kbdhid.sys`, `kbdclass.sys`) handles
live QMP hotplug, keystroke delivery, surprise removal with in-flight
I/O, and reattach.

On x86-64, NK runs unmodified Ring 3 native user-mode binaries on
unmodified Microsoft `ntdll.dll` (10.0.19041.1949) via `SYSCALL`/`SYSRETQ`,
per-process address spaces, VAD trees, copy-on-write and `SEC_IMAGE`
relocation, mapped-page writeback and working-set trimming, per-process
handle tables, user-mode APC and VEH/SEH exception dispatch, I/O completion
ports, and threadpool primitives: `nkt.exe` matches a live Windows 10
19045.2006 oracle transcript byte-for-byte, `user.lowmem` streams 72 MiB
RW+RO mapped views through a 96 MiB VM with automatic trimming and
mapped-page writeback, and unmodified Microsoft `autochk.exe`
(10.0.19041.1266) verifies a clean FAT32 volume and scans, repairs, and
logs (`BOOTEX.LOG`) a host-corrupted FAT32 volume verified clean by
`fsck.fat`.

On x86-64, NK runs Microsoft's unmodified Windows 10 22H2 core networking
stack — `fltmgr.sys`, `ndis.sys`, `netio.sys`, `fwpkclnt.sys`, `tcpip.sys`,
`tdi.sys`, `afd.sys`, and the inbox Intel PRO/1000 MT NDIS 6.0 miniport
`e1g6032e.sys` on QEMU's `e1000` NIC with ACPI `_PRT` PCI INTx routing —
proving raw NDIS 6.0 Ethernet TX/RX, loopback (`127.0.0.1`) WSK 1.0 TCP
echo, and external static IPv4 (`10.0.2.15/24`) DAD/ARP, ICMP Echo, and
TCP echo against offline host peers over QEMU `-netdev stream`.

On x86-64, NK boots unmodified Microsoft Windows 10 22H2 `smss.exe`
(10.0.19041.964) end-to-end (`x86_64-smss`): `smss.exe` creates
`\KnownDlls`, `\Windows`, `\RPC Control`, `\Sessions`, and `\SmApiPort`,
runs `BootExecute`, initializes the writable `SYSTEM` hive via
`NtInitializeRegistry` (flushing valid REGF v1.5 bins and Windows 10
`HvLE` `.LOG1`/`.LOG2` transaction logs with Marvin32 hashes to FAT32,
verified afterwards on the host), populates `\GLOBAL??` DOS devices and
the system environment block, spawns its Session 0 child `smss.exe` via
`NtCreateUserProcess` with inherited handles, launches
`SubSystems\Windows`, and accepts a live `\SmApiPort` ALPC connection.
ALPC (`ZwAlpc*`), sessions, job objects, and shared kernel-export
promotions also bring `msrpc.sys` to zero traps and zero missing exports.

On x86-64, NK boots the Win32 base subsystem end-to-end with unmodified
Microsoft Windows 10 22H2 binaries (`x86_64-win32-cmd`): `smss.exe`
launches `csrss.exe` (`csrsrv.dll` + `basesrv.dll`), which brings up the
`\Sessions\0\Windows\ApiPort` CSR ALPC server and `BaseNamedObjects`
namespace, then launches `wininit.exe` (`user/nkwin/`), which runs
detached unmodified `cmd.exe` (`10.0.19041.746`) backed by unmodified
`kernelbase.dll`, `kernel32.dll`, `msvcrt.dll`, `ucrtbase.dll`,
`cmdext.dll`, and the full Windows 10 22H2 API-Set Schema v6 contract
table — proving `cmd /c ver` (`Microsoft Windows [Version 10.0.19045.2006]`),
`echo`/`dir`/`type` file I/O verified afterwards on FAT32, `kernel32!CreateProcessW(DETACHED_PROCESS)`
through `basesrv`, and `exit 7`. Over the same boot chain and core
networking stack (`x86_64-net-winsock`), unmodified Microsoft
`ws2_32.dll`, `mswsock.dll`, and `wshtcpip.dll` run over `afd.sys`
(zero traps, zero missing exports), `tcpip.sys`, and `e1g6032e.sys`,
proving loopback IPv4 TCP/UDP echo (`127.0.0.1`) and external IPv4
TCP (`10.0.2.15:7778`) and UDP (`10.0.2.15:7779`) echo against an
offline host peer over QEMU `-netdev stream`.

On x86-64, NK boots the Windows 10 22H2 window system and interactive
console end-to-end with unmodified Microsoft binaries:

- `x86_64-display` boots unmodified `watchdog.sys`, `dxgkrnl.sys`,
  `BasicDisplay.sys`, and `BasicRender.sys` on UEFI GOP framebuffer
  handoff (`SystemBootGraphicsInformation` + `Bgk`/`Inbv`), creating
  `DXGKRNL` and Microsoft Basic Display adapters.
- `x86_64-win32-gui` and `x86_64-win32-console` load unmodified
  `condrv.sys`, `win32k.sys`, `win32kbase.sys`, and `win32kfull.sys`,
  registering the 1,316-entry shadow SSDT (`0x1000..=0x1523`) via
  `KeAddSystemServiceTable` and Win32k process/thread/desktop/atom
  callouts via `PsEstablishWin32Callouts`.
- `x86_64-win32-gui` brings up a full Session 1 GUI desktop under
  `smss.exe` -> `win32k*.sys` -> `csrss.exe` (`winsrv.dll`,
  `winsrvext.dll`, `sxssrv.dll`) -> `winlogon.exe` -> `fontdrvhost.exe`
  -> `nkgui.exe` on `WinSta0\Default`, exercising `user32.dll`,
  `gdi32.dll`, `win32u.dll`, WinSxS `comctl32.dll` v6, window creation,
  `KeUserModeCallback`/`NtCallbackReturn`, GDI painting, and message
  dispatch.
- `x86_64-win32-console` boots an interactive Session 1 Win32 console
  (`smss.exe` -> `win32k*.sys` -> `csrss.exe` -> `winlogon.exe` ->
  `fontdrvhost.exe` -> `nkcon.exe` -> unredirected `cmd.exe` with
  `CREATE_NEW_CONSOLE` -> live `condrv.sys` + `conhost.exe`) with PS/2
  disabled (`-machine q35,i8042=off`) and live USB HID keyboard input
  (`qemu-xhci` + `usb-kbd`). The host harness drives `cmd.exe` over QMP
  `send-key` with a per-run random nonce, verifies live `conhost.exe`
  framebuffer output via QMP `screendump` and calibrated 8x16 raster
  glyph matching (distinct from echoed commands), and verifies the
  resulting FAT32 witness files (`nk/p10.txt`, `nk/con_log.txt`,
  `exit 7`) offline.

On x86-64, NK runs Microsoft's unmodified NTFS, filesystem recognizer,
transaction logging, RAM-disk, and WIM minifilter stack alongside disk
paging files:

- Unmodified Microsoft `ntfs.sys` (10.0.19041.1949) mounts, reads,
  writes, recovers, and hosts paging files on real NTFS 3.1 GPT volumes
  (`x86_64-ntfs-read`, `x86_64-ntfs-write`, `x86_64-ntfs-recovery`,
  `x86_64-ntfs-pagefile`), verified offline with `ntfsfix -n`, `fls`, and
  `ntfscat` — exercising resident/non-resident `$DATA`, Alternate Data
  Streams, EAs, hard links, multi-view Cache Manager pins and LSN log
  flushing, full `FsRtl` oplocks, byte-range locking, directory change
  notifications, tunneling, ECPs, and LZNT1/XPRESS compression.
- Unmodified `fs_rec.sys` recognizes disk volumes and demand-loads the
  matching file system driver via `IRP_MN_LOAD_FILE_SYSTEM` +
  `ZwLoadDriver` (`x86_64-fs-rec`), while NK's built-in RAW file system
  enforces share access, information queries, and volume FSCTLs.
- Unmodified `clfs.sys` (10.0.19041.2006) boots alongside NK's Kernel
  Transaction Manager (`ZwCreateTransaction*`, 2PC commit/rollback,
  `x86_64-clfs-ktm`), and unmodified `ramdisk.sys` + `wimmount.sys` boot
  with `fltmgr.sys` (`x86_64-ramdisk-wim`), bringing up `\Device\Ramdisk`
  and the `\PFPort` filter communication port.
- Disk paging files (`ZwCreatePagingFile`) and working-set trimming swap
  private pages out to `C:\pagefile.sys` and demand-fault them back
  bit-for-bit on both FAT32 (`x86_64-mm-pagefile`) and NTFS
  (`x86_64-ntfs-pagefile`).

Absent: DWM desktop composition (`dwm.exe`), physical hardware
([doc/design/absent.md](doc/design/absent.md)).

## What it intends to do

Boot the rest of Windows on top of NK, unmodified: Microsoft's user mode
(native processes, session manager, Win32 base, window system and
console), up to a Windows rescue disk at a `cmd.exe` prompt. NK contains
and ships no Windows code. The phases are in [doc/ROADMAP.md](doc/ROADMAP.md).

## Quick start

On Ubuntu 24.04:

```sh
sudo apt-get install make qemu-system-x86 qemu-system-arm ovmf qemu-efi-aarch64 mtools dosfstools ntfs-3g sleuthkit fdisk python3
# Rust: install rustup from https://rustup.rs; the repository selects the toolchain.

make check        # build, boot x86-64 under QEMU, run the driver tests
make check-arm    # the same for arm64
make run          # boot with the serial console attached (Ctrl-A X to quit)
```

The first run downloads the test drivers and verifies their SHA-256. A
passing boot ends with `NK-TEST-COMPLETE pass=<n> fail=0 skip=<n>`.

## Documentation

- [DEVELOPMENT.md](DEVELOPMENT.md): setup, everyday commands, debugging a failed boot, releases
- [CONTRIBUTING.md](CONTRIBUTING.md): where code may come from, what a change must do
- [SECURITY.md](SECURITY.md): what NK does not protect against
- [doc/DESIGN.md](doc/DESIGN.md): scope, principles, source map, and an index of
  [doc/design/](doc/design/), how each part works
- [doc/BOOT.md](doc/BOOT.md): from firmware to the kernel's first instruction
- [doc/LOCKING.md](doc/LOCKING.md): IRQL, locks and their order, the SMP rules
- [doc/ABI.md](doc/ABI.md): compiler and layout facts
- [doc/TESTING.md](doc/TESTING.md): unit tests, boot tests, fixtures, the Windows oracle
- [doc/ROADMAP.md](doc/ROADMAP.md): the phases to a Windows rescue disk
- [doc/UNSAFE.md](doc/UNSAFE.md): rules for `unsafe`
- [ledger/](ledger/README.md): every import of every test driver, and what NK does about it

## License

MIT; see `LICENSE`.
