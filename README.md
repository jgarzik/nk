# NK

**A clean-room Windows NT kernel and HAL written in stable Rust, targeting x86-64 and arm64.**

NK replaces two binaries of Windows 10 — `ntoskrnl.exe` and `hal.dll` — plus a small UEFI loader (`nkload`), and nothing else. Everything above that line is unmodified Microsoft Windows 10 (2004–22H2, NT 10.0.19041–19045): inbox bus, storage, filesystem, USB, network, and graphics drivers, all the way up through `ntdll.dll`, `smss.exe`, `csrss.exe`, `win32k*.sys`, `conhost.exe`, and interactive `cmd.exe`.

> **Design rule:** an unmodified Windows 10 kernel-mode driver cannot tell NK from Windows.

---

## Why NK?

Reimplementing a modern OS driver ecosystem from scratch is a multi-decade trap. Windows already separates its kernel/HAL from almost every hardware and protocol stack behind three major driver frameworks — **Storport** (SATA, NVMe, SAS, VirtIO), **KMDF** (USB, HID, modern peripherals), and **NDIS** (Ethernet, Wi-Fi, virtual NICs) — plus modular filesystems (`fastfat.sys`, `ntfs.sys`) and the Win32 subsystem (`win32k*.sys`, `condrv.sys`, `dxgkrnl.sys`).

By implementing the exact NT kernel ABI — exports, calling conventions, documented *and* private structure layouts, IRQL/SMP semantics, and SEH unwinding — NK runs Microsoft's own unmodified drivers and user-mode binaries directly, with **zero Windows code committed or shipped** and **zero external Rust crates**.

## Architecture at a Glance

```mermaid
flowchart TB
    subgraph R3["Unmodified Windows 10 User Mode (Ring 3)"]
        APPS["cmd.exe · autochk.exe · conhost.exe · fontdrvhost.exe"]
        SUBSYS["smss.exe · csrss.exe (csrsrv/basesrv/winsrv/sxssrv) · winlogon.exe"]
        DLLS["ntdll.dll · kernelbase/kernel32 · user32/gdi32/win32u · ws2_32/mswsock"]
    end

    subgraph DRV["Unmodified Microsoft Kernel Drivers (Ring 0)"]
        WIN32K["win32k*.sys · dxgkrnl.sys · BasicDisplay · condrv.sys"]
        FS["ntfs.sys · fastfat.sys · fs_rec.sys · fltmgr.sys · clfs.sys · wimmount.sys · ramdisk.sys"]
        NET["ndis.sys · netio.sys · tcpip.sys · afd.sys · tdi.sys · fwpkclnt.sys · e1g6032e.sys"]
        BUS["acpi.sys · pci.sys · storport/storahci/stornvme · wdf01000 · usbxhci/hid/kbd · cng/ksecdd"]
    end

    subgraph NK["NK Kernel & HAL (nkkrnl.exe, stable Rust, no_std)"]
        ABI["PE Export Table · SSDT (471) & Shadow SSDT (1,316) · SEH/Unwind"]
        CORE["kernel/* — Ke · Ex · Mm · Ob · Io · Cc · FsRtl · PnP · Po · Ps · Se · Cm · Alpc · Tm · Hal"]
        LIB["lib/* — Pure no_std State Machines & ABI Layouts (host unit-tested)"]
        ARCH["kernel/arch/{x86_64,aarch64} — Traps · Paging · APIC/GIC · Context Switch · SMP"]
    end

    BOOT["nkload (UEFI Loader) — ACPI · GOP Framebuffer · Entropy · Boot Files"]

    APPS --> SUBSYS --> DLLS
    DLLS -->|"SYSCALL / SYSRETQ"| ABI
    WIN32K & FS & NET & BUS -->|"PE Imports / IRPs / Fast I/O"| ABI
    ABI --> CORE
    CORE --> LIB
    CORE --> ARCH
    BOOT -->|"ExitBootServices + BootInfo"| NK
```

**Core architectural split:**
- **Pure logic in `lib/`:** every algorithm, state machine, binary format parser, and `#[repr(C)]` NT layout lives in a `no_std` crate under `lib/` and is exhaustively unit-tested on the Linux host.
- **Hardware & glue in `kernel/`:** `kernel/<part>/` wires `lib/` to real hardware, IRQLs, and driver memory; all CPU-specific code is strictly isolated in `kernel/arch/{x86_64,aarch64}/`.
- **Windows-shaped at the boundary, Rust-native inside:** objects a driver can inspect match Windows 10 19045.2006 field offsets (checked against Microsoft PDBs and WDK probes); internal tables and algorithms are NK's own.

---

## What Runs Today

All components below run as **unmodified Microsoft Windows 10 x86-64 binaries** booted under QEMU (with arm64 continuously compiled and verified via WDK/conformance drivers):

| Domain | Unmodified Microsoft Stack Running on NK | Key Kernel Capabilities Exercised |
| --- | --- | --- |
| **Platform, PnP & KMDF** | `acpi.sys`, `pci.sys`, `wdfldr.sys`, `wdf01000.sys`, `sleepstudyhelper.sys`, `msisadrv.sys`, `serial.sys`, `serenum.sys` | ACPI/PCI enumeration, INTx/MSI routing, DMA, PnP DevNode lifecycle, surprise removal, KMDF WDF runtime |
| **USB & HID** | `usbxhci.sys`, `ucx01000.sys`, `usbhub3.sys`, `usbd.sys`, `hidusb.sys`, `hidclass.sys`, `hidparse.sys`, `kbdhid.sys`, `kbdclass.sys` | xHCI USB 3.0 hot-attach/unplug with in-flight IRP cancellation, live keystroke delivery |
| **Storage, FAT32 & NTFS** | `storport.sys`, `storahci.sys`, `stornvme.sys`, `disk.sys`, `partmgr.sys`, `volmgr.sys`, `mountmgr.sys`, `fastfat.sys`, `ntfs.sys`, `fs_rec.sys`, `fltmgr.sys`, `clfs.sys`, `ramdisk.sys`, `wimmount.sys` | AHCI & NVMe DMA, Cache Manager (`Cc`) + lazy writer + multi-view `Obcb` pins, full `FsRtl` (oplocks, byte-range locks, directory notify, tunneling, ECPs), LZNT1/XPRESS, Kernel Transaction Manager (KTM) 2PC, `fs_rec` demand loading |
| **Virtual Memory & Paging** | User-mode mapped views, `SEC_IMAGE`, `C:\pagefile.sys` on FAT32 & NTFS | Per-process `CR3` + VAD trees, COW, working-set trimming, mapped-page writeback, disk paging files (swap-out + demand-fault page-in) |
| **Networking & Winsock** | `ndis.sys`, `netio.sys`, `fwpkclnt.sys`, `tcpip.sys`, `tdi.sys`, `afd.sys`, `e1g6032e.sys`, `ws2_32.dll`, `mswsock.dll`, `wshtcpip.dll` | NDIS 6.0 Ethernet TX/RX, ARP/ICMP/TCP/UDP over loopback and external host peers, WSK 1.0 & overlapped Winsock sockets |
| **Native & Win32 Subsystem** | `ntdll.dll`, `autochk.exe`, `smss.exe`, `csrss.exe` (`csrsrv`/`basesrv`/`winsrv`/`sxssrv`), `winlogon.exe`, `kernelbase.dll`, `kernel32.dll`, `cmd.exe`, `msrpc.sys` | 471-entry SSDT, writable REGF v1.5 registry hives + `HvLE` transaction logs, ALPC, multi-session (`Session 0`/`1`), job objects, API-Set Schema v6, user APCs & VEH/SEH |
| **Display, GUI & Console** | `watchdog.sys`, `dxgkrnl.sys`, `BasicDisplay.sys`, `BasicRender.sys`, `win32k*.sys`, `condrv.sys`, `conhost.exe`, `fontdrvhost.exe`, `user32`/`gdi32`/`win32u`/`comctl32` | UEFI GOP framebuffer handoff, per-session address space (`PML4[498]`), 1,316-entry shadow SSDT, `KeUserModeCallback`, interactive `cmd.exe` over USB HID + live framebuffer verification |
| **Crypto & Security** | `pcw.sys`, `cng.sys`, `ksecdd.sys` | Loader boot entropy, tokens & impersonation, SDDL, deduplicated security descriptors, `SeAccessCheck` |

**Not yet implemented / next milestones:** Windows PE rescue-disk boot (`winpeshl` / `wpeinit.exe` + DHCP/DNS), bare-metal bring-up (Dell OptiPlex 3020 SFF), DWM desktop composition (`dwm.exe`), and production security hardening — see [doc/ROADMAP.md](doc/ROADMAP.md) and [doc/design/absent.md](doc/design/absent.md).

---

## How Correctness Is Proven

NK avoids hand-waved compatibility claims ("no fake success"):

1. **Compile-time ABI verification:** every driver-visible struct in `lib/ntabi` carries `const` size and offset assertions verified against Microsoft's public PDB symbols and WDK ABI probes ([doc/ABI.md](doc/ABI.md)).
2. **Real Windows 10 oracle:** native and kernel test suites replay identically on a reference Windows 10 19045.2006 VM and on NK, diffing transcripts request by request ([oracle/README.md](oracle/README.md)).
3. **Unmodified binaries + independent offline verification:** QEMU boot scenarios run Microsoft's actual binaries and verify mutated disk images offline with host `fsck.fat`, `ntfsfix -n`, `fls`, `ntfscat`, and REGF hive parsers ([doc/TESTING.md](doc/TESTING.md)).
4. **Live compatibility ledger:** [ledger/](ledger/README.md) is machine-generated from booted kernels and tracks every import across the Windows driver corpus (`implemented`, `partial`, `traps`, `missing`) — trapped imports stop the machine by name rather than faking success.

---

## Quick Start

On Ubuntu 24.04 (see [DEVELOPMENT.md](DEVELOPMENT.md) for details):

```sh
sudo apt-get install make qemu-system-x86 qemu-system-arm ovmf qemu-efi-aarch64 \
    mtools dosfstools ntfs-3g sleuthkit fdisk python3
# Rust: install rustup (https://rustup.rs); rust-toolchain.toml selects stable + UEFI targets.

make check        # build, boot x86-64 under QEMU, run kernel & driver tests
make check-arm    # the same for arm64
make run          # interactive serial console (Ctrl-A X to quit)
make gate-fast    # fast pre-commit gate (fmt, clippy, unit tests, targeted boots)
```

The first run fetches pinned test fixtures from Microsoft's symbol server and verifies their SHA-256 (`fixtures/manifest.toml`). No Windows binaries are committed to this repository.

---

## Documentation

| Guide | Purpose |
| --- | --- |
| [doc/DESIGN.md](doc/DESIGN.md) | Scope, principles, architecture, memory map, boot flow, and index of all [doc/design/](doc/design/) subsystem docs |
| [doc/BOOT.md](doc/BOOT.md) | UEFI loader (`nkload`) handoff contract to `nk_entry` |
| [doc/LOCKING.md](doc/LOCKING.md) | IRQL model, lock rank bands, cross-subsystem ordering invariants, and SMP protocols |
| [doc/ABI.md](doc/ABI.md) | UEFI-target calling conventions, XMM/SEH ABI, and PDB/WDK layout verification |
| [doc/TESTING.md](doc/TESTING.md) | Test philosophy, 3-tier gates, harness mechanics, oracle, and mutation/unwind checks |
| [doc/ROADMAP.md](doc/ROADMAP.md) | Remaining phases to WinPE rescue disk, bare-metal bring-up, and open risks |
| [doc/UNSAFE.md](doc/UNSAFE.md) | Rules for `unsafe` code and foreign driver memory |
| [ledger/README.md](ledger/README.md) | Compatibility ledger format and high-priority driver corpus tracking |
| [DEVELOPMENT.md](DEVELOPMENT.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) | Setup, provenance/contribution rules, and threat model |

## License

MIT; see `LICENSE`.
