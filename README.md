# NK

**`NK` (`nkkrnl.exe` + `nkload`) is a clean-room, MIT-licensed `#![no_std]` Rust Windows NT kernel and HAL for x86-64 and arm64** — built from scratch as a drop-in replacement for `ntoskrnl.exe` and `hal.dll`. Everything above the kernel boundary is unmodified Microsoft Windows 10 (2004–22H2, NT 10.0.19041–19045): inbox bus, storage, filesystem, USB, network, and graphics drivers, all the way up through `ntdll.dll`, `smss.exe`, `csrss.exe`, `win32k*.sys`, `conhost.exe`, and interactive `cmd.exe`.

> **Design rule:** an unmodified Windows 10 kernel-mode driver cannot tell NK from Windows.

---

## Why NK?

- **Clean-Room Build & Strict Provenance:** Written 100% from scratch under the MIT license — **zero Windows source code**, zero leaked or Windows Research Kernel (WRK) material, zero code translated or adapted from ReactOS, Wine, or GPL projects, and **zero Microsoft binaries committed or shipped**. Every interface is derived solely from Microsoft's published documentation, WDK headers and samples, public symbol metadata, and black-box behavioral observation of licensed binaries ([CONTRIBUTING.md](CONTRIBUTING.md#provenance)).
- **Drop-In NT Kernel & HAL Compatibility:** Reimplementing a modern OS driver ecosystem from scratch is a multi-decade trap. Windows isolates almost every hardware and protocol stack behind **Storport** (SATA, NVMe, SAS, VirtIO), **KMDF** (USB, HID, modern peripherals), **NDIS** (Ethernet, Wi-Fi, virtual NICs), modular filesystems (`ntfs.sys`, `fastfat.sys`), and the Win32 subsystem (`win32k*.sys`, `condrv.sys`, `dxgkrnl.sys`). By matching the exact NT kernel ABI — exports, calling conventions, documented *and* private structure layouts, IRQL/SMP semantics, and SEH unwinding — NK runs Microsoft's own unmodified drivers and user-mode binaries directly.
- **Pure `#![no_std]` Stable Rust, Zero External Crates:** Compiles with stable Rust and **zero third-party crate dependencies**, enforcing strict kernel hygiene: zero `static mut`, a `// SAFETY:` invariant on every `unsafe` block, compile-time ABI size/offset assertions, unwind-table verification, and explicit lock-rank ordering across IRQLs and SMP CPUs.
- **Portable Core (`lib/`) & Dual-Architecture (`x86-64` / `arm64`):** Every state machine, binary format parser, and `#[repr(C)]` NT layout lives in pure `no_std` crates under `lib/` and is exhaustively unit-tested on the Linux host; all CPU-specific code is strictly isolated in `kernel/arch/{x86_64,aarch64}/`.
- **Oracle-Verified Correctness ("No Fake Success"):** No export reports success for work it did not perform. Unimplemented imports trap loudly by name, ABI structs are asserted at compile time against public PDBs, and behaviors are diffed request-by-request against a real Windows 10 19045.2006 VM oracle and independent offline filesystem/registry checkers.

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
        FS["ntfs.sys · fastfat.sys · fs_rec.sys · fltmgr.sys · clfs.sys · ramdisk.sys · wimfsf.sys · fbwf.sys"]
        NET["ndis.sys · netio.sys · tcpip.sys · afd.sys · tdi.sys · fwpkclnt.sys · e1g6032e.sys"]
        BUS["acpi.sys · pci.sys · storport/storahci/stornvme · wdf01000 · usbxhci/hid/kbd · cng/ksecdd"]
    end

    subgraph NK["NK Kernel & HAL (nkkrnl.exe, stable Rust, no_std)"]
        ABI["PE Export Table · SSDT (471) & Shadow SSDT (1,316) · SEH/Unwind"]
        CORE["kernel/* — kcore · executive · memory · object · io · cache · fsrtl · pnp · power · process · security · registry · alpc · transaction · hal"]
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

**Windows-shaped at the boundary, Rust-native inside:** objects a driver can inspect match Windows 10 19045.2006 field offsets (checked against Microsoft PDBs and WDK probes); internal tables, locking, and algorithms are NK's own.

---

## What Runs Today

All components below run as **unmodified Microsoft Windows 10 x86-64 binaries** booted under QEMU (with arm64 continuously compiled and verified via WDK/conformance drivers, arch-independent kernel scenarios, and EL0 user-mode `svc` syscalls/callbacks):

| Domain | Unmodified Microsoft Stack Running on NK | Key Kernel Capabilities Exercised |
| --- | --- | --- |
| **Platform, PnP & KMDF** | `acpi.sys`, `pci.sys`, `wdfldr.sys`, `wdf01000.sys`, `sleepstudyhelper.sys`, `msisadrv.sys`, `serial.sys`, `serenum.sys`, `kdcom.dll` | ACPI/PCI enumeration, multi-group (>64 CPU, up to 256 CPUs / 20 groups) processor topology, PCIe bridge-window arbitration, INTx/MSI/MSI-X routing with multi-queue CPU affinity, hardware IOMMU DMA & Interrupt Remapping (Intel VT-d `DMAR` SLPT + IRTE + Queued Invalidation with strict IOAPIC/MSI SID verification and AMD-Vi `IVRS` I/O page tables + per-device interrupt tables on x86-64 & ARM SMMUv3 Stage-1 `IORT` on arm64, strict per-device non-identity IOVAs, `IoGetIommuInterface` v1, `DMA_OPERATIONS` domains), PnP DevNode lifecycle, dependencies, stop & dynamic resource rebalance (peer & PCI bridge-window expansion), full eject/removal closures (`RemovalRelations`/`EjectionRelations`/`IRP_MN_SET_LOCK`), surprise removal, KMDF WDF runtime, KD transport |
| **USB, HID & PS/2** | `usbxhci.sys`, `ucx01000.sys`, `usbhub3.sys`, `usbd.sys`, `hidusb.sys`, `hidclass.sys`, `hidparse.sys`, `kbdhid.sys`, `i8042prt.sys`, `kbdclass.sys` | xHCI USB 3.0 hot-attach/unplug with in-flight IRP cancellation, controller objects, live USB & PS/2 keystroke delivery |
| **Storage, FAT32 & NTFS** | `storport.sys`, `storahci.sys`, `stornvme.sys`, `disk.sys`, `partmgr.sys`, `volmgr.sys`, `mountmgr.sys`, `fastfat.sys`, `ntfs.sys`, `fs_rec.sys`, `fltmgr.sys`, `mup.sys`, `clfs.sys`, `ramdisk.sys`, `wimmount.sys`, `wimfsf.sys`, `fbwf.sys` | AHCI & NVMe DMA, Cache Manager (`Cc`) + lazy writer + multi-view `Obcb` pins, full `FsRtl` (oplocks, byte-range locks, directory notify, tunneling, ECPs, MUP), LZNT1/XPRESS, unclean NTFS `$LogFile` crash replay across boots, Kernel Transaction Manager (KTM) 2PC + CLFS-native `clfs.sys` BLF logs (dedicated & multiplexed interleaving, with direct-file WAL fallback when `clfs.sys` is absent), `fs_rec` demand loading, RAM-disk WIM + FBWF write overlay |
| **Virtual Memory & Paging** | User-mode mapped views, `SEC_IMAGE`, `C:\pagefile.sys` on FAT32 & NTFS | Per-process `CR3`/`TTBR0_EL1` + VAD trees, COW, `MEM_WRITE_WATCH` (x86-64 HW dirty + arm64 SW write-protect), working-set trimming, mapped-page writeback, disk paging files, direct-map RO+NX W^X across kernel/driver code & immutable boot data |
| **Networking & Winsock** | `ndis.sys`, `netio.sys`, `fwpkclnt.sys`, `tcpip.sys`, `tdi.sys`, `afd.sys`, `nsiproxy.sys`, `e1g6032e.sys`, `ws2_32.dll`, `mswsock.dll`, `wshtcpip.dll`, `wship6.dll`, `nsi.dll`, `winnsi.dll`, `iphlpapi.dll`, `dnsapi.dll`, `ipconfig.exe`, `ping.exe`, `arp.exe`, `route.exe`, `nslookup.exe` | NDIS 6.0 Ethernet TX/RX, dual-stack IPv4/IPv6 (ARP, NDP, ICMP/ICMPv6, TCP/UDP over loopback & external peers), `\Device\Nsi` unicast table & dynamic IP activation, live DHCPv4 DORA lease + DNS A/AAAA resolution |
| **Native & Win32 Subsystem** | `ntdll.dll`, `autochk.exe`, `smss.exe`, `csrss.exe` (`csrsrv`/`basesrv`/`winsrv`/`sxssrv`), `wininit.exe`, `lsass.exe`, `services.exe`, `svchost.exe`, `winlogon.exe`, `winpeshl.exe`, `wpeinit.exe`, `DrvInst.exe`, `kernelbase.dll`, `kernel32.dll`, `cmd.exe`, `msrpc.sys` | 471-entry SSDT, writable REGF v1.5 registry hives + `HvLE` transaction logs, ALPC, multi-session (`Session 0`/`1`), job objects, API-Set Schema v6, user APCs & VEH/SEH, live `\Device\DeviceApi` (`CMApi` + `Dev\Query`) & user-mode ETW sessions |
| **Windows PE (Flat & `boot.wim`)** | Unmodified Microsoft Windows PE 19041.1 flat-boot FAT32 (`x86_64-winpe-flat`) and untouched `boot.wim` + `boot.sdi` RAM-disk (`x86_64-winpe-wim`, self-test-free `nkkrnl` `build-os`) | All 110+ `Start<=1` boot drivers including `ramdisk.sys`/`wimfsf.sys`/`fbwf.sys`, full `smss`->`csrss`->`wininit`->`services`/`lsass`/`svchost`->`winlogon`->`winpeshl`->`cmd` (via Setup's Shift+F10 prompt on Setup media)->`wpeinit`->`DrvInst`->`NetSetupSvc`->`E1G6032E.sys`, live DHCP (`10.0.2.15`), `ping` (`0% loss`), interactive USB keyboard, live `fbwf.sys` & FAT32 writes, clean `wpeutil shutdown` *(local-proof via user-supplied WIM; skipped in GitHub CI)* |
| **Display, GUI & Console** | `watchdog.sys`, `dxgkrnl.sys`, `BasicDisplay.sys`, `BasicRender.sys`, `monitor.sys`, `win32k*.sys`, `condrv.sys`, `conhost.exe`, `fontdrvhost.exe`, `dwm.exe`, `LogonUI.exe`, `user32`/`gdi32`/`win32u`/`comctl32` | UEFI GOP framebuffer handoff, per-session address space (`PML4[498]`), 1,316-entry shadow SSDT, `KeUserModeCallback`, interactive `cmd.exe` over USB HID + live framebuffer verification *(local-proof via WinVM-extracted binaries; skipped in GitHub CI)*, and installed Win10 `dwm.exe` + `LogonUI.exe` + LSA `Administrator` logon (`x86_64-win10-ntfs`) |
| **Crypto & Security** | `pcw.sys`, `cng.sys`, `ksecdd.sys` | Loader boot entropy, UEFI Secure Boot (`SecureBoot`/`db`/`dbx`) handoff & pure-Rust Authenticode PE / X.509 / PKCS#7 / RSA-4096 Code Integrity enforcement (`STATUS_INVALID_IMAGE_HASH`), tokens, dual-pass restricted/`WRITE_RESTRICTED` tokens & impersonation, SDDL (including `S:(ML;...)`), deduplicated security descriptors, `SeAccessCheck` with DACL, Mandatory Integrity Control (MIC), and AppContainer package/capability enforcement across OB/CM/IO |

**Not yet implemented / next milestones:** bare-metal bring-up (Dell OptiPlex 3020 SFF + Realtek NIC), full NTFS Windows interactive desktop shell (`userinit.exe` -> `explorer.exe`), and production hardware hardening — see [doc/ROADMAP.md](doc/ROADMAP.md) and [doc/design/absent.md](doc/design/absent.md).

---

## Clean-Room Provenance & Verification

NK is built as a strict clean-room implementation — compatible at the binary boundary, independent in everything behind it:

- **Allowed inputs:** Microsoft's published documentation, WDK headers and driver samples, public PDB type/offset metadata, and black-box behavioral observation of binaries you are licensed to run.
- **Strictly excluded:** copying, translating, adapting, or consulting leaked Windows source code, the Windows Research Kernel (WRK), ReactOS, Wine, GPL-licensed implementations, or proprietary disassembly.
- **Zero Windows binaries in git:** this repository contains only original Rust, Python, and TOML source. Test runs fetch unmodified Windows fixtures on demand from Microsoft's public symbol server and verify SHA-256 digests against [fixtures/manifest.toml](fixtures/manifest.toml) (see [CONTRIBUTING.md](CONTRIBUTING.md#provenance)).

Because a clean-room kernel lives or dies on behavioral fidelity, NK avoids hand-waved compatibility claims ("no fake success"):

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

The first run fetches pinned test fixtures from Microsoft's symbol server and verifies their SHA-256 ([fixtures/manifest.toml](fixtures/manifest.toml)). No Windows binaries are committed to this repository.

---

## Repository Layout

```text
.
├── boot/                     # nkload — UEFI loader (ACPI, GOP framebuffer, entropy, boot files)
├── kernel/                   # nkkrnl.exe — NT kernel & HAL subsystems + kernel/arch/{x86_64,aarch64}
├── lib/                      # Pure #![no_std] state machines, parsers & #[repr(C)] NT ABI layouts
├── user/                     # Minimal native/Win32 test harnesses (nkt, nkcon, nkgui, nkwin, nkws)
├── fixtures/                 # SHA-256 fixture manifest, driver corpus & test registry overlays
├── oracle/                   # Real Windows 10 19045.2006 VM behavioral oracle & transcript differ
├── ledger/                   # Machine-generated import compatibility ledger across Windows drivers
├── tools/                    # QEMU test harness, scenario definitions, disk/hive builders & linters
└── doc/                      # Architecture, locking, ABI, testing, roadmap & subsystem design docs
```

---

## Documentation

| Guide | Purpose |
| --- | --- |
| [doc/DESIGN.md](doc/DESIGN.md) | Scope, principles, architecture, memory map, boot flow, and index of all [doc/design/](doc/design/) subsystem docs |
| [doc/BOOT.md](doc/BOOT.md) | UEFI loader (`nkload`) handoff contract to `nk_entry` |
| [doc/LOCKING.md](doc/LOCKING.md) | IRQL model, lock rank bands, cross-subsystem ordering invariants, and SMP protocols |
| [doc/ABI.md](doc/ABI.md) | UEFI-target calling conventions, XMM/SEH ABI, and PDB/WDK layout verification |
| [doc/TESTING.md](doc/TESTING.md) | Test philosophy, 3-tier gates, harness mechanics, oracle, and mutation/unwind checks |
| [doc/BUGS.md](doc/BUGS.md) | Known defects and proof gaps not yet fixed |
| [doc/ROADMAP.md](doc/ROADMAP.md) | Remaining phases to bare-metal bring-up, full Windows boot, and production hardening |
| [doc/BOUNDARIES.md](doc/BOUNDARIES.md) | Standards for syscall, driver, hardware, and `unsafe` boundaries |
| [ledger/README.md](ledger/README.md) | Compatibility ledger format and high-priority driver corpus tracking |
| [DEVELOPMENT.md](DEVELOPMENT.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) | Setup, provenance/contribution rules, and threat model |

## License

MIT; see `LICENSE`.
