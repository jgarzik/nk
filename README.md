# NK

`NK` (`nkkrnl.exe` + `nkload`) is a clean-room, MIT-licensed `#![no_std]` Rust
Windows NT kernel and HAL for x86-64 and arm64, built from scratch to replace
`ntoskrnl.exe` and `hal.dll`. Everything above the kernel boundary is
unmodified Microsoft Windows 10 (NT 10.0.19041–19045): bus, storage,
filesystem, USB, network, and graphics drivers through `ntdll.dll`,
`smss.exe`, `csrss.exe`, `win32k*.sys`, `conhost.exe`, and `cmd.exe`.

> **Design rule:** an unmodified Windows 10 kernel-mode driver cannot tell NK
> from Windows.

## Why NK

- **Clean-room provenance:** Written from scratch under MIT — zero Windows or
  WRK source, zero ReactOS/Wine/GPL translation, and zero Microsoft binaries
  committed or shipped. Interfaces come strictly from Microsoft documentation,
  WDK headers and samples, public PDB metadata, and black-box observation
  ([CONTRIBUTING.md](CONTRIBUTING.md#provenance)).
- **Drop-in NT driver ABI:** Windows isolates hardware and protocol stacks
  behind Storport, KMDF, NDIS, modular filesystems, and Win32k. Matching the
  NT kernel ABI lets NK run Microsoft's own drivers and user-mode binaries
  directly instead of reimplementing peripheral stacks.
- **Stable `#![no_std]` Rust, zero external crates:** Enforces zero
  `static mut`, `// SAFETY:` invariants on every `unsafe` block, compile-time
  ABI assertions, unwind-table verification, and ranked SMP locking.
- **Portable core and dual architecture:** Pure state machines, parsers, and
  `#[repr(C)]` NT layouts live in `lib/` and run under host `cargo test`;
  CPU-specific code lives exclusively in `kernel/arch/{x86_64,aarch64}/`.
- **No fake success:** Missing imports reject driver loads by name;
  unimplemented routines fail per contract or bugcheck; behaviors are verified
  against public PDBs, a Windows 10 19045.2006 VM oracle, and offline disk
  checkers.

## Architecture at a glance

```text
+----------------------------------------------------------------------+
| Unmodified Windows 10 User Mode (Ring 3)                             |
|   smss · csrss · winlogon · conhost · cmd  -->  ntdll / Win32 DLLs   |
+----------------------------------+-----------------------------------+
                                   | SYSCALL / SYSRETQ
+----------------------------------v-----------------------------------+
| Unmodified Microsoft Drivers (Ring 0)                                |
|   acpi · pci · storport · ntfs · fastfat · ndis · tcpip · win32k ... |
+----------------------------------+-----------------------------------+
                                   | PE imports · IRPs · Fast I/O
+----------------------------------v-----------------------------------+
| NK Kernel & HAL (nkkrnl.exe, stable no_std Rust)                     |
|   ABI boundary : PE exports · SSDT & Shadow SSDT · SEH/unwind        |
|   Subsystems   : kernel/*  (Windows-shaped edge, Rust-native core)   |
|   Pure logic   : lib/*     (host-tested state machines & NT layouts) |
|   Arch layer   : kernel/arch/{x86_64,aarch64}                        |
+----------------------------------^-----------------------------------+
                                   | ExitBootServices + BootInfo
+----------------------------------+-----------------------------------+
| nkload (UEFI loader): ACPI · GOP · entropy · boot files              |
+----------------------------------------------------------------------+
```

**Windows-shaped at the boundary, Rust-native inside:** structures a binary
can inspect match Windows 10 19045.2006 offsets; internal tables, locking,
and algorithms are NK's own.

## What runs today

All stacks below run as unmodified Windows 10 x86-64 binaries under QEMU.
arm64 compiles and boots continuously via WDK/conformance drivers,
architecture-independent kernel scenarios, and EL0 `svc` user-mode tests.

| Domain | Microsoft stack | Core kernel capabilities exercised |
| --- | --- | --- |
| Platform, PnP & KMDF | `acpi.sys`, `pci.sys`, KMDF, serial/KD | ACPI/PCI enumeration, >64-CPU groups, PCIe bridge rebalance, INTx/MSI-X, Intel VT-d / AMD-Vi / ARM SMMUv3 IOMMU DMA & interrupt remapping, PnP stop/rebalance/eject |
| USB, HID & PS/2 | `usbxhci`, `ucx01000`, `usbhub3`, HID/keyboard | xHCI hot-attach/unplug with in-flight IRP cancel, live keystroke delivery |
| Storage & filesystems | Storport (AHCI/NVMe), `fastfat`, `ntfs`, `fltmgr`, `clfs`, `ramdisk`, `wimfsf`, `fbwf` | DMA, Cache Manager + lazy writer + `Obcb` pins, `FsRtl`, unclean NTFS `$LogFile` replay, KTM 2PC over CLFS `.blf` logs, WIM RAM disk + write overlay |
| Memory & paging | User views, `SEC_IMAGE`, `C:\pagefile.sys` | Per-process address spaces & VADs, COW, `MEM_WRITE_WATCH`, working-set trim, mapped-page writeback, disk paging, W^X direct map |
| Networking & Winsock | `ndis`, `netio`, `tcpip`, `afd`, `e1g6032e`, Winsock/CLI tools | NDIS 6.0 TX/RX, IPv4/IPv6 (ARP, NDP, ICMP, TCP/UDP), live DHCPv4 + DNS |
| Native & Win32 | `ntdll`, `smss`, `csrss`, `lsass`, `services`, `winlogon`, `cmd` | SSDT, writable REGF v1.5 hives + `HvLE` logs, ALPC, multi-session, jobs, API sets, APCs/VEH/SEH, ETW |
| Windows PE | Flat-boot FAT32 and untouched `boot.wim` RAM disk *(local proof)* | Full boot to `wpeinit`, `DrvInst`, live DHCP/`ping`, writes, clean `wpeutil shutdown` |
| Display & console | `dxgkrnl`, `win32k*.sys`, `condrv`, `conhost`, `dwm`, `LogonUI` *(local proof)* | GOP framebuffer, per-session space, shadow SSDT, `KeUserModeCallback`, interactive `cmd.exe`, installed Win10 LSA logon |
| Crypto & security | `cng.sys`, `ksecdd.sys`, `pcw.sys` | Boot entropy, UEFI Secure Boot & Authenticode Code Integrity, restricted tokens, SDDL, MIC, AppContainer access checks |

Remaining milestones — bare-metal bring-up (Dell OptiPlex 3020 SFF), full
installed NTFS logon to desktop shell, and production hardware hardening —
live in [doc/ROADMAP.md](doc/ROADMAP.md) and
[doc/design/absent.md](doc/design/absent.md).

## Clean-room provenance and verification

NK keeps compatibility claims verifiable rather than hand-waved:

1. **Compile-time ABI checks:** `lib/ntabi` asserts struct sizes and offsets
   against Microsoft's public PDB and WDK probes ([doc/ABI.md](doc/ABI.md)).
2. **Windows 10 oracle:** Test suites replay identically on a reference
   Windows 10 19045.2006 VM and on NK, diffing transcripts step by step
   ([oracle/README.md](oracle/README.md)).
3. **Offline disk and hive verification:** QEMU scenarios run unmodified
   Microsoft binaries and verify mutated images offline with `fsck.fat`,
   `ntfsfix`, Sleuth Kit, and REGF checks ([doc/TESTING.md](doc/TESTING.md)).
4. **Live compatibility ledger:** [ledger/](ledger/README.md) is generated
   from booted kernels and records every corpus import as `implemented`,
   `partial`, `traps`, or `missing`.

Zero Windows binaries live in git; test fixtures are fetched on demand from
Microsoft's public symbol server and pinned by SHA-256 in
[fixtures/manifest.toml](fixtures/manifest.toml)
([CONTRIBUTING.md](CONTRIBUTING.md#provenance)).

## Quick start

On Ubuntu 24.04 (full setup in [DEVELOPMENT.md](DEVELOPMENT.md)):

```sh
sudo apt-get install make qemu-system-x86 qemu-system-arm ovmf \
    qemu-efi-aarch64 mtools dosfstools ntfs-3g sleuthkit fdisk python3
# Rust: install rustup (https://rustup.rs); rust-toolchain.toml selects
# stable + UEFI targets.

make check        # build, boot x86-64 under QEMU, run kernel & driver tests
make check-arm    # the same for arm64
make run          # interactive serial console (Ctrl-A X to quit)
make gate-fast    # fast pre-commit gate (fmt, clippy, tests, targeted boots)
```

## Documentation

| Guide | Purpose |
| --- | --- |
| [doc/DESIGN.md](doc/DESIGN.md) | Scope, principles, architecture, address space, boot flow, and index of [doc/design/](doc/design/) |
| [doc/BOOT.md](doc/BOOT.md) | UEFI loader (`nkload`) handoff contract to `nk_entry` |
| [doc/LOCKING.md](doc/LOCKING.md) | IRQL model, lock rank bands, cross-subsystem ordering, and SMP protocols |
| [doc/ABI.md](doc/ABI.md) | UEFI-target calling conventions, SEH ABI, and PDB/WDK layout verification |
| [doc/TESTING.md](doc/TESTING.md) | Test philosophy, gates, QEMU harness, oracle, and mutation/unwind checks |
| [doc/BUGS.md](doc/BUGS.md) | Known defects and proof gaps not yet fixed |
| [doc/ROADMAP.md](doc/ROADMAP.md) | Remaining phases to bare-metal bring-up, full NTFS boot, and hardening |
| [doc/BOUNDARIES.md](doc/BOUNDARIES.md) | Trust boundaries, `unsafe` rules, and mechanical enforcement |
| [ledger/README.md](ledger/README.md) | Compatibility ledger format and priority driver corpus tracking |
| [DEVELOPMENT.md](DEVELOPMENT.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) | Setup, provenance/contribution rules, and threat model |

## License

MIT; see `LICENSE`.
