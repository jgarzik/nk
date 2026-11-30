# Roadmap

The phases from NK to a Windows rescue disk: Microsoft's Windows
10 user mode at a `cmd.exe` prompt on a kernel that is entirely NK. This
file fixes the order, its reason, and what proves each phase; a phase
gets a detailed plan when it starts, and leaves this file when it is
proven. What NK is and its principles:
`doc/DESIGN.md`. What runs: `README.md`.

## Destination

A FAT32 volume holding Microsoft's Windows PE image, applied flat
([Microsoft's "flat boot"](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/winpe-install-on-a-hard-drive--flat-boot-or-non-ram)),
booted by `nkload` and NK in place of Microsoft's boot manager, loader,
kernel and HAL. Every other file is Microsoft's and unmodified. It reaches
the `X:\windows\system32>` prompt on QEMU x86-64 and on the Dell OptiPlex,
and on QEMU arm64 once arm64 Windows files can be obtained.

Flat boot is the target because it needs the fewest drivers: no RAM disk,
no WIM filter, no NTFS. Booting an untouched `boot.wim` comes after.

## Measurements

Microsoft's kernel-mode binaries of the pinned build (x86-64), the
drivers and the libraries they import from, are listed in
`fixtures/corpus.toml`. `tools/corpus.py` fetches them and writes down
what each imports; `ledger/x86_64.json` has the counts, per binary, of
names imported from `ntoskrnl.exe` and `hal.dll` and how many NK
provides. What the counts say:

- **The whole corpus needs a little over half of the kernel's named
  exports.**
- **Running Microsoft's frameworks is cheap at the kernel boundary.**
  Three Microsoft frameworks act as force multipliers: **Storport**
  (proven with `storahci.sys` and `stornvme.sys`, neither of which imports
  anything directly from `ntoskrnl.exe`), **KMDF** (proven with
  `wdf01000.sys` and the 9-driver USB/HID stack), and **NDIS** (proven
  with `ndis.sys`, `netio.sys`, `tcpip.sys`, `afd.sys`, and
  `e1g6032e.sys`). Writing those layers ourselves would cost years and add
  second ABIs to get wrong.
- **`hal.dll` is a shell.** In this build every one of its exports
  forwards to `ntoskrnl.exe`. NK is one image answering to both names.
- **File systems are the widest single step** (FAT alone needs several
  hundred names, NTFS and its libraries about three times that) and the
  deepest: they bind to the cache and memory managers.
- **Names are not effort.** The cache manager is a few dozen names and
  among the hardest work here; static import percentages do not measure
  private ABI layouts, dynamically looked-up routines, or runtime semantics.
- **User mode:** the path to `cmd.exe` uses about half of `ntdll.dll`'s
  system calls, `smss.exe` alone a sixth; the window system has a shadow
  table of its own (`0x1000..=0x1523`, 1,316 entries), registered
  dynamically by `win32k.sys` via `KeAddSystemServiceTable`.
  `kernel/svc/services.tsv` pins all 471 Windows 10 19045.2006 x86-64 NT
  system services (`ledger/x86_64.json` -> `services`), and
  `kernel/svc/w32_services.tsv` pins all 1,316 Win32k shadow services
  (`ledger/x86_64.json` -> `shadow_services`).
- **The Win32 base does not import the window system.** `cmd.exe`,
  `csrss.exe` and its server DLLs import no window or graphics library;
  `conhost.exe` does so only by delay-load. That is why phase 9 can prove
  `cmd.exe` before phase 10 exists. A console without the window system
  might be possible; NK does not pursue it. Note also that stock WinPE
  `wpeinit.exe` invokes Plug and Play and networking initialization, so
  proving an offline `cmd.exe` shell is distinct from completing every
  stock `wpeinit.exe` step.
- **High-priority Microsoft subsystem imports:** `ledger/x86_64.json`
  (`corpus.high_priority`) explicitly tracks and prioritizes closing the
  kernel-export gaps of five core Microsoft subsystems: `storport.sys`
  (storage port — running with `storahci.sys` and `stornvme.sys`),
  `ndis.sys`, `tcpip.sys`, and `afd.sys` (networking and WSK stack —
  running with `netio.sys`, `fwpkclnt.sys`, `fltmgr.sys`, `tdi.sys`, and
  `e1g6032e.sys`, zero missing exports), and `ntfs.sys` (NTFS — running
  with `clfs.sys` via `ext-ms-win-fs-clfs-l1-1-0.dll`, zero missing
  exports and zero traps), plus `shared_gaps`
  ranking non-implemented exports needed by two or more priority
  subsystems. Run `tools/ledger.py --priority` for the live gap breakdown.
- Besides drivers that export to drivers, which NK binds, the loader
  must handle kernel-mode API sets (`ext-ms-*` names) and imports from
  the kernel by ordinal (`acpi.sys` has one).

## Shape of the kernel

The parts of an NT kernel still to build, and the phase that builds
each. What NK already has (Phases 0–10 plus pulled-forward Phase 12 NTFS,
storage depth, and paging files) is in `README.md` and `doc/design/`.

| NT part | To build | Linux analogue | Phase |
| --- | --- | --- | --- |
| Hal, PnP, Po, Mm (hardware hardening) | PCI BAR/bridge resource arbitration, multi-queue MSI-X affinity & processor groups, DMA bounce-buffering & IOMMU isolation, full device power transitions | PCI core, IRQ affinity, IOMMU/DMA-API | H1, 14 |
| Se, Ci (production security) | ACL/security-descriptor enforcement on kernel opens, Code Integrity, Secure Boot integration | LSM, IMA, lockdown | 14 |

## Phases

Phases 0–10 (foundation, storage/FAT32, USB/HID/KMDF, native user mode
with unmodified `ntdll.dll` and `autochk.exe`, core networking with
unmodified `fltmgr.sys`, `ndis.sys`, `netio.sys`, `fwpkclnt.sys`,
`tcpip.sys`, `tdi.sys`, `afd.sys`, and `e1g6032e.sys`, Session Manager
with unmodified `smss.exe`, writable REGF v1.5 hives + Windows 10
`HvLE` `.LOG1`/`.LOG2` transaction logs, ALPC, sessions, jobs, and
`NtCreateUserProcess`, Win32 base + Stage 3 userspace Winsock, and the
Phase 10 window system and interactive console with unmodified
`watchdog.sys`, `dxgkrnl.sys`, `BasicDisplay.sys`, `BasicRender.sys`,
`condrv.sys`, `win32k*.sys`, `winsrv.dll`, `sxssrv.dll`,
`fontdrvhost.exe`, `winlogon.exe`, `conhost.exe`, and interactive
`cmd.exe` over UEFI GOP display and USB HID) plus pulled-forward Phase 12
(unmodified `ntfs.sys`, `clfs.sys`, `fs_rec.sys`, `ramdisk.sys`,
`wimmount.sys`, KTM, full `FsRtl`, multi-view Cache Manager, and disk
paging files) are proven and listed in `README.md`.

| # | Phase | NK gains | Proof (unmodified binaries) |
| --- | --- | --- | --- |
| 11 | Rescue disk | `winpeshl`, local services, and (Stage 4) DHCP/DNS/IPv6 + stock `wpeinit.exe` + Realtek NDIS on the OptiPlex; release images without boot self-tests | the Destination above (offline `cmd.exe` prompt first, then full stock `wpeinit.exe` with networking on QEMU and OptiPlex) |
| 12 | NTFS & storage depth *(pulled forward & proven)* | `ntfs.sys`, `clfs.sys`, `fs_rec.sys`, `ramdisk.sys`, `wimmount.sys`, KTM, full FsRtl (oplocks, byte-range locking, directory notify, tunneling, ECPs, MCB, stack overflow threads), multi-view Cc/LSN/flushing, LZNT1/XPRESS compression, and disk paging files + swap-out/demand-fault page-in | live unmodified `ntfs.sys` read/write/recovery/pagefile, `clfs.sys` + KTM, `fs_rec.sys` demand-load, `ramdisk.sys` + `wimmount.sys`, and FAT32/NTFS paging files all pass in `make gate` |
| 13 | Full Windows boot & PnP installation | normal NTFS system volume boot to interactive logon; Microsoft's own userspace PnP device installation and Driver Store (stage 3 below) | controlled Windows 10 installation reaches logon; previously unseen supported hardware installs through Windows PnP |
| 14 | Production security & hardware expansion | ACL enforcement on kernel opens, Code Integrity, Secure Boot, IOMMU-backed DMA isolation; broad vendor driver compatibility | hardened boot across Intel and AMD PCs (`H2`) without hardware-specific NK patches |

### Parallel hardware track (decoupled from Phase 11)

Physical bring-up does not need userspace, USB, graphics, or networking
to expose real ACPI, PCI, interrupt, and DMA gaps:

| # | Milestone | Scope | Measurable proof |
| --- | --- | --- | --- |
| H1 | Early bare-metal boot & storage | Dell OptiPlex 3020 SFF (Intel H81, SATA/AHCI via `storahci.sys` rather than NVMe, USB xHCI, Realtek Gigabit Ethernet); capture and check in its reference hardware/PnP inventory (`lspci -nnk`, `lsblk`, `Get-PnpDevice`, `Win32_PnPSignedDriver`) | NK enumerates real ACPI and PCI devices on the OptiPlex and `storahci.sys` + `fastfat.sys` read/write a sacrificial physical SATA disk |
| H2 | Second physical platform | Inexpensive modern AMD-based or NVMe-equipped PC once `H1` passes, guarding against single-machine overfitting | second PC boots and operates storage/peripherals with unmodified Windows drivers and no hardware-specific NK patches |

### Graduated networking proof stages (Phases 7, 9, 11)

1. **(Phase 7 — proven, `x86_64-net-ndis`)** Unmodified `ndis.sys` +
   `netio.sys` + inbox Intel PRO/1000 MT NDIS 6.0 miniport `e1g6032e.sys`
   on QEMU's `e1000` (`PCI\VEN_8086&DEV_100E`), transmitting and receiving
   raw Ethernet frames over QEMU `-netdev stream` against host `ndis-echo`.
2. **(Phase 7 — proven, `x86_64-net-tcpip`)** Unmodified `fltmgr.sys` +
   `ndis.sys` + `netio.sys` + `fwpkclnt.sys` + `tcpip.sys` + `tdi.sys` +
   `afd.sys` + `e1g6032e.sys`, proving loopback (`127.0.0.1:7777`) WSK 1.0
   TCP echo and static IPv4 (`10.0.2.15/24`) DAD/ARP, ICMP Echo, and
   external WSK TCP echo (`10.0.2.15:7778`) against host `tcpip-peer`.
3. **(Phase 9 — proven, `x86_64-net-winsock`)** Unmodified Windows 10 22H2
   userspace Winsock2 (`ws2_32.dll` + `mswsock.dll` + `wshtcpip.dll`) over
   `afd.sys` + `tcpip.sys` + `e1g6032e.sys` under `smss.exe` -> `csrss.exe`
   -> `wininit.exe` (`nkws.exe`), proving loopback IPv4 TCP/UDP echo
   (`127.0.0.1`) and external IPv4 TCP (`10.0.2.15:7778`) + UDP
   (`10.0.2.15:7779`) echo against host `winsock-peer`.
4. **(Phase 11)** Bring up DHCP, DNS, IPv6, stock `wpeinit.exe`
   networking initialization, and the physical Realtek Ethernet NDIS
   driver on the OptiPlex.

### Three-stage driver discovery and installation

NK will not build a native Windows INF installer or package manager;
driver installation progresses in three stages:

1. **Early physical boot (`H1`–Phase 11):** manually staged boot drivers
   and registry entries.
2. **Multiple PC models (`H2`):** reuse driver-database records
   harvested from reference Windows installations.
3. **General hardware compatibility (Phase 13):** run Microsoft's own
   userspace PnP device installation and Driver Store infrastructure on
   NK.

Across all phases, closing the kernel-export gaps needed by
`storport.sys`, `tcpip.sys`, `ndis.sys`, `afd.sys`, and `ntfs.sys` (and
their `shared_gaps` fan-out) is tracked as high-priority work in
`ledger/x86_64.json` (`corpus.high_priority`).

## Next step: Phase 11 (Rescue disk) and H1 (Early bare-metal boot)

The detailed plan for Phase 11 (`winpeshl`, local services, Stage 4
networking with DHCP/DNS/IPv6 and stock `wpeinit.exe`, and release
boot images without self-tests) — alongside the Dell OptiPlex 3020
hardware inventory for `H1` — will be written here when work begins.
What NK lacks is listed in `doc/design/absent.md`.

## Risks

- **Private layouts and private HAL contracts.** `acpi.sys`, `pci.sys`
  and `win32k` rely on structures and dispatch tables Microsoft does not
  document. Public symbols and the binaries are the only specification.
- **Hardware-facing infrastructure on real PCs and high-throughput NICs.**
  Moving from single-disk QEMU AHCI to physical machines and multiqueue
  NDIS miniports stresses MSI-X affinity, processor groups, PCI BAR and
  bridge-window arbitration, DMA bounce buffering, cache coherency, and
  device power states.
- **NTFS long-tail depth beyond current scenarios.** Phase 12 proves
  unmodified `ntfs.sys` mounting, read/write/ADS/EA/hardlink/rename/delete,
  clean dismount/remount persistence, and paging files alongside `clfs.sys`
  and in-memory KTM 2PC. Persistent log-backed KTM crash recovery and
  unclean NTFS `$LogFile` replay across power loss remain follow-on work
  for full Windows system-volume boot (Phase 13).
- **The exact build.** System-call numbers changed inside the 19041
  family (471 calls at release, 473 later), so user mode and the kernel's
  tables must come from one revision: the pinned 19045.2006.
- **arm64 has no Microsoft binaries.** No public source serves Windows 10
  arm64 files that NK may use. arm64 is proven with WDK-built drivers and
  with x86-64 Windows results that do not depend on the architecture.
- **WinPE's licence.** The deployment kit licenses WinPE only for
  installing and recovering Windows, so it is not used for testing.
  Whether the destination image is WinPE itself or a minimal image built
  from a licensed Windows installation is open, and is the user's
  decision, not NK's.
- **Fixture identity.** The symbol server keys files by timestamp and
  size and may serve a re-signed variant; fixtures are pinned by the hash
  of what was served.
- **Interactive console proven; DWM composition deferred.** Phase 10
  proves an interactive `cmd.exe` + `conhost.exe` window rendered by
  unmodified `win32k*.sys` + `fontdrvhost.exe` over `dxgkrnl.sys` /
  `BasicDisplay.sys` with live USB HID input (`i8042=off`). Desktop
  Window Manager composition (`dwm.exe` / DirectComposition) is not
  required for a rescue disk console and remains deferred.
- **Production security is a separate milestone (Phase 14).** Early
  phases focus on binary compatibility, not defending against malicious
  or buggy drivers: hypervisor/secure-kernel helpers, Code Integrity,
  Secure Boot, IOMMU DMA isolation, and full ACL enforcement are
  deferred to Phase 14. Until then, a driver that asks gets the
  documented "not present" answer; never a pretended success.
