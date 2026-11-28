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
  (already proven with `storahci.sys` and `stornvme.sys`, neither of
  which imports anything directly from `ntoskrnl.exe`), **KMDF**
  (already proven with `wdf01000.sys` and the 9-driver USB/HID stack),
  and **NDIS** (Ethernet/Wi-Fi/virtual NICs and `tcpip.sys`). Writing
  those layers ourselves would cost years and add second ABIs to get wrong.
- **`hal.dll` is a shell.** In this build every one of its exports
  forwards to `ntoskrnl.exe`. NK is one image answering to both names.
- **File systems are the widest single step** (FAT alone needs several
  hundred names, NTFS and its libraries about three times that) and the
  deepest: they bind to the cache and memory managers.
- **Names are not effort.** The cache manager is a few dozen names and
  among the hardest work here; static import percentages do not measure
  private ABI layouts, dynamically looked-up routines, or runtime semantics.
- **User mode:** the path to `cmd.exe` uses about half of `ntdll.dll`'s
  system calls, `smss.exe` alone a sixth; the window system has a table
  of its own, nearly three times the size. `kernel/svc/services.tsv` pins
  all 471 Windows 10 19045.2006 x86-64 system services, and `ledger/x86_64.json`
  (`services`) records every registered SSDT entry.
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
  (storage port — already running with `storahci.sys` and `stornvme.sys`,
  closing remaining `partial`/`traps` entries), `ndis.sys`, `tcpip.sys`,
  and `afd.sys` (networking and Winsock stack, along with `netio.sys`,
  `fwpkclnt.sys`, and `tdi.sys`), and `ntfs.sys` (NTFS, along with
  `clfs.sys` via `ext-ms-win-fs-clfs-l1-1-0.dll`), plus `shared_gaps`
  ranking non-implemented exports needed by two or more priority
  subsystems. Run `tools/ledger.py --priority` for the live gap breakdown.
- Besides drivers that export to drivers, which NK binds, the loader
  must handle kernel-mode API sets (`ext-ms-*` names) and imports from
  the kernel by ordinal (`acpi.sys` has one).

## Shape of the kernel

The parts of an NT kernel still to build, and the phase that builds
each. What NK already has (through Phase 6 user mode) is in `README.md`
and `doc/design/`.

| NT part | To build | Linux analogue | Phase |
| --- | --- | --- | --- |
| Rtl, Mm, Ob, Se, Ke (networking & shared driver contracts) | `Rtl*HashTable`, `RtlIpv4/6*`, `Rtl*BitEx`, reserved MDL mappings, object security helpers, callout stacks, high-throughput scatter-gather DMA (`IoGetDmaAdapter`) and chained MDLs | `lib/rhashtable`, `mm/`, `net/` kernel glue, DMA-API | 7 |
| Cm | a registry that is written back | (none; sysfs + /etc, as a database) | 8 |
| ALPC | message ports between system processes | AF_UNIX / binder | 8 |
| Session space, callbacks | what `win32k` needs from the kernel | (none) | 10 |
| Hal, PnP, Po, Mm (hardware hardening) | PCI BAR/bridge resource arbitration, multi-queue MSI-X affinity & processor groups, DMA bounce-buffering & IOMMU isolation, full device power transitions | PCI core, IRQ affinity, IOMMU/DMA-API | H1, 7, 14 |
| Se, Ci (production security) | ACL/security-descriptor enforcement on kernel opens, Code Integrity, Secure Boot integration | LSM, IMA, lockdown | 14 |

## Phases

In order, prioritizing maximum downstream driver unlock first (completing
the three-driver force-multiplier triad — `storport.sys`, `ndis.sys`, and
`tcpip.sys`, alongside already-working KMDF — before Win32 and deferring
`ntfs.sys` slightly behind networking). Phases 0–6 (foundation for user
mode and native user mode with unmodified `ntdll.dll` and `autochk.exe`)
are proven and listed in `README.md`.

| # | Phase | NK gains | Proof (unmodified binaries) |
| --- | --- | --- | --- |
| 7 | Core networking (`ndis.sys`, `netio.sys`, `tcpip.sys`) | closes the core `missing` + hot `traps` gaps of `ndis.sys`, `netio.sys`, `tcpip.sys`, and `fwpkclnt.sys` (plus `storport.sys`'s 2 remaining traps), and hardens DMA (`IoGetDmaAdapter`), chained MDLs, and NIC PnP interface notifications | Stage 1–2 below: unmodified `ndis.sys` + QEMU NIC miniport (`e1000e` / `netkvm.sys`) TX/RX via WDK protocol sample; unmodified `tcpip.sys` loopback, static IPv4, ICMP, and Microsoft WDK WSK TCP echo server |
| 8 | Session manager | ALPC, writable registry, sessions, process creation as `smss.exe` drives it | `smss.exe` runs from a real hive up to starting the Windows subsystem |
| 9 | Win32 base & userspace sockets | what `csrss.exe`, its server DLLs, `kernelbase.dll` and `kernel32.dll` ask, plus `afd.sys` for Winsock endpoints | `cmd.exe /c ver` redirected to a file; Stage 3 networking: unmodified userspace Winsock (`ws2_32.dll`) TCP/UDP over `afd.sys` |
| 10 | Window system and console | session space, user-mode callbacks, the second system-call table, display through `dxgkrnl.sys` and `BasicDisplay.sys`, `condrv.sys` and `conhost.exe` | `win32k` loads; an interactive `cmd.exe` in its console window |
| 11 | Rescue disk | `winlogon`, `winpeshl`, local services, and (Stage 4) DHCP/DNS/IPv6 + stock `wpeinit.exe` + Realtek NDIS on the OptiPlex; release images without boot self-tests | the Destination above (offline `cmd.exe` prompt first, then full stock `wpeinit.exe` with networking on QEMU and OptiPlex) |
| 12 | NTFS & storage depth | `ntfs.sys`, `clfs.sys` (KTM, FsRtl oplocks, byte-range locking, security descriptors, cache/section coherency — already accelerated by shared Phase 7 symbols); paging to disk; RAM-disk `boot.wim` | unmodified `ntfs.sys` mounts, reads, writes, and crash-recovers a real NTFS volume |
| 13 | Full Windows boot & PnP installation | normal NTFS system volume boot to interactive logon; Microsoft's own userspace PnP device installation and Driver Store (stage 3 below) | controlled Windows 10 installation reaches logon; previously unseen supported hardware installs through Windows PnP |
| 14 | Production security & hardware expansion | ACL enforcement on kernel opens, Code Integrity, Secure Boot, IOMMU-backed DMA isolation; broad vendor driver compatibility | hardened boot across Intel and AMD PCs (`H2`) without hardware-specific NK patches |

### Parallel hardware track (decoupled from Phase 11)

Physical bring-up does not need userspace, USB, graphics, or networking
to expose real ACPI, PCI, interrupt, and DMA gaps:

| # | Milestone | Scope | Measurable proof |
| --- | --- | --- | --- |
| H1 | Early bare-metal boot & storage | Dell OptiPlex 3020 SFF (Intel H81, SATA/AHCI via `storahci.sys` rather than NVMe, USB xHCI, Realtek Gigabit Ethernet); capture and check in its reference hardware/PnP inventory (`lspci -nnk`, `lsblk`, `Get-PnpDevice`, `Win32_PnPSignedDriver`) | NK enumerates real ACPI and PCI devices on the OptiPlex and `storahci.sys` + `fastfat.sys` read/write a sacrificial physical SATA disk |
| H2 | Second physical platform | Inexpensive modern AMD-based or NVMe-equipped PC once `H1` passes, guarding against single-machine overfitting | second PC boots and operates storage/peripherals with unmodified Windows drivers and no hardware-specific NK patches |

### Maximum-unlock import strategy (Phase 7 execution order)

Across `storport.sys` (0 missing, 2 traps, already running), `ndis.sys` +
`netio.sys` (78 missing), and `tcpip.sys` (+31 missing = 109 total), NK
optimizes for **downstream driver unlock**, not vanity `Partial` counts:

- **How to treat `Partial`s:** ~85% of the shared `Partial` exports
  (`ExAllocateTimer`/`ExSetTimer`, `IoWMIRegistrationControl`,
  `PoRequestPowerIrp`, `PoFxRegisterDevice`, `ZwQuerySystemInformation`,
  `ZwPowerInformation`, `ZwQueryWnfStateData`, `WheaReport*`) already
  work for active driver bring-up and bugcheck by name if a new sub-case
  is hit. Harden only the **three runtime-critical `Partial` areas**
  stressed by real NICs and storage:
  1. `IoGetDmaAdapter` (32/64-bit scatter-gather, common buffers, map registers),
  2. `IoAllocateMdl` / `MmMapLockedPagesSpecifyCache` / `MmProbeAndLockPages` (chained and partial MDLs for NDIS `NET_BUFFER` chains, cache attributes),
  3. `IoRegisterPlugPlayNotification` / `IoGetDevicePropertyData` (NIC device-interface arrival binding `ndis.sys` -> `tcpip.sys`).
- **Prioritized `Missing` + `Traps` tiers** (also removes ~35+ shared
  exports from `ntfs.sys` and `afd.sys` for free):
  - **Tier 0 — Existing Phase 6 `Zw*` exports & trivial primitives (~22 symbols):**
    export already-implemented Phase 6 services (`ZwQueryInformationFile`,
    `ZwReadFile`, `ZwDeviceIoControlFile`, `ZwSetInformationFile`,
    `ZwQueryDirectoryFile`, `ZwQueryInformationProcess`,
    `ZwQuerySecurityObject`, `ObCloseHandle`), plus 1–15 line primitives
    (`KeIsExecutingDpc`, `ExRundownCompleted`, `ExReInitializeRundownProtection`,
    `ExReleaseRundownProtectionEx`, `ExAcquire/ReleaseRundownProtectionCacheAwareEx`,
    `KeTestSpinLock`, `ExInterlockedAddUlong`, `ExInterlockedAddLargeInteger`,
    `ZwAllocateLocallyUniqueId`, `KePulseEvent`, `KeIsAttachedProcess`,
    `KeShouldYieldProcessor`, `KeQuerySystemTimePrecise`, `MmSystemRangeStart`,
    `MmMapLockedPages`, and `storport.sys`'s `IoQueryFullDriverPath`).
  - **Tier 1 — Pure `lib/rtl` families (~36 symbols, 100% host-tested):**
    `Rtl*HashTable` (17 symbols — shared by `ndis`, `netio`, `tcpip`,
    `fwpkclnt`, and `ntfs`), `RtlIpv4*`/`RtlIpv6*` string conversion (6),
    64-bit `Rtl*BitEx` bitmaps (5 — `ndis` + `ntfs`), and small CRT/string
    helpers (`qsort`, `RtlCompareUnicodeStrings`, `RtlEqualString`,
    `RtlCreateUnicodeString`, `RtlInt64ToUnicodeString`, `RtlCharToInteger`,
    `RtlImageDirectoryEntryToData`, `wcsnlen`).
  - **Tier 2 — `Mm` reserved mappings & non-cached/node allocations (~7 symbols):**
    `MmAllocateMappingAddress`, `MmFreeMappingAddress`,
    `MmMapLockedPagesWithReservedMapping`, `MmUnmapReservedMapping`
    (`ndis` + `netio` + `ntfs`), `MmAllocateNonCachedMemory`,
    `MmFreeNonCachedMemory`, `MmAllocateNodePagesForMdlEx`.
  - **Tier 3 — `Ob` / `Se` security helpers (~10 symbols):**
    `RtlMapGenericMask`, `ObGetObjectSecurity`, `ObReleaseObjectSecurity`,
    `ObCreateObject`, `SeCaptureSubjectContextEx`, `SeAccessCheckFromState(Ex)`,
    `SeTokenFromAccessInformation`, `RtlAddAccessAllowedAceEx`, `RtlGetAce`,
    `RtlValidRelativeSecurityDescriptor`.
  - **Tier 4 — Small `Ke` / `Ps` / `Ex` runtime helpers (~12 symbols):**
    `KeAllocateCalloutStack`/`KeFreeCalloutStack`,
    `KeRegisterBugCheckCallback`/`KeDeregisterBugCheckCallback`,
    `ExGetCurrentProcessorCounts`/`CpuUsage`, `ExSetTimerResolution`,
    `KeSetActualBasePriorityThread`, `KeSetIdealProcessorThread`,
    `KeQueryTotalCycleTimeThread`, `KeSignalCallDpcDone`,
    `PsGetCurrentProcessSessionId`, `PsGetThreadTeb`.
  - **Tier 5 — Trap cold paths first, boot immediately:**
    place cold audit, SRP, silo, container, package-identity, and verifier
    imports (`SeOpenObjectAuditAlarmForNonObObject`, `SeReportSecurityEvent*`,
    `SeSrpAccessCheck`, `SeQuerySecurityAttributesToken*`,
    `PsGetEffectiveContainerId`, `PsGetJobServerSilo`, `Ps*JobProperty`,
    `RtlQueryPackageIdentity`, `VfQueryDispatchTable`) on `trap_*.rs` and
    boot `ndis.sys` + `netio.sys` + `tcpip.sys` immediately, letting named
    trap bugchecks prove which routines are actually reached.

### Graduated networking proof stages (Phases 7, 9, 11)

Pin a QEMU NIC miniport (such as Intel `e1000e` or VirtIO `netkvm.sys`)
and WDK NDIS/WSK test samples into `fixtures/` when Phase 7 starts:

1. **(Phase 7)** Load unmodified `ndis.sys` + `netio.sys` and initialize
   an unmodified Windows NIC miniport under QEMU; transmit and receive
   Ethernet frames via a WDK protocol test driver.
2. **(Phase 7)** Load `tcpip.sys` + `fwpkclnt.sys` and verify loopback,
   static IPv4 addressing, ICMP, and a kernel-mode TCP echo server via
   Microsoft's WDK Winsock Kernel (WSK) sample.
3. **(Phase 9)** Load `afd.sys` and prove TCP/UDP from unmodified
   userspace Winsock (`ws2_32.dll`) applications.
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

## Next step: Phase 7 (Core networking) and H1 (Early bare-metal boot)

The detailed plan for Phase 7 (Tiers 0–5 above to boot unmodified
`ndis.sys`, `netio.sys`, `tcpip.sys`, a QEMU NIC miniport, and WDK
NDIS/WSK samples) — alongside the Dell OptiPlex 3020 hardware inventory
for `H1` — will be written here when work begins. What NK lacks is
listed in `doc/design/absent.md`.

## Risks

- **Private layouts and private HAL contracts.** `acpi.sys`, `pci.sys`
  and `win32k` rely on structures and dispatch tables Microsoft does not
  document. Public symbols and the binaries are the only specification.
- **Hardware-facing infrastructure on real PCs and high-throughput NICs.**
  Moving from single-disk QEMU AHCI to physical machines and multiqueue
  NDIS miniports stresses MSI-X affinity, processor groups, PCI BAR and
  bridge-window arbitration, DMA bounce buffering, cache coherency, and
  device power states.
- **NTFS depth beyond static imports.** `ntfs.sys` imports over 600
  kernel routines and exercises cache coherency, lazy writing, paging I/O,
  mapped-section synchronization, byte-range locking, oplocks, security
  descriptors, filesystem filters, and KTM/CLFS transaction logging and
  crash recovery. FAT comes first for that reason.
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
- **No prompt until phase 10.** Phases 6 to 9 are judged by test programs
  and redirected output, not by anything a person can type at. The window
  system pulls in `dxgkrnl.sys` and `watchdog.sys` as well.
- **Production security is a separate milestone (Phase 14).** Early
  phases focus on binary compatibility, not defending against malicious
  or buggy drivers: hypervisor/secure-kernel helpers, Code Integrity,
  Secure Boot, IOMMU DMA isolation, and full ACL enforcement are
  deferred to Phase 14. Until then, a driver that asks gets the
  documented "not present" answer; never a pretended success.
