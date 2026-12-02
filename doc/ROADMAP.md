# Roadmap

The remaining phases from NK's current state to a full Windows PE rescue disk, bare-metal PC bring-up, and production hardening.

**Rule of this file:** a phase gets a detailed plan when it starts and leaves this file once proven. What already runs (Phases 0–12, including flat-boot Windows PE 19041.1 with stock `wpeinit.exe` and live DHCP/ICMP networking on QEMU x86-64, plus items pulled forward from Phases 13 and 14) is summarized in [README.md](../README.md) and documented in [doc/design/](design/).

---

## Destination

A FAT32 volume holding Microsoft's Windows PE image applied flat ([Microsoft's flat-boot layout](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/winpe-install-on-a-hard-drive--flat-boot-or-non-ram)), booted by `nkload` and NK to an interactive `X:\windows\system32>` prompt (**proven on QEMU x86-64 in `x86_64-winpe-flat`**), a physical Dell OptiPlex 3020 SFF, and QEMU arm64 once arm64 Windows binaries can be obtained. Booting an untouched `boot.wim` via `ramdisk.sys` + `wimmount.sys` follows flat boot.

---

## Remaining Phases

```mermaid
flowchart LR
    NOW["Proven Today<br/>Phases 0–12<br/>(FAT32, NTFS, Net, Win32, Flat-Boot WinPE + wpeinit)"] --> P11B["Phase 11b<br/>Untouched boot.wim<br/>(ramdisk + wimmount)"]
    NOW --> H1["Track H1<br/>Bare-Metal OptiPlex 3020<br/>(Real ACPI, PCI, AHCI, Realtek NIC)"]
    P11B --> P13["Phase 13<br/>Full Windows Boot &<br/>Expanded PnP / CLFS KTM"]
    H1 --> H2["Track H2<br/>Second PC (AMD / NVMe)"]
    P13 & H2 --> P14["Phase 14<br/>Production Security &<br/>Hardware Hardening"]
```

| Phase | Scope (What NK Gains) | Measurable Proof (Unmodified Binaries) |
| --- | --- | --- |
| **11b — Untouched `boot.wim` & Realtek NIC** | Boot an untouched `boot.wim` via `ramdisk.sys` + `wimmount.sys` and Realtek NDIS miniport on OptiPlex (flat-boot WinPE with `services.exe`/`svchost`/`winlogon`/`winpeshl`/`wpeinit`/`DrvInst`/`NetSetupSvc`/`E1G6032E.sys` + live DHCP/`ping` is proven on QEMU x86-64 via `x86_64-winpe-flat`) | Untouched `boot.wim` boots to `X:\windows\system32>` with live networking on QEMU and OptiPlex |
| **13 — Full Windows boot & PnP depth** | Normal NTFS system-volume boot to interactive logon; PnP eject/stop/rebalance (driver install via `DrvInst` + `NetSetupSvc` + `PiCMQueryRemove` + `Dev\Query` already runs in WinPE); KTM log records interleaved natively in `clfs.sys` BLF logs | Controlled Windows 10 install reaches logon; previously unseen supported hardware installs via Windows PnP |
| **14 — Production security & hardening** | Code Integrity, Secure Boot integration, mandatory integrity labels & AppContainers, multi-group (>64 CPU) processor groups, DMA bounce buffering & IOMMU isolation | Hardened boot across Intel and AMD PCs (`H2`) without hardware-specific NK patches |

### Parallel Bare-Metal Track (Decoupled from Phase 11)

Physical bring-up exposes real ACPI, PCI, interrupt, and DMA gaps without requiring userspace or graphics:

| Milestone | Hardware Target | Measurable Proof |
| --- | --- | --- |
| **H1** | Dell OptiPlex 3020 SFF (Intel H81, SATA/AHCI via `storahci.sys`, USB xHCI, Realtek GbE) with checked-in reference hardware/PnP inventory | Real ACPI/PCI enumeration and `storahci.sys` + `fastfat.sys` read/write on a sacrificial SATA disk |
| **H2** | Second PC (AMD or NVMe-based) to guard against single-machine overfitting | Unmodified Windows drivers operate storage/peripherals with no hardware-specific NK patches |

### Unscheduled

Absent today, owned by no phase until a scenario needs them ([absent.md](design/absent.md)):
- Sleep states (S3/S4, Modern Standby) and device idle power-down.
- Dynamic clock tick (NK runs a fixed tick).
- `exfat`, `udfs`, `cdfs`, and network redirectors.

### Driver Installation Progression
NK will not write a native INF parser or package manager:
1. **Early physical boot (`H1`–Phase 11):** manually staged boot drivers and registry entries.
2. **Multiple PCs (`H2`):** driver-database records harvested from reference Windows installations.
3. **General hardware (Phase 13):** Microsoft's own userspace PnP installation and Driver Store running on NK.

---

## Corpus Tracking & Measurements

Kernel export coverage across Microsoft's pinned Windows 10 19045.2006 corpus (`fixtures/corpus.toml`) and the five high-priority subsystems (`storport.sys`, `ndis.sys`, `tcpip.sys`, `afd.sys`, `ntfs.sys`) is tracked in [ledger/README.md](../ledger/README.md) (`python3 tools/ledger.py --priority`). Key empirical observations guiding prioritization:
- `hal.dll` in Windows 10 19045 is a pure forwarder shell into `ntoskrnl.exe` — NK serves both names from one image.
- Static import counts understate complexity: `Cc`/`Mm` are a small export count but dominate runtime subtleties (private layouts, dynamic `MmGetSystemRoutineAddress` lookups, IRQL/locking contracts).
- `cmd.exe` and `csrss.exe` do not import `win32k` directly (only `conhost.exe` delay-loads it), whereas stock `wpeinit.exe` exercises PnP and networking initialization.

---

## Open Risks

- **Private layouts & undocumented HAL contracts:** `acpi.sys`, `pci.sys`, and `win32k*.sys` rely on undocumented structs and dispatch tables where public PDBs and observed binary behavior are the only specification.
- **Physical PC & multiqueue NIC hardware depth:** PCIe root-port bridge-window arbitration and multi-queue MSI-X CPU affinity run on QEMU `q35` (`x86_64-pci-bridge-msix`); real hardware still stresses processor groups (>64 CPUs), DMA bounce buffering, cache coherency, and device power transitions.
- **Userspace services & WinPE depth:** Unmodified `services.exe`, `lsass.exe`, `svchost.exe`, `winlogon.exe`, `winpeshl.exe`, `wpeinit.exe`, `DrvInst.exe`, `NetSetupSvc`, `ipconfig.exe`, `ping.exe`, `arp.exe`, `route.exe`, and `nslookup.exe` run end-to-end in flat-boot WinPE (`x86_64-winpe-flat`); untouched `boot.wim` RAM-disk boot and full Windows NTFS logon remain next.
- **Pinned build coupling:** Syscall numbers shifted inside the 19041 family (471 at release, 473 later), so user mode and NK's tables must stay pinned to 10.0.19045.2006.
- **No public arm64 Windows 10 binaries:** arm64 continues to be proven via WDK samples, NK conformance drivers, and architecture-independent Windows oracle transcripts.
- **WinPE licensing & DWM:** WinPE is excluded from test fixtures due to its deployment-kit license (users supply their own licensed WinPE/Windows files). Desktop Window Manager composition (`dwm.exe`) is out of scope for rescue-disk console boot.
- **Fixture identity:** Symbol-server files are pinned by SHA-256 of the served binary in case Microsoft re-signs an image with the same timestamp/size.
- **Security is a dedicated phase (Phase 14):** Early phases optimize for binary compatibility, not defending against malicious drivers or hostile user processes ([SECURITY.md](../SECURITY.md)).
