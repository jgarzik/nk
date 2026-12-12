# Roadmap

The remaining phases from NK's current state to bare-metal PC bring-up, full Windows NTFS boot, and production hardening.

**Rule of this file:** a phase gets a detailed plan when it starts and leaves this file once proven. What already runs (Phases 0–12, including flat-boot Windows PE 19041.1 and untouched `boot.wim` RAM-disk boot with stock `wpeinit.exe` and live DHCP/ICMP networking on QEMU x86-64, plus items pulled forward from Phases 13 and 14) is summarized in [README.md](../README.md) and documented in [doc/design/](design/).

---

## Destination

Both a flat-boot FAT32 Windows PE volume ([Microsoft's flat-boot layout](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/winpe-install-on-a-hard-drive--flat-boot-or-non-ram), **proven on QEMU x86-64 in `x86_64-winpe-flat`**) and an untouched `boot.wim` + `boot.sdi` RAM disk (`ramdisk.sys` + `ntfs.sys` + `fltmgr.sys` + `wimfsf.sys` + `fbwf.sys`, **proven on QEMU x86-64 in `x86_64-winpe-wim`**) booted by `nkload` and NK to an interactive `X:\windows\system32>` prompt, a physical Dell OptiPlex 3020 SFF, and QEMU arm64 once arm64 Windows binaries can be obtained.

---

## Remaining Phases

```mermaid
flowchart LR
    NOW["Proven Today<br/>Phases 0–12 + 11b QEMU<br/>(FAT32, NTFS, Net, Win32, Flat &amp; boot.wim WinPE)"] --> P13["Phase 13<br/>Full Windows NTFS Boot"]
    NOW --> H1["Track H1<br/>Bare-Metal OptiPlex 3020<br/>(Real ACPI, PCI, AHCI, Realtek NIC)"]
    H1 --> H2["Track H2<br/>Second PC (AMD / NVMe)"]
    P13 & H2 --> P14["Phase 14<br/>Production Security &amp;<br/>Hardware Hardening"]
```

| Phase | Scope (What NK Gains) | Measurable Proof (Unmodified Binaries) |
| --- | --- | --- |
| **11b — Realtek NIC on OptiPlex** | Realtek NDIS miniport on physical Dell OptiPlex 3020 SFF (QEMU untouched `boot.wim` RAM-disk boot with `ramdisk.sys` + `ntfs.sys` + `fltmgr.sys` + `wimfsf.sys` + `fbwf.sys` + `wpeinit` + live DHCP/`ping` is proven via `x86_64-winpe-wim`) | Untouched `boot.wim` boots to `X:\windows\system32>` with live networking on OptiPlex |
| **13 — Full Windows NTFS boot** | Normal NTFS system-volume boot to interactive logon (CLFS-native KTM BLF logs with dedicated & multiplexed `clfs.sys` stream interleaving are proven via `x86_64-clfs-ktm`; PnP stop, dynamic resource rebalance including PCI bridge-window expansion, and full eject/removal closures are proven via `x86_64-pnp-rebalance-eject`, `x86_64-pnp-pci-rebalance`, and `aarch64-pnp-rebalance-eject`; driver install via `DrvInst` + `NetSetupSvc` + `PiCMQueryRemove` + `Dev\Query` runs in WinPE) | Controlled Windows 10 install reaches interactive logon |
| **14 — Production security & hardening** | Production hardware hardening across physical Intel and AMD PCs (Code Integrity & UEFI Secure Boot are proven via `x86_64-ci` / `aarch64-ci`, Intel VT-d DMA + Interrupt Remapping (IRTE + Queued Invalidation + strict IOAPIC/MSI SID verification), AMD-Vi DMA + interrupt remapping and ARM SMMUv3 strict per-device DMA remapping via `x86_64-iommu*` / `x86_64-amdvi*` / `aarch64-iommu`, and multi-group >64 CPU processor groups via `x86_64-multigroup` / `aarch64-multigroup` / `x86_64-smp68`) | Hardened boot across Intel and AMD PCs (`H2`) without hardware-specific NK patches |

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

### Phase 13 — Installed NTFS boot

NK seeds `SystemDrive` in the first process environment so services can
expand paths such as `%SystemDrive%\ProgramData`. The Windows 10 NTFS probe
shows expansion to `C:`. The untouched WinPE WIM scenario verifies `X:` in
stock `cmd.exe` and checks the E1G60 driver, DHCP, and ICMP.

The local `x86_64-win10-ntfs` scenario boots a disposable overlay of the
licensed Windows 10 install. It checks that `smss.exe` starts, `wininit.exe`
launches Services and LSASS, the DWM process launched by Winlogon opens
its own primary token with `TOKEN_QUERY` from user mode, and Winlogon
launches `LogonUI.exe`, which stays up while the services after it start.
DWM needs `SystemRecommendedSharedDataAlignment` during startup; the
Windows 10 oracle returns the alignment in a four-byte value. LogonUI
needs `MsgWaitForMultipleObjectsEx` to wait: `win32kfull.sys` implements it
with `ObWaitForMultipleObjects` on the caller's handles and the thread's
input completion port.

The logon itself is not made: `userinit.exe` does not start
([doc/BUGS.md](BUGS.md)).

---

## Corpus Tracking & Measurements

Kernel export coverage across Microsoft's pinned Windows 10 19045.2006 corpus (`fixtures/corpus.toml`) and the five high-priority subsystems (`storport.sys`, `ndis.sys`, `tcpip.sys`, `afd.sys`, `ntfs.sys`) is tracked in [ledger/README.md](../ledger/README.md) (`python3 tools/ledger.py --priority`). Key empirical observations guiding prioritization:
- `hal.dll` in Windows 10 19045 is a pure forwarder shell into `ntoskrnl.exe` — NK serves both names from one image.
- Static import counts understate complexity: `Cc`/`Mm` are a small export count but dominate runtime subtleties (private layouts, dynamic `MmGetSystemRoutineAddress` lookups, IRQL/locking contracts).
- `cmd.exe` and `csrss.exe` do not import `win32k` directly (only `conhost.exe` delay-loads it), whereas stock `wpeinit.exe` exercises PnP and networking initialization.

---

## Open Risks

- **Private layouts & undocumented HAL contracts:** `acpi.sys`, `pci.sys`, and `win32k*.sys` rely on undocumented structs and dispatch tables where public PDBs and observed binary behavior are the only specification.
- **Physical PC & multiqueue NIC hardware depth:** PCIe root-port bridge-window arbitration, multi-queue MSI-X CPU affinity, and multi-group (>64 CPU) processor topologies run on QEMU (`x86_64-pci-bridge-msix`, `x86_64-multigroup`, `aarch64-multigroup`, `x86_64-smp68`); real hardware still stresses cache coherency, non-uniform ACPI SRAT topologies, and device power transitions.
- **Userspace services & WinPE depth:** Unmodified `services.exe`, `lsass.exe`, `svchost.exe`, `winlogon.exe`, `winpeshl.exe`, `wpeinit.exe`, `DrvInst.exe`, `NetSetupSvc`, `ipconfig.exe`, `ping.exe`, `arp.exe`, `route.exe`, and `nslookup.exe` run end-to-end in both flat-boot WinPE (`x86_64-winpe-flat`) and untouched `boot.wim` RAM-disk WinPE (`x86_64-winpe-wim`); full Windows NTFS logon remains next.
- **Pinned build coupling:** Syscall numbers shifted inside the 19041 family (471 at release, 473 later), so user mode and NK's tables must stay pinned to 10.0.19045.2006.
- **No public arm64 Windows 10 binaries:** arm64 continues to be proven via WDK samples, NK conformance drivers, and architecture-independent Windows oracle transcripts.
- **WinPE licensing & DWM:** WinPE is excluded from test fixtures due to its deployment-kit license (users supply their own licensed WinPE/Windows files). Desktop Window Manager composition (`dwm.exe`) is out of scope for rescue-disk console boot.
- **Fixture identity:** Symbol-server files are pinned by SHA-256 of the served binary in case Microsoft re-signs an image with the same timestamp/size.
- **Security is a dedicated phase (Phase 14):** Early phases optimize for binary compatibility, not defending against malicious drivers or hostile user processes ([SECURITY.md](../SECURITY.md)).
