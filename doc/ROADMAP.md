# Roadmap

The remaining phases from NK's current state to a full Windows PE rescue disk, bare-metal PC bring-up, and production hardening.

**Rule of this file:** a phase gets a detailed plan when it starts and leaves this file once proven. What already runs (Phases 0–10, Stage 4 networking, plus pulled-forward Phase 12: ACPI/PCI, AHCI/NVMe, FAT32 & NTFS, `mup.sys`, CLFS/KTM, `fs_rec`, `ramdisk`/`wimmount`, KMDF/USB/HID/PS2 `i8042prt`, `kdcom`, NDIS/TCP/IP dual-stack IPv4+IPv6/DHCPv4/DNS/`nsiproxy`/Winsock, `ntdll`/`autochk`/`smss`/`csrss`, writable REGF/`HvLE` hives, ALPC, disk paging files, `dxgkrnl`/`win32k*.sys`, interactive `cmd.exe` + `conhost.exe`, and `aarch64` EL0 user-mode/`svc` parity) is summarized in [README.md](../README.md) and documented in [doc/design/](design/).

---

## Destination

A FAT32 volume holding Microsoft's Windows PE image applied flat ([Microsoft's flat-boot layout](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/winpe-install-on-a-hard-drive--flat-boot-or-non-ram)), booted by `nkload` and NK to an interactive `X:\windows\system32>` prompt on QEMU x86-64, a physical Dell OptiPlex 3020 SFF, and QEMU arm64 once arm64 Windows binaries can be obtained. Booting an untouched `boot.wim` via `ramdisk.sys` + `wimmount.sys` follows flat boot.

---

## Remaining Phases

```mermaid
flowchart LR
    NOW["Proven Today<br/>Phases 0–10 + Phase 12<br/>(FAT32, NTFS, Net, Win32, Console)"] --> P11["Phase 11<br/>WinPE Rescue Disk<br/>(winpeshl, wpeinit, DHCP/DNS/IPv6)"]
    NOW --> H1["Track H1<br/>Bare-Metal OptiPlex 3020<br/>(Real ACPI, PCI, AHCI, Realtek NIC)"]
    P11 --> P13["Phase 13<br/>Full Windows Boot &<br/>Userspace PnP Driver Store"]
    H1 --> H2["Track H2<br/>Second PC (AMD / NVMe)"]
    P13 & H2 --> P14["Phase 14<br/>Production Security &<br/>Hardware Hardening"]
```

| Phase | Scope (What NK Gains) | Measurable Proof (Unmodified Binaries) |
| --- | --- | --- |
| **11 — Rescue disk** | `winpeshl`, local services, stock `wpeinit.exe` over live Stage 4 networking (IPv6 dual-stack, DHCPv4, DNS, and `nsiproxy.sys` are already proven), Realtek NDIS miniport on OptiPlex, and self-test-free release boot images | Flat-boot WinPE reaches `X:\windows\system32>` (offline first, then full stock `wpeinit.exe` with live networking on QEMU and OptiPlex) |
| **13 — Full Windows boot & PnP install** | Normal NTFS system-volume boot to interactive logon; persistent log-backed KTM & crash-replay NTFS `$LogFile`; Microsoft's own userspace PnP device installation & Driver Store | Controlled Windows 10 install reaches logon; previously unseen supported hardware installs via Windows PnP |
| **14 — Production security & hardening** | Full ACL/SD enforcement, Code Integrity, Secure Boot integration, PCI BAR/bridge arbitration, multi-queue MSI-X affinity & processor groups, DMA bounce buffering & IOMMU isolation | Hardened boot across Intel and AMD PCs (`H2`) without hardware-specific NK patches |

### Parallel Bare-Metal Track (Decoupled from Phase 11)

Physical bring-up exposes real ACPI, PCI, interrupt, and DMA gaps without requiring userspace or graphics:

| Milestone | Hardware Target | Measurable Proof |
| --- | --- | --- |
| **H1** | Dell OptiPlex 3020 SFF (Intel H81, SATA/AHCI via `storahci.sys`, USB xHCI, Realtek GbE) with checked-in reference hardware/PnP inventory | Real ACPI/PCI enumeration and `storahci.sys` + `fastfat.sys` read/write on a sacrificial SATA disk |
| **H2** | Second PC (AMD or NVMe-based) to guard against single-machine overfitting | Unmodified Windows drivers operate storage/peripherals with no hardware-specific NK patches |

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
- **Physical PC & multiqueue NIC hardware depth:** Moving from QEMU single-disk AHCI to real hardware stresses PCI bridge-window arbitration, MSI-X affinity, processor groups, DMA bounce buffering, cache coherency, and device power transitions.
- **NTFS crash recovery beyond clean remount:** Current NTFS scenarios prove live read/write/ADS/EA/hardlink/pagefile and verified clean lock/dismount/remount persistence alongside `clfs.sys` and in-memory KTM 2PC; persistent log-backed KTM recovery and unclean `$LogFile` crash replay remain for Phase 13.
- **Pinned build coupling:** Syscall numbers shifted inside the 19041 family (471 at release, 473 later), so user mode and NK's tables must stay pinned to 10.0.19045.2006.
- **No public arm64 Windows 10 binaries:** arm64 continues to be proven via WDK samples, NK conformance drivers, and architecture-independent Windows oracle transcripts.
- **WinPE licensing & DWM:** WinPE is excluded from test fixtures due to its deployment-kit license (users supply their own licensed WinPE/Windows files). Desktop Window Manager composition (`dwm.exe`) is out of scope for rescue-disk console boot.
- **Fixture identity:** Symbol-server files are pinned by SHA-256 of the served binary in case Microsoft re-signs an image with the same timestamp/size.
- **Security is a dedicated phase (Phase 14):** Early phases optimize for binary compatibility, not defending against malicious drivers or hostile user processes ([SECURITY.md](../SECURITY.md)).
