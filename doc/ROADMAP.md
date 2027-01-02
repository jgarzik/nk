# Roadmap

Remaining phases from NK's current state to bare-metal PC bring-up, full
Windows NTFS boot, and production hardening.

**Rule of this file:** a phase gets a detailed plan when it starts and leaves
this file once proven. What already runs (Phases 0–12, including flat-boot
and untouched `boot.wim` Windows PE on QEMU x86-64, plus items pulled forward
from Phases 13 and 14) is summarized in [README.md](../README.md) and
documented in [doc/design/](design/).

## Destination

Both a flat-boot FAT32 Windows PE volume
([Microsoft's flat-boot layout](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/winpe-install-on-a-hard-drive--flat-boot-or-non-ram))
and an untouched `boot.wim` + `boot.sdi` RAM disk booted by `nkload` and NK
to an interactive `X:\windows\system32>` prompt on QEMU x86-64 (proven), a
physical Dell OptiPlex 3020 SFF, and QEMU arm64 once arm64 Windows binaries
are available.

## Concentric hardening rings

Hardening progresses from the inside out, one ring at a time. Each ring is
audited across `unsafe`, `Atomic*`, trap/fault boundaries, overflow/validation
edges, mutation tests, and x86-64/arm64 parity before moving outward; issues
spotted in outer rings are logged in [doc/BUGS.md](BUGS.md) rather than
patched ad hoc.

| Ring | Scope | Status | Graduation bar |
| --- | --- | --- | --- |
| **Ring 0: Boot, CPU, traps, IRQL, locks, SEH** | `boot/`, `boot/logic/`, `lib/bootinfo/`, `kernel/arch/`, `kernel/kcore/{irql,spinlock,kspin,interrupt,ipi,seh,percpu}.rs`, `lib/unwind/` | **Graduated** | Full x86-64 + arm64 audit complete; W^X & `BootInfo` validation, LZX truncation & synthetic tests, SMAP/PAN compiler barriers, `#MC` `swapgs`, driver IRQL clamp & MCS queued-lock contention, arm64 `CNTV`/WFI barriers, and dedicated Ring 0 boot/SMAP/PAN/kspin/IRQL/SEH mutants caught. |
| **Ring 1: Scheduler, wait/wake, APC/DPC, MM** | `kernel/kcore/{thread*,wait,apc,dpc,timer*,queue,suspend,expand,mutex,object}.rs`, `kernel/memory/`, `kernel/executive/{pushlock,resource,lookaside,rundown,slist,spinlock,work}.rs` | **Graduated** | Cross-CPU IRP completion wake serialization, commit-limit paging-file growth, unified atomic `ThreadState`, `KQUEUE`/`IoCompletion` block-release concurrency & CPU-scaled work queues, private PFN identity / retained swap / `SEC_IMAGE` standby cache, per-space TLB shootdowns / generation-tagged x86-64 PCID & arm64 ASID / lock-free IPI mailboxes, sharded small/`LARGE_POOL`/`EXEC_POOL` / per-CPU frame magazines / emergency paging reserves / coalescing VA free list, one-shot dynamic clock tick / bounded tickless idle / per-process `NtSetTimerResolution` (oracle-verified), elapsed-time quanta & CPU perf accounting, DPC-level remote preemption / atomic idle-CPU wake claim / load balancing, transitive `PushLock`/`ERESOURCE` PI, unified x86-64 `CpuPolicy` (`CR4.MCE`/`DE`/`PCIDE` on all APs), zero `syscall`/`executive`/`process` upward deps from `kcore`, `#![deny(unsafe_code)]` `vm_ops`/`view_ops`/`thread_ops` decomposition, zero undocumented `_`-param Ring 0/1 exports, `unwind-audit` & `kcore` layering ratchets, `>= 95%` host coverage, and Ring 1 mutants caught. |
| **Ring 2: Security, Object Manager, Process, Syscalls, RTL** | `kernel/syscall/`, `kernel/object/`, `kernel/security/`, `kernel/process/`, `kernel/rtl/` | Next | Capture-once TOCTOU audit on all Ring 3 boundaries, burn down `partial` exports, close unmeasured ACL/SACL/token corners. |
| **Ring 3: I/O, PnP, Storage, Cache/FsRtl, Registry, ALPC** | `kernel/io/`, `kernel/pnp/`, `kernel/cache/`, `kernel/fsrtl/`, `kernel/registry/`, `kernel/alpc/`, `kernel/transaction/` | Pending | IRP cancel/complete invariants, transacted registry isolation, `io.exp` burn-down, bare-metal `H1`/`H2`. |
| **Ring 4: Higher Windows stack** | `kernel/power/`, `kernel/tracing/`, `kernel/hwerror/`, Phase 13 Win10 logon | Pending | Target-driven after Rings 0–3 lock. |

## Remaining phases

```text
Proven today (Phases 0-12 + 11b QEMU)
  +--> Phase 13: Full Windows NTFS boot ----------------------------+
  |                                                                 v
  +--> Track H1: Bare-metal OptiPlex 3020 --> Track H2 (AMD/NVMe) --> Phase 14
                                                                  (Hardening)
```

| Phase | Scope | Measurable proof (unmodified binaries) |
| --- | --- | --- |
| 11b — Realtek NIC on OptiPlex | Realtek NDIS miniport on physical Dell OptiPlex 3020 SFF (QEMU `boot.wim` + `wpeinit` + DHCP/`ping` is proven) | Untouched `boot.wim` boots to `X:\windows\system32>` with live networking on OptiPlex |
| 13 — Full Windows NTFS boot | Normal NTFS system-volume boot to interactive logon (CLFS-native KTM logs, PnP stop/rebalance/eject, and WinPE `DrvInst` are proven) | Controlled Windows 10 install reaches interactive logon |
| 14 — Production security & hardening | Production hardware hardening across physical Intel and AMD PCs: speculative-execution mitigations (IBRS/IBPB/STIBP/MDS/Retbleed), dynamic >896 B XSTATE allocation for AVX-512, and FRED entry support (Code Integrity/Secure Boot, VT-d/AMD-Vi/SMMUv3 IOMMU, and >64-CPU groups are proven on QEMU) | Hardened boot across Intel and AMD PCs (`H2`) without hardware-specific NK patches |

### Parallel bare-metal track

Physical bring-up exposes real ACPI, PCI, interrupt, and DMA gaps without
requiring userspace or graphics:

| Milestone | Hardware target | Measurable proof |
| --- | --- | --- |
| H1 | Dell OptiPlex 3020 SFF (Intel H81, AHCI via `storahci.sys`, xHCI, Realtek GbE) | Real ACPI/PCI enumeration and `storahci.sys` + `fastfat.sys` read/write on a sacrificial SATA disk |
| H2 | Second PC (AMD or NVMe-based) to guard against single-machine overfitting | Unmodified Windows drivers operate storage/peripherals with no hardware-specific NK patches |

### Unscheduled

Absent today, owned by no phase until a scenario needs them
([absent.md](design/absent.md)):

- Sleep states (S3/S4, Modern Standby) and device idle power-down.
- `exfat`, `udfs`, `cdfs`, and network redirectors.

### Driver installation progression

NK will not write a native INF parser or package manager:

1. **Early physical boot (`H1`–Phase 11):** manually staged boot drivers and
   registry entries.
2. **Multiple PCs (`H2`):** driver-database records harvested from reference
   Windows installations.
3. **General hardware (Phase 13):** Microsoft's own userspace PnP
   installation and Driver Store running on NK.

### Phase 13 — Installed NTFS boot

The local `x86_64-win10-ntfs` scenario boots a disposable overlay of a
licensed Windows 10 install through `smss.exe`, `wininit.exe`, Services,
LSASS, `dwm.exe`, `LogonUI.exe`, and `Administrator` AutoAdminLogon
authentication (`S-1-5-21-*-500`). Session arbitration does not yet finish,
so `userinit.exe` does not start ([doc/BUGS.md](BUGS.md)).

## Corpus tracking

Kernel export coverage across the pinned Windows 10 19045.2006 corpus
(`fixtures/corpus.toml`) and the five priority subsystems (`storport.sys`,
`ndis.sys`, `tcpip.sys`, `afd.sys`, `ntfs.sys`) is tracked in
[ledger/README.md](../ledger/README.md) (`python3 tools/ledger.py --priority`).
Key observations guiding prioritization:

- `hal.dll` in Windows 10 19045 is a pure forwarder shell into
  `ntoskrnl.exe` — NK serves both names from one image.
- Static import counts understate complexity: `Cc`/`Mm` are small in import
  count but dominate runtime subtleties (private layouts, dynamic lookups,
  IRQL/locking contracts).
- `cmd.exe` and `csrss.exe` do not import `win32k` directly (only
  `conhost.exe` delay-loads it), whereas `wpeinit.exe` exercises PnP and
  networking initialization.

## Open risks

- **Private layouts and undocumented HAL contracts:** `acpi.sys`, `pci.sys`,
  and `win32k*.sys` rely on undocumented structs and dispatch tables where
  public PDBs and black-box observation are the only specification.
- **Physical hardware depth:** Real hardware stresses cache coherency,
  non-uniform ACPI SRAT topologies, and device power transitions beyond QEMU.
- **Pinned build coupling:** Syscall numbers shifted inside the 19041 family,
  so user mode and NK's tables stay pinned to 10.0.19045.2006.
- **No public arm64 Windows 10 binaries:** arm64 stays proven via WDK
  samples, NK conformance drivers, and architecture-independent oracle
  transcripts.
- **WinPE licensing and DWM:** WinPE/Windows install files are user-supplied
  and excluded from fixtures; DWM composition is out of scope for rescue-disk
  console boot.
- **Security is Phase 14:** Early phases prioritize binary compatibility over
  defending against malicious drivers or hostile user processes
  ([SECURITY.md](../SECURITY.md)).
