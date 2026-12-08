# What Is Absent

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose & Boundary

NK's core rule is **no fake success**: anything NK does not implement either returns Windows' exact documented "not present / not supported" contract answer, fails closed with `STATUS_NOT_IMPLEMENTED`, or binds a named trap that stops the machine if ever reached. This document is the authoritative inventory of what is absent today.

---

## Absent Platform & Subsystem Capabilities

| Capability | Current Status | Where Tracked |
| --- | --- | --- |
| Physical bare-metal bring-up | QEMU only so far (Dell OptiPlex 3020 SFF is Track `H1`) | [ROADMAP.md](../ROADMAP.md) |
| Desktop Window Manager (`dwm.exe`) | Deferred; `win32kfull.sys` + `BasicDisplay.sys` paint directly to the GOP framebuffer | [win32.md](win32.md) |
| Sleep states & device power-down | Always S0/D0; no S3/S4/Modern Standby or idle power-down | [power.md](power.md) |
| IOMMU & DMA remapping | No IOMMU driver; bus addresses equal physical addresses (Phase 14) | [devices.md](devices.md) |
| Code Integrity & Secure Boot | Deferred to Phase 14 (`SeAccessCheck` enforces DACLs, restricted tokens, MIC mandatory labels, and AppContainer capabilities on UserMode and `OBJ_FORCE_ACCESS_CHECK` opens) | [security.md](security.md) |
| 32-bit / WoW64 & arm64 MS binaries | 64-bit only; Microsoft publishes no arm64 Windows 10 binaries NK may use | [processes.md](processes.md) |
| Secondary filesystems | FAT32, NTFS 3.1, RAW, `npfs`, `msfs`, `ramdisk`, `wimmount`, `wimfsf`, `fbwf` run; `exfat`/`udfs`/`cdfs`/network redirectors unexercised | [io.md](io.md) |
| CLFS-native KTM logs | Log-backed TMs recover from NK's own compact WAL; KTM records interleaved in `clfs.sys` BLF logs are Phase 13 | [transactions.md](transactions.md) |
| Dynamic clock tick & multi-group CPUs | Fixed 64 Hz tick; single processor group (`<= 64` CPUs) | [processors.md](processors.md) |
| PnP eject, stop & rebalance | Surprise removal, orderly query-remove (`PiCMQueryRemove`), `\Device\DeviceApi` (`CMApi` + `Dev\Query`), and live `DrvInst`/`NetSetupSvc` INF installation work; eject/stop/rebalance are Phase 13 | [pnp.md](pnp.md) |

---

## Absent Kernel Services & Exact Contract Answers

Where Windows itself has a defined answer for a service that is absent, disabled, or empty, NK returns that exact answer rather than pretending the service exists:

| Absent Service | NK's Contract Answer | Source |
| --- | --- | --- |
| **Feature configuration** | Every feature reports unconfigured; change notifications register and never fire. | `kernel/rtl/feature.rs` |
| **Product policy / licensing** | Every license value reports unknown; each queried name is logged once. | `kernel/executive/license.rs` |
| **Application shim engine** | Registration fails as when Windows' shim engine is stopped. | `kernel/executive/shim.rs` |
| **Errata manager (`errata.inf`)** | Accepts provider registrations (`pci.sys`), logs each queried rule once, and answers `STATUS_SUCCESS` / rule-does-not-apply (`false`); callbacks never run. | `kernel/executive/em.rs` |
| **Driver Verifier** | Reports nothing verifying (`MmIsDriverVerifying = false`); verifier reports are no-ops. | `kernel/executive/absent.rs` |
| **Headless terminal** | Cannot be enabled; queries return zeros; output succeeds silently. | `kernel/executive/absent.rs` |
| **Secure Kernel / VSL** | `SkIsSecureKernel` returns `STATUS_NOT_IMPLEMENTED`; other `Sk*` bugcheck `0x123`; `VslExchangeEntropy` returns `STATUS_DEVICE_NOT_CONNECTED`. | `kernel/executive/vsl.rs` |
| **Kernel-owned PCW counter sets** | `pcw.sys` hosts driver counter sets; NK registers none of the kernel's own counter sets with it. | `kernel/executive/pcw.rs` |
| **Hypervisor** | Reports only what CPUID advertises (`HviIsAnyHypervisorPresent`; always none on arm64). | `kernel/executive/sysinfo.rs` |
| **Quiescent WNF states** | Permanent states listed in `Control\Notifications` exist as empty quiescent states (`sleepstudyhelper.sys`); unlisted states return `STATUS_OBJECT_NAME_NOT_FOUND`. | `kernel/executive/wnf.rs` |
| **TPM & arm64 HW RNG** | Reported absent/unsupported in `BootInfo::entropy` per `winload` status codes. | [BOOT.md](../BOOT.md) |
| **ARC disk names** | `IoCreateArcName` returns `STATUS_NOT_SUPPORTED` (UEFI provides no ARC table). | `kernel/io/` |
| **Missing PnP filter images** | Filters without a boot image (`EhStorClass`, `volsnap`) are logged and omitted from the device stack rather than failing device start. | [pnp.md](pnp.md) |
| **I/O priority callbacks (`IoRegisterPriorityCallback`)** | Claims a slot and sets `DRVO_PRIORITY_CALLBACK` (matching duplicate-registration errors); NK does not adjust I/O priorities, so callbacks never fire. | `kernel/io/priority.rs` |
| **Boot video virtual framebuffer (`InbvSetVirtualFrameBuffer`)** | Accepts and ignores; `bootgfx` uses the permanent GOP mapping directly. | `kernel/executive/bootgfx.rs` |
| **Filter Manager / MUP kernel-internal callback tables (`FsRtlRegisterFltMgrCalls`, `FsRtlRegisterMupCalls`)** | Accepts registration (`fltmgr.sys`, `mup.sys`); NK does not invoke undocumented internal callbacks from those tables. | `kernel/fsrtl/context.rs`, `kernel/fsrtl/mod.rs` |
| **ACPI HAL power-management dispatch (`HalInitPowerManagement`)** | Accepts `acpi.sys`'s table; NK stays in S0/D0 (`power.md`), so sleep/idle power-management hooks are never invoked. | `kernel/hal/acpi.rs` |
| **Parallel cache flush hint (`CcSetParallelFlushFile`)** | Accepts and ignores; NK flushes files sequentially. | `kernel/cache/mod.rs` |
| **Token session reference (`TokenSessionReference`) & session notification state/seq (`NtNotifyChangeSession`)** | Validates caller privilege, buffers, and handles and updates `active_console_id` on `IO_SESSION_EVENT_CONNECTED`; unqueried state/sequence values are not stored. | `kernel/security/zwtoken.rs`, `kernel/process/session.rs` |

---

## Named Traps (`kernel/export/defs/trap_io.exp`)

When an inbox binary imports a routine in territory NK has not built and does not reach on current paths, the export is marked **`Traps`**:
- The import binds so the binary loads, and the ledger counts it strictly as `traps` (never `implemented`).
- Calling a trap stops the machine immediately with `BUGCHECK: <name>: NK does not implement this routine`.
- Every trap is generated by `lib/export` (`kernel/build.rs`) so no trap can ever return. An imported variable never gets a trap.
- All five high-priority subsystems (`storport.sys`, `tcpip.sys`, `ndis.sys`, `afd.sys`, `ntfs.sys`) and all loaded fixtures have **zero traps**, except the single intentional trap anchor `IoAssignResources` in `kernel/export/defs/trap_io.exp` retained for `x86_64-neg-trap`, `aarch64-neg-trap`, and `trap-does-not-name-itself.mutant` ([ledger/README.md](../../ledger/README.md)).
