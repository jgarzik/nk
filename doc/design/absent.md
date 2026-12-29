# What is absent

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose and boundary

NK's rule is **no fake success**: anything NK does not implement either
returns Windows' documented "not present / not supported" contract answer,
fails closed with `STATUS_NOT_IMPLEMENTED`, or binds a named trap that stops
the machine if reached. This document is the inventory of what is absent
today.

## Absent platform and subsystem capabilities

| Capability | Current status | Tracked in |
| --- | --- | --- |
| Physical bare-metal bring-up | QEMU only so far (Dell OptiPlex 3020 SFF is Track `H1`) | [ROADMAP.md](../ROADMAP.md) |
| Sleep states & device power-down | Always `S0`/`D0`; no S3/S4/Modern Standby or idle power-down | [power.md](power.md) |
| 32-bit / WoW64 & arm64 MS binaries | 64-bit only; Microsoft publishes no arm64 Windows 10 binaries NK may use | [processes.md](processes.md) |
| Secondary filesystems | FAT32, NTFS 3.1, RAW, `npfs`, `msfs`, `ramdisk`, `wimmount`, `wimfsf`, `fbwf` run; `exfat`/`udfs`/`cdfs`/network redirectors unexercised | [io.md](io.md) |
| Dynamic clock tick | Fixed 64 Hz tick; no tickless idle or dynamic timer coalescing | [processors.md](processors.md) |

## Absent kernel services and exact contract answers

Where Windows defines an answer for an absent, disabled, or empty service, NK
returns that exact answer instead of pretending the service exists:

| Absent service | NK's contract answer |
| --- | --- |
| Feature configuration | Every feature reports unconfigured; change notifications register and never fire. |
| Application shim engine | Registration fails as when Windows' shim engine is stopped. |
| Errata manager (`errata.inf`) | Accepts provider registrations (`pci.sys`), logs each queried rule once, and reports rule-does-not-apply (`false`); callbacks never run. |
| Debugging a process | Debug objects exist, and a wait for a debug event times out: no debugger can be attached (`NtDebugActiveProcess`, `NtDebugContinue` and `NtRemoveProcessDebug` return `STATUS_NOT_IMPLEMENTED`). |
| Driver Verifier | Reports nothing verifying (`MmIsDriverVerifying = false`); verifier reports are no-ops. |
| Headless terminal | Cannot be enabled; queries return zeros; output succeeds silently. |
| Secure Kernel / VSL | `SkIsSecureKernel` returns `STATUS_NOT_IMPLEMENTED`; other `Sk*` bugcheck `0x123`; `VslExchangeEntropy` returns `STATUS_DEVICE_NOT_CONNECTED`. |
| Kernel-owned PCW counter sets | `pcw.sys` hosts driver counter sets; NK registers none of the kernel's own counter sets. |
| Hypervisor | Reports only what CPUID advertises (always none on arm64). |
| Quiescent WNF states | Permanent states in `Control\Notifications` exist as empty quiescent states (`sleepstudyhelper.sys`); unlisted states return `STATUS_OBJECT_NAME_NOT_FOUND`. |
| HSTI results | Boot loader hands over none, so `SystemHardwareSecurityTestInterfaceResultsInformation` (166) returns `STATUS_NOT_FOUND` with length 0. |
| TPM & arm64 HW RNG | Reported absent/unsupported in `BootInfo::entropy` per `winload` status codes ([BOOT.md](../BOOT.md)). |
| ARC disk names | `IoCreateArcName` returns `STATUS_NOT_SUPPORTED` (UEFI provides no ARC table). |
| Missing PnP filter images | Filters without a boot image (`EhStorClass`, `volsnap`) log and skip rather than failing device start ([pnp.md](pnp.md)). |
| I/O priority callbacks | `IoRegisterPriorityCallback` claims a slot and sets `DRVO_PRIORITY_CALLBACK`; NK does not adjust I/O priorities so callbacks never fire. |
| Boot video virtual framebuffer | `InbvSetVirtualFrameBuffer` accepts and ignores; `bootgfx` uses the GOP mapping directly. |
| Filter Manager / MUP internal tables | `FsRtlRegisterFltMgrCalls` / `FsRtlRegisterMupCalls` accept registration; NK does not invoke undocumented callbacks from them. |
| ACPI HAL power-management dispatch | `HalInitPowerManagement` accepts `acpi.sys`'s table; NK stays in `S0`/`D0`, so sleep/idle hooks never fire. |
| Parallel cache flush hint | `CcSetParallelFlushFile` accepts and ignores; NK flushes sequentially. |
| Token session reference & session notify | Validates privilege, buffers, and handles and updates `active_console_id` on connect; unqueried state/sequence values are not stored. |
| Warbird `SPCall2` licensing (`SystemPolicyInformation`, class 134) | Validates the 32-byte `SYSTEM_POLICY_INFORMATION` header (`STATUS_INFO_LENGTH_MISMATCH` / `STATUS_BUFFER_TOO_SMALL` per Windows 10 19045.2006); non-empty Warbird-encrypted payloads fail closed with `STATUS_NOT_IMPLEMENTED` because the obfuscated cipher/key schedule is proprietary DRM inside `ntoskrnl.exe`. |

## Named traps (`kernel/export/defs/trap_io.exp`)

When an inbox binary imports a routine in territory NK has not built and does
not reach on current paths, the export is marked `Traps`:

- The import binds so the binary loads, and the ledger counts it strictly as
  `traps` (never `implemented`).
- Calling a trap stops the machine immediately with
  `BUGCHECK: <name>: NK does not implement this routine`.
- Every trap is generated by `lib/export/` so no trap can ever return; an
  imported variable never gets a trap.
- All five priority subsystems (`storport`, `tcpip`, `ndis`, `afd`, `ntfs`)
  and all loaded fixtures have zero traps, except the single intentional trap
  anchor `IoAssignResources` retained for negative-trap tests and mutants
  ([ledger/README.md](../../ledger/README.md)).
