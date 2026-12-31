# NK design

Architecture, governing principles, address space, boot flow, and index of
subsystem designs. NT itself is not restated here — link directly to
Microsoft's
[kernel driver documentation](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/_kernel/)
and the
[PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format).

Related guides: [BOOT.md](BOOT.md) (UEFI handoff), [LOCKING.md](LOCKING.md)
(IRQL, lock bands, SMP protocols), [ABI.md](ABI.md) (calling conventions,
SEH, PDB layout checks), [TESTING.md](TESTING.md) (gates, harness, oracle),
[ROADMAP.md](ROADMAP.md) (remaining milestones), and
[BOUNDARIES.md](BOUNDARIES.md) (trust and `unsafe` boundaries).

## Scope

NK replaces two binaries of Windows 10 — `ntoskrnl.exe` and `hal.dll` — plus
a UEFI loader (`nkload`) standing in for Microsoft's boot manager and
`winload`.

- Every other kernel-mode component is Microsoft's unmodified binary, loaded
  as a driver: ACPI, PCI, storage, filesystems, KMDF, networking, crypto,
  graphics, and `win32k*.sys`.
- All of user mode is Microsoft's unmodified Windows 10 (build 10.0.19045.2006).
- NK commits and ships zero Windows binaries. Fixtures are fetched from
  Microsoft's symbol server or built from WDK samples in
  [nk-fixtures](https://github.com/jgarzik/nk-fixtures), pinned by SHA-256.

**Why this boundary:** Storport, KMDF, and NDIS isolate almost every hardware
and protocol stack behind a small kernel ABI alongside modular filesystems
and Win32k. NK provides NT kernel and HAL primitives only — never native Rust
replacements for peripheral drivers, filesystems, or protocol stacks. When an
unmodified Windows driver fails on NK, the fix closes the missing kernel
contract.

## Principles

1. **Binary transparency first:** an unmodified Windows 10 (2004–22H2) driver
   cannot tell NK from Windows. Exports, calling conventions, structure
   layouts, IRQLs, and lifetimes outrank internal elegance.
2. **Windows-shaped at the boundary, Rust-native inside:** any structure a
   binary can read matches Windows 10 19045.2006 offsets (`lib/ntabi`). NK's
   private metadata sits beside it, never embedded in an oversized struct.
3. **No fake success:** missing imports reject the driver load and name the
   symbol; unimplemented routines fail per contract or bugcheck by name;
   absent subsystems report "not present" as Windows does.
4. **Windows is the oracle:** behavior is proven when identical tests produce
   identical transcripts on reference Windows 10 19045.2006 and on NK.
5. **Scope follows evidence:** exports exist because a binary in the pinned
   corpus (`ledger/`) imports them.
6. **One pinned build:** user mode, syscall numbers, and private layouts
   target build 10.0.19045.2006.
7. **ACPI hardware discovery on both architectures:** `acpi.sys` and `pci.sys`
   enumerate hardware rather than hardcoded board files.
8. **Clean-room provenance:** built from Microsoft docs, WDK headers/samples,
   public PDB symbols, and black-box observation. Never copy, translate, or
   consult leaked Windows/WRK code, ReactOS, Wine, or proprietary disassembly.
9. **Zero external crates:** written fresh in stable `no_std` Rust.
10. **x86-64 first, arm64 kept portable:** CPU-specific code lives strictly in
    `kernel/arch/{x86_64,aarch64}/`.
11. **Driver memory is foreign:** NK never holds a Rust `&T`/`&mut T` into
    memory a driver can concurrently mutate ([BOUNDARIES.md](BOUNDARIES.md)).

## System architecture

```text
+----------------------------------------------------------------------+
| Ring 3: Unmodified Windows 10 user mode                              |
|   smss · csrss · winlogon · conhost · cmd  -->  ntdll / Win32 DLLs   |
+----------------------------------+-----------------------------------+
                                   | SYSCALL / SYSRETQ
+----------------------------------v-----------------------------------+
| Ring 0: Unmodified Microsoft drivers                                 |
|   win32k/dxgkrnl · ntfs/fastfat/fltmgr/clfs · ndis/tcpip · acpi/pci  |
+----------------------------------+-----------------------------------+
                                   | PE imports · IRPs · Fast I/O
+----------------------------------v-----------------------------------+
| nkkrnl.exe (ntoskrnl.exe + hal.dll)                                  |
|   kernel/syscall  SSDT & Shadow SSDT, PreviousMode, pointer capture  |
|   kernel/export   PE export table, API sets, named traps             |
|   kernel/<subsys> NT subsystems (one directory per subsystem)        |
|   lib/<subsys>    Pure no_std state machines, parsers, lib/ntabi     |
|   kernel/arch/    x86_64 & aarch64 traps, paging, APIC/GIC, SEH, SMP |
+----------------------------------------------------------------------+
```

Top-level layout: `boot/` (`nkload` UEFI loader), `kernel/` (`nkkrnl.exe`
subsystems, arch backends, exports, self-tests), `lib/` (pure `no_std`
logic mirroring kernel subsystems, plus `ntabi` and binary parsers),
`user/` (`no_std` test harnesses run on both NK and Windows), and `tools/`,
`fixtures/`, `ledger/`, `oracle/` for verification.

`lib/` is one source tree compiled two ways. `kernel/main.rs` includes
`lib/mod.rs` as a private module, `crate::lib`, so the compiler sees which of
it the kernel uses and `make clippy` fails on what it does not. The crate
`nk-lib` includes the same files as a public module of the same name, for the
host unit tests, the loader and the tools. `lib/` cannot call the kernel, for
the host build would not compile. Four parts stay crates of their own:
`ntabi`, a catalogue of Windows' ABI in which an unused constant is no fault;
`pod`, whose macros expand to `unsafe` code that a file which forbids it takes
only from another crate; `export`, which `kernel/build.rs` runs; and what the
kernel does not use, which lives with its user (`tools/pdb`). The loader's own
logic is compiled two ways in the same manner: `boot/logic/mod.rs` is a private
module of `nkload` and the crate `nk-boot-logic` for host tests.

An item of `lib/` that a kernel build does not use is deleted, together with
the tests that cover nothing else, unless it is one of these:

- a test's way to look at live code: `#[cfg(test)]`;
- the boot self-tests': `#[cfg(any(test, feature = "selftest"))]`;
- the other architecture's, the loader's or a tool's: `allow(dead_code)` with
  the reason, on the whole module where all of it is.

## Boot flow

```text
UEFI firmware
  --> nkload (boot/): load kernel, drivers, hive, GOP, entropy;
      ExitBootServices -> jump to nk_entry(BootInfo*)
  --> Early kernel (CPU 0, IRQs masked):
      PCR, console, frames, pool, guarded stack, MADT/APIC,
      object types, System process
  --> IRQs enabled: start APs, init namespace & registry
  --> System thread (PASSIVE_LEVEL, prio 8):
      PnP root + HAL PDO -> boot-start drivers in group order
      -> storage & volume mount (C: / SystemRoot)
      -> Ring 3 bootstrap (smss -> csrss/win32k -> winlogon -> cmd)
```

The original boot context becomes CPU 0's idle loop once the System thread
starts.

## Virtual address space

| Range | Contents |
| --- | --- |
| `0x0000_0000_0001_0000` .. `0x0000_7FFF_FFFF_0000` | Per-process user half (`AddressSpace` VAD tree + read-only `KUSER_SHARED_DATA` at `0x7FFE_0000`). System process keeps UEFI runtime regions identity-mapped here (NK never calls `SetVirtualAddressMap`). Page zero stays unmapped. |
| `0xFFFF_8000_0000_0000` + phys | Direct physical map: 2 MiB non-executable blocks (device memory outside RAM). |
| `0xFFFF_F780_0000_0000` | `KUSER_SHARED_DATA` (one page, Windows' fixed kernel VA). |
| `0xFFFF_F800_0000_0000` | `nkkrnl.exe` image: 4 KiB pages with per-section protections. |
| `0xFFFF_F880_0000_0000` .. `0xFFFF_F900_0000_0000` | Dynamic kernel mappings: drivers, read-only image views, guarded stacks, MDL system mappings, cache views. |
| `0xFFFF_F900_0000_0000` .. `0xFFFF_F980_0000_0000` | Per-session space on x86-64 (`PML4[498]`): session views, Win32k heaps, and session driver images (`win32k*.sys`, `cdd.dll`). |

Every non-System process owns its own low-half page-table root (`CR3` sharing
high-half PML4 slots `256..512` from `SYSTEM_CR3` on x86-64; `TTBR0_EL1` on
arm64), handle table, and VAD tree.

## Subsystem design index

Each document under `doc/design/` covers **Purpose and boundary**,
**Architecture and flows**, **Design decisions and invariants**, and
**Departures from Windows**.

### Execution, memory, and core executive

- [Memory](design/memory.md) — frames, PFN, pool, VADs, faults, trimming,
  paging files, and `SEC_IMAGE`.
- [Processors, interrupts, and time](design/processors.md) — per-CPU PCR, AP
  bring-up, IPIs, clocks, entropy, and XSTATE context.
- [Threads, scheduling, and queues](design/threads.md) — preemptive SMP
  scheduler, waits, mutexes, `KQUEUE`, APCs, DPCs, timers, and work items.
- [Processes, jobs, and user-mode bootstrap](design/processes.md) —
  `NtCreateUserProcess`, PEB/TEB, `ntdll` bootstrap, API sets, Ring 3 trap
  return, jobs, and silos.
- [System calls](design/syscalls.md) — `SYSCALL`/`SYSRETQ` flow, SSDT and
  Win32k shadow SSDT, `Nt*`/`Zw*` thunking, and pointer capture.
- [Exceptions and unwinding](design/exceptions.md) — PE `.pdata` unwinding,
  `kcore::seh::call` guards, and Ring 3 VEH/SEH dispatch.
- [Executive primitives](design/executive.md) — push locks, `ERESOURCE`,
  `EX_TIMER`, lookaside/slists, rundown protection, and callbacks.
- [Runtime library](design/rtl.md) — strings, wildcards, trees, bitmaps,
  range lists, and LZNT1/XPRESS compression.

### I/O, storage, filesystems, and transactions

- [I/O manager](design/io.md) — device stacks, VPB mounting, IRP lifecycle,
  fast I/O, direct MDLs, scatter/gather, and RAW filesystem.
- [Cache manager](design/cache.md) — FS/Cc/Mm 3-way flow, shared cache maps,
  VACBs, multi-view `Obcb` pins, LSN log flushing, and lazy writer.
- [File system runtime library](design/fsrtl.md) — Cc/Mm lock acquisition,
  oplocks, byte-range locks, change notify, MCBs, tunneling, and ECPs.
- [Kernel transaction manager](design/transactions.md) — TM/RM/Transaction/
  Enlistment hierarchy, 2PC state machine, and CLFS-native vs direct logs.

### Hardware, platform, PnP, and power

- [HAL and platform mediation](design/hal.md) — HAL dispatch tables, ACPI
  table/PM/AML mediation, UEFI runtime calls, and firmware variables.
- [Devices, PCI, interrupts, and DMA](design/devices.md) — PCI config space,
  MMIO/write-combining, 3-layer interrupt routing, IOMMU, and DMA.
- [Plug and Play](design/pnp.md) — `DevNode` state machine, serialized engine,
  resource rebalance, surprise removal, and notifications.
- [Power management](design/power.md) — S0/D0 policy, `PoRequestPowerIrp`,
  PoFx transitions, and shutdown sequencing.

### Namespace, security, registry, IPC, images, and Win32

- [Objects, references, and handles](design/objects.md) — header/cookie
  layout, `ObRef`, parse procedures, namespace tree, and handle tables.
- [Security](design/security.md) — security descriptor store, SDDL, tokens,
  impersonation, `SeAccessCheck`, MIC, and AppContainer.
- [Registry](design/registry.md) — hive + overlay layering, REGF v1.5 +
  `HvLE` commit, key watches, and `RtlQueryRegistryValues`.
- [ALPC](design/alpc.md) — connection/communication ports, message/section
  passing, reply vs IOCP delivery, and CSR/SMSS/MSRPC integration.
- [Kernel image and exports](design/image.md) — PE kernel on UEFI targets,
  `.pdata` views, and export/API-set resolution.
- [Loading and starting drivers](design/drivers.md) — driver and export
  library lifecycle, stack cookies, and boot ordering.
- [Window system, sessions, and console](design/win32.md) — session space,
  shadow SSDT, `KeUserModeCallback`, GOP/`dxgkrnl`, and console pipeline.
- [Tracing and WMI](design/tracing.md) — lockless ETW provider handles and
  kernel WMI dispatch.
- [System info, WHEA, and diagnostics](design/system.md) — system info class
  policy, WHEA sources, bugchecks, and diagnostic consoles.
- [What is absent](design/absent.md) — absent NT services, exact contract
  answers, and named traps policy.
