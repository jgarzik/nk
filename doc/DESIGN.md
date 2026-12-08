# NK Design

What NK is, the principles that govern it, its high-level architecture, memory map, boot flow, and index of subsystem designs. NT itself is not restated here — link directly to Microsoft's [kernel driver documentation](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/_kernel/) and the [PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format).

Related guides: [BOOT.md](BOOT.md) (UEFI handoff), [LOCKING.md](LOCKING.md) (IRQL, lock bands, SMP protocols), [ABI.md](ABI.md) (calling conventions, SEH, PDB layout verification), [TESTING.md](TESTING.md) (gates, harness, Windows oracle), [ROADMAP.md](ROADMAP.md) (remaining milestones), [UNSAFE.md](UNSAFE.md).

---

## Scope

NK replaces two binaries of Windows 10 — `ntoskrnl.exe` and `hal.dll` — plus a UEFI loader (`nkload`) standing in for Microsoft's boot manager and `winload`.

- Every other kernel-mode component is Microsoft's unmodified binary, loaded as a driver: ACPI, PCI, storage, filesystems, KMDF, networking, crypto, graphics, and `win32k*.sys`.
- All of user mode is Microsoft's unmodified Windows 10 (build 10.0.19045.2006).
- NK commits and ships **zero** Windows binaries. Test fixtures are fetched from Microsoft's symbol server or built from WDK samples in [nk-fixtures](https://github.com/jgarzik/nk-fixtures), pinned by SHA-256.

**Why this boundary:** three Microsoft driver frameworks act as force multipliers at the kernel ABI — **Storport** (SATA, NVMe, SAS, RAID, VirtIO), **KMDF** (USB/HID and modern peripherals), and **NDIS** (Ethernet, Wi-Fi, virtual NICs) — alongside modular filesystems (`fastfat.sys`, `ntfs.sys`) and Win32k. Reimplementing peripheral drivers or protocol stacks in Rust would multiply ABI surfaces and burn years.

**No native peripheral driver reimplementation:** NK implements NT kernel and HAL primitives, never native Rust replacements for TCP/IP, NDIS, Storport, AHCI, NVMe, USB host controllers, ACPI interpreters, NTFS, production GPU drivers, or Linux driver shims (only UEFI bootstrap code, early serial diagnostics, and test fixtures like `nkfs` are exempt). When an unmodified Windows driver fails on NK, the fix is closing the missing kernel contract.

**Destination:** Microsoft's Windows PE rescue disk (flat-boot FAT32 or untouched `boot.wim` RAM disk) booted to `X:\windows\system32>` on QEMU x86-64, a physical Dell OptiPlex 3020 SFF, and QEMU arm64 once arm64 Windows files are available.

---

## Principles

1. **Binary transparency first:** an unmodified Windows 10 (2004–22H2) kernel driver cannot tell NK from Windows. Exports, calling conventions, structure layouts, IRQLs, and lifetime rules outrank internal elegance.
2. **Windows-shaped at the boundary, Rust-native inside:** any structure a binary can read (documented or private) matches Windows 10 19045.2006 field offsets (`lib/ntabi`). NK's private metadata sits beside it, never embedded in an oversized replacement struct. Internal algorithms and tables are NK's to design.
3. **No fake success:** missing imports reject the driver load and name the symbol; unimplemented routines fail per contract or bugcheck by name; absent subsystems (hypervisor, secure kernel, Code Integrity) report "not present" exactly as Windows does.
4. **Windows is the oracle:** behaviour is proven when identical tests produce identical transcripts on reference Windows 10 19045.2006 and on NK.
5. **Scope follows evidence:** exports exist because a binary in the pinned corpus (`ledger/`) imports them.
6. **One pinned build:** user mode, syscall numbers (471 NT + 1,316 Win32k shadow), and private layouts target **10.0.19045.2006**.
7. **ACPI hardware discovery on both architectures:** `acpi.sys` and `pci.sys` enumerate hardware rather than hardcoded board files.
8. **Clean-room provenance:** built from Microsoft docs, WDK headers/samples, public PDB symbols, and observed binary behavior. Never copy, translate, or consult leaked Windows source, WRK, ReactOS, Wine, or proprietary disassembly.
9. **Zero external crates:** written fresh in stable `no_std` Rust.
10. **x86-64 first, arm64 kept portable:** CPU-specific code lives exclusively in `kernel/arch/{x86_64,aarch64}/`. arm64 compiles cleanly on every merged batch (`make clippy-arm`) and boots in `make gate-full`.
11. **Driver memory is foreign:** drivers are trusted to run at Ring 0, but NK never holds a Rust `&T`/`&mut T` into memory a driver can concurrently mutate ([UNSAFE.md](UNSAFE.md)).

---

## System Architecture

```mermaid
flowchart TB
    subgraph USER["Ring 3 — Unmodified Windows 10 User Mode"]
        U_PROC["smss.exe · csrss.exe · winlogon.exe · conhost.exe · cmd.exe · autochk.exe"]
        U_DLL["ntdll.dll · kernelbase/kernel32 · user32/gdi32/win32u · ws2_32/mswsock"]
    end

    subgraph KERN_DRV["Ring 0 — Unmodified Microsoft Drivers"]
        D_SYS["win32k*.sys · dxgkrnl.sys · condrv.sys"]
        D_FS["ntfs.sys · fastfat.sys · fs_rec.sys · fltmgr.sys · clfs.sys · wimmount.sys · ramdisk.sys"]
        D_NET["ndis.sys · netio.sys · tcpip.sys · afd.sys · tdi.sys · fwpkclnt.sys · e1g6032e.sys"]
        D_HW["acpi.sys · pci.sys · storport/storahci/stornvme · wdf01000/usbxhci/hid/kbd · cng/ksecdd"]
    end

    subgraph NK["nkkrnl.exe (ntoskrnl.exe + hal.dll)"]
        SVC["kernel/syscall — SSDT (471) & Shadow SSDT (1,316), PreviousMode, capture"]
        EXP["kernel/export — PE export table, API sets, named traps"]
        SUB["kernel/* — kcore · executive · memory · object · io · cache · fsrtl · pnp · power · process · security · registry · alpc · transaction · rtl · hal · loader · debug"]
        LIB["lib/* — pure no_std state machines, parsers & lib/ntabi layouts (host-tested)"]
        ARCH["kernel/arch/{x86_64,aarch64} — traps, paging, APIC/GIC, context switch, SEH, SMP"]
    end

    U_PROC --> U_DLL
    U_DLL -->|"SYSCALL / SYSRETQ"| SVC
    D_SYS & D_FS & D_NET & D_HW -->|"PE imports · IRPs · Fast I/O · Callbacks"| EXP
    SVC --> SUB
    EXP --> SUB
    SUB --> LIB
    SUB --> ARCH
```

**Source layout:**
- `boot/` — `nkload`, the UEFI loader ([BOOT.md](BOOT.md)).
- `kernel/main.rs` — boot sequence and handoff to the System thread.
- `kernel/arch/{x86_64,aarch64}/` — all CPU-specific code (the only place `#[cfg(target_arch)]` belongs).
- `kernel/<part>/` — one directory per NT subsystem (`kcore`, `executive`, `memory`, `object`, `io`, `cache`, `fsrtl`, `pnp`, `power`, `process`, `security`, `registry`, `alpc`, `transaction`, `rtl`, `tracing`, `hwerror`, `syscall`, `hal`, `loader`, `debug`) plus `kernel/export/`, `kernel/rt.rs`, and `kernel/selftest/`.
- `lib/` — pure `no_std` crates mirroring `kernel/<part>/` plus `ntabi`, `pe`, `pdb`, `unwind`, `apiset`, `nls`, `acpi`, `bootinfo`, `oracle`, `disk`, and `selftest`. Anything that does not touch hardware lives here and runs under host `cargo test`.
- `user/` — `no_std` Rust user-mode test harnesses (`nkt`, `nkwin`, `nkws`, `nkgui`, `nkcon`) run identically on NK and reference Windows 10.
- `tools/`, `fixtures/`, `ledger/`, `oracle/` — gates, QEMU harness, disk verifiers, fixture/corpus fetchers, compatibility ledger, and Windows VM oracle.

---

## Boot Flow (UEFI to User Mode)

```mermaid
flowchart LR
    UEFI["UEFI Firmware"] --> NKLOAD["nkload (boot/)<br/>Load kernel, drivers, hive,<br/>GOP, entropy, ExitBootServices"]
    NKLOAD --> EARLY["nk_entry (kernel/main.rs)<br/>PCR, console, frames, pool,<br/>guarded stack, MADT/APIC"]
    EARLY --> CORE["Core Subsystems<br/>Object types, System process,<br/>interrupts on, APs, namespace, registry"]
    CORE --> SYS["System Thread (PASSIVE, prio 8)<br/>PnP root + HAL PDO,<br/>boot-start drivers in group order"]
    SYS --> VOL["Storage & Volume Mount<br/>acpi -> pci -> storport -> disk<br/>-> partmgr -> volmgr -> C: / SystemRoot"]
    VOL --> USER["Ring 3 Bootstrap (scenarios)<br/>smss.exe -> csrss.exe + win32k*.sys<br/>-> winlogon -> conhost -> cmd.exe"]
```

Early initialization (`kernel/main.rs`) runs on processor 0 with interrupts masked until the PCR, allocator, guarded stack, object types, System process, and idle thread exist; once interrupts are enabled, secondary processors start, the namespace and registry come up, and a priority-8 `PASSIVE_LEVEL` System thread drives PnP enumeration, boot-start services, and either kernel/driver tests or Ring 3 bootstrap (`smss.exe` / `autochk.exe` / `nkt.exe`). The original boot context becomes CPU 0's idle loop.

---

## Virtual Address Space

| Range | Contents |
| --- | --- |
| `0x0000_0000_0001_0000` .. `0x0000_7FFF_FFFF_0000` | Per-process user half (`memory::space::AddressSpace`): VAD tree (private, COW, `PAGE_GUARD`, mapped/image views) and read-only `KUSER_SHARED_DATA` at `0x7FFE_0000`. In the System process only, UEFI runtime regions remain identity-mapped for firmware calls (`NK` never calls `SetVirtualAddressMap`). Page zero is always unmapped. |
| `0xFFFF_8000_0000_0000` + phys | Direct physical map: 2 MiB non-executable blocks (device memory outside RAM). |
| `0xFFFF_F780_0000_0000` | `KUSER_SHARED_DATA` (one page, Windows' fixed kernel VA). |
| `0xFFFF_F800_0000_0000` | `nkkrnl.exe` image: 4 KiB pages with per-section protections. |
| `0xFFFF_F880_0000_0000` .. `0xFFFF_F900_0000_0000` | Dynamic kernel mappings (`memory::map`): driver images, read-only image views, guarded kernel stacks, MDL system mappings, system-cache views. |
| `0xFFFF_F900_0000_0000` .. `0xFFFF_F980_0000_0000` | Per-session space on x86-64 (PML4 slot 498, `memory::session`): session-mapped views, Win32k session heaps, and session driver images (`win32k*.sys`, `cdd.dll` at `0xFFFF_F940_0000_0000..`). |

Every non-System process owns its own low-half page-table root (`CR3` sharing high-half PML4 slots `256..512` from `SYSTEM_CR3` on x86-64; `TTBR0_EL1` on arm64), handle table, and VAD tree.

---

## Subsystem Design Index

Each document under `doc/design/` follows a uniform structure: **Purpose & Boundary**, **Architecture & Flows**, **Key Design Decisions & Invariants**, **Departures from Windows & Limits**, and **Pointers**.

### Execution, Memory & Core Executive
- [Memory (`memory`)](design/memory.md) — Frames, PFN database, kernel pool, VADs, page faults, working-set trimming, mapped-page writer, disk paging files, and `SEC_IMAGE`.
- [Processors, Interrupts & Time (`kcore`, `arch`)](design/processors.md) — Per-CPU PCR, AP bring-up, IPIs, clocks, entropy folding, and extended FPU/XSTATE context.
- [Threads, Scheduling & Queues (`kcore`)](design/threads.md) — Preemptive SMP scheduler, waits, mutexes, `KQUEUE`, APCs, DPCs, timers, stack expansion, and work items.
- [Processes, Jobs & User-Mode Bootstrap (`process`)](design/processes.md) — `NtCreateUserProcess`, PEB/TEB, `ntdll` bootstrap, API-Set Schema v6, Ring 3 trap/APC/exception return, jobs, and silos.
- [System Calls (`syscall`)](design/syscalls.md) — `SYSCALL`/`SYSRETQ` flow, 471-entry SSDT, 1,316-entry Win32k shadow SSDT, `Nt*`/`Zw*` `PreviousMode` thunking, and user pointer capture.
- [Exceptions & Unwinding (`kcore::seh`, `unwind`)](design/exceptions.md) — PE `.pdata` unwinding, `kcore::seh::call` guard taxonomy, and Ring 3 VEH/SEH dispatch.
- [Executive Primitives (`executive`)](design/executive.md) — Push locks, `ERESOURCE`, `EX_TIMER`, lookaside & sequenced lists, rundown protection, and callbacks.
- [Runtime Library (`rtl`)](design/rtl.md) — Strings, stack-only wildcard matching, balanced trees, bitmaps, range lists, and LZNT1/XPRESS compression.

### I/O, Storage, Filesystems & Transactions
- [I/O Manager (`io`)](design/io.md) — Device stacks, VPB mounting, IRP lifecycle (sync/async/APC/IOCP/cancel), fast I/O, direct MDLs, scatter/gather, and RAW filesystem.
- [Cache Manager (`cache`)](design/cache.md) — FS/Cc/Mm 3-way flow, shared cache maps, 256 KiB VACBs, multi-view `Obcb` pins, LSN log flushing, read-ahead, and lazy writer.
- [File System Runtime Library (`fsrtl`)](design/fsrtl.md) — Cc/Mm lock acquisition protocol, oplocks, byte-range locks, directory change notify, MCBs, tunnel caches, ECPs, and overflow threads.
- [Kernel Transaction Manager (`transaction`)](design/transactions.md) — TM/RM/Transaction/Enlistment hierarchy, 2PC state machine, freeze/thaw gating, and in-memory vs persistent-log boundary.

### Hardware, Platform, PnP & Power
- [HAL & Platform Mediation (`hal`)](design/hal.md) — `HalDispatchTable`/`HalPrivateDispatchTable`, ACPI table/PM-register/AML mediation, UEFI runtime calls, and firmware variables.
- [Devices, PCI, Interrupts & DMA (`io`, `hal`)](design/devices.md) — PCI config space, MMIO & write-combining, 3-layer interrupt routing, and `DMA_OPERATIONS`.
- [Plug and Play (`pnp`)](design/pnp.md) — `DevNode` state machine, `ENGINE` serialization, resource assignment, surprise removal, and serialized notifications.
- [Power Management (`power`)](design/power.md) — S0/D0 policy, `PoRequestPowerIrp`, PoFx transitions, and graceful shutdown sequencing.

### Namespace, Security, Registry, IPC, Images & Win32
- [Objects, References & Handles (`object`)](design/objects.md) — Header/cookie layout, `ObRef`, parse procedures, namespace tree, handle tables, and `deletes_at_passive`.
- [Security (`security`)](design/security.md) — Deduplicated security descriptor store, SDDL, tokens & impersonation, `SeAccessCheck`, and privileges.
- [Registry (`registry`)](design/registry.md) — Hive + overlay layering, REGF v1.5 + `HvLE` atomic commit, key watches, and `RtlQueryRegistryValues`.
- [ALPC (`alpc`)](design/alpc.md) — Connection/communication ports, message & section-view passing, synchronous reply vs IOCP delivery, and CSR/SMSS/MSRPC integration.
- [Kernel Image & Exports (`loader`, `export`)](design/image.md) — PE kernel on UEFI targets, `.pdata` image views, export/API-set/ordinal resolution.
- [Loading & Starting Drivers (`loader`, `io::service`)](design/drivers.md) — Driver and export-library load/start/unload lifecycle, stack cookies, and boot service ordering.
- [Window System, Sessions & Console (`win32k`, `condrv`)](design/win32.md) — Session PML4[498] space, shadow SSDT, `KeUserModeCallback`, GOP/`dxgkrnl` display, and interactive `condrv` + `conhost` + USB HID pipeline.
- [Tracing & WMI (`tracing`, `io::wmi`)](design/tracing.md) — Lockless ETW provider handles and kernel-internal WMI query dispatch.
- [System Info, WHEA & Diagnostics (`executive::sysinfo`, `hwerror`, `debug`)](design/system.md) — `NtQuery/SetSystemInformation` policy, WHEA error sources, bugchecks, and debug output.
- [What Is Absent](design/absent.md) — Stubbed/absent NT services, exact contract answers, and named traps policy.
