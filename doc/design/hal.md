# HAL and platform mediation (`hal`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose and boundary

In Windows 10 19045, `hal.dll` is a forwarder shell into `ntoskrnl.exe`; NK
serves both names from one image (`nkkrnl.exe`). `hal` mediates platform
firmware, ACPI tables and fixed PM registers, AML I/O port sandboxing, HAL
dispatch tables (`HalDispatchTable`, `HalPrivateDispatchTable`, HAL ACPI
table), interrupt-target queries, and UEFI runtime services. Pure ACPI/DMAR/
IVRS/IORT parsers and platform rules live in `lib/acpi/` and `lib/hal/`;
kernel glue lives in `kernel/hal/` and `kernel/executive/firmware.rs`.

## Architecture and flows

### `acpi.sys` and `pci.sys` HAL handshake

```text
Boot: HAL reports ROOT\ACPI_HAL\0000 -> enumerates ACPI_HAL\PNP0C08\0 (acpi.sys)
  acpi.sys --> HalInitPowerManagement   -> receives HAL ACPI table & PM blocks
  acpi.sys --> HalAcpiMachineStateInit  -> receives APIC (x64) / GICv3 (arm64) for _PIC
  acpi.sys --> HalQuerySystemInformation-> AML blocked I/O ports + PCI 0xCF8/0xCFC proxy
  acpi.sys --> HalAddInterruptRemapping -> FADT SCI placement & interrupt targets
  pci.sys  --> HalPciInterface* / HalGetMessageRoutingInfo / IOMMU reserved regions
```

## Design decisions and invariants

- **Dispatch tables:** `HalDispatchTable` and `HalPrivateDispatchTable` match
  the pinned kernel's versions, sizes, and PDB-checked slot orders. Every
  unimplemented slot traps by name (`Hal[Private]DispatchTable[<slot>]`).
  Slots read atomically on each use because bus drivers may hook entries at
  runtime.
- **ACPI table and PM register mediation:** `HalAcpiGetTable` /
  `HalGetCachedAcpiTable` look up tables by signature (`RSDT`/`XSDT` alias
  the active root; `DSDT` resolves through the FADT). Fixed PM register blocks
  match Windows' slot order (32-bit ports pre-rev 5, extended GAS from rev 5+,
  none on hardware-reduced platforms) and bounds-check accesses against the
  mapped length. `HalQuerySystemInformation` gives `acpi.sys` the x86-64
  AML-protected port list plus a proxy handler routing AML PCI `0xCF8`/`0xCFC`
  accesses through NK's locked PCI config path (empty port list on arm64).
- **Interrupt and processor identity queries:** Expose physical APIC IDs
  (x86-64) or 32-bit `MPIDR` affinities (arm64). Under Intel VT-d Interrupt
  Remapping, MSI/MSI-X messages use remappable IRTE format with strict per-BDF
  SID checks; under AMD-Vi or without IR, they use direct format (validated by
  AMD-Vi against each source's interrupt table). Secondary interrupt
  controllers are absent (`HalIsInterruptTypeSecondary` returns false).
- **UEFI runtime and firmware variables:** All UEFI runtime calls run through
  `arch::firmware_call`, saving FPU/SIMD state and switching to the System
  page-table root where UEFI runtime regions are identity-mapped
  ([BOOT.md](../BOOT.md)). Variable services serialize under a `PASSIVE_LEVEL`
  `PushLock`, pin to CPU 0, reject `UserMode` on kernel-only
  `Nt{Get,Query}EnvironmentVariable*Ex` with `STATUS_PRIVILEGE_NOT_HELD`, and
  stage caller buffers into non-paged memory before switching `CR3`.
  `ZwSetSystemInformation(75)` registers ACPI firmware-table providers.
- **Boot-visible HAL/KD variables:** `Mm64BitPhysicalAddress = true`,
  `InitSafeBootMode = 0`, `KdDebuggerEnabled = false`,
  `KdDebuggerNotPresent = true`, and `KdComPortInUse` publishes NK's serial
  console port so `acpi.sys` and `serial.sys` never claim COM1.

## Departures from Windows

| Area | NK behavior vs. Windows 10 |
| --- | --- |
| ACPI table copies | Returns pointers to firmware tables directly rather than pool copies. |
| Sleep state registration | `HalAcpiMachineStateInit` returns `_PIC` without registering sleep handlers (NK stays in S0). |
| PCI-config PM blocks | Unsupported (I/O port and MMIO FADT register blocks only). |
| `ACPI_HAL\PNP0C08\0` interfaces | Exposes none of the 3 bus/CMOS/DMA-coherency interfaces; arm64 ACPI PDO has no hardcoded interrupt rule yet. |
| arm64 `MPIDR` > 32 bits | Bugchecks if an arm64 processor affinity exceeds 32 bits. |
