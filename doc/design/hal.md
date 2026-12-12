# HAL & Platform Mediation (`hal`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose & Boundary

In Windows 10 19045, `hal.dll` is a forwarder shell into `ntoskrnl.exe`; NK serves both names from one image (`nkkrnl.exe`). `hal` mediates platform firmware, ACPI tables and fixed hardware registers, AML I/O port sandboxing, HAL dispatch tables (`HalDispatchTable`, `HalPrivateDispatchTable`, and the HAL ACPI table), interrupt-target queries, and UEFI runtime services (`GetVariable`/`SetVariable`, `ResetSystem`).

- **Pure logic (`lib/acpi/`, `lib/hal/`):** ACPI table lookup (`lookup.rs`), FADT PM register-block decoding (`pm_registers.rs`), DMAR/IVRS/IORT IOMMU table parsers (`dmar.rs`, `ivrs.rs`, `iort.rs`), x86 ACPI device interrupt rules (`nk_hal::x86`), and IOMMU core (`nk_hal::iommu`).
- **Kernel glue (`kernel/hal/`, `kernel/executive/firmware.rs`):** `dispatch.rs`, `acpi.rs`, `pm.rs`, `bus.rs`, `sysinfo.rs`, `target.rs`, `query.rs`, `platform.rs`, `interrupt.rs`, `iommu.rs`, `firmware.rs`.

---

## Architecture & Flows

### `acpi.sys` & `pci.sys` HAL Handshake

```mermaid
sequenceDiagram
    participant HAL as NK HAL (kernel/hal)
    participant ACPI as acpi.sys (ACPI_HAL\PNP0C08\0)
    participant PCI as pci.sys

    HAL->>HAL: Boot: report ROOT\ACPI_HAL\0000 -> enumerate ACPI_HAL\PNP0C08\0
    ACPI->>HAL: HalInitPowerManagement(acpi_table) via HalPrivateDispatchTable
    HAL-->>ACPI: Returns HAL ACPI table (HalAcpiGetTable, HalAcpiGetAllTables, PM blocks, PCI config)
    ACPI->>HAL: HalAcpiMachineStateInit(sleep_states) -> returns APIC (x64) / GICv3 (arm64) for _PIC
    ACPI->>HAL: HalQuerySystemInformation -> AML blocked I/O port list + PCI 0xCF8/0xCFC proxy handler
    ACPI->>HAL: HalAddInterruptRemapping (FADT SCI placement) & HalGetInterruptTargetInformation
    PCI->>HAL: HalPciInterfaceRead/WriteConfig, HalGetMessageRoutingInfo, IOMMU reserved-regions query (class 40)
```

---

## Key Design Decisions & Invariants

- **Dispatch tables (`kernel/hal/dispatch.rs`):** `HalDispatchTable` and `HalPrivateDispatchTable` match the pinned kernel's versions, sizes, and PDB-checked slot orders. Every unimplemented slot holds a named trap (`Hal[Private]DispatchTable[<slot>]`). Slots are read atomically on each use because bus drivers can hook/replace entries at runtime.
- **ACPI table & PM register mediation (`kernel/hal/{acpi,pm}.rs`):**
  - `HalAcpiGetTable` / `HalGetCachedAcpiTable` locate firmware tables by signature (`RSDT`/`XSDT` alias the active root; `DSDT` resolves through the FADT). `HalAcpiGetAllTables` caches the non-root table list once.
  - `kernel/hal/pm.rs` exposes the FACS and FADT fixed PM register blocks in Windows' slot order (32-bit ports pre-rev 5, extended GAS addresses from rev 5+, none on hardware-reduced platforms), mapping the full FADT/GAS block length (minimum 8 bytes) and bounds-checking read/write offsets against the mapped length.
  - `HalQuerySystemInformation` supplies `acpi.sys` with the x86-64 AML-protected port list (PIC, PIT, RTC, DMA controllers) plus a HAL proxy routine intercepting AML accesses to PCI `0xCF8`/`0xCFC` so AML goes safely through NK's locked PCI config path (arm64 returns an empty port list).
- **Interrupt & processor identity queries (`kernel/hal/{target,query}.rs`):**
  - `HalGetInterruptTargetInformation`, `HalGetProcessorIdByNtNumber`, `HalConvertDeviceIdtToIrql`, and `HalGetMessageRoutingInfo` expose physical-destination APIC IDs (x86-64) or 32-bit `MPIDR` affinities (arm64); MSI/MSI-X message addresses/data use Intel VT-d remappable-format IRTE routing with strict per-BDF SID verification when VT-d Interrupt Remapping is active; under AMD-Vi, and with no interrupt remapping, they are the direct format, which AMD-Vi checks against the sending device's own table.
  - Secondary interrupt controllers (e.g., GPIO behind another IRQ) are absent: `HalIsInterruptTypeSecondary` returns false and secondary-interrupt queries return Windows' absent failure status.
  - `HalGetMemoryCachingRequirements` reports an empty firmware caching table.
- **UEFI runtime & firmware variables (`kernel/hal/variables.rs`, `kernel/executive/firmware.rs`):**
  - All UEFI runtime calls (`ResetSystem`, `GetTime`, `GetVariable`, `SetVariable`, `QueryVariableInfo`) run through `arch::firmware_call`, saving/restoring FPU/SIMD state via aligned `arch::XSaveArea` (x86-64; `q0..q31` + `FPCR`/`FPSR` on arm64) and switching to the System `arch::PageTableRoot` where UEFI runtime regions are identity-mapped ([BOOT.md](../BOOT.md)).
  - DMA adapter channels and uncached common-buffer aliases (`kernel/hal/dma.rs`) use RAII owners (`MapRegisters(PoolBox<Registers>)` holding `OwnedFrame` bounce slots and `UncachedCommon`), and read optional driver-supplied address/cache bounds by value via `read_unaligned()` without forming references into driver memory.
  - Variable services serialize under a `PASSIVE_LEVEL` `PushLock` (never a `DISPATCH_LEVEL` spinlock), pin the caller to CPU 0 (BSP) for the duration of the firmware call, reject `UserMode` callers on the kernel-only `Nt{Get,Query}EnvironmentVariable*Ex` exports with `STATUS_PRIVILEGE_NOT_HELD`, and stage caller buffers into non-paged kernel memory before switching CR3. `ZwSetSystemInformation(75)` records ACPI firmware-table providers (`acpi.sys`).
- **Boot-visible HAL/KD variables (`kernel/debug/variables.rs`):** `Mm64BitPhysicalAddress = true`, `InitSafeBootMode = 0`, `KdDebuggerEnabled = false`, `KdDebuggerNotPresent = true`, and `KdComPortInUse` publishes NK's serial console port so `acpi.sys` and `serial.sys` never claim COM1.

---

## Departures from Windows & Limits

| Area | NK Behavior vs. Windows 10 |
| --- | --- |
| ACPI table copies | `HalAcpiGetTable` / `HalAcpiGetAllTables` hand back pointers to the firmware tables directly rather than pool copies. |
| Sleep state registration | `HalAcpiMachineStateInit` returns the `_PIC` model without registering sleep handlers (NK stays in S0 and powers off via UEFI `ResetSystem`). |
| PCI-config-space PM blocks | Not supported (I/O port and MMIO FADT register blocks only). |
| `ACPI_HAL\PNP0C08\0` interfaces | Hands out none of the 3 bus/CMOS/DMA-coherency interfaces Windows' HAL exposes; arm64 ACPI PDO has no hardcoded interrupt rule yet. |
| arm64 `MPIDR` > 32 bits | Bugchecks if an arm64 processor affinity exceeds 32 bits (no arm64 Windows kernel to verify encoding). |

---

## Pointers

- Pure logic: `lib/acpi/`, `lib/hal/`, `lib/ntabi/hal.rs`
- Kernel implementation: `kernel/hal/` (`dispatch.rs`, `acpi.rs`, `pm.rs`, `bus.rs`, `sysinfo.rs`, `target.rs`, `query.rs`, `platform.rs`, `interrupt.rs`, `iommu.rs`), `kernel/arch/x86_64/{iommu,vtd,amdvi}.rs`, `kernel/executive/firmware.rs`
