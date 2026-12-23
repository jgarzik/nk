# Devices, PCI, interrupts, and DMA (`io`, `hal`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose and boundary

Covers the hardware resource layer beneath [Plug and Play](pnp.md): PCI
configuration space, MMIO and physical mapping, three-layer device interrupt
routing (controller -> translation -> `KINTERRUPT`), hardware IOMMU DMA and
interrupt remapping, and bus-master DMA (`DMA_OPERATIONS`). Platform ACPI and
UEFI calls live in [hal.md](hal.md). Pure PCI/DMA/IOMMU logic and ACPI
`DMAR`/`IVRS`/`IORT` parsers live in `lib/hal/` and `lib/acpi/`; kernel and
hardware backends live in `kernel/hal/`, `kernel/arch/`, `kernel/memory/`,
`kernel/io/`, and `kernel/kcore/`.

## Architecture and flows

### Three-layer device interrupt pipeline

```text
PnP resource assignment (hal::interrupt::translate / HalAddInterruptRemapping)
  --> Translation layer: raw GSI/MSI -> (DIRQL 3..11, vector, target CPU)
  --> KINTERRUPT chain per vector (lock-free walker gate word)
        first connect unmasks / last disconnect masks controller
  --> Hardware controller (x86-64 I/O APIC + LAPIC MSI / arm64 GICv3 SPI)
  --> IRQ fires -> ISR runs at SynchronizeIrql holding KINTERRUPT.ActualLock
```

## Design decisions and invariants

- **PCI configuration space:** Uses ACPI MCFG ECAM (mapped once as 2 MiB
  device blocks) when present, falling back on x86-64 to `0xCF8`/`0xCFC`
  ports. Requests split into aligned accesses under one `HIGH_LEVEL` lock so
  config space is safe at any IRQL.
- **MMIO, caching, and write-combining:** `MmMapIoSpaceEx` maps 4 KiB pages;
  non-RAM defaults to uncached/device memory, while `MmWriteCombined` uses
  real hardware Write-Combining (`IA32_PAT` PAT1 on x86-64; firmware `MAIR_WC`
  on arm64, used by GOP/`dxgkrnl` framebuffers). Non-write-back RAM overrides
  split direct-map huge pages on demand, track refcounts in `IO_RANGES`
  (rejecting conflicting UC vs WC overrides), flush TLBs/caches across CPUs,
  and restore write-back on final unmap. Unmapping an unknown VA stops with
  `SYSTEM_PTE_MISUSE` (`0xDA`). `MmGetPhysicalAddress` is lock-free.
- **Interrupt routing and `acpi.sys` cooperation:** x86-64 honors MADT ISO
  overrides and allocates aligned legacy MSI blocks (power-of-two up to 16)
  and arbitrary contiguous MSI-X vector runs across IRQL classes; arm64 routes
  GICv3 SPIs by hardware ID. NK honors `acpi.sys`'s FADT SCI placement via
  `HalAddInterruptRemapping`. Shared-vector dispatch follows Windows rules
  (level-triggered stops at first claiming ISR; edge-triggered loops until a
  clean pass) and drains walkers via the lock-free chain gate
  ([LOCKING.md](../LOCKING.md)).
- **Hardware IOMMU (DMA and interrupt remapping):**
  - Auto-enabled whenever firmware advertises ACPI `DMAR` (Intel VT-d SLPT +
    128-bit Queued Invalidation + IRTE with strict `SVT=AllBits` SID checks
    and `FRCD` fault draining), ACPI `IVRS` (AMD-Vi device table, 4-level I/O
    page tables, command completion wait, per-source interrupt tables, event
    log draining), or ACPI `IORT` (ARM SMMUv3 Stage-1 STE/CD/4-level tables +
    command/event queues), unless `iommu=off`. Every backend and parser crate
    is `#![forbid(unsafe_code)]`. A unit has one second to finish a command
    (via the shared stall watchdog): stalling during boot abandons the IOMMU;
    stalling at runtime stops the machine.
  - Unattached devices stay in hardware deny-all/abort state.
    `IoGetDmaAdapter` creates an isolated per-BDF domain — sharing one default
    domain across devices whose `IVHD` alias entries share an
    `input_mapping_id` — with non-identity IOVAs (`[0x8000_0000, 0xF000_0000)`
    for 32-bit+ devices), clears `ADAPTER_INFO_API_BYPASS`, and reports
    `DmaRemappingPolicyCompatible`. Unmapping clears PTEs and synchronously
    invalidates the hardware IOTLB before returning. Firmware reserved regions
    (`RMRR`/`IVMD`) are identity-mapped, carved out of dynamic IOVA space, and
    exposed via `HalQuerySystemInformation`.
  - Under VT-d Interrupt Remapping, IRTEs allocate under `Rank::Iommu` (outer
    to `Rank::InterruptRouting`), I/O APIC and MSI/MSI-X entries use
    remappable format, and IEC flushes via QI. Under AMD-Vi, entries keep
    unremapped wire format and the source's interrupt table gates allowed
    vectors (allocated via `IrHandle::prepare` before `Rank::InterruptRouting`);
    when x2APIC is active and every unit advertises `EFR.GASup` and
    `EFR.XTSup`, AMD-Vi enables `GAEn | XTEn` and writes 128-bit GA/x2APIC
    entries with 32-bit destination APIC IDs (otherwise 32-bit entries carry
    8-bit destinations and APIC IDs `>= 255` leave interrupts unremapped).
    Remapped level-triggered lines finish EOI via the I/O APIC EOI register,
    and interrupts stay unremapped (with a boot-log note) when firmware's
    table omits a source for any I/O APIC.
  - Exports `IoGetIommuInterface` (v1) and `DMA_OPERATIONS` domain callbacks.
- **Bus-master DMA (`DMA_OPERATIONS` v0–v3):** Maps common buffers,
  scatter/gather lists, and map-register transfers through the device's IOMMU
  domain when covered (or physical addresses with automatic bounce pages for
  out-of-reach transfers when no IOMMU covers it). Adjacent reachable pages
  coalesce; `BuildMdlFromScatterGatherList` returns the original MDL when
  unbounced or a partial bounce-PFN MDL when bounced. Adapter-channel
  execution runs synchronously at `DISPATCH_LEVEL` serialized under
  `ChannelState`.

## Departures from Windows

| Area | NK behavior vs. Windows 10 |
| --- | --- |
| ARM SMMUv3 translation stage | Uses Stage-1 translation (matching QEMU SMMUv3 `S1P=1, S2P=0`). |
| arm64 MSI / I/O ports / active-low | No GIC ITS / GICv2m MSI driver, no active-low SPI support, and `HalTranslateBusAddress` fails for I/O ports. |
| System DMA & common-buffer vectors | Legacy ISA system DMA and `AllocateCommonBufferVector` trap by name. |
