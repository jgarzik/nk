# Devices, PCI, Interrupts & DMA (`io`, `hal`)

Part of NK's design ([DESIGN.md](../DESIGN.md)): the principles there apply.

## Purpose & Boundary

Covers the hardware-facing resource layer beneath [Plug and Play](pnp.md): PCI configuration space, MMIO / physical memory mapping, three-layer device interrupt routing (controller -> translation -> `KINTERRUPT`), and bus-master DMA (`DMA_OPERATIONS`). Platform ACPI/HAL dispatch tables and UEFI runtime calls live in [hal.md](hal.md).

- **Pure logic (`lib/hal/`, `lib/acpi/`):** PCI aligned access splitting (`pci.rs`), DMA bounce/scatter-gather arithmetic (`dma.rs`), IOMMU IOVA allocation and Intel VT-d / AMD-Vi / ARM SMMUv3 descriptor/table logic (`lib/hal/iommu.rs`), totality-linted ACPI `DMAR`/`IVRS`/`IORT` parsers (`lib/acpi/{dmar,ivrs,iort}.rs`), physical address bounds (`lib/memory/frames.rs`).
- **Kernel glue:** `kernel/hal/{pci,interrupt,dma,iommu}.rs`, `kernel/arch/x86_64/{iommu,vtd,amdvi}.rs`, `kernel/arch/aarch64/smmu.rs`, `kernel/memory/{io,contig}.rs`, `kernel/io/{interrupt,mdl}.rs`, `kernel/kcore/kinterrupt.rs`.

---

## Architecture & Flows

### Three-Layer Device Interrupt Pipeline

```mermaid
flowchart LR
    PNP["PnP Resource Assignment"] -->|"hal::interrupt::translate()<br/>(or acpi.sys HalAddInterruptRemapping)"| TR["Translation Layer (hal/interrupt.rs)<br/>Raw GSI/MSI -> (DIRQL 3..11, Vector, Target CPU)<br/>Recorded in io::interrupt::assign"]
    TR -->|"IoConnectInterrupt{,Ex}"| OBJ["Interrupt Objects (kernel/kcore/kinterrupt.rs)<br/>KINTERRUPT chain per vector<br/>Lock-free walker gate word"]
    OBJ -->|"First connect unmasks /<br/>Last disconnect masks"| HW["Hardware Controller (kernel/arch)<br/>x86-64: I/O APIC + Local APIC MSI<br/>arm64: GICv3 SPIs"]
    HW -->|"IRQ fires on target CPU"| ISR["Run ISR at SynchronizeIrql<br/>holding KINTERRUPT.ActualLock"]
```

---

## Key Design Decisions & Invariants

- **PCI configuration space (`kernel/hal/pci.rs`):** Uses ACPI MCFG memory-mapped ECAM (4 KiB/function, mapped once at boot as 2 MiB device blocks) when available, falling back on x86-64 to `0xCF8`/`0xCFC` ports (256 B, segment 0). Requests split into aligned register accesses (`nk_hal::pci::pieces`) under one `HIGH_LEVEL` lock so config space is safe at any IRQL. `HalGet/SetBusDataByOffset` serve `PCIConfiguration` only and pack `(segment << 8) | bus` in `BusNumber`.
- **MMIO, caching & write-combining (`kernel/memory/io.rs`, `map.rs`, `contig.rs`):**
  - `MmMapIoSpaceEx` maps 4 KiB pages in the dynamic region; non-RAM addresses default to strict uncached/device memory, while explicit **`MmWriteCombined`** uses real hardware Write-Combining — `IA32_PAT` PAT1 (`PWT=1, PCD=0`, programmed in `kernel/arch/x86_64/cpu.rs`) on x86-64 and firmware's `MAIR_EL1` write-combining attribute index (`MAIR_WC`) on arm64 (used by UEFI GOP / `dxgkrnl` framebuffers). Non-write-back RAM mappings split direct-map huge pages on demand, update the direct-map PTEs to the same cache type under refcounted `IO_RANGES` tracking (rejecting conflicting UC vs WC overrides), flush TLBs + caches across all CPUs, and restore write-back on final unmap. Kernel MMIO callers hold bounded `memory::io::Mmio` / RAII `IoMapping` capabilities.
  - Unmapping verifies the range lies wholly inside a recorded dynamic allocation before touching PTEs (stopping with `SYSTEM_PTE_MISUSE` 0xDA on mismatch, matching `MiReleasePtes`).
  - `MmGetPhysicalAddress` is lock-free (safe at any IRQL) via direct-map arithmetic or atomic page-table walks.
  - Contiguous allocations (`kernel/memory/contig.rs`) allocate zeroed, non-executable, physically contiguous pages within caller bounds (`Within`) accounted as pool.
- **Interrupt routing & `acpi.sys` arbiter cooperation (`kernel/hal/interrupt.rs`, `kernel/kcore/kinterrupt.rs`):**
  - `hal::interrupt::STATE` owns `arch::LineController` (I/O APIC MMIO array on x86-64, GICv3 distributor `Mmio` on arm64) and `hal::pci::CONFIG` owns `arch::PciPorts` and ECAM `Mmio` windows, enforcing hardware register serialization via `&mut self`.
  - x86-64 maps MADT ISO overrides on I/O APICs and allocates consecutive aligned vectors for legacy MSI (power-of-two up to 16) as well as arbitrary contiguous vector counts across IRQL classes for multi-queue MSI-X (`VectorMap::take_contiguous`). arm64 routes GICv3 SPIs by hardware ID.
  - Although NK assigns device interrupts directly, `acpi.sys` invokes its own arbiter for the FADT SCI via `HalAddInterruptRemapping`; NK honors that placement (`hal::interrupt::assign_line`) and stores it so `IoConnectInterruptEx` (line, message, or fully specified) connects cleanly.
  - Shared-vector dispatch follows Windows rules (level-triggered stops at first claiming ISR; edge-triggered loops until a clean pass). Disconnection drains walkers via the lock-free chain gate ([LOCKING.md](../LOCKING.md)).
- **Hardware IOMMU, DMA & Interrupt Remapping (`kernel/hal/iommu.rs`, `kernel/arch/x86_64/{iommu,vtd,amdvi}.rs`, `kernel/arch/aarch64/smmu.rs`, `lib/hal/iommu.rs`, `lib/acpi/{dmar,ivrs,iort}.rs`):**
  - Auto-enabled whenever firmware advertises ACPI `DMAR` (Intel VT-d 3/4-level Second-Level Page Tables, 128-bit Queued Invalidation, Interrupt Remapping Table with strict `SVT=AllBits` SID verification for both I/O APIC and PCI MSI/MSI-X and `CFI=0`, plus `FRCD` fault draining on x86-64), ACPI `IVRS` (AMD-Vi device table with every source blocked until attached, 4-level I/O page tables, command buffer with a polled `COMPLETION_WAIT`, an interrupt remapping table for each source, and event log draining on x86-64; `kernel/arch/x86_64/iommu.rs` picks the backend firmware describes) or ACPI `IORT` (ARM SMMUv3 Stage-1 STE/CD/4-level tables + Command Queue / Event Queue on arm64), unless disabled via `iommu=off`. A unit has a second by the clock to answer a command; one that does not while starting leaves the machine without an IOMMU, and one that stops answering later stops the machine. Interrupts are left unremapped, with a line in the boot log, when firmware's table names no source for one of the machine's I/O APICs. Every backend module and both pure crates are `#![forbid(unsafe_code)]`, built on RAII `IoMapping` and `OwnedFrame` table pools (`FrameTablePool`).
  - Strict per-device isolation: unattached PCI devices stay in hardware deny-all/abort state; `IoGetDmaAdapter` creates an isolated per-BDF domain (sharing one default domain across devices whose `IVHD` alias entries share an `input_mapping_id`) with non-identity IOVAs (`[0x8000_0000, 0xF000_0000)` for 32-bit+ devices), clears `ADAPTER_INFO_API_BYPASS`, and reports `DEVPKEY_Device_DmaRemappingPolicy = 2` (`DmaRemappingPolicyCompatible`) via `IoGetDevicePropertyData` so drivers such as `storport.sys` route common buffers through `DMA_OPERATIONS`. Unmapping common buffers or transfers clears PTEs and synchronously invalidates the hardware IOTLB (`invalidate_iotlb` / `INVALIDATE_IOMMU_PAGES` / `CMD_TLBI_NH_ASID`) before returning.
  - ACPI `DMAR` Reserved Memory Region Reporting (RMRR) entries, and the `IVRS` memory blocks (IVMD) that ask for a mapping, are identity-mapped into attached device domains, carved out of dynamic IOVA space, and reported via `HalQuerySystemInformation(IOMMU_RESERVED_REGIONS)`. When VT-d Interrupt Remapping is active, `hal::interrupt` allocates IRTEs under `Rank::Iommu` (strictly outer to `Rank::InterruptRouting`), encodes remappable I/O APIC RTEs and PCI MSI/MSI-X addresses/data (`nk_hal::x86::{redirection_remappable, message_remappable}`), flushes IEC via Queued Invalidation, and frees IRTEs on vector move/release. Under AMD-Vi the entry a message selects in its source's table is the one its vector numbers, so I/O APIC entries and MSI/MSI-X messages keep the format an unremapped interrupt has and the table decides which vectors a source may raise; a device's table is made before `Rank::InterruptRouting` is taken (`IrHandle::prepare`). A remapped interrupt reaches its processor edge-triggered, and `arch::x86_64::ioapic` ends a level-triggered line by writing its vector to the I/O APIC's EOI register. When x2APIC is active and every unit advertises `EFR.GASup` and `EFR.XTSup`, AMD-Vi enables `GAEn | XTEn` and writes 128-bit GA/x2APIC entries with 32-bit destination APIC IDs; otherwise 32-bit entries hold an 8-bit destination, and on a machine with an APIC ID of 255 or more without `XTSup` AMD-Vi leaves interrupts unremapped.
  - Exports `IoGetIommuInterface` (v1 `DMA_IOMMU_INTERFACE`, 13 callbacks) and implements the four `DMA_OPERATIONS` domain slots (`GetDmaDomain`, `JoinDmaDomain`, `LeaveDmaDomain`, `AllocateDomainCommonBuffer`).
  - Proven on live QEMU hardware by `x86_64-iommu-hw` (DMA + IRTE live IOAPIC/MSI routing + hardware IR fault blocking), `x86_64-iommu` (unmodified Microsoft storage + FAT32 stack under DMA + IRTE), `x86_64-iommu-off`, their AMD-Vi counterparts `x86_64-amdvi-hw`, `x86_64-amdvi` and `x86_64-amdvi-off`, `aarch64-iommu` (ARM SMMUv3 Stage-1), and the `vtd-iotlb-not-flushed` / `amdvi-iotlb-not-flushed` / `arm-smmu-tlbi-not-flushed` mutants. QEMU's `amd-iommu` writes nothing to its event log, so the AMD-Vi scenarios prove that a transfer or an interrupt is refused, not that it is recorded.
- **Bus-master DMA (`kernel/hal/dma.rs`):** When a hardware IOMMU covers the device, all common buffers, scatter/gather lists, and map-register transfers are mapped through the device's IOMMU domain to non-identity IOVAs; without an IOMMU, bus addresses equal physical addresses (with automatic bounce pages for out-of-reach transfers). `IoGetDmaAdapter` builds adapters for bus-master `DEVICE_DESCRIPTION` v0–v3 (24/32/64-bit or `DmaAddressWidth`), populating both v1/v2 and v3 transfer/SGL/domain `DMA_OPERATIONS` (`GetDmaTransferInfo`, `InitializeDmaTransferContext`, `AllocateAdapterChannelEx`, `CancelAdapterChannel`, `MapTransferEx`, `GetScatterGatherListEx`, `BuildScatterGatherListEx`, `FlushAdapterBuffersEx`, `FreeAdapterObject`, `CancelMappedTransfer`, `GetDmaDomain`, `JoinDmaDomain`, `LeaveDmaDomain`, `AllocateDomainCommonBuffer`):
  - **Common buffers:** contiguous memory within device reach.
  - **Scatter/gather lists & map registers:** adjacent reachable pages coalesce into one S/G element; out-of-reach pages automatically get bounce pages (tracked via `SCATTER_GATHER_LIST.Reserved` for `{Get,Build}ScatterGatherList{,Ex}` and via `map_register_base` for `MapTransfer{,Ex}`) with copy-in before DMA write and copy-out on `PutScatterGatherList` / `FlushAdapterBuffers{,Ex}`. `BuildMdlFromScatterGatherList` returns the original MDL when unbounced and builds a partial bounce-PFN MDL (`MDL_PARTIAL`, `MappedSystemVa = null`) when bounced so callers map all bounce pages contiguously via `MmMapLockedPagesSpecifyCache` and free via `IoFreeMdl`.
  - Execution callbacks run synchronously at `DISPATCH_LEVEL`; `AllocateAdapterChannel{,Ex}` synchronizes ownership and queued waiters under `SpinLock<ChannelState>` so concurrent callers never race or clobber a kept channel.

---

## Departures from Windows & Limits

| Area | NK Behavior vs. Windows 10 |
| --- | --- |
| ARM SMMUv3 Stage-2 | Intel VT-d DMA remapping (SLPT) + Interrupt Remapping (IRTE + QI), AMD-Vi DMA + interrupt remapping and ARM SMMUv3 Stage-1 DMA remapping are active whenever `DMAR`/`IVRS`/`IORT` is present; arm64 uses Stage-1 translation (matching QEMU SMMUv3 `S1P=1, S2P=0`). |
| arm64 MSI / I/O ports / active-low | No GIC ITS / GICv2m MSI driver, no active-low SPI support, and `HalTranslateBusAddress` fails for I/O ports on arm64. |
| System DMA & common-buffer vectors | Legacy ISA system-DMA (`ReadDmaCounter`, `ConfigureAdapterChannel`) and common-buffer vectors (`AllocateCommonBufferVector`) trap by name (`DMA_OPERATIONS.<slot>`). |

---

## Pointers

- Pure logic: `lib/hal/` (`pci.rs`, `dma.rs`, `iommu.rs`), `lib/acpi/` (`dmar.rs`, `ivrs.rs`, `iort.rs`), `lib/ntabi/{dma,interrupt}.rs`
- Kernel implementation: `kernel/hal/{pci,interrupt,dma,iommu}.rs`, `kernel/arch/x86_64/{iommu,vtd,amdvi}.rs`, `kernel/arch/aarch64/smmu.rs`, `kernel/memory/{io,contig}.rs`, `kernel/io/interrupt.rs`, `kernel/kcore/kinterrupt.rs`
