//! What the machine is made of, read from ACPI once at boot: the
//! processors and where the interrupt controllers are.
//!
//! The MADT lists every processor firmware knows. NK numbers the boot
//! processor 0, as Windows does, and the rest in table order.

use crate::arch::platform::{self as arch_platform, Controllers};
use crate::lib::acpi::{CensusError, PhysMem};
use crate::lib::bootinfo::BootInfo;
use crate::lib::kcore::BootOnce;
use crate::lib::kcore::topology::GroupTopology;
use crate::memory;
use alloc::boxed::Box;

/// Maximum logical processors NK supports (4 full 64-CPU groups; `CpuSet`
/// covers all 20 Windows 10 ABI groups).
pub(crate) const MAX_CPUS: usize = crate::lib::kcore::topology::MAX_CPUS;

/// How many stretches of memory-mapped PCI configuration space are kept.
pub(crate) const MAX_ECAM: usize = 16;

pub(crate) use crate::lib::acpi::Cpu;

pub(crate) struct Platform {
    cpus: Box<[Cpu]>,
    topology: GroupTopology,
    pub controllers: Controllers,
    /// What else firmware says that this architecture needs.
    pub firmware: arch_platform::Firmware,
    /// Memory-mapped PCI configuration space, from the ACPI MCFG.
    ecam: [Option<crate::lib::acpi::Ecam>; MAX_ECAM],
}

impl Platform {
    /// Usable processors; index 0 is the boot processor.
    pub(crate) fn cpus(&self) -> &[Cpu] {
        &self.cpus
    }

    /// Static Windows processor-group topology computed at boot from the MADT
    /// census and `groupsize=` command-line option.
    pub(crate) fn topology(&self) -> &GroupTopology {
        &self.topology
    }

    /// The stretches of memory-mapped PCI configuration space.
    pub(crate) fn ecam(&self) -> impl Iterator<Item = (usize, crate::lib::acpi::Ecam)> + '_ {
        self.ecam
            .iter()
            .enumerate()
            .filter_map(|(i, e)| Some((i, (*e)?)))
    }
}

static PLATFORM: BootOnce<Platform> = BootOnce::new();

/// The loader's hand-off block, which says where the firmware's tables
/// are and which memory is firmware's.
static BOOT: BootOnce<&'static BootInfo> = BootOnce::new();

/// The loader's hand-off block, once [`init`] has it.
pub(crate) fn boot_info() -> Option<&'static BootInfo> {
    BOOT.try_get().copied()
}

/// Cached ACPI S5 soft-off registers (`PM1a_CNT`, `PM1b_CNT`) and sleep type
/// values (`SLP_TYPa`, `SLP_TYPb`) extracted once from FADT/DSDT during boot
/// so power-off needs no allocation or ACPI table walks at arbitrary IRQL.
#[derive(Clone, Copy)]
pub(crate) struct AcpiS5 {
    pub pm1_cnt: [Option<crate::lib::acpi::PmRegister>; 2],
    pub slp_typ: (u8, u8),
}

static ACPI_S5: BootOnce<Option<AcpiS5>> = BootOnce::new();

/// Return the cached ACPI S5 soft-off descriptor, if FADT/DSDT provided one.
pub(crate) fn acpi_s5() -> Option<AcpiS5> {
    ACPI_S5.try_get().copied().flatten()
}

/// Read-only foreign view over the loader's UEFI memory map.
fn mmap_view(info: &BootInfo) -> Option<crate::foreign::ForeignSlice<'_, u8>> {
    // SAFETY: the loader left the UEFI memory map in direct-mapped reserved memory.
    unsafe {
        crate::foreign::ForeignSlice::from_raw(
            memory::phys_to_virt(memory::Pa::new(info.mmap_phys)),
            crate::rt::usize_from_u64(info.mmap_len),
        )
    }
}

/// Raw pointer to `length` bytes of memory the firmware described at physical
/// address `at` in the kernel's direct map.
///
/// # Safety
/// The UEFI memory map includes mutable regions (conventional RAM and FACS).
/// Callers must never form a shared Rust `&[u8]` slice over memory that
/// firmware or drivers may mutate concurrently; access mutable firmware blocks
/// (such as FACS) only through volatile/atomic raw pointer operations.
pub(crate) unsafe fn firmware_memory_ptr(at: u64, length: usize) -> Option<*mut u8> {
    let info = boot_info()?;
    let map = mmap_view(info)?;
    crate::lib::bootinfo::described_source(
        &map,
        crate::rt::usize_from_u64(info.mmap_desc_size),
        at,
        length as u64,
    )
    .then(|| memory::phys_to_virt(memory::Pa::new(at)))
}

/// The physical address of the firmware's root ACPI table.
pub(crate) fn acpi_root() -> Option<u64> {
    let info = boot_info()?;
    crate::lib::acpi::root_address(&DirectMap(info), info.rsdp)
}

/// Every ACPI table a HAL hands an ACPI driver that asks for all of
/// them (`crate::lib::acpi::all_tables`), as validated physical spans.
pub(crate) fn acpi_table_spans() -> impl Iterator<Item = crate::lib::acpi::TableRef> {
    boot_info().into_iter().flat_map(|info| {
        let memory = DirectMap(info);
        let tables: alloc::vec::Vec<crate::lib::acpi::TableRef> =
            crate::lib::acpi::all_tables(&memory, info.rsdp).collect();
        tables.into_iter()
    })
}

/// Validated physical span of the firmware ACPI table matching `signature`
/// (and optional OEM IDs), without forming `&'static [u8]` over firmware memory.
pub(crate) fn acpi_table_span(
    signature: &[u8; 4],
    oem_id: Option<&[u8; 6]>,
    oem_table_id: Option<&[u8; 8]>,
) -> Option<crate::lib::acpi::TableRef> {
    let info = boot_info()?;
    crate::lib::acpi::lookup(&DirectMap(info), info.rsdp, signature, oem_id, oem_table_id)
}

/// Owned copy of the firmware ACPI table matching `signature` (and optional
/// OEM IDs) for safe in-kernel parsing without `&'static [u8]` over firmware RAM.
pub(crate) fn acpi_table(
    signature: &[u8; 4],
    oem_id: Option<&[u8; 6]>,
    oem_table_id: Option<&[u8; 8]>,
) -> Option<alloc::vec::Vec<u8>> {
    let span = acpi_table_span(signature, oem_id, oem_table_id)?;
    copy_table(span)
}

/// Copy a validated firmware ACPI table into an owned kernel `Vec<u8>`.
fn copy_table(span: crate::lib::acpi::TableRef) -> Option<alloc::vec::Vec<u8>> {
    // SAFETY: `DirectMap` already verified `[span.addr, span.addr + span.len)`
    // lies within a mapped firmware region.
    unsafe {
        crate::foreign::ForeignSlice::from_raw(
            memory::phys_to_virt(memory::Pa::new(span.addr)),
            span.len,
        )
    }?
    .try_to_vec()
}

/// Map a validated ACPI-described hardware MMIO register block (such as FADT
/// PM registers, VT-d `DRHD` units, or ARM `SMMUv3` blocks) uncached RW+NX.
pub(crate) fn map_acpi_mmio(pa: memory::Pa, bytes: usize) -> Option<memory::io::IoMapping> {
    let protection = crate::lib::memory::protect::Protection {
        access: true,
        write: true,
        exec: false,
        cache: crate::lib::memory::pt::Cache::Uncached,
    };
    // SAFETY: `pa` was validated from a checksummed firmware ACPI table and
    // `IoMapping::map_device` refuses RAM ranges.
    unsafe { memory::io::IoMapping::map_device(pa, bytes, protection) }
}

/// Machine-wide reserved physical `(start, length)` ranges collected from UEFI
/// and ACPI tables to seed PnP resource arbitration.
pub(crate) struct ReservedPhysicalRanges {
    pub ram: alloc::vec::Vec<(u64, u64)>,
    pub mmio: alloc::vec::Vec<(u64, u64)>,
}

/// Return machine-wide reserved physical ranges: system RAM (hard-excluded from
/// device BAR arbitration) and firmware-reserved MMIO (ECAM, APIC/IOAPIC/HPET/
/// GIC, UEFI reserved regions) kept out of relocatable BAR allocation.
pub(crate) fn reserved_physical_ranges() -> ReservedPhysicalRanges {
    let mut ram = alloc::vec::Vec::new();
    let mut mmio = alloc::vec::Vec::new();
    if let Some(info) = boot_info()
        && let Some(map) = mmap_view(info)
    {
        for r in crate::lib::bootinfo::regions(&map, crate::rt::usize_from_u64(info.mmap_desc_size))
        {
            let len = r.pages.saturating_mul(4096);
            if len == 0 {
                continue;
            }
            if r.kind == 0 {
                // EFI_RESERVED_MEMORY_TYPE: keep out of relocatable BARs while
                // still allowing fixed ACPI motherboard resource claims.
                mmio.push((r.phys, len));
            } else if r.is_ram() {
                ram.push((r.phys, len));
            }
        }
    }
    let p = get();
    for (_, entry) in p.ecam() {
        let (base, bytes) = entry.span();
        if bytes != 0 {
            mmio.push((base, bytes));
        }
    }
    mmio.extend(arch_platform::controller_mmio_ranges(
        &p.controllers,
        &p.firmware,
    ));
    if let Some(dmar_bytes) = acpi_table(b"DMAR", None, None)
        && let Some(dmar) = crate::lib::acpi::dmar::parse_dmar(&dmar_bytes)
    {
        for drhd in dmar.drhds() {
            mmio.push((drhd.register_base, memory::PAGE_SIZE as u64));
        }
    }
    if let Some(ivrs_bytes) = acpi_table(b"IVRS", None, None)
        && let Some(ivrs) = crate::lib::acpi::ivrs::parse_ivrs(&ivrs_bytes)
    {
        for unit in ivrs.units() {
            mmio.push((
                unit.base_address,
                unit.register_block_bytes(ivrs.efr_supported()),
            ));
        }
    }
    if let Some(iort_bytes) = acpi_table(b"IORT", None, None)
        && let Some(iort) = crate::lib::acpi::iort::parse_iort(&iort_bytes)
    {
        for smmu in iort.smmuv3_nodes() {
            mmio.push((smmu.base_address, 0x20000));
        }
    }
    ReservedPhysicalRanges { ram, mmio }
}

/// The platform description. Panics before [`init`].
pub(crate) fn get() -> &'static Platform {
    PLATFORM.get()
}

/// The platform description, or `None` before [`init`].
pub(crate) fn try_get() -> Option<&'static Platform> {
    PLATFORM.try_get()
}

/// Firmware tables through the direct map. Only addresses inside a region
/// of the firmware memory map are mapped, so only those are readable.
struct DirectMap<'a>(&'a BootInfo);

impl PhysMem for DirectMap<'_> {
    fn read(&self, addr: u64, dst: &mut [u8]) -> bool {
        let Some(map) = mmap_view(self.0) else {
            return false;
        };
        if !crate::lib::bootinfo::described_source(
            &map,
            crate::rt::usize_from_u64(self.0.mmap_desc_size),
            addr,
            dst.len() as u64,
        ) {
            return false;
        }
        // SAFETY: the range lies within a mapped firmware region in the direct map.
        let Some(view) = (unsafe {
            crate::foreign::ForeignSlice::from_raw(
                memory::phys_to_virt(memory::Pa::new(addr)),
                dst.len(),
            )
        }) else {
            return false;
        };
        view.copy_elements_at(0, dst)
    }
}

/// Read the MADT and record the processors and interrupt controllers.
pub(crate) fn init(info: &'static BootInfo) -> Result<(), &'static str> {
    BOOT.init(info);
    let mem = DirectMap(info);
    let madt_ref = crate::lib::acpi::find_table(&mem, info.rsdp, b"APIC").ok_or("no ACPI MADT")?;
    let madt_bytes = copy_table(madt_ref).ok_or("no memory for ACPI MADT")?;
    let madt = crate::lib::acpi::madt(&madt_bytes).ok_or("the ACPI MADT is malformed")?;

    let mut cpus_buf = alloc::vec![Cpu { hw_id: 0, uid: 0 }; MAX_CPUS];
    let listed = madt.entries().filter_map(|e| arch_platform::usable_cpu(&e));
    let (n, more) =
        crate::lib::acpi::census(arch_platform::current_cpu_id(), listed, &mut cpus_buf).map_err(
            |e| match e {
                CensusError::NoBootProcessor => "the MADT does not list the boot processor",
                CensusError::BootProcessorTwice => "the MADT lists the boot processor twice",
                CensusError::ProcessorTwice => "the MADT lists a processor twice",
            },
        )?;
    if more {
        kprintln!("hal: more than {MAX_CPUS} processors; the rest stay off");
    }
    cpus_buf.truncate(n);
    let cpus = cpus_buf.into_boxed_slice();
    let groupsize = info.groupsize();
    let topology = GroupTopology::new(n, groupsize);
    let mut ecam = [None; MAX_ECAM];
    if let Some(mcfg_ref) = crate::lib::acpi::find_table(&mem, info.rsdp, b"MCFG")
        && let Some(mcfg_bytes) = copy_table(mcfg_ref)
    {
        for (slot, entry) in ecam.iter_mut().zip(crate::lib::acpi::mcfg(&mcfg_bytes)) {
            *slot = Some(entry);
        }
    }
    let s5 = crate::lib::acpi::lookup(&mem, info.rsdp, b"FACP", None, None)
        .and_then(copy_table)
        .and_then(|fadt| {
            let dsdt = crate::lib::acpi::lookup(&mem, info.rsdp, b"DSDT", None, None)
                .and_then(copy_table)?;
            let slp_typ = crate::lib::acpi::s5_sleep_type(&dsdt)?;
            let regs = crate::lib::acpi::pm_registers(&fadt);
            Some(AcpiS5 {
                pm1_cnt: [
                    regs[crate::lib::acpi::PM_REG_PM1A_CNT],
                    regs[crate::lib::acpi::PM_REG_PM1B_CNT],
                ],
                slp_typ,
            })
        });
    ACPI_S5.try_init(s5).ok();
    let platform = PLATFORM.init(Platform {
        cpus,
        topology,
        controllers: Controllers::from_madt(&madt),
        firmware: arch_platform::firmware(|signature| {
            crate::lib::acpi::find_table(&mem, info.rsdp, signature).and_then(copy_table)
        }),
        ecam,
    });
    kprintln!(
        "hal: {n} processors in {} group(s) (groupsize={groupsize}); {}",
        platform.topology.group_count(),
        platform.controllers
    );
    super::pm::init();
    Ok(())
}

#[cfg(feature = "selftest")]
/// The census agrees with the processor running this code and, when the
/// command line states how many processors the machine has (`cpus=<n>`,
/// set by the test harness to what it asked QEMU for), with that.
pub(crate) fn self_test(info: &BootInfo) -> Result<usize, &'static str> {
    let cpus = get().cpus();
    if cpus.first().map(|c| c.hw_id) != Some(arch_platform::current_cpu_id()) {
        return Err("processor 0 is not the boot processor");
    }
    if (1..cpus.len()).any(|i| cpus[..i].iter().any(|c| c.hw_id == cpus[i].hw_id)) {
        return Err("two processors share a hardware id");
    }
    match info.option("cpus").map(str::parse::<usize>) {
        Some(Ok(expected)) if expected == cpus.len() => Ok(cpus.len()),
        Some(Ok(_)) => Err("processor count differs from cpus= on the command line"),
        Some(Err(_)) => Err("cpus= on the command line is not a number"),
        None => Ok(cpus.len()),
    }
}
