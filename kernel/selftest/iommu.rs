//! Live hardware IOMMU proofs on QEMU Intel VT-d (x86-64 `DMAR`), AMD-Vi
//! (x86-64 `IVRS`) and ARM SMMUv3 Stage-1 (arm64 `IORT`).
//!
//! Three manual test groups:
//! - `iommu.hw.*`: exercises `IoGetIommuInterface` v1, `DMA_OPERATIONS` domain
//!   lifecycle, `HalQuerySystemInformation(IOMMU_RESERVED_REGIONS)`, direct
//!   AHCI hardware DMA through strictly non-identity IOVAs (`>= 0x8000_0000`),
//!   and live hardware DMA fault blocking (`FRCD` / Event Queue) on both
//!   raw-PA bypass and unmapped stale IOVA attempts. On x86-64 also the
//!   interrupts a device may not raise: refused, and recorded.
//! - `iommu.fat.*`: boots the unmodified Microsoft storage + FAT32 stack
//!   (`acpi.sys`, `pci.sys`, `storport.sys`, `storahci.sys`, `disk.sys`,
//!   `partmgr.sys`, `volmgr.sys`, `mountmgr.sys`, `fastfat.sys`) with the
//!   IOMMU active, verifies FAT32 read+write+rename+delete DMA with zero
//!   faults, and checks `IoGetIommuInterface` / `QueryInputMappings` /
//!   `HalQuerySystemInformation` against the live AHCI PDO.
//! - `iommu.off`: verifies the `iommu=off` kill-switch disables hardware
//!   IOMMU activation even when firmware advertises `DMAR`/`IVRS`/`IORT`.
//!
//! QEMU's `amd-iommu` differs from the hardware AMD's specification
//! describes in one way these proofs meet: it writes nothing to the event
//! log. A transfer to an address with no translation and an interrupt with
//! no remapping entry are refused (its `amdvi_translation_result` and
//! `amdvi_ir_target_abort` trace points report it) and the log's tail stays
//! where it was. On AMD-Vi the refusal alone is checked.

use super::dma::Adapter;
use crate::hal::exports::IoGetIommuInterface;
#[cfg(target_arch = "x86_64")]
use crate::hal::interrupt::{self as hal_int, Raw};
use crate::hal::iommu::{self, DomainId};
use crate::hal::pci;
use crate::hal::platform::map_acpi_mmio;
use crate::hal::sysinfo::HalQuerySystemInformation;
use crate::io::exports::{IoFreeMdl, MmAllocatePagesForMdlEx, MmFreePagesFromMdl};
use crate::kcore::time::stall;
#[cfg(target_arch = "x86_64")]
use crate::kcore::{Rank, SpinLock, interrupt as kint};
use crate::lib::bootinfo::BootInfo;
use crate::lib::disk::pattern::{self, ORIGINAL, SECTOR};
use crate::lib::hal::iommu::PciBdf;
#[cfg(target_arch = "x86_64")]
use crate::lib::hal::iommu::amdvi;
#[cfg(target_arch = "x86_64")]
use crate::lib::hal::iommu::vtd::{
    FAULT_IR_INDEX_OUT_OF_RANGE, FAULT_IR_NOT_PRESENT, FAULT_IR_SID_MISMATCH, IRT_ENTRIES,
    SidVerify,
};
use crate::lib::memory::protect::MM_CACHED;
use crate::memory::{OwnedFrame, PAGE_SIZE, Pa, io::IoMapping};
use crate::test::{Group, Report};
use core::ffi::c_void;
use core::mem::{MaybeUninit, size_of};
#[cfg(target_arch = "x86_64")]
use core::sync::atomic::{AtomicU32, Ordering};
use nk_ntabi::dma::*;
use nk_ntabi::io::{DEVICE_OBJECT, MDL};
use nk_ntabi::status::{
    NTSTATUS, STATUS_BUFFER_TOO_SMALL, STATUS_INFO_LENGTH_MISMATCH, STATUS_INVALID_PARAMETER,
    STATUS_NOT_FOUND, STATUS_NOT_SUPPORTED, STATUS_SUCCESS,
};

pub(super) static HW: Group = Group {
    names: &[
        "iommu.hw.active",
        "iommu.hw.interface",
        "iommu.hw.ahci_iova",
        "iommu.hw.fault_block",
    ],
    run: run_hw,
    manual: true,
};

pub(super) static FAT: Group = Group {
    names: &["iommu.fat.active", "iommu.fat.io", "iommu.fat.domains"],
    run: run_fat,
    manual: true,
};

pub(super) static OFF: Group = Group {
    names: &["iommu.off"],
    run: run_off,
    manual: true,
};

pub(super) static GROUPS: &[&Group] = &[&HW, &FAT, &OFF];

/// Typed view matching the exact 112-byte ABI layout of [`DMA_IOMMU_INTERFACE`].
#[repr(C)]
#[allow(non_snake_case)]
struct V1Ops {
    Version: u32,
    _pad: u32,
    CreateDomain: unsafe extern "C" fn(u8, *mut PIOMMU_DMA_DOMAIN) -> NTSTATUS,
    DeleteDomain: unsafe extern "C" fn(PIOMMU_DMA_DOMAIN) -> NTSTATUS,
    AttachDevice: unsafe extern "C" fn(PIOMMU_DMA_DOMAIN, *mut DEVICE_OBJECT, u32, u32) -> NTSTATUS,
    DetachDevice: unsafe extern "C" fn(PIOMMU_DMA_DOMAIN, *mut DEVICE_OBJECT, u32) -> NTSTATUS,
    FlushDomain: unsafe extern "C" fn(PIOMMU_DMA_DOMAIN) -> NTSTATUS,
    FlushDomainByVaList: unsafe extern "C" fn(PIOMMU_DMA_DOMAIN, u8, u32, *mut c_void) -> NTSTATUS,
    QueryInputMappings:
        unsafe extern "C" fn(*mut DEVICE_OBJECT, *mut u32, u32, *mut u32) -> NTSTATUS,
    MapLogicalRange: unsafe extern "C" fn(PIOMMU_DMA_DOMAIN, u32, *mut MDL, u64) -> NTSTATUS,
    UnmapLogicalRange: unsafe extern "C" fn(PIOMMU_DMA_DOMAIN, u64, u64) -> NTSTATUS,
    MapIdentityRange: unsafe extern "C" fn(PIOMMU_DMA_DOMAIN, u32, *mut MDL) -> NTSTATUS,
    UnmapIdentityRange: unsafe extern "C" fn(PIOMMU_DMA_DOMAIN, *mut MDL) -> NTSTATUS,
    SetDeviceFaultReporting:
        unsafe extern "C" fn(*mut DEVICE_OBJECT, u32, u8, *const c_void) -> NTSTATUS,
    ConfigureDomain:
        unsafe extern "C" fn(PIOMMU_DMA_DOMAIN, *const DOMAIN_CONFIGURATION) -> NTSTATUS,
}

const _: () = assert!(size_of::<V1Ops>() == size_of::<DMA_IOMMU_INTERFACE>());

// DMA_OPERATIONS domain slot signatures.
type GetDmaDomainFn = unsafe extern "C" fn(*mut DMA_ADAPTER) -> PIOMMU_DMA_DOMAIN;
type JoinDmaDomainFn = unsafe extern "C" fn(*mut DMA_ADAPTER, PIOMMU_DMA_DOMAIN) -> NTSTATUS;
type LeaveDmaDomainFn = unsafe extern "C" fn(*mut DMA_ADAPTER) -> NTSTATUS;
type AllocDomainCommonBufFn = unsafe extern "C" fn(
    *mut DMA_ADAPTER,
    PIOMMU_DMA_DOMAIN,
    *const i64,
    u32,
    u32,
    *const u32,
    u32,
    *mut i64,
    *mut *mut c_void,
) -> NTSTATUS;
type FreeCommonBufFn = unsafe extern "C" fn(*mut DMA_ADAPTER, u32, i64, *mut c_void, u8);

/// `HalQueryIommuReservedRegionsInformation` (`HAL_QUERY_INFORMATION_CLASS = 40`).
const HAL_QUERY_IOMMU_RESERVED_REGIONS: u32 = 40;

/// Non-identity dynamic IOVA lower bound enforced by
/// `crate::lib::hal::iommu::IovaAllocator`.
const IOVA_BASE: u64 = 0x8000_0000;
/// WDK `IOMMU_ACCESS_READ | IOMMU_ACCESS_WRITE` permissions mask.
const IOMMU_ACCESS_RW: u32 = 0x1 | 0x2;

fn find_ahci_bdf() -> Option<(pci::Function, PciBdf)> {
    let f = super::ahcibus::find()?;
    Some((f, PciBdf::new(f.segment, f.bus, f.device, f.function)?))
}

#[cfg(target_arch = "x86_64")]
static TEST_HPET: SpinLock<Option<crate::arch::InterruptTestSource>> =
    SpinLock::new(Rank::Clock, None);
#[cfg(target_arch = "x86_64")]
static IOAPIC_IR_HITS: AtomicU32 = AtomicU32::new(0);
#[cfg(target_arch = "x86_64")]
static MSI_IR_HITS: AtomicU32 = AtomicU32::new(0);

#[cfg(target_arch = "x86_64")]
fn ioapic_ir_isr(_vector: u32) {
    if let Some(src) = TEST_HPET.lock().as_ref() {
        src.quiet();
    }
    IOAPIC_IR_HITS.fetch_add(1, Ordering::Release);
}

#[cfg(target_arch = "x86_64")]
fn msi_ir_isr(_vector: u32) {
    MSI_IR_HITS.fetch_add(1, Ordering::Release);
}

#[cfg(target_arch = "x86_64")]
fn ioapic_ir_isr_ending_line(vector: u32) {
    ioapic_ir_isr(vector);
    crate::arch::line_interrupt_ended(vector);
}

#[cfg(target_arch = "x86_64")]
fn verify_live_ioapic_ir() -> Result<(), &'static str> {
    if !iommu::ir_active() {
        return Err("interrupt remapping is not active");
    }
    let st = iommu::ir_status().ok_or("iommu::ir_status returned None")?;
    if !st.ires || !st.qies || st.cfis || st.total_irtes == 0 || st.ioapic_count == 0 {
        kprintln!("iommu.hw: unexpected IR status: {st:?}");
        return Err("interrupt remapping hardware status invalid (want IRES=1, QIES=1, CFIS=0)");
    }
    let src = crate::arch::InterruptTestSource::find()
        .ok_or("no HPET InterruptTestSource for IOAPIC IRTE proof")?;
    let line = src.line();
    let tr = hal_int::translate(Raw::Line(line), u64::MAX)
        .map_err(|_| "failed to translate IOAPIC line under interrupt remapping")?;
    let _ = iommu::drain_faults();
    IOAPIC_IR_HITS.store(0, Ordering::Release);
    *TEST_HPET.lock() = Some(src);
    // As an interrupt object's service routine would be chosen.
    let isr: kint::Handler = if hal_int::ended_at_controller(tr.vector) {
        ioapic_ir_isr_ending_line
    } else {
        ioapic_ir_isr
    };
    kint::register(tr.vector, tr.level, isr);
    hal_int::enable(tr.vector, true);

    // Fire twice in a row: first proves the IOAPIC's entry, the remapping
    // table entry and that the IOAPIC is the source allowed to use it;
    // second proves the end of a level-triggered interrupt reached the
    // IOAPIC and cleared Remote IRR.
    let mut delivered = true;
    for want in 1u32..=2 {
        if let Some(s) = TEST_HPET.lock().as_ref() {
            s.fire();
        }
        let mut arrived = false;
        for _ in 0..500 {
            if IOAPIC_IR_HITS.load(Ordering::Acquire) >= want {
                arrived = true;
                break;
            }
            stall(100);
        }
        if !arrived {
            delivered = false;
            break;
        }
    }

    hal_int::enable(tr.vector, false);
    kint::unregister(tr.vector);
    hal_int::release(tr.vector);
    let hpet = TEST_HPET.lock().take();
    drop(hpet);

    let faults = iommu::drain_faults();
    if !delivered {
        return Err("live IOAPIC level interrupt did not arrive twice through its remapping entry");
    }
    if !faults.is_empty() {
        kprintln!("iommu.hw: unexpected faults during IOAPIC IRTE delivery: {faults:?}");
        return Err("unexpected fault during live remapped IOAPIC delivery");
    }
    Ok(())
}

#[cfg(target_arch = "x86_64")]
fn find_pci_msi_cap(func: pci::Function) -> Option<u32> {
    let mut status_bytes = [0u8; 2];
    pci::read(func, 0x06, &mut status_bytes);
    if (u16::from_le_bytes(status_bytes) & (1 << 4)) == 0 {
        return None;
    }
    let mut ptr_byte = [0u8; 1];
    pci::read(func, 0x34, &mut ptr_byte);
    let mut cap = u32::from(ptr_byte[0] & !0x3);
    for _ in 0..48 {
        if cap < 0x40 {
            return None;
        }
        let mut hdr = [0u8; 2];
        pci::read(func, cap, &mut hdr);
        if hdr[0] == 0x05 {
            return Some(cap);
        }
        cap = u32::from(hdr[1] & !0x3);
    }
    None
}

#[cfg(target_arch = "x86_64")]
fn read_pci_msi_addr(func: pci::Function, cap: u32) -> (bool, u64) {
    let mut ctl_b = [0u8; 2];
    pci::read(func, cap + 2, &mut ctl_b);
    let ctl = u16::from_le_bytes(ctl_b);
    let mut lo_b = [0u8; 4];
    pci::read(func, cap + 4, &mut lo_b);
    let lo = u32::from_le_bytes(lo_b);
    let hi = if (ctl & 0x0080) != 0 {
        let mut hi_b = [0u8; 4];
        pci::read(func, cap + 8, &mut hi_b);
        u32::from_le_bytes(hi_b)
    } else {
        0
    };
    ((ctl & 1) != 0, (u64::from(hi) << 32) | u64::from(lo))
}

fn get_v1_ops() -> Result<V1Ops, &'static str> {
    let mut iface: MaybeUninit<DMA_IOMMU_INTERFACE> = MaybeUninit::zeroed();
    // SAFETY: `iface` provides writable storage for `DMA_IOMMU_INTERFACE`.
    let st = unsafe { IoGetIommuInterface(DMA_IOMMU_INTERFACE_VERSION, iface.as_mut_ptr().cast()) };
    if st != STATUS_SUCCESS {
        return Err("IoGetIommuInterface(v1) did not return STATUS_SUCCESS");
    }
    // SAFETY: `IoGetIommuInterface` initialized all 13 non-null callbacks on `STATUS_SUCCESS`.
    let raw = unsafe { iface.assume_init() };
    let slots = [
        raw.CreateDomain,
        raw.DeleteDomain,
        raw.AttachDevice,
        raw.DetachDevice,
        raw.FlushDomain,
        raw.FlushDomainByVaList,
        raw.QueryInputMappings,
        raw.MapLogicalRange,
        raw.UnmapLogicalRange,
        raw.MapIdentityRange,
        raw.UnmapIdentityRange,
        raw.SetDeviceFaultReporting,
        raw.ConfigureDomain,
    ];
    if raw.Version != DMA_IOMMU_INTERFACE_VERSION || slots.iter().any(|p| p.is_null()) {
        return Err("DMA_IOMMU_INTERFACE header or callback slot invalid");
    }
    // SAFETY: `V1Ops` has identical layout to `DMA_IOMMU_INTERFACE` and all slots are non-null.
    Ok(unsafe { core::mem::transmute::<DMA_IOMMU_INTERFACE, V1Ops>(raw) })
}

fn check_hw_active() -> Result<(), &'static str> {
    if !iommu::is_active() {
        return Err("hardware IOMMU is not active");
    }
    let (_, bdf) = find_ahci_bdf().ok_or("no PCI AHCI controller found")?;
    if !iommu::covers_bdf(bdf) {
        return Err("IOMMU does not cover the AHCI PCI BDF");
    }
    if iommu::query_input_mapping(bdf) != Some(u32::from(bdf.requester_id())) {
        return Err("IOMMU input mapping ID does not match AHCI requester ID");
    }
    let mut iface: MaybeUninit<DMA_IOMMU_INTERFACE> = MaybeUninit::zeroed();
    let mut returned = 0u32;
    let mut small = [0u8; 4];
    let mut query = [0u64; 2];
    // SAFETY: valid local buffers for parameter-validation and reserved-region queries.
    let (bad_ver, null_buf, st_small, st_ok) = unsafe {
        (
            IoGetIommuInterface(99, iface.as_mut_ptr().cast()),
            IoGetIommuInterface(DMA_IOMMU_INTERFACE_VERSION, core::ptr::null_mut()),
            HalQuerySystemInformation(
                HAL_QUERY_IOMMU_RESERVED_REGIONS,
                4,
                small.as_mut_ptr().cast(),
                &raw mut returned,
            ),
            HalQuerySystemInformation(
                HAL_QUERY_IOMMU_RESERVED_REGIONS,
                16,
                query.as_mut_ptr().cast(),
                &raw mut returned,
            ),
        )
    };
    if bad_ver != STATUS_NOT_SUPPORTED || null_buf != STATUS_INVALID_PARAMETER {
        return Err("IoGetIommuInterface parameter validation failed");
    }
    if st_small != STATUS_INFO_LENGTH_MISMATCH || st_ok != STATUS_NOT_FOUND {
        return Err("HalQuerySystemInformation(IOMMU_RESERVED_REGIONS) failed");
    }
    #[cfg(target_arch = "x86_64")]
    verify_live_ioapic_ir()?;
    Ok(())
}

fn check_hw_interface() -> Result<(), &'static str> {
    let ops = get_v1_ops()?;
    let mut dom: PIOMMU_DMA_DOMAIN = core::ptr::null_mut();
    let cfg = DOMAIN_CONFIGURATION {
        Type: 0,
        _pad: 0,
        Arm64: [0; 4],
    };
    // SAFETY: `dom` is writable and `cfg` is a valid `DOMAIN_CONFIGURATION`.
    let (st_create, st_cfg, mdl) = unsafe {
        (
            (ops.CreateDomain)(0, &raw mut dom),
            (ops.ConfigureDomain)(dom, &raw const cfg),
            MmAllocatePagesForMdlEx(0, i64::MAX, 0, 2 * PAGE_SIZE, MM_CACHED, 0),
        )
    };
    if st_create != STATUS_SUCCESS || dom.is_null() || st_cfg != STATUS_SUCCESS {
        if !mdl.is_null() {
            // SAFETY: freeing freshly allocated MDL on error path.
            unsafe {
                MmFreePagesFromMdl(mdl);
                IoFreeMdl(mdl);
            }
        }
        return Err("CreateDomain or ConfigureDomain failed");
    }
    if mdl.is_null() {
        // SAFETY: cleaning up `dom`.
        unsafe { (ops.DeleteDomain)(dom) };
        return Err("MmAllocatePagesForMdlEx failed");
    }

    let test_iova = 0x9200_0000u64;
    // SAFETY: `dom` and `mdl` are live for all six explicit mapping/flush operations.
    let statuses = unsafe {
        [
            (ops.MapLogicalRange)(dom, IOMMU_ACCESS_RW, mdl, test_iova),
            (ops.FlushDomain)(dom),
            (ops.FlushDomainByVaList)(dom, 0, 0, core::ptr::null_mut()),
            (ops.UnmapLogicalRange)(dom, test_iova, 2),
            (ops.MapIdentityRange)(dom, IOMMU_ACCESS_RW, mdl),
            (ops.UnmapIdentityRange)(dom, mdl),
        ]
    };
    // SAFETY: `mdl` was allocated by `MmAllocatePagesForMdlEx`.
    unsafe {
        MmFreePagesFromMdl(mdl);
        IoFreeMdl(mdl);
    }
    if statuses.iter().any(|&s| s != STATUS_SUCCESS) {
        // SAFETY: cleaning up `dom`.
        unsafe { (ops.DeleteDomain)(dom) };
        return Err("DMA_IOMMU_INTERFACE map/flush/unmap failed");
    }

    // Exercise DMA_OPERATIONS domain slots via shared `Adapter` RAII wrapper.
    let adapter = Adapter::get(DEVICE_DESCRIPTION_VERSION3, true, false, 0)
        .ok_or("IoGetDmaAdapter failed")?;
    let mut logical = 0i64;
    let mut va: *mut c_void = core::ptr::null_mut();
    // SAFETY: `adapter` and `dom` are live; slots match WDK `DMA_OPERATIONS` signatures.
    let (before_dom, st_join, joined_dom, st_alloc, st_leave, after_dom) = unsafe {
        let get_dom: GetDmaDomainFn = adapter.op(|o| o.GetDmaDomain);
        let join_dom: JoinDmaDomainFn = adapter.op(|o| o.JoinDmaDomain);
        let leave_dom: LeaveDmaDomainFn = adapter.op(|o| o.LeaveDmaDomain);
        let alloc_cb: AllocDomainCommonBufFn = adapter.op(|o| o.AllocateDomainCommonBuffer);
        let free_cb: FreeCommonBufFn = adapter.op(|o| o.FreeCommonBuffer);
        let b = get_dom(adapter.adapter);
        let sj = join_dom(adapter.adapter, dom);
        let j = get_dom(adapter.adapter);
        let sa = alloc_cb(
            adapter.adapter,
            dom,
            core::ptr::null(),
            PAGE_SIZE as u32,
            1,
            core::ptr::null(),
            0,
            &raw mut logical,
            &raw mut va,
        );
        if sa == STATUS_SUCCESS && !va.is_null() {
            free_cb(adapter.adapter, PAGE_SIZE as u32, logical, va, 1);
        }
        let sl = leave_dom(adapter.adapter);
        let a = get_dom(adapter.adapter);
        (b, sj, j, sa, sl, a)
    };
    drop(adapter);

    // SAFETY: deleting live `dom`, then checking double-delete rejection.
    let (st_del, st_del2) = unsafe { ((ops.DeleteDomain)(dom), (ops.DeleteDomain)(dom)) };
    if !before_dom.is_null()
        || st_join != STATUS_SUCCESS
        || joined_dom != dom
        || st_alloc != STATUS_SUCCESS
        || va.is_null()
        || logical.cast_unsigned() < IOVA_BASE
        || st_leave != STATUS_SUCCESS
        || !after_dom.is_null()
        || st_del != STATUS_SUCCESS
        || st_del2 != STATUS_INVALID_PARAMETER
    {
        return Err("DMA_OPERATIONS domain lifecycle or DeleteDomain check failed");
    }
    Ok(())
}

// --- Minimal bare-metal AHCI HBA driver for live hardware IOVA & fault proofs ---

const AHCI_GHC: usize = 0x04;
#[cfg(target_arch = "x86_64")]
const AHCI_IS: usize = 0x08;
const AHCI_PI: usize = 0x0C;
const AHCI_GHC_AE: u32 = 1 << 31;
#[cfg(target_arch = "x86_64")]
const AHCI_GHC_IE: u32 = 1 << 1;

const PORT_BASE: usize = 0x100;
const PORT_STRIDE: usize = 0x80;
const PX_CLB: usize = 0x00;
const PX_CLBU: usize = 0x04;
const PX_FB: usize = 0x08;
const PX_FBU: usize = 0x0C;
const PX_IS: usize = 0x10;
#[cfg(target_arch = "x86_64")]
const PX_IE: usize = 0x14;
const PX_CMD: usize = 0x18;
const PX_TFD: usize = 0x20;
const PX_SSTS: usize = 0x28;
const PX_SERR: usize = 0x30;
const PX_CI: usize = 0x38;

const PX_CMD_ST: u32 = 1 << 0;
const PX_CMD_FRE: u32 = 1 << 4;
const PX_CMD_FR: u32 = 1 << 14;
const PX_CMD_CR: u32 = 1 << 15;

struct AhciHarness {
    #[cfg(target_arch = "x86_64")]
    func: pci::Function,
    bdf: PciBdf,
    mmio: IoMapping,
    port_off: usize,
    domain: DomainId,
    cl_frame: OwnedFrame,
    fb_frame: OwnedFrame,
    ct_frame: OwnedFrame,
    data_frame: OwnedFrame,
    cl_iova: u64,
    fb_iova: u64,
    ct_iova: u64,
    data_iova: Option<u64>,
}

impl AhciHarness {
    fn init() -> Result<Self, &'static str> {
        let (func, bdf) = find_ahci_bdf().ok_or("no PCI AHCI controller found")?;
        let mut cmd_bytes = [0u8; 2];
        pci::read(func, 0x04, &mut cmd_bytes);
        let cmd = u16::from_le_bytes(cmd_bytes) | 0x0006;
        pci::write(func, 0x04, &cmd.to_le_bytes());

        let mut bar5_bytes = [0u8; 4];
        pci::read(func, 0x24, &mut bar5_bytes);
        let abar = u64::from(u32::from_le_bytes(bar5_bytes) & !0xFFF);
        if abar == 0 {
            return Err("AHCI BAR5 (ABAR) is zero");
        }
        let mmio = map_acpi_mmio(Pa::new(abar), PAGE_SIZE).ok_or("could not map AHCI ABAR MMIO")?;
        let regs = mmio.mmio();
        regs.write32(AHCI_GHC, regs.read32(AHCI_GHC) | AHCI_GHC_AE);

        let pi = regs.read32(AHCI_PI);
        let mut port_off = None;
        for port in 0..32usize {
            if (pi & (1u32 << port)) == 0 {
                continue;
            }
            let off = PORT_BASE + port * PORT_STRIDE;
            if off + PX_CI + 4 <= PAGE_SIZE && (regs.read32(off + PX_SSTS) & 0xF) == 3 {
                port_off = Some(off);
                break;
            }
        }
        let port_off = port_off.ok_or("no SATA disk attached to AHCI HBA")?;

        let cl_frame = OwnedFrame::alloc().ok_or("OOM allocating AHCI CL frame")?;
        let fb_frame = OwnedFrame::alloc().ok_or("OOM allocating AHCI FB frame")?;
        let ct_frame = OwnedFrame::alloc().ok_or("OOM allocating AHCI CT frame")?;
        let data_frame = OwnedFrame::alloc().ok_or("OOM allocating AHCI data frame")?;

        let domain =
            iommu::create_domain(u64::from(u32::MAX)).ok_or("iommu::create_domain failed")?;
        if !iommu::attach_bdf(domain, bdf) {
            iommu::destroy_domain(domain);
            return Err("iommu::attach_bdf failed for AHCI");
        }
        let map_one = |pa: Pa| {
            iommu::map_contiguous_in_range(domain, pa, 1, 0, u64::from(u32::MAX), true, true)
        };
        let (Some(cl_iova), Some(fb_iova), Some(ct_iova), Some(data_iova)) = (
            map_one(cl_frame.pa()),
            map_one(fb_frame.pa()),
            map_one(ct_frame.pa()),
            map_one(data_frame.pa()),
        ) else {
            let _ = iommu::detach_bdf_from(domain, bdf);
            iommu::destroy_domain(domain);
            return Err("failed to map AHCI frames into IOMMU domain");
        };

        for (iova, pa) in [
            (cl_iova, cl_frame.pa().raw()),
            (fb_iova, fb_frame.pa().raw()),
            (ct_iova, ct_frame.pa().raw()),
            (data_iova, data_frame.pa().raw()),
        ] {
            if iova < IOVA_BASE || iova == pa {
                let _ = iommu::detach_bdf_from(domain, bdf);
                iommu::destroy_domain(domain);
                return Err("IOMMU assigned an identity or low-RAM IOVA");
            }
        }

        let harness = Self {
            #[cfg(target_arch = "x86_64")]
            func,
            bdf,
            mmio,
            port_off,
            domain,
            cl_frame,
            fb_frame,
            ct_frame,
            data_frame,
            cl_iova,
            fb_iova,
            ct_iova,
            data_iova: Some(data_iova),
        };
        harness.stop_port();
        Ok(harness)
    }

    fn stop_port(&self) {
        let regs = self.mmio.mmio();
        let p = self.port_off;
        let cmd = regs.read32(p + PX_CMD);
        regs.write32(p + PX_CMD, cmd & !PX_CMD_ST);
        for _ in 0..500 {
            if (regs.read32(p + PX_CMD) & PX_CMD_CR) == 0 {
                break;
            }
            stall(100);
        }
        let cmd = regs.read32(p + PX_CMD);
        regs.write32(p + PX_CMD, cmd & !PX_CMD_FRE);
        for _ in 0..500 {
            if (regs.read32(p + PX_CMD) & PX_CMD_FR) == 0 {
                break;
            }
            stall(100);
        }
        regs.write32(p + PX_IS, u32::MAX);
        regs.write32(p + PX_SERR, u32::MAX);
    }

    fn fill_data_frame(&mut self, byte: u8) {
        let word = u64::from_ne_bytes([byte; 8]);
        for i in 0..(SECTOR / 8) {
            self.data_frame.write_u64(i, word);
        }
        crate::arch::dma_cache_sync_ram(self.data_frame.pa(), PAGE_SIZE, true);
    }

    fn read_sector_into_bus_addr(&mut self, dma_target: u64) -> bool {
        self.stop_port();
        let regs = self.mmio.mmio();
        let p = self.port_off;

        self.cl_frame.write_u64(0, 0x0001_0005);
        self.cl_frame.write_u64(1, self.ct_iova);
        self.cl_frame.write_u64(2, 0);
        self.cl_frame.write_u64(3, 0);

        let fis0 = u64::from_le_bytes([0x27, 0x80, 0x25, 0x00, 0x00, 0x00, 0x00, 0x40]);
        let fis1 = u64::from_le_bytes([0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00]);
        self.ct_frame.write_u64(0, fis0);
        self.ct_frame.write_u64(1, fis1);
        self.ct_frame.write_u64(2, 0);
        self.ct_frame.write_u64(16, dma_target);
        self.ct_frame.write_u64(17, 511u64 << 32);

        crate::arch::dma_cache_sync_ram(self.cl_frame.pa(), PAGE_SIZE, true);
        crate::arch::dma_cache_sync_ram(self.fb_frame.pa(), PAGE_SIZE, true);
        crate::arch::dma_cache_sync_ram(self.ct_frame.pa(), PAGE_SIZE, true);

        regs.write32(p + PX_CLB, self.cl_iova as u32);
        regs.write32(p + PX_CLBU, (self.cl_iova >> 32) as u32);
        regs.write32(p + PX_FB, self.fb_iova as u32);
        regs.write32(p + PX_FBU, (self.fb_iova >> 32) as u32);
        regs.write32(p + PX_IS, u32::MAX);
        regs.write32(p + PX_SERR, u32::MAX);

        let cmd = regs.read32(p + PX_CMD);
        regs.write32(p + PX_CMD, cmd | PX_CMD_FRE);
        regs.write32(p + PX_CMD, cmd | PX_CMD_FRE | PX_CMD_ST);

        for _ in 0..500 {
            if (regs.read32(p + PX_TFD) & 0x88) == 0 {
                break;
            }
            stall(100);
        }

        regs.write32(p + PX_CI, 1);

        let mut completed = false;
        for _ in 0..1000 {
            if (regs.read32(p + PX_CI) & 1) == 0 {
                completed = true;
                break;
            }
            if (regs.read32(p + PX_IS) & 0x7800_0000) != 0 {
                break;
            }
            stall(100);
        }
        self.stop_port();
        crate::arch::dma_cache_sync_ram(self.data_frame.pa(), PAGE_SIZE, false);
        completed
    }

    fn read_sector_bytes(&self) -> [u8; SECTOR] {
        let mut out = [0u8; SECTOR];
        for i in 0..(SECTOR / 8) {
            out[i * 8..(i + 1) * 8].copy_from_slice(&self.data_frame.read_u64(i).to_le_bytes());
        }
        out
    }

    #[cfg(target_arch = "x86_64")]
    fn program_msi(&self, cap: u32, addr: u64, data: u32) {
        let mut cmd_b = [0u8; 2];
        pci::read(self.func, 0x04, &mut cmd_b);
        let cmd = u16::from_le_bytes(cmd_b) | (1 << 10); // INTx Disable
        pci::write(self.func, 0x04, &cmd.to_le_bytes());

        let mut ctl_b = [0u8; 2];
        pci::read(self.func, cap + 2, &mut ctl_b);
        let ctl = u16::from_le_bytes(ctl_b) & !0x0071; // clear MSI Enable + Multiple Message Enable
        pci::write(self.func, cap + 2, &ctl.to_le_bytes());
        pci::write(self.func, cap + 4, &(addr as u32).to_le_bytes());
        if (ctl & 0x0080) != 0 {
            pci::write(self.func, cap + 8, &((addr >> 32) as u32).to_le_bytes());
            pci::write(self.func, cap + 12, &(data as u16).to_le_bytes());
        } else {
            pci::write(self.func, cap + 8, &(data as u16).to_le_bytes());
        }
        pci::write(self.func, cap + 2, &(ctl | 1).to_le_bytes());
    }

    #[cfg(target_arch = "x86_64")]
    fn disable_msi(&self, cap: u32) {
        let regs = self.mmio.mmio();
        regs.write32(self.port_off + PX_IE, 0);
        regs.write32(AHCI_GHC, regs.read32(AHCI_GHC) & !AHCI_GHC_IE);
        regs.write32(self.port_off + PX_IS, u32::MAX);
        regs.write32(AHCI_IS, u32::MAX);

        let mut ctl_b = [0u8; 2];
        pci::read(self.func, cap + 2, &mut ctl_b);
        let ctl = u16::from_le_bytes(ctl_b) & !0x0071;
        pci::write(self.func, cap + 2, &ctl.to_le_bytes());

        let mut cmd_b = [0u8; 2];
        pci::read(self.func, 0x04, &mut cmd_b);
        let cmd = u16::from_le_bytes(cmd_b) & !(1 << 10);
        pci::write(self.func, 0x04, &cmd.to_le_bytes());
    }

    #[cfg(target_arch = "x86_64")]
    fn read_sector_with_irq(&mut self, dma_target: u64) -> bool {
        {
            let regs = self.mmio.mmio();
            regs.write32(self.port_off + PX_IS, u32::MAX);
            regs.write32(AHCI_IS, u32::MAX);
            regs.write32(self.port_off + PX_IE, 1); // DHRS interrupt enable
            regs.write32(AHCI_GHC, regs.read32(AHCI_GHC) | AHCI_GHC_AE | AHCI_GHC_IE);
        }
        let ok = self.read_sector_into_bus_addr(dma_target);
        let regs = self.mmio.mmio();
        regs.write32(self.port_off + PX_IS, u32::MAX);
        regs.write32(AHCI_IS, u32::MAX);
        ok
    }
}

#[cfg(target_arch = "x86_64")]
fn verify_ahci_msi_ir_and_faults(harness: &mut AhciHarness) -> Result<(), &'static str> {
    let cap = find_pci_msi_cap(harness.func).ok_or("AHCI controller has no PCI MSI capability")?;
    let want_rid = u32::from(harness.bdf.requester_id());

    // Re-map data_frame to a fresh valid IOVA so AHCI commands succeed cleanly
    // and trigger PCI MSI writes without any DMA fault interference.
    let valid_iova = iommu::map_contiguous_in_range(
        harness.domain,
        harness.data_frame.pa(),
        1,
        0,
        u64::from(u32::MAX),
        true,
        true,
    )
    .ok_or("failed to re-map AHCI data IOVA for MSI IR proof")?;

    let tr = hal_int::translate_for_device(Raw::Messages(1), u64::MAX, Some(harness.bdf))
        .map_err(|_| "failed to translate remapped MSI for AHCI")?;
    let Some(msg) = hal_int::message(tr.vector) else {
        hal_int::release(tr.vector);
        let _ = iommu::unmap_range(harness.domain, valid_iova, 1, false);
        return Err("hal::interrupt::message returned None for remapped AHCI MSI");
    };
    // VT-d's remappable format sets address bit 4; AMD-Vi remaps the
    // message an unremapped interrupt uses.
    let remappable = iommu::ir_uses_remappable_format();
    if ((msg.address & (1 << 4)) != 0) != remappable {
        hal_int::release(tr.vector);
        let _ = iommu::unmap_range(harness.domain, valid_iova, 1, false);
        return Err("AHCI MSI message is not in the format interrupt remapping uses");
    }

    let Some(info) = hal_int::info(tr.vector) else {
        hal_int::release(tr.vector);
        let _ = iommu::unmap_range(harness.domain, valid_iova, 1, false);
        return Err("missing interrupt info for AHCI MSI vector");
    };
    let apic_id = crate::arch::processor_apic_id(usize::from(info.processor)).unwrap_or(0);

    kint::register(tr.vector, tr.level, msi_ir_isr);
    let result = (|| {
        // 1. Live valid remapped MSI delivery (VT-d: SVT=AllBits with AHCI
        //    BDF SID; AMD-Vi: the entry of the AHCI controller's own table).
        let _ = iommu::drain_faults();
        MSI_IR_HITS.store(0, Ordering::Release);
        harness.program_msi(cap, msg.address, msg.data);
        if !harness.read_sector_with_irq(valid_iova) {
            return Err("AHCI read with valid remapped MSI did not complete");
        }
        let mut arrived = false;
        for _ in 0..200 {
            if MSI_IR_HITS.load(Ordering::Acquire) >= 1 {
                arrived = true;
                break;
            }
            stall(100);
        }
        let ok_faults = iommu::drain_faults();
        if !arrived {
            return Err("valid remapped AHCI MSI was not delivered");
        }
        if !ok_faults.is_empty() {
            kprintln!("iommu.hw: unexpected faults during valid remapped MSI: {ok_faults:?}");
            return Err("unexpected fault during valid remapped AHCI MSI");
        }
        if !remappable {
            return verify_amdvi_refused_messages(harness, cap, tr.vector, valid_iova);
        }

        // 2. Non-present IRTE (P=0) must be blocked and logged with reason 0x22.
        let unused = iommu::ir_find_unused_handle()
            .ok_or("no unused IRTE handle available for non-present fault proof")?;
        let (np_addr, np_data) = crate::lib::hal::x86::message_remappable(unused, false, 0);
        let _ = iommu::drain_faults();
        MSI_IR_HITS.store(0, Ordering::Release);
        harness.program_msi(cap, np_addr, np_data);
        let _ = harness.read_sector_with_irq(valid_iova);
        stall(2000);
        let np_faults = iommu::drain_faults();
        if MSI_IR_HITS.load(Ordering::Acquire) != 0 {
            return Err("non-present IRTE MSI unexpectedly delivered");
        }
        if !np_faults
            .iter()
            .any(|f| f.source_id == want_rid && f.reason == FAULT_IR_NOT_PRESENT)
        {
            kprintln!(
                "iommu.hw: non-present IRTE did not record fault 0x22 (want rid={want_rid:#x}, got {np_faults:?})"
            );
            return Err("non-present IRTE MSI did not record VT-d fault reason 0x22");
        }

        // 3. Wrong SID (SVT=AllBits) must be blocked and logged with reason 0x26.
        let wrong_sid = harness.bdf.requester_id() ^ 0x0001;
        let wrong_handle =
            iommu::ir_alloc_raw_sid(wrong_sid, SidVerify::AllBits, tr.vector as u8, apic_id)
                .ok_or("ir_alloc_raw_sid failed for SID mismatch proof")?;
        let (sid_addr, sid_data) = crate::lib::hal::x86::message_remappable(wrong_handle, false, 0);
        let _ = iommu::drain_faults();
        MSI_IR_HITS.store(0, Ordering::Release);
        harness.program_msi(cap, sid_addr, sid_data);
        let _ = harness.read_sector_with_irq(valid_iova);
        stall(2000);
        let sid_faults = iommu::drain_faults();
        iommu::ir_free(wrong_handle);
        if MSI_IR_HITS.load(Ordering::Acquire) != 0 {
            return Err("SID-mismatched IRTE MSI unexpectedly delivered");
        }
        if !sid_faults
            .iter()
            .any(|f| f.source_id == want_rid && f.reason == FAULT_IR_SID_MISMATCH)
        {
            kprintln!(
                "iommu.hw: SID mismatch did not record fault 0x26 (want rid={want_rid:#x}, got {sid_faults:?})"
            );
            return Err("SID-mismatched MSI did not record VT-d fault reason 0x26");
        }

        // 4. Out-of-range IRTE handle (>= IRT_ENTRIES) must be blocked and logged with reason 0x21.
        //    (GSTS.CFIS=0 is also verified in `iommu.hw.active`; QEMU's `intel-iommu`
        //    strictly enforces 0x21/0x22/0x26 while bypassing CFIS on compat MSIs.)
        let oob_handle = IRT_ENTRIES as u16 + 7;
        let (oob_addr, oob_data) = crate::lib::hal::x86::message_remappable(oob_handle, false, 0);
        let _ = iommu::drain_faults();
        MSI_IR_HITS.store(0, Ordering::Release);
        harness.program_msi(cap, oob_addr, oob_data);
        let _ = harness.read_sector_with_irq(valid_iova);
        stall(2000);
        let oob_faults = iommu::drain_faults();
        if MSI_IR_HITS.load(Ordering::Acquire) != 0 {
            return Err("out-of-range IRTE MSI unexpectedly delivered");
        }
        if !oob_faults
            .iter()
            .any(|f| f.source_id == want_rid && f.reason == FAULT_IR_INDEX_OUT_OF_RANGE)
        {
            kprintln!(
                "iommu.hw: out-of-range IRTE did not record fault 0x21 (want rid={want_rid:#x}, got {oob_faults:?})"
            );
            return Err("out-of-range IRTE MSI did not record VT-d fault reason 0x21");
        }
        Ok(())
    })();

    harness.disable_msi(cap);
    kint::unregister(tr.vector);
    hal_int::release(tr.vector);
    let _ = iommu::unmap_range(harness.domain, valid_iova, 1, false);
    result
}

/// Have the AHCI controller send the message `(address, data)`, one
/// interrupt remapping must refuse: whether an interrupt arrived all the
/// same, on a vector with [`msi_ir_isr`] or on one with nothing.
#[cfg(target_arch = "x86_64")]
fn refused_message_delivered(
    harness: &mut AhciHarness,
    cap: u32,
    valid_iova: u64,
    address: u64,
    data: u32,
) -> bool {
    let strays = kint::strays();
    MSI_IR_HITS.store(0, Ordering::Release);
    harness.program_msi(cap, address, data);
    let _ = harness.read_sector_with_irq(valid_iova);
    stall(2000);
    MSI_IR_HITS.load(Ordering::Acquire) != 0 || kint::strays() != strays
}

/// What AMD-Vi refuses of the AHCI controller, whose interrupt remapping
/// table has an entry for `vector` and no other: a vector another device's
/// table has, a vector no table has, and an entry beyond the table's end.
/// QEMU's `amd-iommu` logs no event for an interrupt it refuses (see the
/// module's notes), so the refusal is what is checked.
#[cfg(target_arch = "x86_64")]
fn verify_amdvi_refused_messages(
    harness: &mut AhciHarness,
    cap: u32,
    vector: u32,
    valid_iova: u64,
) -> Result<(), &'static str> {
    // 2. A vector the function next to the controller may raise: only the
    //    table of the device that sends a message is consulted.
    let other = PciBdf::from_requester_id(harness.bdf.segment, harness.bdf.requester_id() ^ 0x0001);
    let spare = hal_int::translate_for_device(Raw::Messages(1), u64::MAX, Some(other))
        .map_err(|_| "failed to translate an MSI for the function next to the AHCI controller")?;
    let Some(theirs) = hal_int::message(spare.vector) else {
        hal_int::release(spare.vector);
        return Err("hal::interrupt::message returned None for the other function's MSI");
    };
    kint::register(spare.vector, spare.level, msi_ir_isr);
    let delivered =
        refused_message_delivered(harness, cap, valid_iova, theirs.address, theirs.data);
    kint::unregister(spare.vector);
    hal_int::release(spare.vector);
    if delivered {
        return Err("MSI on a vector of another device's table unexpectedly delivered");
    }

    // 3. The same vector, which no table has an entry for any more.
    let delivered =
        refused_message_delivered(harness, cap, valid_iova, theirs.address, theirs.data);
    if delivered {
        return Err("MSI on a vector with no remapping entry unexpectedly delivered");
    }

    // 4. An entry beyond the table's end. The entry a message names is
    //    bits 10:0 of its data: this one is the controller's own vector
    //    with the next bit set.
    let own = hal_int::message(vector).ok_or("no message for the AHCI controller's own MSI")?;
    let beyond = own.data | amdvi::IRT_ENTRIES as u32;
    let delivered = refused_message_delivered(harness, cap, valid_iova, own.address, beyond);
    if delivered {
        return Err("MSI naming an entry beyond the remapping table unexpectedly delivered");
    }
    Ok(())
}

impl Drop for AhciHarness {
    fn drop(&mut self) {
        self.stop_port();
        let _ = iommu::detach_bdf_from(self.domain, self.bdf);
        if let Some(iova) = self.data_iova.take() {
            let _ = iommu::unmap_range(self.domain, iova, 1, false);
        }
        let _ = iommu::unmap_range(self.domain, self.ct_iova, 1, false);
        let _ = iommu::unmap_range(self.domain, self.fb_iova, 1, false);
        let _ = iommu::unmap_range(self.domain, self.cl_iova, 1, false);
        let _ = iommu::destroy_domain(self.domain);
    }
}

fn run_hw(r: &mut Report, _: &BootInfo) {
    crate::test::keeps_what_it_started();
    r.check("iommu.hw.active", check_hw_active);
    r.check("iommu.hw.interface", check_hw_interface);

    let mut harness = match AhciHarness::init() {
        Ok(h) => h,
        Err(why) => {
            r.fail("iommu.hw.ahci_iova", format_args!("{why}"));
            r.fail("iommu.hw.fault_block", format_args!("skipped: {why}"));
            return;
        }
    };

    let _ = iommu::drain_faults();

    let Some(data_iova) = harness.data_iova else {
        r.fail("iommu.hw.ahci_iova", format_args!("missing data_iova"));
        r.fail("iommu.hw.fault_block", format_args!("missing data_iova"));
        return;
    };
    harness.fill_data_frame(0x5A);
    let ok_done = harness.read_sector_into_bus_addr(data_iova);
    let got = harness.read_sector_bytes();
    let mut expected = [0u8; SECTOR];
    pattern::fill(&mut expected, 0, ORIGINAL);
    let legit_faults = iommu::drain_faults();
    if !ok_done {
        r.fail(
            "iommu.hw.ahci_iova",
            format_args!("AHCI READ DMA EXT via IOVA {data_iova:#x} timed out or errored"),
        );
    } else if got != expected {
        r.fail(
            "iommu.hw.ahci_iova",
            format_args!("sector 0 via IOVA {data_iova:#x} did not match disk pattern"),
        );
    } else if !legit_faults.is_empty() {
        r.fail(
            "iommu.hw.ahci_iova",
            format_args!("unexpected hardware IOMMU faults during valid DMA: {legit_faults:?}"),
        );
    } else {
        r.ok_with(
            "iommu.hw.ahci_iova",
            format_args!(
                "iova={data_iova:#x} pa={:#x}",
                harness.data_frame.pa().raw()
            ),
        );
    }

    let unmapped = iommu::unmap_range(harness.domain, data_iova, 1, false);
    harness.data_iova = None;
    let raw_pa = harness.data_frame.pa().raw();
    let want_rid = u32::from(harness.bdf.requester_id());

    harness.fill_data_frame(0xA5);
    let _ = harness.read_sector_into_bus_addr(raw_pa);
    let after_raw = harness.read_sector_bytes();
    let raw_faults = iommu::drain_faults();

    harness.fill_data_frame(0xC3);
    let _ = harness.read_sector_into_bus_addr(data_iova);
    let after_stale = harness.read_sector_bytes();
    let stale_faults = iommu::drain_faults();

    let raw_blocked = after_raw.iter().all(|&b| b == 0xA5);
    let stale_blocked = after_stale.iter().all(|&b| b == 0xC3);
    // QEMU's `amd-iommu` refuses these transfers and logs nothing (see
    // the module's notes).
    let logged = iommu::backend_name() != Some("AMD-Vi");
    let raw_fault_ok = !logged
        || raw_faults
            .iter()
            .any(|f| f.source_id == want_rid && (f.address & !0xFFF) == (raw_pa & !0xFFF));
    let stale_fault_ok = !logged
        || stale_faults
            .iter()
            .any(|f| f.source_id == want_rid && (f.address & !0xFFF) == (data_iova & !0xFFF));

    if !unmapped {
        r.fail(
            "iommu.hw.fault_block",
            format_args!("unmap_range returned false"),
        );
    } else if !raw_blocked {
        r.fail(
            "iommu.hw.fault_block",
            format_args!("raw-PA DMA bypass corrupted RAM despite active IOMMU"),
        );
    } else if !raw_fault_ok {
        r.fail(
            "iommu.hw.fault_block",
            format_args!(
                "raw-PA DMA bypass did not record hardware fault (want rid={want_rid:#x} page={:#x}, got {raw_faults:?})",
                raw_pa & !0xFFF
            ),
        );
    } else if !stale_blocked {
        r.fail(
            "iommu.hw.fault_block",
            format_args!("stale-IOVA DMA after unmap+IOTLB flush corrupted RAM"),
        );
    } else if !stale_fault_ok {
        r.fail(
            "iommu.hw.fault_block",
            format_args!(
                "stale-IOVA DMA did not record hardware fault (want rid={want_rid:#x} page={:#x}, got {stale_faults:?})",
                data_iova & !0xFFF
            ),
        );
    } else {
        #[cfg(target_arch = "x86_64")]
        let ir_res = verify_ahci_msi_ir_and_faults(&mut harness);
        #[cfg(not(target_arch = "x86_64"))]
        let ir_res: Result<(), &'static str> = Ok(());

        match ir_res {
            Ok(()) => r.ok_with(
                "iommu.hw.fault_block",
                format_args!(
                    "rid={want_rid:#x} raw_faults={} stale_faults={}",
                    raw_faults.len(),
                    stale_faults.len()
                ),
            ),
            Err(why) => r.fail("iommu.hw.fault_block", format_args!("{why}")),
        }
    }
    drop(harness);
}

fn check_fat_active() -> Result<(), &'static str> {
    if !iommu::is_active() {
        return Err("hardware IOMMU is not active");
    }
    #[cfg(target_arch = "x86_64")]
    {
        if !iommu::ir_active() {
            return Err("interrupt remapping is not active in FAT32 boot");
        }
        let st = iommu::ir_status().ok_or("iommu::ir_status returned None")?;
        if !st.ires || !st.qies || st.cfis || st.active_irtes == 0 {
            kprintln!("iommu.fat: unexpected IR status: {st:?}");
            return Err(
                "interrupt remapping status invalid in FAT32 boot (want IRES=1, QIES=1, CFIS=0, IRTEs>0)",
            );
        }
    }
    if !crate::io::service::running("storahci") || !crate::io::service::running("fastfat") {
        return Err("storahci or fastfat is not running");
    }
    let _ = get_v1_ops()?;
    Ok(())
}

fn check_fat_io() -> Result<(), &'static str> {
    let _ = iommu::drain_faults();
    super::fat::read()?;
    super::fat::write()?;
    let faults = iommu::drain_faults();
    if !faults.is_empty() {
        kprintln!("iommu.fat: unexpected faults during Windows storage I/O: {faults:?}");
        return Err("unexpected hardware IOMMU faults during FAT32 I/O");
    }
    Ok(())
}

fn check_fat_domains() -> Result<(), &'static str> {
    let ops = get_v1_ops()?;
    let ahci_node = crate::pnp::node::by_instance(
        "PCI\\VEN_8086&DEV_2922&SUBSYS_11001AF4&REV_02\\3&11583659&0&FA",
    )
    .and_then(crate::pnp::node::get)
    .ok_or("PnP AHCI controller node not found")?;
    let ahci_pdo = ahci_node.pdo() as *mut DEVICE_OBJECT;
    let bdf = crate::pnp::node::pci_bdf_for_pdo(ahci_pdo.addr())
        .ok_or("pci_bdf_for_pdo failed for AHCI PDO")?;

    let mut len = 0u32;
    let mut rid = 0u32;
    let mut query = [ahci_pdo.addr() as u64, 0xFFFF];
    let mut returned = 0u32;
    // SAFETY: `ahci_pdo` is a live PnP PDO; local buffers are writable.
    let (st_sz, st_rid, st_rr) = unsafe {
        (
            (ops.QueryInputMappings)(ahci_pdo, core::ptr::null_mut(), 0, &raw mut len),
            (ops.QueryInputMappings)(
                ahci_pdo,
                &raw mut rid,
                size_of::<u32>() as u32,
                &raw mut len,
            ),
            HalQuerySystemInformation(
                HAL_QUERY_IOMMU_RESERVED_REGIONS,
                size_of::<[u64; 2]>() as u32,
                query.as_mut_ptr().cast(),
                &raw mut returned,
            ),
        )
    };
    if st_sz != STATUS_BUFFER_TOO_SMALL || len != 4 || st_rid != STATUS_SUCCESS {
        return Err("QueryInputMappings failed for AHCI PDO");
    }
    if rid != u32::from(bdf.requester_id()) {
        return Err("QueryInputMappings returned wrong AHCI requester ID");
    }
    if st_rr != STATUS_NOT_FOUND && st_rr != STATUS_SUCCESS {
        return Err("HalQuerySystemInformation failed for AHCI PDO");
    }
    #[cfg(target_arch = "x86_64")]
    {
        let func = pci::Function {
            segment: bdf.segment,
            bus: bdf.bus,
            device: bdf.device,
            function: bdf.function,
        };
        if let Some(cap) = find_pci_msi_cap(func) {
            let (msi_enabled, msi_addr) = read_pci_msi_addr(func, cap);
            // VT-d's remappable format sets address bit 4; AMD-Vi remaps
            // the message an unremapped interrupt uses.
            let remappable = iommu::ir_uses_remappable_format();
            if msi_enabled && ((msi_addr & (1 << 4)) != 0) != remappable {
                kprintln!(
                    "iommu.fat: AHCI MSI addr {msi_addr:#x} is not in the format interrupt remapping uses"
                );
                return Err("pci.sys did not program the remapped MSI format into AHCI");
            }
        }
    }
    Ok(())
}

fn run_fat(r: &mut Report, _: &BootInfo) {
    crate::test::keeps_what_it_started();
    if crate::loader::boot_file("fastfat.sys").is_none() {
        r.skip_rest(format_args!("module fastfat.sys not provided"));
        return;
    }
    r.check("iommu.fat.active", check_fat_active);
    r.check("iommu.fat.io", check_fat_io);
    r.check("iommu.fat.domains", check_fat_domains);
}

fn run_off(r: &mut Report, _: &BootInfo) {
    r.check("iommu.off", || {
        if iommu::is_active() {
            return Err("iommu=off did not disable hardware IOMMU");
        }
        if iommu::ir_active() || iommu::ir_status().is_some() {
            return Err("iommu=off did not disable interrupt remapping");
        }
        let mut iface: MaybeUninit<DMA_IOMMU_INTERFACE> = MaybeUninit::zeroed();
        // SAFETY: verifying `STATUS_NOT_SUPPORTED` when IOMMU is disabled.
        let st =
            unsafe { IoGetIommuInterface(DMA_IOMMU_INTERFACE_VERSION, iface.as_mut_ptr().cast()) };
        if st != STATUS_NOT_SUPPORTED {
            return Err("IoGetIommuInterface did not return STATUS_NOT_SUPPORTED with iommu=off");
        }
        Ok(())
    });
}
