//! arm64.

mod atomic;
pub(crate) mod bytes;
mod chkstk;
mod clock;
pub(crate) mod cpu;
mod device;
mod gic;
mod pci;
pub(crate) mod platform;
pub(crate) mod seh;
#[cfg(feature = "selftest")]
pub(crate) mod seh_test;
pub(crate) mod smmu;
mod smp;
mod switch;
mod trap;
pub(crate) mod unwind;
pub(crate) mod user;
mod variadic;

pub(crate) use smmu as iommu;

pub(crate) use atomic::swap_pair;
#[cfg(feature = "selftest")]
pub(crate) use chkstk::chkstk_test;
pub(crate) use chkstk::nk_chkstk;
#[cfg(feature = "selftest")]
pub(crate) use device::TestSource as InterruptTestSource;
pub(crate) use device::{
    InterruptVectors, LineController, acpi_device_interrupts, hal_hardware_id, interrupt_message,
    isa_line, level_line_polarity,
};

pub(crate) fn interrupt_message_remappable(
    _handle: u16,
    _shv: bool,
    _subhandle: u16,
) -> Option<(u64, u32)> {
    None
}

pub(crate) fn interrupt_message_edge_remapped(_vector: u32) -> Option<(u64, u32)> {
    None
}

pub(crate) fn processor_apic_id(_processor: usize) -> Option<u32> {
    None
}

pub(crate) fn line_controller_ioapic_id(_ctrl: &LineController, _gsi: u32) -> Option<u8> {
    None
}

pub(crate) fn line_controller_route(
    ctrl: &mut LineController,
    line: crate::lib::hal::interrupt::Line,
    vector: u32,
    level: u8,
    processor: usize,
    _remapping: crate::lib::hal::interrupt::LineRemapping,
) -> bool {
    ctrl.line_route(line, vector, level, processor)
}

/// Nothing to do: no line is routed so that its interrupt's end has to be
/// told to the GIC apart from the end of interrupt itself.
pub(crate) fn line_interrupt_ended(_vector: u32) {}

pub(crate) fn iommu_ir_active(_hw: &iommu::HwIommu) -> bool {
    false
}

pub(crate) fn iommu_ir_uses_remappable_format(_hw: &iommu::HwIommu) -> bool {
    false
}

pub(crate) fn iommu_ir_prepare(_hw: &mut iommu::HwIommu, _bdf: crate::lib::hal::iommu::PciBdf) {}

pub(crate) fn iommu_ir_status(_hw: &iommu::HwIommu) -> Option<crate::hal::iommu::IrStatus> {
    None
}

pub(crate) fn iommu_ir_alloc_ioapic(
    _hw: &mut iommu::HwIommu,
    _ioapic_id: u8,
    _vector: u8,
    _dest_apic_id: u32,
    _level_triggered: bool,
) -> Option<u16> {
    None
}

pub(crate) fn iommu_ir_alloc_msi(
    _hw: &mut iommu::HwIommu,
    _bdf: Option<crate::lib::hal::iommu::PciBdf>,
    _vector: u8,
    _dest_apic_id: u32,
) -> Option<u16> {
    None
}

pub(crate) fn iommu_ir_alloc_msi_block(
    _hw: &mut iommu::HwIommu,
    _bdf: Option<crate::lib::hal::iommu::PciBdf>,
    _first_vector: u8,
    _count: usize,
    _dest_apic_id: u32,
) -> Option<u16> {
    None
}

pub(crate) fn iommu_ir_alloc_raw_sid(
    _hw: &mut iommu::HwIommu,
    _sid: u16,
    _svt: crate::lib::hal::iommu::vtd::SidVerify,
    _vector: u8,
    _dest_apic_id: u32,
) -> Option<u16> {
    None
}

pub(crate) fn iommu_ir_free(_hw: &mut iommu::HwIommu, _handle: u16) {}

pub(crate) fn iommu_ir_find_unused_handle(_hw: &iommu::HwIommu) -> Option<u16> {
    None
}
pub(crate) use pci::{AML_FORBIDDEN_PORTS, PciPorts, port_read, port_write};
pub(crate) use user::{
    CONTEXT_PARTS, ContextXState, DebugRegs, KeUserModeCallback, NtCallbackReturn,
    context_unsupported, context_wants_xstate, continue_with_context, enter_user_mode,
    initial_user_context, raise_exception_captured, read_user_context, write_user_context,
    xstate_avx_chunk_bounds,
};

#[cfg(feature = "selftest")]
pub(crate) use gic::{TEST_HIGH, TEST_LOW, TEST_STRAY};
pub(crate) use gic::{
    disable_interrupts, enable_interrupts, init as interrupts_init, interrupt_enable,
    self_interrupt, stop_others,
};
pub(super) use gic::{interrupts_off_raw, interrupts_restore_raw, with_interrupts_enabled_raw};

/// `(interrupt id, IRQL)` of the interrupt that runs a thread's kernel
/// APCs: APC_LEVEL.
pub(crate) const APC: (u32, u8) = (4, 1);

/// `(interrupt id, IRQL)` of the interrupt a processor sends itself to
/// run its deferred procedure calls: DISPATCH_LEVEL.
pub(crate) const DPC: (u32, u8) = (3, 2);

/// The interrupt model Windows' HAL reports to `acpi.sys`, which hands
/// it to the firmware's `_PIC` method: a version 3 GIC.
pub(crate) const INTERRUPT_MODEL: u32 = 3;

/// `(interrupt id, IRQL)` of the interprocessor interrupt.
pub(crate) const IPI: (u32, u8) = (1, 14);

/// Interrupt processor `number` on the interprocessor interrupt.
pub(crate) fn ipi_send(number: usize) {
    interrupt_processor(number, IPI.0);
}

/// Broadcast the interprocessor interrupt to every other processor in a
/// single `ICC_SGI1R_EL1` (`IRM=1`) write.
pub(crate) fn ipi_send_others() {
    gic::send_interrupt_others(IPI.0);
}

/// Send processor `number` the software-generated interrupt `vector`.
pub(crate) fn interrupt_processor(number: usize, vector: u32) {
    gic::send_interrupt(number, vector);
}

pub(crate) use cpu::{
    current_thread, irql, pcr, percpu, percpu_of, prepare as cpu_prepare, raise_irql, set_irql,
};
pub(crate) use smp::{prepare as smp_prepare, start as cpu_start};
#[cfg(feature = "selftest")]
/// The hardware's own name for the processor running this code: its
/// MPIDR affinity, asked of the processor itself.
pub(crate) fn hardware_processor() -> u64 {
    platform::current_cpu_id()
}

pub(super) use switch::wait_for_interrupt_raw;
#[cfg(feature = "selftest")]
pub(crate) use switch::{all_registers_survive, callee_saved_survive};
pub(crate) use switch::{call_on_stack, context_switch, new_context};
pub(crate) use trap::driver_breakpoint;
#[cfg(feature = "selftest")]
pub(crate) use trap::{breakpoint, breakpoints, fp_trap_test};

use crate::lib::bootinfo::{BootInfo, Serial};

pub(crate) const NAME: &str = "aarch64";

/// The diagnostic UART: an ARM PL011, as firmware left it set up.
///
/// # Invariants
/// - `mmio` covers the firmware-described 4 KiB PL011 register page in the
///   permanent direct map.
#[derive(Clone, Copy)]
pub(crate) struct Uart {
    mmio: crate::memory::io::Mmio<'static>,
}

impl Uart {
    /// Construct a diagnostic UART handle from the boot-supplied [`BootInfo`].
    ///
    /// # Safety
    /// `info` must be the verified firmware-provided [`BootInfo`] describing
    /// this machine's PL011 serial hardware in the permanent direct map.
    pub(crate) unsafe fn new(info: &BootInfo) -> Option<Self> {
        if info.serial.kind != Serial::MMIO_PL011 || info.serial.base == 0 {
            return None;
        }
        let va = info.hhdm_base.checked_add(info.serial.base)?;
        // SAFETY: per caller contract; PL011 occupies one 4 KiB device page in
        // the direct map.
        let mmio =
            unsafe { crate::memory::io::Mmio::new(va as *mut u8, crate::memory::PAGE_SIZE) }?;
        Some(Self { mmio })
    }

    pub(crate) fn put(&self, byte: u8) {
        const DATA: usize = 0x00;
        const FLAGS: usize = 0x18;
        const TX_FULL: u32 = 1 << 5;
        const MAX_TX_SPINS: usize = 100_000;
        for _ in 0..MAX_TX_SPINS {
            if self.mmio.read32(FLAGS) & TX_FULL == 0 {
                break;
            }
            core::hint::spin_loop();
        }
        self.mmio.write32(DATA, u32::from(byte));
    }
}

/// Stop this CPU for good.
pub(crate) fn halt() -> ! {
    loop {
        // SAFETY: masking interrupts and waiting on a halted CPU; omit `nomem`
        // so prior diagnostic stores are never reordered past `daifset`.
        unsafe { core::arch::asm!("msr daifset, #0xf", "wfi", options(nostack)) }
    }
}

/// Continue on a new stack: call `entry(info)` with the stack pointer at
/// `top`. Whatever was on the old stack is abandoned.
///
/// # Safety
/// `top` must be the 16-byte-aligned top of a mapped kernel stack exclusively
/// owned by this processor, and no live Rust frames on the old stack may need
/// destructors to run.
pub(crate) unsafe fn switch_stack(
    top: u64,
    entry: extern "C" fn(&'static BootInfo) -> !,
    info: &'static BootInfo,
) -> ! {
    // SAFETY: `top` is the top of a mapped stack nothing else uses, 16-byte
    // aligned; with no frame or return address the entry starts a fresh
    // call chain.
    unsafe {
        core::arch::asm!(
            "mov sp, {top}",
            "mov x29, xzr",
            "mov x30, xzr",
            "br {entry}",
            top = in(reg) top,
            entry = in(reg) entry,
            in("x0") info,
            options(noreturn),
        )
    }
}

/// Nothing to undo once every processor is running.
pub(crate) fn smp_finish() {}

/// Record the kernel stack this processor now runs on. Nothing to do
/// here: exception entry recognises an overflow from the stack pointer.
///
/// # Safety
/// Mirrors x86-64's `set_kernel_stack` contract (`bounds` describes a live
/// exclusively owned kernel stack).
pub(crate) unsafe fn set_kernel_stack(_bounds: crate::memory::stack::StackBounds) {}

/// Set the user-mode thread-local base (`TPIDR_EL0` / x86 `KERNEL_GS_BASE`).
pub(crate) fn set_user_gs_base(base: u64) {
    // SAFETY: writing `TPIDR_EL0` updates the current thread's EL0 TEB register.
    unsafe { core::arch::asm!("msr tpidr_el0, {}", in(reg) base, options(nomem, nostack)) };
}

/// Fault-safely read `(esr_imm16, x0, elr)` from a user thread's saved
/// `trap::Frame` at `tf_ptr` during a fatal hang stop.
///
/// # Safety
/// Caller must be the sole stopping processor with all peer CPUs settled.
pub(crate) unsafe fn read_trap_frame_summary(tf_ptr: u64) -> Option<(u64, u64, u64)> {
    if tf_ptr < 0xFFFF_8000_0000_0000 {
        return None;
    }
    let read_u64 = |off: usize| -> Option<u64> {
        let mut val = 0u64;
        let src = tf_ptr.checked_add(off as u64)?;
        // SAFETY: `fault_copy` catches unmapped or stale stack addresses cleanly.
        unsafe {
            seh::fault_copy(
                core::ptr::from_mut(&mut val).cast::<u8>(),
                src as *const u8,
                size_of::<u64>(),
            )
        }
        .ok()
        .map(|()| val)
    };
    let esr = read_u64(core::mem::offset_of!(trap::Frame, esr))?;
    let x0 = read_u64(core::mem::offset_of!(trap::Frame, x))?;
    let elr = read_u64(core::mem::offset_of!(trap::Frame, elr))?;
    Some((esr & 0xFFFF, x0, elr))
}

/// Take over the boot CPU, processor 0: exception vectors, PCR. Prints
/// nothing and takes no lock: it runs before either works.
///
/// # Safety
/// Must be called exactly once during single-threaded early boot on CPU 0.
pub(crate) unsafe fn cpu_init() {
    trap::init();
    cpu::init(0);
}

/// Indices into firmware's `MAIR_EL1`, which the loader looked up.
static PT_ARCH: crate::lib::kcore::BootOnce<crate::lib::memory::pt::Aarch64> =
    crate::lib::kcore::BootOnce::new();

pub(crate) fn mm_init(info: &BootInfo) {
    let mair: u64;
    // SAFETY: reading `MAIR_EL1` has no side effects.
    unsafe { core::arch::asm!("mrs {}, mair_el1", out(reg) mair, options(nomem, nostack)) };
    let mair_wc = crate::lib::memory::pt::Aarch64::from_mair(mair)
        .map(|a| a.mair_wc)
        .unwrap_or(info.mair_device);
    PT_ARCH.init(crate::lib::memory::pt::Aarch64 {
        mair_normal: info.mair_normal,
        mair_wc,
        mair_device: info.mair_device,
    });
}

/// The low 16 bits of `TCR_EL1` describe the lower half of the address
/// space. NK's are what `crate::lib::memory::pt` builds: 48-bit addresses, 4
/// KiB pages, cacheable inner-shareable table walks. Firmware's own may differ,
/// so they are replaced along with its table.
const TCR_T0_MASK: u64 = 0xFFFF;
const TCR_T0: u64 = 16 | 1 << 8 | 1 << 10 | 3 << 12;

/// Physical address of the root of the low half's tables, once built.
static LOW_ROOT: crate::lib::kcore::BootOnce<crate::lib::memory::Pa> =
    crate::lib::kcore::BootOnce::new();

/// Build NK's own low half and leave firmware's: a table holding only
/// the regions firmware's runtime services use, each at its physical
/// address. Code regions are writable too, because runtime driver
/// images mix code and data; device registers get device attributes.
/// Run once, on the boot processor, when memory can be allocated.
///
/// # Safety
/// Must be called once during single-threaded early boot after memory
/// allocation is initialized.
pub(crate) unsafe fn low_half_init() -> Result<(), &'static str> {
    use crate::lib::bootinfo::FirmwareUse;
    use crate::lib::memory::pt::{self, Prot, TableMem};
    use crate::memory::map::Tables;

    let root = Tables.alloc_table().ok_or("no memory for the low half")?;
    LOW_ROOT.init(root);
    let arch_pt = pt_arch();
    for (region, used_as) in crate::memory::firmware_regions() {
        let prot = match used_as {
            FirmwareUse::RuntimeCode => Prot::RWX,
            FirmwareUse::RuntimeMmio => Prot::DEVICE,
            FirmwareUse::RuntimeData if region.is_ram() => Prot::RW,
            _ => Prot::DEVICE,
        };
        let Some(len) = region.pages.checked_mul(4096) else {
            continue;
        };
        let Some(end) = region.phys.checked_add(len) else {
            continue;
        };
        if len == 0 || end > (1u64 << 48) {
            continue;
        }
        pt::map_range(
            &mut Tables,
            &arch_pt,
            root,
            region.phys,
            crate::lib::memory::Pa::new(region.phys),
            len,
            0,
            prot,
        )
        .map_err(|_| "cannot map firmware's runtime regions")?;
    }
    mapping_sync();
    adopt_low_half();
    Ok(())
}

/// Root page-table capability of the System process's low-half (`TTBR0_EL1`),
/// or `None` before [`low_half_init`].
pub(crate) fn kernel_address_space() -> Option<super::PageTableRoot> {
    LOW_ROOT
        .try_get()
        .copied()
        .map(super::PageTableRoot::from_arch_phys)
}

/// Physical address of the System process's low-half (`TTBR0_EL1`) root table,
/// or `Pa::ZERO` before [`low_half_init`].
pub(crate) fn kernel_address_space_pa() -> crate::lib::memory::Pa {
    kernel_address_space().map_or(crate::lib::memory::Pa::ZERO, super::PageTableRoot::pa)
}

/// Root page-table capability of the active low-half (`TTBR0_EL1`) root page table.
pub(crate) fn current_address_space() -> super::PageTableRoot {
    super::PageTableRoot::from_arch_phys(crate::lib::memory::Pa::new(
        current_ttbr0_raw() & 0x0000_FFFF_FFFF_F000,
    ))
}

#[inline]
fn current_ttbr0_raw() -> u64 {
    let ttbr: u64;
    // SAFETY: reading TTBR0_EL1 has no side effects.
    unsafe { core::arch::asm!("mrs {}, ttbr0_el1", out(reg) ttbr, options(nomem, nostack)) };
    ttbr
}

/// `TCR_EL1.A1` (bit 22): `0` selects `TTBR0_EL1` as the ASID source.
const TCR_A1: u64 = 1 << 22;
/// `TCR_EL1.AS` (bit 36): `1` enables 16-bit ASIDs when supported.
const TCR_AS: u64 = 1 << 36;

/// Maximum tracked simultaneous user address spaces in the arm64 ASID table.
const ASID_TABLE_SLOTS: usize = 256;

static ASID_ALLOC: crate::kcore::SpinLock<
    crate::lib::memory::tlb_id::AsidAllocator<ASID_TABLE_SLOTS, { crate::hal::platform::MAX_CPUS }>,
> = crate::kcore::SpinLock::new(
    crate::kcore::Rank::TlbAsid,
    crate::lib::memory::tlb_id::AsidAllocator::new(crate::lib::memory::tlb_id::ARM64_ASID_MAX_8BIT),
);
// ATOMIC(protocol(Lock-Free Publication and Claims)): written once during BSP adopt_low_half before APs start
static ASID_CONFIGURED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

#[inline]
fn tlbi_asid_broadcast(asid: u16) {
    let operand = crate::lib::memory::tlb_id::arm64_tlbi_asid_operand(asid);
    // SAFETY: inner-shareable TLB invalidation by ASID discards cached
    // translations for `asid` across all CPUs with no memory-safety hazard.
    unsafe {
        core::arch::asm!(
            "dsb ishst",
            "tlbi aside1is, {}",
            "dsb ish",
            "isb",
            in(reg) operand,
            options(nostack),
        );
    }
}

/// Flush and release the arm64 ASID owned by a destroyed user address space
/// before its root page-table frame is freed.
pub(crate) fn release_address_space(root: super::PageTableRoot) {
    let mut alloc = ASID_ALLOC.lock();
    if let Some(asid) = alloc.release(root.pa().raw()) {
        // Flush while holding `ASID_ALLOC` so no peer CPU can reuse `asid`
        // before the broadcast invalidation completes.
        tlbi_asid_broadcast(asid);
    }
}

/// Switch this CPU's low half (`TTBR0_EL1`) to the root page table at `root`
/// with a per-space hardware ASID (`TTBR0_EL1[63:48]`). Uses ARM ARM D5.10.2
/// break-before-make (`TCR_EL1.EPD0 = 1` -> `msr ttbr0_el1` -> `EPD0 = 0`)
/// without issuing `tlbi vmalle1` on every context switch.
///
/// # Safety
/// `root` must name a live L0 page-table frame in NK's format.
pub(crate) unsafe fn switch_address_space(root: super::PageTableRoot) {
    let pa = root.pa();
    let _irq = super::InterruptsOff::new();
    let cpu = crate::kcore::pcr::current_processor() as usize;
    let sys = kernel_address_space_pa().raw();
    let cur_ttbr = current_ttbr0_raw();
    let cur_pa = cur_ttbr & crate::lib::memory::tlb_id::ARM64_TTBR_ADDR_MASK;
    let cur_asid = (cur_ttbr >> 48) as u16;
    let mut alloc = ASID_ALLOC.lock();
    if cur_pa == pa.raw() && alloc.is_current_for(cpu, pa.raw(), cur_asid, sys) {
        return;
    }
    // Hold `ASID_ALLOC` across the entire break-before-make switch:
    // 1. Set `TCR_EL1.EPD0 = 1; isb` BEFORE `assign()` and any `tlbi vmalle1is`
    //    so this CPU cannot speculatively walk its outgoing `TTBR0_EL1` and
    //    refill a retiring ASID during rollover.
    // 2. Complete `msr ttbr0_el1` and clear `EPD0` BEFORE dropping `ASID_ALLOC`
    //    so every other CPU's hardware `TTBR0_EL1` always matches `active[c]`
    //    whenever any CPU triggers a rollover.
    let saved_tcr: u64;
    // SAFETY: kernel runs in `TTBR1_EL1` with interrupts masked; setting
    // `TCR_EL1.EPD0` (bit 7) disables speculative `TTBR0_EL1` walks only.
    unsafe {
        core::arch::asm!(
            "mrs {tcr}, tcr_el1",
            "orr {tcr_off}, {tcr}, #(1 << 7)",
            "msr tcr_el1, {tcr_off}",
            "isb",
            tcr = out(reg) saved_tcr,
            tcr_off = out(reg) _,
            options(nostack),
        );
    }
    let assignment = alloc.assign(cpu, pa.raw(), sys);
    if assignment.rollover_flush {
        crate::testhooks::note_tlb_id_switch(false);
        // SAFETY: ASID generation wrapped with `EPD0 = 1` on this CPU and
        // `ASID_ALLOC` held across all peers; broadcast full EL1/EL0 TLB
        // invalidation before activating generation+1 ASIDs.
        unsafe {
            core::arch::asm!(
                "dsb ishst",
                "tlbi vmalle1is",
                "dsb ish",
                "isb",
                options(nostack),
            );
        }
    } else if let Some(evicted) = assignment.evicted_asid {
        // Flush while holding `ASID_ALLOC` before any peer can observe the
        // reassigned slot.
        tlbi_asid_broadcast(evicted);
    }
    let encoded = crate::lib::memory::tlb_id::encode_arm64_ttbr0(pa.raw(), assignment.asid);
    // SAFETY: per caller contract; `EPD0` is set, interrupts are masked, and
    // restoring `saved_tcr` re-enables `TTBR0_EL1` walks only after `encoded`
    // is synchronized by `isb`.
    unsafe {
        core::arch::asm!(
            "msr ttbr0_el1, {root}",
            "isb",
            "msr tcr_el1, {tcr}",
            "isb",
            root = in(reg) encoded,
            tcr = in(reg) saved_tcr,
            options(nostack),
        );
    }
    drop(alloc);
    if assignment.asid != 0 {
        crate::testhooks::note_tlb_id_switch(true);
    }
}

/// Nothing to copy on arm64: `TTBR1_EL1` holds the kernel half independently
/// of each process's `TTBR0_EL1`.
///
/// # Safety
/// Mirrors x86-64's `copy_kernel_half` contract.
pub(crate) unsafe fn copy_kernel_half(_dst_root: super::PageTableRoot) {}

/// Make NK's low half this processor's. The caller runs in the upper
/// half with interrupts masked, so nothing uses the lower one while the
/// table and its format change; stale translations are dropped.
pub(crate) fn adopt_low_half() {
    let mmfr0: u64;
    // SAFETY: reading `ID_AA64MMFR0_EL1` is an architectural feature query.
    unsafe {
        core::arch::asm!("mrs {}, id_aa64mmfr0_el1", out(reg) mmfr0, options(nomem, nostack))
    };
    let max_asid = crate::lib::memory::tlb_id::arm64_max_asid_from_mmfr0(mmfr0);
    if !ASID_CONFIGURED.swap(true, core::sync::atomic::Ordering::AcqRel) {
        ASID_ALLOC.lock().set_max_asid(max_asid);
        crate::testhooks::record_tlb_id_enabled(true);
    }
    let clear_mask = TCR_T0_MASK | TCR_A1 | TCR_AS;
    let set_bits = TCR_T0
        | if max_asid == crate::lib::memory::tlb_id::ARM64_ASID_MAX_16BIT {
            TCR_AS
        } else {
            0
        };
    // SAFETY: per the above, and `LOW_ROOT` is a table in NK's format (ASID 0).
    unsafe {
        core::arch::asm!(
            "msr ttbr0_el1, {root}",
            "mrs {tcr}, tcr_el1",
            "bic {tcr}, {tcr}, {mask}",
            "orr {tcr}, {tcr}, {low}",
            "msr tcr_el1, {tcr}",
            "isb",
            "tlbi vmalle1",
            "dsb nsh",
            "isb",
            root = in(reg) LOW_ROOT.get().raw(),
            tcr = out(reg) _,
            mask = in(reg) clear_mask,
            low = in(reg) set_bits,
            options(nostack),
        );
    }
}

/// Physical address of the root of the table tree that translates `va`:
/// each half of the address space has its own.
pub(crate) fn pt_root_of(va: u64) -> crate::lib::memory::Pa {
    if va >> 63 == 0 {
        current_address_space().pa()
    } else {
        pt_root()
    }
}

/// Run a UEFI runtime service call while preserving NEON/FP state (q0..q31,
/// FPCR, FPSR) and switching `TTBR0_EL1` to `LOW_ROOT` where firmware runtime
/// regions are identity-mapped.
pub(crate) fn firmware_call<R>(call: impl FnOnce() -> R) -> R {
    #[repr(C, align(16))]
    struct FpSave {
        q: [[u64; 2]; 32],
        fpcr: u64,
        fpsr: u64,
    }
    let mut fp = FpSave {
        q: [[0; 2]; 32],
        fpcr: 0,
        fpsr: 0,
    };
    // SAFETY: `fp` is 16-byte aligned on the stack and FP/SIMD (`CPACR_EL1.FPEN`)
    // is enabled at boot.
    unsafe {
        core::arch::asm!(
            "stp q0, q1, [{p}, #0]",
            "stp q2, q3, [{p}, #32]",
            "stp q4, q5, [{p}, #64]",
            "stp q6, q7, [{p}, #96]",
            "stp q8, q9, [{p}, #128]",
            "stp q10, q11, [{p}, #160]",
            "stp q12, q13, [{p}, #192]",
            "stp q14, q15, [{p}, #224]",
            "stp q16, q17, [{p}, #256]",
            "stp q18, q19, [{p}, #288]",
            "stp q20, q21, [{p}, #320]",
            "stp q22, q23, [{p}, #352]",
            "stp q24, q25, [{p}, #384]",
            "stp q26, q27, [{p}, #416]",
            "stp q28, q29, [{p}, #448]",
            "stp q30, q31, [{p}, #480]",
            "mrs {c}, fpcr",
            "mrs {s}, fpsr",
            p = in(reg) fp.q.as_mut_ptr(),
            c = out(reg) fp.fpcr,
            s = out(reg) fp.fpsr,
            options(nostack),
        );
    }
    let saved = current_address_space();
    if let Some(system) = kernel_address_space()
        && saved != system
    {
        // SAFETY: `system` is `LOW_ROOT`.
        unsafe { switch_address_space(system) };
    }
    let result = call();
    if !saved.pa().is_zero() && current_address_space() != saved {
        // SAFETY: `saved` was the live L0 root active on entry to `firmware_call`.
        unsafe { switch_address_space(saved) };
    }
    // SAFETY: restoring the exact state saved above.
    unsafe {
        core::arch::asm!(
            "ldp q0, q1, [{p}, #0]",
            "ldp q2, q3, [{p}, #32]",
            "ldp q4, q5, [{p}, #64]",
            "ldp q6, q7, [{p}, #96]",
            "ldp q8, q9, [{p}, #128]",
            "ldp q10, q11, [{p}, #160]",
            "ldp q12, q13, [{p}, #192]",
            "ldp q14, q15, [{p}, #224]",
            "ldp q16, q17, [{p}, #256]",
            "ldp q18, q19, [{p}, #288]",
            "ldp q20, q21, [{p}, #320]",
            "ldp q22, q23, [{p}, #352]",
            "ldp q24, q25, [{p}, #384]",
            "ldp q26, q27, [{p}, #416]",
            "ldp q28, q29, [{p}, #448]",
            "ldp q30, q31, [{p}, #480]",
            "msr fpcr, {c}",
            "msr fpsr, {s}",
            p = in(reg) fp.q.as_ptr(),
            c = in(reg) fp.fpcr,
            s = in(reg) fp.fpsr,
            options(nostack),
        );
    }
    result
}

/// Whether this architecture maps per-session kernel address space into
/// process page tables (`false` on arm64 while `TTBR1_EL1` is shared globally).
pub(crate) const fn session_space_supported() -> bool {
    false
}

/// Per-session PDPT hook (no-op on arm64 while `TTBR1_EL1` is shared globally).
///
/// # Safety
/// Mirrors x86-64's `set_session_pdpt` contract.
pub(crate) unsafe fn set_session_pdpt(
    _root: super::PageTableRoot,
    _pdpt: Option<crate::lib::memory::Pa>,
) {
}

/// `KUSER_SHARED_DATA` `(ImageNumber, NativeProcessorArchitecture, TestRetInstruction)`.
pub(crate) const KUSD_MACHINE_TUPLE: (u16, u16, u64) = (0xAA64, 12, 0);

/// Order prior stores (`dsb ishst`).
#[inline]
pub(crate) fn store_barrier() {
    // SAFETY: `dsb ishst` orders prior stores without touching memory or flags.
    unsafe { core::arch::asm!("dsb ishst", options(nostack, preserves_flags)) };
}

// IEEE-754 double/single-precision `sqrt` (`d0 -> d0` / `s0 -> s0`) exported by
// `ntoskrnl.exe`.
core::arch::global_asm!(
    r#"
    .text
    .globl nk_sqrt
nk_sqrt:
    .seh_proc nk_sqrt
    .seh_endprologue
    fsqrt d0, d0
    ret
    .seh_endproc

    .globl nk_sqrtf
nk_sqrtf:
    .seh_proc nk_sqrtf
    .seh_endprologue
    fsqrt s0, s0
    ret
    .seh_endproc
"#
);

/// `PROCESSOR_ARCHITECTURE_ARM64` (12) for `SystemProcessorInformation`.
pub(crate) const PROCESSOR_ARCHITECTURE: u16 = 12;

/// Read the current stack pointer for diagnostic stack scans.
pub(crate) fn stack_pointer() -> usize {
    let sp: usize;
    // SAFETY: reading SP has no side effects.
    unsafe {
        core::arch::asm!("mov {}, sp", out(reg) sp, options(nomem, nostack));
    }
    sp
}

/// Query real CPU identification `(Identifier, VendorIdentifier, ~MHz)` from
/// `MIDR_EL1` and the architectural counter frequency.
pub(crate) fn cpu_description() -> (alloc::string::String, alloc::string::String, u32) {
    let midr: u64;
    // SAFETY: `MIDR_EL1` is a read-only EL1 identification register.
    unsafe { core::arch::asm!("mrs {}, midr_el1", out(reg) midr, options(nomem, nostack)) };
    let implementer = ((midr >> 24) & 0xFF) as u8;
    let variant = (midr >> 20) & 0xF;
    let part = (midr >> 4) & 0xFFF;
    let rev = midr & 0xF;
    let vendor = match implementer {
        0x41 => "ARM",
        0x51 => "Qualcomm",
        0x61 => "Apple",
        0xC0 => "Ampere",
        _ => "ARM",
    };
    let ident = alloc::format!("ARMv8 (64-bit) Family {variant} Model {part:x} Revision {rev}");
    let mhz =
        u32::try_from((crate::kcore::time::frequency() / 1_000_000).max(1)).unwrap_or(u32::MAX);
    (ident, alloc::string::String::from(vendor), mhz)
}

/// NUL-terminated ASCII processor brand string for `SystemProcessorBrandString`.
pub(crate) const PROCESSOR_BRAND: &[u8] = b"ARMv8 Virtual CPU\0";

/// Number of top-level page-table entries owned by a user address space
/// (all `0..512` in arm64's `TTBR0_EL1`).
pub(crate) const USER_ROOT_SLOTS: usize = 512;

/// `IMAGE_FILE_MACHINE_ARM64` (`0xAA64`) for `SystemSupportedProcessorArchitectures`.
pub(crate) const IMAGE_FILE_MACHINE: u16 = 0xAA64;

/// ARMv8-A requires Break-Before-Make when replacing a valid leaf PTE's output
/// address or attributes to prevent TLB conflict aborts.
pub(crate) const REQUIRES_BBM: bool = true;

/// Hardware Access Flag bit (`AF`) in a 4 KiB ARM64 leaf descriptor (bit 10).
pub(crate) const PTE_ACCESSED_BIT: u64 = 1 << 10;

/// Minimum data-cache line size in bytes read from `CTR_EL0.DminLine`
/// (`4 << ((ctr >> 16) & 0xF)`, at least 16).
#[inline]
fn dcache_line_size() -> usize {
    let ctr: u64;
    // SAFETY: `CTR_EL0` is an architectural read-only cache-type register.
    unsafe { core::arch::asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack)) };
    let shift = ((ctr >> 16) & 0xF) as u32;
    (4usize << shift).max(16)
}

/// Broadcast a full inner-shareable instruction-cache invalidation.
pub(crate) fn flush_icache_all() {
    // SAFETY: inner-shareable I-cache invalidation + synchronization barrier.
    unsafe { core::arch::asm!("dsb ish", "ic ialluis", "dsb ish", "isb", options(nostack)) };
}

/// Clean and invalidate data cache lines covering mapped pages in
/// `[base, base + length)` to PoC. Unmapped pages are skipped so safe callers
/// cannot trigger a translation fault.
pub(crate) fn invalidate_cache_range(base: usize, length: usize) {
    const PAGE: usize = crate::memory::PAGE_SIZE;
    if length == 0 {
        return;
    }
    let line = dcache_line_size();
    let end = base.saturating_add(length);
    let mut cur = base;
    let mut flushed = false;
    while cur < end {
        let page_va = cur & !(PAGE - 1);
        let page_end = page_va.saturating_add(PAGE);
        let seg_end = page_end.min(end);
        if crate::memory::map::physical(page_va as u64).is_some() {
            let mut addr = cur & !(line - 1);
            while addr < seg_end {
                // SAFETY: `page_va` is verified mapped above; `dc civac` cleans
                // and invalidates to the Point of Coherency across inner-shareable CPUs.
                unsafe {
                    core::arch::asm!("dc civac, {}", in(reg) addr, options(nostack, preserves_flags));
                }
                addr = addr.saturating_add(line);
            }
            flushed = true;
        }
        cur = seg_end;
    }
    if flushed {
        // SAFETY: complete cache maintenance across the inner-shareable domain.
        unsafe { core::arch::asm!("dsb ish", options(nostack, preserves_flags)) };
    }
}

/// Clean and invalidate all data/unified caches up to Point of Coherency on
/// the current processor by set/way (`CLIDR_EL1`/`CSSELR_EL1`/`CCSIDR_EL1`),
/// then invalidate the instruction cache (`ic ialluis`). Sound at any IRQL
/// (no locks, no IPIs).
pub(crate) fn sweep_local_caches() {
    let _irq = super::InterruptsOff::new();
    // Drain all prior stores into the cache hierarchy before starting set/way
    // clean+invalidate so no in-flight write lands in a set after it is swept.
    // SAFETY: full-system data synchronization barrier orders prior stores.
    unsafe { core::arch::asm!("dsb sy", options(nostack, preserves_flags)) };
    let clidr: u64;
    let mmfr2: u64;
    // SAFETY: reading `CLIDR_EL1` and `ID_AA64MMFR2_EL1` has no side effects.
    unsafe {
        core::arch::asm!(
            "mrs {}, clidr_el1",
            "mrs {}, id_aa64mmfr2_el1",
            out(reg) clidr,
            out(reg) mmfr2,
            options(nomem, nostack),
        );
    }
    let ccidx = ((mmfr2 >> 20) & 0xF) != 0;
    let loc = (clidr >> 24) & 0x7;
    for level in 0..loc {
        let ctype = (clidr >> (level * 3)) & 0x7;
        // 2 = data only, 3 = separate I+D, 4 = unified.
        if !(2..=4).contains(&ctype) {
            continue;
        }
        let csselr = level << 1;
        let ccsidr: u64;
        // SAFETY: selecting cache level in `CSSELR_EL1` with interrupts masked
        // and reading `CCSIDR_EL1` describes this processor's cache geometry.
        unsafe {
            core::arch::asm!(
                "msr csselr_el1, {sel}",
                "isb",
                "mrs {id}, ccsidr_el1",
                sel = in(reg) csselr,
                id = out(reg) ccsidr,
                options(nomem, nostack),
            );
        }
        let line_shift = (ccsidr & 0x7) + 4;
        let (max_way, max_set) = if ccidx {
            ((ccsidr >> 3) & 0x1F_FFFF, (ccsidr >> 32) & 0xFF_FFFF)
        } else {
            ((ccsidr >> 3) & 0x3FF, (ccsidr >> 13) & 0x7FFF)
        };
        let way_shift = u32::try_from(max_way).unwrap_or(0).leading_zeros();
        for way in 0..=max_way {
            for set in 0..=max_set {
                let sw = (way << way_shift) | (set << line_shift) | csselr;
                // SAFETY: `dc cisw` cleans and invalidates one cache line by set/way.
                unsafe {
                    core::arch::asm!(
                        "dc cisw, {}",
                        in(reg) sw,
                        options(nostack, preserves_flags),
                    );
                }
            }
        }
    }
    // SAFETY: complete D-cache set/way maintenance to PoC (`dsb sy`, visible
    // to non-coherent/outer-shareable devices) and broadcast I-cache invalidation.
    unsafe {
        core::arch::asm!(
            "dsb sy",
            "ic ialluis",
            "dsb ish",
            "isb",
            options(nostack, preserves_flags),
        );
    }
}

/// Clean/invalidate data and instruction caches across all online processors
/// on arm64 (matching x86-64's `wbinvd` IPI broadcast).
pub(crate) fn invalidate_all_caches() {
    if crate::kcore::smp::online_count() > 1 && irql() <= crate::kcore::irql::DISPATCH_LEVEL {
        crate::kcore::ipi::call_all(|_| sweep_local_caches(), 0);
    } else {
        sweep_local_caches();
    }
}

/// Page-table entry encoding for this CPU.
pub(crate) fn pt_arch() -> crate::lib::memory::pt::Aarch64 {
    let a = PT_ARCH.get();
    crate::lib::memory::pt::Aarch64 {
        mair_normal: a.mair_normal,
        mair_wc: a.mair_wc,
        mair_device: a.mair_device,
    }
}

/// Physical address of the root of the kernel (TTBR1) page tables.
pub(crate) fn pt_root() -> crate::lib::memory::Pa {
    let ttbr: u64;
    // SAFETY: reading TTBR1_EL1 has no side effects.
    unsafe { core::arch::asm!("mrs {}, ttbr1_el1", out(reg) ttbr, options(nomem, nostack)) };
    crate::lib::memory::Pa::new(ttbr & 0x0000_FFFF_FFFF_F000)
}

/// Mask for the 44-bit VA[55:12] operand of `tlbi vaae1is`, clearing upper
/// sign-extension bits so bits `[47:44]` (`FEAT_TTL`) and `[51:48]` (`RES0`)
/// stay zero for high-half kernel virtual addresses.
const TLBI_VA_MASK: u64 = 0x0000_0FFF_FFFF_FFFF;

/// Above this many user pages, broadcast a full EL1/EL0 TLB invalidation.
const USER_FULL_TLB_FLUSH_THRESHOLD: usize = 32;
/// Above this many kernel pages, broadcast a full EL1/EL0 TLB invalidation
/// (set above `SUBSECTION_PAGES` = 64 so 256 KiB cache-view unmaps stay targeted).
const KERNEL_FULL_TLB_FLUSH_THRESHOLD: usize = 128;

/// Cumulative count of `CR4.PGE` global TLB flushes (x86-64 metric; 0 on arm64).
#[allow(dead_code, reason = "diagnostic counter queried by testhooks")]
#[inline]
pub(crate) fn global_pge_flush_count() -> u64 {
    0
}

/// Drop any cached translation for the page at `va`, on every processor:
/// the instruction broadcasts. The table entry the caller just wrote is
/// made visible to the walkers first (`dsb ishst`): a walk after the
/// invalidation must not find the old entry and cache it again.
pub(crate) fn flush_tlb_page(va: u64) {
    // SAFETY: a barrier and TLB invalidation only order memory and
    // discard cached translations.
    unsafe {
        core::arch::asm!(
            "dsb ishst",
            "tlbi vaae1is, {}",
            "dsb ish",
            "isb",
            in(reg) (va >> 12) & TLBI_VA_MASK,
            options(nostack)
        );
    }
}

/// Drop any cached translation for user page `va` in address space `root`.
pub(crate) fn flush_tlb_page_in(root: crate::lib::memory::Pa, va: u64) {
    flush_tlb_range_in(root, va, 1);
}

/// Flush `[va, va + pages * 4 KiB)` on the current processor only (non-shareable).
pub(crate) fn flush_tlb_range_local(va: u64, pages: usize) {
    if pages == 0 {
        return;
    }
    let threshold = if va < 0x8000_0000_0000_0000 {
        USER_FULL_TLB_FLUSH_THRESHOLD
    } else {
        KERNEL_FULL_TLB_FLUSH_THRESHOLD
    };
    if pages > threshold {
        // SAFETY: local non-shareable TLB invalidation with barriers.
        unsafe {
            core::arch::asm!(
                "dsb nshst",
                "tlbi vmalle1",
                "dsb nsh",
                "isb",
                options(nostack)
            );
        }
        return;
    }
    // SAFETY: orders prior page-table writes before local TLBI.
    unsafe { core::arch::asm!("dsb nshst", options(nostack)) };
    for page in 0..pages as u64 {
        let operand = ((va >> 12).wrapping_add(page)) & TLBI_VA_MASK;
        // SAFETY: invalidating local TLB entries has no memory-safety effect.
        unsafe { core::arch::asm!("tlbi vaae1, {}", in(reg) operand, options(nostack)) };
    }
    // SAFETY: completes local TLB invalidation.
    unsafe { core::arch::asm!("dsb nsh", "isb", options(nostack)) };
}

/// Drop any cached translation for `[va, va + pages * 4 KiB)` in user address
/// space `root` using ASID-targeted inner-shareable TLB invalidation
/// (`tlbi vae1is` / `tlbi aside1is`), skipping invalidation altogether if
/// `root` has no live ASID in the current generation.
pub(crate) fn flush_tlb_range_in(root: crate::lib::memory::Pa, va: u64, pages: usize) {
    if pages == 0 {
        return;
    }
    // Order prior page-table writes before inspecting `ASID_ALLOC` so a peer
    // CPU allocating a fresh ASID after an eviction cannot walk stale PTEs.
    // SAFETY: memory barrier only.
    unsafe { core::arch::asm!("dsb ishst", options(nostack)) };
    let sys = kernel_address_space_pa().raw();
    let Some(asid) = ASID_ALLOC.lock().lookup(root.raw(), sys) else {
        // `root` has not been activated in the current ASID generation on any CPU.
        return;
    };
    if pages > USER_FULL_TLB_FLUSH_THRESHOLD {
        tlbi_asid_broadcast(asid);
        return;
    }
    // SAFETY: orders prior page-table writes before inner-shareable TLBI.
    unsafe { core::arch::asm!("dsb ishst", options(nostack)) };
    for page in 0..pages as u64 {
        let operand = crate::lib::memory::tlb_id::arm64_tlbi_va_operand(
            asid,
            va.wrapping_add(page.wrapping_mul(4096)),
        );
        // SAFETY: invalidating TLB entries for `(asid, page)` across inner-shareable
        // CPUs discards stale translations without affecting other ASIDs or TTBR1.
        unsafe { core::arch::asm!("tlbi vae1is, {}", in(reg) operand, options(nostack)) };
    }
    // SAFETY: completes broadcast TLB invalidation before continuing.
    unsafe { core::arch::asm!("dsb ish", "isb", options(nostack)) };
}

/// Drop any cached translation for the `pages` pages at `va`, on every
/// processor: the instructions broadcast, and one barrier ends them all.
pub(crate) fn flush_tlb_range(va: u64, pages: usize) {
    if pages == 0 {
        return;
    }
    let threshold = if va < 0x8000_0000_0000_0000 {
        USER_FULL_TLB_FLUSH_THRESHOLD
    } else {
        KERNEL_FULL_TLB_FLUSH_THRESHOLD
    };
    if pages > threshold {
        // SAFETY: broadcast full EL1/EL0 TLB invalidation with barriers.
        unsafe {
            core::arch::asm!(
                "dsb ishst",
                "tlbi vmalle1is",
                "dsb ish",
                "isb",
                options(nostack)
            );
        }
        return;
    }
    // SAFETY: data synchronization barrier orders prior page-table writes before TLBI.
    unsafe { core::arch::asm!("dsb ishst", options(nostack)) };
    for page in 0..pages as u64 {
        let operand = ((va >> 12).wrapping_add(page)) & TLBI_VA_MASK;
        // SAFETY: invalidating TLB entries for `va + page` has no memory-safety effect.
        unsafe { core::arch::asm!("tlbi vaae1is, {}", in(reg) operand, options(nostack)) };
    }
    // SAFETY: `dsb ish; isb` completes broadcast TLB invalidation on all cores.
    unsafe { core::arch::asm!("dsb ish", "isb", options(nostack)) };
}

/// Make new mappings visible: a table write must be synchronised before
/// the mapping is used.
pub(crate) fn mapping_sync() {
    // SAFETY: barriers have no memory-safety effect.
    unsafe { core::arch::asm!("dsb ishst", "isb", options(nostack)) };
}

/// Order prior zeroing/initialization stores to a newly allocated page-table
/// frame before writing the parent table descriptor that publishes it so
/// ARM64 hardware translation-table walkers never observe stale pre-zero bytes
/// from a recycled frame.
#[inline]
pub(crate) fn page_table_publish_barrier() {
    // SAFETY: data synchronization barrier only orders memory visibility.
    unsafe { core::arch::asm!("dsb ishst", options(nostack)) };
}

pub(crate) use clock::{
    CLOCK, arm_delta as clock_arm_delta, calibrate as clock_calibrate, next as clock_next,
};

/// Start the clock interrupt, every `period` counter ticks.
pub(crate) fn clock_start(period: u64) {
    clock::start(period, crate::kcore::time::frequency());
}

/// The time counter: the generic timer's virtual count.
pub(crate) fn counter() -> u64 {
    let count: u64;
    // SAFETY: ARMv8 ARM D11.2.2 requires `isb` before `mrs cntvct_el0` to
    // prevent speculative out-of-order counter reads across timer/WFI loops.
    unsafe {
        core::arch::asm!(
            "isb",
            "mrs {}, cntvct_el0",
            out(reg) count,
            options(nomem, nostack),
        )
    };
    count
}

/// Make freshly written code executable: clean the data cache to the
/// point of unification for mapped pages in `[start, start + len)`, then drop
/// every cached instruction. Unmapped pages are skipped safely.
pub(crate) fn sync_icache(start: usize, len: usize) {
    const PAGE: usize = crate::memory::PAGE_SIZE;
    if len == 0 {
        return;
    }
    let line = dcache_line_size();
    let end = start.saturating_add(len);
    let mut cur = start;
    while cur < end {
        let page_va = cur & !(PAGE - 1);
        let page_end = page_va.saturating_add(PAGE);
        let seg_end = page_end.min(end);
        if crate::memory::map::physical(page_va as u64).is_some() {
            let mut addr = cur & !(line - 1);
            while addr < seg_end {
                // SAFETY: `page_va` is verified mapped above; cache maintenance
                // has no memory-safety effect.
                unsafe { core::arch::asm!("dc cvau, {}", in(reg) addr, options(nostack)) };
                addr = addr.saturating_add(line);
            }
        }
        cur = seg_end;
    }
    flush_icache_all();
}

/// Extended processor state save buffer (no-op on arm64; `context_switch`
/// preserves NEON state directly).
pub(crate) struct XSaveArea;

impl XSaveArea {
    #[inline]
    pub(crate) const fn zeroed() -> Self {
        Self
    }

    #[inline]
    pub(crate) fn save_mask(&mut self, _mask: u64) {}

    #[inline]
    pub(crate) fn restore_mask(&self, _mask: u64) {}
}

/// Size of the per-thread extended-state inline buffer (unused on arm64).
pub(crate) const XSTATE_BUF_SIZE: usize = 64;

pub(crate) fn xstate_align_area(
    buf: &crate::object::object::Opaque<[u8; XSTATE_BUF_SIZE]>,
) -> *mut u8 {
    buf.as_ptr().cast()
}

pub(crate) fn xstate_area_size() -> usize {
    0
}

pub(crate) fn xstate_enabled_mask() -> u64 {
    0
}

/// # Safety
/// No-op on arm64; `context_switch` preserves NEON state directly.
pub(crate) unsafe fn xstate_init_area(_area: *mut u8) {}

/// # Safety
/// No-op on arm64.
pub(crate) unsafe fn xstate_save(_area: *mut u8) {}

/// # Safety
/// No-op on arm64.
pub(crate) unsafe fn xstate_restore(_area: *mut u8) {}

/// Populate `KUSER_SHARED_DATA.ProcessorFeatures` for arm64.
pub(crate) fn write_kusd_features(kusd: crate::kcore::kuser::KuserShared) {
    use nk_ntabi::ke::pf;
    kusd.write_processor_feature(pf::NX_ENABLED, true);
    kusd.write_processor_feature(pf::FASTFAIL_AVAILABLE, true);
}

/// Populate `KUSER_SHARED_DATA.XState` (no-op on arm64).
pub(crate) fn write_kusd_xstate(_kusd: crate::kcore::kuser::KuserShared) {}

#[cfg(feature = "selftest")]
pub(crate) fn xstate_self_test() -> Result<(), &'static str> {
    Ok(())
}

/// Make memory hold what the data cache holds of mapped pages in
/// `[start, start + len)`, and drop the cached lines, for a device that reads
/// or writes the range behind the processor's back. Unmapped pages are skipped.
pub(crate) fn sync_dcache(start: usize, len: usize) {
    invalidate_cache_range(start, len);
}

/// Whether DMA common buffers allocated with `CacheEnabled == FALSE` require
/// an explicit non-cached virtual mapping alias (true on non-coherent arm64).
pub(crate) const DMA_NEEDS_UNCACHED_COMMON: bool = true;

/// Minimum DMA buffer alignment in bytes (data cache line size from `CTR_EL0`
/// on non-coherent arm64 so line-granularity maintenance never corrupts
/// adjacent allocations).
#[inline]
pub(crate) fn dma_alignment() -> u32 {
    u32::try_from(dcache_line_size()).unwrap_or(u32::MAX)
}

/// Architecture cache maintenance for DMA transfers over physical RAM on ARM64:
/// clean (`dc cvac`) before write-to-device and clean+invalidate (`dc civac`)
/// after read-from-device, followed by `dsb sy` for non-coherent DMA masters.
/// Validates `mm::is_ram(pa, len)` before touching the direct map.
pub(crate) fn dma_cache_sync_ram(pa: crate::lib::memory::Pa, len: usize, write_to_device: bool) {
    if len == 0 || !crate::memory::is_ram(pa, len as u64) {
        return;
    }
    let Some(start) = crate::memory::try_phys_to_virt(pa) else {
        return;
    };
    let line = dcache_line_size();
    let end = (start as usize).saturating_add(len);
    let mut addr = start as usize & !(line - 1);
    while addr < end {
        if write_to_device {
            // SAFETY: `[pa, pa + len)` is verified RAM in the direct map; cache
            // clean by VA to Point of Coherency has no memory-safety effect.
            unsafe { core::arch::asm!("dc cvac, {}", in(reg) addr, options(nostack)) };
        } else {
            // SAFETY: `[pa, pa + len)` is verified RAM in the direct map; cache
            // clean+invalidate by VA to PoC has no memory-safety effect.
            unsafe { core::arch::asm!("dc civac, {}", in(reg) addr, options(nostack)) };
        }
        addr = addr.saturating_add(line);
    }
    // SAFETY: memory barrier has no memory-safety effect.
    unsafe { core::arch::asm!("dsb sy", options(nostack)) };
}

/// Arm hardware PAN (`msr pan, #1`) on entry to an NK kernel export from a
/// driver and return the caller's saved `PAN` and entry-IRQL state.
#[inline(always)]
pub(crate) fn smap_enter() -> super::SmapSaved {
    if !cpu::has_pan() {
        return super::SmapSaved::new(false, false);
    }
    let pan: u64;
    // SAFETY: `FEAT_PAN` is active; reading `PAN` (`s3_0_c4_c2_3`) checks
    // whether user-page access is currently open (`PAN == 0`).
    unsafe {
        core::arch::asm!(
            "mrs {}, s3_0_c4_c2_3",
            out(reg) pan,
            options(nostack),
        );
    }
    let was_open = (pan & (1 << 22)) == 0;
    if was_open {
        // SAFETY: `FEAT_PAN` is active; immediate `msr pan, #1` (`0xd500419f`)
        // is self-synchronizing per ARMv8.1-PAN C5.2.11 and arms PAN for NK.
        unsafe {
            core::arch::asm!(".inst 0xd500419f", options(nostack));
        }
        return super::SmapSaved::new(true, false);
    }
    let entered_at_dispatch = irql() >= 2 && crate::kcore::thread::in_driver_call();
    super::SmapSaved::new(false, entered_at_dispatch)
}

/// Restore hardware PAN (`PSTATE.PAN`) on exit from an armed NK kernel export
/// back to its caller.
///
/// At `DISPATCH_LEVEL` and above, PAN remains armed (`PAN = 1`). Below
/// `DISPATCH_LEVEL`, `PAN = 0` is restored when the caller entered with user
/// access open or lowered IRQL from `>= DISPATCH_LEVEL` back below it.
#[inline(always)]
pub(crate) fn smap_exit(saved: super::SmapSaved) {
    if !cpu::has_pan() {
        return;
    }
    if irql() >= 2 {
        return;
    }
    if saved.was_open() || saved.entered_at_dispatch() {
        // SAFETY: `FEAT_PAN` is active and we are returning to a driver caller
        // below `DISPATCH_LEVEL` (immediate `msr pan, #0`, `0xd500409f`, is
        // self-synchronizing per ARMv8.1-PAN C5.2.11). Omitting `nomem`
        // prevents memory reordering across `msr pan`.
        unsafe {
            core::arch::asm!(".inst 0xd500409f", options(nostack));
        }
    }
}
