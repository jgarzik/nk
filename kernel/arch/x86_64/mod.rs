//! x86-64.

mod amdvi;
mod apic;
mod atomic;
pub(crate) mod bytes;
mod chkstk;
mod clock;
mod cpu;
mod ioapic;
pub(crate) mod iommu;
mod pci;
pub(crate) mod platform;
pub(crate) mod seh;
#[cfg(feature = "selftest")]
pub(crate) mod seh_test;
mod smp;
mod switch;
mod trap;
pub(crate) mod unwind;
pub(crate) mod user;
mod variadic;
mod vtd;
pub(crate) mod xstate;

#[cfg(feature = "selftest")]
pub(crate) use xstate::self_test as xstate_self_test;
pub(crate) use xstate::{
    AREA_BUF_SIZE as XSTATE_BUF_SIZE, ContextXState, XSaveArea, align_area as xstate_align_area,
    area_size as xstate_area_size, avx_chunk_bounds as xstate_avx_chunk_bounds,
    enabled_mask as xstate_enabled_mask, init_area as xstate_init_area, restore as xstate_restore,
    save as xstate_save, write_kusd_features, write_kusd_xstate,
};

pub(crate) use atomic::swap_pair;
#[cfg(feature = "selftest")]
pub(crate) use chkstk::chkstk_test;
pub(crate) use chkstk::nk_chkstk;
#[cfg(feature = "selftest")]
pub(crate) use ioapic::TestSource as InterruptTestSource;
pub(crate) use ioapic::{
    InterruptVectors, LineController, acpi_device_interrupts, hal_hardware_id, interrupt_message,
    interrupt_message_edge_remapped, interrupt_message_remappable, isa_line, level_line_polarity,
    processor_apic_id,
};

pub(crate) fn line_controller_ioapic_id(ctrl: &LineController, gsi: u32) -> Option<u8> {
    ctrl.ioapic_id_for_gsi(gsi)
}

pub(crate) fn line_controller_route(
    ctrl: &mut LineController,
    line: crate::lib::hal::interrupt::Line,
    vector: u32,
    level: u8,
    processor: usize,
    remapping: crate::lib::hal::interrupt::LineRemapping,
) -> bool {
    ctrl.line_route(line, vector, level, processor, remapping)
}

/// Tell the controller of the line that raised `vector` that its
/// interrupt has been served (`hal::interrupt::ended_at_controller`).
pub(crate) fn line_interrupt_ended(vector: u32) {
    ioapic::line_interrupt_ended(vector);
}

pub(crate) fn iommu_ir_active(hw: &iommu::HwIommu) -> bool {
    hw.ir_active()
}

pub(crate) fn iommu_ir_uses_remappable_format(hw: &iommu::HwIommu) -> bool {
    hw.ir_uses_remappable_format()
}

pub(crate) fn iommu_ir_prepare(hw: &mut iommu::HwIommu, bdf: crate::lib::hal::iommu::PciBdf) {
    hw.ir_prepare(bdf);
}

pub(crate) fn iommu_ir_status(hw: &iommu::HwIommu) -> Option<crate::hal::iommu::IrStatus> {
    hw.ir_status()
}

pub(crate) fn iommu_ir_alloc_ioapic(
    hw: &mut iommu::HwIommu,
    ioapic_id: u8,
    vector: u8,
    dest_apic_id: u32,
    level_triggered: bool,
) -> Option<u16> {
    hw.ir_alloc_ioapic(ioapic_id, vector, dest_apic_id, level_triggered)
}

pub(crate) fn iommu_ir_alloc_msi(
    hw: &mut iommu::HwIommu,
    bdf: Option<crate::lib::hal::iommu::PciBdf>,
    vector: u8,
    dest_apic_id: u32,
) -> Option<u16> {
    hw.ir_alloc_msi(bdf, vector, dest_apic_id)
}

pub(crate) fn iommu_ir_alloc_msi_block(
    hw: &mut iommu::HwIommu,
    bdf: Option<crate::lib::hal::iommu::PciBdf>,
    first_vector: u8,
    count: usize,
    dest_apic_id: u32,
) -> Option<u16> {
    hw.ir_alloc_msi_block(bdf, first_vector, count, dest_apic_id)
}

pub(crate) fn iommu_ir_alloc_raw_sid(
    hw: &mut iommu::HwIommu,
    sid: u16,
    svt: crate::lib::hal::iommu::vtd::SidVerify,
    vector: u8,
    dest_apic_id: u32,
) -> Option<u16> {
    hw.ir_alloc_raw_sid(sid, svt, vector, dest_apic_id)
}

pub(crate) fn iommu_ir_free(hw: &mut iommu::HwIommu, handle: u16) {
    hw.ir_free(handle);
}

pub(crate) fn iommu_ir_find_unused_handle(hw: &iommu::HwIommu) -> Option<u16> {
    hw.ir_find_unused_handle()
}
pub(crate) use pci::{AML_FORBIDDEN_PORTS, PciPorts, port_read, port_write};

pub(crate) use apic::{
    TEST_HIGH, TEST_LOW, TEST_STRAY, disable_interrupts, enable_interrupts,
    init as interrupts_init, interrupt_enable, self_interrupt,
};
pub(super) use apic::{interrupts_off_raw, interrupts_restore_raw, with_interrupts_enabled_raw};

pub(crate) use cpu::{
    current_thread, irql, pcr, percpu, percpu_of, prepare as cpu_prepare, raise_irql, set_irql,
    set_kernel_stack, set_user_gs_base,
};
pub(crate) use smp::{finish as smp_finish, prepare as smp_prepare};
pub(crate) use user::{
    CONTEXT_PARTS, DebugRegs, KeUserModeCallback, NtCallbackReturn, context_unsupported,
    context_wants_xstate, continue_with_context, enter_user_mode, initial_user_context,
    raise_exception_captured, read_user_context, write_user_context,
};
#[cfg(feature = "selftest")]
/// The hardware's own name for the processor running this code: its
/// local APIC id, asked of the processor itself.
pub(crate) fn hardware_processor() -> u64 {
    platform::current_cpu_id()
}

pub(super) use switch::wait_for_interrupt_raw;
#[cfg(feature = "selftest")]
pub(crate) use switch::{all_registers_survive, callee_saved_survive};
pub(crate) use switch::{call_on_stack, context_switch, new_context};
pub(crate) use trap::driver_breakpoint;
#[cfg(feature = "selftest")]
pub(crate) use trap::{breakpoint, breakpoints, fp_trap_test, simd_exception_code};

use crate::lib::bootinfo::{BootInfo, Serial};

pub(crate) const NAME: &str = "x86_64";

fn outb(port: u16, value: u8) {
    // SAFETY: only called on the diagnostic UART's ports, where a byte
    // write has no memory-safety effect.
    unsafe {
        core::arch::asm!("out dx, al", in("dx") port, in("al") value, options(nomem, nostack))
    }
}

fn inb(port: u16) -> u8 {
    let value: u8;
    // SAFETY: as in `outb`; reading a UART status port is side-effect free.
    unsafe {
        core::arch::asm!("in al, dx", in("dx") port, out("al") value, options(nomem, nostack))
    }
    value
}

/// The diagnostic UART: a 16550 on I/O ports, probed via its scratch register
/// and initialized to 115200 8N1 so bare-metal machines without a COM port
/// return `None` instead of hanging on `TX_EMPTY`.
///
/// # Invariants
/// - `port` is the firmware-described, scratch-probed 16550A COM port base.
#[derive(Clone, Copy)]
pub(crate) struct Uart {
    port: u16,
}

impl Uart {
    /// Construct a diagnostic UART handle from the boot-supplied [`BootInfo`].
    ///
    /// # Safety
    /// `info` must be the verified firmware-provided [`BootInfo`] describing
    /// this machine's serial hardware (not an arbitrary caller-fabricated address).
    pub(crate) unsafe fn new(info: &BootInfo) -> Option<Self> {
        if info.serial.kind != Serial::PORT_16550 || info.serial.base == 0 {
            return None;
        }
        let Ok(port) = u16::try_from(info.serial.base) else {
            return None;
        };
        // Probe 16550A presence using the scratch register (`port + 7`); an
        // absent I/O port floats high (`0xFF`) and fails the write/readback.
        const SCRATCH: u16 = 7;
        let saved = inb(port + SCRATCH);
        outb(port + SCRATCH, 0xA5);
        if inb(port + SCRATCH) != 0xA5 {
            return None;
        }
        outb(port + SCRATCH, 0x5A);
        if inb(port + SCRATCH) != 0x5A {
            outb(port + SCRATCH, saved);
            return None;
        }
        outb(port + SCRATCH, saved);
        // Standard 16550A 115200 8N1 initialization (polling, FIFOs enabled).
        outb(port + 1, 0x00); // Disable UART interrupts
        outb(port + 3, 0x80); // Enable DLAB
        outb(port, 0x01); // Divisor low = 1 (115200 baud)
        outb(port + 1, 0x00); // Divisor high = 0
        outb(port + 3, 0x03); // 8 data bits, no parity, 1 stop bit, clear DLAB
        outb(port + 2, 0xC7); // Enable & clear FIFOs, 14-byte trigger
        outb(port + 4, 0x03); // Assert DTR + RTS
        Some(Self { port })
    }

    pub(crate) fn put(&self, byte: u8) {
        const LINE_STATUS: u16 = 5;
        const TX_EMPTY: u8 = 0x20;
        const MAX_TX_SPINS: u32 = 100_000;
        for _ in 0..MAX_TX_SPINS {
            if inb(self.port + LINE_STATUS) & TX_EMPTY != 0 {
                outb(self.port, byte);
                return;
            }
            core::hint::spin_loop();
        }
    }
}

/// Stop this CPU for good.
pub(crate) fn halt() -> ! {
    loop {
        // SAFETY: disabling interrupts and halting on a stopped CPU; omit `nomem`
        // so prior diagnostic stores are never reordered past `cli`.
        unsafe { core::arch::asm!("cli", "hlt", options(nostack)) }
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
    // aligned; the 32 bytes are the callee's shadow space, and the push
    // leaves the stack as the convention requires at function entry. The
    // return address pushed is zero: `entry` never returns, and a walk of
    // the new stack ends there.
    unsafe {
        core::arch::asm!(
            "mov rsp, {top}",
            "xor ebp, ebp",
            "sub rsp, 32",
            "push 0",
            "jmp {entry}",
            top = in(reg) top,
            entry = in(reg) entry,
            in("rcx") info,
            options(noreturn),
        )
    }
}

/// Wake processor `number` to run on the stack ending at `stack_top`.
///
/// # Safety
/// `smp_prepare` must have been called, `smp_finish` must not have freed the
/// trampoline, `cpu_prepare(number)` must have succeeded, and `stack_top` must
/// be the top of an exclusively owned mapped stack.
pub(crate) unsafe fn cpu_start(number: usize, stack_top: u64) -> Result<(), &'static str> {
    smp::start(number, smp::hardware_id(number), stack_top);
    Ok(())
}

/// `(vector, IRQL)` of the interrupt that runs a thread's kernel APCs:
/// APC_LEVEL, on the vector Windows uses.
pub(crate) const APC: (u32, u8) = (0x1F, 1);

/// `(vector, IRQL)` of the interrupt a processor sends itself to run its
/// deferred procedure calls: DISPATCH_LEVEL.
pub(crate) const DPC: (u32, u8) = (0x2F, 2);

/// The interrupt model Windows' HAL reports to `acpi.sys`, which hands
/// it to the firmware's `_PIC` method: the APIC.
pub(crate) const INTERRUPT_MODEL: u32 = 1;

/// `(vector, IRQL)` of the interprocessor interrupt: Windows' IPI_LEVEL.
pub(crate) const IPI: (u32, u8) = (0xE1, 14);

/// Interrupt processor `number` on the interprocessor vector.
pub(crate) fn ipi_send(number: usize) {
    interrupt_processor(number, IPI.0);
}

/// Broadcast the interprocessor interrupt to every other processor in a
/// single `ICR_ALL_BUT_SELF` write.
pub(crate) fn ipi_send_others() {
    apic::send_interrupt_others(IPI.0);
}

/// Interrupt processor `number` on `vector`.
pub(crate) fn interrupt_processor(number: usize, vector: u32) {
    let apic_id = u32::try_from(smp::hardware_id(number)).expect("x86-64 APIC ID exceeds u32");
    apic::send_interrupt(apic_id, vector);
}

/// Stop every other processor where it stands, interrupts off or not:
/// each takes a non-maskable interrupt and halts in its handler.
pub(crate) fn stop_others() {
    apic::send_nmi_to_others();
}

/// Fault-safely read `(rax, rcx, rip)` from a user thread's saved
/// `KTRAP_FRAME` at `tf_ptr` during a fatal hang stop.
///
/// # Safety
/// Caller must be the sole stopping processor with all peer CPUs settled.
pub(crate) unsafe fn read_trap_frame_summary(tf_ptr: u64) -> Option<(u64, u64, u64)> {
    if tf_ptr < 0xFFFF_8000_0000_0000 {
        return None;
    }
    use nk_ntabi::seh::x64::KTRAP_FRAME;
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
    Some((
        read_u64(core::mem::offset_of!(KTRAP_FRAME, Rax))?,
        read_u64(core::mem::offset_of!(KTRAP_FRAME, Rcx))?,
        read_u64(core::mem::offset_of!(KTRAP_FRAME, Rip))?,
    ))
}

/// Take over the boot CPU, processor 0: descriptor tables, exception
/// vectors, PCR. Prints nothing and takes no lock: it runs before either
/// works.
///
/// # Safety
/// Must be called exactly once during single-threaded early boot on CPU 0.
pub(crate) unsafe fn cpu_init() {
    cpu::init(0);
    trap::init(
        cpu::KERNEL_CODE,
        cpu::DB_IST,
        cpu::FAULT_IST,
        cpu::NMI_IST,
        cpu::MC_IST,
    );
}

pub(crate) fn mm_init(_info: &BootInfo) {}

/// Physical address of the System process's PML4: holds firmware's runtime
/// regions in the low half and pre-allocated kernel PDPTs in every high-half
/// slot (`256..512`).
static SYSTEM_CR3: crate::lib::kcore::BootOnce<crate::lib::memory::Pa> =
    crate::lib::kcore::BootOnce::new();

/// Record the System PML4, rebuild its low half (`0..256`) from the final
/// post-`ExitBootServices` firmware runtime regions (removing the loader's
/// `LoaderCode` mapping and mapping runtime MMIO uncached), and
/// pre-allocate an empty PDPT for every unused high-half slot (`256..512`),
/// so every user process PML4 that copies the high half shares all future
/// kernel mappings without PML4 synchronization.
///
/// # Safety
/// Must be called once during single-threaded boot on the System PML4 after
/// the kernel is running in the high half on its own stack.
pub(crate) unsafe fn low_half_init() -> Result<(), &'static str> {
    use crate::lib::bootinfo::FirmwareUse;
    use crate::lib::memory::pt::{self, Arch, Prot, TableMem};
    use crate::memory::map::Tables;

    let root = pt_root();
    SYSTEM_CR3.init(root);
    let arch_pt = pt_arch();
    let mut tables = Tables;
    for slot in 0..256 {
        tables.write(root, slot, 0);
    }
    for (region, used_as) in crate::memory::firmware_regions() {
        let prot = match used_as {
            FirmwareUse::RuntimeCode => Prot::RWX,
            FirmwareUse::RuntimeMmio => Prot::DEVICE,
            FirmwareUse::RuntimeData if region.is_ram() => Prot::RW,
            _ => Prot::DEVICE,
        };
        let len = region.pages.saturating_mul(4096);
        if len == 0 || region.phys >= 0x0000_8000_0000_0000 {
            continue;
        }
        pt::map_range(
            &mut tables,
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
    // Reload CR3 to flush any stale loader low-half TLB entries.
    // SAFETY: `root` is the active System PML4; high half is unchanged.
    unsafe { core::arch::asm!("mov cr3, {}", in(reg) root.raw(), options(nostack)) };
    for slot in 256..512 {
        let entry = tables.read(root, slot);
        if !arch_pt.present(entry) {
            let pdpt = tables
                .alloc_table()
                .ok_or("no memory for kernel PML4 slots")?;
            tables.write(root, slot, arch_pt.table(pdpt));
        }
    }
    Ok(())
}

/// Root page-table capability of the System process, or `None` before
/// [`low_half_init`].
pub(crate) fn kernel_address_space() -> Option<super::PageTableRoot> {
    SYSTEM_CR3
        .try_get()
        .copied()
        .map(super::PageTableRoot::from_arch_phys)
}

/// Physical address of the System process's root page table, or `Pa::ZERO`
/// before [`low_half_init`].
pub(crate) fn kernel_address_space_pa() -> crate::lib::memory::Pa {
    kernel_address_space().map_or(crate::lib::memory::Pa::ZERO, super::PageTableRoot::pa)
}

/// Root page-table capability of the active address space (`CR3`).
pub(crate) fn current_address_space() -> super::PageTableRoot {
    super::PageTableRoot::from_arch_phys(pt_root())
}

/// Number of warm user PCIDs cached per CPU (`1..=32`; PCID `0` is System).
const PCID_CACHE_SLOTS: usize = 32;
/// Power-of-two bucket count for per-address-space monotonic TLB generations.
const SPACE_GEN_BUCKETS: usize = 1024;

/// Per-CPU x86-64 PCID cache accessed strictly by the local CPU with hardware
/// interrupts masked (`InterruptsOff`).
struct PerCpuPcid(
    core::cell::UnsafeCell<crate::lib::memory::tlb_id::CpuPcidCache<PCID_CACHE_SLOTS>>,
);

// SAFETY: each element `CPU_PCID[cpu]` is accessed exclusively by `cpu` while
// local hardware interrupts are masked.
unsafe impl Sync for PerCpuPcid {}

static CPU_PCID: [crate::lib::kcore::CachePadded<PerCpuPcid>; crate::hal::platform::MAX_CPUS] = [const {
    crate::lib::kcore::CachePadded::new(PerCpuPcid(core::cell::UnsafeCell::new(
        crate::lib::memory::tlb_id::CpuPcidCache::new(),
    )))
};
    crate::hal::platform::MAX_CPUS];

// ATOMIC(protocol(IPI and Cross-CPU Barriers)): per-root TLB generation bumped SeqCst before active-CPU shootdown scan
static SPACE_TLB_GEN: [core::sync::atomic::AtomicU64; SPACE_GEN_BUCKETS] =
    [const { core::sync::atomic::AtomicU64::new(1) }; SPACE_GEN_BUCKETS];

// ATOMIC(protocol(IPI and Cross-CPU Barriers)): global monotonic session-space TLB generation bumped on non-global PML4[498] flushes so all warm PCIDs flush on switch
static SESSION_TLB_GEN: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

/// Half-open virtual-address range of x86-64 per-session kernel space (`PML4[498]`),
/// whose leaf PTEs deliberately clear `PTE.G` (non-global).
const SESSION_VA_START: u64 = 0xFFFF_F900_0000_0000;
const SESSION_VA_END: u64 = 0xFFFF_F980_0000_0000;

#[inline]
const fn overlaps_session_va(va: u64, pages: usize) -> bool {
    let end = va.saturating_add((pages as u64).saturating_mul(4096));
    va < SESSION_VA_END && end > SESSION_VA_START
}

/// Bump the global session-space TLB generation (`SeqCst`) before issuing a
/// cross-CPU shootdown so any warm PCID (not currently active during `invlpg`)
/// clears `CR3.NOFLUSH` on its next context switch.
#[inline]
fn bump_session_tlb_gen() {
    // SeqCst: pairs with `SESSION_TLB_GEN.load(SeqCst)` in `switch_address_space`
    // and with the subsequent cross-CPU shootdown IPI.
    SESSION_TLB_GEN.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
}

#[inline]
fn bump_space_tlb_gen(root_pa: u64) {
    let bucket = crate::lib::memory::tlb_id::space_gen_bucket(root_pa, SPACE_GEN_BUCKETS);
    // SeqCst: pairs with `switch_address_space`'s `SeqCst` load after `begin_root_switch`.
    SPACE_TLB_GEN[bucket].fetch_add(1, core::sync::atomic::Ordering::SeqCst);
}

/// Per-CPU currently active CR3 root physical addresses (`curr`, `next`),
/// updated lock-free around every [`switch_address_space`] transition so
/// x86-64 user-space TLB shootdowns target only processors currently executing
/// in that address space.
///
/// Protocol (Dekker-paired with shooter's `PTE write -> bump_space_tlb_gen(SeqCst) -> scan`):
/// 1. Switching CPU stores `next = new_pa` (`SeqCst`) BEFORE hardware `CR3`.
/// 2. Switching CPU reads `SPACE_TLB_GEN` (`SeqCst`) and loads `CR3`.
/// 3. Switching CPU stores `curr = new_pa` (`Release`) AFTER `CR3`.
struct CpuActiveRoots {
    // ATOMIC(protocol(IPI and Cross-CPU Barriers)): active CR3 root PA held until after CR3 switch
    curr: core::sync::atomic::AtomicU64,
    // ATOMIC(protocol(IPI and Cross-CPU Barriers)): incoming CR3 root PA published SeqCst before CR3 switch
    next: core::sync::atomic::AtomicU64,
}

impl CpuActiveRoots {
    const fn new() -> Self {
        Self {
            curr: core::sync::atomic::AtomicU64::new(0),
            next: core::sync::atomic::AtomicU64::new(0),
        }
    }
}

static ACTIVE_ROOTS: [crate::lib::kcore::CachePadded<CpuActiveRoots>;
    crate::hal::platform::MAX_CPUS] =
    [const { crate::lib::kcore::CachePadded::new(CpuActiveRoots::new()) };
        crate::hal::platform::MAX_CPUS];

#[inline]
fn begin_root_switch(cpu: usize, new_root_pa: u64) {
    if let Some(slot) = ACTIVE_ROOTS.get(cpu) {
        // SeqCst: pairs with shooter's `bump_space_tlb_gen(SeqCst)` before `active_cpus_for_root`.
        slot.next
            .store(new_root_pa, core::sync::atomic::Ordering::SeqCst);
    }
}

#[inline]
fn finish_root_switch(cpu: usize, new_root_pa: u64) {
    if let Some(slot) = ACTIVE_ROOTS.get(cpu) {
        slot.curr
            .store(new_root_pa, core::sync::atomic::Ordering::Release);
    }
}

fn active_cpus_for_root(root_pa: u64) -> crate::lib::kcore::topology::CpuSet {
    let online = crate::kcore::smp::online_set();
    let mut words = [0u64; nk_ntabi::ke::MAXIMUM_GROUPS];
    for cpu in online.iter() {
        if let Some(slot) = ACTIVE_ROOTS.get(cpu) {
            // Load `next` BEFORE `curr` so a concurrent switch `X -> Z` cannot
            // be missed between the two reads.
            // SeqCst: Dekker pair with `begin_root_switch` (`SeqCst`) and
            // `SPACE_TLB_GEN.load` (`SeqCst`) in `switch_address_space`.
            let next = slot.next.load(core::sync::atomic::Ordering::SeqCst);
            let curr = slot.curr.load(core::sync::atomic::Ordering::Acquire);
            if next == root_pa || curr == root_pa {
                words[cpu / 64] |= 1u64 << (cpu % 64);
            }
        }
    }
    crate::lib::kcore::topology::CpuSet::from_words(words)
}

/// Notify the TLB-tag layer before freeing a destroyed process root page table
/// so any later reuse of the same physical frame cannot match a warm PCID.
pub(crate) fn release_address_space(root: super::PageTableRoot) {
    bump_space_tlb_gen(root.pa().raw());
}

/// Switch this CPU to the address space rooted at `root`.
/// A switch to the current root is a no-op; kernel global mappings survive
/// via `CR4.PGE`. When `CR4.PCIDE` is active, warm switches whose space TLB
/// generation is unchanged set `CR3.NOFLUSH` to skip TLB invalidation.
///
/// # Safety
/// `root` must name a live PML4 whose high half (`256..512`) matches `SYSTEM_CR3`.
pub(crate) unsafe fn switch_address_space(root: super::PageTableRoot) {
    let pa = root.pa();
    // Mask interrupts BEFORE sampling `current_processor()` so preemption
    // cannot migrate this thread to another CPU between reading `cpu` and
    // accessing per-CPU `CPU_PCID[cpu]` / `ACTIVE_ROOTS[cpu]`.
    let _irq = super::InterruptsOff::new();
    let cpu = crate::kcore::pcr::current_processor() as usize;
    if pt_root() != pa {
        begin_root_switch(cpu, pa.raw());
        let cr3 = if cpu::pcid_enabled() && cpu < CPU_PCID.len() {
            let sys = kernel_address_space_pa().raw();
            let bucket = crate::lib::memory::tlb_id::space_gen_bucket(pa.raw(), SPACE_GEN_BUCKETS);
            // SeqCst: pairs with `bump_space_tlb_gen`'s `SeqCst` RMW before
            // `active_cpus_for_root` in `flush_tlb_range_in`.
            let space_gen = SPACE_TLB_GEN[bucket].load(core::sync::atomic::Ordering::SeqCst);
            // SeqCst: pairs with `bump_session_tlb_gen`'s `SeqCst` RMW before
            // cross-CPU shootdown in `flush_tlb_range`.
            let session_gen = SESSION_TLB_GEN.load(core::sync::atomic::Ordering::SeqCst);
            // SAFETY: interrupts are masked (`_irq`), so only `cpu` touches `CPU_PCID[cpu]`.
            let decision = unsafe {
                (&mut *CPU_PCID[cpu].0.0.get()).select(pa.raw(), space_gen, session_gen, sys)
            };
            crate::testhooks::note_tlb_id_switch(decision.no_flush);
            crate::lib::memory::tlb_id::encode_x86_cr3(pa.raw(), decision, true)
        } else {
            pa.raw()
        };
        // SAFETY: per caller contract; `cr3` carries a valid PML4 PA and (when
        // `CR4.PCIDE = 1`) a valid 12-bit PCID with optional `NOFLUSH`.
        unsafe { core::arch::asm!("mov cr3, {}", in(reg) cr3, options(nostack)) };
        finish_root_switch(cpu, pa.raw());
    } else {
        begin_root_switch(cpu, pa.raw());
        finish_root_switch(cpu, pa.raw());
    }
}

/// Copy the shared kernel half (`256..512`) from `SYSTEM_CR3` into a fresh,
/// zeroed process PML4 at `dst_root`.
///
/// # Safety
/// `dst_root` must name an exclusively owned, zeroed page-table frame.
pub(crate) unsafe fn copy_kernel_half(dst_root: super::PageTableRoot) {
    let src_root = kernel_address_space().expect("copy_kernel_half before low_half_init");
    let src = crate::memory::phys_to_virt(src_root.pa())
        .cast::<u64>()
        .wrapping_add(256);
    let dst = crate::memory::phys_to_virt(dst_root.pa())
        .cast::<u64>()
        .wrapping_add(256);
    // SAFETY: both `src_root` and `dst_root` are live page-table frames
    // reachable through the direct map; entries 256..512 of `src_root` are
    // immutable once `low_half_init` has populated them.
    unsafe {
        core::ptr::copy_nonoverlapping(src, dst, 256);
    }
}

/// Whether this architecture maps per-session kernel address space into
/// process page tables (`PML4[498]` on x86-64).
pub(crate) const fn session_space_supported() -> bool {
    true
}

/// PML4 slot dedicated to per-session kernel space (`0xFFFF_F900_0000_0000..0xFFFF_F980_0000_0000`).
pub(crate) const SESSION_PML4_SLOT: usize = 498;

/// Install `pdpt` (physical address of a session's PDPT frame, or `0` to clear
/// the slot on `SystemSessionDetach`) into PML4 slot [`SESSION_PML4_SLOT`] of
/// the process address space rooted at `root`. Broadcasts an SMP IPI so every
/// CPU currently running `root` reloads CR3 and drops any cached session
/// paging-structure or TLB entries.
///
/// # Safety
/// `root` must name a live process PML4, and `pdpt` must be `0` or a live PDPT
/// physical address that remains valid until detached.
pub(crate) unsafe fn set_session_pdpt(
    root: super::PageTableRoot,
    pdpt: Option<crate::lib::memory::Pa>,
) {
    use crate::lib::memory::pt::Arch;
    let pa = root.pa();
    assert!(!pa.is_zero(), "set_session_pdpt with null root");
    let entry = pdpt.map_or(0, |p| pt_arch().table(p));
    let slot = crate::memory::phys_to_virt(pa)
        .cast::<u64>()
        .wrapping_add(SESSION_PML4_SLOT);
    // SAFETY: `root` is a live process PML4 reachable through the direct map;
    // slot 498 is reserved exclusively for per-session mappings and aligned to 8 bytes.
    let slot_atomic = unsafe { core::sync::atomic::AtomicU64::from_ptr(slot) };
    slot_atomic.store(entry, core::sync::atomic::Ordering::Release);
    // Shoot down only CPUs currently running `root` with a CR3 reload (non-global flush).
    flush_tlb_range_in(pa, 0, USER_FULL_TLB_FLUSH_THRESHOLD + 1);
}

/// Write back and invalidate all data cache lines covering mapped pages in
/// `[base, base + length)` across all processors (`CLFLUSH` + `MFENCE`).
/// Unmapped pages are skipped so safe callers cannot trigger a fault.
pub(crate) fn invalidate_cache_range(base: usize, length: usize) {
    const LINE: usize = 64;
    const PAGE: usize = crate::memory::PAGE_SIZE;
    if length == 0 {
        return;
    }
    let end = base.saturating_add(length);
    let mut cur = base;
    let mut flushed = false;
    while cur < end {
        let page_va = cur & !(PAGE - 1);
        let page_end = page_va.saturating_add(PAGE);
        let seg_end = page_end.min(end);
        if crate::memory::map::physical(page_va as u64).is_some() {
            let mut addr = cur & !(LINE - 1);
            while addr < seg_end {
                // SAFETY: `page_va` is verified mapped above; `clflush`
                // broadcasts coherently across all x86-64 CPUs.
                unsafe {
                    core::arch::asm!("clflush [{}]", in(reg) addr, options(nostack, preserves_flags));
                }
                addr = addr.saturating_add(LINE);
            }
            flushed = true;
        }
        cur = seg_end;
    }
    if flushed {
        // SAFETY: serialize prior `clflush` instructions.
        unsafe { core::arch::asm!("mfence", options(nostack, preserves_flags)) };
    }
}

/// Write back and invalidate all processor caches on every CPU (`WBINVD` IPI).
pub(crate) fn invalidate_all_caches() {
    crate::kcore::ipi::call_all(wbinvd_local, 0);
}

fn wbinvd_local(_: usize) {
    sweep_local_caches();
}

/// Write back and invalidate this processor's caches only: no lock, no
/// interprocessor interrupt, so it is sound at any IRQL, `HIGH_LEVEL`
/// in a bugcheck callback included (`KeSweepLocalCaches` is `wbinvd`).
pub(crate) fn sweep_local_caches() {
    // SAFETY: ring-0 cache write-back and invalidation of this processor.
    unsafe { core::arch::asm!("wbinvd", options(nostack, preserves_flags)) };
}

/// Physical address of the root of the table tree that translates `va`:
/// one tree holds both halves.
pub(crate) fn pt_root_of(_va: u64) -> crate::lib::memory::Pa {
    pt_root()
}

/// Run a UEFI runtime service call while preserving full x87/SSE/AVX extended
/// processor state (the kernel compiles without SSE, while UEFI runtime code
/// freely uses XMM/YMM) and temporarily switching CR3 to the system address
/// space where firmware regions are identity-mapped.
pub(crate) fn firmware_call<R>(call: impl FnOnce() -> R) -> R {
    let mut fp = xstate::XSaveArea::zeroed();
    fp.save();
    let saved = current_address_space();
    if let Some(system) = kernel_address_space()
        && saved != system
    {
        // SAFETY: `system` is `SYSTEM_CR3`.
        unsafe { switch_address_space(system) };
    }
    let result = call();
    if !saved.pa().is_zero() && current_address_space() != saved {
        // SAFETY: `saved` was the live PML4 active on entry to `firmware_call`.
        unsafe { switch_address_space(saved) };
    }
    fp.restore();
    result
}

/// `KUSER_SHARED_DATA` `(ImageNumber, NativeProcessorArchitecture, TestRetInstruction)`.
pub(crate) const KUSD_MACHINE_TUPLE: (u16, u16, u64) = (0x8664, 9, 0xC3);

/// Order prior stores / write-combining stores (`sfence`).
#[inline]
pub(crate) fn store_barrier() {
    // SAFETY: `sfence` only orders stores without touching memory or flags.
    unsafe { core::arch::asm!("sfence", options(nostack, preserves_flags)) };
}

// IEEE-754 double/single-precision `sqrt` (`xmm0 -> xmm0`) exported by
// `ntoskrnl.exe`.
core::arch::global_asm!(
    r#"
    .text
    .globl nk_sqrt
nk_sqrt:
    .seh_proc nk_sqrt
    .seh_endprologue
    sqrtsd xmm0, xmm0
    ret
    .seh_endproc

    .globl nk_sqrtf
nk_sqrtf:
    .seh_proc nk_sqrtf
    .seh_endprologue
    sqrtss xmm0, xmm0
    ret
    .seh_endproc
"#
);

/// Page-table entry encoding for this CPU.
pub(crate) fn pt_arch() -> crate::lib::memory::pt::X86_64 {
    crate::lib::memory::pt::X86_64
}

/// Physical address of the root page table.
pub(crate) fn pt_root() -> crate::lib::memory::Pa {
    let cr3: u64;
    // SAFETY: reading CR3 has no side effects.
    unsafe { core::arch::asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack)) };
    crate::lib::memory::Pa::new(cr3 & 0x000F_FFFF_FFFF_F000)
}

/// Drop any cached translation for the page at `va`, on every processor,
/// through the lock-free per-CPU TLB shootdown mailboxes.
pub(crate) fn flush_tlb_page(va: u64) {
    flush_tlb_range(va, 1);
}

/// Drop any cached translation for user page `va` in address space `root`,
/// shooting down only processors currently executing in `root`.
pub(crate) fn flush_tlb_page_in(root: crate::lib::memory::Pa, va: u64) {
    flush_tlb_range_in(root, va, 1);
}

/// Above this many user pages, reload `CR3` (preserving global kernel entries
/// via `CR4.PGE`) instead of looping `invlpg`.
const USER_FULL_TLB_FLUSH_THRESHOLD: usize = 32;
/// Above this many kernel pages, toggle `CR4.PGE` to flush global entries.
/// Set above `SUBSECTION_PAGES` (64) so 256 KiB system-cache view unmaps use
/// targeted `invlpg` instead of wiping global kernel TLBs on every CPU.
const KERNEL_FULL_TLB_FLUSH_THRESHOLD: usize = 128;

// ATOMIC(stat): cumulative CR4.PGE global TLB flushes performed on x86-64
static GLOBAL_PGE_FLUSHES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Cumulative count of `CR4.PGE` global TLB flushes on this machine.
#[allow(dead_code, reason = "diagnostic counter queried by testhooks")]
#[inline]
pub(crate) fn global_pge_flush_count() -> u64 {
    GLOBAL_PGE_FLUSHES.load(core::sync::atomic::Ordering::Relaxed)
}

/// Drop any cached translation for the `pages` pages at `va`, on every
/// processor, through the lock-free per-CPU TLB shootdown mailboxes.
pub(crate) fn flush_tlb_range(va: u64, pages: usize) {
    if pages == 0 {
        return;
    }
    if overlaps_session_va(va, pages) {
        // Session PTEs are non-global (`PTE.G = 0`), so `invlpg` on a remote
        // CPU only invalidates its active PCID. Bump `SESSION_TLB_GEN` first
        // so every other warm PCID flushes on its next `CR3` load.
        bump_session_tlb_gen();
    }
    if crate::kcore::smp::online_count() <= 1 {
        flush_tlb_range_local(va, pages);
        return;
    }
    crate::kcore::ipi::shootdown_tlb(crate::kcore::smp::online_set(), va, pages);
}

/// Drop any cached translation for `[va, va + pages * 4 KiB)` in user address
/// space `root`, targeting only processors currently running `root` (skipping
/// remote IPIs altogether for single-CPU or inactive spaces).
pub(crate) fn flush_tlb_range_in(root: crate::lib::memory::Pa, va: u64, pages: usize) {
    if pages == 0 {
        return;
    }
    // Always bump `root`'s TLB generation (`SeqCst`) BEFORE scanning active
    // CPUs so any processor that currently has `root` warm in its PCID cache
    // (even on UP or while running another process) will flush that PCID on
    // its next switch back to `root`.
    bump_space_tlb_gen(root.raw());
    if crate::kcore::smp::online_count() <= 1 {
        if pt_root() == root {
            flush_tlb_range_local(va, pages);
        }
        return;
    }
    let targets = active_cpus_for_root(root.raw());
    if targets.is_empty() {
        return;
    }
    crate::kcore::ipi::shootdown_tlb(targets, va, pages);
}

/// Flush `[va, va + pages * 4 KiB)` on the current processor only.
pub(crate) fn flush_tlb_range_local(va: u64, pages: usize) {
    if pages == 0 {
        return;
    }
    let is_user_range = va < 0x8000_0000_0000_0000
        && va
            .checked_add((pages as u64).saturating_mul(4096))
            .is_some_and(|end| end <= 0x8000_0000_0000_0000);
    let threshold = if is_user_range {
        USER_FULL_TLB_FLUSH_THRESHOLD
    } else {
        KERNEL_FULL_TLB_FLUSH_THRESHOLD
    };
    if pages > threshold {
        // Low-half user addresses have `PTE.G` clear, so a CR3 reload flushes
        // them all in one shot. High-half kernel addresses have `PTE.G` set
        // (with `CR4.PGE`), so toggling `CR4.PGE` flushes global entries too.
        if is_user_range {
            if cpu::invpcid_enabled() {
                let cr3: u64;
                // SAFETY: reading `CR3` has no side effects.
                unsafe { core::arch::asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack)) };
                let pcid = (cr3 & crate::lib::memory::tlb_id::X86_CR3_PCID_MASK) as u16;
                let desc = crate::lib::memory::tlb_id::invpcid_descriptor(pcid, 0);
                // SAFETY: `INVPCID` type 1 invalidates all non-global entries
                // for `pcid` only, preserving global kernel entries and all
                // other cached PCIDs.
                unsafe {
                    core::arch::asm!(
                        "invpcid {ty}, [{desc}]",
                        ty = in(reg) 1u64,
                        desc = in(reg) desc.as_ptr(),
                        options(nostack),
                    );
                }
            } else {
                // SAFETY: reloading the current CR3 (which reads bit 63 as 0)
                // discards non-global TLBs for the active PCID only.
                unsafe {
                    core::arch::asm!(
                        "mov {tmp}, cr3",
                        "mov cr3, {tmp}",
                        tmp = out(reg) _,
                        options(nostack)
                    );
                }
            }
        } else {
            GLOBAL_PGE_FLUSHES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            let _irq = super::InterruptsOff::new();
            // SAFETY: toggling CR4.PGE (bit 7) off and back on with interrupts
            // masked discards all global and non-global TLBs without racing an
            // interrupt handler while PGE is temporarily clear.
            unsafe {
                core::arch::asm!(
                    "mov {cr4}, cr4",
                    "mov {cleared}, {cr4}",
                    "and {cleared}, ~0x80",
                    "mov cr4, {cleared}",
                    "mov cr4, {cr4}",
                    cr4 = out(reg) _,
                    cleared = out(reg) _,
                    options(nostack)
                );
            }
        }
        return;
    }
    for page in 0..pages as u64 {
        flush_local(crate::rt::usize_from_u64(
            va.wrapping_add(page.wrapping_mul(4096)),
        ));
    }
}

fn flush_local(va: usize) {
    // SAFETY: invlpg only discards a TLB entry.
    unsafe { core::arch::asm!("invlpg [{}]", in(reg) va, options(nostack)) };
}

/// Make new mappings visible. x86 needs nothing after adding an entry.
pub(crate) fn mapping_sync() {}

/// Order prior zeroing/initialization stores to a newly allocated page-table
/// frame before writing the parent table descriptor that publishes it.
/// x86-64 TSO guarantees store-store ordering in hardware.
#[inline]
pub(crate) fn page_table_publish_barrier() {}

pub(crate) use clock::{CLOCK, calibrate as clock_calibrate};

/// Start the one-shot clock interrupt for `period` counter ticks.
pub(crate) fn clock_start(period: u64) {
    clock::start(period, crate::kcore::time::frequency());
}

/// Re-arm the one-shot clock interrupt from the clock ISR for `delta` counter ticks.
pub(crate) fn clock_next(delta: u64) {
    clock::next(delta, crate::kcore::time::frequency());
}

/// Re-arm the one-shot clock interrupt outside the clock ISR for `delta` counter ticks.
pub(crate) fn clock_arm_delta(delta: u64) {
    clock::arm_delta(delta, crate::kcore::time::frequency());
}

/// The time counter: the processor's time-stamp counter.
pub(crate) fn counter() -> u64 {
    let (lo, hi): (u32, u32);
    // SAFETY: `lfence; rdtsc` serializes prior instructions before reading the
    // timestamp counter so OoO execution cannot observe backward time steps.
    unsafe {
        core::arch::asm!(
            "lfence",
            "rdtsc",
            out("eax") lo,
            out("edx") hi,
            options(nostack),
        )
    };
    u64::from(hi) << 32 | u64::from(lo)
}

/// `PROCESSOR_ARCHITECTURE_AMD64` (9) for `SystemProcessorInformation`.
pub(crate) const PROCESSOR_ARCHITECTURE: u16 = 9;

/// NUL-terminated ASCII processor brand string for `SystemProcessorBrandString`.
pub(crate) const PROCESSOR_BRAND: &[u8] = b"QEMU Virtual CPU\0";

/// Number of top-level page-table entries owned by a user address space
/// (`0..256` on x86-64 because `256..512` are shared kernel PDPTs).
pub(crate) const USER_ROOT_SLOTS: usize = 256;

/// `IMAGE_FILE_MACHINE_AMD64` (`0x8664`) for `SystemSupportedProcessorArchitectures`.
pub(crate) const IMAGE_FILE_MACHINE: u16 = 0x8664;

/// x86-64 permits in-place modification of present leaf PTEs followed by `invlpg`.
pub(crate) const REQUIRES_BBM: bool = false;

/// Hardware Accessed bit in a 4 KiB x86-64 leaf PTE (bit 5).
pub(crate) const PTE_ACCESSED_BIT: u64 = 1 << 5;

/// No-op on x86-64 (coherent instruction cache).
pub(crate) fn flush_icache_all() {}

/// Make freshly written code executable. x86 keeps instruction and data
/// caches coherent by itself.
pub(crate) fn sync_icache(_start: usize, _len: usize) {}

/// Make memory hold what the data cache holds of a range, for a
/// device that reads or writes it behind the processor's back. A
/// device's access on this architecture goes through the caches.
pub(crate) fn sync_dcache(_start: usize, _len: usize) {}

/// Read the current stack pointer for diagnostic stack scans.
pub(crate) fn stack_pointer() -> usize {
    let rsp: usize;
    // SAFETY: reading RSP has no side effects.
    unsafe {
        core::arch::asm!("mov {}, rsp", out(reg) rsp, options(nomem, nostack, preserves_flags));
    }
    rsp
}

/// Query real CPU identification `(Identifier, VendorIdentifier, ~MHz)` from
/// CPUID leaves 0 and 1 and the calibrated TSC frequency.
pub(crate) fn cpu_description() -> (alloc::string::String, alloc::string::String, u32) {
    let l0 = core::arch::x86_64::__cpuid_count(0, 0);
    let mut vendor_bytes = [0u8; 12];
    vendor_bytes[0..4].copy_from_slice(&l0.ebx.to_le_bytes());
    vendor_bytes[4..8].copy_from_slice(&l0.edx.to_le_bytes());
    vendor_bytes[8..12].copy_from_slice(&l0.ecx.to_le_bytes());
    let vendor = core::str::from_utf8(&vendor_bytes)
        .unwrap_or("GenuineIntel")
        .trim_end_matches('\0');
    let l1 = core::arch::x86_64::__cpuid_count(1, 0);
    let stepping = l1.eax & 0xF;
    let base_model = (l1.eax >> 4) & 0xF;
    let base_family = (l1.eax >> 8) & 0xF;
    let ext_model = (l1.eax >> 16) & 0xF;
    let ext_family = (l1.eax >> 20) & 0xFF;
    let family = if base_family == 0xF {
        base_family + ext_family
    } else {
        base_family
    };
    let model = if base_family == 0x6 || base_family == 0xF {
        (ext_model << 4) | base_model
    } else {
        base_model
    };
    let arch_prefix = if vendor == "AuthenticAMD" {
        "AMD64"
    } else {
        "Intel64"
    };
    let ident = alloc::format!("{arch_prefix} Family {family} Model {model} Stepping {stepping}");
    let mhz =
        u32::try_from((crate::kcore::time::frequency() / 1_000_000).max(1)).unwrap_or(u32::MAX);
    (ident, alloc::string::String::from(vendor), mhz)
}

/// Whether DMA common buffers allocated with `CacheEnabled == FALSE` require
/// an explicit non-cached virtual mapping alias (false on cache-coherent x86-64).
pub(crate) const DMA_NEEDS_UNCACHED_COMMON: bool = false;

/// Minimum DMA buffer alignment in bytes (1 on cache-coherent x86-64).
#[inline]
pub(crate) fn dma_alignment() -> u32 {
    1
}

/// Architecture cache maintenance for DMA transfers over RAM (no-op on
/// cache-coherent x86-64).
#[inline]
pub(crate) fn dma_cache_sync_ram(_pa: crate::lib::memory::Pa, _len: usize, _write_to_device: bool) {
}

/// Arm hardware SMAP (`clac`) on entry to an NK kernel export from a driver
/// and return the caller's saved `AC` and entry-IRQL state.
#[inline(always)]
pub(crate) fn smap_enter() -> super::SmapSaved {
    if !xstate::has_smap() {
        return super::SmapSaved::new(false, false);
    }
    let rflags: u64;
    // SAFETY: `CR4.SMAP` is active; reading `RFLAGS` and clearing `AC` (`clac`)
    // when open arms supervisor user-page access prevention for NK code.
    // Omitting `nomem` acts as a compiler memory barrier so user accesses
    // cannot hoist/sink across the SMAP boundary.
    unsafe {
        core::arch::asm!(
            "pushfq",
            "pop {}",
            out(reg) rflags,
        );
    }
    let was_open = (rflags & (1 << 18)) != 0;
    if was_open {
        // SAFETY: `CR4.SMAP` is active; `clac` clears `RFLAGS.AC`.
        unsafe {
            core::arch::asm!("clac", options(nostack));
        }
        return super::SmapSaved::new(true, false);
    }
    let entered_at_dispatch = irql() >= 2 && crate::kcore::thread::in_driver_call();
    super::SmapSaved::new(false, entered_at_dispatch)
}

/// Restore hardware SMAP (`RFLAGS.AC`) on exit from an armed NK kernel export
/// back to its caller.
///
/// At `DISPATCH_LEVEL` and above, SMAP remains armed (`AC = 0`). Below
/// `DISPATCH_LEVEL`, `AC = 1` is restored when the caller entered with user
/// access open or lowered IRQL from `>= DISPATCH_LEVEL` back below it.
#[inline(always)]
pub(crate) fn smap_exit(saved: super::SmapSaved) {
    if !xstate::has_smap() {
        return;
    }
    if irql() >= 2 {
        return;
    }
    if saved.was_open() || saved.entered_at_dispatch() {
        // SAFETY: `CR4.SMAP` is active and we are returning to a driver caller
        // below `DISPATCH_LEVEL`. Omitting `nomem` prevents memory reordering
        // across `stac`.
        unsafe {
            core::arch::asm!("stac", options(nostack));
        }
    }
}
