//! Per-CPU processor state: the processor control region that drivers
//! reach through register x18.
//!
//! Windows reserves x18 in kernel mode for the KPCR, and drivers load
//! from it directly. Rust's UEFI targets never use x18 either, so setting
//! it once per CPU is enough: nothing NK compiles will disturb it.

use crate::hal::platform::MAX_CPUS;
use crate::kcore::percpu::PerCpu;
use crate::lib::bootinfo::{KERNEL_STACK_SIZE, stack_top_in};
use crate::memory;
use core::cell::UnsafeCell;
use core::mem::offset_of;
use core::sync::atomic::{AtomicPtr, AtomicU8, Ordering};
use nk_ntabi::pcr::NATIVE as PCR;

const PCR_SIZE: usize = PCR.size;

/// Everything one CPU owns. Page aligned so the PCR is too.
#[repr(C, align(4096))]
struct CpuArea {
    /// KPCR followed by KPRCB; x18 points here.
    pcr: [u8; PCR_SIZE],
    /// Top of this processor's overflow stack. Exception entry loads it
    /// from here, relative to `TPIDR_EL1`, when it finds the stack it
    /// arrived on has overflowed.
    overflow_top: u64,
    /// State the generic kernel keeps per processor.
    generic: PerCpu,
    /// Room for one stack at the alignment every kernel stack has.
    overflow_stack: [u8; OVERFLOW_ROOM],
}

const OVERFLOW_ROOM: usize = 3 * crate::rt::usize_from_u64(KERNEL_STACK_SIZE);
/// Where exception entry finds `overflow_top`, from the PCR.
pub(crate) const OVERFLOW_TOP: usize = offset_of!(CpuArea, overflow_top);

struct Shared(UnsafeCell<CpuArea>);

// SAFETY: each CPU touches only its own area; the boot CPU initialises
// this one before anything else can observe it.
unsafe impl Sync for Shared {}

/// The boot processor's area. It is needed before memory can be
/// allocated; every other processor's is allocated.
static BOOT_CPU: Shared = Shared(UnsafeCell::new(CpuArea {
    pcr: [0; PCR_SIZE],
    overflow_top: 0,
    generic: PerCpu::new(),
    overflow_stack: [0; OVERFLOW_ROOM],
}));

/// Non-zero once `ID_AA64MMFR1_EL1.PAN` reports FEAT_PAN (hardware PAN
/// armed on every CPU). Read from assembly leaves and context switches before
/// executing PAN system register instructions so CPUs without PAN never trap.
#[unsafe(no_mangle)]
// ATOMIC(abi): read by aarch64 assembly trap/usercopy stubs
pub(crate) static NK_PAN_ENABLED: AtomicU8 = AtomicU8::new(0);

/// Whether hardware Privileged Access Never (`PSTATE.PAN`) is active.
pub(crate) fn has_pan() -> bool {
    NK_PAN_ENABLED.load(Ordering::Acquire) != 0
}

/// Enable `FEAT_PAN` on this CPU when supported: clear `SCTLR_EL1.SPAN` (bit 23)
/// so exceptions into EL1 automatically set `PSTATE.PAN = 1`, and set `PAN = 1`
/// immediately.
fn init_pan(is_bsp: bool) {
    let mmfr1: u64;
    // SAFETY: reading `ID_AA64MMFR1_EL1` has no side effects.
    unsafe {
        core::arch::asm!("mrs {}, id_aa64mmfr1_el1", out(reg) mmfr1, options(nomem, nostack))
    };
    let supported = ((mmfr1 >> 20) & 0xF) != 0;
    if is_bsp {
        NK_PAN_ENABLED.store(u8::from(supported), Ordering::Release);
    } else if has_pan() && !supported {
        crate::debug::bugcheck(format_args!(
            "0x0000005D UNSUPPORTED_PROCESSOR: secondary CPU lacks FEAT_PAN enabled on BSP"
        ));
    }
    if has_pan() {
        const SCTLR_SPAN: u64 = 1 << 23;
        // SAFETY: CPU reports `FEAT_PAN`; clearing `SCTLR_EL1.SPAN` and setting
        // `PSTATE.PAN = 1` (`0xD500_419F`) enforces PAN on all EL1 accesses.
        unsafe {
            core::arch::asm!(
                "mrs {t}, sctlr_el1",
                "bic {t}, {t}, {span}",
                "msr sctlr_el1, {t}",
                "isb",
                ".inst 0xd500419f",
                "isb",
                t = out(reg) _,
                span = const SCTLR_SPAN,
                options(nomem, nostack),
            );
        }
    }
}

/// Each processor's area, by processor number; null until it has one.
// ATOMIC(protocol(Per-CPU State)): per-CPU CpuArea pointer table published on bring-up
static AREAS: [AtomicPtr<CpuArea>; MAX_CPUS] =
    [const { AtomicPtr::new(core::ptr::null_mut()) }; MAX_CPUS];

/// Allocate and record the area of processor `number`, which is about to
/// be started. `false` if memory ran out.
pub(crate) fn prepare(number: usize) -> bool {
    let pages = size_of::<CpuArea>().div_ceil(memory::PAGE_SIZE);
    let Some(frames) = memory::OwnedFrames::alloc(pages) else {
        return false;
    };
    let area = memory::phys_to_virt(frames.pa()).cast::<CpuArea>();
    let generic_slot = area
        .wrapping_byte_add(offset_of!(CpuArea, generic))
        .cast::<PerCpu>();
    // SAFETY: fresh, zeroed, page-aligned memory of the right size that
    // nothing else references. Zero is a valid value for every other
    // field.
    unsafe { generic_slot.write(PerCpu::new()) };
    let _ = frames.into_pa();
    AREAS[number].store(area, Ordering::Release);
    true
}

/// The generic kernel's state for processor `number`, if it has been
/// prepared.
pub(crate) fn percpu_of(number: usize) -> Option<&'static PerCpu> {
    let area = AREAS.get(number)?.load(Ordering::Acquire);
    // SAFETY: a recorded area lives forever, and `generic` is only ever
    // accessed through shared references.
    (!area.is_null()).then(|| unsafe { &(*area).generic })
}

/// Point x18 at this CPU's PCR and record that it is processor `number`.
/// Processor 0 uses the static area; any other must have been
/// `prepare`d.
pub(crate) fn init(number: u32) {
    let area = if number == 0 {
        AREAS[0].store(BOOT_CPU.0.get(), Ordering::Release);
        BOOT_CPU.0.get()
    } else {
        AREAS[number as usize].load(Ordering::Acquire)
    };
    assert!(!area.is_null(), "processor {number} has no area");
    let pcr = area
        .wrapping_byte_add(offset_of!(CpuArea, pcr))
        .cast::<u8>();
    let pcr_addr = pcr as u64;
    let prcb_addr = pcr_addr + PCR.prcb as u64;
    let (group, group_idx) = if number == 0 {
        (0u16, 0u8)
    } else {
        crate::hal::platform::get()
            .topology()
            .number_from_index(number)
            .expect("processor index outside platform GroupTopology")
    };
    let group_u8 = u8::try_from(group).expect("processor group exceeds KPRCB.Group u8");
    let pcr_ptr = area
        .wrapping_byte_add(offset_of!(CpuArea, pcr))
        .cast::<[u8; PCR_SIZE]>();
    // SAFETY: only this processor accesses its own `pcr` buffer during bring-up,
    // before publishing `TPIDR_EL1`/`x18`.
    let pcr_bytes = unsafe { &mut *pcr_ptr };
    pcr_bytes[PCR.self_ptr..PCR.self_ptr + 8].copy_from_slice(&pcr_addr.to_le_bytes());
    pcr_bytes[PCR.current_prcb..PCR.current_prcb + 8].copy_from_slice(&prcb_addr.to_le_bytes());
    pcr_bytes[PCR.number..PCR.number + 4].copy_from_slice(&number.to_le_bytes());
    pcr_bytes[PCR.group_set_member..PCR.group_set_member + 8]
        .copy_from_slice(&(1u64 << group_idx).to_le_bytes());
    pcr_bytes[PCR.group] = group_u8;
    pcr_bytes[PCR.group_index] = group_idx;
    // Three stack sizes always hold one aligned stack.
    let overflow_base = area.wrapping_byte_add(offset_of!(CpuArea, overflow_stack)) as u64;
    let overflow_top = stack_top_in(overflow_base, OVERFLOW_ROOM as u64).unwrap_or(0);
    let overflow_top_slot = area
        .wrapping_byte_add(offset_of!(CpuArea, overflow_top))
        .cast::<u64>();
    // SAFETY: `overflow_top_slot` lies inside this processor's exclusively initialized `CpuArea`.
    unsafe { overflow_top_slot.write(overflow_top) };
    // SAFETY: x18 is reserved on this target; writing it cannot clobber
    // compiler state. TPIDR_EL1 holds the same pointer: it survives whatever a
    // lower exception level does to x18.
    unsafe {
        core::arch::asm!("msr tpidr_el1, {0}", "mov x18, {0}", in(reg) pcr as u64, options(nomem, nostack));
    }
    // The IRQL is the GIC's priority mask, reached through its
    // system registers: PASSIVE_LEVEL to begin with, whatever
    // firmware left there.
    super::gic::enable_system_registers();
    super::gic::set_mask(0);
    init_pan(number == 0);
}

/// This CPU's PCR, read back through x18 the way a driver would find it.
pub(crate) fn pcr() -> *mut u8 {
    let pcr: u64;
    // SAFETY: x18 points at the PCR once `init` has run; this loads its
    // self pointer.
    unsafe {
        core::arch::asm!("ldr {}, [x18, #{}]", out(reg) pcr, const PCR.self_ptr, options(readonly, nostack))
    };
    pcr as *mut u8
}

/// The generic kernel's state for this processor (projects directly
/// to `CpuArea.generic` without forming `&CpuArea` over mutable `pcr` or
/// `overflow_stack` bytes).
pub(crate) fn percpu() -> &'static PerCpu {
    let slot = pcr()
        .wrapping_byte_add(core::mem::offset_of!(CpuArea, generic))
        .cast::<PerCpu>();
    // SAFETY: `pcr()` points to this processor's forever-live `CpuArea`, and
    // `generic` (`PerCpu`) is only ever accessed via shared references.
    unsafe { &*slot }
}

/// The current IRQL. It is the interrupt controller's priority mask and
/// nothing else: one register of this processor, read in one
/// instruction. A copy kept in memory would have to be found through
/// x18 first, and a thread below DISPATCH_LEVEL can be moved to another
/// processor between finding it and using it.
pub(crate) fn irql() -> u8 {
    super::gic::mask_level()
}

/// Raise the current processor's hardware IRQL (`ICC_PMR_EL1`) without
/// checking direction or guard ordering.
///
/// # Safety
/// Direct calls bypass `ke::irql`'s direction and LIFO guard checks; callers
/// must use `ke::irql::{raise_to, at, raise, lower}` unless implementing the
/// `ke` IRQL/dispatcher/wait core or fatal bugcheck stop.
#[inline]
pub(crate) unsafe fn raise_irql(level: u8) {
    super::gic::raise_mask(level);
}

/// Set the current processor's hardware IRQL (`ICC_PMR_EL1`) without checking
/// direction or guard ordering.
///
/// # Safety
/// Direct calls bypass `ke::irql`'s direction and LIFO guard checks; callers
/// must use `ke::irql::{raise_to, at, raise, lower}` unless implementing the
/// `ke` IRQL/dispatcher/wait core or fatal bugcheck stop.
#[inline]
pub(crate) unsafe fn set_irql(level: u8) {
    super::gic::set_mask(level);
}

/// The thread running on this processor, loaded from the PCR in one
/// instruction, as a driver's in-line `KeGetCurrentThread()` does: the
/// thread cannot be moved between finding the PCR and reading it.
pub(crate) fn current_thread() -> *mut u8 {
    let thread: u64;
    // SAFETY: x18 points at this processor's PCR once `init` has run.
    unsafe {
        core::arch::asm!("ldr {}, [x18, #{}]", out(reg) thread, const PCR.current_thread, options(readonly, nostack));
    }
    thread as *mut u8
}
