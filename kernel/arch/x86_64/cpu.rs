//! Per-CPU processor state: segment tables, task state segment, and the
//! processor control region that drivers reach through GS.
//!
//! Selector values follow Windows (kernel code 0x10, data 0x18, TSS 0x40).
//! Drivers do not depend on them, but debuggers and crash dumps read more
//! naturally when they match.

use crate::hal::platform::MAX_CPUS;
use crate::kcore::percpu::PerCpu;
use crate::memory;
use core::cell::UnsafeCell;
use core::mem::offset_of;
use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};
use nk_ntabi::pcr::NATIVE as PCR;

const PCR_SIZE: usize = PCR.size;

pub(super) const KERNEL_CODE: u16 = 0x10;
const KERNEL_DATA: u16 = 0x18;
/// Ring 3 32-bit compatibility code selector (required for `IA32_STAR`).
pub(super) const USER_CODE32: u16 = 0x23;
/// Ring 3 data/stack selector (`SS` on `sysretq` and `iretq`).
pub(super) const USER_DATA: u16 = 0x2B;
/// Ring 3 64-bit code selector (`CS` on `sysretq` and `iretq`).
pub(super) const USER_CODE64: u16 = 0x33;
const TSS_SELECTOR: u16 = 0x40;
/// Ring 3 TEB/data selector (matches Windows x64 `0x53`).
pub(super) const USER_TEB: u16 = 0x53;
/// Interrupt-stack-table slot for `#DF` (vector 8).
pub(super) const FAULT_IST: u8 = 1;
/// Separate interrupt-stack-table slot for NMI (vector 2) so a stop NMI
/// during `#DF` reporting cannot overwrite `#DF` stack frames.
pub(super) const NMI_IST: u8 = 2;
/// Separate interrupt-stack-table slot for `#MC` (vector 18).
pub(super) const MC_IST: u8 = 3;
/// Separate interrupt-stack-table slot for `#DB` (vector 1) so a deferred Ring 3
/// watchpoint or single-step (`mov ss; syscall`, CVE-2018-8897) never runs on
/// the user stack.
pub(super) const DB_IST: u8 = 4;
const FAULT_STACK_SIZE: usize = 0x4000;
const MSR_SYSENTER_CS: u32 = 0x0000_0174;
const MSR_PAT: u32 = 0x0000_0277;
const MSR_EFER: u32 = 0xC000_0080;
const MSR_STAR: u32 = 0xC000_0081;
const MSR_LSTAR: u32 = 0xC000_0082;
const MSR_CSTAR: u32 = 0xC000_0083;
const MSR_SFMASK: u32 = 0xC000_0084;
const MSR_GS_BASE: u32 = 0xC000_0101;
const MSR_KERNEL_GS_BASE: u32 = 0xC000_0102;
const CR0_MP: u64 = 1 << 1;
const CR0_EM: u64 = 1 << 2;
const CR0_TS: u64 = 1 << 3;
const CR0_NE: u64 = 1 << 5;
const CR4_DE: u64 = 1 << 3;
const CR4_MCE: u64 = 1 << 6;
const CR4_PGE: u64 = 1 << 7;
const CR4_OSFXSR: u64 = 1 << 9;
const CR4_OSXMMEXCPT: u64 = 1 << 10;
const CR4_PCIDE: u64 = 1 << 17;
const CR4_SMEP: u64 = 1 << 20;
const CR4_SMAP: u64 = 1 << 21;
const EFER_SCE: u64 = 1 << 0;
const EFER_NXE: u64 = 1 << 11;

/// Hardware ring-transition entry mechanism selected once at boot by [`CpuPolicy`].
///
/// Isolating the entry-mode selection here lets legacy IDT+`swapgs` and future
/// FRED (Flexible Return and Event Delivery) backends share one CPU policy.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum TrapEntryMode {
    /// Legacy IDT + `SYSCALL`/`SYSRET` with `swapgs` boundary classification.
    IdtSwapgs,
}

/// Boot-time x86-64 CPU control-register and trap-entry policy computed once
/// on the BSP from CPUID and applied identically to the BSP and every AP.
#[derive(Clone, Copy)]
pub(super) struct CpuPolicy {
    cr0_clear: u64,
    cr0_set: u64,
    cr4_set: u64,
    efer_set: u64,
    has_smap: bool,
    has_pat: bool,
    has_sysenter: bool,
    has_pcid: bool,
    has_invpcid: bool,
    entry_mode: TrapEntryMode,
}

static CPU_POLICY: crate::lib::kcore::BootOnce<CpuPolicy> = crate::lib::kcore::BootOnce::new();

/// Whether `CR4.PCIDE` (12-bit Process Context Identifiers) is active on this machine.
#[inline]
pub(super) fn pcid_enabled() -> bool {
    CPU_POLICY.try_get().is_some_and(|p| p.has_pcid)
}

/// Whether `INVPCID` is advertised and `CR4.PCIDE` is active on this machine.
#[inline]
pub(super) fn invpcid_enabled() -> bool {
    CPU_POLICY.try_get().is_some_and(|p| p.has_invpcid)
}

impl CpuPolicy {
    /// Probe CPUID on the BSP and compute the uniform control-register policy
    /// to enforce across all online processors.
    fn compute_on_bsp() -> Self {
        let max_leaf = core::arch::x86_64::__cpuid_count(0, 0).eax;
        let leaf1 = core::arch::x86_64::__cpuid_count(1, 0);
        let has_mce = (leaf1.edx & (1 << 7)) != 0;
        let has_sysenter = (leaf1.edx & (1 << 11)) != 0;
        let has_pat = (leaf1.edx & (1 << 16)) != 0;
        let has_pcid = (leaf1.ecx & (1 << 17)) != 0;
        let has_invpcid = has_pcid
            && max_leaf >= 7
            && (core::arch::x86_64::__cpuid_count(7, 0).ebx & (1 << 10)) != 0;
        let has_smep = super::xstate::has_smep();
        let has_smap = super::xstate::has_smap();

        let mut cr4_set = CR4_DE | CR4_PGE | CR4_OSFXSR | CR4_OSXMMEXCPT;
        if has_mce {
            cr4_set |= CR4_MCE;
        }
        if has_pcid {
            cr4_set |= CR4_PCIDE;
        }
        if has_smep {
            cr4_set |= CR4_SMEP;
        }
        if has_smap {
            cr4_set |= CR4_SMAP;
        }

        Self {
            cr0_clear: CR0_EM | CR0_TS,
            cr0_set: CR0_MP | CR0_NE,
            cr4_set,
            efer_set: EFER_SCE | EFER_NXE,
            has_smap,
            has_pat,
            has_sysenter,
            has_pcid,
            has_invpcid,
            entry_mode: TrapEntryMode::IdtSwapgs,
        }
    }

    /// Apply computed `CR0` and `CR4` policy bits (including `CR4.MCE`,
    /// `CR4.DE`, `CR4.SMEP`, `CR4.SMAP`) uniformly on the current CPU.
    fn apply_control_registers(&self) {
        if self.has_pcid {
            // Intel SDM Vol. 3A §4.10.4.1: transitioning `CR4.PCIDE` from 0 to
            // 1 faults with `#GP` if `CR3[11:0]` is non-zero (e.g. firmware
            // left PWT/PCD bits set). Clear the low 12 bits first.
            let cr3: u64;
            // SAFETY: reading CR3 has no side effects.
            unsafe { core::arch::asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack)) };
            if (cr3 & 0xFFF) != 0 {
                // SAFETY: clearing CR3[11:0] preserves the active PML4 PA.
                unsafe {
                    core::arch::asm!(
                        "mov cr3, {}",
                        in(reg) cr3 & !0xFFF,
                        options(nostack),
                    );
                }
            }
        }
        let cr0_mask = !self.cr0_clear;
        // SAFETY: `self` was computed from CPUID on the BSP; programming CR0/CR4
        // enables architectural SSE/FXSAVE/DE/MCE/PGE/SMEP/SMAP policy bits.
        unsafe {
            core::arch::asm!(
                "mov {t}, cr0",
                "and {t}, {cr0_mask}",
                "or {t}, {cr0_set}",
                "mov cr0, {t}",
                "mov {t}, cr4",
                "or {t}, {cr4_set}",
                "mov cr4, {t}",
                t = out(reg) _,
                cr0_mask = in(reg) cr0_mask,
                cr0_set = in(reg) self.cr0_set,
                cr4_set = in(reg) self.cr4_set,
                options(nomem, nostack),
            );
        }
        if self.has_smap {
            // SAFETY: `CR4.SMAP` was just enabled; clear `RFLAGS.AC` so kernel
            // cannot accidentally dereference user pages.
            unsafe {
                core::arch::asm!("clac", options(nomem, nostack));
            }
        }
        crate::testhooks::record_tlb_id_enabled(self.has_pcid);
    }

    /// Program ring-transition MSRs and PAT according to `self.entry_mode`.
    fn apply_entry_and_msrs(&self, pcr_addr: u64) {
        super::apic::wrmsr(MSR_GS_BASE, pcr_addr);
        let efer = super::apic::rdmsr(MSR_EFER);
        super::apic::wrmsr(MSR_EFER, efer | self.efer_set);
        match self.entry_mode {
            TrapEntryMode::IdtSwapgs => {
                super::apic::wrmsr(MSR_STAR, STAR_VALUE);
                super::apic::wrmsr(MSR_LSTAR, super::user::syscall_entry_addr());
                super::apic::wrmsr(MSR_CSTAR, super::user::cstar_entry_addr());
                super::apic::wrmsr(MSR_SFMASK, SFMASK_VALUE);
                super::apic::wrmsr(MSR_KERNEL_GS_BASE, 0);
            }
        }
        super::trap::init_entry_mode(self.entry_mode);
        if self.has_sysenter {
            // Clear `IA32_SYSENTER_CS` so any ring-3 `sysenter` faults with `#GP`.
            super::apic::wrmsr(MSR_SYSENTER_CS, 0);
        }
        if self.has_pat {
            // Program `IA32_PAT` so PAT1 (`PWT=1, PCD=0`) is Write-Combining (WC)
            // while preserving PAT0=WB, PAT2=UC-, PAT3=UC.
            super::apic::wrmsr(MSR_PAT, crate::lib::memory::pt::IA32_PAT_VALUE);
            // Flush all TLB entries (including global entries) after modifying
            // `IA32_PAT`, per Intel SDM Vol. 3A §11.12.4.
            // SAFETY: toggling CR4.PGE flushes all TLB entries during early CPU init.
            unsafe {
                core::arch::asm!(
                    "mov {t}, cr4",
                    "and {t}, {clear_pge}",
                    "mov cr4, {t}",
                    "or {t}, {set_pge}",
                    "mov cr4, {t}",
                    t = out(reg) _,
                    clear_pge = const !CR4_PGE,
                    set_pge = const CR4_PGE,
                    options(nomem, nostack),
                );
            }
        }
    }
}
/// `IA32_STAR`: `SYSRET` CS/SS base (`0x23` -> CS=`0x33`, SS=`0x2B`) in bits 63:48,
/// `SYSCALL` CS/SS base (`0x10` -> CS=`0x10`, SS=`0x18`) in bits 47:32.
const STAR_VALUE: u64 = ((USER_CODE32 as u64) << 48) | ((KERNEL_CODE as u64) << 32);
/// `IA32_SFMASK`: clear `AC` (`0x40000`), `NT` (`0x4000`), `DF` (`0x0400`),
/// `IF` (`0x0200`), `TF` (`0x0100`).
const SFMASK_VALUE: u64 = 0x0004_4700;

/// Operand of `lgdt`/`lidt`.
#[repr(C, packed)]
pub(super) struct TablePointer {
    pub limit: u16,
    pub base: u64,
}

/// The 64-bit task state segment. Only the interrupt stacks are used.
#[repr(C, packed)]
struct Tss {
    reserved0: u32,
    rsp: [u64; 3],
    reserved1: u64,
    ist: [u64; 7],
    reserved2: u64,
    reserved3: u16,
    io_map_base: u16,
}

/// Everything one CPU owns. Page aligned so the PCR is too.
#[repr(C, align(4096))]
struct CpuArea {
    /// KPCR followed by KPRCB; GS points here.
    pcr: [u8; PCR_SIZE],
    /// NK's own per-processor state. No driver can see it.
    private: Private,
    fault_stack: [u8; FAULT_STACK_SIZE],
    nmi_stack: [u8; FAULT_STACK_SIZE],
    mc_stack: [u8; FAULT_STACK_SIZE],
    db_stack: [u8; FAULT_STACK_SIZE],
    gdt: [u64; 12],
    tss: Tss,
}

#[repr(C)]
struct Private {
    /// Top of the current thread's kernel stack, read by `nk_syscall_entry`.
    // ATOMIC(abi): per-CPU syscall kernel stack top read by nk_syscall_entry asm via GS
    kernel_rsp0: AtomicU64,
    /// Scratch slot where `nk_syscall_entry` stashes the user RSP before
    /// switching to `kernel_rsp0`.
    // ATOMIC(abi): per-CPU user RSP scratch slot written by nk_syscall_entry asm via GS
    user_rsp_scratch: AtomicU64,
    /// Lowest address of the kernel stack this processor is running on,
    /// or 0 while it is still on the loader's.
    // ATOMIC(abi): per-CPU kernel stack base read by trap/overflow asm via GS
    stack_base: AtomicU64,
    /// State the generic kernel keeps per processor.
    generic: PerCpu,
}

/// Byte offset from `gs:[0]` (`CpuArea.pcr`) to `Private.kernel_rsp0`.
pub(super) const GS_KERNEL_RSP0: usize =
    offset_of!(CpuArea, private) + offset_of!(Private, kernel_rsp0);
/// Byte offset from `gs:[0]` (`CpuArea.pcr`) to `Private.user_rsp_scratch`.
pub(super) const GS_USER_RSP: usize =
    offset_of!(CpuArea, private) + offset_of!(Private, user_rsp_scratch);

struct Shared(UnsafeCell<CpuArea>);

// SAFETY: each CPU touches only its own area; the boot CPU initialises
// this one before anything else can observe it.
unsafe impl Sync for Shared {}

/// The boot processor's area. It is needed before memory can be
/// allocated; every other processor's is allocated.
const TSS_IO_MAP_BASE: u16 = {
    const { assert!(size_of::<Tss>() <= u16::MAX as usize) };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "size_of::<Tss>() is compile-time asserted to fit in u16"
    )]
    {
        size_of::<Tss>() as u16
    }
};

const GDT_LIMIT: u16 = {
    const { assert!(size_of::<[u64; 12]>() - 1 <= u16::MAX as usize) };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "GDT byte limit (size_of::<[u64; 12]>() - 1) is compile-time asserted to fit in u16"
    )]
    {
        (size_of::<[u64; 12]>() - 1) as u16
    }
};

static BOOT_CPU: Shared = Shared(UnsafeCell::new(CpuArea {
    pcr: [0; PCR_SIZE],
    private: Private {
        kernel_rsp0: AtomicU64::new(0),
        user_rsp_scratch: AtomicU64::new(0),
        stack_base: AtomicU64::new(0),
        generic: PerCpu::new(),
    },
    fault_stack: [0; FAULT_STACK_SIZE],
    nmi_stack: [0; FAULT_STACK_SIZE],
    mc_stack: [0; FAULT_STACK_SIZE],
    db_stack: [0; FAULT_STACK_SIZE],
    gdt: [0; 12],
    tss: Tss {
        reserved0: 0,
        rsp: [0; 3],
        reserved1: 0,
        ist: [0; 7],
        reserved2: 0,
        reserved3: 0,
        io_map_base: TSS_IO_MAP_BASE,
    },
}));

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
    let private_slot = area
        .wrapping_byte_add(offset_of!(CpuArea, private))
        .cast::<Private>();
    // SAFETY: `area` points to fresh, zeroed, page-aligned memory of size
    // `CpuArea` that nothing else references yet.
    unsafe {
        private_slot.write(Private {
            kernel_rsp0: AtomicU64::new(0),
            user_rsp_scratch: AtomicU64::new(0),
            stack_base: AtomicU64::new(0),
            generic: PerCpu::new(),
        });
    }
    let io_map_slot = area
        .wrapping_byte_add(offset_of!(CpuArea, tss) + offset_of!(Tss, io_map_base))
        .cast::<u16>();
    // SAFETY: `io_map_slot` points to the unaligned `tss.io_map_base` field of
    // this newly allocated, exclusively owned `CpuArea`.
    unsafe { io_map_slot.write_unaligned(TSS_IO_MAP_BASE) };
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
    (!area.is_null()).then(|| unsafe { &(*area).private.generic })
}

/// Load this CPU's GDT, TSS and PCR, and record that it is processor
/// `number`. Processor 0 uses the static area; any other must have been
/// `prepare`d.
pub(super) fn init(number: u32) {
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
    let tss = area
        .wrapping_byte_add(offset_of!(CpuArea, tss))
        .cast::<Tss>();
    let fault_top =
        area.wrapping_byte_add(offset_of!(CpuArea, fault_stack)) as u64 + FAULT_STACK_SIZE as u64;
    let nmi_top =
        area.wrapping_byte_add(offset_of!(CpuArea, nmi_stack)) as u64 + FAULT_STACK_SIZE as u64;
    let mc_top =
        area.wrapping_byte_add(offset_of!(CpuArea, mc_stack)) as u64 + FAULT_STACK_SIZE as u64;
    let db_top =
        area.wrapping_byte_add(offset_of!(CpuArea, db_stack)) as u64 + FAULT_STACK_SIZE as u64;
    // SAFETY: only this processor writes its own `CpuArea` during bring-up;
    // the area is never freed so the IST stack pointers stay valid forever.
    unsafe {
        (*tss).ist[usize::from(FAULT_IST) - 1] = fault_top;
    }
    // SAFETY: only this processor writes its own TSS IST entries during bring-up.
    unsafe {
        (*tss).ist[usize::from(NMI_IST) - 1] = nmi_top;
    }
    // SAFETY: only this processor writes its own TSS IST entries during bring-up.
    unsafe {
        (*tss).ist[usize::from(MC_IST) - 1] = mc_top;
    }
    // SAFETY: only this processor writes its own TSS IST entries during bring-up.
    unsafe {
        (*tss).ist[usize::from(DB_IST) - 1] = db_top;
    }

    let tss_base = tss as u64;
    let gdt_ptr = area
        .wrapping_byte_add(offset_of!(CpuArea, gdt))
        .cast::<[u64; 12]>();
    // SAFETY: only this processor accesses its own `gdt` array during bring-up.
    let gdt = unsafe { &mut *gdt_ptr };
    gdt[usize::from(KERNEL_CODE) / 8] = 0x0020_9B00_0000_0000; // 0x10: 64-bit code, ring 0
    gdt[usize::from(KERNEL_DATA) / 8] = 0x0000_9300_0000_0000; // 0x18: data, ring 0
    // 0x20: reserved not-present slot for `IA32_STAR`'s SYSRET base;
    // compatibility mode is disabled (no WoW64).
    gdt[usize::from(USER_CODE32 & !3) / 8] = 0;
    gdt[usize::from(USER_DATA & !3) / 8] = 0x00CF_F300_0000_FFFF; // 0x28: data, ring 3
    gdt[usize::from(USER_CODE64 & !3) / 8] = 0x0020_FB00_0000_0000; // 0x30: 64-bit code, ring 3
    gdt[usize::from(TSS_SELECTOR) / 8] = (size_of::<Tss>() as u64 - 1)
        | (tss_base & 0xFF_FFFF) << 16
        | 0x89 << 40 // present, available 64-bit TSS
        | (tss_base >> 24 & 0xFF) << 56;
    gdt[usize::from(TSS_SELECTOR) / 8 + 1] = tss_base >> 32;
    gdt[usize::from(USER_TEB & !3) / 8] = 0x00CF_F300_0000_FFFF; // 0x50: TEB/data, ring 3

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
    // before publishing GS_BASE.
    let pcr_bytes = unsafe { &mut *pcr_ptr };
    pcr_bytes[PCR.self_ptr..PCR.self_ptr + 8].copy_from_slice(&pcr_addr.to_le_bytes());
    pcr_bytes[PCR.current_prcb..PCR.current_prcb + 8].copy_from_slice(&prcb_addr.to_le_bytes());
    pcr_bytes[PCR.number..PCR.number + 4].copy_from_slice(&number.to_le_bytes());
    if let Some(legacy) = PCR.legacy_number {
        pcr_bytes[legacy] = group_idx;
    }
    pcr_bytes[PCR.group_set_member..PCR.group_set_member + 8]
        .copy_from_slice(&(1u64 << group_idx).to_le_bytes());
    pcr_bytes[PCR.group] = group_u8;
    pcr_bytes[PCR.group_index] = group_idx;

    // Enable base FXSAVE/SSE before `xstate::detect_and_enable` probes CPUID
    // and enables `CR4.OSXSAVE`/`XCR0`, then compute the unified `CpuPolicy`
    // once on the BSP and enforce it identically across the BSP and every AP.
    // SAFETY: enabling CR0.MP/NE and CR4.OSFXSR/OSXMMEXCPT is required before XSTATE init.
    unsafe {
        core::arch::asm!(
            "mov {t}, cr0",
            "and {t}, {cr0_clear}",
            "or {t}, {cr0_set}",
            "mov cr0, {t}",
            "mov {t}, cr4",
            "or {t}, {cr4_base}",
            "mov cr4, {t}",
            t = out(reg) _,
            cr0_clear = const !(CR0_EM | CR0_TS),
            cr0_set = const (CR0_MP | CR0_NE),
            cr4_base = const (CR4_OSFXSR | CR4_OSXMMEXCPT),
            options(nomem, nostack),
        );
    }
    super::xstate::detect_and_enable(number == 0);
    let policy = if number == 0 {
        let p = CpuPolicy::compute_on_bsp();
        CPU_POLICY.init(p);
        p
    } else {
        *CPU_POLICY.get()
    };
    policy.apply_control_registers();

    let pointer = TablePointer {
        limit: GDT_LIMIT,
        base: gdt.as_ptr() as u64,
    };
    // Load the GDT, reload CS with a far return, then the data
    // segments and the task register. Loading GS clears its base, so
    // the PCR base is written last. CR8 = 0 is IRQL PASSIVE_LEVEL.
    // SAFETY: `pointer` references this processor's static/forever-lived GDT and TSS descriptors.
    unsafe {
        core::arch::asm!(
            "lgdt [{ptr}]",
            "push {code}",
            "lea {tmp}, [rip + 2f]",
            "push {tmp}",
            "retfq",
            "2:",
            "mov ds, {data:x}",
            "mov es, {data:x}",
            "mov ss, {data:x}",
            "xor {tmp:e}, {tmp:e}",
            "mov fs, {tmp:x}",
            "mov gs, {tmp:x}",
            "ltr {tss:x}",
            "mov cr8, {tmp}",
            ptr = in(reg) &raw const pointer,
            code = in(reg) u64::from(KERNEL_CODE),
            data = in(reg) u64::from(KERNEL_DATA),
            tss = in(reg) u64::from(TSS_SELECTOR),
            tmp = out(reg) _,
        );
    }
    let pcr_addr = pcr as u64;
    policy.apply_entry_and_msrs(pcr_addr);
}

/// This CPU's PCR, read back through GS the way a driver would find it.
pub(crate) fn pcr() -> *mut u8 {
    let pcr: u64;
    // SAFETY: GS points at the PCR once `init` has run; this loads its
    // self pointer.
    unsafe {
        core::arch::asm!("mov {}, gs:[{}]", out(reg) pcr, const PCR.self_ptr, options(readonly, nostack))
    };
    pcr as *mut u8
}

/// The thread running on this processor, loaded from the PCR in one
/// instruction, as a driver's in-line `KeGetCurrentThread()` does: the
/// thread cannot be moved between finding the PCR and reading it.
pub(crate) fn current_thread() -> *mut u8 {
    let thread: u64;
    // SAFETY: GS points at this processor's PCR once `init` has run.
    unsafe {
        core::arch::asm!("mov {}, gs:[{}]", out(reg) thread, const PCR.current_thread, options(readonly, nostack));
    }
    thread as *mut u8
}

/// This CPU's private state.
fn private() -> &'static Private {
    let slot = pcr()
        .wrapping_add(offset_of!(CpuArea, private))
        .cast::<Private>();
    // SAFETY: the PCR is the first field of this CPU's `CpuArea`, which
    // lives forever; `Private` is only ever accessed through shared
    // references and holds atomics.
    unsafe { &*slot }
}

/// Record the kernel stack this processor now runs on: `bounds.base` for the
/// overflow check, and `bounds.top` in `TSS.RSP0` and `Private.kernel_rsp0` so
/// Ring 3 interrupts, exceptions, and `syscall` land on this thread's stack.
///
/// # Safety
/// `bounds` must describe a mapped, 16-byte-aligned kernel stack exclusively
/// owned by the running thread on this processor.
pub(crate) unsafe fn set_kernel_stack(bounds: crate::memory::stack::StackBounds) {
    let priv_ = private();
    priv_.stack_base.store(bounds.base, Ordering::Relaxed);
    priv_.kernel_rsp0.store(bounds.top, Ordering::Relaxed);
    let area = pcr().cast::<CpuArea>();
    let rsp0_slot = area
        .wrapping_byte_add(offset_of!(CpuArea, tss) + offset_of!(Tss, rsp))
        .cast::<u64>();
    // SAFETY: `pcr()` is the first field of this CPU's `CpuArea`, which lives
    // forever; only this processor writes its own `TSS.RSP0`.
    unsafe {
        rsp0_slot.write_unaligned(bounds.top);
    }
}

/// Set the user-mode GS base (`IA32_KERNEL_GS_BASE`), swapped into `GS_BASE`
/// by `swapgs` on return to Ring 3 (points to the user thread's `TEB`), and
/// mirror it into `KPCR.Used_Self` (`gs:[0x30]`), which `win32k*.sys` reads
/// via inlined `NtCurrentTeb()`.
pub(crate) fn set_user_gs_base(base: u64) {
    // Disable interrupts so the thread cannot migrate between writing
    // `IA32_KERNEL_GS_BASE` and updating this processor's `KPCR.Used_Self`.
    let _irq = crate::arch::InterruptsOff::new();
    super::apic::wrmsr(MSR_KERNEL_GS_BASE, base);
    if let Some(off) = PCR.used_self {
        let slot = pcr().wrapping_add(off).cast::<u64>();
        // SAFETY: with interrupts off, `pcr()` stays on this CPU for the
        // `KPCR.Used_Self` store.
        unsafe { slot.write(base) };
    }
}

/// Lowest address of the current kernel stack, or 0 if not recorded.
pub(super) fn kernel_stack() -> u64 {
    private().stack_base.load(Ordering::Relaxed)
}

/// The generic kernel's state for this processor.
pub(crate) fn percpu() -> &'static PerCpu {
    &private().generic
}

/// The current IRQL. On x86-64 it is register CR8, the task priority,
/// which is where code built with the WDK reads it.
pub(crate) fn irql() -> u8 {
    let level: u64;
    // SAFETY: reading CR8 has no side effects.
    unsafe { core::arch::asm!("mov {}, cr8", out(reg) level, options(nomem, nostack)) };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "x86-64 CR8 holds a 4-bit task priority (0..=15) in bits 3:0"
    )]
    {
        level as u8
    }
}

/// Raise the current processor's hardware IRQL (`CR8`) without checking
/// direction or guard ordering. Not `nomem`: operations at raised IRQL must
/// not be reordered across the IRQL change by the compiler.
///
/// # Safety
/// Direct calls bypass `ke::irql`'s direction and LIFO guard checks; callers
/// must use `ke::irql::{raise_to, at, raise, lower}` unless implementing the
/// `ke` IRQL/dispatcher/wait core or fatal bugcheck stop.
#[inline]
pub(crate) unsafe fn raise_irql(level: u8) {
    // SAFETY: per caller contract; x86-64 CR8 writes use the same instruction.
    unsafe { set_irql(level) };
}

/// Set the current processor's hardware IRQL (`CR8`) without checking
/// direction or guard ordering.
///
/// # Safety
/// Direct calls bypass `ke::irql`'s direction and LIFO guard checks; callers
/// must use `ke::irql::{raise_to, at, raise, lower}` unless implementing the
/// `ke` IRQL/dispatcher/wait core or fatal bugcheck stop.
#[inline]
pub(crate) unsafe fn set_irql(level: u8) {
    // SAFETY: CR8 only holds the task priority; any value up to 15 is
    // valid.
    unsafe { core::arch::asm!("mov cr8, {}", in(reg) u64::from(level), options(nostack)) };
}
