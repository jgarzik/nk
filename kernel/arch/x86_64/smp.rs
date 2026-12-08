//! Starting the other processors on x86-64.
//!
//! A processor that is not running is woken with an INIT and then a
//! start-up interrupt naming a page below 1 MiB, where it begins in real
//! mode. The trampoline below is copied to that page. It climbs to
//! protected mode, then to long mode on the kernel's own page tables, and
//! enters the kernel on the stack it was given.
//!
//! The trampoline is data in the image, run from its copy in low memory,
//! partly in 16- and 32-bit mode: it has no unwind information and no
//! stack walk passes through it.

use super::{apic, cpu, trap};
use crate::hal::platform;
use crate::kcore::{Rank, SpinLock, smp, time};
use crate::memory;
use core::arch::global_asm;
use core::sync::atomic::{AtomicU64, Ordering};
use nk_bootinfo::{BootInfo, EFI_BOOT_CODE, EFI_BOOT_DATA, EFI_CONVENTIONAL};
use nk_memory::pt::Prot;

/// Preferred physical address for the start-up trampoline; if unavailable in
/// the UEFI memory map, `find_trampoline_page` selects any free page below 1 MiB.
const PREFERRED_TRAMPOLINE: u64 = 0x8000;
/// Chosen physical address of the start-up trampoline page (set in `prepare`,
/// cleared and unmapped in `finish`).
static TRAMPOLINE_PA: SpinLock<Option<u64>> = SpinLock::new(Rank::TableLeaf, None);
/// BSP TSC snapshot recorded right before each AP start for cross-CPU TSC skew
/// diagnostics.
// ATOMIC(stat): diagnostic BSP TSC snapshot for AP skew reporting
static BSP_START_TSC: AtomicU64 = AtomicU64::new(0);

global_asm!(
    r#"
    .section .rdata
    .balign 16
    .globl nk_ap_trampoline
nk_ap_trampoline:
    .code16
    cli
    cld
    movw %cs, %ax
    movw %ax, %ds
    lgdtl (9f - nk_ap_trampoline)
    movl %cr0, %eax
    orl $1, %eax
    movl %eax, %cr0
    // 32-bit far jump to `nk_ap_pm32_target` (patched in `prepare` with trampoline base).
    .byte 0x66, 0xEA
    .globl nk_ap_pm32_addr
nk_ap_pm32_addr:
    .long 0
    .word 0x08
    .code32
    .globl nk_ap_pm32_target
nk_ap_pm32_target:
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    // Load trampoline base physical address into %ebx (patched in `prepare`).
    .byte 0xBB
    .globl nk_ap_base32
nk_ap_base32:
    .long 0
    // PAE + PGE, then the kernel's page tables, then long mode with NX, then
    // paging with write protection.
    movl %cr4, %eax
    orl $0xA0, %eax
    movl %eax, %cr4
    movl (nk_ap_cr3 - nk_ap_trampoline)(%ebx), %eax
    movl %eax, %cr3
    movl $0xC0000080, %ecx
    rdmsr
    orl $0x900, %eax
    wrmsr
    movl %cr0, %eax
    orl $0x80010000, %eax
    movl %eax, %cr0
    // Far jump to 64-bit mode at `nk_ap_lm64_target` (patched in `prepare`).
    .byte 0xEA
    .globl nk_ap_lm64_addr
nk_ap_lm64_addr:
    .long 0
    .word 0x18
    .code64
    .globl nk_ap_lm64_target
nk_ap_lm64_target:
    movq nk_ap_stack(%rip), %rsp
    movq nk_ap_argument(%rip), %rcx
    movq nk_ap_entry(%rip), %rax
    xorl %ebp, %ebp
    // Enter the kernel as if called from address zero: the entry never
    // returns, and a walk of this stack ends there.
    subq $32, %rsp
    pushq $0
    jmpq *%rax
    .balign 8
// Flat 32-bit code and data, and 64-bit code: just enough to get out.
    .globl nk_ap_gdt
nk_ap_gdt:
    .quad 0
    .quad 0x00CF9A000000FFFF
    .quad 0x00CF92000000FFFF
    .quad 0x00209A0000000000
9:
    .word 31
    .globl nk_ap_gdt_base
nk_ap_gdt_base:
    .long 0
    .balign 8
    .globl nk_ap_cr3
nk_ap_cr3:
    .quad 0
    .globl nk_ap_stack
nk_ap_stack:
    .quad 0
    .globl nk_ap_entry
nk_ap_entry:
    .quad 0
    .globl nk_ap_argument
nk_ap_argument:
    .quad 0
    .globl nk_ap_trampoline_end
nk_ap_trampoline_end:
    .text
"#,
    options(att_syntax)
);

unsafe extern "C" {
    static nk_ap_trampoline: u8;
    static nk_ap_trampoline_end: u8;
    static nk_ap_pm32_addr: u8;
    static nk_ap_pm32_target: u8;
    static nk_ap_base32: u8;
    static nk_ap_lm64_addr: u8;
    static nk_ap_lm64_target: u8;
    static nk_ap_gdt: u8;
    static nk_ap_gdt_base: u8;
    static nk_ap_cr3: u8;
    static nk_ap_stack: u8;
    static nk_ap_entry: u8;
    static nk_ap_argument: u8;
}

/// Select a free 4 KiB page below 1 MiB (`0x1000..0x10_0000`) from the UEFI
/// memory map, preferring `PREFERRED_TRAMPOLINE`.
fn find_trampoline_page(info: &BootInfo) -> Option<u64> {
    // SAFETY: the loader left the memory map in reserved memory that the
    // direct map covers.
    let map = unsafe {
        crate::foreign::ForeignSlice::from_raw(
            memory::phys_to_virt(memory::Pa::new(info.mmap_phys)),
            crate::rt::usize_from_u64(info.mmap_len),
        )
    }?;
    let desc_size = crate::rt::usize_from_u64(info.mmap_desc_size);
    let is_usable = |kind: u32| matches!(kind, EFI_CONVENTIONAL | EFI_BOOT_CODE | EFI_BOOT_DATA);
    if nk_bootinfo::regions_source(map, desc_size)
        .any(|r| is_usable(r.kind) && r.contains(PREFERRED_TRAMPOLINE, 4096))
    {
        return Some(PREFERRED_TRAMPOLINE);
    }
    for r in nk_bootinfo::regions_source(map, desc_size) {
        if !is_usable(r.kind) {
            continue;
        }
        let start = r.phys.max(0x1000).next_multiple_of(4096);
        let end = r.end().min(0x10_0000);
        if start + 4096 <= end {
            return Some(start);
        }
    }
    None
}

/// Write a 32-bit value at `field` in the copied trampoline page.
///
/// # Safety
/// `trampoline` is the mapped trampoline physical address and `field` lies in
/// the trampoline blob.
unsafe fn patch_u32(trampoline: u64, field: *const u8, value: u32) {
    let offset = field.addr() - (&raw const nk_ap_trampoline).addr();
    let dst = memory::phys_to_virt(memory::Pa::new(trampoline + offset as u64)).cast::<u32>();
    // SAFETY: caller guarantees `trampoline` is the mapped trampoline page and
    // `field` lies within the trampoline blob.
    unsafe { dst.write_unaligned(value) };
}

/// Put the trampoline in place. Done once, before the first start.
pub(crate) fn prepare(info: &BootInfo) -> Result<(), &'static str> {
    let Some(trampoline) = find_trampoline_page(info) else {
        return Err("no free page below 1 MiB for the start-up trampoline");
    };
    // The processor loads the page-table root while still in 32-bit mode.
    if super::pt_root().raw() > u64::from(u32::MAX) {
        return Err("the kernel's page tables lie above 4 GiB; cannot start processors");
    }
    // The trampoline turns paging on while running at its physical
    // address, so that address must be mapped to itself.
    memory::map::map(trampoline, memory::Pa::new(trampoline), 1, Prot::RWX)
        .map_err(|_| "cannot map the start-up trampoline")?;
    *TRAMPOLINE_PA.lock() = Some(trampoline);
    let start = &raw const nk_ap_trampoline;
    let len = (&raw const nk_ap_trampoline_end).addr() - start.addr();
    assert!(len <= 4096);
    let dst = memory::phys_to_virt(memory::Pa::new(trampoline));
    // SAFETY: the page is free low memory in the direct map, and the
    // blob between the two symbols is smaller than a page.
    unsafe {
        core::ptr::copy_nonoverlapping(start, dst, len);
    }
    let Ok(base32) = u32::try_from(trampoline) else {
        return Err("start-up trampoline address exceeds 32 bits");
    };
    let off = |sym: *const u8| {
        u32::try_from(sym.addr() - start.addr()).expect("trampoline symbol offset fits in u32")
    };
    // SAFETY: `trampoline` is mapped and `nk_ap_base32` lies within the trampoline blob.
    unsafe { patch_u32(trampoline, &raw const nk_ap_base32, base32) };
    // SAFETY: `trampoline` is mapped and `nk_ap_pm32_addr` lies within the trampoline blob.
    unsafe {
        patch_u32(
            trampoline,
            &raw const nk_ap_pm32_addr,
            base32 + off(&raw const nk_ap_pm32_target),
        );
    }
    // SAFETY: `trampoline` is mapped and `nk_ap_lm64_addr` lies within the trampoline blob.
    unsafe {
        patch_u32(
            trampoline,
            &raw const nk_ap_lm64_addr,
            base32 + off(&raw const nk_ap_lm64_target),
        );
    }
    // SAFETY: `trampoline` is mapped and `nk_ap_gdt_base` lies within the trampoline blob.
    unsafe {
        patch_u32(
            trampoline,
            &raw const nk_ap_gdt_base,
            base32 + off(&raw const nk_ap_gdt),
        );
    }
    Ok(())
}

/// Every processor is running: the trampoline's low mapping goes.
pub(crate) fn finish() {
    let trampoline = TRAMPOLINE_PA.lock().take();
    if let Some(trampoline) = trampoline {
        // SAFETY: every processor has left the trampoline for good.
        unsafe { memory::map::unmap(trampoline, 1) };
    }
}

/// Store `value` in the copy of the trampoline's data word `field`.
///
/// # Safety
/// `field` is one of the trampoline's data symbols and `prepare` succeeded.
unsafe fn patch(trampoline: u64, field: *const u8, value: u64) {
    let offset = field.addr() - (&raw const nk_ap_trampoline).addr();
    let dst = memory::phys_to_virt(memory::Pa::new(trampoline + offset as u64)).cast::<u64>();
    // SAFETY: the symbol lies inside the blob copied to the trampoline
    // page, at the same offset there.
    unsafe { dst.write_unaligned(value) };
}

/// Wake processor `number` (local APIC id `apic_id`) to run on the stack
/// ending at `stack_top`. Returns at once; the processor reports in by
/// itself.
pub(super) fn start(number: usize, apic_id: u64, stack_top: u64) {
    let trampoline = TRAMPOLINE_PA
        .lock()
        .expect("AP startup trampoline not prepared");
    let cr3 = super::kernel_address_space_pa().raw();
    // SAFETY: `nk_ap_cr3` is one of the trampoline's data words and `prepare` succeeded.
    unsafe { patch(trampoline, &raw const nk_ap_cr3, cr3) };
    // SAFETY: `nk_ap_stack` is one of the trampoline's data words and `prepare` succeeded.
    unsafe { patch(trampoline, &raw const nk_ap_stack, stack_top) };
    let entry_addr = (entry as extern "C" fn(u64) -> !) as *const () as usize as u64;
    // SAFETY: `nk_ap_entry` is one of the trampoline's data words and `prepare` succeeded.
    unsafe { patch(trampoline, &raw const nk_ap_entry, entry_addr) };
    // SAFETY: `nk_ap_argument` is one of the trampoline's data words and `prepare` succeeded.
    unsafe { patch(trampoline, &raw const nk_ap_argument, number as u64) };
    BSP_START_TSC.store(super::counter(), Ordering::Release);
    let apic_id = u32::try_from(apic_id).expect("x86-64 APIC ID exceeds u32");
    let sipi_vector = u32::try_from(trampoline >> 12).expect("AP startup vector exceeds u32");
    // The sequence Intel specifies: INIT, a pause, then SIPI (skipping the
    // second SIPI if the AP already checked in).
    apic::send_init(apic_id);
    time::stall(10_000);
    for attempt in 0..2 {
        if attempt > 0 && (smp::online() & (1u64 << number)) != 0 {
            break;
        }
        apic::send_startup(apic_id, sipi_vector);
        time::stall(200);
    }
}

/// Where a started processor enters the kernel, in long mode on its own
/// stack with interrupts off.
extern "C" fn entry(number: u64) -> ! {
    cpu::init(u32::try_from(number).expect("processor number exceeds u32"));
    trap::load();
    apic::init_cpu();
    // Cross-CPU TSC skew check: compare AP's TSC against BSP's
    // snapshot taken right before INIT/SIPI; warn if skewed by > 50 ms.
    let ap_tsc = super::counter();
    let bsp_tsc = BSP_START_TSC.load(Ordering::Acquire);
    let freq = time::frequency();
    if freq > 0 && bsp_tsc > 0 {
        let diff = ap_tsc.abs_diff(bsp_tsc);
        if diff > freq / 20 {
            kprintln!(
                "clock: warning: CPU {number} TSC skew vs BSP ({} ms)",
                diff.saturating_mul(1000) / freq
            );
        }
    }
    smp::ap_main(crate::rt::usize_from_u64(number))
}

/// Local APIC id of each processor NK may start.
pub(super) fn hardware_id(number: usize) -> u64 {
    platform::get().cpus()[number].hw_id
}
