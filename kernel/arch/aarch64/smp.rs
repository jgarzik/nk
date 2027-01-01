//! Starting the other processors on arm64.
//!
//! Firmware starts a processor on request (PSCI `CPU_ON`), at a physical
//! address with the MMU off. The stub below runs there. It installs the
//! boot processor's translation settings, with a one-page table that
//! maps the stub to itself for the moment the MMU comes on, and jumps to
//! the kernel proper on the stack it was given. There the processor
//! exchanges that table for NK's low half.

use super::{cpu, gic, trap};
use crate::hal::platform;
use crate::kcore::smp;
use crate::lib::acpi::Psci;
use crate::lib::bootinfo::BootInfo;
use crate::lib::kcore::BootOnce;
use crate::lib::memory::pt::{self, Prot};
use crate::memory::{self, map::Tables};
use core::arch::{asm, global_asm};

/// PSCI `CPU_ON`, 64-bit calling convention.
const CPU_ON: u64 = 0xC400_0003;

/// What the stub loads, in this order. The block sits in a frame of its
/// own, which the starting processor reads with its MMU off.
#[repr(C)]
struct Parameters {
    ttbr0: u64,
    ttbr1: u64,
    tcr: u64,
    mair: u64,
    sctlr: u64,
    cpacr: u64,
    stack: u64,
    entry: u64,
    number: u64,
}

global_asm!(
    r#"
    .text
    .balign 256
    .globl nk_ap_stub
nk_ap_stub:
    // x0: physical address of the parameters. MMU off, interrupts off.
    msr daifset, #0xf
    ldp x1, x2, [x0]
    ldp x3, x4, [x0, #16]
    ldp x5, x6, [x0, #32]
    ldp x7, x8, [x0, #48]
    ldr x9, [x0, #64]
    msr mair_el1, x4
    msr tcr_el1, x3
    msr ttbr0_el1, x1
    msr ttbr1_el1, x2
    msr cpacr_el1, x6
    isb
    tlbi vmalle1
    dsb nsh
    isb
    msr sctlr_el1, x5
    isb
    mov sp, x7
    mov x0, x9
    mov x29, xzr
    mov x30, xzr
    br x8
2:
    // The stub's length, as data: a label after it would look like code
    // with no unwind entry.
    .section .rdata,"dr"
    .balign 8
    .globl nk_ap_stub_len
nk_ap_stub_len:
    .quad 2b - nk_ap_stub
    .text
"#
);

unsafe extern "C" {
    static nk_ap_stub: u8;
    static nk_ap_stub_len: u64;
}

/// Physical addresses of the AP bootstrap stub and parameter frame.
#[derive(Clone, Copy)]
struct Bootstrap {
    stub: memory::Pa,
    parameters: memory::Pa,
}

static BOOTSTRAP: BootOnce<Bootstrap> = BootOnce::new();

/// The physical address behind kernel address `va`, as the processor
/// translates it.
fn physical(va: u64) -> Option<memory::Pa> {
    let par: u64;
    // SAFETY: an address-translation query; it writes only `PAR_EL1`.
    unsafe {
        asm!("at s1e1r, {va}", "isb", "mrs {par}, par_el1", va = in(reg) va, par = out(reg) par, options(nostack));
    }
    // Bit 0 reports a failed translation.
    (par & 1 == 0).then(|| memory::Pa::new((par & 0x0000_FFFF_FFFF_F000) | (va & 0xFFF)))
}

/// Build what every start needs. Done once.
pub(crate) fn prepare(_: &BootInfo) -> Result<(), &'static str> {
    // SAFETY: the stub above and the word that states its length.
    let (start, len) = unsafe { (&raw const nk_ap_stub as u64, nk_ap_stub_len) };
    // Aligned to 256 bytes and no longer: it lies within one page.
    assert!(len <= 256);
    let stub = physical(start).ok_or("the start-up stub has no physical address")?;
    // Tables that map the stub's page to itself, executable.
    let root = memory::OwnedFrame::alloc().ok_or("no memory for the start-up tables")?;
    let stub_page = stub.page_floor();
    pt::map(
        &mut Tables,
        &super::pt_arch(),
        root.pa(),
        stub_page.raw(),
        stub_page,
        0,
        Prot::RX,
    )
    .map_err(|_| "cannot build the start-up tables")?;
    let parameters = memory::OwnedFrame::alloc().ok_or("no memory for the start-up parameters")?;

    // The boot processor's low half is in NK's table format already,
    // which is the stub table's too: its control register serves as is.
    let (tcr, mair, sctlr, cpacr): (u64, u64, u64, u64);
    // SAFETY: reading this processor's translation and control registers.
    unsafe {
        asm!(
            "mrs {0}, tcr_el1", "mrs {1}, mair_el1",
            "mrs {2}, sctlr_el1", "mrs {3}, cpacr_el1",
            out(reg) tcr, out(reg) mair, out(reg) sctlr, out(reg) cpacr,
            options(nomem, nostack),
        );
    }
    let root_pa = root.into_pa();
    let params_pa = parameters.into_pa();
    // SAFETY: a fresh frame in the direct map, written before any
    // processor is started on it.
    unsafe {
        memory::phys_to_virt(params_pa)
            .cast::<Parameters>()
            .write(Parameters {
                ttbr0: root_pa.raw(),
                ttbr1: super::pt_root().raw(),
                tcr,
                mair,
                sctlr,
                cpacr,
                stack: 0,
                entry: (entry as extern "C" fn(u64) -> !) as *const () as usize as u64,
                number: 0,
            });
    }
    BOOTSTRAP.init(Bootstrap {
        stub,
        parameters: params_pa,
    });
    Ok(())
}

/// Ask firmware to start the processor with affinity `target` at
/// physical address `entry`, passing it `context`.
fn cpu_on(conduit: Psci, target: u64, entry: u64, context: u64) -> i64 {
    let status: i64;
    match conduit {
        Psci::Hvc => {
            // SAFETY: a PSCI HVC call follows the SMC calling convention: arguments
            // in x0-x3, result in x0, x4-x17 may be clobbered.
            unsafe {
                asm!(
                    "hvc #0",
                    inout("x0") CPU_ON => status, inout("x1") target => _,
                    inout("x2") entry => _, inout("x3") context => _,
                    clobber_abi("C"), options(nostack),
                );
            }
        }
        Psci::Smc => {
            // SAFETY: a PSCI SMC call follows the SMC calling convention: arguments
            // in x0-x3, result in x0, x4-x17 may be clobbered.
            unsafe {
                asm!(
                    "smc #0",
                    inout("x0") CPU_ON => status, inout("x1") target => _,
                    inout("x2") entry => _, inout("x3") context => _,
                    clobber_abi("C"), options(nostack),
                );
            }
        }
    }
    status
}

/// Wake processor `number` to run on the stack ending at `stack_top`.
/// Returns once firmware has accepted the request; the processor reports
/// in by itself.
/// # Safety
/// `prepare` must have been called, `cpu_prepare(number)` must have succeeded,
/// and `stack_top` must be the top of an exclusively owned mapped stack.
pub(crate) unsafe fn start(number: usize, stack_top: u64) -> Result<(), &'static str> {
    let conduit = platform::get()
        .firmware
        .psci
        .ok_or("firmware offers no PSCI to start processors with")?;
    let boot = *BOOTSTRAP.get();
    let block = memory::phys_to_virt(boot.parameters).cast::<Parameters>();
    let stack_slot = block
        .wrapping_byte_add(core::mem::offset_of!(Parameters, stack))
        .cast::<u64>();
    // SAFETY: starts are serialized one at a time, so no secondary processor
    // is reading `Parameters` while `stack` is updated; Release atomic store
    // prevents tearing before the cache clean and `dsb sy`.
    unsafe { core::sync::atomic::AtomicU64::from_ptr(stack_slot) }
        .store(stack_top, core::sync::atomic::Ordering::Release);
    let number_slot = block
        .wrapping_byte_add(core::mem::offset_of!(Parameters, number))
        .cast::<u64>();
    // SAFETY: starts are serialized one at a time, so no secondary processor
    // is reading `Parameters` while `number` is updated; Release atomic store
    // prevents tearing before the cache clean and `dsb sy`.
    unsafe { core::sync::atomic::AtomicU64::from_ptr(number_slot) }
        .store(number as u64, core::sync::atomic::Ordering::Release);
    // The starting processor reads `Parameters` with caches off, so clean its
    // cache lines to PoC before `PSCI CPU_ON`.
    for line in (0..size_of::<Parameters>()).step_by(16) {
        let addr = block.cast::<u8>().wrapping_add(line);
        // SAFETY: `addr` lies within the mapped `Parameters` page; cache clean has no memory-safety effect.
        unsafe { asm!("dc cvac, {}", in(reg) addr, options(nostack)) };
    }
    // SAFETY: data synchronization barrier ensures cache cleans complete before `cpu_on`.
    unsafe { asm!("dsb sy", options(nostack)) };
    let target = platform::get().cpus()[number].hw_id;
    match cpu_on(conduit, target, boot.stub.raw(), boot.parameters.raw()) {
        0 => Ok(()),
        -2 => Err("firmware: CPU_ON invalid parameters"),
        -4 => Err("firmware: the processor is already on"),
        -9 => Err("firmware: CPU_ON invalid address"),
        _ => Err("firmware could not start a processor"),
    }
}

/// Where a started processor enters the kernel, in the upper half on its
/// own stack with interrupts off.
extern "C" fn entry(number: u64) -> ! {
    // This code runs from the upper half, so the stub's table can be
    // exchanged for NK's low half: every processor has the same view.
    super::adopt_low_half();
    trap::init();
    cpu::init(u32::try_from(number).expect("processor number exceeds u32"));
    let cpu_idx = crate::rt::usize_from_u64(number);
    if let Err(why) = gic::init_cpu(cpu_idx) {
        panic!("processor {number}: {why}");
    }
    smp::ap_main(cpu_idx)
}
