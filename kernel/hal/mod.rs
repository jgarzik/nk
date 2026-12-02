//! Platform services below the kernel proper: firmware runtime calls and
//! the description of the machine.

pub mod acpi;
pub mod bus;
pub mod description;
pub mod dispatch;
pub mod dma;
pub mod fatal;
pub mod interrupt;
pub mod pci;
pub mod platform;
pub mod pm;
pub mod query;
pub mod sysinfo;
pub mod target;
pub mod variables;
pub mod x86bios;

use crate::arch;
use core::ffi::c_void;
use core::sync::atomic::{AtomicU64, Ordering};
use nk_bootinfo::BootInfo;

/// Physical address of the UEFI runtime services table, or 0.
static EFI_RUNTIME: AtomicU64 = AtomicU64::new(0);

/// Offset of `ResetSystem` in `EFI_RUNTIME_SERVICES`: a 24-byte header,
/// then ten function pointers before it.
const RESET_SYSTEM: u64 = 24 + 10 * 8;
const RESET_COLD: u32 = 0;
const RESET_SHUTDOWN: u32 = 2;

type ResetSystem = unsafe extern "efiapi" fn(u32, usize, usize, *const c_void) -> !;

pub fn init(info: &BootInfo) {
    EFI_RUNTIME.store(info.efi_runtime, Ordering::Relaxed);
    acpi::init();
    interrupt::init();
    pci::provide();
    sysinfo::init();
}

/// Run `call`, which calls into firmware's runtime code. Every such call
/// is made through here, from any processor and any context, the path
/// that stops the system included.
///
/// Runtime code runs at its physical addresses, on the caller's stack.
/// The architecture saves/restores FPU/SIMD state and switches the address
/// space around the call. When called from a non-System thread below
/// `DISPATCH_LEVEL`, attaches to the System process via `KeStackAttachProcess`
/// so preemption during the firmware call cannot restore the caller's user
/// `CR3`/`TTBR0_EL1` and unmap firmware's identity-mapped low half (ARCH-2).
fn firmware_call<R>(call: impl FnOnce() -> R) -> R {
    let cur_thread = crate::ke::pcr::current_thread();
    let system = crate::ps::process::system();
    let need_attach = crate::ke::irql::current() < crate::ke::irql::DISPATCH_LEVEL
        && !cur_thread.is_null()
        && !system.is_null()
        && !core::ptr::eq(
            crate::ps::process::IoGetCurrentProcess().cast::<u8>(),
            system,
        );
    if need_attach {
        let mut apc_state = core::mem::MaybeUninit::<nk_ntabi::ke::KAPC_STATE>::uninit();
        // SAFETY: `system` is the permanent System `EPROCESS` and IRQL < DISPATCH_LEVEL.
        unsafe {
            crate::ps::process::KeStackAttachProcess(system.cast(), apc_state.as_mut_ptr());
        }
        let result = arch::firmware_call(call);
        // SAFETY: `apc_state` was populated by `KeStackAttachProcess` above.
        unsafe {
            crate::ps::process::KeUnstackDetachProcess(apc_state.as_mut_ptr());
        }
        result
    } else {
        arch::firmware_call(call)
    }
}

/// Power the machine off through UEFI runtime services, falling back to ACPI
/// PM1a/PM1b `_S5` sleep (`SLP_TYPx | SLP_EN`) if firmware offers none or
/// `ResetSystem` returns, and finally halting (BOOT-7).
pub fn power_off_or_halt() -> ! {
    let table = EFI_RUNTIME.load(Ordering::Relaxed);
    if table != 0 {
        let _fw_guard = (crate::ke::irql::current() < crate::ke::irql::DISPATCH_LEVEL
            && !crate::ke::pcr::current_thread().is_null())
        .then(variables::lock_firmware);
        firmware_call(|| {
            // SAFETY: `table` is firmware's runtime services table,
            // identity mapped and valid for the life of the system; the
            // slot holds ResetSystem, which takes no pointers for shutdown.
            unsafe {
                let reset = ((table + RESET_SYSTEM) as *const ResetSystem).read();
                reset(RESET_SHUTDOWN, 0, 0, core::ptr::null())
            }
        });
    }
    acpi_pm1_power_off();
    crate::kd::halt()
}

/// Attempt ACPI S5 soft-off by setting `SLP_TYPx | SLP_EN` via read-modify-write
/// on the FADT `PM1a_CNT` (and `PM1b_CNT`) control register(s), preserving
/// `SCI_EN` and other non-sleep control bits.
fn acpi_pm1_power_off() {
    const SLP_TYP_MASK: u16 = 0x7 << 10;
    const SLP_EN: u16 = 1 << 13;
    let Some(fadt) = platform::acpi_table(b"FACP", None, None) else {
        return;
    };
    let Some(dsdt) = platform::acpi_table(b"DSDT", None, None) else {
        return;
    };
    let Some((typa, typb)) = nk_acpi::s5_sleep_type(dsdt) else {
        return;
    };
    let regs = nk_acpi::pm_registers(fadt);
    // regs[3] = PM1a_CNT, regs[4] = PM1b_CNT.
    for (reg, typ) in [(regs[3], typa), (regs[4], typb)] {
        if let Some(r) = reg {
            let sleep_bits = ((u16::from(typ) & 0x7) << 10) | SLP_EN;
            match r.space {
                nk_acpi::RegisterSpace::Port(port) => {
                    // SAFETY: firmware-described ACPI PM1 control port.
                    unsafe {
                        let cur = arch::io_in16(port);
                        arch::io_out16(port, (cur & !SLP_TYP_MASK) | sleep_bits);
                    }
                }
                nk_acpi::RegisterSpace::Memory(pa) => {
                    // SAFETY: firmware-described ACPI PM1 control MMIO in direct map.
                    unsafe {
                        let ptr = crate::mm::phys_to_virt(pa).cast::<u16>();
                        let cur = ptr.read_volatile();
                        ptr.write_volatile((cur & !SLP_TYP_MASK) | sleep_bits);
                    }
                }
            }
        }
    }
}

/// Reboot the machine through UEFI runtime services (`EfiResetCold`); halt if
/// firmware offers none.
pub fn reboot_or_halt() -> ! {
    reset_or_halt(RESET_COLD)
}

fn reset_or_halt(kind: u32) -> ! {
    let table = EFI_RUNTIME.load(Ordering::Relaxed);
    if table != 0 {
        let _fw_guard = (crate::ke::irql::current() < crate::ke::irql::DISPATCH_LEVEL
            && !crate::ke::pcr::current_thread().is_null())
        .then(variables::lock_firmware);
        firmware_call(|| {
            // SAFETY: `table` is firmware's runtime services table,
            // identity mapped and valid for the life of the system; the
            // slot holds ResetSystem, which takes no pointers for cold reset
            // or shutdown.
            unsafe {
                let reset = ((table + RESET_SYSTEM) as *const ResetSystem).read();
                reset(kind, 0, 0, core::ptr::null())
            }
        })
    }
    crate::kd::halt()
}
