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
use nk_bootinfo::BootInfo;
use nk_ke::BootOnce;

/// Physical address of the UEFI runtime services table, or 0.
static EFI_RUNTIME: BootOnce<u64> = BootOnce::new();

const RESET_COLD: u32 = 0;
const RESET_SHUTDOWN: u32 = 2;

/// First UEFI revision that defines `QueryVariableInfo`: 2.0.
pub(crate) const EFI_RUNTIME_REV_2_0: u32 = 0x0002_0000;

pub(crate) type EfiGuid = [u8; 16];
pub(crate) type ResetSystem = unsafe extern "efiapi" fn(u32, usize, usize, *const c_void);
pub(crate) type GetVariable =
    unsafe extern "efiapi" fn(*const u16, *const EfiGuid, *mut u32, *mut usize, *mut c_void) -> u64;
pub(crate) type GetNextVariableName =
    unsafe extern "efiapi" fn(*mut usize, *mut u16, *mut EfiGuid) -> u64;
pub(crate) type SetVariable =
    unsafe extern "efiapi" fn(*const u16, *const EfiGuid, u32, usize, *const c_void) -> u64;
pub(crate) type QueryVariableInfo =
    unsafe extern "efiapi" fn(u32, *mut u64, *mut u64, *mut u64) -> u64;

/// Layout of UEFI `EFI_TABLE_HEADER`.
#[repr(C)]
pub(crate) struct EfiTableHeader {
    pub signature: u64,
    pub revision: u32,
    pub header_size: u32,
    pub crc32: u32,
    pub reserved: u32,
}

/// Layout of UEFI `EFI_RUNTIME_SERVICES` (UEFI Specification Table 4.5).
#[repr(C)]
pub(crate) struct RuntimeServices {
    pub hdr: EfiTableHeader,
    pub get_time: usize,
    pub set_time: usize,
    pub get_wakeup_time: usize,
    pub set_wakeup_time: usize,
    pub set_virtual_address_map: usize,
    pub convert_pointer: usize,
    pub get_variable: Option<GetVariable>,
    pub get_next_variable_name: Option<GetNextVariableName>,
    pub set_variable: Option<SetVariable>,
    pub get_next_high_monotonic_count: usize,
    pub reset_system: Option<ResetSystem>,
    pub update_capsule: usize,
    pub query_capsule_capabilities: usize,
    pub query_variable_info: Option<QueryVariableInfo>,
}

const _: () = {
    assert!(core::mem::offset_of!(RuntimeServices, hdr.revision) == 0x08);
    assert!(core::mem::offset_of!(RuntimeServices, hdr.header_size) == 0x0C);
    assert!(core::mem::offset_of!(RuntimeServices, get_variable) == 0x48);
    assert!(core::mem::offset_of!(RuntimeServices, get_next_variable_name) == 0x50);
    assert!(core::mem::offset_of!(RuntimeServices, set_variable) == 0x58);
    assert!(core::mem::offset_of!(RuntimeServices, reset_system) == 0x68);
    assert!(core::mem::offset_of!(RuntimeServices, query_variable_info) == 0x80);
};

/// Typed function pointers read once from the UEFI runtime services table.
#[derive(Clone, Copy, Default)]
pub(crate) struct RuntimeTable {
    pub get_variable: Option<GetVariable>,
    pub get_next_variable_name: Option<GetNextVariableName>,
    pub set_variable: Option<SetVariable>,
    pub reset_system: Option<ResetSystem>,
    pub query_variable_info: Option<QueryVariableInfo>,
}

/// Read the available typed function-pointer slots from the UEFI runtime
/// services table, checking `header_size` and `revision` for each slot.
pub(crate) fn runtime_services() -> RuntimeTable {
    let table = EFI_RUNTIME.try_get().copied().unwrap_or(0);
    if table == 0 {
        return RuntimeTable::default();
    }
    let Some(rt_ptr) = crate::mm::try_phys_to_virt(table) else {
        return RuntimeTable::default();
    };
    // SAFETY: firmware's runtime services table, reachable via the HHDM direct
    // map regardless of the calling thread's active user CR3; header_size and
    // revision are checked before reading each slot.
    unsafe {
        let rt = rt_ptr.cast::<RuntimeServices>();
        let header_size = (&raw const (*rt).hdr.header_size).read() as usize;
        let revision = (&raw const (*rt).hdr.revision).read();
        let has = |offset: usize| offset + size_of::<usize>() <= header_size;
        RuntimeTable {
            get_variable: has(core::mem::offset_of!(RuntimeServices, get_variable))
                .then(|| (&raw const (*rt).get_variable).read())
                .flatten(),
            get_next_variable_name: has(core::mem::offset_of!(
                RuntimeServices,
                get_next_variable_name
            ))
            .then(|| (&raw const (*rt).get_next_variable_name).read())
            .flatten(),
            set_variable: has(core::mem::offset_of!(RuntimeServices, set_variable))
                .then(|| (&raw const (*rt).set_variable).read())
                .flatten(),
            reset_system: has(core::mem::offset_of!(RuntimeServices, reset_system))
                .then(|| (&raw const (*rt).reset_system).read())
                .flatten(),
            query_variable_info: (revision >= EFI_RUNTIME_REV_2_0
                && has(core::mem::offset_of!(RuntimeServices, query_variable_info)))
            .then(|| (&raw const (*rt).query_variable_info).read())
            .flatten(),
        }
    }
}

pub fn init(info: &BootInfo) {
    EFI_RUNTIME.init(info.efi_runtime);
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
/// `CR3`/`TTBR0_EL1` and unmap firmware's identity-mapped low half.
fn firmware_call<R>(call: impl FnOnce() -> R) -> R {
    let cur_thread = crate::ke::pcr::current_thread();
    let system = crate::ps::process::system();
    let need_attach = crate::ke::irql::current() < crate::ke::irql::DISPATCH_LEVEL
        && !cur_thread.is_null()
        && !system.is_null()
        && !core::ptr::eq(crate::ps::process::IoGetCurrentProcess(), system);
    if need_attach {
        // SAFETY: `system` is the permanent System `EPROCESS` and IRQL < DISPATCH_LEVEL.
        unsafe {
            crate::ps::process::with_attached_process_ptr(system, || arch::firmware_call(call))
        }
    } else {
        arch::firmware_call(call)
    }
}

/// Power the machine off through UEFI runtime services, falling back to ACPI
/// PM1a/PM1b `_S5` sleep (`SLP_TYPx | SLP_EN`) if firmware offers none or
/// `ResetSystem` returns, and finally halting.
pub fn power_off_or_halt() -> ! {
    if let Some(reset) = runtime_services().reset_system {
        let do_reset = || {
            firmware_call(|| {
                // SAFETY: `reset` is the firmware's `ResetSystem` service, and
                // `EfiResetShutdown` takes no pointer arguments.
                unsafe { reset(RESET_SHUTDOWN, 0, 0, core::ptr::null()) }
            });
        };
        if crate::ke::irql::current() < crate::ke::irql::DISPATCH_LEVEL
            && !crate::ke::pcr::current_thread().is_null()
        {
            crate::ke::seh::drop_on_unwind(variables::lock_firmware(), |_| do_reset());
        } else {
            do_reset();
        }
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
                    if let Some(base) = crate::mm::try_phys_to_virt(pa) {
                        // SAFETY: firmware-described ACPI PM1 control MMIO in direct map.
                        unsafe {
                            let ptr = base.cast::<u16>();
                            let cur = ptr.read_volatile();
                            ptr.write_volatile((cur & !SLP_TYP_MASK) | sleep_bits);
                        }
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
    if let Some(reset) = runtime_services().reset_system {
        let do_reset = || {
            firmware_call(|| {
                // SAFETY: `reset` is the firmware's `ResetSystem` service, and
                // cold reset / shutdown take no pointer arguments.
                unsafe { reset(kind, 0, 0, core::ptr::null()) }
            });
        };
        if crate::ke::irql::current() < crate::ke::irql::DISPATCH_LEVEL
            && !crate::ke::pcr::current_thread().is_null()
        {
            crate::ke::seh::drop_on_unwind(variables::lock_firmware(), |_| do_reset());
        } else {
            do_reset();
        }
    }
    crate::kd::halt()
}
