//! Platform services below the kernel proper: firmware runtime calls and
//! the description of the machine.

pub(crate) mod acpi;
pub(crate) mod bus;
pub(crate) mod description;
pub(crate) mod dispatch;
pub(crate) mod dma;
pub(crate) mod exports;
pub(crate) mod fatal;
pub(crate) mod interrupt;
pub(crate) mod iommu;
pub(crate) mod pci;
pub(crate) mod platform;
pub(crate) mod pm;
pub(crate) mod query;
pub(crate) mod syscalls;
pub(crate) mod sysinfo;
pub(crate) mod target;
pub(crate) mod variables;

use crate::arch;
use crate::lib::bootinfo::BootInfo;
use crate::lib::kcore::BootOnce;
use core::ffi::c_void;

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
    let Some(rt_ptr) = crate::memory::try_phys_to_virt(crate::memory::Pa::new(table)) else {
        return RuntimeTable::default();
    };
    // SAFETY: `rt_ptr` is the firmware's UEFI runtime services table mapped via HHDM;
    // every UEFI table starts with a full `EfiTableHeader`.
    let hdr = unsafe { rt_ptr.cast::<EfiTableHeader>().read() };
    let header_size = hdr.header_size as usize;
    let revision = hdr.revision;
    let has = |offset: usize| offset + size_of::<usize>() <= header_size;
    let get_variable = has(core::mem::offset_of!(RuntimeServices, get_variable))
        .then(|| {
            let slot = rt_ptr
                .wrapping_byte_add(core::mem::offset_of!(RuntimeServices, get_variable))
                .cast::<Option<GetVariable>>();
            // SAFETY: `has(...)` confirmed the `get_variable` slot lies within `header_size`.
            unsafe { slot.read() }
        })
        .flatten();
    let get_next_variable_name = has(core::mem::offset_of!(
        RuntimeServices,
        get_next_variable_name
    ))
    .then(|| {
        let slot = rt_ptr
            .wrapping_byte_add(core::mem::offset_of!(
                RuntimeServices,
                get_next_variable_name
            ))
            .cast::<Option<GetNextVariableName>>();
        // SAFETY: `has(...)` confirmed the `get_next_variable_name` slot lies within `header_size`.
        unsafe { slot.read() }
    })
    .flatten();
    let set_variable = has(core::mem::offset_of!(RuntimeServices, set_variable))
        .then(|| {
            let slot = rt_ptr
                .wrapping_byte_add(core::mem::offset_of!(RuntimeServices, set_variable))
                .cast::<Option<SetVariable>>();
            // SAFETY: `has(...)` confirmed the `set_variable` slot lies within `header_size`.
            unsafe { slot.read() }
        })
        .flatten();
    let reset_system = has(core::mem::offset_of!(RuntimeServices, reset_system))
        .then(|| {
            let slot = rt_ptr
                .wrapping_byte_add(core::mem::offset_of!(RuntimeServices, reset_system))
                .cast::<Option<ResetSystem>>();
            // SAFETY: `has(...)` confirmed the `reset_system` slot lies within `header_size`.
            unsafe { slot.read() }
        })
        .flatten();
    let query_variable_info = (revision >= EFI_RUNTIME_REV_2_0
        && has(core::mem::offset_of!(RuntimeServices, query_variable_info)))
    .then(|| {
        let slot = rt_ptr
            .wrapping_byte_add(core::mem::offset_of!(RuntimeServices, query_variable_info))
            .cast::<Option<QueryVariableInfo>>();
        // SAFETY: UEFI revision >= 2.0 and `has(...)` confirmed the `query_variable_info` slot lies within `header_size`.
        unsafe { slot.read() }
    })
    .flatten();
    RuntimeTable {
        get_variable,
        get_next_variable_name,
        set_variable,
        reset_system,
        query_variable_info,
    }
}

pub(crate) fn init(info: &BootInfo) {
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
    let cur_thread = crate::kcore::pcr::current_thread();
    if crate::kcore::irql::current() < crate::kcore::irql::DISPATCH_LEVEL
        && !cur_thread.is_null()
        && let Some(system) = crate::process::process::system_opt()
        && !crate::process::process::in_address_space(system)
    {
        crate::process::process::with_attached_process(system, |_| arch::firmware_call(call))
    } else {
        arch::firmware_call(call)
    }
}

/// Power the machine off through ACPI PM1a/PM1b `_S5` sleep
/// (`SLP_TYPx | SLP_EN`), falling back to UEFI `ResetSystem(EfiResetShutdown)`
/// if no S5 control register is present or S5 does not cut power, and finally
/// halting.
pub(crate) fn power_off_or_halt() -> ! {
    // Wait for any in-flight UEFI variable service call to finish before
    // cutting power via ACPI S5 or entering `ResetSystem`. Keep the lock-free
    // path for bugcheck (`>= DISPATCH_LEVEL`) and early boot.
    let _fw = (crate::kcore::irql::current() < crate::kcore::irql::DISPATCH_LEVEL
        && !crate::kcore::pcr::current_thread().is_null())
    .then(variables::lock_firmware);
    // Mask local interrupts so no clock tick or DPC races ACPI S5 `PM1a_CNT`
    // writes or firmware `ResetSystem`. Do not broadcast an NMI via
    // `stop_others()` here: outside `debug::bugcheck` (`STOPPING`), peer CPUs
    // interpret an NMI as `0x80 NMI_HARDWARE_FAILURE`.
    crate::arch::disable_interrupts();
    if acpi_pm1_power_off() && crate::kcore::time::frequency() != 0 {
        // If S5 soft-off does not cut power immediately (e.g. a hypervisor
        // main-loop wakeup race or a board requiring firmware `ResetSystem`),
        // re-assert `PM1a_CNT` once before falling back to UEFI `ResetSystem`.
        crate::kcore::time::stall(20_000);
        let _ = acpi_pm1_power_off();
        crate::kcore::time::stall(50_000);
    }
    if let Some(reset) = runtime_services().reset_system {
        // Call `arch::firmware_call` directly instead of `firmware_call`:
        // local interrupts are masked, so preemption cannot restore a user
        // address space, and `with_attached_process` would take spinlocks
        // with interrupts disabled.
        arch::firmware_call(|| {
            // SAFETY: `reset` is the firmware's `ResetSystem` service, and
            // `EfiResetShutdown` takes no pointer arguments.
            unsafe { reset(RESET_SHUTDOWN, 0, 0, core::ptr::null()) }
        });
    }
    crate::debug::halt()
}

/// Attempt ACPI S5 soft-off by setting `SLP_TYPx | SLP_EN` via read-modify-write
/// on the FADT `PM1a_CNT` (and `PM1b_CNT`) control register(s), preserving
/// `SCI_EN` and other non-sleep control bits. Returns `true` if at least one
/// PM1 control register was written.
fn acpi_pm1_power_off() -> bool {
    const SLP_TYP_MASK: u16 = 0x7 << 10;
    const SLP_EN: u16 = 1 << 13;
    let Some(s5) = platform::acpi_s5() else {
        return false;
    };
    let (typa, typb) = s5.slp_typ;
    let mut wrote = false;
    // pm1_cnt[0] = PM1a_CNT, pm1_cnt[1] = PM1b_CNT.
    for (idx, (reg, typ)) in [(s5.pm1_cnt[0], typa), (s5.pm1_cnt[1], typb)]
        .into_iter()
        .enumerate()
    {
        if let Some(r) = reg {
            let sleep_bits = ((u16::from(typ) & 0x7) << 10) | SLP_EN;
            pm::write_s5_control(idx, r, SLP_TYP_MASK, sleep_bits);
            wrote = true;
        }
    }
    wrote
}

/// Reboot the machine through UEFI runtime services (`EfiResetCold`); halt if
/// firmware offers none.
pub(crate) fn reboot_or_halt() -> ! {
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
        if crate::kcore::irql::current() < crate::kcore::irql::DISPATCH_LEVEL
            && !crate::kcore::pcr::current_thread().is_null()
        {
            crate::kcore::seh::drop_on_unwind(variables::lock_firmware(), |_| do_reset());
        } else {
            do_reset();
        }
    }
    crate::debug::halt()
}
