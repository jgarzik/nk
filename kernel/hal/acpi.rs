//! What the HAL does for `acpi.sys`: the two exchange tables of routines
//! and the firmware's tables are found through it.
//!
//! `acpi.sys` calls `HalDispatchTable.HalInitPowerManagement` from its
//! `DriverEntry`, handing over a table of its own routines and getting
//! the HAL's ACPI table back (`dispatch::HalAcpiDispatchTable`). It
//! then asks that table's `HalAcpiGetTable` for each firmware table it
//! reads, the root table first.

#![allow(non_snake_case)]

use super::dispatch::{HalAcpiDispatchTable, HalDispatchTable, acpi_slot, public_slot};
use super::platform;
use crate::lib::kcore::BootOncePtr;
use core::ffi::c_void;
use nk_ntabi::status::{NTSTATUS, STATUS_INVALID_PARAMETER, STATUS_SUCCESS};

/// `HalDispatchTable.HalInitPowerManagement`: take the ACPI driver's
/// table of routines and give it the HAL's.
///
/// # Safety
/// `hal_table` points to a writable pointer.
pub(crate) unsafe extern "C" fn HalInitPowerManagement(
    driver_table: *mut c_void,
    hal_table: *mut *const c_void,
) -> NTSTATUS {
    if driver_table.is_null() || hal_table.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    crate::testhooks::record_acpi_driver_table(driver_table.addr());
    // SAFETY: the caller's.
    unsafe { hal_table.write_unaligned(HalAcpiDispatchTable.address().cast()) };
    STATUS_SUCCESS
}

/// The HAL's ACPI table, `HalAcpiGetTable`: the firmware's table of the
/// signature `signature`, or null. `RSDT` and `XSDT` both name the root
/// table the firmware has, and `DSDT` the table the FADT points to; for
/// any other, `oem_id` (six bytes) and `oem_table_id` (eight), where
/// not null, pick among tables of one signature.
///
/// The address is the firmware's table itself in the kernel's map of
/// physical memory, where Windows gives a copy it keeps: firmware
/// memory is never reused, so the table stays.
///
/// # Safety
/// `oem_id` is null or points to six bytes, `oem_table_id` to eight.
pub(crate) unsafe extern "C" fn HalAcpiGetTable(
    signature: u32,
    oem_id: *const [u8; 6],
    oem_table_id: *const [u8; 8],
) -> *mut c_void {
    let oem_id = (!oem_id.is_null()).then(|| {
        // SAFETY: `oem_id` is non-null and points to 6 readable bytes per `HalAcpiGetTable`'s caller contract.
        unsafe { oem_id.read_unaligned() }
    });
    let oem_table_id = (!oem_table_id.is_null()).then(|| {
        // SAFETY: `oem_table_id` is non-null and points to 8 readable bytes per `HalAcpiGetTable`'s caller contract.
        unsafe { oem_table_id.read_unaligned() }
    });
    platform::acpi_table_span(
        &signature.to_le_bytes(),
        oem_id.as_ref(),
        oem_table_id.as_ref(),
    )
    .map_or(core::ptr::null_mut(), |span| {
        crate::memory::phys_to_virt(crate::memory::Pa::new(span.addr)).cast()
    })
}

/// What `HalAcpiGetAllTables` returns: a count, padded to a pointer,
/// and then that many pointers to tables. Made once, and kept.
static ALL_TABLES: BootOncePtr<c_void> = BootOncePtr::new();

/// Pool tag of the list of tables.
const TAG: u32 = u32::from_le_bytes(*b"NkAt");

/// The HAL's ACPI table, `HalAcpiGetAllTables`: every table the
/// firmware's root table lists, but for the root tables themselves, the
/// DSDT and the FACS, as a count followed by pointers to the tables, in
/// the root table's order. The same list is returned every time; null
/// without memory for it. As with [`HalAcpiGetTable`], the tables are
/// the firmware's own.
pub(crate) extern "C" fn HalAcpiGetAllTables() -> *mut c_void {
    if let Some(made) = ALL_TABLES.try_get() {
        return made;
    }
    let count = platform::acpi_table_spans().count();
    let Ok(count_u32) = u32::try_from(count) else {
        return core::ptr::null_mut();
    };
    let Ok(mut list_block) = crate::memory::pool::PoolBlock::try_alloc_zeroed(8 + count * 8, TAG)
    else {
        return core::ptr::null_mut();
    };
    let list = list_block.as_mut_ptr().cast::<u64>();
    // SAFETY: `list` is a freshly allocated `8 + count * 8`-byte pool block; offset 0 holds the table count.
    unsafe { list.cast::<u32>().write(count_u32) };
    for (n, span) in platform::acpi_table_spans().enumerate() {
        let slot = list.wrapping_add(1 + n);
        let virt = crate::memory::phys_to_virt(crate::memory::Pa::new(span.addr)) as u64;
        // SAFETY: `1 + n < 1 + count`, so `slot` lies within the freshly allocated `list` pool block.
        unsafe { slot.write(virt) };
    }
    match ALL_TABLES.try_init(list.cast()) {
        Ok(made) => {
            let _ = list_block.into_raw();
            made
        }
        Err(first) => {
            // Another caller made it meanwhile: theirs is the list.
            drop(list_block);
            first
        }
    }
}

#[cfg(feature = "selftest")]
/// The pool block [`HalAcpiGetAllTables`] keeps, for the accounting of
/// what tests leave behind: (blocks, bytes).
pub(crate) fn storage() -> (usize, usize) {
    let Some(list) = ALL_TABLES.try_get() else {
        return (0, 0);
    };
    // SAFETY: the block starts with its count.
    let count = unsafe { list.cast::<u32>().read() } as usize;
    (1, 8 + count * 8)
}

/// The HAL's ACPI table, `HalAcpiMachineStateInit`: `acpi.sys`, as its
/// device starts, tells the HAL which of the sleep states S1 to S5 the
/// firmware has and the values that enter each (`_states`: three bytes
/// a state), and is told the interrupt model, which it hands the
/// firmware's `_PIC` method: 1 for the APIC, 3 for a version 3 GIC (per the
/// ACPI `_PIC` / `acpi.sys` contract; see `doc/BUGS.md`).
///
/// Windows' HAL registers its sleep routine with the power manager for
/// each state there is. NK registers none: the machine never sleeps,
/// and is powered off through the firmware's runtime services
/// (`hal::power_off_or_halt`), so the states are not looked at.
///
/// # Safety
/// `interrupt_model` points to a writable `ULONG`.
pub(crate) unsafe extern "C" fn HalAcpiMachineStateInit(
    _states: *const c_void,
    interrupt_model: *mut u32,
) {
    // SAFETY: the caller's.
    unsafe { interrupt_model.write_unaligned(crate::arch::INTERRUPT_MODEL) };
}

/// Put the routines of this file in their slots.
pub(crate) fn init() {
    HalDispatchTable.provide(
        public_slot("HalInitPowerManagement"),
        super::dispatch::HalRoutine(HalInitPowerManagement as *const ()),
    );
    HalAcpiDispatchTable.provide(
        acpi_slot("HalAcpiMachineStateInit"),
        super::dispatch::HalRoutine(HalAcpiMachineStateInit as *const ()),
    );
    HalAcpiDispatchTable.provide(
        acpi_slot("HalAcpiGetTable"),
        super::dispatch::HalRoutine(HalAcpiGetTable as *const ()),
    );
    // Windows' HAL puts the same routine in the public table, for
    // those that are not the ACPI driver: `pshed.dll` looks for the
    // boot error record table through it.
    HalDispatchTable.provide(
        public_slot("HalGetCachedAcpiTable"),
        super::dispatch::HalRoutine(HalAcpiGetTable as *const ()),
    );
    HalAcpiDispatchTable.provide(
        acpi_slot("HalAcpiGetAllTables"),
        super::dispatch::HalRoutine(HalAcpiGetAllTables as *const ()),
    );
}

#[cfg(feature = "selftest")]
/// For the self-tests: the exchange and the table lookups, made as
/// `acpi.sys` makes them, through the slots.
pub(crate) fn test() -> Result<(), &'static str> {
    type Exchange = unsafe extern "C" fn(*mut c_void, *mut *const c_void) -> NTSTATUS;
    type GetTable = unsafe extern "C" fn(u32, *const [u8; 6], *const [u8; 8]) -> *mut c_void;
    let before = crate::testhooks::acpi_driver_table();
    let mut drivers = [0u64; 2];
    let mut hal: *const c_void = core::ptr::null();
    // SAFETY: the slot holds `HalInitPowerManagement`, of this type.
    let exchange: Exchange = unsafe {
        core::mem::transmute(HalDispatchTable.routine(public_slot("HalInitPowerManagement")))
    };
    // SAFETY: locals for both tables.
    let status = unsafe { exchange(drivers.as_mut_ptr().cast(), &raw mut hal) };
    let taken = crate::testhooks::swap_acpi_driver_table(before);
    if status != STATUS_SUCCESS
        || hal != HalAcpiDispatchTable.address().cast()
        || taken != drivers.as_mut_ptr().addr()
    {
        return Err("the tables were not exchanged");
    }
    // SAFETY: the HAL's table starts with its signature and version.
    if unsafe { hal.cast::<u64>().read() } != nk_ntabi::hal::HAL_ACPI_DISPATCH_HEADER {
        return Err("the HAL's table does not start with Windows' signature and version");
    }
    // SAFETY: passing null `driver_table` with a valid local out-pointer tests parameter validation.
    let null_driver = unsafe { exchange(core::ptr::null_mut(), &raw mut hal) };
    // SAFETY: passing a valid local `drivers` buffer with a null out-pointer tests parameter validation.
    let null_hal = unsafe { exchange(drivers.as_mut_ptr().cast(), core::ptr::null_mut()) };
    if null_driver != STATUS_INVALID_PARAMETER || null_hal != STATUS_INVALID_PARAMETER {
        return Err("an exchange without a table was not refused");
    }
    let get_slot = hal.wrapping_byte_add(0x58).cast::<*const ()>();
    // SAFETY: offset 0x58 in `HalAcpiDispatchTable` is an initialized routine-pointer slot.
    let get_raw = unsafe { get_slot.read() };
    // SAFETY: the slot at Windows' offset 0x58 holds `HalAcpiGetTable`, matching `GetTable`.
    let get: GetTable = unsafe { core::mem::transmute(get_raw) };
    let none = (core::ptr::null(), core::ptr::null());
    let call_get = |routine: GetTable, name: &[u8; 4]| {
        // SAFETY: null OEM filter pointers are permitted by `HalAcpiGetTable`.
        unsafe { routine(u32::from_le_bytes(*name), none.0, none.1) }
    };
    let signature = |name: &[u8; 4]| {
        let table = call_get(get, name);
        (!table.is_null()).then(|| {
            // SAFETY: any non-null ACPI table returned by `HalAcpiGetTable` begins with its 4-byte signature.
            unsafe { table.cast::<[u8; 4]>().read() }
        })
    };
    let root = signature(b"RSDT");
    if !matches!(root, Some([b'X' | b'R', b'S', b'D', b'T'])) || signature(b"XSDT") != root {
        return Err("the root table was not found under both of its names");
    }
    if signature(b"FACP") != Some(*b"FACP") || signature(b"APIC") != Some(*b"APIC") {
        return Err("a table the root table lists was not found");
    }
    if signature(b"DSDT") != Some(*b"DSDT") {
        return Err("the DSDT was not found through the FADT");
    }
    if signature(b"NKNK").is_some() {
        return Err("a table the firmware does not have was found");
    }
    // The same through the public table's slot, as `pshed.dll` asks.
    let cached_slot = HalDispatchTable
        .address()
        .wrapping_byte_add(0xa8)
        .cast::<*const ()>();
    // SAFETY: offset 0xa8 in `HalDispatchTable` is an initialized routine-pointer slot.
    let cached_raw = unsafe { cached_slot.read() };
    // SAFETY: the slot at Windows' offset 0xa8 holds `HalAcpiGetTable`, matching `GetTable`.
    let cached: GetTable = unsafe { core::mem::transmute(cached_raw) };
    let found = (
        call_get(cached, b"FACP"),
        call_get(get, b"FACP"),
        call_get(cached, b"BERT"),
        call_get(get, b"BERT"),
    );
    if found.0.is_null() || found.0 != found.1 || found.2 != found.3 {
        return Err("the public table's slot does not find what the ACPI table's does");
    }
    // Every table, as a count and pointers: the FADT and the MADT are
    // among them, the root table and the DSDT are not, and a second
    // request is given the same list.
    let all = HalAcpiGetAllTables();
    if all.is_null() || HalAcpiGetAllTables() != all {
        return Err("the list of all tables was not made once");
    }
    // SAFETY: `all` starts with the table count as a `u32`.
    let count = unsafe { all.cast::<u32>().read() } as usize;
    let signatures = (0..count).map(move |n| {
        let entry_slot = all.cast::<*const [u8; 4]>().wrapping_add(1 + n);
        // SAFETY: `1 + n < 1 + count`, so `entry_slot` lies within the `HalAcpiGetAllTables` table list.
        let table = unsafe { entry_slot.read() };
        // SAFETY: each pointer in the list addresses a firmware ACPI table starting with its 4-byte signature.
        unsafe { table.read() }
    });
    let has = |name: &[u8; 4]| signatures.clone().any(|signature| &signature == name);
    if !has(b"FACP") || !has(b"APIC") || has(b"DSDT") || has(b"XSDT") || has(b"RSDT") {
        return Err("the list of all tables has not the tables Windows' HAL lists");
    }
    // SAFETY: ids no table has.
    let other = unsafe { get(u32::from_le_bytes(*b"FACP"), b"NoSuch", none.1) };
    if !other.is_null() {
        return Err("a table was found whatever OEM id was asked for");
    }
    Ok(())
}

#[cfg(feature = "selftest")]
/// For the self-tests: the machine states handed over as `acpi.sys`
/// hands them, through the slot at Windows' offset.
pub(crate) fn machine_state_test() -> Result<(), &'static str> {
    type MachineStateInit = unsafe extern "C" fn(*const c_void, *mut u32);
    let init_slot = HalAcpiDispatchTable
        .address()
        .wrapping_byte_add(0x10)
        .cast::<*const ()>();
    // SAFETY: offset 0x10 in `HalAcpiDispatchTable` is an initialized routine-pointer slot.
    let init_raw = unsafe { init_slot.read() };
    // SAFETY: the slot holds `HalAcpiMachineStateInit`, of type `MachineStateInit`.
    let init: MachineStateInit = unsafe { core::mem::transmute(init_raw) };
    // S5 alone, entered with the value 5 in both control registers.
    let mut states = [0u8; 15];
    states[12..].copy_from_slice(&[1, 5, 5]);
    let mut model = u32::MAX;
    // SAFETY: locals of the sizes the routine takes.
    unsafe { init(states.as_ptr().cast(), &raw mut model) };
    if model != crate::arch::INTERRUPT_MODEL || !matches!(model, 1 | 3) {
        return Err("the interrupt model is not the one of this machine's controller");
    }
    Ok(())
}
