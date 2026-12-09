//! The HAL's dispatch tables, `HalDispatchTable` and
//! `HalPrivateDispatchTable`: exported variables through which
//! Microsoft's bus drivers call the HAL, and into which they store
//! routines of their own for the HAL and each other to call. The slots
//! are listed in `nk_ntabi::hal`. A third table, the HAL's ACPI table,
//! is not exported: `acpi.sys` is given its address in exchange for the
//! driver's own (`hal::acpi`).
//!
//! A slot NK has no routine for holds a trap that stops the system
//! naming the table and the slot and saying what it was called with,
//! as an unimplemented export does (`export::trap`): never null, which a driver would take for "this
//! HAL has no such service" or jump through.
//!
//! The tables are memory drivers write, so NK reads a slot as an atomic
//! and holds no reference into them.

#![allow(non_snake_case, non_upper_case_globals)]

use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};
use nk_ntabi::hal::{
    FIRST_SLOT, HAL_ACPI_DISPATCH_HEADER, HAL_ACPI_DISPATCH_SLOTS, HAL_DISPATCH_SLOTS,
    HAL_DISPATCH_VERSION, HAL_PRIVATE_DISPATCH_SLOTS, HAL_PRIVATE_DISPATCH_VERSION, slot_offset,
};

/// A version number, padded to a pointer, and then `N` routines.
#[repr(C)]
pub(crate) struct Table<const N: usize> {
    // ATOMIC(abi): HalDispatchTable.Version exported directly to WDK drivers
    version: AtomicU64,
    // ATOMIC(abi): HalDispatchTable function-pointer slots patched by WDK drivers
    slots: [AtomicPtr<()>; N],
}

/// Function pointer installed into a HAL dispatch table slot.
#[derive(Clone, Copy)]
pub(crate) struct HalRoutine(pub(crate) *const ());

impl<const N: usize> Table<N> {
    /// The address drivers import.
    pub(crate) const fn address(&'static self) -> *const () {
        core::ptr::from_ref(self).cast()
    }

    /// The routine in the slot at `offset` now: NK's, or the one a
    /// driver stored.
    #[cfg(feature = "selftest")]
    pub(crate) fn routine(&self, offset: usize) -> *mut () {
        self.slots[(offset - FIRST_SLOT) / 8].load(Ordering::Acquire)
    }

    /// Put NK's routine in the slot at `offset`.
    pub(crate) fn provide(&self, offset: usize, routine: HalRoutine) {
        self.slots[(offset - FIRST_SLOT) / 8].store(routine.0.cast_mut(), Ordering::Release);
    }

    /// The version drivers read.
    #[cfg(feature = "selftest")]
    pub(crate) fn version(&self) -> u32 {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "HAL dispatch table Version field occupies the low 32 bits of the 64-bit header"
        )]
        {
            self.version.load(Ordering::Relaxed) as u32
        }
    }
}

/// The offset of the slot `name` of `HalDispatchTable`.
pub(crate) const fn public_slot(name: &str) -> usize {
    match slot_offset(HAL_DISPATCH_SLOTS, name) {
        Some(offset) => offset,
        None => panic!("no such slot in HalDispatchTable"),
    }
}

/// The offset of the slot `name` of `HalPrivateDispatchTable`.
pub(crate) const fn private_slot(name: &str) -> usize {
    match slot_offset(HAL_PRIVATE_DISPATCH_SLOTS, name) {
        Some(offset) => offset,
        None => panic!("no such slot in HalPrivateDispatchTable"),
    }
}

/// The offset of the slot `name` of the HAL's ACPI table.
pub(crate) const fn acpi_slot(name: &str) -> usize {
    match slot_offset(HAL_ACPI_DISPATCH_SLOTS, name) {
        Some(offset) => offset,
        None => panic!("no such slot in the HAL's ACPI table"),
    }
}

/// Define a table whose every slot holds a trap naming it.
macro_rules! table {
    ($table:ident, $traps:ident, $slots:expr, $version:expr; $($slot:ident),* $(,)?) => {
        mod $traps {
            $(
                pub(super) extern "C" fn $slot(a: usize, b: usize, c: usize, d: usize) -> ! {
                    crate::debug::bugcheck(format_args!(
                        concat!(
                            stringify!($table),
                            ".",
                            stringify!($slot),
                            ": NK does not implement this routine \
                             (called with {:#x}, {:#x}, {:#x}, {:#x})"
                        ),
                        a, b, c, d
                    ))
                }
            )*
        }

        #[doc = concat!("`", stringify!($table), "`, as drivers see it.")]
        pub(crate) static $table: Table<{ $slots.len() }> = Table {
            version: AtomicU64::new($version as u64),
            slots: [$(AtomicPtr::new($traps::$slot as *mut ())),*],
        };
    };
}

macro_rules! public {
    ($($slot:ident),* $(,)?) => {
        table!(HalDispatchTable, public_traps, HAL_DISPATCH_SLOTS, HAL_DISPATCH_VERSION; $($slot),*);
    };
}

macro_rules! private {
    ($($slot:ident),* $(,)?) => {
        table!(
            HalPrivateDispatchTable,
            private_traps,
            HAL_PRIVATE_DISPATCH_SLOTS,
            HAL_PRIVATE_DISPATCH_VERSION;
            $($slot),*
        );
    };
}

macro_rules! acpi {
    ($($slot:ident),* $(,)?) => {
        table!(
            HalAcpiDispatchTable,
            acpi_traps,
            HAL_ACPI_DISPATCH_SLOTS,
            HAL_ACPI_DISPATCH_HEADER;
            $($slot),*
        );
    };
}

nk_ntabi::hal_dispatch_slots!(public);
nk_ntabi::hal_acpi_dispatch_slots!(acpi);
nk_ntabi::hal_private_dispatch_slots!(private);

#[cfg(feature = "selftest")]
/// For the self-tests: the tables are what the imports bind to, laid
/// out as Windows', every slot holding a routine.
pub(crate) fn layout_test() -> Result<(), &'static str> {
    let import = |name: &[u8]| crate::export::resolve(b"ntoskrnl.exe", name);
    if import(b"HalDispatchTable") != Some(HalDispatchTable.address() as u64)
        || import(b"HalPrivateDispatchTable") != Some(HalPrivateDispatchTable.address() as u64)
        || crate::export::resolve(b"HAL.dll", b"HalDispatchTable") != import(b"HalDispatchTable")
    {
        return Err("an import of a dispatch table is not bound to the table");
    }
    if HalDispatchTable.version() != 4 || HalPrivateDispatchTable.version() != 0x33 {
        return Err("a dispatch table does not start with Windows' version");
    }
    if size_of_val(&HalDispatchTable) != 0xb8 || size_of_val(&HalPrivateDispatchTable) != 1200 {
        return Err("a dispatch table is not the size of Windows'");
    }
    let slot = |table: *const (), offset: usize| {
        let ptr = table.wrapping_byte_add(offset).cast::<*mut ()>();
        // SAFETY: `table` is a static dispatch table of initialized routine pointers
        // and `offset` is an aligned slot offset within it.
        unsafe { ptr.read() }
    };
    let power = public_slot("HalInitPowerManagement");
    let assign = private_slot("HalPciAssignSlotResources");
    if power != 0x68
        || assign != 0x40
        || slot(HalDispatchTable.address(), power) != HalDispatchTable.routine(power)
        || slot(HalPrivateDispatchTable.address(), assign)
            != HalPrivateDispatchTable.routine(assign)
    {
        return Err("a slot is not where Windows has it");
    }
    let empty = (FIRST_SLOT..0xb8)
        .step_by(8)
        .any(|offset| HalDispatchTable.routine(offset).is_null())
        || (FIRST_SLOT..1200)
            .step_by(8)
            .any(|offset| HalPrivateDispatchTable.routine(offset).is_null());
    if empty {
        return Err("a slot holds no routine");
    }
    // A routine NK provides is what a driver then reads from the slot.
    let spare = public_slot("Spare1");
    let trap = HalDispatchTable.routine(spare);
    HalDispatchTable.provide(spare, HalRoutine(layout_test as *const ()));
    let provided = slot(HalDispatchTable.address(), spare);
    HalDispatchTable.provide(spare, HalRoutine(trap));
    if provided != layout_test as *mut () {
        return Err("a routine NK provided is not what the slot holds");
    }
    Ok(())
}
