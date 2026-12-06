//! What the kernel exports to drivers.
//!
//! One table drives three things: the import binder resolves names against
//! it, the boot log prints it, and the compatibility ledger is generated
//! from that log. An import with no entry here rejects the driver.
//!
//! An entry's `State` is an honest claim about the function behind it; see
//! `ledger/README.md`. Exports exist because a real driver in the fixture
//! corpus imports them, not to fill out the Windows export list.

use crate::rtl;
use alloc::boxed::Box;
use alloc::vec::Vec;
use nk_ke::BootOnce;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Does what the Windows routine does, for what the kernel supports.
    Implemented,
    /// Works for the subset the proof drivers use; gaps are documented at
    /// the function.
    Partial,
    /// Present so the driver loads; bugchecks by name if ever called
    /// (`trap`).
    Traps,
}

impl State {
    pub(crate) fn name(self) -> &'static str {
        match self {
            State::Implemented => "implemented",
            State::Partial => "partial",
            State::Traps => "traps",
        }
    }
}

/// A kernel variable exported to drivers: the PE import binder resolves a
/// driver's IAT slot to `self.address()`, which has the exact layout of `T`.
///
/// Exported pointer variables hold `&'static U` (for any `U: Sync`), avoiding
/// hand-rolled `unsafe impl Sync` wrappers per subsystem.
#[repr(transparent)]
pub struct Variable<T>(pub(crate) T);

impl<T> Variable<T> {
    pub const fn new(value: T) -> Self {
        Self(value)
    }

    /// The address drivers import.
    pub const fn address(&'static self) -> *const () {
        (&raw const self.0).cast()
    }
}

impl<T> Variable<&'static T> {
    /// The pointed-to static object address that drivers read from this
    /// exported pointer variable.
    #[cfg(feature = "selftest")]
    pub const fn value(&self) -> *const T {
        core::ptr::from_ref(self.0)
    }
}

/// Hardware SMAP/PAN policy of an exported symbol.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SmapMode {
    /// Entry arms SMAP/PAN (`clac` / `msr pan, #1`) and exit restores according
    /// to exit IRQL.
    Armed,
    /// Preserves caller `AC`/`PAN` for byte/string leaves and low-level stubs.
    Leaf,
    /// Exported global data symbol.
    Data,
    /// Unimplemented trap stub.
    Trap,
}

pub struct Export {
    module: &'static str,
    name: &'static str,
    addr: *const (),
    state: State,
    #[allow(dead_code)]
    smap: SmapMode,
}

// SAFETY: an `Export` is immutable and its pointer names a function or static.
unsafe impl Sync for Export {}

const NT: &str = "ntoskrnl.exe";

/// Verify a driver export's WDK maximum-IRQL contract during test boots.
#[cfg(feature = "selftest")]
pub(crate) fn check_irql(name: &str, max_irql: u8) {
    let cur = crate::ke::irql::current();
    if cur > max_irql {
        crate::kd::verify(format_args!(
            "{name}: called at IRQL {cur} (contract requires <= {max_irql})"
        ));
    }
}

macro_rules! export {
    ($state:ident, $path:path) => {
        Export {
            module: NT,
            name: {
                // The symbol is the last path segment.
                let full = stringify!($path).as_bytes();
                let mut start = full.len();
                while start > 0 && full[start - 1] != b':' {
                    start -= 1;
                }
                match core::str::from_utf8(full.split_at(start).1) {
                    Ok(name) => name,
                    Err(_) => panic!("non-UTF-8 export name"),
                }
            },
            addr: $path as *const (),
            state: State::$state,
            smap: crate::export::SmapMode::Leaf,
        }
    };
}

/// A variable, not a function: the import is bound to its address.
macro_rules! export_variable {
    ($state:ident, $name:literal, $variable:path) => {
        Export {
            module: NT,
            name: $name,
            addr: $variable.address(),
            state: State::$state,
            smap: crate::export::SmapMode::Data,
        }
    };
}

/// A function entered through an assembly stub, exported under the
/// name drivers import, which is not the stub's.
macro_rules! export_entry {
    ($state:ident, $name:literal, $entry:path) => {
        Export {
            module: NT,
            name: $name,
            addr: $entry as *const (),
            state: State::$state,
            smap: crate::export::SmapMode::Leaf,
        }
    };
}

mod list;

include!(concat!(env!("OUT_DIR"), "/export_table.rs"));

/// Every export, generated `.exp` table plus remaining legacy lists.
fn all() -> impl Iterator<Item = &'static Export> {
    GENERATED_EXPORTS
        .iter()
        .chain(list::ALL.iter().flat_map(|exports| exports.iter()))
}

/// Sorted index of all kernel exports built once at boot by [`init`] for
/// O(log N) binary-search resolution.
static SORTED: BootOnce<Box<[&'static Export]>> = BootOnce::new();

/// Build the sorted export index once at boot and verify there are no
/// duplicate export names across `kernel/export/list/*.rs`.
pub fn init() -> Result<(), &'static str> {
    if SORTED.is_initialized() {
        return Ok(());
    }
    let count = all().count();
    let mut entries: Vec<&'static Export> = Vec::new();
    entries
        .try_reserve_exact(count)
        .map_err(|_| "no memory for kernel export index")?;
    entries.extend(all());
    entries.sort_unstable_by_key(|e| e.name.as_bytes());
    for pair in entries.windows(2) {
        if pair[0].name == pair[1].name {
            kprintln!("export: duplicate kernel export name: {}", pair[0].name);
            return Err("duplicate kernel export name");
        }
    }
    let _ = SORTED.try_init(entries.into_boxed_slice());
    Ok(())
}

/// The address a driver's import of `module!name` binds to.
///
/// `hal.dll` is another name for the kernel here. In the Windows build NK
/// follows, every export of `hal.dll` forwards to `ntoskrnl.exe`, and
/// which of the two a driver names for a routine differs by architecture.
pub fn resolve(module: &[u8], name: &[u8]) -> Option<u64> {
    if !is_kernel(module) {
        return None;
    }
    if let Some(sorted) = SORTED.try_get() {
        return sorted
            .binary_search_by_key(&name, |e| e.name.as_bytes())
            .ok()
            .map(|i| sorted[i].addr as u64);
    }
    all()
        .find(|e| e.name.as_bytes() == name)
        .map(|e| e.addr as u64)
}

/// The routines Microsoft's kernel exports by number alone that a
/// binary NK loads imports, with the names its public symbols give
/// them:
/// - `#1`: `PsCaptureUserProcessParameters` (`condrv.sys`)
/// - `#2`: `ZwCreateUserProcess` (`condrv.sys`, `dxgkrnl.sys`)
/// - `#4`: `ExAllocateTimerInternal2` (`acpi.sys`)
const BY_ORDINAL: &[(u16, &str)] = &[
    (1, "PsCaptureUserProcessParameters"),
    (2, "ZwCreateUserProcess"),
    (4, "ExAllocateTimerInternal2"),
];

/// The address a driver's import of `module!#ordinal` binds to: that
/// of the export NK has under the routine's name.
pub fn resolve_ordinal(module: &[u8], ordinal: u16) -> Option<u64> {
    let (_, name) = BY_ORDINAL.iter().find(|(number, _)| *number == ordinal)?;
    resolve(module, name.as_bytes())
}

/// Whether `module` names an extension API set (`ext-ms-*`).
pub fn is_extension_api_set(module: &[u8]) -> bool {
    module
        .get(..7)
        .is_some_and(|start| start.eq_ignore_ascii_case(b"ext-ms-"))
}

/// Whether `module` names any Windows API-set contract (`api-ms-*` or `ext-ms-*`).
pub fn is_api_set(module: &[u8]) -> bool {
    is_extension_api_set(module)
        || module
            .get(..7)
            .is_some_and(|start| start.eq_ignore_ascii_case(b"api-ms-"))
}

/// Whether `module` is a name the kernel's own exports go by: an
/// import from any other module is from a driver that exports.
pub fn is_kernel(module: &[u8]) -> bool {
    [NT, "hal.dll"]
        .iter()
        .any(|name| name.as_bytes().eq_ignore_ascii_case(module))
}

/// [`MmGetSystemRoutineAddress`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmgetsystemroutineaddress):
/// the address of a routine the kernel or the HAL exports, by name, or
/// null if there is none of that name. It is how a driver asks whether a
/// routine exists before relying on it.
///
/// A name that is not found is printed, `NK-LOOKUP <name> absent`: the
/// driver takes another path without it and no import table shows the
/// name, so the ledger lists these from the boot log.
///
/// # Safety
/// `name` points to a valid counted string.
#[allow(non_snake_case)]
pub unsafe extern "C" fn MmGetSystemRoutineAddress(
    name: *const nk_ntabi::io::UNICODE_STRING,
) -> *mut core::ffi::c_void {
    // SAFETY: per the contract.
    let wide = unsafe { rtl::copy_unicode(name) };
    // Export names are ASCII; a name that is not cannot match one.
    let mut ascii = [0u8; 128];
    let found = if wide.len() > ascii.len() || wide.iter().any(|&unit| unit > 0x7F) {
        None
    } else {
        for (byte, &unit) in ascii.iter_mut().zip(&wide) {
            *byte = unit as u8;
        }
        resolve(NT.as_bytes(), &ascii[..wide.len()])
    };
    match found {
        Some(addr) => addr as *mut core::ffi::c_void,
        None => {
            // One word, whatever the driver passed.
            let name: alloc::string::String = char::decode_utf16(wide.iter().copied())
                .map(|c| c.ok().filter(|c| c.is_ascii_graphic()).unwrap_or('?'))
                .collect();
            kprintln!("NK-LOOKUP {name} absent");
            crate::testhooks::note_absent_lookup();
            core::ptr::null_mut()
        }
    }
}

#[cfg(feature = "selftest")]
/// How many look-ups by name have found nothing, so far.
pub fn absent_lookups() -> usize {
    crate::testhooks::absent_lookups()
}

/// Print the table for the ledger: `NK-EXPORT <module> <name> <state>`,
/// plus any kernel exports bound by ordinal (`#<ordinal>`).
pub fn print_all() {
    for e in all() {
        crate::kd::print_serial(format_args!(
            "NK-EXPORT {} {} {}\n",
            e.module,
            e.name,
            e.state.name()
        ));
    }
    for &(ordinal, target) in BY_ORDINAL {
        if let Some(e) = all().find(|e| e.name == target) {
            crate::kd::print_serial(format_args!(
                "NK-EXPORT {} #{} {}\n",
                e.module,
                ordinal,
                e.state.name()
            ));
        }
    }
}
