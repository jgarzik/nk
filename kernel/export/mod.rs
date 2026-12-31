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

mod shims;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum State {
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
pub(crate) struct Variable<T>(pub(crate) T);

impl<T> Variable<T> {
    pub(crate) const fn new(value: T) -> Self {
        Self(value)
    }

    /// The address drivers import.
    pub(crate) const fn address(&'static self) -> *const () {
        (&raw const self.0).cast()
    }
}

impl<T> Variable<&'static T> {
    /// The pointed-to static object address that drivers read from this
    /// exported pointer variable.
    #[cfg(feature = "selftest")]
    pub(crate) const fn value(&self) -> *const T {
        core::ptr::from_ref(self.0)
    }
}

/// Hardware SMAP/PAN policy of an exported symbol.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SmapMode {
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

pub(crate) struct Export {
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
    let cur = crate::kcore::irql::current();
    if cur > max_irql {
        crate::debug::verify(format_args!(
            "{name}: called at IRQL {cur} (contract requires <= {max_irql})"
        ));
    }
}

include!(concat!(env!("OUT_DIR"), "/export_table.rs"));

/// Every kernel export (sorted by symbol name at compile time by `nk-export`).
fn all() -> core::slice::Iter<'static, Export> {
    GENERATED_EXPORTS.iter()
}

/// The address a driver's import of `module!name` binds to. A routine
/// exported by number alone ([`BY_ORDINAL`]) has no name to find.
///
/// `hal.dll` is another name for the kernel here. In the Windows build NK
/// follows, every export of `hal.dll` forwards to `ntoskrnl.exe`, and
/// which of the two a driver names for a routine differs by architecture.
pub(crate) fn resolve(module: &[u8], name: &[u8]) -> Option<u64> {
    if !is_kernel(module)
        || BY_ORDINAL
            .iter()
            .any(|(_, hidden)| hidden.as_bytes() == name)
    {
        return None;
    }
    find(name).map(|e| e.addr as u64)
}

fn find(name: &[u8]) -> Option<&'static Export> {
    GENERATED_EXPORTS
        .binary_search_by_key(&name, |e| e.name.as_bytes())
        .ok()
        .map(|i| &GENERATED_EXPORTS[i])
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
pub(crate) fn resolve_ordinal(module: &[u8], ordinal: u16) -> Option<u64> {
    if !is_kernel(module) {
        return None;
    }
    let (_, name) = BY_ORDINAL.iter().find(|(number, _)| *number == ordinal)?;
    find(name.as_bytes()).map(|e| e.addr as u64)
}

/// Whether `module` names an extension API set (`ext-ms-*`).
pub(crate) fn is_extension_api_set(module: &[u8]) -> bool {
    module
        .get(..7)
        .is_some_and(|start| start.eq_ignore_ascii_case(b"ext-ms-"))
}

/// Whether `module` names any Windows API-set contract (`api-ms-*` or `ext-ms-*`).
pub(crate) fn is_api_set(module: &[u8]) -> bool {
    is_extension_api_set(module)
        || module
            .get(..7)
            .is_some_and(|start| start.eq_ignore_ascii_case(b"api-ms-"))
}

/// Whether `module` is a name the kernel's own exports go by: an
/// import from any other module is from a driver that exports.
pub(crate) fn is_kernel(module: &[u8]) -> bool {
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
pub(crate) unsafe extern "C" fn MmGetSystemRoutineAddress(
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
            #[expect(
                clippy::cast_possible_truncation,
                reason = "all UTF-16 code units were verified <= 0x7F above"
            )]
            {
                *byte = unit as u8;
            }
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
pub(crate) fn absent_lookups() -> usize {
    crate::testhooks::absent_lookups()
}

/// Print the table for the ledger: `NK-EXPORT <module> <name> <state>`,
/// with `#<ordinal>` for the name of a routine exported by number alone.
pub(crate) fn print_all() {
    for e in all() {
        let (module, state) = (e.module, e.state.name());
        match BY_ORDINAL.iter().find(|(_, name)| *name == e.name) {
            Some((number, _)) => {
                crate::debug::print_serial(format_args!("NK-EXPORT {module} #{number} {state}\n"))
            }
            None => {
                crate::debug::print_serial(format_args!("NK-EXPORT {module} {} {state}\n", e.name))
            }
        }
    }
}
