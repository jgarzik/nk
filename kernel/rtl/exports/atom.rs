//! WDK driver DDI exports extracted from `kernel/rtl/atom.rs`.

#![allow(non_snake_case)]

use super::super::atom::*;
use crate::lib::rtl::atom::{MIN_STRING_ATOM, parse_integer_atom_addr, parse_integer_atom_str};
use crate::memory::pool::PoolBox;
use core::ffi::c_void;
use nk_ntabi::status::*;

/// [`RtlGetIntegerAtom`](https://learn.microsoft.com/en-us/windows-hardware/drivers/):
/// parse an integer atom (`IS_INTRESOURCE` pointer `1..=0xBFFF` or string `#<num>`).
/// Returns `1` (`TRUE`) if `atom_name` denotes an integer atom.
///
/// # Safety
/// `atom_name` is either an integer atom encoded as a pointer (`< 0x10000`) or
/// a NUL-terminated UTF-16 string; `atom` is null or writable.
pub(crate) unsafe extern "C" fn RtlGetIntegerAtom(atom_name: *const u16, atom: *mut u16) -> u8 {
    let addr = atom_name.addr();
    if addr == 0 {
        return 0;
    }
    if addr < 0x10000 {
        let Some(val) = parse_integer_atom_addr(addr) else {
            return 0;
        };
        if !atom.is_null() {
            // SAFETY: per the contract.
            unsafe { atom.write_unaligned(val) };
        }
        return 1;
    }
    // SAFETY: `atom_name` is a non-integer pointer per `RtlGetIntegerAtom` contract.
    let Some(name) = (unsafe { read_wstr(atom_name) }) else {
        return 0;
    };
    let Some(val) = parse_integer_atom_str(&name) else {
        return 0;
    };
    if !atom.is_null() {
        // SAFETY: per the contract.
        unsafe { atom.write_unaligned(val) };
    }
    1
}

/// `RtlCreateAtomTableEx`: allocate a new atom table.
///
/// # Safety
/// `atom_table_handle` is readable and writable.
pub(crate) unsafe extern "C" fn RtlCreateAtomTableEx(
    _number_of_buckets: u32,
    tag: u32,
    atom_table_handle: *mut *mut c_void,
) -> NTSTATUS {
    if atom_table_handle.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    if !unsafe { atom_table_handle.read_unaligned() }.is_null() {
        return STATUS_SUCCESS;
    }
    let Some(ptr) = AtomTable::create(tag) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    // SAFETY: per the contract.
    unsafe { atom_table_handle.write_unaligned(ptr) };
    STATUS_SUCCESS
}

/// `RtlCreateAtomTable`: allocate a new atom table with default tag.
///
/// # Safety
/// `atom_table_handle` is readable and writable.
pub(crate) unsafe extern "C" fn RtlCreateAtomTable(
    _number_of_buckets: u32,
    atom_table_handle: *mut *mut c_void,
) -> NTSTATUS {
    if atom_table_handle.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    if !unsafe { atom_table_handle.read_unaligned() }.is_null() {
        return STATUS_SUCCESS;
    }
    let Some(ptr) = AtomTable::create(0) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    // SAFETY: per the contract.
    unsafe { atom_table_handle.write_unaligned(ptr) };
    STATUS_SUCCESS
}

/// `RtlDestroyAtomTable`: destroy an atom table created by `RtlCreateAtomTable{,Ex}`.
///
/// # Safety
/// `atom_table_handle` must be a live handle returned by `RtlCreateAtomTable{,Ex}`
/// and not used afterwards.
pub(crate) unsafe extern "C" fn RtlDestroyAtomTable(atom_table_handle: *mut c_void) -> NTSTATUS {
    if atom_table_handle.cast_const() == core::ptr::from_ref(&GLOBAL_ATOMS).cast() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: exclusive ownership at destroy time; validate pool block and magic first.
    if unsafe { validate_table(atom_table_handle) }.is_none() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: validated `PoolBox<AtomTable>` allocated in `RtlCreateAtomTableEx`.
    let mut table = unsafe { PoolBox::from_raw(atom_table_handle.cast::<AtomTable>()) };
    table.magic = 0;
    drop(table);
    STATUS_SUCCESS
}

/// `RtlAddAtomToAtomTableEx`: add or reference a string/integer atom.
///
/// The table entry is added or referenced before `*atom` is written; Windows 10
/// 19045.2006 likewise leaves the atom and incremented reference count in the
/// table when writing `*atom` faults (`oracle/user/atom.txt`).
///
/// # Safety
/// `atom_table_handle` is a live atom table; `atom_name` and `atom` follow NT ABI.
pub(crate) unsafe extern "C" fn RtlAddAtomToAtomTableEx(
    atom_table_handle: *mut c_void,
    atom_name: *const u16,
    atom: *mut u16,
    flags: u32,
) -> NTSTATUS {
    if atom_table_handle.is_null() || atom_name.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let val = if atom_name.addr() < 0x10000 {
        let Some(v) = parse_integer_atom_addr(atom_name.addr()) else {
            return STATUS_INVALID_PARAMETER;
        };
        v
    } else {
        // SAFETY: per `RtlAddAtomToAtomTableEx` contract.
        let Some(name) = (unsafe { read_wstr(atom_name) }) else {
            return STATUS_INVALID_PARAMETER;
        };
        if let Some(v) = parse_integer_atom_str(&name) {
            v
        } else {
            // SAFETY: validated live `AtomTable` for the duration of this call.
            let Some(table) = (unsafe { validate_table(atom_table_handle) }) else {
                return STATUS_INVALID_HANDLE;
            };
            match table.add_name(name, flags) {
                Ok(v) => v,
                Err(st) => return st.as_raw(),
            }
        }
    };
    if !atom.is_null() {
        // SAFETY: per the contract; `table.inner` lock is already released.
        unsafe { atom.write_unaligned(val) };
    }
    STATUS_SUCCESS
}

/// `RtlAddAtomToAtomTable`: add or reference a string/integer atom.
///
/// # Safety
/// Same as [`RtlAddAtomToAtomTableEx`].
pub(crate) unsafe extern "C" fn RtlAddAtomToAtomTable(
    atom_table_handle: *mut c_void,
    atom_name: *const u16,
    atom: *mut u16,
) -> NTSTATUS {
    if atom_table_handle.is_null() || atom_name.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let val = if atom_name.addr() < 0x10000 {
        let Some(v) = parse_integer_atom_addr(atom_name.addr()) else {
            return STATUS_INVALID_PARAMETER;
        };
        v
    } else {
        // SAFETY: per the contract.
        let Some(name) = (unsafe { read_wstr(atom_name) }) else {
            return STATUS_INVALID_PARAMETER;
        };
        if let Some(v) = parse_integer_atom_str(&name) {
            v
        } else {
            // SAFETY: validated live `AtomTable` for the duration of this call.
            let Some(table) = (unsafe { validate_table(atom_table_handle) }) else {
                return STATUS_INVALID_HANDLE;
            };
            match table.add_name(name, 0) {
                Ok(v) => v,
                Err(st) => return st.as_raw(),
            }
        }
    };
    if !atom.is_null() {
        // SAFETY: per the contract.
        unsafe { atom.write_unaligned(val) };
    }
    STATUS_SUCCESS
}

/// `RtlLookupAtomInAtomTable`: find an existing atom without incrementing its refcount.
///
/// # Safety
/// `atom_table_handle` is a live atom table; `atom_name` and `atom` follow NT ABI.
pub(crate) unsafe extern "C" fn RtlLookupAtomInAtomTable(
    atom_table_handle: *mut c_void,
    atom_name: *const u16,
    atom: *mut u16,
) -> NTSTATUS {
    if atom_table_handle.is_null() || atom_name.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let val = if atom_name.addr() < 0x10000 {
        let Some(v) = parse_integer_atom_addr(atom_name.addr()) else {
            return STATUS_INVALID_PARAMETER;
        };
        v
    } else {
        // SAFETY: per `RtlLookupAtomInAtomTable` contract.
        let Some(name) = (unsafe { read_wstr(atom_name) }) else {
            return STATUS_INVALID_PARAMETER;
        };
        if let Some(v) = parse_integer_atom_str(&name) {
            v
        } else {
            // SAFETY: validated live `AtomTable` for the duration of this call.
            let Some(table) = (unsafe { validate_table(atom_table_handle) }) else {
                return STATUS_INVALID_HANDLE;
            };
            let res = table.lookup_name(&name);
            drop(name);
            match res {
                Ok(v) => v,
                Err(st) => return st.as_raw(),
            }
        }
    };
    if !atom.is_null() {
        // SAFETY: per the contract; lock and heap `name` are already released.
        unsafe { atom.write_unaligned(val) };
    }
    STATUS_SUCCESS
}

/// `RtlPinAtomInAtomTable`: mark an atom as permanently pinned.
///
/// # Safety
/// `atom_table_handle` is a live atom table.
pub(crate) unsafe extern "C" fn RtlPinAtomInAtomTable(
    atom_table_handle: *mut c_void,
    atom: u16,
) -> NTSTATUS {
    if atom_table_handle.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: validated live `AtomTable` for the duration of this call.
    let Some(table) = (unsafe { validate_table(atom_table_handle) }) else {
        return STATUS_INVALID_HANDLE;
    };
    let mut inner = table.inner.lock();
    if inner.pin(atom) {
        STATUS_SUCCESS
    } else {
        STATUS_INVALID_HANDLE
    }
}

/// `RtlDeleteAtomFromAtomTable`: decrement refcount and delete unpinned atom at zero.
///
/// # Safety
/// `atom_table_handle` is a live atom table.
pub(crate) unsafe extern "C" fn RtlDeleteAtomFromAtomTable(
    atom_table_handle: *mut c_void,
    atom: u16,
) -> NTSTATUS {
    if atom_table_handle.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: validated live `AtomTable` for the duration of this call.
    let Some(table) = (unsafe { validate_table(atom_table_handle) }) else {
        return STATUS_INVALID_HANDLE;
    };
    table.delete_atom(atom)
}

/// `RtlQueryAtomInAtomTable`: query reference count, pin count, and name of `atom`.
///
/// # Safety
/// Output pointers are null or valid writable pointers per NT ABI.
pub(crate) unsafe extern "C" fn RtlQueryAtomInAtomTable(
    atom_table_handle: *mut c_void,
    atom: u16,
    ref_count: *mut u32,
    pin_count: *mut u32,
    atom_name: *mut u16,
    name_length: *mut u32,
) -> NTSTATUS {
    if atom_table_handle.is_null() || atom == 0 {
        return STATUS_INVALID_HANDLE;
    }
    // Copy the atom's name into a fixed stack buffer (NT atoms are <= 255
    // UTF-16 code units) and drop any lock/heap allocation BEFORE touching
    // caller output pointers so a caller fault cannot leak pool or wedge locks.
    let mut name_buf = [0u16; 256];
    let (rc, pc, name_len) = if atom < MIN_STRING_ATOM {
        match GLOBAL_ATOMS.query_atom(atom, &mut name_buf) {
            Ok(v) => v,
            Err(st) => return st.as_raw(),
        }
    } else {
        // SAFETY: validated live `AtomTable` for the duration of this call.
        let Some(table) = (unsafe { validate_table(atom_table_handle) }) else {
            return STATUS_INVALID_HANDLE;
        };
        match table.query_atom(atom, &mut name_buf) {
            Ok(v) => v,
            Err(st) => return st.as_raw(),
        }
    };
    let name = &name_buf[..name_len];
    if !ref_count.is_null() {
        // SAFETY: per the contract.
        unsafe { ref_count.write_unaligned(rc) };
    }
    if !pin_count.is_null() {
        // SAFETY: per the contract.
        unsafe { pin_count.write_unaligned(pc) };
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "atom names are at most 256 UTF-16 units (512 bytes)"
    )]
    let byte_len = (name.len() * 2) as u32;
    if !atom_name.is_null() {
        if name_length.is_null() {
            return STATUS_INVALID_PARAMETER;
        }
        // SAFETY: per the contract.
        let cap_bytes = unsafe { name_length.read_unaligned() };
        if cap_bytes < 2 {
            // SAFETY: per the contract.
            unsafe { name_length.write_unaligned(byte_len) };
            return STATUS_BUFFER_TOO_SMALL;
        }
        let max_chars = ((cap_bytes as usize) / 2).saturating_sub(1);
        let copy_chars = name.len().min(max_chars);
        for (i, &ch) in name.iter().take(copy_chars).enumerate() {
            // SAFETY: caller buffer holds at least `copy_chars + 1` u16s.
            unsafe { atom_name.wrapping_add(i).write_unaligned(ch) };
        }
        // SAFETY: NUL terminator fits within `cap_bytes`.
        unsafe { atom_name.wrapping_add(copy_chars).write_unaligned(0) };
        #[expect(
            clippy::cast_possible_truncation,
            reason = "copy_chars <= name.len() <= 256"
        )]
        let copied_bytes = (copy_chars * 2) as u32;
        // SAFETY: per the contract, `NameLength` receives bytes copied (excluding NUL).
        unsafe { name_length.write_unaligned(copied_bytes) };
        if copy_chars < name.len() {
            return STATUS_BUFFER_TOO_SMALL;
        }
    } else if !name_length.is_null() {
        // SAFETY: per the contract.
        unsafe { name_length.write_unaligned(byte_len) };
    }
    STATUS_SUCCESS
}
