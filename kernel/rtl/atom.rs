//! Windows kernel RTL Atom Tables (`RtlCreateAtomTable{,Ex}`,
//! `RtlAddAtomToAtomTable{,Ex}`, `RtlLookupAtomInAtomTable`,
//! `RtlQueryAtomInAtomTable`, `RtlPinAtomInAtomTable`,
//! `RtlDeleteAtomFromAtomTable`, `RtlDestroyAtomTable`, `RtlGetIntegerAtom`).
//!
//! String atoms occupy `0xC000..=0xFFFF` (up to 16,384 string atoms per table),
//! matched case-insensitively on UTF-16 BMP characters. Integer atoms occupy
//! `0x0001..=0xBFFF` (`#1`..`#49151` or `IS_INTRESOURCE` pointers).

#![allow(non_snake_case)]

use crate::ex::pushlock::PushLock;
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ffi::c_void;
use nk_ntabi::status::*;
use nk_rtl::atom::{
    ATOM_FLAG_PINNED, AddError, AtomTable as CoreAtomTable, DeleteResult, MAX_ATOM_CHARS,
    MIN_STRING_ATOM, parse_integer_atom_addr, parse_integer_atom_str,
};

#[repr(transparent)]
struct AtomTable {
    inner: PushLock<CoreAtomTable>,
}

fn read_wstr(ptr: *const u16) -> Option<Vec<u16>> {
    if ptr.is_null() {
        return None;
    }
    let mut out = Vec::new();
    for i in 0..=MAX_ATOM_CHARS {
        // SAFETY: caller provides a NUL-terminated UTF-16 string.
        let ch = unsafe { ptr.add(i).read_unaligned() };
        if ch == 0 {
            return Some(out);
        }
        out.push(ch);
    }
    None
}

/// [`RtlGetIntegerAtom`](https://learn.microsoft.com/en-us/windows-hardware/drivers/):
/// parse an integer atom (`IS_INTRESOURCE` pointer `1..=0xBFFF` or string `#<num>`).
/// Returns `1` (`TRUE`) if `atom_name` denotes an integer atom.
///
/// # Safety
/// `atom_name` is either an integer atom encoded as a pointer (`< 0x10000`) or
/// a NUL-terminated UTF-16 string; `atom` is null or writable.
pub unsafe extern "C" fn RtlGetIntegerAtom(atom_name: *const u16, atom: *mut u16) -> u8 {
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
    let Some(name) = read_wstr(atom_name) else {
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
pub unsafe extern "C" fn RtlCreateAtomTableEx(
    _number_of_buckets: u32,
    _tag: u32,
    atom_table_handle: *mut *mut c_void,
) -> NTSTATUS {
    if atom_table_handle.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    if !unsafe { atom_table_handle.read_unaligned() }.is_null() {
        return STATUS_SUCCESS;
    }
    let table = Box::new(AtomTable {
        inner: PushLock::ranked(
            crate::ex::pushlock::PassiveRank::AtomTable,
            CoreAtomTable::new(),
        ),
    });
    let ptr = Box::into_raw(table).cast::<c_void>();
    // SAFETY: per the contract.
    unsafe { atom_table_handle.write_unaligned(ptr) };
    STATUS_SUCCESS
}

/// `RtlCreateAtomTable`: allocate a new atom table with default tag.
///
/// # Safety
/// `atom_table_handle` is readable and writable.
pub unsafe extern "C" fn RtlCreateAtomTable(
    number_of_buckets: u32,
    atom_table_handle: *mut *mut c_void,
) -> NTSTATUS {
    // SAFETY: forwarded to `RtlCreateAtomTableEx`.
    unsafe { RtlCreateAtomTableEx(number_of_buckets, 0, atom_table_handle) }
}

/// `RtlDestroyAtomTable`: destroy an atom table created by `RtlCreateAtomTable{,Ex}`.
///
/// # Safety
/// `atom_table_handle` must be a live handle returned by `RtlCreateAtomTable{,Ex}`
/// and not used afterwards.
pub unsafe extern "C" fn RtlDestroyAtomTable(atom_table_handle: *mut c_void) -> NTSTATUS {
    if atom_table_handle.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: allocated with `Box::into_raw` in `RtlCreateAtomTableEx`.
    drop(unsafe { Box::from_raw(atom_table_handle.cast::<AtomTable>()) });
    STATUS_SUCCESS
}

/// `RtlAddAtomToAtomTableEx`: add or reference a string/integer atom.
///
/// # Safety
/// `atom_table_handle` is a live atom table; `atom_name` and `atom` follow NT ABI.
pub unsafe extern "C" fn RtlAddAtomToAtomTableEx(
    atom_table_handle: *mut c_void,
    atom_name: *const u16,
    atom: *mut u16,
    flags: u32,
) -> NTSTATUS {
    if atom_table_handle.is_null() || atom_name.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mut int_atom = 0u16;
    // SAFETY: per the contract.
    if unsafe { RtlGetIntegerAtom(atom_name, &raw mut int_atom) } != 0 {
        if !atom.is_null() {
            // SAFETY: per the contract.
            unsafe { atom.write_unaligned(int_atom) };
        }
        return STATUS_SUCCESS;
    }
    let Some(name) = read_wstr(atom_name) else {
        return STATUS_INVALID_PARAMETER;
    };
    // SAFETY: per the contract.
    let table = unsafe { &*atom_table_handle.cast::<AtomTable>() };
    let mut inner = table.inner.lock();
    match inner.add(name, (flags & ATOM_FLAG_PINNED) != 0) {
        Ok(val) => {
            if !atom.is_null() {
                // SAFETY: per the contract.
                unsafe { atom.write_unaligned(val) };
            }
            STATUS_SUCCESS
        }
        Err(AddError::EmptyName) => STATUS_OBJECT_NAME_INVALID,
        Err(AddError::Full) => STATUS_NO_MEMORY,
    }
}

/// `RtlAddAtomToAtomTable`: add or reference a string/integer atom.
///
/// # Safety
/// Same as [`RtlAddAtomToAtomTableEx`].
pub unsafe extern "C" fn RtlAddAtomToAtomTable(
    atom_table_handle: *mut c_void,
    atom_name: *const u16,
    atom: *mut u16,
) -> NTSTATUS {
    // SAFETY: forwarded to `RtlAddAtomToAtomTableEx`.
    unsafe { RtlAddAtomToAtomTableEx(atom_table_handle, atom_name, atom, 0) }
}

/// `RtlLookupAtomInAtomTable`: find an existing atom without incrementing its refcount.
///
/// # Safety
/// `atom_table_handle` is a live atom table; `atom_name` and `atom` follow NT ABI.
pub unsafe extern "C" fn RtlLookupAtomInAtomTable(
    atom_table_handle: *mut c_void,
    atom_name: *const u16,
    atom: *mut u16,
) -> NTSTATUS {
    if atom_table_handle.is_null() || atom_name.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mut int_atom = 0u16;
    // SAFETY: per the contract.
    if unsafe { RtlGetIntegerAtom(atom_name, &raw mut int_atom) } != 0 {
        if !atom.is_null() {
            // SAFETY: per the contract.
            unsafe { atom.write_unaligned(int_atom) };
        }
        return STATUS_SUCCESS;
    }
    let Some(name) = read_wstr(atom_name) else {
        return STATUS_INVALID_PARAMETER;
    };
    if name.is_empty() {
        return STATUS_OBJECT_NAME_INVALID;
    }
    // SAFETY: per the contract.
    let table = unsafe { &*atom_table_handle.cast::<AtomTable>() };
    let inner = table.inner.read();
    match inner.lookup(&name) {
        Some(val) => {
            if !atom.is_null() {
                // SAFETY: per the contract.
                unsafe { atom.write_unaligned(val) };
            }
            STATUS_SUCCESS
        }
        None => STATUS_OBJECT_NAME_NOT_FOUND,
    }
}

/// `RtlPinAtomInAtomTable`: mark an atom as permanently pinned.
///
/// # Safety
/// `atom_table_handle` is a live atom table.
pub unsafe extern "C" fn RtlPinAtomInAtomTable(
    atom_table_handle: *mut c_void,
    atom: u16,
) -> NTSTATUS {
    if atom_table_handle.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let table = unsafe { &*atom_table_handle.cast::<AtomTable>() };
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
pub unsafe extern "C" fn RtlDeleteAtomFromAtomTable(
    atom_table_handle: *mut c_void,
    atom: u16,
) -> NTSTATUS {
    if atom_table_handle.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: per the contract.
    let table = unsafe { &*atom_table_handle.cast::<AtomTable>() };
    let mut inner = table.inner.lock();
    const STATUS_WAS_LOCKED: NTSTATUS = 0x4000_0017_u32 as NTSTATUS;
    match inner.delete(atom) {
        DeleteResult::Deleted => STATUS_SUCCESS,
        DeleteResult::WasLocked => STATUS_WAS_LOCKED,
        DeleteResult::InvalidHandle => STATUS_INVALID_HANDLE,
    }
}

/// `RtlQueryAtomInAtomTable`: query reference count, pin count, and name of `atom`.
///
/// # Safety
/// Output pointers are null or valid writable pointers per NT ABI.
pub unsafe extern "C" fn RtlQueryAtomInAtomTable(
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
    let (rc, pc, name): (u32, u32, Vec<u16>) = if atom < MIN_STRING_ATOM {
        let s = alloc::format!("#{atom}");
        (1, 1, s.encode_utf16().collect())
    } else {
        // SAFETY: per the contract.
        let table = unsafe { &*atom_table_handle.cast::<AtomTable>() };
        let inner = table.inner.read();
        let Some(info) = inner.query(atom) else {
            return STATUS_INVALID_HANDLE;
        };
        (info.ref_count, u32::from(info.pinned), info.name)
    };
    if !ref_count.is_null() {
        // SAFETY: per the contract.
        unsafe { ref_count.write_unaligned(rc) };
    }
    if !pin_count.is_null() {
        // SAFETY: per the contract.
        unsafe { pin_count.write_unaligned(pc) };
    }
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
            unsafe { atom_name.add(i).write_unaligned(ch) };
        }
        // SAFETY: NUL terminator fits within `cap_bytes`.
        unsafe { atom_name.add(copy_chars).write_unaligned(0) };
        // SAFETY: per the contract, `NameLength` receives bytes copied (excluding NUL).
        unsafe { name_length.write_unaligned((copy_chars * 2) as u32) };
        if copy_chars < name.len() {
            return STATUS_BUFFER_TOO_SMALL;
        }
    } else if !name_length.is_null() {
        // SAFETY: per the contract.
        unsafe { name_length.write_unaligned(byte_len) };
    }
    STATUS_SUCCESS
}

/// Fallback system-wide global atom table used by `NtAddAtomEx` / `NtFindAtom`
/// / `NtDeleteAtom` / `NtQueryInformationAtom` when win32k's per-window-station
/// `GlobalAtomTable` callout returns null.
static GLOBAL_ATOMS: AtomTable = AtomTable {
    inner: PushLock::ranked(
        crate::ex::pushlock::PassiveRank::AtomTable,
        CoreAtomTable::new(),
    ),
};

fn global_atom_table() -> *mut c_void {
    let winsta_table = crate::ps::win32::query_global_atom_table();
    if !winsta_table.is_null() {
        return winsta_table;
    }
    (&raw const GLOBAL_ATOMS).cast_mut().cast()
}

fn capture_atom_name(atom_name: *const u16, length: u32, mode: i8) -> Result<Vec<u16>, NTSTATUS> {
    if atom_name.is_null() || length == 0 {
        return Ok(Vec::new());
    }
    if length > 512 || (length & 1) != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let bytes = length as usize;
    let mut raw = crate::rt::try_zeroed_bytes(bytes)?;
    // SAFETY: `capture::copy_from_caller` probes user pointers when `UserMode`.
    unsafe { crate::svc::capture::copy_from_caller(&mut raw, atom_name.cast(), mode)? };
    let mut out = crate::rt::try_vec_with_capacity::<u16>(bytes / 2 + 1)?;
    for chunk in raw.as_chunks::<2>().0 {
        let u = u16::from_le_bytes([chunk[0], chunk[1]]);
        if u == 0 {
            break;
        }
        out.push(u);
    }
    out.push(0);
    Ok(out)
}

/// `NtAddAtomEx`: add a string or integer atom to the global atom table.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtAddAtomEx(
    atom_name: *const u16,
    length: u32,
    atom: *mut u16,
    flags: u32,
) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
    let wide = match capture_atom_name(atom_name, length, mode) {
        Ok(v) => v,
        Err(st) => return st,
    };
    let mut out_atom = 0u16;
    let name_ptr = if wide.is_empty() {
        core::ptr::null()
    } else {
        wide.as_ptr()
    };
    // SAFETY: `GLOBAL_ATOMS` has the same layout as `AtomTable` (single `PushLock<AtomTableInner>`).
    let st =
        unsafe { RtlAddAtomToAtomTableEx(global_atom_table(), name_ptr, &raw mut out_atom, flags) };
    if st == STATUS_SUCCESS && !atom.is_null() {
        // SAFETY: per the contract; fault-protected for `UserMode`.
        if let Err(err) = unsafe { crate::svc::capture::write(atom, out_atom, mode) } {
            return err;
        }
    }
    st
}

/// `NtFindAtom`: look up a string or integer atom in the global atom table.
///
/// # Safety
/// Pointer parameters must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtFindAtom(
    atom_name: *const u16,
    length: u32,
    atom: *mut u16,
) -> NTSTATUS {
    let mode = crate::svc::capture::mode();
    let wide = match capture_atom_name(atom_name, length, mode) {
        Ok(v) => v,
        Err(st) => return st,
    };
    let mut out_atom = 0u16;
    let name_ptr = if wide.is_empty() {
        core::ptr::null()
    } else {
        wide.as_ptr()
    };
    // SAFETY: `global_atom_table()` is a valid `AtomTable`.
    let st = unsafe { RtlLookupAtomInAtomTable(global_atom_table(), name_ptr, &raw mut out_atom) };
    if st == STATUS_SUCCESS && !atom.is_null() {
        // SAFETY: per the contract.
        if let Err(err) = unsafe { crate::svc::capture::write(atom, out_atom, mode) } {
            return err;
        }
    }
    st
}

/// `NtDeleteAtom`: decrement the reference count of an atom in the global table.
pub extern "C" fn NtDeleteAtom(atom: u16) -> NTSTATUS {
    // SAFETY: `global_atom_table()` is a valid `AtomTable`.
    unsafe { RtlDeleteAtomFromAtomTable(global_atom_table(), atom) }
}

/// `NtQueryInformationAtom`: query `AtomBasicInformation` (class 0).
///
/// # Safety
/// Output pointers must satisfy `PreviousMode`.
pub unsafe extern "C" fn NtQueryInformationAtom(
    atom: u16,
    info_class: u32,
    info: *mut c_void,
    info_len: u32,
    return_len: *mut u32,
) -> NTSTATUS {
    if info_class != 0 {
        return STATUS_INVALID_INFO_CLASS;
    }
    let mode = crate::svc::capture::mode();
    let mut usage = 0u32;
    let mut flags = 0u32;
    let mut name_buf = [0u16; 256];
    let mut name_bytes = (name_buf.len() * 2) as u32;
    // SAFETY: `global_atom_table()` and local buffers are valid.
    let st = unsafe {
        RtlQueryAtomInAtomTable(
            global_atom_table(),
            atom,
            &raw mut usage,
            &raw mut flags,
            name_buf.as_mut_ptr(),
            &raw mut name_bytes,
        )
    };
    if st != STATUS_SUCCESS {
        return st;
    }
    // `ATOM_BASIC_INFORMATION`: UsageCount(u16), Flags(u16), NameLength(u16), Name[1](u16)
    let needed = 6 + name_bytes + 2;
    if !return_len.is_null() {
        // SAFETY: per the contract.
        if let Err(err) = unsafe { crate::svc::capture::write(return_len, needed, mode) } {
            return err;
        }
    }
    if info.is_null() || info_len < needed {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    let Ok(mut out) = crate::rt::try_vec_with_capacity::<u8>(needed as usize) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    out.extend_from_slice(&(usage as u16).to_le_bytes());
    out.extend_from_slice(&(flags as u16).to_le_bytes());
    out.extend_from_slice(&(name_bytes as u16).to_le_bytes());
    let chars = (name_bytes as usize) / 2;
    for &ch in &name_buf[..chars] {
        out.extend_from_slice(&ch.to_le_bytes());
    }
    out.extend_from_slice(&[0u8, 0u8]);
    // SAFETY: per the contract.
    match unsafe { crate::svc::capture::copy_to_caller(info.cast(), &out, mode) } {
        Ok(()) => STATUS_SUCCESS,
        Err(err) => err,
    }
}
