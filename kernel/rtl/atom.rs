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

const MIN_STRING_ATOM: u16 = 0xC000;
const MAX_ATOM_CHARS: usize = 255;
const ATOM_FLAG_PINNED: u32 = 1;

struct AtomEntry {
    name: Vec<u16>,
    ref_count: u32,
    pinned: bool,
}

struct AtomTableInner {
    slots: Vec<Option<AtomEntry>>,
}

struct AtomTable {
    inner: PushLock<AtomTableInner>,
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

fn eq_case_insensitive(a: &[u16], b: &[u16]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b.iter()).all(|(&x, &y)| {
        let xl = if (u16::from(b'A')..=u16::from(b'Z')).contains(&x) {
            x + 32
        } else {
            x
        };
        let yl = if (u16::from(b'A')..=u16::from(b'Z')).contains(&y) {
            y + 32
        } else {
            y
        };
        xl == yl
    })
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
        let val = addr as u16;
        if val == 0 || val >= MIN_STRING_ATOM {
            return 0;
        }
        if !atom.is_null() {
            // SAFETY: per the contract.
            unsafe { atom.write_unaligned(val) };
        }
        return 1;
    }
    // SAFETY: per the contract, `atom_name` is a NUL-terminated UTF-16 string.
    let first = unsafe { atom_name.read_unaligned() };
    if first != u16::from(b'#') {
        return 0;
    }
    let mut val: u32 = 0;
    let mut digits = 0usize;
    let mut i = 1usize;
    loop {
        // SAFETY: per the contract.
        let ch = unsafe { atom_name.add(i).read_unaligned() };
        if ch == 0 {
            break;
        }
        if !(u16::from(b'0')..=u16::from(b'9')).contains(&ch) {
            return 0;
        }
        val = val
            .saturating_mul(10)
            .saturating_add(u32::from(ch - u16::from(b'0')));
        digits += 1;
        i += 1;
        if digits > 10 {
            return 0;
        }
    }
    if digits == 0 {
        return 0;
    }
    let atom_val = if val == 0 || val >= u32::from(MIN_STRING_ATOM) {
        MIN_STRING_ATOM
    } else {
        val as u16
    };
    if !atom.is_null() {
        // SAFETY: per the contract.
        unsafe { atom.write_unaligned(atom_val) };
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
        inner: PushLock::new(AtomTableInner { slots: Vec::new() }),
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
    if name.is_empty() {
        return STATUS_OBJECT_NAME_INVALID;
    }
    // SAFETY: per the contract.
    let table = unsafe { &*atom_table_handle.cast::<AtomTable>() };
    let mut inner = table.inner.lock();
    for (idx, slot) in inner.slots.iter_mut().enumerate() {
        if let Some(entry) = slot
            && eq_case_insensitive(&entry.name, &name)
        {
            if !entry.pinned {
                entry.ref_count = entry.ref_count.saturating_add(1);
            }
            if flags & ATOM_FLAG_PINNED != 0 {
                entry.pinned = true;
            }
            if !atom.is_null() {
                // SAFETY: per the contract.
                unsafe { atom.write_unaligned(MIN_STRING_ATOM + idx as u16) };
            }
            return STATUS_SUCCESS;
        }
    }
    let free_idx = inner.slots.iter().position(Option::is_none);
    let idx = match free_idx {
        Some(i) => i,
        None => {
            if inner.slots.len() >= (0x10000 - usize::from(MIN_STRING_ATOM)) {
                return STATUS_NO_MEMORY;
            }
            inner.slots.push(None);
            inner.slots.len() - 1
        }
    };
    inner.slots[idx] = Some(AtomEntry {
        name,
        ref_count: 1,
        pinned: (flags & ATOM_FLAG_PINNED) != 0,
    });
    if !atom.is_null() {
        // SAFETY: per the contract.
        unsafe { atom.write_unaligned(MIN_STRING_ATOM + idx as u16) };
    }
    STATUS_SUCCESS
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
    let inner = table.inner.lock();
    for (idx, slot) in inner.slots.iter().enumerate() {
        if let Some(entry) = slot
            && eq_case_insensitive(&entry.name, &name)
        {
            if !atom.is_null() {
                // SAFETY: per the contract.
                unsafe { atom.write_unaligned(MIN_STRING_ATOM + idx as u16) };
            }
            return STATUS_SUCCESS;
        }
    }
    STATUS_OBJECT_NAME_NOT_FOUND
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
    if atom == 0 {
        return STATUS_INVALID_HANDLE;
    }
    if atom < MIN_STRING_ATOM {
        return STATUS_SUCCESS;
    }
    let idx = usize::from(atom - MIN_STRING_ATOM);
    // SAFETY: per the contract.
    let table = unsafe { &*atom_table_handle.cast::<AtomTable>() };
    let mut inner = table.inner.lock();
    match inner.slots.get_mut(idx).and_then(Option::as_mut) {
        Some(entry) => {
            entry.pinned = true;
            STATUS_SUCCESS
        }
        None => STATUS_INVALID_HANDLE,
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
    if atom == 0 {
        return STATUS_INVALID_HANDLE;
    }
    if atom < MIN_STRING_ATOM {
        return STATUS_SUCCESS;
    }
    let idx = usize::from(atom - MIN_STRING_ATOM);
    // SAFETY: per the contract.
    let table = unsafe { &*atom_table_handle.cast::<AtomTable>() };
    let mut inner = table.inner.lock();
    let Some(slot) = inner.slots.get_mut(idx) else {
        return STATUS_INVALID_HANDLE;
    };
    let Some(entry) = slot.as_mut() else {
        return STATUS_INVALID_HANDLE;
    };
    if entry.pinned {
        const STATUS_WAS_LOCKED: NTSTATUS = 0x4000_0017_u32 as NTSTATUS;
        return STATUS_WAS_LOCKED;
    }
    entry.ref_count = entry.ref_count.saturating_sub(1);
    if entry.ref_count == 0 {
        *slot = None;
    }
    STATUS_SUCCESS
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
        let idx = usize::from(atom - MIN_STRING_ATOM);
        // SAFETY: per the contract.
        let table = unsafe { &*atom_table_handle.cast::<AtomTable>() };
        let inner = table.inner.lock();
        let Some(entry) = inner.slots.get(idx).and_then(Option::as_ref) else {
            return STATUS_INVALID_HANDLE;
        };
        (entry.ref_count, u32::from(entry.pinned), entry.name.clone())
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
