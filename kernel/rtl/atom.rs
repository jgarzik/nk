//! Windows kernel RTL Atom Tables (`RtlCreateAtomTable{,Ex}`,
//! `RtlAddAtomToAtomTable{,Ex}`, `RtlLookupAtomInAtomTable`,
//! `RtlQueryAtomInAtomTable`, `RtlPinAtomInAtomTable`,
//! `RtlDeleteAtomFromAtomTable`, `RtlDestroyAtomTable`, `RtlGetIntegerAtom`).
//!
//! String atoms occupy `0xC000..=0xFFFF` (up to 16,384 string atoms per table),
//! matched case-insensitively on UTF-16 BMP characters. Integer atoms occupy
//! `0x0001..=0xBFFF` (`#1`..`#49151` or `IS_INTRESOURCE` pointers).

#![allow(non_snake_case)]

pub(super) use crate::executive::pushlock::PushLock;
pub(super) use crate::memory::pool::{self, PoolBox};
use alloc::vec::Vec;
pub(super) use core::ffi::c_void;

const TAG_ATOM: u32 = u32::from_le_bytes(*b"RtAt");
const ATOM_MAGIC: u64 = 0x4E4B_4154_4F4D_5442;
use crate::lib::rtl::atom::{
    ATOM_FLAG_PINNED, AddError, AtomTable as CoreAtomTable, DeleteResult, MAX_ATOM_CHARS,
    MIN_STRING_ATOM, parse_integer_atom_str,
};
use nk_ntabi::status::*;

pub(super) struct AtomTable {
    pub(super) magic: u64,
    pub(super) inner: PushLock<CoreAtomTable>,
}

/// Validate that `handle` points to a live pool-allocated [`AtomTable`] with
/// intact [`ATOM_MAGIC`].
///
/// # Safety
/// `handle` is not concurrently destroyed by `RtlDestroyAtomTable` while the
/// returned reference is live.
pub(super) unsafe fn validate_table<'a>(handle: *mut c_void) -> Option<&'a AtomTable> {
    if handle.is_null() {
        return None;
    }
    if handle.cast_const() == core::ptr::from_ref(&GLOBAL_ATOMS).cast() {
        return Some(&GLOBAL_ATOMS);
    }
    let (sz, _) = pool::info(handle.addr())?;
    if sz != size_of::<AtomTable>() {
        return None;
    }
    let candidate = handle.cast::<AtomTable>();
    let magic_slot = candidate
        .wrapping_byte_add(core::mem::offset_of!(AtomTable, magic))
        .cast::<u64>();
    // SAFETY: `pool::info` confirmed `candidate` is a live kernel pool allocation
    // of exact size `size_of::<AtomTable>()`; verify `magic` via raw read before
    // forming `&AtomTable` so non-table pool blocks are never aliased as `PushLock`.
    let magic = unsafe { magic_slot.read() };
    if magic != ATOM_MAGIC {
        return None;
    }
    // SAFETY: validated live `AtomTable` allocation not concurrently destroyed.
    Some(unsafe { &*candidate })
}

/// Read a NUL-terminated UTF-16 string up to `MAX_ATOM_CHARS` units.
///
/// # Safety
/// `ptr` is null or points to a NUL-terminated UTF-16 string readable up to
/// `MAX_ATOM_CHARS + 1` units.
pub(super) unsafe fn read_wstr(ptr: *const u16) -> Option<Vec<u16>> {
    if ptr.is_null() {
        return None;
    }
    // Kept on the stack until all is read: a read of user memory can raise,
    // and an allocation would be lost.
    let mut units = [0u16; MAX_ATOM_CHARS];
    for i in 0..=MAX_ATOM_CHARS {
        // SAFETY: caller guarantees `ptr` is a readable NUL-terminated UTF-16 string.
        let ch = unsafe { ptr.wrapping_add(i).read_unaligned() };
        if ch == 0 {
            let mut name = crate::rt::try_vec_with_capacity(i).ok()?;
            name.extend_from_slice(&units[..i]);
            return Some(name);
        }
        *units.get_mut(i)? = ch;
    }
    None
}

impl AtomTable {
    pub(super) fn create(tag: u32) -> Option<*mut c_void> {
        let table = PoolBox::try_new(
            if tag != 0 { tag } else { TAG_ATOM },
            AtomTable {
                magic: ATOM_MAGIC,
                inner: PushLock::ranked(
                    crate::executive::pushlock::PassiveRank::AtomTable,
                    CoreAtomTable::new(),
                ),
            },
        )
        .ok()?;
        Some(table.into_raw().cast::<c_void>())
    }

    pub(super) fn add_name(&self, name: Vec<u16>, flags: u32) -> Result<u16, NtError> {
        if let Some(val) = parse_integer_atom_str(&name) {
            return Ok(val);
        }
        let added = {
            let mut inner = self.inner.lock();
            inner.add(name, (flags & ATOM_FLAG_PINNED) != 0)
        };
        match added {
            Ok(val) => Ok(val),
            Err(AddError::EmptyName) => Err(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_INVALID)),
            Err(AddError::Full) => Err(nk_ntabi::nt_err!(STATUS_NO_MEMORY)),
        }
    }

    pub(super) fn lookup_name(&self, name: &[u16]) -> Result<u16, NtError> {
        if let Some(val) = parse_integer_atom_str(name) {
            return Ok(val);
        }
        if name.is_empty() {
            return Err(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_INVALID));
        }
        let inner = self.inner.read();
        inner
            .lookup(name)
            .ok_or(nk_ntabi::nt_err!(STATUS_OBJECT_NAME_NOT_FOUND))
    }

    pub(super) fn delete_atom(&self, atom: u16) -> NTSTATUS {
        let mut inner = self.inner.lock();
        match inner.delete(atom) {
            DeleteResult::Deleted => STATUS_SUCCESS,
            DeleteResult::WasLocked => STATUS_WAS_LOCKED,
            DeleteResult::InvalidHandle => STATUS_INVALID_HANDLE,
        }
    }

    pub(super) fn query_atom(
        &self,
        atom: u16,
        name_buf: &mut [u16; 256],
    ) -> Result<(u32, u32, usize), NtError> {
        if atom == 0 {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_HANDLE));
        }
        if atom < MIN_STRING_ATOM {
            let mut digits = [0u8; 8];
            let mut n = atom;
            let mut len = 0usize;
            loop {
                digits[len] = b'0' + (n % 10) as u8;
                len += 1;
                n /= 10;
                if n == 0 {
                    break;
                }
            }
            name_buf[0] = u16::from(b'#');
            for i in 0..len {
                name_buf[1 + i] = u16::from(digits[len - 1 - i]);
            }
            return Ok((1, 1, 1 + len));
        }
        let inner = self.inner.read();
        let Some(info) = inner.query(atom) else {
            return Err(nk_ntabi::nt_err!(STATUS_INVALID_HANDLE));
        };
        let n = info.name.len().min(name_buf.len());
        name_buf[..n].copy_from_slice(&info.name[..n]);
        Ok((info.ref_count, u32::from(info.pinned), n))
    }
}

/// Fallback system-wide global atom table used by `NtAddAtomEx` / `NtFindAtom`
/// / `NtDeleteAtom` / `NtQueryInformationAtom` when win32k's per-window-station
/// `GlobalAtomTable` callout returns null.
pub(super) static GLOBAL_ATOMS: AtomTable = AtomTable {
    magic: ATOM_MAGIC,
    inner: PushLock::ranked(
        crate::executive::pushlock::PassiveRank::AtomTable,
        CoreAtomTable::new(),
    ),
};

fn global_atom_table_ref() -> &'static AtomTable {
    let winsta_table = crate::process::win32::query_global_atom_table();
    if !winsta_table.is_null() {
        // SAFETY: `win32::query_global_atom_table` returns a live `AtomTable` handle.
        if let Some(t) = unsafe { validate_table(winsta_table) } {
            return t;
        }
    }
    &GLOBAL_ATOMS
}

pub(super) fn add_global_atom(wide: Vec<u16>, flags: u32) -> Result<u16, NtError> {
    global_atom_table_ref().add_name(wide, flags)
}

pub(super) fn find_global_atom(wide: &[u16]) -> Result<u16, NtError> {
    global_atom_table_ref().lookup_name(wide)
}

pub(super) fn delete_global_atom(atom: u16) -> NTSTATUS {
    global_atom_table_ref().delete_atom(atom)
}

pub(super) fn query_global_atom(
    atom: u16,
    name_buf: &mut [u16; 256],
) -> Result<(u32, u32, usize), NtError> {
    global_atom_table_ref().query_atom(atom, name_buf)
}
