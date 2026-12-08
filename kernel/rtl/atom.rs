//! Windows kernel RTL Atom Tables (`RtlCreateAtomTable{,Ex}`,
//! `RtlAddAtomToAtomTable{,Ex}`, `RtlLookupAtomInAtomTable`,
//! `RtlQueryAtomInAtomTable`, `RtlPinAtomInAtomTable`,
//! `RtlDeleteAtomFromAtomTable`, `RtlDestroyAtomTable`, `RtlGetIntegerAtom`).
//!
//! String atoms occupy `0xC000..=0xFFFF` (up to 16,384 string atoms per table),
//! matched case-insensitively on UTF-16 BMP characters. Integer atoms occupy
//! `0x0001..=0xBFFF` (`#1`..`#49151` or `IS_INTRESOURCE` pointers).

#![allow(non_snake_case)]

use crate::executive::pushlock::PushLock;
use crate::memory::pool::{self, PoolBox};
use alloc::vec::Vec;
use core::ffi::c_void;

const TAG_ATOM: u32 = u32::from_le_bytes(*b"RtAt");
const ATOM_MAGIC: u64 = 0x4E4B_4154_4F4D_5442;
use nk_ntabi::status::*;
use nk_rtl::atom::{
    ATOM_FLAG_PINNED, AddError, AtomTable as CoreAtomTable, DeleteResult, MAX_ATOM_CHARS,
    MIN_STRING_ATOM, parse_integer_atom_addr, parse_integer_atom_str,
};

struct AtomTable {
    magic: u64,
    inner: PushLock<CoreAtomTable>,
}

/// Validate that `handle` points to a live pool-allocated [`AtomTable`] with
/// intact [`ATOM_MAGIC`].
///
/// # Safety
/// `handle` is not concurrently destroyed by `RtlDestroyAtomTable` while the
/// returned reference is live.
unsafe fn validate_table<'a>(handle: *mut c_void) -> Option<&'a AtomTable> {
    if handle.is_null() {
        return None;
    }
    if handle.cast_const() == core::ptr::from_ref(&GLOBAL_ATOMS).cast() {
        return Some(&GLOBAL_ATOMS);
    }
    let (sz, _) = pool::info(handle.cast())?;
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
unsafe fn read_wstr(ptr: *const u16) -> Option<Vec<u16>> {
    if ptr.is_null() {
        return None;
    }
    let mut out = Vec::new();
    for i in 0..=MAX_ATOM_CHARS {
        // SAFETY: caller guarantees `ptr` is a readable NUL-terminated UTF-16 string.
        let ch = unsafe { ptr.wrapping_add(i).read_unaligned() };
        if ch == 0 {
            return Some(out);
        }
        if crate::rt::try_push(&mut out, ch).is_err() {
            return None;
        }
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

impl AtomTable {
    fn create(tag: u32) -> Option<*mut c_void> {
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

    fn add_name(&self, name: Vec<u16>, flags: u32) -> Result<u16, NTSTATUS> {
        if let Some(val) = parse_integer_atom_str(&name) {
            return Ok(val);
        }
        let added = {
            let mut inner = self.inner.lock();
            inner.add(name, (flags & ATOM_FLAG_PINNED) != 0)
        };
        match added {
            Ok(val) => Ok(val),
            Err(AddError::EmptyName) => Err(STATUS_OBJECT_NAME_INVALID),
            Err(AddError::Full) => Err(STATUS_NO_MEMORY),
        }
    }

    fn lookup_name(&self, name: &[u16]) -> Result<u16, NTSTATUS> {
        if let Some(val) = parse_integer_atom_str(name) {
            return Ok(val);
        }
        if name.is_empty() {
            return Err(STATUS_OBJECT_NAME_INVALID);
        }
        let inner = self.inner.read();
        inner.lookup(name).ok_or(STATUS_OBJECT_NAME_NOT_FOUND)
    }

    fn delete_atom(&self, atom: u16) -> NTSTATUS {
        let mut inner = self.inner.lock();
        match inner.delete(atom) {
            DeleteResult::Deleted => STATUS_SUCCESS,
            DeleteResult::WasLocked => STATUS_WAS_LOCKED,
            DeleteResult::InvalidHandle => STATUS_INVALID_HANDLE,
        }
    }

    fn query_atom(
        &self,
        atom: u16,
        name_buf: &mut [u16; 256],
    ) -> Result<(u32, u32, usize), NTSTATUS> {
        if atom == 0 {
            return Err(STATUS_INVALID_HANDLE);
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
            return Err(STATUS_INVALID_HANDLE);
        };
        let n = info.name.len().min(name_buf.len());
        name_buf[..n].copy_from_slice(&info.name[..n]);
        Ok((info.ref_count, u32::from(info.pinned), n))
    }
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
                Err(st) => return st,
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
                Err(st) => return st,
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
                Err(st) => return st,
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
            Err(st) => return st,
        }
    } else {
        // SAFETY: validated live `AtomTable` for the duration of this call.
        let Some(table) = (unsafe { validate_table(atom_table_handle) }) else {
            return STATUS_INVALID_HANDLE;
        };
        match table.query_atom(atom, &mut name_buf) {
            Ok(v) => v,
            Err(st) => return st,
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

/// Fallback system-wide global atom table used by `NtAddAtomEx` / `NtFindAtom`
/// / `NtDeleteAtom` / `NtQueryInformationAtom` when win32k's per-window-station
/// `GlobalAtomTable` callout returns null.
static GLOBAL_ATOMS: AtomTable = AtomTable {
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

fn capture_atom_name(
    atom_name: crate::syscall::capture::UserInBuf<'_>,
    length: u32,
) -> Result<Vec<u16>, NTSTATUS> {
    if atom_name.is_null() || length == 0 {
        return Ok(Vec::new());
    }
    if length > 512 || (length & 1) != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let bytes = length as usize;
    let mut raw = crate::rt::try_zeroed_bytes(bytes)?;
    atom_name.copy_to_slice(&mut raw)?;
    let mut out = crate::rt::try_vec_with_capacity::<u16>(bytes / 2)?;
    for chunk in raw.as_chunks::<2>().0 {
        let u = u16::from_le_bytes([chunk[0], chunk[1]]);
        if u == 0 {
            break;
        }
        out.push(u);
    }
    Ok(out)
}

/// `NtAddAtomEx`: add a string or integer atom to the global atom table.
pub(crate) fn add_atom_ex(
    _rq: &crate::syscall::capture::Requestor<'_>,
    atom_name: crate::syscall::capture::UserInBuf<'_>,
    length: u32,
    atom: crate::syscall::capture::UserOut<'_, u16>,
    flags: u32,
) -> NtResult {
    if atom_name.is_null() || length == 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let wide = capture_atom_name(atom_name, length)?;
    let val = global_atom_table_ref().add_name(wide, flags)?;
    atom.write_opt(val)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtFindAtom`: look up a string or integer atom in the global atom table.
pub(crate) fn find_atom(
    _rq: &crate::syscall::capture::Requestor<'_>,
    atom_name: crate::syscall::capture::UserInBuf<'_>,
    length: u32,
    atom: crate::syscall::capture::UserOut<'_, u16>,
) -> NtResult {
    if atom_name.is_null() || length == 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_PARAMETER));
    }
    let wide = capture_atom_name(atom_name, length)?;
    let val = global_atom_table_ref().lookup_name(&wide)?;
    atom.write_opt(val)?;
    Ok(NtSuccess::SUCCESS)
}

/// `NtDeleteAtom`: decrement the reference count of an atom in the global table.
pub(crate) fn delete_atom(_rq: &crate::syscall::capture::Requestor<'_>, atom: u16) -> NtResult {
    NtSuccess::from_status(global_atom_table_ref().delete_atom(atom))
}

/// `NtQueryInformationAtom`: query `AtomBasicInformation` (class 0).
pub(crate) fn query_information_atom(
    _rq: &crate::syscall::capture::Requestor<'_>,
    atom: u16,
    info_class: u32,
    mut info: crate::syscall::capture::UserOutBuf<'_>,
    info_len: u32,
    return_len: crate::syscall::capture::UserOut<'_, u32>,
) -> NtResult {
    if info_class != 0 {
        return Err(nk_ntabi::nt_err!(STATUS_INVALID_INFO_CLASS));
    }
    let mut name_buf = [0u16; 256];
    let (usage, flags, name_len) = global_atom_table_ref().query_atom(atom, &mut name_buf)?;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "name_buf is 256 UTF-16 units (512 bytes)"
    )]
    let name_bytes = (name_len * 2) as u32;
    // `ATOM_BASIC_INFORMATION`: UsageCount(u16), Flags(u16), NameLength(u16), Name[1](u16)
    let needed = 6 + name_bytes + 2;
    return_len.write_opt(needed)?;
    if info.is_null() || info_len < needed {
        return Err(nk_ntabi::nt_err!(STATUS_INFO_LENGTH_MISMATCH));
    }
    let mut out = crate::rt::try_vec_with_capacity::<u8>(needed as usize)?;
    out.extend_from_slice(&u16::try_from(usage).unwrap_or(u16::MAX).to_le_bytes());
    out.extend_from_slice(&u16::try_from(flags).unwrap_or(u16::MAX).to_le_bytes());
    out.extend_from_slice(&u16::try_from(name_bytes).unwrap_or(u16::MAX).to_le_bytes());
    let chars = (name_bytes as usize) / 2;
    for &ch in &name_buf[..chars] {
        out.extend_from_slice(&ch.to_le_bytes());
    }
    out.extend_from_slice(&[0u8, 0u8]);
    info.copy_from_slice(&out)?;
    Ok(NtSuccess::SUCCESS)
}
